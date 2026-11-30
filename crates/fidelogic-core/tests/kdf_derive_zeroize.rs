//! # 鍵導出失敗時のヒープ平文残留検証テスト。
//!
//! カスタムグローバルアロケータにより `dealloc` 時の解放済みメモリ内容を検査し、
//! [`Argon2Params::derive_key_vec_with_secret`] と同じ経路で出力用 [`SecretVec`] が
//! 確保された後に鍵断片が書き込まれてエラー終了した場合でも、RAII により
//! ヒープ上へ鍵データが残留しないことを検証する。

#![cfg(all(feature = "alloc", feature = "profile-vault"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fidelogic_core::{Argon2Params, CryptoError};

/// ヒープ残留検査用の固定長鍵センチネル値。
const KEY_SENTINEL: &[u8; 32] = b"FIDELOGIC_DERIVED_KEY_SENTINEL!!";

thread_local! {
    /// ヒープ解放時検査の有効化フラグ。
    ///
    /// アロケータはプロセス全体で共有されるため、フラグはスレッド単位で持つ。
    /// 検査区間を実行しているスレッドの解放だけを検査対象とし、他スレッドの解放を誤検知しないようにする。
    /// `const` 初期化かつ `Drop` を持たない型なので、`dealloc` 内で参照しても割り当ては発生しない。
    static TRACKING_ACTIVE: Cell<bool> = const { Cell::new(false) };
}
thread_local! {
    /// 作業メモリの検査で対象にする解放の大きさ。0 の場合は検査しない。
    static WORKING_MEMORY_LEN: Cell<usize> = const { Cell::new(0) };
    /// 対象の大きさの解放の回数。
    static WORKING_MEMORY_FREED: Cell<usize> = const { Cell::new(0) };
    /// 対象の大きさの解放のうち、ゼロでないバイトを含んでいた回数。
    static WORKING_MEMORY_DIRTY: Cell<usize> = const { Cell::new(0) };
}
static LEAK_DETECTED: AtomicBool = AtomicBool::new(false);
static CHECKED_DEALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

/// 解放前のヒープブロックに鍵センチネルが残っていないかを監視するテスト用アロケータ。
struct ZeroizeCheckingAllocator;

unsafe impl GlobalAlloc for ZeroizeCheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let working_len = WORKING_MEMORY_LEN.get();
        if working_len != 0 && layout.size() == working_len {
            WORKING_MEMORY_FREED.set(WORKING_MEMORY_FREED.get() + 1);
            let freed_bytes = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            if freed_bytes.iter().any(|&byte| byte != 0) {
                WORKING_MEMORY_DIRTY.set(WORKING_MEMORY_DIRTY.get() + 1);
            }
        }
        if TRACKING_ACTIVE.get() && layout.size() >= KEY_SENTINEL.len() {
            CHECKED_DEALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
            let freed_bytes = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            if freed_bytes
                .windows(KEY_SENTINEL.len())
                .any(|window| window == KEY_SENTINEL)
            {
                LEAK_DETECTED.store(true, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: ZeroizeCheckingAllocator = ZeroizeCheckingAllocator;

/// Argon2id の 1 ブロックの大きさ (バイト)。
const ARGON2_BLOCK_LEN: usize = 1024;

/// `body` を実行する間に解放された、`len` バイトの領域の数と、そのうちゼロでない領域の数を返す。
fn count_working_memory_frees(len: usize, body: impl FnOnce()) -> (usize, usize) {
    WORKING_MEMORY_FREED.set(0);
    WORKING_MEMORY_DIRTY.set(0);
    WORKING_MEMORY_LEN.set(len);
    body();
    WORKING_MEMORY_LEN.set(0);
    (WORKING_MEMORY_FREED.get(), WORKING_MEMORY_DIRTY.get())
}

#[test]
fn test_kdf_derive_key_zeroizes_working_memory() {
    let params = Argon2Params::fast_test();
    // 作業メモリは `m_cost` KiB のブロックの列として 1 回で確保される。
    let working_len = params.m_cost() as usize * ARGON2_BLOCK_LEN;

    for with_secret in [false, true] {
        let secret: &[u8] = if with_secret {
            b"kdf-zeroize-pepper"
        } else {
            b""
        };
        let mut derived = None;
        let (freed, dirty) = count_working_memory_frees(working_len, || {
            derived = Some(params.derive_key_32_with_secret(
                b"kdf-zeroize-password",
                b"kdf-zeroize-salt-1234",
                secret,
            ));
        });
        assert!(
            matches!(derived, Some(Ok(_))),
            "鍵導出に失敗 (ペッパー: {with_secret})。"
        );
        assert_eq!(
            freed, 1,
            "作業メモリの解放の回数が想定と不一致 (ペッパー: {with_secret})。"
        );
        assert_eq!(
            dirty, 0,
            "作業メモリが消去されずに解放された (ペッパー: {with_secret})。"
        );
    }

    // 陽性対照: 消去しない同じ大きさの領域の解放を検出する。
    let (freed, dirty) = count_working_memory_frees(working_len, || {
        drop(core::hint::black_box(vec![1u8; working_len]));
    });
    assert_eq!((freed, dirty), (1, 1), "未消去の作業メモリの検出に失敗。");
}

#[test]
fn test_kdf_derive_key_vec_no_heap_residue_on_failure() {
    let params = Argon2Params::fast_test().with_output_len(64);
    let password = b"kdf-zeroize-password";
    let salt = b"kdf-zeroize-salt-1234";
    let secret = b"kdf-zeroize-pepper";

    let mut hook_called = false;
    let mut saw_key_in_heap = false;

    LEAK_DETECTED.store(false, Ordering::SeqCst);
    CHECKED_DEALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING_ACTIVE.set(true);

    let res = params.derive_key_vec_with_secret_fn(password, salt, secret, |_, _, _, out| {
        hook_called = true;
        out[..KEY_SENTINEL.len()].copy_from_slice(KEY_SENTINEL);
        saw_key_in_heap = out
            .windows(KEY_SENTINEL.len())
            .any(|window| window == KEY_SENTINEL);
        // フック側では明示的にゼロ消去せずエラーを返し、SecretVec の RAII 消去を検証する。
        Err(CryptoError::KeyDerivationFailed)
    });

    TRACKING_ACTIVE.set(false);

    assert!(
        hook_called,
        "事前検証通過後に鍵導出フックが呼び出されたことを確認。"
    );
    assert!(
        saw_key_in_heap,
        "失敗直前のヒープバッファへ鍵センチネルが書き込まれていたことを確認。"
    );
    assert_eq!(
        res.err(),
        Some(CryptoError::KeyDerivationFailed),
        "鍵導出失敗エラーがそのまま返却されることを確認。"
    );
    assert!(
        CHECKED_DEALLOC_COUNT.load(Ordering::SeqCst) >= 1,
        "検査対象サイズのヒープブロックが実際に確保・解放されたことを確認。"
    );
    assert!(
        !LEAK_DETECTED.load(Ordering::SeqCst),
        "鍵導出失敗時に解放されたヒープ領域へ鍵データが残留しないことを確認。"
    );

    // 陽性対照: 通常の Vec<u8> をゼロ消去せず解放した場合にリークを検知できることを確認する。
    LEAK_DETECTED.store(false, Ordering::SeqCst);
    CHECKED_DEALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING_ACTIVE.set(true);
    {
        let leaked_vec = core::hint::black_box(KEY_SENTINEL.to_vec());
        drop(leaked_vec);
    }
    TRACKING_ACTIVE.set(false);

    assert!(
        CHECKED_DEALLOC_COUNT.load(Ordering::SeqCst) >= 1,
        "陽性対照のヒープ解放が検査されたことを確認。"
    );
    assert!(
        LEAK_DETECTED.load(Ordering::SeqCst),
        "未消去バッファの解放時に検査アロケータが鍵残留を正しく検知できることを確認。"
    );
}
