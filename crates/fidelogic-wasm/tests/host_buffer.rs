//! ホスト環境向けのバッファの確保と解放を、専用のアロケータで確かめる結合テスト。
//!
//! 解放済みのアドレスの再利用と、確保の表の満杯を扱うため、
//! 表を専有できるように、このファイルのテストは 1 件だけにする。
//! 追加の確認は、同じテスト関数の中に足す。

#![cfg(feature = "profile-vault")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use fidelogic_wasm::{WasmStatusCode, fidelogic_wasm_alloc, fidelogic_wasm_dealloc};

/// 解放を観測する対象のポインタ。
static WATCHED: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
/// 対象が解放された回数。
static RELEASES: AtomicUsize = AtomicUsize::new(0);
/// 解放の時点で対象に残っていた 0 でないバイトの数。
static NONZERO_BYTES: AtomicUsize = AtomicUsize::new(0);
/// 解放の時点のレイアウトのバイト数。
static RELEASED_SIZE: AtomicUsize = AtomicUsize::new(0);

/// 確保と解放の回数を数える対象のバイト数。他の処理が確保しない値にする。
const COUNTED_LEN: usize = 12_289;
/// 対象のバイト数の確保の回数。
static COUNTED_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
/// 対象のバイト数の解放の回数。
static COUNTED_RELEASES: AtomicUsize = AtomicUsize::new(0);

/// 対象のバイト数の操作であれば `counter` を進める。
fn count(layout: Layout, counter: &AtomicUsize) {
    if layout.size() == COUNTED_LEN {
        counter.fetch_add(1, Ordering::SeqCst);
    }
}

/// 対象のポインタが解放される直前の内容を調べるアロケータ。
struct InspectingAllocator;

// SAFETY: 確保と解放は `System` に同じ引数で委譲する。
// 追加の処理は、回数の記録と、解放前の領域の読み取りだけである。
unsafe impl GlobalAlloc for InspectingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout, &COUNTED_ALLOCATIONS);
        // SAFETY: 呼び出し元の契約をそのまま引き継ぐ。
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout, &COUNTED_ALLOCATIONS);
        // SAFETY: 呼び出し元の契約をそのまま引き継ぐ。
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(layout, &COUNTED_RELEASES);
        if !ptr.is_null() && ptr == WATCHED.load(Ordering::SeqCst) {
            let nonzero = (0..layout.size())
                // SAFETY: 解放前の `layout.size()` バイトは有効で、対象の領域は全バイトが初期化済みである。
                .filter(|&offset| unsafe { core::ptr::read_volatile(ptr.add(offset)) } != 0)
                .count();
            NONZERO_BYTES.store(nonzero, Ordering::SeqCst);
            RELEASED_SIZE.store(layout.size(), Ordering::SeqCst);
            RELEASES.fetch_add(1, Ordering::SeqCst);
            WATCHED.store(core::ptr::null_mut(), Ordering::SeqCst);
        }
        // SAFETY: 呼び出し元の契約をそのまま引き継ぐ。
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: InspectingAllocator = InspectingAllocator;

/// 観測の状態を初期化して、`ptr` を対象にする。
fn watch(ptr: *mut u8) {
    RELEASES.store(0, Ordering::SeqCst);
    NONZERO_BYTES.store(0, Ordering::SeqCst);
    RELEASED_SIZE.store(0, Ordering::SeqCst);
    WATCHED.store(ptr, Ordering::SeqCst);
}

/// 解放を要求する。このテストは、渡す領域への参照を呼び出しの後に使わない。
fn release(ptr: *mut u8, len: usize) -> u32 {
    // SAFETY: 参照は保持していない。二重解放の確認は間に `fidelogic_wasm_alloc` をはさまないため、
    // 再確保されたアドレスに古いポインタを渡すことは無い。
    unsafe { fidelogic_wasm_dealloc(ptr, len) }
}

/// 確保したバッファ全体を `value` で埋める。
fn fill(ptr: *mut u8, len: usize, value: u8) {
    // SAFETY: `ptr` は直前に確保した `len` バイトのバッファを指す。
    unsafe { core::ptr::write_bytes(ptr, value, len) };
}

/// 確保したバッファの全バイトが `value` かを調べる。
fn is_filled_with(ptr: *const u8, len: usize, value: u8) -> bool {
    // SAFETY: `ptr` は解放していない `len` バイトのバッファを指す。
    unsafe { core::slice::from_raw_parts(ptr, len) }
        .iter()
        .all(|&byte| byte == value)
}

#[test]
fn test_host_buffer_is_zeroized_before_release() {
    let success = WasmStatusCode::Success.as_u32();
    let invalid_pointer = WasmStatusCode::InvalidPointer.as_u32();
    let invalid_parameter = WasmStatusCode::InvalidParameter.as_u32();

    // 陽性対照: 消去せずに解放した内容を、検査が検出できることを確かめる。
    let mut unerased = vec![0xA5u8; 32].into_boxed_slice();
    watch(unerased.as_mut_ptr());
    drop(unerased);
    assert_eq!(
        RELEASES.load(Ordering::SeqCst),
        1,
        "陽性対照の解放の観測に成功。"
    );
    assert_eq!(
        NONZERO_BYTES.load(Ordering::SeqCst),
        32,
        "陽性対照の残留の検出に成功。"
    );

    for len in [1usize, 2, 7, 8, 9, 64, 4096, 65_537] {
        let ptr = fidelogic_wasm_alloc(len);
        assert!(!ptr.is_null(), "{len}バイトの確保に成功。");
        assert_eq!(ptr as usize % 8, 0, "{len}バイトの確保の整列に成功。");
        assert!(
            is_filled_with(ptr, len, 0),
            "{len}バイトのゼロ初期化に成功。"
        );
        fill(ptr, len, 0xA5);
        watch(ptr);

        // 長さの誤りは、解放も消去もせずに拒否する。
        for wrong_len in [0, len - 1, len + 1, usize::MAX] {
            assert_eq!(
                release(ptr, wrong_len),
                invalid_parameter,
                "{len}バイトに対する長さ{wrong_len}の拒否に成功。"
            );
        }
        assert_eq!(
            RELEASES.load(Ordering::SeqCst),
            0,
            "拒否した要求で解放が起きないことの確認に成功。"
        );
        assert!(
            is_filled_with(ptr, len, 0xA5),
            "拒否した領域の内容の保持に成功。"
        );

        assert_eq!(release(ptr, len), success, "{len}バイトの解放に成功。");
        assert_eq!(
            RELEASES.load(Ordering::SeqCst),
            1,
            "{len}バイトの解放の観測に成功。"
        );
        assert_eq!(
            RELEASED_SIZE.load(Ordering::SeqCst),
            len,
            "確保と同じ長さでの解放に成功。"
        );
        assert_eq!(
            NONZERO_BYTES.load(Ordering::SeqCst),
            0,
            "{len}バイトの解放前のゼロ消去に成功。"
        );
        assert_eq!(
            release(ptr, len),
            invalid_pointer,
            "{len}バイトの二重解放の拒否に成功。"
        );
    }

    // 確保の途中を指すポインタは拒否する。
    let ptr = fidelogic_wasm_alloc(16);
    assert!(!ptr.is_null(), "確保に成功。");
    fill(ptr, 16, 0x3C);
    assert_eq!(
        release(ptr.wrapping_add(8), 8),
        invalid_pointer,
        "確保の途中のポインタの拒否に成功。"
    );
    assert!(
        is_filled_with(ptr, 16, 0x3C),
        "拒否した領域の内容の保持に成功。"
    );
    assert_eq!(release(ptr, 16), success, "解放に成功。");

    // 同時に確保できる数には上限がある。超過分は NULL で、解放すると再び確保できる。
    let mut live = Vec::with_capacity(33);
    for index in 0..32 {
        let ptr = fidelogic_wasm_alloc(8);
        assert!(!ptr.is_null(), "{index}件目の確保に成功。");
        live.push(ptr);
    }
    assert!(
        fidelogic_wasm_alloc(8).is_null(),
        "上限を超える確保の拒否に成功。"
    );
    // 表が満杯で拒否した場合も、確保した領域は残らない。
    let allocations = COUNTED_ALLOCATIONS.load(Ordering::SeqCst);
    let releases = COUNTED_RELEASES.load(Ordering::SeqCst);
    assert!(
        fidelogic_wasm_alloc(COUNTED_LEN).is_null(),
        "上限を超える確保の拒否に成功。"
    );
    assert_eq!(
        COUNTED_ALLOCATIONS.load(Ordering::SeqCst) - allocations,
        COUNTED_RELEASES.load(Ordering::SeqCst) - releases,
        "拒否した確保の解放に成功。"
    );
    let released = live.swap_remove(17);
    assert_eq!(release(released, 8), success, "1件の解放に成功。");
    let replacement = fidelogic_wasm_alloc(8);
    assert!(!replacement.is_null(), "解放後の再確保に成功。");
    live.push(replacement);
    for ptr in live {
        assert_eq!(release(ptr, 8), success, "後始末の解放に成功。");
    }
}
