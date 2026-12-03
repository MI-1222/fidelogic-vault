//! # fidelogic-wasm
//!
//! WebAssembly (Wasm) 環境向けの軽量 C ABI インターフェースおよびバインディング層。
//! ブラウザやエッジランタイムなどのホスト環境と安全に連携するための低レベル境界を提供する。
//!
//! ## アーキテクチャと実行モデル
//!
//! 本クレートは、ホスト環境 (JavaScript 等) と Wasm リニアメモリを共有し、バイト列をポインタと長さの組で受け渡す。
//! 出力は、呼び出しごとにホスト向けの領域へ複写する。
//! ハンドル、世代、スイート ID などのスカラー値は、値で渡す。
//! ポインタと長さの組は、領域がアドレス空間を超える場合に拒否する。
//! 出力と入力の領域が重なる場合の拒否は、必要な関数が行う (各関数の `# Returns` を参照)。
//!
//! - **アロケータ戦略**: `dlmalloc` ([`dlmalloc::GlobalDlmalloc`]) をグローバルアロケータとして採用。
//!   解放した領域が次の確保に再利用されるとは限らず、線形メモリが増えることがある。
//! - **パニックハンドリング**: Wasm ターゲット (`no_std`) ではパニック発生時に即座に
//!   `core::arch::wasm32::unreachable()` をトラップ発行する。
//!   ハンドラーはパニックの内容を出力しない (標準ライブラリ由来のメッセージ文字列は、バイナリに残りうる)。
//!   トラップは `Drop` を実行せず、線形メモリを消去しない。
//! - **二重プロファイル構成**:
//!   - `profile-lite`: コアの軽量な機能だけを含む極小バイナリ。本番の C ABI は、プロファイルの識別とヘッダーの解析である。
//!   - `profile-vault`: Argon2id、多重スロットエンベロープ暗号、AEAD 暗号スイートを統括するフル機能バイナリ。
//!
//! ## Host Boundary
//!
//! `profile-vault` では、ホストとの間のバッファと乱数を次のように扱う。
//!
//! - **バッファ**: ホストは `fidelogic_wasm_alloc` で領域を確保し、
//!   `fidelogic_wasm_dealloc` で返す。解放は常にゼロ消去してから行う。
//! - **乱数**: モジュールは乱数源を持たない。乱数を使うエクスポートは、
//!   ホストが `env.fidelogic_host_random` として提供する関数から取得する。
//!   ホストは、要求された範囲の全体を暗号論的な乱数で埋めて 0 を返し、埋められない場合は例外を投げずに 0 以外を返す。
//!   ホストの関数が例外を投げると、モジュールの後処理が実行されず、そのインスタンスはセッションを施錠も破棄もできなくなる。
//!   例外が出たインスタンスは、使い続けずに破棄する。
//! - **セッション**: 読み込んだ Vault と解錠の状態はモジュールの中の表に置き、
//!   ホストには世代付きの `u32` のハンドルだけを渡す。セッションの DEK を返す API は無い。
//!   ホストは線形メモリを読めるため、ホストが信頼できることが前提である。
//! - **エントリ**: 解錠状態のセッションは、秘密を含まない一覧と、要求された秘密のフィールド 1 つを返す。
//!   追加、更新、削除はセッションの中の Vault に反映し、保存するバイト列は世代を進めて取り出す。
//!   セッションは、復号したエントリを呼び出しをまたいで保持しない。

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "profile-vault")]
extern crate alloc;

#[cfg(all(target_arch = "wasm32", not(feature = "std")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Wasm 環境 (`target_arch = "wasm32"` かつ `not(feature = "std")`) 向けのグローバルアロケータ。
///
/// `dlmalloc` に一本化する。解放した領域が次の確保に再利用されるとは限らない。
#[cfg(all(target_arch = "wasm32", not(feature = "std")))]
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[cfg(feature = "profile-vault")]
mod alloc_table;
#[cfg(feature = "profile-vault")]
mod entries;
#[cfg(feature = "profile-vault")]
mod exclusive;
#[cfg(feature = "profile-vault")]
mod handle_table;
#[cfg(feature = "profile-vault")]
mod session;

use fidelogic_core::active_profile;
#[cfg(feature = "profile-vault")]
use fidelogic_core::entry::ENTRY_ID_LEN;
#[cfg(feature = "profile-vault")]
use fidelogic_core::recovery_code::GROUPED_RECOVERY_CODE_LEN;
#[cfg(feature = "profile-vault")]
use fidelogic_core::zeroize::SecretBytes;

#[cfg_attr(doc, aquamarine::aquamarine)]
/// Wasm C ABI 関数の処理結果を表すステータスコード。
///
/// 外部 C ABI 関数の戻り値 (`u32`) に対応し、処理の成否および失敗原因を型安全に伝達する。
///
/// ```mermaid
/// flowchart LR
///   Host["ホスト環境 （JS / TS）"] -->|ポインタと長さ| Boundary["C ABI 境界検証 （NULL・重複・範囲）"]
///   Boundary -->|検証失敗| ErrPtr["InvalidPointer （1）"]
///   Boundary -->|検証合格| Core["fidelogic-core （暗号・TLV処理）"]
///   Core -->|成功| Ok["Success （0）"]
///   Core -->|パラメータ不正| ErrParam["InvalidParameter （2）"]
///   Core -->|演算・復号失敗| ErrExec["ExecutionFailed （3）"]
///   Core -->|解錠の認証失敗| ErrAuth["AuthenticationFailed （4）"]
///   Core -->|状態に合わない操作| ErrState["InvalidState （5）"]
///   Core -->|巻き戻し検知| ErrRollback["RollbackDetected （6）"]
///   Core -->|乱数の取得失敗| ErrSystem["SystemError （7）"]
///   Core -->|非対応の版| ErrVersion["UnsupportedVersion （8）"]
/// ```
///
/// 値はホスト環境が直接依存する ABI であり、割り当て済みの値は変えない。
/// 各エクスポートが返しうる値は、その関数の `Returns` の節に記す。
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmStatusCode {
    /// 処理が正常に完了したことを表す。
    Success = 0,
    /// 引数ポインタが NULL であるか、アドレス空間を逸脱またはラップアラウンドしていることを表す。
    InvalidPointer = 1,
    /// 指定された暗号スイート ID、鍵長、パラメータ値のいずれか、またはヘッダーの長さ不足やマジックの不一致 (`header_parse`) を表す。
    InvalidParameter = 2,
    /// 認証タグ不一致、暗号演算エラー、鍵導出失敗、またはデシリアライズ失敗を表す。
    ExecutionFailed = 3,
    /// 解錠の認証に失敗したことを表す。失敗の原因は区別しない。
    AuthenticationFailed = 4,
    /// 現在の状態では許されない操作を表す。
    InvalidState = 5,
    /// 世代カウンターの巻き戻しの検知を表す。保存の前提とする世代が、セッションの世代と異なる場合を含む。
    RollbackDetected = 6,
    /// 乱数の取得失敗など、実行環境に起因する失敗を表す。
    SystemError = 7,
    /// 非対応のフォーマットバージョンを表す。
    UnsupportedVersion = 8,
}

impl WasmStatusCode {
    /// C ABI 戻り値向けの `u32` 整数値に変換する。
    #[inline]
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl From<WasmStatusCode> for u32 {
    #[inline]
    fn from(code: WasmStatusCode) -> Self {
        code as u32
    }
}

impl From<fidelogic_core::error::SystemError> for WasmStatusCode {
    /// 実行環境に起因する例外は、種類によらず [`WasmStatusCode::SystemError`] にする。
    #[inline]
    fn from(_error: fidelogic_core::error::SystemError) -> Self {
        Self::SystemError
    }
}

#[cfg(all(feature = "profile-vault", target_arch = "wasm32"))]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// ホスト環境が提供する暗号論的乱数源。
    ///
    /// ホストは `[ptr, ptr + len)` の全体を暗号論的に安全な乱数で埋めて 0 を返し、
    /// 埋められない場合は 0 以外を返す。呼び出しの後は `ptr` を保持しない。
    /// ブラウザの `crypto.getRandomValues` は 1 回の上限が 65,536 バイトのため、
    /// 超える長さはホスト側で分割する。
    ///
    /// ホストは例外を投げてはならない。失敗は、例外ではなく 0 以外の戻り値で伝える。
    /// 例外はモジュールの呼び出しを抜けるため、Rust 側の後処理が実行されず、
    /// セッションの表のロックが解放されない。
    /// 以後の施錠、破棄、追加、更新は `InvalidState` になり、セッションの DEK を ABI から消去できなくなる。
    /// 例外が出たインスタンスは、使い続けずに破棄する。
    fn fidelogic_host_random(ptr: *mut u8, len: usize) -> u32;
}

/// `host` の乱数源で `buffer` 全体を埋める。
///
/// `buffer` が空の場合は `host` を呼び出さない。
///
/// # Errors
///
/// `host` が 0 以外を返した場合は `SystemError::EntropySourceFailed`。
/// このとき `buffer` の内容は不定であり、呼び出し元は使わずに処理を中断する。
/// 固定値などの代わりの値は書き込まない。
#[cfg(feature = "profile-vault")]
// ネイティブのビルドの乱数源はホストを呼ばないため、テストの他には wasm32 の `fill_random` だけが呼ぶ。
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
fn fill_random_with(
    host: impl FnOnce(*mut u8, usize) -> u32,
    buffer: &mut [u8],
) -> Result<(), fidelogic_core::error::SystemError> {
    if buffer.is_empty() {
        return Ok(());
    }
    match host(buffer.as_mut_ptr(), buffer.len()) {
        0 => Ok(()),
        _ => Err(fidelogic_core::error::SystemError::EntropySourceFailed),
    }
}

/// ホスト環境の乱数源で `buffer` 全体を埋める。
///
/// コアの `seal_vault` などが受け取る乱数源の形に合わせた関数である。
///
/// # Errors
///
/// ホストが 0 以外を返した場合は `SystemError::EntropySourceFailed`。
#[cfg(all(feature = "profile-vault", target_arch = "wasm32"))]
fn fill_random(buffer: &mut [u8]) -> Result<(), fidelogic_core::error::SystemError> {
    fill_random_with(
        // SAFETY: `fill_random_with` は `buffer` 全体の先頭ポインタと長さを渡し、
        // 呼び出しの間は `buffer` を排他的に借用している。ホストは範囲内への書き込みだけを行う契約である。
        |ptr, len| unsafe { fidelogic_host_random(ptr, len) },
        buffer,
    )
}

/// ネイティブのビルドの乱数源。ホスト環境が無いため、常に失敗する。
///
/// # Errors
///
/// 常に `SystemError::EntropySourceFailed`。
#[cfg(all(feature = "profile-vault", not(target_arch = "wasm32")))]
fn fill_random(_buffer: &mut [u8]) -> Result<(), fidelogic_core::error::SystemError> {
    Err(fidelogic_core::error::SystemError::EntropySourceFailed)
}

/// 確保するバッファの整列。ホストが 8 バイトまでの型のビューを直接作れる値にする。
#[cfg(feature = "profile-vault")]
const HOST_BUFFER_ALIGN: usize = 8;

/// ホスト環境が同時に保持できるバッファの数の上限。
#[cfg(feature = "profile-vault")]
const MAX_HOST_BUFFERS: usize = 32;

/// ホスト環境へ渡している最中のバッファの表。
#[cfg(feature = "profile-vault")]
static HOST_BUFFERS: alloc_table::AllocationTable<MAX_HOST_BUFFERS> =
    alloc_table::AllocationTable::new();

#[cfg(feature = "profile-vault")]
#[cfg_attr(doc, aquamarine::aquamarine)]
/// ホスト環境が引数の受け渡しに使うバッファを確保する外部 C ABI エクスポート関数。
///
/// 確保した領域は全体をゼロで初期化し、8 バイトに整列する。
/// 領域は [`fidelogic_wasm_dealloc`] へ同じ長さを渡して解放する。
/// 同時に保持できるバッファは 32 個までである。
///
/// 確保で線形メモリが拡張されると、ホストが以前に作った `memory.buffer` のビューは無効になる。
/// ホストは呼び出しのたびにビューを作り直す。
///
/// ```mermaid
/// flowchart LR
///   Alloc["alloc （長さ）"] -->|"0・確保失敗・表が満杯"| Null["NULL"]
///   Alloc -->|成功| Record["表に記録して返却"]
///   Record --> Dealloc["dealloc （ポインタ, 長さ）"]
///   Dealloc -->|表に無い| ErrPtr["InvalidPointer （1）"]
///   Dealloc -->|長さの不一致| ErrParam["InvalidParameter （2）"]
///   Dealloc -->|一致| Free["表から削除・ゼロ消去・解放"]
/// ```
///
/// # Args
///
/// - `len`: 確保するバイト長。
///
/// # Returns
///
/// 確保した領域の先頭ポインタ。`len` が 0 か大きすぎる場合、メモリを確保できない場合、
/// 同時に保持できる数を超える場合は NULL。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let Ok(layout) = core::alloc::Layout::from_size_align(len, HOST_BUFFER_ALIGN) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `layout` の長さは 0 でない。
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if ptr.is_null() {
        return ptr;
    }
    if !HOST_BUFFERS.insert(ptr, len) {
        // SAFETY: `ptr` は直前に同じ `layout` で確保し、どこにも渡していない。
        unsafe { alloc::alloc::dealloc(ptr, layout) };
        return core::ptr::null_mut();
    }
    ptr
}

#[cfg(feature = "profile-vault")]
/// [`fidelogic_wasm_alloc`] が確保したバッファを、ゼロ消去してから解放する外部 C ABI エクスポート関数。
///
/// 引数は確保の表と照合する。一致しない要求は、メモリを読み書きせずに拒否する。
/// そのため、確保していないポインタ、確保の途中を指すポインタ、解放済みのポインタ、
/// 長さの誤りを渡しても、ヒープは壊れない。
/// 解放済みの領域と同じアドレスが再び確保された後は、古いポインタと新しい確保を区別できない。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `ptr` が指す領域への参照を、呼び出し以降は保持も使用もしないこと。
/// - 解放済みの領域と同じアドレスが再び確保された後に、古いポインタを渡さないこと。
///
/// # Args
///
/// - `ptr`, `len`: [`fidelogic_wasm_alloc`] が返したポインタと、そのときに指定した長さ。
///   NULL と 0 の組は何もせずに成功する。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): ゼロ消去と解放に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): `ptr` が解放の対象でない。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): `len` が確保時の長さと異なる。領域は解放しない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_dealloc(ptr: *mut u8, len: usize) -> u32 {
    if ptr.is_null() && len == 0 {
        return WasmStatusCode::Success.as_u32();
    }
    let owned = match HOST_BUFFERS.remove(ptr, len) {
        Ok(owned) => owned,
        Err(code) => return code.as_u32(),
    };
    // SAFETY: `owned` は表に記録していたポインタで、`fidelogic_wasm_alloc` が長さ `len` で確保し、
    // ゼロ初期化した領域を指す。表から取り除いたため、解放はこの 1 回だけになる。
    // この領域への他の参照が無いことは、呼び出し元が保証する。
    let buffer = unsafe { core::slice::from_raw_parts_mut(owned, len) };
    fidelogic_core::zeroize::volatile_zeroize(buffer);
    // SAFETY: 確保時に同じ長さと整列の `Layout` が構築できているため、条件を満たす。
    let layout = unsafe { core::alloc::Layout::from_size_align_unchecked(len, HOST_BUFFER_ALIGN) };
    // SAFETY: `owned` は同じ `layout` で確保した領域で、まだ解放していない。
    unsafe { alloc::alloc::dealloc(owned, layout) };
    WasmStatusCode::Success.as_u32()
}

/// 不正なスライスポインタまたはアドレス空間ラップアラウンドを検証し、安全に不変スライスを取得する。
///
/// `len == 0` の場合はポインタが NULL であっても安全に空スライス `&[]` を返す。
/// `len > 0` の場合は `ptr` が非 NULL であり、かつ `(ptr as usize).checked_add(len)` による終端アドレスが
/// アドレス空間をラップアラウンドせず `isize::MAX as usize` 以下であることを検証する。
#[allow(dead_code)]
#[inline]
unsafe fn slice_from_raw_parts_checked<'a>(
    ptr: *const u8,
    len: usize,
) -> Result<&'a [u8], WasmStatusCode> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(WasmStatusCode::InvalidPointer)
    } else {
        let is_valid = (ptr as usize)
            .checked_add(len)
            .filter(|&end| end <= isize::MAX as usize)
            .is_some();
        if !is_valid {
            Err(WasmStatusCode::InvalidPointer)
        } else {
            // SAFETY: 事前検証により `ptr` は非NULLであり、`ptr + len` の終端アドレスが
            // アドレス空間をラップアラウンドせず `isize::MAX` 以下に収まることが保証されている。
            // 呼び出し元は `ptr` が指す有効なメモリ領域とエイリアシング契約を保証しなければならない。
            Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
        }
    }
}

/// 不正なスライスポインタまたはアドレス空間ラップアラウンドを検証し、安全に可変スライスを取得する。
///
/// `len == 0` の場合はポインタが NULL であっても安全に空スライス `&mut []` を返す。
/// `len > 0` の場合は `ptr` が非 NULL であり、かつ `(ptr as usize).checked_add(len)` による終端アドレスが
/// アドレス空間をラップアラウンドせず `isize::MAX as usize` 以下であることを検証する。
#[allow(dead_code)]
#[inline]
unsafe fn slice_from_raw_parts_mut_checked<'a>(
    ptr: *mut u8,
    len: usize,
) -> Result<&'a mut [u8], WasmStatusCode> {
    if len == 0 {
        Ok(&mut [])
    } else if ptr.is_null() {
        Err(WasmStatusCode::InvalidPointer)
    } else {
        let is_valid = (ptr as usize)
            .checked_add(len)
            .filter(|&end| end <= isize::MAX as usize)
            .is_some();
        if !is_valid {
            Err(WasmStatusCode::InvalidPointer)
        } else {
            // SAFETY: 事前検証により `ptr` は非NULLであり、`ptr + len` の終端アドレスが
            // アドレス空間をラップアラウンドせず `isize::MAX` 以下に収まることが保証されている。
            // 呼び出し元は `ptr` が指す有効なメモリ領域と排他性契約を保証しなければならない。
            Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
        }
    }
}

/// 2つのメモリ領域 `[a_ptr, a_ptr + a_len)` と `[b_ptr, b_ptr + b_len)` が重複しているかを検証する。
///
/// どちらかの長さが 0 の場合はアクセスが発生しないため重複なし (`false`) と判定する。
/// アドレス計算には [`usize::saturating_add`] を用い、オーバーフローによる未定義動作を抑止する。
#[inline]
fn ranges_overlap(a_ptr: *const u8, a_len: usize, b_ptr: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_start = a_ptr as usize;
    let b_start = b_ptr as usize;
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

/// 現在リンクされているコアエンジンのプロファイル有効状態を取得する。
///
/// ホスト環境が Wasm モジュールを初期化した直後に、いずれかのプロファイルが有効かを確かめるために用いる。
/// `profile-lite` と `profile-vault` は区別できない。
///
/// # Returns
///
/// - `1`: プロファイル (`profile-lite` または `profile-vault`) が有効化されている。
/// - `0`: プロファイルが無効または未設定 (`"none"`)。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_status() -> u32 {
    let profile = active_profile();
    if profile.is_empty() || profile == "none" {
        0
    } else {
        1
    }
}

/// C ABI の版。
///
/// 版は、ホストが依存する境界 (エクスポートの名前、引数と戻り値の並びと意味、状態コード) の互換性を表す。
/// `profile-lite` は `profile-vault` のエクスポートの部分集合で、両プロファイルが同じ版を返す。
/// 互換を保つ関数の追加では、版を変えない。
/// 既存のエクスポートの引数や戻り値の意味を変えるなど、互換を壊す変更をするときだけ、1 ずつ増やす。
/// ホスト側は、想定する版との完全一致だけを受け入れる。
const ABI_VERSION: u32 = 1;

/// C ABI の版を取得する。
///
/// ホスト環境がモジュールをインスタンス化した直後に、想定する版と照合するために用いる。
/// 版は単調に増える整数で、SemVer のクレートの版やファイル形式の版とは独立している。
/// 秘密を扱わず、状態も持たない。
///
/// # Returns
///
/// C ABI の版。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_abi_version() -> u32 {
    ABI_VERSION
}

#[cfg(any(test, feature = "ci-inspection"))]
/// Dead Store Elimination (DSE) 抑止検証用の外部 C ABI エクスポート関数。
///
/// 指定されたメモリ領域に対して揮発性ゼロ書き込みを実施し、コンパイラ最適化による消去の省略を抑止する。
///
/// # Safety
///
/// 呼び出し元は以下の条件を満たさなければならない。
/// - `ptr` が非 NULL の場合、少なくとも `len` バイトの連続した書き込み可能メモリ領域を指していること。
///
/// # Args
///
/// - `ptr`: ゼロ消去対象のメモリ先頭ポインタ。
/// - `len`: ゼロ消去対象のバイト長。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_zeroize_test(ptr: *mut u8, len: usize) {
    if let Ok(slice) = unsafe { slice_from_raw_parts_mut_checked(ptr, len) }
        && !slice.is_empty()
    {
        fidelogic_core::zeroize::volatile_zeroize(slice);
    }
}

#[cfg(any(test, feature = "ci-inspection"))]
/// 32 バイト配列の照合 (内容で分岐しない書き方) の外部 C ABI エクスポート関数。
///
/// 認証タグやトークンの照合において、コンパイラ最適化による早期リターンや
/// 条件分岐命令 (`br_if`, `if`, `br_table`) が注入されていないかを機械的静的解析で検証するための対象関数。
/// いずれかのポインタが NULL の場合でも、分岐命令を発生させずに不一致 (`0`) を返す。
///
/// # Safety
///
/// 呼び出し元は以下の条件を満たさなければならない。
/// - 非 NULL の `a_ptr` および `b_ptr` は、それぞれ少なくとも 32 バイトの連続した読み取り可能メモリ領域を指していること。
///
/// # Args
///
/// - `a_ptr`: 比較対象配列 A (32 バイト) の先頭ポインタ。
/// - `b_ptr`: 比較対象配列 B (32 バイト) の先頭ポインタ。
///
/// # Returns
///
/// - `1`: 両配列の内容が完全に一致し、かつ両ポインタが有効である。
/// - `0`: 内容が不一致であるか、いずれかのポインタが NULL である。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_constant_time_eq_32(
    a_ptr: *const u8,
    b_ptr: *const u8,
) -> u32 {
    static ZERO_BLOCK: [u8; 32] = [0u8; 32];
    let a_non_null = !a_ptr.is_null();
    let b_non_null = !b_ptr.is_null();
    let safe_a_ptr = core::hint::select_unpredictable(a_non_null, a_ptr, ZERO_BLOCK.as_ptr());
    let safe_b_ptr = core::hint::select_unpredictable(b_non_null, b_ptr, ZERO_BLOCK.as_ptr());
    let a = unsafe { &*(safe_a_ptr as *const [u8; 32]) };
    let b = unsafe { &*(safe_b_ptr as *const [u8; 32]) };
    let eq = fidelogic_core::ct_eq_32(a, b).unwrap_u8() as u32;
    let valid = (a_non_null & b_non_null) as u32;
    eq & valid
}

/// TLV Vault ヘッダーのデシリアライズを行う外部 C ABI エクスポート関数。
///
/// ホスト環境から渡されたバイナリ列の先頭から Vault ヘッダー (マジックナンバー、バージョン、
/// スイート ID、エポック ID) を抽出し、指定の出力先ポインタへ書き込む。
/// バージョンとスイート ID の値は検査しない。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `header_bytes_ptr` は少なくとも `len` バイトの連続した読み取り可能メモリ領域を指していること。
/// - `out_suite_id` は 1 バイトの書き込み可能領域を指していること。
/// - `out_epoch_id` は 8 バイト (`u64`) の書き込み可能領域を指していること (非アライン配置可)。
/// - 入力バッファおよび各出力バッファは、互いにメモリ上で重複 (overlap) していないこと。
///
/// # Args
///
/// - `header_bytes_ptr`: Vault ヘッダーバイナリ列の先頭ポインタ。
/// - `len`: 入力バッファのバイト長 ([`fidelogic_core::tlv::VAULT_HEADER_LEN`] 以上である必要がある)。
/// - `out_suite_id`: 抽出された暗号スイート ID (1 バイト) の書き込み先ポインタ。
/// - `out_epoch_id`: 抽出されたエポック番号 (8 バイト) の書き込み先ポインタ。実行環境のバイト順 (wasm32 はリトルエンディアン) で書き、アラインされていない領域にも書き込める。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): パース成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタが不正または重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): バッファ長不足またはマジックナンバー不正。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_header_parse(
    header_bytes_ptr: *const u8,
    len: usize,
    out_suite_id: *mut u8,
    out_epoch_id: *mut u64,
) -> u32 {
    let header_bytes = match unsafe { slice_from_raw_parts_checked(header_bytes_ptr, len) } {
        Ok(s) => s,
        Err(code) => return code.as_u32(),
    };

    let suite_valid = !out_suite_id.is_null()
        && (out_suite_id as usize)
            .checked_add(1)
            .filter(|&end| end <= isize::MAX as usize)
            .is_some();
    let epoch_valid = !out_epoch_id.is_null()
        && (out_epoch_id as usize)
            .checked_add(core::mem::size_of::<u64>())
            .filter(|&end| end <= isize::MAX as usize)
            .is_some();
    if !suite_valid || !epoch_valid {
        return WasmStatusCode::InvalidPointer.as_u32();
    }

    if ranges_overlap(header_bytes_ptr, len, out_suite_id, 1)
        || ranges_overlap(
            header_bytes_ptr,
            len,
            out_epoch_id.cast::<u8>(),
            core::mem::size_of::<u64>(),
        )
        || ranges_overlap(
            out_suite_id,
            1,
            out_epoch_id.cast::<u8>(),
            core::mem::size_of::<u64>(),
        )
    {
        return WasmStatusCode::InvalidPointer.as_u32();
    }

    if header_bytes.len() < fidelogic_core::tlv::VAULT_HEADER_LEN {
        return WasmStatusCode::InvalidParameter.as_u32();
    }

    let slice = &header_bytes[..fidelogic_core::tlv::VAULT_HEADER_LEN];
    match fidelogic_core::tlv::deserialize_header(slice) {
        Ok((header, _)) => {
            unsafe {
                *out_suite_id = header.suite_id;
                // JS/Wasm 側のパック済みバッファ等からの非アラインポインタ渡しでも未定義動作にならないよう書き込む。
                core::ptr::write_unaligned(out_epoch_id, header.epoch_id);
            }
            WasmStatusCode::Success.as_u32()
        }
        Err(_) => WasmStatusCode::InvalidParameter.as_u32(),
    }
}

#[cfg(all(
    any(feature = "profile-lite", feature = "profile-vault"),
    any(test, feature = "ci-inspection")
))]
/// RFC 7748 X25519 Diffie-Hellman 鍵共有演算の外部 C ABI エクスポート関数。
///
/// 秘密鍵スカラーと相手方の公開鍵点から 32 バイトの共有秘密を導出する。
/// 低位数点等の無効な入力により演算が失敗した場合は、出力先バッファを揮発性ゼロ書き込みで消去する。
///
/// 秘密鍵と共有秘密を呼び出し元のバッファと受け渡すため、本番のビルドには含めない。
/// 逆アセンブル検査の起点として、`ci-inspection` を有効にしたビルドとテストだけに含める。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `secret_key_ptr`, `public_key_ptr`, `out_shared_ptr` はそれぞれ非 NULL であり、32 バイトの連続したメモリ領域を指していること。
/// - `out_shared_ptr` は `secret_key_ptr` および `public_key_ptr` とメモリ上で重複していないこと。
///
/// # Args
///
/// - `secret_key_ptr`: 秘密鍵 (32 バイト) の先頭ポインタ。
/// - `public_key_ptr`: 公開鍵 (32 バイト) の先頭ポインタ。
/// - `out_shared_ptr`: 導出された共有秘密 (32 バイト) の書き込み先ポインタ。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 共有秘密の導出に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): いずれかのポインタが NULL または重複している。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 低位数点検出などの暗号学的検証エラー。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_x25519_dh(
    secret_key_ptr: *const u8,
    public_key_ptr: *const u8,
    out_shared_ptr: *mut u8,
) -> u32 {
    if secret_key_ptr.is_null() || public_key_ptr.is_null() || out_shared_ptr.is_null() {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    if ranges_overlap(secret_key_ptr, 32, out_shared_ptr, 32)
        || ranges_overlap(public_key_ptr, 32, out_shared_ptr, 32)
    {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    let key_arr = unsafe { &*(secret_key_ptr as *const [u8; 32]) };
    let secret = fidelogic_core::SecretBytes::new(*key_arr);
    let public_arr = unsafe { &*(public_key_ptr as *const [u8; 32]) };
    let public = fidelogic_core::X25519PublicKey::new(*public_arr);
    match fidelogic_core::x25519_diffie_hellman(&secret, &public) {
        Ok(shared) => {
            let out_slice = unsafe { core::slice::from_raw_parts_mut(out_shared_ptr, 32) };
            out_slice.copy_from_slice(shared.as_bytes());
            WasmStatusCode::Success.as_u32()
        }
        Err(_) => {
            let out_slice = unsafe { core::slice::from_raw_parts_mut(out_shared_ptr, 32) };
            fidelogic_core::zeroize::volatile_zeroize(out_slice);
            WasmStatusCode::InvalidParameter.as_u32()
        }
    }
}

#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
/// Argon2id 鍵導出の外部 C ABI エクスポート関数。
///
/// Wasm 環境向け本番パラメータ ([`fidelogic_core::Argon2Params::for_wasm`]: 46 MiB, t=1, p=1) を適用し、
/// パスワードおよびソルトから指定された出力長 (`out_len`) の鍵を導出する。
/// パラメータ検証または計算処理でエラーが発生した場合は、出力バッファを直ちに揮発性ゼロ消去する。
///
/// 導出した鍵を呼び出し元のバッファへ書き出すため、本番のビルドには含めない。
/// 逆アセンブル検査の起点として、`ci-inspection` を有効にしたビルドとテストだけに含める。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - 各ポインタは指定された長さの有効なメモリ領域を指していること。
/// - 出力バッファ `[out_ptr, out_ptr + out_len)` は、入力パスワードおよびソルトの領域と重複していないこと。
///
/// # Args
///
/// - `password_ptr`, `password_len`: 入力パスワードの先頭ポインタとバイト長。
/// - `salt_ptr`, `salt_len`: 入力ソルトの先頭ポインタとバイト長。
/// - `out_ptr`, `out_len`: 導出鍵の書き込み先ポインタと要求バイト長。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 鍵導出に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): 不正ポインタまたは領域重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 出力長などのパラメータが不正。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 鍵導出処理の失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_kdf_derive_key(
    password_ptr: *const u8,
    password_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
) -> u32 {
    if ranges_overlap(password_ptr, password_len, out_ptr, out_len)
        || ranges_overlap(salt_ptr, salt_len, out_ptr, out_len)
    {
        return WasmStatusCode::InvalidPointer.as_u32();
    }

    let password = match unsafe { slice_from_raw_parts_checked(password_ptr, password_len) } {
        Ok(s) => s,
        Err(code) => return code.as_u32(),
    };
    let salt = match unsafe { slice_from_raw_parts_checked(salt_ptr, salt_len) } {
        Ok(s) => s,
        Err(code) => return code.as_u32(),
    };
    let out = match unsafe { slice_from_raw_parts_mut_checked(out_ptr, out_len) } {
        Ok(s) => s,
        Err(code) => return code.as_u32(),
    };

    let params = match fidelogic_core::Argon2Params::for_wasm()
        .with_output_len(out_len)
        .validated()
    {
        Ok(p) => p,
        Err(_) => {
            if !out.is_empty() {
                fidelogic_core::zeroize::volatile_zeroize(out);
            }
            return WasmStatusCode::InvalidParameter.as_u32();
        }
    };

    match params.derive_key(password, salt, out) {
        Ok(()) => WasmStatusCode::Success.as_u32(),
        Err(_) => {
            if !out.is_empty() {
                fidelogic_core::zeroize::volatile_zeroize(out);
            }
            WasmStatusCode::ExecutionFailed.as_u32()
        }
    }
}

/// Vault 暗号化・復号 C ABI 関数の共通検証結果を保持する内部構造体。
#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
struct VaultOpParams<'a> {
    cipher: fidelogic_core::VaultCipher,
    nonce: &'a [u8],
    aad: &'a [u8],
    data: &'a mut [u8],
}

/// Vault 暗号化・復号 C ABI 関数向けの共通引数検証およびスライス構築ヘルパー。
///
/// # Safety
///
/// 非 NULL の各ポインタは指定された長さの有効なメモリ領域を指し、
/// 返却されるライフタイム `'a` の間は他の参照とエイリアシング規則に違反しないこと。
#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
#[allow(clippy::too_many_arguments)]
unsafe fn parse_vault_params<'a>(
    suite_id: u8,
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    nonce_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    data_ptr: *mut u8,
    data_len: usize,
) -> Result<VaultOpParams<'a>, WasmStatusCode> {
    if key_ptr.is_null() || nonce_ptr.is_null() {
        return Err(WasmStatusCode::InvalidPointer);
    }
    if ranges_overlap(key_ptr, fidelogic_core::KEY_LEN, data_ptr, data_len)
        || ranges_overlap(nonce_ptr, nonce_len, data_ptr, data_len)
        || ranges_overlap(aad_ptr, aad_len, data_ptr, data_len)
    {
        return Err(WasmStatusCode::InvalidPointer);
    }
    let suite = fidelogic_core::CipherSuiteId::from_u8(suite_id)
        .map_err(|_| WasmStatusCode::InvalidParameter)?;
    let key = unsafe { &*(key_ptr as *const [u8; fidelogic_core::KEY_LEN]) };
    let cipher = fidelogic_core::VaultCipher::new(suite, key);

    let nonce = unsafe { slice_from_raw_parts_checked(nonce_ptr, nonce_len)? };
    let aad = unsafe { slice_from_raw_parts_checked(aad_ptr, aad_len)? };
    let data = unsafe { slice_from_raw_parts_mut_checked(data_ptr, data_len)? };

    Ok(VaultOpParams {
        cipher,
        nonce,
        aad,
        data,
    })
}

#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
/// Vault インプレース分離暗号化の外部 C ABI エクスポート関数。
///
/// 提供された平文バッファをその場で暗号化 (インプレース) し、生成された 16 バイトの認証タグを
/// `tag_out_ptr` へ書き込む。
///
/// 鍵を呼び出し元から受け取るため、本番のビルドには含めない。
/// 逆アセンブル検査の起点として、`ci-inspection` を有効にしたビルドとテストだけに含める。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `key_ptr` は 32 バイト、`tag_out_ptr` は 16 バイトのメモリ領域を指していること。
/// - `nonce_ptr`, `aad_ptr`, `data_ptr` はそれぞれ指定された長さの有効なメモリ領域を指していること。
/// - 出力先バッファ (`data_ptr`, `tag_out_ptr`) は入力バッファおよび互いに重複していないこと。
///
/// # Args
///
/// - `suite_id`: 暗号スイート識別子 (`1`: XChaCha20-Poly1305, `2`: AES-256-GCM-SIV)。
/// - `key_ptr`: 暗号鍵 (32 バイト) の先頭ポインタ。
/// - `nonce_ptr`, `nonce_len`: ノンスの先頭ポインタとバイト長。
/// - `aad_ptr`, `aad_len`: 追加認証データ (AAD) の先頭ポインタとバイト長。
/// - `data_ptr`, `data_len`: 平文 (暗号化後は暗号文が上書き) の先頭ポインタとバイト長。
/// - `tag_out_ptr`: 出力認証タグ (16 バイト) の書き込み先ポインタ。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 暗号化成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): 不正ポインタまたは領域重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): スイート ID 不正。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): ノンス長不正、データまたは AAD の長さが上限を超える場合 (wasm32 では事実上起きない)、暗号化処理の失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_encrypt(
    suite_id: u8,
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    nonce_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    data_ptr: *mut u8,
    data_len: usize,
    tag_out_ptr: *mut u8,
) -> u32 {
    if tag_out_ptr.is_null() {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    if ranges_overlap(
        key_ptr,
        fidelogic_core::KEY_LEN,
        tag_out_ptr,
        fidelogic_core::TAG_LEN,
    ) || ranges_overlap(nonce_ptr, nonce_len, tag_out_ptr, fidelogic_core::TAG_LEN)
        || ranges_overlap(aad_ptr, aad_len, tag_out_ptr, fidelogic_core::TAG_LEN)
        || ranges_overlap(data_ptr, data_len, tag_out_ptr, fidelogic_core::TAG_LEN)
    {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    let params = match unsafe {
        parse_vault_params(
            suite_id, key_ptr, nonce_ptr, nonce_len, aad_ptr, aad_len, data_ptr, data_len,
        )
    } {
        Ok(p) => p,
        Err(code) => return code.as_u32(),
    };

    match params
        .cipher
        .encrypt_in_place_detached(params.nonce, params.aad, params.data)
    {
        Ok(tag) => {
            let tag_out =
                unsafe { core::slice::from_raw_parts_mut(tag_out_ptr, fidelogic_core::TAG_LEN) };
            tag_out.copy_from_slice(&tag);
            WasmStatusCode::Success.as_u32()
        }
        Err(_) => WasmStatusCode::ExecutionFailed.as_u32(),
    }
}

#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
/// Vault インプレース分離復号の外部 C ABI エクスポート関数。
///
/// 提供された暗号文バッファと 16 バイトの認証タグを検証し、真正性が確認された場合に
/// 暗号文をインプレースで平文へ復号する。
/// 認証に失敗した場合は、平文バッファの内容を直ちに揮発性ゼロ消去する。
///
/// 鍵を呼び出し元から受け取るため、本番のビルドには含めない。
/// 逆アセンブル検査の起点として、`ci-inspection` を有効にしたビルドとテストだけに含める。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `key_ptr` は 32 バイト、`tag_ptr` は 16 バイトのメモリ領域を指していること。
/// - `nonce_ptr`, `aad_ptr`, `data_ptr` はそれぞれ指定された長さの有効なメモリ領域を指していること。
/// - `tag_ptr` は `data_ptr` とメモリ上で重複していないこと。
///
/// # Args
///
/// - `suite_id`: 暗号スイート識別子 (`1`: XChaCha20-Poly1305, `2`: AES-256-GCM-SIV)。
/// - `key_ptr`: 暗号鍵 (32 バイト) の先頭ポインタ。
/// - `nonce_ptr`, `nonce_len`: ノンスの先頭ポインタとバイト長。
/// - `aad_ptr`, `aad_len`: 追加認証データ (AAD) の先頭ポインタとバイト長。
/// - `data_ptr`, `data_len`: 暗号文 (復号成功時は平文が上書き) の先頭ポインタとバイト長。
/// - `tag_ptr`: 検証対象認証タグ (16 バイト) の先頭ポインタ。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 復号および認証タグ検証に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): 不正ポインタまたは領域重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): スイート ID 不正。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): ノンス長不正、データまたは AAD の長さが上限を超える場合 (wasm32 では事実上起きない)、認証タグ不一致等の復号失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_decrypt(
    suite_id: u8,
    key_ptr: *const u8,
    nonce_ptr: *const u8,
    nonce_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    data_ptr: *mut u8,
    data_len: usize,
    tag_ptr: *const u8,
) -> u32 {
    if tag_ptr.is_null() {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    if ranges_overlap(tag_ptr, fidelogic_core::TAG_LEN, data_ptr, data_len) {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    let params = match unsafe {
        parse_vault_params(
            suite_id, key_ptr, nonce_ptr, nonce_len, aad_ptr, aad_len, data_ptr, data_len,
        )
    } {
        Ok(p) => p,
        Err(code) => return code.as_u32(),
    };
    let tag = unsafe { core::slice::from_raw_parts(tag_ptr, fidelogic_core::TAG_LEN) };

    match params
        .cipher
        .decrypt_in_place_detached(params.nonce, params.aad, params.data, tag)
    {
        Ok(()) => WasmStatusCode::Success.as_u32(),
        Err(_) => WasmStatusCode::ExecutionFailed.as_u32(),
    }
}

#[cfg(feature = "profile-vault")]
/// Vault 全体の TLV デシリアライズによる形式の検査を行う外部 C ABI エクスポート関数。
///
/// 与えられたバイト列が、対応するフォーマットバージョンの Vault TLV バイナリとして、構造、版、末尾のバイトを満たすかを検査する。
/// 認証はしない。
/// 判定は [`fidelogic_core::load_vault`] による。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `bytes_ptr` は少なくとも `len` バイトの連続した読み取り可能メモリ領域を指していること。
///
/// # Args
///
/// - `bytes_ptr`: 検証対象 Vault バイト列の先頭ポインタ。
/// - `len`: バイト列の長さ。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 構造、版、末尾のバイトの検査に通った (認証はしない)。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタが NULL または長さ 0。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): TLV 形式不正、マジック番号不一致、または余剰バイト存在。
/// - `8` ([`WasmStatusCode::UnsupportedVersion`]): 非対応のフォーマットバージョン。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_deserialize(bytes_ptr: *const u8, len: usize) -> u32 {
    let bytes = match unsafe { slice_from_raw_parts_checked(bytes_ptr, len) } {
        Ok(b) if !b.is_empty() => b,
        _ => return WasmStatusCode::InvalidPointer.as_u32(),
    };
    match fidelogic_core::load_vault(bytes) {
        Ok(_vault) => WasmStatusCode::Success.as_u32(),
        Err(fidelogic_core::error::TlvParseError::UnsupportedVersion) => {
            WasmStatusCode::UnsupportedVersion.as_u32()
        }
        Err(_) => WasmStatusCode::ExecutionFailed.as_u32(),
    }
}

/// モジュールが確保してホスト環境へ渡すバッファの位置と長さ。
///
/// 出力引数として、ホストが確保した領域 (wasm32 では 4 バイトに整列した 8 バイト) に書き込む。
/// `ptr` が NULL でない場合、領域は [`fidelogic_wasm_alloc`] で確保したものと同じ扱いで、
/// ホストは読み終えたら [`fidelogic_wasm_dealloc`] へ `ptr` と `len` を渡して解放する。
/// 解放はゼロ消去してから行うため、秘密を含む出力もこの経路で返す。
#[cfg(feature = "profile-vault")]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBuffer {
    /// 先頭ポインタ。出力が無い場合は NULL。
    pub ptr: *mut u8,
    /// バイト長。出力が無い場合は 0。
    pub len: usize,
}

#[cfg(feature = "profile-vault")]
impl HostBuffer {
    /// 出力が無いことを表す値。
    pub const EMPTY: Self = Self {
        ptr: core::ptr::null_mut(),
        len: 0,
    };
}

/// 開いている Vault のセッションの表。
///
/// 表の操作は待たない排他で直列化し、使用中の場合は [`WasmStatusCode::InvalidState`] を返す。
#[cfg(feature = "profile-vault")]
static SESSIONS: exclusive::TryLock<session::SessionTable> =
    exclusive::TryLock::new(session::SessionTable::new());

/// セッションの表を排他的に借りて `operation` を実行する。
///
/// `operation` は [`with_stack_wipe`] の中で実行し、戻った後に使ったスタックを消去する。
///
/// # Errors
///
/// 表が使用中の場合は [`WasmStatusCode::InvalidState`]。`operation` は呼ばない。
#[cfg(feature = "profile-vault")]
fn with_sessions<R>(
    operation: impl FnOnce(&mut session::SessionTable) -> Result<R, WasmStatusCode>,
) -> Result<R, WasmStatusCode> {
    with_table(&SESSIONS, operation)
}

/// `table` を排他的に借りて `operation` を実行する。
///
/// # Errors
///
/// [`with_sessions`] と同じ。
#[cfg(feature = "profile-vault")]
fn with_table<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    operation: impl FnOnce(&mut session::SessionTable) -> Result<R, WasmStatusCode>,
) -> Result<R, WasmStatusCode> {
    let mut sessions = table.try_lock().ok_or(WasmStatusCode::InvalidState)?;
    with_stack_wipe(|| operation(&mut sessions))
}

/// [`with_stack_wipe`] が消去するスタックの大きさ (バイト)。
///
/// 処理が使うスタックの深さより大きくする。本番ビルドの実測では、
/// 最も深い作成とパスワードでの解錠で約 10 KiB だった。鍵導出の作業メモリはヒープにあり、深さは鍵導出パラメータによらない。
/// この値は測定の時点のもので、CI は深さを確かめない。
#[cfg(feature = "profile-vault")]
const STACK_WIPE_LEN: usize = 64 * 1024;

/// `body` を専用のフレームで実行し、戻った後に、そのフレームが使ったスタックの範囲を消去する。
///
/// 鍵導出、復号、正準化の処理は、鍵や平文の複製をスタックに置く。
/// 移動元の値、依存クレートの局所変数、コンパイラが作る複製は、破棄時の消去の対象にならない。
/// Wasm の線形メモリのスタックは呼び出しの後も内容を保つため、施錠や破棄の後も残る。
///
/// 消去は、`body` を実行したフレームと同じ位置に [`STACK_WIPE_LEN`] バイトの局所配列を置き、ゼロで上書きして行う。
/// 消去の範囲は `body` が使ったスタックを覆うことを意図している。ただし、`body` の戻り値はこの関数を呼んだフレームに残るため、秘密を返さない。
/// レジスタと、Wasm エンジンが内部に置く値は対象外である。
#[cfg(feature = "profile-vault")]
fn with_stack_wipe<T>(body: impl FnOnce() -> T) -> T {
    let result = run_in_own_frame(body);
    wipe_stack();
    result
}

/// `body` を、呼び出し元と別のフレームで実行する。
///
/// インライン化されると、`body` の局所変数が呼び出し元のフレームに置かれうる。そのフレームは [`wipe_stack`] の範囲の外にある。
/// 現在のエクスポートでは、秘密の複製は `body` から呼ぶさらに深いフレームにあり、インライン化しても消去の範囲に入る。
/// インライン化の判断が変わっても範囲から外れないための措置である。
#[cfg(feature = "profile-vault")]
#[inline(never)]
fn run_in_own_frame<T>(body: impl FnOnce() -> T) -> T {
    body()
}

/// 呼び出し元のスタックポインタから [`STACK_WIPE_LEN`] バイトの範囲をゼロで上書きする。
#[cfg(feature = "profile-vault")]
#[inline(never)]
fn wipe_stack() {
    let mut region = [0u8; STACK_WIPE_LEN];
    fidelogic_core::zeroize::volatile_zeroize(&mut region);
}

/// 結果を状態コードの整数値にする。
#[cfg(feature = "profile-vault")]
fn status_of(result: Result<(), WasmStatusCode>) -> u32 {
    match result {
        Ok(()) => WasmStatusCode::Success,
        Err(code) => code,
    }
    .as_u32()
}

/// 出力引数のポインタを検証する。NULL、整列の誤り、アドレス空間を超える領域を拒否する。
///
/// # Errors
///
/// 検証に失敗した場合は [`WasmStatusCode::InvalidPointer`]。
#[cfg(feature = "profile-vault")]
fn checked_out_param<T>(ptr: *mut T) -> Result<*mut T, WasmStatusCode> {
    let fits = (ptr as usize)
        .checked_add(core::mem::size_of::<T>())
        .is_some_and(|end| end <= isize::MAX as usize);
    if ptr.is_null() || !ptr.is_aligned() || !fits {
        return Err(WasmStatusCode::InvalidPointer);
    }
    Ok(ptr)
}

/// `a` と `b` が指す 2 つの `T` の領域が重なるかを返す。
#[cfg(feature = "profile-vault")]
fn out_params_overlap<T>(a: *mut T, b: *mut T) -> bool {
    let size = core::mem::size_of::<T>();
    ranges_overlap(a.cast::<u8>(), size, b.cast::<u8>(), size)
}

/// `bytes` を、ホストへ渡すバッファに複写する。
///
/// # Errors
///
/// 確保できない場合と、同時に保持できるバッファの数を超える場合は [`WasmStatusCode::SystemError`]。
#[cfg(feature = "profile-vault")]
fn copy_to_host(bytes: &[u8]) -> Result<HostBuffer, WasmStatusCode> {
    let ptr = fidelogic_wasm_alloc(bytes.len());
    if ptr.is_null() {
        return Err(WasmStatusCode::SystemError);
    }
    // SAFETY: `ptr` は確保したばかりの `bytes.len()` バイトの領域で、`bytes` とは重ならない。
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    Ok(HostBuffer {
        ptr,
        len: bytes.len(),
    })
}

/// [`copy_to_host`] で作ったバッファを解放する。
#[cfg(feature = "profile-vault")]
fn release_host_buffer(buffer: HostBuffer) {
    // SAFETY: `buffer` は `fidelogic_wasm_alloc` で確保し、まだホストへ渡していない。
    // 表と一致するため解放は失敗しない。
    let _ = unsafe { fidelogic_wasm_dealloc(buffer.ptr, buffer.len) };
}

/// [`fidelogic_wasm_vault_create`] の本体。鍵導出パラメータと乱数源を受け取る。
///
/// `password` は、結果によらず戻る前にゼロ消去する。作成の処理は [`with_stack_wipe`] の中で実行する。
///
/// # Safety
///
/// `vault_out` と `code_out` は、検証に通る場合は書き込み可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn vault_create_with<R>(
    password: &mut [u8],
    vault_out: *mut HostBuffer,
    code_out: *mut HostBuffer,
    params: &fidelogic_core::Argon2Params,
    fill_random: R,
) -> WasmStatusCode
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    // SAFETY: 出力先の条件は呼び出し元が保証する。
    let result = with_stack_wipe(|| unsafe {
        create_into(password, vault_out, code_out, params, fill_random)
    });
    fidelogic_core::zeroize::volatile_zeroize(password);
    match result {
        Ok(()) => WasmStatusCode::Success,
        Err(code) => code,
    }
}

/// 出力先を検証して空にし、Vault を作ってホストへ渡すバッファに書く。
///
/// # Safety
///
/// [`vault_create_with`] と同じ。
#[cfg(feature = "profile-vault")]
unsafe fn create_into<R>(
    password: &[u8],
    vault_out: *mut HostBuffer,
    code_out: *mut HostBuffer,
    params: &fidelogic_core::Argon2Params,
    fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    let vault_out = checked_out_param(vault_out)?;
    let code_out = checked_out_param(code_out)?;
    let size = core::mem::size_of::<HostBuffer>();
    let overlaps_password = |out: *mut HostBuffer| {
        ranges_overlap(out.cast::<u8>(), size, password.as_ptr(), password.len())
    };
    if out_params_overlap(vault_out, code_out)
        || overlaps_password(vault_out)
        || overlaps_password(code_out)
    {
        return Err(WasmStatusCode::InvalidPointer);
    }
    // SAFETY: 出力先は検証済みで、互いにも入力とも重ならない。書き込める領域であることは呼び出し元が保証する。
    unsafe {
        vault_out.write(HostBuffer::EMPTY);
        code_out.write(HostBuffer::EMPTY);
    }
    // リカバリーコードは、この領域に直接書かせる。破棄時に消去する。
    let mut grouped_code = SecretBytes::<GROUPED_RECOVERY_CODE_LEN>::zero();
    let bytes = session::create(password, params, &mut grouped_code, fill_random)?;
    let vault = copy_to_host(&bytes)?;
    let code = copy_to_host(grouped_code.as_slice()).inspect_err(|_| {
        release_host_buffer(vault);
    })?;
    // SAFETY: 同上。
    unsafe {
        vault_out.write(vault);
        code_out.write(code);
    }
    Ok(())
}

#[cfg(feature = "profile-vault")]
/// マスターパスワードから新しい Vault を作る外部 C ABI エクスポート関数。
///
/// Slot 0 (パスワード、[`fidelogic_core::Argon2Params::for_wasm`]) と Slot 2 (リカバリーコード) を持ち、
/// エントリの無い Vault を作る。セッションは開かない。続けて使う場合は、返したバイト列を
/// [`fidelogic_wasm_vault_open`] で読み込む。
///
/// パスワードは UTF-8 として読み、PRECIS の `OpaqueString` で正準化する。
/// リカバリーコードはモジュールの中で乱数から作り、5 文字ずつ `-` で区切った 35 文字で返す。
/// コードは単独で Vault を復号できる秘密である。ホストは表示などに使った後、すぐに解放する。
/// 乱数はホストの `env.fidelogic_host_random` から読む。ネイティブのビルドには乱数源が無く、
/// ポインタと入力の検査を通った呼び出しは `7` を返す。
///
/// `password_ptr` の領域は、結果によらず戻る前にゼロ消去する (`password_ptr` 自体の検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `password_ptr` は `password_len` バイトの読み書き可能な領域を指していること。
/// - `vault_out` と `code_out` は、それぞれ [`HostBuffer`] を書き込める領域を指していること。
///
/// # Args
///
/// - `password_ptr`, `password_len`: 正準化前のマスターパスワード。
/// - `vault_out`: 直列化した Vault の出力先。失敗した場合は [`HostBuffer::EMPTY`] を書く (検証に通った場合)。
/// - `code_out`: 区切り付きのリカバリーコード (ASCII の 35 文字) の出力先。失敗した場合は同じく空にする。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 作成に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗、出力先どうしや入力との重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): パスワードが UTF-8 でないか、正準化で拒否された。乱数は読まない。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 鍵導出、暗号化、直列化の失敗。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗、出力のバッファを確保できない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_create(
    password_ptr: *mut u8,
    password_len: usize,
    vault_out: *mut HostBuffer,
    code_out: *mut HostBuffer,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let password = match unsafe { slice_from_raw_parts_mut_checked(password_ptr, password_len) } {
        Ok(password) => password,
        Err(code) => return code.as_u32(),
    };
    let params = fidelogic_core::Argon2Params::for_wasm();
    // SAFETY: 出力先の条件は呼び出し元が保証する。
    unsafe { vault_create_with(password, vault_out, code_out, &params, fill_random) }.as_u32()
}

#[cfg(feature = "profile-vault")]
/// Vault のバイト列を読み込み、施錠状態のセッションを開く外部 C ABI エクスポート関数。
///
/// 解析は [`fidelogic_core::load_vault`] による。入力は複写して保持するため、呼び出しの後はホストが解放してよい。
/// Slot 0 の `m_cost` が 131,072 KiB (128 MiB) を超える Vault は、鍵導出のメモリを確保する前に拒否する。
/// 同時に開けるセッションは 8 件までである。
///
/// 鍵導出の作業領域は解錠のたびに確保して解放するが、解放した領域は、それより大きい次の確保に再利用されないことがある。
/// `m_cost` の異なる Vault を同じインスタンスで順に解錠すると、線形メモリは各回の大きさの合計まで増えうる。
/// 線形メモリの上限に達した確保は Wasm のトラップになる。ホストはインスタンスを作り直して回復する。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `bytes_ptr` は `len` バイトの読み取り可能な領域を指していること。
/// - `handle_out` は `u32` を書き込める領域を指していること。
///
/// # Args
///
/// - `bytes_ptr`, `len`: Vault のバイト列。
/// - `handle_out`: セッションのハンドルの出力先。失敗した場合は `0` (無効なハンドル) を書く (検証に通った場合)。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 読み込みに成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗、長さ 0、出力先と入力の重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): Slot 0 の鍵導出パラメータが Wasm の上限を超える。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): TLV 形式の誤り、マジックの不一致、末尾の余分なバイト。
/// - `5` ([`WasmStatusCode::InvalidState`]): 開いているセッションが上限に達している。表が使用中。
/// - `8` ([`WasmStatusCode::UnsupportedVersion`]): 非対応のフォーマットバージョン。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_open(
    bytes_ptr: *const u8,
    len: usize,
    handle_out: *mut u32,
) -> u32 {
    let Ok(handle_out) = checked_out_param(handle_out) else {
        return WasmStatusCode::InvalidPointer.as_u32();
    };
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let bytes = unsafe { slice_from_raw_parts_checked(bytes_ptr, len) };
    let size = core::mem::size_of::<u32>();
    if matches!(bytes, Ok(bytes) if ranges_overlap(handle_out.cast::<u8>(), size, bytes.as_ptr(), bytes.len()))
    {
        return WasmStatusCode::InvalidPointer.as_u32();
    }
    // SAFETY: 出力先は検証済みで、入力とは重ならない。書き込める領域であることは呼び出し元が保証する。
    unsafe { handle_out.write(0) };
    let bytes = match bytes {
        Ok(bytes) if !bytes.is_empty() => bytes,
        _ => return WasmStatusCode::InvalidPointer.as_u32(),
    };
    match with_sessions(|sessions| session::open(sessions, bytes)) {
        Ok(handle) => {
            // SAFETY: 同上。
            unsafe { handle_out.write(handle.as_raw()) };
            WasmStatusCode::Success.as_u32()
        }
        Err(code) => code.as_u32(),
    }
}

/// 入力の領域を検証して `unlock` で解錠、再認証またはパスワードの変更をし、入力をゼロ消去する。
///
/// `unlock` は総称の引数で受け取る。関数ポインタにすると最適化後も間接呼び出しが残り、
/// 逆アセンブル検査が解錠と再認証の処理をたどれない。
///
/// # Safety
///
/// `input_ptr` は `input_len` バイトの読み書き可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn unlock_session(
    handle: u32,
    input_ptr: *mut u8,
    input_len: usize,
    unlock: impl FnOnce(
        &mut session::SessionTable,
        handle_table::SessionHandle,
        &[u8],
    ) -> Result<(), WasmStatusCode>,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let input = match unsafe { slice_from_raw_parts_mut_checked(input_ptr, input_len) } {
        Ok(input) => input,
        Err(code) => return code.as_u32(),
    };
    let handle = handle_table::SessionHandle::from_raw(handle);
    let result = with_sessions(|sessions| unlock(sessions, handle, input));
    fidelogic_core::zeroize::volatile_zeroize(input);
    status_of(result)
}

#[cfg(feature = "profile-vault")]
/// 施錠状態のセッションを、マスターパスワードで解錠する外部 C ABI エクスポート関数。
///
/// パスワードを PRECIS で正準化し、Slot 0 で解錠してから、全エントリとマニフェストを認証する。
/// 対象のスロットが無い場合と無効な場合は、同じ種類のダミーの演算を行う。
/// 正準化、解錠、認証のどの失敗も `4` にそろえ、セッションは DEK を消去して施錠状態へ戻す。
/// 形式の誤り (UTF-8 でない、正準化で拒否される) は、鍵導出をせずに `4` を返す。
///
/// `password_ptr` の領域は、結果によらず戻る前にゼロ消去する (ポインタの検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `password_ptr` は `password_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `password_ptr`, `password_len`: 正準化前のマスターパスワード。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 解錠に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `4` ([`WasmStatusCode::AuthenticationFailed`]): 認証の失敗。原因は区別しない。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、施錠状態でない、表が使用中。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_unlock_password(
    handle: u32,
    password_ptr: *mut u8,
    password_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        unlock_session(
            handle,
            password_ptr,
            password_len,
            session::unlock_with_password,
        )
    }
}

#[cfg(feature = "profile-vault")]
/// 施錠状態のセッションを、リカバリーコードで解錠する外部 C ABI エクスポート関数。
///
/// 入力は区切り (`-` と半角の空白) を無視し、大文字と小文字を区別せず、`O` を `0`、`I` と `L` を `1` と読む。
/// チェックサムを確かめてから Slot 2 で解錠し、全エントリとマニフェストを認証する。
/// 失敗の扱いと入力の消去は [`fidelogic_wasm_vault_unlock_password`] と同じである。
/// 形式の誤り (文字数、プレフィックス、文字、チェックサム) は、鍵導出をせずに `4` を返す。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `code_ptr` は `code_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `code_ptr`, `code_len`: 利用者が入力したリカバリーコード。
///
/// # Returns
///
/// [`fidelogic_wasm_vault_unlock_password`] と同じ。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_unlock_recovery_code(
    handle: u32,
    code_ptr: *mut u8,
    code_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        unlock_session(
            handle,
            code_ptr,
            code_len,
            session::unlock_with_recovery_code,
        )
    }
}

#[cfg(feature = "profile-vault")]
/// 施錠状態のセッションを、WebAuthn PRF の出力で解錠する外部 C ABI エクスポート関数。
///
/// 入力は PRF の出力そのもので、正準化しない。Slot 1 で解錠してから、全エントリとマニフェストを認証する。
/// 対象のスロットが無い場合と無効な場合は、同じ種類のダミーの演算を行う。
/// PRF の出力の長さの不正 (32 バイト未満)、認証、解錠の失敗はすべて `4` にそろえ、
/// セッションは DEK を消去して施錠状態へ戻す。ポインタの範囲の誤りだけが `1` である。
///
/// `prf_ptr` の領域は、結果によらず戻る前にゼロ消去する (ポインタの検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `prf_ptr` は `prf_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `prf_ptr`, `prf_len`: WebAuthn PRF の出力。登録時と同じ salt ([`fidelogic_wasm_vault_prf_salt`]) で評価した値。
///
/// # Returns
///
/// [`fidelogic_wasm_vault_unlock_password`] と同じ。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_unlock_prf(
    handle: u32,
    prf_ptr: *mut u8,
    prf_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe { unlock_session(handle, prf_ptr, prf_len, session::unlock_with_prf) }
}

#[cfg(feature = "profile-vault")]
/// 施錠状態のセッションの Slot 1 から、PRF の評価に使う salt を取り出す外部 C ABI エクスポート関数。
///
/// salt は Vault のファイルに平文で入っており、秘密ではない。ホストは、この値を WebAuthn の
/// `prf.eval.first` に渡して PRF の出力を得て、[`fidelogic_wasm_vault_unlock_prf`] に渡す。
/// 失敗した場合は、出力先を変えない。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `salt_out` は 32 バイトの書き込み可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `salt_out`: salt (32 バイト) の出力先。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 取り出しに成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): 出力先の検証の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、施錠状態でない、表が使用中。
///   Slot 1 が無い場合と、重複や破損で使えない場合も、この値になる。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_prf_salt(
    handle: u32,
    salt_out: *mut [u8; fidelogic_core::slots::SLOT1_SALT_LEN],
) -> u32 {
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(checked_out_param(salt_out).and_then(|out| {
        with_sessions(|sessions| {
            let salt = session::prf_salt(sessions, handle)?;
            // SAFETY: 出力先は検証済みで、書き込める領域であることは呼び出し元が保証する。
            unsafe { out.write(salt) };
            Ok(())
        })
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションのマスターパスワード (Slot 0) を変える外部 C ABI エクスポート関数。
///
/// 特権操作で、直前の再認証 ([`fidelogic_wasm_vault_reauth_password`] または
/// [`fidelogic_wasm_vault_reauth_recovery_code`]) からの経過が窓 ([`fidelogic_wasm_vault_set_timing`]) 未満の場合だけ実行する。
/// DEK は変えず、Slot 0 だけを、[`fidelogic_wasm_vault_create`] と同じ規則 (PRECIS で正準化、
/// [`fidelogic_core::Argon2Params::for_wasm`]) で作り直し、セッションの Vault の同じ位置に置く。
/// Slot 0 以外のスロットとヘッダーは変えない。ファイルへの書き出しは、次の [`fidelogic_wasm_vault_seal`] が行う。
/// 乱数 (ソルトとノンス) はホストの `env.fidelogic_host_random` から読む。
///
/// 失敗した場合は、セッションの Vault も、再認証の有効期間も変わらない。
/// 成功すると無操作の経過を 0 に戻し、1 回で使い切る設定では再認証を失効させる。
///
/// `password_ptr` の領域は、結果によらず戻る前にゼロ消去する (ポインタの検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `password_ptr` は `password_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `password_ptr`, `password_len`: 正準化前の新しいマスターパスワード。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 変更に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 新しいパスワードが UTF-8 でないか、正準化で拒否された。
///   エントリの暗号化し直しで、1 エントリのチャンク数が上限を超えた場合も、この値になる。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 鍵導出または暗号化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、再認証が無いか窓の外、表が使用中。
///   正準化も乱数の取得もしない。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗。ネイティブのビルドでは、ここまで進むと常にこの値になる。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_change_password(
    handle: u32,
    password_ptr: *mut u8,
    password_len: usize,
) -> u32 {
    let params = fidelogic_core::Argon2Params::for_wasm();
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        unlock_session(
            handle,
            password_ptr,
            password_len,
            |sessions, handle, input| {
                session::change_password(sessions, handle, input, &params, fill_random)
            },
        )
    }
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションに、WebAuthn PRF のスロット (Slot 1) を追加する外部 C ABI エクスポート関数。
///
/// 特権操作で、直前の再認証 ([`fidelogic_wasm_vault_reauth_password`] または
/// [`fidelogic_wasm_vault_reauth_recovery_code`]) からの経過が窓 ([`fidelogic_wasm_vault_set_timing`]) 未満の場合だけ実行する。
/// DEK は変えず、Slot 1 だけを、PRF の出力と salt から作り、セッションの Vault に置く。
/// Slot 1 が既にある場合は置き換える。Slot 1 以外のスロットとヘッダーは変えない。
/// ファイルへの書き出しは、次の [`fidelogic_wasm_vault_seal`] が行う。
/// ノンスはホストの `env.fidelogic_host_random` から読む。
///
/// 追加の結果が、バックアップ不変条件 (Slot 1 があるとき、健全な Slot 0 か Slot 2 がある) を満たさない場合は拒否する。
/// 失敗した場合は、セッションの Vault も、再認証の有効期間も変わらない。
/// 成功すると無操作の経過を 0 に戻し、1 回で使い切る設定では再認証を失効させる。
///
/// `prf_ptr` の領域は、結果によらず戻る前にゼロ消去する (その領域のポインタの検証に失敗した場合を除く)。
/// `salt_ptr` の領域は変えない。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `prf_ptr` は `prf_len` バイトの読み書き可能な領域を指していること。
/// - `salt_ptr` は `salt_len` バイトの読み取り可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `prf_ptr`, `prf_len`: WebAuthn PRF の出力。32 バイト以上。
/// - `salt_ptr`, `salt_len`: PRF の評価に使った salt。32 バイト。ホストが生成して登録時に使った値である。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 追加に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗、2 つの領域の重なり。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): PRF の出力が 32 バイト未満、salt が 32 バイトでない。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 鍵導出または暗号化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、再認証が無いか窓の外、
///   追加がバックアップ不変条件を満たさない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗。ネイティブのビルドでは、ここまで進むと常にこの値になる。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_add_prf_slot(
    handle: u32,
    prf_ptr: *mut u8,
    prf_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        vault_add_prf_slot_with(
            &SESSIONS,
            handle,
            (prf_ptr, prf_len),
            (salt_ptr, salt_len),
            fill_random,
        )
    }
}

/// [`fidelogic_wasm_vault_add_prf_slot`] の本体。表と乱数源を受け取る。
///
/// # Safety
///
/// - `prf` は、検証に通る場合は読み書き可能な領域を指していること。
/// - `salt` は、検証に通る場合は読み取り可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn vault_add_prf_slot_with<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    prf: (*mut u8, usize),
    salt: (*const u8, usize),
    fill_random: R,
) -> u32
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let prf = match unsafe { slice_from_raw_parts_mut_checked(prf.0, prf.1) } {
        Ok(prf) => prf,
        Err(code) => return code.as_u32(),
    };
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let result = match unsafe { slice_from_raw_parts_checked(salt.0, salt.1) } {
        Ok(salt) if ranges_overlap(prf.as_ptr(), prf.len(), salt.as_ptr(), salt.len()) => {
            Err(WasmStatusCode::InvalidPointer)
        }
        Ok(salt) => {
            let handle = handle_table::SessionHandle::from_raw(handle);
            with_table(table, |sessions| {
                session::add_prf_slot(sessions, handle, prf, salt, fill_random)
            })
        }
        Err(code) => Err(code),
    };
    fidelogic_core::zeroize::volatile_zeroize(prf);
    status_of(result)
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションから、WebAuthn PRF のスロット (Slot 1) を取り除く外部 C ABI エクスポート関数。
///
/// 特権操作で、再認証の条件は [`fidelogic_wasm_vault_add_prf_slot`] と同じである。
/// Slot 1 以外のスロットとヘッダーは変えず、マニフェストを作り直す。
/// Slot 1 が無い場合は、Vault を変えずに成功する。
/// ファイルへの書き出しは、次の [`fidelogic_wasm_vault_seal`] が行う。
///
/// 取り除いた後に健全なスロットが 1 つも残らない場合は拒否する。
/// 失敗した場合は、セッションの Vault も、再認証の有効期間も変わらない。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 削除に成功 (Slot 1 が無かった場合を含む)。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 暗号化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、再認証が無いか窓の外、
///   健全なスロットが残らない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗。ネイティブのビルドでは、Slot 1 があると常にこの値になる。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_remove_prf_slot(handle: u32) -> u32 {
    vault_remove_prf_slot_with(&SESSIONS, handle, fill_random)
}

/// [`fidelogic_wasm_vault_remove_prf_slot`] の本体。表と乱数源を受け取る。
#[cfg(feature = "profile-vault")]
fn vault_remove_prf_slot_with<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    fill_random: R,
) -> u32
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(with_table(table, |sessions| {
        session::remove_prf_slot(sessions, handle, fill_random)
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションを施錠し、DEK を消去する外部 C ABI エクスポート関数。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 施錠に成功。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_lock(handle: u32) -> u32 {
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(with_sessions(|sessions| sessions.lock(handle)))
}

#[cfg(feature = "profile-vault")]
/// セッションを状態によらず破棄する外部 C ABI エクスポート関数。
///
/// 解錠状態であれば DEK を消去し、読み込んだ Vault も破棄する。破棄したハンドルは、以後どの操作でも無効である。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 破棄に成功。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効 (二重の破棄を含む)、表が使用中。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_destroy(handle: u32) -> u32 {
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(with_sessions(|sessions| sessions.destroy(handle)))
}

#[cfg(feature = "profile-vault")]
/// 時間に関する設定を置き換える外部 C ABI エクスポート関数。
///
/// 設定は表の全体に 1 つで、単位は [`fidelogic_wasm_vault_elapse`] に渡す時間と同じである。
/// 時刻の状態は設定を前提に保たれるため、開いているセッションがある間は変えられない。
/// SDK は、セッションを開く前に一度だけ呼ぶ。呼ばれる前の既定は、無操作の上限が `u64` の最大値 (経過の通知が飽和しない限り自動施錠なし)、
/// 窓が 60,000、失敗の上限が 5、1 回で使い切らない設定である。
///
/// # Args
///
/// - `idle_limit`: 無操作の経過がこの値以上になった解錠状態のセッションを施錠する。1 以上。
/// - `reauth_window`: 再認証からの経過がこの値未満の間だけ、特権操作を許可する。1 以上。
/// - `failure_limit`: 再認証の連続失敗数がこの値以上になったセッションを施錠する。1 以上。
/// - `single_use`: 特権操作の許可で再認証を使い切るかどうか。`0` または `1`。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 設定に成功。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 上限、窓、失敗の上限のいずれかが 0、または `single_use` が `0` と `1` のどちらでもない。設定は変わらない。
/// - `5` ([`WasmStatusCode::InvalidState`]): 開いているセッションがある、表が使用中。設定は変わらない。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_set_timing(
    idle_limit: u64,
    reauth_window: u64,
    failure_limit: u32,
    single_use: u32,
) -> u32 {
    let single_use = match single_use {
        0 => false,
        1 => true,
        _ => return WasmStatusCode::InvalidParameter.as_u32(),
    };
    let Some(config) =
        handle_table::TimingConfig::new(idle_limit, reauth_window, failure_limit, single_use)
    else {
        return WasmStatusCode::InvalidParameter.as_u32();
    };
    status_of(with_sessions(|sessions| sessions.set_config(config)))
}

#[cfg(feature = "profile-vault")]
/// 経過時間を全セッションに通知する外部 C ABI エクスポート関数。
///
/// ホストは、前回の通知からの経過を差分で渡す。モジュールは時計を持たず、通知が無ければ施錠しない。
/// 無操作の経過が上限以上になった解錠状態のセッションを、DEK を消去して施錠する。
/// 加算は `u64` の飽和加算で、巻き戻らない。施錠状態のセッションと、セッションが無い表は変わらない。
///
/// # Args
///
/// - `delta`: 前回の通知からの経過。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 通知に成功。施錠したセッションの有無は返さない。
/// - `5` ([`WasmStatusCode::InvalidState`]): 表が使用中。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_elapse(delta: u64) -> u32 {
    status_of(with_sessions(|sessions| {
        sessions.elapse(delta);
        Ok(())
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態の全セッションを施錠する外部 C ABI エクスポート関数。
///
/// 各セッションの DEK を消去する。再認証と無操作の経過も初期に戻す。セッションが無い表でも成功する。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 施錠に成功。
/// - `5` ([`WasmStatusCode::InvalidState`]): 表が使用中。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_lock_all() -> u32 {
    status_of(with_sessions(|sessions| {
        sessions.lock_all();
        Ok(())
    }))
}

#[cfg(feature = "profile-vault")]
/// セッションが解錠状態かを返す外部 C ABI エクスポート関数。
///
/// 無操作の期限と再認証の連続失敗による施錠は、通知の関数の戻り値には現れない。
/// ホストは、その後にこの関数で施錠の有無を知る。状態も時刻の状態も変えず、秘密を扱わない。
/// 状態コードではなく述語で、解錠状態でない理由は区別しない。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
///
/// # Returns
///
/// - `1`: ハンドルが有効で、解錠状態である。
/// - `0`: それ以外。施錠状態、無効なハンドル (破棄済み、値 0 を含む)、表が使用中の場合である。
#[unsafe(no_mangle)]
pub extern "C" fn fidelogic_wasm_vault_is_unlocked(handle: u32) -> u32 {
    let handle = handle_table::SessionHandle::from_raw(handle);
    let unlocked = matches!(
        with_sessions(|sessions| sessions.state(handle)),
        Ok(fidelogic_core::VaultState::Unlocked)
    );
    u32::from(unlocked)
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションを、マスターパスワードで再認証する外部 C ABI エクスポート関数。
///
/// 解錠と同じ規則でパスワードを正準化し、Slot 0 を開き直して得た DEK を、セッションの DEK と、内容で分岐しない書き方で比べる。
/// 対象のスロットが無い場合と無効な場合は、解錠と同じ種類のダミーの演算を行う。
/// 成功すると、再認証からの経過を 0 にし、無操作の経過と連続失敗数を 0 に戻す。
/// 失敗は原因によらず `4` で、連続失敗数を 1 増やす。増やした値が上限以上になると、セッションを施錠する。
/// 形式の誤り (UTF-8 でない、正準化で拒否される) は、鍵導出をせずに `4` を返す。
/// 解錠状態でないセッションは、入力によらず `5` を返し、鍵導出をしない。
///
/// `password_ptr` の領域は、結果によらず戻る前にゼロ消去する (ポインタの検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `password_ptr` は `password_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `password_ptr`, `password_len`: 正準化前のマスターパスワード。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 再認証に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `4` ([`WasmStatusCode::AuthenticationFailed`]): 認証の失敗。原因は区別しない。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_reauth_password(
    handle: u32,
    password_ptr: *mut u8,
    password_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        unlock_session(
            handle,
            password_ptr,
            password_len,
            session::reauth_with_password,
        )
    }
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションを、リカバリーコードで再認証する外部 C ABI エクスポート関数。
///
/// 入力の読み取りは [`fidelogic_wasm_vault_unlock_recovery_code`] と同じで、Slot 2 を開き直す。
/// 失敗の扱いと入力の消去は [`fidelogic_wasm_vault_reauth_password`] と同じである。
/// 形式の誤り (文字数、プレフィックス、文字、チェックサム) は、鍵導出をせずに `4` を返す。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `code_ptr` は `code_len` バイトの読み書き可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `code_ptr`, `code_len`: 利用者が入力したリカバリーコード。
///
/// # Returns
///
/// [`fidelogic_wasm_vault_reauth_password`] と同じ。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_reauth_recovery_code(
    handle: u32,
    code_ptr: *mut u8,
    code_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        unlock_session(
            handle,
            code_ptr,
            code_len,
            session::reauth_with_recovery_code,
        )
    }
}

/// `HostBuffer` の出力先を検証して空にする。
///
/// # Args
///
/// - `out`: 出力先。
/// - `input`: 同じ呼び出しで読む入力の領域。重なる出力先は拒否する。入力が無い場合は NULL と 0 の組。
///
/// # Errors
///
/// 出力先の検証の失敗と、入力との重なりは [`WasmStatusCode::InvalidPointer`]。出力先には書き込まない。
///
/// # Safety
///
/// `out` は、検証に通る場合は書き込み可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn cleared_buffer_out(
    out: *mut HostBuffer,
    input: (*const u8, usize),
) -> Result<*mut HostBuffer, WasmStatusCode> {
    let out = checked_out_param(out)?;
    let size = core::mem::size_of::<HostBuffer>();
    if ranges_overlap(out.cast::<u8>(), size, input.0, input.1) {
        return Err(WasmStatusCode::InvalidPointer);
    }
    // SAFETY: 出力先は検証済みで、入力とは重ならない。書き込める領域であることは呼び出し元が保証する。
    unsafe { out.write(HostBuffer::EMPTY) };
    Ok(out)
}

/// 出力先を検証して空にし、エントリを追加または更新して、識別子を書く。
///
/// # Safety
///
/// [`vault_upsert_with`] と同じ。
#[cfg(feature = "profile-vault")]
unsafe fn upsert_into<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    entry_id: (*const u8, usize),
    fields: &[u8],
    now: u64,
    entry_id_out: *mut [u8; ENTRY_ID_LEN],
    fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    let out = checked_out_param(entry_id_out)?;
    let (id_ptr, id_len) = entry_id;
    let out_bytes = out.cast::<u8>();
    if ranges_overlap(out_bytes, ENTRY_ID_LEN, fields.as_ptr(), fields.len())
        || ranges_overlap(out_bytes, ENTRY_ID_LEN, id_ptr, id_len)
        || ranges_overlap(id_ptr, id_len, fields.as_ptr(), fields.len())
    {
        return Err(WasmStatusCode::InvalidPointer);
    }
    // SAFETY: 出力先は検証済みで、入力とは重ならない。書き込める領域であることは呼び出し元が保証する。
    unsafe { out.write([0; ENTRY_ID_LEN]) };
    // SAFETY: 領域の条件は呼び出し元が保証する。出力先と `fields` のどちらとも重ならない。
    let entry_id = unsafe { slice_from_raw_parts_checked(id_ptr, id_len) }?;
    let handle = handle_table::SessionHandle::from_raw(handle);
    let target = with_table(table, |sessions| {
        entries::upsert(sessions, handle, entry_id, fields, now, fill_random)
    })?;
    // SAFETY: 同上。
    unsafe { out.write(target) };
    Ok(())
}

/// [`fidelogic_wasm_vault_upsert_entry`] の本体。表と乱数源を受け取る。
///
/// `fields` は、結果によらず戻る前にゼロ消去する。
///
/// # Safety
///
/// - `entry_id` は、検証に通る場合は読み取り可能な領域を指していること。
/// - `entry_id_out` は、検証に通る場合は書き込み可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn vault_upsert_with<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    entry_id: (*const u8, usize),
    fields: &mut [u8],
    now: u64,
    entry_id_out: *mut [u8; ENTRY_ID_LEN],
    fill_random: R,
) -> u32
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let result = unsafe {
        upsert_into(
            table,
            handle,
            entry_id,
            fields,
            now,
            entry_id_out,
            fill_random,
        )
    };
    fidelogic_core::zeroize::volatile_zeroize(fields);
    status_of(result)
}

/// [`fidelogic_wasm_vault_delete_entry`] の本体。表と乱数源を受け取る。
///
/// # Safety
///
/// `entry_id` は、検証に通る場合は読み取り可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn vault_delete_with<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    entry_id: (*const u8, usize),
    fill_random: R,
) -> u32
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let result = unsafe { slice_from_raw_parts_checked(entry_id.0, entry_id.1) };
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(result.and_then(|entry_id| {
        with_table(table, |sessions| {
            entries::delete(sessions, handle, entry_id, fill_random)
        })
    }))
}

/// [`fidelogic_wasm_vault_seal`] の本体。表と乱数源を受け取る。
///
/// # Safety
///
/// `out` は、検証に通る場合は書き込み可能な領域を指していること。
#[cfg(feature = "profile-vault")]
unsafe fn vault_seal_with<R>(
    table: &exclusive::TryLock<session::SessionTable>,
    handle: u32,
    expected_epoch: u64,
    out: *mut HostBuffer,
    fill_random: R,
) -> u32
where
    R: FnMut(&mut [u8]) -> Result<(), fidelogic_core::error::SystemError>,
{
    // SAFETY: 出力先の条件は呼び出し元が保証する。この呼び出しは入力の領域を持たない。
    let result = unsafe { cleared_buffer_out(out, (core::ptr::null(), 0)) };
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(result.and_then(|out| {
        with_table(table, |sessions| {
            let buffer =
                entries::seal(sessions, handle, expected_epoch, fill_random, copy_to_host)?;
            // SAFETY: 出力先は検証済みで、書き込める領域であることは呼び出し元が保証する。
            unsafe { out.write(buffer) };
            Ok(())
        })
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションの、全エントリの要約を返す外部 C ABI エクスポート関数。
///
/// 出力は次の形である。整数はビッグエンディアンで、エントリは Vault の記録順に並ぶ。
///
/// ```text
/// count u32 | (entry_id (16) | flags u8 | body_len u32 | body) × count
/// ```
///
/// - `flags`: 秘密のフィールドの有無。`1` がパスワード、`2` が TOTP、`4` がメモ。
/// - `body`: `(tag u8 | len (符号なし LEB128) | value)` の列。含めるのは `title` (1)、`username` (2)、
///   `url` (4)、`updated_at` (8、`u64` のビッグエンディアン) だけで、値の無いフィールドは省く。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `out` は [`HostBuffer`] を書き込める領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `out`: 一覧の出力先。失敗した場合は [`HostBuffer::EMPTY`] を書く (検証に通った場合)。
///   ホストは読み終えたら [`fidelogic_wasm_dealloc`] で解放する。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 取得に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): エントリの解釈の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 出力のバッファを確保できない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_list_entries(
    handle: u32,
    out: *mut HostBuffer,
) -> u32 {
    // SAFETY: 出力先の条件は呼び出し元が保証する。この呼び出しは入力の領域を持たない。
    let result = unsafe { cleared_buffer_out(out, (core::ptr::null(), 0)) };
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(result.and_then(|out| {
        with_sessions(|sessions| {
            let list = entries::list(sessions, handle)?;
            let buffer = copy_to_host(list.as_slice())?;
            // SAFETY: 出力先は検証済みで、書き込める領域であることは呼び出し元が保証する。
            unsafe { out.write(buffer) };
            Ok(())
        })
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションから、1 件のエントリの秘密のフィールド 1 つを返す外部 C ABI エクスポート関数。
///
/// 値は保存されているバイト列そのもの (UTF-8) である。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `entry_id_ptr` は `entry_id_len` バイトの読み取り可能な領域を指していること。
/// - `out` は [`HostBuffer`] を書き込める領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `entry_id_ptr`, `entry_id_len`: 対象のエントリの識別子 (16 バイト)。
/// - `field`: `3` がパスワード、`5` が TOTP、`6` がメモ。
/// - `out`: 値の出力先。失敗した場合と、保存されている値が空の場合は [`HostBuffer::EMPTY`] を書く。
///   値は秘密である。ホストは使った後、すぐに [`fidelogic_wasm_dealloc`] で解放する。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 取得に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗、出力先と入力の重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 識別子の長さの誤り、対象でないフィールド、
///   存在しないエントリ、値の無いフィールド。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): エントリの解釈の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 出力のバッファを確保できない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_get_secret_field(
    handle: u32,
    entry_id_ptr: *const u8,
    entry_id_len: usize,
    field: u32,
    out: *mut HostBuffer,
) -> u32 {
    // SAFETY: 出力先の条件は呼び出し元が保証する。
    let result = unsafe { cleared_buffer_out(out, (entry_id_ptr, entry_id_len)) };
    let handle = handle_table::SessionHandle::from_raw(handle);
    status_of(result.and_then(|out| {
        // SAFETY: 領域の条件は呼び出し元が保証する。出力先とは重ならない。
        let entry_id = unsafe { slice_from_raw_parts_checked(entry_id_ptr, entry_id_len) }?;
        with_sessions(|sessions| {
            let value = entries::secret_field(sessions, handle, entry_id, field)?;
            // 空の値は確保できないため、出力は空のままにする。
            if !value.is_empty() {
                let buffer = copy_to_host(value.as_slice())?;
                // SAFETY: 出力先は検証済みで、入力とは重ならない。書き込める領域であることは呼び出し元が保証する。
                unsafe { out.write(buffer) };
            }
            Ok(())
        })
    }))
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションに、エントリを追加または更新する外部 C ABI エクスポート関数。
///
/// 入力は `(tag u8 | len (符号なし LEB128、最短の表現) | value)` を、タグの昇順に並べた列である。
/// タグは `1` (title)、`2` (username)、`3` (password)、`4` (url)、`5` (totp)、`6` (notes) で、
/// 値は UTF-8 である。無いフィールドは現在の値を保ち、長さ 0 の値はフィールドを削除する。
/// ユーザー名は PRECIS の `UsernameCaseMapped`、パスワードは `OpaqueString` で正準化する。実装は RFC 8265 の一部である。
///
/// 変更はセッションの中の Vault にだけ反映する。保存するバイト列は [`fidelogic_wasm_vault_seal`] で取り出す。
/// 乱数はホストの `env.fidelogic_host_random` から読む。ネイティブのビルドには乱数源が無く、
/// 状態と入力の検査を通った呼び出しは `7` を返す。
///
/// `fields_ptr` の領域は、結果によらず戻る前にゼロ消去する (`fields_ptr` 自体の検証に失敗した場合を除く)。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `entry_id_ptr` は `entry_id_len` バイトの読み取り可能な領域を指していること。
/// - `fields_ptr` は `fields_len` バイトの読み書き可能な領域を指していること。
/// - `entry_id_out` は 16 バイトを書き込める領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `entry_id_ptr`, `entry_id_len`: 更新するエントリの識別子 (16 バイト)。長さ 0 の場合は追加する。
/// - `fields_ptr`, `fields_len`: 変更するフィールド。
/// - `now`: 現在時刻 (Unix 秒)。更新日時と、追加する場合の作成日時にする。
/// - `entry_id_out`: 対象のエントリの識別子の出力先。失敗した場合は 16 バイトの `0` を書く
///   (出力先の検証に通った場合。`fields_ptr` の検証に失敗した場合は書かない)。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 追加または更新に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗、出力先や入力どうしの重複。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 識別子の長さの誤り、存在しないエントリ、入力の形式の誤り、
///   正準化での拒否、Vault の容量 (65,535 レコード) の超過。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): エントリの解釈と暗号化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_upsert_entry(
    handle: u32,
    entry_id_ptr: *const u8,
    entry_id_len: usize,
    fields_ptr: *mut u8,
    fields_len: usize,
    now: u64,
    entry_id_out: *mut [u8; ENTRY_ID_LEN],
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    let fields = match unsafe { slice_from_raw_parts_mut_checked(fields_ptr, fields_len) } {
        Ok(fields) => fields,
        Err(code) => return code.as_u32(),
    };
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe {
        vault_upsert_with(
            &SESSIONS,
            handle,
            (entry_id_ptr, entry_id_len),
            fields,
            now,
            entry_id_out,
            fill_random,
        )
    }
}

#[cfg(feature = "profile-vault")]
/// 解錠状態のセッションから、エントリを 1 件削除する外部 C ABI エクスポート関数。
///
/// 変更はセッションの中の Vault にだけ反映する。保存するバイト列は [`fidelogic_wasm_vault_seal`] で取り出す。
/// 乱数はホストの `env.fidelogic_host_random` から読む。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `entry_id_ptr` は `entry_id_len` バイトの読み取り可能な領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `entry_id_ptr`, `entry_id_len`: 削除するエントリの識別子 (16 バイト)。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 削除に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 識別子の長さの誤り、存在しないエントリ。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 暗号化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_delete_entry(
    handle: u32,
    entry_id_ptr: *const u8,
    entry_id_len: usize,
) -> u32 {
    // SAFETY: 領域の条件は呼び出し元が保証する。
    unsafe { vault_delete_with(&SESSIONS, handle, (entry_id_ptr, entry_id_len), fill_random) }
}

#[cfg(feature = "profile-vault")]
/// 世代を 1 つ進めた Vault のバイト列を返す外部 C ABI エクスポート関数。
///
/// 全エントリを新しい世代で暗号化し直し、スロットと未知のレコードを引き継ぐ。
/// 成功した場合は、セッションの Vault も同じ内容になる。以後の保存では、進めた後の世代を指定する。
/// ホストが出力の保管に失敗した場合は、返されたバイト列を保管し直すか、セッションを開き直す。
///
/// `expected_epoch` には、ホストの保管先にある Vault の世代を指定する。
/// セッションの Vault の世代と異なる場合は、保管先が別の内容になっているとみなして拒否する。
/// 世代が同じで内容が異なる場合は検知できないため、読み込みから保管までの排他はホストが行う。
/// 乱数はホストの `env.fidelogic_host_random` から読む。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `out` は [`HostBuffer`] を書き込める領域を指していること。
///
/// # Args
///
/// - `handle`: [`fidelogic_wasm_vault_open`] が返したハンドル。
/// - `expected_epoch`: ホストの保管先にある Vault の世代。
/// - `out`: 直列化した Vault の出力先。失敗した場合は [`HostBuffer::EMPTY`] を書く (検証に通った場合)。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): 保存するバイト列の作成に成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタの検証の失敗。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): スロットがバックアップ不変条件を満たさない (Slot 1 だけの Vault など)、
///   または 1 エントリのチャンク数の超過。この 2 つは区別できない。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): 世代の上限への到達、暗号化と直列化の失敗。
/// - `5` ([`WasmStatusCode::InvalidState`]): ハンドルが無効、解錠状態でない、表が使用中。
/// - `6` ([`WasmStatusCode::RollbackDetected`]): `expected_epoch` がセッションの世代と異なる。
/// - `7` ([`WasmStatusCode::SystemError`]): 乱数の取得の失敗、出力のバッファを確保できない。
///   セッションの Vault は変わらない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_vault_seal(
    handle: u32,
    expected_epoch: u64,
    out: *mut HostBuffer,
) -> u32 {
    // SAFETY: 出力先の条件は呼び出し元が保証する。
    unsafe { vault_seal_with(&SESSIONS, handle, expected_epoch, out, fill_random) }
}

#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
/// バイナリサイズ計測用アンカー: LTO による `tlv::serialize` の最適化除去 (DCE) を抑止する検証用スタブ。
///
/// 本番 API ([`fidelogic_wasm_vault_deserialize`]) から再シリアライズ副作用を分離するために独立させており、
/// 通常のアプリケーション運用からの呼び出しは想定しない。
///
/// # Safety
///
/// 呼び出し元は以下の事前条件を満たさなければならない。
/// - `bytes_ptr` は少なくとも `len` バイトの連続した読み取り可能メモリ領域を指していること。
///
/// # Args
///
/// - `bytes_ptr`: 入力バイト列の先頭ポインタ。
/// - `len`: 入力バイト長。
///
/// # Returns
///
/// - `0` ([`WasmStatusCode::Success`]): デシリアライズおよび再シリアライズに成功。
/// - `1` ([`WasmStatusCode::InvalidPointer`]): ポインタが不正。
/// - `2` ([`WasmStatusCode::InvalidParameter`]): 再シリアライズパラメータエラー。
/// - `3` ([`WasmStatusCode::ExecutionFailed`]): デシリアライズ失敗。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_size_anchor(bytes_ptr: *const u8, len: usize) -> u32 {
    let bytes = match unsafe { slice_from_raw_parts_checked(bytes_ptr, len) } {
        Ok(b) if !b.is_empty() => b,
        _ => return WasmStatusCode::InvalidPointer.as_u32(),
    };
    match fidelogic_core::tlv::deserialize(bytes) {
        Ok((vault, _)) => match fidelogic_core::tlv::serialize(&vault) {
            Ok(_) => WasmStatusCode::Success.as_u32(),
            Err(_) => WasmStatusCode::InvalidParameter.as_u32(),
        },
        Err(_) => WasmStatusCode::ExecutionFailed.as_u32(),
    }
}

#[cfg(all(feature = "profile-vault", any(test, feature = "ci-inspection")))]
/// CI 静的解析用エクスポート: ダミー暗号演算のデッドコード除去 (DCE) 抑止検証用スタブ。
///
/// ダミー暗号演算 (Argon2id, HKDF-SHA256, XChaCha20-Poly1305 AEAD) について、
/// コンパイラ最適化で消去されず、検査用ビルドに残っているかを、逆アセンブル検査で確かめるための対象である。
///
/// # Safety
///
/// 呼び出し元は以下の条件を満たさなければならない。
/// - `aad_ptr` が非 NULL の場合、少なくとも `aad_len` バイトのメモリ領域を指していること (NULL または長さ 0 の場合は空 AAD として安全にフォールバック)。
///
/// # Args
///
/// - `aad_ptr`: 追加認証データ (AAD) の先頭ポインタ。
/// - `aad_len`: 追加認証データのバイト長。
///
/// # Returns
///
/// 実行されたダミー暗号演算の総回数 (最適化抑止用ブラックボックス)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fidelogic_wasm_dummy_slot_eval_test(
    aad_ptr: *const u8,
    aad_len: usize,
) -> u32 {
    let aad = match unsafe { slice_from_raw_parts_checked(aad_ptr, aad_len) } {
        Ok(s) => s,
        Err(_) => &[],
    };
    let summary = fidelogic_core::slots::run_dummy_slot_eval_for_inspection(aad);
    let total_ops = summary.dummy_argon2id_ops + summary.dummy_hkdf_ops + summary.dummy_aead_ops;
    core::hint::black_box(total_ops as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_status_code_repr() {
        assert_eq!(WasmStatusCode::Success.as_u32(), 0);
        assert_eq!(u32::from(WasmStatusCode::InvalidPointer), 1);
        assert_eq!(WasmStatusCode::InvalidParameter.as_u32(), 2);
        assert_eq!(u32::from(WasmStatusCode::ExecutionFailed), 3);
        assert_eq!(WasmStatusCode::AuthenticationFailed.as_u32(), 4);
        assert_eq!(WasmStatusCode::InvalidState.as_u32(), 5);
        assert_eq!(WasmStatusCode::RollbackDetected.as_u32(), 6);
        assert_eq!(WasmStatusCode::SystemError.as_u32(), 7);
        assert_eq!(WasmStatusCode::UnsupportedVersion.as_u32(), 8);
    }

    #[test]
    fn test_system_error_maps_to_system_error_status() {
        use fidelogic_core::error::SystemError;
        for error in [
            SystemError::EntropySourceFailed,
            SystemError::MemoryLockFailed,
        ] {
            assert_eq!(
                WasmStatusCode::from(error),
                WasmStatusCode::SystemError,
                "{error:?}の状態コードへの変換に成功。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_fill_random_with_passes_whole_buffer_to_host() {
        let mut buffer = [0u8; 48];
        let expected_ptr = buffer.as_mut_ptr();
        let mut calls = 0;
        let result = fill_random_with(
            |ptr, len| {
                calls += 1;
                assert_eq!(ptr, expected_ptr, "バッファ先頭の受け渡しに成功。");
                assert_eq!(len, 48, "バッファ長の受け渡しに成功。");
                // SAFETY: `ptr` と `len` は呼び出し元のバッファ全体を指す。
                unsafe { core::ptr::write_bytes(ptr, 0x5A, len) };
                0
            },
            &mut buffer,
        );
        assert_eq!(result, Ok(()), "乱数の取得に成功。");
        assert_eq!(calls, 1, "1回だけのホスト呼び出しに成功。");
        assert_eq!(buffer, [0x5A; 48], "ホストの書き込みの反映に成功。");
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_fill_random_with_maps_nonzero_status_to_error() {
        for status in [1u32, 2, 7, u32::MAX] {
            let mut buffer = [0u8; 16];
            let result = fill_random_with(|_, _| status, &mut buffer);
            assert_eq!(
                result,
                Err(fidelogic_core::error::SystemError::EntropySourceFailed),
                "0以外の戻り値{status}の失敗扱いに成功。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_fill_random_with_empty_buffer_skips_host() {
        let mut calls = 0;
        let result = fill_random_with(
            |_, _| {
                calls += 1;
                1
            },
            &mut [],
        );
        assert_eq!(result, Ok(()), "空のバッファの処理に成功。");
        assert_eq!(calls, 0, "空のバッファでのホスト呼び出しの省略に成功。");
    }

    // 解放済みのアドレスを扱うケースは、確保の表を専有できる結合テストで確かめる。
    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_alloc_rejects_zero_and_oversized_length() {
        for len in [0usize, isize::MAX as usize, usize::MAX] {
            assert!(
                fidelogic_wasm_alloc(len).is_null(),
                "確保できない長さ{len}の拒否に成功。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_dealloc_rejects_pointer_not_from_alloc() {
        let success = WasmStatusCode::Success.as_u32();
        let invalid_pointer = WasmStatusCode::InvalidPointer.as_u32();
        let mut foreign = [0xA5u8; 8];
        // SAFETY: 渡すのは NULL と表に無いポインタだけで、どの要求もメモリに触れずに終わる。
        let release = |ptr: *mut u8, len: usize| unsafe { fidelogic_wasm_dealloc(ptr, len) };

        assert_eq!(
            release(core::ptr::null_mut(), 0),
            success,
            "NULLと長さ0の解放は何もせず成功。"
        );
        assert_eq!(
            release(core::ptr::null_mut(), 8),
            invalid_pointer,
            "NULLと0以外の長さの拒否に成功。"
        );
        assert_eq!(
            release(foreign.as_mut_ptr(), foreign.len()),
            invalid_pointer,
            "表に無いポインタの拒否に成功。"
        );
        assert_eq!(
            release(foreign.as_mut_ptr(), 0),
            invalid_pointer,
            "表に無いポインタと長さ0の拒否に成功。"
        );
        assert_eq!(foreign, [0xA5; 8], "拒否した領域の内容の保持に成功。");
    }

    #[test]
    fn test_wasm_status() {
        #[cfg(any(feature = "profile-lite", feature = "profile-vault"))]
        assert_eq!(fidelogic_wasm_status(), 1);
        #[cfg(all(not(feature = "profile-lite"), not(feature = "profile-vault")))]
        assert_eq!(fidelogic_wasm_status(), 0);
    }

    #[test]
    fn test_wasm_abi_version() {
        assert_eq!(fidelogic_wasm_abi_version(), 1, "C ABI の版の取得に成功。");
    }

    #[test]
    fn test_constant_time_eq_32() {
        let tag1 = [0x42u8; 32];
        let tag2 = [0x42u8; 32];
        let mut tag3 = [0x42u8; 32];
        tag3[31] = 0x43;
        let zero_tag = [0u8; 32];

        unsafe {
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(tag1.as_ptr(), tag2.as_ptr()),
                1
            );
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(tag1.as_ptr(), tag3.as_ptr()),
                0
            );
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(core::ptr::null(), tag1.as_ptr()),
                0,
                "a_ptrがNULLの場合は0を返却。"
            );
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(tag1.as_ptr(), core::ptr::null()),
                0,
                "b_ptrがNULLの場合は0を返却。"
            );
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(core::ptr::null(), core::ptr::null()),
                0,
                "両ポインタがNULLの場合も0を返却。"
            );
            assert_eq!(
                fidelogic_wasm_constant_time_eq_32(zero_tag.as_ptr(), core::ptr::null()),
                0,
                "ゼロ配列とNULLポインタの比較でも誤一致せず0を返却。"
            );
        }
    }

    #[test]
    fn test_header_parse() {
        let valid_header = [b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 42];
        let mut suite_id = 0u8;
        let mut epoch_id = 0u64;

        unsafe {
            let res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                &mut suite_id,
                &mut epoch_id,
            );
            assert_eq!(res, 0, "ヘッダーパースに成功。");
            assert_eq!(suite_id, 1, "暗号スイートIDの取得に成功。");
            assert_eq!(epoch_id, 42, "世代カウンターの取得に成功。");

            // 長さ不足(切り詰め入力)によるパースエラーの検証
            let invalid_res =
                fidelogic_wasm_header_parse(valid_header.as_ptr(), 5, &mut suite_id, &mut epoch_id);
            assert_eq!(
                invalid_res, 2,
                "長さ不足の切り詰め入力時はInvalidParameter(2)を返却。"
            );

            // isize::MAX 超過によるエラーの検証
            let overflow_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                usize::MAX,
                &mut suite_id,
                &mut epoch_id,
            );
            assert_eq!(overflow_res, 1, "isize::MAX超過時の検証エラーに成功。");

            // VAULT_HEADER_LEN を超えるバッファが渡された場合でも先頭14バイトのみで安全にパースされる検証
            let extended_buf = [
                b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 42, 0xFF, 0xFF,
            ];
            let extended_res = fidelogic_wasm_header_parse(
                extended_buf.as_ptr(),
                extended_buf.len(),
                &mut suite_id,
                &mut epoch_id,
            );
            assert_eq!(
                extended_res, 0,
                "先頭14バイトのみを参照したヘッダーパースに成功。"
            );
            assert_eq!(epoch_id, 42, "世代カウンターの取得に成功。");

            // 出力ポインタ同士の重複(エイリアシング)によるエラーの検証
            let mut overlap_buf = [0u8; 16];
            let overlap_suite_ptr = overlap_buf.as_mut_ptr();
            let overlap_epoch_ptr = overlap_buf.as_mut_ptr() as *mut u64;
            let overlap_out_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                overlap_suite_ptr,
                overlap_epoch_ptr,
            );
            assert_eq!(
                overlap_out_res, 1,
                "出力ポインタ同士が重複している場合はエラーコード1を返却。"
            );

            // 入力バッファと出力ポインタの重複によるエラーの検証
            let mut mutable_header = valid_header;
            let header_suite_overlap_res = fidelogic_wasm_header_parse(
                mutable_header.as_ptr(),
                mutable_header.len(),
                mutable_header.as_mut_ptr(),
                &mut epoch_id,
            );
            assert_eq!(
                header_suite_overlap_res, 1,
                "入力バッファとsuite_id出力領域が重複している場合はエラーコード1を返却。"
            );

            let header_epoch_overlap_res = fidelogic_wasm_header_parse(
                mutable_header.as_ptr(),
                mutable_header.len(),
                &mut suite_id,
                mutable_header.as_mut_ptr() as *mut u64,
            );
            assert_eq!(
                header_epoch_overlap_res, 1,
                "入力バッファとepoch_id出力領域が重複している場合はエラーコード1を返却。"
            );

            // アドレス空間ラップアラウンドによるエラーの検証
            let wraparound_header_res = fidelogic_wasm_header_parse(
                (usize::MAX - 5) as *const u8,
                14,
                &mut suite_id,
                &mut epoch_id,
            );
            assert_eq!(
                wraparound_header_res, 1,
                "ヘッダーアドレスがラップアラウンドする場合はエラーコード1を返却。"
            );

            let wraparound_suite_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                (usize::MAX - 5) as *mut u8,
                &mut epoch_id,
            );
            assert_eq!(
                wraparound_suite_res, 1,
                "suite_idポインタがラップアラウンドする場合はエラーコード1を返却。"
            );

            let wraparound_epoch_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                &mut suite_id,
                (usize::MAX - 5) as *mut u64,
            );
            assert_eq!(
                wraparound_epoch_res, 1,
                "epoch_idポインタがラップアラウンドする場合はエラーコード1を返却。"
            );

            // NULLポインタ引数に対するエラーの検証
            let null_header_res = fidelogic_wasm_header_parse(
                core::ptr::null(),
                valid_header.len(),
                &mut suite_id,
                &mut epoch_id,
            );
            assert_eq!(
                null_header_res, 1,
                "ヘッダーポインタNULL時にエラーコード1を返却。"
            );

            let null_suite_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                core::ptr::null_mut(),
                &mut epoch_id,
            );
            assert_eq!(
                null_suite_res, 1,
                "suite_id出力ポインタNULL時にエラーコード1を返却。"
            );

            let null_epoch_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                &mut suite_id,
                core::ptr::null_mut(),
            );
            assert_eq!(
                null_epoch_res, 1,
                "epoch_id出力ポインタNULL時にエラーコード1を返却。"
            );

            // 非アラインポインタへの epoch_id 書き込みが安全に動作することを検証する。
            #[repr(align(8))]
            struct AlignedBuf([u8; 16]);
            let mut unaligned_buf = AlignedBuf([0u8; 16]);
            let unaligned_suite_ptr = unaligned_buf.0.as_mut_ptr();
            let unaligned_epoch_ptr = unaligned_buf.0.as_mut_ptr().add(1) as *mut u64;
            let unaligned_res = fidelogic_wasm_header_parse(
                valid_header.as_ptr(),
                valid_header.len(),
                unaligned_suite_ptr,
                unaligned_epoch_ptr,
            );
            assert_eq!(unaligned_res, 0, "非アライン出力ポインタでのパースに成功。");
            assert_eq!(
                unaligned_buf.0[0], 1,
                "先頭1バイトの暗号スイートID書き込みに成功。"
            );
            assert_eq!(
                core::ptr::read_unaligned(unaligned_epoch_ptr),
                42,
                "非アラインアドレスへの世代カウンター書き込みに成功。"
            );
        }
    }

    #[test]
    fn test_slice_from_raw_parts_checked() {
        let mut buf = [1u8, 2, 3, 4, 5];

        unsafe {
            // len == 0 の場合は NULL ポインタでも安全に空スライスを返却
            let empty_res = slice_from_raw_parts_checked(core::ptr::null(), 0);
            assert_eq!(empty_res, Ok(&[][..]), "len=0時は空スライスの取得に成功。");

            let empty_mut_res = slice_from_raw_parts_mut_checked(core::ptr::null_mut(), 0);
            assert_eq!(
                empty_mut_res,
                Ok(&mut [][..]),
                "len=0時は可変空スライスの取得に成功。"
            );

            // len > 0 で NULL ポインタの場合はエラーコード1
            let null_res = slice_from_raw_parts_checked(core::ptr::null(), 1);
            assert_eq!(
                null_res,
                Err(WasmStatusCode::InvalidPointer),
                "NULLポインタ時はInvalidPointerを返却。"
            );

            let null_mut_res = slice_from_raw_parts_mut_checked(core::ptr::null_mut(), 1);
            assert_eq!(
                null_mut_res,
                Err(WasmStatusCode::InvalidPointer),
                "NULL可変ポインタ時はInvalidPointerを返却。"
            );

            // アドレス空間ラップアラウンド (ptr + len が usize::MAX を超える)
            let wrap_res = slice_from_raw_parts_checked((usize::MAX - 5) as *const u8, 10);
            assert_eq!(
                wrap_res,
                Err(WasmStatusCode::InvalidPointer),
                "アドレス空間ラップアラウンド時はInvalidPointerを返却。"
            );

            let wrap_mut_res = slice_from_raw_parts_mut_checked((usize::MAX - 5) as *mut u8, 10);
            assert_eq!(
                wrap_mut_res,
                Err(WasmStatusCode::InvalidPointer),
                "可変アドレス空間ラップアラウンド時はInvalidPointerを返却。"
            );

            // 終端アドレスが isize::MAX を超過する場合
            let isize_overflow_res = slice_from_raw_parts_checked(
                core::ptr::NonNull::<u8>::dangling().as_ptr(),
                isize::MAX as usize,
            );
            assert_eq!(
                isize_overflow_res,
                Err(WasmStatusCode::InvalidPointer),
                "isize::MAX超過時はInvalidPointerを返却。"
            );

            // 正常なバッファでのスライス取得
            let ok_res = slice_from_raw_parts_checked(buf.as_ptr(), buf.len());
            assert_eq!(ok_res, Ok(&buf[..]), "正常スライスの取得に成功。");

            let ok_mut_res = slice_from_raw_parts_mut_checked(buf.as_mut_ptr(), buf.len());
            assert_eq!(
                ok_mut_res,
                Ok(&mut [1u8, 2, 3, 4, 5][..]),
                "正常可変スライスの取得に成功。"
            );
        }
    }

    #[cfg(any(feature = "profile-lite", feature = "profile-vault"))]
    #[test]
    fn test_x25519_dh() {
        let priv_a = [0x01u8; 32];
        let pub_b =
            fidelogic_core::x25519_basepoint_mul(&fidelogic_core::SecretBytes::new([0x02u8; 32]));
        let mut shared = [0u8; 32];

        unsafe {
            let res = fidelogic_wasm_x25519_dh(
                priv_a.as_ptr(),
                pub_b.as_bytes().as_ptr(),
                shared.as_mut_ptr(),
            );
            assert_eq!(res, 0, "X25519 DH鍵共有に成功。");
            assert_ne!(shared, [0u8; 32], "非ゼロの共有秘密の導出に成功。");

            // 低位数点(全ゼロ公開鍵)による失敗時は、出力バッファの既存データがゼロ消去されることを検証する。
            let low_order_pub = [0u8; 32];
            shared.fill(0xAA);
            let fail_res = fidelogic_wasm_x25519_dh(
                priv_a.as_ptr(),
                low_order_pub.as_ptr(),
                shared.as_mut_ptr(),
            );
            assert_eq!(fail_res, 2, "低位数点検出時にエラーコード2を返却。");
            assert_eq!(
                shared, [0u8; 32],
                "X25519 DH失敗時に出力バッファがゼロ消去されたことを確認。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_kdf_derive_key() {
        let password = b"master-password";
        let salt = [0x5au8; 16];
        let mut derived_key = [0u8; 32];
        let mut expected_wasm_key = [0u8; 32];
        let mut fast_test_key = [0u8; 32];

        fidelogic_core::Argon2Params::for_wasm()
            .derive_key(password, &salt, &mut expected_wasm_key)
            .expect("本番Wasmパラメータでの期待値導出に成功。");
        fidelogic_core::Argon2Params::fast_test()
            .derive_key(password, &salt, &mut fast_test_key)
            .expect("テスト用パラメータでの比較値導出に成功。");

        unsafe {
            let res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                salt.len(),
                derived_key.as_mut_ptr(),
                derived_key.len(),
            );
            assert_eq!(res, 0, "Argon2id鍵導出に成功。");
            assert_ne!(derived_key, [0u8; 32], "非ゼロ鍵の導出に成功。");
            assert_eq!(
                derived_key, expected_wasm_key,
                "Wasm本番用パラメータ(Argon2Params::for_wasm)の出力と一致。"
            );
            assert_ne!(
                derived_key, fast_test_key,
                "テスト用極小パラメータ(FAST_TEST_*)ではないことを確認。"
            );

            // 不正な出力長(out_len = 0)に対するパラメータ検証エラー(戻り値2)を確認。
            let invalid_res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                salt.len(),
                derived_key.as_mut_ptr(),
                0,
            );
            assert_eq!(invalid_res, 2, "不正な出力長に対してエラーコード2を返却。");

            // 空パスワード(password_ptr = NULL, password_len = 0)の許容と鍵導出成功を検証。
            let mut empty_pw_key = [0u8; 32];
            let empty_pw_res = fidelogic_wasm_kdf_derive_key(
                core::ptr::null(),
                0,
                salt.as_ptr(),
                salt.len(),
                empty_pw_key.as_mut_ptr(),
                empty_pw_key.len(),
            );
            assert_eq!(empty_pw_res, 0, "空パスワード(NULL, 0)での鍵導出に成功。");
            assert_ne!(
                empty_pw_key, [0u8; 32],
                "空パスワードからの非ゼロ鍵導出に成功。"
            );

            // isize::MAX 超過ポインタ・長さ引数のエラーコード1返却を検証。
            let overflow_pw_res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                usize::MAX,
                salt.as_ptr(),
                salt.len(),
                derived_key.as_mut_ptr(),
                derived_key.len(),
            );
            assert_eq!(
                overflow_pw_res, 1,
                "password_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            let overflow_salt_res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                usize::MAX,
                derived_key.as_mut_ptr(),
                derived_key.len(),
            );
            assert_eq!(
                overflow_salt_res, 1,
                "salt_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            let overflow_out_res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                salt.len(),
                derived_key.as_mut_ptr(),
                usize::MAX,
            );
            assert_eq!(
                overflow_out_res, 1,
                "out_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            // 不正な出力長(out_len = 3: RFC 9106最小出力長4バイト未満)での事前検証失敗時に、
            // 出力バッファの既存データがゼロ消去されることを検証。
            let mut dirty_buf = [0xBBu8; 3];
            let invalid_len_res = fidelogic_wasm_kdf_derive_key(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                salt.len(),
                dirty_buf.as_mut_ptr(),
                dirty_buf.len(),
            );
            assert_eq!(
                invalid_len_res, 2,
                "不正な出力長に対してエラーコード2を返却。"
            );
            assert_eq!(
                dirty_buf, [0u8; 3],
                "KDF事前検証失敗時に出力バッファがゼロ消去されたことを確認。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_vault_encrypt_decrypt() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 24]; // XChaCha20Poly1305 ノンス
        let aad = b"authenticated-aad";
        let original_data = b"secret-payload-data";
        let mut buffer = original_data.to_vec();
        let mut tag = [0u8; 16];

        unsafe {
            // 暗号化
            let enc_res = fidelogic_wasm_vault_encrypt(
                1, // XChaCha20Poly1305
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                tag.as_mut_ptr(),
            );
            assert_eq!(enc_res, 0, "Vault暗号化に成功。");
            assert_ne!(
                buffer.as_slice(),
                original_data,
                "平文が暗号文に上書きされたことを確認。"
            );

            // 復号
            let dec_res = fidelogic_wasm_vault_decrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                tag.as_ptr(),
            );
            assert_eq!(dec_res, 0, "Vault復号に成功。");
            assert_eq!(buffer.as_slice(), original_data, "平文の復元に成功。");

            // aad_len > 0 かつ aad_ptr == NULL はサイレント脱落させず引数エラー(1)で拒絶する。
            let mut untouched_buf = original_data.to_vec();
            let mut untouched_tag = [0u8; 16];
            let null_aad_enc_res = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                aad.len(),
                untouched_buf.as_mut_ptr(),
                untouched_buf.len(),
                untouched_tag.as_mut_ptr(),
            );
            assert_eq!(
                null_aad_enc_res, 1,
                "aad_len > 0 かつ aad_ptr == NULL の暗号化は引数エラー1を返却。"
            );
            assert_eq!(
                untouched_buf.as_slice(),
                original_data,
                "暗号化エラー時はデータバッファを変更しないことを確認。"
            );
            assert_eq!(
                untouched_tag, [0u8; 16],
                "暗号化エラー時は出力タグバッファを変更しないことを確認。"
            );

            // isize::MAX 超過時の引数エラー検証 (nonce_len, aad_len, data_len)
            let overflow_nonce_res = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                usize::MAX,
                aad.as_ptr(),
                aad.len(),
                untouched_buf.as_mut_ptr(),
                untouched_buf.len(),
                untouched_tag.as_mut_ptr(),
            );
            assert_eq!(
                overflow_nonce_res, 1,
                "nonce_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            let overflow_aad_res = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                usize::MAX,
                untouched_buf.as_mut_ptr(),
                untouched_buf.len(),
                untouched_tag.as_mut_ptr(),
            );
            assert_eq!(
                overflow_aad_res, 1,
                "aad_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            let overflow_data_res = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                untouched_buf.as_mut_ptr(),
                usize::MAX,
                untouched_tag.as_mut_ptr(),
            );
            assert_eq!(
                overflow_data_res, 1,
                "data_len が isize::MAX 超過時にエラーコード1を返却。"
            );

            let null_aad_dec_res = fidelogic_wasm_vault_decrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                aad.len(),
                untouched_buf.as_mut_ptr(),
                untouched_buf.len(),
                tag.as_ptr(),
            );
            assert_eq!(
                null_aad_dec_res, 1,
                "aad_len > 0 かつ aad_ptr == NULL の復号は引数エラー1を返却。"
            );
            assert_eq!(
                untouched_buf.as_slice(),
                original_data,
                "復号の引数エラー時はデータバッファを変更しないことを確認。"
            );

            // aad_len == 0 かつ aad_ptr == NULL は空AADとして正常に往復できることを確認する。
            let mut empty_aad_buf = original_data.to_vec();
            let mut empty_aad_tag = [0u8; 16];
            let empty_aad_enc_res = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                empty_aad_buf.as_mut_ptr(),
                empty_aad_buf.len(),
                empty_aad_tag.as_mut_ptr(),
            );
            assert_eq!(empty_aad_enc_res, 0, "空AAD(NULL, 0)での暗号化に成功。");
            let empty_aad_dec_res = fidelogic_wasm_vault_decrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                core::ptr::null(),
                0,
                empty_aad_buf.as_mut_ptr(),
                empty_aad_buf.len(),
                empty_aad_tag.as_ptr(),
            );
            assert_eq!(empty_aad_dec_res, 0, "空AAD(NULL, 0)での復号に成功。");
            assert_eq!(
                empty_aad_buf.as_slice(),
                original_data,
                "空AAD往復後の平文復元に成功。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_vault_deserialize_rejects_unsupported_version() {
        let mut vault = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
        ];
        for version in (u8::MIN..=u8::MAX).filter(|&version| version != 1) {
            vault[4] = version;
            // SAFETY: ポインタと長さは、生存している配列の全体を指す。
            let res = unsafe { fidelogic_wasm_vault_deserialize(vault.as_ptr(), vault.len()) };
            assert_eq!(
                res,
                WasmStatusCode::UnsupportedVersion.as_u32(),
                "バージョン {version} の拒否に失敗。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_vault_deserialize() {
        let header = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
        ];

        unsafe {
            let res = fidelogic_wasm_vault_deserialize(header.as_ptr(), header.len());
            assert_eq!(res, 0, "Vaultデシリアライズに成功。");

            // 未消費残余バイト(trailing garbage)が存在する場合はエラーコード3を返却することを検証。
            let mut trailing_garbage = header.to_vec();
            trailing_garbage.push(0xFF);
            let garbage_res =
                fidelogic_wasm_vault_deserialize(trailing_garbage.as_ptr(), trailing_garbage.len());
            assert_eq!(
                garbage_res, 3,
                "未消費残余バイトが存在する場合はエラーコード3を返却。"
            );

            let null_res = fidelogic_wasm_vault_deserialize(core::ptr::null(), header.len());
            assert_eq!(null_res, 1, "NULLポインタ指定時に引数エラー1を返却。");

            let empty_res = fidelogic_wasm_vault_deserialize(header.as_ptr(), 0);
            assert_eq!(empty_res, 1, "長さ0指定時に引数エラー1を返却。");

            let overflow_res = fidelogic_wasm_vault_deserialize(header.as_ptr(), usize::MAX);
            assert_eq!(overflow_res, 1, "isize::MAX超過時に引数エラー1を返却。");

            let invalid_res = fidelogic_wasm_vault_deserialize(header.as_ptr(), 4);
            assert_eq!(invalid_res, 3, "不正Vaultバイト列に対してエラー3を返却。");
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_size_anchor() {
        let header = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0,
        ];

        unsafe {
            let res = fidelogic_wasm_size_anchor(header.as_ptr(), header.len());
            assert_eq!(res, 0, "サイズ計測アンカーの往復処理に成功。");

            let overflow_res = fidelogic_wasm_size_anchor(header.as_ptr(), usize::MAX);
            assert_eq!(
                overflow_res, 1,
                "isize::MAX超過時にサイズアンカーでエラーコード1を返却。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_dummy_slot_eval_test_export() {
        let aad = b"wasm_vault_aad_for_test";
        unsafe {
            let res = fidelogic_wasm_dummy_slot_eval_test(aad.as_ptr(), aad.len());
            assert_eq!(
                res, 6,
                "ダミー暗号演算パイプライン (1+2+3=6 ops) の実行に成功。"
            );

            let null_res = fidelogic_wasm_dummy_slot_eval_test(core::ptr::null(), 0);
            assert_eq!(
                null_res, 6,
                "空AAD指定でのダミー暗号演算パイプライン実行に成功。"
            );

            let overflow_res = fidelogic_wasm_dummy_slot_eval_test(aad.as_ptr(), usize::MAX);
            assert_eq!(
                overflow_res, 6,
                "isize::MAX超過時に空AADへ安全にフォールバックして実行に成功。"
            );
        }
    }

    #[cfg(any(test, feature = "ci-inspection"))]
    #[test]
    fn test_zeroize_test_export() {
        let mut buf = [0x55u8; 16];
        unsafe {
            fidelogic_wasm_zeroize_test(buf.as_mut_ptr(), buf.len());
            assert_eq!(buf, [0u8; 16], "指定バッファのゼロ消去に成功。");

            // NULLポインタや長さ0、isize::MAX超過時に未定義動作を起こさず安全にリターンすることを検証。
            fidelogic_wasm_zeroize_test(core::ptr::null_mut(), 16);
            fidelogic_wasm_zeroize_test(buf.as_mut_ptr(), 0);
            fidelogic_wasm_zeroize_test(buf.as_mut_ptr(), usize::MAX);
        }
    }

    #[test]
    fn test_ranges_overlap() {
        let buf = [0u8; 64];
        let p = buf.as_ptr();

        // 完全に分離している区間
        assert!(
            !ranges_overlap(p, 10, unsafe { p.add(10) }, 10),
            "隣接する区間は重複なし。"
        );
        assert!(
            !ranges_overlap(p, 10, unsafe { p.add(20) }, 10),
            "離れた区間は重複なし。"
        );

        // 一部重複している区間
        assert!(
            ranges_overlap(p, 15, unsafe { p.add(10) }, 10),
            "前方と後方が一部重複。"
        );
        assert!(
            ranges_overlap(unsafe { p.add(10) }, 10, p, 15),
            "後方と前方が一部重複。"
        );

        // 包含関係にある区間
        assert!(
            ranges_overlap(p, 30, unsafe { p.add(10) }, 10),
            "包含関係にある区間の重複検出。"
        );
        assert!(
            ranges_overlap(unsafe { p.add(10) }, 10, p, 30),
            "被包含関係にある区間の重複検出。"
        );

        // 同一区間
        assert!(
            ranges_overlap(p, 10, p, 10),
            "完全に同一のアドレス・長さでの重複検出。"
        );

        // 長さ0の場合は重複しない
        assert!(!ranges_overlap(p, 0, p, 10), "長さ0の区間は重複なし。");
        assert!(!ranges_overlap(p, 10, p, 0), "長さ0の区間は重複なし。");
        assert!(!ranges_overlap(p, 0, p, 0), "両方長さ0の区間は重複なし。");

        // saturating_add によるオーバーフロー耐性
        assert!(
            !ranges_overlap(p, 10, (usize::MAX - 5) as *const u8, 10),
            "usize::MAX境界付近の区間でもパニックせず重複なしを判定。"
        );
    }

    #[cfg(any(feature = "profile-lite", feature = "profile-vault"))]
    #[test]
    fn test_x25519_dh_aliasing() {
        let priv_a = [0x01u8; 32];
        let pub_b =
            fidelogic_core::x25519_basepoint_mul(&fidelogic_core::SecretBytes::new([0x02u8; 32]));
        let mut shared = [0u8; 32];

        unsafe {
            // secret_key と out_shared が重複している場合
            let res_secret_overlap = fidelogic_wasm_x25519_dh(
                shared.as_ptr(),
                pub_b.as_bytes().as_ptr(),
                shared.as_mut_ptr(),
            );
            assert_eq!(
                res_secret_overlap, 1,
                "秘密鍵と出力領域が重複している場合はエラーコード1を返却。"
            );

            // public_key と out_shared が重複している場合
            let res_public_overlap =
                fidelogic_wasm_x25519_dh(priv_a.as_ptr(), shared.as_ptr(), shared.as_mut_ptr());
            assert_eq!(
                res_public_overlap, 1,
                "公開鍵と出力領域が重複している場合はエラーコード1を返却。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_kdf_derive_key_aliasing() {
        let mut buf = [0x42u8; 64];

        unsafe {
            // password と out が重複している場合
            let res_pw = fidelogic_wasm_kdf_derive_key(
                buf.as_ptr(),
                32,
                buf.as_ptr().add(48),
                16,
                buf.as_mut_ptr().add(16),
                32,
            );
            assert_eq!(
                res_pw, 1,
                "パスワードと出力領域が重複している場合はエラーコード1を返却。"
            );

            // salt と out が重複している場合
            let res_salt = fidelogic_wasm_kdf_derive_key(
                buf.as_ptr(),
                16,
                buf.as_ptr().add(20),
                16,
                buf.as_mut_ptr().add(16),
                32,
            );
            assert_eq!(
                res_salt, 1,
                "ソルトと出力領域が重複している場合はエラーコード1を返却。"
            );
        }
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_vault_encrypt_decrypt_aliasing() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 24];
        let aad = b"test-aad";
        let mut buffer = b"test-data-payload-longer-chunk".to_vec();
        let mut tag = [0u8; 16];

        unsafe {
            // encrypt: data と key の重複
            let res_key_overlap = fidelogic_wasm_vault_encrypt(
                1,
                buffer.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                tag.as_mut_ptr(),
            );
            assert_eq!(
                res_key_overlap, 1,
                "データ領域と鍵領域が重複している暗号化はエラーコード1を返却。"
            );

            // encrypt: data と nonce の重複
            let res_nonce_overlap = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                buffer.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                tag.as_mut_ptr(),
            );
            assert_eq!(
                res_nonce_overlap, 1,
                "データ領域とノンス領域が重複している暗号化はエラーコード1を返却。"
            );

            // encrypt: tag_out と data の重複
            let res_tag_data_overlap = fidelogic_wasm_vault_encrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                buffer.as_mut_ptr(),
            );
            assert_eq!(
                res_tag_data_overlap, 1,
                "データ領域と出力タグ領域が重複している暗号化はエラーコード1を返却。"
            );

            // decrypt: data と tag の重複
            let res_dec_tag_overlap = fidelogic_wasm_vault_decrypt(
                1,
                key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                buffer.as_ptr(),
            );
            assert_eq!(
                res_dec_tag_overlap, 1,
                "データ領域とタグ領域が重複している復号はエラーコード1を返却。"
            );
        }
    }
}

/// エントリの操作のエクスポートの本体を、テスト専用の表と乱数源で確かめる単体テスト。
#[cfg(all(test, feature = "profile-vault"))]
mod entry_export_tests {
    use super::*;
    use alloc::vec::Vec;
    use fidelogic_core::error::SystemError;
    use fidelogic_core::{Argon2Params, load_vault};

    type Table = exclusive::TryLock<session::SessionTable>;

    const PASSWORD: &[u8] = b"password";
    /// 乱数が全ビット 0 のリカバリーコードの正準形。
    const CODE: &[u8; 30] = b"FL0000000000000000000000000014";
    /// タイトルを `new` にする入力。
    const FIELDS: [u8; 5] = [1, 3, b'n', b'e', b'w'];

    const SUCCESS: u32 = WasmStatusCode::Success as u32;
    const INVALID_POINTER: u32 = WasmStatusCode::InvalidPointer as u32;
    const INVALID_PARAMETER: u32 = WasmStatusCode::InvalidParameter as u32;
    const INVALID_STATE: u32 = WasmStatusCode::InvalidState as u32;
    const ROLLBACK: u32 = WasmStatusCode::RollbackDetected as u32;
    const SYSTEM_ERROR: u32 = WasmStatusCode::SystemError as u32;

    /// 呼び出しのたびに異なる値で埋める乱数源。呼び出しの回数を `calls` に数える。
    fn source(calls: &mut u8) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> + '_ {
        move |destination| {
            *calls = calls.wrapping_add(1);
            destination.fill(*calls);
            Ok(())
        }
    }

    fn failing(_: &mut [u8]) -> Result<(), SystemError> {
        Err(SystemError::EntropySourceFailed)
    }

    /// 空の Vault (世代 1) を開いて解錠した、テスト専用の表とハンドル。
    fn unlocked_table() -> (Table, u32) {
        let mut calls = 0;
        let Ok(vault) = fidelogic_core::create_vault(
            PASSWORD,
            CODE,
            &Argon2Params::fast_test(),
            source(&mut calls),
        ) else {
            panic!("Vault の作成に失敗。");
        };
        let table = Table::new(session::SessionTable::new());
        let handle = with_table(&table, |sessions| {
            let handle = session::open(sessions, &vault)?;
            session::unlock_with_password(sessions, handle, PASSWORD)?;
            Ok(handle.as_raw())
        });
        match handle {
            Ok(handle) => (table, handle),
            Err(code) => panic!("解錠に失敗: {code:?}"),
        }
    }

    /// 表が保持するエントリの一覧のバイト列。
    fn listed(table: &Table, handle: u32) -> Vec<u8> {
        let handle = handle_table::SessionHandle::from_raw(handle);
        match with_table(table, |sessions| entries::list(sessions, handle)) {
            Ok(list) => list.as_slice().to_vec(),
            Err(code) => panic!("一覧の取得に失敗: {code:?}"),
        }
    }

    /// 追加または更新を呼び、状態コードと、出力された識別子を返す。出力先は目印の値で初期化する。
    fn upsert(
        table: &Table,
        handle: u32,
        entry_id: &[u8],
        fields: &mut [u8],
        fill: impl FnMut(&mut [u8]) -> Result<(), SystemError>,
    ) -> (u32, [u8; ENTRY_ID_LEN]) {
        let mut out = [0xEE; ENTRY_ID_LEN];
        // SAFETY: `entry_id` と `out` は有効な領域で、`fields` とも重ならない。
        let status = unsafe {
            vault_upsert_with(
                table,
                handle,
                (entry_id.as_ptr(), entry_id.len()),
                fields,
                7,
                &mut out,
                fill,
            )
        };
        (status, out)
    }

    fn delete(
        table: &Table,
        handle: u32,
        entry_id: &[u8],
        fill: impl FnMut(&mut [u8]) -> Result<(), SystemError>,
    ) -> u32 {
        // SAFETY: `entry_id` は有効な領域である。
        unsafe { vault_delete_with(table, handle, (entry_id.as_ptr(), entry_id.len()), fill) }
    }

    /// 保存を呼び、状態コードと出力を返す。出力先は目印の値で初期化する。
    fn seal(
        table: &Table,
        handle: u32,
        expected_epoch: u64,
        fill: impl FnMut(&mut [u8]) -> Result<(), SystemError>,
    ) -> (u32, HostBuffer) {
        let mut out = HostBuffer {
            ptr: core::ptr::dangling_mut(),
            len: usize::MAX,
        };
        // SAFETY: `out` は有効な `HostBuffer` の領域である。
        let status = unsafe { vault_seal_with(table, handle, expected_epoch, &mut out, fill) };
        (status, out)
    }

    fn is_cleared(buffer: &[u8]) -> bool {
        buffer.iter().all(|&byte| byte == 0)
    }

    #[test]
    fn test_upsert_export_adds_then_updates_entry() {
        let (table, handle) = unlocked_table();
        let mut calls = 100;
        let mut fields = FIELDS;
        let (status, added) = upsert(&table, handle, &[], &mut fields, source(&mut calls));
        assert_eq!(status, SUCCESS, "追加に失敗。");
        assert!(is_cleared(&fields), "追加の入力の消去に失敗。");
        // 識別子は、最初に読んだ乱数である。
        assert_eq!(added, [101; ENTRY_ID_LEN], "識別子の出力に失敗。");

        let mut fields = [1, 2, b'u', b'p'];
        let (status, updated) = upsert(&table, handle, &added, &mut fields, source(&mut calls));
        assert_eq!((status, updated), (SUCCESS, added), "更新に失敗。");
        assert!(is_cleared(&fields), "更新の入力の消去に失敗。");
        let list = listed(&table, handle);
        assert_eq!(&list[..4], &[0, 0, 0, 1], "件数の確認に失敗。");
        assert!(
            list.windows(4).any(|window| window == [1, 2, b'u', b'p']),
            "更新したタイトルの確認に失敗。"
        );
    }

    #[test]
    fn test_upsert_export_clears_fields_and_output_on_failure() {
        let (table, handle) = unlocked_table();
        let unknown = [0xDD; ENTRY_ID_LEN];
        let before = listed(&table, handle);
        let check = |name: &str, (status, out): (u32, [u8; ENTRY_ID_LEN]), expected: u32| {
            assert_eq!(status, expected, "{name}: 状態コードの検証に失敗。");
            assert_eq!(out, [0; ENTRY_ID_LEN], "{name}: 出力の初期化に失敗。");
        };
        let mut calls = 0;

        let mut fields = [9, 1, b'x'];
        check(
            "受け付けないタグ",
            upsert(&table, handle, &[], &mut fields, source(&mut calls)),
            INVALID_PARAMETER,
        );
        assert!(
            is_cleared(&fields),
            "受け付けないタグでの入力の消去に失敗。"
        );

        let mut fields = FIELDS;
        check(
            "存在しないエントリ",
            upsert(&table, handle, &unknown, &mut fields, source(&mut calls)),
            INVALID_PARAMETER,
        );
        assert!(
            is_cleared(&fields),
            "存在しないエントリでの入力の消去に失敗。"
        );

        let mut fields = FIELDS;
        check(
            "乱数の失敗",
            upsert(&table, handle, &[], &mut fields, failing),
            SYSTEM_ERROR,
        );
        assert!(is_cleared(&fields), "乱数の失敗での入力の消去に失敗。");

        let mut fields = FIELDS;
        {
            let _busy = table.try_lock();
            check(
                "使用中の表",
                upsert(&table, handle, &[], &mut fields, source(&mut calls)),
                INVALID_STATE,
            );
        }
        assert!(is_cleared(&fields), "使用中の表での入力の消去に失敗。");

        let mut fields = FIELDS;
        let mut out = [0xEE; ENTRY_ID_LEN];
        // SAFETY: 長さが 0 でない NULL は、領域を読まずに拒否される。
        let status = unsafe {
            vault_upsert_with(
                &table,
                handle,
                (core::ptr::null(), ENTRY_ID_LEN),
                &mut fields,
                7,
                &mut out,
                source(&mut calls),
            )
        };
        check("NULL の識別子", (status, out), INVALID_POINTER);
        assert!(is_cleared(&fields), "NULL の識別子での入力の消去に失敗。");

        assert_eq!(
            listed(&table, handle),
            before,
            "失敗の後の内容の保持に失敗。"
        );
        assert_eq!(
            with_table(&table, |sessions| sessions
                .lock(handle_table::SessionHandle::from_raw(handle))),
            Ok(()),
            "施錠に失敗。"
        );
        let mut fields = FIELDS;
        check(
            "施錠状態",
            upsert(&table, handle, &[], &mut fields, source(&mut calls)),
            INVALID_STATE,
        );
        assert!(is_cleared(&fields), "施錠状態での入力の消去に失敗。");
        assert_eq!(
            calls, 0,
            "失敗した呼び出しで乱数を読まないことの確認に失敗。"
        );
    }

    #[test]
    fn test_upsert_export_rejects_invalid_and_overlapping_regions() {
        let (table, handle) = unlocked_table();
        let before = listed(&table, handle);
        // 1 つの領域に、入力 (先頭 16 バイト)、識別子、出力先を重ねて置く。
        let mut storage = [0u8; 64];
        let base = storage.as_mut_ptr();
        let fields_len = 16;
        let outside = [0u8; ENTRY_ID_LEN];
        let mut separate = [0xEE; ENTRY_ID_LEN];
        let separate_ptr: *mut [u8; ENTRY_ID_LEN] = &mut separate;
        let at = |offset: usize| base.wrapping_add(offset);
        let cases: [(&str, (*const u8, usize), *mut [u8; ENTRY_ID_LEN]); 4] = [
            (
                "NULL の出力先",
                (outside.as_ptr(), 0),
                core::ptr::null_mut(),
            ),
            ("入力と重なる出力先", (outside.as_ptr(), 0), at(8).cast()),
            (
                "識別子と重なる出力先",
                (at(32).cast_const(), ENTRY_ID_LEN),
                at(40).cast(),
            ),
            (
                "入力と重なる識別子",
                (at(8).cast_const(), ENTRY_ID_LEN),
                separate_ptr,
            ),
        ];
        for (name, entry_id, out) in cases {
            // SAFETY: `at(0)` からの `fields_len` バイトは `storage` の内側にあり、他の参照は無い。
            let fields = unsafe { core::slice::from_raw_parts_mut(at(0), fields_len) };
            fields.fill(0xAA);
            let mut calls = 0;
            // SAFETY: 検証に通る領域は、どれも有効な配列を指す。
            let status = unsafe {
                vault_upsert_with(&table, handle, entry_id, fields, 7, out, source(&mut calls))
            };
            assert_eq!(status, INVALID_POINTER, "{name}: 拒否に失敗。");
            assert!(is_cleared(fields), "{name}: 入力の消去に失敗。");
            assert_eq!(calls, 0, "{name}: 乱数を読まないことの確認に失敗。");
        }
        assert_eq!(
            separate, [0xEE; ENTRY_ID_LEN],
            "拒否した出力先の保持に失敗。"
        );
        assert_eq!(
            listed(&table, handle),
            before,
            "拒否の後の内容の保持に失敗。"
        );
    }

    #[test]
    fn test_delete_export_reports_status() {
        let (table, handle) = unlocked_table();
        let mut calls = 0;
        let mut fields = FIELDS;
        let (_, added) = upsert(&table, handle, &[], &mut fields, source(&mut calls));
        assert_eq!(
            delete(&table, handle, &added, failing),
            SYSTEM_ERROR,
            "乱数の失敗の報告に失敗。"
        );
        // SAFETY: 長さが 0 でない NULL は、領域を読まずに拒否される。
        let null = unsafe {
            vault_delete_with(
                &table,
                handle,
                (core::ptr::null(), ENTRY_ID_LEN),
                source(&mut calls),
            )
        };
        assert_eq!(null, INVALID_POINTER, "NULL の識別子の拒否に失敗。");
        {
            let _busy = table.try_lock();
            assert_eq!(
                delete(&table, handle, &added, source(&mut calls)),
                INVALID_STATE,
                "使用中の表の拒否に失敗。"
            );
        }
        assert_eq!(
            delete(&table, handle, &added, source(&mut calls)),
            SUCCESS,
            "削除に失敗。"
        );
        assert_eq!(
            listed(&table, handle),
            [0, 0, 0, 0],
            "削除の結果の確認に失敗。"
        );
        assert_eq!(
            delete(&table, handle, &added, source(&mut calls)),
            INVALID_PARAMETER,
            "削除したエントリの拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_export_returns_next_epoch() {
        let (table, handle) = unlocked_table();
        let mut calls = 0;
        let (status, out) = seal(&table, handle, 1, source(&mut calls));
        assert_eq!(status, SUCCESS, "保存に失敗。");
        // SAFETY: 成功した保存が `fidelogic_wasm_alloc` で確保し、`len` バイトを書いた領域である。
        let bytes = unsafe { core::slice::from_raw_parts(out.ptr, out.len) }.to_vec();
        // SAFETY: `out` は確保と同じポインタと長さで、以後は使わない。
        let released = unsafe { fidelogic_wasm_dealloc(out.ptr, out.len) };
        assert_eq!(released, SUCCESS, "出力の解放に失敗。");
        let Ok(vault) = load_vault(&bytes) else {
            panic!("出力の解析に失敗。");
        };
        assert_eq!(vault.header.epoch_id, 2, "世代の確認に失敗。");

        for (name, expected_epoch, expected) in
            [("古い世代", 1, ROLLBACK), ("先の世代", 3, ROLLBACK)]
        {
            let (status, out) = seal(&table, handle, expected_epoch, source(&mut calls));
            assert_eq!(status, expected, "{name}の拒否に失敗。");
            assert_eq!(out, HostBuffer::EMPTY, "{name}の出力の初期化に失敗。");
        }
        let (status, out) = seal(&table, handle, 2, failing);
        assert_eq!(
            (status, out),
            (SYSTEM_ERROR, HostBuffer::EMPTY),
            "乱数の失敗の報告に失敗。"
        );
        let _busy = table.try_lock();
        let (status, out) = seal(&table, handle, 2, source(&mut calls));
        assert_eq!(
            (status, out),
            (INVALID_STATE, HostBuffer::EMPTY),
            "使用中の表の拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_export_validates_output_pointer() {
        let (table, handle) = unlocked_table();
        let before = listed(&table, handle);
        let mut outputs = [HostBuffer::EMPTY; 2];
        let misaligned = outputs
            .as_mut_ptr()
            .cast::<u8>()
            .wrapping_add(1)
            .cast::<HostBuffer>();
        for (name, out) in [
            ("NULL", core::ptr::null_mut()),
            ("整列していない", misaligned),
        ] {
            let mut calls = 0;
            // SAFETY: 検証に失敗する出力先には書き込まない。
            let status = unsafe { vault_seal_with(&table, handle, 1, out, source(&mut calls)) };
            assert_eq!(status, INVALID_POINTER, "{name}出力先の拒否に失敗。");
            assert_eq!(calls, 0, "{name}出力先で乱数を読まないことの確認に失敗。");
        }
        assert_eq!(
            listed(&table, handle),
            before,
            "拒否の後の内容の保持に失敗。"
        );
        let mut calls = 0;
        let (status, out) = seal(&table, handle, 1, source(&mut calls));
        assert_eq!(status, SUCCESS, "拒否の後の同じ世代での保存に失敗。");
        // SAFETY: `out` は確保と同じポインタと長さで、以後は使わない。
        let released = unsafe { fidelogic_wasm_dealloc(out.ptr, out.len) };
        assert_eq!(released, SUCCESS, "出力の解放に失敗。");
    }
}

/// Vault の作成とセッションの表の排他を、乱数源を差し替えて確かめる単体テスト。
///
/// セッションの表を使うエクスポートは静的な表を共有するため、`tests/vault_session.rs` で直列に確かめる。
/// ここで静的な表に触れるのは、使用中の拒否を確かめる 1 件だけである。
#[cfg(all(test, feature = "profile-vault"))]
mod session_export_tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use fidelogic_core::Argon2Params;
    use fidelogic_core::error::SystemError;
    use fidelogic_core::recovery_code::GROUPED_RECOVERY_CODE_LEN;

    /// 正準化で `"Passwörd"` (NFC) になる、分解済み (NFD) の入力。
    const NFD_PASSWORD: &[u8] = "Passwo\u{308}rd".as_bytes();

    /// 要求の順に 1, 2, 3, ... で埋める乱数源。
    fn sequential_source() -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        let mut count = 0u8;
        move |destination| {
            count = count.wrapping_add(1);
            destination.fill(count);
            Ok(())
        }
    }

    /// `buffer` が指す領域を複写して読む。
    fn read_host_buffer(buffer: HostBuffer) -> Vec<u8> {
        // SAFETY: 成功した作成が `fidelogic_wasm_alloc` で確保し、`len` バイトを書いた領域である。
        unsafe { core::slice::from_raw_parts(buffer.ptr, buffer.len) }.to_vec()
    }

    /// `buffer` を解放し、状態コードを返す。
    fn release(buffer: HostBuffer) -> u32 {
        // SAFETY: `buffer` は `fidelogic_wasm_alloc` の確保と同じポインタと長さで、以後は使わない。
        unsafe { fidelogic_wasm_dealloc(buffer.ptr, buffer.len) }
    }

    /// 作成を呼び、状態コードと 2 つの出力を返す。
    fn create(
        password: &mut [u8],
        fill: impl FnMut(&mut [u8]) -> Result<(), SystemError>,
    ) -> (WasmStatusCode, HostBuffer, HostBuffer) {
        let marker = HostBuffer {
            ptr: core::ptr::dangling_mut(),
            len: usize::MAX,
        };
        let mut vault_out = marker;
        let mut code_out = marker;
        // SAFETY: 出力先はどちらも有効な `HostBuffer` の領域である。
        let status = unsafe {
            vault_create_with(
                password,
                &mut vault_out,
                &mut code_out,
                &Argon2Params::fast_test(),
                fill,
            )
        };
        (status, vault_out, code_out)
    }

    #[test]
    fn test_create_returns_vault_that_unlocks_with_returned_code() -> Result<(), String> {
        let mut password = NFD_PASSWORD.to_vec();
        let (status, vault_out, code_out) = create(&mut password, sequential_source());
        assert_eq!(status, WasmStatusCode::Success, "作成に失敗。");
        assert!(
            password.iter().all(|&byte| byte == 0),
            "パスワードの消去に失敗。"
        );
        assert_eq!(
            code_out.len, GROUPED_RECOVERY_CODE_LEN,
            "コードの長さの検証に失敗。"
        );

        let vault_bytes = read_host_buffer(vault_out);
        let code = read_host_buffer(code_out);
        assert_eq!(release(vault_out), 0, "Vault の出力の解放に失敗。");
        assert_eq!(release(code_out), 0, "コードの出力の解放に失敗。");

        let mut table = session::SessionTable::new();
        let first = session::open(&mut table, &vault_bytes).map_err(|code| format!("{code:?}"))?;
        let second = session::open(&mut table, &vault_bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            session::unlock_with_password(&mut table, first, "Passwörd".as_bytes()),
            Ok(()),
            "パスワードによる解錠に失敗。"
        );
        assert_eq!(
            session::unlock_with_recovery_code(&mut table, second, &code),
            Ok(()),
            "返したコードによる解錠に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_create_rejects_password_without_reading_randomness() {
        let mut requests = 0usize;
        let mut password = vec![b'a', 0xFF, b'b'];
        let (status, vault_out, code_out) = create(&mut password, |_| {
            requests += 1;
            Ok(())
        });
        assert_eq!(
            status,
            WasmStatusCode::InvalidParameter,
            "不正なパスワードの拒否に失敗。"
        );
        assert_eq!(requests, 0, "拒否の前の乱数の取得の抑止に失敗。");
        assert!(
            password.iter().all(|&byte| byte == 0),
            "パスワードの消去に失敗。"
        );
        assert_eq!(
            (vault_out, code_out),
            (HostBuffer::EMPTY, HostBuffer::EMPTY),
            "出力の初期化に失敗。"
        );
    }

    #[test]
    fn test_create_reports_entropy_failure_with_empty_outputs() {
        let mut password = NFD_PASSWORD.to_vec();
        let (status, vault_out, code_out) =
            create(&mut password, |_| Err(SystemError::EntropySourceFailed));
        assert_eq!(
            status,
            WasmStatusCode::SystemError,
            "乱数の失敗の報告に失敗。"
        );
        assert!(
            password.iter().all(|&byte| byte == 0),
            "パスワードの消去に失敗。"
        );
        assert_eq!(
            (vault_out, code_out),
            (HostBuffer::EMPTY, HostBuffer::EMPTY),
            "出力の初期化に失敗。"
        );
    }

    #[test]
    fn test_create_validates_output_pointers() {
        let params = Argon2Params::fast_test();
        let mut outputs = [HostBuffer::EMPTY; 2];
        let [first, second] = outputs.each_mut().map(|output| output as *mut HostBuffer);
        let misaligned = first.cast::<u8>().wrapping_add(1).cast::<HostBuffer>();
        let cases: [(&str, *mut HostBuffer, *mut HostBuffer); 5] = [
            ("Vault の出力が NULL", core::ptr::null_mut(), second),
            ("コードの出力が NULL", first, core::ptr::null_mut()),
            ("整列していない出力", misaligned, second),
            ("同じ出力先", first, first),
            ("重なる出力先", first, misaligned),
        ];
        for (name, vault_out, code_out) in cases {
            let mut requests = 0usize;
            let mut password = NFD_PASSWORD.to_vec();
            // SAFETY: 検証に通る出力先は、どれも `outputs` の要素を指す。
            let status = unsafe {
                vault_create_with(&mut password, vault_out, code_out, &params, |_| {
                    requests += 1;
                    Ok(())
                })
            };
            assert_eq!(
                status,
                WasmStatusCode::InvalidPointer,
                "{name}: 拒否に失敗。"
            );
            assert_eq!(requests, 0, "{name}: 乱数の取得の抑止に失敗。");
            assert!(
                password.iter().all(|&byte| byte == 0),
                "{name}: パスワードの消去に失敗。"
            );
        }
        assert_eq!(
            outputs,
            [HostBuffer::EMPTY; 2],
            "拒否した出力先の保持に失敗。"
        );
    }

    #[test]
    fn test_create_rejects_output_overlapping_password() {
        // パスワードの領域の中に出力先を置くと、出力の書き込みでパスワードが壊れる。
        let mut storage = [HostBuffer::EMPTY; 4];
        let base = storage.as_mut_ptr();
        let password_len = core::mem::size_of::<HostBuffer>() * 2;
        // SAFETY: `storage` の先頭から `password_len` バイトは `storage` の内側にある。
        let password = unsafe { core::slice::from_raw_parts_mut(base.cast::<u8>(), password_len) };
        password.fill(b'a');
        let mut code_out = HostBuffer::EMPTY;
        // SAFETY: 出力先は `storage` の要素と `code_out` を指す。
        let status = unsafe {
            vault_create_with(
                password,
                base.wrapping_add(1),
                &mut code_out,
                &Argon2Params::fast_test(),
                sequential_source(),
            )
        };
        assert_eq!(
            status,
            WasmStatusCode::InvalidPointer,
            "重なる出力先の拒否に失敗。"
        );
    }

    #[test]
    fn test_create_export_without_host_random_reports_system_error() {
        // ネイティブのビルドには乱数源が無く、鍵導出の前に失敗する。
        let mut password = NFD_PASSWORD.to_vec();
        let mut vault_out = HostBuffer::EMPTY;
        let mut code_out = HostBuffer::EMPTY;
        // SAFETY: すべてのポインタは有効な領域を指す。
        let status = unsafe {
            fidelogic_wasm_vault_create(
                password.as_mut_ptr(),
                password.len(),
                &mut vault_out,
                &mut code_out,
            )
        };
        assert_eq!(
            status,
            WasmStatusCode::SystemError.as_u32(),
            "乱数源の欠如の報告に失敗。"
        );
        assert!(
            password.iter().all(|&byte| byte == 0),
            "パスワードの消去に失敗。"
        );
    }

    #[test]
    fn test_create_export_rejects_invalid_password_pointer() {
        let mut vault_out = HostBuffer::EMPTY;
        let mut code_out = HostBuffer::EMPTY;
        // SAFETY: 長さが 0 でない NULL は、領域を読まずに拒否される。
        let status = unsafe {
            fidelogic_wasm_vault_create(core::ptr::null_mut(), 4, &mut vault_out, &mut code_out)
        };
        assert_eq!(
            status,
            WasmStatusCode::InvalidPointer.as_u32(),
            "NULL の拒否に失敗。"
        );
    }

    #[test]
    fn test_checked_out_param() {
        let mut value = 0u32;
        let valid: *mut u32 = &mut value;
        let misaligned = valid.cast::<u8>().wrapping_add(1).cast::<u32>();
        // 整列しているが、終端がアドレス空間の上限を超える位置。
        let beyond = core::ptr::without_provenance_mut::<u32>(isize::MAX as usize & !3);
        assert_eq!(
            checked_out_param(valid),
            Ok(valid),
            "有効なポインタの受理に失敗。"
        );
        for (name, ptr) in [
            ("NULL", core::ptr::null_mut()),
            ("整列していない", misaligned),
            ("アドレス空間を超える", beyond),
        ] {
            assert_eq!(
                checked_out_param(ptr),
                Err(WasmStatusCode::InvalidPointer),
                "{name} ポインタの拒否に失敗。"
            );
        }
    }

    #[test]
    fn test_busy_session_table_is_rejected_without_waiting() {
        let guard = SESSIONS.try_lock();
        assert!(guard.is_some(), "セッションの表の取得に失敗。");
        let mut called = false;
        let result = with_sessions(|_| {
            called = true;
            Ok(())
        });
        assert_eq!(
            result,
            Err(WasmStatusCode::InvalidState),
            "使用中の表の拒否に失敗。"
        );
        assert!(!called, "使用中の表での処理の抑止に失敗。");

        // C ABI も使用中を返し、出力のハンドルを空にして、秘密の入力を消去する。
        let busy = WasmStatusCode::InvalidState.as_u32();
        let mut handle = u32::MAX;
        let mut password = NFD_PASSWORD.to_vec();
        let mut code = *b"FL000-00000-00000-00000-00000-00014";
        // SAFETY: すべてのポインタは有効な領域を指し、出力先は入力と重ならない。
        let statuses = unsafe {
            [
                fidelogic_wasm_vault_unlock_password(1, password.as_mut_ptr(), password.len()),
                fidelogic_wasm_vault_unlock_recovery_code(1, code.as_mut_ptr(), code.len()),
                fidelogic_wasm_vault_lock(1),
                fidelogic_wasm_vault_destroy(1),
                fidelogic_wasm_vault_reauth_password(1, password.as_mut_ptr(), password.len()),
                fidelogic_wasm_vault_reauth_recovery_code(1, code.as_mut_ptr(), code.len()),
                fidelogic_wasm_vault_set_timing(1, 1, 1, 0),
                fidelogic_wasm_vault_elapse(1),
                fidelogic_wasm_vault_lock_all(),
                fidelogic_wasm_vault_change_password(1, password.as_mut_ptr(), password.len()),
            ]
        };
        assert_eq!(statuses, [busy; 10], "使用中の表に対する拒否に失敗。");
        assert_eq!(
            fidelogic_wasm_vault_is_unlocked(1),
            0,
            "使用中の表での解錠状態の照会に失敗。"
        );
        assert!(
            password.iter().chain(code.iter()).all(|&byte| byte == 0),
            "使用中の拒否での入力の消去に失敗。"
        );
        let entry_id = [1u8; ENTRY_ID_LEN];
        let mut fields = [1u8, 1, b'x'];
        let mut entry_id_out = [0xEE; ENTRY_ID_LEN];
        let mut list = HostBuffer {
            ptr: core::ptr::dangling_mut(),
            len: usize::MAX,
        };
        let mut secret = list;
        let mut sealed = list;
        // SAFETY: すべてのポインタは有効な領域を指し、出力先は入力と重ならない。
        let statuses = unsafe {
            [
                fidelogic_wasm_vault_list_entries(1, &mut list),
                fidelogic_wasm_vault_get_secret_field(
                    1,
                    entry_id.as_ptr(),
                    entry_id.len(),
                    3,
                    &mut secret,
                ),
                fidelogic_wasm_vault_upsert_entry(
                    1,
                    entry_id.as_ptr(),
                    entry_id.len(),
                    fields.as_mut_ptr(),
                    fields.len(),
                    0,
                    &mut entry_id_out,
                ),
                fidelogic_wasm_vault_delete_entry(1, entry_id.as_ptr(), entry_id.len()),
                fidelogic_wasm_vault_seal(1, 1, &mut sealed),
            ]
        };
        assert_eq!(
            statuses, [busy; 5],
            "使用中の表に対するエントリの操作の拒否に失敗。"
        );
        assert_eq!(
            (list, secret, sealed),
            (HostBuffer::EMPTY, HostBuffer::EMPTY, HostBuffer::EMPTY),
            "使用中の拒否での出力の初期化に失敗。"
        );
        assert_eq!(
            (fields, entry_id_out),
            ([0; 3], [0; ENTRY_ID_LEN]),
            "使用中の拒否での入力の消去と出力の初期化に失敗。"
        );
        // 読み込みは解析の後に表を借りるため、解析に通る入力で確かめる。
        let Ok(vault) = fidelogic_core::create_vault(
            b"password",
            b"FL0000000000000000000000000014",
            &Argon2Params::fast_test(),
            sequential_source(),
        ) else {
            panic!("Vault の作成に失敗。");
        };
        // SAFETY: 同上。
        let open_status =
            unsafe { fidelogic_wasm_vault_open(vault.as_ptr(), vault.len(), &mut handle) };
        assert_eq!(open_status, busy, "使用中の表への読み込みの拒否に失敗。");
        assert_eq!(handle, 0, "使用中の拒否でのハンドルの初期化に失敗。");

        drop(guard);
        assert_eq!(with_sessions(|_| Ok(1)), Ok(1), "解放後の表の取得に失敗。");
    }
}

/// PRF のスロットの追加と削除のエクスポートの本体を、テスト専用の表と乱数源で確かめる単体テスト。
///
/// ネイティブのビルドには乱数源が無く、公開のエクスポートは成功まで進めない。
/// ポインタの検証、引数の受け渡し、入力の消去は、この本体を通して確かめる。
#[cfg(all(test, feature = "profile-vault"))]
mod prf_export_tests {
    use super::*;
    use alloc::vec::Vec;
    use fidelogic_core::Argon2Params;
    use fidelogic_core::error::SystemError;

    type Table = exclusive::TryLock<session::SessionTable>;

    const PASSWORD: &[u8] = b"password";
    /// 乱数が全ビット 0 のリカバリーコードの正準形。
    const CODE: &[u8; 30] = b"FL0000000000000000000000000014";
    const PRF_SECRET: [u8; 32] = [0xA5; 32];
    const PRF_SALT: [u8; 32] = [0x3C; 32];

    const SUCCESS: u32 = WasmStatusCode::Success as u32;
    const INVALID_POINTER: u32 = WasmStatusCode::InvalidPointer as u32;
    const INVALID_STATE: u32 = WasmStatusCode::InvalidState as u32;
    const SYSTEM_ERROR: u32 = WasmStatusCode::SystemError as u32;

    /// 呼び出しのたびに異なる値で埋める乱数源。
    fn source() -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        let mut calls = 0u8;
        move |destination| {
            calls = calls.wrapping_add(1);
            destination.fill(calls);
            Ok(())
        }
    }

    fn failing(_: &mut [u8]) -> Result<(), SystemError> {
        Err(SystemError::EntropySourceFailed)
    }

    /// 開いて解錠し、パスワードで再認証した、テスト専用の表とハンドル。
    fn reauthenticated_table() -> (Table, u32) {
        let Ok(vault) =
            fidelogic_core::create_vault(PASSWORD, CODE, &Argon2Params::fast_test(), source())
        else {
            panic!("Vault の作成に失敗。");
        };
        let table = Table::new(session::SessionTable::new());
        let handle = with_table(&table, |sessions| {
            let handle = session::open(sessions, &vault)?;
            session::unlock_with_password(sessions, handle, PASSWORD)?;
            session::reauth_with_password(sessions, handle, PASSWORD)?;
            Ok(handle.as_raw())
        });
        match handle {
            Ok(handle) => (table, handle),
            Err(code) => panic!("準備に失敗: {code:?}"),
        }
    }

    /// 追加を呼び、状態コードと、呼び出し後の PRF の入力を返す。
    fn add(
        table: &Table,
        handle: u32,
        prf: &[u8],
        salt: &[u8],
        fill: impl FnMut(&mut [u8]) -> Result<(), SystemError>,
    ) -> (u32, Vec<u8>) {
        let mut prf = prf.to_vec();
        // SAFETY: `prf` は読み書き可能、`salt` は読み取り可能な領域で、重ならない。
        let status = unsafe {
            vault_add_prf_slot_with(
                table,
                handle,
                (prf.as_mut_ptr(), prf.len()),
                (salt.as_ptr(), salt.len()),
                fill,
            )
        };
        (status, prf)
    }

    /// 施錠して、施錠中の salt と PRF での解錠の結果を返す。
    fn lock_and_probe(
        table: &Table,
        handle: u32,
        prf: &[u8],
    ) -> (Result<[u8; 32], WasmStatusCode>, Result<(), WasmStatusCode>) {
        let handle = handle_table::SessionHandle::from_raw(handle);
        let locked = with_table(table, |sessions| sessions.lock(handle));
        assert_eq!(locked, Ok(()), "施錠に失敗。");
        let salt = with_table(table, |sessions| session::prf_salt(sessions, handle));
        let unlocked = with_table(table, |sessions| {
            session::unlock_with_prf(sessions, handle, prf)
        });
        (salt, unlocked)
    }

    fn is_cleared(buffer: &[u8]) -> bool {
        buffer.iter().all(|&byte| byte == 0)
    }

    #[test]
    fn test_add_passes_prf_and_salt_to_the_right_slot_fields_and_clears_prf() {
        let (table, handle) = reauthenticated_table();
        let (status, prf_after) = add(&table, handle, &PRF_SECRET, &PRF_SALT, source());
        assert_eq!(status, SUCCESS, "追加に失敗。");
        assert!(is_cleared(&prf_after), "成功した PRF の入力の消去に失敗。");

        // PRF の出力と salt の取り違えは、salt の不一致か、解錠の失敗になる。
        let (salt, unlocked) = lock_and_probe(&table, handle, &PRF_SECRET);
        assert_eq!(salt, Ok(PRF_SALT), "記録された salt の確認に失敗。");
        assert_eq!(unlocked, Ok(()), "PRF の出力での解錠に失敗。");
    }

    #[test]
    fn test_add_with_failing_randomness_clears_prf_and_keeps_vault() {
        let (table, handle) = reauthenticated_table();
        let (status, prf_after) = add(&table, handle, &PRF_SECRET, &PRF_SALT, failing);
        assert_eq!(status, SYSTEM_ERROR, "乱数の失敗の報告に失敗。");
        assert!(is_cleared(&prf_after), "失敗した PRF の入力の消去に失敗。");
        let (salt, unlocked) = lock_and_probe(&table, handle, &PRF_SECRET);
        assert_eq!(salt, Err(WasmStatusCode::InvalidState), "Slot 1 が増えた。");
        assert_eq!(unlocked, Err(WasmStatusCode::AuthenticationFailed));
    }

    #[test]
    fn test_add_clears_prf_for_invalid_handle_and_busy_table() {
        let (table, handle) = reauthenticated_table();
        let (status, prf_after) = add(&table, 0, &PRF_SECRET, &PRF_SALT, source());
        assert_eq!(status, INVALID_STATE, "値 0 のハンドルの拒否に失敗。");
        assert!(
            is_cleared(&prf_after),
            "拒否された PRF の入力の消去に失敗。"
        );

        // 表が使用中の場合も、PRF の入力を消去する。
        let Some(guard) = table.try_lock() else {
            panic!("表の取得に失敗。");
        };
        let (status, prf_after) = add(&table, handle, &PRF_SECRET, &PRF_SALT, source());
        drop(guard);
        assert_eq!(status, INVALID_STATE, "使用中の表の拒否に失敗。");
        assert!(
            is_cleared(&prf_after),
            "使用中の表での PRF の入力の消去に失敗。"
        );
    }

    #[test]
    fn test_add_rejects_overlapping_regions_without_changing_vault() {
        let (table, handle) = reauthenticated_table();
        let mut region = [0xA5u8; 64];
        let base = region.as_mut_ptr();
        // SAFETY: どちらの領域も `region` の中にある。重なりは検証で拒否される。
        let status = unsafe {
            vault_add_prf_slot_with(&table, handle, (base, 64), (base.add(32), 32), source())
        };
        assert_eq!(status, INVALID_POINTER, "重なる領域の拒否に失敗。");
        assert!(is_cleared(&region), "拒否された領域の消去に失敗。");
        let (salt, _) = lock_and_probe(&table, handle, &PRF_SECRET);
        assert_eq!(salt, Err(WasmStatusCode::InvalidState), "Slot 1 が増えた。");
    }

    #[test]
    fn test_remove_deletes_slot1_and_reports_failures() {
        let (table, handle) = reauthenticated_table();
        let (status, _) = add(&table, handle, &PRF_SECRET, &PRF_SALT, source());
        assert_eq!(status, SUCCESS, "追加に失敗。");

        // 乱数が失敗した場合は、Slot 1 を残す。
        assert_eq!(
            vault_remove_prf_slot_with(&table, handle, failing),
            SYSTEM_ERROR,
            "乱数の失敗の報告に失敗。"
        );
        assert_eq!(
            vault_remove_prf_slot_with(&table, 0, source()),
            INVALID_STATE,
            "値 0 のハンドルの拒否に失敗。"
        );
        assert_eq!(
            vault_remove_prf_slot_with(&table, handle, source()),
            SUCCESS,
            "削除に失敗。"
        );
        let (salt, unlocked) = lock_and_probe(&table, handle, &PRF_SECRET);
        assert_eq!(
            salt,
            Err(WasmStatusCode::InvalidState),
            "削除の確認に失敗。"
        );
        assert_eq!(
            unlocked,
            Err(WasmStatusCode::AuthenticationFailed),
            "削除の後の PRF の出力の拒否に失敗。"
        );
    }
}
