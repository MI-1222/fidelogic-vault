//! 自動施錠と再認証のエクスポートを、C ABI から確かめる結合テスト。
//!
//! セッションの表と時間に関する設定は静的変数である。
//! そのため、このファイルのテストは [`serialize`] で直列に実行する。
//! テストが途中で失敗しても、[`Serial`] の破棄で、開いたセッションを破棄して設定を既定に戻し、後続のテストに影響を残さない。

#![cfg(feature = "profile-vault")]

use std::sync::{Mutex, MutexGuard};

use fidelogic_core::{
    Argon2Params, RECOVERY_CODE_LEN, SystemError, create_vault, parse_recovery_code,
};
use fidelogic_wasm::{
    HostBuffer, WasmStatusCode, fidelogic_wasm_dealloc, fidelogic_wasm_vault_change_password,
    fidelogic_wasm_vault_destroy, fidelogic_wasm_vault_elapse, fidelogic_wasm_vault_is_unlocked,
    fidelogic_wasm_vault_list_entries, fidelogic_wasm_vault_lock, fidelogic_wasm_vault_lock_all,
    fidelogic_wasm_vault_open, fidelogic_wasm_vault_reauth_password,
    fidelogic_wasm_vault_reauth_recovery_code, fidelogic_wasm_vault_set_timing,
    fidelogic_wasm_vault_unlock_password,
};

/// テストを直列にするためのロック。
static SERIAL: Mutex<()> = Mutex::new(());

/// テストが開いたセッションのハンドル。[`Serial`] の破棄で、残っているものを破棄する。
static OPENED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY_CODE: &[u8] = b"FL000-00000-00000-00000-00000-00014";
const OTHER_RECOVERY_CODE: &[u8] = b"FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10";

const SUCCESS: u32 = WasmStatusCode::Success as u32;
const SYSTEM_ERROR: u32 = WasmStatusCode::SystemError as u32;
const INVALID_POINTER: u32 = WasmStatusCode::InvalidPointer as u32;
const INVALID_PARAMETER: u32 = WasmStatusCode::InvalidParameter as u32;
const AUTHENTICATION_FAILED: u32 = WasmStatusCode::AuthenticationFailed as u32;
const INVALID_STATE: u32 = WasmStatusCode::InvalidState as u32;

/// 設定が呼ばれる前の既定。
const DEFAULT_TIMING: (u64, u64, u32, u32) = (u64::MAX, 60_000, 5, 0);

/// 再認証の結果で、ステータスコードと、呼び出し後の入力領域の内容の組。
type ReauthOutcome = (u32, Vec<u8>);

/// [`serialize`] が返すガード。破棄で、開いたままのセッションの破棄と設定の復帰を行う。
struct Serial {
    _lock: MutexGuard<'static, ()>,
}

impl Drop for Serial {
    fn drop(&mut self) {
        // 失敗の巻き戻しの中で呼ばれうるため、結果は検査せず、パニックしない。
        let mut opened = OPENED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for handle in opened.drain(..) {
            let _ = fidelogic_wasm_vault_destroy(handle);
        }
        let (idle, window, failures, single_use) = DEFAULT_TIMING;
        let _ = set_timing(idle, window, failures, single_use);
    }
}

/// 他のテストの終了を待ってロックを取る。失敗したテストの後も続ける。
fn serialize() -> Serial {
    let lock = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Serial { _lock: lock }
}

/// 高速な鍵導出パラメータで、[`PASSWORD`] と [`RECOVERY_CODE`] の Vault を作る。
fn sample_vault() -> Vec<u8> {
    let mut code = [0u8; RECOVERY_CODE_LEN];
    if parse_recovery_code(RECOVERY_CODE, &mut code).is_err() {
        panic!("リカバリーコードの解析に失敗。");
    }
    let mut counter = 0u8;
    let fill = |destination: &mut [u8]| -> Result<(), SystemError> {
        counter = counter.wrapping_add(1);
        destination.fill(counter);
        Ok(())
    };
    match create_vault(PASSWORD, &code, &Argon2Params::fast_test(), fill) {
        Ok(bytes) => bytes,
        Err(error) => panic!("Vault の作成に失敗: {error}"),
    }
}

/// 設定を渡す。
fn set_timing(idle_limit: u64, reauth_window: u64, failure_limit: u32, single_use: u32) -> u32 {
    fidelogic_wasm_vault_set_timing(idle_limit, reauth_window, failure_limit, single_use)
}

/// 設定を既定に戻す。開いているセッションが無いこと。
fn reset_timing() {
    let (idle, window, failures, single_use) = DEFAULT_TIMING;
    assert_eq!(
        set_timing(idle, window, failures, single_use),
        SUCCESS,
        "既定の設定への復帰に失敗。"
    );
}

/// 施錠状態のセッションを開く。ハンドルは [`Serial`] の破棄で破棄される。
fn open_locked(bytes: &[u8]) -> u32 {
    let mut handle = u32::MAX;
    // SAFETY: `bytes` と `handle` は有効な領域で、重ならない。
    let status = unsafe { fidelogic_wasm_vault_open(bytes.as_ptr(), bytes.len(), &mut handle) };
    assert_eq!(status, SUCCESS, "Vault の読み込みに失敗。");
    OPENED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(handle);
    handle
}

/// 解錠状態のセッションを開く。
fn open_unlocked(bytes: &[u8]) -> u32 {
    let handle = open_locked(bytes);
    assert_eq!(unlock_password(handle, PASSWORD).0, SUCCESS, "解錠に失敗。");
    handle
}

/// 入力を複写して関数を呼び、状態コードと、呼び出し後の入力を返す。
fn with_input(
    handle: u32,
    input: &[u8],
    call: unsafe extern "C" fn(u32, *mut u8, usize) -> u32,
) -> (u32, Vec<u8>) {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    let status = unsafe { call(handle, buffer.as_mut_ptr(), buffer.len()) };
    (status, buffer)
}

fn unlock_password(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    with_input(handle, input, fidelogic_wasm_vault_unlock_password)
}

fn reauth_password(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    with_input(handle, input, fidelogic_wasm_vault_reauth_password)
}

fn reauth_recovery(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    with_input(handle, input, fidelogic_wasm_vault_reauth_recovery_code)
}

/// エントリの一覧を取って解放し、状態コードを返す。解錠状態のセッションへの受け付けられた呼び出しの代表である。
fn access(handle: u32) -> u32 {
    let mut out = HostBuffer {
        ptr: core::ptr::dangling_mut(),
        len: usize::MAX,
    };
    // SAFETY: `out` は有効な `HostBuffer` の領域である。
    let status = unsafe { fidelogic_wasm_vault_list_entries(handle, &mut out) };
    if out != HostBuffer::EMPTY {
        // SAFETY: 成功した呼び出しが `fidelogic_wasm_alloc` で確保した領域で、以後は使わない。
        let freed = unsafe { fidelogic_wasm_dealloc(out.ptr, out.len) };
        assert_eq!(freed, SUCCESS, "出力の解放に失敗。");
    }
    status
}

fn change_password(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    with_input(handle, input, fidelogic_wasm_vault_change_password)
}

fn is_cleared(buffer: &[u8]) -> bool {
    buffer.iter().all(|&byte| byte == 0)
}

#[test]
fn test_set_timing_validates_arguments_and_requires_empty_table() {
    let _serial = serialize();
    for (name, arguments) in [
        ("上限 0", (0, 30, 3, 0)),
        ("窓 0", (100, 0, 3, 0)),
        ("失敗の上限 0", (100, 30, 0, 0)),
        ("単独使用の指定の範囲外", (100, 30, 3, 2)),
        ("単独使用の指定の最大値", (100, 30, 3, u32::MAX)),
    ] {
        assert_eq!(
            set_timing(arguments.0, arguments.1, arguments.2, arguments.3),
            INVALID_PARAMETER,
            "{name}の拒否に失敗。"
        );
    }
    assert_eq!(set_timing(1, 1, 1, 1), SUCCESS, "最小の設定に失敗。");
    assert_eq!(
        set_timing(u64::MAX, u64::MAX, u32::MAX, 0),
        SUCCESS,
        "最大の設定に失敗。"
    );

    // 開いているセッションがある間は、設定を変えられない。
    assert_eq!(set_timing(100, 30, 3, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);
    assert_eq!(
        set_timing(1, 1, 1, 0),
        INVALID_STATE,
        "開いているセッションがある間の拒否に失敗。"
    );
    // 拒否された設定は反映されず、上限 100 のままである。
    assert_eq!(fidelogic_wasm_vault_elapse(99), SUCCESS, "通知に失敗。");
    assert_eq!(
        access(handle),
        SUCCESS,
        "拒否された設定が反映されていないことの確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    reset_timing();
}

#[test]
fn test_elapse_locks_session_at_idle_limit_and_access_resets_it() {
    let _serial = serialize();
    assert_eq!(set_timing(100, 30, 3, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);

    assert_eq!(fidelogic_wasm_vault_elapse(99), SUCCESS, "通知に失敗。");
    assert_eq!(access(handle), SUCCESS, "上限の手前での参照に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_elapse(99),
        SUCCESS,
        "参照の後の通知に失敗。"
    );
    assert_eq!(
        access(handle),
        SUCCESS,
        "参照による無操作の経過の復帰の確認に失敗。"
    );

    assert_eq!(fidelogic_wasm_vault_elapse(100), SUCCESS, "通知に失敗。");
    assert_eq!(
        access(handle),
        INVALID_STATE,
        "上限ちょうどの経過での施錠の確認に失敗。"
    );
    assert_eq!(
        reauth_password(handle, PASSWORD).0,
        INVALID_STATE,
        "期限の後の再認証の拒否に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_lock(handle),
        INVALID_STATE,
        "期限で施錠した後の施錠の拒否に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "期限の後の解錠に失敗。"
    );
    assert_eq!(access(handle), SUCCESS, "解錠の後の参照に失敗。");

    // 最大値の通知は飽和して、上限が最大でなくても施錠する。
    assert_eq!(
        fidelogic_wasm_vault_elapse(u64::MAX),
        SUCCESS,
        "最大値の通知に失敗。"
    );
    assert_eq!(
        access(handle),
        INVALID_STATE,
        "最大値の通知での施錠の確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    reset_timing();
}

#[test]
fn test_default_timing_does_not_expire_without_saturation() {
    let _serial = serialize();
    reset_timing();
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);
    assert_eq!(
        fidelogic_wasm_vault_elapse(u64::MAX - 1),
        SUCCESS,
        "通知に失敗。"
    );
    // 誤ったパスワードでの再認証は、無操作の経過を戻さずに、解錠状態かどうかだけを知らせる。
    assert_eq!(
        reauth_password(handle, b"wrong password").0,
        AUTHENTICATION_FAILED,
        "既定の設定で、飽和しない通知では施錠しないことの確認に失敗。"
    );
    assert_eq!(fidelogic_wasm_vault_elapse(1), SUCCESS, "通知に失敗。");
    assert_eq!(
        reauth_password(handle, b"wrong password").0,
        INVALID_STATE,
        "既定の設定での飽和した通知による施錠の確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
}

#[test]
fn test_lock_all_locks_every_session_and_succeeds_on_empty_table() {
    let _serial = serialize();
    reset_timing();
    assert_eq!(
        fidelogic_wasm_vault_lock_all(),
        SUCCESS,
        "セッションが無い表での全施錠に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_elapse(1),
        SUCCESS,
        "セッションが無い表での通知に失敗。"
    );
    let bytes = sample_vault();
    let first = open_unlocked(&bytes);
    let second = open_unlocked(&bytes);
    let locked = open_locked(&bytes);
    assert_eq!(fidelogic_wasm_vault_lock_all(), SUCCESS, "全施錠に失敗。");
    for handle in [first, second] {
        assert_eq!(
            access(handle),
            INVALID_STATE,
            "全施錠の後の参照の拒否に失敗。"
        );
        assert_eq!(
            unlock_password(handle, PASSWORD).0,
            SUCCESS,
            "全施錠の後の解錠に失敗。"
        );
    }
    assert_eq!(
        unlock_password(locked, PASSWORD).0,
        SUCCESS,
        "元から施錠状態だったセッションの解錠に失敗。"
    );
    for handle in [first, second, locked] {
        assert_eq!(
            fidelogic_wasm_vault_destroy(handle),
            SUCCESS,
            "破棄に失敗。"
        );
    }
}

#[test]
fn test_reauth_reports_status_and_clears_input_on_every_outcome() {
    let _serial = serialize();
    assert_eq!(set_timing(1_000, 1_000, 100, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);

    let cases: [(&str, u32, ReauthOutcome); 8] = [
        (
            "パスワードの成功",
            SUCCESS,
            reauth_password(handle, PASSWORD),
        ),
        (
            "誤ったパスワード",
            AUTHENTICATION_FAILED,
            reauth_password(handle, b"wrong password"),
        ),
        (
            "UTF-8 でないパスワード",
            AUTHENTICATION_FAILED,
            reauth_password(handle, b"\xff\xfe"),
        ),
        (
            "リカバリーコードの成功",
            SUCCESS,
            reauth_recovery(handle, RECOVERY_CODE),
        ),
        (
            "表記の揺れを含むリカバリーコードの成功",
            SUCCESS,
            reauth_recovery(handle, b"fl0o0 00000 0000000000 00000-0oo14"),
        ),
        (
            "別のリカバリーコード",
            AUTHENTICATION_FAILED,
            reauth_recovery(handle, OTHER_RECOVERY_CODE),
        ),
        (
            "チェックサムの誤り",
            AUTHENTICATION_FAILED,
            reauth_recovery(handle, b"FL000-00000-00000-00000-00000-00015"),
        ),
        (
            "短すぎるリカバリーコード",
            AUTHENTICATION_FAILED,
            reauth_recovery(handle, b"FL000"),
        ),
    ];
    for (name, expected, (status, buffer)) in cases {
        assert_eq!(status, expected, "{name}の状態コードの確認に失敗。");
        assert!(is_cleared(&buffer), "{name}での入力の消去に失敗。");
    }
    assert_eq!(
        access(handle),
        SUCCESS,
        "再認証の後も解錠状態であることの確認に失敗。"
    );

    // 施錠状態、破棄したハンドル、無効なハンドルは、入力によらず状態の誤りで、入力は消去する。
    assert_eq!(fidelogic_wasm_vault_lock(handle), SUCCESS, "施錠に失敗。");
    for (name, status_and_input) in [
        ("施錠状態のパスワード", reauth_password(handle, PASSWORD)),
        ("施錠状態のコード", reauth_recovery(handle, RECOVERY_CODE)),
        ("無効なハンドル", reauth_password(0, PASSWORD)),
    ] {
        assert_eq!(status_and_input.0, INVALID_STATE, "{name}の拒否に失敗。");
        assert!(
            is_cleared(&status_and_input.1),
            "{name}での入力の消去に失敗。"
        );
    }
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    assert_eq!(
        reauth_password(handle, PASSWORD).0,
        INVALID_STATE,
        "破棄したハンドルの拒否に失敗。"
    );

    // 入力のポインタが NULL の場合は、長さが 0 でなければ状態の確認より前に拒否する。
    // SAFETY: NULL は検証で拒否され、参照されない。
    let status = unsafe { fidelogic_wasm_vault_reauth_password(1, core::ptr::null_mut(), 4) };
    assert_eq!(status, INVALID_POINTER, "NULL の入力の拒否に失敗。");
    reset_timing();
}

#[test]
fn test_reauth_failures_lock_session_at_failure_limit() {
    let _serial = serialize();
    assert_eq!(set_timing(1_000, 1_000, 3, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);

    for _ in 0..2 {
        assert_eq!(
            reauth_password(handle, b"wrong password").0,
            AUTHENTICATION_FAILED,
            "失敗の報告に失敗。"
        );
    }
    assert_eq!(
        reauth_password(handle, PASSWORD).0,
        SUCCESS,
        "成功による連続失敗数の復帰に失敗。"
    );
    for _ in 0..2 {
        assert_eq!(
            reauth_recovery(handle, OTHER_RECOVERY_CODE).0,
            AUTHENTICATION_FAILED,
            "復帰の後の失敗の報告に失敗。"
        );
    }
    assert_eq!(
        access(handle),
        SUCCESS,
        "上限の手前で解錠状態を保つことの確認に失敗。"
    );
    assert_eq!(
        reauth_password(handle, b"wrong password").0,
        AUTHENTICATION_FAILED,
        "上限に達した失敗も、原因によらず同じ状態コードであることの確認に失敗。"
    );
    assert_eq!(
        access(handle),
        INVALID_STATE,
        "連続失敗の上限での施錠の確認に失敗。"
    );
    assert_eq!(
        reauth_password(handle, PASSWORD).0,
        INVALID_STATE,
        "施錠の後は正しい資格情報でも再認証を拒否することの確認に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "施錠の後の解錠に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    reset_timing();
}

#[test]
fn test_change_password_is_gated_by_reauthentication_and_clears_input() {
    let _serial = serialize();
    assert_eq!(set_timing(100_000, 1_000, 5, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();
    let handle = open_unlocked(&bytes);
    let new_password = b"another password entirely";

    // 再認証の前は、入力の形によらず、状態の誤りで拒否する。乱数にも鍵導出にも進まない。
    for input in [new_password.as_slice(), b"\xff\xfe".as_slice()] {
        let (status, after) = change_password(handle, input);
        assert_eq!(status, INVALID_STATE, "再認証の前の拒否に失敗。");
        assert!(is_cleared(&after), "再認証の前の拒否での入力の消去に失敗。");
    }

    // 再認証の後は、先へ進む。ネイティブのビルドには乱数源が無いため、乱数の失敗で止まる。
    assert_eq!(
        reauth_password(handle, PASSWORD).0,
        SUCCESS,
        "再認証に失敗。"
    );
    let (status, after) = change_password(handle, new_password);
    assert_eq!(
        status, SYSTEM_ERROR,
        "再認証の後に乱数まで進むことの確認に失敗。"
    );
    assert!(is_cleared(&after), "乱数の失敗での入力の消去に失敗。");
    let (status, after) = change_password(handle, b"\xff\xfe");
    assert_eq!(status, INVALID_PARAMETER, "形式の誤りの拒否に失敗。");
    assert!(is_cleared(&after), "形式の誤りでの入力の消去に失敗。");

    // 失敗では、セッションも再認証の有効期間も変わらない。窓の内側の経過は許可される。
    assert_eq!(
        access(handle),
        SUCCESS,
        "失敗の後のセッションの利用に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_elapse(999),
        SUCCESS,
        "経過の通知に失敗。"
    );
    assert_eq!(
        change_password(handle, new_password).0,
        SYSTEM_ERROR,
        "窓の内側の確認に失敗。"
    );
    // 窓に届くと、再認証が無効になる。
    assert_eq!(
        fidelogic_wasm_vault_elapse(1),
        SUCCESS,
        "経過の通知に失敗。"
    );
    assert_eq!(
        change_password(handle, new_password).0,
        INVALID_STATE,
        "窓の外の拒否に失敗。"
    );

    // 無効なハンドルと、空でない入力のポインタの検証。
    assert_eq!(
        change_password(0, new_password).0,
        INVALID_STATE,
        "無効なハンドルの拒否に失敗。"
    );
    // SAFETY: NULL と長さ 0 でない組は、関数が検証して拒否する。
    let status = unsafe { fidelogic_wasm_vault_change_password(handle, core::ptr::null_mut(), 4) };
    assert_eq!(status, INVALID_POINTER, "NULL の入力の拒否に失敗。");

    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "セッションの破棄に失敗。"
    );
    reset_timing();
}

#[test]
fn test_is_unlocked_follows_every_way_a_session_leaves_the_unlocked_state() {
    let _serial = serialize();
    assert_eq!(set_timing(100, 30, 2, 0), SUCCESS, "設定に失敗。");
    let bytes = sample_vault();

    // 無効なハンドルは、値 0、解錠状態でないハンドルと同じく 0 である。
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(0),
        0,
        "値 0 の判定に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(u32::MAX),
        0,
        "未知のハンドルの判定に失敗。"
    );

    let handle = open_locked(&bytes);
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "施錠状態のセッションの判定に失敗。"
    );
    assert_eq!(unlock_password(handle, PASSWORD).0, SUCCESS, "解錠に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        1,
        "解錠状態のセッションの判定に失敗。"
    );

    // 照会は状態を変えず、無操作の経過も戻さない。上限の手前で何度照会しても、上限で施錠する。
    assert_eq!(fidelogic_wasm_vault_elapse(99), SUCCESS, "通知に失敗。");
    for _ in 0..3 {
        assert_eq!(
            fidelogic_wasm_vault_is_unlocked(handle),
            1,
            "上限の手前での判定に失敗。"
        );
    }
    assert_eq!(fidelogic_wasm_vault_elapse(1), SUCCESS, "通知に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "無操作の期限での施錠の判定に失敗。"
    );

    // 連続失敗の上限での施錠。
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "再解錠に失敗。"
    );
    assert_eq!(
        reauth_password(handle, b"wrong password").0,
        AUTHENTICATION_FAILED,
        "1 回目の失敗の確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        1,
        "上限の手前での判定に失敗。"
    );
    assert_eq!(
        reauth_password(handle, b"wrong password").0,
        AUTHENTICATION_FAILED,
        "2 回目の失敗の確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "連続失敗の上限での施錠の判定に失敗。"
    );

    // 全施錠と、手動の施錠。
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "再解錠に失敗。"
    );
    assert_eq!(fidelogic_wasm_vault_lock_all(), SUCCESS, "全施錠に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "全施錠の判定に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "再解錠に失敗。"
    );
    assert_eq!(fidelogic_wasm_vault_lock(handle), SUCCESS, "施錠に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "手動の施錠の判定に失敗。"
    );

    // 破棄の後は 0 で、同じ行を再利用した別のセッションのハンドルとは区別される。
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "再解錠に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "破棄の後の判定に失敗。"
    );
    let reused = open_unlocked(&bytes);
    // 下位 8 ビットが表の添字である。同じ行が再利用され、世代だけが進んでいる。
    assert_eq!(reused & 0xFF, handle & 0xFF, "行の再利用の確認に失敗。");
    assert_ne!(reused, handle, "再利用された行のハンドルが同じ。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(reused),
        1,
        "再利用された行のセッションの判定に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        0,
        "破棄したハンドルが再利用された行を指していないことの確認に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(reused),
        SUCCESS,
        "破棄に失敗。"
    );
    reset_timing();
}
