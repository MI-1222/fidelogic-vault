//! WebAuthn PRF (Slot 1) のエクスポートを、C ABI から確かめる結合テスト。
//!
//! セッションの表は静的変数である。そのため、このファイルのテストは [`serialize`] で直列に実行する。
//! 開いたセッションは、テストが途中で失敗しても、[`Serial`] の破棄で破棄する。
//!
//! ネイティブのビルドには乱数源が無い。Slot 1 の追加と削除が乱数を読む段階に進むと `7` になる。
//! 追加と削除の成功と、保存した Vault の再読み込みは、`session.rs` の単体テストが確かめる。

#![cfg(feature = "profile-vault")]

use std::sync::{Mutex, MutexGuard};

use fidelogic_core::slots::PrfSlotPayload;
use fidelogic_core::{
    Argon2Params, RECOVERY_CODE_LEN, SystemError, create_vault, load_vault, parse_recovery_code,
};
use fidelogic_wasm::{
    WasmStatusCode, fidelogic_wasm_vault_add_prf_slot, fidelogic_wasm_vault_destroy,
    fidelogic_wasm_vault_is_unlocked, fidelogic_wasm_vault_lock, fidelogic_wasm_vault_open,
    fidelogic_wasm_vault_prf_salt, fidelogic_wasm_vault_reauth_password,
    fidelogic_wasm_vault_reauth_recovery_code, fidelogic_wasm_vault_remove_prf_slot,
    fidelogic_wasm_vault_unlock_password, fidelogic_wasm_vault_unlock_prf,
    fidelogic_wasm_vault_unlock_recovery_code,
};

/// テストを直列にするためのロック。
static SERIAL: Mutex<()> = Mutex::new(());

/// テストが開いたセッションのハンドル。[`Serial`] の破棄で、残っているものを破棄する。
static OPENED: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// 相互運用のテストベクタ。Slot 0、Slot 1、Slot 2 と未知のスロットを持つ。
const V1_PRF_VAULT: &[u8] = include_bytes!("../../../tests/vectors/interop/v1-prf.fvl");
/// [`V1_PRF_VAULT`] の Slot 1 の PRF の出力 (16 進数)。
const V1_PRF_SECRET_HEX: &str = "959f363495bd285a97637eddfb0e3a6d7b6d617915ce7a037db95dad0c16c522";
/// [`V1_PRF_VAULT`] のリカバリーコード。
const V1_RECOVERY_CODE: &[u8] = b"FLZCP-6WAYV-1CSS6-AC6Z1-FJEFG-HTRXD";

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY_CODE: &[u8] = b"FL000-00000-00000-00000-00000-00014";

const SUCCESS: u32 = WasmStatusCode::Success as u32;
const INVALID_POINTER: u32 = WasmStatusCode::InvalidPointer as u32;
const INVALID_PARAMETER: u32 = WasmStatusCode::InvalidParameter as u32;
const AUTHENTICATION_FAILED: u32 = WasmStatusCode::AuthenticationFailed as u32;
const INVALID_STATE: u32 = WasmStatusCode::InvalidState as u32;
const SYSTEM_ERROR: u32 = WasmStatusCode::SystemError as u32;

/// [`serialize`] が返すガード。破棄で、開いたままのセッションを破棄する。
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
    }
}

/// 他のテストの終了を待ってロックを取る。失敗したテストの後も続ける。
fn serialize() -> Serial {
    let lock = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Serial { _lock: lock }
}

/// 16 進数の文字列をバイト列にする。
fn decode_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| match std::str::from_utf8(pair) {
            Ok(digits) => match u8::from_str_radix(digits, 16) {
                Ok(byte) => byte,
                Err(error) => panic!("16 進数の解析に失敗: {error}"),
            },
            Err(error) => panic!("16 進数の解析に失敗: {error}"),
        })
        .collect()
}

/// 高速な鍵導出パラメータで、[`PASSWORD`] と [`RECOVERY_CODE`] の Vault (Slot 1 は無い) を作る。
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

/// `bytes` を開いてハンドルを返す。ハンドルは [`Serial`] の破棄で破棄される。
fn open_ok(bytes: &[u8]) -> u32 {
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

/// 入力を複写して PRF で解錠し、状態コードと、呼び出し後の入力を返す。
fn unlock_prf(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    let status =
        unsafe { fidelogic_wasm_vault_unlock_prf(handle, buffer.as_mut_ptr(), buffer.len()) };
    (status, buffer)
}

/// 入力を複写してリカバリーコードで解錠する。
fn unlock_recovery(handle: u32, input: &[u8]) -> u32 {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    unsafe { fidelogic_wasm_vault_unlock_recovery_code(handle, buffer.as_mut_ptr(), buffer.len()) }
}

/// 入力を複写してリカバリーコードで再認証する。
fn reauth_recovery(handle: u32, input: &[u8]) -> u32 {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    unsafe { fidelogic_wasm_vault_reauth_recovery_code(handle, buffer.as_mut_ptr(), buffer.len()) }
}

/// 入力を複写して Slot 1 を追加し、状態コードと、呼び出し後の PRF の入力を返す。
fn add_prf_slot(handle: u32, prf: &[u8], salt: &[u8]) -> (u32, Vec<u8>) {
    let mut buffer = prf.to_vec();
    // SAFETY: `buffer` は読み書き可能、`salt` は読み取り可能な領域で、重ならない。
    let status = unsafe {
        fidelogic_wasm_vault_add_prf_slot(
            handle,
            buffer.as_mut_ptr(),
            buffer.len(),
            salt.as_ptr(),
            salt.len(),
        )
    };
    (status, buffer)
}

/// 施錠中の salt を読み、状態コードと、呼び出し後の出力先を返す。出力先は呼び出しの前に `0xEE` で埋める。
fn prf_salt(handle: u32) -> (u32, [u8; 32]) {
    let mut salt = [0xEEu8; 32];
    // SAFETY: `salt` は 32 バイトの書き込み可能な領域である。
    let status = unsafe { fidelogic_wasm_vault_prf_salt(handle, &mut salt) };
    (status, salt)
}

/// すべてのバイトが 0 であるかを返す。
fn is_cleared(buffer: &[u8]) -> bool {
    buffer.iter().all(|&byte| byte == 0)
}

#[test]
fn test_unlock_prf_opens_v1_prf_vector_and_clears_input() {
    let _serial = serialize();
    let handle = open_ok(V1_PRF_VAULT);
    let secret = decode_hex(V1_PRF_SECRET_HEX);

    let (status, input) = unlock_prf(handle, &secret);
    assert_eq!(status, SUCCESS, "v1-prf.fvl の PRF での解錠に失敗。");
    assert!(is_cleared(&input), "解錠に成功した入力の消去に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_is_unlocked(handle),
        1,
        "解錠状態の確認に失敗。"
    );

    let (status, input) = unlock_prf(handle, &secret);
    assert_eq!(status, INVALID_STATE, "解錠状態での解錠の拒否に失敗。");
    assert!(is_cleared(&input), "拒否された入力の消去に失敗。");

    assert_eq!(fidelogic_wasm_vault_lock(handle), SUCCESS, "施錠に失敗。");
    assert_eq!(
        unlock_prf(handle, &secret).0,
        SUCCESS,
        "施錠の後の PRF での再解錠に失敗。"
    );
}

#[test]
fn test_unlock_prf_failures_report_authentication_failed_and_clear_input() {
    let _serial = serialize();
    let handle = open_ok(V1_PRF_VAULT);
    let secret = decode_hex(V1_PRF_SECRET_HEX);
    let wrong_32 = [0x11u8; 32];
    let long_wrong = [0x22u8; 64];

    let cases: [(&str, &[u8]); 5] = [
        ("31 バイト", &secret[..31]),
        ("誤った 32 バイト", &wrong_32),
        ("誤った 64 バイト", &long_wrong),
        ("空", &[]),
        ("1 バイト", &secret[..1]),
    ];
    for (label, input) in cases {
        let (status, after) = unlock_prf(handle, input);
        assert_eq!(
            status, AUTHENTICATION_FAILED,
            "{label}の入力の失敗の一様化に失敗。"
        );
        assert!(is_cleared(&after), "{label}の入力の消去に失敗。");
        assert_eq!(
            fidelogic_wasm_vault_is_unlocked(handle),
            0,
            "{label}の失敗の後の施錠状態の確認に失敗。"
        );
    }

    // 失敗は施錠状態に戻すだけで、正しい入力で解錠できる。
    let (status, input) = unlock_prf(handle, &secret);
    assert_eq!(status, SUCCESS, "失敗の後の解錠に失敗。");
    assert!(is_cleared(&input), "成功した入力の消去に失敗。");
}

#[test]
fn test_unlock_prf_without_slot1_reports_authentication_failed() {
    let _serial = serialize();
    let handle = open_ok(&sample_vault());
    let (status, input) = unlock_prf(handle, &[0x33u8; 32]);
    assert_eq!(
        status, AUTHENTICATION_FAILED,
        "Slot 1 が無い Vault での失敗の一様化に失敗。"
    );
    assert!(is_cleared(&input), "入力の消去に失敗。");
    assert_eq!(
        unlock_recovery(handle, RECOVERY_CODE),
        SUCCESS,
        "失敗の後の他の経路での解錠に失敗。"
    );
}

#[test]
fn test_unlock_prf_validates_pointer_and_invalid_handle() {
    let _serial = serialize();
    let handle = open_ok(V1_PRF_VAULT);

    // SAFETY: 長さが 0 でないのに NULL の領域は、検証で拒否され、参照されない。
    let status = unsafe { fidelogic_wasm_vault_unlock_prf(handle, std::ptr::null_mut(), 32) };
    assert_eq!(status, INVALID_POINTER, "NULL の入力の拒否に失敗。");

    // 値 0 と、破棄して世代が進んだハンドルは、入力の領域も消去して拒否する。
    let stale = open_ok(V1_PRF_VAULT);
    assert_eq!(
        fidelogic_wasm_vault_destroy(stale),
        SUCCESS,
        "ハンドルの破棄に失敗。"
    );
    for (label, target) in [("値 0", 0), ("破棄したハンドル", stale)] {
        let (status, after) = unlock_prf(target, &[0x44u8; 32]);
        assert_eq!(status, INVALID_STATE, "{label}の拒否に失敗。");
        assert!(is_cleared(&after), "{label}の拒否での入力の消去に失敗。");
    }
}

#[test]
fn test_prf_salt_matches_slot1_and_leaves_output_on_failure() {
    let _serial = serialize();
    let vault = match load_vault(V1_PRF_VAULT) {
        Ok(vault) => vault,
        Err(error) => panic!("v1-prf.fvl の読み込みに失敗: {error}"),
    };
    let Some(slot1) = vault.slots.iter().find(|slot| slot.slot_id() == 1) else {
        panic!("Slot 1 の取得に失敗。");
    };
    let expected = match PrfSlotPayload::from_slot_entry(slot1) {
        Ok(payload) => payload.salt,
        Err(error) => panic!("Slot 1 の解析に失敗: {error}"),
    };

    let handle = open_ok(V1_PRF_VAULT);
    assert_eq!(
        prf_salt(handle),
        (SUCCESS, expected),
        "施錠中の salt の取得に失敗。"
    );

    // Slot 1 が無い Vault は、出力先を変えない。
    let without_prf = open_ok(&sample_vault());
    assert_eq!(
        prf_salt(without_prf),
        (INVALID_STATE, [0xEE; 32]),
        "Slot 1 が無い Vault での拒否と出力先の不変の確認に失敗。"
    );

    // 解錠状態と無効なハンドルも、出力先を変えない。
    assert_eq!(
        unlock_prf(handle, &decode_hex(V1_PRF_SECRET_HEX)).0,
        SUCCESS,
        "salt の取得の後の解錠に失敗。"
    );
    assert_eq!(
        prf_salt(handle),
        (INVALID_STATE, [0xEE; 32]),
        "解錠状態での拒否に失敗。"
    );
    assert_eq!(
        prf_salt(0),
        (INVALID_STATE, [0xEE; 32]),
        "値 0 のハンドルの拒否に失敗。"
    );

    // SAFETY: NULL の出力先は、検証で拒否され、参照されない。
    let status = unsafe { fidelogic_wasm_vault_prf_salt(without_prf, std::ptr::null_mut()) };
    assert_eq!(status, INVALID_POINTER, "NULL の出力先の拒否に失敗。");
}

#[test]
fn test_prf_slot_exports_require_reauthentication_and_clear_prf_input() {
    let _serial = serialize();
    let handle = open_ok(&sample_vault());
    let salt = [0x3Cu8; 32];
    let prf = [0xA5u8; 32];

    // 施錠状態。
    let (status, after) = add_prf_slot(handle, &prf, &salt);
    assert_eq!(status, INVALID_STATE, "施錠状態での追加の拒否に失敗。");
    assert!(is_cleared(&after), "拒否された PRF の入力の消去に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        INVALID_STATE,
        "施錠状態での削除の拒否に失敗。"
    );

    // 解錠状態で再認証が無い。
    let mut password = PASSWORD.to_vec();
    // SAFETY: `password` は読み書き可能な領域である。
    let status = unsafe {
        fidelogic_wasm_vault_unlock_password(handle, password.as_mut_ptr(), password.len())
    };
    assert_eq!(status, SUCCESS, "パスワードでの解錠に失敗。");
    let (status, after) = add_prf_slot(handle, &prf, &salt);
    assert_eq!(status, INVALID_STATE, "再認証が無い追加の拒否に失敗。");
    assert!(is_cleared(&after), "拒否された PRF の入力の消去に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        INVALID_STATE,
        "再認証が無い削除の拒否に失敗。"
    );

    // 再認証の後は、入力の検査へ進む。拒否では PRF の入力を消去し、乱数を読む段階に進む場合も同じである。
    let mut password = PASSWORD.to_vec();
    // SAFETY: `password` は読み書き可能な領域である。
    let status = unsafe {
        fidelogic_wasm_vault_reauth_password(handle, password.as_mut_ptr(), password.len())
    };
    assert_eq!(status, SUCCESS, "パスワードでの再認証に失敗。");

    let (status, after) = add_prf_slot(handle, &prf[..31], &salt);
    assert_eq!(status, INVALID_PARAMETER, "31 バイトの PRF の拒否に失敗。");
    assert!(is_cleared(&after), "拒否された PRF の入力の消去に失敗。");
    let (status, after) = add_prf_slot(handle, &prf, &salt[..31]);
    assert_eq!(status, INVALID_PARAMETER, "31 バイトの salt の拒否に失敗。");
    assert!(is_cleared(&after), "拒否された PRF の入力の消去に失敗。");

    let (status, after) = add_prf_slot(handle, &prf, &salt);
    assert_eq!(
        status, SYSTEM_ERROR,
        "乱数源が無い環境での追加の失敗の報告に失敗。"
    );
    assert!(is_cleared(&after), "失敗した PRF の入力の消去に失敗。");

    // Slot 1 が無い Vault の削除は、乱数を読まずに成功する。
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        SUCCESS,
        "Slot 1 が無い Vault での削除に失敗。"
    );
}

#[test]
fn test_remove_prf_slot_reaches_randomness_when_slot1_exists() {
    let _serial = serialize();
    let handle = open_ok(V1_PRF_VAULT);
    let secret = decode_hex(V1_PRF_SECRET_HEX);
    assert_eq!(
        unlock_prf(handle, &secret).0,
        SUCCESS,
        "PRF での解錠に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        INVALID_STATE,
        "再認証が無い削除の拒否に失敗。"
    );
    assert_eq!(
        reauth_recovery(handle, V1_RECOVERY_CODE),
        SUCCESS,
        "リカバリーコードでの再認証に失敗。"
    );
    // ネイティブのビルドには乱数源が無い。Slot 1 があると、エントリの暗号化し直しで `7` になる。
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        SYSTEM_ERROR,
        "Slot 1 がある Vault での削除の失敗の報告に失敗。"
    );
    // 失敗では Vault を変えず、再認証も消費しない。
    assert_eq!(
        fidelogic_wasm_vault_remove_prf_slot(handle),
        SYSTEM_ERROR,
        "失敗の後の再試行の確認に失敗。"
    );
}

#[test]
fn test_add_prf_slot_validates_pointers_and_clears_prf_input() {
    let _serial = serialize();
    let handle = open_ok(&sample_vault());
    let salt = [0x3Cu8; 32];

    // SAFETY: 長さが 0 でないのに NULL の領域は、検証で拒否され、参照されない。
    let status = unsafe {
        fidelogic_wasm_vault_add_prf_slot(handle, std::ptr::null_mut(), 32, salt.as_ptr(), 32)
    };
    assert_eq!(status, INVALID_POINTER, "NULL の PRF の入力の拒否に失敗。");

    let mut prf = [0xA5u8; 32];
    // SAFETY: `prf` は読み書き可能な領域で、NULL の salt は検証で拒否され、参照されない。
    let status = unsafe {
        fidelogic_wasm_vault_add_prf_slot(handle, prf.as_mut_ptr(), 32, std::ptr::null(), 32)
    };
    assert_eq!(status, INVALID_POINTER, "NULL の salt の拒否に失敗。");
    assert!(
        is_cleared(&prf),
        "salt の検証に失敗した場合の PRF の消去に失敗。"
    );

    // salt が PRF の入力の領域と重なる場合は、拒否して PRF の入力を消去する。
    let mut overlapped = [0xA5u8; 64];
    let base = overlapped.as_mut_ptr();
    // SAFETY: どちらの領域も `overlapped` の中にある。重なりは検証で拒否される。
    let status = unsafe { fidelogic_wasm_vault_add_prf_slot(handle, base, 64, base.add(32), 32) };
    assert_eq!(status, INVALID_POINTER, "重なる領域の拒否に失敗。");
    assert!(
        is_cleared(&overlapped),
        "重なる領域の拒否の後の PRF の消去に失敗。"
    );
}
