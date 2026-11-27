//! Vault のセッションのエクスポートを、C ABI から確かめる結合テスト。
//!
//! セッションの表は静的変数で、同時に 8 件までしか開けない。
//! そのため、このファイルのテストは [`serialize`] で直列に実行し、開いたセッションはテストの中で破棄する。

#![cfg(feature = "profile-vault")]

use std::sync::{Mutex, MutexGuard};

use fidelogic_core::envelope::SLOT_ID_ARGON2ID;
use fidelogic_core::tlv::serialize as serialize_vault;
use fidelogic_core::{
    Argon2Params, KekSlotEntry, RECOVERY_CODE_LEN, SystemError, create_vault, load_vault,
    parse_recovery_code,
};
use fidelogic_wasm::{
    HostBuffer, WasmStatusCode, fidelogic_wasm_vault_create, fidelogic_wasm_vault_destroy,
    fidelogic_wasm_vault_lock, fidelogic_wasm_vault_open, fidelogic_wasm_vault_unlock_password,
    fidelogic_wasm_vault_unlock_recovery_code,
};

/// テストを直列にするためのロック。
static SERIAL: Mutex<()> = Mutex::new(());

/// 正しいマスターパスワード。
const PASSWORD: &[u8] = b"correct horse battery staple";
/// 正しいリカバリーコード。小文字、`O` の読み替え、区切りの違いを含む入力でも解錠できる。
const RECOVERY_CODE: &[u8] = b"FL000-00000-00000-00000-00000-00014";
/// 形式は正しいが、この Vault のものではないリカバリーコード。
const OTHER_RECOVERY_CODE: &[u8] = b"FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10";
/// 同時に開けるセッションの数。
const MAX_SESSIONS: usize = 8;

const SUCCESS: u32 = WasmStatusCode::Success as u32;
const INVALID_POINTER: u32 = WasmStatusCode::InvalidPointer as u32;
const INVALID_PARAMETER: u32 = WasmStatusCode::InvalidParameter as u32;
const EXECUTION_FAILED: u32 = WasmStatusCode::ExecutionFailed as u32;
const AUTHENTICATION_FAILED: u32 = WasmStatusCode::AuthenticationFailed as u32;
const INVALID_STATE: u32 = WasmStatusCode::InvalidState as u32;
const UNSUPPORTED_VERSION: u32 = WasmStatusCode::UnsupportedVersion as u32;

/// 他のテストの終了を待ってロックを取る。失敗したテストの後も続ける。
fn serialize() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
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

/// Slot 0 の `m_cost` を、Wasm の上限 (131,072 KiB) を 1 超える値に書き換える。鍵導出は行わない。
fn exceed_memory_limit(bytes: &[u8]) -> Vec<u8> {
    let Ok(mut vault) = load_vault(bytes) else {
        panic!("Vault の解析に失敗。");
    };
    for slot in &mut vault.slots {
        if slot.slot_id() != SLOT_ID_ARGON2ID {
            continue;
        }
        let mut payload = slot.wrapped_dek().to_vec();
        let Some(field) = payload.get_mut(..4) else {
            panic!("Slot 0 の内容が短すぎます。");
        };
        field.copy_from_slice(&131_073u32.to_be_bytes());
        *slot = match KekSlotEntry::new(slot.slot_id(), slot.kdf_kind(), payload) {
            Ok(rewritten) => rewritten,
            Err(error) => panic!("Slot 0 の書き換えに失敗: {error}"),
        };
    }
    match serialize_vault(&vault) {
        Ok(rewritten) => rewritten,
        Err(error) => panic!("Vault の直列化に失敗: {error}"),
    }
}

/// `bytes` を開き、状態コードとハンドルを返す。
fn open(bytes: &[u8]) -> (u32, u32) {
    let mut handle = u32::MAX;
    // SAFETY: `bytes` と `handle` は有効な領域で、重ならない。
    let status = unsafe { fidelogic_wasm_vault_open(bytes.as_ptr(), bytes.len(), &mut handle) };
    (status, handle)
}

/// `bytes` を開いてハンドルを返す。失敗した場合はテストを止める。
fn open_ok(bytes: &[u8]) -> u32 {
    let (status, handle) = open(bytes);
    assert_eq!(status, SUCCESS, "Vault の読み込みに失敗。");
    assert_ne!(handle, 0, "有効なハンドルの返却に失敗。");
    handle
}

/// 入力を複写して解錠し、状態コードと、呼び出し後の入力を返す関数。
type UnlockFn = fn(u32, &[u8]) -> (u32, Vec<u8>);

/// 入力を複写してパスワードで解錠し、状態コードと、呼び出し後の入力を返す。
fn unlock_password(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    let status =
        unsafe { fidelogic_wasm_vault_unlock_password(handle, buffer.as_mut_ptr(), buffer.len()) };
    (status, buffer)
}

/// 入力を複写してリカバリーコードで解錠し、状態コードと、呼び出し後の入力を返す。
fn unlock_recovery(handle: u32, input: &[u8]) -> (u32, Vec<u8>) {
    let mut buffer = input.to_vec();
    // SAFETY: `buffer` は `buffer.len()` バイトの読み書き可能な領域である。
    let status = unsafe {
        fidelogic_wasm_vault_unlock_recovery_code(handle, buffer.as_mut_ptr(), buffer.len())
    };
    (status, buffer)
}

/// すべてのバイトが 0 であるかを返す。
fn is_cleared(buffer: &[u8]) -> bool {
    buffer.iter().all(|&byte| byte == 0)
}

#[test]
fn test_session_lifecycle() {
    let _serial = serialize();
    let bytes = sample_vault();
    let handle = open_ok(&bytes);

    assert_eq!(
        unlock_password(handle, b"wrong").0,
        AUTHENTICATION_FAILED,
        "誤ったパスワードの拒否に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        SUCCESS,
        "パスワードによる解錠に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        INVALID_STATE,
        "解錠状態での解錠の拒否に失敗。"
    );
    assert_eq!(fidelogic_wasm_vault_lock(handle), SUCCESS, "施錠に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_lock(handle),
        INVALID_STATE,
        "施錠状態での施錠の拒否に失敗。"
    );

    assert_eq!(
        unlock_recovery(handle, OTHER_RECOVERY_CODE).0,
        AUTHENTICATION_FAILED,
        "別のリカバリーコードの拒否に失敗。"
    );
    assert_eq!(
        unlock_recovery(handle, b"fl0o0 00000 0000000000 00000-0oo14").0,
        SUCCESS,
        "表記の揺れを含むリカバリーコードによる解錠に失敗。"
    );

    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "解錠状態のセッションの破棄に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        INVALID_STATE,
        "二重の破棄の拒否に失敗。"
    );
    assert_eq!(
        unlock_password(handle, PASSWORD).0,
        INVALID_STATE,
        "破棄したハンドルの拒否に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_lock(handle),
        INVALID_STATE,
        "破棄したハンドルの施錠の拒否に失敗。"
    );

    let reopened = open_ok(&bytes);
    assert_ne!(reopened, handle, "再利用した枠のハンドルの区別に失敗。");
    assert_eq!(
        fidelogic_wasm_vault_destroy(reopened),
        SUCCESS,
        "施錠状態のセッションの破棄に失敗。"
    );
}

#[test]
fn test_unlock_clears_input_on_every_outcome() {
    let _serial = serialize();
    let bytes = sample_vault();
    let handle = open_ok(&bytes);

    let cases: [(&str, UnlockFn, &[u8], u32); 6] = [
        (
            "誤ったパスワード",
            unlock_password,
            b"wrong",
            AUTHENTICATION_FAILED,
        ),
        (
            "UTF-8 でないパスワード",
            unlock_password,
            b"\xFF\xFE",
            AUTHENTICATION_FAILED,
        ),
        (
            "形式の誤ったコード",
            unlock_recovery,
            b"FL000",
            AUTHENTICATION_FAILED,
        ),
        ("正しいパスワード", unlock_password, PASSWORD, SUCCESS),
        (
            "解錠状態でのコード",
            unlock_recovery,
            RECOVERY_CODE,
            INVALID_STATE,
        ),
        (
            "解錠状態でのパスワード",
            unlock_password,
            PASSWORD,
            INVALID_STATE,
        ),
    ];
    for (name, unlock, input, expected) in cases {
        let (status, after) = unlock(handle, input);
        assert_eq!(status, expected, "{name}: 状態コードの検証に失敗。");
        assert!(is_cleared(&after), "{name}: 入力の消去に失敗。");
    }

    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
    for (name, unlock, input) in [
        (
            "無効なハンドルへのパスワード",
            unlock_password as UnlockFn,
            PASSWORD,
        ),
        ("無効なハンドルへのコード", unlock_recovery, RECOVERY_CODE),
    ] {
        let (status, after) = unlock(handle, input);
        assert_eq!(status, INVALID_STATE, "{name}: 拒否に失敗。");
        assert!(is_cleared(&after), "{name}: 入力の消去に失敗。");
    }
}

#[test]
fn test_open_reports_status_and_clears_handle() {
    let _serial = serialize();
    let bytes = sample_vault();
    let mut unsupported = bytes.clone();
    unsupported[4] = 2;
    let mut trailing = bytes.clone();
    trailing.push(0);

    let over_limit = exceed_memory_limit(&bytes);

    let cases: [(&str, &[u8], u32); 4] = [
        ("上限を超える鍵導出のメモリ", &over_limit, INVALID_PARAMETER),
        ("非対応のバージョン", &unsupported, UNSUPPORTED_VERSION),
        ("末尾の余分なバイト", &trailing, EXECUTION_FAILED),
        ("マジックの不一致", b"NOTAVAULT", EXECUTION_FAILED),
    ];
    for (name, input, expected) in cases {
        let (status, handle) = open(input);
        assert_eq!(status, expected, "{name}: 状態コードの検証に失敗。");
        assert_eq!(handle, 0, "{name}: 失敗時のハンドルの初期化に失敗。");
    }
}

#[test]
fn test_open_validates_pointers() {
    let _serial = serialize();
    let bytes = sample_vault();
    let mut handle = u32::MAX;

    // SAFETY: 長さが 0 でない NULL と長さ 0 は、領域を読まずに拒否される。
    let null_input = unsafe { fidelogic_wasm_vault_open(core::ptr::null(), 8, &mut handle) };
    assert_eq!(null_input, INVALID_POINTER, "NULL の入力の拒否に失敗。");
    // SAFETY: 同上。
    let empty_input = unsafe { fidelogic_wasm_vault_open(bytes.as_ptr(), 0, &mut handle) };
    assert_eq!(empty_input, INVALID_POINTER, "長さ 0 の入力の拒否に失敗。");
    assert_eq!(handle, 0, "失敗時のハンドルの初期化に失敗。");

    // SAFETY: 出力先が無効な場合は、どこにも書かずに拒否される。
    let null_output =
        unsafe { fidelogic_wasm_vault_open(bytes.as_ptr(), bytes.len(), core::ptr::null_mut()) };
    assert_eq!(null_output, INVALID_POINTER, "NULL の出力先の拒否に失敗。");

    let mut storage = [0u32; 2];
    let misaligned = storage
        .as_mut_ptr()
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<u32>();
    // SAFETY: 同上。
    let misaligned_output =
        unsafe { fidelogic_wasm_vault_open(bytes.as_ptr(), bytes.len(), misaligned) };
    assert_eq!(
        misaligned_output, INVALID_POINTER,
        "整列していない出力先の拒否に失敗。"
    );

    let mut overlapping = bytes.clone();
    // 入力の内側で、4 バイトに整列した位置を出力先にする。
    let offset = overlapping
        .as_ptr()
        .align_offset(core::mem::align_of::<u32>())
        + 4;
    let inside = overlapping.as_mut_ptr().wrapping_add(offset).cast::<u32>();
    // SAFETY: 同上。
    let overlap =
        unsafe { fidelogic_wasm_vault_open(overlapping.as_ptr(), overlapping.len(), inside) };
    assert_eq!(overlap, INVALID_POINTER, "入力と重なる出力先の拒否に失敗。");
    assert_eq!(overlapping, bytes, "拒否した呼び出しでの入力の保持に失敗。");
}

#[test]
fn test_unlock_rejects_null_input() {
    let _serial = serialize();
    let bytes = sample_vault();
    let handle = open_ok(&bytes);
    // SAFETY: 長さが 0 でない NULL は、領域を読まずに拒否される。
    let password =
        unsafe { fidelogic_wasm_vault_unlock_password(handle, core::ptr::null_mut(), 4) };
    // SAFETY: 同上。
    let code =
        unsafe { fidelogic_wasm_vault_unlock_recovery_code(handle, core::ptr::null_mut(), 4) };
    assert_eq!(
        (password, code),
        (INVALID_POINTER, INVALID_POINTER),
        "NULL の入力の拒否に失敗。"
    );
    // SAFETY: 長さ 0 の入力は領域を読まない。
    let empty_password =
        unsafe { fidelogic_wasm_vault_unlock_password(handle, core::ptr::null_mut(), 0) };
    // SAFETY: 同上。
    let empty_code =
        unsafe { fidelogic_wasm_vault_unlock_recovery_code(handle, core::ptr::null_mut(), 0) };
    assert_eq!(
        (empty_password, empty_code),
        (AUTHENTICATION_FAILED, AUTHENTICATION_FAILED),
        "空の入力の拒否に失敗。"
    );
    assert_eq!(
        fidelogic_wasm_vault_destroy(handle),
        SUCCESS,
        "破棄に失敗。"
    );
}

#[test]
fn test_open_rejects_when_table_is_full() {
    let _serial = serialize();
    let bytes = sample_vault();
    let handles: Vec<u32> = (0..MAX_SESSIONS).map(|_| open_ok(&bytes)).collect();
    let (status, handle) = open(&bytes);
    assert_eq!(
        status, INVALID_STATE,
        "上限を超えるセッションの拒否に失敗。"
    );
    assert_eq!(handle, 0, "失敗時のハンドルの初期化に失敗。");

    for &opened in &handles {
        assert_eq!(
            fidelogic_wasm_vault_destroy(opened),
            SUCCESS,
            "破棄に失敗。"
        );
    }
    let reopened = open_ok(&bytes);
    assert_eq!(
        fidelogic_wasm_vault_destroy(reopened),
        SUCCESS,
        "破棄後の枠の再利用に失敗。"
    );
}

#[test]
fn test_create_rejects_empty_password() {
    let marker = HostBuffer {
        ptr: core::ptr::dangling_mut(),
        len: usize::MAX,
    };
    let mut vault_out = marker;
    let mut code_out = marker;
    // SAFETY: 長さ 0 の入力は領域を読まない。出力先はどちらも有効な `HostBuffer` の領域である。
    let status = unsafe {
        fidelogic_wasm_vault_create(core::ptr::null_mut(), 0, &mut vault_out, &mut code_out)
    };
    assert_eq!(status, INVALID_PARAMETER, "空のパスワードの拒否に失敗。");
    assert_eq!(
        (vault_out, code_out),
        (HostBuffer::EMPTY, HostBuffer::EMPTY),
        "拒否した作成の出力の初期化に失敗。"
    );
}

#[test]
fn test_invalid_handles_are_rejected() {
    let _serial = serialize();
    for handle in [0, u32::MAX, 7] {
        assert_eq!(
            fidelogic_wasm_vault_lock(handle),
            INVALID_STATE,
            "{handle}: 施錠の拒否に失敗。"
        );
        assert_eq!(
            fidelogic_wasm_vault_destroy(handle),
            INVALID_STATE,
            "{handle}: 破棄の拒否に失敗。"
        );
        assert_eq!(
            unlock_password(handle, PASSWORD).0,
            INVALID_STATE,
            "{handle}: 解錠の拒否に失敗。"
        );
    }
}
