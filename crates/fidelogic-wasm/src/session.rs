//! # Vault のセッション
//!
//! C ABI のエクスポートが使う、Vault の作成、読み込み、解錠の処理である。
//! ポインタ、静的変数、ホストの乱数源を扱わず、表と乱数源を引数で受け取る。
//!
//! ## Session Table
//!
//! セッションはハンドル表 ([`SessionTable`]) の 1 行で、状態機械と、読み込んだ [`Vault`] を持つ。
//! 状態の遷移はハンドル表の規則に従い、表の操作の前後で観測できる状態は `Locked` と `Unlocked` だけである。
//!
//! ## Unlocking
//!
//! 解錠は次の順に行う。どの段階の失敗も [`WasmStatusCode::AuthenticationFailed`] にそろえ、
//! DEK を消去して `Locked` へ戻す (ハンドル表の `unlock`)。
//!
//! 1. 入力を正準化する。パスワードは UTF-8 として読み、PRECIS の `OpaqueString` で正準化する。
//!    リカバリーコードはコアの [`parse_recovery_code`] で読み取り、チェックサムを確かめる。
//!    形式の誤りは、鍵導出をせずに失敗にする。
//! 2. コアの [`VaultEngine::unlock_vault_with_credential`] で解錠する。対象のスロットが無い場合と無効な場合は、
//!    同じ種類のダミーの演算を行う。
//! 3. DEK で全エントリとマニフェストを認証する ([`open_entries`])。復号したエントリは保持せず、消去する。
//!
//! リカバリーコードは、正準化を伴わない [`SlotCredential::recovery`] に渡す。
//!
//! ## Key Derivation Limit
//!
//! 読み込みでは、Slot 0 の `m_cost` が [`MAX_WASM_SLOT0_M_COST_KIB`] を超える Vault を拒否する。
//! 解錠とダミーの演算は Slot 0 の値で鍵導出を行うため、メモリを確保する前に、平文の値だけで判断する。
//! `t_cost` と `p_cost` はコアの上限に任せる。コアが解析できない Slot 0 の値は、鍵導出に使われない。
//!
//! ## Creation
//!
//! 作成では、リカバリーコードの乱数、Vault の組み立て ([`create_vault`]) の順に乱数を読む。
//! リカバリーコードはモジュールの中で作り、ホストからは受け取らない。

use alloc::vec::Vec;

use fidelogic_core::entry::open_entries;
use fidelogic_core::envelope::{SLOT_ID_ARGON2ID, VaultEngine};
use fidelogic_core::error::{SystemError, TlvParseError, VaultError};
use fidelogic_core::kdf::Argon2Params;
use fidelogic_core::precis::PrecisProfile;
use fidelogic_core::recovery_code::{
    GROUPED_RECOVERY_CODE_LEN, RECOVERY_CODE_LEN, RECOVERY_SECRET_LEN, encode_recovery_code,
    group_recovery_code, parse_recovery_code,
};
use fidelogic_core::slots::{Argon2idSlotPayload, SlotCredential};
use fidelogic_core::tlv::{KekSlotEntry, Vault};
use fidelogic_core::vault_create::create_vault;
use fidelogic_core::vault_load::load_vault;
use fidelogic_core::zeroize::{SecretBytes, SecretVec};
use fidelogic_core::{CipherSuiteId, VaultCipher};

use crate::WasmStatusCode;
use crate::handle_table::{HandleTable, MAX_SESSIONS, SessionHandle};

/// Wasm で受け付ける Slot 0 の `m_cost` の上限 (KiB 単位、128 MiB)。
pub(crate) const MAX_WASM_SLOT0_M_COST_KIB: u32 = 131_072;

/// セッションの表。付随データは読み込んだ Vault である。
pub(crate) type SessionTable = HandleTable<Vault, MAX_SESSIONS>;

/// Vault のバイト列を読み込み、施錠状態のセッションを表に登録する。
///
/// # Errors
///
/// - 非対応のフォーマットバージョンは [`WasmStatusCode::UnsupportedVersion`]。
/// - その他の解析の失敗は [`WasmStatusCode::ExecutionFailed`]。
/// - Slot 0 の `m_cost` が [`MAX_WASM_SLOT0_M_COST_KIB`] を超える場合は [`WasmStatusCode::InvalidParameter`]。
/// - 表に空きが無い場合は [`WasmStatusCode::InvalidState`]。
pub(crate) fn open(
    table: &mut SessionTable,
    bytes: &[u8],
) -> Result<SessionHandle, WasmStatusCode> {
    let vault = load_vault(bytes).map_err(|error| match error {
        TlvParseError::UnsupportedVersion => WasmStatusCode::UnsupportedVersion,
        _ => WasmStatusCode::ExecutionFailed,
    })?;
    if exceeds_wasm_kdf_limit(&vault.slots) {
        return Err(WasmStatusCode::InvalidParameter);
    }
    let engine = VaultEngine::from_slot_entries(&vault.slots);
    table.open(engine, vault)
}

/// 施錠状態のセッションを、利用者が入力したパスワードで解錠する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Locked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - 正準化、解錠、エントリの認証のいずれかの失敗は [`WasmStatusCode::AuthenticationFailed`]。
pub(crate) fn unlock_with_password(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.unlock(handle, |engine, vault| {
        let password =
            canonicalize_password(input).map_err(|()| VaultError::AuthenticationFailed)?;
        engine
            .unlock_vault_with_credential(vault, SlotCredential::password(password.as_slice()))?;
        authenticate_entries(engine, vault)
    })
}

/// 施錠状態のセッションを、利用者が入力したリカバリーコードで解錠する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// [`unlock_with_password`] と同じ。
pub(crate) fn unlock_with_recovery_code(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.unlock(handle, |engine, vault| {
        let mut code = SecretBytes::<RECOVERY_CODE_LEN>::zero();
        parse_recovery_code(input, code.as_mut_bytes())
            .map_err(|_| VaultError::AuthenticationFailed)?;
        engine.unlock_vault_with_credential(vault, SlotCredential::recovery(code.as_slice()))?;
        authenticate_entries(engine, vault)
    })
}

/// 利用者が入力したパスワードで、新しい Vault を作る。
///
/// # Args
///
/// - `input`: 正準化前のパスワード。
/// - `params`: Slot 0 の鍵導出パラメータ。
/// - `grouped_code`: 5 文字ずつ `-` で区切ったリカバリーコードの出力先。成功した場合に限り書く。
///   コードは秘密である。値で返すと移動元の複製がスタックに残るため、呼び出し元の領域に直接書く。
/// - `fill_random`: リカバリーコードの乱数 (16 バイト) を読み、続けて [`create_vault`] の順に読む。
///
/// # Errors
///
/// - パスワードが UTF-8 でない場合と、正準化で拒否された場合は [`WasmStatusCode::InvalidParameter`]。
///   乱数は読まない。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - 鍵導出、暗号化、直列化の失敗は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn create<R>(
    input: &[u8],
    params: &Argon2Params,
    grouped_code: &mut SecretBytes<GROUPED_RECOVERY_CODE_LEN>,
    mut fill_random: R,
) -> Result<Vec<u8>, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let password = canonicalize_password(input).map_err(|()| WasmStatusCode::InvalidParameter)?;
    let mut code = SecretBytes::<RECOVERY_CODE_LEN>::zero();
    {
        let mut secret = SecretBytes::<RECOVERY_SECRET_LEN>::zero();
        fill_random(secret.as_mut_slice())?;
        encode_recovery_code(secret.as_bytes(), code.as_mut_bytes());
    }
    let bytes = create_vault(password.as_slice(), code.as_bytes(), params, fill_random).map_err(
        |error| match error {
            VaultError::System(_) => WasmStatusCode::SystemError,
            _ => WasmStatusCode::ExecutionFailed,
        },
    )?;
    group_recovery_code(code.as_bytes(), grouped_code.as_mut_bytes());
    Ok(bytes)
}

/// 入力を UTF-8 として読み、PRECIS の `OpaqueString` で正準化する。
///
/// 入力を借用するだけで、正準化の前の複写は作らない。CLI のパスワードの正準化と同じ規則である。
fn canonicalize_password(input: &[u8]) -> Result<SecretVec, ()> {
    let text = core::str::from_utf8(input).map_err(|_| ())?;
    PrecisProfile::OpaqueString
        .enforce_str_secret(text)
        .map_err(|_| ())
}

/// Slot 0 のいずれかが、Wasm の上限を超える `m_cost` を持つかを返す。
///
/// 同じ識別子のスロットが複数ある場合も、すべてを調べる。コアが解析できないスロットは、鍵導出に使われないため数えない。
fn exceeds_wasm_kdf_limit(slots: &[KekSlotEntry]) -> bool {
    slots
        .iter()
        .filter(|slot| slot.slot_id() == SLOT_ID_ARGON2ID)
        .filter_map(|slot| Argon2idSlotPayload::from_slot_entry(slot).ok())
        .any(|payload| payload.params.m_cost() > MAX_WASM_SLOT0_M_COST_KIB)
}

/// 解錠した DEK で、全エントリとマニフェストを認証する。復号したエントリは破棄時に消去する。
fn authenticate_entries(engine: &VaultEngine, vault: &Vault) -> Result<(), VaultError> {
    let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
    let cipher = VaultCipher::new(suite, engine.dek()?.as_bytes());
    open_entries(&cipher, vault).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use fidelogic_core::entry::{EntrySource, seal_vault};
    use fidelogic_core::envelope::VaultState;
    use fidelogic_core::slots::MAX_SLOT0_M_COST;
    use fidelogic_core::tlv::{TlvRecord, deserialize, serialize};

    const PASSWORD: &[u8] = b"correct horse battery staple";
    /// 乱数が全ビット 0 のリカバリーコード。
    const RECOVERY_CODE: &[u8] = b"FL000-00000-00000-00000-00000-00014";
    /// 形式は正しいが、Vault のものではないリカバリーコード (乱数が全ビット 1)。
    const OTHER_RECOVERY_CODE: &[u8] = b"FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10";

    const AUTH_FAILED: WasmStatusCode = WasmStatusCode::AuthenticationFailed;
    const INVALID_STATE: WasmStatusCode = WasmStatusCode::InvalidState;

    type TestResult = Result<(), String>;

    /// 呼び出しの順に、全バイトが 1, 2, 3, ... となる値で埋める乱数源。要求された長さを記録する。
    fn counting_source(
        lengths: &mut Vec<usize>,
    ) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        move |destination| {
            lengths.push(destination.len());
            let value =
                u8::try_from(lengths.len()).map_err(|_| SystemError::EntropySourceFailed)?;
            destination.fill(value);
            Ok(())
        }
    }

    /// 高速な鍵導出パラメータで、[`PASSWORD`] と [`RECOVERY_CODE`] の Vault を作る。
    fn sample_vault() -> Result<Vault, String> {
        let mut code = [0u8; RECOVERY_CODE_LEN];
        parse_recovery_code(RECOVERY_CODE, &mut code).map_err(|error| format!("{error}"))?;
        let bytes = create_vault(
            PASSWORD,
            &code,
            &Argon2Params::fast_test(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))?;
        load_vault(&bytes).map_err(|error| format!("{error}"))
    }

    fn sample_bytes() -> Result<Vec<u8>, String> {
        serialize(&sample_vault()?).map_err(|error| format!("{error}"))
    }

    /// Slot 0 の `m_cost` だけを `m_cost` に書き換えたバイト列。鍵導出は行わない。
    fn bytes_with_slot0_m_cost(m_cost: u32) -> Result<Vec<u8>, String> {
        let mut vault = sample_vault()?;
        for slot in &mut vault.slots {
            if slot.slot_id() == SLOT_ID_ARGON2ID {
                let mut payload = slot.wrapped_dek().to_vec();
                let Some(field) = payload.get_mut(..4) else {
                    return Err(String::from("Slot 0 の内容が短すぎます。"));
                };
                field.copy_from_slice(&m_cost.to_be_bytes());
                *slot = KekSlotEntry::new(slot.slot_id(), slot.kdf_kind(), payload)
                    .map_err(|error| format!("{error}"))?;
            }
        }
        serialize(&vault).map_err(|error| format!("{error}"))
    }

    /// [`sample_vault`] に、2 チャンクになるエントリ 1 件を封入した Vault。
    fn vault_with_entry() -> Result<Vault, String> {
        let vault = sample_vault()?;
        let mut engine = VaultEngine::from_slot_entries(&vault.slots);
        engine
            .unlock_vault_with_credential(&vault, SlotCredential::password(PASSWORD))
            .map_err(|error| format!("{error}"))?;
        let suite =
            CipherSuiteId::from_u8(vault.header.suite_id).map_err(|error| format!("{error}"))?;
        let dek = engine.dek().map_err(|error| format!("{error}"))?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let data = [0xA5u8; 300];
        let entry = EntrySource {
            entry_id: [7; 16],
            data: &data,
        };
        seal_vault(
            &cipher,
            vault.header,
            vault.slots.clone(),
            &vault.records,
            &[entry],
            counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))
    }

    /// 遷移表の初期状態。
    #[derive(Debug, Clone, Copy)]
    enum Start {
        Locked,
        Unlocked,
        Destroyed,
    }

    /// 遷移表のイベント。
    #[derive(Debug, Clone, Copy)]
    enum Event {
        Password(&'static [u8]),
        RecoveryCode(&'static [u8]),
        Lock,
        Destroy,
    }

    /// 遷移の後の観測。`None` はハンドルが無効であることを表す。
    type Observed = Option<VaultState>;

    /// 初期状態のセッションを作り、表とハンドルを返す。
    fn start(at: Start) -> Result<(SessionTable, SessionHandle), String> {
        let mut table = SessionTable::new();
        let handle = open(&mut table, &sample_bytes()?).map_err(|code| format!("{code:?}"))?;
        match at {
            Start::Locked => {}
            Start::Unlocked => unlock_with_password(&mut table, handle, PASSWORD)
                .map_err(|code| format!("{code:?}"))?,
            Start::Destroyed => table.destroy(handle).map_err(|code| format!("{code:?}"))?,
        }
        Ok((table, handle))
    }

    fn apply(
        table: &mut SessionTable,
        handle: SessionHandle,
        event: Event,
    ) -> Result<(), WasmStatusCode> {
        match event {
            Event::Password(input) => unlock_with_password(table, handle, input),
            Event::RecoveryCode(input) => unlock_with_recovery_code(table, handle, input),
            Event::Lock => table.lock(handle),
            Event::Destroy => table.destroy(handle),
        }
    }

    /// 遷移表を検査する。各行は (初期状態, イベント, 期待する結果, 期待する観測)。
    fn check_cells(cells: &[(Start, Event, Result<(), WasmStatusCode>, Observed)]) -> TestResult {
        for &(at, event, expected, observed) in cells {
            let (mut table, handle) = start(at)?;
            let result = apply(&mut table, handle, event);
            assert_eq!(
                result, expected,
                "{at:?} での {event:?} の結果の確認に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                observed,
                "{at:?} での {event:?} の後の状態の確認に失敗。"
            );
        }
        Ok(())
    }

    const LOCKED: Observed = Some(VaultState::Locked);
    const UNLOCKED: Observed = Some(VaultState::Unlocked);

    #[test]
    fn test_transitions_from_locked() -> TestResult {
        check_cells(&[
            (Start::Locked, Event::Password(PASSWORD), Ok(()), UNLOCKED),
            (
                Start::Locked,
                Event::RecoveryCode(RECOVERY_CODE),
                Ok(()),
                UNLOCKED,
            ),
            // 区切り、大文字と小文字、誤読しやすい文字の読み替えを経ても解錠できる。
            (
                Start::Locked,
                Event::RecoveryCode(b"fl000 ooooo 00000 00000 00000 000i4".as_slice()),
                Ok(()),
                UNLOCKED,
            ),
            (Start::Locked, Event::Lock, Err(INVALID_STATE), LOCKED),
            (Start::Locked, Event::Destroy, Ok(()), None),
        ])
    }

    #[test]
    fn test_authentication_failures_return_to_locked() -> TestResult {
        let cells: [(&str, Event); 9] = [
            ("誤ったパスワード", Event::Password(b"wrong password")),
            ("空のパスワード", Event::Password(b"")),
            ("UTF-8 でないパスワード", Event::Password(b"\xff\xfe")),
            (
                "正準化で拒否されるパスワード",
                Event::Password(b"tab\tpassword"),
            ),
            (
                "別のリカバリーコード",
                Event::RecoveryCode(OTHER_RECOVERY_CODE),
            ),
            (
                "チェックサムの誤り",
                Event::RecoveryCode(b"FL000-00000-00000-00000-00000-00015"),
            ),
            ("文字数の誤り", Event::RecoveryCode(b"FL000-00000")),
            (
                "使えない文字",
                Event::RecoveryCode(b"FL000-00000-00000-00000-00000-0001U"),
            ),
            ("空のリカバリーコード", Event::RecoveryCode(b"")),
        ];
        for (name, event) in cells {
            let (mut table, handle) = start(Start::Locked)?;
            assert_eq!(
                apply(&mut table, handle, event),
                Err(AUTH_FAILED),
                "{name}の拒否に失敗。"
            );
            assert_eq!(table.state(handle).ok(), LOCKED, "{name}の後の施錠に失敗。");
            // 失敗の後も、正しい資格情報で解錠できる。
            assert_eq!(
                unlock_with_password(&mut table, handle, PASSWORD),
                Ok(()),
                "{name}の後の解錠に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_transitions_from_unlocked() -> TestResult {
        check_cells(&[
            (
                Start::Unlocked,
                Event::Password(PASSWORD),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::Password(b"wrong password"),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::RecoveryCode(RECOVERY_CODE),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::RecoveryCode(b""),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (Start::Unlocked, Event::Lock, Ok(()), LOCKED),
            (Start::Unlocked, Event::Destroy, Ok(()), None),
        ])
    }

    #[test]
    fn test_transitions_from_destroyed() -> TestResult {
        check_cells(&[
            (
                Start::Destroyed,
                Event::Password(PASSWORD),
                Err(INVALID_STATE),
                None,
            ),
            (
                Start::Destroyed,
                Event::RecoveryCode(RECOVERY_CODE),
                Err(INVALID_STATE),
                None,
            ),
            (Start::Destroyed, Event::Lock, Err(INVALID_STATE), None),
            (Start::Destroyed, Event::Destroy, Err(INVALID_STATE), None),
        ])
    }

    #[test]
    fn test_unlock_authenticates_entries() -> TestResult {
        // マニフェストは末尾のレコードで、最後のバイトはその認証タグに含まれる。
        let mut bytes = sample_bytes()?;
        let Some(last) = bytes.last_mut() else {
            return Err(String::from("Vault が空です。"));
        };
        *last ^= 0x01;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Err(AUTH_FAILED),
            "改ざんしたマニフェストの拒否に失敗。"
        );
        assert_eq!(
            table.state(handle).ok(),
            LOCKED,
            "改ざんの検出後の施錠に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
            Err(AUTH_FAILED),
            "改ざんしたマニフェストのリカバリーコードでの拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_unlock_authenticates_every_entry_record() -> TestResult {
        let vault = vault_with_entry()?;
        let sealed = serialize(&vault).map_err(|error| format!("{error}"))?;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &sealed).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Ok(()),
            "エントリを持つ Vault の解錠に失敗。"
        );
        assert_eq!(table.destroy(handle), Ok(()), "破棄に失敗。");

        // 先頭はマニフェスト、残りはエントリのチャンクである。どのレコードの改ざんも拒否する。
        assert_eq!(vault.records.len(), 3, "レコードの構成の確認に失敗。");
        for index in 0..vault.records.len() {
            let mut tampered = vault.clone();
            let Some(TlvRecord::Entry(payload)) = tampered.records.get_mut(index) else {
                return Err(format!("{index} 番目のレコードがエントリではありません。"));
            };
            let Some(byte) = payload.ciphertext.first_mut() else {
                return Err(String::from("暗号文が空です。"));
            };
            *byte ^= 0x01;
            let bytes = serialize(&tampered).map_err(|error| format!("{error}"))?;
            let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
            assert_eq!(
                unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
                Err(AUTH_FAILED),
                "{index} 番目のレコードの改ざんの拒否に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                LOCKED,
                "{index} 番目のレコードの改ざんの検出後の施錠に失敗。"
            );
            assert_eq!(table.destroy(handle), Ok(()), "破棄に失敗。");
        }
        Ok(())
    }

    #[test]
    fn test_open_rejects_unreadable_input() -> TestResult {
        let mut unsupported = sample_bytes()?;
        // ヘッダーの 5 バイト目がフォーマットバージョンである。
        let Some(version) = unsupported.get_mut(4) else {
            return Err(String::from("Vault が短すぎます。"));
        };
        *version = 2;
        let mut trailing = sample_bytes()?;
        trailing.push(0);
        let cases: [(&str, Vec<u8>, WasmStatusCode); 4] = [
            (
                "非対応の版",
                unsupported,
                WasmStatusCode::UnsupportedVersion,
            ),
            ("空の入力", Vec::new(), WasmStatusCode::ExecutionFailed),
            (
                "マジックの誤り",
                b"XXXX".repeat(8),
                WasmStatusCode::ExecutionFailed,
            ),
            (
                "末尾の余分なバイト",
                trailing,
                WasmStatusCode::ExecutionFailed,
            ),
        ];
        for (name, bytes, expected) in cases {
            let mut table = SessionTable::new();
            assert_eq!(
                open(&mut table, &bytes).err(),
                Some(expected),
                "{name}の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_open_enforces_slot0_memory_limit() -> TestResult {
        let accepted = bytes_with_slot0_m_cost(MAX_WASM_SLOT0_M_COST_KIB)?;
        let rejected = bytes_with_slot0_m_cost(MAX_WASM_SLOT0_M_COST_KIB + 1)?;
        let mut table = SessionTable::new();
        assert!(
            open(&mut table, &accepted).is_ok(),
            "上限ちょうどの受け付けに失敗。"
        );
        assert_eq!(
            open(&mut table, &rejected).err(),
            Some(WasmStatusCode::InvalidParameter),
            "上限を超える値の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_unparsable_slot0_parameters_are_not_used() -> TestResult {
        // コアの上限 (1 GiB) を超える値の Slot 0 は、コアが解析できないため読み込みでは拒否しない。
        // 鍵導出はこの値で行われず (行われれば 1 GiB を超える確保になる)、解錠は失敗する。
        // スロットの一覧はマニフェストが認証するため、Slot 2 でもエントリの認証で失敗する。
        let bytes = bytes_with_slot0_m_cost(MAX_SLOT0_M_COST + 1)?;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Err(AUTH_FAILED),
            "解析できない Slot 0 での拒否に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
            Err(AUTH_FAILED),
            "書き換えたスロットの一覧の検出に失敗。"
        );
        assert_eq!(table.state(handle).ok(), LOCKED, "失敗の後の施錠に失敗。");
        Ok(())
    }

    #[test]
    fn test_open_rejects_when_table_is_full() -> TestResult {
        let bytes = sample_bytes()?;
        let mut table = SessionTable::new();
        for index in 0..MAX_SESSIONS {
            assert!(
                open(&mut table, &bytes).is_ok(),
                "{index} 件目の登録に失敗。"
            );
        }
        assert_eq!(
            open(&mut table, &bytes).err(),
            Some(INVALID_STATE),
            "満杯の表での拒否に失敗。"
        );
        Ok(())
    }

    /// 作成した Vault と、表示用のリカバリーコード。
    struct Created {
        bytes: Vec<u8>,
        grouped_code: SecretBytes<GROUPED_RECOVERY_CODE_LEN>,
    }

    /// [`create`] を呼び、出力をまとめて返す。
    fn create_collected<R>(
        input: &[u8],
        params: &Argon2Params,
        fill_random: R,
    ) -> Result<Created, WasmStatusCode>
    where
        R: FnMut(&mut [u8]) -> Result<(), SystemError>,
    {
        let mut grouped_code = SecretBytes::zero();
        let bytes = create(input, params, &mut grouped_code, fill_random)?;
        Ok(Created {
            bytes,
            grouped_code,
        })
    }

    #[test]
    fn test_create_reads_code_then_vault_randomness() -> TestResult {
        let mut lengths = Vec::new();
        let created = create_collected(
            PASSWORD,
            &Argon2Params::fast_test(),
            counting_source(&mut lengths),
        )
        .map_err(|code| format!("{code:?}"))?;
        // コードの乱数、DEK、Slot 0 のソルトとノンス、Slot 2 のソルトとノンス、マニフェストのノンス。
        assert_eq!(
            lengths,
            [16, 32, 16, 24, 32, 24, 24],
            "乱数を読む順の確認に失敗。"
        );
        // コードの乱数は全バイトが 1 である。
        let mut expected_code = [0u8; RECOVERY_CODE_LEN];
        encode_recovery_code(&[1; RECOVERY_SECRET_LEN], &mut expected_code);
        let mut expected_grouped = [0u8; GROUPED_RECOVERY_CODE_LEN];
        group_recovery_code(&expected_code, &mut expected_grouped);
        assert_eq!(
            created.grouped_code.as_bytes(),
            &expected_grouped,
            "表示用のコードの確認に失敗。"
        );
        let (vault, rest) = deserialize(&created.bytes).map_err(|error| format!("{error}"))?;
        assert!(
            rest.is_empty(),
            "末尾の余分なバイトが無いことの確認に失敗。"
        );
        let slot_ids: Vec<u8> = vault.slots.iter().map(KekSlotEntry::slot_id).collect();
        assert_eq!(slot_ids, vec![0, 2], "スロットの構成の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_created_vault_unlocks_with_both_credentials() -> TestResult {
        let created = create_collected(
            "Passwörd".as_bytes(),
            &Argon2Params::fast_test(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        let mut table = SessionTable::new();
        let first = open(&mut table, &created.bytes).map_err(|code| format!("{code:?}"))?;
        let second = open(&mut table, &created.bytes).map_err(|code| format!("{code:?}"))?;
        // 正準化が同じ結果になる入力 (NFD の分解された文字) でも解錠できる。
        assert_eq!(
            unlock_with_password(&mut table, first, "Passwo\u{308}rd".as_bytes()),
            Ok(()),
            "パスワードでの解錠に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, second, created.grouped_code.as_bytes()),
            Ok(()),
            "表示用のコードでの解錠に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_create_rejects_password_without_reading_randomness() {
        for (name, input) in [
            ("空のパスワード", b"".as_slice()),
            ("UTF-8 でないパスワード", b"\xff".as_slice()),
            ("正準化で拒否されるパスワード", b"tab\tpassword".as_slice()),
        ] {
            let mut lengths = Vec::new();
            let result = create_collected(
                input,
                &Argon2Params::fast_test(),
                counting_source(&mut lengths),
            );
            assert_eq!(
                result.err(),
                Some(WasmStatusCode::InvalidParameter),
                "{name}の拒否に失敗。"
            );
            assert!(lengths.is_empty(), "{name}での乱数の未使用の確認に失敗。");
        }
    }

    #[test]
    fn test_create_reports_entropy_failure_at_any_request() {
        for failing in 0..7 {
            let mut calls = 0;
            let mut grouped_code = SecretBytes::zero();
            let result = create(
                PASSWORD,
                &Argon2Params::fast_test(),
                &mut grouped_code,
                |buffer: &mut [u8]| {
                    calls += 1;
                    if calls > failing {
                        return Err(SystemError::EntropySourceFailed);
                    }
                    buffer.fill(7);
                    Ok(())
                },
            );
            assert_eq!(
                result.err(),
                Some(WasmStatusCode::SystemError),
                "{} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
            assert_eq!(
                grouped_code.as_bytes(),
                &[0u8; GROUPED_RECOVERY_CODE_LEN],
                "{} 回目の乱数の失敗で出力先が空であることの確認に失敗。",
                failing + 1
            );
        }
    }
}
