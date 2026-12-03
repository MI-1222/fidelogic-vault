//! # Vault の新規作成 (`vault_create`)
//!
//! エントリを持たない新しい Vault を組み立てる入口と、KEK スロットを新しく作る関数を提供する。
//! 乱数源と鍵導出パラメータは呼び出し側が渡す。
//!
//! ## 作成する Vault
//!
//! - フォーマットバージョンは [`SUPPORTED_VAULT_VERSION`]、暗号スイートは XChaCha20-Poly1305、
//!   世代は [`INITIAL_EPOCH_ID`] である。
//! - スロットは Slot 0 (マスターパスワード) と Slot 2 (リカバリーコード) の 2 つで、この順に並べる。
//! - エントリは持たず、空のマニフェストだけを持つ。
//!
//! スロットの関連データには、ヘッダーの不変部 ([`crate::slot_header_binding`]) を結び付ける
//! (`*_for_header` の関数を使う)。
//!
//! ## 秘密の扱い
//!
//! スロットの関数は DEK を [`SecretBytes`] で受け取るため、DEK は `mlock` しない領域に置き、破棄時に消去する。
//! パスワードとリカバリーコードは、このモジュールでは複写せず、参照のまま `slots` の関数へ渡す。
//! 渡した先の扱いは、それぞれの関数の doc に従う。

use alloc::vec;
use alloc::vec::Vec;

use crate::cipher::{CipherSuiteId, VaultCipher};
use crate::entry::seal_vault;
use crate::envelope::DEK_LEN;
use crate::error::{SystemError, VaultError};
use crate::kdf::Argon2Params;
use crate::recovery_code::RECOVERY_CODE_LEN;
use crate::slots::{
    SLOT0_NONCE_LEN, SLOT0_SALT_LEN, SLOT1_NONCE_LEN, SLOT1_SALT_LEN, SLOT2_NONCE_LEN,
    SLOT2_SALT_LEN, wrap_dek_slot0_for_header, wrap_dek_slot1_for_header,
    wrap_dek_slot2_for_header,
};
use crate::tlv::{KekSlotEntry, VaultHeader, serialize};
use crate::vault_load::SUPPORTED_VAULT_VERSION;
use crate::zeroize::SecretBytes;

/// 新しく作る Vault の最初の世代 (`epoch_id`)。
pub const INITIAL_EPOCH_ID: u64 = 1;

/// 新しく作る Vault の暗号スイート。
const NEW_VAULT_SUITE: CipherSuiteId = CipherSuiteId::XChaCha20Poly1305;

/// DEK をマスターパスワードで包んだ、新しい Slot 0 を作る。
///
/// # Args
///
/// - `dek`: 包む DEK。
/// - `header`: スロットを置く Vault のヘッダー。関連データに不変部を結び付ける。
/// - `password`: 正準化済みのパスワード (PRECIS の `OpaqueString`)。
/// - `params`: 鍵導出パラメータ。スロットに記録する。
/// - `fill_random`: ソルト、ノンスの順に乱数を読む。
///
/// # Errors
///
/// - 乱数源が失敗した場合は [`VaultError::System`]。
/// - 鍵導出または暗号化に失敗した場合は、対応する [`VaultError`]。
pub fn new_password_slot<R>(
    dek: &SecretBytes<DEK_LEN>,
    header: &VaultHeader,
    password: &[u8],
    params: &Argon2Params,
    fill_random: &mut R,
) -> Result<KekSlotEntry, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    // ソルトとノンスは秘密ではない。
    let mut salt = [0u8; SLOT0_SALT_LEN];
    let mut nonce = [0u8; SLOT0_NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    wrap_dek_slot0_for_header(dek, password, &salt, &nonce, params, header)
}

/// DEK をリカバリーコードで包んだ、新しい Slot 2 を作る。
///
/// # Args
///
/// - `dek`: 包む DEK。
/// - `header`: スロットを置く Vault のヘッダー。関連データに不変部を結び付ける。
/// - `recovery_code`: 正準形のリカバリーコード ([`crate::encode_recovery_code`] または [`crate::parse_recovery_code`] の出力)。
/// - `fill_random`: ソルト、ノンスの順に乱数を読む。
///
/// # Errors
///
/// [`new_password_slot`] と同じ。
pub fn new_recovery_slot<R>(
    dek: &SecretBytes<DEK_LEN>,
    header: &VaultHeader,
    recovery_code: &[u8; RECOVERY_CODE_LEN],
    fill_random: &mut R,
) -> Result<KekSlotEntry, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    // ソルトとノンスは秘密ではない。
    let mut salt = [0u8; SLOT2_SALT_LEN];
    let mut nonce = [0u8; SLOT2_NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;
    // 正準形は正準化で変化しないため、コードを通常のヒープに複写する `wrap_dek_slot2_code_for_header` は使わない。
    wrap_dek_slot2_for_header(dek, recovery_code, &salt, &nonce, header)
}

/// DEK を WebAuthn PRF の出力で包んだ、新しい Slot 1 を作る。
///
/// ソルトは、ホストが PRF の評価 (登録時の `prf.eval.first`) に使った値で、呼び出し元が渡す。
/// ノンスだけを乱数から読む。
///
/// # Args
///
/// - `dek`: 包む DEK。
/// - `header`: スロットを置く Vault のヘッダー。関連データに不変部を結び付ける。
/// - `prf_secret`: PRF の出力。32 バイト以上でなければならない。
/// - `salt`: PRF の評価に使ったソルト。スロットに記録する。秘密ではない。
/// - `fill_random`: ノンスの乱数を読む。
///
/// # Errors
///
/// - 乱数源が失敗した場合は [`VaultError::System`]。
/// - `prf_secret` が短い場合と、鍵導出または暗号化に失敗した場合は、対応する [`VaultError`]。
pub fn new_prf_slot<R>(
    dek: &SecretBytes<DEK_LEN>,
    header: &VaultHeader,
    prf_secret: &[u8],
    salt: &[u8; SLOT1_SALT_LEN],
    fill_random: &mut R,
) -> Result<KekSlotEntry, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    // ノンスは秘密ではない。
    let mut nonce = [0u8; SLOT1_NONCE_LEN];
    fill_random(&mut nonce)?;
    wrap_dek_slot1_for_header(dek, prf_secret, salt, &nonce, header)
}

/// 同じ識別子の最初のスロットの位置に `slot` を置き、同じ識別子の残りを取り除く。無ければ末尾に加える。
///
/// スロットを作り直すときに、位置と、他のスロットの内容と順序を保つために使う。
/// 同じ識別子のスロットが重複していても、置き換えの後は 1 つになる。識別子の異なるスロットは変えない。
pub fn replace_slot(slots: &mut Vec<KekSlotEntry>, slot: KekSlotEntry) {
    let slot_id = slot.slot_id();
    let position = slots
        .iter()
        .position(|existing| existing.slot_id() == slot_id)
        .unwrap_or(slots.len());
    // `position` より前には同じ識別子が無いため、取り除いた後も挿入の位置は変わらない。
    slots.retain(|existing| existing.slot_id() != slot_id);
    slots.insert(position, slot);
}

/// エントリを持たない新しい Vault を作り、直列化したバイト列を返す。構成はモジュール doc のとおりである。
///
/// # Args
///
/// - `password`: Slot 0 に使う、正準化済みのパスワード。
/// - `recovery_code`: Slot 2 に使う、正準形のリカバリーコード。
/// - `params`: Slot 0 の鍵導出パラメータ。
/// - `fill_random`: DEK、Slot 0 のソルトとノンス、Slot 2 のソルトとノンス、マニフェストのノンスの順に乱数を読む。
///
/// # Errors
///
/// - 乱数源が失敗した場合は [`VaultError::System`]。
/// - 鍵導出、暗号化、直列化に失敗した場合は、対応する [`VaultError`]。
pub fn create_vault<R>(
    password: &[u8],
    recovery_code: &[u8; RECOVERY_CODE_LEN],
    params: &Argon2Params,
    mut fill_random: R,
) -> Result<Vec<u8>, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let header = VaultHeader::new(
        SUPPORTED_VAULT_VERSION,
        NEW_VAULT_SUITE.as_u8(),
        INITIAL_EPOCH_ID,
    );
    let mut dek = SecretBytes::<DEK_LEN>::zero();
    fill_random(dek.as_mut_slice())?;

    let password_slot = new_password_slot(&dek, &header, password, params, &mut fill_random)?;
    let recovery_slot = new_recovery_slot(&dek, &header, recovery_code, &mut fill_random)?;

    let cipher = VaultCipher::new(NEW_VAULT_SUITE, dek.as_bytes());
    let vault = seal_vault(
        &cipher,
        header,
        vec![password_slot, recovery_slot],
        &[],
        &[],
        fill_random,
    )?;
    serialize(&vault).map_err(VaultError::Parse)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{
        INITIAL_EPOCH_ID, create_vault, new_password_slot, new_prf_slot, new_recovery_slot,
        replace_slot,
    };
    use crate::cipher::{CipherSuiteId, VaultCipher};
    use crate::entry::open_entries;
    use crate::envelope::{DEK_LEN, KekSlots, SlotStatus, VaultEngine};
    use crate::error::{SystemError, VaultError};
    use crate::kdf::Argon2Params;
    use crate::recovery_code::{RECOVERY_CODE_LEN, parse_recovery_code};
    use crate::slots::{
        Argon2idSlotPayload, PrfSlotPayload, unwrap_dek_slot0_for_header,
        unwrap_dek_slot1_for_header, unwrap_dek_slot2_for_header,
    };
    use crate::tlv::{KekSlotEntry, Vault, VaultHeader, deserialize};
    use crate::vault_load::SUPPORTED_VAULT_VERSION;
    use crate::zeroize::SecretBytes;

    type TestResult = Result<(), String>;

    const PASSWORD: &[u8] = b"correct horse battery staple";

    /// テストで使うリカバリーコード (乱数が全ビット 0)。
    fn recovery_code() -> Result<[u8; RECOVERY_CODE_LEN], String> {
        let mut code = [0u8; RECOVERY_CODE_LEN];
        parse_recovery_code(b"FL000-00000-00000-00000-00000-00014", &mut code)
            .map_err(|error| format!("{error}"))?;
        Ok(code)
    }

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

    /// 高速な鍵導出パラメータで Vault を作り、解析する。
    fn build_and_parse(lengths: &mut Vec<usize>) -> Result<Vault, String> {
        let contents = create_vault(
            PASSWORD,
            &recovery_code()?,
            &Argon2Params::fast_test(),
            counting_source(lengths),
        )
        .map_err(|error| format!("Vault の作成に失敗: {error}"))?;
        let (vault, rest) = deserialize(&contents).map_err(|error| format!("{error}"))?;
        assert!(
            rest.is_empty(),
            "末尾の余分なバイトが無いことの確認に失敗。"
        );
        Ok(vault)
    }

    #[test]
    fn test_new_vault_has_initial_header_and_two_slots() -> TestResult {
        let vault = build_and_parse(&mut Vec::new())?;
        assert_eq!(vault.header.version, SUPPORTED_VAULT_VERSION);
        assert_eq!(
            vault.header.suite_id,
            CipherSuiteId::XChaCha20Poly1305.as_u8()
        );
        assert_eq!(vault.header.epoch_id, INITIAL_EPOCH_ID);
        assert_eq!((SUPPORTED_VAULT_VERSION, INITIAL_EPOCH_ID), (1, 1));
        let slot_ids: Vec<u8> = vault.slots.iter().map(|slot| slot.slot_id()).collect();
        assert_eq!(slot_ids, [0, 2], "スロットの構成の確認に失敗。");
        Ok(())
    }

    /// DEK、ソルト、ノンスを、すべて乱数源から取ること。
    #[test]
    fn test_new_vault_takes_every_random_value_from_source() -> TestResult {
        let mut lengths = Vec::new();
        let vault = build_and_parse(&mut lengths)?;
        // DEK、Slot 0 のソルトとノンス、Slot 2 のソルトとノンス、マニフェストのノンス。
        assert_eq!(lengths, [32, 16, 24, 32, 24, 24]);

        let [password_slot, recovery_slot] = vault.slots.as_slice() else {
            return Err(String::from("スロットの数の確認に失敗。"));
        };
        let payload = Argon2idSlotPayload::from_slot_entry(password_slot)
            .map_err(|error| format!("{error}"))?;
        assert_eq!(payload.salt, [2; 16], "Slot 0 のソルトの確認に失敗。");
        assert_eq!(payload.nonce, [3; 24], "Slot 0 のノンスの確認に失敗。");
        let params = Argon2Params::fast_test();
        assert_eq!(
            (
                payload.params.m_cost(),
                payload.params.t_cost(),
                payload.params.p_cost()
            ),
            (params.m_cost(), params.t_cost(), params.p_cost()),
            "鍵導出パラメータの記録に失敗。"
        );
        let recovery_payload = recovery_slot.wrapped_dek();
        assert!(
            recovery_payload.windows(32).any(|window| window == [4; 32])
                && recovery_payload.windows(24).any(|window| window == [5; 24]),
            "Slot 2 のソルトとノンスの確認に失敗。"
        );

        let dek = unwrap_dek_slot0_for_header(password_slot, PASSWORD, &vault.header)
            .map_err(|error| format!("{error}"))?;
        assert_eq!(dek.as_bytes(), &[1; DEK_LEN], "DEK の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_both_slots_wrap_the_same_key_and_manifest_opens() -> TestResult {
        let vault = build_and_parse(&mut Vec::new())?;
        let [password_slot, recovery_slot] = vault.slots.as_slice() else {
            return Err(String::from("スロットの数の確認に失敗。"));
        };
        let code = recovery_code()?;
        let from_password = unwrap_dek_slot0_for_header(password_slot, PASSWORD, &vault.header)
            .map_err(|error| format!("{error}"))?;
        let from_recovery = unwrap_dek_slot2_for_header(recovery_slot, &code, &vault.header)
            .map_err(|error| format!("{error}"))?;
        assert_eq!(from_password.as_bytes(), from_recovery.as_bytes());

        let cipher = VaultCipher::new(CipherSuiteId::XChaCha20Poly1305, from_password.as_bytes());
        let entries = open_entries(&cipher, &vault).map_err(|error| format!("{error}"))?;
        assert!(entries.is_empty(), "空の Vault の確認に失敗。");
        Ok(())
    }

    /// 解錠の経路 (状態機械と正準化を通る API) で解錠できることと、誤った資格情報を拒否すること。
    #[test]
    fn test_new_vault_unlocks_through_engine() -> TestResult {
        let vault = build_and_parse(&mut Vec::new())?;
        let engine = || {
            VaultEngine::new(KekSlots::new(
                SlotStatus::Valid,
                SlotStatus::Unset,
                SlotStatus::Valid,
            ))
        };
        engine()
            .unlock_vault_with_password(&vault, PASSWORD)
            .map_err(|error| format!("パスワードでの解錠に失敗: {error}"))?;
        engine()
            .unlock_vault_with_recovery_code(&vault, b"fl000 00000 00000 00000 00000 00014")
            .map_err(|error| format!("リカバリーコードでの解錠に失敗: {error}"))?;
        assert_eq!(
            engine().unlock_vault_with_password(&vault, b"wrong password"),
            Err(VaultError::AuthenticationFailed)
        );
        assert_eq!(
            engine().unlock_vault_with_recovery_code(&vault, b"FLZZZZZZZZZZZZZZZZZZZZZZZZZW10"),
            Err(VaultError::AuthenticationFailed),
            "別のリカバリーコードの拒否に失敗。"
        );
        assert_eq!(
            engine().unlock_vault_with_recovery_code(&vault, &recovery_code()?),
            Ok(())
        );
        Ok(())
    }

    /// スロットの関数が、ソルト、ノンスの順に乱数を読み、ヘッダーの不変部 (世代を除く) に結び付けること。
    #[test]
    fn test_slot_functions_read_salt_then_nonce_and_bind_header() -> TestResult {
        let header = |suite: CipherSuiteId, epoch_id| {
            VaultHeader::new(SUPPORTED_VAULT_VERSION, suite.as_u8(), epoch_id)
        };
        let original = header(CipherSuiteId::XChaCha20Poly1305, 9);
        let later_epoch = header(CipherSuiteId::XChaCha20Poly1305, 10);
        let other_suite = header(CipherSuiteId::Aes256GcmSiv, 9);
        let dek = SecretBytes::new([0x42; DEK_LEN]);
        let code = recovery_code()?;

        let mut lengths = Vec::new();
        let mut source = counting_source(&mut lengths);
        let password_slot = new_password_slot(
            &dek,
            &original,
            PASSWORD,
            &Argon2Params::fast_test(),
            &mut source,
        )
        .map_err(|error| format!("{error}"))?;
        let recovery_slot = new_recovery_slot(&dek, &original, &code, &mut source)
            .map_err(|error| format!("{error}"))?;
        drop(source);
        assert_eq!(lengths, [16, 24, 32, 24], "乱数を読む順の確認に失敗。");
        let payload = Argon2idSlotPayload::from_slot_entry(&password_slot)
            .map_err(|error| format!("{error}"))?;
        assert_eq!(
            (payload.salt, payload.nonce),
            ([1; 16], [2; 24]),
            "Slot 0 のソルトとノンスの確認に失敗。"
        );

        for (name, target, expected) in [
            ("同じヘッダー", original, true),
            ("世代だけが異なるヘッダー", later_epoch, true),
            ("暗号スイートが異なるヘッダー", other_suite, false),
        ] {
            let from_password = unwrap_dek_slot0_for_header(&password_slot, PASSWORD, &target);
            let from_recovery = unwrap_dek_slot2_for_header(&recovery_slot, &code, &target);
            for (slot, result) in [("Slot 0", from_password), ("Slot 2", from_recovery)] {
                match result {
                    Ok(unwrapped) => assert!(
                        expected && unwrapped.as_bytes() == dek.as_bytes(),
                        "{name}での {slot} の解錠の確認に失敗。"
                    ),
                    Err(_) => assert!(!expected, "{name}での {slot} の解錠に失敗。"),
                }
            }
        }
        Ok(())
    }

    /// Slot 1 は、呼び出し元の salt を記録し、ノンスだけを乱数源から読み、ヘッダーに結び付くこと。
    #[test]
    fn test_new_prf_slot_records_given_salt_and_reads_only_nonce() -> TestResult {
        let header = VaultHeader::new(
            SUPPORTED_VAULT_VERSION,
            CipherSuiteId::XChaCha20Poly1305.as_u8(),
            INITIAL_EPOCH_ID,
        );
        let other_suite = VaultHeader::new(
            SUPPORTED_VAULT_VERSION,
            CipherSuiteId::Aes256GcmSiv.as_u8(),
            INITIAL_EPOCH_ID,
        );
        let dek = SecretBytes::new([0x42; DEK_LEN]);
        let prf_secret = [0xA5u8; 32];
        let salt = [0x3Cu8; 32];

        let mut lengths = Vec::new();
        let slot = new_prf_slot(
            &dek,
            &header,
            &prf_secret,
            &salt,
            &mut counting_source(&mut lengths),
        )
        .map_err(|error| format!("{error}"))?;
        assert_eq!(
            lengths,
            [24],
            "乱数を読む対象がノンスだけであることの確認に失敗。"
        );
        let payload = PrfSlotPayload::from_slot_entry(&slot).map_err(|error| format!("{error}"))?;
        assert_eq!(payload.salt, salt, "salt の記録の確認に失敗。");
        assert_eq!(payload.nonce, [1; 24], "ノンスの確認に失敗。");

        let unwrapped = unwrap_dek_slot1_for_header(&slot, &prf_secret, &header)
            .map_err(|error| format!("{error}"))?;
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes(), "DEK の確認に失敗。");
        assert!(
            unwrap_dek_slot1_for_header(&slot, &[0x5Au8; 32], &header).is_err(),
            "誤った PRF の出力の拒否に失敗。"
        );
        assert!(
            unwrap_dek_slot1_for_header(&slot, &prf_secret, &other_suite).is_err(),
            "暗号スイートが異なるヘッダーの拒否に失敗。"
        );

        // 乱数源の失敗と、短い PRF の出力は、拒否する。
        let result = new_prf_slot(&dek, &header, &prf_secret, &salt, &mut |_: &mut [u8]| {
            Err(SystemError::EntropySourceFailed)
        });
        assert_eq!(
            result.map(|_| ()),
            Err(VaultError::System(SystemError::EntropySourceFailed)),
            "乱数の失敗の報告に失敗。"
        );
        let result = new_prf_slot(
            &dek,
            &header,
            &prf_secret[..31],
            &salt,
            &mut counting_source(&mut Vec::new()),
        );
        assert!(result.is_err(), "31 バイトの PRF の出力の拒否に失敗。");
        Ok(())
    }

    /// スロットの関数が、ソルトとノンスのどちらの乱数の失敗も報告すること。
    #[test]
    fn test_slot_functions_report_entropy_failure() -> TestResult {
        let header = VaultHeader::new(
            SUPPORTED_VAULT_VERSION,
            CipherSuiteId::XChaCha20Poly1305.as_u8(),
            INITIAL_EPOCH_ID,
        );
        let dek = SecretBytes::new([0x42; DEK_LEN]);
        let code = recovery_code()?;
        let failure = Err(VaultError::System(SystemError::EntropySourceFailed));
        for failing in 0..2 {
            // `failing` 回だけ成功し、その次の呼び出しで失敗する乱数源。
            let failing_source = || {
                let mut calls = 0;
                move |buffer: &mut [u8]| {
                    calls += 1;
                    if calls > failing {
                        return Err(SystemError::EntropySourceFailed);
                    }
                    buffer.fill(7);
                    Ok(())
                }
            };
            let result = new_password_slot(
                &dek,
                &header,
                PASSWORD,
                &Argon2Params::fast_test(),
                &mut failing_source(),
            );
            assert_eq!(
                result.map(|_| ()),
                failure,
                "Slot 0 の {} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
            let result = new_recovery_slot(&dek, &header, &code, &mut failing_source());
            assert_eq!(
                result.map(|_| ()),
                failure,
                "Slot 2 の {} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
        }
        Ok(())
    }

    #[test]
    fn test_entropy_failure_at_any_request_is_reported() -> TestResult {
        let code = recovery_code()?;
        for failing in 0..6 {
            let mut calls = 0;
            let result = create_vault(PASSWORD, &code, &Argon2Params::fast_test(), |buffer| {
                calls += 1;
                if calls > failing {
                    return Err(SystemError::EntropySourceFailed);
                }
                buffer.fill(7);
                Ok(())
            });
            assert!(
                matches!(
                    result,
                    Err(VaultError::System(SystemError::EntropySourceFailed))
                ),
                "{} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
        }
        Ok(())
    }

    /// 識別子と、内容の長さで区別できる試験用のスロット。
    fn marked_slot(slot_id: u8, marker: u8) -> Result<KekSlotEntry, String> {
        KekSlotEntry::new(slot_id, 9, alloc::vec![marker; usize::from(marker)])
            .map_err(|error| format!("{error}"))
    }

    /// スロットの識別子と、内容の長さの組。
    fn layout(slots: &[KekSlotEntry]) -> Vec<(u8, usize)> {
        slots
            .iter()
            .map(|slot| (slot.slot_id(), slot.wrapped_dek().len()))
            .collect()
    }

    #[test]
    fn test_replace_slot_keeps_position_and_other_slots() -> TestResult {
        let mut slots = alloc::vec![
            marked_slot(0, 10)?,
            marked_slot(1, 11)?,
            marked_slot(2, 12)?
        ];
        replace_slot(&mut slots, marked_slot(0, 20)?);
        assert_eq!(
            layout(&slots),
            [(0, 20), (1, 11), (2, 12)],
            "先頭のスロットの置き換えの確認に失敗。"
        );
        replace_slot(&mut slots, marked_slot(1, 21)?);
        assert_eq!(
            layout(&slots),
            [(0, 20), (1, 21), (2, 12)],
            "中間のスロットの置き換えの確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_replace_slot_appends_when_missing() -> TestResult {
        let mut slots = alloc::vec![marked_slot(7, 13)?];
        replace_slot(&mut slots, marked_slot(0, 20)?);
        assert_eq!(layout(&slots), [(7, 13), (0, 20)], "追加の確認に失敗。");
        let mut empty = Vec::new();
        replace_slot(&mut empty, marked_slot(2, 12)?);
        assert_eq!(layout(&empty), [(2, 12)], "空の一覧への追加の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_replace_slot_collapses_duplicates_into_first_position() -> TestResult {
        let mut slots = alloc::vec![
            marked_slot(2, 12)?,
            marked_slot(0, 10)?,
            marked_slot(2, 16)?,
            marked_slot(0, 17)?,
        ];
        replace_slot(&mut slots, marked_slot(0, 20)?);
        assert_eq!(
            layout(&slots),
            [(2, 12), (0, 20), (2, 16)],
            "重複の置き換えの確認に失敗。"
        );
        Ok(())
    }
}
