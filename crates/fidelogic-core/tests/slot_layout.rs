//! KEK スロットの構成のバックアップ不変条件を、公開 API から確かめる統合テスト。
//!
//! 不変条件は、「Slot 1 が設定されているならば、Slot 0 と Slot 2 の少なくとも 1 つが健全である」である。
//! 保存 (`seal_vault`) と構成の変更は拒否するが、読み込みと解錠は拒否しない。

use fidelogic_core::cipher::{CipherSuiteId, VaultCipher};
use fidelogic_core::entry::seal_vault;
use fidelogic_core::envelope::{DEK_LEN, SlotKind, SlotStatus, VaultEngine, VaultState};
use fidelogic_core::error::{CryptoError, SystemError, VaultError};
use fidelogic_core::kdf::Argon2Params;
use fidelogic_core::recovery_code::{RECOVERY_CODE_LEN, parse_recovery_code};
use fidelogic_core::slots::{
    SLOT1_NONCE_LEN, SLOT1_SALT_LEN, entries_satisfy_backup_invariant, inspect_kek_slots,
    wrap_dek_slot1_for_header,
};
use fidelogic_core::tlv::{KekSlotEntry, Vault, VaultHeader, serialize};
use fidelogic_core::vault_create::{create_vault, new_password_slot, new_recovery_slot};
use fidelogic_core::vault_load::{SUPPORTED_VAULT_VERSION, load_vault};
use fidelogic_core::zeroize::SecretBytes;

type TestResult = Result<(), String>;

/// `v1-prf.fvl` (Slot 0、Slot 1、Slot 2 と未知のスロットを持つ相互運用のテストベクタ)。
const V1_PRF_VAULT: &[u8] = include_bytes!("../../../tests/vectors/interop/v1-prf.fvl");
/// `v1-prf.fvl` の Slot 1 に使われた PRF 出力 (`fixtures.json` の `prf_secret_hex`)。
const V1_PRF_SECRET_HEX: &str = "959f363495bd285a97637eddfb0e3a6d7b6d617915ce7a037db95dad0c16c522";
/// `v1-prf.fvl` の DEK (`fixtures.json` の `dek_hex`)。
const V1_PRF_DEK_HEX: &str = "8c20e3867b5e0ee3731c8c3de9a9c25ed9157831770ba24974439fdd73ae8054";

const PASSWORD: &[u8] = b"correct horse battery staple";
const PRF_SECRET: [u8; 32] = [0x5A; 32];

/// 16 進数の文字列をバイト列に直す。
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(String::from("16 進数の桁数の確認に失敗。"));
    }
    (0..text.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&text[index..index + 2], 16)
                .map_err(|error| format!("16 進数の変換に失敗: {error}"))
        })
        .collect()
}

/// 呼び出しごとに異なる値で埋める、決定論的な乱数源 (テスト専用)。
fn counter_rng() -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
    let mut counter: u8 = 0;
    move |destination| {
        counter = counter.wrapping_add(1);
        destination.fill(counter);
        Ok(())
    }
}

fn recovery_code() -> Result<[u8; RECOVERY_CODE_LEN], String> {
    let mut code = [0u8; RECOVERY_CODE_LEN];
    parse_recovery_code(b"FL000-00000-00000-00000-00000-00014", &mut code)
        .map_err(|error| format!("リカバリーコードの読み取りに失敗: {error}"))?;
    Ok(code)
}

fn header() -> VaultHeader {
    VaultHeader::new(
        SUPPORTED_VAULT_VERSION,
        CipherSuiteId::XChaCha20Poly1305.as_u8(),
        1,
    )
}

fn dek() -> SecretBytes<DEK_LEN> {
    SecretBytes::new([0x42; DEK_LEN])
}

/// 健全な Slot 0、Slot 1、Slot 2 を 1 つずつ作る。
fn valid_slots() -> Result<[KekSlotEntry; 3], String> {
    let dek = dek();
    let header = header();
    let mut random = counter_rng();
    let slot0 = new_password_slot(
        &dek,
        &header,
        PASSWORD,
        &Argon2Params::fast_test(),
        &mut random,
    )
    .map_err(|error| format!("Slot 0 の作成に失敗: {error}"))?;
    let slot1 = wrap_dek_slot1_for_header(
        &dek,
        &PRF_SECRET,
        &[7; SLOT1_SALT_LEN],
        &[8; SLOT1_NONCE_LEN],
        &header,
    )
    .map_err(|error| format!("Slot 1 の作成に失敗: {error}"))?;
    let slot2 = new_recovery_slot(&dek, &header, &recovery_code()?, &mut random)
        .map_err(|error| format!("Slot 2 の作成に失敗: {error}"))?;
    Ok([slot0, slot1, slot2])
}

/// 形式の検査に通らない Slot 0。
fn broken_slot0() -> Result<KekSlotEntry, String> {
    KekSlotEntry::new(0, 1, vec![0xA0; 10]).map_err(|error| format!("{error:?}"))
}

/// 形式の検査に通らない Slot 1 (ラップ済み DEK の長さが不正)。
fn broken_slot1() -> Result<KekSlotEntry, String> {
    KekSlotEntry::new(1, 2, vec![0xB1; 10]).map_err(|error| format!("{error:?}"))
}

/// 指定したスロットを保存し、結果を返す。
fn seal_with(slots: Vec<KekSlotEntry>) -> Result<Vault, VaultError> {
    let cipher = VaultCipher::new(CipherSuiteId::XChaCha20Poly1305, dek().as_bytes());
    seal_vault(&cipher, header(), slots, &[], &[], counter_rng())
}

/// 保存の可否の表。Slot 1 があるのに、健全な Slot 0 と Slot 2 が無い構成だけを拒否する。
#[test]
fn test_seal_vault_enforces_backup_invariant() -> TestResult {
    let [slot0, slot1, slot2] = valid_slots()?;
    let broken0 = broken_slot0()?;
    let broken1 = broken_slot1()?;
    // 組の並びは、スロットの一覧、許可するか、内容の順である。
    let cells: Vec<(Vec<KekSlotEntry>, bool, &str)> = vec![
        (vec![slot1.clone()], false, "Slot 1 だけ"),
        (
            vec![broken0.clone(), slot1.clone()],
            false,
            "破損した Slot 0 と Slot 1",
        ),
        (
            vec![slot1.clone(), slot1.clone()],
            false,
            "重複した Slot 1 だけ",
        ),
        (
            vec![slot0.clone(), slot0.clone(), slot1.clone()],
            false,
            "重複した Slot 0 と Slot 1",
        ),
        (vec![broken1.clone()], false, "長さが不正な Slot 1 だけ"),
        (
            vec![slot0.clone(), broken1],
            true,
            "健全な Slot 0 と、長さが不正な Slot 1",
        ),
        (vec![slot0.clone(), slot1.clone()], true, "Slot 0 と Slot 1"),
        (vec![slot1.clone(), slot2.clone()], true, "Slot 1 と Slot 2"),
        (
            vec![slot0.clone(), slot1.clone(), slot2.clone()],
            true,
            "3 つすべて",
        ),
        (
            vec![slot0.clone(), slot1.clone(), slot1.clone()],
            true,
            "健全な Slot 0 と重複した Slot 1",
        ),
        (vec![slot0.clone()], true, "Slot 0 だけ"),
        (vec![slot2.clone()], true, "Slot 2 だけ"),
        (vec![slot0.clone(), slot2.clone()], true, "Slot 0 と Slot 2"),
        (
            vec![broken0],
            true,
            "Slot 1 が無ければ、破損した Slot 0 でも制約を課さない",
        ),
        (Vec::new(), true, "スロットが無い構成"),
    ];
    for (slots, allowed, label) in cells {
        let expected_layout = slots.clone();
        let result = seal_with(slots);
        if allowed {
            let vault = result.map_err(|error| format!("{label} の許可に失敗: {error}"))?;
            if vault.slots != expected_layout {
                return Err(format!("{label} のスロットの保持に失敗。"));
            }
        } else if !matches!(
            result,
            Err(VaultError::Crypto(CryptoError::InvalidParameter))
        ) {
            return Err(format!("{label} の拒否に失敗。"));
        }
    }
    Ok(())
}

/// `create_vault` の出力は、Slot 0 と Slot 2 だけで、不変条件を満たす。
#[test]
fn test_create_vault_output_satisfies_backup_invariant() -> TestResult {
    let contents = create_vault(
        PASSWORD,
        &recovery_code()?,
        &Argon2Params::fast_test(),
        counter_rng(),
    )
    .map_err(|error| format!("Vault の作成に失敗: {error}"))?;
    let vault = load_vault(&contents).map_err(|error| format!("{error}"))?;
    let slots = inspect_kek_slots(&vault.slots);
    assert_eq!(slots.status_of(SlotKind::Argon2id), SlotStatus::Valid);
    assert_eq!(slots.status_of(SlotKind::Prf), SlotStatus::Unset);
    assert_eq!(slots.status_of(SlotKind::Recovery), SlotStatus::Valid);
    assert!(entries_satisfy_backup_invariant(&vault.slots));
    Ok(())
}

/// `v1-prf.fvl` は、読み込みと PRF での解錠ができ、不変条件を満たす。
#[test]
fn test_v1_prf_vector_loads_and_unlocks_with_prf() -> TestResult {
    let vault = load_vault(V1_PRF_VAULT).map_err(|error| format!("{error}"))?;
    let slots = inspect_kek_slots(&vault.slots);
    assert_eq!(slots.status_of(SlotKind::Argon2id), SlotStatus::Valid);
    assert_eq!(slots.status_of(SlotKind::Prf), SlotStatus::Valid);
    assert_eq!(slots.status_of(SlotKind::Recovery), SlotStatus::Valid);
    assert!(entries_satisfy_backup_invariant(&vault.slots));

    let prf_secret = decode_hex(V1_PRF_SECRET_HEX)?;
    let expected_dek = decode_hex(V1_PRF_DEK_HEX)?;
    let mut engine = VaultEngine::from_slot_entries(&vault.slots);
    engine
        .unlock_vault_with_prf(&vault, &prf_secret)
        .map_err(|error| format!("PRF での解錠に失敗: {error}"))?;
    assert_eq!(engine.state(), VaultState::Unlocked);
    let dek_matches = engine
        .with_dek(|dek| dek.as_bytes().as_slice() == expected_dek.as_slice())
        .map_err(|error| format!("{error}"))?;
    assert!(dek_matches, "DEK の一致の確認に失敗。");

    let mut wrong = VaultEngine::from_slot_entries(&vault.slots);
    assert_eq!(
        wrong.unlock_vault_with_prf(&vault, &[0x11; 32]),
        Err(VaultError::AuthenticationFailed)
    );
    Ok(())
}

/// Slot 1 だけの既存のファイルは、読み込みと解錠を拒否しない。保存だけを拒否する。
#[test]
fn test_slot1_only_file_loads_and_unlocks_but_cannot_be_sealed() -> TestResult {
    let [_, slot1, _] = valid_slots()?;
    let legacy = Vault::new(header(), vec![slot1], Vec::new());
    let contents = serialize(&legacy).map_err(|error| format!("{error:?}"))?;

    let vault = load_vault(&contents).map_err(|error| format!("読み込みに失敗: {error}"))?;
    let slots = inspect_kek_slots(&vault.slots);
    assert_eq!(slots.status_of(SlotKind::Prf), SlotStatus::Valid);
    assert!(!slots.satisfies_backup_invariant());
    assert!(!entries_satisfy_backup_invariant(&vault.slots));

    let mut engine = VaultEngine::from_slot_entries(&vault.slots);
    engine
        .unlock_vault_with_prf(&vault, &PRF_SECRET)
        .map_err(|error| format!("PRF での解錠に失敗: {error}"))?;
    assert_eq!(engine.state(), VaultState::Unlocked);

    assert_eq!(
        seal_with(vault.slots).err(),
        Some(VaultError::Crypto(CryptoError::InvalidParameter))
    );
    Ok(())
}
