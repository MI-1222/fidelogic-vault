//! # エントリのチャンク分割・マニフェストのプロパティテストスイート。
//!
//! ランダム生成したエントリ列を `seal_vault` / `open_entries` で往復させ、
//! 往復の可逆性と、順序入れ替え・欠損・重複・世代の混入・エントリ単位の削除の拒否を検証する。
//! KEK スロットと未知のレコードの改ざんの拒否も検証する。

use fidelogic_core::cipher::{CipherSuiteId, VaultCipher};
use fidelogic_core::entry::{
    BINDING_DIGEST_LEN, ENTRY_ID_LEN, EntryId, EntrySource, OpenedEntry, chunk_data_capacity,
    open_entries, seal_vault,
};
use fidelogic_core::error::{SystemError, VaultError};
use fidelogic_core::tlv::{KekSlotEntry, TlvRecord, Vault, VaultHeader};
use proptest::prelude::*;

/// 本スイートで使う `ProptestConfig` を構築する。
fn entry_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// 暗号スイートを選ぶストラテジ。
fn arb_suite() -> impl Strategy<Value = CipherSuiteId> {
    prop_oneof![
        Just(CipherSuiteId::XChaCha20Poly1305),
        Just(CipherSuiteId::Aes256GcmSiv),
    ]
}

/// チャンク境界付近を含む長さのエントリ列 (最大 14 件。11 件以上でマニフェストが複数チャンクになる) を生成するストラテジ。
fn arb_entries() -> impl Strategy<Value = Vec<Vec<u8>>> {
    let len = prop_oneof![
        1 => Just(0usize),
        2 => 1usize..=16,
        2 => 190usize..=210,
        2 => 380usize..=420,
        1 => 0usize..=1200,
    ];
    prop::collection::vec(
        len.prop_flat_map(|n| prop::collection::vec(any::<u8>(), n)),
        0..=14,
    )
}

/// 中身が任意の KEK スロットの材料 (`slot_id`, `kdf_kind`, ラップ済み DEK) の一覧を生成するストラテジ。
///
/// 中身が任意の Slot 1 は、バックアップ不変条件を満たさず保存を拒否されるため、`slot_id` に 1 を使わない。
/// 保存の拒否は、`slot_layout.rs` で別に確かめる。
///
/// コアの型は `Debug` を実装しないため、材料を生成してテストの中で変換する。
fn arb_slot_parts() -> impl Strategy<Value = Vec<(u8, u8, Vec<u8>)>> {
    prop::collection::vec(
        (
            any::<u8>().prop_filter("Slot 1 を除く。", |slot_id| *slot_id != 1),
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..=120),
        ),
        0..=4,
    )
}

/// 未知のタグ (エントリのタグ 1 以外) と本体の組の一覧を生成するストラテジ。
fn arb_unknown_parts() -> impl Strategy<Value = Vec<(u8, Vec<u8>)>> {
    prop::collection::vec(
        (
            prop_oneof![Just(0u8), 2u8..=255],
            prop::collection::vec(any::<u8>(), 0..=255),
        ),
        0..=4,
    )
}

fn slot(slot_id: u8, kdf_kind: u8, wrapped: Vec<u8>) -> Result<KekSlotEntry, TestCaseError> {
    KekSlotEntry::new(slot_id, kdf_kind, wrapped)
        .map_err(|e| TestCaseError::fail(format!("スロットの生成に失敗: {e:?}")))
}

/// レコード列の性質を確かめるテストで使う、固定の KEK スロットの一覧。
fn fixed_slots() -> Vec<KekSlotEntry> {
    vec![KekSlotEntry::new(0, 1, vec![0xA0; 100]).expect("スロットの生成に成功。")]
}

/// 呼び出しごとに異なるノンスを埋める決定論的な乱数源 (テスト専用)。
fn counter_rng() -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
    let mut counter: u64 = 0;
    move |buf: &mut [u8]| {
        counter += 1;
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = counter.to_le_bytes()[i % 8] ^ (i as u8).wrapping_mul(29);
        }
        Ok(())
    }
}

fn entry_id(index: usize) -> EntryId {
    [u8::try_from(index + 1).unwrap_or(0xff); ENTRY_ID_LEN]
}

fn cipher(suite: CipherSuiteId) -> VaultCipher {
    VaultCipher::new(suite, &[0x11u8; 32])
}

fn seal_with_lists(
    suite: CipherSuiteId,
    epoch: u64,
    datas: &[Vec<u8>],
    slots: Vec<KekSlotEntry>,
    unknown: &[TlvRecord],
) -> Result<Vault, TestCaseError> {
    let sources: Vec<EntrySource<'_>> = datas
        .iter()
        .enumerate()
        .map(|(i, data)| EntrySource {
            entry_id: entry_id(i),
            data,
        })
        .collect();
    seal_vault(
        &cipher(suite),
        VaultHeader::new(1, suite.as_u8(), epoch),
        slots,
        unknown,
        &sources,
        counter_rng(),
    )
    .map_err(|e| TestCaseError::fail(format!("暗号化に失敗: {e:?}")))
}

fn seal(
    suite: CipherSuiteId,
    epoch: u64,
    datas: &[Vec<u8>],
) -> Result<Vec<TlvRecord>, TestCaseError> {
    Ok(seal_with_lists(suite, epoch, datas, fixed_slots(), &[])?.records)
}

fn open(
    suite: CipherSuiteId,
    epoch: u64,
    records: &[TlvRecord],
) -> Result<Vec<OpenedEntry>, VaultError> {
    let header = VaultHeader::new(1, suite.as_u8(), epoch);
    open_entries(
        &cipher(suite),
        &Vault::new(header, fixed_slots(), records.to_vec()),
    )
}

proptest! {
    #![proptest_config(entry_proptest_config())]

    /// 任意のエントリ列が、暗号化と復号で内容も順序も変わらずに往復する。
    #[test]
    fn prop_roundtrip_preserves_entries(
        suite in arb_suite(),
        epoch in any::<u64>(),
        datas in arb_entries(),
    ) {
        let records = seal(suite, epoch, &datas)?;
        let opened = open(suite, epoch, &records)
            .map_err(|e| TestCaseError::fail(format!("復号に失敗: {e:?}")))?;
        prop_assert_eq!(opened.len(), datas.len());
        for (i, (entry, data)) in opened.iter().zip(&datas).enumerate() {
            prop_assert_eq!(entry.entry_id, entry_id(i));
            prop_assert_eq!(entry.data.as_slice(), data.as_slice());
        }
    }

    /// すべてのレコードが固定長で、レコード数はマニフェストと各エントリのチャンク数の和に一致する。
    #[test]
    fn prop_record_count_and_fixed_length(
        suite in arb_suite(),
        datas in arb_entries(),
    ) {
        let records = seal(suite, 1, &datas)?;
        let capacity = chunk_data_capacity(suite);
        let chunks = |len: usize| len.div_ceil(capacity).max(1);
        let manifest_len = BINDING_DIGEST_LEN + datas.len() * (ENTRY_ID_LEN + 2);
        let expected = chunks(manifest_len) + datas.iter().map(|d| chunks(d.len())).sum::<usize>();
        prop_assert_eq!(records.len(), expected);
        for record in &records {
            match record {
                TlvRecord::Entry(payload) => prop_assert_eq!(payload.ciphertext.len() + 16, 255),
                TlvRecord::Unknown { .. } => prop_assert!(false, "未知レコードが混入した。"),
            }
        }
    }

    /// 2 つ以上のレコードを入れ替えると、内容が同一でない限り復号は拒否される。
    #[test]
    fn prop_reordering_is_rejected(
        suite in arb_suite(),
        datas in arb_entries(),
        a in any::<prop::sample::Index>(),
        b in any::<prop::sample::Index>(),
    ) {
        let mut records = seal(suite, 1, &datas)?;
        let (i, j) = (a.index(records.len()), b.index(records.len()));
        prop_assume!(i != j);
        records.swap(i, j);
        prop_assert_eq!(open(suite, 1, &records).err(), Some(VaultError::AuthenticationFailed));
    }

    /// 任意の 1 レコードの欠損、重複、末尾への余分なレコードの追加はすべて拒否される。
    #[test]
    fn prop_missing_duplicated_and_extra_records_are_rejected(
        suite in arb_suite(),
        datas in arb_entries(),
        at in any::<prop::sample::Index>(),
    ) {
        let records = seal(suite, 1, &datas)?;
        let index = at.index(records.len());

        let mut missing = records.clone();
        missing.remove(index);
        prop_assert_eq!(open(suite, 1, &missing).err(), Some(VaultError::AuthenticationFailed));

        let mut duplicated = records.clone();
        duplicated.insert(index, records[index].clone());
        prop_assert_eq!(open(suite, 1, &duplicated).err(), Some(VaultError::AuthenticationFailed));

        let mut extra = records.clone();
        extra.push(records[index].clone());
        prop_assert_eq!(open(suite, 1, &extra).err(), Some(VaultError::AuthenticationFailed));
    }

    /// 別の世代のヘッダーでの復号、別の世代のレコードの混入、エントリ単位の削除は拒否される。
    #[test]
    fn prop_epoch_mixing_and_entry_deletion_are_rejected(
        suite in arb_suite(),
        datas in arb_entries(),
        epoch in 1u64..u64::MAX,
        victim in any::<prop::sample::Index>(),
    ) {
        let records = seal(suite, epoch, &datas)?;
        prop_assert_eq!(open(suite, epoch + 1, &records).err(), Some(VaultError::AuthenticationFailed));
        prop_assert_eq!(open(suite, epoch - 1, &records).err(), Some(VaultError::AuthenticationFailed));

        // 別の世代で作ったレコードを 1 つだけ混ぜる。
        let old = seal(suite, epoch - 1, &datas)?;
        let mixed_index = victim.index(records.len());
        let mut mixed = records.clone();
        mixed[mixed_index] = old[mixed_index].clone();
        prop_assert_eq!(open(suite, epoch, &mixed).err(), Some(VaultError::AuthenticationFailed));

        // エントリ 1 件を構成するチャンクを丸ごと削除する。
        if !datas.is_empty() {
            let capacity = chunk_data_capacity(suite);
            let chunks = |len: usize| len.div_ceil(capacity).max(1);
            let target = victim.index(datas.len());
            let manifest_chunks = chunks(BINDING_DIGEST_LEN + datas.len() * (ENTRY_ID_LEN + 2));
            let start = manifest_chunks + datas[..target].iter().map(|d| chunks(d.len())).sum::<usize>();
            let mut deleted = records.clone();
            deleted.drain(start..start + chunks(datas[target].len()));
            prop_assert_eq!(open(suite, epoch, &deleted).err(), Some(VaultError::AuthenticationFailed));
        }
    }

    /// スロットと未知のレコードは往復で保たれ、どれか 1 要素の欠損、書き換え、追加は拒否される。
    #[test]
    fn prop_slots_and_unknown_records_are_bound(
        suite in arb_suite(),
        datas in arb_entries(),
        slot_parts in arb_slot_parts(),
        unknown_parts in arb_unknown_parts(),
        at in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let slots = slot_parts
            .iter()
            .map(|(slot_id, kdf_kind, wrapped)| slot(*slot_id, *kdf_kind, wrapped.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let unknown: Vec<TlvRecord> = unknown_parts
            .into_iter()
            .map(|(tag, raw_bytes)| TlvRecord::Unknown { tag, raw_bytes })
            .collect();
        let vault = seal_with_lists(suite, 1, &datas, slots.clone(), &unknown)?;
        prop_assert!(vault.slots == slots);
        prop_assert!(vault.records.ends_with(&unknown));
        let opened = open_entries(&cipher(suite), &vault)
            .map_err(|e| TestCaseError::fail(format!("復号に失敗: {e:?}")))?;
        prop_assert_eq!(opened.len(), datas.len());

        let mut changes: Vec<Vault> = Vec::new();
        let mut added = vault.clone();
        added.slots.extend(fixed_slots());
        changes.push(added);
        let mut injected = vault.clone();
        injected.records.push(TlvRecord::Unknown { tag: 0x7e, raw_bytes: vec![bit] });
        changes.push(injected);

        if !slots.is_empty() {
            let index = at.index(slots.len());
            let mut removed = vault.clone();
            removed.slots.remove(index);
            changes.push(removed);

            let target = &slots[index];
            let mut rewritten = vault.clone();
            rewritten.slots[index] = slot(
                target.slot_id(),
                target.kdf_kind() ^ (1 << bit),
                target.wrapped_dek().to_vec(),
            )?;
            changes.push(rewritten);
        }

        if !unknown.is_empty() {
            let index = at.index(unknown.len());
            let position = vault.records.len() - unknown.len() + index;
            let mut removed = vault.clone();
            removed.records.remove(position);
            changes.push(removed);

            let mut rewritten = vault.clone();
            if let TlvRecord::Unknown { raw_bytes, .. } = &mut rewritten.records[position] {
                if raw_bytes.is_empty() {
                    raw_bytes.push(bit);
                } else {
                    let byte = at.index(raw_bytes.len());
                    raw_bytes[byte] ^= 1 << bit;
                }
            }
            changes.push(rewritten);
        }

        for changed in changes {
            prop_assert!(changed != vault);
            prop_assert_eq!(
                open_entries(&cipher(suite), &changed).err(),
                Some(VaultError::AuthenticationFailed)
            );
        }
    }
}
