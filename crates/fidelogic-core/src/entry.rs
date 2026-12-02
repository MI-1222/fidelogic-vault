//! # エントリの暗号化・チャンク分割・マニフェスト
//!
//! Vault に格納するエントリ (資格情報など) を、固定長の `TAG_ENTRY` レコード列へ変換し、
//! 検証しながら復元する。保存のたびに全レコードを再暗号化する前提である。
//! 暗号化の対象ではない KEK スロットと未知のタグのレコードも、マニフェストに記録するダイジェストで認証する。
//!
//! ## レコードの構造 (ペイロード 255 バイト、ディスク上は 257 バイト)
//!
//! ```text
//! ノンス | AEAD(内側チャンクヘッダー 22B | データ | ゼロパディング) | タグ 16B
//! ```
//!
//! 内側チャンクヘッダーは `entry_id 16B | chunk_index u16 | total_chunks u16 | data_len u16`
//! (ビッグエンディアン) である。ノンスは暗号スイートごとに 24 バイト (XChaCha20-Poly1305) または
//! 12 バイト (AES-256-GCM-SIV) で、1 チャンクのデータ容量は 193 バイトまたは 205 バイトとなる。
//! 全レコードを同じ長さにするため、レコードの長さからエントリの大きさは分からない。ただし、レコードの個数は平文で読め、チャンク単位のデータ量の目安になる。
//!
//! ## レコード列の並び
//!
//! 「マニフェストのチャンク、各エントリのチャンク (マニフェストの記載順)、未知のタグのレコード」に固定する。
//! マニフェストは予約 `entry_id` (全ゼロ) のエントリで、結合ダイジェスト 32B の後ろに、
//! 有効な全エントリの `entry_id 16B | total_chunks u16` を順に並べたものである。
//! 復号側は、入れ替え・欠損・重複・余分なレコードと、エントリのレコードより前や間にある未知のレコードを拒否する。
//! エントリを構成するチャンクを丸ごと削除しても、マニフェストの記載と食い違うため検知できる。
//!
//! ## 結合ダイジェスト
//!
//! KEK スロットの一覧と未知のレコード列を、次の入力の SHA-256 で認証する。
//!
//! ```text
//! "fidelogic-manifest-binding-v1"
//! slot_count u8    | [slot_id u8 | kdf_kind u8 | len u16 | wrapped_dek] * slot_count
//! record_count u16 | [tag u8 | len u8 | payload] * record_count
//! ```
//!
//! 整数はビッグエンディアンで、各要素は Vault ファイル上と同じバイト列を、ファイル上の順に並べる。
//! 個数と長さを前置するため、異なる一覧は異なる入力になる。
//! 追加・削除・書き換え・並べ替えは、復号の失敗になる。
//! 要素の中身は解釈しないため、後の版が追加するスロットの種別やレコードのタグも、同じ方法で認証して引き継げる。
//!
//! 認証の限界は次のとおりである。
//!
//! - 検証には DEK が要るため、解錠の前には検知できない。
//! - DEK を持つ者は、ダイジェストを含めて作り直せる。
//! - 使わないスロットや未知のレコードが壊れた場合も、エントリを復号できなくなる。
//!
//! ## 関連データと巻き戻し検知
//!
//! AEAD の関連データには [`VaultHeader::associated_data`] (`epoch_id` を含む 14 バイト) をそのまま結合する。
//! 別の世代のレコードを混ぜた場合や、古い世代のレコード列を新しいヘッダーで開いた場合は
//! 認証に失敗する。古い世代のファイルそのものを読み込ませる巻き戻しは、
//! 呼び出し側が、確認済みの世代と比べて検知する。確認済みの世代が無い初回の読み込みでは検知できない。
//! [`VaultHeader::verify_epoch_progression`] は、保存する次の世代が現在の世代より進んでいるかを調べる。
//!
//! ## ノンスの生成方式
//!
//! ノンスは呼び出し元が与える乱数源でレコードごとに生成する。コアに乱数クレートは無い。
//! 決定論的な生成 (`epoch_id` とレコード番号) は採らない。クラッシュからの復旧や
//! 同じ世代の再書き込みで、同じノンスが別の内容に再利用される恐れがあるためである。
//! XChaCha20-Poly1305 の 192 ビットのノンスは、ランダム生成でも衝突を実用上無視できる。
//! AES-256-GCM-SIV の 96 ビットのノンスは、同じ鍵で 2^32 レコードを暗号化した時点でも衝突確率が約 2^-33 である。
//! 衝突しても、同一の関連データと平文のときに限り等しさが分かるだけで、鍵や平文は漏れない (RFC 8452)。
//!
//! ## エラー
//!
//! 復号側の失敗はすべて [`VaultError::AuthenticationFailed`] に一様化する。
//! 失敗の原因 (順序、欠損、改ざん、世代) を呼び出し元に区別させない。

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::cipher::{CipherSuiteId, TAG_LEN, VaultCipher};
use crate::constant_time::ct_eq_32;
use crate::error::{CryptoError, SystemError, TlvParseError, VaultError};
use crate::slots::entries_satisfy_backup_invariant;
use crate::tlv::{
    EntryPayload, KekSlotEntry, TlvRecord, Vault, VaultHeader, serialize_record_into,
    serialize_slot_entry_into,
};
use crate::zeroize::{SecretBytes, SecretVec};

/// エントリ識別子のバイト長。
pub const ENTRY_ID_LEN: usize = 16;

/// エントリ識別子。
pub type EntryId = [u8; ENTRY_ID_LEN];

/// マニフェスト専用の予約 `entry_id` (全ゼロ)。利用者のエントリには使えない。
pub const MANIFEST_ENTRY_ID: EntryId = [0u8; ENTRY_ID_LEN];

/// `TAG_ENTRY` レコードの固定ペイロード長 (ノンス + 暗号文 + 認証タグ)。
pub const ENTRY_RECORD_PAYLOAD_LEN: usize = 255;

/// 内側チャンクヘッダーのバイト長。
pub const CHUNK_HEADER_LEN: usize = 22;

/// マニフェストの 1 項目 (`entry_id` と `total_chunks`) のバイト長。
pub const MANIFEST_ITEM_LEN: usize = ENTRY_ID_LEN + 2;

/// 内側チャンク (ヘッダー + データ + パディング) の最大長。スタック上の作業領域の大きさに使う。
const MAX_INNER_LEN: usize = 227;

/// ノンスの最大長 (XChaCha20-Poly1305 の 24 バイト)。
const MAX_NONCE_LEN: usize = 24;

/// マニフェストの先頭に置く結合ダイジェスト (SHA-256) のバイト長。
pub const BINDING_DIGEST_LEN: usize = 32;

/// 結合ダイジェストの入力の先頭に置く、用途を区別する固定の文字列。
const BINDING_DOMAIN: &[u8] = b"fidelogic-manifest-binding-v1";

/// 新しい識別子を選び直す回数の上限。
///
/// 正常な乱数源では、予約値や使用中の値は実用上現れない。上限に達する乱数源は故障とみなす。
const ENTRY_ID_ATTEMPTS: u32 = 4;

/// 暗号化前のエントリ 1 件。
#[derive(Clone, Copy)]
pub struct EntrySource<'a> {
    /// エントリ識別子。全ゼロ (予約値) と、同一 Vault 内の重複は許されない。
    pub entry_id: EntryId,
    /// エントリの平文。内容の消去は呼び出し元の責務である。
    pub data: &'a [u8],
}

impl core::fmt::Debug for EntrySource<'_> {
    /// 平文をログへ出さないため、`data` は長さだけを表示する。
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntrySource")
            .field("entry_id", &self.entry_id)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// 復号したエントリ 1 件。
#[derive(Debug)]
pub struct OpenedEntry {
    /// エントリ識別子。
    pub entry_id: EntryId,
    /// エントリの平文。破棄時にゼロ消去される。
    pub data: SecretVec,
}

/// 予約値 ([`MANIFEST_ENTRY_ID`]) でも使用中でもないエントリ識別子を、乱数から選ぶ。
///
/// # Args
///
/// - `is_used`: 候補の識別子を、既存のエントリが使っているかを返す処理。
/// - `fill_random`: 候補を 1 つ作るたびに、[`ENTRY_ID_LEN`] バイトを読む。暗号論的に安全な乱数源を渡す。
///
/// # Errors
///
/// 乱数源が失敗した場合はそのエラーを返す。使える値が 4 回続けて得られない場合は
/// [`SystemError::EntropySourceFailed`]。
pub fn new_entry_id<U, R>(is_used: U, mut fill_random: R) -> Result<EntryId, SystemError>
where
    U: Fn(&EntryId) -> bool,
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    for _ in 0..ENTRY_ID_ATTEMPTS {
        let mut candidate = [0u8; ENTRY_ID_LEN];
        fill_random(&mut candidate)?;
        if candidate != MANIFEST_ENTRY_ID && !is_used(&candidate) {
            return Ok(candidate);
        }
    }
    Err(SystemError::EntropySourceFailed)
}

/// 暗号スイートごとの、1 チャンクに収まるデータの最大バイト数を返す。
///
/// XChaCha20-Poly1305 は 193 バイト、AES-256-GCM-SIV は 205 バイトである。
#[must_use]
pub const fn chunk_data_capacity(suite_id: CipherSuiteId) -> usize {
    ENTRY_RECORD_PAYLOAD_LEN - suite_id.nonce_len() - TAG_LEN - CHUNK_HEADER_LEN
}

/// エントリ列とマニフェストを暗号化し、保存する [`Vault`] を組み立てる。
///
/// レコードは「マニフェストのチャンク、各エントリのチャンク (`entries` の順)、引き継ぐ未知のレコード」の順に並ぶ。
/// マニフェストには、`slots` と引き継ぐ未知のレコードの結合ダイジェストを記録する。
/// ノンスは `fill_random` でレコードごとに生成する。
///
/// # Args
///
/// - `header`: 保存する Vault のヘッダー。エントリの関連データになる。
/// - `slots`: 保存する KEK スロットの一覧。
/// - `preserved`: 引き継ぐレコード。[`TlvRecord::Unknown`] だけを順序を保って引き継ぎ、[`TlvRecord::Entry`] は無視する。
///   新しい Vault では空にする。
/// - `entries`: 保存後の全エントリ。
///
/// # Notes
///
/// 読み込んだ Vault を保存し直す場合は、先に [`open_entries`] で検証し、同じ Vault のスロットとレコードを渡す。
/// 検証していない一覧を渡すと、改ざんされた内容を認証し直すことになる。
///
/// # Errors
/// - `header.suite_id` が `cipher` の暗号スイートと一致しない場合、
///   予約 `entry_id` の使用、`entry_id` の重複、チャンク数が `u16` を超える大きさのエントリの場合は
///   [`CryptoError::InvalidParameter`] を [`VaultError::Crypto`] に包んで返す。
/// - `slots` がバックアップ不変条件を満たさない場合も、同じく [`CryptoError::InvalidParameter`]。
///   Slot 1 のエントリがあり、Slot 0 と Slot 2 のどちらも、形式の検査に通らない (または無い) 構成である。
///   詳しくは [`crate::slots::entries_satisfy_backup_invariant`] を参照。
/// - スロットが 255 個を、引き継ぐ未知のレコードが 65,535 件を超える場合と、
///   未知のレコードを直列化できない場合は [`VaultError::Parse`]。
/// - 乱数源が失敗した場合は [`VaultError::System`]。
/// - 暗号化に失敗した場合は [`VaultError::Crypto`]。
pub fn seal_vault<R>(
    cipher: &VaultCipher,
    header: VaultHeader,
    slots: Vec<KekSlotEntry>,
    preserved: &[TlvRecord],
    entries: &[EntrySource<'_>],
    mut fill_random: R,
) -> Result<Vault, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    if header.suite_id != cipher.suite_id().as_u8() || !entries_satisfy_backup_invariant(&slots) {
        return Err(invalid_parameter());
    }
    let capacity = chunk_data_capacity(cipher.suite_id());
    let aad = header.associated_data();
    let unknown: Vec<TlvRecord> = preserved
        .iter()
        .filter(|record| matches!(record, TlvRecord::Unknown { .. }))
        .cloned()
        .collect();

    let mut seen = BTreeSet::new();
    let mut manifest = Vec::with_capacity(
        BINDING_DIGEST_LEN.saturating_add(entries.len().saturating_mul(MANIFEST_ITEM_LEN)),
    );
    manifest.extend_from_slice(&binding_digest(&slots, &unknown)?);
    for entry in entries {
        if entry.entry_id == MANIFEST_ENTRY_ID || !seen.insert(entry.entry_id) {
            return Err(invalid_parameter());
        }
        let total = chunk_total(entry.data.len(), capacity)?;
        manifest.extend_from_slice(&entry.entry_id);
        manifest.extend_from_slice(&total.to_be_bytes());
    }

    let mut records = Vec::new();
    seal_stream(
        cipher,
        &aad,
        &MANIFEST_ENTRY_ID,
        &manifest,
        &mut records,
        &mut fill_random,
    )?;
    for entry in entries {
        seal_stream(
            cipher,
            &aad,
            &entry.entry_id,
            entry.data,
            &mut records,
            &mut fill_random,
        )?;
    }
    records.extend(unknown);
    Ok(Vault::new(header, slots, records))
}

/// KEK スロットの一覧と未知のレコード列の結合ダイジェストを返す。入力の形式はモジュール doc のとおりである。
///
/// # Errors
/// - `slots` が `u8`、`unknown` が `u16` の個数を超える場合は [`TlvParseError::InvalidLength`]。
/// - 要素を直列化できない場合は、その [`TlvParseError`]。
fn binding_digest(
    slots: &[KekSlotEntry],
    unknown: &[TlvRecord],
) -> Result<[u8; BINDING_DIGEST_LEN], TlvParseError> {
    let slot_count = u8::try_from(slots.len()).map_err(|_| TlvParseError::InvalidLength)?;
    let record_count = u16::try_from(unknown.len()).map_err(|_| TlvParseError::InvalidLength)?;

    let mut hasher = Sha256::new();
    // 要素ごとに使い回す直列化の作業領域。対象は Vault ファイル上の平文だけである。
    let mut encoded = Vec::new();
    hasher.update(BINDING_DOMAIN);
    hasher.update([slot_count]);
    for slot in slots {
        encoded.clear();
        serialize_slot_entry_into(slot, &mut encoded)?;
        hasher.update(&encoded);
    }
    hasher.update(record_count.to_be_bytes());
    for record in unknown {
        encoded.clear();
        serialize_record_into(record, &mut encoded)?;
        hasher.update(&encoded);
    }
    Ok(hasher.finalize().into())
}

/// 不正な引数を表すエラーを返す。
const fn invalid_parameter() -> VaultError {
    VaultError::Crypto(CryptoError::InvalidParameter)
}

/// データ長に対するチャンク数を返す。空データも 1 チャンクとして扱う。
///
/// # Errors
/// チャンク数が `u16` に収まらない場合は [`CryptoError::InvalidParameter`]。
fn chunk_total(data_len: usize, capacity: usize) -> Result<u16, VaultError> {
    let count = data_len.div_ceil(capacity).max(1);
    u16::try_from(count).map_err(|_| invalid_parameter())
}

/// 1 つのエントリ (またはマニフェスト) をチャンクへ分割して暗号化し、`out` に追加する。
fn seal_stream<R>(
    cipher: &VaultCipher,
    aad: &[u8],
    entry_id: &EntryId,
    data: &[u8],
    out: &mut Vec<TlvRecord>,
    fill_random: &mut R,
) -> Result<(), VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let capacity = chunk_data_capacity(cipher.suite_id());
    let total = chunk_total(data.len(), capacity)?;
    for index in 0..total {
        let start = usize::from(index) * capacity;
        let end = data.len().min(start + capacity);
        let chunk = data.get(start..end).unwrap_or(&[]);
        out.push(seal_chunk(
            cipher,
            aad,
            entry_id,
            index,
            total,
            chunk,
            fill_random,
        )?);
    }
    Ok(())
}

/// 1 チャンクを暗号化して固定長の `TAG_ENTRY` レコードにする。
fn seal_chunk<R>(
    cipher: &VaultCipher,
    aad: &[u8],
    entry_id: &EntryId,
    index: u16,
    total: u16,
    chunk: &[u8],
    fill_random: &mut R,
) -> Result<TlvRecord, VaultError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let nonce_len = cipher.nonce_len();
    let inner_len = ENTRY_RECORD_PAYLOAD_LEN - nonce_len - TAG_LEN;
    let data_len = u16::try_from(chunk.len()).map_err(|_| invalid_parameter())?;

    let mut nonce = [0u8; MAX_NONCE_LEN];
    let nonce = nonce.get_mut(..nonce_len).ok_or_else(invalid_parameter)?;
    fill_random(nonce)?;

    let mut work = SecretBytes::<MAX_INNER_LEN>::zero();
    let inner = work
        .as_mut_slice()
        .get_mut(..inner_len)
        .ok_or_else(invalid_parameter)?;
    write_at(inner, 0, entry_id)?;
    write_at(inner, 16, &index.to_be_bytes())?;
    write_at(inner, 18, &total.to_be_bytes())?;
    write_at(inner, 20, &data_len.to_be_bytes())?;
    write_at(inner, CHUNK_HEADER_LEN, chunk)?;

    let auth_tag = cipher.encrypt_in_place_detached(nonce, aad, inner)?;

    let mut ciphertext = Vec::with_capacity(nonce_len + inner_len);
    ciphertext.extend_from_slice(nonce);
    ciphertext.extend_from_slice(inner);
    Ok(TlvRecord::Entry(EntryPayload::new(ciphertext, auth_tag)))
}

/// `dst` の `offset` 以降へ `src` を書き込む。範囲外の場合は [`CryptoError::InvalidSliceLength`]。
fn write_at(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), VaultError> {
    let end = offset
        .checked_add(src.len())
        .ok_or(VaultError::Crypto(CryptoError::InvalidSliceLength))?;
    dst.get_mut(offset..end)
        .ok_or(VaultError::Crypto(CryptoError::InvalidSliceLength))?
        .copy_from_slice(src);
    Ok(())
}

/// [`seal_vault`] が作った Vault を検証しながら復号し、エントリを記録順に返す。
///
/// エントリのレコードは、マニフェストの記載と過不足なく一致しなければならない。
/// KEK スロットと未知のレコードは中身を解釈せず、マニフェストの結合ダイジェストと照合する。
///
/// # Errors
/// 認証失敗、順序の入れ替え、欠損、重複、余分なレコード、未知のレコードの位置の誤り、
/// スロットと未知のレコードの改ざん、世代の不一致、形式の不正はすべて、
/// [`VaultError::AuthenticationFailed`] を返す。
pub fn open_entries(cipher: &VaultCipher, vault: &Vault) -> Result<Vec<OpenedEntry>, VaultError> {
    open_entries_inner(cipher, vault).map_err(|_| VaultError::AuthenticationFailed)
}

/// 復号したチャンクの内側ヘッダー。データ本体は作業領域の `CHUNK_HEADER_LEN` 以降にある。
struct ChunkMeta {
    entry_id: EntryId,
    index: u16,
    total: u16,
    data_len: usize,
}

/// [`open_entries`] の本体。失敗の種類は呼び出し側で一様化する。
fn open_entries_inner(cipher: &VaultCipher, vault: &Vault) -> Result<Vec<OpenedEntry>, VaultError> {
    let header = &vault.header;
    let records = &vault.records;
    if header.suite_id != cipher.suite_id().as_u8() {
        return Err(invalid_parameter());
    }
    let aad = header.associated_data();
    // エントリのレコードの後ろには、未知のレコードだけが続く。
    let entry_record_count = records
        .iter()
        .position(|record| matches!(record, TlvRecord::Unknown { .. }))
        .unwrap_or(records.len());
    let (entry_records, unknown) = records.split_at(entry_record_count);
    if unknown
        .iter()
        .any(|record| matches!(record, TlvRecord::Entry(_)))
    {
        return Err(invalid_parameter());
    }
    let mut payloads = entry_records.iter().filter_map(|record| match record {
        TlvRecord::Entry(payload) => Some(payload),
        TlvRecord::Unknown { .. } => None,
    });
    let mut work = SecretBytes::<MAX_INNER_LEN>::zero();

    let manifest = read_stream(
        cipher,
        &aad,
        &MANIFEST_ENTRY_ID,
        None,
        &mut payloads,
        &mut work,
    )?;
    let (digest, items) = manifest
        .as_slice()
        .split_first_chunk::<BINDING_DIGEST_LEN>()
        .ok_or_else(invalid_parameter)?;
    if !bool::from(ct_eq_32(digest, &binding_digest(&vault.slots, unknown)?)) {
        return Err(invalid_parameter());
    }
    let (items, rest) = items.as_chunks::<MANIFEST_ITEM_LEN>();
    if !rest.is_empty() {
        return Err(invalid_parameter());
    }

    let mut seen = BTreeSet::new();
    let mut opened = Vec::with_capacity(items.len());
    for item in items {
        let (id_bytes, total_bytes) = item.split_at(ENTRY_ID_LEN);
        let entry_id: EntryId = id_bytes.try_into().map_err(|_| invalid_parameter())?;
        let total = u16::from_be_bytes(total_bytes.try_into().map_err(|_| invalid_parameter())?);
        if entry_id == MANIFEST_ENTRY_ID || total == 0 || !seen.insert(entry_id) {
            return Err(invalid_parameter());
        }
        let data = read_stream(
            cipher,
            &aad,
            &entry_id,
            Some(total),
            &mut payloads,
            &mut work,
        )?;
        opened.push(OpenedEntry { entry_id, data });
    }
    if payloads.next().is_some() {
        return Err(invalid_parameter());
    }
    Ok(opened)
}

/// 同じ `entry_id` のチャンク列を先頭から読み、検証しながらデータを連結する。
///
/// `expected_total` が `None` のとき (マニフェスト) は、先頭チャンクの `total_chunks` に従う。
/// 全チャンクが満杯で、最後のチャンクだけが端数であることを要求し、正準でない分割を拒否する。
fn read_stream<'a, I>(
    cipher: &VaultCipher,
    aad: &[u8],
    entry_id: &EntryId,
    expected_total: Option<u16>,
    payloads: &mut I,
    work: &mut SecretBytes<MAX_INNER_LEN>,
) -> Result<SecretVec, VaultError>
where
    I: Iterator<Item = &'a EntryPayload>,
{
    let capacity = chunk_data_capacity(cipher.suite_id());
    let mut data = SecretVec::new();
    let mut total = expected_total;
    let mut index: u16 = 0;
    loop {
        let payload = payloads.next().ok_or_else(invalid_parameter)?;
        let meta = open_chunk(cipher, aad, payload, work)?;
        let stream_total = *total.get_or_insert(meta.total);
        if meta.entry_id != *entry_id
            || meta.index != index
            || meta.total != stream_total
            || stream_total == 0
        {
            return Err(invalid_parameter());
        }
        let is_last = index + 1 == stream_total;
        let canonical = if is_last {
            stream_total == 1 || meta.data_len >= 1
        } else {
            meta.data_len == capacity
        };
        if !canonical {
            return Err(invalid_parameter());
        }
        let end = CHUNK_HEADER_LEN + meta.data_len;
        data.extend_from_slice(
            work.as_slice()
                .get(CHUNK_HEADER_LEN..end)
                .ok_or_else(invalid_parameter)?,
        );
        if is_last {
            return Ok(data);
        }
        index += 1;
    }
}

/// 1 レコードを復号して内側ヘッダーを検証する。データは `work` の `CHUNK_HEADER_LEN` 以降に残る。
fn open_chunk(
    cipher: &VaultCipher,
    aad: &[u8],
    payload: &EntryPayload,
    work: &mut SecretBytes<MAX_INNER_LEN>,
) -> Result<ChunkMeta, VaultError> {
    let nonce_len = cipher.nonce_len();
    let inner_len = ENTRY_RECORD_PAYLOAD_LEN - nonce_len - TAG_LEN;
    if payload.ciphertext.len() != nonce_len + inner_len {
        return Err(invalid_parameter());
    }
    let (nonce, encrypted) = payload.ciphertext.split_at(nonce_len);
    let inner = work
        .as_mut_slice()
        .get_mut(..inner_len)
        .ok_or_else(invalid_parameter)?;
    inner.copy_from_slice(encrypted);
    cipher.decrypt_in_place_detached_tag(nonce, aad, inner, &payload.auth_tag)?;

    let entry_id: EntryId = inner
        .get(..ENTRY_ID_LEN)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(invalid_parameter)?;
    let index = read_u16(inner, 16)?;
    let total = read_u16(inner, 18)?;
    let data_len = usize::from(read_u16(inner, 20)?);
    let capacity = inner_len - CHUNK_HEADER_LEN;
    if data_len > capacity || index >= total {
        return Err(invalid_parameter());
    }
    // パディングはすべてゼロでなければならない。
    let padding = inner
        .get(CHUNK_HEADER_LEN + data_len..)
        .ok_or_else(invalid_parameter)?;
    if padding.iter().fold(0u8, |acc, byte| acc | byte) != 0 {
        return Err(invalid_parameter());
    }
    Ok(ChunkMeta {
        entry_id,
        index,
        total,
        data_len,
    })
}

/// `src` の `offset` からビッグエンディアンの `u16` を読む。
fn read_u16(src: &[u8], offset: usize) -> Result<u16, VaultError> {
    let bytes: [u8; 2] = src
        .get(offset..offset + 2)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(VaultError::Crypto(CryptoError::InvalidSliceLength))?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::{AUTH_TAG_LEN, record_serialized_len, serialize, serialize_record};
    use crate::vault_load::load_vault;
    use alloc::format;
    use alloc::vec;

    const SUITES: [CipherSuiteId; 2] = [
        CipherSuiteId::XChaCha20Poly1305,
        CipherSuiteId::Aes256GcmSiv,
    ];

    const DIGEST_OF_EMPTY_LISTS: [u8; BINDING_DIGEST_LEN] = [
        0x59, 0xf4, 0xa5, 0xb0, 0x90, 0x0e, 0x30, 0x44, 0x1c, 0xdc, 0xfc, 0xf5, 0x4d, 0xb3, 0x2a,
        0xc5, 0x2e, 0x44, 0x58, 0x91, 0x05, 0xe4, 0xc8, 0x6e, 0x03, 0xfb, 0xee, 0xa9, 0xa6, 0xf9,
        0xf1, 0x96,
    ];

    const DIGEST_OF_SAMPLE_LISTS: [u8; BINDING_DIGEST_LEN] = [
        0x42, 0xe2, 0xb2, 0xdb, 0x7a, 0xa0, 0xa0, 0x9b, 0x1b, 0x7b, 0x25, 0xec, 0xe1, 0x25, 0x07,
        0x56, 0x31, 0xc6, 0x46, 0x4f, 0xb4, 0x1b, 0xd6, 0x30, 0x36, 0x8b, 0xdd, 0x13, 0xe7, 0x0d,
        0x75, 0x4b,
    ];

    fn make_cipher(suite: CipherSuiteId) -> VaultCipher {
        VaultCipher::new(suite, &[0x42u8; 32])
    }

    fn make_header(suite: CipherSuiteId, epoch: u64) -> VaultHeader {
        VaultHeader::new(1, suite.as_u8(), epoch)
    }

    /// 呼び出しごとに異なるノンスを埋める決定論的な乱数源 (テスト専用)。
    fn counter_rng() -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        let mut counter: u64 = 0;
        move |buf: &mut [u8]| {
            counter += 1;
            for (i, b) in buf.iter_mut().enumerate() {
                *b = counter.to_le_bytes()[i % 8] ^ (i as u8).wrapping_mul(31);
            }
            Ok(())
        }
    }

    fn id(n: u8) -> EntryId {
        [n; ENTRY_ID_LEN]
    }

    fn data_of(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_add(seed)).collect()
    }

    fn seal(suite: CipherSuiteId, epoch: u64, lens: &[usize]) -> (Vec<TlvRecord>, Vec<Vec<u8>>) {
        let datas: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(i, &len)| data_of(len, i as u8))
            .collect();
        let sources: Vec<EntrySource<'_>> = datas
            .iter()
            .enumerate()
            .map(|(i, d)| EntrySource {
                entry_id: id(i as u8 + 1),
                data: d,
            })
            .collect();
        let vault = seal_vault(
            &make_cipher(suite),
            make_header(suite, epoch),
            sample_slots(),
            &[],
            &sources,
            counter_rng(),
        )
        .expect("テスト用エントリの暗号化に失敗しました。");
        (vault.records, datas)
    }

    /// テストで使う KEK スロットの一覧。中身は解釈されないため、固定値である。
    fn sample_slots() -> Vec<KekSlotEntry> {
        vec![
            KekSlotEntry::new(0, 1, vec![0xA0; 100]).expect("スロットの生成に失敗しました。"),
            KekSlotEntry::new(2, 3, vec![0xC2; 104]).expect("スロットの生成に失敗しました。"),
        ]
    }

    fn unknown(tag: u8, raw_bytes: &[u8]) -> TlvRecord {
        TlvRecord::new_unknown(tag, raw_bytes.to_vec()).expect("未知タグの生成に失敗しました。")
    }

    fn open(
        suite: CipherSuiteId,
        epoch: u64,
        records: &[TlvRecord],
    ) -> Result<Vec<OpenedEntry>, VaultError> {
        let vault = Vault::new(make_header(suite, epoch), sample_slots(), records.to_vec());
        open_entries(&make_cipher(suite), &vault)
    }

    // ---- 識別子の選択 ----

    /// 呼び出しの順に `values` の値で全体を埋め、要求された長さを記録する乱数源。値が尽きたら失敗する。
    fn scripted_ids<'a>(
        values: &'a [u8],
        lengths: &'a mut Vec<usize>,
    ) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> + 'a {
        move |destination: &mut [u8]| {
            lengths.push(destination.len());
            let value = values
                .get(lengths.len() - 1)
                .copied()
                .ok_or(SystemError::EntropySourceFailed)?;
            destination.fill(value);
            Ok(())
        }
    }

    #[test]
    fn test_new_entry_id_returns_first_usable_candidate() {
        // (名前, 乱数の値の列, 期待する識別子, 乱数を読む回数)。使用中の識別子は 1 と 2。
        let cases: [(&str, &[u8], u8, usize); 4] = [
            ("1 回目の値が使える", &[7, 8], 7, 1),
            ("予約値を飛ばす", &[0, 3], 3, 2),
            ("使用中の値を飛ばす", &[1, 2, 4], 4, 3),
            ("上限の回数目で使える", &[0, 1, 2, 3], 3, 4),
        ];
        for (name, values, expected, reads) in cases {
            let mut lengths = Vec::new();
            let result = new_entry_id(
                |candidate| *candidate == id(1) || *candidate == id(2),
                scripted_ids(values, &mut lengths),
            );
            assert_eq!(result, Ok(id(expected)), "{name}: 選択に失敗。");
            assert_eq!(
                lengths,
                vec![ENTRY_ID_LEN; reads],
                "{name}: 乱数の読み方の確認に失敗。"
            );
        }
    }

    #[test]
    fn test_new_entry_id_accepts_value_next_to_reserved() {
        // 1 バイトでも 0 でなければ、予約値ではない。
        for position in [0, ENTRY_ID_LEN - 1] {
            let mut expected = [0u8; ENTRY_ID_LEN];
            expected[position] = 1;
            let result = new_entry_id(
                |_| false,
                |destination| {
                    destination.copy_from_slice(&expected);
                    Ok(())
                },
            );
            assert_eq!(result, Ok(expected), "{position} バイト目の受理に失敗。");
        }
    }

    #[test]
    fn test_new_entry_id_gives_up_after_limit() {
        // (名前, 乱数の値の列, すべての値を使用中とするか)。5 回目の使える値は読まない。
        let cases: [(&str, &[u8], bool); 3] = [
            ("予約値が続く", &[0, 0, 0, 0, 5], false),
            ("使用中の値が続く", &[1, 1, 1, 1, 5], false),
            ("すべて使用中", &[3, 4, 5, 6, 7], true),
        ];
        for (name, values, all_used) in cases {
            let mut lengths = Vec::new();
            let result = new_entry_id(
                |candidate| all_used || *candidate == id(1),
                scripted_ids(values, &mut lengths),
            );
            assert_eq!(
                result,
                Err(SystemError::EntropySourceFailed),
                "{name}: 中止に失敗。"
            );
            assert_eq!(lengths.len(), 4, "{name}: 試行の回数の確認に失敗。");
        }
    }

    #[test]
    fn test_new_entry_id_propagates_source_error() {
        // 何回目の呼び出しで失敗しても、そのエラーを返して打ち切る。
        // 失敗より前の呼び出しは予約値を、後の呼び出しは使える値を返す。
        for failing in 1..=4 {
            let mut calls = 0;
            let result = new_entry_id(
                |_| false,
                |destination| {
                    calls += 1;
                    if calls == failing {
                        return Err(SystemError::MemoryLockFailed);
                    }
                    destination.fill(if calls < failing { 0 } else { 5 });
                    Ok(())
                },
            );
            assert_eq!(
                result,
                Err(SystemError::MemoryLockFailed),
                "{failing} 回目の乱数源のエラーの伝播に失敗。"
            );
            assert_eq!(calls, failing, "{failing} 回目の失敗の後の中止に失敗。");
        }
    }

    // ---- 正常系 ----

    #[test]
    fn test_chunk_capacity_per_suite() {
        assert_eq!(chunk_data_capacity(CipherSuiteId::XChaCha20Poly1305), 193);
        assert_eq!(chunk_data_capacity(CipherSuiteId::Aes256GcmSiv), 205);
    }

    #[test]
    fn test_roundtrip_boundary_lengths() {
        for suite in SUITES {
            let cap = chunk_data_capacity(suite);
            let lens = [
                0,
                1,
                cap - 1,
                cap,
                cap + 1,
                2 * cap,
                2 * cap + 1,
                1000,
                4096,
            ];
            let (records, datas) = seal(suite, 7, &lens);
            let opened = open(suite, 7, &records).expect("復号に失敗しました。");
            assert_eq!(
                opened.len(),
                lens.len(),
                "エントリ数の復元に成功 ({suite:?})。"
            );
            for (i, entry) in opened.iter().enumerate() {
                assert_eq!(
                    entry.entry_id,
                    id(i as u8 + 1),
                    "entry_id の復元に成功 ({suite:?}, {i})。"
                );
                assert_eq!(
                    entry.data.as_slice(),
                    datas[i].as_slice(),
                    "平文の復元に成功 ({suite:?}, 長さ {})。",
                    lens[i]
                );
            }
        }
    }

    #[test]
    fn test_every_record_is_fixed_length_entry() {
        for suite in SUITES {
            let (records, _) = seal(suite, 1, &[0, 5, 500]);
            for (i, record) in records.iter().enumerate() {
                let TlvRecord::Entry(payload) = record else {
                    panic!("レコード {i} が Entry であること。");
                };
                assert_eq!(
                    payload.ciphertext.len() + AUTH_TAG_LEN,
                    ENTRY_RECORD_PAYLOAD_LEN,
                    "ペイロード長が 255 バイトに固定 ({suite:?}, {i})。"
                );
                assert_eq!(
                    record_serialized_len(record),
                    Ok(257),
                    "ディスク上の長さが 257 バイト ({suite:?}, {i})。"
                );
            }
        }
    }

    #[test]
    fn test_record_count_matches_manifest_and_chunks() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        // マニフェスト 1 チャンク + 空 1 + 193 バイト 1 + 194 バイト 2
        let (records, _) = seal(suite, 1, &[0, 193, 194]);
        assert_eq!(records.len(), 1 + 1 + 1 + 2, "レコード数の一致に成功。");
    }

    #[test]
    fn test_manifest_chunk_boundary() {
        // 先頭の 32 バイトを除いて、XChaCha20-Poly1305 は 8 項目、AES-256-GCM-SIV は 9 項目が 1 チャンクに収まる。
        for (suite, fits) in SUITES.into_iter().zip([8usize, 9]) {
            for (count, manifest_chunks) in [(fits, 1), (fits + 1, 2)] {
                let lens = vec![0usize; count];
                let (records, _) = seal(suite, 1, &lens);
                assert_eq!(
                    records.len(),
                    manifest_chunks + count,
                    "マニフェストのチャンク数の確認に失敗 ({suite:?}, {count} 件)。"
                );
                let opened = open(suite, 1, &records).expect("復号に失敗しました。");
                assert_eq!(
                    opened.len(),
                    count,
                    "マニフェストの復元に失敗 ({suite:?}, {count} 件)。"
                );
            }
        }
    }

    #[test]
    fn test_empty_entry_list_has_single_manifest_record() {
        for suite in SUITES {
            let (records, _) = seal(suite, 1, &[]);
            assert_eq!(
                records.len(),
                1,
                "空 Vault のマニフェストが 1 レコード ({suite:?})。"
            );
            let opened = open(suite, 1, &records).expect("復号に失敗しました。");
            assert!(opened.is_empty(), "空 Vault の復元に成功 ({suite:?})。");
        }
    }

    #[test]
    fn test_nonces_differ_between_records() {
        let (records, _) = seal(CipherSuiteId::Aes256GcmSiv, 1, &[600]);
        let nonces: Vec<&[u8]> = records
            .iter()
            .map(|r| match r {
                TlvRecord::Entry(p) => &p.ciphertext[..12],
                TlvRecord::Unknown { .. } => &[][..],
            })
            .collect();
        for (i, a) in nonces.iter().enumerate() {
            for b in &nonces[i + 1..] {
                assert_ne!(a, b, "レコードごとに異なるノンスの使用に成功。");
            }
        }
    }

    #[test]
    fn test_serialized_records_roundtrip_through_tlv() {
        let suite = CipherSuiteId::Aes256GcmSiv;
        let (records, datas) = seal(suite, 3, &[0, 400]);
        let mut restored = Vec::new();
        for record in &records {
            let bytes = serialize_record(record).expect("シリアライズに失敗しました。");
            let (parsed, rest) =
                crate::tlv::deserialize_record(&bytes).expect("デシリアライズに失敗しました。");
            assert!(rest.is_empty());
            restored.push(parsed);
        }
        let opened = open(suite, 3, &restored).expect("復号に失敗しました。");
        assert_eq!(
            opened[1].data.as_slice(),
            datas[1].as_slice(),
            "TLV 往復後の復号に成功。"
        );
    }

    // ---- 異常系: 復号 ----

    fn assert_rejected(result: Result<Vec<OpenedEntry>, VaultError>, what: &str) {
        assert!(
            matches!(result, Err(VaultError::AuthenticationFailed)),
            "{what}の拒否に失敗。"
        );
    }

    #[test]
    fn test_open_rejects_reordered_records() {
        for suite in SUITES {
            let (mut records, _) = seal(suite, 1, &[300, 300]);
            let last = records.len() - 1;
            records.swap(1, last);
            assert_rejected(open(suite, 1, &records), "エントリ間の順序入れ替え");
        }
    }

    #[test]
    fn test_open_rejects_chunk_swap_within_entry() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (mut records, _) = seal(suite, 1, &[500]);
        records.swap(1, 2);
        assert_rejected(open(suite, 1, &records), "チャンクの入れ替え");
    }

    #[test]
    fn test_open_rejects_missing_records() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (records, _) = seal(suite, 1, &[500, 10]);
        for index in 0..records.len() {
            let mut cut = records.clone();
            cut.remove(index);
            assert_rejected(open(suite, 1, &cut), &format!("レコード {index} の欠損"));
        }
    }

    #[test]
    fn test_open_rejects_whole_entry_deletion() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        // マニフェスト 1 + エントリ 1 (2 チャンク) + エントリ 2 (1 チャンク)。エントリ 1 を丸ごと消す。
        let (mut records, _) = seal(suite, 1, &[300, 10]);
        records.drain(1..3);
        assert_rejected(open(suite, 1, &records), "エントリ単位の削除");
    }

    #[test]
    fn test_open_rejects_truncated_tail_entry() {
        let suite = CipherSuiteId::Aes256GcmSiv;
        let (mut records, _) = seal(suite, 1, &[10, 10]);
        records.pop();
        assert_rejected(open(suite, 1, &records), "末尾エントリの削除");
    }

    #[test]
    fn test_open_rejects_duplicated_record() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (mut records, _) = seal(suite, 1, &[500]);
        let dup = records[1].clone();
        records.insert(2, dup);
        assert_rejected(open(suite, 1, &records), "チャンクの重複");
    }

    #[test]
    fn test_open_rejects_extra_trailing_record() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (mut records, _) = seal(suite, 1, &[10]);
        let extra = records[1].clone();
        records.push(extra);
        assert_rejected(open(suite, 1, &records), "余分なレコード");
    }

    #[test]
    fn test_open_rejects_epoch_mismatch() {
        for suite in SUITES {
            let (records, _) = seal(suite, 5, &[10, 400]);
            assert_rejected(open(suite, 6, &records), "別世代のヘッダーでの復号");
            assert_rejected(open(suite, 4, &records), "古い世代のヘッダーでの復号");
        }
    }

    #[test]
    fn test_open_rejects_records_mixed_from_other_epoch() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (mut current, _) = seal(suite, 2, &[10, 10]);
        let (old, _) = seal(suite, 1, &[10, 10]);
        current[2] = old[2].clone();
        assert_rejected(open(suite, 2, &current), "世代の混入");
    }

    #[test]
    fn test_open_rejects_wrong_key() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (records, _) = seal(suite, 1, &[10]);
        let other = VaultCipher::new(suite, &[0x43u8; 32]);
        let vault = Vault::new(make_header(suite, 1), sample_slots(), records);
        assert_rejected(open_entries(&other, &vault), "別の鍵での復号");
    }

    #[test]
    fn test_open_rejects_tampered_bytes() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (records, _) = seal(suite, 1, &[10]);
        for index in 0..records.len() {
            let mut body = records.clone();
            if let TlvRecord::Entry(p) = &mut body[index] {
                p.ciphertext[30] ^= 1;
            }
            assert_rejected(open(suite, 1, &body), "暗号文の改ざん");
            let mut tag = records.clone();
            if let TlvRecord::Entry(p) = &mut tag[index] {
                p.auth_tag[0] ^= 1;
            }
            assert_rejected(open(suite, 1, &tag), "認証タグの改ざん");
        }
    }

    #[test]
    fn test_open_rejects_wrong_ciphertext_length() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let (mut records, _) = seal(suite, 1, &[10]);
        if let TlvRecord::Entry(p) = &mut records[0] {
            p.ciphertext.pop();
        }
        assert_rejected(open(suite, 1, &records), "短いレコード");
    }

    #[test]
    fn test_open_rejects_empty_record_list() {
        assert_rejected(
            open(CipherSuiteId::XChaCha20Poly1305, 1, &[]),
            "マニフェストの無いレコード列",
        );
    }

    // ---- 異常系: 非正準なレコードの拒否 ----

    /// 指定した内側ヘッダーとデータで、正規の手順を経ずにレコードを組み立てる (テスト専用)。
    fn forge_record(
        suite: CipherSuiteId,
        epoch: u64,
        entry_id: EntryId,
        index: u16,
        total: u16,
        data: &[u8],
        padding_byte: u8,
    ) -> TlvRecord {
        forge_record_with_len(
            suite,
            epoch,
            entry_id,
            index,
            total,
            data,
            data.len() as u16,
            padding_byte,
        )
    }

    /// 内側ヘッダーの `data_len` を実際のデータ長と独立に指定できる偽造ヘルパー。
    #[allow(clippy::too_many_arguments)]
    fn forge_record_with_len(
        suite: CipherSuiteId,
        epoch: u64,
        entry_id: EntryId,
        index: u16,
        total: u16,
        data: &[u8],
        declared_len: u16,
        padding_byte: u8,
    ) -> TlvRecord {
        let cipher = make_cipher(suite);
        let nonce_len = cipher.nonce_len();
        let inner_len = ENTRY_RECORD_PAYLOAD_LEN - nonce_len - TAG_LEN;
        let mut inner = vec![padding_byte; inner_len];
        inner[..CHUNK_HEADER_LEN].fill(0);
        inner[..16].copy_from_slice(&entry_id);
        inner[16..18].copy_from_slice(&index.to_be_bytes());
        inner[18..20].copy_from_slice(&total.to_be_bytes());
        inner[20..22].copy_from_slice(&declared_len.to_be_bytes());
        inner[22..22 + data.len()].copy_from_slice(data);
        let nonce = vec![9u8; nonce_len];
        let tag = cipher
            .encrypt_in_place_detached(
                &nonce,
                &make_header(suite, epoch).associated_data(),
                &mut inner,
            )
            .expect("偽造レコードの暗号化に失敗しました。");
        let mut ciphertext = nonce;
        ciphertext.extend_from_slice(&inner);
        TlvRecord::Entry(EntryPayload::new(ciphertext, tag))
    }

    /// [`sample_slots`] と、未知のレコードが無いことに対応する、正しいマニフェストの内容。
    fn manifest_body(items: &[u8]) -> Vec<u8> {
        let mut body = binding_digest(&sample_slots(), &[])
            .expect("ダイジェストの計算に失敗しました。")
            .to_vec();
        body.extend_from_slice(items);
        body
    }

    /// 空のマニフェストの正規レコード。
    fn empty_manifest(suite: CipherSuiteId) -> TlvRecord {
        forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 1, &manifest_body(&[]), 0)
    }

    #[test]
    fn test_forge_helper_produces_valid_empty_vault() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let opened = open(suite, 1, &[empty_manifest(suite)])
            .expect("偽造ヘルパーの正規レコードの復号に失敗しました。");
        assert!(
            opened.is_empty(),
            "偽造ヘルパーの正規レコードの復号に成功。"
        );
    }

    #[test]
    fn test_open_rejects_nonzero_padding() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let bad = forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 1, &manifest_body(&[]), 0x55);
        assert_rejected(open(suite, 1, &[bad]), "非ゼロのパディング");
    }

    #[test]
    fn test_open_rejects_non_canonical_chunking() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let cap = chunk_data_capacity(suite);
        // 連結すると正しい空のマニフェストになるが、先頭チャンクが満杯でない。
        let body = manifest_body(&[]);
        let (head, tail) = body.split_at(18);
        let short_first = [
            forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 2, head, 0),
            forge_record(suite, 1, MANIFEST_ENTRY_ID, 1, 2, tail, 0),
        ];
        assert_rejected(open(suite, 1, &short_first), "満杯でない先頭チャンク");
        // 連結すると正しいエントリになるが、最後のチャンクが空。
        let mut item = id(1).to_vec();
        item.extend_from_slice(&2u16.to_be_bytes());
        let empty_last = [
            forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 1, &manifest_body(&item), 0),
            forge_record(suite, 1, id(1), 0, 2, &vec![0u8; cap], 0),
            forge_record(suite, 1, id(1), 1, 2, &[], 0),
        ];
        assert_rejected(open(suite, 1, &empty_last), "空の最終チャンク");
    }

    #[test]
    fn test_open_rejects_header_inconsistencies() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let body = manifest_body(&[]);
        let bad_index = forge_record(suite, 1, MANIFEST_ENTRY_ID, 1, 1, &body, 0);
        assert_rejected(open(suite, 1, &[bad_index]), "total 以上の chunk_index");
        let wrong_id = forge_record(suite, 1, id(1), 0, 1, &body, 0);
        assert_rejected(
            open(suite, 1, &[wrong_id]),
            "マニフェストでない先頭レコード",
        );
        let mut tampered = forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 1, &body, 0);
        if let TlvRecord::Entry(p) = &mut tampered {
            p.auth_tag[0] ^= 1;
        }
        assert_rejected(open(suite, 1, &[tampered]), "タグ不一致のレコード");
    }

    #[test]
    fn test_open_rejects_declared_length_over_capacity() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let cap = chunk_data_capacity(suite) as u16;
        let bad = forge_record_with_len(
            suite,
            1,
            MANIFEST_ENTRY_ID,
            0,
            1,
            &manifest_body(&[]),
            cap + 1,
            0,
        );
        assert_rejected(open(suite, 1, &[bad]), "容量を超える data_len");
    }

    /// 正しいダイジェストに `items` を続けた偽造マニフェスト 1 チャンクと、その後ろのレコード列を開く。
    fn open_forged_manifest(
        items: &[u8],
        tail: &[TlvRecord],
    ) -> Result<Vec<OpenedEntry>, VaultError> {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let manifest = manifest_body(items);
        let mut records = vec![forge_record(
            suite,
            1,
            MANIFEST_ENTRY_ID,
            0,
            1,
            &manifest,
            0,
        )];
        records.extend_from_slice(tail);
        open(suite, 1, &records)
    }

    fn manifest_item(entry_id: EntryId, total: u16) -> Vec<u8> {
        let mut item = entry_id.to_vec();
        item.extend_from_slice(&total.to_be_bytes());
        item
    }

    #[test]
    fn test_open_rejects_malformed_manifest() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let entry = forge_record(suite, 1, id(1), 0, 1, b"x", 0);

        // 正規のマニフェストなら復号できる (偽造手順の確認)。
        let ok = open_forged_manifest(&manifest_item(id(1), 1), core::slice::from_ref(&entry));
        assert_eq!(
            ok.map(|v| v.len()).ok(),
            Some(1),
            "偽造した正規マニフェストの復号に成功。"
        );

        let mut truncated = manifest_item(id(1), 1);
        truncated.pop();
        assert_rejected(
            open_forged_manifest(&truncated, core::slice::from_ref(&entry)),
            "項目長の倍数でないマニフェスト",
        );
        assert_rejected(
            open_forged_manifest(
                &manifest_item(MANIFEST_ENTRY_ID, 1),
                core::slice::from_ref(&entry),
            ),
            "予約 entry_id を含むマニフェスト",
        );
        assert_rejected(
            open_forged_manifest(&manifest_item(id(1), 0), &[]),
            "total が 0 のマニフェスト項目",
        );
        let mut duplicated = manifest_item(id(1), 1);
        duplicated.extend(manifest_item(id(1), 1));
        assert_rejected(
            open_forged_manifest(&duplicated, &[entry.clone(), entry.clone()]),
            "重複する entry_id のマニフェスト",
        );
        // マニフェストは 2 チャンクと記載しているが、実際のエントリのチャンクは total = 1。
        assert_rejected(
            open_forged_manifest(&manifest_item(id(1), 2), core::slice::from_ref(&entry)),
            "total の食い違い",
        );
        // マニフェストの記載と別の entry_id のチャンクが続く。
        let other = forge_record(suite, 1, id(2), 0, 1, b"x", 0);
        assert_rejected(
            open_forged_manifest(&manifest_item(id(1), 1), &[other]),
            "entry_id の食い違い",
        );
    }

    #[test]
    fn test_entry_source_debug_redacts_plaintext() {
        let source = EntrySource {
            entry_id: id(1),
            data: &[0xDE, 0xAD, 0xBE, 0xEF],
        };
        let text = format!("{source:?}");
        assert!(text.contains("data_len: 4"), "データ長の表示に失敗。");
        assert!(
            !text.contains("222") && !text.contains("0xDE"),
            "平文バイトの非表示に失敗。"
        );
    }

    // ---- 異常系: 暗号化 ----

    fn seal_with(
        entries: &[EntrySource<'_>],
        suite: CipherSuiteId,
        header_suite: CipherSuiteId,
    ) -> Result<Vault, VaultError> {
        seal_vault(
            &make_cipher(suite),
            make_header(header_suite, 1),
            sample_slots(),
            &[],
            entries,
            counter_rng(),
        )
    }

    #[test]
    fn test_seal_rejects_reserved_entry_id() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let entries = [EntrySource {
            entry_id: MANIFEST_ENTRY_ID,
            data: b"x",
        }];
        assert_eq!(
            seal_with(&entries, suite, suite).err(),
            Some(VaultError::Crypto(CryptoError::InvalidParameter)),
            "予約 entry_id の拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_rejects_duplicate_entry_id() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let entries = [
            EntrySource {
                entry_id: id(1),
                data: b"a",
            },
            EntrySource {
                entry_id: id(1),
                data: b"b",
            },
        ];
        assert_eq!(
            seal_with(&entries, suite, suite).err(),
            Some(VaultError::Crypto(CryptoError::InvalidParameter)),
            "entry_id の重複の拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_rejects_suite_mismatch() {
        let entries = [EntrySource {
            entry_id: id(1),
            data: b"a",
        }];
        let result = seal_with(
            &entries,
            CipherSuiteId::XChaCha20Poly1305,
            CipherSuiteId::Aes256GcmSiv,
        );
        assert_eq!(
            result.err(),
            Some(VaultError::Crypto(CryptoError::InvalidParameter)),
            "暗号スイートの不一致の拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_rejects_too_many_chunks() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let big = vec![0u8; chunk_data_capacity(suite) * 65_536];
        let entries = [EntrySource {
            entry_id: id(1),
            data: &big,
        }];
        assert_eq!(
            seal_with(&entries, suite, suite).err(),
            Some(VaultError::Crypto(CryptoError::InvalidParameter)),
            "チャンク数の上限超過の拒否に失敗。"
        );
    }

    #[test]
    fn test_seal_propagates_rng_failure() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let entries = [EntrySource {
            entry_id: id(1),
            data: b"a",
        }];
        let result = seal_vault(
            &make_cipher(suite),
            make_header(suite, 1),
            sample_slots(),
            &[],
            &entries,
            |_: &mut [u8]| Err(SystemError::EntropySourceFailed),
        );
        assert_eq!(
            result.err(),
            Some(VaultError::System(SystemError::EntropySourceFailed)),
            "乱数源の失敗の伝播に失敗。"
        );
    }

    // ---- 正常系: スロットと未知のレコードの認証 ----

    /// 指定したスロットと未知のレコードを持つ、エントリ 2 件 (3 チャンクと 1 チャンク) の Vault。
    fn bound_vault(suite: CipherSuiteId, slots: Vec<KekSlotEntry>, kept: &[TlvRecord]) -> Vault {
        let long = data_of(500, 1);
        let entries = [
            EntrySource {
                entry_id: id(1),
                data: &long,
            },
            EntrySource {
                entry_id: id(2),
                data: b"short",
            },
        ];
        seal_vault(
            &make_cipher(suite),
            make_header(suite, 1),
            slots,
            kept,
            &entries,
            counter_rng(),
        )
        .expect("テスト用 Vault の暗号化に失敗しました。")
    }

    /// KEK スロットの一覧と、引き継ぐ未知のレコード列の組。
    type Lists = (Vec<KekSlotEntry>, Vec<TlvRecord>);

    fn two_unknown_records() -> [TlvRecord; 2] {
        [unknown(0x7e, b"first"), unknown(0x80, b"")]
    }

    /// `change` で改ざんした Vault が拒否されること。改ざん前の内容は開けることも確かめる。
    fn assert_change_rejected(original: &Vault, what: &str, change: impl FnOnce(&mut Vault)) {
        let cipher = make_cipher(CipherSuiteId::XChaCha20Poly1305);
        assert!(
            open_entries(&cipher, original).is_ok(),
            "改ざん前の復号に失敗 ({what})。"
        );
        let mut changed = original.clone();
        change(&mut changed);
        assert!(changed != *original, "{what}の適用に失敗。");
        assert_rejected(open_entries(&cipher, &changed), what);
    }

    #[test]
    fn test_seal_vault_keeps_header_slots_and_places_unknown_records_last() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let [first, second] = two_unknown_records();
        // エントリのレコードは引き継がず、未知のレコードだけを順序を保って後ろに置く。
        let stale = forge_record(suite, 1, id(9), 0, 1, b"stale", 0);
        let kept = [stale.clone(), first.clone(), stale, second.clone()];
        let vault = bound_vault(suite, sample_slots(), &kept);
        assert!(
            vault.header == make_header(suite, 1),
            "ヘッダーの保持に失敗。"
        );
        assert!(vault.slots == sample_slots(), "スロットの保持に失敗。");
        // マニフェスト 1 + エントリ 3 + 1 + 未知 2
        assert_eq!(vault.records.len(), 7, "レコード数の確認に失敗。");
        assert!(
            vault.records[..5]
                .iter()
                .all(|record| matches!(record, TlvRecord::Entry(_))),
            "エントリのレコードの位置の確認に失敗。"
        );
        assert!(
            vault.records[5..] == [first, second],
            "未知のレコードの順序の確認に失敗。"
        );
    }

    #[test]
    fn test_open_accepts_vault_roundtripped_through_bytes() {
        for suite in SUITES {
            let vault = bound_vault(suite, sample_slots(), &two_unknown_records());
            let bytes = serialize(&vault).expect("直列化に失敗しました。");
            let loaded = load_vault(&bytes).expect("読み込みに失敗しました。");
            let opened = open_entries(&make_cipher(suite), &loaded).expect("復号に失敗しました。");
            assert_eq!(opened.len(), 2, "直列化の往復後の復号に失敗 ({suite:?})。");
        }
    }

    /// ダイジェストの期待値は、Python の `hashlib` で入力のバイト列を直接組み立てて計算した値である。
    #[test]
    fn test_manifest_starts_with_binding_digest() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let sample: Lists = (
            vec![
                KekSlotEntry::new(0, 1, vec![0xAA; 3]).expect("スロットの生成に失敗しました。"),
                KekSlotEntry::new(2, 3, Vec::new()).expect("スロットの生成に失敗しました。"),
            ],
            vec![unknown(0x7e, b"abc"), unknown(0x80, b"")],
        );
        let cases: [(&str, Lists, [u8; 32]); 2] = [
            ("一覧が空", (Vec::new(), Vec::new()), DIGEST_OF_EMPTY_LISTS),
            ("要素がある", sample, DIGEST_OF_SAMPLE_LISTS),
        ];
        for (name, (slots, kept), expected) in cases {
            let vault = seal_vault(
                &make_cipher(suite),
                make_header(suite, 1),
                slots,
                &kept,
                &[],
                counter_rng(),
            )
            .expect("暗号化に失敗しました。");
            let Some(TlvRecord::Entry(payload)) = vault.records.first() else {
                panic!("先頭がマニフェストのレコードであること ({name})。");
            };
            let mut work = SecretBytes::<MAX_INNER_LEN>::zero();
            let meta = open_chunk(
                &make_cipher(suite),
                &make_header(suite, 1).associated_data(),
                payload,
                &mut work,
            )
            .expect("マニフェストの復号に失敗しました。");
            assert_eq!(
                meta.data_len, BINDING_DIGEST_LEN,
                "マニフェストの長さの確認に失敗 ({name})。"
            );
            assert_eq!(
                &work.as_slice()[CHUNK_HEADER_LEN..CHUNK_HEADER_LEN + BINDING_DIGEST_LEN],
                &expected,
                "ダイジェストの値の確認に失敗 ({name})。"
            );
        }
    }

    // ---- 異常系: スロットと未知のレコードの改ざん ----

    #[test]
    fn test_open_rejects_changed_unknown_records() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let vault = bound_vault(suite, sample_slots(), &two_unknown_records());
        let first = vault.records.len() - 2;
        let second = first + 1;
        assert_change_rejected(&vault, "先頭の未知レコードの削除", |v| {
            v.records.remove(first);
        });
        assert_change_rejected(&vault, "末尾の未知レコードの削除", |v| {
            v.records.pop();
        });
        assert_change_rejected(&vault, "全未知レコードの削除", |v| {
            v.records.truncate(first);
        });
        assert_change_rejected(&vault, "未知レコードの追加", |v| {
            v.records.push(unknown(0x81, b"injected"));
        });
        assert_change_rejected(&vault, "未知レコードの重複", |v| {
            let duplicated = v.records[second].clone();
            v.records.push(duplicated);
        });
        assert_change_rejected(&vault, "未知レコードの並べ替え", |v| {
            v.records.swap(first, second);
        });
        assert_change_rejected(&vault, "タグの書き換え", |v| {
            v.records[first] = unknown(0x7f, b"first");
        });
        assert_change_rejected(&vault, "本体の書き換え", |v| {
            v.records[first] = unknown(0x7e, b"firsu");
        });
        assert_change_rejected(&vault, "本体の切り詰め", |v| {
            v.records[first] = unknown(0x7e, b"firs");
        });
        // 2 件の境界をずらして、本体を連結すると同じバイト列にする。
        assert_change_rejected(&vault, "レコードの境界の移動", |v| {
            v.records[first] = unknown(0x7e, b"firs");
            v.records[second] = unknown(0x80, b"t");
        });
    }

    #[test]
    fn test_open_rejects_unknown_record_added_to_vault_without_any() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let vault = bound_vault(suite, sample_slots(), &[]);
        assert_change_rejected(&vault, "未知レコードの注入", |v| {
            v.records.push(unknown(0x7e, b""));
        });
    }

    /// 未知のレコードの並びが同じでも、エントリのレコードより前や間にあれば拒否する。
    #[test]
    fn test_open_rejects_unknown_record_before_entry_records() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let vault = bound_vault(suite, sample_slots(), &[unknown(0x7e, b"x")]);
        let last_entry = vault.records.len() - 2;
        for position in 0..=last_entry {
            assert_change_rejected(&vault, "未知レコードの位置の移動", |v| {
                let moved = v.records.pop().expect("レコードがあること。");
                v.records.insert(position, moved);
            });
        }
    }

    #[test]
    fn test_open_rejects_changed_slots() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let vault = bound_vault(suite, sample_slots(), &two_unknown_records());
        let slot = |slot_id, kdf_kind, wrapped: Vec<u8>| {
            KekSlotEntry::new(slot_id, kdf_kind, wrapped).expect("スロットの生成に失敗しました。")
        };
        let mut flipped = vec![0xA0; 100];
        flipped[99] ^= 1;
        assert_change_rejected(&vault, "先頭のスロットの削除", |v| {
            v.slots.remove(0);
        });
        assert_change_rejected(&vault, "末尾のスロットの削除", |v| {
            v.slots.pop();
        });
        assert_change_rejected(&vault, "全スロットの削除", |v| v.slots.clear());
        assert_change_rejected(&vault, "スロットの追加", |v| {
            v.slots.push(slot(7, 9, vec![0x77; 40]));
        });
        assert_change_rejected(&vault, "スロットの重複", |v| {
            let duplicated = v.slots[0].clone();
            v.slots.push(duplicated);
        });
        assert_change_rejected(&vault, "スロットの並べ替え", |v| {
            v.slots.swap(0, 1)
        });
        assert_change_rejected(&vault, "スロット識別子の書き換え", |v| {
            v.slots[0] = slot(1, 1, vec![0xA0; 100]);
        });
        assert_change_rejected(&vault, "KDF 種別の書き換え", |v| {
            v.slots[0] = slot(0, 2, vec![0xA0; 100]);
        });
        assert_change_rejected(&vault, "ラップ済み DEK の書き換え", |v| {
            v.slots[0] = slot(0, 1, flipped);
        });
        assert_change_rejected(&vault, "ラップ済み DEK の切り詰め", |v| {
            v.slots[0] = slot(0, 1, vec![0xA0; 99]);
        });
    }

    #[test]
    fn test_open_rejects_slot_added_to_vault_without_any() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        let vault = bound_vault(suite, Vec::new(), &[]);
        assert_change_rejected(&vault, "スロットの注入", |v| {
            v.slots = sample_slots();
        });
    }

    /// ダイジェストを持たないマニフェスト (項目だけの列) は拒否する。
    #[test]
    fn test_open_rejects_manifest_without_digest() {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        for count in [0u8, 1, 2, 10] {
            let mut items = Vec::new();
            let mut records = Vec::new();
            for n in 1..=count {
                items.extend(manifest_item(id(n), 1));
                records.push(forge_record(suite, 1, id(n), 0, 1, b"x", 0));
            }
            records.insert(
                0,
                forge_record(suite, 1, MANIFEST_ENTRY_ID, 0, 1, &items, 0),
            );
            assert_rejected(
                open(suite, 1, &records),
                &format!("ダイジェストの無いマニフェスト ({count} 件)"),
            );
        }
    }

    // ---- 異常系: 直列化できない一覧の暗号化 ----

    fn seal_lists(slots: Vec<KekSlotEntry>, kept: &[TlvRecord]) -> Result<Vault, VaultError> {
        let suite = CipherSuiteId::XChaCha20Poly1305;
        seal_vault(
            &make_cipher(suite),
            make_header(suite, 1),
            slots,
            kept,
            &[],
            counter_rng(),
        )
    }

    #[test]
    fn test_seal_accepts_largest_representable_lists() {
        let slots = vec![sample_slots()[0].clone(); 255];
        assert!(
            seal_lists(slots, &[unknown(0x7e, &[0; 255])]).is_ok(),
            "上限の一覧の暗号化に失敗。"
        );
    }

    /// 未知のレコードの件数の上限は、結合ダイジェストの入力で決まる。
    /// マニフェストを含むレコード数の上限は、直列化が検査する。
    #[test]
    fn test_record_count_limits_of_seal_and_serialize() {
        // マニフェストの 1 レコードを加えると、65,534 件が直列化できる上限になる。
        let cases = [(65_534, None), (65_535, Some(TlvParseError::InvalidLength))];
        for (count, expected) in cases {
            let kept = vec![unknown(0x7e, b""); count];
            let vault = seal_lists(Vec::new(), &kept).expect("上限以内の暗号化に失敗しました。");
            assert_eq!(
                serialize(&vault).err(),
                expected,
                "未知レコード {count} 件の直列化の結果の確認に失敗。"
            );
        }
    }

    #[test]
    fn test_seal_rejects_unrepresentable_lists() {
        let tag_entry = TlvRecord::Unknown {
            tag: crate::tlv::TAG_ENTRY,
            raw_bytes: Vec::new(),
        };
        let cases: [(&str, Lists, TlvParseError); 4] = [
            (
                "256 個のスロット",
                (vec![sample_slots()[0].clone(); 256], Vec::new()),
                TlvParseError::InvalidLength,
            ),
            (
                "65536 件の未知レコード",
                (Vec::new(), vec![unknown(0x7e, b""); 65_536]),
                TlvParseError::InvalidLength,
            ),
            (
                "256 バイトの未知レコード",
                (Vec::new(), vec![unknown(0x7e, &[0; 256])]),
                TlvParseError::InvalidLength,
            ),
            (
                "エントリのタグを持つ未知レコード",
                (Vec::new(), vec![tag_entry]),
                TlvParseError::InvalidFormat,
            ),
        ];
        for (name, (slots, kept), expected) in cases {
            assert_eq!(
                seal_lists(slots, &kept).err(),
                Some(VaultError::Parse(expected)),
                "{name}の拒否に失敗。"
            );
        }
    }
}
