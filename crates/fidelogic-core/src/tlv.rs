//! # 最小限のTLVパーサー。
//!
//! 結果を値かエラーで返し、未知タグのレコードを保持する前方互換の純粋関数型パーサーを提供する。
//! 全域性と往復変換の Rocq の定理には前提がある。範囲はリポジトリの `docs/assurance-scope.md` にまとめる。
//!
//! ## バイナリワイヤーフォーマット
//! - **VaultHeader** (14バイト固定): `magic(4B) | version(1B) | suite_id(1B) | epoch_id(8B, BE)`
//! - **KEK Slots**: `slot_count(1B) | [slot_id(1B) | kdf_kind(1B) | len(2B, BE) | wrapped_dek(len B)]*`
//! - **TLV Records**: `record_count(2B, BE) | [tag(1B) | len(1B) | payload(len B)]*`

#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TlvHeader {
    pub tag: u8,
    pub length: u8,
}

/// TLVレコードヘッダーのバイト長 (2バイト: Tag 1B + Length 1B)。
pub const TLV_HEADER_LEN: usize = 2;

/// 2バイトのヘッダー [Tag (1B), Length (1B)] を安全に取得する。
#[must_use]
pub fn parse_tlv_header(bytes: &[u8]) -> Option<TlvHeader> {
    if bytes.len() < TLV_HEADER_LEN {
        None
    } else {
        Some(TlvHeader {
            tag: bytes[0],
            length: bytes[1],
        })
    }
}

/// ヘッダーおよびペイロード境界の健全性を検証する。
#[must_use]
pub fn validate_tlv_bounds(bytes: &[u8]) -> bool {
    if let Some(header) = parse_tlv_header(bytes) {
        let required_len = TLV_HEADER_LEN + (header.length as usize);
        bytes.len() >= required_len
    } else {
        false
    }
}

/// Vaultヘッダーの既定マジックバイト。
pub const VAULT_MAGIC: [u8; 4] = *b"FVAU";

/// Vaultヘッダーのバイト長 (14バイト)。
pub const VAULT_HEADER_LEN: usize = 14;

#[cfg_attr(doc, aquamarine::aquamarine)]
/// Vault バイナリフォーマットの固定長ヘッダー。
///
/// マジックバイト、フォーマットバージョン、暗号スイート ID、および世代カウンター (`epoch_id`) を保持する。
///
/// 世代は、保存のたびに [`VaultHeader::checked_increment_epoch`] で進め、[`VaultHeader::verify_epoch_progression`] で進んだことを確かめる。
/// 型自体は、値が増えることを強制しない。
///
/// ```mermaid
/// stateDiagram-v2
///   state "VaultHeader （14バイト固定長）" as Header {
///     state "magic （4B: FVAU）" as Magic
///     state "version （1B） ＆ suite_id （1B）" as Meta
///     state "epoch_id （8B, BE: 世代）" as Epoch
///   }
///   Header --> AAD: associated_data （14Bそのまま結合）
///   AAD --> VaultCipher: AEAD認証タグ計算にバインド （ヘッダー改変と世代の混在を検知）
/// ```
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VaultHeader {
    /// マジックバイト (4バイト)。
    pub magic: [u8; 4],
    /// フォーマットバージョン。
    pub version: u8,
    /// 暗号スイート識別子。
    pub suite_id: u8,
    /// 世代カウンター (8バイト)。
    pub epoch_id: u64,
}

impl VaultHeader {
    /// 新しい [`VaultHeader`] 構造体を生成する。
    #[must_use]
    pub const fn new(version: u8, suite_id: u8, epoch_id: u64) -> Self {
        Self {
            magic: VAULT_MAGIC,
            version,
            suite_id,
            epoch_id,
        }
    }

    /// AEAD暗号化・復号時にバインドする関連データ (Associated Data / AD) のバイト配列を生成する。
    ///
    /// フォーマット: `magic(4B) | version(1B) | suite_id(1B) | epoch_id(8B, BE)` (計14バイト)。
    /// これをAEADのADに投入することで、エントリの認証タグがヘッダー情報 (世代カウンター含む) に結び付き、
    /// ヘッダーの改変と世代の混在を、エントリの復号の際に検知する。ファイル全体を古い内容へ差し替える巻き戻しは検知できない。
    #[inline]
    #[must_use]
    pub const fn associated_data(&self) -> [u8; VAULT_HEADER_LEN] {
        serialize_header(self)
    }

    /// 世代カウンター `epoch_id` をインクリメントした新しいヘッダーを生成する。
    ///
    /// # Errors
    /// `epoch_id` が `u64::MAX` に達してオーバーフローする場合は、
    /// カウンター巻き戻しによる脆弱性を防ぐため `None` を返す。
    #[must_use]
    pub const fn checked_increment_epoch(&self) -> Option<Self> {
        if let Some(next_epoch) = self.epoch_id.checked_add(1) {
            Some(Self {
                magic: self.magic,
                version: self.version,
                suite_id: self.suite_id,
                epoch_id: next_epoch,
            })
        } else {
            None
        }
    }

    /// 本ヘッダーの世代カウンターが、対象ヘッダーよりも進んでいるか (真に大きいか) を判定する。
    #[inline]
    #[must_use]
    pub const fn is_newer_than(&self, other: &Self) -> bool {
        self.epoch_id > other.epoch_id
    }

    /// 現行の世代カウンター (`current_epoch`) より、本ヘッダーの世代カウンターが
    /// 真に大きいかを検証する。
    ///
    /// # Errors
    /// 本ヘッダーの `epoch_id` が `current_epoch` 以下である場合、
    /// 巻き戻しと判定して [`VaultError::RollbackDetected`] を返す。確認済みの世代が無い初回の読み込みでは検知できない。
    pub fn verify_epoch_progression(&self, current_epoch: u64) -> Result<(), VaultError> {
        if self.epoch_id <= current_epoch {
            Err(VaultError::RollbackDetected)
        } else {
            Ok(())
        }
    }
}

/// `VaultHeader` 単体の純粋関数型デシリアライザー。
///
/// 入力バイト列からヘッダー情報 (マジックバイト、バージョン、暗号スイートID、世代カウンター) を安全に読み取り、
/// デシリアライズされた [`VaultHeader`] と残余バイトスライスを返す。
///
/// 形式検証ツール (Charon / Aeneas) によるモデル抽出との互換性を維持するため、
/// マジックバイトの照合は配列比較ではなく各バイト要素を展開して明示的に比較している。
///
/// # Errors
/// - 入力バイト列の長さがヘッダー長 ([`VAULT_HEADER_LEN`]) 未満の場合は [`TlvParseError::UnexpectedEof`]。
/// - マジックバイトが [`VAULT_MAGIC`] と一致しない場合は [`TlvParseError::InvalidMagic`]。
pub fn deserialize_header(bytes: &[u8]) -> Result<(VaultHeader, &[u8]), TlvParseError> {
    if bytes.len() < VAULT_HEADER_LEN {
        return Err(TlvParseError::UnexpectedEof);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    // NOTE: 通常のRustでは、
    // `magic != VAULT_MAGIC` や `&bytes[..4] != VAULT_MAGIC` と記述するのが自然であるが、
    // Aeneas による形式検証用コード抽出時の配列比較型推論制約を回避するため、
    // 各バイト要素を展開して明示的に比較している。
    if magic[0] != VAULT_MAGIC[0]
        || magic[1] != VAULT_MAGIC[1]
        || magic[2] != VAULT_MAGIC[2]
        || magic[3] != VAULT_MAGIC[3]
    {
        return Err(TlvParseError::InvalidMagic);
    }
    let version = bytes[4];
    let suite_id = bytes[5];
    let epoch_id = u64::from_be_bytes([
        bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13],
    ]);
    let header = VaultHeader {
        magic,
        version,
        suite_id,
        epoch_id,
    };
    Ok((header, &bytes[VAULT_HEADER_LEN..]))
}

/// `VaultHeader` 単体の純粋関数型シリアライザー。
///
/// 指定された [`VaultHeader`] を固定長バイト配列 (14バイト) にシリアライズする。
#[must_use]
pub const fn serialize_header(header: &VaultHeader) -> [u8; VAULT_HEADER_LEN] {
    let epoch_bytes = header.epoch_id.to_be_bytes();
    [
        header.magic[0],
        header.magic[1],
        header.magic[2],
        header.magic[3],
        header.version,
        header.suite_id,
        epoch_bytes[0],
        epoch_bytes[1],
        epoch_bytes[2],
        epoch_bytes[3],
        epoch_bytes[4],
        epoch_bytes[5],
        epoch_bytes[6],
        epoch_bytes[7],
    ]
}

pub use crate::error::{TlvParseError, VaultError};

/// KEKスロットヘッダーのバイト長(4バイト)。
pub const KEK_SLOT_HEADER_LEN: usize = 4;

/// KEKスロットヘッダー長の後方互換用エイリアス(4バイト)。
///
/// **NOTE**: 本定数はヘッダー部(スロットID, KDF種別, DEK長フィールドの計4バイト)のみを指しており、
/// 可変長の暗号化DEK本体を含むスロットエントリ全体の長さではない。
/// 新規コードでは [`KEK_SLOT_HEADER_LEN`] の使用を推奨する。
/// エントリ全体のシリアライズ長を計算する場合は、[`slot_serialized_len`] を使用すること。
pub const KEK_SLOT_ENTRY_LEN: usize = KEK_SLOT_HEADER_LEN;

/// KEKスロット定義テーブルのエントリを表すレコード。
///
/// スロットID, KDF種別, および暗号化DEK本体(Wrapped DEK)を保持する。
/// ラップ済みDEKのバイト長は実体 ([`KekSlotEntry::wrapped_dek`]) から動的に導出される。
/// 不変条件 (`wrapped_dek.len() <= u16::MAX`) を保護するため、
/// フィールドは非公開化されており、[`KekSlotEntry::new`] または [`deserialize_slot_entry`] を介して生成される。
#[cfg(feature = "alloc")]
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub struct KekSlotEntry {
    /// スロット識別子。
    slot_id: u8,
    /// 鍵導出関数(KDF)の種別。
    kdf_kind: u8,
    /// 暗号化DEK本体(Wrapped DEK)。
    wrapped_dek: alloc::vec::Vec<u8>,
}

#[cfg(feature = "alloc")]
impl KekSlotEntry {
    /// 新しいKEKスロットエントリ構造体を生成する。
    ///
    /// # Errors
    ///
    /// - `wrapped_dek` のバイト長が `u16::MAX` を超過する場合は [`TlvParseError::InvalidLength`] を返す。
    pub fn new(
        slot_id: u8,
        kdf_kind: u8,
        wrapped_dek: alloc::vec::Vec<u8>,
    ) -> Result<Self, TlvParseError> {
        let _ = u16::try_from(wrapped_dek.len()).map_err(|_| TlvParseError::InvalidLength)?;
        Ok(Self {
            slot_id,
            kdf_kind,
            wrapped_dek,
        })
    }

    /// スロット識別子を取得する。
    #[must_use]
    pub const fn slot_id(&self) -> u8 {
        self.slot_id
    }

    /// 鍵導出関数(KDF)の種別識別子を取得する。
    #[must_use]
    pub const fn kdf_kind(&self) -> u8 {
        self.kdf_kind
    }

    /// ラップ済みDEKのバイト長を取得する。
    ///
    /// # Panics
    ///
    /// 内部の不変条件 (`wrapped_dek.len() <= u16::MAX`) が破綻している場合にパニックする。
    #[must_use]
    pub fn wrapped_dek_len(&self) -> u16 {
        u16::try_from(self.wrapped_dek.len())
            .expect("wrapped_dek.len() <= u16::MAX の不変条件により成功。")
    }

    /// 暗号化DEK本体(Wrapped DEK)のスライス参照を取得する。
    #[must_use]
    pub fn wrapped_dek(&self) -> &[u8] {
        &self.wrapped_dek
    }

    /// 暗号化DEK本体(Wrapped DEK)の所有権を取得する。
    #[must_use]
    pub fn into_wrapped_dek(self) -> alloc::vec::Vec<u8> {
        self.wrapped_dek
    }
}

/// `KekSlotEntry` 単体の純粋関数型デシリアライザー。
///
/// 入力バイト列からスロットID (1B), KDF種別 (1B), ラップ済みDEK長 (2B, ビッグエンディアン),
/// およびラップ済みDEK実体データを安全に読み取り、
/// デシリアライズされた [`KekSlotEntry`] と残余バイトスライスを返す。
///
/// # Errors
///
/// - 入力バイト列の長さがヘッダー長 ([`KEK_SLOT_HEADER_LEN`]) 未満の場合は [`TlvParseError::UnexpectedEof`] を返す。
/// - 入力バイト列の長さがヘッダー長とラップ済みDEK長の合計未満の場合は [`TlvParseError::UnexpectedEof`] を返す。
#[cfg(feature = "alloc")]
pub fn deserialize_slot_entry(bytes: &[u8]) -> Result<(KekSlotEntry, &[u8]), TlvParseError> {
    if bytes.len() < KEK_SLOT_HEADER_LEN {
        return Err(TlvParseError::UnexpectedEof);
    }
    let slot_id = bytes[0];
    let kdf_kind = bytes[1];
    let wrapped_dek_len = u16::from_be_bytes([bytes[2], bytes[3]]);
    let dek_len = wrapped_dek_len as usize;

    let payload_bytes = &bytes[KEK_SLOT_HEADER_LEN..];
    if payload_bytes.len() < dek_len {
        return Err(TlvParseError::UnexpectedEof);
    }

    let wrapped_dek = payload_bytes[..dek_len].to_vec();
    // NOTE: dek_len は u16 (wrapped_dek_len) 由来であり wrapped_dek.len() <= u16::MAX が常に成立する。
    // Aeneas による形式検証用モナド抽出時の TryFromIntError / Try トレイト展開を回避するため直接構築する。
    let entry = KekSlotEntry {
        slot_id,
        kdf_kind,
        wrapped_dek,
    };
    Ok((entry, &payload_bytes[dek_len..]))
}

/// `KekSlotEntry` 単体を指定バッファへシリアライズする純粋関数。
///
/// 指定された [`KekSlotEntry`] をバイナリ形式にシリアライズし、既存の `out` バッファへ追記する。
/// スロットID (1B), KDF種別 (1B), ラップ済みDEK長 (2B, ビッグエンディアン),
/// および暗号化DEK本体(Wrapped DEK)のバイト列を追記する。
///
/// # Errors
///
/// - `wrapped_dek` の実体長が `u16::MAX` を超過する場合は [`TlvParseError::InvalidLength`] を返す。
#[cfg(feature = "alloc")]
pub fn serialize_slot_entry_into(
    entry: &KekSlotEntry,
    out: &mut alloc::vec::Vec<u8>,
) -> Result<(), TlvParseError> {
    let dek_len =
        u16::try_from(entry.wrapped_dek.len()).map_err(|_| TlvParseError::InvalidLength)?;
    let len_bytes = dek_len.to_be_bytes();
    out.reserve(KEK_SLOT_HEADER_LEN + entry.wrapped_dek.len());
    out.push(entry.slot_id);
    out.push(entry.kdf_kind);
    out.push(len_bytes[0]);
    out.push(len_bytes[1]);
    out.extend_from_slice(&entry.wrapped_dek);
    Ok(())
}

/// `KekSlotEntry` 単体のシリアライズ結果のバイト長を計算する。
///
/// # Errors
///
/// - `wrapped_dek` の実体長が `u16::MAX` を超過する場合は [`TlvParseError::InvalidLength`] を返す。
#[cfg(feature = "alloc")]
pub fn slot_serialized_len(entry: &KekSlotEntry) -> Result<usize, TlvParseError> {
    let _ = u16::try_from(entry.wrapped_dek.len()).map_err(|_| TlvParseError::InvalidLength)?;
    KEK_SLOT_HEADER_LEN
        .checked_add(entry.wrapped_dek.len())
        .ok_or(TlvParseError::InvalidLength)
}

/// `KekSlotEntry` 単体の純粋関数型シリアライザー。
///
/// 指定された [`KekSlotEntry`] をバイナリ形式にシリアライズする。
/// スロットID (1B), KDF種別 (1B), ラップ済みDEK長 (2B, ビッグエンディアン),
/// および暗号化DEK本体(Wrapped DEK)のバイト列を出力する。
///
/// # Errors
///
/// - `wrapped_dek` の実体長が `u16::MAX` を超過する場合は [`TlvParseError::InvalidLength`] を返す。
#[cfg(feature = "alloc")]
pub fn serialize_slot_entry(entry: &KekSlotEntry) -> Result<alloc::vec::Vec<u8>, TlvParseError> {
    let len = slot_serialized_len(entry)?;
    let mut bytes = alloc::vec::Vec::with_capacity(len);
    serialize_slot_entry_into(entry, &mut bytes)?;
    Ok(bytes)
}

/// AEAD認証タグのバイト長(16バイト)。
pub const AUTH_TAG_LEN: usize = 16;

/// エントリレコードの既知タグ(1)。
pub const TAG_ENTRY: u8 = 1;

/// 指定されたタグが既知のレコード種別であるかを判定する。
#[must_use]
pub const fn is_known_tag(tag: u8) -> bool {
    tag == TAG_ENTRY
}

/// エントリレコードのペイロード(暗号化データおよび認証タグ)。
#[cfg(feature = "alloc")]
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub struct EntryPayload {
    /// 暗号化データ本体。
    pub ciphertext: alloc::vec::Vec<u8>,
    /// AEAD認証タグ(16バイト)。
    pub auth_tag: [u8; AUTH_TAG_LEN],
}

#[cfg(feature = "alloc")]
impl EntryPayload {
    /// 新しいエントリペイロード構造体を生成する。
    #[must_use]
    pub fn new(ciphertext: alloc::vec::Vec<u8>, auth_tag: [u8; AUTH_TAG_LEN]) -> Self {
        Self {
            ciphertext,
            auth_tag,
        }
    }
}

/// エントリペイロードの後方互換用型エイリアス。
#[cfg(feature = "alloc")]
pub type TlvPayload = EntryPayload;

#[cfg_attr(doc, aquamarine::aquamarine)]
/// ペイロード部の TLV レコードを表す代数的データ型 (ADT)。
///
/// 暗号化エントリレコード ([`TlvRecord::Entry`]) または将来拡張用の未知タグレコード ([`TlvRecord::Unknown`]) を表現する。
///
/// ```mermaid
/// flowchart LR
///   Input["バイト列入力"] --> Check{"タグ判別"}
///   Check -->|TAG_ENTRY （0x01）| EntryRec["Entry （暗号文 ＋ 16B認証タグ）"]
///   Check -->|TAG_ENTRY以外 （未知タグ）| UnknownRec["Unknown （生バイト列を無加工保持）"]
///   UnknownRec -->|ラウンドトリップ| Output["元のバイナリを復元"]
/// ```
///
/// 既知タグ ([`TAG_ENTRY`]) の混入によるラウンドトリップ破壊を防止するため、
/// 未知タグレコードの生成にはスマートコンストラクタ [`TlvRecord::new_unknown`] の利用を推奨する。
#[cfg(feature = "alloc")]
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub enum TlvRecord {
    /// エントリレコード(暗号化データおよび認証タグ)。
    Entry(EntryPayload),
    /// 未知タグと未解釈生バイト列。
    Unknown {
        /// レコード種別タグ。
        tag: u8,
        /// レコードの生バイト列。
        raw_bytes: alloc::vec::Vec<u8>,
    },
}

#[cfg(feature = "alloc")]
impl TlvRecord {
    /// 未知タグレコードを安全に生成するスマートコンストラクタ。
    ///
    /// 既知のエントリタグ ([`TAG_ENTRY`]) が指定された場合は、
    /// デシリアライズ時の型混入およびラウンドトリップ破壊を防止するため [`TlvParseError::InvalidFormat`] を返す。
    ///
    /// # Errors
    ///
    /// - `tag == TAG_ENTRY` の場合は [`TlvParseError::InvalidFormat`] を返す。
    pub fn new_unknown(tag: u8, raw_bytes: alloc::vec::Vec<u8>) -> Result<Self, TlvParseError> {
        if tag == TAG_ENTRY {
            return Err(TlvParseError::InvalidFormat);
        }
        Ok(Self::Unknown { tag, raw_bytes })
    }

    /// レコード種別タグを返す。
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match *self {
            Self::Entry(_) => TAG_ENTRY,
            Self::Unknown { tag, .. } => tag,
        }
    }

    /// 未知レコードの生バイト列スライスを返す。エントリレコードの場合は `None` を返す。
    #[must_use]
    pub fn raw_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Entry(_) => None,
            Self::Unknown { raw_bytes, .. } => Some(raw_bytes),
        }
    }
}

/// `TlvRecord` 単体の純粋関数型デシリアライザー。
///
/// 入力バイト列からヘッダー `[Tag (1B), Length (1B)]` を安全に取得し、
/// 続くペイロードバイト列を解釈する。
/// エントリタグ ([`TAG_ENTRY`]) の場合は暗号化データと認証タグ ([`AUTH_TAG_LEN`]) に分解して [`TlvRecord::Entry`] を生成する。
/// 未知タグに遭遇した場合は、後続バイト列の安全な読み飛ばしを行い、生バイト列を保持する [`TlvRecord::Unknown`] を生成する。
/// デシリアライズされた [`TlvRecord`] と残余バイトスライスを返す。
///
/// # Errors
///
/// - 入力バイト列の長さがヘッダー長 ([`TLV_HEADER_LEN`]) 未満、または宣言長に満たない場合は [`TlvParseError::UnexpectedEof`] を返す。
/// - エントリレコードのペイロード長が認証タグ長 ([`AUTH_TAG_LEN`]) 未満の場合は [`TlvParseError::InvalidLength`] を返す。
#[cfg(feature = "alloc")]
pub fn deserialize_record(bytes: &[u8]) -> Result<(TlvRecord, &[u8]), TlvParseError> {
    let Some(header) = parse_tlv_header(bytes) else {
        return Err(TlvParseError::UnexpectedEof);
    };
    let length = header.length as usize;
    let total_len = TLV_HEADER_LEN + length;
    if bytes.len() < total_len {
        return Err(TlvParseError::UnexpectedEof);
    }
    let payload_bytes = &bytes[TLV_HEADER_LEN..total_len];
    let rest = &bytes[total_len..];

    let record = if header.tag == TAG_ENTRY {
        if payload_bytes.len() < AUTH_TAG_LEN {
            return Err(TlvParseError::InvalidLength);
        }
        let ciphertext_len = payload_bytes.len() - AUTH_TAG_LEN;
        let ciphertext = payload_bytes[..ciphertext_len].to_vec();
        let mut auth_tag = [0u8; AUTH_TAG_LEN];
        auth_tag.copy_from_slice(&payload_bytes[ciphertext_len..]);
        TlvRecord::Entry(EntryPayload::new(ciphertext, auth_tag))
    } else {
        let raw_bytes = payload_bytes.to_vec();
        // NOTE: header.tag != TAG_ENTRY は分岐条件により保証されており、
        // Aeneas による形式検証用モナド抽出時の Try トレイト展開を回避するため
        // 直接構築を行っている。
        TlvRecord::Unknown {
            tag: header.tag,
            raw_bytes,
        }
    };

    Ok((record, rest))
}

/// `TlvRecord` のペイロード実効長 (バイト数) を安全に導出・検証する。
///
/// # Errors
///
/// - 未知レコードのタグが既知タグ ([`TAG_ENTRY`]) である場合は、ラウンドトリップ破壊防止のため [`TlvParseError::InvalidFormat`] を返す。
/// - ペイロード長が `u8::MAX` (255バイト) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
#[cfg(feature = "alloc")]
fn record_payload_len(record: &TlvRecord) -> Result<u8, TlvParseError> {
    let len = match record {
        TlvRecord::Entry(payload) => payload
            .ciphertext
            .len()
            .checked_add(AUTH_TAG_LEN)
            .ok_or(TlvParseError::InvalidLength)?,
        TlvRecord::Unknown { tag, raw_bytes } => {
            if *tag == TAG_ENTRY {
                return Err(TlvParseError::InvalidFormat);
            }
            raw_bytes.len()
        }
    };
    u8::try_from(len).map_err(|_| TlvParseError::InvalidLength)
}

/// `TlvRecord` 単体のシリアライズ結果のバイト長を計算する。
///
/// # Errors
///
/// - ペイロード長が `u8::MAX` (255バイト) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
/// - 未知レコードのタグが [`TAG_ENTRY`] の場合は [`TlvParseError::InvalidFormat`] を返す。
#[cfg(feature = "alloc")]
pub fn record_serialized_len(record: &TlvRecord) -> Result<usize, TlvParseError> {
    let payload_len = record_payload_len(record)? as usize;
    TLV_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(TlvParseError::InvalidLength)
}

/// `TlvRecord` 単体の純粋関数型シリアライザー。
///
/// 指定されたバッファに [`TlvRecord`] のバイナリ表現を追記する。
/// エントリレコードの場合は `[Tag (1B), Length (1B), Ciphertext..., AuthTag (16B)]`、
/// 未知レコードの場合は `[Tag (1B), Length (1B), RawBytes...]` を出力する。
///
/// # Errors
///
/// - ペイロード長が `u8::MAX` (255バイト) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
/// - 未知レコードのタグが [`TAG_ENTRY`] の場合は [`TlvParseError::InvalidFormat`] を返す。
#[cfg(feature = "alloc")]
pub fn serialize_record_into(
    record: &TlvRecord,
    out: &mut alloc::vec::Vec<u8>,
) -> Result<(), TlvParseError> {
    let payload_len = record_payload_len(record)?;
    out.reserve(TLV_HEADER_LEN + payload_len as usize);
    out.push(record.tag());
    out.push(payload_len);
    match record {
        TlvRecord::Entry(payload) => {
            out.extend_from_slice(&payload.ciphertext);
            out.extend_from_slice(&payload.auth_tag);
        }
        TlvRecord::Unknown { raw_bytes, .. } => {
            out.extend_from_slice(raw_bytes);
        }
    }
    Ok(())
}

/// `TlvRecord` 単体の純粋関数型シリアライザー。
///
/// 指定された [`TlvRecord`] をバイト列にシリアライズする。
/// エントリレコードの場合は `[Tag (1B), Length (1B), Ciphertext..., AuthTag (16B)]`、
/// 未知レコードの場合は `[Tag (1B), Length (1B), RawBytes...]` を出力する。
///
/// # Errors
///
/// - ペイロード長が `u8::MAX` (255バイト) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
/// - 未知レコードのタグが [`TAG_ENTRY`] の場合は [`TlvParseError::InvalidFormat`] を返す。
#[cfg(feature = "alloc")]
pub fn serialize_record(record: &TlvRecord) -> Result<alloc::vec::Vec<u8>, TlvParseError> {
    let len = record_serialized_len(record)?;
    let mut bytes = alloc::vec::Vec::with_capacity(len);
    serialize_record_into(record, &mut bytes)?;
    Ok(bytes)
}

/// Vault全体のバイナリ集約構造体。
///
/// ヘッダー、KEKスロット定義テーブル、およびTLVレコード群を統括する。
///
/// ```mermaid
/// stateDiagram-v2
///   state "Vault （コンテナ全体）" as Vault {
///     state "VaultHeader （14B固定長）" as Header
///     state "KekSlotEntry[] （KEKスロット群）" as Slots
///     state "TlvRecord[] （ペイロード群）" as Records {
///       state "Entry （暗号文 ＋ 16Bタグ）" as Entry
///       state "Unknown （未知タグ生バイト列）" as Unknown
///     }
///   }
/// ```
#[cfg_attr(doc, aquamarine::aquamarine)]
#[cfg(feature = "alloc")]
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub struct Vault {
    /// Vaultヘッダー情報。
    pub header: VaultHeader,
    /// KEKスロット定義テーブル。
    pub slots: alloc::vec::Vec<KekSlotEntry>,
    /// TLVレコード群。
    pub records: alloc::vec::Vec<TlvRecord>,
}

#[cfg(feature = "alloc")]
impl Vault {
    /// 新しい [`Vault`] 構造体を生成する。
    #[must_use]
    pub fn new(
        header: VaultHeader,
        slots: alloc::vec::Vec<KekSlotEntry>,
        records: alloc::vec::Vec<TlvRecord>,
    ) -> Self {
        Self {
            header,
            slots,
            records,
        }
    }
}

/// `Vault` 全体の純粋関数型デシリアライザー。
///
/// 入力バイト列から [`VaultHeader`]、KEKスロット定義テーブル、およびTLVレコード群を順次デシリアライズし、
/// 結合された [`Vault`] と残余バイトスライスを返す。
///
/// # Errors
/// - 入力バイト列の長さが各フィールドの必要長に満たない場合は [`TlvParseError::UnexpectedEof`]。
/// - スロット数やレコード数に対して残余バイト列長が不足している場合は [`TlvParseError::UnexpectedEof`]。
/// - マジックバイトが不正な場合は [`TlvParseError::InvalidMagic`]。
/// - レコード長や認証タグ長が不正な場合は各 [`TlvParseError`]。
#[cfg(feature = "alloc")]
pub fn deserialize(bytes: &[u8]) -> Result<(Vault, &[u8]), TlvParseError> {
    let (header, mut rest) = deserialize_header(bytes)?;

    if rest.is_empty() {
        return Err(TlvParseError::UnexpectedEof);
    }
    let slot_count = rest[0] as usize;
    rest = &rest[1..];

    if slot_count.saturating_mul(KEK_SLOT_HEADER_LEN) > rest.len() {
        return Err(TlvParseError::UnexpectedEof);
    }

    let mut slots = alloc::vec::Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        let (slot_entry, next_rest) = deserialize_slot_entry(rest)?;
        slots.push(slot_entry);
        rest = next_rest;
    }

    if rest.len() < 2 {
        return Err(TlvParseError::UnexpectedEof);
    }
    let record_count = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = &rest[2..];

    if record_count.saturating_mul(TLV_HEADER_LEN) > rest.len() {
        return Err(TlvParseError::UnexpectedEof);
    }

    let mut records = alloc::vec::Vec::with_capacity(record_count);
    for _ in 0..record_count {
        let (record, next_rest) = deserialize_record(rest)?;
        records.push(record);
        rest = next_rest;
    }

    let vault = Vault::new(header, slots, records);
    Ok((vault, rest))
}

/// `Vault` 全体の純粋関数型シリアライザー。
///
/// 指定された [`Vault`] をバイナリ形式にシリアライズする。
/// ヘッダー、KEKスロット定義テーブル、およびTLVレコード群を結合したバイト列を出力する。
///
/// 全体の出力長を事前計算して単一のバッファを一括確保し、不要な一時バッファの生成や再割り当てを防ぐ。
///
/// # Errors
///
/// - KEKスロット数が `u8::MAX` (255個) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
/// - レコード数が `u16::MAX` (65535個) を超過する場合は [`TlvParseError::InvalidLength`] を返す。
/// - スロットまたはレコードのシリアライズ処理でエラーが発生した場合はその [`TlvParseError`] を返す。
#[cfg(feature = "alloc")]
pub fn serialize(vault: &Vault) -> Result<alloc::vec::Vec<u8>, TlvParseError> {
    if vault.slots.len() > u8::MAX as usize {
        return Err(TlvParseError::InvalidLength);
    }
    if vault.records.len() > u16::MAX as usize {
        return Err(TlvParseError::InvalidLength);
    }

    let mut total_len = VAULT_HEADER_LEN
        .checked_add(1)
        .and_then(|l| l.checked_add(2))
        .ok_or(TlvParseError::InvalidLength)?;

    for slot in &vault.slots {
        let slot_len = slot_serialized_len(slot)?;
        total_len = total_len
            .checked_add(slot_len)
            .ok_or(TlvParseError::InvalidLength)?;
    }

    for record in &vault.records {
        let rec_len = record_serialized_len(record)?;
        total_len = total_len
            .checked_add(rec_len)
            .ok_or(TlvParseError::InvalidLength)?;
    }

    let mut out = alloc::vec::Vec::with_capacity(total_len);

    let header_bytes = serialize_header(&vault.header);
    out.extend_from_slice(&header_bytes);

    let slot_count = vault.slots.len() as u8;
    out.push(slot_count);
    for slot in &vault.slots {
        serialize_slot_entry_into(slot, &mut out)?;
    }

    let record_count = (vault.records.len() as u16).to_be_bytes();
    out.extend_from_slice(&record_count);
    for record in &vault.records {
        serialize_record_into(record, &mut out)?;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_header_equality() {
        let header1 = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 1,
            epoch_id: 42,
        };
        let header2 = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 1,
            epoch_id: 42,
        };
        assert_eq!(header1, header2, "同一パラメータのVaultHeader比較に成功。");
    }

    #[test]
    fn test_vault_header_associated_data_format() {
        let header = VaultHeader::new(1, 2, 0x0102_0304_0506_0708);
        let ad = header.associated_data();
        let expected: [u8; VAULT_HEADER_LEN] = [
            b'F', b'V', b'A', b'U', 1, 2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ];
        assert_eq!(
            ad, expected,
            "Associated Dataのフォーマットバインド検証に成功。"
        );
    }

    #[test]
    fn test_vault_header_epoch_progression() {
        let h1 = VaultHeader::new(1, 1, 10);
        let h2 = VaultHeader::new(1, 1, 11);
        let h_same = VaultHeader::new(1, 1, 10);
        let h_old = VaultHeader::new(1, 1, 9);

        // 世代比較
        assert!(h2.is_newer_than(&h1), "より大きなepoch_idの判定に成功。");
        assert!(
            !h1.is_newer_than(&h2),
            "より小さなepoch_idでの偽判定に成功。"
        );
        assert!(!h1.is_newer_than(&h_same), "同一epoch_idでの偽判定に成功。");

        // インクリメント
        let h_next = h1
            .checked_increment_epoch()
            .expect("インクリメントに成功。");
        assert_eq!(
            h_next.epoch_id, 11,
            "単調増加インクリメント後のepoch_id検証に成功。"
        );
        assert_eq!(
            h_next.magic, VAULT_MAGIC,
            "インクリメント後のマジックバイト維持検証に成功。"
        );

        // オーバーフロー防止
        let h_max = VaultHeader::new(1, 1, u64::MAX);
        assert!(
            h_max.checked_increment_epoch().is_none(),
            "u64::MAX到達時のオーバーフロー遮断検証に成功。"
        );

        // 単調増加性の検証
        assert_eq!(
            h2.verify_epoch_progression(10),
            Ok(()),
            "現行値より大きいepoch_idでの単調増加検証に成功。"
        );
        assert_eq!(
            h_same.verify_epoch_progression(10),
            Err(VaultError::RollbackDetected),
            "現行値と等しいepoch_idでのロールバック検知に成功。"
        );
        assert_eq!(
            h_old.verify_epoch_progression(10),
            Err(VaultError::RollbackDetected),
            "現行値より小さいepoch_idでのロールバック検知に成功。"
        );
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_rollback_defense_aead_associated_data() {
        use crate::cipher::{
            AES_256_GCM_SIV_NONCE_LEN, CipherSuiteId, KEY_LEN, VaultCipher,
            XCHACHA20_POLY1305_NONCE_LEN,
        };
        use crate::error::CryptoError;

        let key = [0x42u8; KEY_LEN];
        let plaintext_original = b"Secure payload bound to epoch counter snapshot.";

        // 各暗号スイート(XChaCha20-Poly1305, AES-256-GCM-SIV)で検証
        let suites = [
            (
                CipherSuiteId::XChaCha20Poly1305,
                XCHACHA20_POLY1305_NONCE_LEN,
            ),
            (CipherSuiteId::Aes256GcmSiv, AES_256_GCM_SIV_NONCE_LEN),
        ];

        for (suite_id, nonce_len) in suites {
            let cipher = VaultCipher::new(suite_id, &key);
            let nonce = alloc::vec![0x3au8; nonce_len];

            // 世代2のVaultヘッダー(現行)
            let header_current = VaultHeader::new(1, suite_id.as_u8(), 2);
            let ad_current = header_current.associated_data();

            // 世代1のVaultヘッダー(過去のスナップショット)
            let header_past = VaultHeader::new(1, suite_id.as_u8(), 1);
            let ad_past = header_past.associated_data();

            // 世代2のヘッダーADをバインドして暗号化
            let mut buffer = plaintext_original.to_vec();
            let tag = cipher
                .encrypt_in_place_detached(&nonce, &ad_current, &mut buffer)
                .expect("最新世代ADバインド暗号化に成功。");
            let ciphertext = buffer.clone();

            // 正常系: 正しい最新ヘッダーADでの復号
            let mut decrypt_buf = ciphertext.clone();
            let decrypt_res =
                cipher.decrypt_in_place_detached(&nonce, &ad_current, &mut decrypt_buf, &tag);
            assert!(decrypt_res.is_ok(), "同一世代ADでの正常復号に成功。");
            assert_eq!(
                decrypt_buf.as_slice(),
                plaintext_original,
                "復号平文の完全一致検証に成功。"
            );

            // 攻撃防御1: 過去のスナップショット(epoch_id=1)のヘッダーADを用いた巻き戻し試行
            let mut rollback_buf = ciphertext.clone();
            let rollback_res =
                cipher.decrypt_in_place_detached(&nonce, &ad_past, &mut rollback_buf, &tag);
            assert_eq!(
                rollback_res,
                Err(CryptoError::AeadDecryptionFailed),
                "スナップショット巻き戻し攻撃のAEAD認証タグ不一致による遮断に成功。"
            );
            assert!(
                rollback_buf.iter().all(|&b| b == 0),
                "復号失敗時の平文バッファ揮発性ゼロ消去に成功。"
            );

            // 攻撃防御2: 偽造された未来世代(epoch_id=3)のヘッダーADを用いた試行
            let header_future = VaultHeader::new(1, suite_id.as_u8(), 3);
            let ad_future = header_future.associated_data();
            let mut future_buf = ciphertext.clone();
            let future_res =
                cipher.decrypt_in_place_detached(&nonce, &ad_future, &mut future_buf, &tag);
            assert_eq!(
                future_res,
                Err(CryptoError::AeadDecryptionFailed),
                "改ざん世代ADでのAEAD認証遮断に成功。"
            );
            assert!(
                future_buf.iter().all(|&b| b == 0),
                "復号失敗時の平文バッファ揮発性ゼロ消去に成功。"
            );
        }
    }

    #[test]
    fn test_vault_error_equality() {
        let err1 = TlvParseError::UnexpectedEof;
        let err2 = TlvParseError::UnexpectedEof;
        let err3 = TlvParseError::InvalidMagic;
        assert_eq!(err1, err2, "同一のTlvParseErrorバリアント比較に成功。");
        assert_ne!(err1, err3, "異なるTlvParseErrorバリアント比較に成功。");

        let parse_err = TlvParseError::InvalidLength;
        let vault_err: VaultError = parse_err.into();
        assert_eq!(
            vault_err,
            VaultError::Parse(TlvParseError::InvalidLength),
            "TlvParseErrorからVaultErrorへのFrom変換に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_kek_slot_entry_equality() {
        let entry1 = KekSlotEntry::new(0, 1, alloc::vec![0x01, 0x02, 0x03, 0x04])
            .expect("エントリ生成に成功。");
        let entry2 = KekSlotEntry::new(0, 1, alloc::vec![0x01, 0x02, 0x03, 0x04])
            .expect("エントリ生成に成功。");
        assert_eq!(entry1, entry2, "同一パラメータのKekSlotEntry比較に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_tlv_record_equality() {
        let payload1 = EntryPayload::new(alloc::vec![0x01, 0x02, 0x03], [0xaa; AUTH_TAG_LEN]);
        let payload2 = EntryPayload::new(alloc::vec![0x01, 0x02, 0x03], [0xaa; AUTH_TAG_LEN]);
        let entry1 = TlvRecord::Entry(payload1);
        let entry2 = TlvRecord::Entry(payload2);
        assert_eq!(
            entry1, entry2,
            "同一パラメータのTlvRecord::Entry比較に成功。"
        );
        assert_eq!(
            entry1.tag(),
            TAG_ENTRY,
            "TlvRecord::Entryからのtag取得に成功。"
        );

        let unknown1 = TlvRecord::Unknown {
            tag: 99,
            raw_bytes: alloc::vec![0xde, 0xad, 0xbe, 0xef],
        };
        let unknown2 = TlvRecord::Unknown {
            tag: 99,
            raw_bytes: alloc::vec![0xde, 0xad, 0xbe, 0xef],
        };
        assert_eq!(
            unknown1, unknown2,
            "同一パラメータのTlvRecord::Unknown比較に成功。"
        );
        assert_eq!(
            unknown1.tag(),
            99,
            "TlvRecord::Unknownからのtag取得に成功。"
        );
        assert_eq!(
            unknown1.raw_bytes(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..]),
            "TlvRecord::Unknownからの生バイト列取得に成功。"
        );
        assert_eq!(
            entry1.raw_bytes(),
            None,
            "TlvRecord::Entryのraw_bytesがNoneを返すことに成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_tlv_record_new_unknown_success() {
        let rec = TlvRecord::new_unknown(99, alloc::vec![1, 2, 3, 4])
            .expect("未知タグレコードの生成に成功。");
        assert_eq!(rec.tag(), 99, "未知タグの取得に成功。");
        assert_eq!(
            rec.raw_bytes(),
            Some(&[1, 2, 3, 4][..]),
            "未知レコードの生バイト列取得に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_tlv_record_new_unknown_rejects_tag_entry() {
        let err = TlvRecord::new_unknown(TAG_ENTRY, alloc::vec![1, 2, 3, 4])
            .expect_err("TAG_ENTRYのUnknown生成は拒絶される。");
        assert_eq!(
            err,
            TlvParseError::InvalidFormat,
            "既知タグ混入がInvalidFormatで拒絶されることに成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_record_unknown_with_tag_entry_rejected() {
        // 直接構築された TAG_ENTRY の Unknown レコードに対してもシリアライザが防御的に拒絶することを検証。
        let forged_record = TlvRecord::Unknown {
            tag: TAG_ENTRY,
            raw_bytes: alloc::vec![1, 2, 3, 4],
        };
        let err_len = record_serialized_len(&forged_record)
            .expect_err("TAG_ENTRYを持つUnknownの長計算は拒絶される。");
        assert_eq!(
            err_len,
            TlvParseError::InvalidFormat,
            "record_serialized_lenがInvalidFormatを返すことに成功。"
        );

        let err_ser = serialize_record(&forged_record)
            .expect_err("TAG_ENTRYを持つUnknownのシリアライズは拒絶される。");
        assert_eq!(
            err_ser,
            TlvParseError::InvalidFormat,
            "serialize_recordがInvalidFormatを返すことに成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_vault_equality() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 1,
            epoch_id: 10,
        };
        let slot = KekSlotEntry::new(0, 1, alloc::vec![0x10, 0x20, 0x30, 0x40])
            .expect("スロット生成に成功。");
        let payload = EntryPayload::new(alloc::vec![0x01, 0x02], [0xbb; AUTH_TAG_LEN]);
        let record = TlvRecord::Entry(payload);
        let vault1 = Vault::new(
            header,
            alloc::vec![slot.clone()],
            alloc::vec![record.clone()],
        );
        let vault2 = Vault::new(header, alloc::vec![slot], alloc::vec![record]);
        assert_eq!(vault1, vault2, "同一パラメータのVault比較に成功。");
    }

    #[test]
    fn test_deserialize_header_success() {
        let mut input = alloc::vec![b'F', b'V', b'A', b'U', 1, 2];
        input.extend_from_slice(&100u64.to_be_bytes());
        input.extend_from_slice(&[0xaa, 0xbb]);
        let result = deserialize_header(&input);
        assert!(
            result.is_ok(),
            "正常なヘッダーバイト列のデシリアライズに成功。"
        );
        let (header, rest) = result.unwrap();
        assert_eq!(
            header,
            VaultHeader {
                magic: VAULT_MAGIC,
                version: 1,
                suite_id: 2,
                epoch_id: 100,
            },
            "デシリアライズされたVaultHeaderの検証に成功。"
        );
        assert_eq!(rest, &[0xaa, 0xbb], "残余スライスの検証に成功。");
    }

    #[test]
    fn test_deserialize_header_unexpected_eof() {
        let input = [b'F', b'V', b'A', b'U', 1, 2, 0, 0];
        let result = deserialize_header(&input);
        assert_eq!(
            result,
            Err(TlvParseError::UnexpectedEof),
            "データ長不足時のUnexpectedEof返却検証に成功。"
        );
    }

    #[test]
    fn test_deserialize_header_invalid_magic() {
        let mut input = [0u8; VAULT_HEADER_LEN];
        input[..4].copy_from_slice(b"WRNG");
        input[4] = 1;
        input[5] = 2;
        input[6..14].copy_from_slice(&10u64.to_be_bytes());
        let result = deserialize_header(&input);
        assert_eq!(
            result,
            Err(TlvParseError::InvalidMagic),
            "不正マジックバイト時のInvalidMagic返却検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_record_known_success() {
        let mut input = alloc::vec![TAG_ENTRY, 19];
        input.extend_from_slice(&[0x01, 0x02, 0x03]);
        input.extend_from_slice(&[0xaa; AUTH_TAG_LEN]);
        input.extend_from_slice(&[0xee, 0xff]);

        let result = deserialize_record(&input);
        assert!(
            result.is_ok(),
            "既知タグレコードの正常系デシリアライズに成功。"
        );
        let (record, rest) = result.unwrap();
        assert_eq!(
            record,
            TlvRecord::Entry(EntryPayload::new(
                alloc::vec![0x01, 0x02, 0x03],
                [0xaa; AUTH_TAG_LEN]
            )),
            "デシリアライズされたエントリレコード内容の検証に成功。"
        );
        assert_eq!(
            rest,
            &[0xee, 0xff],
            "レコードパース後の残余スライス検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_record_unknown_success() {
        let input = [99, 4, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34];
        let result = deserialize_record(&input);
        assert!(
            result.is_ok(),
            "未知タグレコードの無害な読み飛ばしデシリアライズに成功。"
        );
        let (record, rest) = result.unwrap();
        assert_eq!(
            record,
            TlvRecord::Unknown {
                tag: 99,
                raw_bytes: alloc::vec![0xde, 0xad, 0xbe, 0xef],
            },
            "デシリアライズされた未知タグレコード内容の検証に成功。"
        );
        assert_eq!(
            rest,
            &[0x12, 0x34],
            "未知タグパース後の残余スライス検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_record_unexpected_eof() {
        let short_header = [TAG_ENTRY];
        assert_eq!(
            deserialize_record(&short_header),
            Err(TlvParseError::UnexpectedEof),
            "ヘッダー長不足時のUnexpectedEof検証に成功。"
        );

        let short_payload = [TAG_ENTRY, 10, 0x01, 0x02];
        assert_eq!(
            deserialize_record(&short_payload),
            Err(TlvParseError::UnexpectedEof),
            "宣言長不足時のUnexpectedEof検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_record_invalid_length() {
        let input = [TAG_ENTRY, 10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(
            deserialize_record(&input),
            Err(TlvParseError::InvalidLength),
            "既知タグで認証タグ長未満時のInvalidLength検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_slot_entry_success() {
        let input = [1, 2, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0xff];
        let result = deserialize_slot_entry(&input);
        assert!(
            result.is_ok(),
            "KEKスロットエントリの正常系デシリアライズに成功。"
        );
        let (entry, rest) = result.unwrap();
        assert_eq!(
            entry,
            KekSlotEntry::new(1, 2, alloc::vec![0xaa, 0xbb, 0xcc, 0xdd])
                .expect("KekSlotEntry生成に成功。"),
            "デシリアライズされたKekSlotEntry内容の検証に成功。"
        );
        assert_eq!(rest, &[0xff], "スロットパース後の残余スライス検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_slot_entry_unexpected_eof() {
        let short_header = [1, 2, 0x01];
        assert_eq!(
            deserialize_slot_entry(&short_header),
            Err(TlvParseError::UnexpectedEof),
            "ヘッダー長不足時のUnexpectedEof検証に成功。"
        );

        let short_payload = [1, 2, 0x00, 0x04, 0xaa, 0xbb];
        assert_eq!(
            deserialize_slot_entry(&short_payload),
            Err(TlvParseError::UnexpectedEof),
            "ペイロード長不足時のUnexpectedEof検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_vault_success() {
        let mut input = alloc::vec![b'F', b'V', b'A', b'U', 1, 2];
        input.extend_from_slice(&777u64.to_be_bytes());
        // 1スロット
        input.push(1);
        input.extend_from_slice(&[0, 1, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44]);
        // 2レコード
        input.extend_from_slice(&[0x00, 0x02]);
        // レコード1: 既知タグ
        input.extend_from_slice(&[TAG_ENTRY, 19]);
        input.extend_from_slice(&[0x01, 0x02, 0x03]);
        input.extend_from_slice(&[0xaa; AUTH_TAG_LEN]);
        // レコード2: 未知タグ
        input.extend_from_slice(&[99, 4, 0xde, 0xad, 0xbe, 0xef]);
        // 残余バイト
        input.extend_from_slice(&[0x99, 0x88]);

        let result = deserialize(&input);
        assert!(result.is_ok(), "Vault全体の正常系デシリアライズに成功。");
        let (vault, rest) = result.unwrap();
        assert_eq!(
            vault.header,
            VaultHeader {
                magic: VAULT_MAGIC,
                version: 1,
                suite_id: 2,
                epoch_id: 777,
            },
            "デシリアライズされたVaultHeaderの検証に成功。"
        );
        assert_eq!(
            vault.slots,
            alloc::vec![
                KekSlotEntry::new(0, 1, alloc::vec![0x11, 0x22, 0x33, 0x44])
                    .expect("KekSlotEntry生成に成功。")
            ],
            "デシリアライズされたスロットテーブルの検証に成功。"
        );
        assert_eq!(
            vault.records,
            alloc::vec![
                TlvRecord::Entry(EntryPayload::new(
                    alloc::vec![0x01, 0x02, 0x03],
                    [0xaa; AUTH_TAG_LEN]
                )),
                TlvRecord::Unknown {
                    tag: 99,
                    raw_bytes: alloc::vec![0xde, 0xad, 0xbe, 0xef],
                },
            ],
            "デシリアライズされたレコード群の検証に成功。"
        );
        assert_eq!(
            rest,
            &[0x99, 0x88],
            "Vault全体のパース後残余スライス検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_vault_empty_slots_and_records() {
        let input = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x00, 0x00,
        ];
        let result = deserialize(&input);
        assert!(
            result.is_ok(),
            "空スロットおよび空レコードのVaultデシリアライズに成功。"
        );
        let (vault, rest) = result.unwrap();
        assert!(
            vault.slots.is_empty(),
            "スロットテーブルが空であることの検証に成功。"
        );
        assert!(
            vault.records.is_empty(),
            "レコード群が空であることの検証に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_vault_unexpected_eof() {
        // ヘッダー不足
        assert_eq!(
            deserialize(b"FVA"),
            Err(TlvParseError::UnexpectedEof),
            "Vaultヘッダー長不足時のUnexpectedEof検証に成功。"
        );

        // slot_count不足
        let header_only = [b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            deserialize(&header_only),
            Err(TlvParseError::UnexpectedEof),
            "slot_count不足時のUnexpectedEof検証に成功。"
        );

        // スロットデータ不足
        let slot_missing = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1,
        ];
        assert_eq!(
            deserialize(&slot_missing),
            Err(TlvParseError::UnexpectedEof),
            "スロットデータ不足時のUnexpectedEof検証に成功。"
        );

        // record_count不足
        let record_count_missing = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x00,
        ];
        assert_eq!(
            deserialize(&record_count_missing),
            Err(TlvParseError::UnexpectedEof),
            "record_count不足時のUnexpectedEof検証に成功。"
        );

        // レコードデータ不足
        let record_missing = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x00, 0x01, TAG_ENTRY, 10,
        ];
        assert_eq!(
            deserialize(&record_missing),
            Err(TlvParseError::UnexpectedEof),
            "レコードデータ不足時のUnexpectedEof検証に成功。"
        );

        // slot_count事前境界チェック(Allocation DoS防止)
        let slot_dos_attack = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 255, 0, 1,
        ];
        assert_eq!(
            deserialize(&slot_dos_attack),
            Err(TlvParseError::UnexpectedEof),
            "過大slot_countによる事前境界チェック(Allocation DoS防止)の検証に成功。"
        );

        // record_count事前境界チェック(Allocation DoS防止)
        let record_dos_attack = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0xff, 0xff, 1, 2,
        ];
        assert_eq!(
            deserialize(&record_dos_attack),
            Err(TlvParseError::UnexpectedEof),
            "過大record_countによる事前境界チェック(Allocation DoS防止)の検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_vault_invalid_magic() {
        let input = [
            b'X', b'X', b'X', b'X', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x00, 0x00,
        ];
        assert_eq!(
            deserialize(&input),
            Err(TlvParseError::InvalidMagic),
            "不正マジックバイト時のInvalidMagic検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_deserialize_vault_record_error() {
        let input = [
            b'F', b'V', b'A', b'U', 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x00, 0x01, TAG_ENTRY, 10, 0,
            1, 2, 3, 4, 5, 6, 7, 8, 9,
        ];
        assert_eq!(
            deserialize(&input),
            Err(TlvParseError::InvalidLength),
            "不正レコード含有時のエラー伝播検証に成功。"
        );
    }

    #[test]
    fn test_serialize_header_and_roundtrip() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 3,
            epoch_id: 0x0102_0304_0506_0708,
        };
        let bytes = serialize_header(&header);
        assert_eq!(
            bytes,
            [
                b'F', b'V', b'A', b'U', 1, 3, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
            ],
            "VaultHeaderのシリアライズ結果検証に成功。"
        );

        let (deserialized, rest) = deserialize_header(&bytes).expect("デシリアライズに成功。");
        assert_eq!(
            deserialized, header,
            "VaultHeaderのシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_slot_entry_and_roundtrip() {
        let entry = KekSlotEntry::new(2, 1, alloc::vec![0xaa, 0xbb, 0xcc])
            .expect("KekSlotEntry生成に成功。");
        let bytes = serialize_slot_entry(&entry).expect("シリアライズに成功。");
        assert_eq!(
            bytes,
            [2, 1, 0x00, 0x03, 0xaa, 0xbb, 0xcc],
            "KekSlotEntryのシリアライズ結果検証に成功。"
        );

        let (deserialized, rest) = deserialize_slot_entry(&bytes).expect("デシリアライズに成功。");
        assert_eq!(
            deserialized, entry,
            "KekSlotEntryのシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_slot_entry_oversized_length() {
        // 内部構造で直接 u16::MAX 超過状態を作成した場合のシリアライズ防御チェックを検証。
        let entry = KekSlotEntry {
            slot_id: 1,
            kdf_kind: 1,
            wrapped_dek: alloc::vec![0u8; (u16::MAX as usize) + 1],
        };
        assert_eq!(
            serialize_slot_entry(&entry),
            Err(TlvParseError::InvalidLength),
            "u16::MAX超過時におけるInvalidLength返却検証に成功。"
        );
        assert_eq!(
            slot_serialized_len(&entry),
            Err(TlvParseError::InvalidLength),
            "slot_serialized_lenにおけるu16::MAX超過時のInvalidLength返却検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    #[should_panic(expected = "wrapped_dek.len() <= u16::MAX の不変条件により成功。")]
    fn test_kek_slot_entry_wrapped_dek_len_panics_on_oversized() {
        let entry = KekSlotEntry {
            slot_id: 1,
            kdf_kind: 1,
            wrapped_dek: alloc::vec![0u8; (u16::MAX as usize) + 1],
        };
        let _ = entry.wrapped_dek_len();
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_slot_serialized_len_success() {
        let entry = KekSlotEntry::new(1, 1, alloc::vec![0x01, 0x02, 0x03])
            .expect("KekSlotEntry生成に成功。");
        assert_eq!(
            slot_serialized_len(&entry),
            Ok(KEK_SLOT_HEADER_LEN + 3),
            "正常なKekSlotEntryのシリアライズ長計算検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_kek_slot_entry_new() {
        let entry = KekSlotEntry::new(0, 1, alloc::vec![0x10, 0x20])
            .expect("正常なパラメータによるKekSlotEntry生成に成功。");
        assert_eq!(entry.slot_id(), 0, "slot_idゲッターの検証に成功。");
        assert_eq!(entry.kdf_kind(), 1, "kdf_kindゲッターの検証に成功。");
        assert_eq!(
            entry.wrapped_dek_len(),
            2,
            "wrapped_dek_lenゲッターの検証に成功。"
        );
        assert_eq!(
            entry.wrapped_dek(),
            &[0x10, 0x20],
            "wrapped_dekゲッターの検証に成功。"
        );
        assert_eq!(
            entry.into_wrapped_dek(),
            alloc::vec![0x10, 0x20],
            "into_wrapped_dekの検証に成功。"
        );

        // u16::MAX 超過時の不変条件保護検証
        let large_dek = alloc::vec![0u8; (u16::MAX as usize) + 1];
        assert_eq!(
            KekSlotEntry::new(0, 1, large_dek),
            Err(TlvParseError::InvalidLength),
            "u16::MAX超過時のInvalidLength返却検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_record_known_and_roundtrip() {
        let record = TlvRecord::Entry(EntryPayload::new(
            alloc::vec![0x10, 0x20, 0x30],
            [0xcc; AUTH_TAG_LEN],
        ));
        let bytes = serialize_record(&record).expect("既知レコードのシリアライズに成功。");
        assert_eq!(bytes[0], TAG_ENTRY, "シリアライズ後タグの一致確認に成功。");
        assert_eq!(
            bytes[1],
            (3 + AUTH_TAG_LEN) as u8,
            "シリアライズ後データ長の一致確認に成功。"
        );

        let (deserialized, rest) = deserialize_record(&bytes).expect("デシリアライズに成功。");
        assert_eq!(
            deserialized, record,
            "既知TlvRecordのシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_record_unknown_and_roundtrip() {
        let record = TlvRecord::Unknown {
            tag: 88,
            raw_bytes: alloc::vec![0x01, 0x02, 0x03, 0x04],
        };
        let bytes = serialize_record(&record).expect("未知タグレコードのシリアライズに成功。");
        assert_eq!(bytes[0], 88, "未知タグの一致確認に成功。");
        assert_eq!(bytes[1], 4, "未知データ長の一致確認に成功。");

        let (deserialized, rest) = deserialize_record(&bytes).expect("デシリアライズに成功。");
        assert_eq!(
            deserialized, record,
            "未知TlvRecordのシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_record_overflow() {
        let large_ciphertext = alloc::vec![0u8; 250];
        let record = TlvRecord::Entry(EntryPayload::new(large_ciphertext, [0x00; AUTH_TAG_LEN]));
        let res = serialize_record(&record);
        assert_eq!(
            res,
            Err(TlvParseError::InvalidLength),
            "既知レコード長が255超過時のInvalidLength返却検証に成功。"
        );

        let large_unknown = alloc::vec![0u8; 256];
        let record_unknown = TlvRecord::Unknown {
            tag: 50,
            raw_bytes: large_unknown,
        };
        let res_unknown = serialize_record(&record_unknown);
        assert_eq!(
            res_unknown,
            Err(TlvParseError::InvalidLength),
            "未知レコード長が255超過時のInvalidLength返却検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_vault_and_roundtrip() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 2,
            epoch_id: 50,
        };
        let slot = KekSlotEntry::new(0, 1, alloc::vec![0x10, 0x20, 0x30, 0x40])
            .expect("スロット生成に成功。");
        let record1 = TlvRecord::Entry(EntryPayload::new(
            alloc::vec![0x01, 0x02, 0x03],
            [0xaa; AUTH_TAG_LEN],
        ));
        let record2 = TlvRecord::Unknown {
            tag: 99,
            raw_bytes: alloc::vec![0xde, 0xad, 0xbe, 0xef],
        };
        let vault = Vault::new(header, alloc::vec![slot], alloc::vec![record1, record2]);

        let bytes = serialize(&vault).expect("Vaultシリアライズに成功。");
        let (deserialized, rest) = deserialize(&bytes).expect("Vaultデシリアライズに成功。");
        assert_eq!(
            deserialized, vault,
            "Vault全体のシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_vault_empty() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 1,
            epoch_id: 1,
        };
        let vault = Vault::new(header, alloc::vec::Vec::new(), alloc::vec::Vec::new());
        let bytes = serialize(&vault).expect("空Vaultシリアライズに成功。");
        let (deserialized, rest) = deserialize(&bytes).expect("空Vaultデシリアライズに成功。");
        assert_eq!(
            deserialized, vault,
            "空Vaultのシリアライズ・デシリアライズ往復に成功。"
        );
        assert!(rest.is_empty(), "残余スライスが空であることの検証に成功。");
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_vault_slot_overflow() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 1,
            epoch_id: 1,
        };
        let slot = KekSlotEntry::new(0, 1, alloc::vec::Vec::new()).expect("スロット生成に成功。");
        let slots = alloc::vec![slot; 256];
        let vault = Vault::new(header, slots, alloc::vec::Vec::new());
        let res = serialize(&vault);
        assert_eq!(
            res,
            Err(TlvParseError::InvalidLength),
            "スロット数が255超過時のInvalidLength返却検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_slot_entry_into_matches_serialize_slot_entry() {
        let entry =
            KekSlotEntry::new(3, 2, alloc::vec![10, 20, 30, 40]).expect("KekSlotEntry生成に成功。");
        let mut buf = alloc::vec::Vec::new();
        serialize_slot_entry_into(&entry, &mut buf).expect("serialize_slot_entry_into実行に成功。");
        let direct = serialize_slot_entry(&entry).expect("serialize_slot_entry実行に成功。");
        assert_eq!(
            buf, direct,
            "serialize_slot_entry_intoとserialize_slot_entryの一致検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_record_into_matches_serialize_record() {
        let record = TlvRecord::Entry(EntryPayload::new(
            alloc::vec![1, 2, 3, 4],
            [0xee; AUTH_TAG_LEN],
        ));
        let mut buf = alloc::vec::Vec::new();
        serialize_record_into(&record, &mut buf).expect("serialize_record_into実行に成功。");
        let direct = serialize_record(&record).expect("serialize_record実行に成功。");
        assert_eq!(
            buf, direct,
            "serialize_record_intoとserialize_recordの一致検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_serialize_vault_capacity_matches_len() {
        let header = VaultHeader {
            magic: VAULT_MAGIC,
            version: 1,
            suite_id: 2,
            epoch_id: 99,
        };
        let slot = KekSlotEntry::new(1, 1, alloc::vec![0xaa, 0xbb]).expect("スロット生成に成功。");
        let record1 = TlvRecord::Entry(EntryPayload::new(
            alloc::vec![0x01, 0x02],
            [0x55; AUTH_TAG_LEN],
        ));
        let record2 = TlvRecord::Unknown {
            tag: 77,
            raw_bytes: alloc::vec![0x99, 0x88, 0x77],
        };
        let vault = Vault::new(header, alloc::vec![slot], alloc::vec![record1, record2]);
        let serialized = serialize(&vault).expect("事前容量計算シリアライズに成功。");
        assert_eq!(
            serialized.len(),
            serialized.capacity(),
            "事前計算によるバッファ一括確保と容量完全一致の検証に成功。"
        );
    }

    #[cfg(feature = "alloc")]
    mod proptests {
        use super::*;
        use proptest::prelude::*;

        fn arb_vault_header() -> impl Strategy<Value = VaultHeader> {
            (any::<u8>(), any::<u8>(), any::<u64>()).prop_map(|(version, suite_id, epoch_id)| {
                VaultHeader {
                    magic: VAULT_MAGIC,
                    version,
                    suite_id,
                    epoch_id,
                }
            })
        }

        fn arb_kek_slot_entry() -> impl Strategy<Value = KekSlotEntry> {
            (
                any::<u8>(),
                any::<u8>(),
                prop::collection::vec(any::<u8>(), 0..=256),
            )
                .prop_map(|(slot_id, kdf_kind, wrapped_dek)| {
                    KekSlotEntry::new(slot_id, kdf_kind, wrapped_dek)
                        .expect("有効なKekSlotEntryの生成に成功。")
                })
        }

        fn arb_entry_payload() -> impl Strategy<Value = EntryPayload> {
            (
                prop::collection::vec(any::<u8>(), 0..=(255 - AUTH_TAG_LEN)),
                any::<[u8; AUTH_TAG_LEN]>(),
            )
                .prop_map(|(ciphertext, auth_tag)| EntryPayload::new(ciphertext, auth_tag))
        }

        fn arb_tlv_record() -> impl Strategy<Value = TlvRecord> {
            prop_oneof![
                arb_entry_payload().prop_map(TlvRecord::Entry),
                (
                    (0u8..=255u8).prop_filter("TAG_ENTRYは除外。", |&tag| tag != TAG_ENTRY),
                    prop::collection::vec(any::<u8>(), 0..=255),
                )
                    .prop_map(|(tag, raw_bytes)| TlvRecord::Unknown { tag, raw_bytes }),
            ]
        }

        fn arb_vault() -> impl Strategy<Value = Vault> {
            (
                arb_vault_header(),
                prop::collection::vec(arb_kek_slot_entry(), 0..=16),
                prop::collection::vec(arb_tlv_record(), 0..=32),
            )
                .prop_map(|(header, slots, records)| Vault::new(header, slots, records))
        }

        proptest! {
            /// 生成した有効な `Vault` 構造体をシリアライズ・デシリアライズすると元に戻る性質(Round-trip)を、標本で検証。
            #[test]
            fn prop_vault_roundtrip(vault in arb_vault()) {
                let bytes = serialize(&vault).expect("Vaultシリアライズに成功。");
                let (deserialized, rest) = deserialize(&bytes).expect("Vaultデシリアライズに成功。");
                prop_assert_eq!(deserialized, vault, "シリアライズ・デシリアライズ往復で値が完全に一致。");
                prop_assert!(rest.is_empty(), "デシリアライズ後の残余スライスが空であることを確認。");
            }

            /// 生成したランダムなバイト列を `deserialize` に投入してもパニックを起こさず `Err` または `Ok` を返す性質を、標本で検証。
            #[test]
            fn prop_deserialize_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=1024)) {
                let res = deserialize(&bytes);
                match res {
                    Ok((vault, rest)) => {
                        prop_assert!(rest.len() <= bytes.len(), "残余バイトスライスが入力長以下であることを確認。");
                        let _ = vault;
                    }
                    Err(err) => {
                        let _ = err;
                    }
                }
            }

            /// 任意のランダムなバイト列を `deserialize_header` に投入してもパニックを起こさない性質を検証。
            #[test]
            fn prop_deserialize_header_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
                let _ = deserialize_header(&bytes);
            }

            /// 任意のランダムなバイト列を `deserialize_slot_entry` に投入してもパニックを起こさない性質を検証。
            #[test]
            fn prop_deserialize_slot_entry_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=512)) {
                let _ = deserialize_slot_entry(&bytes);
            }

            /// 任意のランダムなバイト列を `deserialize_record` に投入してもパニックを起こさない性質を検証。
            #[test]
            fn prop_deserialize_record_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=512)) {
                let _ = deserialize_record(&bytes);
            }

            /// 任意の `KekSlotEntry` の Round-trip 性を検証。
            #[test]
            fn prop_slot_entry_roundtrip(entry in arb_kek_slot_entry()) {
                let bytes = serialize_slot_entry(&entry).expect("スロットエントリシリアライズに成功。");
                let (deserialized, rest) = deserialize_slot_entry(&bytes).expect("スロットエントリデシリアライズに成功。");
                prop_assert_eq!(deserialized, entry, "スロットエントリ往復で値が完全に一致。");
                prop_assert!(rest.is_empty(), "残余スライスが空であることを確認。");
            }

            /// 任意の `TlvRecord` の Round-trip 性を検証。
            #[test]
            fn prop_tlv_record_roundtrip(record in arb_tlv_record()) {
                let bytes = serialize_record(&record).expect("レコードシリアライズに成功。");
                let (deserialized, rest) = deserialize_record(&bytes).expect("レコードデシリアライズに成功。");
                prop_assert_eq!(deserialized, record, "レコード往復で値が完全に一致。");
                prop_assert!(rest.is_empty(), "残余スライスが空であることを確認。");
            }
        }
    }
}
