//! # Vault の読み込み (`vault_load`)
//!
//! Vault ファイルのバイト列全体から、対応するフォーマットバージョンの [`Vault`] を読み込む入口を提供する。
//!
//! ## 解析との分担
//!
//! [`deserialize`] はバイナリ構造の解析だけを行い、`version` の値を問わない。
//! [`load_vault`] はその外側で、バージョンと、末尾に余分なバイトが無いことを確かめる。
//! Vault ファイルを読み込んで利用する場合は [`load_vault`] を使う。

use crate::error::TlvParseError;
use crate::tlv::{Vault, deserialize, deserialize_header};

/// [`load_vault`] が読み込める Vault のフォーマットバージョン。
pub const SUPPORTED_VAULT_VERSION: u8 = 1;

/// 対応するフォーマットバージョンの Vault を、バイト列の全体から読み込む。
///
/// ヘッダー、バージョン、本体の順に検査する。
/// バージョンを本体より先に確かめるため、
/// 本体の構造が異なるバージョンのファイルも [`TlvParseError::UnsupportedVersion`] になる。
///
/// 認証は行わない。使う KEK スロットは解錠で認証する。
/// エントリ、スロットの一覧、未知のレコードは、エントリの復号 ([`crate::entry::open_entries`]) で認証する。
///
/// # Errors
///
/// - 入力がヘッダー長に満たない場合と、本体が途中で切れている場合は [`TlvParseError::UnexpectedEof`]。
/// - マジックバイトが一致しない場合は [`TlvParseError::InvalidMagic`]。
/// - バージョンが [`SUPPORTED_VAULT_VERSION`] と異なる場合は [`TlvParseError::UnsupportedVersion`]。
/// - Vault の後ろに余分なバイトがある場合は [`TlvParseError::InvalidFormat`]。
/// - その他の本体の解析の失敗は、[`deserialize`] が返す [`TlvParseError`]。
pub fn load_vault(bytes: &[u8]) -> Result<Vault, TlvParseError> {
    let (header, _) = deserialize_header(bytes)?;
    if header.version != SUPPORTED_VAULT_VERSION {
        return Err(TlvParseError::UnsupportedVersion);
    }
    let (vault, rest) = deserialize(bytes)?;
    if !rest.is_empty() {
        return Err(TlvParseError::InvalidFormat);
    }
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{SUPPORTED_VAULT_VERSION, load_vault};
    use crate::error::TlvParseError;
    use crate::tlv::{
        KekSlotEntry, TlvRecord, VAULT_HEADER_LEN, Vault, VaultHeader, serialize, serialize_header,
    };

    /// バージョンが `version` のヘッダーに、スロット 1 個と未知のレコード 1 個を続けた Vault。
    fn sample_vault(version: u8) -> Result<Vault, TlvParseError> {
        Ok(Vault::new(
            VaultHeader::new(version, 1, 7),
            vec![KekSlotEntry::new(0, 1, vec![0xA5; 4])?],
            vec![TlvRecord::new_unknown(0x7E, vec![1, 2, 3])?],
        ))
    }

    /// バージョンが `version` のヘッダーだけに、`body` を続けたバイト列。
    fn header_followed_by(version: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = serialize_header(&VaultHeader::new(version, 1, 7)).to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    /// スロット 0 個、レコード 0 個の本体。
    const EMPTY_BODY: [u8; 3] = [0, 0, 0];

    #[test]
    fn test_supported_vault_version_value() {
        assert_eq!(
            SUPPORTED_VAULT_VERSION, 1,
            "対応するバージョンの値の確認に失敗。"
        );
    }

    #[test]
    fn test_load_vault_returns_supported_version() -> Result<(), TlvParseError> {
        let expected = sample_vault(SUPPORTED_VAULT_VERSION)?;
        let bytes = serialize(&expected)?;
        assert_eq!(
            load_vault(&bytes)?,
            expected,
            "対応するバージョンの Vault の読み込みに失敗。"
        );
        assert_eq!(
            load_vault(&header_followed_by(SUPPORTED_VAULT_VERSION, &EMPTY_BODY))?,
            Vault::new(
                VaultHeader::new(SUPPORTED_VAULT_VERSION, 1, 7),
                Vec::new(),
                Vec::new()
            ),
            "空の Vault の読み込みに失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_load_vault_rejects_every_other_version() -> Result<(), TlvParseError> {
        for version in (u8::MIN..=u8::MAX).filter(|&version| version != SUPPORTED_VAULT_VERSION) {
            let bytes = serialize(&sample_vault(version)?)?;
            assert_eq!(
                load_vault(&bytes).err(),
                Some(TlvParseError::UnsupportedVersion),
                "バージョン {version} の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_load_vault_checks_version_before_body() {
        let cases: [(&str, &[u8]); 4] = [
            ("本体が無い", &[]),
            ("本体が途中で切れている", &[1]),
            ("本体の構造が異なる", &[0xFF; 32]),
            ("末尾に余分なバイトがある", &[0, 0, 0, 0]),
        ];
        for (name, body) in cases {
            assert_eq!(
                load_vault(&header_followed_by(2, body)).err(),
                Some(TlvParseError::UnsupportedVersion),
                "{name}場合のバージョンの拒否に失敗。"
            );
        }
    }

    #[test]
    fn test_load_vault_checks_header_before_version() {
        let unsupported = header_followed_by(2, &EMPTY_BODY);
        for len in 0..VAULT_HEADER_LEN {
            assert_eq!(
                load_vault(&unsupported[..len]).err(),
                Some(TlvParseError::UnexpectedEof),
                "長さ {len} の入力の拒否に失敗。"
            );
        }

        let mut bad_magic = unsupported;
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            load_vault(&bad_magic).err(),
            Some(TlvParseError::InvalidMagic),
            "マジックバイトの不一致の拒否に失敗。"
        );
    }

    #[test]
    fn test_load_vault_rejects_malformed_body() {
        let cases: [(&str, &[u8], TlvParseError); 4] = [
            ("本体が無い", &[], TlvParseError::UnexpectedEof),
            ("レコード数が無い", &[0], TlvParseError::UnexpectedEof),
            (
                "宣言したレコードが無い",
                &[0, 0, 1],
                TlvParseError::UnexpectedEof,
            ),
            (
                "末尾に余分なバイトがある",
                &[0, 0, 0, 0],
                TlvParseError::InvalidFormat,
            ),
        ];
        for (name, body, expected) in cases {
            assert_eq!(
                load_vault(&header_followed_by(SUPPORTED_VAULT_VERSION, body)).err(),
                Some(expected),
                "{name}場合の拒否に失敗。"
            );
        }
    }
}
