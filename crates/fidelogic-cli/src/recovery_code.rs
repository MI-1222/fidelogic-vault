//! # リカバリーコード (`recovery_code`)
//!
//! Vault のリカバリー用スロット (Slot 2) の秘密になるコードを、生成、読み取り、確認する。
//! このコードは、単独で Vault 全体を復号できる秘密である。
//! このモジュールは OS に依存しない。乱数源は呼び出し側が渡す ([`crate::sys::random::fill_random`])。
//!
//! 形式、入力の解釈、チェックサムの検出範囲、作業値の消去は、コアの [`fidelogic_core::recovery_code`] が定める。
//! このモジュールは、コアの関数が書き込むバッファを `mlock` したページに置き、生成と読み取りの失敗を 1 つのエラー型にまとめる。
//!
//! ## 秘密の扱い
//!
//! 乱数、正準形、表示用の文字列のバッファには `mlock` した [`LockedBuffer`] を使い、破棄時に消去する。
//! `mlock` に失敗した場合は処理を中止する。
//!
//! ## コアとの接続
//!
//! [`RecoveryCode::as_bytes`] の正準形を、正準化を伴わない Slot 2 の関数
//! (`fidelogic_core::new_recovery_slot`、`fidelogic_core::SlotCredential::recovery` など) に渡す。
//! 正準化を伴う `*_slot2_code_*` の関数は、コードを `mlock` しないヒープに複写するため使わない。
//! コアの Slot 2 の関数は読み替えとチェックサムの検証を行わないため、利用者の入力は [`RecoveryCode::parse`] を通してから渡す。

use core::fmt;

use fidelogic_core::{
    GROUPED_RECOVERY_CODE_LEN, LockedBuffer, RECOVERY_CODE_LEN, RECOVERY_SECRET_LEN,
    RecoveryCodeFormatError, SystemError, encode_recovery_code, group_recovery_code,
    parse_recovery_code, recovery_code_matches_suffix,
};

/// 検証を通ったリカバリーコード。正準形を `mlock` したページに保持し、破棄時に消去する。
pub struct RecoveryCode {
    code: LockedBuffer<RECOVERY_CODE_LEN>,
}

impl RecoveryCode {
    /// 乱数源から 128 bit を読み、新しいリカバリーコードを作る。
    ///
    /// # Args
    ///
    /// - `fill_random`: 渡されたバッファ全体を、暗号論的に安全な乱数で埋める関数。
    ///   長さ [`RECOVERY_SECRET_LEN`] のバッファで 1 回だけ呼ぶ。
    ///
    /// # Errors
    ///
    /// - バッファを `mlock` できない場合は [`RecoveryCodeError::MemoryLockFailed`]。
    /// - `fill_random` が失敗した場合は [`RecoveryCodeError::EntropySourceFailed`]。
    pub fn generate<F>(fill_random: F) -> Result<Self, RecoveryCodeError>
    where
        F: FnOnce(&mut [u8]) -> Result<(), SystemError>,
    {
        // 乱数を読む前にすべてのバッファを確保し、確保に失敗する場合は乱数を作らない。
        let mut secret = locked_buffer::<RECOVERY_SECRET_LEN>()?;
        let mut code = locked_buffer::<RECOVERY_CODE_LEN>()?;
        fill_random(secret.as_mut_slice()).map_err(|_| RecoveryCodeError::EntropySourceFailed)?;
        encode_recovery_code(secret.as_bytes(), code.as_mut_bytes());
        Ok(Self { code })
    }

    /// 利用者が入力したリカバリーコードを読み取り、チェックサムを検証する。
    ///
    /// 解釈の規則は [`fidelogic_core::parse_recovery_code`] のとおりで、最初に見つかった誤りを返す。
    ///
    /// # Args
    ///
    /// - `input`: 行の終端を含まない入力。
    ///
    /// # Errors
    ///
    /// - バッファを `mlock` できない場合は [`RecoveryCodeError::MemoryLockFailed`]。
    /// - 区切りを除いた文字数が [`RECOVERY_CODE_LEN`] でない場合は [`RecoveryCodeError::InvalidLength`]。
    /// - 先頭の 2 文字が `FL` でない場合は [`RecoveryCodeError::InvalidPrefix`]。
    /// - 3 文字目以降に、読み替えても使えない文字がある場合は [`RecoveryCodeError::InvalidCharacter`]。
    /// - チェックサムが一致しない場合は [`RecoveryCodeError::ChecksumMismatch`]。
    pub fn parse(input: &[u8]) -> Result<Self, RecoveryCodeError> {
        let mut code = locked_buffer::<RECOVERY_CODE_LEN>()?;
        parse_recovery_code(input, code.as_mut_bytes())?;
        Ok(Self { code })
    }

    /// 区切りを含まない正準形 (ASCII の 30 文字) を返す。
    ///
    /// 戻り値は秘密である。消去されないバッファへ複写しない。
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; RECOVERY_CODE_LEN] {
        self.code.as_bytes()
    }

    /// 入力が、正準形の末尾の 5 文字と一致するかを返す。
    ///
    /// コードの控えの確認 (末尾の再入力) に使う。一致しても、控えたかどうかまでは確かめられない。解釈と比較は [`fidelogic_core::recovery_code_matches_suffix`] のとおりである。
    ///
    /// # Args
    ///
    /// - `input`: 行の終端を含まない入力。
    #[must_use]
    pub fn confirms_suffix(&self, input: &[u8]) -> bool {
        recovery_code_matches_suffix(self.code.as_bytes(), input)
    }

    /// 表示用の、5 文字ずつ `-` で区切った形を作る。
    ///
    /// # Errors
    ///
    /// バッファを `mlock` できない場合は [`RecoveryCodeError::MemoryLockFailed`]。
    pub fn grouped(&self) -> Result<LockedBuffer<GROUPED_RECOVERY_CODE_LEN>, RecoveryCodeError> {
        let mut grouped = locked_buffer::<GROUPED_RECOVERY_CODE_LEN>()?;
        group_recovery_code(self.code.as_bytes(), grouped.as_mut_bytes());
        Ok(grouped)
    }
}

impl fmt::Debug for RecoveryCode {
    /// 内容を表示しない。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(..)")
    }
}

/// リカバリーコードの生成と読み取りの失敗を表すエラー。秘密情報と、誤りの位置は含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCodeError {
    /// 区切りを除いた文字数が一致しない。
    InvalidLength,
    /// プレフィックスが一致しない。
    InvalidPrefix,
    /// 使えない文字がある。
    InvalidCharacter,
    /// チェックサムが一致しない。
    ChecksumMismatch,
    /// バッファのメモリロックに失敗した。
    MemoryLockFailed,
    /// 乱数の取得に失敗した。
    EntropySourceFailed,
}

impl From<RecoveryCodeFormatError> for RecoveryCodeError {
    fn from(error: RecoveryCodeFormatError) -> Self {
        match error {
            RecoveryCodeFormatError::InvalidLength => Self::InvalidLength,
            RecoveryCodeFormatError::InvalidPrefix => Self::InvalidPrefix,
            RecoveryCodeFormatError::InvalidCharacter => Self::InvalidCharacter,
            RecoveryCodeFormatError::ChecksumMismatch => Self::ChecksumMismatch,
        }
    }
}

impl fmt::Display for RecoveryCodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(
                formatter,
                "リカバリーコードは、区切りを除いて {RECOVERY_CODE_LEN} 文字で指定してください。"
            ),
            Self::InvalidPrefix => {
                formatter.write_str("リカバリーコードが `FL` で始まっていません。")
            }
            Self::InvalidCharacter => {
                formatter.write_str("リカバリーコードに使えない文字が含まれています。")
            }
            Self::ChecksumMismatch => formatter.write_str(
                "リカバリーコードのチェックサムが一致しません。入力した文字を確認してください。",
            ),
            Self::MemoryLockFailed => {
                formatter.write_str("リカバリーコード用バッファのメモリロックに失敗しました。")
            }
            Self::EntropySourceFailed => formatter.write_str("乱数の取得に失敗しました。"),
        }
    }
}

impl std::error::Error for RecoveryCodeError {}

/// ゼロ埋めした、`mlock` 済みのバッファを確保する。
fn locked_buffer<const N: usize>() -> Result<LockedBuffer<N>, RecoveryCodeError> {
    LockedBuffer::zero_strict().map_err(|_| RecoveryCodeError::MemoryLockFailed)
}

#[cfg(test)]
mod tests {
    use fidelogic_core::{
        GROUPED_RECOVERY_CODE_LEN, RECOVERY_SECRET_LEN, RecoveryCodeFormatError, SystemError,
    };

    use super::{RecoveryCode, RecoveryCodeError};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// 連番の乱数と、その正準形と表示形。形式の網羅的な確認はコアのテストが行う。
    const SECRET: [u8; RECOVERY_SECRET_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const CANONICAL: &str = "FL000G40R40M30E209185GR38E1X9Q";
    const GROUPED: &str = "FL000-G40R4-0M30E-20918-5GR38-E1X9Q";

    /// 指定した乱数を返す乱数源で、コードを作る。
    fn generate_from(secret: [u8; RECOVERY_SECRET_LEN]) -> Result<RecoveryCode, RecoveryCodeError> {
        RecoveryCode::generate(|destination| {
            assert_eq!(destination.len(), RECOVERY_SECRET_LEN);
            destination.copy_from_slice(&secret);
            Ok(())
        })
    }

    #[test]
    fn test_generate_grouped_and_parse_use_the_core_format() -> TestResult {
        let code = generate_from(SECRET)?;
        assert_eq!(
            code.as_bytes().as_slice(),
            CANONICAL.as_bytes(),
            "生成に失敗。"
        );
        let grouped = code.grouped()?;
        assert_eq!(grouped.as_slice(), GROUPED.as_bytes(), "整形に失敗。");
        assert_eq!(grouped.len(), GROUPED_RECOVERY_CODE_LEN);
        let parsed = RecoveryCode::parse(b"fl000 g40r4 om30e 2o918 5gr38 elx9q")?;
        assert_eq!(parsed.as_bytes(), code.as_bytes(), "読み取りに失敗。");
        assert!(code.confirms_suffix(b"elx9q"), "末尾の一致の判定に失敗。");
        assert!(
            !code.confirms_suffix(b"E1X9R"),
            "末尾の不一致の判定に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_parse_reports_format_errors() {
        let cases: [(&str, &[u8], RecoveryCodeError); 4] = [
            ("長さ", b"FL0", RecoveryCodeError::InvalidLength),
            (
                "プレフィックス",
                b"EL000G40R40M30E209185GR38E1X9Q",
                RecoveryCodeError::InvalidPrefix,
            ),
            (
                "文字",
                b"FL000G40R40M30E209185GR38E1X9U",
                RecoveryCodeError::InvalidCharacter,
            ),
            (
                "チェックサム",
                b"FL000G40R40M30E209185GR38E1X9R",
                RecoveryCodeError::ChecksumMismatch,
            ),
        ];
        for (name, input, expected) in cases {
            assert_eq!(
                RecoveryCode::parse(input).map(|_| ()),
                Err(expected),
                "{name}の誤りの報告に失敗。"
            );
        }
    }

    #[test]
    fn test_format_errors_map_one_to_one() {
        let cases = [
            (
                RecoveryCodeFormatError::InvalidLength,
                RecoveryCodeError::InvalidLength,
            ),
            (
                RecoveryCodeFormatError::InvalidPrefix,
                RecoveryCodeError::InvalidPrefix,
            ),
            (
                RecoveryCodeFormatError::InvalidCharacter,
                RecoveryCodeError::InvalidCharacter,
            ),
            (
                RecoveryCodeFormatError::ChecksumMismatch,
                RecoveryCodeError::ChecksumMismatch,
            ),
        ];
        for (source, expected) in cases {
            assert_eq!(
                RecoveryCodeError::from(source),
                expected,
                "{source:?} の変換に失敗。"
            );
        }
    }

    #[test]
    fn test_generate_reads_the_source_once() -> TestResult {
        let mut calls = 0;
        RecoveryCode::generate(|destination| {
            calls += 1;
            destination.fill(0x5a);
            Ok(())
        })?;
        assert_eq!(calls, 1);
        Ok(())
    }

    #[test]
    fn test_generate_fails_when_the_source_fails() {
        let result = RecoveryCode::generate(|destination| {
            destination.fill(0xa5);
            Err(SystemError::EntropySourceFailed)
        });
        assert_eq!(
            result.map(|_| ()),
            Err(RecoveryCodeError::EntropySourceFailed)
        );
    }

    #[test]
    fn test_debug_output_hides_the_code() -> TestResult {
        let code = generate_from([0xff; RECOVERY_SECRET_LEN])?;
        assert_eq!(format!("{code:?}"), "RecoveryCode(..)");
        Ok(())
    }

    #[test]
    fn test_error_messages_end_with_japanese_period() {
        let errors = [
            RecoveryCodeError::InvalidLength,
            RecoveryCodeError::InvalidPrefix,
            RecoveryCodeError::InvalidCharacter,
            RecoveryCodeError::ChecksumMismatch,
            RecoveryCodeError::MemoryLockFailed,
            RecoveryCodeError::EntropySourceFailed,
        ];
        for error in errors {
            assert!(
                error.to_string().ends_with('。'),
                "{error:?} の文末の確認に失敗。"
            );
        }
    }
}
