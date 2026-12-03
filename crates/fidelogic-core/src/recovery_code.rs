//! # リカバリーコード (`recovery_code`)
//!
//! Slot 2 (リカバリーコード) の秘密になるコードを、符号化、読み取り、確認する。
//! このコードは、単独で Vault 全体を復号できる秘密である。
//!
//! 関数はどれも、呼び出し元が渡す固定長のバッファに書き、ヒープを使わない。
//! コードを保持するバッファの種類は呼び出し元が選ぶ (ネイティブでは `mlock` したバッファ、Wasm では [`crate::SecretBytes`])。
//! 乱数源も呼び出し元が持ち、[`RECOVERY_SECRET_LEN`] バイトの乱数を [`encode_recovery_code`] に渡す。
//!
//! ## 形式
//!
//! 区切りを除いた正準形は、ASCII の [`RECOVERY_CODE_LEN`] (30) 文字である。
//!
//! | 位置 | 内容 |
//! | :-- | :-- |
//! | 1〜2 文字目 | プレフィックス `FL` |
//! | 3〜30 文字目 | 乱数 128 bit に続けてチェックサム 12 bit を並べた 140 bit を、上位から 5 bit ずつ文字にしたもの |
//!
//! - 文字は Crockford Base32 の `0123456789ABCDEFGHJKMNPQRSTVWXYZ` である (`I`, `L`, `O`, `U` を使わない)。
//! - チェックサムは、ASCII の `FL` と乱数 16 バイトを続けた列から求める。
//!   CRC-16/CCITT-FALSE (多項式 `0x1021`、初期値 `0xFFFF`、反転なし、出力の XOR なし) の上位 12 bit である。
//! - 表示は 5 文字ずつ `-` で区切る (`FLXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`、[`GROUPED_RECOVERY_CODE_LEN`] 文字)。
//!
//! ## 入力の解釈
//!
//! - `-` と半角の空白は、位置と個数によらず区切りとして無視する。
//! - 英字の大文字と小文字を区別しない。
//! - 3 文字目以降の `O` は `0`、`I` と `L` は `1` と読み替える。プレフィックスは読み替えない。
//! - 文字数、プレフィックス、文字種、チェックサムのいずれかが合わない入力は拒否する。
//!   鍵導出より前に、入力の誤りを検出するためである。
//!
//! ## チェックサムの検出範囲
//!
//! 3 文字目以降の 1 文字の誤りと、隣り合う 2 文字の入れ替えは、すべて検出する。
//! 2 文字以上の誤りは、約 4096 分の 1 の割合で見逃す。見逃した場合は、Slot 2 の解錠に失敗する。
//! チェックサムは入力の誤りを見つけるためのもので、改ざんは防がない。
//!
//! ## 秘密の扱い
//!
//! 符号化、文字から値への変換、チェックサムの照合は、秘密の値で分岐やメモリ参照の位置を変えないように書いている。
//! 一方、読み取りと末尾の確認での区切りの判定と、使えない文字やプレフィックスの不一致による中止は、入力の内容で分岐する。
//! 生成される機械語は検査していない。
//!
//! 処理の途中の値 (未処理のビット、符号化や照合の対象の値、CRC の状態、2 つのチェックサム、
//! 文字の変換で比べる値) は 1 つの作業領域に置き、結果によらず戻る前に消去する。
//! 末尾の確認で入力を読み替えて置く配列も、戻る前に消去する。
//! 読み取りに失敗した場合は、書き込み途中の出力のバッファも消去する。
//! レジスタやスタックに複写された値の消去は保証しない。
//!
//! ## Slot 2 との接続
//!
//! 正準形を、正準化を伴わない Slot 2 の関数 ([`crate::wrap_dek_slot2_for_header`]、
//! [`crate::unwrap_dek_slot2_for_header`]、[`crate::SlotCredential::recovery`]) に渡す。
//! 正準形は [`crate::normalize_recovery_code`] で変化しないため、正準化を伴う `*_slot2_code*` の関数でも同じ結果になるが、
//! それらはコードを通常のヒープに複写する。
//! Slot 2 の関数は読み替えとチェックサムの検証を行わないため、利用者の入力は [`parse_recovery_code`] を通してから渡す。

use crate::constant_time::{ct_eq_array, ct_select};
use crate::zeroize::{volatile_zeroize, volatile_zeroize_words};

/// リカバリーコードの先頭に付ける識別子。
pub const RECOVERY_CODE_PREFIX: &[u8; 2] = b"FL";

/// リカバリーコードが持つ乱数のバイト数 (128 bit)。
pub const RECOVERY_SECRET_LEN: usize = 16;

/// 区切りを除いた正準形の文字数。
pub const RECOVERY_CODE_LEN: usize = 30;

/// 表示用の、区切りを含む文字数。
pub const GROUPED_RECOVERY_CODE_LEN: usize = 35;

/// 控えを確認するために入力させる、末尾の文字数。
pub const RECOVERY_CONFIRMATION_SUFFIX_LEN: usize = 5;

/// Crockford Base32 の文字集合。添字が 5 bit の値である。
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 1 文字が表すビット数。
const SYMBOL_BITS: u32 = 5;

/// チェックサムのビット数。
const CHECKSUM_BITS: u32 = 12;

/// 表示用の形で、区切りの間に置く文字数。
const GROUP_LEN: usize = 5;

/// CRC-16/CCITT-FALSE の多項式。
const CRC_POLYNOMIAL: u16 = 0x1021;

/// CRC-16/CCITT-FALSE の初期値。
const CRC_INITIAL: u16 = 0xffff;

const _: () =
    assert!(RECOVERY_CODE_PREFIX.len() + (RECOVERY_SECRET_LEN * 8 + 12) / 5 == RECOVERY_CODE_LEN);
const _: () =
    assert!(RECOVERY_CODE_LEN + RECOVERY_CODE_LEN / GROUP_LEN - 1 == GROUPED_RECOVERY_CODE_LEN);

/// リカバリーコードの入力の形式の誤り。秘密情報と、誤りの位置は含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCodeFormatError {
    /// 区切りを除いた文字数が [`RECOVERY_CODE_LEN`] でない。
    InvalidLength,
    /// 先頭の 2 文字が `FL` でない。
    InvalidPrefix,
    /// 3 文字目以降に、読み替えても使えない文字がある。
    InvalidCharacter,
    /// チェックサムが一致しない。
    ChecksumMismatch,
}

impl core::fmt::Display for RecoveryCodeFormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "リカバリーコードの文字数が不正です。"),
            Self::InvalidPrefix => write!(f, "リカバリーコードのプレフィックスが一致しません。"),
            Self::InvalidCharacter => write!(f, "リカバリーコードに使えない文字が含まれています。"),
            Self::ChecksumMismatch => write!(f, "リカバリーコードのチェックサムが一致しません。"),
        }
    }
}

/// 乱数を、チェックサムを付けた正準形に符号化する。
///
/// # Args
///
/// - `secret`: 暗号論的に安全な乱数。
/// - `code`: 正準形の書き込み先。全体を上書きする。
pub fn encode_recovery_code(
    secret: &[u8; RECOVERY_SECRET_LEN],
    code: &mut [u8; RECOVERY_CODE_LEN],
) {
    let mut work = CodeWork::default();
    // チェックサムを先に求め、乱数の各バイトに続けて符号化する。
    work.crc = prefix_crc().to_be_bytes();
    for &byte in secret {
        work.crc = crc16_update(u16::from_be_bytes(work.crc), byte).to_be_bytes();
    }
    work.expected = truncate_crc(u16::from_be_bytes(work.crc)).to_be_bytes();

    let (prefix, payload) = code.split_at_mut(RECOVERY_CODE_PREFIX.len());
    prefix.copy_from_slice(RECOVERY_CODE_PREFIX);
    let mut payload = payload.iter_mut();

    // 乱数 128 bit とチェックサム 12 bit を、上位ビットから 5 bit ずつ文字にする。
    let mut pending_bits = 0u32;
    for index in 0..=RECOVERY_SECRET_LEN {
        let width = if let Some(&byte) = secret.get(index) {
            work.field = u32::from(byte);
            u8::BITS
        } else {
            work.field = u32::from(u16::from_be_bytes(work.expected));
            CHECKSUM_BITS
        };
        work.pending = (work.pending << width) | work.field;
        pending_bits += width;
        while pending_bits >= SYMBOL_BITS {
            pending_bits -= SYMBOL_BITS;
            work.field = (work.pending >> pending_bits) & 0x1f;
            if let Some(slot) = payload.next() {
                *slot = symbol_for(work.field as u8, &mut work.symbol);
            }
        }
        work.pending &= (1 << pending_bits) - 1;
    }
}

/// 利用者が入力したリカバリーコードを読み取り、チェックサムを検証して、正準形を書き込む。
///
/// 解釈の規則はモジュールの説明を参照する。入力は左から順に調べ、最初に見つかった誤りを返す。
/// チェックサムは、他の誤りが無い場合に調べる。
///
/// # Args
///
/// - `input`: 行の終端を含まない入力。
/// - `code`: 正準形の書き込み先。失敗した場合は全体をゼロにする。
///
/// # Errors
///
/// - 区切りを除いた文字数が [`RECOVERY_CODE_LEN`] でない場合は [`RecoveryCodeFormatError::InvalidLength`]。
/// - 先頭の 2 文字が `FL` でない場合は [`RecoveryCodeFormatError::InvalidPrefix`]。
/// - 3 文字目以降に、読み替えても使えない文字がある場合は [`RecoveryCodeFormatError::InvalidCharacter`]。
/// - チェックサムが一致しない場合は [`RecoveryCodeFormatError::ChecksumMismatch`]。
pub fn parse_recovery_code(
    input: &[u8],
    code: &mut [u8; RECOVERY_CODE_LEN],
) -> Result<(), RecoveryCodeFormatError> {
    let mut work = CodeWork::default();
    let result = read_canonical(input, code, &mut work);
    if result.is_err() {
        volatile_zeroize(code);
    }
    result
}

/// 入力が、正準形の末尾の [`RECOVERY_CONFIRMATION_SUFFIX_LEN`] 文字と一致するかを返す。
///
/// 利用者がコードを控えたことの確認に使う。入力の解釈は [`parse_recovery_code`] と同じで、
/// 区切りを無視し、大文字と小文字を区別せず、誤読しやすい文字を読み替える。
/// コードの文字との比較は、内容で分岐しない書き方 (`ct_eq_array`) で行う。区切り、使えない文字、文字数の判定は、入力の内容で分岐する。
///
/// # Args
///
/// - `code`: 正準形。
/// - `input`: 行の終端を含まない入力。
#[must_use]
pub fn recovery_code_matches_suffix(code: &[u8; RECOVERY_CODE_LEN], input: &[u8]) -> bool {
    let mut work = CodeWork::default();
    let mut provided = [0u8; RECOVERY_CONFIRMATION_SUFFIX_LEN];
    let mut len = 0usize;
    let mut well_formed = true;
    for &byte in input.iter().filter(|&&byte| !is_separator(byte)) {
        let (Some(slot), Some(value)) =
            (provided.get_mut(len), symbol_value(byte, &mut work.symbol))
        else {
            well_formed = false;
            break;
        };
        work.field = u32::from(value);
        *slot = symbol_for(work.field as u8, &mut work.symbol);
        len += 1;
    }
    // `code` は長さ `RECOVERY_CODE_LEN` のため、末尾の取り出しは常に成功する。
    let matched = code
        .last_chunk::<RECOVERY_CONFIRMATION_SUFFIX_LEN>()
        .is_some_and(|expected| bool::from(ct_eq_array(expected, &provided)));
    volatile_zeroize(&mut provided);
    well_formed && len == RECOVERY_CONFIRMATION_SUFFIX_LEN && matched
}

/// 正準形を、表示用の 5 文字ずつ `-` で区切った形にする。
///
/// # Args
///
/// - `code`: 正準形。
/// - `grouped`: 表示用の形の書き込み先。全体を上書きする。
pub fn group_recovery_code(
    code: &[u8; RECOVERY_CODE_LEN],
    grouped: &mut [u8; GROUPED_RECOVERY_CODE_LEN],
) {
    let mut symbols = code.iter();
    for (position, slot) in grouped.iter_mut().enumerate() {
        if position % (GROUP_LEN + 1) == GROUP_LEN {
            *slot = b'-';
        } else if let Some(&symbol) = symbols.next() {
            *slot = symbol;
        }
    }
}

/// 区切りとして無視するバイトかを返す。
const fn is_separator(byte: u8) -> bool {
    byte == b'-' || byte == b' '
}

/// 入力を読み替えて正準形を書き込み、チェックサムを照合する。失敗時の出力の消去は呼び出し元が行う。
fn read_canonical(
    input: &[u8],
    code: &mut [u8; RECOVERY_CODE_LEN],
    work: &mut CodeWork,
) -> Result<(), RecoveryCodeFormatError> {
    let mut len = 0usize;
    for &byte in input.iter().filter(|&&byte| !is_separator(byte)) {
        let slot = code
            .get_mut(len)
            .ok_or(RecoveryCodeFormatError::InvalidLength)?;
        *slot = match RECOVERY_CODE_PREFIX.get(len) {
            Some(&expected) if byte.to_ascii_uppercase() == expected => expected,
            Some(_) => return Err(RecoveryCodeFormatError::InvalidPrefix),
            None => {
                let value = symbol_value(byte, &mut work.symbol)
                    .ok_or(RecoveryCodeFormatError::InvalidCharacter)?;
                work.field = u32::from(value);
                symbol_for(work.field as u8, &mut work.symbol)
            }
        };
        len += 1;
    }
    if len != RECOVERY_CODE_LEN {
        return Err(RecoveryCodeFormatError::InvalidLength);
    }
    verify_checksum(code, work)
}

/// 正準形のチェックサムを照合する。
///
/// `code` は、プレフィックスと使える文字だけからなる正準形である。
fn verify_checksum(
    code: &[u8; RECOVERY_CODE_LEN],
    work: &mut CodeWork,
) -> Result<(), RecoveryCodeFormatError> {
    // 復号した乱数はバッファに置かず、1 バイトそろうごとに CRC へ反映する。
    work.crc = prefix_crc().to_be_bytes();
    work.pending = 0;
    let mut secret_bytes = 0usize;
    let mut pending_bits = 0u32;
    for &symbol in code.iter().skip(RECOVERY_CODE_PREFIX.len()) {
        let value = symbol_value(symbol, &mut work.symbol)
            .ok_or(RecoveryCodeFormatError::InvalidCharacter)?;
        work.field = u32::from(value);
        work.pending = (work.pending << SYMBOL_BITS) | work.field;
        pending_bits += SYMBOL_BITS;
        if secret_bytes < RECOVERY_SECRET_LEN && pending_bits >= u8::BITS {
            pending_bits -= u8::BITS;
            work.field = (work.pending >> pending_bits) & 0xff;
            work.crc = crc16_update(u16::from_be_bytes(work.crc), work.field as u8).to_be_bytes();
            secret_bytes += 1;
            work.pending &= (1 << pending_bits) - 1;
        }
    }
    // 乱数の後に残る 12 bit が、入力されたチェックサムである。
    work.provided = (work.pending as u16).to_be_bytes();
    work.expected = truncate_crc(u16::from_be_bytes(work.crc)).to_be_bytes();
    if bool::from(ct_eq_array(&work.expected, &work.provided)) {
        Ok(())
    } else {
        Err(RecoveryCodeFormatError::ChecksumMismatch)
    }
}

/// プレフィックスを反映した CRC の状態を返す。秘密を含まない。
fn prefix_crc() -> u16 {
    RECOVERY_CODE_PREFIX
        .iter()
        .fold(CRC_INITIAL, |crc, &byte| crc16_update(crc, byte))
}

/// CRC の上位 12 bit を取り出す。
const fn truncate_crc(crc: u16) -> u16 {
    crc >> (u16::BITS - CHECKSUM_BITS)
}

/// 文字の変換で比べる 2 つの値。
///
/// 比較のたびに配列を作らず、この 2 つを使い回す。消去は [`CodeWork`] の破棄時に行う。
#[derive(Default)]
struct SymbolWork {
    /// 文字集合から取り出した候補 (文字または 5 bit の値)。
    probe: [u8; 1],
    /// 変換する対象 (読み替えた文字または 5 bit の値)。
    target: [u8; 1],
}

impl SymbolWork {
    /// 2 つの値をゼロにする。
    fn erase(&mut self) {
        volatile_zeroize(&mut self.probe);
        volatile_zeroize(&mut self.target);
    }
}

/// 符号化、読み取り、照合で使う作業値。どの経路で戻る場合も、破棄時に消去する。
#[derive(Default)]
struct CodeWork {
    /// まだ文字やバイトにしていないビット。
    pending: u32,
    /// 処理中の値 (符号化する乱数の 1 バイトやチェックサム、読み取った文字の 5 bit の値、CRC に反映する 1 バイト)。
    field: u32,
    /// CRC の状態 (ビッグエンディアン)。
    crc: [u8; 2],
    /// 乱数から求めたチェックサム。
    expected: [u8; 2],
    /// 入力されたチェックサム。
    provided: [u8; 2],
    /// 文字の変換の作業値。
    symbol: SymbolWork,
}

impl CodeWork {
    /// すべての作業値をゼロにする。
    fn erase(&mut self) {
        volatile_zeroize_words(core::slice::from_mut(&mut self.pending));
        volatile_zeroize_words(core::slice::from_mut(&mut self.field));
        volatile_zeroize(&mut self.crc);
        volatile_zeroize(&mut self.expected);
        volatile_zeroize(&mut self.provided);
        self.symbol.erase();
    }
}

impl Drop for CodeWork {
    fn drop(&mut self) {
        self.erase();
    }
}

/// 5 bit の値を、Crockford Base32 の文字にする。
///
/// 値によらず全部の文字を走査し、値を添字に使わない。`value` は 32 未満である。
fn symbol_for(value: u8, work: &mut SymbolWork) -> u8 {
    work.target = [value];
    let mut symbol = 0u8;
    for (index, &candidate) in (0u8..).zip(ALPHABET.iter()) {
        work.probe = [index];
        symbol = ct_select(ct_eq_array(&work.probe, &work.target), candidate, symbol);
    }
    symbol
}

/// 入力の 1 文字を、読み替えたうえで 5 bit の値にする。使えない文字は `None`。
fn symbol_value(symbol: u8, work: &mut SymbolWork) -> Option<u8> {
    work.target = [symbol.to_ascii_uppercase()];
    let is_letter_o = ct_eq_array(&work.target, b"O");
    let is_one_alias = ct_eq_array(&work.target, b"I") | ct_eq_array(&work.target, b"L");
    let [upper] = work.target;
    work.target = [ct_select(
        is_letter_o,
        b'0',
        ct_select(is_one_alias, b'1', upper),
    )];

    let mut value = 0u8;
    // 偽の `Choice` を、比較の関数だけで作る。
    let mut found = ct_eq_array(&[0u8], &[1u8]);
    for (index, &candidate) in (0u8..).zip(ALPHABET.iter()) {
        work.probe = [candidate];
        let matches = ct_eq_array(&work.probe, &work.target);
        value = ct_select(matches, index, value);
        found |= matches;
    }
    bool::from(found).then_some(value)
}

/// CRC-16/CCITT-FALSE の状態に 1 バイトを反映する。
///
/// 内容によって分岐しないように、多項式の適用はマスクで選ぶ。
fn crc16_update(crc: u16, byte: u8) -> u16 {
    (0..u8::BITS).fold(crc ^ (u16::from(byte) << u8::BITS), |state, _| {
        let mask = 0u16.wrapping_sub(state >> (u16::BITS - 1));
        (state << 1) ^ (CRC_POLYNOMIAL & mask)
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{
        CRC_INITIAL, CodeWork, GROUPED_RECOVERY_CODE_LEN, RECOVERY_CODE_LEN, RECOVERY_SECRET_LEN,
        RecoveryCodeFormatError, SymbolWork, crc16_update, encode_recovery_code,
        group_recovery_code, parse_recovery_code, recovery_code_matches_suffix, symbol_for,
        symbol_value,
    };

    /// 仕様の文字集合。添字が 5 bit の値である。
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// 乱数、正準形、表示形の組。実装とは別の参照実装で、仕様から計算した値。
    const VECTORS: [(&str, [u8; RECOVERY_SECRET_LEN], &str, &str); 4] = [
        (
            "全ビット 0",
            [0x00; RECOVERY_SECRET_LEN],
            "FL0000000000000000000000000014",
            "FL000-00000-00000-00000-00000-00014",
        ),
        (
            "全ビット 1",
            [0xff; RECOVERY_SECRET_LEN],
            "FLZZZZZZZZZZZZZZZZZZZZZZZZZW10",
            "FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10",
        ),
        (
            "連番",
            [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            "FL000G40R40M30E209185GR38E1X9Q",
            "FL000-G40R4-0M30E-20918-5GR38-E1X9Q",
        ),
        (
            "文字の並び",
            [
                0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf, 0x84, 0x65, 0x3a, 0x56,
                0xd7, 0xc6,
            ],
            "FL0123456789ABCDEFGHJKMNPQRS5X",
            "FL012-34567-89ABC-DEFGH-JKMNP-QRS5X",
        ),
    ];

    /// 乱数を符号化した正準形。
    fn encoded(secret: &[u8; RECOVERY_SECRET_LEN]) -> [u8; RECOVERY_CODE_LEN] {
        let mut code = [0u8; RECOVERY_CODE_LEN];
        encode_recovery_code(secret, &mut code);
        code
    }

    /// 読み取りの結果を、正準形かエラーにする。失敗した場合は、出力のバッファが消去されたことも確かめる。
    fn parsed(input: &[u8]) -> Result<Vec<u8>, RecoveryCodeFormatError> {
        let mut code = [0xa5u8; RECOVERY_CODE_LEN];
        let result = parse_recovery_code(input, &mut code);
        if result.is_err() {
            assert_eq!(code, [0u8; RECOVERY_CODE_LEN], "失敗時の出力の消去に失敗。");
        }
        result.map(|()| code.to_vec())
    }

    /// 連番のベクタ (末尾は `E1X9Q`) のコード。
    fn code_with_suffix_e1x9q() -> [u8; RECOVERY_CODE_LEN] {
        let [_, _, (_, secret, _, _), _] = VECTORS;
        encoded(&secret)
    }

    #[test]
    fn test_encode_matches_reference_vectors() {
        for (name, secret, canonical, _) in VECTORS {
            assert_eq!(
                encoded(&secret).as_slice(),
                canonical.as_bytes(),
                "{name} の符号化に失敗。"
            );
        }
    }

    #[test]
    fn test_encode_overwrites_the_whole_buffer() {
        let [(_, secret, canonical, _), ..] = VECTORS;
        let mut code = [0xffu8; RECOVERY_CODE_LEN];
        encode_recovery_code(&secret, &mut code);
        assert_eq!(
            code.as_slice(),
            canonical.as_bytes(),
            "既存の内容の上書きに失敗。"
        );
    }

    #[test]
    fn test_group_matches_reference_vectors() {
        for (name, secret, _, grouped) in VECTORS {
            let mut result = [0xffu8; GROUPED_RECOVERY_CODE_LEN];
            group_recovery_code(&encoded(&secret), &mut result);
            assert_eq!(
                result.as_slice(),
                grouped.as_bytes(),
                "{name} の整形に失敗。"
            );
        }
    }

    #[test]
    fn test_parse_accepts_canonical_and_grouped_forms() {
        for (name, _, canonical, grouped) in VECTORS {
            for input in [canonical, grouped] {
                assert_eq!(
                    parsed(input.as_bytes()),
                    Ok(canonical.as_bytes().to_vec()),
                    "{name} の読み取りに失敗: {input}"
                );
            }
        }
    }

    #[test]
    fn test_parse_normalizes_separators_case_and_aliases() {
        let canonical = "FL0123456789ABCDEFGHJKMNPQRS5X";
        let cases = [
            ("小文字", "fl012-34567-89abc-defgh-jkmnp-qrs5x"),
            ("空白区切り", "FL012 34567 89ABC DEFGH JKMNP QRS5X"),
            (
                "前後と連続の区切り",
                " --FL012--34567  89ABCDEFGHJKMNPQRS5X- ",
            ),
            (
                "プレフィックス内の区切り",
                "F-L 0123456789ABCDEFGHJKMNPQRS5X",
            ),
            (
                "1 文字ごとの区切り",
                "F-L-0-1-2-3-4-5-6-7-8-9-A-B-C-D-E-F-G-H-J-K-M-N-P-Q-R-S-5-X",
            ),
            ("大文字の O と I", "FLOI23456789ABCDEFGHJKMNPQRS5X"),
            ("小文字の o と i", "FLoi23456789ABCDEFGHJKMNPQRS5X"),
            ("大文字の L", "FL0L23456789ABCDEFGHJKMNPQRS5X"),
            ("小文字の l", "fl0l23456789abcdefghjkmnpqrs5x"),
        ];
        for (name, input) in cases {
            assert_eq!(
                parsed(input.as_bytes()),
                Ok(canonical.as_bytes().to_vec()),
                "{name} の読み取りに失敗: {input}"
            );
        }

        // 末尾のチェックサムの文字の読み替えと、大文字と小文字が混ざるプレフィックス。
        let ones = "FLZZZZZZZZZZZZZZZZZZZZZZZZZW10";
        let zeros = "FL0000000000000000000000000014";
        let cases = [
            (
                "チェックサムの I と O",
                "FlZZZZZZZZZZZZZZZZZZZZZZZZZWIO",
                ones,
            ),
            (
                "チェックサムの l と o",
                "fLZZZZZZZZZZZZZZZZZZZZZZZZZWlo",
                ones,
            ),
            ("全体の O と L", "FLOOOOOOOOOOOOOOOOOOOOOOOOOOL4", zeros),
        ];
        for (name, input, expected) in cases {
            assert_eq!(
                parsed(input.as_bytes()),
                Ok(expected.as_bytes().to_vec()),
                "{name} の読み取りに失敗: {input}"
            );
        }
    }

    #[test]
    fn test_parse_rejects_wrong_length() {
        let canonical = "FL0123456789ABCDEFGHJKMNPQRS5X";
        let cases: [(&str, String); 7] = [
            ("空", String::new()),
            ("区切りのみ", String::from("- - -")),
            ("プレフィックスのみ", String::from("FL")),
            ("1 文字", String::from("F")),
            ("29 文字", canonical.chars().take(29).collect()),
            ("31 文字", format!("{canonical}0")),
            ("長大な入力", format!("{canonical}{}", "0".repeat(4096))),
        ];
        for (name, input) in cases {
            assert_eq!(
                parsed(input.as_bytes()),
                Err(RecoveryCodeFormatError::InvalidLength),
                "{name} の拒否に失敗。"
            );
        }
    }

    #[test]
    fn test_parse_rejects_wrong_prefix() {
        let cases = [
            ("プレフィックスなし", "0123456789ABCDEFGHJKMNPQRS5X"),
            ("1 文字目が違う", "EL0123456789ABCDEFGHJKMNPQRS5X"),
            ("2 文字目が違う", "FM0123456789ABCDEFGHJKMNPQRS5X"),
            ("L を 1 に読み替えない", "F10123456789ABCDEFGHJKMNPQRS5X"),
            ("L を I に読み替えない", "FI0123456789ABCDEFGHJKMNPQRS5X"),
            ("1 文字目が英数字でない", "!L0123456789ABCDEFGHJKMNPQRS5X"),
            ("2 文字目が英数字でない", "F!0123456789ABCDEFGHJKMNPQRS5X"),
        ];
        for (name, input) in cases {
            assert_eq!(
                parsed(input.as_bytes()),
                Err(RecoveryCodeFormatError::InvalidPrefix),
                "{name} の拒否に失敗。"
            );
        }
    }

    #[test]
    fn test_parse_rejects_invalid_characters() {
        // 7 文字目を置き換える。
        let cases = [
            ("U", "U"),
            ("小文字の u", "u"),
            ("下線", "_"),
            ("アスタリスク", "*"),
            ("タブ", "\t"),
            ("改行", "\n"),
            ("NUL", "\0"),
            ("全角の数字", "４"),
            ("全角のハイフン", "－"),
            ("絵文字", "🔑"),
        ];
        for (name, replacement) in cases {
            let input = format!("FL0123{replacement}56789ABCDEFGHJKMNPQRS5X");
            assert_eq!(
                parsed(input.as_bytes()),
                Err(RecoveryCodeFormatError::InvalidCharacter),
                "{name} の拒否に失敗。"
            );
        }
        assert_eq!(
            parsed(&[b'F', b'L', 0xff]),
            Err(RecoveryCodeFormatError::InvalidCharacter),
            "UTF-8 でないバイトの拒否に失敗。"
        );
    }

    #[test]
    fn test_parse_reports_the_leftmost_error() {
        let canonical = "FL0123456789ABCDEFGHJKMNPQRS5X";
        assert_eq!(
            parsed(b"XXU"),
            Err(RecoveryCodeFormatError::InvalidPrefix),
            "プレフィックスの誤りの優先に失敗。"
        );
        assert_eq!(
            parsed(b"FLU"),
            Err(RecoveryCodeFormatError::InvalidCharacter),
            "短い入力の文字の誤りの優先に失敗。"
        );
        assert_eq!(
            parsed(format!("{canonical}U").as_bytes()),
            Err(RecoveryCodeFormatError::InvalidLength),
            "31 文字目の長さの判定に失敗。"
        );
    }

    #[test]
    fn test_parse_rejects_every_single_character_substitution() {
        for (name, _, canonical, _) in VECTORS {
            for position in 2..RECOVERY_CODE_LEN {
                for &replacement in ALPHABET {
                    let mut input = canonical.as_bytes().to_vec();
                    let Some(slot) = input.get_mut(position) else {
                        continue;
                    };
                    if *slot == replacement {
                        continue;
                    }
                    *slot = replacement;
                    assert_eq!(
                        parsed(&input),
                        Err(RecoveryCodeFormatError::ChecksumMismatch),
                        "{name} の {position} 文字目の置換の検出に失敗。"
                    );
                }
            }
        }
    }

    #[test]
    fn test_parse_rejects_every_adjacent_transposition() {
        for (name, _, canonical, _) in VECTORS {
            for position in 2..RECOVERY_CODE_LEN - 1 {
                let mut input = canonical.as_bytes().to_vec();
                input.swap(position, position + 1);
                if input == canonical.as_bytes() {
                    continue;
                }
                assert_eq!(
                    parsed(&input),
                    Err(RecoveryCodeFormatError::ChecksumMismatch),
                    "{name} の {position} 文字目の入れ替えの検出に失敗。"
                );
            }
        }
    }

    #[test]
    fn test_matches_suffix_accepts_equivalent_input() {
        let code = code_with_suffix_e1x9q();
        for input in [
            "E1X9Q",
            "e1x9q",
            "E1-X9 Q",
            " -E1X9Q- ",
            "EIX9Q",
            "ELX9Q",
            "elx9q",
        ] {
            assert!(
                recovery_code_matches_suffix(&code, input.as_bytes()),
                "{input:?} の一致の判定に失敗。"
            );
        }
        // 末尾が `00014` のコードでは、`O` を `0` と読み替える。
        let [(_, zeros, _, _), ..] = VECTORS;
        let code = encoded(&zeros);
        for input in ["00014", "OOO14", "oooi4", "000L4"] {
            assert!(
                recovery_code_matches_suffix(&code, input.as_bytes()),
                "{input:?} の一致の判定に失敗。"
            );
        }
    }

    #[test]
    fn test_matches_suffix_rejects_other_input() {
        let code = code_with_suffix_e1x9q();
        let cases: [(&str, &[u8]); 11] = [
            ("空", b""),
            ("区切りだけ", b" - "),
            ("4 文字", b"E1X9"),
            ("末尾の 4 文字", b"1X9Q"),
            ("6 文字", b"E1X9QQ"),
            ("直前の 1 文字を含む", b"8E1X9Q"),
            ("1 つ前の区切り", b"5GR38"),
            ("入れ替え", b"1EX9Q"),
            ("使えない文字の追加", b"E1X9QU"),
            ("全角の文字", "Ｅ1X9Q".as_bytes()),
            ("コードの全体", b"FL000G40R40M30E209185GR38E1X9Q"),
        ];
        for (name, input) in cases {
            assert!(
                !recovery_code_matches_suffix(&code, input),
                "{name}の入力の拒否に失敗。"
            );
        }
    }

    /// 末尾の各位置で、1 文字だけを別の値の文字にした入力をすべて拒否すること。
    #[test]
    fn test_matches_suffix_rejects_every_single_substitution() {
        let code = code_with_suffix_e1x9q();
        let suffix = *b"E1X9Q";
        let mut rejected = 0;
        for position in 0..suffix.len() {
            for &symbol in ALPHABET {
                let mut input = suffix;
                let Some(slot) = input.get_mut(position) else {
                    continue;
                };
                *slot = symbol;
                if input != suffix {
                    assert!(
                        !recovery_code_matches_suffix(&code, &input),
                        "位置 {position} の置換の拒否に失敗。"
                    );
                    rejected += 1;
                }
            }
        }
        assert_eq!(rejected, 5 * 31);
    }

    #[test]
    fn test_crc16_matches_published_check_value() {
        let crc = b"123456789"
            .iter()
            .fold(CRC_INITIAL, |crc, &byte| crc16_update(crc, byte));
        assert_eq!(crc, 0x29b1);
    }

    #[test]
    fn test_symbol_for_covers_the_alphabet() {
        let mut work = SymbolWork::default();
        for (value, &expected) in (0u8..).zip(ALPHABET.iter()) {
            assert_eq!(
                symbol_for(value, &mut work),
                expected,
                "値 {value} の符号化に失敗。"
            );
        }
    }

    #[test]
    fn test_symbol_value_accepts_only_alphabet_and_aliases() {
        let mut work = SymbolWork::default();
        for symbol in 0..=u8::MAX {
            let canonical = match symbol.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                other => other,
            };
            let expected = (0u8..)
                .zip(ALPHABET.iter())
                .find(|&(_, &candidate)| candidate == canonical)
                .map(|(value, _)| value);
            assert_eq!(
                symbol_value(symbol, &mut work),
                expected,
                "バイト {symbol:#04x} の復号に失敗。"
            );
        }
    }

    #[test]
    fn test_code_work_erases_every_field() {
        // フィールドを省略しないことで、追加したときにこのテストの更新を必要にする。
        let mut work = CodeWork {
            pending: u32::MAX,
            field: u32::MAX,
            crc: [0xff; 2],
            expected: [0xff; 2],
            provided: [0xff; 2],
            symbol: SymbolWork {
                probe: [0xff],
                target: [0xff],
            },
        };
        work.erase();
        let CodeWork {
            pending,
            field,
            crc,
            expected,
            provided,
            symbol: SymbolWork { probe, target },
        } = &work;
        assert_eq!(*pending, 0, "未処理のビットの消去に失敗。");
        assert_eq!(*field, 0, "処理中の値の消去に失敗。");
        assert_eq!(*crc, [0; 2], "CRC の状態の消去に失敗。");
        assert_eq!(*expected, [0; 2], "求めたチェックサムの消去に失敗。");
        assert_eq!(*provided, [0; 2], "入力されたチェックサムの消去に失敗。");
        assert_eq!(*probe, [0], "文字の変換の候補の消去に失敗。");
        assert_eq!(*target, [0], "文字の変換の対象の消去に失敗。");
    }

    #[test]
    fn test_error_messages_end_with_japanese_period() {
        let errors = [
            RecoveryCodeFormatError::InvalidLength,
            RecoveryCodeFormatError::InvalidPrefix,
            RecoveryCodeFormatError::InvalidCharacter,
            RecoveryCodeFormatError::ChecksumMismatch,
        ];
        for error in errors {
            assert!(
                format!("{error}").ends_with('。'),
                "{error:?} の文末の確認に失敗。"
            );
        }
    }
}
