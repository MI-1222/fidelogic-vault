//! # PRECIS プロファイル正準化エンジン (RFC 7564 / RFC 8265)。
//!
//! 形式仕様 `proofs/Theories/PrecisProfile.v` に対応し、
//! 禁止コードポイント判定、小文字化、幅の写像、正準合成 (NFC)、
//! `UsernameCaseMapped` および `OpaqueString` プロファイル正準化を提供する。
//!
//! ## Normalization
//!
//! 正規化の範囲は、プロファイルによって異なる。
//!
//! - `UsernameCaseMapped`: 幅の写像 ([`precis_width_map_cp`])、小文字化 ([`precis_lowercase_cp`])、
//!   完全な NFC ([`crate::nfc`]) の順に適用する (RFC 8265 Section 3.3.1 の規則 1、3、4)。
//!   結果が安定するまで適用を繰り返し、最初の適用の後に 3 回の再適用でも安定しない場合は拒否する (RFC 8264 Section 7)。
//!   Bidi 規則 (規則 5) は適用せず、禁止するコードポイントも `IdentifierClass` の一部に限る。
//! - `OpaqueString`: [`crate::nfc`] の完全な NFC (Unicode 18.0.0) を使う。
//!   合成済みの文字で入力した場合と、分解された文字で入力した場合は、同じ結果になる。
//!
//! 小文字化と幅の写像の表は、`UnicodeData.txt` (Unicode 18.0.0) から生成した。
//! 小文字化は 1 対 1 の写像で、前後の文字で決まる写像 (語末のシグマなど) は行わない。
//!
//! `precis_username_case_mapped` と `precis_opaque_string` の結果が `PrecisProfile.v` のモデルと一致するのは、
//! 入力がモデルの小文字化と合成の範囲に収まる場合である。
//! その範囲を超える入力では、モデルの定理は Rust の実装を裏付けない。
//! [`precis_fold_cp`]、[`compose_pair`]、[`PrecisNfcIter`]、[`precis_nfc_normalize`] は、モデルに一致する限られた範囲の実装で、
//! `UsernameCaseMapped` の正準化には使わない。

mod tables;

#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};

use tables::{LOWERCASE_RUNS, WIDTH_RUNS};

#[cfg(feature = "alloc")]
use crate::error::PrecisError;
#[cfg(feature = "alloc")]
use crate::nfc;
#[cfg(feature = "alloc")]
use crate::zeroize::{SecretVec, volatile_zeroize};
#[cfg(feature = "alloc")]
pub use zeroize::Zeroizing;

/// Unicode コードポイントの最大有効値 (`U+10FFFF`)。
pub const UNICODE_MAX_CODE_POINT: u32 = 0x10_FFFF;

/// ハングル Jamo 初声ベースコードポイント (`U+1100`)。
const HANGUL_L_BASE: u32 = 0x1100;

/// ハングル Jamo 初声上限コードポイント (`U+1112`)。
const HANGUL_L_END: u32 = 0x1112;

/// ハングル Jamo 中声ベースコードポイント (`U+1161`)。
const HANGUL_V_BASE: u32 = 0x1161;

/// ハングル Jamo 中声上限コードポイント (`U+1175`)。
const HANGUL_V_END: u32 = 0x1175;

/// ハングル Jamo 終声ベースコードポイント (`U+11A7`, `TCount` 計算基準)。
const HANGUL_T_BASE: u32 = 0x11A7;

/// ハングル Jamo 終声下限コードポイント (`U+11A8`)。
const HANGUL_T_START: u32 = 0x11A8;

/// ハングル Jamo 終声上限コードポイント (`U+11C2`)。
const HANGUL_T_END: u32 = 0x11C2;

/// ハングル音節ベースコードポイント (`U+AC00`)。
const HANGUL_S_BASE: u32 = 0xAC00;

/// ハングル LV 音節上限コードポイント (`44032 + 18 * 588 + 20 * 28 = 55176`)。
const HANGUL_LV_END: u32 = 55_176;

/// ハングル終声総数 (`TCount = 28`)。
const HANGUL_T_COUNT: u32 = 28;

/// ハングル中声×終声総数 (`NCount = 21 * 28 = 588`)。
const HANGUL_N_COUNT: u32 = 588;

/// 閉区間 `[low, high]` にコードポイント `cp` が含まれるかを判定する純粋関数。
#[inline]
#[must_use]
pub const fn in_range(low: u32, high: u32, cp: u32) -> bool {
    low <= cp && cp <= high
}

/// ASCII 制御文字 (`0x00..=0x1F`, `0x7F`) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_ascii_control(cp: u32) -> bool {
    cp <= 0x1F || cp == 0x7F
}

/// 非 ASCII 制御文字 (`0x80..=0x9F`) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_non_ascii_control(cp: u32) -> bool {
    in_range(0x80, 0x9F, cp)
}

/// ASCII 空白文字 (`0x20`) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_space(cp: u32) -> bool {
    cp == 0x20
}

/// Unicode `Zs` (Space_Separator) カテゴリの文字であるかを判定する (RFC 8265 Section 4.2.2)。
///
/// 対象コードポイント:
/// - `0x0020` (SPACE)
/// - `0x00A0` (NO-BREAK SPACE)
/// - `0x1680` (OGHAM SPACE MARK)
/// - `0x2000..=0x200A` (EN QUAD .. HAIR SPACE)
/// - `0x202F` (NARROW NO-BREAK SPACE)
/// - `0x205F` (MEDIUM MATHEMATICAL SPACE)
/// - `0x3000` (IDEOGRAPHIC SPACE)
#[inline]
#[must_use]
pub const fn is_zs_space(cp: u32) -> bool {
    matches!(
        cp,
        0x0020 | 0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000
    )
}

/// Unicode `Zs` (Space_Separator) カテゴリの文字を ASCII 空白 (`0x0020`) にマッピングする (RFC 8265 Section 4.2.2)。
///
/// 対象外のコードポイントは変更せずそのまま返す。
#[inline]
#[must_use]
pub const fn map_zs_to_space(cp: u32) -> u32 {
    if is_zs_space(cp) { 0x0020 } else { cp }
}

/// Unicode サロゲートコードポイント (`0xD800..=0xDFFF`) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_surrogate(cp: u32) -> bool {
    in_range(0xD800, 0xDFFF, cp)
}

/// 私用領域 (Private Use Area: BMP, Plane 15, Plane 16) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_private_use(cp: u32) -> bool {
    in_range(0xE000, 0xF8FF, cp)
        || in_range(0xF_0000, 0xF_FFFD, cp)
        || in_range(0x10_0000, 0x10_FFFD, cp)
}

/// Unicode 非文字 (Noncharacters: `0xFDD0..=0xFDEF` および各面末尾2文字) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_noncharacter(cp: u32) -> bool {
    in_range(0xFDD0, 0xFDEF, cp)
        || (cp <= UNICODE_MAX_CODE_POINT
            && ((cp % 0x1_0000) == 0xFFFE || (cp % 0x1_0000) == 0xFFFF))
}

/// Unicode 有効範囲外 (`cp > 0x10FFFF`) であるかを判定する。
#[inline]
#[must_use]
pub const fn is_out_of_bounds(cp: u32) -> bool {
    cp > UNICODE_MAX_CODE_POINT
}

/// `FreeformClass` (`OpaqueString`) における総合禁止コードポイント判定を行う。
///
/// `proofs/Theories/PrecisProfile.v` のモデルに対応し、
/// RFC 7564 (RFC 8264) Section 4.3.3 および RFC 8265 Section 4.2 の一部として、
/// ASCII 空白 (`0x20`) を許可しつつ、範囲外文字、ASCII/非ASCII制御文字、
/// サロゲート、私用領域、非文字を禁止する。
/// ほかの禁止区分 (未割り当てのコードポイントなど) は拒否しない。
#[inline]
#[must_use]
pub const fn is_opaque_disallowed_cp(cp: u32) -> bool {
    is_out_of_bounds(cp)
        || is_ascii_control(cp)
        || is_non_ascii_control(cp)
        || is_surrogate(cp)
        || is_private_use(cp)
        || is_noncharacter(cp)
}

/// `IdentifierClass` (`UsernameCaseMapped`) における総合禁止コードポイント判定を行う。
///
/// `proofs/Theories/PrecisProfile.v` のモデルに対応し、
/// RFC 7564 (RFC 8264) Section 4.2.3 および RFC 8265 Section 3.3 の一部として、
/// `FreeformClass` の禁止文字に加えて Unicode `Zs` カテゴリの空白文字全般 (`is_zs_space`) を禁止する。
/// ほかの禁止区分 (未割り当てのコードポイントなど) は拒否しない。
#[inline]
#[must_use]
pub const fn is_disallowed_cp(cp: u32) -> bool {
    is_opaque_disallowed_cp(cp) || is_zs_space(cp)
}

/// コードポイント列のすべての要素が `IdentifierClass` で許可されているかを判定する。
#[inline]
#[must_use]
pub fn all_allowed(cps: &[u32]) -> bool {
    PrecisProfile::UsernameCaseMapped.all_allowed(cps)
}

/// コードポイント列を先頭から走査し、最初に検出された禁止コードポイントを返す。
#[inline]
#[must_use]
pub fn find_disallowed_cp(cps: &[u32]) -> Option<u32> {
    PrecisProfile::UsernameCaseMapped.find_disallowed_cp(cps)
}

/// コードポイント列のすべての要素が `FreeformClass` (`OpaqueString`) で許可されているかを判定する。
#[inline]
#[must_use]
pub fn all_opaque_allowed(cps: &[u32]) -> bool {
    PrecisProfile::OpaqueString.all_allowed(cps)
}

/// コードポイント列を先頭から走査し、`FreeformClass` で最初に検出された禁止コードポイントを返す。
#[inline]
#[must_use]
pub fn find_opaque_disallowed_cp(cps: &[u32]) -> Option<u32> {
    PrecisProfile::OpaqueString.find_disallowed_cp(cps)
}

/// 単一コードポイントに対する純粋関数型の小文字化 (大文字小文字マッピング) を適用する。
///
/// RFC 8265 は、大文字とタイトルケースの文字を小文字へ写像することを求め、`toLowerCase()` の使用を勧める。
/// 本関数は、そのうち次の範囲だけを写像する簡易版である。関数名の `fold` は、Unicode の Case Folding を実装するという意味ではない。
///
/// `PrecisProfile.v` (`precis_fold_cp`) に一致し、以下の大文字領域を小文字 (`+ 32`) へ写像する。
/// - ASCII 英大文字 (`0x0041..=0x005A`)。
/// - Latin-1 拡張大文字 (`0x00C0..=0x00D6`, `0x00D8..=0x00DE`)。
/// - ギリシャ文字大文字 (`0x0391..=0x03A1`, `0x03A3..=0x03AB`)。
/// - キリル文字大文字 (`0x0410..=0x042F`)。
#[inline]
#[must_use]
pub const fn precis_fold_cp(cp: u32) -> u32 {
    if in_range(0x0041, 0x005A, cp)
        || in_range(0x00C0, 0x00D6, cp)
        || in_range(0x00D8, 0x00DE, cp)
        || in_range(0x0391, 0x03A1, cp)
        || in_range(0x03A3, 0x03AB, cp)
        || in_range(0x0410, 0x042F, cp)
    {
        cp + 0x0020
    } else {
        cp
    }
}

/// 単一の Unicode スカラー値 (`char`) に対して、[`precis_fold_cp`] の小文字化を適用する。
#[inline]
#[must_use]
pub const fn precis_fold_char(ch: char) -> char {
    let folded = precis_fold_cp(ch as u32);
    match char::from_u32(folded) {
        Some(c) => c,
        None => ch,
    }
}

/// 小文字化と幅の写像の表の元にした Unicode の版 (メジャー、マイナー、パッチ)。
pub const PRECIS_TABLES_UNICODE_VERSION: (u8, u8, u8) = tables::UNICODE_VERSION;

/// 表の連なりの 1 項目で、開始のコードポイントが入るビットの位置。
const RUN_START_SHIFT: u32 = 43;

/// 表の連なりの 1 項目で、個数 - 1 が入るビットの位置 (幅は 8 ビット)。
const RUN_COUNT_SHIFT: u32 = 35;

/// 表の連なりの 1 項目で、間隔 - 1 が入るビットの位置 (幅は 1 ビット)。
const RUN_STEP_SHIFT: u32 = 34;

/// 表の連なりの 1 項目で、写像先の開始のコードポイントが入る下位 21 ビットのマスク。
const RUN_TARGET_MASK: u64 = (1 << 21) - 1;

/// 開始の昇順に並んだ連なりの表で、`cp` を写した結果を返す。連なりに含まれない場合は `cp` のままである。
///
/// 連なりの範囲は互いに重ならないため、開始が `cp` 以下の最後の連なりだけを調べればよい。
#[inline]
fn map_by_runs(runs: &[u64], cp: u32) -> u32 {
    let candidate = runs.partition_point(|&run| (run >> RUN_START_SHIFT) <= u64::from(cp));
    let Some(run) = candidate.checked_sub(1).and_then(|index| runs.get(index)) else {
        return cp;
    };
    let start = (run >> RUN_START_SHIFT) as u32;
    let count = ((run >> RUN_COUNT_SHIFT) & 0xFF) as u32 + 1;
    let step = ((run >> RUN_STEP_SHIFT) & 1) as u32 + 1;
    let target = (run & RUN_TARGET_MASK) as u32;
    let offset = cp - start;
    if offset.is_multiple_of(step) && offset / step < count {
        target + offset
    } else {
        cp
    }
}

/// 単一コードポイントに対して、Unicode の単純な小文字化 (`Simple_Lowercase_Mapping`) を適用する。
///
/// `UnicodeData.txt` (Unicode 18.0.0) の 1 対 1 の写像である。大文字とタイトルケースの文字を小文字へ写す。
/// 表に無い文字は、そのまま返す。
///
/// RFC 8265 は小文字化に `toLowerCase()` の使用を勧める。本関数との違いは次のとおりである。
/// - 1 文字が複数の文字になる写像は行わない。`U+0130` は `i` と `U+0307` ではなく、`i` になる。
/// - 語末のシグマを `ς` にするような、前後の文字で決まる写像は行わない。`Σ` は常に `σ` になる。
///
/// 写像は冪等であり、許可されたコードポイントを禁止されたコードポイントへ写さない。
/// [`precis_fold_cp`] が写す文字は、本関数も同じ文字へ写す。
/// 表は形式検証の対象外であり、信頼の境界である。
#[inline]
#[must_use]
pub fn precis_lowercase_cp(cp: u32) -> u32 {
    map_by_runs(&LOWERCASE_RUNS, cp)
}

/// 単一コードポイントに対して、幅の写像 (RFC 8265 Section 3.3.1 の規則 1) を適用する。
///
/// 全角と半角の文字 (`<wide>` または `<narrow>` の分解を持つ 226 文字) を、分解の写像の文字へ写す。
/// 表は `UnicodeData.txt` (Unicode 18.0.0) から作る。表に無い文字は、そのまま返す。
///
/// 半角カナの濁点 (`U+FF9E`) と半濁点 (`U+FF9F`) は、結合文字 (`U+3099`、`U+309A`) に写る。
/// 直前の文字との合成は、完全な NFC ([`crate::nfc`]) が行う。
/// 表は形式検証の対象外であり、信頼の境界である。
#[inline]
#[must_use]
pub fn precis_width_map_cp(cp: u32) -> u32 {
    map_by_runs(&WIDTH_RUNS, cp)
}

/// コードポイント列全体に対して、[`precis_fold_cp`] の小文字化を適用する。
#[cfg(feature = "alloc")]
#[must_use]
pub fn precis_fold_string(cps: &[u32]) -> Vec<u32> {
    let mut out = Zeroizing::new(Vec::with_capacity(cps.len()));
    out.extend(cps.iter().copied().map(precis_fold_cp));
    core::mem::take(&mut *out)
}

/// ハングル音節合成 (`Jamo L + V -> LV`) を検証付きで計算する。
///
/// 初声 `l` (`U+1100..=U+1112`) と中声 `v` (`U+1161..=U+1175`) が妥当な範囲内にある場合、
/// 合成されたハングル LV 音節コードポイント (`U+AC00..=U+D7A3` のうち LV 音節) を返す。
/// いずれかのコードポイントが Jamo 範囲外の場合は `None` を返す。
#[inline]
#[must_use]
pub const fn compose_hangul_syllable(l: u32, v: u32) -> Option<u32> {
    if !in_range(HANGUL_L_BASE, HANGUL_L_END, l) || !in_range(HANGUL_V_BASE, HANGUL_V_END, v) {
        return None;
    }
    let l_idx = l - HANGUL_L_BASE;
    let v_idx = v - HANGUL_V_BASE;
    Some(HANGUL_S_BASE + l_idx * HANGUL_N_COUNT + v_idx * HANGUL_T_COUNT)
}

/// ハングル音節終声合成 (`LV + T -> LVT`) を検証付きで計算する。
///
/// 音節 `lv` が有効な LV 音節範囲内 (`U+AC00..=U+D788` かつ `(lv - SBase) % 28 == 0`) であり、
/// 終声 `t` が終声 Jamo 範囲内 (`U+11A8..=U+11C2`) にある場合、
/// 合成されたハングル LVT 音節コードポイントを返す。
/// 入力が範囲外または無効な組み合わせの場合は `None` を返す。
#[inline]
#[must_use]
pub const fn compose_hangul_trailing(lv: u32, t: u32) -> Option<u32> {
    if !in_range(HANGUL_S_BASE, HANGUL_LV_END, lv)
        || !((lv - HANGUL_S_BASE).is_multiple_of(HANGUL_T_COUNT))
        || !in_range(HANGUL_T_START, HANGUL_T_END, t)
    {
        return None;
    }
    Some(lv + (t - HANGUL_T_BASE))
}

/// 単一ペアに対する Unicode 正準合成 (Canonical Composition) を適用する。
///
/// `PrecisProfile.v` (`compose_pair`) と同一の合成規則に従い、
/// Latin 基底文字 (`A/a`, `C/c`, `E/e`, `I/i`, `N/n`, `O/o`, `U/u`, `Y/y`) +
/// 結合ダイアクリティカルマーク、およびハングル Jamo (`L + V`, `LV + T`) を合成する。
///
/// 有界モデルとして、対象となる合成ペアは本関数に定義された組のみに限定される。
#[must_use]
pub const fn compose_pair(c1: u32, c2: u32) -> Option<u32> {
    match (c1, c2) {
        // Latin 'A' (0x0041) / 'a' (0x0061)。
        (0x0041, 0x0300) => Some(0x00C0),
        (0x0041, 0x0301) => Some(0x00C1),
        (0x0041, 0x0302) => Some(0x00C2),
        (0x0041, 0x0303) => Some(0x00C3),
        (0x0041, 0x0308) => Some(0x00C4),
        (0x0041, 0x030A) => Some(0x00C5),
        (0x0061, 0x0300) => Some(0x00E0),
        (0x0061, 0x0301) => Some(0x00E1),
        (0x0061, 0x0302) => Some(0x00E2),
        (0x0061, 0x0303) => Some(0x00E3),
        (0x0061, 0x0308) => Some(0x00E4),
        (0x0061, 0x030A) => Some(0x00E5),
        // Latin 'C' (0x0043) / 'c' (0x0063)。
        (0x0043, 0x0327) => Some(0x00C7),
        (0x0063, 0x0327) => Some(0x00E7),
        // Latin 'E' (0x0045) / 'e' (0x0065)。
        (0x0045, 0x0300) => Some(0x00C8),
        (0x0045, 0x0301) => Some(0x00C9),
        (0x0045, 0x0302) => Some(0x00CA),
        (0x0045, 0x0308) => Some(0x00CB),
        (0x0065, 0x0300) => Some(0x00E8),
        (0x0065, 0x0301) => Some(0x00E9),
        (0x0065, 0x0302) => Some(0x00EA),
        (0x0065, 0x0308) => Some(0x00EB),
        // Latin 'I' (0x0049) / 'i' (0x0069)。
        (0x0049, 0x0300) => Some(0x00CC),
        (0x0049, 0x0301) => Some(0x00CD),
        (0x0049, 0x0302) => Some(0x00CE),
        (0x0049, 0x0308) => Some(0x00CF),
        (0x0069, 0x0300) => Some(0x00EC),
        (0x0069, 0x0301) => Some(0x00ED),
        (0x0069, 0x0302) => Some(0x00EE),
        (0x0069, 0x0308) => Some(0x00EF),
        // Latin 'N' (0x004E) / 'n' (0x006E)。
        (0x004E, 0x0303) => Some(0x00D1),
        (0x006E, 0x0303) => Some(0x00F1),
        // Latin 'O' (0x004F) / 'o' (0x006F)。
        (0x004F, 0x0300) => Some(0x00D2),
        (0x004F, 0x0301) => Some(0x00D3),
        (0x004F, 0x0302) => Some(0x00D4),
        (0x004F, 0x0303) => Some(0x00D5),
        (0x004F, 0x0308) => Some(0x00D6),
        (0x006F, 0x0300) => Some(0x00F2),
        (0x006F, 0x0301) => Some(0x00F3),
        (0x006F, 0x0302) => Some(0x00F4),
        (0x006F, 0x0303) => Some(0x00F5),
        (0x006F, 0x0308) => Some(0x00F6),
        // Latin 'U' (0x0055) / 'u' (0x0075)。
        (0x0055, 0x0300) => Some(0x00D9),
        (0x0055, 0x0301) => Some(0x00DA),
        (0x0055, 0x0302) => Some(0x00DB),
        (0x0055, 0x0308) => Some(0x00DC),
        (0x0075, 0x0300) => Some(0x00F9),
        (0x0075, 0x0301) => Some(0x00FA),
        (0x0075, 0x0302) => Some(0x00FB),
        (0x0075, 0x0308) => Some(0x00FC),
        // Latin 'Y' (0x0059) / 'y' (0x0079)。
        (0x0059, 0x0301) => Some(0x00DD),
        (0x0079, 0x0301) => Some(0x00FD),
        (0x0079, 0x0308) => Some(0x00FF),
        // ハングル L + V および LV + T。
        _ if in_range(HANGUL_L_BASE, HANGUL_L_END, c1)
            && in_range(HANGUL_V_BASE, HANGUL_V_END, c2) =>
        {
            compose_hangul_syllable(c1, c2)
        }
        _ if in_range(HANGUL_S_BASE, HANGUL_LV_END, c1)
            && (c1 - HANGUL_S_BASE).is_multiple_of(HANGUL_T_COUNT)
            && in_range(HANGUL_T_START, HANGUL_T_END, c2) =>
        {
            compose_hangul_trailing(c1, c2)
        }
        _ => None,
    }
}

/// `PrecisProfile.v` のモデルと同じ有界な正準合成を適用するイテレータアダプタ。
///
/// 完全な NFC ではなく、`UsernameCaseMapped` の正準化にも使わない ([`crate::nfc`] を参照)。
/// モデルとの対応を確かめるために残している。
///
/// コードポイント列のイテレータをラップし、最大 3 要素のスライド窓 (`queue: [u32; 3]`) を用いて
/// [`compose_pair`] に基づくハングル `L + V + T` および Latin 基底 + ダイアクリティカルマークの合成を行う。
/// 中間ヒープアロケーションを行わず、スタック上の固定長配列のみで先読み合成を実現する。
#[derive(Debug, Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct PrecisNfcIter<I> {
    #[zeroize(skip)]
    iter: I,
    queue: [u32; 3],
    len: usize,
}

impl<I> PrecisNfcIter<I>
where
    I: Iterator<Item = u32>,
{
    /// 指定されたコードポイントイテレータから NFC 合成イテレータを構築する。
    #[inline]
    #[must_use]
    pub const fn new(iter: I) -> Self {
        Self {
            iter,
            queue: [0; 3],
            len: 0,
        }
    }
}

impl<I> Iterator for PrecisNfcIter<I>
where
    I: Iterator<Item = u32>,
{
    type Item = u32;

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let (lower, upper) = self.iter.size_hint();
        let min = self.len.saturating_add(lower).div_ceil(3);
        let max = upper.map(|u| u.saturating_add(self.len));
        (min, max)
    }

    fn next(&mut self) -> Option<Self::Item> {
        // 先読み判定のため、キューが最低 2 コードポイントになるまで補充する。
        while self.len < 2 {
            if let Some(cp) = self.iter.next() {
                self.queue[self.len] = cp;
                self.len += 1;
            } else {
                break;
            }
        }

        // キューが空なら終端。
        if self.len == 0 {
            return None;
        }

        // 1 要素のみの場合は合成相手が存在しないため、そのまま出力。
        if self.len == 1 {
            self.len = 0;
            return Some(self.queue[0]);
        }

        // 2 要素以上ある場合、先頭 2 コードポイントの合成を試行。
        let c1 = self.queue[0];
        let c2 = self.queue[1];

        if let Some(composed) = compose_pair(c1, c2) {
            // 合成に成功した場合、3 番目のコードポイントとの再合成 (例: ハングル LV + T -> LVT) を試みる。
            if self.len < 3
                && let Some(cp) = self.iter.next()
            {
                self.queue[self.len] = cp;
                self.len += 1;
            }

            if self.len == 3 {
                let c3 = self.queue[2];
                if let Some(composed_with_trailing) = compose_pair(composed, c3) {
                    // 3 要素すべてが合成された場合。
                    self.len = 0;
                    return Some(composed_with_trailing);
                }
                // 3 番目の要素とは合成できなかった場合。
                // c1, c2 を消費して composed を出力し、c3 を先頭にシフト。
                self.queue[0] = c3;
                self.len = 1;
                return Some(composed);
            }

            // 3 番目の要素が存在しない場合、c1 と c2 の合成結果を出力。
            self.len = 0;
            Some(composed)
        } else {
            // c1 と c2 が合成できない場合、c1 を消費して出力。
            // キュー内の要素を左シフトする。
            self.queue[0] = self.queue[1];
            if self.len == 3 {
                self.queue[1] = self.queue[2];
            }
            self.len -= 1;
            Some(c1)
        }
    }
}

/// コードポイント列に対して、`PrecisProfile.v` のモデルと同じ有界な正準合成を適用する。
///
/// `PrecisProfile.v` (`precis_nfc_normalize`) に一致する。完全な NFC は [`crate::nfc::to_nfc`] である。
/// 対象となる合成ペアは [`compose_pair`] 定義分に限定され、
/// 連続する結合文字の正準結合クラス (CCC) 順による並べ替えや NFD 再分解は、
/// 有界モデルの対象外であり未実装である。
#[cfg(feature = "alloc")]
#[must_use]
pub fn precis_nfc_normalize(cps: &[u32]) -> Vec<u32> {
    let mut out = Zeroizing::new(Vec::with_capacity(cps.len()));
    out.extend(PrecisNfcIter::new(cps.iter().copied()));
    core::mem::take(&mut *out)
}

/// `&str` の入力から作る NFC の作業領域の最初の容量を返す。
///
/// 1 文字の完全な正準分解は、その文字の UTF-8 のバイト数の 1.5 倍を超えない (Unicode 18.0.0 で確認)。
/// この容量があれば、作業領域の再割り当ては起きない。
#[cfg(feature = "alloc")]
const fn nfc_work_capacity(input_len: usize) -> usize {
    input_len.saturating_add(input_len / 2)
}

/// コードポイント列を UTF-8 にしたときのバイト数を返す。スカラー値でない値は数えない。
#[cfg(feature = "alloc")]
fn utf8_len(cps: &[u32]) -> usize {
    cps.iter()
        .filter_map(|&cp| char::from_u32(cp))
        .map(char::len_utf8)
        .sum()
}

/// 規則の再適用の最大回数。最初の適用の後に、追加でこの回数まで適用する (RFC 8264 Section 7)。
#[cfg(feature = "alloc")]
const MAX_REAPPLICATIONS: usize = 3;

/// 規則の適用結果 `first` が安定するまで、`pass` で再適用する。
///
/// 規則の適用は、冪等とは限らない (RFC 8264 Section 7)。このため、適用した結果にもう一度適用し、
/// 結果が変わらなければ、その結果を返す。変わる場合は、最大 [`MAX_REAPPLICATIONS`] 回まで繰り返す。
/// それでも安定しない場合は、[`PrecisError::UnstableNormalization`] を返す。
/// 途中の結果は、作業領域の破棄で消去される。
///
/// # Errors
///
/// 最大回数の再適用の後も結果が変わり続ける場合は [`PrecisError::UnstableNormalization`] を返す。
#[cfg(feature = "alloc")]
fn enforce_until_stable<F>(
    first: nfc::NfcBuffer,
    mut pass: F,
) -> Result<nfc::NfcBuffer, PrecisError>
where
    F: FnMut(&[u32]) -> nfc::NfcBuffer,
{
    let mut current = first;
    for _ in 0..MAX_REAPPLICATIONS {
        let next = pass(current.as_slice());
        if next.as_slice() == current.as_slice() {
            return Ok(next);
        }
        current = next;
    }
    Err(PrecisError::UnstableNormalization)
}

/// `UsernameCaseMapped` の規則 (幅の写像、小文字化、完全な NFC) を、コードポイント列に 1 回適用する。
///
/// `capacity` は作業領域の最初の容量である。足りない場合は、旧領域を消去しながら広げる。
#[cfg(feature = "alloc")]
fn username_pass<I>(cps: I, capacity: usize) -> nfc::NfcBuffer
where
    I: Iterator<Item = u32>,
{
    nfc::normalize_to_buffer(
        cps.map(|cp| precis_lowercase_cp(precis_width_map_cp(cp))),
        capacity,
    )
}

/// `UsernameCaseMapped` の規則を、結果が安定するまで適用する。
///
/// # Errors
///
/// 結果が安定しない場合は [`PrecisError::UnstableNormalization`] を返す。
#[cfg(feature = "alloc")]
fn normalize_username<I>(cps: I, capacity: usize) -> Result<nfc::NfcBuffer, PrecisError>
where
    I: Iterator<Item = u32>,
{
    enforce_until_stable(username_pass(cps, capacity), |previous| {
        username_pass(previous.iter().copied(), previous.len())
    })
}

/// 正規化済みのコードポイント列の禁止文字を検査しながら、[`Zeroizing<String>`] に書き込む。
///
/// `capacity` は出力の UTF-8 のバイト数以上でなければならない。足りないと、再割り当てで旧領域が残る。
#[cfg(feature = "alloc")]
fn collect_string<I>(
    profile: PrecisProfile,
    cps: I,
    capacity: usize,
) -> Result<Zeroizing<String>, PrecisError>
where
    I: Iterator<Item = u32>,
{
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for cp in cps {
        if profile.is_disallowed_cp(cp) {
            return Err(PrecisError::DisallowedCodePoint(cp));
        }
        let ch = char::from_u32(cp).ok_or(PrecisError::DisallowedCodePoint(cp))?;
        out.push(ch);
    }
    Ok(out)
}

/// 正規化済みのコードポイント列の禁止文字を検査しながら、[`SecretVec`] に UTF-8 で書き込む。
///
/// [`SecretVec`] は拡張のときに旧領域を消去するため、`capacity` は目安でよい。
#[cfg(feature = "alloc")]
fn collect_secret<I>(
    profile: PrecisProfile,
    cps: I,
    capacity: usize,
) -> Result<SecretVec, PrecisError>
where
    I: Iterator<Item = u32>,
{
    let mut secret_out = SecretVec::with_capacity(capacity);
    let mut utf8_buf = [0u8; 4];
    for cp in cps {
        if profile.is_disallowed_cp(cp) {
            secret_out.clear();
            volatile_zeroize(&mut utf8_buf);
            return Err(PrecisError::DisallowedCodePoint(cp));
        }
        let ch = match char::from_u32(cp) {
            Some(ch) => ch,
            None => {
                secret_out.clear();
                volatile_zeroize(&mut utf8_buf);
                return Err(PrecisError::DisallowedCodePoint(cp));
            }
        };
        let encoded = ch.encode_utf8(&mut utf8_buf);
        secret_out.extend_from_slice(encoded.as_bytes());
    }
    volatile_zeroize(&mut utf8_buf);

    Ok(secret_out)
}

/// 正規化済みのコードポイント列の禁止文字を検査しながら、[`Vec<u32>`] に書き込む。
///
/// `capacity` は出力の要素数以上でなければならない。足りないと、再割り当てで旧領域が残る。
#[cfg(feature = "alloc")]
fn collect_cps<I>(profile: PrecisProfile, cps: I, capacity: usize) -> Result<Vec<u32>, PrecisError>
where
    I: Iterator<Item = u32>,
{
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    for cp in cps {
        if profile.is_disallowed_cp(cp) {
            return Err(PrecisError::DisallowedCodePoint(cp));
        }
        out.push(cp);
    }
    Ok(core::mem::take(&mut *out))
}

/// UTF-8 文字列に対して PRECIS プロファイル正準化を適用し、[`Zeroizing<String>`] を生成する。
///
/// 完全な NFC のために、消去される作業領域を確保する。
/// `UsernameCaseMapped` は、結果が安定するまで規則を繰り返すため、作業領域を複数回確保する。
#[cfg(feature = "alloc")]
fn enforce_str_to_string(
    profile: PrecisProfile,
    input: &str,
) -> Result<Zeroizing<String>, PrecisError> {
    if input.is_empty() {
        return Err(PrecisError::EmptyInput);
    }

    let normalized = match profile {
        PrecisProfile::UsernameCaseMapped => normalize_username(
            input.chars().map(|ch| ch as u32),
            nfc_work_capacity(input.len()),
        )?,
        PrecisProfile::OpaqueString => nfc::normalize_to_buffer(
            input.chars().map(|ch| profile.map_cp(ch as u32)),
            nfc_work_capacity(input.len()),
        ),
    };
    let cps = normalized.as_slice();
    collect_string(profile, cps.iter().copied(), utf8_len(cps))
}

/// UTF-8 文字列に対して PRECIS プロファイル正準化を適用し、[`SecretVec`] を生成する。
///
/// 完全な NFC のために、消去される作業領域を確保する。
/// `UsernameCaseMapped` は、結果が安定するまで規則を繰り返すため、作業領域を複数回確保する。
#[cfg(feature = "alloc")]
fn enforce_str_to_secret(profile: PrecisProfile, input: &str) -> Result<SecretVec, PrecisError> {
    if input.is_empty() {
        return Err(PrecisError::EmptyInput);
    }

    let normalized = match profile {
        PrecisProfile::UsernameCaseMapped => normalize_username(
            input.chars().map(|ch| ch as u32),
            nfc_work_capacity(input.len()),
        )?,
        PrecisProfile::OpaqueString => nfc::normalize_to_buffer(
            input.chars().map(|ch| profile.map_cp(ch as u32)),
            nfc_work_capacity(input.len()),
        ),
    };
    let cps = normalized.as_slice();
    collect_secret(profile, cps.iter().copied(), utf8_len(cps))
}

/// コードポイント列に対して PRECIS プロファイル正準化を適用し、[`Vec<u32>`] を生成する。
/// 生成する [`Vec<u32>`] は、破棄時に消去されない。
///
/// 完全な NFC のために、消去される作業領域を確保する。
/// `UsernameCaseMapped` は、結果が安定するまで規則を繰り返すため、作業領域を複数回確保する。
#[cfg(feature = "alloc")]
fn enforce_cps_to_vec(profile: PrecisProfile, cps: &[u32]) -> Result<Vec<u32>, PrecisError> {
    if cps.is_empty() {
        return Err(PrecisError::EmptyInput);
    }

    let normalized = match profile {
        PrecisProfile::UsernameCaseMapped => normalize_username(cps.iter().copied(), cps.len())?,
        PrecisProfile::OpaqueString => {
            nfc::normalize_to_buffer(cps.iter().copied().map(|cp| profile.map_cp(cp)), cps.len())
        }
    };
    let normalized_cps = normalized.as_slice();
    collect_cps(
        profile,
        normalized_cps.iter().copied(),
        normalized_cps.len(),
    )
}

/// コードポイント列に対して `UsernameCaseMapped` プロファイル正準化 (RFC 8265 Section 3.3 の一部) を適用する。
///
/// 入力がモデルの小文字化と合成の範囲に収まる場合、結果は `proofs/Theories/PrecisProfile.v` のモデルと一致する。
/// Bidi 規則と `IdentifierClass` の完全な禁止は、実装していない。
///
/// 処理手順を以下に示す。
/// 1. 空入力を拒絶 ([`PrecisError::EmptyInput`])。
/// 2. 幅の写像 ([`precis_width_map_cp`])、小文字化 ([`precis_lowercase_cp`])、完全な NFC の順に適用。
/// 3. 結果が変わらなくなるまで 2 を繰り返す。最初の適用の後に 3 回の再適用でも変わる場合は、
///    [`PrecisError::UnstableNormalization`] を返却。
/// 4. 禁止コードポイント検査 (`is_disallowed_cp`) を実施し、違反時は [`PrecisError::DisallowedCodePoint`] を返却。
///
/// # Errors
///
/// 入力が空であるか、結果が安定しないか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn enforce_username_case_mapped_cps(cps: &[u32]) -> Result<Vec<u32>, PrecisError> {
    enforce_cps_to_vec(PrecisProfile::UsernameCaseMapped, cps)
}

/// `PrecisProfile.v` (`precis_username_case_mapped`) に対応する `Option` 返却ラッパー。
#[cfg(feature = "alloc")]
#[must_use]
pub fn precis_username_case_mapped(cps: &[u32]) -> Option<Vec<u32>> {
    enforce_username_case_mapped_cps(cps).ok()
}

/// UTF-8 文字列に対して `UsernameCaseMapped` プロファイル正準化 (RFC 8265 Section 3.3 の一部。Bidi 規則は対象外) を適用する。
///
/// 処理手順は [`enforce_username_case_mapped_cps`] と同じである。
/// 中間の作業領域は、破棄で消去される。
///
/// # Errors
///
/// 入力が空文字列であるか、結果が安定しないか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn username_case_mapped(input: &str) -> Result<Zeroizing<String>, PrecisError> {
    enforce_str_to_string(PrecisProfile::UsernameCaseMapped, input)
}

/// UTF-8 文字列に対して `UsernameCaseMapped` プロファイル正準化 (RFC 8265 Section 3.3 の一部。Bidi 規則は対象外) を適用し、
/// 消去されるセキュアバッファ [`SecretVec`] として正準化済み UTF-8 バイト列を返却する。呼び出し元の入力は消去しない。
///
/// 処理手順は [`enforce_username_case_mapped_cps`] と同じである。
/// 中間の作業領域は、破棄で消去される。
///
/// # Errors
///
/// 入力が空文字列であるか、結果が安定しないか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn username_case_mapped_secret(input: &str) -> Result<SecretVec, PrecisError> {
    enforce_str_to_secret(PrecisProfile::UsernameCaseMapped, input)
}

/// コードポイント列に対して `OpaqueString` プロファイル正準化 (RFC 8265 Section 4.2) を適用する。
///
/// 処理手順を以下に示す。
/// 1. 空入力を拒絶 ([`PrecisError::EmptyInput`])。
/// 2. RFC 8265 Section 4.2.2 に従い、Unicode `Zs` カテゴリ文字を ASCII 空白 (`0x0020`) にマッピング (`map_zs_to_space`)。
/// 3. 小文字化を行わずに、[`crate::nfc`] の完全な NFC を適用。
/// 4. `FreeformClass` 禁止コードポイント検査 (`is_opaque_disallowed_cp`) を実施し、
///    ASCII 空白 (`0x20`) を許可しつつ制御文字・サロゲート・私用領域・非文字等を
///    [`PrecisError::DisallowedCodePoint`] として拒絶する。
///
/// # Errors
///
/// 入力が空であるか、正規化後に `FreeformClass` の禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn enforce_opaque_string_cps(cps: &[u32]) -> Result<Vec<u32>, PrecisError> {
    enforce_cps_to_vec(PrecisProfile::OpaqueString, cps)
}

/// `PrecisProfile.v` (`precis_opaque_string`) に対応する `Option` 返却ラッパー。
///
/// モデルは有界な合成で、この関数は完全な NFC を行う。結果が一致するのは、入力がモデルの合成の範囲に収まる場合である。
#[cfg(feature = "alloc")]
#[must_use]
pub fn precis_opaque_string(cps: &[u32]) -> Option<Vec<u32>> {
    enforce_opaque_string_cps(cps).ok()
}

/// UTF-8 文字列に対して `OpaqueString` プロファイル正準化 (RFC 8265 Section 4.2) を適用する。
///
/// 大文字・小文字の区別を保持し、非 ASCII 空白 (Unicode `Zs` カテゴリ) を ASCII 空白 (`0x20`) へマッピングしたうえで
/// [`crate::nfc`] の完全な NFC を適用し、制御文字・サロゲート・私用領域・非文字等の禁止コードポイントを拒絶する。
/// NFC の作業領域としてコードポイント列を 1 つ確保する。作業領域は破棄時に消去する。
///
/// # Errors
///
/// 入力が空文字列であるか、正規化後に `FreeformClass` の禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn opaque_string(input: &str) -> Result<Zeroizing<String>, PrecisError> {
    enforce_str_to_string(PrecisProfile::OpaqueString, input)
}

/// UTF-8 文字列に対して `OpaqueString` プロファイル正準化 (RFC 8265 Section 4.2) を適用し、
/// 消去されるセキュアバッファ [`SecretVec`] として正準化済み UTF-8 バイト列を返却する。呼び出し元の入力は消去しない。
///
/// NFC の作業領域としてコードポイント列を 1 つ確保する。作業領域は破棄時に消去する。
///
/// # Errors
///
/// 入力が空文字列であるか、正規化後に `FreeformClass` の禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
#[cfg(feature = "alloc")]
pub fn opaque_string_secret(input: &str) -> Result<SecretVec, PrecisError> {
    enforce_str_to_secret(PrecisProfile::OpaqueString, input)
}

/// PRECIS プロファイル正準化の種別を表す列挙型。
///
/// RFC 8265 の `UsernameCaseMapped` (Section 3.3) および `OpaqueString` (Section 4.2) について、
/// 本クレートが実装する範囲の正準化戦略を表現する。実装は一部で、Bidi 規則と `IdentifierClass` の完全な禁止を含まない。
/// 列挙型のメソッドを経由してゼロコスト静的ディスパッチによる一貫した正準化インターフェースを提供する。
///
/// ```mermaid
/// flowchart LR
///   Input["入力 （文字列またはコードポイント列）"] --> Profile{"プロファイル選択"}
///   Input -->|空| Empty["PrecisError::EmptyInput"]
///   Profile -->|UsernameCaseMapped| Map1["幅の写像と小文字化"]
///   Profile -->|OpaqueString| Map2["Zs空白マッピング （U+0020統一）"]
///   Map1 --> Full["nfc （完全なNFC。ユーザー名は安定するまで繰り返す）"]
///   Map2 --> Full
///   Full --> Check{"禁止文字検査"}
///   Check -->|合格 （文字列入力）| Out["Zeroizing （保護文字列） / SecretVec"]
///   Check -->|合格 （コードポイント列入力）| Cps["Vec （u32。消去されない）"]
///   Check -->|違反| Err["PrecisError::DisallowedCodePoint"]
///   Full -->|繰り返しても安定しない （ユーザー名）| Unstable["PrecisError::UnstableNormalization"]
/// ```
#[cfg_attr(doc, aquamarine::aquamarine)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrecisProfile {
    /// ユーザー名用プロファイル (`IdentifierClass` の一部 + 幅の写像 + 小文字化 + 完全な NFC)。
    UsernameCaseMapped,
    /// パスワード・暗号シークレット用プロファイル (`FreeformClass` + 大小文字維持 + 完全な NFC)。
    OpaqueString,
}

impl PrecisProfile {
    /// プロファイルの識別名文字列を返す。
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UsernameCaseMapped => "UsernameCaseMapped",
            Self::OpaqueString => "OpaqueString",
        }
    }

    /// 対象プロファイルにおいて指定コードポイントが禁止文字であるかを判定する。
    #[inline]
    #[must_use]
    pub const fn is_disallowed_cp(self, cp: u32) -> bool {
        match self {
            Self::UsernameCaseMapped => is_disallowed_cp(cp),
            Self::OpaqueString => is_opaque_disallowed_cp(cp),
        }
    }

    /// 対象プロファイルの前処理(幅の写像と小文字化、または空白マッピング)をコードポイントに適用する。
    ///
    /// `UsernameCaseMapped` は、[`precis_width_map_cp`] の後に [`precis_lowercase_cp`] を適用する。
    #[inline]
    #[must_use]
    pub fn map_cp(self, cp: u32) -> u32 {
        match self {
            Self::UsernameCaseMapped => precis_lowercase_cp(precis_width_map_cp(cp)),
            Self::OpaqueString => map_zs_to_space(cp),
        }
    }

    /// コードポイント列のすべての要素が対象プロファイルで許可されているかを判定する。
    #[inline]
    #[must_use]
    pub fn all_allowed(self, cps: &[u32]) -> bool {
        self.find_disallowed_cp(cps).is_none()
    }

    /// コードポイント列を走査し、対象プロファイルで最初に検出された禁止コードポイントを返す。
    #[inline]
    #[must_use]
    pub fn find_disallowed_cp(self, cps: &[u32]) -> Option<u32> {
        cps.iter().copied().find(|&cp| self.is_disallowed_cp(cp))
    }

    /// コードポイント列に対して対象プロファイルの正準化を適用する。
    /// 結果の [`Vec<u32>`] は、破棄時に消去されない。
    ///
    /// # Errors
    ///
    /// 入力が空であるか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn enforce_cps(self, cps: &[u32]) -> Result<Vec<u32>, PrecisError> {
        enforce_cps_to_vec(self, cps)
    }

    /// `proofs/Theories/PrecisProfile.v` の仕様に対応する `Option` 返却ラッパー。
    #[cfg(feature = "alloc")]
    #[inline]
    #[must_use]
    pub fn precis_cps(self, cps: &[u32]) -> Option<Vec<u32>> {
        self.enforce_cps(cps).ok()
    }

    /// UTF-8 文字列に対して対象プロファイルの正準化を適用する。
    ///
    /// # Errors
    ///
    /// 入力が空文字列であるか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn enforce_str(self, input: &str) -> Result<Zeroizing<String>, PrecisError> {
        enforce_str_to_string(self, input)
    }

    /// UTF-8 文字列に対して対象プロファイルの正準化を適用し、秘密情報保護型 [`SecretVec`] として返却する。
    ///
    /// # Errors
    ///
    /// 入力が空文字列であるか、正規化後に禁止コードポイントが含まれる場合は [`PrecisError`] を返す。
    #[cfg(feature = "alloc")]
    #[inline]
    pub fn enforce_str_secret(self, input: &str) -> Result<SecretVec, PrecisError> {
        enforce_str_to_secret(self, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_disallowed_cp_boundaries() {
        // ASCII 制御文字 (0x00..=0x1F, 0x7F)。
        assert!(is_ascii_control(0x00));
        assert!(is_ascii_control(0x1F));
        assert!(!is_ascii_control(0x20));
        assert!(!is_ascii_control(0x7E));
        assert!(is_ascii_control(0x7F));
        assert!(!is_ascii_control(0x80));

        // 非 ASCII 制御文字 (0x80..=0x9F)。
        assert!(is_non_ascii_control(0x80));
        assert!(is_non_ascii_control(0x9F));
        assert!(!is_non_ascii_control(0xA0));

        // ASCII 空白 (0x20)。
        assert!(is_space(0x20));
        assert!(!is_space(0x21));

        // サロゲート (0xD800..=0xDFFF)。
        assert!(!is_surrogate(0xD7FF));
        assert!(is_surrogate(0xD800));
        assert!(is_surrogate(0xDFFF));
        assert!(!is_surrogate(0xE000));

        // 私用領域 (PUA)。
        assert!(is_private_use(0xE000));
        assert!(is_private_use(0xF8FF));
        assert!(!is_private_use(0xF900));
        assert!(!is_private_use(0xE_FFFF));
        assert!(is_private_use(0xF_0000));
        assert!(is_private_use(0xF_FFFD));
        assert!(!is_private_use(0xF_FFFE));
        assert!(is_private_use(0x10_0000));
        assert!(is_private_use(0x10_FFFD));
        assert!(!is_private_use(0x10_FFFE));

        // 非文字 (Noncharacters)。
        assert!(!is_noncharacter(0xFDCF));
        assert!(is_noncharacter(0xFDD0));
        assert!(is_noncharacter(0xFDEF));
        assert!(!is_noncharacter(0xFDF0));
        assert!(is_noncharacter(0xFFFE));
        assert!(is_noncharacter(0xFFFF));
        assert!(is_noncharacter(0x1_FFFE));
        assert!(is_noncharacter(0x1_FFFF));
        assert!(is_noncharacter(0x10_FFFE));
        assert!(is_noncharacter(0x10_FFFF));

        // 有効範囲外。
        assert!(!is_out_of_bounds(UNICODE_MAX_CODE_POINT));
        assert!(is_out_of_bounds(UNICODE_MAX_CODE_POINT + 1));
        assert!(is_out_of_bounds(u32::MAX));

        // 総合判定。
        assert!(is_disallowed_cp(0x00));
        assert!(is_disallowed_cp(0x20));
        assert!(is_disallowed_cp(0x00A0)); // NO-BREAK SPACE (Zs)。
        assert!(is_disallowed_cp(0x1680)); // OGHAM SPACE MARK (Zs)。
        assert!(is_disallowed_cp(0x2000)); // EN QUAD (Zs)。
        assert!(is_disallowed_cp(0x202F)); // NARROW NO-BREAK SPACE (Zs)。
        assert!(is_disallowed_cp(0x205F)); // MEDIUM MATHEMATICAL SPACE (Zs)。
        assert!(is_disallowed_cp(0x3000)); // 全角空白 (Zs)。
        assert!(is_disallowed_cp(0x7F));
        assert!(is_disallowed_cp(0x80));
        assert!(is_disallowed_cp(0xD800));
        assert!(is_disallowed_cp(0xE000));
        assert!(is_disallowed_cp(0xFDD0));
        assert!(is_disallowed_cp(0xFFFF));
        assert!(is_disallowed_cp(0x11_0000));
        assert!(!is_disallowed_cp(b'a' as u32));
        assert!(!is_disallowed_cp(0x3042)); // 'あ'。
    }

    /// 小文字化の表が、標準ライブラリの小文字化 (複数の文字になる場合は先頭の文字) と全コードポイントで一致する。
    ///
    /// 標準ライブラリの Unicode の版が表と異なる場合は、ここで差が出る。
    #[test]
    fn test_lowercase_table_matches_standard_library_mapping() {
        assert_eq!(
            PRECIS_TABLES_UNICODE_VERSION,
            core::char::UNICODE_VERSION,
            "表の Unicode の版と、標準ライブラリの版の一致に失敗。"
        );
        for cp in 0..=UNICODE_MAX_CODE_POINT {
            let Some(ch) = char::from_u32(cp) else {
                assert_eq!(precis_lowercase_cp(cp), cp);
                continue;
            };
            // 複数の文字になる写像は `U+0130` だけで、1 対 1 の表は先頭の文字 (`i`) に写す。
            let expected = ch.to_lowercase().next().map_or(cp, |first| first as u32);
            assert_eq!(
                precis_lowercase_cp(cp),
                expected,
                "U+{cp:04X} の小文字化の一致に失敗。"
            );
        }
    }

    #[test]
    fn test_lowercase_table_is_idempotent_and_keeps_allowed_code_points() {
        for cp in 0..=UNICODE_MAX_CODE_POINT {
            let lowered = precis_lowercase_cp(cp);
            assert_eq!(
                precis_lowercase_cp(lowered),
                lowered,
                "U+{cp:04X} の小文字化の冪等性の確認に失敗。"
            );
            if !is_disallowed_cp(cp) {
                assert!(
                    !is_disallowed_cp(lowered),
                    "U+{cp:04X} の小文字化で禁止されたコードポイントになった。"
                );
            }
        }
    }

    #[test]
    fn test_lowercase_table_extends_model_fold() {
        for cp in 0..=UNICODE_MAX_CODE_POINT {
            let modeled = precis_fold_cp(cp);
            if modeled != cp {
                assert_eq!(
                    precis_lowercase_cp(cp),
                    modeled,
                    "U+{cp:04X} でモデルの小文字化との一致に失敗。"
                );
            }
        }
    }

    #[test]
    fn test_lowercase_table_boundaries() {
        assert_eq!(precis_lowercase_cp(0), 0);
        assert_eq!(precis_lowercase_cp(b'A' as u32), b'a' as u32);
        assert_eq!(precis_lowercase_cp(0x0130), b'i' as u32); // 完全な写像は 2 文字になるが、単純な写像は 1 文字である。
        assert_eq!(precis_lowercase_cp(0x212A), b'k' as u32); // KELVIN SIGN。
        assert_eq!(precis_lowercase_cp(0x2126), 0x03C9); // OHM SIGN。
        assert_eq!(precis_lowercase_cp(0x01C5), 0x01C6); // タイトルケースの 'ǅ'。
        assert_eq!(precis_lowercase_cp(0x0100), 0x0101); // 1 つおきの連なり。
        assert_eq!(precis_lowercase_cp(0x0101), 0x0101);
        assert_eq!(precis_lowercase_cp(0x10400), 0x10428); // 補助面。
        assert_eq!(
            precis_lowercase_cp(UNICODE_MAX_CODE_POINT),
            UNICODE_MAX_CODE_POINT
        );
        assert_eq!(precis_lowercase_cp(u32::MAX), u32::MAX);
    }

    #[test]
    fn test_width_map_known_values() {
        assert_eq!(precis_width_map_cp(0xFF21), b'A' as u32); // 全角 'Ａ'。
        assert_eq!(precis_width_map_cp(0xFF41), b'a' as u32); // 全角 'ａ'。
        assert_eq!(precis_width_map_cp(0xFF01), b'!' as u32);
        assert_eq!(precis_width_map_cp(0xFF5E), b'~' as u32);
        assert_eq!(precis_width_map_cp(0x3000), 0x0020); // 全角空白。
        assert_eq!(precis_width_map_cp(0xFF5F), 0x2985); // 全角の左白括弧。
        assert_eq!(precis_width_map_cp(0xFF61), 0x3002); // 半角の句点。
        assert_eq!(precis_width_map_cp(0xFF76), 0x30AB); // 半角の 'ｶ'。
        assert_eq!(precis_width_map_cp(0xFF9E), 0x3099); // 半角の濁点は結合文字になる。
        assert_eq!(precis_width_map_cp(0xFF9F), 0x309A);
        assert_eq!(precis_width_map_cp(0xFFA1), 0x3131); // 半角ハングル。
        assert_eq!(precis_width_map_cp(0xFFE0), 0x00A2); // 全角のセント記号。
        assert_eq!(precis_width_map_cp(0xFFE8), 0x2502); // 半角の縦線。
        assert_eq!(precis_width_map_cp(0xFFEE), 0x25CB); // 半角の白丸。
        // 範囲の外と、写像の空き。
        assert_eq!(precis_width_map_cp(0xFF00), 0xFF00);
        assert_eq!(precis_width_map_cp(0xFFBF), 0xFFBF);
        assert_eq!(precis_width_map_cp(0xFFE7), 0xFFE7);
        assert_eq!(precis_width_map_cp(b'A' as u32), b'A' as u32);
        assert_eq!(
            precis_width_map_cp(UNICODE_MAX_CODE_POINT),
            UNICODE_MAX_CODE_POINT
        );
        assert_eq!(precis_width_map_cp(u32::MAX), u32::MAX);
    }

    #[test]
    fn test_width_map_changes_only_width_code_points_and_is_idempotent() {
        let mut changed = 0;
        for cp in 0..=UNICODE_MAX_CODE_POINT {
            let mapped = precis_width_map_cp(cp);
            assert_eq!(
                precis_width_map_cp(mapped),
                mapped,
                "U+{cp:04X} の幅の写像の冪等性の確認に失敗。"
            );
            if mapped != cp {
                changed += 1;
                assert!(
                    cp == 0x3000 || in_range(0xFF00, 0xFFEF, cp),
                    "U+{cp:04X} が全角と半角の範囲の外で写った。"
                );
            }
        }
        assert_eq!(changed, 226, "幅の写像の対象の件数の一致に失敗。");
    }

    #[test]
    fn test_case_folding_boundaries() {
        // ASCII 境界。
        assert_eq!(precis_fold_cp(b'@' as u32), b'@' as u32);
        assert_eq!(precis_fold_cp(b'A' as u32), b'a' as u32);
        assert_eq!(precis_fold_cp(b'Z' as u32), b'z' as u32);
        assert_eq!(precis_fold_cp(b'[' as u32), b'[' as u32);

        // Latin-1 境界 (0xD7 '×' は対象外)。
        assert_eq!(precis_fold_cp(0x00C0), 0x00E0);
        assert_eq!(precis_fold_cp(0x00D6), 0x00F6);
        assert_eq!(precis_fold_cp(0x00D7), 0x00D7);
        assert_eq!(precis_fold_cp(0x00D8), 0x00F8);
        assert_eq!(precis_fold_cp(0x00DE), 0x00FE);
        assert_eq!(precis_fold_cp(0x00DF), 0x00DF);

        // ギリシャ文字境界 (0x03A2 は未割り当てのため対象外)。
        assert_eq!(precis_fold_cp(0x0391), 0x03B1);
        assert_eq!(precis_fold_cp(0x03A1), 0x03C1);
        assert_eq!(precis_fold_cp(0x03A2), 0x03A2);
        assert_eq!(precis_fold_cp(0x03A3), 0x03C3);
        assert_eq!(precis_fold_cp(0x03AB), 0x03CB);

        // キリル文字境界。
        assert_eq!(precis_fold_cp(0x0410), 0x0430);
        assert_eq!(precis_fold_cp(0x042F), 0x044F);

        // char 単位変換。
        assert_eq!(precis_fold_char('A'), 'a');
        assert_eq!(precis_fold_char('É'), 'é');
        assert_eq!(precis_fold_char('Σ'), 'σ');
        assert_eq!(precis_fold_char('И'), 'и');
        assert_eq!(precis_fold_char('×'), '×');
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_precis_profile_v_username_golden_vectors() {
        // PrecisProfile.v の precis_golden_suite (tc_expected_user) と全件一致を検証。
        let cases: &[(&[u32], Option<&[u32]>)] = &[
            (&[85, 115, 101, 114], Some(&[117, 115, 101, 114])),
            (&[85, 83, 69, 82], Some(&[117, 115, 101, 114])),
            (&[117, 115, 101, 114], Some(&[117, 115, 101, 114])),
            (&[927, 931], Some(&[959, 963])),
            (&[1048, 1074, 1072, 1085], Some(&[1080, 1074, 1072, 1085])),
            (&[201], Some(&[233])),
            (&[117, 115, 101, 114, 32, 110, 97, 109, 101], None),
            (&[], None),
            (&[0], None),
            (&[9], None),
            (&[55296], None),
            (&[57344], None),
            (&[65535], None),
            (&[64976], None),
            (&[101, 769], Some(&[233])),
            (&[65, 776], Some(&[228])),
            (&[99, 807], Some(&[231])),
            (&[4352, 4449], Some(&[44032])),
            (&[4352, 4449, 4520], Some(&[44033])),
            (&[44032, 4520], Some(&[44033])),
        ];

        for &(input, expected) in cases {
            let actual = precis_username_case_mapped(input);
            assert_eq!(
                actual.as_deref(),
                expected,
                "PrecisProfile.v のゴールデンベクタ {input:?} が一致することを検証。"
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_username_case_mapped_str_api() {
        assert_eq!(
            username_case_mapped("User"),
            Ok(Zeroizing::new(String::from("user")))
        );
        assert_eq!(
            username_case_mapped("USER"),
            Ok(Zeroizing::new(String::from("user")))
        );
        assert_eq!(
            username_case_mapped("ΟΣ"),
            Ok(Zeroizing::new(String::from("οσ")))
        );
        assert_eq!(
            username_case_mapped("Иван"),
            Ok(Zeroizing::new(String::from("иван")))
        );
        assert_eq!(
            username_case_mapped("É"),
            Ok(Zeroizing::new(String::from("é")))
        );
        assert_eq!(
            username_case_mapped("A\u{0308}"),
            Ok(Zeroizing::new(String::from("ä")))
        );
        assert_eq!(
            username_case_mapped("\u{1100}\u{1161}\u{11A8}"),
            Ok(Zeroizing::new(String::from("각")))
        );

        assert_eq!(username_case_mapped(""), Err(PrecisError::EmptyInput));
        assert_eq!(
            username_case_mapped("user name"),
            Err(PrecisError::DisallowedCodePoint(0x0020))
        );
        assert_eq!(
            username_case_mapped("a\0b"),
            Err(PrecisError::DisallowedCodePoint(0x0000))
        );
        assert_eq!(
            username_case_mapped("u\ts"),
            Err(PrecisError::DisallowedCodePoint(0x0009))
        );
        assert_eq!(
            username_case_mapped("u\u{0085}s"),
            Err(PrecisError::DisallowedCodePoint(0x0085))
        );
        assert_eq!(
            username_case_mapped("u\u{E000}s"),
            Err(PrecisError::DisallowedCodePoint(0xE000))
        );
        assert_eq!(
            username_case_mapped("u\u{FDD0}s"),
            Err(PrecisError::DisallowedCodePoint(0xFDD0))
        );
        assert_eq!(
            username_case_mapped("u\u{FFFF}s"),
            Err(PrecisError::DisallowedCodePoint(0xFFFF))
        );
        assert_eq!(
            username_case_mapped("u\u{10FFFF}s"),
            Err(PrecisError::DisallowedCodePoint(0x10_FFFF))
        );

        // 大文字小文字不変性。
        assert_eq!(username_case_mapped("Alice"), username_case_mapped("ALICE"));
        assert_eq!(username_case_mapped("Alice"), username_case_mapped("alice"));
        assert_eq!(
            username_case_mapped("A\u{0308}"),
            username_case_mapped("a\u{0308}")
        );
    }

    #[test]
    fn test_all_allowed_and_find_disallowed_cp() {
        assert!(all_allowed(&[]));
        assert!(all_allowed(&[b'a' as u32, b'1' as u32, 0x3042]));
        assert_eq!(find_disallowed_cp(&[b'a' as u32, b'1' as u32]), None);
        assert_eq!(
            find_disallowed_cp(&[b'a' as u32, 0x20, 0x00]),
            Some(0x20),
            "先頭に現れる禁止コードポイントが返されることを確認。"
        );
        assert!(!all_allowed(&[b'a' as u32, 0xD800]));
    }

    #[test]
    fn test_compose_hangul_syllable_and_trailing() {
        // compose_hangul_syllable: 正常系(境界値および中間値)
        assert_eq!(compose_hangul_syllable(4352, 4449), Some(44032));
        assert_eq!(compose_hangul_syllable(4370, 4469), Some(55176));
        assert_eq!(compose_hangul_syllable(4352, 4450), Some(44060));

        // compose_hangul_syllable: 異常系(下限未満、上限超過、無効値)
        assert_eq!(compose_hangul_syllable(0, 0), None);
        assert_eq!(compose_hangul_syllable(4351, 4449), None);
        assert_eq!(compose_hangul_syllable(4371, 4449), None);
        assert_eq!(compose_hangul_syllable(4352, 4448), None);
        assert_eq!(compose_hangul_syllable(4352, 4470), None);
        assert_eq!(compose_hangul_syllable(u32::MAX, u32::MAX), None);

        // compose_hangul_trailing: 正常系(境界値および中間値)
        assert_eq!(compose_hangul_trailing(44032, 4520), Some(44033));
        assert_eq!(compose_hangul_trailing(55176, 4546), Some(55203));

        // compose_hangul_trailing: 異常系(非LV音節、終声範囲外、無効値)
        assert_eq!(compose_hangul_trailing(0, 0), None);
        assert_eq!(compose_hangul_trailing(44032, 4519), None);
        assert_eq!(compose_hangul_trailing(44032, 4547), None);
        // 44033 は既に終声を含むため LV 音節ではない。
        assert_eq!(compose_hangul_trailing(44033, 4520), None);
        // LV 音節の上限 55176 を超えるコードポイント。
        assert_eq!(compose_hangul_trailing(55177, 4520), None);
        assert_eq!(compose_hangul_trailing(u32::MAX, u32::MAX), None);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_precis_fold_string_and_nfc_helpers() {
        let folded = precis_fold_string(&[b'A' as u32, b'b' as u32, 0x0410]);
        assert_eq!(folded, alloc::vec![b'a' as u32, b'b' as u32, 0x0430]);
        assert_eq!(precis_fold_string(&folded), folded);

        // 非合成ペアの保持と連続合成の検証。
        assert_eq!(
            precis_nfc_normalize(&[b'a' as u32, b'b' as u32]),
            alloc::vec![b'a' as u32, b'b' as u32]
        );
        assert_eq!(
            precis_nfc_normalize(&[65, 776, 4352, 4449, 4520, b'z' as u32]),
            alloc::vec![196, 44033, b'z' as u32]
        );

        // Latin-1 残余合成ペア (Ñ/ñ, Ý/ý, ÿ) および大文字・小文字混在正規化の検証。
        assert_eq!(compose_pair(b'N' as u32, 0x0303), Some('Ñ' as u32));
        assert_eq!(compose_pair(b'n' as u32, 0x0303), Some('ñ' as u32));
        assert_eq!(compose_pair(b'Y' as u32, 0x0301), Some('Ý' as u32));
        assert_eq!(compose_pair(b'y' as u32, 0x0301), Some('ý' as u32));
        assert_eq!(compose_pair(b'y' as u32, 0x0308), Some('ÿ' as u32));
        assert_eq!(
            username_case_mapped("Español"),
            username_case_mapped("Espan\u{0303}ol")
        );
        assert_eq!(
            username_case_mapped("ESPAÑOL"),
            username_case_mapped("ESPAN\u{0303}OL")
        );
        assert_eq!(
            username_case_mapped("Ýýÿ"),
            username_case_mapped("Y\u{0301}y\u{0301}y\u{0308}")
        );
        assert_eq!(
            opaque_string("Español Ýýÿ"),
            opaque_string("Espan\u{0303}ol Y\u{0301}y\u{0301}y\u{0308}")
        );
    }

    #[test]
    fn test_precis_nfc_iter_boundaries_and_sliding_window() {
        // 空イテレータの検証。
        let mut empty = PrecisNfcIter::new([].into_iter());
        assert_eq!(empty.next(), None);
        assert_eq!(empty.size_hint(), (0, Some(0)));

        // 1 要素 (非合成) の検証。
        let single: Vec<u32> = PrecisNfcIter::new([b'A' as u32].into_iter()).collect();
        assert_eq!(single, [b'A' as u32]);

        // 2 要素 (非合成ペア) の検証。
        let no_compose: Vec<u32> =
            PrecisNfcIter::new([b'A' as u32, b'B' as u32].into_iter()).collect();
        assert_eq!(no_compose, [b'A' as u32, b'B' as u32]);

        // 2 要素 (合成ペア: 'A' + Combining Diaeresis -> 'Ä') の検証。
        let composed_pair: Vec<u32> = PrecisNfcIter::new([0x0041, 0x0308].into_iter()).collect();
        assert_eq!(composed_pair, [0x00C4]);

        // 3 要素 (ハングル L + V + T 3段階合成) の検証。
        let hangul_lvt: Vec<u32> = PrecisNfcIter::new([4352, 4449, 4520].into_iter()).collect();
        assert_eq!(hangul_lvt, [44033]);

        // 3 要素 (ハングル L + V + 非T: 2文字合成 + 1文字残余) の検証。
        let hangul_lv_plus: Vec<u32> =
            PrecisNfcIter::new([4352, 4449, b'z' as u32].into_iter()).collect();
        assert_eq!(hangul_lv_plus, [44032, b'z' as u32]);

        // 3 要素 (合成ペア + 非合成マーク: 1文字合成 + 1文字残余) の検証。
        let dia_plus: Vec<u32> = PrecisNfcIter::new([0x0041, 0x0308, 0x0301].into_iter()).collect();
        assert_eq!(dia_plus, [0x00C4, 0x0301]);

        // lower/upper が極大値の場合の飽和加算・オーバーフロー耐性の検証。
        struct MaxSizeHintIter;
        impl Iterator for MaxSizeHintIter {
            type Item = u32;
            fn next(&mut self) -> Option<Self::Item> {
                None
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                (usize::MAX, Some(usize::MAX))
            }
        }
        let mut max_iter = PrecisNfcIter::new(MaxSizeHintIter);
        max_iter.len = 2;
        let (min, max) = max_iter.size_hint();
        assert_eq!(min, usize::MAX.div_ceil(3));
        assert_eq!(max, Some(usize::MAX));
    }

    #[test]
    fn test_opaque_disallowed_cp_boundaries() {
        // ASCII 空白 (0x20) は OpaqueString (FreeformClass) で許可される。
        assert!(!is_opaque_disallowed_cp(0x20));
        assert!(is_disallowed_cp(0x20));

        // 制御文字・サロゲート・私用領域・非文字・範囲外は禁止される。
        for &cp in &[
            0x00,
            0x09,
            0x0A,
            0x0D,
            0x1F,
            0x7F,
            0x80,
            0x85,
            0x9F,
            0xD800,
            0xDFFF,
            0xE000,
            0xF8FF,
            0xF_0000,
            0x10_FFFD,
            0xFDD0,
            0xFDEF,
            0xFFFE,
            0xFFFF,
            0x10_FFFF,
            0x11_0000,
            u32::MAX,
        ] {
            assert!(is_opaque_disallowed_cp(cp));
            assert!(is_disallowed_cp(cp));
        }

        // 一般文字 (ASCII大文字小文字、空白、日本語、絵文字等) は許可される。
        for &cp in &[b'A' as u32, b'z' as u32, 0x20, 0xA0, 0x3042, 0x1F511] {
            assert!(!is_opaque_disallowed_cp(cp));
        }
    }

    #[test]
    fn test_all_opaque_allowed_and_find_opaque_disallowed_cp() {
        assert!(all_opaque_allowed(&[]));
        assert!(all_opaque_allowed(&[
            b'P' as u32,
            0x20,
            b'w' as u32,
            0x3042
        ]));
        assert_eq!(
            find_opaque_disallowed_cp(&[b'P' as u32, 0x20, b'w' as u32]),
            None
        );
        assert_eq!(
            find_opaque_disallowed_cp(&[b'a' as u32, 0x20, 0x1F, 0x00]),
            Some(0x1F),
            "空白をスキップし、最初に現れる FreeformClass 禁止文字が返されることを確認。"
        );
        assert!(!all_opaque_allowed(&[b'a' as u32, 0x20, 0xD800]));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_precis_profile_v_opaque_golden_vectors() {
        // PrecisProfile.v の precis_golden_suite (tc_expected_opaque) と全件一致を検証。
        let cases: &[(&[u32], Option<&[u32]>)] = &[
            (&[85, 115, 101, 114], Some(&[85, 115, 101, 114])),
            (&[85, 83, 69, 82], Some(&[85, 83, 69, 82])),
            (&[117, 115, 101, 114], Some(&[117, 115, 101, 114])),
            (&[927, 931], Some(&[927, 931])),
            (&[1048, 1074, 1072, 1085], Some(&[1048, 1074, 1072, 1085])),
            (&[201], Some(&[201])),
            (
                &[117, 115, 101, 114, 32, 110, 97, 109, 101],
                Some(&[117, 115, 101, 114, 32, 110, 97, 109, 101]),
            ),
            (&[], None),
            (&[0], None),
            (&[9], None),
            (&[55296], None),
            (&[57344], None),
            (&[65535], None),
            (&[64976], None),
            (&[101, 769], Some(&[233])),
            (&[65, 776], Some(&[196])),
            (&[99, 807], Some(&[231])),
            (&[4352, 4449], Some(&[44032])),
            (&[4352, 4449, 4520], Some(&[44033])),
            (&[44032, 4520], Some(&[44033])),
        ];

        for &(input, expected) in cases {
            let actual = precis_opaque_string(input);
            assert_eq!(
                actual.as_deref(),
                expected,
                "PrecisProfile.v の OpaqueString ゴールデンベクタ {input:?} が一致することを検証。"
            );
        }

        // opaque_string_password_with_space ("pass word") 検証。
        assert_eq!(
            precis_opaque_string(&[112, 97, 115, 115, 32, 119, 111, 114, 100]).as_deref(),
            Some(&[112, 97, 115, 115, 32, 119, 111, 114, 100][..])
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_opaque_string_str_api() {
        // 大文字小文字と ASCII 空白 (0x20) の保持。
        assert_eq!(
            opaque_string("PassWord"),
            Ok(Zeroizing::new(String::from("PassWord")))
        );
        assert_eq!(
            opaque_string("USER"),
            Ok(Zeroizing::new(String::from("USER")))
        );
        assert_eq!(opaque_string("ΟΣ"), Ok(Zeroizing::new(String::from("ΟΣ"))));
        assert_eq!(
            opaque_string("Иван"),
            Ok(Zeroizing::new(String::from("Иван")))
        );
        assert_eq!(opaque_string("É"), Ok(Zeroizing::new(String::from("É"))));
        assert_eq!(
            opaque_string("pass word"),
            Ok(Zeroizing::new(String::from("pass word")))
        );
        assert_eq!(
            opaque_string("user name"),
            Ok(Zeroizing::new(String::from("user name")))
        );
        assert_eq!(
            opaque_string("  leading and trailing  "),
            Ok(Zeroizing::new(String::from("  leading and trailing  ")))
        );

        // Unicode NFC 正規化 (大文字保持のまま結合文字を合成)。
        assert_eq!(
            opaque_string("e\u{0301}"),
            Ok(Zeroizing::new(String::from("é")))
        );
        assert_eq!(
            opaque_string("A\u{0308}"),
            Ok(Zeroizing::new(String::from("Ä")))
        );
        assert_eq!(
            opaque_string("c\u{0327}"),
            Ok(Zeroizing::new(String::from("ç")))
        );
        assert_eq!(
            opaque_string("\u{1100}\u{1161}"),
            Ok(Zeroizing::new(String::from("가")))
        );
        assert_eq!(
            opaque_string("\u{1100}\u{1161}\u{11A8}"),
            Ok(Zeroizing::new(String::from("각")))
        );
        assert_eq!(
            opaque_string("\u{AC00}\u{11A8}"),
            Ok(Zeroizing::new(String::from("각")))
        );

        // 空入力および禁止コードポイントの拒絶。
        assert_eq!(opaque_string(""), Err(PrecisError::EmptyInput));
        assert_eq!(
            opaque_string("p\0w"),
            Err(PrecisError::DisallowedCodePoint(0x0000))
        );
        assert_eq!(
            opaque_string("p\tw"),
            Err(PrecisError::DisallowedCodePoint(0x0009))
        );
        assert_eq!(
            opaque_string("p\nw"),
            Err(PrecisError::DisallowedCodePoint(0x000A))
        );
        assert_eq!(
            opaque_string("p\x1Fw"),
            Err(PrecisError::DisallowedCodePoint(0x001F))
        );
        assert_eq!(
            opaque_string("p\x7Fw"),
            Err(PrecisError::DisallowedCodePoint(0x007F))
        );
        assert_eq!(
            opaque_string("p\u{0085}w"),
            Err(PrecisError::DisallowedCodePoint(0x0085))
        );
        assert_eq!(
            opaque_string("p\u{E000}w"),
            Err(PrecisError::DisallowedCodePoint(0xE000))
        );
        assert_eq!(
            opaque_string("p\u{FDD0}w"),
            Err(PrecisError::DisallowedCodePoint(0xFDD0))
        );
        assert_eq!(
            opaque_string("p\u{FFFF}w"),
            Err(PrecisError::DisallowedCodePoint(0xFFFF))
        );
        assert_eq!(
            opaque_string("p\u{10FFFF}w"),
            Err(PrecisError::DisallowedCodePoint(0x10_FFFF))
        );

        // UsernameCaseMapped と OpaqueString のプロファイル境界差分。
        assert_ne!(username_case_mapped("USER"), opaque_string("USER"));
        assert_eq!(
            username_case_mapped("user name"),
            Err(PrecisError::DisallowedCodePoint(0x0020))
        );
        assert_eq!(
            opaque_string("user name"),
            Ok(Zeroizing::new(String::from("user name")))
        );
        assert_eq!(
            username_case_mapped("A\u{0308}"),
            Ok(Zeroizing::new(String::from("ä")))
        );
        assert_eq!(
            opaque_string("A\u{0308}"),
            Ok(Zeroizing::new(String::from("Ä")))
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_username_case_mapped_secret_api() {
        let sec = username_case_mapped_secret("User").unwrap();
        assert_eq!(sec.as_slice(), b"user");

        let sec_nfc = username_case_mapped_secret("A\u{0308}").unwrap();
        assert_eq!(sec_nfc.as_slice(), "ä".as_bytes());

        assert_eq!(
            username_case_mapped_secret("").unwrap_err(),
            PrecisError::EmptyInput
        );
        assert_eq!(
            username_case_mapped_secret("user name").unwrap_err(),
            PrecisError::DisallowedCodePoint(0x0020)
        );
        assert_eq!(
            username_case_mapped_secret("bad\0user").unwrap_err(),
            PrecisError::DisallowedCodePoint(0x0000)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_opaque_string_secret_api() {
        let sec = opaque_string_secret("Pass\u{00A0}Word\u{0020}A\u{0308}").unwrap();
        assert_eq!(sec.as_slice(), "Pass Word Ä".as_bytes());

        assert_eq!(
            opaque_string_secret("").unwrap_err(),
            PrecisError::EmptyInput
        );
        assert_eq!(
            opaque_string_secret("bad\0pw").unwrap_err(),
            PrecisError::DisallowedCodePoint(0x0000)
        );
    }

    #[test]
    fn test_zs_space_mapping() {
        // Unicode Zs (Space_Separator) 全 17 文字の判定を検証。
        let zs_cps = [
            0x0020, 0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
            0x2008, 0x2009, 0x200A, 0x202F, 0x205F, 0x3000,
        ];
        for &cp in &zs_cps {
            assert!(
                is_zs_space(cp),
                "U+{cp:04X} は Unicode Zs 空白として判定される必要があります。"
            );
            assert_eq!(
                map_zs_to_space(cp),
                0x0020,
                "U+{cp:04X} は ASCII 空白 (0x0020) へマッピングされる必要があります。"
            );
        }

        // 境界値および非 Zs 空白文字 (Cf 等) が Zs 判定されないことを検証。
        let non_zs_cps = [
            0x001F, 0x0021, 0x009F, 0x00A1, 0x167F, 0x1681, 0x1FFF,
            0x200B, // ZERO WIDTH SPACE (Cf)
            0x202E, 0x2030, 0x205E, 0x2060, // WORD JOINER (Cf)
            0x2FFF, 0x3001, 0xFEFF, // ZERO WIDTH NO-BREAK SPACE (Cf)
        ];
        for &cp in &non_zs_cps {
            assert!(
                !is_zs_space(cp),
                "U+{cp:04X} は Unicode Zs 空白ではありません。"
            );
            assert_eq!(
                map_zs_to_space(cp),
                cp,
                "非 Zs コードポイント U+{cp:04X} はマッピングで変更されてはなりません。"
            );
        }

        // OpaqueString における非 ASCII 空白の ASCII 空白 (0x20) への正規化検証 (RFC 8265 Section 4.2.2)。
        #[cfg(feature = "alloc")]
        {
            // ノーブレークスペース (U+00A0)。
            assert_eq!(
                opaque_string("pass\u{00A0}word"),
                Ok(Zeroizing::new(String::from("pass word")))
            );
            // 全角スペース (U+3000)。
            assert_eq!(
                opaque_string("パスワード\u{3000}秘密"),
                Ok(Zeroizing::new(String::from("パスワード 秘密")))
            );
            // 複数種 Zs スペースの混在。
            assert_eq!(
                opaque_string("a\u{1680}b\u{2000}c\u{200A}d\u{202F}e\u{205F}f"),
                Ok(Zeroizing::new(String::from("a b c d e f")))
            );

            // RFC 8265 Section 4.2.2 参照ベクタ (rfc8265_sec4_2_non_ascii_space_nbsp)。
            let nbsp_input = [112, 97, 115, 115, 160, 119, 111, 114, 100];
            let expected_opaque = [112, 97, 115, 115, 32, 119, 111, 114, 100];
            assert_eq!(
                precis_opaque_string(&nbsp_input).as_deref(),
                Some(&expected_opaque[..])
            );
            assert_eq!(
                enforce_opaque_string_cps(&nbsp_input).unwrap(),
                expected_opaque
            );

            // 冪等性: マッピング結果への再適用が同一結果を返すことを検証。
            let normalized = opaque_string("pass\u{00A0}word\u{3000}secret").unwrap();
            assert_eq!(opaque_string(&normalized).unwrap(), normalized);
        }
    }

    #[test]
    fn test_precis_profile_dispatch() {
        let user_prof = PrecisProfile::UsernameCaseMapped;
        let opaque_prof = PrecisProfile::OpaqueString;

        // label
        assert_eq!(user_prof.label(), "UsernameCaseMapped");
        assert_eq!(opaque_prof.label(), "OpaqueString");

        // is_disallowed_cp
        assert!(user_prof.is_disallowed_cp(0x20));
        assert!(!opaque_prof.is_disallowed_cp(0x20));
        assert!(user_prof.is_disallowed_cp(0x00A0));
        assert!(!opaque_prof.is_disallowed_cp(0x00A0));
        assert!(user_prof.is_disallowed_cp(0x3000));
        assert!(!opaque_prof.is_disallowed_cp(0x3000));
        assert!(user_prof.is_disallowed_cp(0x00));
        assert!(opaque_prof.is_disallowed_cp(0x00));

        // all_allowed & find_disallowed_cp
        let with_space = [b'u' as u32, 0x20, b's' as u32];
        assert!(!user_prof.all_allowed(&with_space));
        assert!(opaque_prof.all_allowed(&with_space));
        assert_eq!(user_prof.find_disallowed_cp(&with_space), Some(0x20));
        assert_eq!(opaque_prof.find_disallowed_cp(&with_space), None);

        // enforce_cps & precis_cps & enforce_str (feature = "alloc")
        #[cfg(feature = "alloc")]
        {
            let input_cps = [85, 83, 69, 82]; // "USER"
            assert_eq!(
                user_prof.enforce_cps(&input_cps),
                enforce_username_case_mapped_cps(&input_cps)
            );
            assert_eq!(
                opaque_prof.enforce_cps(&input_cps),
                enforce_opaque_string_cps(&input_cps)
            );
            assert_eq!(
                user_prof.precis_cps(&input_cps),
                precis_username_case_mapped(&input_cps)
            );
            assert_eq!(
                opaque_prof.precis_cps(&input_cps),
                precis_opaque_string(&input_cps)
            );

            assert_eq!(user_prof.enforce_str("User"), username_case_mapped("User"));
            assert_eq!(opaque_prof.enforce_str("User"), opaque_string("User"));
            assert_eq!(
                user_prof.enforce_str("user name"),
                Err(PrecisError::DisallowedCodePoint(0x0020))
            );
            assert_eq!(
                user_prof.enforce_str("user\u{00A0}name"),
                Err(PrecisError::DisallowedCodePoint(0x00A0))
            );
            // 全角の空白は、幅の写像で ASCII の空白になってから禁止される。
            assert_eq!(
                user_prof.enforce_str("user\u{3000}name"),
                Err(PrecisError::DisallowedCodePoint(0x0020))
            );
            assert_eq!(
                user_prof.enforce_str("admin\u{00A0}"),
                Err(PrecisError::DisallowedCodePoint(0x00A0))
            );
            assert_eq!(
                opaque_prof.enforce_str("user name"),
                Ok(Zeroizing::new(alloc::string::String::from("user name")))
            );
            assert_eq!(
                opaque_prof.enforce_str("user\u{00A0}name"),
                Ok(Zeroizing::new(alloc::string::String::from("user name")))
            );
            assert_eq!(
                opaque_prof.enforce_str("user\u{3000}name"),
                Ok(Zeroizing::new(alloc::string::String::from("user name")))
            );

            assert_eq!(
                user_prof.enforce_str_secret("User").unwrap().as_slice(),
                b"user"
            );
            assert_eq!(
                opaque_prof.enforce_str_secret("User").unwrap().as_slice(),
                b"User"
            );
            assert_eq!(
                user_prof.enforce_str_secret("user name").unwrap_err(),
                PrecisError::DisallowedCodePoint(0x0020)
            );
            assert_eq!(
                opaque_prof
                    .enforce_str_secret("user name")
                    .unwrap()
                    .as_slice(),
                b"user name"
            );
        }
    }

    /// `OpaqueString` は完全な NFC を適用する。合成済みの入力と分解された入力は同じ結果になる。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_opaque_string_applies_full_nfc() {
        let cases = [
            ("かなと結合濁点", "\u{304b}\u{3099}", "\u{304c}"),
            ("オングストローム記号", "\u{212b}", "\u{00c5}"),
            ("ケルビン記号", "\u{212a}", "K"),
            ("合成の除外", "\u{0958}", "\u{0915}\u{093c}"),
            (
                "並べ替えてから合成",
                "a\u{0301}\u{0323}",
                "\u{1ea1}\u{0301}",
            ),
            ("空白の置換の後の結合文字", "\u{3000}\u{0301}", " \u{0301}"),
            // U+2000 は NFC で U+2002 に分解されるが、その前に ASCII の空白へ置き換える。
            ("分解を持つ Zs の文字", "\u{2000}", " "),
            (
                "分解を持つ Zs の文字の後の結合文字",
                "\u{2001}\u{0301}",
                " \u{0301}",
            ),
            // UTF-8 の 1 バイトあたりの分解後の文字数が最大 (1.5) になる文字の連続。
            (
                "分解で最も伸びる文字の連続",
                "\u{01d5}\u{01d5}\u{01d5}\u{01d5}",
                "\u{01d5}\u{01d5}\u{01d5}\u{01d5}",
            ),
            (
                "分解で 4 文字に伸びる文字の連続",
                "\u{1f82}\u{1f82}\u{1f82}",
                "\u{1f82}\u{1f82}\u{1f82}",
            ),
            ("ハングル字母", "\u{1100}\u{1161}\u{11a8}", "\u{ac01}"),
        ];
        for (name, input, expected) in cases {
            assert_eq!(
                opaque_string(input).as_deref().map(String::as_str),
                Ok(expected),
                "{name}の opaque_string に失敗。"
            );
            assert_eq!(
                opaque_string_secret(input).map(|secret| secret.as_slice().to_vec()),
                Ok(expected.as_bytes().to_vec()),
                "{name}の opaque_string_secret に失敗。"
            );
            let cps: Vec<u32> = input.chars().map(|ch| ch as u32).collect();
            let expected_cps: Vec<u32> = expected.chars().map(|ch| ch as u32).collect();
            assert_eq!(
                enforce_opaque_string_cps(&cps),
                Ok(expected_cps),
                "{name}の enforce_opaque_string_cps に失敗。"
            );
        }
    }

    /// `OpaqueString` の禁止文字の検査は、NFC の後に行う。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_opaque_string_rejects_after_full_nfc() {
        let cases: [(&str, &str, u32); 3] = [
            ("合成の後の制御文字", "\u{304b}\u{3099}\u{0000}", 0x0000),
            ("結合文字の前の私用領域", "\u{e000}\u{0301}", 0xE000),
            ("分解される文字の後の改行", "\u{212b}\n", 0x000A),
        ];
        for (name, input, code_point) in cases {
            assert_eq!(
                opaque_string(input),
                Err(PrecisError::DisallowedCodePoint(code_point)),
                "{name}の拒否に失敗。"
            );
            assert_eq!(
                opaque_string_secret(input).map(|secret| secret.as_slice().to_vec()),
                Err(PrecisError::DisallowedCodePoint(code_point)),
                "{name}の opaque_string_secret での拒否に失敗。"
            );
        }
        assert_eq!(
            enforce_opaque_string_cps(&[0x0061, 0x0301, 0xD800]),
            Err(PrecisError::DisallowedCodePoint(0xD800)),
            "サロゲートの拒否に失敗。"
        );
    }

    /// `UsernameCaseMapped` は、幅の写像、小文字化、完全な NFC の順に適用する。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_username_case_mapped_applies_width_mapping_lowercase_and_full_nfc() {
        let cases = [
            (
                "全角の英字",
                "\u{FF21}\u{FF2C}\u{FF29}\u{FF23}\u{FF25}",
                "alice",
            ),
            ("全角の数字と記号", "\u{FF11}\u{FF3F}\u{FF52}", "1_r"),
            (
                "半角カナの濁点は直前の文字と合成する",
                "\u{FF76}\u{FF9E}",
                "\u{30AC}",
            ),
            (
                "半角カナの半濁点は直前の文字と合成する",
                "\u{FF8A}\u{FF9F}",
                "\u{30D1}",
            ),
            ("かなと結合濁点は合成する", "\u{304B}\u{3099}", "\u{304C}"),
            ("合成済みのかなはそのまま", "\u{304C}", "\u{304C}"),
            ("ケルビン記号は小文字の k になる", "\u{212A}", "k"),
            ("オーム記号は小文字のオメガになる", "\u{2126}", "\u{03C9}"),
            (
                "オングストローム記号は小文字の å になる",
                "\u{212B}",
                "\u{00E5}",
            ),
            (
                "Latin Extended-A の大文字",
                "\u{0100}\u{0178}",
                "\u{0101}\u{00FF}",
            ),
            ("アルメニア文字の大文字", "\u{0531}", "\u{0561}"),
            ("ジョージア文字の大文字", "\u{1C90}", "\u{10D0}"),
            ("補助面の大文字", "\u{10400}", "\u{10428}"),
            ("ドット付きの大文字 I は i になる", "\u{0130}", "i"),
            ("タイトルケースの文字", "\u{01C5}", "\u{01C6}"),
            ("モデルの範囲の合成", "A\u{0308}", "\u{00E4}"),
            ("モデルの範囲外の合成", "a\u{0306}", "\u{0103}"),
            ("結合文字の並べ替えと合成", "a\u{0323}\u{0302}", "\u{1EAD}"),
        ];
        for (name, input, expected) in cases {
            assert_eq!(
                username_case_mapped(input).as_deref().map(String::as_str),
                Ok(expected),
                "{name}の username_case_mapped に失敗。"
            );
            let cps: Vec<u32> = input.chars().map(|ch| ch as u32).collect();
            let expected_cps: Vec<u32> = expected.chars().map(|ch| ch as u32).collect();
            assert_eq!(
                precis_username_case_mapped(&cps),
                Some(expected_cps),
                "{name}の precis_username_case_mapped に失敗。"
            );
            assert_eq!(
                username_case_mapped_secret(input)
                    .as_ref()
                    .map(SecretVec::as_slice),
                Ok(expected.as_bytes()),
                "{name}の username_case_mapped_secret に失敗。"
            );
        }
    }

    /// 全角の空白は、幅の写像で ASCII の空白になり、禁止される。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_username_case_mapped_rejects_space_after_width_mapping() {
        assert_eq!(
            username_case_mapped("a\u{3000}b").err(),
            Some(PrecisError::DisallowedCodePoint(0x0020))
        );
        assert_eq!(
            username_case_mapped("\u{3000}"),
            Err(PrecisError::DisallowedCodePoint(0x0020))
        );
    }

    /// 入力の表し方 (全角と半角、大文字と小文字、合成済みと分解) が違っても、結果は 1 つになる。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_username_case_mapped_unifies_equivalent_inputs() {
        let groups: [&[&str]; 3] = [
            &[
                "alice",
                "ALICE",
                "Alice",
                "\u{FF21}\u{FF4C}\u{FF49}\u{FF43}\u{FF45}",
            ],
            &[
                "\u{00E9}",
                "\u{00C9}",
                "e\u{0301}",
                "E\u{0301}",
                "\u{FF25}\u{0301}",
            ],
            &["\u{30AC}", "\u{30AB}\u{3099}", "\u{FF76}\u{FF9E}"],
        ];
        for group in groups {
            let first = username_case_mapped(group[0]);
            assert!(first.is_ok(), "{:?} の正準化に失敗。", group[0]);
            for input in group {
                assert_eq!(
                    username_case_mapped(input),
                    first,
                    "{input:?} の正準化結果の一致に失敗。"
                );
            }
        }
    }

    /// 繰り返しの検査のために、各コードポイントに 1 を足す、安定しない作業用の適用を作る。
    #[cfg(feature = "alloc")]
    fn increment_pass(cps: &[u32]) -> nfc::NfcBuffer {
        nfc::normalize_to_buffer(cps.iter().map(|&cp| cp + 1), cps.len())
    }

    /// 入力をそのまま返す、安定した作業用の適用を作る。
    #[cfg(feature = "alloc")]
    fn identity_pass(cps: &[u32]) -> nfc::NfcBuffer {
        nfc::normalize_to_buffer(cps.iter().copied(), cps.len())
    }

    /// 最初の適用の後、最大 3 回の再適用で結果が変わらなければ、その結果を返す。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_enforce_until_stable_accepts_up_to_three_reapplications() {
        for changing_passes in 0..=2usize {
            let first = identity_pass(&[0x61]);
            let mut calls = 0usize;
            let result = enforce_until_stable(first, |cps| {
                calls += 1;
                if calls <= changing_passes {
                    increment_pass(cps)
                } else {
                    identity_pass(cps)
                }
            });
            let expected = 0x61 + changing_passes as u32;
            assert_eq!(
                result.as_ref().map(|buffer| buffer.as_slice()),
                Ok([expected].as_slice()),
                "{changing_passes} 回の変化の後の安定の受理に失敗。"
            );
            assert_eq!(
                calls,
                changing_passes + 1,
                "{changing_passes} 回の変化の後の再適用の回数の確認に失敗。"
            );
        }
    }

    /// 3 回の再適用の後も結果が変わり続ける場合は、拒否する。
    #[cfg(feature = "alloc")]
    #[test]
    fn test_enforce_until_stable_rejects_unstable_result() {
        let first = identity_pass(&[0x61]);
        let mut calls = 0usize;
        let result = enforce_until_stable(first, |cps| {
            calls += 1;
            increment_pass(cps)
        });
        assert_eq!(result.err(), Some(PrecisError::UnstableNormalization));
        assert_eq!(calls, 3, "再適用の回数の上限の確認に失敗。");
    }

    /// 幅の写像、小文字化、合成、分解、並べ替えが起きやすい、`UsernameCaseMapped` の入力の候補。
    #[cfg(feature = "alloc")]
    const USERNAME_MAPPING_CANDIDATES: [u32; 30] = [
        0x0041, 0x0061, 0x0130, 0x01C5, 0x0300, 0x0301, 0x0302, 0x0323, 0x0344, 0x0345, 0x0958,
        0x1100, 0x1161, 0x11A8, 0x1E9E, 0x1F82, 0x2126, 0x212A, 0x212B, 0x304B, 0x3099, 0x309A,
        0xAC00, 0xFB2C, 0xFF21, 0xFF41, 0xFF76, 0xFF9E, 0xFF9F, 0x03A3,
    ];

    /// モデルの範囲の入力を作る単位 (1 つ以上のコードポイント) の一覧を返す。
    ///
    /// ASCII の英数字、ラテン 1 の文字、ギリシャ文字とキリル文字 (結合文字は付けない)、
    /// モデルが合成する組 (ラテン文字と結合文字の 1 組)、ハングルの字母を含む。
    #[cfg(feature = "alloc")]
    fn model_range_units() -> Vec<Vec<u32>> {
        let mut units: Vec<Vec<u32>> = Vec::new();
        for cp in (0x30..=0x39).chain(0x41..=0x5A).chain(0x61..=0x7A) {
            units.push(alloc::vec![cp]);
        }
        for cp in (0xC0..=0xFF).filter(|&cp| cp != 0xD7 && cp != 0xF7) {
            units.push(alloc::vec![cp]);
        }
        for cp in (0x391..=0x3A9)
            .filter(|&cp| cp != 0x3A2)
            .chain(0x3B1..=0x3C9)
            .filter(|&cp| cp != 0x3C2)
            .chain(0x410..=0x44F)
        {
            units.push(alloc::vec![cp]);
        }
        for base in (0x41..=0x5A).chain(0x61..=0x7A) {
            for mark in [0x300, 0x301, 0x302, 0x303, 0x308, 0x30A, 0x327] {
                if compose_pair(base, mark).is_some() {
                    units.push(alloc::vec![base, mark]);
                }
            }
        }
        for cp in (HANGUL_L_BASE..=HANGUL_L_END)
            .chain(HANGUL_V_BASE..=HANGUL_V_END)
            .chain(HANGUL_T_START..=HANGUL_T_END)
        {
            units.push(alloc::vec![cp]);
        }
        units
    }

    /// 分解・合成・並べ替え・`Zs` の置換が起きやすい、`OpaqueString` で許される文字の候補。
    #[cfg(feature = "alloc")]
    const OPAQUE_NFC_CANDIDATES: [u32; 26] = [
        0x0020, 0x0041, 0x0061, 0x00A0, 0x00C5, 0x01D5, 0x0300, 0x0301, 0x0308, 0x0323, 0x0344,
        0x0345, 0x0958, 0x1100, 0x1161, 0x11A8, 0x1F82, 0x2000, 0x2001, 0x202F, 0x212B, 0x3000,
        0x304B, 0x3099, 0xAC00, 0xFB2C,
    ];

    proptest! {
        /// `OpaqueString` の結果は、`Zs` を空白に置換してから完全な NFC を行った値に等しく、
        /// 文字列の経路とコードポイント列の経路で一致する。
        #[cfg(feature = "alloc")]
        #[test]
        fn prop_opaque_string_matches_full_nfc(
            picks in proptest::collection::vec(0usize..OPAQUE_NFC_CANDIDATES.len(), 1..32)
        ) {
            let cps: Vec<u32> = picks.iter().map(|&index| OPAQUE_NFC_CANDIDATES[index]).collect();
            let mapped: Vec<u32> = cps.iter().map(|&cp| map_zs_to_space(cp)).collect();
            let expected = crate::nfc::to_nfc(&mapped);

            let normalized = precis_opaque_string(&cps);
            prop_assert_eq!(normalized.as_deref(), Some(expected.as_slice()));
            prop_assert!(expected.len() <= cps.len().saturating_mul(3));
            prop_assert!(all_opaque_allowed(&expected));
            let re_normalized = precis_opaque_string(&expected);
            prop_assert_eq!(re_normalized.as_deref(), Some(expected.as_slice()));

            let input: String = cps.iter().map(|&cp| char::from_u32(cp).unwrap()).collect();
            let expected_str: String = expected.iter().map(|&cp| char::from_u32(cp).unwrap()).collect();
            let string_result = opaque_string(&input);
            prop_assert_eq!(
                string_result.as_deref().map(String::as_str),
                Ok(expected_str.as_str())
            );
            let secret_result = opaque_string_secret(&input).map(|secret| secret.as_slice().to_vec());
            prop_assert_eq!(secret_result, Ok(expected_str.into_bytes()));
        }

        #[test]
        fn prop_case_fold_idempotent_and_preserves_allowed(cp in 0u32..=0x12_0000u32) {
            let folded = precis_fold_cp(cp);
            prop_assert_eq!(precis_fold_cp(folded), folded);
            if !is_disallowed_cp(cp) {
                prop_assert!(!is_disallowed_cp(folded));
            }
        }

        #[test]
        fn prop_opaque_disallowed_implies_disallowed(cp in 0u32..=0x12_0000u32) {
            if is_opaque_disallowed_cp(cp) {
                prop_assert!(is_disallowed_cp(cp));
            }
            if is_zs_space(cp) {
                prop_assert!(!is_opaque_disallowed_cp(cp));
                prop_assert!(is_disallowed_cp(cp));
            }
        }

        #[cfg(feature = "alloc")]
        #[test]
        fn prop_username_case_mapped_invariants(cps in proptest::collection::vec(0u32..=0x12_0000u32, 0..64)) {
            if let Some(normalized) = precis_username_case_mapped(&cps) {
                prop_assert!(!normalized.is_empty());
                // 完全な NFC は単独の分解で伸びうる。UAX #15 の上限は入力の 3 倍である。
                prop_assert!(normalized.len() <= cps.len().saturating_mul(3));
                prop_assert!(all_allowed(&normalized));
                let re_normalized = precis_username_case_mapped(&normalized);
                prop_assert_eq!(re_normalized.as_deref(), Some(normalized.as_slice()));
            }
        }

        /// 幅の写像、小文字化、合成、分解、並べ替えが絡む文字の組み合わせでも、
        /// 結果は安定し (拒否されず)、もう一度適用しても変わらない。
        #[cfg(feature = "alloc")]
        #[test]
        fn prop_username_case_mapped_is_stable_on_mapping_candidates(
            indices in proptest::collection::vec(0usize..USERNAME_MAPPING_CANDIDATES.len(), 1..12)
        ) {
            let cps: Vec<u32> = indices.iter().map(|&index| USERNAME_MAPPING_CANDIDATES[index]).collect();
            match enforce_username_case_mapped_cps(&cps) {
                Ok(normalized) => {
                    prop_assert_eq!(
                        enforce_username_case_mapped_cps(&normalized),
                        Ok(normalized.clone())
                    );
                }
                Err(error) => prop_assert_ne!(error, PrecisError::UnstableNormalization),
            }
        }

        /// モデルの範囲の入力では、`UsernameCaseMapped` の結果が `PrecisProfile.v` のモデルと一致する。
        ///
        /// 範囲は、モデルが写す大文字、モデルが合成する組 (ラテン文字と結合文字、ハングルの字母) に限る。
        #[cfg(feature = "alloc")]
        #[test]
        fn prop_username_case_mapped_agrees_with_bounded_model_in_model_range(
            indices in proptest::collection::vec(0usize..4096, 1..12)
        ) {
            let units = model_range_units();
            let cps: Vec<u32> = indices
                .iter()
                .flat_map(|&index| units[index % units.len()].iter().copied())
                .collect();
            let folded = precis_fold_string(&cps);
            let composed = precis_nfc_normalize(&folded);
            let expected = all_allowed(&composed).then_some(composed);
            prop_assert_eq!(enforce_username_case_mapped_cps(&cps).ok(), expected);
        }

        #[cfg(feature = "alloc")]
        #[test]
        fn prop_opaque_string_invariants(cps in proptest::collection::vec(0u32..=0x12_0000u32, 0..64)) {
            if let Some(normalized) = precis_opaque_string(&cps) {
                prop_assert!(!normalized.is_empty());
                // 完全な NFC は単独の分解や合成の除外で伸びうる。UAX #15 の上限は入力の 3 倍である。
                prop_assert!(normalized.len() <= cps.len().saturating_mul(3));
                prop_assert!(all_opaque_allowed(&normalized));
                let re_normalized = precis_opaque_string(&normalized);
                prop_assert_eq!(re_normalized.as_deref(), Some(normalized.as_slice()));
            }
        }

        #[cfg(feature = "alloc")]
        #[test]
        fn prop_username_case_mapped_str_idempotent(input in "\\PC{0,48}") {
            if let Ok(normalized) = username_case_mapped(&input) {
                prop_assert!(!normalized.is_empty());
                prop_assert_eq!(username_case_mapped(&normalized), Ok(normalized.clone()));
            }
        }

        #[cfg(feature = "alloc")]
        #[test]
        fn prop_opaque_string_str_idempotent(input in "\\PC{0,48}") {
            if let Ok(normalized) = opaque_string(&input) {
                prop_assert!(!normalized.is_empty());
                prop_assert_eq!(opaque_string(&normalized), Ok(normalized.clone()));
            }
        }
    }
}
