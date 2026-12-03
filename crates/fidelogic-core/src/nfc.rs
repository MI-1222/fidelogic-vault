//! # Unicode 正規化形式 C (`nfc`)
//!
//! UAX #15 (Unicode Normalization Forms) の正規化形式 C (NFC) を、
//! Unicode 18.0.0 の文字データベースから生成した表で行う。
//! PRECIS の `OpaqueString` プロファイル (パスワード) と、`UsernameCaseMapped` プロファイル (ユーザー名) の正規化に使う。
//!
//! ## Overview
//!
//! 処理は、UAX #15 の定義どおり次の 3 段である。
//!
//! 1. 正準分解: 各文字を完全に正準分解する。ハングル音節は計算で分解する。
//! 2. 正準順序付け: 正準結合クラスが 0 でない文字の連続を、クラスの昇順に安定に並べ替える。
//! 3. 正準合成: 遮られていない文字の組を、一次合成文字に置き換える。
//!
//! ## Tables
//!
//! 表 (`nfc/tables.rs`) は、`UnicodeData.txt` と `DerivedNormalizationProps.txt` から、
//! `scripts/gen_nfc_tables.py` が生成する。手では編集しない。
//! 表の正しさは形式検証の対象外であり、信頼の境界である。
//! Unicode が配布する `NormalizationTest.txt` との照合 (`tests/nfc_conformance.rs`) で確かめる。
//!
//! ## Formal Verification
//!
//! `proofs/Theories/PrecisProfile.v` の `precis_nfc_normalize` は、合成の対象を一部の組に限った有界なモデルである。
//! このモジュールの NFC はそのモデルより広く、モデルの定理はこのモジュールを裏付けない。
//! モデルと同じ有界な合成 ([`crate::precis::PrecisNfcIter`]) は、どちらのプロファイルの正準化にも使わない。
//!
//! ## Compatibility
//!
//! NFC の結果はパスワードの鍵導出の入力になるため、結果が変わると作成済みの Vault を解錠できなくなる。
//! Unicode の正規化の安定性の方針により、割り当て済みの文字の正規化は版を上げても変わらない。
//! 一方、Unicode 18.0.0 で未割り当てのコードポイントは、分解を持たず結合クラス 0 の文字として扱う。
//! 表の版を上げると、後の版で割り当てられた文字を含む入力の結果が変わりうる。
//!
//! ## Secrets
//!
//! 正規化の作業領域は、再割り当てのときと破棄のときに消去する。
//! [`to_nfc`] の戻り値の [`alloc::vec::Vec`] は消去されない。
//! 秘密には、[`crate::precis::PrecisProfile::enforce_str_secret`] などの PRECIS の関数を使う。

mod tables;

use crate::precis::{compose_hangul_syllable, compose_hangul_trailing};
use tables::{CANONICAL_DECOMPOSITIONS, COMBINING_CLASS_BOUNDARIES, PRIMARY_COMPOSITES};

/// 表の元にした Unicode の版 (メジャー、マイナー、パッチ)。
pub const UNICODE_VERSION: (u8, u8, u8) = tables::UNICODE_VERSION;

/// Unicode のコードポイントの最大値。
const MAX_CODE_POINT: u32 = 0x10_FFFF;

/// 分解の表の 1 項目で、1 つのコードポイントに使うビット幅。
const CODE_POINT_BITS: u32 = 21;

/// 分解の表の 1 項目から、1 つのコードポイントを取り出すマスク。
const CODE_POINT_MASK: u64 = (1 << CODE_POINT_BITS) - 1;

/// 正準結合クラスの表の 1 項目で、クラスの下位に置く開始位置のシフト量。
const BOUNDARY_START_SHIFT: u32 = 8;

// ハングル音節の分解と、表による 1 段の分解は、正規化 (`alloc`) だけが使う。

/// ハングル音節の先頭 (`U+AC00`)。
#[cfg(feature = "alloc")]
const HANGUL_S_BASE: u32 = 0xAC00;

/// ハングル音節の数。
#[cfg(feature = "alloc")]
const HANGUL_S_COUNT: u32 = 11_172;

/// ハングルの初声の字母の先頭 (`U+1100`)。
#[cfg(feature = "alloc")]
const HANGUL_L_BASE: u32 = 0x1100;

/// ハングルの中声の字母の先頭 (`U+1161`)。
#[cfg(feature = "alloc")]
const HANGUL_V_BASE: u32 = 0x1161;

/// ハングルの終声の字母の基点 (`U+11A7`)。この値自体は終声を持たないことを表す。
#[cfg(feature = "alloc")]
const HANGUL_T_BASE: u32 = 0x11A7;

/// 終声の数 (終声なしを含む)。
#[cfg(feature = "alloc")]
const HANGUL_T_COUNT: u32 = 28;

/// 初声 1 つあたりの音節の数 (中声の数 × 終声の数)。
#[cfg(feature = "alloc")]
const HANGUL_N_COUNT: u32 = 588;

/// コードポイントの正準結合クラス (Canonical_Combining_Class) を返す。
///
/// # Returns
///
/// `0..=254` の値。未割り当てのコードポイントと、Unicode の範囲外の値 (`0x110000` 以上) は `0`。
#[must_use]
pub fn canonical_combining_class(code_point: u32) -> u8 {
    if code_point > MAX_CODE_POINT {
        return 0;
    }
    // 開始位置が `code_point` 以下である最後の境界のクラスが、`code_point` のクラスである。
    let index = COMBINING_CLASS_BOUNDARIES
        .partition_point(|&entry| entry >> BOUNDARY_START_SHIFT <= code_point);
    index
        .checked_sub(1)
        .and_then(|last| COMBINING_CLASS_BOUNDARIES.get(last))
        .map_or(0, |&entry| (entry & 0xFF) as u8)
}

/// 分解の表の項目から、分解される文字を取り出す。
const fn entry_code_point(entry: u64) -> u32 {
    (entry >> (2 * CODE_POINT_BITS)) as u32
}

/// 分解の表の項目から、分解の 1 文字目と 2 文字目を取り出す。2 文字目が無い場合は 0。
const fn entry_mapping(entry: u64) -> (u32, u32) {
    (
        ((entry >> CODE_POINT_BITS) & CODE_POINT_MASK) as u32,
        (entry & CODE_POINT_MASK) as u32,
    )
}

/// ハングル音節を除く文字の、1 段の正準分解を返す。2 文字目が無い場合は 0。
#[cfg(feature = "alloc")]
fn decomposition_step(code_point: u32) -> Option<(u32, u32)> {
    let index = CANONICAL_DECOMPOSITIONS
        .binary_search_by_key(&code_point, |&entry| entry_code_point(entry))
        .ok()?;
    CANONICAL_DECOMPOSITIONS
        .get(index)
        .map(|&entry| entry_mapping(entry))
}

/// ハングル音節を、初声・中声・終声の字母に分解する。終声が無い場合は 3 つ目が `None`。
#[cfg(feature = "alloc")]
const fn decompose_hangul(code_point: u32) -> Option<(u32, u32, Option<u32>)> {
    if code_point < HANGUL_S_BASE || code_point >= HANGUL_S_BASE + HANGUL_S_COUNT {
        return None;
    }
    let syllable_index = code_point - HANGUL_S_BASE;
    let leading = HANGUL_L_BASE + syllable_index / HANGUL_N_COUNT;
    let vowel = HANGUL_V_BASE + (syllable_index % HANGUL_N_COUNT) / HANGUL_T_COUNT;
    let trailing_index = syllable_index % HANGUL_T_COUNT;
    let trailing = if trailing_index == 0 {
        None
    } else {
        Some(HANGUL_T_BASE + trailing_index)
    };
    Some((leading, vowel, trailing))
}

/// 2 文字を正準合成した一次合成文字を返す。
///
/// ハングルの `L + V` と `LV + T` は計算で合成する。それ以外は表を引く。
/// `Full_Composition_Exclusion` に含まれる文字には合成しない。
/// 2 文字の間に他の文字があるかどうか (遮られているか) は判定しない。
///
/// # Returns
///
/// 合成できる組なら合成した文字。できなければ `None`。
#[must_use]
pub fn compose_canonical(first: u32, second: u32) -> Option<u32> {
    if let Some(syllable) = compose_hangul_syllable(first, second) {
        return Some(syllable);
    }
    if let Some(syllable) = compose_hangul_trailing(first, second) {
        return Some(syllable);
    }
    let position = PRIMARY_COMPOSITES
        .binary_search_by(|&index| {
            // 表は生成時に検証しており、添字は常に範囲内である。範囲外なら小さい側として扱う。
            CANONICAL_DECOMPOSITIONS
                .get(usize::from(index))
                .map_or(core::cmp::Ordering::Less, |&entry| {
                    entry_mapping(entry).cmp(&(first, second))
                })
        })
        .ok()?;
    let index = PRIMARY_COMPOSITES.get(position)?;
    CANONICAL_DECOMPOSITIONS
        .get(usize::from(*index))
        .map(|&entry| entry_code_point(entry))
}

/// NFC の作業領域。
///
/// 再割り当てのときは旧領域を消去してから解放し、破棄のときは全容量を消去する。
/// 標準の `Vec::push` による拡張は旧領域を消去しないため、拡張は [`Self::push`] だけで行う。
#[cfg(feature = "alloc")]
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct NfcBuffer {
    words: alloc::vec::Vec<u32>,
}

#[cfg(feature = "alloc")]
impl NfcBuffer {
    /// 最初の容量を指定して空の作業領域を作る。
    fn with_capacity(capacity: usize) -> Self {
        Self {
            words: alloc::vec::Vec::with_capacity(capacity),
        }
    }

    /// 末尾に 1 文字を足す。容量が足りなければ、旧領域を消去してから広げる。
    fn push(&mut self, code_point: u32) {
        if self.words.len() == self.words.capacity() {
            let new_capacity = self.words.capacity().saturating_mul(2).max(8);
            let mut grown = alloc::vec::Vec::with_capacity(new_capacity);
            grown.extend_from_slice(&self.words);
            let mut old = core::mem::replace(&mut self.words, grown);
            zeroize::Zeroize::zeroize(&mut old);
        }
        self.words.push(code_point);
    }

    /// 正規化したコードポイント列を返す。
    pub(crate) fn as_slice(&self) -> &[u32] {
        &self.words
    }

    /// 文字を完全に正準分解して末尾に足す。
    ///
    /// 分解の入れ子は表の最大の深さで打ち切る。表が正しければ、打ち切りは起きない。
    fn push_decomposition(&mut self, code_point: u32, depth: usize) {
        if let Some((leading, vowel, trailing)) = decompose_hangul(code_point) {
            self.push(leading);
            self.push(vowel);
            if let Some(trailing) = trailing {
                self.push(trailing);
            }
            return;
        }
        match decomposition_step(code_point) {
            Some((first, second)) if depth < tables::MAX_DECOMPOSITION_DEPTH => {
                self.push_decomposition(first, depth + 1);
                if second != 0 {
                    self.push_decomposition(second, depth + 1);
                }
            }
            _ => self.push(code_point),
        }
    }

    /// 結合クラスが 0 でない文字の連続を、クラスの昇順に安定に並べ替える (正準順序付け)。
    ///
    /// 作業領域を増やさないよう、挿入ソートで行う。
    fn reorder(&mut self) {
        for index in 1..self.words.len() {
            let Some(&current) = self.words.get(index) else {
                break;
            };
            let class = canonical_combining_class(current);
            if class == 0 {
                continue;
            }
            let mut position = index;
            // 直前の文字のクラスが大きい間だけ前へ動かす。クラス 0 の文字は越えない。
            while let Some(&previous) = position.checked_sub(1).and_then(|p| self.words.get(p)) {
                if canonical_combining_class(previous) <= class {
                    break;
                }
                self.words.swap(position - 1, position);
                position -= 1;
            }
        }
    }

    /// 正準合成を同じ領域の中で行い、合成で空いた末尾を消去して切り詰める。
    fn compose(&mut self) {
        let Some(&first) = self.words.first() else {
            return;
        };
        // UAX #15 の正準合成の手順に従う。`last_class` は、直前に残した文字のクラスである。
        // 先頭が開始文字でない間は、合成の相手が無いことを 256 で表す。
        let mut starter_position = 0;
        let mut last_class: u16 = if canonical_combining_class(first) == 0 {
            0
        } else {
            256
        };
        let mut write = 1;
        for read in 1..self.words.len() {
            let Some(&current) = self.words.get(read) else {
                break;
            };
            let class = u16::from(canonical_combining_class(current));
            let not_blocked = last_class == 0 || last_class < class;
            let composite = if not_blocked {
                self.words
                    .get(starter_position)
                    .and_then(|&starter| compose_canonical(starter, current))
            } else {
                None
            };
            if let Some(composite) = composite {
                if let Some(starter) = self.words.get_mut(starter_position) {
                    *starter = composite;
                }
            } else {
                if class == 0 {
                    starter_position = write;
                }
                last_class = class;
                if let Some(slot) = self.words.get_mut(write) {
                    *slot = current;
                }
                write += 1;
            }
        }
        if let Some(tail) = self.words.get_mut(write..) {
            crate::volatile_zeroize_words(tail);
        }
        self.words.truncate(write);
    }
}

/// コードポイント列を NFC に正規化し、消去される作業領域に入れて返す。
///
/// `capacity` は作業領域の最初の容量である。足りない場合は、旧領域を消去しながら広げる。
#[cfg(feature = "alloc")]
pub(crate) fn normalize_to_buffer<I>(code_points: I, capacity: usize) -> NfcBuffer
where
    I: Iterator<Item = u32>,
{
    let mut buffer = NfcBuffer::with_capacity(capacity);
    for code_point in code_points {
        buffer.push_decomposition(code_point, 0);
    }
    buffer.reorder();
    buffer.compose();
    buffer
}

/// コードポイント列を NFC に正規化する。
///
/// 入力は Unicode のスカラー値でなくてもよい。サロゲートと `0x110000` 以上の値は、
/// 分解を持たず結合クラス 0 の文字として、そのまま出力する。
///
/// # Returns
///
/// 正規化したコードポイント列。消去されない [`alloc::vec::Vec`] で返すため、秘密に使わない。
///
/// # Examples
///
/// ```
/// use fidelogic_core::nfc::to_nfc;
///
/// // 「か」と結合濁点は「が」になる。
/// assert_eq!(to_nfc(&[0x304B, 0x3099]), [0x304C]);
/// // オングストローム記号は、ラテン文字の「Å」になる。
/// assert_eq!(to_nfc(&[0x212B]), [0x00C5]);
/// ```
#[cfg(feature = "alloc")]
#[must_use]
pub fn to_nfc(code_points: &[u32]) -> alloc::vec::Vec<u32> {
    let mut buffer = normalize_to_buffer(code_points.iter().copied(), code_points.len());
    core::mem::take(&mut buffer.words)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "alloc")]
    use super::to_nfc;
    use super::{UNICODE_VERSION, canonical_combining_class, compose_canonical};
    #[cfg(feature = "alloc")]
    use alloc::vec::Vec;

    #[test]
    fn test_unicode_version() {
        assert_eq!(UNICODE_VERSION, (18, 0, 0), "表の版の確認に失敗。");
    }

    #[test]
    fn test_canonical_combining_class() {
        let cases: [(&str, u32, u8); 14] = [
            ("ASCII の英字", 0x0041, 0),
            ("結合文字の範囲の直前", 0x02FF, 0),
            ("結合アキュート", 0x0301, 230),
            ("結合下点", 0x0323, 220),
            ("重ね書きのチルダ", 0x0334, 1),
            ("結合文字の範囲の末尾", 0x036F, 230),
            ("結合文字の範囲の直後", 0x0370, 0),
            ("ギリシャ語の結合イオタ", 0x0345, 240),
            ("ヘブライ語のシェヴァ", 0x05B0, 10),
            ("結合濁点", 0x3099, 8),
            ("未割り当て", 0x0378, 0),
            ("サロゲート", 0xD800, 0),
            ("Unicode の最大値", 0x10_FFFF, 0),
            ("Unicode の範囲外", 0x11_0000, 0),
        ];
        for (name, code_point, expected) in cases {
            assert_eq!(
                canonical_combining_class(code_point),
                expected,
                "{name} (U+{code_point:04X}) の結合クラスの確認に失敗。"
            );
        }
        assert_eq!(
            canonical_combining_class(u32::MAX),
            0,
            "u32 の最大値の結合クラスの確認に失敗。"
        );
    }

    #[test]
    fn test_compose_canonical_composes() {
        let cases: [(&str, u32, u32, u32); 7] = [
            ("ラテン文字とアキュート", 0x0065, 0x0301, 0x00E9),
            ("かなと結合濁点", 0x304B, 0x3099, 0x304C),
            ("ハングルの L + V", 0x1100, 0x1161, 0xAC00),
            ("ハングルの LV + T", 0xAC00, 0x11A8, 0xAC01),
            ("ハングルの最後の LV + T", 0xD788, 0x11C2, 0xD7A3),
            ("オリヤー文字の 2 つの基底文字", 0x0B47, 0x0B3E, 0x0B4B),
            ("基本多言語面の外", 0x1_1099, 0x1_10BA, 0x1_109A),
        ];
        for (name, first, second, expected) in cases {
            assert_eq!(
                compose_canonical(first, second),
                Some(expected),
                "{name}の合成に失敗。"
            );
        }
    }

    #[test]
    fn test_compose_canonical_rejects() {
        let cases: [(&str, u32, u32); 9] = [
            ("合成の除外 (U+0958)", 0x0915, 0x093C),
            ("非開始文字への分解 (U+0344)", 0x0308, 0x0301),
            ("合成の除外 (U+1D15E)", 0x1_D157, 0x1_D165),
            ("ハングルの LVT + T", 0xAC01, 0x11A8),
            ("ハングルの T の基点", 0xAC00, 0x11A7),
            ("ハングルの V + L", 0x1161, 0x1100),
            ("基底文字どうし", 0x0041, 0x0041),
            ("順序が逆", 0x0301, 0x0065),
            ("Unicode の範囲外", 0x11_0000, 0x0301),
        ];
        for (name, first, second) in cases {
            assert_eq!(
                compose_canonical(first, second),
                None,
                "{name}を合成しないことの確認に失敗。"
            );
        }
    }

    #[cfg(feature = "alloc")]
    fn assert_nfc_cases(cases: &[(&str, &[u32], &[u32])]) {
        for &(name, input, expected) in cases {
            assert_eq!(to_nfc(input), expected, "{name}の正規化に失敗。");
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_to_nfc_composes_and_decomposes() {
        assert_nfc_cases(&[
            ("ASCII", &[0x61, 0x62, 0x63], &[0x61, 0x62, 0x63]),
            ("ラテン文字とアキュート", &[0x65, 0x0301], &[0x00E9]),
            ("合成済みのラテン文字", &[0x00E9], &[0x00E9]),
            ("かなと結合濁点", &[0x304B, 0x3099], &[0x304C]),
            ("合成済みのかな", &[0x304C], &[0x304C]),
            ("単独の分解 (オングストローム記号)", &[0x212B], &[0x00C5]),
            ("単独の分解 (オーム記号)", &[0x2126], &[0x03A9]),
            ("単独の分解 (ケルビン記号)", &[0x212A], &[0x004B]),
            ("合成の除外", &[0x0958], &[0x0915, 0x093C]),
            ("非開始文字への分解", &[0x0344], &[0x0308, 0x0301]),
            ("2 段の分解からの合成", &[0x73, 0x0307, 0x0323], &[0x1E69]),
            (
                "4 文字への分解からの合成",
                &[0x03B1, 0x0313, 0x0300, 0x0345],
                &[0x1F82],
            ),
            ("4 文字に分解される合成済みの文字", &[0x1F82], &[0x1F82]),
            ("基本多言語面の外の合成", &[0x1_1099, 0x1_10BA], &[0x1_109A]),
            (
                "基本多言語面の外の合成の除外",
                &[0x1_D15E],
                &[0x1_D157, 0x1_D165],
            ),
        ]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_to_nfc_hangul() {
        assert_nfc_cases(&[
            ("L + V + T", &[0x1100, 0x1161, 0x11A8], &[0xAC01]),
            ("LV + T", &[0xAC00, 0x11A8], &[0xAC01]),
            ("合成済みの LVT", &[0xAC01], &[0xAC01]),
            ("LV の後の L", &[0x1100, 0x1161, 0x1100], &[0xAC00, 0x1100]),
            (
                "LVT の後の T",
                &[0x1100, 0x1161, 0x11A8, 0x11A8],
                &[0xAC01, 0x11A8],
            ),
            ("T の基点", &[0xAC00, 0x11A7], &[0xAC00, 0x11A7]),
        ]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_to_nfc_canonical_order_and_blocking() {
        assert_nfc_cases(&[
            (
                "並べ替えてから合成",
                &[0x61, 0x0301, 0x0323],
                &[0x1EA1, 0x0301],
            ),
            (
                "同じクラスの 2 つ目は遮られる",
                &[0x61, 0x0301, 0x0301],
                &[0x00E1, 0x0301],
            ),
            (
                "同じクラスの文字に遮られる",
                &[0x61, 0x0305, 0x0301],
                &[0x61, 0x0305, 0x0301],
            ),
            ("先頭の非開始文字", &[0x0301, 0x61], &[0x0301, 0x61]),
            ("開始文字どうしの合成", &[0x0B47, 0x0B3E], &[0x0B4B]),
        ]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_to_nfc_boundaries() {
        assert_nfc_cases(&[
            ("空", &[], &[]),
            (
                "サロゲートの後の結合文字",
                &[0xD800, 0x0301],
                &[0xD800, 0x0301],
            ),
            (
                "範囲外の値の後の結合文字",
                &[0x11_0000, 0x0301],
                &[0x11_0000, 0x0301],
            ),
            ("u32 の最大値", &[u32::MAX], &[u32::MAX]),
            (
                "私用領域の後の結合文字",
                &[0xE000, 0x0301],
                &[0xE000, 0x0301],
            ),
            (
                "未割り当ての後の結合文字",
                &[0x0378, 0x0301],
                &[0x0378, 0x0301],
            ),
        ]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_to_nfc_long_inputs() {
        // 分解で入力の 4 倍に伸びる場合も、作業領域の拡張を経て正しく合成し直す。
        let expanding = [0x1F82u32; 64];
        assert_eq!(
            to_nfc(&expanding),
            expanding,
            "分解で伸びる入力の正規化に失敗。"
        );

        // 結合文字が長く続く場合は、先頭の 1 つだけが基底文字と合成される。
        let mut marks = Vec::from([0x61u32]);
        marks.extend([0x0301u32; 100]);
        let mut expected = Vec::from([0x00E1u32]);
        expected.extend([0x0301u32; 99]);
        assert_eq!(
            to_nfc(&marks),
            expected,
            "結合文字が長く続く入力の正規化に失敗。"
        );
    }
}

#[cfg(all(test, feature = "alloc"))]
mod property_tests {
    use super::{canonical_combining_class, to_nfc};
    use proptest::prelude::*;

    /// 合成・分解・並べ替えが起きやすい文字の候補。
    const INTERESTING: [u32; 24] = [
        0x41, 0x61, 0x65, 0x73, 0x00E9, 0x0300, 0x0301, 0x0305, 0x0307, 0x0323, 0x0344, 0x0345,
        0x03B1, 0x0958, 0x0B47, 0x0B3E, 0x1100, 0x1161, 0x11A8, 0xAC00, 0x212B, 0x304B, 0x3099,
        0x1F82,
    ];

    proptest! {
        #[test]
        fn prop_to_nfc_is_idempotent_and_ordered(
            picks in proptest::collection::vec(0usize..INTERESTING.len(), 0..32)
        ) {
            let input: alloc::vec::Vec<u32> = picks.iter().map(|&index| INTERESTING[index]).collect();
            let normalized = to_nfc(&input);
            prop_assert_eq!(to_nfc(&normalized), normalized.clone());
            prop_assert!(normalized.len() <= input.len().saturating_mul(3));
            // 結合クラスが 0 でない文字の連続は、クラスの昇順に並ぶ。
            for pair in normalized.windows(2) {
                let (left, right) = (canonical_combining_class(pair[0]), canonical_combining_class(pair[1]));
                prop_assert!(right == 0 || left <= right);
            }
        }
    }
}
