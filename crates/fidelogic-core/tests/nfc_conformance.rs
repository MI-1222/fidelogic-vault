//! # NFC の適合性試験 (UAX #15 の `NormalizationTest.txt`)
//!
//! Unicode が配布する `tests/vectors/unicode/NormalizationTest-<版>.txt` を読み、
//! [`fidelogic_core::nfc::to_nfc`] が NFC の不変条件をすべて満たすことを確かめる。
//! 表 (`nfc/tables.rs`) の正しさは形式検証の対象外のため、この試験が表を確かめる唯一の手段である。
//!
//! 確かめる不変条件は、ファイルの冒頭の CONFORMANCE に従う。
//!
//! - 各行の列 `c1`〜`c5` について、`c2 == toNFC(c1) == toNFC(c2) == toNFC(c3)` かつ `c4 == toNFC(c4) == toNFC(c5)` であること。
//! - Part 1 に現れないすべてのコードポイント `X` について、`X == toNFC(X)` であること。

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use fidelogic_core::nfc::{UNICODE_VERSION, to_nfc};

/// 試験の 1 行。列は `source; NFC; NFD; NFKC; NFKD` の順である。
struct TestLine {
    line_number: usize,
    part: u8,
    columns: [Vec<u32>; 5],
}

/// 失敗の詳細を表示する件数の上限。
const MAX_REPORTED_FAILURES: usize = 10;

/// 表の版に対応する試験ファイルのパスを返す。
fn test_file_path() -> PathBuf {
    let (major, minor, patch) = UNICODE_VERSION;
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../tests/vectors/unicode/NormalizationTest-{major}.{minor}.{patch}.txt"
    ))
}

/// 空白で区切られた 16 進数の列を、コードポイント列として読む。
fn parse_column(field: &str, line_number: usize) -> Result<Vec<u32>, String> {
    field
        .split_whitespace()
        .map(|digits| {
            u32::from_str_radix(digits, 16)
                .map_err(|err| format!("{line_number} 行目の {digits:?} の読み込みに失敗: {err}"))
        })
        .collect()
}

/// 試験ファイルを読み、版の確認と行の解析を行う。
fn load_test_lines() -> Result<Vec<TestLine>, String> {
    let path = test_file_path();
    let source = fs::read_to_string(&path)
        .map_err(|err| format!("{} の読み込みに失敗: {err}", path.display()))?;

    let (major, minor, patch) = UNICODE_VERSION;
    let expected_header = format!("# NormalizationTest-{major}.{minor}.{patch}.txt");
    if source.lines().next() != Some(expected_header.as_str()) {
        return Err(format!(
            "{} の 1 行目が {expected_header:?} ではないため失敗しました。",
            path.display()
        ));
    }

    let mut part = None;
    let mut lines = Vec::new();
    for (index, raw_line) in source.lines().enumerate() {
        let line_number = index + 1;
        let content = raw_line.split('#').next().unwrap_or_default().trim();
        if content.is_empty() {
            continue;
        }
        if let Some(rest) = content.strip_prefix("@Part") {
            let number = rest.trim().parse::<u8>().map_err(|err| {
                format!("{line_number} 行目の Part の番号の読み込みに失敗: {err}")
            })?;
            part = Some(number);
            continue;
        }
        let current_part =
            part.ok_or_else(|| format!("{line_number} 行目が Part の見出しより前にあります。"))?;
        let fields: Vec<&str> = content.split(';').collect();
        if fields.len() < 5 {
            return Err(format!("{line_number} 行目の列が 5 つ未満です。"));
        }
        let columns = [
            parse_column(fields[0], line_number)?,
            parse_column(fields[1], line_number)?,
            parse_column(fields[2], line_number)?,
            parse_column(fields[3], line_number)?,
            parse_column(fields[4], line_number)?,
        ];
        lines.push(TestLine {
            line_number,
            part: current_part,
            columns,
        });
    }
    Ok(lines)
}

/// コードポイント列を `U+XXXX` の並びで表示する。
fn display(code_points: &[u32]) -> String {
    code_points
        .iter()
        .map(|code_point| format!("U+{code_point:04X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn test_normalization_test_nfc_invariants() -> Result<(), String> {
    let lines = load_test_lines()?;
    // 全 6 部 (Part 0〜5) と、2 万行程度の行が読めていることを先に確かめる。
    let parts: BTreeSet<u8> = lines.iter().map(|line| line.part).collect();
    assert_eq!(
        parts,
        BTreeSet::from([0, 1, 2, 3, 4, 5]),
        "Part の読み込みに失敗。"
    );
    assert!(
        lines.len() > 20_000,
        "試験の行数の確認に失敗: {}",
        lines.len()
    );

    let mut failures = Vec::new();
    for line in &lines {
        let [source, nfc, nfd, nfkc, nfkd] = &line.columns;
        let checks = [
            ("toNFC(c1) == c2", source, nfc),
            ("toNFC(c2) == c2", nfc, nfc),
            ("toNFC(c3) == c2", nfd, nfc),
            ("toNFC(c4) == c4", nfkc, nfkc),
            ("toNFC(c5) == c4", nfkd, nfkc),
        ];
        for (invariant, input, expected) in checks {
            let actual = to_nfc(input);
            if &actual != expected {
                failures.push(format!(
                    "{} 行目 {invariant}: 入力 [{}]、期待値 [{}]、結果 [{}]",
                    line.line_number,
                    display(input),
                    display(expected),
                    display(&actual)
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "NFC の不変条件に {} 件の違反があるため失敗しました:\n{}",
        failures.len(),
        failures
            .iter()
            .take(MAX_REPORTED_FAILURES)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

#[test]
fn test_code_points_outside_part1_are_unchanged() -> Result<(), String> {
    let lines = load_test_lines()?;
    let listed: BTreeSet<u32> = lines
        .iter()
        .filter(|line| line.part == 1)
        .filter_map(|line| match line.columns[0].as_slice() {
            [code_point] => Some(*code_point),
            _ => None,
        })
        .collect();
    assert!(
        listed.len() > 10_000,
        "Part 1 の文字数の確認に失敗: {}",
        listed.len()
    );

    // 未割り当てとサロゲートを含め、Part 1 に無いすべての値は正規化で変わらない。
    let mut failures = Vec::new();
    for code_point in (0..=0x10_FFFFu32).filter(|code_point| !listed.contains(code_point)) {
        let actual = to_nfc(&[code_point]);
        if actual != [code_point] {
            failures.push(format!(
                "U+{code_point:04X} が [{}] に変わりました。",
                display(&actual)
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "Part 1 に無い {} 個のコードポイントが変化したため失敗しました:\n{}",
        failures.len(),
        failures
            .iter()
            .take(MAX_REPORTED_FAILURES)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}
