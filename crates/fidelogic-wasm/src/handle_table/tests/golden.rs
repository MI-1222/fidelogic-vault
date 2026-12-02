//! ハンドル表のゴールデンベクタの照合。
//!
//! `proofs/Theories/HandleTableGolden.v` の `handle_table_golden_suite` を読み取り、
//! 表の出力と状態が Rocq のモデル (`HandleTableFsm.v`) と一致することを確かめる。
//! 期待する出力とモデルの一致は、同じファイルの定理 `handle_table_golden_suite_conformance` が示す。
//! 読み取りは [`super::vector_reader`] が行う。

use super::vector_reader::{
    Term, application, check_step, list, read_suite, table_with_generations,
};
use alloc::format;

/// ベクタを定義する Rocq のソース。
const SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proofs/Theories/HandleTableGolden.v"
));

/// ベクタの定義の開始を表す行。
const SUITE_HEADER: &str = "Definition handle_table_golden_suite : list GoldenScenario :=";

/// ベクタのシナリオの数。読み取りの漏れを検出する。
const SCENARIO_COUNT: usize = 9;

/// `generations` の世代を持つ `N` 行の表で、全手を照合する。
fn run_scenario<const N: usize>(generations: &[Term], steps: &[Term], scenario: usize) {
    let mut table = table_with_generations::<N>(generations);
    for (index, step) in steps.iter().enumerate() {
        let context = format!("シナリオ{scenario}の手{index}");
        check_step(&mut table, step, &context);
    }
}

#[test]
fn test_table_matches_rocq_golden_vectors() {
    let suite = read_suite(SOURCE, SUITE_HEADER);
    let scenarios = list(&suite);
    assert_eq!(
        scenarios.len(),
        SCENARIO_COUNT,
        "シナリオの数の照合に失敗。"
    );
    for (index, scenario) in scenarios.iter().enumerate() {
        let ("mkGoldenScenario", [generations, steps]) = application(scenario) else {
            panic!("シナリオの読み取りに失敗: {scenario:?}");
        };
        let (generations, steps) = (list(generations), list(steps));
        assert!(!steps.is_empty(), "手の無いシナリオの検出。");
        match generations.len() {
            0 => run_scenario::<0>(generations, steps, index),
            1 => run_scenario::<1>(generations, steps, index),
            2 => run_scenario::<2>(generations, steps, index),
            3 => run_scenario::<3>(generations, steps, index),
            rows => panic!("未対応の行数の読み取りに失敗: {rows}"),
        }
    }
}
