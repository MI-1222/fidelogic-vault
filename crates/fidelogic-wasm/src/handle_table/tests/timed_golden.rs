//! 時刻つきのハンドル表のゴールデンベクタの照合。
//!
//! `proofs/Theories/TimedHandleTableGolden.v` の `timed_handle_table_golden_suite` を読み取り、
//! 表の出力と行ごとの時刻の状態が Rocq のモデル (`TimedHandleTableFsm.v`) と一致することを確かめる。
//! 期待する出力とモデルの一致は、同じファイルの定理 `timed_handle_table_golden_suite_conformance` が示す。
//! 読み取りは [`super::vector_reader`] が行う。

use super::vector_reader::{
    Term, application, auth_result, check_step, expected_output, list, number, read_suite,
    table_with_generations,
};
use super::*;

use alloc::format;

/// ベクタを定義する Rocq のソース。
const SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../proofs/Theories/TimedHandleTableGolden.v"
));

/// ベクタの定義の開始を表す行。
const SUITE_HEADER: &str =
    "Definition timed_handle_table_golden_suite : list TimedGoldenScenario :=";

/// ベクタのシナリオの数。読み取りの漏れを検出する。
const SCENARIO_COUNT: usize = 13;

/// 時間に関する設定を読み取る。
fn timing_config(term: &Term) -> TimingConfig {
    let ("mkTimingConfig", [idle_limit, reauth_window, failure_limit, single_use]) =
        application(term)
    else {
        panic!("設定の読み取りに失敗: {term:?}");
    };
    let single_use = match application(single_use) {
        ("true", []) => true,
        ("false", []) => false,
        other => panic!("真偽値の読み取りに失敗: {other:?}"),
    };
    TimingConfig::new(
        number(idle_limit),
        number(reauth_window),
        number(failure_limit),
        single_use,
    )
    .expect("設定の範囲の確認に失敗。")
}

/// `Some n` または `None` で表した、再認証からの経過を読み取る。
fn optional_elapsed(term: &Term) -> Option<u64> {
    match application(term) {
        ("None", []) => None,
        ("Some", [elapsed]) => Some(number(elapsed)),
        other => panic!("再認証からの経過の読み取りに失敗: {other:?}"),
    }
}

/// 1 手を表に適用して、期待する出力か時刻の状態と照合する。
fn check_timed_step<const N: usize>(
    table: &mut HandleTable<Payload, N>,
    step: &Term,
    context: &str,
) {
    let handle = |raw: &Term| SessionHandle::from_raw(number(raw));
    let done = |result: Result<(), WasmStatusCode>| match result {
        Ok(()) => TableOutput::Done,
        Err(code) => TableOutput::Rejected(code),
    };
    let (actual, expected) = match application(step) {
        ("TGBase", [base]) => {
            check_step(table, base, context);
            return;
        }
        ("TGElapsed", [delta, expected]) => {
            table.elapse(number(delta));
            (TableOutput::Done, expected)
        }
        ("TGLockAll", [expected]) => {
            table.lock_all();
            (TableOutput::Done, expected)
        }
        ("TGReauth", [raw, result, expected]) => {
            let result = auth_result(result);
            (done(table.reauth(handle(raw), |_, _| result)), expected)
        }
        ("TGPrivileged", [raw, expected]) => {
            (done(table.privileged(handle(raw), |_, _| Ok(()))), expected)
        }
        ("TGTiming", [raw, idle, reauth, failures]) => {
            let timing = table.timing(handle(raw));
            assert_eq!(
                (
                    timing.idle_elapsed,
                    timing.reauth_elapsed,
                    u64::from(timing.failure_count)
                ),
                (number(idle), optional_elapsed(reauth), number(failures)),
                "{context}の時刻の状態の照合に失敗。"
            );
            return;
        }
        other => panic!("手の読み取りに失敗: {other:?}"),
    };
    assert_eq!(
        actual,
        expected_output(expected),
        "{context}の出力の照合に失敗。"
    );
}

/// `config` と `generations` の世代を持つ `N` 行の表で、全手を照合する。
fn run_scenario<const N: usize>(
    config: TimingConfig,
    generations: &[Term],
    steps: &[Term],
    scenario: usize,
) {
    let mut table = table_with_generations::<N>(generations);
    assert_eq!(table.set_config(config), Ok(()), "設定の反映に成功。");
    for (index, step) in steps.iter().enumerate() {
        let context = format!("シナリオ{scenario}の手{index}");
        check_timed_step(&mut table, step, &context);
    }
}

#[test]
fn test_table_matches_rocq_timed_golden_vectors() {
    let suite = read_suite(SOURCE, SUITE_HEADER);
    let scenarios = list(&suite);
    assert_eq!(
        scenarios.len(),
        SCENARIO_COUNT,
        "シナリオの数の照合に失敗。"
    );
    for (index, scenario) in scenarios.iter().enumerate() {
        let ("mkTimedGoldenScenario", [config, generations, steps]) = application(scenario) else {
            panic!("シナリオの読み取りに失敗: {scenario:?}");
        };
        let (config, generations, steps) = (timing_config(config), list(generations), list(steps));
        assert!(!steps.is_empty(), "手の無いシナリオの検出。");
        match generations.len() {
            0 => run_scenario::<0>(config, generations, steps, index),
            1 => run_scenario::<1>(config, generations, steps, index),
            2 => run_scenario::<2>(config, generations, steps, index),
            rows => panic!("未対応の行数の読み取りに失敗: {rows}"),
        }
    }
}
