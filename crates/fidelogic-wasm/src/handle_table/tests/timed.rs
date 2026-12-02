//! 時刻の状態の遷移のテスト。
//!
//! 設定の検証、特権操作の中身が失敗した場合の扱い、任意の操作列での不変条件を確かめる。
//! モデルとの一致は、ゴールデンベクタ ([`super::timed_golden`]) が確かめる。

use super::*;

/// 解錠状態の行の無操作の経過と連続失敗数が、上限を超えない。施錠状態の行は初期の状態である。
fn assert_invariants<const N: usize>(
    table: &HandleTable<Payload, N>,
    handles: &[SessionHandle],
    context: &str,
) {
    let config = table.config;
    for &handle in handles {
        match table.state(handle) {
            Ok(VaultState::Unlocked) => {
                let timing = table.timing(handle);
                assert!(
                    timing.idle_elapsed < config.idle_limit,
                    "{context}: 無操作の経過の上限の確認に失敗。"
                );
                assert!(
                    timing.failure_count < config.failure_limit,
                    "{context}: 連続失敗数の上限の確認に失敗。"
                );
            }
            Ok(_) => assert_eq!(
                table.timing(handle),
                RowTiming::FRESH,
                "{context}: 施錠状態の時刻の状態の確認に失敗。"
            ),
            Err(_) => {}
        }
    }
}

/// 行の状態と時刻の状態の組。ハンドルが無効な場合は `None`。
fn probe<const N: usize>(
    table: &HandleTable<Payload, N>,
    handle: SessionHandle,
) -> Option<(VaultState, RowTiming)> {
    table
        .state(handle)
        .ok()
        .map(|state| (state, table.timing(handle)))
}

fn table_with(
    idle_limit: u64,
    reauth_window: u64,
    failure_limit: u32,
    single_use: bool,
) -> HandleTable<Payload, 2> {
    let mut table = HandleTable::<Payload, 2>::new();
    let config = TimingConfig::new(idle_limit, reauth_window, failure_limit, single_use)
        .expect("設定の範囲の確認に失敗。");
    assert_eq!(table.set_config(config), Ok(()), "設定の反映に成功。");
    table
}

#[test]
fn test_config_rejects_zero_values() {
    assert!(
        TimingConfig::new(1, 1, 1, false).is_some(),
        "最小値の設定に成功。"
    );
    assert!(
        TimingConfig::new(u64::MAX, u64::MAX, u32::MAX, true).is_some(),
        "最大値の設定に成功。"
    );
    assert_eq!(
        TimingConfig::new(0, 1, 1, false),
        None,
        "上限 0 の拒否に成功。"
    );
    assert_eq!(
        TimingConfig::new(1, 0, 1, false),
        None,
        "窓 0 の拒否に成功。"
    );
    assert_eq!(
        TimingConfig::new(1, 1, 0, false),
        None,
        "失敗の上限 0 の拒否に成功。"
    );
}

#[test]
fn test_default_config_never_expires_without_saturation() {
    let mut table = HandleTable::<Payload, 1>::new();
    let handle = open_unlocked(&mut table, 7);
    table.elapse(u64::MAX - 1);
    assert_eq!(
        table.state(handle),
        Ok(VaultState::Unlocked),
        "既定の設定で上限の手前の経過では施錠しないことの確認に成功。"
    );
    table.elapse(1);
    assert_eq!(
        table.state(handle),
        Ok(VaultState::Locked),
        "既定の設定で飽和した経過での施錠に成功。"
    );
}

#[test]
fn test_set_config_is_rejected_while_any_session_is_open() {
    let mut table = HandleTable::<Payload, 2>::new();
    let handle = open(&mut table, 1);
    let config = TimingConfig::new(5, 5, 5, false).expect("設定の範囲の確認に失敗。");
    assert_eq!(
        table.set_config(config),
        Err(INVALID_STATE),
        "開いているセッションがある間の拒否に成功。"
    );
    assert_eq!(
        table.config,
        TimingConfig::DEFAULT,
        "拒否された設定の不変に成功。"
    );
    assert_eq!(
        apply(&mut table, TableInput::Destroy { handle }),
        TableOutput::Done,
        "破棄に成功。"
    );
    assert_eq!(table.set_config(config), Ok(()), "空の表での設定に成功。");
    assert_eq!(table.config, config, "設定の反映に成功。");
}

#[test]
fn test_privileged_failure_keeps_reauth_and_idle_elapsed() {
    let mut table = table_with(100, 30, 3, true);
    let handle = open_unlocked(&mut table, 1);
    assert_eq!(
        table.reauth(handle, |_, _| Ok(())),
        Ok(()),
        "再認証に成功。"
    );
    table.elapse(10);
    let before = table.timing(handle);

    let failed = table.privileged(handle, |_, _| Err::<(), _>(WasmStatusCode::ExecutionFailed));
    assert_eq!(
        failed,
        Err(WasmStatusCode::ExecutionFailed),
        "操作の失敗の伝播に成功。"
    );
    assert_eq!(
        table.timing(handle),
        before,
        "操作の失敗による時刻の状態の不変に成功。"
    );

    assert_eq!(
        table.privileged(handle, |_, _| Ok(())),
        Ok(()),
        "失敗の後の再試行に成功。"
    );
    assert_eq!(
        table.timing(handle).reauth_elapsed,
        None,
        "1 回で使い切る設定での失効に成功。"
    );
}

#[test]
fn test_rejected_privileged_and_reauth_do_not_call_callbacks() {
    let mut table = table_with(100, 30, 3, false);
    let locked = open(&mut table, 1);
    let unlocked = open_unlocked(&mut table, 2);
    let stale = SessionHandle::from_raw(0xFFFF_FF00);

    for handle in [locked, stale] {
        assert_eq!(
            table.reauth(handle, |_, _| panic!("照合の呼び出しの検出。")),
            Err(INVALID_STATE),
            "施錠状態と無効なハンドルの再認証の拒否に成功。"
        );
    }
    for handle in [locked, stale, unlocked] {
        assert_eq!(
            table.privileged(handle, |_, _| -> Result<(), _> {
                panic!("特権操作の呼び出しの検出。")
            }),
            Err(INVALID_STATE),
            "再認証の前の特権操作の拒否に成功。"
        );
    }
    assert_eq!(
        table.timing(unlocked),
        RowTiming::FRESH,
        "拒否の後の時刻の状態の不変に成功。"
    );
}

#[test]
fn test_access_resets_idle_elapsed_even_when_operation_reports_failure() {
    let mut table = table_with(100, 30, 3, false);
    let handle = open_unlocked(&mut table, 1);
    table.elapse(40);
    assert_eq!(
        table.with_unlocked(handle, |_, _| Err::<(), ()>(())),
        Ok(Err(())),
        "操作の結果の伝播に成功。"
    );
    assert_eq!(
        table.timing(handle).idle_elapsed,
        0,
        "受け付けた呼び出しでの無操作の経過の復帰に成功。"
    );
}

/// 任意の操作列で使う操作。`target` は、発行済みのハンドルを新しい順にたどる位置。
#[derive(Debug, Clone, Copy)]
enum Op {
    Open,
    Unlock { target: usize, authenticated: bool },
    Lock { target: usize },
    Access { target: usize },
    Destroy { target: usize },
    Elapse { delta: u64 },
    LockAll,
    Reauth { target: usize, valid: bool },
    Privileged { target: usize },
}

fn config_strategy() -> impl Strategy<Value = TimingConfig> {
    let limit = || {
        prop_oneof![
            Just(1u64),
            Just(2),
            Just(3),
            Just(100),
            Just(u64::MAX - 1),
            Just(u64::MAX),
            1u64..300,
        ]
    };
    (limit(), limit(), 1u32..5, any::<bool>()).prop_map(
        |(idle_limit, reauth_window, failure_limit, single_use)| {
            TimingConfig::new(idle_limit, reauth_window, failure_limit, single_use)
                .expect("設定の範囲の確認に失敗。")
        },
    )
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let target = || 0usize..4;
    let delta = prop_oneof![
        Just(0u64),
        Just(1),
        Just(u64::MAX),
        Just(u64::MAX - 1),
        0u64..150,
    ];
    prop_oneof![
        2 => Just(Op::Open),
        4 => (target(), any::<bool>())
            .prop_map(|(target, authenticated)| Op::Unlock { target, authenticated }),
        1 => target().prop_map(|target| Op::Lock { target }),
        3 => target().prop_map(|target| Op::Access { target }),
        1 => target().prop_map(|target| Op::Destroy { target }),
        4 => delta.prop_map(|delta| Op::Elapse { delta }),
        1 => Just(Op::LockAll),
        4 => (target(), any::<bool>()).prop_map(|(target, valid)| Op::Reauth { target, valid }),
        4 => target().prop_map(|target| Op::Privileged { target }),
    ]
}

proptest! {
    /// 任意の操作列で、パニックなしに、操作ごとの時刻の状態の変化がモデルの取り決めと一致し、不変条件が保たれる。
    #[test]
    fn prop_timing_follows_contract(
        config in config_strategy(),
        ops in prop::collection::vec(op_strategy(), 0..120),
    ) {
        let mut table = HandleTable::<Payload, 3>::new();
        prop_assert_eq!(table.set_config(config), Ok(()));
        let mut issued: Vec<SessionHandle> = Vec::new();
        let mut next_id = 0u8;

        for (index, op) in ops.into_iter().enumerate() {
            let context = format!("手{index}の{op:?}");
            let resolve = |target: usize| {
                issued
                    .iter()
                    .rev()
                    .nth(target)
                    .copied()
                    .unwrap_or(SessionHandle::from_raw(0))
            };
            match op {
                Op::Open => {
                    next_id = next_id.wrapping_add(1);
                    if let TableOutput::Opened(handle) =
                        apply(&mut table, TableInput::Open { id: next_id })
                    {
                        issued.push(handle);
                    }
                }
                Op::Unlock { target, authenticated } => {
                    let handle = resolve(target);
                    let before = probe(&table, handle);
                    let output = apply(&mut table, TableInput::Unlock { handle, authenticated });
                    match (before, authenticated) {
                        (Some((VaultState::Locked, _)), true) => {
                            prop_assert_eq!(output, TableOutput::Done, "{}", context);
                            prop_assert_eq!(
                                probe(&table, handle),
                                Some((VaultState::Unlocked, RowTiming::FRESH)),
                                "{}", context
                            );
                        }
                        (Some((VaultState::Locked, _)), false) => {
                            prop_assert_eq!(output, TableOutput::Rejected(AUTH_FAILED), "{}", context);
                            prop_assert_eq!(probe(&table, handle), before, "{}", context);
                        }
                        _ => {
                            prop_assert_eq!(output, TableOutput::Rejected(INVALID_STATE), "{}", context);
                            prop_assert_eq!(probe(&table, handle), before, "{}", context);
                        }
                    }
                }
                Op::Lock { target } => {
                    let handle = resolve(target);
                    let before = probe(&table, handle);
                    let output = apply(&mut table, TableInput::Lock { handle });
                    if matches!(before, Some((VaultState::Unlocked, _))) {
                        prop_assert_eq!(output, TableOutput::Done, "{}", context);
                        prop_assert_eq!(
                            probe(&table, handle),
                            Some((VaultState::Locked, RowTiming::FRESH)),
                            "{}", context
                        );
                    } else {
                        prop_assert_eq!(output, TableOutput::Rejected(INVALID_STATE), "{}", context);
                        prop_assert_eq!(probe(&table, handle), before, "{}", context);
                    }
                }
                Op::Access { target } => {
                    let handle = resolve(target);
                    let before = probe(&table, handle);
                    let accepted = table.with_unlocked(handle, |_, _| ());
                    if let Some((VaultState::Unlocked, timing)) = before {
                        prop_assert_eq!(accepted, Ok(()), "{}", context);
                        prop_assert_eq!(
                            probe(&table, handle),
                            Some((VaultState::Unlocked, timing.touched())),
                            "{}", context
                        );
                    } else {
                        prop_assert_eq!(accepted, Err(INVALID_STATE), "{}", context);
                        prop_assert_eq!(probe(&table, handle), before, "{}", context);
                    }
                }
                Op::Destroy { target } => {
                    let handle = resolve(target);
                    if table.destroy(handle).is_ok() {
                        prop_assert_eq!(table.timing(handle), RowTiming::FRESH, "{}", context);
                    }
                }
                Op::Elapse { delta } => {
                    let before: Vec<_> = issued.iter().map(|&h| probe(&table, h)).collect();
                    table.elapse(delta);
                    for (&handle, before) in issued.iter().zip(before) {
                        let after = probe(&table, handle);
                        let Some((VaultState::Unlocked, timing)) = before else {
                            prop_assert_eq!(after, before, "{}", context);
                            continue;
                        };
                        let idle_elapsed = timing.idle_elapsed.saturating_add(delta);
                        if idle_elapsed >= config.idle_limit {
                            prop_assert_eq!(
                                after,
                                Some((VaultState::Locked, RowTiming::FRESH)),
                                "{}", context
                            );
                        } else {
                            let expected = RowTiming {
                                idle_elapsed,
                                reauth_elapsed: timing
                                    .reauth_elapsed
                                    .map(|elapsed| elapsed.saturating_add(delta)),
                                failure_count: timing.failure_count,
                            };
                            prop_assert_eq!(
                                after,
                                Some((VaultState::Unlocked, expected)),
                                "{}", context
                            );
                        }
                    }
                }
                Op::LockAll => {
                    table.lock_all();
                    for &handle in &issued {
                        if let Some(state) = probe(&table, handle) {
                            prop_assert_eq!(
                                state,
                                (VaultState::Locked, RowTiming::FRESH),
                                "{}", context
                            );
                        }
                    }
                }
                Op::Reauth { target, valid } => {
                    let handle = resolve(target);
                    let before = probe(&table, handle);
                    let result = table.reauth(handle, |_, _| {
                        if valid { Ok(()) } else { Err(VaultError::AuthenticationFailed) }
                    });
                    match before {
                        Some((VaultState::Unlocked, _)) if valid => {
                            prop_assert_eq!(result, Ok(()), "{}", context);
                            let expected = RowTiming {
                                idle_elapsed: 0,
                                reauth_elapsed: Some(0),
                                failure_count: 0,
                            };
                            prop_assert_eq!(
                                probe(&table, handle),
                                Some((VaultState::Unlocked, expected)),
                                "{}", context
                            );
                        }
                        Some((VaultState::Unlocked, timing)) => {
                            prop_assert_eq!(result, Err(AUTH_FAILED), "{}", context);
                            let failure_count = timing.failure_count + 1;
                            let expected = if failure_count >= config.failure_limit {
                                (VaultState::Locked, RowTiming::FRESH)
                            } else {
                                (VaultState::Unlocked, RowTiming { failure_count, ..timing })
                            };
                            prop_assert_eq!(probe(&table, handle), Some(expected), "{}", context);
                        }
                        _ => {
                            prop_assert_eq!(result, Err(INVALID_STATE), "{}", context);
                            prop_assert_eq!(probe(&table, handle), before, "{}", context);
                        }
                    }
                }
                Op::Privileged { target } => {
                    let handle = resolve(target);
                    let before = probe(&table, handle);
                    let result = table.privileged(handle, |_, _| Ok(()));
                    let allowed = match before {
                        Some((VaultState::Unlocked, timing)) => timing
                            .reauth_elapsed
                            .filter(|&elapsed| elapsed < config.reauth_window),
                        _ => None,
                    };
                    match (allowed, before) {
                        (Some(elapsed), Some((_, timing))) => {
                            prop_assert_eq!(result, Ok(()), "{}", context);
                            let expected = RowTiming {
                                idle_elapsed: 0,
                                reauth_elapsed: if config.single_use { None } else { Some(elapsed) },
                                failure_count: timing.failure_count,
                            };
                            prop_assert_eq!(
                                probe(&table, handle),
                                Some((VaultState::Unlocked, expected)),
                                "{}", context
                            );
                        }
                        _ => {
                            prop_assert_eq!(result, Err(INVALID_STATE), "{}", context);
                            prop_assert_eq!(probe(&table, handle), before, "{}", context);
                        }
                    }
                }
            }
            assert_invariants(&table, &issued, &context);
        }
    }
}
