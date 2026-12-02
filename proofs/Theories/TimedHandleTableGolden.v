(** * 時間と権限を含むハンドル表のゴールデンベクタモジュール。 *)
(** [SPEC]
    本モジュールは、[TimedHandleTableFsm] の入力と出力の組を、実装と共有できるベクタとして定義する。
    期待する出力と、行ごとの時刻の状態がモデルと一致することは、
    [timed_handle_table_golden_suite_conformance] で示す。
    基の表への入力と状態の確認は、[HandleTableGolden] の [GoldenStep] をそのまま使う。
    Rust の [crates/fidelogic-wasm/src/handle_table/tests/timed_golden.rs] は、
    本ファイルの [timed_handle_table_golden_suite] を文字列として読み取り、実装の出力と照合する。
    定義の名前、構成子、引数の順序を変える場合は、Rust の読み取り処理も直すこと。 *)

From Stdlib Require Import Bool.
From Stdlib Require Import List.
Import ListNotations.
From Stdlib Require Import ZArith.ZArith.
From Stdlib Require Import Arith.PeanoNat.
From Fidelogic.Theories Require Import EnvelopeFsm.
From Fidelogic.Theories Require Import HandleTableFsm.
From Fidelogic.Theories Require Import HandleTableGolden.
From Fidelogic.Theories Require Import TimedHandleTableFsm.

Local Open Scope Z_scope.

(** ** ベクタの型 *)

(** [MODEL]
    ベクタの 1 手。ハンドルは整数値で表す。
    [TGBase] は基の表への入力と状態の確認、[TGElapsed] は経過時間の通知、[TGLockAll] は全ハンドルの施錠、
    [TGReauth] は再認証 (照合の結果が [None] なら成功)、[TGPrivileged] は特権操作である。
    [TGTiming] は表を変えずに、ハンドルが指す行の時刻の状態
    (無操作の経過、再認証からの経過、連続失敗数) を確かめる。 *)
Inductive TimedGoldenStep : Type :=
  | TGBase : GoldenStep -> TimedGoldenStep
  | TGElapsed : Z -> GoldenOutput -> TimedGoldenStep
  | TGLockAll : GoldenOutput -> TimedGoldenStep
  | TGReauth : Z -> option AuthError -> GoldenOutput -> TimedGoldenStep
  | TGPrivileged : Z -> GoldenOutput -> TimedGoldenStep
  | TGTiming : Z -> Z -> option Z -> Z -> TimedGoldenStep.

(** [MODEL]
    1 件のシナリオ。時間の設定、行ごとの最初の世代、順に適用する手を持つ。 *)
Record TimedGoldenScenario : Type := mkTimedGoldenScenario {
  timed_scenario_config : TimingConfig;
  timed_scenario_generations : list Z;
  timed_scenario_steps : list TimedGoldenStep;
}.

(** ** 照合 *)

(** [MODEL]
    設定の健全性の判定。[config_wf] に対応する。 *)
Definition config_wfb (cfg : TimingConfig) : bool :=
  (0 <? timing_idle_limit cfg) && (timing_idle_limit cfg <=? u64_max) &&
  (0 <? timing_reauth_window cfg) && (timing_reauth_window cfg <=? u64_max) &&
  (0 <? Z.of_nat (timing_failure_limit cfg)).

(** [MODEL]
    再認証からの経過の一致判定。 *)
Definition golden_reauth_eqb (left right : option Z) : bool :=
  match left, right with
  | Some a, Some b => a =? b
  | None, None => true
  | _, _ => false
  end.

(** [MODEL]
    行の時刻の状態の一致判定。 *)
Definition golden_timing_eqb (tm : RowTiming) (idle : Z) (reauth : option Z) (failures : Z) : bool :=
  (idle_elapsed tm =? idle) && golden_reauth_eqb (reauth_elapsed tm) reauth &&
  (Z.of_nat (failure_count tm) =? failures).

(** [MODEL]
    入力の適用と、出力の照合。出力が期待と一致すれば、次の表を返す。 *)
Definition timed_golden_apply (cfg : TimingConfig) (tt : TimedTable Z) (inp : TimedInput Z)
  (expected : GoldenOutput) : option (TimedTable Z) :=
  match timed_apply cfg tt inp with
  | (next, out) =>
      match golden_output out with
      | Some actual => if golden_output_eqb actual expected then Some next else None
      | None => None
      end
  end.

(** [MODEL]
    基の表への手の照合。状態の確認は表を変えない。 *)
Definition timed_golden_base (cfg : TimingConfig) (tt : TimedTable Z) (step : GoldenStep)
  : option (TimedTable Z) :=
  match golden_input step with
  | Some (inp, expected) => timed_golden_apply cfg tt (TIBase inp) expected
  | None =>
      match step with
      | GState raw expected =>
          if golden_state_eqb (lookup_state (tt_table tt) (handle_of_raw raw)) expected
          then Some tt else None
      | _ => None
      end
  end.

(** [MODEL]
    全手の照合。 *)
Fixpoint timed_golden_steps_conform (cfg : TimingConfig) (tt : TimedTable Z)
  (steps : list TimedGoldenStep) {struct steps} : bool :=
  match steps with
  | [] => true
  | step :: rest =>
      let next :=
        match step with
        | TGBase base => timed_golden_base cfg tt base
        | TGElapsed delta expected => timed_golden_apply cfg tt (TIElapsed delta) expected
        | TGLockAll expected => timed_golden_apply cfg tt TILockAll expected
        | TGReauth raw result expected =>
            timed_golden_apply cfg tt (TIReauth (handle_of_raw raw) result) expected
        | TGPrivileged raw expected =>
            timed_golden_apply cfg tt (TIPrivileged (handle_of_raw raw)) expected
        | TGTiming raw idle reauth failures =>
            if golden_timing_eqb (timing_at (tt_timings tt) (handle_index (handle_of_raw raw)))
                 idle reauth failures
            then Some tt else None
        end in
      match next with
      | Some tt' => timed_golden_steps_conform cfg tt' rest
      | None => false
      end
  end.

(** [MODEL]
    シナリオの照合。設定が健全で、最初の世代が範囲内であることも確かめる。 *)
Definition timed_golden_scenario_conforms (scenario : TimedGoldenScenario) : bool :=
  config_wfb (timed_scenario_config scenario) &&
  forallb (fun generation => (0 <=? generation) && (generation <=? max_generation))
    (timed_scenario_generations scenario) &&
  timed_golden_steps_conform (timed_scenario_config scenario)
    (mkTimedTable (golden_table (timed_scenario_generations scenario))
       (repeat fresh_timing (length (timed_scenario_generations scenario))))
    (timed_scenario_steps scenario).

(** ** ベクタ *)

(** [MODEL]
    実装と共有するシナリオ。順に、無操作の期限の境界、経過時間の飽和、再認証の窓、
    1 回で使い切る設定、連続失敗、拒否された入力、行ごとの独立と全施錠、施錠と破棄、セッションが無い表である。 *)
Definition timed_handle_table_golden_suite : list TimedGoldenScenario :=
  [
    (* 無操作の経過が上限ちょうどになると施錠する。エントリの参照は無操作の経過を 0 に戻す。上限を超える通知でも施錠する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGTiming 256 0 None 0;
      TGElapsed 99 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 99 None 0;
      TGBase (GAccess 256 (GObserved 190 90));
      TGTiming 256 0 None 0;
      TGElapsed 99 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 99 None 0;
      TGElapsed 1 GDone;
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0;
      TGBase (GAccess 256 (GRejected 5));
      TGPrivileged 256 (GRejected 5);
      TGReauth 256 None (GRejected 5);
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 100 GDone;
      TGBase (GState 256 (Some Locked));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 101 GDone;
      TGBase (GState 256 (Some Locked));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 0 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 0 None 0
    ];
    (* 経過時間は u64 の上限で飽和する。最大値の通知は、上限が小さくても施錠する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 5 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [105]] None GDone);
      TGElapsed 18446744073709551615 GDone;
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0;
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [105]] None GDone);
      TGElapsed 18446744073709551614 GDone;
      TGBase (GState 256 (Some Locked))
    ];
    (* 無操作の上限が u64 の最大値でも、加算は巻き戻らずに上限へ達して施錠する。 *)
    mkTimedGoldenScenario (mkTimingConfig 18446744073709551615 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 5 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [105]] None GDone);
      TGElapsed 18446744073709551614 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 18446744073709551614 None 0;
      TGElapsed 1 GDone;
      TGBase (GState 256 (Some Locked));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [105]] None GDone);
      TGElapsed 18446744073709551615 GDone;
      TGBase (GState 256 (Some Locked));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [105]] None GDone);
      TGElapsed 18446744073709551614 GDone;
      TGElapsed 18446744073709551614 GDone;
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0
    ];
    (* 特権操作は、再認証からの経過が窓未満の間だけ許可する。窓ちょうどで拒否する。再認証は無操作の経過を 0 に戻す。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGPrivileged 256 (GRejected 5);
      TGTiming 256 0 None 0;
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0;
      TGElapsed 29 GDone;
      TGTiming 256 29 (Some 29) 0;
      TGPrivileged 256 GDone;
      TGTiming 256 0 (Some 29) 0;
      TGElapsed 1 GDone;
      TGTiming 256 1 (Some 30) 0;
      TGPrivileged 256 (GRejected 5);
      TGTiming 256 1 (Some 30) 0;
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0;
      TGElapsed 90 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 90 (Some 90) 0;
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0;
      TGElapsed 90 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 90 (Some 90) 0;
      TGPrivileged 256 (GRejected 5);
      TGTiming 256 90 (Some 90) 0
    ];
    (* 1 回で使い切る設定では、特権操作の許可の後に再認証が失効する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat true) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0;
      TGPrivileged 256 GDone;
      TGTiming 256 0 None 0;
      TGPrivileged 256 (GRejected 5);
      TGTiming 256 0 None 0;
      TGReauth 256 None GDone;
      TGElapsed 5 GDone;
      TGPrivileged 256 GDone;
      TGTiming 256 0 None 0;
      TGBase (GState 256 (Some Unlocked))
    ];
    (* 再認証の失敗は上限に達すると施錠する。成功は連続失敗数を 0 に戻す。施錠の後は再認証も特権操作も拒否する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGReauth 256 (Some ErrAuthenticationFailed) (GRejected 4);
      TGTiming 256 0 None 1;
      TGBase (GState 256 (Some Unlocked));
      TGReauth 256 (Some ErrCrypto) (GRejected 4);
      TGTiming 256 0 None 2;
      TGBase (GState 256 (Some Unlocked));
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0;
      TGReauth 256 (Some ErrParse) (GRejected 4);
      TGTiming 256 0 (Some 0) 1;
      TGReauth 256 (Some ErrRollbackDetected) (GRejected 4);
      TGTiming 256 0 (Some 0) 2;
      TGElapsed 10 GDone;
      TGTiming 256 10 (Some 10) 2;
      TGReauth 256 (Some ErrSystem) (GRejected 4);
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0;
      TGBase (GAccess 256 (GRejected 5));
      TGReauth 256 None (GRejected 5);
      TGReauth 256 (Some ErrParse) (GRejected 5);
      TGPrivileged 256 (GRejected 5);
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 0 None 0;
      TGBase (GAccess 256 (GObserved 190 90))
    ];
    (* 失敗の原因によらず、状態コード 4 を返し、連続失敗数を 1 ずつ増やす。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 10%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGReauth 256 (Some ErrParse) (GRejected 4);
      TGTiming 256 0 None 1;
      TGReauth 256 (Some ErrCrypto) (GRejected 4);
      TGTiming 256 0 None 2;
      TGReauth 256 (Some ErrSystem) (GRejected 4);
      TGTiming 256 0 None 3;
      TGReauth 256 (Some ErrPrecis) (GRejected 4);
      TGTiming 256 0 None 4;
      TGReauth 256 (Some ErrSlotNotFound) (GRejected 4);
      TGTiming 256 0 None 5;
      TGReauth 256 (Some ErrInvalidState) (GRejected 4);
      TGTiming 256 0 None 6;
      TGReauth 256 (Some ErrAuthenticationFailed) (GRejected 4);
      TGTiming 256 0 None 7;
      TGReauth 256 (Some ErrRollbackDetected) (GRejected 4);
      TGTiming 256 0 None 8;
      TGBase (GState 256 (Some Unlocked));
      TGReauth 256 None GDone;
      TGTiming 256 0 (Some 0) 0
    ];
    (* 連続失敗の上限が 1 の設定では、再認証の最初の失敗で施錠する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 1%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGReauth 256 (Some ErrParse) (GRejected 4);
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0
    ];
    (* 拒否された入力は、時刻の状態を変えない。解錠の失敗は連続失敗数に数えない。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1; 1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 50 GDone;
      TGTiming 256 50 None 0;
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None (GRejected 5));
      TGTiming 256 50 None 0;
      TGPrivileged 256 (GRejected 5);
      TGTiming 256 50 None 0;
      TGBase (GAccess 512 (GRejected 5));
      TGBase (GLock 257 (GRejected 5));
      TGTiming 256 50 None 0;
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 91 (GOpened 257));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpFailUnlock] (Some ErrAuthenticationFailed) (GRejected 4));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpFailUnlock] (Some ErrAuthenticationFailed) (GRejected 4));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpFailUnlock] (Some ErrAuthenticationFailed) (GRejected 4));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpFailUnlock] (Some ErrAuthenticationFailed) (GRejected 4));
      TGBase (GState 257 (Some Locked));
      TGTiming 257 0 None 0;
      TGReauth 257 (Some ErrParse) (GRejected 5);
      TGTiming 257 0 None 0;
      TGElapsed 49 GDone;
      TGBase (GState 256 (Some Unlocked));
      TGTiming 256 99 None 0;
      TGTiming 257 0 None 0
    ];
    (* 経過時間は行ごとに数え、期限に達した行だけを施錠する。全施錠は全行を施錠して時刻の状態を戻す。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1; 1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 60 GDone;
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 91 (GOpened 257));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [191]] None GDone);
      TGReauth 257 None GDone;
      TGTiming 256 60 None 0;
      TGTiming 257 0 (Some 0) 0;
      TGElapsed 50 GDone;
      TGBase (GState 256 (Some Locked));
      TGTiming 256 0 None 0;
      TGBase (GState 257 (Some Unlocked));
      TGTiming 257 50 (Some 50) 0;
      TGBase (GAccess 256 (GRejected 5));
      TGPrivileged 257 (GRejected 5);
      TGTiming 257 50 (Some 50) 0;
      TGBase (GAccess 257 (GObserved 191 91));
      TGTiming 257 0 (Some 50) 0;
      TGReauth 257 None GDone;
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGLockAll GDone;
      TGBase (GState 256 (Some Locked));
      TGBase (GState 257 (Some Locked));
      TGTiming 256 0 None 0;
      TGTiming 257 0 None 0;
      TGPrivileged 257 (GRejected 5);
      TGBase (GAccess 256 (GRejected 5));
      TGBase (GUnlock 257 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [191]] None GDone);
      TGTiming 257 0 None 0
    ];
    (* 明示的な施錠と破棄は時刻の状態を戻す。期限による施錠は再認証も失効させる。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1] [
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGReauth 256 None GDone;
      TGElapsed 10 GDone;
      TGTiming 256 10 (Some 10) 0;
      TGBase (GLock 256 GDone);
      TGTiming 256 0 None 0;
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGPrivileged 256 (GRejected 5);
      TGReauth 256 None GDone;
      TGBase (GDestroy 256 GDone);
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 92 (GOpened 512));
      TGTiming 512 0 None 0;
      TGBase (GState 256 None);
      TGBase (GUnlock 512 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [192]] None GDone);
      TGReauth 512 None GDone;
      TGElapsed 100 GDone;
      TGBase (GState 512 (Some Locked));
      TGBase (GUnlock 512 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [192]] None GDone);
      TGPrivileged 512 (GRejected 5);
      TGTiming 512 0 None 0
    ];
    (* 容量が 0 の表でも、経過の通知と全施錠は成功する。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [] [
      TGElapsed 5 GDone;
      TGLockAll GDone;
      TGReauth 256 None (GRejected 5);
      TGPrivileged 256 (GRejected 5)
    ];
    (* セッションが無い表でも、経過の通知と全施錠は成功し、その後に登録して解錠できる。 *)
    mkTimedGoldenScenario (mkTimingConfig 100 30 3%nat false) [1; 1] [
      TGElapsed 7 GDone;
      TGLockAll GDone;
      TGBase (GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256));
      TGTiming 256 0 None 0;
      TGBase (GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone);
      TGElapsed 7 GDone;
      TGTiming 256 7 None 0
    ]
  ].

(** [SPEC]
    すべてのシナリオの期待する出力と時刻の状態は、モデルと一致する。 *)
Theorem timed_handle_table_golden_suite_conformance :
  forallb timed_golden_scenario_conforms timed_handle_table_golden_suite = true.
Proof.
  vm_compute.
  reflexivity.
Qed.
