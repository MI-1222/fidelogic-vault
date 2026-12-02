(** * ハンドル表のゴールデンベクタモジュール。 *)
(** [SPEC]
    本モジュールは、[HandleTableFsm] の入力と出力の組を、Rust の実装と共有するベクタとして定義する。
    期待する出力がモデルの出力と一致することは [handle_table_golden_suite_conformance] で示す。
    Rust の [crates/fidelogic-wasm/src/handle_table/tests/golden.rs] は、
    本ファイルの [handle_table_golden_suite] を文字列として読み取り、実装の出力と照合する。
    定義の名前、構成子、引数の順序を変える場合は、Rust の読み取り処理も直すこと。 *)

From Stdlib Require Import Bool.
From Stdlib Require Import List.
Import ListNotations.
From Stdlib Require Import ZArith.ZArith.
From Fidelogic.Theories Require Import EnvelopeFsm.
From Fidelogic.Theories Require Import HandleTableFsm.

Local Open Scope Z_scope.

(** ** ベクタの型 *)

(** [MODEL]
    期待する出力。ハンドルは整数値、DEK は 1 要素の列に限りその値、付随データは識別子で表す。 *)
Inductive GoldenOutput : Type :=
  | GOpened : Z -> GoldenOutput
  | GDone : GoldenOutput
  | GObserved : Z -> Z -> GoldenOutput
  | GRejected : Z -> GoldenOutput.

(** [MODEL]
    ベクタの 1 手。末尾の引数が期待する出力である。
    [GState] は表を変えずに、ハンドルが指す状態を確かめる。 *)
Inductive GoldenStep : Type :=
  | GOpen : VaultState -> SlotStatus -> SlotStatus -> SlotStatus -> Z -> GoldenOutput -> GoldenStep
  | GUnlock : Z -> list EngineOp -> option AuthError -> GoldenOutput -> GoldenStep
  | GLock : Z -> GoldenOutput -> GoldenStep
  | GAccess : Z -> GoldenOutput -> GoldenStep
  | GDestroy : Z -> GoldenOutput -> GoldenStep
  | GState : Z -> option VaultState -> GoldenStep.

(** [MODEL]
    1 件のシナリオ。行ごとの最初の世代と、順に適用する手を持つ。
    DEK のバイトと付随データの識別子は、取り違えを検出できるように異なる値にする。 *)
Record GoldenScenario : Type := mkGoldenScenario {
  scenario_generations : list Z;
  scenario_steps : list GoldenStep;
}.

(** ** 照合 *)

(** [MODEL]
    指定した世代の空きの行。世代が 1 の行は、モデルの新しい表の行 [vacant_row] をそのまま使う。 *)
Definition golden_row (generation : Z) : Row Z :=
  if generation =? 1 then vacant_row else mkRow generation None.

(** [MODEL]
    指定した世代の、すべての行が空きの表。 *)
Definition golden_table (generations : list Z) : Table Z :=
  map golden_row generations.

(** [MODEL]
    モデルの出力の、ベクタの出力への変換。 *)
Definition golden_output (out : TableOutput Z) : option GoldenOutput :=
  match out with
  | OutOpened h => Some (GOpened (handle_to_raw h))
  | OutDone => Some GDone
  | OutObserved [byte] payload => Some (GObserved byte payload)
  | OutObserved _ _ => None
  | OutRejected status => Some (GRejected (wasm_status_code status))
  end.

(** [MODEL]
    ベクタの出力の一致判定。 *)
Definition golden_output_eqb (left right : GoldenOutput) : bool :=
  match left, right with
  | GOpened a, GOpened b => a =? b
  | GDone, GDone => true
  | GObserved a1 a2, GObserved b1 b2 => (a1 =? b1) && (a2 =? b2)
  | GRejected a, GRejected b => a =? b
  | _, _ => false
  end.

(** [MODEL]
    状態の参照結果の一致判定。 *)
Definition golden_state_eqb (left right : option VaultState) : bool :=
  match left, right with
  | Some a, Some b => vault_state_eqb a b
  | None, None => true
  | _, _ => false
  end.

(** [MODEL]
    手に対応する表への入力と、期待する出力。状態の参照は入力を持たない。 *)
Definition golden_input (step : GoldenStep) : option (TableInput Z * GoldenOutput) :=
  match step with
  | GOpen state argon2id prf recovery payload expected =>
      Some (InOpen state (mkKekSlots argon2id prf recovery) payload, expected)
  | GUnlock raw ops result expected =>
      Some (InUnlock (handle_of_raw raw) ops result, expected)
  | GLock raw expected => Some (InLock (handle_of_raw raw), expected)
  | GAccess raw expected => Some (InAccess (handle_of_raw raw), expected)
  | GDestroy raw expected => Some (InDestroy (handle_of_raw raw), expected)
  | GState _ _ => None
  end.

(** [MODEL]
    全手の照合。 *)
Fixpoint golden_steps_conform (t : Table Z) (steps : list GoldenStep) {struct steps} : bool :=
  match steps with
  | [] => true
  | step :: rest =>
      match golden_input step with
      | Some (inp, expected) =>
          let (next, out) := table_apply t inp in
          match golden_output out with
          | Some actual => golden_output_eqb actual expected && golden_steps_conform next rest
          | None => false
          end
      | None =>
          match step with
          | GState raw expected =>
              golden_state_eqb (lookup_state t (handle_of_raw raw)) expected &&
              golden_steps_conform t rest
          | _ => false
          end
      end
  end.

(** [MODEL]
    シナリオの照合。最初の世代が範囲内であることも確かめる。 *)
Definition golden_scenario_conforms (scenario : GoldenScenario) : bool :=
  forallb (fun generation => (0 <=? generation) && (generation <=? max_generation))
    (scenario_generations scenario) &&
  golden_steps_conform (golden_table (scenario_generations scenario)) (scenario_steps scenario).

(** ** ベクタ *)

(** [MODEL]
    Rust の実装と共有するシナリオ。順に、施錠と解錠の状態の全入力、解錠の失敗の原因、
    健全でないスロット、満杯と行の再利用、施錠状態でない状態機械の登録、無効なハンドル、
    世代の使い切り、使える行の無い表である。 *)
Definition handle_table_golden_suite : list GoldenScenario :=
  [
    (* 施錠状態と解錠状態の行への全入力と、破棄したハンドル。 *)
    mkGoldenScenario [1; 1] [
      GOpen Locked SlotValid SlotValid SlotValid 90 (GOpened 256);
      GState 256 (Some Locked);
      GLock 256 (GRejected 5);
      GAccess 256 (GRejected 5);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpFailUnlock] (Some ErrAuthenticationFailed) (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [190]] None GDone;
      GState 256 (Some Unlocked);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [17]] None (GRejected 5);
      GUnlock 256 [] (Some ErrAuthenticationFailed) (GRejected 5);
      GAccess 256 (GObserved 190 90);
      GState 256 (Some Unlocked);
      GLock 256 GDone;
      GState 256 (Some Locked);
      GAccess 256 (GRejected 5);
      GDestroy 256 GDone;
      GState 256 None;
      GOpen Locked SlotValid SlotValid SlotValid 91 (GOpened 512);
      GUnlock 512 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [191]] None GDone;
      GDestroy 512 GDone;
      GState 512 None;
      GUnlock 512 [] None (GRejected 5);
      GLock 512 (GRejected 5);
      GAccess 512 (GRejected 5);
      GDestroy 512 (GRejected 5)
    ];
    (* 解錠の失敗は、エラーの種類と状態機械の停止した位置によらない。 *)
    mkGoldenScenario [1] [
      GOpen Locked SlotValid SlotValid SlotValid 3 (GOpened 256);
      GUnlock 256 [] (Some ErrParse) (GRejected 4);
      GUnlock 256 [] (Some ErrCrypto) (GRejected 4);
      GUnlock 256 [] (Some ErrSystem) (GRejected 4);
      GUnlock 256 [] (Some ErrPrecis) (GRejected 4);
      GUnlock 256 [] (Some ErrSlotNotFound) (GRejected 4);
      GUnlock 256 [] (Some ErrInvalidState) (GRejected 4);
      GUnlock 256 [] (Some ErrAuthenticationFailed) (GRejected 4);
      GUnlock 256 [] (Some ErrRollbackDetected) (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpStartUnlock SlotArgon2id] (Some ErrAuthenticationFailed) (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [119]] (Some ErrParse) (GRejected 4);
      GState 256 (Some Locked);
      GAccess 256 (GRejected 5);
      GUnlock 256 [OpEmergencyZeroize] (Some ErrAuthenticationFailed) (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [] None (GRejected 4);
      GUnlock 256 [OpStartUnlock SlotArgon2id] None (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpEmergencyZeroize] None (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [1]; OpLock] None (GRejected 4);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [1]; OpZeroizeKey] None (GRejected 4);
      GState 256 (Some Locked);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [1]; OpZeroizeKey; OpReset] None (GRejected 4);
      GUnlock 256 [OpCompleteUnlock SlotArgon2id [1]] None (GRejected 4);
      GState 256 (Some Locked);
      GAccess 256 (GRejected 5);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [103]] None GDone;
      GAccess 256 (GObserved 103 3)
    ];
    (* 健全でないスロットでは解錠できない。 *)
    mkGoldenScenario [1] [
      GOpen Locked SlotInvalid SlotUnset SlotValid 7 (GOpened 256);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [107]] None (GRejected 4);
      GUnlock 256 [OpStartUnlock SlotPrf; OpCompleteUnlock SlotPrf [107]] None (GRejected 4);
      GState 256 (Some Locked);
      GAccess 256 (GRejected 5);
      GUnlock 256 [OpStartUnlock SlotRecovery; OpCompleteUnlock SlotRecovery [107]] None GDone;
      GAccess 256 (GObserved 107 7)
    ];
    (* 満杯の表の拒否と、破棄した行の再利用。古いハンドルは拒否され、他の行は変化しない。 *)
    mkGoldenScenario [1; 1] [
      GOpen Locked SlotValid SlotValid SlotValid 10 (GOpened 256);
      GOpen Locked SlotValid SlotValid SlotValid 11 (GOpened 257);
      GOpen Locked SlotValid SlotValid SlotValid 12 (GRejected 5);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [110]] None GDone;
      GUnlock 257 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [111]] None GDone;
      GDestroy 256 GDone;
      GOpen Locked SlotValid SlotValid SlotValid 13 (GOpened 512);
      GState 256 None;
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [110]] None (GRejected 5);
      GLock 256 (GRejected 5);
      GAccess 256 (GRejected 5);
      GDestroy 256 (GRejected 5);
      GState 512 (Some Locked);
      GAccess 257 (GObserved 111 11);
      GUnlock 512 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [113]] None GDone;
      GAccess 512 (GObserved 113 13)
    ];
    (* 施錠状態でない状態機械は登録せず、行を消費しない。 *)
    mkGoldenScenario [1] [
      GOpen Unlocking SlotValid SlotValid SlotValid 1 (GRejected 5);
      GOpen Unlocked SlotValid SlotValid SlotValid 2 (GRejected 5);
      GOpen Zeroized SlotValid SlotValid SlotValid 3 (GRejected 5);
      GState 256 None;
      GOpen Locked SlotValid SlotValid SlotValid 4 (GOpened 256)
    ];
    (* 無効なハンドルはすべての入力で拒否し、生きたセッションは変化しない。 *)
    mkGoldenScenario [1; 1; 1] [
      GOpen Locked SlotValid SlotValid SlotValid 17 (GOpened 256);
      GUnlock 256 [OpStartUnlock SlotArgon2id; OpCompleteUnlock SlotArgon2id [117]] None GDone;
      GState 0 None;
      GAccess 0 (GRejected 5);
      GDestroy 0 (GRejected 5);
      GState 4294967295 None;
      GAccess 4294967295 (GRejected 5);
      GDestroy 4294967295 (GRejected 5);
      GAccess 259 (GRejected 5);
      GDestroy 259 (GRejected 5);
      GAccess 511 (GRejected 5);
      GAccess 257 (GRejected 5);
      GLock 257 (GRejected 5);
      GDestroy 257 (GRejected 5);
      GState 512 None;
      GUnlock 512 [] None (GRejected 5);
      GLock 512 (GRejected 5);
      GAccess 512 (GRejected 5);
      GDestroy 512 (GRejected 5);
      GState 256 (Some Unlocked);
      GAccess 256 (GObserved 117 17)
    ];
    (* 世代を使い切った行は使わず、その行のハンドルは拒否する。 *)
    mkGoldenScenario [16777214; 1] [
      GOpen Locked SlotValid SlotValid SlotValid 1 (GOpened 4294966784);
      GDestroy 4294966784 GDone;
      GOpen Locked SlotValid SlotValid SlotValid 2 (GOpened 4294967040);
      GAccess 4294966784 (GRejected 5);
      GDestroy 4294967040 GDone;
      GState 4294967040 None;
      GOpen Locked SlotValid SlotValid SlotValid 3 (GOpened 257);
      GOpen Locked SlotValid SlotValid SlotValid 4 (GRejected 5);
      GUnlock 4294967040 [] None (GRejected 5);
      GLock 4294967040 (GRejected 5);
      GAccess 4294967040 (GRejected 5);
      GDestroy 4294967040 (GRejected 5);
      GState 0 None;
      GDestroy 0 (GRejected 5);
      GState 256 None;
      GDestroy 256 (GRejected 5)
    ];
    (* 容量が 0 の表は登録を拒否する。 *)
    mkGoldenScenario [] [
      GOpen Locked SlotValid SlotValid SlotValid 1 (GRejected 5);
      GState 256 None
    ];
    (* 使わない行だけの表は登録を拒否する。 *)
    mkGoldenScenario [0] [
      GOpen Locked SlotValid SlotValid SlotValid 1 (GRejected 5);
      GState 0 None;
      GAccess 0 (GRejected 5)
    ]
  ].

(** [SPEC]
    すべてのシナリオの期待する出力は、モデルの出力と一致する。 *)
Theorem handle_table_golden_suite_conformance :
  forallb golden_scenario_conforms handle_table_golden_suite = true.
Proof.
  vm_compute.
  reflexivity.
Qed.
