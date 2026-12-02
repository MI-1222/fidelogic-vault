(** * 時間と権限を含むハンドル表の状態機械モジュール。 *)
(** [SPEC]
    本モジュールは、[HandleTableFsm] の表に、無操作の期限、再認証の有効期間、再認証の連続失敗の上限を加えた形式モデルである。
    表そのものは [HandleTableFsm] の [table_apply] と [table_lock] だけで進み、
    行ごとの時刻の状態 ([RowTiming]) は、表と同じ長さの別の列で持つ。
    時刻の入力が表に与える変化は施錠だけであり、解錠は [HandleTableFsm] の解錠の成功でしか起きない。
    対応する Rust の実装は [crates/fidelogic-wasm/src/handle_table.rs] の [HandleTable] で、
    [TimedHandleTableGolden] のベクタとの照合で、モデルとの一致を確かめる。

    モデルの対象外は次のとおりである。

    - 時計の正しさ。経過時間は、呼び出し側が差分として渡す値であり、実際の時間との一致は扱わない。
    - 経過時間の通知が来ない場合の期限切れ。通知が無ければ、施錠は起きない。
    - 資格情報の照合の中身。再認証は、照合の結果 (成功、または原因つきの失敗) を入力として受け取る。
    - 特権操作そのものの処理。特権操作は、許可されるかどうかだけを扱う。
    - 失敗の応答にかかる時間、Worker の停止、ホストの画面や保存の処理。 *)

From Stdlib Require Import Bool.
From Stdlib Require Import List.
Import ListNotations.
From Stdlib Require Import ZArith.ZArith.
From Stdlib Require Import Arith.PeanoNat.
From Stdlib Require Import Lia.
From Fidelogic Require Import Tactics.
From Fidelogic.Theories Require Import EnvelopeFsm.
From Fidelogic.Theories Require Import HandleTableFsm.

Local Open Scope Z_scope.

(** ** 時間の表現 *)

(** [MODEL]
    64 ビット符号なし整数の最大値。経過時間の上限である。 *)
Definition u64_max : Z := 18446744073709551615.

(** [MODEL]
    経過時間の飽和加算。加える値の負の部分は 0 として扱い、結果は [u64_max] を超えない。 *)
Definition sat_add (a b : Z) : Z := Z.min (a + Z.max 0 b) u64_max.

(** [SPEC]
    範囲内の経過時間に加えても、値は減らず、上限を超えない。巻き戻りは起きない。 *)
Lemma sat_add_range : forall (a b : Z),
  0 <= a <= u64_max ->
  a <= sat_add a b /\ sat_add a b <= u64_max.
Proof.
  intros a b Ha.
  unfold sat_add.
  pose proof (Z.le_max_l 0 b) as Hmax.
  split.
  - apply Z.min_glb; lia.
  - apply Z.le_min_r.
Qed.

(** [MODEL]
    時間に関する設定。無操作の上限、再認証の有効期間 (窓)、再認証の連続失敗の上限、
    特権操作の成功で再認証を使い切るかどうかを持つ。 *)
Record TimingConfig : Type := mkTimingConfig {
  timing_idle_limit : Z;
  timing_reauth_window : Z;
  timing_failure_limit : nat;
  timing_single_use : bool;
}.

(** [MODEL]
    設定の健全性。上限と窓は正で [u64_max] 以下、失敗の上限は 1 以上である。 *)
Definition config_wf (cfg : TimingConfig) : Prop :=
  0 < timing_idle_limit cfg <= u64_max /\
  0 < timing_reauth_window cfg <= u64_max /\
  (0 < timing_failure_limit cfg)%nat.

(** [MODEL]
    行ごとの時刻の状態。無操作の経過、再認証からの経過 (再認証が無ければ [None])、再認証の連続失敗数を持つ。 *)
Record RowTiming : Type := mkRowTiming {
  idle_elapsed : Z;
  reauth_elapsed : option Z;
  failure_count : nat;
}.

(** [MODEL]
    解錠の直後、または施錠している行の時刻の状態。 *)
Definition fresh_timing : RowTiming := mkRowTiming 0 None 0%nat.

(** [MODEL]
    解錠状態の行の時刻の状態が満たす条件。無操作の経過は上限未満で、連続失敗数は上限未満である。 *)
Definition timing_ok (cfg : TimingConfig) (tm : RowTiming) : Prop :=
  0 <= idle_elapsed tm < timing_idle_limit cfg /\
  (failure_count tm < timing_failure_limit cfg)%nat.

(** ** 列の操作 *)

(** [MODEL]
    [i] 番目の要素の置き換え。範囲外の添字は列を変えない。 *)
Fixpoint set_nth {A : Type} (l : list A) (i : nat) (x : A) {struct l} : list A :=
  match l, i with
  | [], _ => []
  | _ :: rest, O => x :: rest
  | y :: rest, S j => y :: set_nth rest j x
  end.

(** [SPEC]
    要素の置き換えは、列の長さを変えない。 *)
Lemma set_nth_length : forall {A : Type} (l : list A) (i : nat) (x : A),
  length (set_nth l i x) = length l.
Proof.
  intros A l.
  induction l as [| y rest IH]; intros i x.
  - reflexivity.
  - destruct i as [| j]; cbn [set_nth length].
    + reflexivity.
    + f_equal. apply IH.
Qed.

(** [SPEC]
    置き換えた添字の要素は、新しい値になる。 *)
Lemma nth_set_nth_same : forall {A : Type} (l : list A) (i : nat) (x d : A),
  (i < length l)%nat ->
  nth i (set_nth l i x) d = x.
Proof.
  intros A l.
  induction l as [| y rest IH]; intros i x d Hlt.
  - cbn [length] in Hlt. lia.
  - destruct i as [| j]; cbn [set_nth nth length] in *.
    + reflexivity.
    + apply IH. lia.
Qed.

(** [SPEC]
    置き換えた添字以外の要素は変化しない。 *)
Lemma nth_set_nth_other : forall {A : Type} (l : list A) (i j : nat) (x d : A),
  i <> j ->
  nth j (set_nth l i x) d = nth j l d.
Proof.
  intros A l.
  induction l as [| y rest IH]; intros i j x d Hneq.
  - reflexivity.
  - destruct i as [| i']; destruct j as [| j']; cbn [set_nth nth].
    + exfalso. apply Hneq. reflexivity.
    + reflexivity.
    + reflexivity.
    + apply IH. intro Heq. apply Hneq. f_equal. exact Heq.
Qed.

(** [MODEL]
    [i] 番目の行の時刻の状態。範囲外は施錠している行と同じ値を返す。 *)
Definition timing_at (ts : list RowTiming) (i : nat) : RowTiming := nth i ts fresh_timing.

(** [MODEL]
    [i] 番目の行の時刻の状態の置き換え。 *)
Definition set_timing (ts : list RowTiming) (i : nat) (tm : RowTiming) : list RowTiming :=
  set_nth ts i tm.

(** [SPEC]
    置き換えた添字の時刻の状態は、新しい値になる。 *)
Lemma timing_at_set_same : forall (ts : list RowTiming) (i : nat) (tm : RowTiming),
  (i < length ts)%nat ->
  timing_at (set_timing ts i tm) i = tm.
Proof.
  intros ts i tm Hlt.
  unfold timing_at, set_timing.
  apply nth_set_nth_same. exact Hlt.
Qed.

(** [SPEC]
    置き換えた添字以外の時刻の状態は変化しない。 *)
Lemma timing_at_set_other : forall (ts : list RowTiming) (i j : nat) (tm : RowTiming),
  i <> j ->
  timing_at (set_timing ts i tm) j = timing_at ts j.
Proof.
  intros ts i j tm Hneq.
  unfold timing_at, set_timing.
  apply nth_set_nth_other. exact Hneq.
Qed.

(** ** 入力と表の型 *)

(** [MODEL]
    時刻つきの表への入力。[TIBase] は [HandleTableFsm] の入力そのものである。
    [TIElapsed] は経過時間の通知 (差分) で、全行に作用する。[TILockAll] は全行の施錠である。
    [TIReauth] は再認証で、資格情報の照合の結果 ([None] は成功) を持つ。
    [TIPrivileged] は特権操作の要求である。 *)
Inductive TimedInput (P : Type) : Type :=
  | TIBase : TableInput P -> TimedInput P
  | TIElapsed : Z -> TimedInput P
  | TILockAll : TimedInput P
  | TIReauth : Handle -> option AuthError -> TimedInput P
  | TIPrivileged : Handle -> TimedInput P.

Arguments TIBase {P} _.
Arguments TIElapsed {P} _.
Arguments TILockAll {P}.
Arguments TIReauth {P} _ _.
Arguments TIPrivileged {P} _.

(** [MODEL]
    時刻つきの表。基になる表と、表と同じ長さの時刻の状態の列を持つ。 *)
Record TimedTable (P : Type) : Type := mkTimedTable {
  tt_table : Table P;
  tt_timings : list RowTiming;
}.

Arguments mkTimedTable {P} _ _.
Arguments tt_table {P} _.
Arguments tt_timings {P} _.

Section TimedHandleTable.

Context {P : Type}.

(** ** 行の施錠 *)

(** [MODEL]
    行が解錠状態のセッションを持つかどうか。 *)
Definition row_unlockedb (r : Row P) : bool :=
  match row_session r with
  | Some s =>
      match vms_state (session_machine s) with
      | Unlocked => true
      | _ => false
      end
  | None => false
  end.

(** [MODEL]
    [i] 番目の行が、解錠状態のセッションを持つかどうか。範囲外は偽である。 *)
Definition row_unlocked_at (t : Table P) (i : nat) : bool :=
  match nth_error t i with
  | Some r => row_unlockedb r
  | None => false
  end.

(** [MODEL]
    行の施錠。解錠状態のセッションだけを施錠状態にし、世代、スロット構成、付随データは変えない。 *)
Definition lock_row (r : Row P) : Row P :=
  match row_session r with
  | Some s =>
      match vms_state (session_machine s) with
      | Unlocked =>
          mkRow (row_generation r)
            (Some (mkSession (session_slots s) locked_machine (session_payload s)))
      | _ => r
      end
  | None => r
  end.

(** [MODEL]
    [i] 番目の行を指すハンドル。世代は行の世代である。範囲外の添字は、どの行も指さない。 *)
Definition row_handle (t : Table P) (i : nat) : Handle :=
  mkHandle i (match nth_error t i with Some r => row_generation r | None => 0 end).

(** [MODEL]
    [i] 番目の行の施錠。[HandleTableFsm] の [InLock] を、その行を指すハンドルで適用した結果である。 *)
Definition lock_index (t : Table P) (i : nat) : Table P :=
  fst (table_apply t (InLock (row_handle t i))).

(** [SPEC]
    施錠した行は、解錠状態のセッションを持たない。 *)
Lemma row_unlockedb_lock_row : forall (r : Row P),
  row_unlockedb (lock_row r) = false.
Proof.
  intros r.
  unfold lock_row.
  destruct (row_session r) as [s |] eqn:Hsession.
  - destruct (vms_state (session_machine s)) eqn:Hstate.
    + unfold row_unlockedb. rewrite Hsession, Hstate. reflexivity.
    + unfold row_unlockedb. rewrite Hsession, Hstate. reflexivity.
    + unfold row_unlockedb. cbn [row_session session_machine vms_state]. reflexivity.
    + unfold row_unlockedb. rewrite Hsession, Hstate. reflexivity.
  - unfold row_unlockedb. rewrite Hsession. reflexivity.
Qed.

(** [SPEC]
    解錠状態でない行の施錠は、行を変えない。 *)
Lemma lock_row_not_unlocked : forall (r : Row P),
  row_unlockedb r = false ->
  lock_row r = r.
Proof.
  intros r Hnot.
  unfold lock_row.
  unfold row_unlockedb in Hnot.
  destruct (row_session r) as [s |]; [| reflexivity].
  destruct (vms_state (session_machine s)); try reflexivity.
  discriminate Hnot.
Qed.

(** [SPEC]
    行の施錠は、2 回行っても結果が変わらない。 *)
Lemma lock_row_idempotent : forall (r : Row P),
  lock_row (lock_row r) = lock_row r.
Proof.
  intros r.
  apply lock_row_not_unlocked.
  apply row_unlockedb_lock_row.
Qed.

(** [SPEC]
    同じ行への置き換えは、表を変えない。 *)
Lemma replace_row_self : forall (t : Table P) (j : nat) (r : Row P),
  nth_error t j = Some r ->
  replace_row t j r = t.
Proof.
  induction t as [| x rest IH]; intros j r Hnth.
  - destruct j; discriminate Hnth.
  - destruct j as [| j']; cbn [nth_error replace_row] in *.
    + inv Hnth. reflexivity.
    + f_equal. apply IH. exact Hnth.
Qed.

(** [SPEC]
    範囲外の添字への置き換えは、範囲外のままである。 *)
Lemma nth_error_replace_row_none : forall (t : Table P) (i j : nat) (r : Row P),
  nth_error t j = None ->
  nth_error (replace_row t i r) j = None.
Proof.
  induction t as [| x rest IH]; intros i j r Hnth.
  - destruct j; destruct i; reflexivity.
  - destruct i as [| i']; destruct j as [| j']; cbn [replace_row nth_error] in *.
    + discriminate Hnth.
    + exact Hnth.
    + discriminate Hnth.
    + apply IH. exact Hnth.
Qed.

(** [SPEC]
    [i] 番目の行の施錠は、その行を施錠した行に置き換える (範囲外なら表を変えない)。 *)
Lemma lock_index_eq : forall (t : Table P) (j : nat),
  lock_index t j =
  match nth_error t j with
  | Some r => replace_row t j (lock_row r)
  | None => t
  end.
Proof.
  intros t j.
  unfold lock_index, row_handle.
  destruct (nth_error t j) as [r |] eqn:Hnth.
  - cbn [table_apply].
    unfold table_lock, lookup.
    cbn [handle_index handle_generation].
    rewrite Hnth.
    rewrite Z.eqb_refl.
    destruct (row_session r) as [s |] eqn:Hsession.
    + destruct (vms_state (session_machine s)) eqn:Hstate.
      * unfold lock_row. rewrite Hsession, Hstate.
        rewrite replace_row_self by exact Hnth. reflexivity.
      * unfold lock_row. rewrite Hsession, Hstate.
        rewrite replace_row_self by exact Hnth. reflexivity.
      * unfold set_session_machine, lock_row.
        cbn [fst handle_index handle_generation].
        rewrite Hsession, Hstate. reflexivity.
      * unfold lock_row. rewrite Hsession, Hstate.
        rewrite replace_row_self by exact Hnth. reflexivity.
    + unfold lock_row. rewrite Hsession.
      rewrite replace_row_self by exact Hnth. reflexivity.
  - cbn [table_apply].
    unfold table_lock, lookup.
    cbn [handle_index handle_generation].
    rewrite Hnth. reflexivity.
Qed.

(** [SPEC]
    [j] 番目の行の施錠は、その行だけを施錠した行にし、他の行を変えない。 *)
Lemma lock_index_nth : forall (t : Table P) (i j : nat),
  nth_error (lock_index t j) i =
  if Nat.eqb i j then option_map lock_row (nth_error t i) else nth_error t i.
Proof.
  intros t i j.
  rewrite lock_index_eq.
  destruct (nth_error t j) as [r |] eqn:Hnth.
  - destruct (Nat.eqb i j) eqn:Hij.
    + apply Nat.eqb_eq in Hij. subst i.
      rewrite (nth_error_replace_row_same t j (lock_row r) r Hnth).
      rewrite Hnth. reflexivity.
    + apply Nat.eqb_neq in Hij.
      apply nth_error_replace_row_other.
      intro Heq. apply Hij. symmetry. exact Heq.
  - destruct (Nat.eqb i j) eqn:Hij.
    + apply Nat.eqb_eq in Hij. subst i.
      rewrite Hnth. reflexivity.
    + reflexivity.
Qed.

(** [SPEC]
    行の施錠は、行数を変えない。 *)
Lemma lock_index_length : forall (t : Table P) (j : nat),
  length (lock_index t j) = length t.
Proof.
  intros t j.
  rewrite lock_index_eq.
  destruct (nth_error t j) as [r |]; [| reflexivity].
  apply replace_row_length.
Qed.

(** [SPEC]
    複数の行の施錠は、行数を変えない。 *)
Lemma lock_indices_length : forall (idxs : list nat) (t : Table P),
  length (fold_left lock_index idxs t) = length t.
Proof.
  induction idxs as [| j rest IH]; intros t.
  - reflexivity.
  - cbn [fold_left].
    rewrite IH.
    apply lock_index_length.
Qed.

(** [SPEC]
    施錠する添字の列に含まれない行は、変化しない。 *)
Lemma lock_indices_nth_notin : forall (idxs : list nat) (t : Table P) (i : nat),
  ~ In i idxs ->
  nth_error (fold_left lock_index idxs t) i = nth_error t i.
Proof.
  induction idxs as [| j rest IH]; intros t i Hnotin.
  - reflexivity.
  - cbn [fold_left].
    assert (Hij : i <> j) by (intro Heq; apply Hnotin; left; symmetry; exact Heq).
    assert (Hrest : ~ In i rest) by (intro Hin; apply Hnotin; right; exact Hin).
    rewrite (IH _ _ Hrest).
    rewrite lock_index_nth.
    apply Nat.eqb_neq in Hij.
    rewrite Hij.
    reflexivity.
Qed.

(** [SPEC]
    施錠する添字の列に含まれる行は、施錠した行になる。 *)
Lemma lock_indices_nth_in : forall (idxs : list nat) (t : Table P) (i : nat),
  In i idxs ->
  nth_error (fold_left lock_index idxs t) i = option_map lock_row (nth_error t i).
Proof.
  induction idxs as [| j rest IH]; intros t i Hin.
  - contradiction.
  - cbn [fold_left].
    destruct (in_dec Nat.eq_dec i rest) as [Hrest | Hrest].
    + rewrite (IH _ _ Hrest).
      rewrite lock_index_nth.
      destruct (Nat.eqb i j).
      * destruct (nth_error t i) as [r |]; cbn [option_map]; [| reflexivity].
        rewrite lock_row_idempotent. reflexivity.
      * reflexivity.
    + destruct Hin as [Heq | Hin]; [| contradiction].
      subst j.
      rewrite (lock_indices_nth_notin rest (lock_index t i) i Hrest).
      rewrite lock_index_nth.
      rewrite Nat.eqb_refl.
      reflexivity.
Qed.

(** [SPEC]
    複数の行の施錠は、[InLock] の入力列の適用で模倣できる。 *)
Lemma lock_indices_simulated : forall (idxs : list nat) (t : Table P),
  exists (handles : list Handle),
    fold_left lock_index idxs t = table_run t (map (fun h => InLock h) handles).
Proof.
  induction idxs as [| j rest IH]; intros t.
  - exists []. reflexivity.
  - cbn [fold_left].
    destruct (IH (lock_index t j)) as [handles Hhandles].
    exists (row_handle t j :: handles).
    rewrite Hhandles.
    cbn [map table_run fold_left].
    reflexivity.
Qed.

(** ** 時刻つきの遷移 *)

(** [MODEL]
    無操作の経過だけを 0 に戻した時刻の状態。再認証からの経過と連続失敗数は保つ。 *)
Definition touch_timing (tm : RowTiming) : RowTiming :=
  mkRowTiming 0 (reauth_elapsed tm) (failure_count tm).

(** [MODEL]
    [HandleTableFsm] の入力が成功した後の、時刻の状態の列。
    登録、解錠、施錠、破棄の成功は対象の行を初期の状態に戻し、エントリの参照の成功は無操作の経過だけを 0 に戻す。
    拒否された入力は、時刻の状態を変えない。 *)
Definition base_timings (ts : list RowTiming) (inp : TableInput P) (out : TableOutput P)
  : list RowTiming :=
  match inp, out with
  | InOpen _ _ _, OutOpened h => set_timing ts (handle_index h) fresh_timing
  | InUnlock h _ _, OutDone => set_timing ts (handle_index h) fresh_timing
  | InLock h, OutDone => set_timing ts (handle_index h) fresh_timing
  | InDestroy h, OutDone => set_timing ts (handle_index h) fresh_timing
  | InAccess h, OutObserved _ _ =>
      set_timing ts (handle_index h) (touch_timing (timing_at ts (handle_index h)))
  | _, _ => ts
  end.

(** [MODEL]
    [HandleTableFsm] の入力の適用。表は [table_apply] で進み、時刻の状態は [base_timings] で進む。 *)
Definition timed_base (tt : TimedTable P) (inp : TableInput P) : TimedTable P * TableOutput P :=
  match table_apply (tt_table tt) inp with
  | (t', out) => (mkTimedTable t' (base_timings (tt_timings tt) inp out), out)
  end.

(** [MODEL]
    経過時間 [delta] を加えた後の、1 行の時刻の状態。
    解錠状態の行は、無操作の経過と再認証からの経過を [sat_add] で進める。
    無操作の経過が上限以上になった行は、初期の状態に戻す。 *)
Definition elapse_timing (cfg : TimingConfig) (delta : Z) (r : Row P) (tm : RowTiming) : RowTiming :=
  if row_unlockedb r then
    let idle := sat_add (idle_elapsed tm) delta in
    if timing_idle_limit cfg <=? idle then fresh_timing
    else mkRowTiming idle
           (option_map (fun e => sat_add e delta) (reauth_elapsed tm))
           (failure_count tm)
  else tm.

(** [MODEL]
    経過時間 [delta] を加えると期限に達する行かどうか。解錠状態で、無操作の経過が上限以上になる行である。 *)
Definition row_expiredb (cfg : TimingConfig) (delta : Z) (r : Row P) (tm : RowTiming) : bool :=
  row_unlockedb r && (timing_idle_limit cfg <=? sat_add (idle_elapsed tm) delta).

(** [MODEL]
    期限に達する行の添字の列。 *)
Definition expired_indices (cfg : TimingConfig) (delta : Z) (t : Table P) (ts : list RowTiming)
  : list nat :=
  filter
    (fun i =>
      match nth_error t i with
      | Some r => row_expiredb cfg delta r (timing_at ts i)
      | None => false
      end)
    (seq 0 (length t)).

(** [MODEL]
    経過時間の通知。全行に経過時間を加え、期限に達した行を施錠する。 *)
Definition timed_elapse (cfg : TimingConfig) (tt : TimedTable P) (delta : Z)
  : TimedTable P * TableOutput P :=
  let t := tt_table tt in
  let ts := tt_timings tt in
  (mkTimedTable
     (fold_left lock_index (expired_indices cfg delta t ts) t)
     (map
        (fun i =>
          match nth_error t i with
          | Some r => elapse_timing cfg delta r (timing_at ts i)
          | None => timing_at ts i
          end)
        (seq 0 (length t))),
   OutDone).

(** [MODEL]
    全行の施錠。全行の時刻の状態を初期の状態に戻す。 *)
Definition timed_lock_all (tt : TimedTable P) : TimedTable P * TableOutput P :=
  let t := tt_table tt in
  (mkTimedTable (fold_left lock_index (seq 0 (length t)) t) (repeat fresh_timing (length t)),
   OutDone).

(** [MODEL]
    再認証。解錠状態のセッションだけを受け付け、それ以外は資格情報の結果によらず状態の誤りで拒否する。
    成功すると、再認証からの経過を 0 にし、無操作の経過と連続失敗数を 0 に戻す。
    失敗は原因によらず認証の失敗を返し、連続失敗数を 1 増やす。増やした値が上限に達したら、セッションを施錠する。 *)
Definition timed_reauth (cfg : TimingConfig) (tt : TimedTable P) (h : Handle)
  (result : option AuthError) : TimedTable P * TableOutput P :=
  let t := tt_table tt in
  let ts := tt_timings tt in
  match lookup_state t h with
  | Some Unlocked =>
      let i := handle_index h in
      let tm := timing_at ts i in
      match result with
      | None =>
          (mkTimedTable t (set_timing ts i (mkRowTiming 0 (Some 0) 0%nat)), OutDone)
      | Some _ =>
          let failures := S (failure_count tm) in
          if Nat.leb (timing_failure_limit cfg) failures
          then
            (mkTimedTable (lock_index t i) (set_timing ts i fresh_timing),
             OutRejected StatusAuthenticationFailed)
          else
            (mkTimedTable t
               (set_timing ts i (mkRowTiming (idle_elapsed tm) (reauth_elapsed tm) failures)),
             OutRejected StatusAuthenticationFailed)
      end
  | _ => (tt, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    特権操作の要求。解錠状態で、再認証からの経過が窓未満の場合だけ許可する。
    許可すると、無操作の経過を 0 に戻し、1 回で使い切る設定では再認証を失効させる。
    それ以外は状態の誤りで拒否し、表も時刻の状態も変えない。 *)
Definition timed_privileged (cfg : TimingConfig) (tt : TimedTable P) (h : Handle)
  : TimedTable P * TableOutput P :=
  let t := tt_table tt in
  let ts := tt_timings tt in
  match lookup_state t h with
  | Some Unlocked =>
      let i := handle_index h in
      let tm := timing_at ts i in
      match reauth_elapsed tm with
      | Some e =>
          if e <? timing_reauth_window cfg
          then
            (mkTimedTable t
               (set_timing ts i
                  (mkRowTiming 0 (if timing_single_use cfg then None else Some e) (failure_count tm))),
             OutDone)
          else (tt, OutRejected StatusInvalidState)
      | None => (tt, OutRejected StatusInvalidState)
      end
  | _ => (tt, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    時刻つきの入力の適用。 *)
Definition timed_apply (cfg : TimingConfig) (tt : TimedTable P) (inp : TimedInput P)
  : TimedTable P * TableOutput P :=
  match inp with
  | TIBase base => timed_base tt base
  | TIElapsed delta => timed_elapse cfg tt delta
  | TILockAll => timed_lock_all tt
  | TIReauth h result => timed_reauth cfg tt h result
  | TIPrivileged h => timed_privileged cfg tt h
  end.

(** [MODEL]
    入力列を適用した後の、時刻つきの表。 *)
Definition timed_run (cfg : TimingConfig) (tt : TimedTable P) (inputs : list (TimedInput P))
  : TimedTable P :=
  fold_left (fun current inp => fst (timed_apply cfg current inp)) inputs tt.

(** [MODEL]
    行数 [n] の、すべての行が空きの時刻つきの表。 *)
Definition timed_new (n : nat) : TimedTable P :=
  mkTimedTable (new_table n) (repeat fresh_timing n).


(** ** ハンドルと行の対応 *)

(** [SPEC]
    解錠状態を指すハンドルは、世代が一致する解錠状態の行を指す。 *)
Lemma lookup_state_unlocked_row : forall (t : Table P) (h : Handle),
  lookup_state t h = Some Unlocked ->
  exists (r : Row P),
    nth_error t (handle_index h) = Some r /\
    row_generation r = handle_generation h /\
    row_unlockedb r = true.
Proof.
  intros t h Hstate.
  unfold lookup_state in Hstate.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Hstate].
  cbn [option_map] in Hstate.
  injection Hstate as Hunlocked.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth [Hgeneration Hsession]]].
  exists r.
  split; [exact Hnth | split; [exact Hgeneration |]].
  unfold row_unlockedb.
  rewrite Hsession, Hunlocked.
  reflexivity.
Qed.

(** [SPEC]
    世代が一致する行を指すハンドルの状態は、その行のセッションの状態である。 *)
Lemma lookup_state_of_row : forall (t : Table P) (h : Handle) (r : Row P),
  nth_error t (handle_index h) = Some r ->
  row_generation r = handle_generation h ->
  lookup_state t h = option_map (fun s => vms_state (session_machine s)) (row_session r).
Proof.
  intros t h r Hnth Hgeneration.
  unfold lookup_state, lookup.
  rewrite Hnth, Hgeneration, Z.eqb_refl.
  reflexivity.
Qed.

(** [SPEC]
    解錠状態の行を施錠すると、世代はそのままで、施錠状態のセッションを持つ。 *)
Lemma lock_row_locked : forall (r : Row P),
  row_unlockedb r = true ->
  row_generation (lock_row r) = row_generation r /\
  option_map (fun s => vms_state (session_machine s)) (row_session (lock_row r)) = Some Locked.
Proof.
  intros r Hunlocked.
  unfold row_unlockedb in Hunlocked.
  unfold lock_row.
  destruct (row_session r) as [s |]; [| discriminate Hunlocked].
  destruct (vms_state (session_machine s)); try discriminate Hunlocked.
  cbn [row_generation row_session option_map session_machine vms_state locked_machine].
  split; reflexivity.
Qed.

(** [SPEC]
    セッションの実行時状態の置き換えは、置き換えた行以外を変えない。 *)
Lemma set_session_machine_nth_other : forall (t : Table P) (h : Handle) (s : Session P)
  (m : VaultMachineState) (i : nat),
  i <> handle_index h ->
  nth_error (set_session_machine t h s m) i = nth_error t i.
Proof.
  intros t h s m i Hneq.
  unfold set_session_machine.
  apply nth_error_replace_row_other.
  intro Heq. apply Hneq. symmetry. exact Heq.
Qed.

(** [SPEC]
    セッションの実行時状態を置き換えた行が解錠状態かどうかは、新しい実行時状態で決まる。 *)
Lemma set_session_machine_unlocked_at : forall (t : Table P) (h : Handle) (s : Session P)
  (m : VaultMachineState),
  lookup t h = Some s ->
  row_unlocked_at (set_session_machine t h s m) (handle_index h) =
  match vms_state m with Unlocked => true | _ => false end.
Proof.
  intros t h s m Hlookup.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
  unfold row_unlocked_at, set_session_machine.
  rewrite (nth_error_replace_row_same t (handle_index h) _ r Hnth).
  unfold row_unlockedb.
  cbn [row_session session_machine].
  reflexivity.
Qed.

(** [SPEC]
    [HandleTableFsm] の 1 入力は、行数を変えない。 *)
Lemma table_apply_length : forall (t : Table P) (inp : TableInput P),
  length (fst (table_apply t inp)) = length t.
Proof.
  intros t inp.
  destruct inp as [state slots payload | h ops result | h | h | h]; cbn [table_apply].
  - unfold table_open.
    destruct state; try reflexivity.
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[t' h] |] eqn:Hopen;
      [| reflexivity].
    destruct (open_rows_spec _ _ _ _ Hopen) as [r [_ [_ [_ [Htable _]]]]].
    cbn [fst].
    rewrite Htable.
    apply replace_row_length.
  - unfold table_unlock.
    destruct (lookup t h) as [s |]; [| reflexivity].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked); [| reflexivity].
    destruct result as [error |];
      [| destruct (vms_state (engine_run (session_slots s) (session_machine s) ops))];
      cbn [fst]; unfold set_session_machine; apply replace_row_length.
  - unfold table_lock.
    destruct (lookup t h) as [s |]; [| reflexivity].
    destruct (vms_state (session_machine s)); try reflexivity.
    cbn [fst]. unfold set_session_machine. apply replace_row_length.
  - unfold table_access.
    destruct (lookup t h) as [s |]; [| reflexivity].
    destruct (vms_state (session_machine s)); try reflexivity.
    destruct (observe_dek (session_machine s)); reflexivity.
  - unfold table_destroy.
    destruct (lookup t h) as [s |]; [| reflexivity].
    cbn [fst]. apply replace_row_length.
Qed.

(** ** 時刻の不変条件 *)

(** [MODEL]
    時刻つきの表の不変条件。時刻の状態の列は表と同じ長さで、解錠状態の行の時刻の状態は [timing_ok] を満たす。 *)
Definition timed_inv (cfg : TimingConfig) (tt : TimedTable P) : Prop :=
  length (tt_timings tt) = length (tt_table tt) /\
  forall (i : nat),
    row_unlocked_at (tt_table tt) i = true ->
    timing_ok cfg (timing_at (tt_timings tt) i).

(** [SPEC]
    1 つの行だけが変わる遷移は、その行が解錠状態のとき時刻の状態が条件を満たすなら、不変条件を保存する。 *)
Lemma timed_inv_update_one : forall (cfg : TimingConfig) (t t' : Table P)
  (ts ts' : list RowTiming) (j : nat),
  timed_inv cfg (mkTimedTable t ts) ->
  length ts' = length t' ->
  (forall (i : nat), i <> j ->
    nth_error t' i = nth_error t i /\ timing_at ts' i = timing_at ts i) ->
  (row_unlocked_at t' j = true -> timing_ok cfg (timing_at ts' j)) ->
  timed_inv cfg (mkTimedTable t' ts').
Proof.
  intros cfg t t' ts ts' j [_ Hinv] Hlen Hother Hj.
  unfold timed_inv.
  cbn [tt_table tt_timings].
  split; [exact Hlen |].
  intros i Hunlocked.
  destruct (Nat.eq_dec i j) as [Heq | Hneq].
  - subst i. apply Hj. exact Hunlocked.
  - destruct (Hother i Hneq) as [Hnth Htiming].
    rewrite Htiming.
    apply Hinv.
    cbn [tt_table].
    unfold row_unlocked_at in Hunlocked |- *.
    rewrite <- Hnth.
    exact Hunlocked.
Qed.

(** [SPEC]
    セッションの実行時状態だけを置き換える遷移は、置き換えた行が解錠状態のとき時刻の状態が条件を満たすなら、
    不変条件を保存する。 *)
Lemma timed_inv_set_machine : forall (cfg : TimingConfig) (t : Table P) (ts ts' : list RowTiming)
  (h : Handle) (s : Session P) (m : VaultMachineState),
  timed_inv cfg (mkTimedTable t ts) ->
  lookup t h = Some s ->
  length ts' = length t ->
  (forall (i : nat), i <> handle_index h -> timing_at ts' i = timing_at ts i) ->
  (vms_state m = Unlocked -> timing_ok cfg (timing_at ts' (handle_index h))) ->
  timed_inv cfg (mkTimedTable (set_session_machine t h s m) ts').
Proof.
  intros cfg t ts ts' h s m Hinv Hlookup Hlen Hother Hunlocked.
  apply (timed_inv_update_one cfg t _ ts ts' (handle_index h) Hinv).
  - unfold set_session_machine. rewrite replace_row_length. exact Hlen.
  - intros i Hneq.
    split.
    + apply set_session_machine_nth_other. exact Hneq.
    + apply Hother. exact Hneq.
  - intro Hrow.
    rewrite (set_session_machine_unlocked_at t h s m Hlookup) in Hrow.
    apply Hunlocked.
    destruct (vms_state m); try discriminate Hrow.
    reflexivity.
Qed.


(** [SPEC]
    初期の時刻の状態は、健全な設定の下で [timing_ok] を満たす。 *)
Lemma timing_ok_fresh : forall (cfg : TimingConfig),
  config_wf cfg ->
  timing_ok cfg fresh_timing.
Proof.
  intros cfg [[Hidle _] [_ Hfailure]].
  unfold timing_ok, fresh_timing.
  cbn [idle_elapsed failure_count].
  split; lia.
Qed.

(** [SPEC]
    無操作の経過を 0 に戻した時刻の状態は、元が [timing_ok] を満たせば [timing_ok] を満たす。 *)
Lemma timing_ok_touch : forall (cfg : TimingConfig) (tm : RowTiming),
  config_wf cfg ->
  timing_ok cfg tm ->
  timing_ok cfg (touch_timing tm).
Proof.
  intros cfg tm [[Hidle _] _] [_ Hfailure].
  unfold timing_ok, touch_timing.
  cbn [idle_elapsed failure_count].
  split; lia.
Qed.

(** [SPEC]
    [HandleTableFsm] の入力の適用は、時刻の不変条件を保存する。 *)
Lemma timed_base_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P) (inp : TableInput P),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_base tt inp)).
Proof.
  intros cfg [t ts] inp Hcfg Hinv.
  unfold timed_base.
  cbn [tt_table tt_timings].
  destruct (table_apply t inp) as [t' out] eqn:Happly.
  cbn [fst].
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  destruct inp as [state slots payload | h ops result | h | h | h]; cbn [table_apply] in Happly.
  - unfold table_open in Happly.
    destruct state; try (inv Happly; exact Hinv).
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[t1 h] |] eqn:Hopen;
      [| inv Happly; exact Hinv].
    inv Happly.
    destruct (open_rows_spec _ _ _ _ Hopen) as [r [Hnth [_ [_ [Htable _]]]]].
    cbn [base_timings].
    apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
    + unfold set_timing. rewrite set_nth_length, Htable, replace_row_length. exact Hlen.
    + intros i Hneq.
      split.
      * rewrite Htable. apply nth_error_replace_row_other.
        intro Heq. apply Hneq. symmetry. exact Heq.
      * apply timing_at_set_other.
        intro Heq. apply Hneq. symmetry. exact Heq.
    + intro Hrow.
      exfalso.
      unfold row_unlocked_at in Hrow.
      rewrite Htable in Hrow.
      rewrite (nth_error_replace_row_same t (handle_index h) _ r Hnth) in Hrow.
      discriminate Hrow.
  - unfold table_unlock in Happly.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| inv Happly; exact Hinv].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked) eqn:Hlocked;
      [| inv Happly; exact Hinv].
    assert (Hfailed :
      (set_session_machine t h s
         (engine_recover (session_slots s) (engine_run (session_slots s) (session_machine s) ops)),
       OutRejected StatusAuthenticationFailed) = (t', out) ->
      timed_inv cfg (mkTimedTable t' (base_timings ts (InUnlock h ops result) out))).
    {
      intro Hresult.
      inv Hresult.
      cbn [base_timings].
      apply (timed_inv_set_machine cfg t ts ts h s _ Hinv Hlookup Hlen).
      - intros i _. reflexivity.
      - intro Hunlocked.
        rewrite engine_recover_locked in Hunlocked.
        unfold locked_machine in Hunlocked.
        cbn in Hunlocked.
        discriminate Hunlocked.
    }
    destruct result as [error |]; [apply Hfailed; exact Happly |].
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops)) eqn:Hstate;
      try (apply Hfailed; exact Happly).
    inv Happly.
    cbn [base_timings].
    destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
    assert (Hlt : (handle_index h < length ts)%nat).
    { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
    apply (timed_inv_set_machine cfg t ts _ h s _ Hinv Hlookup).
    + unfold set_timing. rewrite set_nth_length. exact Hlen.
    + intros i Hneq. apply timing_at_set_other.
      intro Heq. apply Hneq. symmetry. exact Heq.
    + intros _.
      rewrite (timing_at_set_same ts _ _ Hlt).
      apply timing_ok_fresh. exact Hcfg.
  - unfold table_lock in Happly.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| inv Happly; exact Hinv].
    destruct (vms_state (session_machine s)) eqn:Hstate; try (inv Happly; exact Hinv).
    inv Happly.
    cbn [base_timings].
    apply (timed_inv_set_machine cfg t ts _ h s _ Hinv Hlookup).
    + unfold set_timing. rewrite set_nth_length. exact Hlen.
    + intros i Hneq. apply timing_at_set_other.
      intro Heq. apply Hneq. symmetry. exact Heq.
    + intro Hunlocked.
      unfold locked_machine in Hunlocked.
      cbn in Hunlocked.
      discriminate Hunlocked.
  - unfold table_access in Happly.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| inv Happly; exact Hinv].
    destruct (vms_state (session_machine s)) eqn:Hstate;
      destruct (observe_dek (session_machine s)) as [dek |] eqn:Hdek;
      try (inv Happly; exact Hinv).
    injection Happly as Htable Hout.
    subst t' out.
    cbn [base_timings].
    destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
    assert (Hlt : (handle_index h < length ts)%nat).
    { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
    apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
    + unfold set_timing. rewrite set_nth_length. exact Hlen.
    + intros i Hneq.
      split; [reflexivity |].
      apply timing_at_set_other.
      intro Heq. apply Hneq. symmetry. exact Heq.
    + intro Hrow.
      rewrite (timing_at_set_same ts _ _ Hlt).
      apply timing_ok_touch; [exact Hcfg |].
      exact ((proj2 Hinv) (handle_index h) Hrow).
  - unfold table_destroy in Happly.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| inv Happly; exact Hinv].
    inv Happly.
    cbn [base_timings].
    destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
    apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
    + unfold set_timing. rewrite set_nth_length, replace_row_length. exact Hlen.
    + intros i Hneq.
      split.
      * apply nth_error_replace_row_other.
        intro Heq. apply Hneq. symmetry. exact Heq.
      * apply timing_at_set_other.
        intro Heq. apply Hneq. symmetry. exact Heq.
    + intro Hrow.
      exfalso.
      unfold row_unlocked_at in Hrow.
      rewrite (nth_error_replace_row_same t (handle_index h) _ r Hnth) in Hrow.
      discriminate Hrow.
Qed.


(** ** 経過の通知と全施錠 *)

(** [SPEC]
    列の [i] 番目の要素は、範囲内なら添字の写像の値になる。 *)
Lemma nth_map_seq : forall {A : Type} (f : nat -> A) (n i : nat) (d : A),
  (i < n)%nat ->
  nth i (map f (seq 0 n)) d = f i.
Proof.
  intros A f n i d Hlt.
  apply nth_error_nth.
  rewrite nth_error_map.
  rewrite nth_error_seq.
  destruct (Nat.ltb i n) eqn:Hltb.
  - cbn. f_equal.
  - apply Nat.ltb_ge in Hltb. lia.
Qed.

(** [SPEC]
    期限に達する行の添字の列に含まれるのは、範囲内で期限に達する行の添字だけである。 *)
Lemma expired_indices_spec : forall (cfg : TimingConfig) (delta : Z) (t : Table P)
  (ts : list RowTiming) (i : nat),
  In i (expired_indices cfg delta t ts) <->
  exists (r : Row P),
    nth_error t i = Some r /\ row_expiredb cfg delta r (timing_at ts i) = true.
Proof.
  intros cfg delta t ts i.
  unfold expired_indices.
  rewrite filter_In.
  rewrite in_seq.
  split.
  - intros [_ Hfilter].
    destruct (nth_error t i) as [r |]; [| discriminate Hfilter].
    exists r. split; [reflexivity | exact Hfilter].
  - intros [r [Hnth Hexpired]].
    split.
    + split; [lia |].
      apply nth_error_Some. rewrite Hnth. discriminate.
    + rewrite Hnth. exact Hexpired.
Qed.

(** [SPEC]
    経過の通知は、時刻の不変条件を保存する。 *)
Lemma timed_elapse_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P) (delta : Z),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_elapse cfg tt delta)).
Proof.
  intros cfg [t ts] delta Hcfg Hinv.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  unfold timed_elapse.
  cbn [fst tt_table tt_timings].
  unfold timed_inv.
  cbn [tt_table tt_timings].
  split.
  - rewrite length_map, length_seq, lock_indices_length. reflexivity.
  - intros i Hunlocked.
    unfold row_unlocked_at in Hunlocked.
    destruct (in_dec Nat.eq_dec i (expired_indices cfg delta t ts)) as [Hin | Hnotin].
    + rewrite lock_indices_nth_in in Hunlocked by exact Hin.
      destruct (nth_error t i) as [r |]; cbn [option_map] in Hunlocked; [| discriminate Hunlocked].
      rewrite row_unlockedb_lock_row in Hunlocked.
      discriminate Hunlocked.
    + rewrite lock_indices_nth_notin in Hunlocked by exact Hnotin.
      destruct (nth_error t i) as [r |] eqn:Hnth; [| discriminate Hunlocked].
      assert (Hlt : (i < length t)%nat).
      { apply nth_error_Some. rewrite Hnth. discriminate. }
      unfold timing_at.
      rewrite (nth_map_seq _ (length t) i _ Hlt).
      rewrite Hnth.
      assert (Hold : timing_ok cfg (timing_at ts i)).
      { apply (proj2 Hinv i). cbn [tt_table]. unfold row_unlocked_at. rewrite Hnth. exact Hunlocked. }
      assert (Hnot_expired : row_expiredb cfg delta r (timing_at ts i) = false).
      {
        destruct (row_expiredb cfg delta r (timing_at ts i)) eqn:Hexpired; [| reflexivity].
        exfalso. apply Hnotin.
        apply expired_indices_spec.
        exists r. split; assumption.
      }
      unfold row_expiredb in Hnot_expired.
      rewrite Hunlocked in Hnot_expired.
      cbn [andb] in Hnot_expired.
      unfold elapse_timing.
      cbv zeta.
      change (nth i ts fresh_timing) with (timing_at ts i).
      rewrite Hunlocked.
      rewrite Hnot_expired.
      destruct Hcfg as [[Hidle_pos Hidle_max] _].
      destruct Hold as [[Hidle_low Hidle_high] Hfailure].
      pose proof (sat_add_range (idle_elapsed (timing_at ts i)) delta ltac:(unfold timing_idle_limit in *; lia))
        as [Hge Hle].
      apply Z.leb_gt in Hnot_expired.
      unfold timing_ok.
      cbn [idle_elapsed failure_count].
      split; [lia | exact Hfailure].
Qed.

(** [SPEC]
    全施錠の後は、どの行も解錠状態のセッションを持たない。 *)
Lemma lock_all_no_unlocked : forall (t : Table P) (i : nat),
  row_unlocked_at (fold_left lock_index (seq 0 (length t)) t) i = false.
Proof.
  intros t i.
  unfold row_unlocked_at.
  destruct (Nat.ltb i (length t)) eqn:Hlt.
  - apply Nat.ltb_lt in Hlt.
    rewrite lock_indices_nth_in by (apply in_seq; lia).
    destruct (nth_error t i) as [r |]; cbn [option_map]; [| reflexivity].
    apply row_unlockedb_lock_row.
  - apply Nat.ltb_ge in Hlt.
    assert (Hnone : nth_error (fold_left lock_index (seq 0 (length t)) t) i = None).
    {
      apply nth_error_None.
      rewrite lock_indices_length. exact Hlt.
    }
    rewrite Hnone. reflexivity.
Qed.

(** [SPEC]
    全施錠は、時刻の不変条件を保存する。 *)
Lemma timed_lock_all_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P),
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_lock_all tt)).
Proof.
  intros cfg [t ts] _.
  unfold timed_lock_all.
  cbn [fst tt_table tt_timings].
  unfold timed_inv.
  cbn [tt_table tt_timings].
  split.
  - rewrite repeat_length, lock_indices_length. reflexivity.
  - intros i Hunlocked.
    rewrite lock_all_no_unlocked in Hunlocked.
    discriminate Hunlocked.
Qed.


(** ** 再認証と特権操作 *)

(** [SPEC]
    再認証は、時刻の不変条件を保存する。 *)
Lemma timed_reauth_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P) (h : Handle)
  (result : option AuthError),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_reauth cfg tt h result)).
Proof.
  intros cfg [t ts] h result Hcfg Hinv.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  unfold timed_reauth.
  cbv zeta.
  cbn [tt_table tt_timings].
  destruct (lookup_state t h) as [state |] eqn:Hstate; [| exact Hinv].
  destruct state; try exact Hinv.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth [_ Hrow_unlocked]]].
  assert (Hrow : row_unlocked_at t (handle_index h) = true).
  { unfold row_unlocked_at. rewrite Hnth. exact Hrow_unlocked. }
  assert (Hold : timing_ok cfg (timing_at ts (handle_index h))) by exact ((proj2 Hinv) _ Hrow).
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  destruct Hcfg as [[Hidle_pos _] [_ Hfailure_pos]].
  destruct result as [error |].
  - destruct (Nat.leb (timing_failure_limit cfg) (S (failure_count (timing_at ts (handle_index h)))))
      eqn:Hleb.
    + cbn [fst].
      apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
      * unfold set_timing. rewrite set_nth_length, lock_index_length. exact Hlen.
      * intros i Hneq.
        split.
        -- rewrite lock_index_nth.
           apply Nat.eqb_neq in Hneq.
           rewrite Hneq. reflexivity.
        -- apply timing_at_set_other.
           intro Heq. apply Hneq. symmetry. exact Heq.
      * intro Hunlocked.
        exfalso.
        unfold row_unlocked_at in Hunlocked.
        rewrite lock_index_nth, Nat.eqb_refl, Hnth in Hunlocked.
        cbn [option_map] in Hunlocked.
        rewrite row_unlockedb_lock_row in Hunlocked.
        discriminate Hunlocked.
    + cbn [fst].
      apply Nat.leb_gt in Hleb.
      apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
      * unfold set_timing. rewrite set_nth_length. exact Hlen.
      * intros i Hneq.
        split; [reflexivity |].
        apply timing_at_set_other.
        intro Heq. apply Hneq. symmetry. exact Heq.
      * intros _.
        rewrite (timing_at_set_same ts _ _ Hlt).
        destruct Hold as [Hidle _].
        unfold timing_ok.
        cbn [idle_elapsed failure_count].
        split; [exact Hidle | exact Hleb].
  - cbn [fst].
    apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
    + unfold set_timing. rewrite set_nth_length. exact Hlen.
    + intros i Hneq.
      split; [reflexivity |].
      apply timing_at_set_other.
      intro Heq. apply Hneq. symmetry. exact Heq.
    + intros _.
      rewrite (timing_at_set_same ts _ _ Hlt).
      unfold timing_ok.
      cbn [idle_elapsed failure_count].
      split; lia.
Qed.

(** [SPEC]
    特権操作の要求は、時刻の不変条件を保存する。 *)
Lemma timed_privileged_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P) (h : Handle),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_privileged cfg tt h)).
Proof.
  intros cfg [t ts] h Hcfg Hinv.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  unfold timed_privileged.
  cbv zeta.
  cbn [tt_table tt_timings].
  destruct (lookup_state t h) as [state |] eqn:Hstate; [| exact Hinv].
  destruct state; try exact Hinv.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth [_ Hrow_unlocked]]].
  assert (Hrow : row_unlocked_at t (handle_index h) = true).
  { unfold row_unlocked_at. rewrite Hnth. exact Hrow_unlocked. }
  assert (Hold : timing_ok cfg (timing_at ts (handle_index h))) by exact ((proj2 Hinv) _ Hrow).
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  destruct (reauth_elapsed (timing_at ts (handle_index h))) as [e |]; [| exact Hinv].
  destruct (e <? timing_reauth_window cfg); [| exact Hinv].
  cbn [fst].
  apply (timed_inv_update_one cfg t _ ts _ (handle_index h) Hinv).
  - unfold set_timing. rewrite set_nth_length. exact Hlen.
  - intros i Hneq.
    split; [reflexivity |].
    apply timing_at_set_other.
    intro Heq. apply Hneq. symmetry. exact Heq.
  - intros _.
    rewrite (timing_at_set_same ts _ _ Hlt).
    destruct Hcfg as [[Hidle_pos _] _].
    destruct Hold as [_ Hfailure].
    unfold timing_ok.
    cbn [idle_elapsed failure_count].
    split; [lia | exact Hfailure].
Qed.

(** ** 不変条件の保存 *)

(** [SPEC]
    どの入力も、時刻の不変条件を保存する。 *)
Theorem timed_apply_preserves_inv : forall (cfg : TimingConfig) (tt : TimedTable P)
  (inp : TimedInput P),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (fst (timed_apply cfg tt inp)).
Proof.
  intros cfg tt inp Hcfg Hinv.
  destruct inp as [base | delta | | h result | h]; cbn [timed_apply].
  - apply timed_base_preserves_inv; assumption.
  - apply timed_elapse_preserves_inv; assumption.
  - apply timed_lock_all_preserves_inv; assumption.
  - apply timed_reauth_preserves_inv; assumption.
  - apply timed_privileged_preserves_inv; assumption.
Qed.

(** [SPEC]
    不変条件を満たす表から始めれば、任意の入力列の後も、時刻の不変条件を満たす。 *)
Theorem timed_run_preserves_inv : forall (cfg : TimingConfig) (inputs : list (TimedInput P))
  (tt : TimedTable P),
  config_wf cfg ->
  timed_inv cfg tt ->
  timed_inv cfg (timed_run cfg tt inputs).
Proof.
  intros cfg inputs.
  induction inputs as [| inp rest IH]; intros tt Hcfg Hinv.
  - exact Hinv.
  - unfold timed_run.
    cbn [fold_left].
    apply IH; [exact Hcfg |].
    apply timed_apply_preserves_inv; assumption.
Qed.

(** [SPEC]
    新しい時刻つきの表は、時刻の不変条件を満たす。 *)
Theorem timed_new_inv : forall (cfg : TimingConfig) (n : nat),
  timed_inv cfg (timed_new n).
Proof.
  intros cfg n.
  unfold timed_inv, timed_new, new_table.
  cbn [tt_table tt_timings].
  split.
  - rewrite !repeat_length. reflexivity.
  - intros i Hunlocked.
    exfalso.
    unfold row_unlocked_at in Hunlocked.
    destruct (nth_error (repeat vacant_row n) i) as [r |] eqn:Hnth; [| discriminate Hunlocked].
    apply nth_error_In in Hnth.
    apply repeat_spec in Hnth.
    subst r.
    discriminate Hunlocked.
Qed.


(** ** 既存のモデルとの模倣関係 *)

(** [SPEC]
    [InLock] だけの入力列は、各要素が [InLock] である。 *)
Lemma forall_map_lock : forall (handles : list Handle) (inp : TimedInput P),
  Forall (fun op : TableInput P => (exists (h : Handle), op = InLock h) \/ inp = TIBase op)
    (map (fun h => InLock h) handles).
Proof.
  intros handles inp.
  apply Forall_forall.
  intros op Hin.
  apply in_map_iff in Hin.
  destruct Hin as [h [Heq _]].
  left. exists h. symmetry. exact Heq.
Qed.

(** [SPEC]
    時刻つきの 1 入力が基の表に与える変化は、[HandleTableFsm] の入力列の適用で模倣できる。
    基の入力は、その入力 1 つである。それ以外の入力 (経過の通知、全施錠、再認証、特権操作) は、[InLock] だけである。 *)
Theorem timed_apply_simulates_base : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (inp : TimedInput P) (out : TableOutput P),
  timed_apply cfg tt inp = (tt', out) ->
  exists (ops : list (TableInput P)),
    tt_table tt' = table_run (tt_table tt) ops /\
    Forall (fun op : TableInput P => (exists (h : Handle), op = InLock h) \/ inp = TIBase op) ops.
Proof.
  intros cfg [t ts] tt' inp out Happly.
  destruct inp as [base | delta | | h result | h]; cbn [timed_apply] in Happly.
  - unfold timed_base in Happly.
    cbn [tt_table tt_timings] in Happly.
    destruct (table_apply t base) as [t1 out1] eqn:Hbase.
    inv Happly.
    exists [base].
    split.
    + cbn [tt_table]. unfold table_run. cbn [fold_left]. rewrite Hbase. reflexivity.
    + constructor; [right; reflexivity | constructor].
  - unfold timed_elapse in Happly.
    cbv zeta in Happly.
    inv Happly.
    destruct (lock_indices_simulated (expired_indices cfg delta t ts) t) as [handles Hhandles].
    exists (map (fun h => InLock h) handles).
    split; [exact Hhandles | apply forall_map_lock].
  - unfold timed_lock_all in Happly.
    cbv zeta in Happly.
    inv Happly.
    destruct (lock_indices_simulated (seq 0 (length t)) t) as [handles Hhandles].
    exists (map (fun h => InLock h) handles).
    split; [exact Hhandles | apply forall_map_lock].
  - unfold timed_reauth in Happly.
    cbv zeta in Happly.
    cbn [tt_table tt_timings] in Happly.
    destruct (lookup_state t h) as [state |]; [| inv Happly; exists []; split; [reflexivity | apply Forall_nil]].
    destruct state; try (inv Happly; exists []; split; [reflexivity | apply Forall_nil]).
    destruct result as [error |].
    + destruct (Nat.leb (timing_failure_limit cfg) (S (failure_count (timing_at ts (handle_index h))))).
      * inv Happly.
        exists [InLock (row_handle t (handle_index h))].
        split.
        -- cbn [tt_table]. unfold table_run, lock_index. cbn [fold_left]. reflexivity.
        -- apply Forall_cons; [left; exists (row_handle t (handle_index h)); reflexivity | apply Forall_nil].
      * inv Happly. exists []. split; [reflexivity | apply Forall_nil].
    + inv Happly. exists []. split; [reflexivity | apply Forall_nil].
  - unfold timed_privileged in Happly.
    cbv zeta in Happly.
    cbn [tt_table tt_timings] in Happly.
    destruct (lookup_state t h) as [state |]; [| inv Happly; exists []; split; [reflexivity | apply Forall_nil]].
    destruct state; try (inv Happly; exists []; split; [reflexivity | apply Forall_nil]).
    destruct (reauth_elapsed (timing_at ts (handle_index h))) as [e |];
      [| inv Happly; exists []; split; [reflexivity | apply Forall_nil]].
    destruct (e <? timing_reauth_window cfg); inv Happly;
      (exists []; split; [reflexivity | apply Forall_nil]).
Qed.

(** [SPEC]
    時刻つきの入力は、基の表の不変条件を保存する。 *)
Theorem timed_apply_preserves_table_wf : forall (cfg : TimingConfig) (tt : TimedTable P)
  (inp : TimedInput P),
  table_wf (tt_table tt) ->
  table_wf (tt_table (fst (timed_apply cfg tt inp))).
Proof.
  intros cfg tt inp Hwf.
  destruct (timed_apply cfg tt inp) as [tt' out] eqn:Happly.
  destruct (timed_apply_simulates_base cfg tt tt' inp out Happly) as [ops [Htable _]].
  cbn [fst].
  rewrite Htable.
  apply table_run_preserves_wf.
  exact Hwf.
Qed.

(** [SPEC]
    解錠状態の行は、世代が一致するハンドルから、解錠状態として引ける。 *)
Lemma row_unlockedb_state : forall (r : Row P),
  row_unlockedb r = true ->
  option_map (fun s => vms_state (session_machine s)) (row_session r) = Some Unlocked.
Proof.
  intros r Hunlocked.
  unfold row_unlockedb in Hunlocked.
  destruct (row_session r) as [s |]; [| discriminate Hunlocked].
  destruct (vms_state (session_machine s)) eqn:Hstate; try discriminate Hunlocked.
  cbn [option_map].
  rewrite Hstate.
  reflexivity.
Qed.

(** [SPEC]
    [InLock] の適用の後に解錠状態を指すハンドルは、適用の前にも解錠状態を指していた。 *)
Lemma table_lock_no_unlock : forall (t t' : Table P) (h' h : Handle) (out : TableOutput P),
  table_apply t (InLock h') = (t', out) ->
  lookup_state t' h = Some Unlocked ->
  lookup_state t h = Some Unlocked.
Proof.
  intros t t' h' h out Happly Hstate.
  cbn [table_apply] in Happly.
  unfold table_lock in Happly.
  destruct (lookup t h') as [s |] eqn:Hlookup; [| inv Happly; exact Hstate].
  destruct (vms_state (session_machine s)) eqn:Hmachine; try (inv Happly; exact Hstate).
  inv Happly.
  destruct (lookup_state_unlocked_row _ h Hstate) as [r' [Hnth' [Hgeneration' Hunlocked']]].
  destruct (Nat.eq_dec (handle_index h) (handle_index h')) as [Heq | Hneq].
  - exfalso.
    rewrite Heq in Hnth'.
    destruct (lookup_some_row t h' s Hlookup) as [r [Hnth _]].
    unfold set_session_machine in Hnth'.
    rewrite (nth_error_replace_row_same t (handle_index h') _ r Hnth) in Hnth'.
    inv Hnth'.
    unfold row_unlockedb in Hunlocked'.
    cbn [row_session session_machine] in Hunlocked'.
    unfold locked_machine in Hunlocked'.
    cbn in Hunlocked'.
    discriminate Hunlocked'.
  - rewrite (set_session_machine_nth_other t h' s _ (handle_index h) Hneq) in Hnth'.
    rewrite (lookup_state_of_row t h r' Hnth' Hgeneration').
    apply row_unlockedb_state.
    exact Hunlocked'.
Qed.

(** [SPEC]
    [InLock] だけの入力列の適用の後に解錠状態を指すハンドルは、適用の前にも解錠状態を指していた。 *)
Lemma table_run_locks_no_unlock : forall (ops : list (TableInput P)) (t : Table P) (h : Handle),
  Forall (fun op : TableInput P => exists (h' : Handle), op = InLock h') ops ->
  lookup_state (table_run t ops) h = Some Unlocked ->
  lookup_state t h = Some Unlocked.
Proof.
  induction ops as [| op rest IH]; intros t h Hall Hstate.
  - exact Hstate.
  - inv Hall.
    match goal with Hex : exists (h' : Handle), op = InLock h' |- _ => destruct Hex as [h' Hop] end.
    subst op.
    cbn [table_run fold_left] in Hstate.
    fold (table_run (fst (table_apply t (InLock h'))) rest) in Hstate.
    pose proof (IH _ _ ltac:(assumption) Hstate) as Hprevious.
    destruct (table_apply t (InLock h')) as [t1 out1] eqn:Happly.
    cbn [fst] in Hprevious.
    exact (table_lock_no_unlock t t1 h' h out1 Happly Hprevious).
Qed.

(** [SPEC]
    拒否された基の入力は、時刻の状態を変えない。解錠の失敗は、連続失敗数に数えない。 *)
Theorem timed_base_rejection_keeps_timings : forall (tt : TimedTable P) (inp : TableInput P)
  (status : WasmStatus),
  snd (timed_base tt inp) = OutRejected status ->
  tt_timings (fst (timed_base tt inp)) = tt_timings tt.
Proof.
  intros tt inp status Hout.
  unfold timed_base in *.
  destruct (table_apply (tt_table tt) inp) as [t' out] eqn:Happly.
  cbn [fst snd tt_timings] in *.
  subst out.
  destruct inp; reflexivity.
Qed.


(** [SPEC]
    経過の通知、全施錠、再認証、特権操作は、施錠状態のハンドルを解錠状態にしない。
    解錠は、基の入力の解錠の成功でしか起きない。 *)
Theorem timed_non_base_never_unlocks : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (inp : TimedInput P) (out : TableOutput P) (h : Handle),
  (forall (base : TableInput P), inp <> TIBase base) ->
  timed_apply cfg tt inp = (tt', out) ->
  lookup_state (tt_table tt') h = Some Unlocked ->
  lookup_state (tt_table tt) h = Some Unlocked.
Proof.
  intros cfg tt tt' inp out h Hnot_base Happly Hstate.
  destruct (timed_apply_simulates_base cfg tt tt' inp out Happly) as [ops [Htable Hall]].
  rewrite Htable in Hstate.
  apply (table_run_locks_no_unlock ops _ h); [| exact Hstate].
  apply Forall_forall.
  intros op Hin.
  rewrite Forall_forall in Hall.
  destruct (Hall op Hin) as [Hlock | Hbase]; [exact Hlock |].
  exfalso.
  exact (Hnot_base op Hbase).
Qed.


(** ** 解錠状態でないハンドルの拒否 *)

(** [SPEC]
    解錠状態のセッションを指さないハンドルへの、エントリの参照、特権操作、再認証は、
    資格情報の内容によらず状態の誤りで拒否され、表も時刻の状態も変わらない。 *)
Theorem not_unlocked_rejected : forall (cfg : TimingConfig) (tt : TimedTable P) (h : Handle),
  lookup_state (tt_table tt) h <> Some Unlocked ->
  table_apply (tt_table tt) (InAccess h) = (tt_table tt, OutRejected StatusInvalidState) /\
  timed_privileged cfg tt h = (tt, OutRejected StatusInvalidState) /\
  (forall (result : option AuthError),
    timed_reauth cfg tt h result = (tt, OutRejected StatusInvalidState)).
Proof.
  intros cfg tt h Hnot.
  split; [apply table_access_requires_unlocked; exact Hnot |].
  split.
  - unfold timed_privileged.
    cbv zeta.
    destruct (lookup_state (tt_table tt) h) as [state |]; [| reflexivity].
    destruct state; try reflexivity.
    exfalso. apply Hnot. reflexivity.
  - intros result.
    unfold timed_reauth.
    cbv zeta.
    destruct (lookup_state (tt_table tt) h) as [state |]; [| reflexivity].
    destruct state; try reflexivity.
    exfalso. apply Hnot. reflexivity.
Qed.

(** ** 期限 *)

(** [SPEC]
    経過の通知で無操作の経過が上限以上になる解錠状態のハンドルは、施錠状態になる。 *)
Theorem elapse_locks_expired : forall (cfg : TimingConfig) (tt : TimedTable P) (delta : Z)
  (h : Handle),
  lookup_state (tt_table tt) h = Some Unlocked ->
  timing_idle_limit cfg <=
    sat_add (idle_elapsed (timing_at (tt_timings tt) (handle_index h))) delta ->
  lookup_state (tt_table (fst (timed_elapse cfg tt delta))) h = Some Locked.
Proof.
  intros cfg [t ts] delta h Hunlocked Hexpired.
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hunlocked) as [r [Hnth [Hgeneration Hrow]]].
  unfold timed_elapse.
  cbv zeta.
  cbn [fst tt_table tt_timings].
  assert (Hin : In (handle_index h) (expired_indices cfg delta t ts)).
  {
    apply expired_indices_spec.
    exists r.
    split; [exact Hnth |].
    unfold row_expiredb.
    rewrite Hrow.
    cbn [andb].
    apply Z.leb_le.
    exact Hexpired.
  }
  assert (Hnth' : nth_error (fold_left lock_index (expired_indices cfg delta t ts) t)
                    (handle_index h) = Some (lock_row r)).
  { rewrite lock_indices_nth_in by exact Hin. rewrite Hnth. reflexivity. }
  destruct (lock_row_locked r Hrow) as [Hgeneration' Hstate'].
  rewrite (lookup_state_of_row _ h (lock_row r) Hnth' ltac:(rewrite Hgeneration'; exact Hgeneration)).
  exact Hstate'.
Qed.

(** [SPEC]
    経過の通知で無操作の経過が上限に達しない解錠状態のハンドルは、解錠状態のままである。 *)
Theorem elapse_below_limit_stays_unlocked : forall (cfg : TimingConfig) (tt : TimedTable P)
  (delta : Z) (h : Handle),
  lookup_state (tt_table tt) h = Some Unlocked ->
  sat_add (idle_elapsed (timing_at (tt_timings tt) (handle_index h))) delta < timing_idle_limit cfg ->
  lookup_state (tt_table (fst (timed_elapse cfg tt delta))) h = Some Unlocked.
Proof.
  intros cfg [t ts] delta h Hunlocked Hbelow.
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hunlocked) as [r [Hnth [Hgeneration Hrow]]].
  unfold timed_elapse.
  cbv zeta.
  cbn [fst tt_table tt_timings].
  assert (Hnotin : ~ In (handle_index h) (expired_indices cfg delta t ts)).
  {
    intro Hin.
    apply expired_indices_spec in Hin.
    destruct Hin as [r' [Hnth' Hexpired]].
    rewrite Hnth in Hnth'.
    inv Hnth'.
    unfold row_expiredb in Hexpired.
    rewrite Hrow in Hexpired.
    cbn [andb] in Hexpired.
    apply Z.leb_le in Hexpired.
    lia.
  }
  assert (Hnth' : nth_error (fold_left lock_index (expired_indices cfg delta t ts) t)
                    (handle_index h) = Some r).
  { rewrite lock_indices_nth_notin by exact Hnotin. exact Hnth. }
  rewrite (lookup_state_of_row _ h r Hnth' Hgeneration).
  apply row_unlockedb_state.
  exact Hrow.
Qed.

(** [SPEC]
    経過時間の飽和した最大値の通知は、どの解錠状態のハンドルも施錠する。経過時間の加算が巻き戻って期限内に戻ることはない。 *)
Theorem elapse_max_locks_all : forall (cfg : TimingConfig) (tt : TimedTable P) (delta : Z)
  (h : Handle),
  config_wf cfg ->
  timed_inv cfg tt ->
  u64_max <= delta ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  lookup_state (tt_table (fst (timed_elapse cfg tt delta))) h = Some Locked.
Proof.
  intros cfg tt delta h Hcfg Hinv Hdelta Hunlocked.
  apply elapse_locks_expired; [exact Hunlocked |].
  destruct (lookup_state_unlocked_row _ h Hunlocked) as [r [Hnth [_ Hrow]]].
  assert (Hrow_at : row_unlocked_at (tt_table tt) (handle_index h) = true).
  { unfold row_unlocked_at. rewrite Hnth. exact Hrow. }
  destruct ((proj2 Hinv) _ Hrow_at) as [[Hidle_low _] _].
  destruct Hcfg as [[_ Hlimit_max] _].
  unfold sat_add.
  lia.
Qed.

(** [SPEC]
    経過の通知で期限に達したハンドルは、施錠状態になる。
    その後のエントリの参照、特権操作、再認証は、状態の誤りで拒否される。 *)
Theorem expired_handle_rejected : forall (cfg : TimingConfig) (tt : TimedTable P) (delta : Z)
  (h : Handle),
  lookup_state (tt_table tt) h = Some Unlocked ->
  timing_idle_limit cfg <=
    sat_add (idle_elapsed (timing_at (tt_timings tt) (handle_index h))) delta ->
  lookup_state (tt_table (fst (timed_elapse cfg tt delta))) h = Some Locked /\
  table_apply (tt_table (fst (timed_elapse cfg tt delta))) (InAccess h) =
    (tt_table (fst (timed_elapse cfg tt delta)), OutRejected StatusInvalidState) /\
  timed_privileged cfg (fst (timed_elapse cfg tt delta)) h =
    (fst (timed_elapse cfg tt delta), OutRejected StatusInvalidState) /\
  (forall (result : option AuthError),
    timed_reauth cfg (fst (timed_elapse cfg tt delta)) h result =
      (fst (timed_elapse cfg tt delta), OutRejected StatusInvalidState)).
Proof.
  intros cfg tt delta h Hunlocked Hexpired.
  pose proof (elapse_locks_expired cfg tt delta h Hunlocked Hexpired) as Hlocked.
  split; [exact Hlocked |].
  apply not_unlocked_rejected.
  rewrite Hlocked.
  discriminate.
Qed.

(** [SPEC]
    全施錠の後は、どのハンドルも解錠状態のセッションを指さず、
    エントリの参照、特権操作、再認証は状態の誤りで拒否される。 *)
Theorem lock_all_rejects : forall (cfg : TimingConfig) (tt : TimedTable P) (h : Handle),
  lookup_state (tt_table (fst (timed_lock_all tt))) h <> Some Unlocked /\
  table_apply (tt_table (fst (timed_lock_all tt))) (InAccess h) =
    (tt_table (fst (timed_lock_all tt)), OutRejected StatusInvalidState) /\
  timed_privileged cfg (fst (timed_lock_all tt)) h =
    (fst (timed_lock_all tt), OutRejected StatusInvalidState) /\
  (forall (result : option AuthError),
    timed_reauth cfg (fst (timed_lock_all tt)) h result =
      (fst (timed_lock_all tt), OutRejected StatusInvalidState)).
Proof.
  intros cfg [t ts] h.
  assert (Hnot : lookup_state (tt_table (fst (timed_lock_all (mkTimedTable t ts)))) h <> Some Unlocked).
  {
    intro Hstate.
    destruct (lookup_state_unlocked_row _ h Hstate) as [r [Hnth [_ Hrow]]].
    unfold timed_lock_all in Hnth.
    cbv zeta in Hnth.
    cbn [fst tt_table] in Hnth.
    pose proof (lock_all_no_unlocked t (handle_index h)) as Hall.
    unfold row_unlocked_at in Hall.
    rewrite Hnth, Hrow in Hall.
    discriminate Hall.
  }
  split; [exact Hnot |].
  apply not_unlocked_rejected.
  exact Hnot.
Qed.


(** ** 特権操作の権限 *)

(** [SPEC]
    特権操作が許可されるのは、解錠状態のハンドルで、再認証からの経過が窓未満の場合に限る。
    許可しても、基の表は変わらない。 *)
Theorem privileged_requires_reauth : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle),
  timed_privileged cfg tt h = (tt', OutDone) ->
  tt_table tt' = tt_table tt /\
  lookup_state (tt_table tt) h = Some Unlocked /\
  exists (e : Z),
    reauth_elapsed (timing_at (tt_timings tt) (handle_index h)) = Some e /\
    e < timing_reauth_window cfg.
Proof.
  intros cfg tt tt' h Happly.
  unfold timed_privileged in Happly.
  cbv zeta in Happly.
  revert Happly.
  destruct (lookup_state (tt_table tt) h) as [state |] eqn:Hstate; intro Happly; [| inv Happly].
  destruct state; try (inv Happly; fail).
  revert Happly.
  destruct (reauth_elapsed (timing_at (tt_timings tt) (handle_index h))) as [e |] eqn:Hreauth;
    intro Happly; [| inv Happly].
  revert Happly.
  destruct (e <? timing_reauth_window cfg) eqn:Hwindow; intro Happly; [| inv Happly].
  inv Happly.
  apply Z.ltb_lt in Hwindow.
  split; [reflexivity | split; [reflexivity |]].
  exists e.
  split; [reflexivity | exact Hwindow].
Qed.

(** [SPEC]
    解錠状態のハンドルでも、再認証が無いか、再認証からの経過が窓以上なら、
    特権操作は状態の誤りで拒否され、表も時刻の状態も変わらない。 *)
Theorem privileged_without_reauth_rejected : forall (cfg : TimingConfig) (tt : TimedTable P)
  (h : Handle),
  lookup_state (tt_table tt) h = Some Unlocked ->
  (reauth_elapsed (timing_at (tt_timings tt) (handle_index h)) = None \/
   exists (e : Z),
     reauth_elapsed (timing_at (tt_timings tt) (handle_index h)) = Some e /\
     timing_reauth_window cfg <= e) ->
  timed_privileged cfg tt h = (tt, OutRejected StatusInvalidState).
Proof.
  intros cfg tt h Hstate Hno_reauth.
  unfold timed_privileged.
  cbv zeta.
  rewrite Hstate.
  destruct Hno_reauth as [Hnone | [e [Hsome Hexpired]]].
  - rewrite Hnone. reflexivity.
  - rewrite Hsome.
    destruct (e <? timing_reauth_window cfg) eqn:Hwindow; [| reflexivity].
    apply Z.ltb_lt in Hwindow.
    lia.
Qed.

(** [SPEC]
    1 回で使い切る設定では、特権操作の許可の後に再認証が失効し、続く特権操作は状態の誤りで拒否される。 *)
Theorem privileged_single_use_consumes : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle),
  timing_single_use cfg = true ->
  timed_inv cfg tt ->
  timed_privileged cfg tt h = (tt', OutDone) ->
  reauth_elapsed (timing_at (tt_timings tt') (handle_index h)) = None /\
  timed_privileged cfg tt' h = (tt', OutRejected StatusInvalidState).
Proof.
  intros cfg [t ts] tt' h Hsingle Hinv Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  destruct (privileged_requires_reauth cfg _ tt' h Happly) as [Htable [Hstate [e [Hreauth Hwindow]]]].
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth _]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  unfold timed_privileged in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate, Hreauth in Happly.
  assert (Hlt_window : (e <? timing_reauth_window cfg) = true) by (apply Z.ltb_lt; exact Hwindow).
  rewrite Hlt_window, Hsingle in Happly.
  inv Happly.
  cbn [tt_timings].
  assert (Hconsumed : reauth_elapsed
    (timing_at (set_timing ts (handle_index h)
       (mkRowTiming 0 None (failure_count (timing_at ts (handle_index h))))) (handle_index h)) = None).
  {
    rewrite (timing_at_set_same ts _ _ Hlt).
    reflexivity.
  }
  split; [exact Hconsumed |].
  apply privileged_without_reauth_rejected.
  - cbn [tt_table]. exact Hstate.
  - left. cbn [tt_timings]. exact Hconsumed.
Qed.

(** [SPEC]
    窓で有効期間を決める設定では、特権操作の許可の後も、再認証からの経過は変わらない。 *)
Theorem privileged_window_keeps_reauth : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle) (e : Z),
  timing_single_use cfg = false ->
  timed_inv cfg tt ->
  reauth_elapsed (timing_at (tt_timings tt) (handle_index h)) = Some e ->
  timed_privileged cfg tt h = (tt', OutDone) ->
  reauth_elapsed (timing_at (tt_timings tt') (handle_index h)) = Some e.
Proof.
  intros cfg [t ts] tt' h e Hwindow Hinv Hreauth Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  destruct (privileged_requires_reauth cfg _ tt' h Happly) as [Htable [Hstate [e' [Hreauth' Hlt_window]]]].
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth _]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  rewrite Hreauth in Hreauth'.
  inv Hreauth'.
  unfold timed_privileged in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate, Hreauth in Happly.
  assert (Hlt_window' : (e' <? timing_reauth_window cfg) = true) by (apply Z.ltb_lt; exact Hlt_window).
  rewrite Hlt_window', Hwindow in Happly.
  inv Happly.
  cbn [tt_timings].
  rewrite (timing_at_set_same ts _ _ Hlt).
  reflexivity.
Qed.

(** [SPEC]
    解錠状態のハンドルの再認証が成功すると、続く特権操作は許可される。 *)
Theorem reauth_enables_privileged : forall (cfg : TimingConfig) (tt tt1 : TimedTable P)
  (h : Handle),
  config_wf cfg ->
  timed_inv cfg tt ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  timed_reauth cfg tt h None = (tt1, OutDone) ->
  snd (timed_privileged cfg tt1 h) = OutDone.
Proof.
  intros cfg [t ts] tt1 h Hcfg Hinv Hstate Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth _]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  unfold timed_reauth in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate in Happly.
  inv Happly.
  unfold timed_privileged.
  cbv zeta.
  cbn [tt_table tt_timings].
  rewrite Hstate.
  rewrite (timing_at_set_same ts _ _ Hlt).
  cbn [reauth_elapsed].
  destruct Hcfg as [_ [[Hwindow_pos _] _]].
  assert (Hlt_window : (0 <? timing_reauth_window cfg) = true) by (apply Z.ltb_lt; exact Hwindow_pos).
  rewrite Hlt_window.
  destruct (timing_single_use cfg); reflexivity.
Qed.

(** ** 再認証 *)

(** [SPEC]
    解錠状態のハンドルの再認証が失敗すると、資格情報の失敗の原因によらず、
    状態コード 4 の認証の失敗を返す。連続失敗数が上限に達する場合も同じである。 *)
Theorem reauth_failure_single_status : forall (cfg : TimingConfig) (tt : TimedTable P)
  (h : Handle) (error : AuthError),
  lookup_state (tt_table tt) h = Some Unlocked ->
  snd (timed_reauth cfg tt h (Some error)) = OutRejected StatusAuthenticationFailed /\
  wasm_status_code StatusAuthenticationFailed = 4.
Proof.
  intros cfg tt h error Hstate.
  split; [| reflexivity].
  unfold timed_reauth.
  cbv zeta.
  rewrite Hstate.
  destruct (Nat.leb (timing_failure_limit cfg) (S (failure_count (timing_at (tt_timings tt) (handle_index h)))));
    reflexivity.
Qed.

(** [SPEC]
    再認証の失敗は、原因が異なっても、出力と次の表が一致する (所要時間は扱わない)。 *)
Theorem reauth_failure_indistinguishable : forall (cfg : TimingConfig) (tt : TimedTable P)
  (h : Handle) (error1 error2 : AuthError),
  timed_reauth cfg tt h (Some error1) = timed_reauth cfg tt h (Some error2).
Proof.
  intros cfg tt h error1 error2.
  reflexivity.
Qed.

(** [SPEC]
    再認証が成功すると、基の表は変わらず、解錠状態のままで、
    時刻の状態は再認証からの経過 0、無操作の経過 0、連続失敗数 0 になる。 *)
Theorem reauth_success_resets : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle) (out : TableOutput P),
  timed_inv cfg tt ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  timed_reauth cfg tt h None = (tt', out) ->
  out = OutDone /\
  tt_table tt' = tt_table tt /\
  timing_at (tt_timings tt') (handle_index h) = mkRowTiming 0 (Some 0) 0%nat.
Proof.
  intros cfg [t ts] tt' h out Hinv Hstate Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth _]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  unfold timed_reauth in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate in Happly.
  inv Happly.
  cbn [tt_table tt_timings].
  split; [reflexivity | split; [reflexivity |]].
  apply timing_at_set_same.
  exact Hlt.
Qed.

(** [SPEC]
    連続失敗数が上限に達しない再認証の失敗は、解錠状態を保ち、連続失敗数を 1 増やし、
    無操作の経過と再認証からの経過は変えない。 *)
Theorem reauth_failure_below_limit : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle) (error : AuthError) (out : TableOutput P),
  timed_inv cfg tt ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  (S (failure_count (timing_at (tt_timings tt) (handle_index h))) < timing_failure_limit cfg)%nat ->
  timed_reauth cfg tt h (Some error) = (tt', out) ->
  tt_table tt' = tt_table tt /\
  timing_at (tt_timings tt') (handle_index h) =
    mkRowTiming
      (idle_elapsed (timing_at (tt_timings tt) (handle_index h)))
      (reauth_elapsed (timing_at (tt_timings tt) (handle_index h)))
      (S (failure_count (timing_at (tt_timings tt) (handle_index h)))).
Proof.
  intros cfg [t ts] tt' h error out Hinv Hstate Hbelow Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth _]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  unfold timed_reauth in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate in Happly.
  assert (Hleb : Nat.leb (timing_failure_limit cfg) (S (failure_count (timing_at ts (handle_index h)))) = false).
  { apply Nat.leb_gt. exact Hbelow. }
  rewrite Hleb in Happly.
  inv Happly.
  cbn [tt_table tt_timings].
  split; [reflexivity |].
  apply timing_at_set_same.
  exact Hlt.
Qed.

(** [SPEC]
    連続失敗数が上限に達する再認証の失敗は、ハンドルを施錠状態にし、時刻の状態を初期の状態に戻す。 *)
Theorem reauth_failure_at_limit_locks : forall (cfg : TimingConfig) (tt tt' : TimedTable P)
  (h : Handle) (error : AuthError) (out : TableOutput P),
  timed_inv cfg tt ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  (timing_failure_limit cfg <= S (failure_count (timing_at (tt_timings tt) (handle_index h))))%nat ->
  timed_reauth cfg tt h (Some error) = (tt', out) ->
  lookup_state (tt_table tt') h = Some Locked /\
  timing_at (tt_timings tt') (handle_index h) = fresh_timing.
Proof.
  intros cfg [t ts] tt' h error out Hinv Hstate Hlimit Happly.
  assert (Hlen : length ts = length t) by exact (proj1 Hinv).
  cbn [tt_table tt_timings] in *.
  destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth [Hgeneration Hrow]]].
  assert (Hlt : (handle_index h < length ts)%nat).
  { rewrite Hlen. apply nth_error_Some. rewrite Hnth. discriminate. }
  unfold timed_reauth in Happly.
  cbv zeta in Happly.
  cbn [tt_table tt_timings] in Happly.
  rewrite Hstate in Happly.
  assert (Hleb : Nat.leb (timing_failure_limit cfg) (S (failure_count (timing_at ts (handle_index h)))) = true).
  { apply Nat.leb_le. exact Hlimit. }
  rewrite Hleb in Happly.
  inv Happly.
  cbn [tt_table tt_timings].
  split.
  - assert (Hnth' : nth_error (lock_index t (handle_index h)) (handle_index h) = Some (lock_row r)).
    { rewrite lock_index_nth, Nat.eqb_refl, Hnth. reflexivity. }
    destruct (lock_row_locked r Hrow) as [Hgeneration' Hstate'].
    rewrite (lookup_state_of_row _ h (lock_row r) Hnth' ltac:(rewrite Hgeneration'; exact Hgeneration)).
    exact Hstate'.
  - apply timing_at_set_same.
    exact Hlt.
Qed.


(** ** 再認証の有効期間と連続失敗 *)

(** [SPEC]
    再認証の後に経過の通知で窓を過ぎると、特権操作は状態の誤りで拒否される。
    ハンドルが期限で施錠された場合も同じである。 *)
Theorem elapse_expires_reauth : forall (cfg : TimingConfig) (tt : TimedTable P) (delta : Z)
  (h : Handle) (e : Z),
  lookup_state (tt_table tt) h = Some Unlocked ->
  reauth_elapsed (timing_at (tt_timings tt) (handle_index h)) = Some e ->
  timing_reauth_window cfg <= sat_add e delta ->
  snd (timed_privileged cfg (fst (timed_elapse cfg tt delta)) h) = OutRejected StatusInvalidState.
Proof.
  intros cfg [t ts] delta h e Hstate Hreauth Hexpired.
  cbn [tt_table tt_timings] in *.
  destruct (Z_lt_ge_dec (sat_add (idle_elapsed (timing_at ts (handle_index h))) delta)
              (timing_idle_limit cfg)) as [Hbelow | Habove].
  - pose proof (elapse_below_limit_stays_unlocked cfg (mkTimedTable t ts) delta h Hstate Hbelow)
      as Hunlocked.
    destruct (lookup_state_unlocked_row t h Hstate) as [r [Hnth [_ Hrow]]].
    assert (Hlt : (handle_index h < length t)%nat).
    { apply nth_error_Some. rewrite Hnth. discriminate. }
    assert (Htiming : timing_at (tt_timings (fst (timed_elapse cfg (mkTimedTable t ts) delta)))
                        (handle_index h) =
                      elapse_timing cfg delta r (timing_at ts (handle_index h))).
    {
      unfold timed_elapse.
      cbv zeta.
      cbn [fst tt_timings].
      unfold timing_at at 1.
      rewrite (nth_map_seq _ (length t) _ _ Hlt).
      cbn [tt_table].
      rewrite Hnth.
      reflexivity.
    }
    rewrite (privileged_without_reauth_rejected cfg _ h Hunlocked).
    + reflexivity.
    + right.
      exists (sat_add e delta).
      split; [| exact Hexpired].
      rewrite Htiming.
      unfold elapse_timing.
      cbv zeta.
      rewrite Hrow.
      assert (Hleb : (timing_idle_limit cfg <=?
        sat_add (idle_elapsed (timing_at ts (handle_index h))) delta) = false).
      { apply Z.leb_gt. exact Hbelow. }
      rewrite Hleb.
      cbn [reauth_elapsed].
      rewrite Hreauth.
      reflexivity.
  - assert (Hlocked : lookup_state (tt_table (fst (timed_elapse cfg (mkTimedTable t ts) delta))) h
                        = Some Locked).
    { apply elapse_locks_expired; [exact Hstate |]. cbn [tt_timings]. lia. }
    destruct (not_unlocked_rejected cfg (fst (timed_elapse cfg (mkTimedTable t ts) delta)) h)
      as [_ [Hprivileged _]].
    + rewrite Hlocked. discriminate.
    + rewrite Hprivileged. reflexivity.
Qed.

(** [SPEC]
    解錠状態のハンドルへの再認証の失敗を、連続失敗の上限までの回数だけ続けると、ハンドルは施錠状態になる。 *)
Theorem reauth_consecutive_failures_lock : forall (cfg : TimingConfig)
  (errors : list AuthError) (tt : TimedTable P) (h : Handle),
  config_wf cfg ->
  timed_inv cfg tt ->
  lookup_state (tt_table tt) h = Some Unlocked ->
  (length errors + failure_count (timing_at (tt_timings tt) (handle_index h)) =
    timing_failure_limit cfg)%nat ->
  lookup_state
    (tt_table (timed_run cfg tt (map (fun error => TIReauth h (Some error)) errors))) h =
  Some Locked.
Proof.
  intros cfg errors.
  induction errors as [| error rest IH]; intros tt h Hcfg Hinv Hstate Hlen.
  - exfalso.
    destruct (lookup_state_unlocked_row _ h Hstate) as [r [Hnth [_ Hrow]]].
    assert (Hrow_at : row_unlocked_at (tt_table tt) (handle_index h) = true).
    { unfold row_unlocked_at. rewrite Hnth. exact Hrow. }
    destruct ((proj2 Hinv) _ Hrow_at) as [_ Hfailure].
    cbn [length] in Hlen.
    lia.
  - unfold timed_run in *.
    cbn [map fold_left timed_apply].
    destruct (timed_reauth cfg tt h (Some error)) as [tt1 out1] eqn:Hreauth.
    cbn [fst].
    destruct (Nat.leb (timing_failure_limit cfg)
                (S (failure_count (timing_at (tt_timings tt) (handle_index h))))) eqn:Hleb.
    + apply Nat.leb_le in Hleb.
      assert (Hrest : rest = []).
      { destruct rest as [| x more]; [reflexivity |]. cbn [length] in Hlen. lia. }
      subst rest.
      cbn [map fold_left].
      exact (proj1 (reauth_failure_at_limit_locks cfg tt tt1 h error out1 Hinv Hstate Hleb Hreauth)).
    + apply Nat.leb_gt in Hleb.
      destruct (reauth_failure_below_limit cfg tt tt1 h error out1 Hinv Hstate Hleb Hreauth)
        as [Htable Htiming].
      assert (Hinv1 : timed_inv cfg tt1).
      {
        pose proof (timed_reauth_preserves_inv cfg tt h (Some error) Hcfg Hinv) as Hpreserved.
        rewrite Hreauth in Hpreserved.
        exact Hpreserved.
      }
      apply (IH tt1 h Hcfg Hinv1).
      * rewrite Htable. exact Hstate.
      * rewrite Htiming.
        cbn [failure_count length] in *.
        lia.
Qed.

End TimedHandleTable.
