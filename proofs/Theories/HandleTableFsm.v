(** * ハンドル表の状態機械モジュール。 *)
(** [SPEC]
    本モジュールは、固定長の表と世代付きハンドルの形式モデルである。
    対応する Rust の実装は [crates/fidelogic-wasm/src/handle_table.rs] の [HandleTable] である。
    表の各行は [EnvelopeFsm] の実行時状態 ([VaultMachineState]) を持ち、
    入力の前後で残るセッションについて、表の操作が [EnvelopeFsm] の遷移列で模倣できることを示す (破棄で消えるセッションは対象外)。
    Rust との一致は定理では示さず、ゴールデンベクタ ([HandleTableGolden.v]) とテストで確かめる。

    モデルの対象外は次のとおりである。

    - 解錠の処理 ([authenticate]) によるスロット構成と付随データの変更、および状態機械そのものの差し替え。
    - 鍵導出と復号の内容、DEK のメモリ上の消去、静的変数の排他制御。
    - 解錠の失敗にかかる時間、DEK を使う処理 (エントリの復号など) の結果、C ABI のポインタの検査。 *)

From Stdlib Require Import Bool.
From Stdlib Require Import List.
Import ListNotations.
From Stdlib Require Import ZArith.ZArith.
From Stdlib Require Import Arith.PeanoNat.
From Stdlib Require Import Lia.
From Fidelogic Require Import Tactics.
From Fidelogic.Theories Require Import EnvelopeFsm.

Local Open Scope Z_scope.

(** ** ハンドル *)

(** [MODEL]
    ホスト環境へ渡すセッションの識別子。表の添字と世代の組で表す。
    Rust の [SessionHandle] に対応する。 *)
Record Handle : Type := mkHandle {
  handle_index : nat;
  handle_generation : Z;
}.

(** [MODEL]
    ハンドルの整数値のうち、添字が取りうる値の個数。下位 8 ビットに相当する。 *)
Definition index_range : Z := 256.

(** [MODEL]
    表の行数の上限。 *)
Definition max_table_len : nat := 256%nat.

(** [MODEL]
    ハンドルに収まる世代の最大値 (24 ビット)。Rust の [MAX_GENERATION] に対応する。 *)
Definition max_generation : Z := 16777215.

(** [MODEL]
    世代を使い切り、以後使わない行を表す値。Rust の [RETIRED_GENERATION] に対応する。 *)
Definition retired_generation : Z := 0.

(** [MODEL]
    ハンドルの整数値。Rust の [SessionHandle::from_parts] と [as_raw] に対応する。 *)
Definition handle_to_raw (h : Handle) : Z :=
  handle_generation h * index_range + Z.of_nat (handle_index h).

(** [MODEL]
    整数値からのハンドルの復元。Rust の [SessionHandle::from_raw] に対応する。 *)
Definition handle_of_raw (raw : Z) : Handle :=
  mkHandle (Z.to_nat (raw mod index_range)) (raw / index_range).

(** [SPEC]
    添字が範囲内のハンドルは、整数値を経由しても変化しない。 *)
Theorem handle_of_to_raw : forall (h : Handle),
  (handle_index h < max_table_len)%nat ->
  handle_of_raw (handle_to_raw h) = h.
Proof.
  intros [index generation] Hindex.
  unfold handle_of_raw, handle_to_raw, index_range, max_table_len in *.
  cbn [handle_index handle_generation] in *.
  assert (Hrange : 0 <= Z.of_nat index < 256) by lia.
  assert (Hmod : (generation * 256 + Z.of_nat index) mod 256 = Z.of_nat index).
  {
    rewrite Z.add_comm.
    rewrite Z_mod_plus_full.
    apply Z.mod_small.
    exact Hrange.
  }
  assert (Hdiv : (generation * 256 + Z.of_nat index) / 256 = generation).
  {
    rewrite Z.div_add_l by lia.
    rewrite Z.div_small by exact Hrange.
    lia.
  }
  rewrite Hmod, Hdiv, Nat2Z.id.
  reflexivity.
Qed.

(** [SPEC]
    任意の整数値は、ハンドルを経由しても変化しない。 *)
Theorem handle_to_of_raw : forall (raw : Z),
  handle_to_raw (handle_of_raw raw) = raw.
Proof.
  intros raw.
  unfold handle_to_raw, handle_of_raw, index_range.
  cbn [handle_index handle_generation].
  pose proof (Z.mod_pos_bound raw 256 ltac:(lia)) as Hbound.
  pose proof (Z.div_mod raw 256 ltac:(lia)) as Hdivmod.
  rewrite Z2Nat.id by lia.
  lia.
Qed.

(** [SPEC]
    添字と世代が範囲内のハンドルの整数値は、32 ビット符号なし整数に収まる。 *)
Theorem handle_to_raw_u32 : forall (h : Handle),
  (handle_index h < max_table_len)%nat ->
  0 <= handle_generation h <= max_generation ->
  0 <= handle_to_raw h < 4294967296.
Proof.
  intros h Hindex Hgeneration.
  unfold handle_to_raw, index_range, max_table_len, max_generation in *.
  lia.
Qed.

(** [SPEC]
    Handle 間の決定可能等価性補題。 *)
Lemma handle_eq_dec : forall (h1 h2 : Handle), {h1 = h2} + {h1 <> h2}.
Proof.
  decide equality.
  - apply Z.eq_dec.
  - apply Nat.eq_dec.
Qed.

(** ** 状態機械の操作 *)

(** [MODEL]
    解錠の処理が状態機械に対して行える操作。Rust の [VaultEngine] の遷移のメソッドに対応する。 *)
Inductive EngineOp : Type :=
  | OpStartUnlock : SlotKind -> EngineOp
  | OpCompleteUnlock : SlotKind -> DekBytes -> EngineOp
  | OpFailUnlock : EngineOp
  | OpLock : EngineOp
  | OpZeroizeKey : EngineOp
  | OpEmergencyZeroize : EngineOp
  | OpReset : EngineOp.

(** [MODEL]
    施錠状態で DEK を持たない実行時状態。 *)
Definition locked_machine : VaultMachineState :=
  mkVaultMachineState Locked None.

(** [MODEL]
    状態機械の 1 操作。状態に合わない操作はエラーになるだけで、状態を変えない。
    緊急のゼロ消去 ([OpEmergencyZeroize]) は、どの状態からも隔離状態へ移る。 *)
Definition engine_apply (slots : KekSlots) (m : VaultMachineState) (op : EngineOp) : VaultMachineState :=
  match op with
  | OpStartUnlock _ =>
      match vms_state m with
      | Locked => mkVaultMachineState Unlocking None
      | _ => m
      end
  | OpCompleteUnlock kind dek =>
      match vms_state m with
      | Unlocking =>
          if slot_validb slots (slot_kind_to_id kind)
          then mkVaultMachineState Unlocked (Some dek)
          else m
      | _ => m
      end
  | OpFailUnlock =>
      match vms_state m with
      | Unlocking => locked_machine
      | _ => m
      end
  | OpLock =>
      match vms_state m with
      | Unlocked => locked_machine
      | _ => m
      end
  | OpZeroizeKey =>
      match vms_state m with
      | Unlocked => mkVaultMachineState Zeroized None
      | _ => m
      end
  | OpEmergencyZeroize => mkVaultMachineState Zeroized None
  | OpReset =>
      match vms_state m with
      | Zeroized => locked_machine
      | _ => m
      end
  end.

(** [MODEL]
    状態機械の操作列の適用。 *)
Definition engine_run (slots : KekSlots) (m : VaultMachineState) (ops : list EngineOp) : VaultMachineState :=
  fold_left (engine_apply slots) ops m.

(** [MODEL]
    解錠の失敗の後処理。緊急のゼロ消去と再初期化を順に行う。 *)
Definition engine_recover (slots : KekSlots) (m : VaultMachineState) : VaultMachineState :=
  engine_run slots m [OpEmergencyZeroize; OpReset].

(** [MODEL]
    状態機械の不変条件。解錠状態では健全なスロットで読み込んだ DEK を持ち、他の状態では DEK を持たない。 *)
Definition engine_inv (slots : KekSlots) (m : VaultMachineState) : Prop :=
  match vms_state m with
  | Unlocked =>
      exists (kind : SlotKind) (dek : DekBytes),
        slot_validb slots (slot_kind_to_id kind) = true /\ vms_dek m = Some dek
  | _ => vms_dek m = None
  end.

(** [SPEC]
    状態機械の 1 操作は不変条件を保存する。 *)
Lemma engine_apply_preserves_inv : forall (slots : KekSlots) (m : VaultMachineState) (op : EngineOp),
  engine_inv slots m ->
  engine_inv slots (engine_apply slots m op).
Proof.
  intros slots [state dek] op Hinv.
  destruct op as [kind | kind new_dek | | | | | ].
  - destruct state; try exact Hinv.
    reflexivity.
  - destruct state; try exact Hinv.
    unfold engine_apply.
    cbn [vms_state].
    destruct (slot_validb slots (slot_kind_to_id kind)) eqn:Hvalid.
    + exists kind, new_dek.
      split; [exact Hvalid | reflexivity].
    + exact Hinv.
  - destruct state; try exact Hinv.
    reflexivity.
  - destruct state; try exact Hinv.
    reflexivity.
  - destruct state; try exact Hinv.
    reflexivity.
  - reflexivity.
  - destruct state; try exact Hinv.
    reflexivity.
Qed.

(** [SPEC]
    状態機械の任意の操作列は不変条件を保存する。 *)
Lemma engine_run_preserves_inv : forall (slots : KekSlots) (ops : list EngineOp) (m : VaultMachineState),
  engine_inv slots m ->
  engine_inv slots (engine_run slots m ops).
Proof.
  intros slots ops.
  induction ops as [| op rest IH]; intros m Hinv.
  - exact Hinv.
  - unfold engine_run.
    cbn [fold_left].
    apply IH.
    apply engine_apply_preserves_inv.
    exact Hinv.
Qed.

(** [SPEC]
    失敗の後処理は、停止した状態によらず施錠状態へ戻す。 *)
Lemma engine_recover_locked : forall (slots : KekSlots) (m : VaultMachineState),
  engine_recover slots m = locked_machine.
Proof.
  intros slots m.
  reflexivity.
Qed.

(** ** 状態コード *)

(** [MODEL]
    解錠の処理が返すエラーの種類。Rust の [VaultError] のバリアントに対応し、内側の値は区別しない。 *)
Inductive AuthError : Type :=
  | ErrParse : AuthError
  | ErrCrypto : AuthError
  | ErrSystem : AuthError
  | ErrPrecis : AuthError
  | ErrSlotNotFound : AuthError
  | ErrInvalidState : AuthError
  | ErrAuthenticationFailed : AuthError
  | ErrRollbackDetected : AuthError.

(** [MODEL]
    ホスト環境へ返す状態コード。Rust の [WasmStatusCode] に対応する。 *)
Inductive WasmStatus : Type :=
  | StatusSuccess : WasmStatus
  | StatusInvalidPointer : WasmStatus
  | StatusInvalidParameter : WasmStatus
  | StatusExecutionFailed : WasmStatus
  | StatusAuthenticationFailed : WasmStatus
  | StatusInvalidState : WasmStatus
  | StatusRollbackDetected : WasmStatus
  | StatusSystemError : WasmStatus
  | StatusUnsupportedVersion : WasmStatus.

(** [MODEL]
    状態コードの整数値。 *)
Definition wasm_status_code (status : WasmStatus) : Z :=
  match status with
  | StatusSuccess => 0
  | StatusInvalidPointer => 1
  | StatusInvalidParameter => 2
  | StatusExecutionFailed => 3
  | StatusAuthenticationFailed => 4
  | StatusInvalidState => 5
  | StatusRollbackDetected => 6
  | StatusSystemError => 7
  | StatusUnsupportedVersion => 8
  end.

(** ** 表の型 *)

(** [MODEL]
    開いている 1 件の Vault の状態。スロット構成、実行時状態、付随データを持つ。 *)
Record Session (P : Type) : Type := mkSession {
  session_slots : KekSlots;
  session_machine : VaultMachineState;
  session_payload : P;
}.

(** [MODEL]
    表の 1 行。使用中の行の世代は発行済みのハンドルの世代、空きの行の世代は次に発行する世代である。 *)
Record Row (P : Type) : Type := mkRow {
  row_generation : Z;
  row_session : option (Session P);
}.

Arguments mkSession {P} _ _ _.
Arguments session_slots {P} _.
Arguments session_machine {P} _.
Arguments session_payload {P} _.
Arguments mkRow {P} _ _.
Arguments row_generation {P} _.
Arguments row_session {P} _.

(** [MODEL]
    固定長の表。 *)
Definition Table (P : Type) : Type := list (Row P).

(** [MODEL]
    表への入力。[InOpen] は登録する状態機械の状態を、
    [InUnlock] は解錠の処理が行う操作列と返り値 ([None] は成功) を持つ。 *)
Inductive TableInput (P : Type) : Type :=
  | InOpen : VaultState -> KekSlots -> P -> TableInput P
  | InUnlock : Handle -> list EngineOp -> option AuthError -> TableInput P
  | InLock : Handle -> TableInput P
  | InAccess : Handle -> TableInput P
  | InDestroy : Handle -> TableInput P.

(** [MODEL]
    表からの出力。[OutObserved] は解錠中の DEK と付随データの参照を表す。 *)
Inductive TableOutput (P : Type) : Type :=
  | OutOpened : Handle -> TableOutput P
  | OutDone : TableOutput P
  | OutObserved : DekBytes -> P -> TableOutput P
  | OutRejected : WasmStatus -> TableOutput P.

Arguments InOpen {P} _ _ _.
Arguments InUnlock {P} _ _ _.
Arguments InLock {P} _.
Arguments InAccess {P} _.
Arguments InDestroy {P} _.
Arguments OutOpened {P} _.
Arguments OutDone {P}.
Arguments OutObserved {P} _ _.
Arguments OutRejected {P} _.

(** [MODEL]
    入力が対象とするハンドル。[InOpen] は対象を持たない。 *)
Definition input_handle {P : Type} (inp : TableInput P) : option Handle :=
  match inp with
  | InOpen _ _ _ => None
  | InUnlock h _ _ => Some h
  | InLock h => Some h
  | InAccess h => Some h
  | InDestroy h => Some h
  end.

Section HandleTable.

Context {P : Type}.

(** ** 表の操作 *)

(** [MODEL]
    空きの行。世代は 1 から始まる。 *)
Definition vacant_row : Row P := mkRow 1 None.

(** [MODEL]
    すべての行が空きの、[n] 行の表。 *)
Definition new_table (n : nat) : Table P := repeat vacant_row n.

(** [MODEL]
    ハンドルから生きたセッションへの写像。行の世代がハンドルの世代と一致する場合だけ値を持つ。 *)
Definition lookup (t : Table P) (h : Handle) : option (Session P) :=
  match nth_error t (handle_index h) with
  | Some r =>
      if row_generation r =? handle_generation h then row_session r else None
  | None => None
  end.

(** [MODEL]
    ハンドルから状態への写像。Rust の [HandleTable::state] に対応する。 *)
Definition lookup_state (t : Table P) (h : Handle) : option VaultState :=
  option_map (fun s => vms_state (session_machine s)) (lookup t h).

(** [MODEL]
    [i] 番目の行の置き換え。範囲外の添字は表を変えない。 *)
Fixpoint replace_row (t : Table P) (i : nat) (r : Row P) {struct t} : Table P :=
  match t, i with
  | [], _ => []
  | _ :: rest, O => r :: rest
  | x :: rest, S j => x :: replace_row rest j r
  end.

(** [MODEL]
    生きたセッションの実行時状態の置き換え。世代、スロット構成、付随データは変えない。 *)
Definition set_session_machine (t : Table P) (h : Handle) (s : Session P) (m : VaultMachineState) : Table P :=
  replace_row t (handle_index h)
    (mkRow (handle_generation h) (Some (mkSession (session_slots s) m (session_payload s)))).

(** [MODEL]
    新しいセッションを登録できる行かどうか。空きで、世代を使い切っていない行である。 *)
Definition row_availableb (r : Row P) : bool :=
  match row_session r with
  | None => negb (row_generation r =? retired_generation)
  | Some _ => false
  end.

(** [MODEL]
    使える行のうち添字が最小のものへの登録。 *)
Fixpoint open_rows (t : Table P) (s : Session P) {struct t} : option (Table P * Handle) :=
  match t with
  | [] => None
  | r :: rest =>
      if row_availableb r
      then Some (mkRow (row_generation r) (Some s) :: rest, mkHandle 0 (row_generation r))
      else
        match open_rows rest s with
        | Some (rest', h) =>
            Some (r :: rest', mkHandle (S (handle_index h)) (handle_generation h))
        | None => None
        end
  end.

(** [MODEL]
    破棄の後の世代。最後の世代の次は、行を使わない値にする。 *)
Definition next_generation (generation : Z) : Z :=
  if generation <? max_generation then generation + 1 else retired_generation.

(** [MODEL]
    セッションの登録。施錠状態でない状態機械と、使える行の無い表は拒否する。 *)
Definition table_open (t : Table P) (state : VaultState) (slots : KekSlots) (payload : P)
  : Table P * TableOutput P :=
  match state with
  | Locked =>
      match open_rows t (mkSession slots locked_machine payload) with
      | Some (t', h) => (t', OutOpened h)
      | None => (t, OutRejected StatusInvalidState)
      end
  | _ => (t, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    解錠。施錠状態のセッションだけを受け付ける。解錠の処理が成功を返し、状態機械が解錠状態の場合だけ成功する。
    それ以外の結果は施錠状態へ戻して、認証の失敗を返す。受け付けないハンドルは、表を変えずに状態の誤りを返す。 *)
Definition table_unlock (t : Table P) (h : Handle) (ops : list EngineOp) (result : option AuthError)
  : Table P * TableOutput P :=
  match lookup t h with
  | Some s =>
      if vault_state_eqb (vms_state (session_machine s)) Locked then
        let stopped := engine_run (session_slots s) (session_machine s) ops in
        match result, vms_state stopped with
        | None, Unlocked => (set_session_machine t h s stopped, OutDone)
        | _, _ =>
            (set_session_machine t h s (engine_recover (session_slots s) stopped),
             OutRejected StatusAuthenticationFailed)
        end
      else (t, OutRejected StatusInvalidState)
  | None => (t, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    施錠。解錠状態のセッションだけを受け付ける。 *)
Definition table_lock (t : Table P) (h : Handle) : Table P * TableOutput P :=
  match lookup t h with
  | Some s =>
      match vms_state (session_machine s) with
      | Unlocked => (set_session_machine t h s locked_machine, OutDone)
      | _ => (t, OutRejected StatusInvalidState)
      end
  | None => (t, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    解錠中の DEK と付随データの参照。Rust の [HandleTable::with_unlocked] に対応する。 *)
Definition table_access (t : Table P) (h : Handle) : Table P * TableOutput P :=
  match lookup t h with
  | Some s =>
      match vms_state (session_machine s), observe_dek (session_machine s) with
      | Unlocked, Some dek => (t, OutObserved dek (session_payload s))
      | _, _ => (t, OutRejected StatusInvalidState)
      end
  | None => (t, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    破棄。状態によらずセッションを除き、行の世代を進める。 *)
Definition table_destroy (t : Table P) (h : Handle) : Table P * TableOutput P :=
  match lookup t h with
  | Some _ =>
      (replace_row t (handle_index h) (mkRow (next_generation (handle_generation h)) None), OutDone)
  | None => (t, OutRejected StatusInvalidState)
  end.

(** [MODEL]
    入力の適用。 *)
Definition table_apply (t : Table P) (inp : TableInput P) : Table P * TableOutput P :=
  match inp with
  | InOpen state slots payload => table_open t state slots payload
  | InUnlock h ops result => table_unlock t h ops result
  | InLock h => table_lock t h
  | InAccess h => table_access t h
  | InDestroy h => table_destroy t h
  end.

(** [MODEL]
    入力列を適用した後の表。 *)
Definition table_run (t : Table P) (inputs : list (TableInput P)) : Table P :=
  fold_left (fun current inp => fst (table_apply current inp)) inputs t.

(** ** 表の不変条件 *)

(** [MODEL]
    セッションの不変条件。観測できる状態は、DEK を持たない施錠状態と、DEK を持つ解錠状態だけである。 *)
Definition session_wf (s : Session P) : Prop :=
  match vms_state (session_machine s), vms_dek (session_machine s) with
  | Locked, None => True
  | Unlocked, Some _ => True
  | _, _ => False
  end.

(** [MODEL]
    行の不変条件。世代は範囲内で、使わない行はセッションを持たない。 *)
Definition row_wf (r : Row P) : Prop :=
  0 <= row_generation r <= max_generation /\
  match row_session r with
  | Some s => row_generation r <> retired_generation /\ session_wf s
  | None => True
  end.

(** [MODEL]
    表の不変条件。行数が上限以下で、すべての行が行の不変条件を満たす。 *)
Definition table_wf (t : Table P) : Prop :=
  (length t <= max_table_len)%nat /\ Forall row_wf t.

(** [SPEC]
    セッションの実行時状態は、施錠状態か、DEK を持つ解錠状態のいずれかである。 *)
Lemma session_wf_cases : forall (s : Session P),
  session_wf s ->
  session_machine s = locked_machine \/
  exists (dek : DekBytes), session_machine s = mkVaultMachineState Unlocked (Some dek).
Proof.
  intros s Hwf.
  unfold session_wf in Hwf.
  destruct (session_machine s) as [state dek].
  cbn [vms_state vms_dek] in Hwf.
  destruct state; destruct dek as [dek |]; try contradiction.
  - left. reflexivity.
  - right. exists dek. reflexivity.
Qed.

(** [SPEC]
    行の置き換えは行数を変えない。 *)
Lemma replace_row_length : forall (t : Table P) (i : nat) (r : Row P),
  length (replace_row t i r) = length t.
Proof.
  induction t as [| x rest IH]; intros i r.
  - reflexivity.
  - destruct i as [| j]; cbn [replace_row length].
    + reflexivity.
    + f_equal. apply IH.
Qed.

(** [SPEC]
    置き換えた添字の行は、新しい行になる。 *)
Lemma nth_error_replace_row_same : forall (t : Table P) (i : nat) (r old : Row P),
  nth_error t i = Some old ->
  nth_error (replace_row t i r) i = Some r.
Proof.
  induction t as [| x rest IH]; intros i r old Hnth.
  - destruct i; discriminate Hnth.
  - destruct i as [| j]; cbn [replace_row nth_error] in *.
    + reflexivity.
    + apply (IH j r old Hnth).
Qed.

(** [SPEC]
    置き換えた添字以外の行は変化しない。 *)
Lemma nth_error_replace_row_other : forall (t : Table P) (i j : nat) (r : Row P),
  i <> j ->
  nth_error (replace_row t i r) j = nth_error t j.
Proof.
  induction t as [| x rest IH]; intros i j r Hneq.
  - reflexivity.
  - destruct i as [| i']; destruct j as [| j']; cbn [replace_row nth_error].
    + exfalso. apply Hneq. reflexivity.
    + reflexivity.
    + reflexivity.
    + apply IH. intro Heq. apply Hneq. f_equal. exact Heq.
Qed.

(** [SPEC]
    不変条件を満たす行への置き換えは、全行の不変条件を保存する。 *)
Lemma replace_row_preserves_rows : forall (t : Table P) (i : nat) (r : Row P),
  Forall row_wf t ->
  row_wf r ->
  Forall row_wf (replace_row t i r).
Proof.
  induction t as [| x rest IH]; intros i r Hall Hr.
  - constructor.
  - inv Hall.
    destruct i as [| j]; cbn [replace_row].
    + constructor; assumption.
    + constructor.
      * assumption.
      * apply IH; assumption.
Qed.

(** [SPEC]
    表の不変条件を満たす表のどの行も、行の不変条件を満たす。 *)
Lemma table_wf_row : forall (t : Table P) (i : nat) (r : Row P),
  table_wf t ->
  nth_error t i = Some r ->
  row_wf r.
Proof.
  intros t i r [_ Hall] Hnth.
  rewrite Forall_forall in Hall.
  apply Hall.
  apply (nth_error_In t i Hnth).
Qed.

(** [SPEC]
    不変条件を満たす行への置き換えは、表の不変条件を保存する。 *)
Lemma replace_row_preserves_wf : forall (t : Table P) (i : nat) (r : Row P),
  table_wf t ->
  row_wf r ->
  table_wf (replace_row t i r).
Proof.
  intros t i r [Hlen Hall] Hr.
  split.
  - rewrite replace_row_length. exact Hlen.
  - apply replace_row_preserves_rows; assumption.
Qed.

(** [SPEC]
    生きたハンドルは、世代が一致してセッションを持つ行を指す。 *)
Lemma lookup_some_row : forall (t : Table P) (h : Handle) (s : Session P),
  lookup t h = Some s ->
  exists (r : Row P),
    nth_error t (handle_index h) = Some r /\
    row_generation r = handle_generation h /\
    row_session r = Some s.
Proof.
  intros t h s Hlookup.
  unfold lookup in Hlookup.
  destruct (nth_error t (handle_index h)) as [r |] eqn:Hnth; [| discriminate Hlookup].
  destruct (row_generation r =? handle_generation h) eqn:Hgeneration; [| discriminate Hlookup].
  exists r.
  split; [reflexivity | split].
  - apply Z.eqb_eq. exact Hgeneration.
  - exact Hlookup.
Qed.

(** [SPEC]
    不変条件を満たす表の生きたセッションは、セッションの不変条件を満たし、世代が使わない値でない。 *)
Lemma lookup_wf_session : forall (t : Table P) (h : Handle) (s : Session P),
  table_wf t ->
  lookup t h = Some s ->
  session_wf s /\
  handle_generation h <> retired_generation /\
  0 <= handle_generation h <= max_generation.
Proof.
  intros t h s Hwf Hlookup.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth [Hgeneration Hsession]]].
  destruct (table_wf_row t (handle_index h) r Hwf Hnth) as [Hrange Hrow].
  rewrite Hsession in Hrow.
  destruct Hrow as [Hnot_retired Hs].
  rewrite Hgeneration in Hnot_retired, Hrange.
  split; [exact Hs | split; assumption].
Qed.

(** [SPEC]
    生きたセッションの置き換えは、同じハンドルから新しい実行時状態を引けるようにする。 *)
Lemma lookup_set_session_same : forall (t : Table P) (h : Handle) (s : Session P) (m : VaultMachineState),
  lookup t h = Some s ->
  lookup (set_session_machine t h s m) h =
  Some (mkSession (session_slots s) m (session_payload s)).
Proof.
  intros t h s m Hlookup.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
  unfold lookup, set_session_machine.
  rewrite (nth_error_replace_row_same t (handle_index h) _ r Hnth).
  cbn [row_generation row_session].
  rewrite Z.eqb_refl.
  reflexivity.
Qed.

(** [SPEC]
    別の添字の行の置き換えは、ハンドルの参照先を変えない。 *)
Lemma lookup_replace_row_other : forall (t : Table P) (i : nat) (r : Row P) (h : Handle),
  i <> handle_index h ->
  lookup (replace_row t i r) h = lookup t h.
Proof.
  intros t i r h Hneq.
  unfold lookup.
  rewrite nth_error_replace_row_other by exact Hneq.
  reflexivity.
Qed.

(** [SPEC]
    行からセッションを除くと、その行を指すハンドルは参照先を失う。 *)
Lemma lookup_replace_row_vacated : forall (t : Table P) (h : Handle) (s : Session P) (generation : Z),
  lookup t h = Some s ->
  lookup (replace_row t (handle_index h) (mkRow generation None)) h = None.
Proof.
  intros t h s generation Hlookup.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
  unfold lookup.
  rewrite (nth_error_replace_row_same t (handle_index h) _ r Hnth).
  cbn [row_generation row_session].
  destruct (generation =? handle_generation h); reflexivity.
Qed.

(** [SPEC]
    異なる 2 つの生きたハンドルは、異なる行を指す。 *)
Lemma live_handles_distinct_index : forall (t : Table P) (h1 h2 : Handle) (s1 s2 : Session P),
  lookup t h1 = Some s1 ->
  lookup t h2 = Some s2 ->
  h1 <> h2 ->
  handle_index h1 <> handle_index h2.
Proof.
  intros t h1 h2 s1 s2 H1 H2 Hneq Hindex.
  destruct (lookup_some_row t h1 s1 H1) as [r1 [Hnth1 [Hgen1 _]]].
  destruct (lookup_some_row t h2 s2 H2) as [r2 [Hnth2 [Hgen2 _]]].
  rewrite Hindex in Hnth1.
  rewrite Hnth1 in Hnth2.
  inv Hnth2.
  apply Hneq.
  destruct h1 as [index1 generation1].
  destruct h2 as [index2 generation2].
  cbn [handle_index handle_generation] in *.
  congruence.
Qed.

(** [SPEC]
    登録先の行は、使える行のうち添字が最小のもので、世代を変えずにセッションを持つ。 *)
Lemma open_rows_spec : forall (t t' : Table P) (s : Session P) (h : Handle),
  open_rows t s = Some (t', h) ->
  exists (r : Row P),
    nth_error t (handle_index h) = Some r /\
    row_availableb r = true /\
    handle_generation h = row_generation r /\
    t' = replace_row t (handle_index h) (mkRow (row_generation r) (Some s)) /\
    (forall (j : nat) (earlier : Row P),
      (j < handle_index h)%nat ->
      nth_error t j = Some earlier ->
      row_availableb earlier = false).
Proof.
  induction t as [| r rest IH]; intros t' s h Hopen; cbn [open_rows] in Hopen.
  - discriminate Hopen.
  - destruct (row_availableb r) eqn:Havailable.
    + inv Hopen.
      exists r.
      cbn [handle_index handle_generation nth_error replace_row].
      repeat split.
      * exact Havailable.
      * intros j earlier Hlt _. lia.
    + destruct (open_rows rest s) as [[rest' h0] |] eqn:Hrest; [| discriminate Hopen].
      inv Hopen.
      destruct (IH rest' s h0 Hrest) as [r0 [Hnth [Havailable0 [Hgeneration [Htable Hlowest]]]]].
      exists r0.
      cbn [handle_index handle_generation nth_error replace_row].
      repeat split; try assumption.
      * rewrite Htable. reflexivity.
      * intros j earlier Hlt Hearlier.
        destruct j as [| j']; cbn [nth_error] in Hearlier.
        -- inv Hearlier. exact Havailable.
        -- apply (Hlowest j' earlier); [lia | exact Hearlier].
Qed.

(** [SPEC]
    使える行は、セッションを持たず、世代を使い切っていない。 *)
Lemma row_availableb_spec : forall (r : Row P),
  row_availableb r = true ->
  row_session r = None /\ row_generation r <> retired_generation.
Proof.
  intros r Havailable.
  unfold row_availableb in Havailable.
  destruct (row_session r); [discriminate Havailable |].
  split; [reflexivity |].
  apply negb_true_iff in Havailable.
  apply Z.eqb_neq.
  exact Havailable.
Qed.

(** [SPEC]
    行数が上限以下の新しい表は、不変条件を満たす。 *)
Theorem table_wf_new : forall (n : nat),
  (n <= max_table_len)%nat ->
  table_wf (new_table n).
Proof.
  intros n Hn.
  unfold table_wf, new_table.
  split.
  - rewrite repeat_length. exact Hn.
  - apply Forall_forall.
    intros r Hin.
    apply repeat_spec in Hin.
    subst r.
    unfold row_wf, vacant_row, max_generation.
    cbn [row_generation row_session].
    split; [lia | exact I].
Qed.

(** [SPEC]
    セッションの置き換えは、新しいセッションが不変条件を満たせば表の不変条件を保存する。 *)
Lemma set_session_machine_preserves_wf : forall (t : Table P) (h : Handle) (s : Session P) (m : VaultMachineState),
  table_wf t ->
  lookup t h = Some s ->
  session_wf (mkSession (session_slots s) m (session_payload s)) ->
  table_wf (set_session_machine t h s m).
Proof.
  intros t h s m Hwf Hlookup Hsession.
  destruct (lookup_wf_session t h s Hwf Hlookup) as [_ [Hnot_retired Hrange]].
  unfold set_session_machine.
  apply replace_row_preserves_wf; [exact Hwf |].
  unfold row_wf.
  cbn [row_generation row_session].
  split; [exact Hrange | split; assumption].
Qed.

(** [SPEC]
    どの入力も表の不変条件を保存する。 *)
Theorem table_apply_preserves_wf : forall (t : Table P) (inp : TableInput P),
  table_wf t ->
  table_wf (fst (table_apply t inp)).
Proof.
  intros t inp Hwf.
  destruct inp as [state slots payload | h ops result | h | h | h]; cbn [table_apply].
  - unfold table_open.
    destruct state; try exact Hwf.
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[t' h] |] eqn:Hopen;
      [| exact Hwf].
    cbn [fst].
    destruct (open_rows_spec _ _ _ _ Hopen) as [r [Hnth [Havailable [_ [Htable _]]]]].
    destruct (row_availableb_spec r Havailable) as [_ Hnot_retired].
    destruct (table_wf_row t _ r Hwf Hnth) as [Hrange _].
    rewrite Htable.
    apply replace_row_preserves_wf; [exact Hwf |].
    unfold row_wf.
    cbn [row_generation row_session].
    split; [exact Hrange | split; [exact Hnot_retired | exact I]].
  - unfold table_unlock.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| exact Hwf].
    destruct (lookup_wf_session t h s Hwf Hlookup) as [Hsession _].
    destruct (session_wf_cases s Hsession) as [Hmachine | [dek Hmachine]];
      rewrite Hmachine; cbn [vms_state vault_state_eqb]; [| exact Hwf].
    assert (Hinv : engine_inv (session_slots s) (engine_run (session_slots s) locked_machine ops)).
    { apply engine_run_preserves_inv. reflexivity. }
    assert (Hfailed : table_wf (set_session_machine t h s
      (engine_recover (session_slots s) (engine_run (session_slots s) locked_machine ops)))).
    {
      rewrite engine_recover_locked.
      apply set_session_machine_preserves_wf; [exact Hwf | exact Hlookup | exact I].
    }
    destruct result as [error |]; [exact Hfailed |].
    destruct (vms_state (engine_run (session_slots s) locked_machine ops)) eqn:Hstate;
      try exact Hfailed.
    cbn [fst].
    apply set_session_machine_preserves_wf; [exact Hwf | exact Hlookup |].
    unfold engine_inv in Hinv.
    rewrite Hstate in Hinv.
    destruct Hinv as [kind [dek [_ Hdek]]].
    unfold session_wf.
    cbn [session_machine].
    rewrite Hstate, Hdek.
    exact I.
  - unfold table_lock.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| exact Hwf].
    destruct (vms_state (session_machine s)); try exact Hwf.
    apply set_session_machine_preserves_wf; [exact Hwf | exact Hlookup | exact I].
  - unfold table_access.
    destruct (lookup t h) as [s |]; [| exact Hwf].
    destruct (vms_state (session_machine s)); try exact Hwf.
    destruct (observe_dek (session_machine s)); exact Hwf.
  - unfold table_destroy.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| exact Hwf].
    destruct (lookup_wf_session t h s Hwf Hlookup) as [_ [_ Hrange]].
    cbn [fst].
    apply replace_row_preserves_wf; [exact Hwf |].
    unfold row_wf.
    cbn [row_generation row_session].
    split; [| exact I].
    unfold next_generation, retired_generation.
    destruct (handle_generation h <? max_generation) eqn:Hlt.
    + apply Z.ltb_lt in Hlt. lia.
    + unfold max_generation. lia.
Qed.

(** [SPEC]
    不変条件を満たす表から始めれば、任意の入力列の後も、表の不変条件を満たす。 *)
Theorem table_run_preserves_wf : forall (inputs : list (TableInput P)) (t : Table P),
  table_wf t ->
  table_wf (table_run t inputs).
Proof.
  induction inputs as [| inp rest IH]; intros t Hwf.
  - exact Hwf.
  - unfold table_run.
    cbn [fold_left].
    apply IH.
    apply table_apply_preserves_wf.
    exact Hwf.
Qed.

(** [SPEC]
    不変条件を満たす表で、ハンドルが指す状態は、施錠状態か解錠状態のどちらかである。 *)
Theorem table_observable_states : forall (t : Table P) (h : Handle) (state : VaultState),
  table_wf t ->
  lookup_state t h = Some state ->
  state = Locked \/ state = Unlocked.
Proof.
  intros t h state Hwf Hstate.
  unfold lookup_state in Hstate.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Hstate].
  cbn [option_map] in Hstate.
  inv Hstate.
  destruct (lookup_wf_session t h s Hwf Hlookup) as [Hsession _].
  destruct (session_wf_cases s Hsession) as [Hmachine | [dek Hmachine]]; rewrite Hmachine.
  - left. reflexivity.
  - right. reflexivity.
Qed.

(** ** DEK と平文の非露出 *)

(** [SPEC]
    ハンドルが解錠状態のセッションを指さない限り、参照は拒否され、DEK と付随データは返らない。 *)
Theorem table_access_requires_unlocked : forall (t : Table P) (h : Handle),
  lookup_state t h <> Some Unlocked ->
  table_apply t (InAccess h) = (t, OutRejected StatusInvalidState).
Proof.
  intros t h Hnot_unlocked.
  cbn [table_apply].
  unfold table_access, lookup_state in *.
  destruct (lookup t h) as [s |]; [| reflexivity].
  cbn [option_map] in Hnot_unlocked.
  destruct (vms_state (session_machine s)); try reflexivity.
  exfalso. apply Hnot_unlocked. reflexivity.
Qed.

(** [SPEC]
    DEK と付随データを返す出力は、解錠状態のセッションを指すハンドルの参照だけから生じる。 *)
Theorem table_observed_only_from_unlocked :
  forall (t t' : Table P) (inp : TableInput P) (dek : DekBytes) (payload : P),
  table_apply t inp = (t', OutObserved dek payload) ->
  t' = t /\
  exists (h : Handle) (s : Session P),
    inp = InAccess h /\
    lookup t h = Some s /\
    vms_state (session_machine s) = Unlocked /\
    observe_dek (session_machine s) = Some dek /\
    session_payload s = payload.
Proof.
  intros t t' inp dek payload Happly.
  destruct inp as [state slots opened | h ops result | h | h | h]; cbn [table_apply] in Happly.
  - unfold table_open in Happly.
    destruct state; try discriminate Happly.
    destruct (open_rows t (mkSession slots locked_machine opened)) as [[opened_table h] |];
      discriminate Happly.
  - unfold table_unlock in Happly.
    destruct (lookup t h) as [s |]; [| discriminate Happly].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked); [| discriminate Happly].
    destruct result as [error |]; [discriminate Happly |].
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops));
      discriminate Happly.
  - unfold table_lock in Happly.
    destruct (lookup t h) as [s |]; [| discriminate Happly].
    destruct (vms_state (session_machine s)); discriminate Happly.
  - unfold table_access in Happly.
    destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Happly].
    destruct (vms_state (session_machine s)) eqn:Hstate; try discriminate Happly.
    destruct (observe_dek (session_machine s)) as [observed |] eqn:Hdek;
      [| discriminate Happly].
    inv Happly.
    split; [reflexivity |].
    exists h, s.
    repeat split; assumption.
  - unfold table_destroy in Happly.
    destruct (lookup t h); discriminate Happly.
Qed.

(** [SPEC]
    生きたセッションは、そのハンドルを対象としない入力では変化しない。 *)
Theorem table_apply_isolation :
  forall (t : Table P) (inp : TableInput P) (h : Handle) (s : Session P),
  lookup t h = Some s ->
  input_handle inp <> Some h ->
  lookup (fst (table_apply t inp)) h = Some s.
Proof.
  intros t inp h s Hlookup Hother.
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [table_apply].
  - unfold table_open.
    destruct state; try exact Hlookup.
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[t' opened] |] eqn:Hopen;
      [| exact Hlookup].
    cbn [fst].
    destruct (open_rows_spec _ _ _ _ Hopen) as [r [Hnth [Havailable [_ [Htable _]]]]].
    rewrite Htable.
    rewrite lookup_replace_row_other; [exact Hlookup |].
    intro Hindex.
    destruct (row_availableb_spec r Havailable) as [Hvacant _].
    destruct (lookup_some_row t h s Hlookup) as [occupied [Hoccupied [_ Hsession]]].
    rewrite <- Hindex in Hoccupied.
    rewrite Hnth in Hoccupied.
    inv Hoccupied.
    rewrite Hvacant in Hsession.
    discriminate Hsession.
  - assert (Hneq : target <> h).
    { intro Heq. subst target. apply Hother. reflexivity. }
    unfold table_unlock.
    destruct (lookup t target) as [other |] eqn:Htarget; [| exact Hlookup].
    assert (Hindex : handle_index target <> handle_index h).
    { apply (live_handles_distinct_index t target h other s Htarget Hlookup Hneq). }
    destruct (vault_state_eqb (vms_state (session_machine other)) Locked); [| exact Hlookup].
    destruct result as [error |];
      [| destruct (vms_state (engine_run (session_slots other) (session_machine other) ops))];
      cbn [fst]; unfold set_session_machine;
      rewrite lookup_replace_row_other by exact Hindex; exact Hlookup.
  - assert (Hneq : target <> h).
    { intro Heq. subst target. apply Hother. reflexivity. }
    unfold table_lock.
    destruct (lookup t target) as [other |] eqn:Htarget; [| exact Hlookup].
    assert (Hindex : handle_index target <> handle_index h).
    { apply (live_handles_distinct_index t target h other s Htarget Hlookup Hneq). }
    destruct (vms_state (session_machine other)); try exact Hlookup.
    cbn [fst]. unfold set_session_machine.
    rewrite lookup_replace_row_other by exact Hindex.
    exact Hlookup.
  - unfold table_access.
    destruct (lookup t target) as [other |]; [| exact Hlookup].
    destruct (vms_state (session_machine other)); try exact Hlookup.
    destruct (observe_dek (session_machine other)); exact Hlookup.
  - assert (Hneq : target <> h).
    { intro Heq. subst target. apply Hother. reflexivity. }
    unfold table_destroy.
    destruct (lookup t target) as [other |] eqn:Htarget; [| exact Hlookup].
    assert (Hindex : handle_index target <> handle_index h).
    { apply (live_handles_distinct_index t target h other s Htarget Hlookup Hneq). }
    cbn [fst].
    rewrite lookup_replace_row_other by exact Hindex.
    exact Hlookup.
Qed.

(** [MODEL]
    入力が、対象のハンドルの解錠に成功したことを表す述語。 *)
Definition unlock_succeeded (h : Handle) (inp : TableInput P) (out : TableOutput P) : Prop :=
  (exists (ops : list EngineOp) (result : option AuthError), inp = InUnlock h ops result) /\
  out = OutDone.

(** [SPEC]
    表の 1 入力は、生き残るセッションごとに [EnvelopeFsm] の遷移列で模倣できる。
    その遷移列が有効な認証イベントを含むのは、対象のハンドルの解錠に成功した場合だけである。 *)
Theorem table_apply_simulates_envelope :
  forall (t t' : Table P) (inp : TableInput P) (out : TableOutput P) (h : Handle) (s s' : Session P),
  table_wf t ->
  table_apply t inp = (t', out) ->
  lookup t h = Some s ->
  lookup t' h = Some s' ->
  session_slots s' = session_slots s /\
  session_payload s' = session_payload s /\
  exists (trace : list VaultEvent),
    machine_steps (session_slots s) (session_machine s) trace (session_machine s') /\
    (no_valid_unlock_trace (session_slots s) trace \/ unlock_succeeded h inp out).
Proof.
  intros t t' inp out h s s' Hwf Happly Hlookup Hlookup'.
  assert (Hunchanged : s' = s ->
    session_slots s' = session_slots s /\
    session_payload s' = session_payload s /\
    exists (trace : list VaultEvent),
      machine_steps (session_slots s) (session_machine s) trace (session_machine s') /\
      (no_valid_unlock_trace (session_slots s) trace \/ unlock_succeeded h inp out)).
  {
    intro Heq. subst s'.
    split; [reflexivity | split; [reflexivity |]].
    exists [].
    split; [constructor | left; constructor].
  }
  assert (Htarget : input_handle inp = Some h \/ input_handle inp <> Some h).
  {
    destruct (input_handle inp) as [target |].
    - destruct (handle_eq_dec target h) as [Heq | Hneq].
      + left. subst target. reflexivity.
      + right. intro Heq. inv Heq. apply Hneq. reflexivity.
    - right. discriminate.
  }
  destruct Htarget as [Htarget | Hother].
  2: {
    pose proof (table_apply_isolation t inp h s Hlookup Hother) as Hisolated.
    rewrite Happly in Hisolated.
    cbn [fst] in Hisolated.
    rewrite Hisolated in Hlookup'.
    inv Hlookup'.
    apply Hunchanged. reflexivity.
  }
  destruct (lookup_wf_session t h s Hwf Hlookup) as [Hsession _].
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [input_handle] in Htarget; inv Htarget; cbn [table_apply] in Happly.
  - unfold table_unlock in Happly.
    rewrite Hlookup in Happly.
    destruct (session_wf_cases s Hsession) as [Hmachine | [dek Hmachine]];
      rewrite Hmachine in Happly; cbn [vms_state vault_state_eqb] in Happly.
    2: {
      inv Happly. rewrite Hlookup in Hlookup'. inv Hlookup'.
      apply Hunchanged. reflexivity.
    }
    assert (Hinv : engine_inv (session_slots s) (engine_run (session_slots s) locked_machine ops)).
    { apply engine_run_preserves_inv. reflexivity. }
    remember (engine_run (session_slots s) locked_machine ops) as stopped eqn:Hstopped.
    assert (Hfailed :
      (set_session_machine t h s (engine_recover (session_slots s) stopped),
       OutRejected StatusAuthenticationFailed) = (t', out) ->
      session_slots s' = session_slots s /\
      session_payload s' = session_payload s /\
      exists (trace : list VaultEvent),
        machine_steps (session_slots s) (session_machine s) trace (session_machine s') /\
        (no_valid_unlock_trace (session_slots s) trace \/
         unlock_succeeded h (InUnlock h ops result) out)).
    {
      intro Hresult.
      rewrite engine_recover_locked in Hresult.
      inv Hresult.
      rewrite (lookup_set_session_same t h s locked_machine Hlookup) in Hlookup'.
      inv Hlookup'.
      cbn [session_slots session_payload session_machine].
      split; [reflexivity | split; [reflexivity |]].
      exists [].
      rewrite Hmachine.
      split; [constructor | left; constructor].
    }
    destruct result as [error |]; [apply Hfailed; exact Happly |].
    destruct (vms_state stopped) eqn:Hstate; try (apply Hfailed; exact Happly).
    inv Happly.
    rewrite (lookup_set_session_same t h s _ Hlookup) in Hlookup'.
    inv Hlookup'.
    cbn [session_slots session_payload session_machine].
    split; [reflexivity | split; [reflexivity |]].
    unfold engine_inv in Hinv.
    rewrite Hstate in Hinv.
    destruct Hinv as [kind [dek [Hvalid Hdek]]].
    exists [EventStartUnlock (slot_kind_to_id kind); EventUnlockSuccess (slot_kind_to_id kind)].
    split.
    + rewrite Hmachine.
      destruct (engine_run (session_slots s) locked_machine ops) as [final_state final_dek].
      cbn [vms_state vms_dek] in Hstate, Hdek.
      subst final_state final_dek.
      eapply MStepsCons.
      * apply MStepStartUnlock. apply slot_kind_to_id_valid.
      * eapply MStepsCons.
        -- apply MStepUnlockSuccess. apply slot_validb_eq. exact Hvalid.
        -- constructor.
    + right.
      split; [| reflexivity].
      exists ops, None. reflexivity.
  - unfold table_lock in Happly.
    rewrite Hlookup in Happly.
    destruct (session_wf_cases s Hsession) as [Hmachine | [dek Hmachine]];
      rewrite Hmachine in Happly; cbn [vms_state locked_machine] in Happly.
    + inv Happly. rewrite Hlookup in Hlookup'. inv Hlookup'.
      apply Hunchanged. reflexivity.
    + inv Happly.
      rewrite (lookup_set_session_same t h s locked_machine Hlookup) in Hlookup'.
      inv Hlookup'.
      cbn [session_slots session_payload session_machine].
      split; [reflexivity | split; [reflexivity |]].
      exists [EventLock].
      split.
      * rewrite Hmachine.
        eapply MStepsCons; [apply MStepLock | constructor].
      * left.
        constructor; [| constructor].
        intros [id [Hevent _]]. discriminate Hevent.
  - unfold table_access in Happly.
    rewrite Hlookup in Happly.
    assert (Hsame : t' = t).
    {
      destruct (vms_state (session_machine s)); try (inv Happly; reflexivity).
      destruct (observe_dek (session_machine s)); inv Happly; reflexivity.
    }
    subst t'.
    rewrite Hlookup in Hlookup'. inv Hlookup'.
    apply Hunchanged. reflexivity.
  - unfold table_destroy in Happly.
    rewrite Hlookup in Happly.
    inv Happly.
    rewrite (lookup_replace_row_vacated t h s _ Hlookup) in Hlookup'.
    discriminate Hlookup'.
Qed.

(** ** 破棄したハンドルの失効 *)

(** [MODEL]
    ハンドルの失効。指す行が使わない行であるか、行の世代がハンドルの世代より先へ進んでいる。 *)
Definition handle_expired (t : Table P) (h : Handle) : Prop :=
  exists (r : Row P),
    nth_error t (handle_index h) = Some r /\
    (row_generation r = retired_generation \/ handle_generation h < row_generation r).

(** [SPEC]
    失効したハンドルは参照先を持たない。 *)
Lemma handle_expired_lookup_none : forall (t : Table P) (h : Handle),
  table_wf t ->
  handle_expired t h ->
  lookup t h = None.
Proof.
  intros t h Hwf [r [Hnth Hexpired]].
  unfold lookup.
  rewrite Hnth.
  destruct (row_generation r =? handle_generation h) eqn:Hgeneration; [| reflexivity].
  apply Z.eqb_eq in Hgeneration.
  destruct Hexpired as [Hretired | Hlt]; [| lia].
  destruct (table_wf_row t _ r Hwf Hnth) as [_ Hrow].
  destruct (row_session r); [| reflexivity].
  destruct Hrow as [Hnot_retired _].
  contradiction.
Qed.

(** [SPEC]
    行の世代を変えない置き換えは、失効を保存する。 *)
Lemma handle_expired_replace_same_generation :
  forall (t : Table P) (i : nat) (old new : Row P) (h : Handle),
  nth_error t i = Some old ->
  row_generation new = row_generation old ->
  handle_expired t h ->
  handle_expired (replace_row t i new) h.
Proof.
  intros t i old new h Hold Hgeneration [r [Hnth Hexpired]].
  destruct (Nat.eq_dec i (handle_index h)) as [Heq | Hneq].
  - exists new.
    subst i.
    rewrite Hold in Hnth.
    inv Hnth.
    split.
    + apply (nth_error_replace_row_same t _ new r Hold).
    + rewrite Hgeneration. exact Hexpired.
  - exists r.
    split; [| exact Hexpired].
    rewrite nth_error_replace_row_other by exact Hneq.
    exact Hnth.
Qed.

(** [SPEC]
    生きたセッションの置き換えは、他のハンドルの失効を保存する。 *)
Lemma handle_expired_set_session :
  forall (t : Table P) (target h : Handle) (s : Session P) (m : VaultMachineState),
  lookup t target = Some s ->
  handle_expired t h ->
  handle_expired (set_session_machine t target s m) h.
Proof.
  intros t target h s m Hlookup Hexpired.
  destruct (lookup_some_row t target s Hlookup) as [r [Hnth [Hgeneration _]]].
  unfold set_session_machine.
  apply (handle_expired_replace_same_generation t _ r); [exact Hnth | | exact Hexpired].
  cbn [row_generation].
  symmetry. exact Hgeneration.
Qed.

(** [SPEC]
    どの入力も、失効したハンドルを生き返らせない。 *)
Lemma table_apply_preserves_expired : forall (t : Table P) (inp : TableInput P) (h : Handle),
  table_wf t ->
  handle_expired t h ->
  handle_expired (fst (table_apply t inp)) h.
Proof.
  intros t inp h Hwf Hexpired.
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [table_apply].
  - unfold table_open.
    destruct state; try exact Hexpired.
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[t' opened] |] eqn:Hopen;
      [| exact Hexpired].
    cbn [fst].
    destruct (open_rows_spec _ _ _ _ Hopen) as [r [Hnth [_ [_ [Htable _]]]]].
    rewrite Htable.
    apply (handle_expired_replace_same_generation t _ r);
      [exact Hnth | reflexivity | exact Hexpired].
  - unfold table_unlock.
    destruct (lookup t target) as [s |] eqn:Hlookup; [| exact Hexpired].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked); [| exact Hexpired].
    destruct result as [error |];
      [| destruct (vms_state (engine_run (session_slots s) (session_machine s) ops))];
      cbn [fst]; apply handle_expired_set_session; assumption.
  - unfold table_lock.
    destruct (lookup t target) as [s |] eqn:Hlookup; [| exact Hexpired].
    destruct (vms_state (session_machine s)); try exact Hexpired.
    cbn [fst]. apply handle_expired_set_session; assumption.
  - unfold table_access.
    destruct (lookup t target) as [s |]; [| exact Hexpired].
    destruct (vms_state (session_machine s)); try exact Hexpired.
    destruct (observe_dek (session_machine s)); exact Hexpired.
  - unfold table_destroy.
    destruct (lookup t target) as [s |] eqn:Hlookup; [| exact Hexpired].
    cbn [fst].
    destruct Hexpired as [r [Hnth Hcondition]].
    destruct (lookup_some_row t target s Hlookup) as [occupied [Hoccupied [Hgeneration Hsession]]].
    destruct (Nat.eq_dec (handle_index target) (handle_index h)) as [Heq | Hneq].
    + exists (mkRow (next_generation (handle_generation target)) None).
      split.
      * rewrite <- Heq.
        apply (nth_error_replace_row_same t _ _ occupied Hoccupied).
      * rewrite Heq in Hoccupied.
        rewrite Hnth in Hoccupied.
        inv Hoccupied.
        destruct (table_wf_row t _ occupied Hwf Hnth) as [_ Hrow].
        rewrite Hsession in Hrow.
        destruct Hrow as [Hnot_retired _].
        destruct Hcondition as [Hretired | Hlt]; [contradiction |].
        cbn [row_generation].
        unfold next_generation.
        destruct (handle_generation target <? max_generation).
        -- right. lia.
        -- left. reflexivity.
    + exists r.
      split; [| exact Hcondition].
      rewrite nth_error_replace_row_other by exact Hneq.
      exact Hnth.
Qed.

(** [SPEC]
    不変条件を満たす表で失効したハンドルは、任意の入力列の後も失効したままである。 *)
Lemma table_run_preserves_expired : forall (inputs : list (TableInput P)) (t : Table P) (h : Handle),
  table_wf t ->
  handle_expired t h ->
  handle_expired (table_run t inputs) h.
Proof.
  induction inputs as [| inp rest IH]; intros t h Hwf Hexpired.
  - exact Hexpired.
  - unfold table_run.
    cbn [fold_left].
    apply IH.
    + apply table_apply_preserves_wf. exact Hwf.
    + apply table_apply_preserves_expired; assumption.
Qed.

(** [SPEC]
    参照先を持たないハンドルを対象とする入力は、表を変えずに拒否する。 *)
Lemma dead_handle_rejected : forall (t : Table P) (inp : TableInput P) (h : Handle),
  lookup t h = None ->
  input_handle inp = Some h ->
  table_apply t inp = (t, OutRejected StatusInvalidState).
Proof.
  intros t inp h Hnone Htarget.
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [input_handle] in Htarget; inv Htarget; cbn [table_apply].
  - unfold table_unlock. rewrite Hnone. reflexivity.
  - unfold table_lock. rewrite Hnone. reflexivity.
  - unfold table_access. rewrite Hnone. reflexivity.
  - unfold table_destroy. rewrite Hnone. reflexivity.
Qed.

(** [SPEC]
    行の世代と一致しないハンドルを対象とする入力は、表を変えずに拒否する。 *)
Theorem generation_mismatch_rejected :
  forall (t : Table P) (inp : TableInput P) (h : Handle) (r : Row P),
  nth_error t (handle_index h) = Some r ->
  row_generation r <> handle_generation h ->
  input_handle inp = Some h ->
  table_apply t inp = (t, OutRejected StatusInvalidState).
Proof.
  intros t inp h r Hnth Hmismatch Htarget.
  apply (dead_handle_rejected t inp h); [| exact Htarget].
  unfold lookup.
  rewrite Hnth.
  apply Z.eqb_neq in Hmismatch.
  rewrite Hmismatch.
  reflexivity.
Qed.

(** [SPEC]
    破棄に成功したハンドルは失効する。 *)
Lemma table_destroy_expires : forall (t t' : Table P) (h : Handle),
  table_wf t ->
  table_apply t (InDestroy h) = (t', OutDone) ->
  handle_expired t' h.
Proof.
  intros t t' h Hwf Happly.
  cbn [table_apply] in Happly.
  unfold table_destroy in Happly.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Happly].
  inv Happly.
  destruct (lookup_some_row t h s Hlookup) as [r [Hnth _]].
  exists (mkRow (next_generation (handle_generation h)) None).
  split.
  - apply (nth_error_replace_row_same t _ _ r Hnth).
  - cbn [row_generation].
    unfold next_generation.
    destruct (handle_generation h <? max_generation).
    + right. lia.
    + left. reflexivity.
Qed.

(** [SPEC]
    破棄したハンドルは、後の任意の入力列で行が再利用されても、常に拒否される。 *)
Theorem destroyed_handle_always_rejected :
  forall (t t1 : Table P) (h : Handle) (inputs : list (TableInput P)) (inp : TableInput P),
  table_wf t ->
  table_apply t (InDestroy h) = (t1, OutDone) ->
  input_handle inp = Some h ->
  table_apply (table_run t1 inputs) inp = (table_run t1 inputs, OutRejected StatusInvalidState).
Proof.
  intros t t1 h inputs inp Hwf Hdestroy Htarget.
  assert (Hwf1 : table_wf t1).
  {
    pose proof (table_apply_preserves_wf t (InDestroy h) Hwf) as Hpreserved.
    rewrite Hdestroy in Hpreserved.
    exact Hpreserved.
  }
  apply (dead_handle_rejected _ inp h); [| exact Htarget].
  apply handle_expired_lookup_none.
  - apply table_run_preserves_wf. exact Hwf1.
  - apply table_run_preserves_expired; [exact Hwf1 |].
    apply (table_destroy_expires t t1 h Hwf Hdestroy).
Qed.

(** [SPEC]
    登録に成功した出力は、使える行への登録だけから生じる。 *)
Lemma table_opened_inversion : forall (t t' : Table P) (inp : TableInput P) (h : Handle),
  table_apply t inp = (t', OutOpened h) ->
  exists (slots : KekSlots) (payload : P),
    inp = InOpen Locked slots payload /\
    open_rows t (mkSession slots locked_machine payload) = Some (t', h).
Proof.
  intros t t' inp h Happly.
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [table_apply] in Happly.
  - unfold table_open in Happly.
    destruct state; try discriminate Happly.
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[opened_table opened] |] eqn:Hopen;
      [| discriminate Happly].
    inv Happly.
    exists slots, payload.
    split; [reflexivity | exact Hopen].
  - unfold table_unlock in Happly.
    destruct (lookup t target) as [s |]; [| discriminate Happly].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked); [| discriminate Happly].
    destruct result as [error |]; [discriminate Happly |].
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops));
      discriminate Happly.
  - unfold table_lock in Happly.
    destruct (lookup t target) as [s |]; [| discriminate Happly].
    destruct (vms_state (session_machine s)); discriminate Happly.
  - unfold table_access in Happly.
    destruct (lookup t target) as [s |]; [| discriminate Happly].
    destruct (vms_state (session_machine s)); try discriminate Happly.
    destruct (observe_dek (session_machine s)); discriminate Happly.
  - unfold table_destroy in Happly.
    destruct (lookup t target); discriminate Happly.
Qed.

(** [SPEC]
    登録で得たハンドルは、指定したスロット構成と付随データを持つ施錠状態のセッションを指す。 *)
Theorem table_open_returns_locked_session :
  forall (t t' : Table P) (state : VaultState) (slots : KekSlots) (payload : P) (h : Handle),
  table_apply t (InOpen state slots payload) = (t', OutOpened h) ->
  state = Locked /\
  lookup t' h = Some (mkSession slots locked_machine payload).
Proof.
  intros t t' state slots payload h Happly.
  destruct (table_opened_inversion _ _ _ _ Happly) as [opened_slots [opened [Hinput Hopen]]].
  inv Hinput.
  split; [reflexivity |].
  destruct (open_rows_spec _ _ _ _ Hopen) as [r [Hnth [_ [Hgeneration [Htable _]]]]].
  unfold lookup.
  rewrite Htable.
  rewrite (nth_error_replace_row_same t _ _ r Hnth).
  cbn [row_generation row_session].
  rewrite <- Hgeneration.
  rewrite Z.eqb_refl.
  reflexivity.
Qed.

(** [SPEC]
    破棄したハンドルは、後の任意の入力列の後の登録でも再発行されない。 *)
Theorem destroyed_handle_never_reissued :
  forall (t t1 t2 : Table P) (h reissued : Handle)
         (inputs : list (TableInput P)) (inp : TableInput P),
  table_wf t ->
  table_apply t (InDestroy h) = (t1, OutDone) ->
  table_apply (table_run t1 inputs) inp = (t2, OutOpened reissued) ->
  reissued <> h.
Proof.
  intros t t1 t2 h reissued inputs inp Hwf Hdestroy Hopened Heq.
  subst reissued.
  assert (Hwf1 : table_wf t1).
  {
    pose proof (table_apply_preserves_wf t (InDestroy h) Hwf) as Hpreserved.
    rewrite Hdestroy in Hpreserved.
    exact Hpreserved.
  }
  assert (Hexpired : handle_expired (table_run t1 inputs) h).
  {
    apply table_run_preserves_expired; [exact Hwf1 |].
    apply (table_destroy_expires t t1 h Hwf Hdestroy).
  }
  destruct Hexpired as [r [Hnth Hcondition]].
  destruct (table_opened_inversion _ _ _ _ Hopened) as [slots [payload [_ Hopen]]].
  destruct (open_rows_spec _ _ _ _ Hopen) as [vacant [Hvacant [Havailable [Hgeneration _]]]].
  rewrite Hnth in Hvacant.
  inv Hvacant.
  destruct (row_availableb_spec _ Havailable) as [_ Hnot_retired].
  destruct Hcondition as [Hretired | Hlt]; [contradiction | lia].
Qed.

(** [SPEC]
    入力で参照先を失った生きたハンドルは、失効する。 *)
Lemma table_apply_removal_expires :
  forall (t : Table P) (inp : TableInput P) (h : Handle) (s : Session P),
  table_wf t ->
  lookup t h = Some s ->
  lookup (fst (table_apply t inp)) h = None ->
  handle_expired (fst (table_apply t inp)) h.
Proof.
  intros t inp h s Hwf Hlookup Hremoved.
  assert (Htarget : input_handle inp = Some h).
  {
    destruct (input_handle inp) as [target |] eqn:Hinput.
    - destruct (handle_eq_dec target h) as [Heq | Hneq]; [subst target; reflexivity |].
      assert (Hother : input_handle inp <> Some h).
      { rewrite Hinput. intro Heq. inv Heq. apply Hneq. reflexivity. }
      rewrite (table_apply_isolation t inp h s Hlookup Hother) in Hremoved.
      discriminate Hremoved.
    - assert (Hother : input_handle inp <> Some h).
      { rewrite Hinput. discriminate. }
      rewrite (table_apply_isolation t inp h s Hlookup Hother) in Hremoved.
      discriminate Hremoved.
  }
  destruct inp as [state slots payload | target ops result | target | target | target];
    cbn [input_handle] in Htarget; inv Htarget; cbn [table_apply] in *.
  - unfold table_unlock in Hremoved.
    rewrite Hlookup in Hremoved.
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked).
    + destruct result as [error |];
        [| destruct (vms_state (engine_run (session_slots s) (session_machine s) ops))];
        cbn [fst] in Hremoved;
        rewrite (lookup_set_session_same t h s _ Hlookup) in Hremoved;
        discriminate Hremoved.
    + cbn [fst] in Hremoved. rewrite Hlookup in Hremoved. discriminate Hremoved.
  - unfold table_lock in Hremoved.
    rewrite Hlookup in Hremoved.
    destruct (vms_state (session_machine s)); cbn [fst] in Hremoved;
      try (rewrite Hlookup in Hremoved; discriminate Hremoved).
    rewrite (lookup_set_session_same t h s _ Hlookup) in Hremoved.
    discriminate Hremoved.
  - unfold table_access in Hremoved.
    rewrite Hlookup in Hremoved.
    destruct (vms_state (session_machine s));
      try (cbn [fst] in Hremoved; rewrite Hlookup in Hremoved; discriminate Hremoved).
    destruct (observe_dek (session_machine s));
      cbn [fst] in Hremoved; rewrite Hlookup in Hremoved; discriminate Hremoved.
  - apply (table_destroy_expires t _ h Hwf).
    cbn [table_apply].
    unfold table_destroy.
    rewrite Hlookup.
    reflexivity.
Qed.

(** ** 認証を経ない入力列での非露出 *)

(** [MODEL]
    入力列の中に、対象のハンドルの解錠に成功する入力が無いことを表す述語。 *)
Fixpoint no_successful_unlock (h : Handle) (t : Table P) (inputs : list (TableInput P)) : Prop :=
  match inputs with
  | [] => True
  | inp :: rest =>
      ~ unlock_succeeded h inp (snd (table_apply t inp)) /\
      no_successful_unlock h (fst (table_apply t inp)) rest
  end.

(** [SPEC]
    [machine_steps] の遷移列の連結。 *)
Lemma machine_steps_app :
  forall (slots : KekSlots) (m1 m2 m3 : VaultMachineState) (first second : list VaultEvent),
  machine_steps slots m1 first m2 ->
  machine_steps slots m2 second m3 ->
  machine_steps slots m1 (first ++ second) m3.
Proof.
  intros slots m1 m2 m3 first second Hfirst Hsecond.
  induction Hfirst as [m | a b c ev trace Hstep Hsteps IH].
  - exact Hsecond.
  - cbn [app].
    eapply MStepsCons; [exact Hstep |].
    apply IH. exact Hsecond.
Qed.

(** [SPEC]
    解錠に成功しない入力列の間の、生き残るセッションの変化は、
    有効な認証イベントを含まない [EnvelopeFsm] の遷移列で模倣できる。 *)
Lemma table_run_simulates_unauthenticated :
  forall (inputs : list (TableInput P)) (t : Table P) (h : Handle) (s s' : Session P),
  table_wf t ->
  lookup t h = Some s ->
  lookup (table_run t inputs) h = Some s' ->
  no_successful_unlock h t inputs ->
  exists (trace : list VaultEvent),
    machine_steps (session_slots s) (session_machine s) trace (session_machine s') /\
    no_valid_unlock_trace (session_slots s) trace.
Proof.
  induction inputs as [| inp rest IH]; intros t h s s' Hwf Hlookup Hfinal Hno_success.
  - unfold table_run in Hfinal.
    cbn [fold_left] in Hfinal.
    rewrite Hlookup in Hfinal.
    inv Hfinal.
    exists [].
    split; constructor.
  - cbn [no_successful_unlock] in Hno_success.
    destruct Hno_success as [Hnot_success Hrest].
    assert (Hrun : table_run t (inp :: rest) = table_run (fst (table_apply t inp)) rest)
      by reflexivity.
    rewrite Hrun in Hfinal.
    assert (Hwf1 : table_wf (fst (table_apply t inp))).
    { apply table_apply_preserves_wf. exact Hwf. }
    destruct (lookup (fst (table_apply t inp)) h) as [s1 |] eqn:Hlookup1.
    + assert (Happly : table_apply t inp = (fst (table_apply t inp), snd (table_apply t inp)))
        by apply surjective_pairing.
      destruct (table_apply_simulates_envelope _ _ _ _ _ _ _ Hwf Happly Hlookup Hlookup1)
        as [Hslots [_ [first [Hfirst Hauth]]]].
      destruct Hauth as [Hfirst_unauth | Hsuccess]; [| contradiction].
      destruct (IH _ h s1 s' Hwf1 Hlookup1 Hfinal Hrest) as [second [Hsecond Hsecond_unauth]].
      rewrite Hslots in Hsecond, Hsecond_unauth.
      exists (first ++ second).
      split.
      * apply (machine_steps_app _ _ (session_machine s1)); assumption.
      * unfold no_valid_unlock_trace in *.
        apply Forall_app.
        split; assumption.
    + assert (Hexpired : handle_expired (table_run (fst (table_apply t inp)) rest) h).
      {
        apply table_run_preserves_expired; [exact Hwf1 |].
        apply (table_apply_removal_expires t inp h s Hwf Hlookup Hlookup1).
      }
      rewrite (handle_expired_lookup_none _ _ (table_run_preserves_wf rest _ Hwf1) Hexpired) in Hfinal.
      discriminate Hfinal.
Qed.

(** [SPEC]
    施錠状態のセッションを指すハンドルは、そのハンドルの解錠に成功しない限り、
    任意の入力列の後も DEK を持たず、参照は拒否される。
    [EnvelopeFsm] の [locked_no_auth_dek_confidentiality] との合成である。 *)
Theorem locked_handle_confidentiality :
  forall (t : Table P) (h : Handle) (inputs : list (TableInput P)),
  table_wf t ->
  lookup_state t h = Some Locked ->
  no_successful_unlock h t inputs ->
  (forall (s' : Session P),
    lookup (table_run t inputs) h = Some s' ->
    observe_dek (session_machine s') = None) /\
  table_apply (table_run t inputs) (InAccess h) =
    (table_run t inputs, OutRejected StatusInvalidState).
Proof.
  intros t h inputs Hwf Hlocked Hno_success.
  unfold lookup_state in Hlocked.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Hlocked].
  cbn [option_map] in Hlocked.
  assert (Hmachine : session_machine s = locked_machine).
  {
    destruct (lookup_wf_session t h s Hwf Hlookup) as [Hsession _].
    destruct (session_wf_cases s Hsession) as [Hcase | [dek Hcase]]; [exact Hcase |].
    rewrite Hcase in Hlocked.
    discriminate Hlocked.
  }
  assert (Hnone : forall (s' : Session P),
    lookup (table_run t inputs) h = Some s' ->
    observe_dek (session_machine s') = None).
  {
    intros s' Hfinal.
    destruct (table_run_simulates_unauthenticated inputs t h s s' Hwf Hlookup Hfinal Hno_success)
      as [trace [Hsteps Hunauth]].
    rewrite Hmachine in Hsteps.
    apply (locked_no_auth_dek_confidentiality (session_slots s) trace _ Hsteps Hunauth).
  }
  split; [exact Hnone |].
  cbn [table_apply].
  unfold table_access.
  destruct (lookup (table_run t inputs) h) as [s' |] eqn:Hfinal; [| reflexivity].
  rewrite (Hnone s' eq_refl).
  destruct (vms_state (session_machine s')); reflexivity.
Qed.

(** ** 解錠の失敗の一様性 *)

(** [SPEC]
    施錠状態でないハンドルの解錠は、解錠の処理の内容によらず、表を変えずに拒否する。 *)
Theorem unlock_not_locked_rejected_before_authentication :
  forall (t : Table P) (h : Handle) (ops : list EngineOp) (result : option AuthError),
  lookup_state t h <> Some Locked ->
  table_apply t (InUnlock h ops result) = (t, OutRejected StatusInvalidState).
Proof.
  intros t h ops result Hnot_locked.
  cbn [table_apply].
  unfold table_unlock, lookup_state in *.
  destruct (lookup t h) as [s |]; [| reflexivity].
  cbn [option_map] in Hnot_locked.
  destruct (vms_state (session_machine s)); try reflexivity.
  exfalso. apply Hnot_locked. reflexivity.
Qed.

(** [SPEC]
    施錠状態のセッションを指すハンドルでは、解錠の処理がエラーを返すと、エラーの種類と状態機械の停止した位置によらず、
    認証の失敗を返して施錠状態へ戻す。 *)
Theorem unlock_error_maps_to_authentication_failed :
  forall (t : Table P) (h : Handle) (s : Session P) (ops : list EngineOp) (error : AuthError),
  lookup t h = Some s ->
  vms_state (session_machine s) = Locked ->
  table_apply t (InUnlock h ops (Some error)) =
    (set_session_machine t h s locked_machine, OutRejected StatusAuthenticationFailed).
Proof.
  intros t h s ops error Hlookup Hlocked.
  cbn [table_apply].
  unfold table_unlock.
  rewrite Hlookup, Hlocked.
  reflexivity.
Qed.

(** [SPEC]
    施錠状態のハンドルの解錠が成功しなければ、状態コードは認証の失敗 (値 4) の 1 つであり、
    セッションは施錠状態に戻る。 *)
Theorem unlock_failure_single_status :
  forall (t t' : Table P) (h : Handle) (ops : list EngineOp) (result : option AuthError)
         (out : TableOutput P),
  lookup_state t h = Some Locked ->
  table_apply t (InUnlock h ops result) = (t', out) ->
  out <> OutDone ->
  out = OutRejected StatusAuthenticationFailed /\
  wasm_status_code StatusAuthenticationFailed = 4 /\
  lookup_state t' h = Some Locked.
Proof.
  intros t t' h ops result out Hlocked Happly Hfailed.
  unfold lookup_state in Hlocked.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Hlocked].
  cbn [option_map] in Hlocked.
  injection Hlocked as Hstate.
  cbn [table_apply] in Happly.
  unfold table_unlock in Happly.
  rewrite Hlookup, Hstate in Happly.
  cbn [vault_state_eqb] in Happly.
  assert (Hrecovered :
    (set_session_machine t h s
       (engine_recover (session_slots s) (engine_run (session_slots s) (session_machine s) ops)),
     OutRejected StatusAuthenticationFailed) = (t', out) ->
    out = OutRejected StatusAuthenticationFailed /\
    wasm_status_code StatusAuthenticationFailed = 4 /\
    lookup_state t' h = Some Locked).
  {
    intro Hresult.
    rewrite engine_recover_locked in Hresult.
    inv Hresult.
    split; [reflexivity | split; [reflexivity |]].
    unfold lookup_state.
    rewrite (lookup_set_session_same t h s locked_machine Hlookup).
    reflexivity.
  }
  destruct result as [error |]; [apply Hrecovered; exact Happly |].
  destruct (vms_state (engine_run (session_slots s) (session_machine s) ops));
    try (apply Hrecovered; exact Happly).
  inv Happly.
  exfalso. apply Hfailed. reflexivity.
Qed.

(** [SPEC]
    同じ表と同じハンドルへの失敗する解錠は、原因が異なっても、出力と次の表が一致する (所要時間は扱わない)。 *)
Theorem unlock_failure_indistinguishable :
  forall (t : Table P) (h : Handle)
         (ops1 ops2 : list EngineOp) (result1 result2 : option AuthError),
  snd (table_apply t (InUnlock h ops1 result1)) <> OutDone ->
  snd (table_apply t (InUnlock h ops2 result2)) <> OutDone ->
  table_apply t (InUnlock h ops1 result1) = table_apply t (InUnlock h ops2 result2).
Proof.
  intros t h ops1 ops2 result1 result2.
  cbn [table_apply].
  unfold table_unlock.
  destruct (lookup t h) as [s |]; [| reflexivity].
  destruct (vault_state_eqb (vms_state (session_machine s)) Locked); [| reflexivity].
  rewrite !engine_recover_locked.
  destruct result1 as [error1 |]; destruct result2 as [error2 |];
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops1));
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops2));
    intros H1 H2;
    try reflexivity;
    try (exfalso; apply H1; reflexivity);
    try (exfalso; apply H2; reflexivity).
Qed.

(** [SPEC]
    解錠の成功は、解錠の処理が成功を返し、健全なスロットで DEK を読み込んだ場合に限る。 *)
Theorem unlock_success_requires_valid_slot :
  forall (t t' : Table P) (h : Handle) (ops : list EngineOp) (result : option AuthError),
  table_wf t ->
  table_apply t (InUnlock h ops result) = (t', OutDone) ->
  result = None /\
  exists (s : Session P) (kind : SlotKind) (dek : DekBytes),
    lookup t h = Some s /\
    slot_valid (session_slots s) (slot_kind_to_id kind) /\
    lookup t' h =
      Some (mkSession (session_slots s) (mkVaultMachineState Unlocked (Some dek)) (session_payload s)).
Proof.
  intros t t' h ops result Hwf Happly.
  cbn [table_apply] in Happly.
  unfold table_unlock in Happly.
  destruct (lookup t h) as [s |] eqn:Hlookup; [| discriminate Happly].
  destruct (lookup_wf_session t h s Hwf Hlookup) as [Hsession _].
  destruct (session_wf_cases s Hsession) as [Hmachine | [old Hmachine]];
    rewrite Hmachine in Happly; cbn [vms_state vault_state_eqb] in Happly;
    [| discriminate Happly].
  destruct result as [error |]; [discriminate Happly |].
  split; [reflexivity |].
  assert (Hinv : engine_inv (session_slots s) (engine_run (session_slots s) locked_machine ops)).
  { apply engine_run_preserves_inv. reflexivity. }
  unfold engine_inv in Hinv.
  destruct (engine_run (session_slots s) locked_machine ops) as [final_state final_dek].
  cbn [vms_state vms_dek] in *.
  destruct final_state; try discriminate Happly.
  destruct Hinv as [kind [dek [Hvalid Hdek]]].
  subst final_dek.
  inv Happly.
  exists s, kind, dek.
  split; [reflexivity | split].
  - apply slot_validb_eq. exact Hvalid.
  - apply (lookup_set_session_same t h s _ Hlookup).
Qed.

(** [SPEC]
    表が返す拒否の状態コードは、状態の不正と認証の失敗の 2 つだけである。 *)
Theorem table_rejection_codes :
  forall (t t' : Table P) (inp : TableInput P) (status : WasmStatus),
  table_apply t inp = (t', OutRejected status) ->
  status = StatusInvalidState \/ status = StatusAuthenticationFailed.
Proof.
  intros t t' inp status Happly.
  destruct inp as [state slots payload | h ops result | h | h | h]; cbn [table_apply] in Happly.
  - unfold table_open in Happly.
    destruct state; try (inv Happly; left; reflexivity).
    destruct (open_rows t (mkSession slots locked_machine payload)) as [[opened_table opened] |];
      inv Happly.
    left. reflexivity.
  - unfold table_unlock in Happly.
    destruct (lookup t h) as [s |]; [| inv Happly; left; reflexivity].
    destruct (vault_state_eqb (vms_state (session_machine s)) Locked);
      [| inv Happly; left; reflexivity].
    destruct result as [error |]; [inv Happly; right; reflexivity |].
    destruct (vms_state (engine_run (session_slots s) (session_machine s) ops));
      inv Happly; right; reflexivity.
  - unfold table_lock in Happly.
    destruct (lookup t h) as [s |]; [| inv Happly; left; reflexivity].
    destruct (vms_state (session_machine s)); inv Happly; left; reflexivity.
  - unfold table_access in Happly.
    destruct (lookup t h) as [s |]; [| inv Happly; left; reflexivity].
    destruct (vms_state (session_machine s)); try (inv Happly; left; reflexivity).
    destruct (observe_dek (session_machine s)); inv Happly.
    left. reflexivity.
  - unfold table_destroy in Happly.
    destruct (lookup t h); inv Happly.
    left. reflexivity.
Qed.

End HandleTable.
