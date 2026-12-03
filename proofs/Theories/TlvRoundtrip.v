(** * TLVデシリアライザーの復元性および前方互換性検証モジュール。
    シリアライズ関数の実装モデルではなく、シリアライズ結果バイト列の振る舞い契約 (関係モデル) を前提とし、
    デシリアライザーによる データ復元の正当性, 未知タグレコードに対する構造保存性 を形式検証する。
    シリアライザーの出力がこの関係を満たすことを示すのは、
    ヘッダー (tlv_serialize_header_is_serialized) だけである。
    スロット、レコード、Vault 全体の Rust のシリアライザーは抽出していない。
    本モジュールの直列化モデル (tlv_serialize_vault_bytes など) の出力が関係を満たすことも、示していない。
    関係の各フィールドは、解析の各段階 (読み出し、切り出し、復元) が期待値を返すという等式を列挙したもので、
    往復の定理はそれらの合成を示す。 *)

From Stdlib Require Import Lia.
From Stdlib Require Import List.
From Stdlib Require Import ZArith.ZArith.
Import ListNotations.

From Fidelogic Require Import Tactics.
From Fidelogic.Aeneas Require Import Primitives.
Import Primitives.
From Fidelogic.Theories Require Import FidelogicCore.
Import FidelogicCore.
From Fidelogic.Theories Require Import TlvTotality.
Import TlvTotality.

Local Open Scope Z_scope.
Local Open Scope Primitives_scope.

(** ** スカラー比較に関する基礎補題 *)

(** [SPEC]
    スカラー型の小なり判定 (scalar_ltb) の非反射性。
    任意の x に対し (x s< x) は必ず false となる。 *)
Lemma scalar_ltb_irrefl : forall {ty : scalar_ty} (x : scalar ty),
  (scalar_ltb x x) = false.
Proof.
  intros ty x.
  unfold scalar_ltb.
  apply Z.ltb_irrefl.
Qed.

(** [SPEC]
    スカラー型の一致判定 (scalar_eqb) の反射性。
    任意の x に対し (x s= x) は必ず true となる。 *)
Lemma scalar_eqb_refl : forall {ty : scalar_ty} (x : scalar ty),
  (scalar_eqb x x) = true.
Proof.
  intros ty x.
  unfold scalar_eqb.
  apply Z.eqb_refl.
Qed.

(** [SPEC]
    スカラー型の非等価判定 (scalar_neqb) の非反射性。
    任意の x に対し (x s<> x) は必ず false となる。 *)
Lemma scalar_neqb_irrefl : forall {ty : scalar_ty} (x : scalar ty),
  (scalar_neqb x x) = false.
Proof.
  intros ty x.
  unfold scalar_neqb.
  rewrite Z.eqb_refl.
  reflexivity.
Qed.

(** [SPEC]
    真偽値条件分岐の消去補題。 *)
Lemma if_false_elim : forall {A : Type} (x y : A), (if false then x else y) = y.
Proof.
  reflexivity.
Qed.

Lemma if_true_elim : forall {A : Type} (x y : A), (if true then x else y) = x.
Proof.
  reflexivity.
Qed.

(** [core::slice::index::RangeFrom::get] の仕様を、本プロジェクトが公理として仮定したもの。
    標準ライブラリの実装は抽出しておらず、この公理は証明していない。
    開始インデックスがスライス長と一致する場合、空スライスの Some を返す。 *)
Axiom core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice_get_at_len :
  forall {T : Type} (s : slice T) (r : core_ops_range_RangeFrom_t usize),
    core_ops_range_RangeFrom_start r = slice_len s ->
    core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice_get r s = Ok (Some slice_empty).

(** [SPEC]
    配列をスライス化したバイト列において、配列長と一致する末尾レンジ (n..) の参照は空スライスを返す。
    公理 array_to_slice_len (Primitives.v。本プロジェクトが加えた) と、上の公理 (RangeFrom::get の仕様) から導出する補題である。 *)
Lemma array_to_slice_range_from_end :
  forall {T : Type} {n : usize} (a : array T n) (r : core_ops_range_RangeFrom_t usize),
    core_ops_range_RangeFrom_start r = n ->
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice T)
      (array_to_slice a) r = Ok slice_empty.
Proof.
  intros T n a r Hstart.
  unfold core_slice_index_Slice_index.
  cbn [core_slice_index_SliceIndex_get core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice].
  rewrite core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice_get_at_len.
  - reflexivity.
  - rewrite array_to_slice_len.
    exact Hstart.
Qed.

(** ** TLV デシリアライズ特化 Ltac 自動化タクティック *)

(** スライス範囲指定レコードの型正規化。
    Aeneas 生成項における (scalar Usize) と usize の表現揺れを統一する。 *)
Ltac norm_range_types :=
  repeat match goal with
  | |- context [core_ops_range_RangeFrom_t (scalar Usize)] =>
      change (core_ops_range_RangeFrom_t (scalar Usize)) with (core_ops_range_RangeFrom_t usize)
  | |- context [@mkcore_ops_range_RangeFrom_t (scalar Usize)] =>
      change (@mkcore_ops_range_RangeFrom_t (scalar Usize)) with (@mkcore_ops_range_RangeFrom_t usize)
  | |- context [core_ops_range_RangeTo (scalar Usize)] =>
      change (core_ops_range_RangeTo (scalar Usize)) with (core_ops_range_RangeTo usize)
  | |- context [@mk_core_ops_range_RangeTo (scalar Usize)] =>
      change (@mk_core_ops_range_RangeTo (scalar Usize)) with (@mk_core_ops_range_RangeTo usize)
  | H : context [core_ops_range_RangeFrom_t (scalar Usize)] |- _ =>
      change (core_ops_range_RangeFrom_t (scalar Usize)) with (core_ops_range_RangeFrom_t usize) in H
  | H : context [@mkcore_ops_range_RangeFrom_t (scalar Usize)] |- _ =>
      change (@mkcore_ops_range_RangeFrom_t (scalar Usize)) with (@mkcore_ops_range_RangeFrom_t usize) in H
  | H : context [core_ops_range_RangeTo (scalar Usize)] |- _ =>
      change (core_ops_range_RangeTo (scalar Usize)) with (core_ops_range_RangeTo usize) in H
  | H : context [@mk_core_ops_range_RangeTo (scalar Usize)] |- _ =>
      change (@mk_core_ops_range_RangeTo (scalar Usize)) with (@mk_core_ops_range_RangeTo usize) in H
  end.

(** TLV デシリアライズ処理の決定論的モナド展開タクティック。
    モナド bind の簡約、型正規化、等式仮定の代入、スカラー真偽判定の解決を一括して行う。 *)
Ltac tlv_monad_step :=
  first [
    progress norm_range_types
  | progress (cbn [bind tlv_TlvHeader_length tlv_TlvHeader_tag])
  | progress (
      match goal with
      | H : ?x = Ok _ |- context [?x] => rewrite H
      | H : ?x = false |- context [?x] => rewrite H
      | H : ?x = true |- context [?x] => rewrite H
      | H : mk_array _ _ = _ |- context [mk_array _ _] => rewrite H
      | H : array_index_usize _ _ = Ok _ |- context [array_index_usize _ _] => rewrite H
      | H : slice_index_usize _ _ = Ok _ |- context [slice_index_usize _ _] => rewrite H
      | H : usize_to_nat _ = _ |- context [usize_to_nat _] => rewrite H
      | H : array_from_slice _ _ = _ |- context [array_from_slice _ _] => rewrite H
      | H : alloc_slice_Slice_to_vec _ _ = Ok _ |- context [alloc_slice_Slice_to_vec _ _] => rewrite H
      | H : core_num_U16_from_be_bytes _ = _ |- context [core_num_U16_from_be_bytes _] => rewrite H
      | H : core_num_U64_from_be_bytes _ = _ |- context [core_num_U64_from_be_bytes _] => rewrite H
      | H : core_num_Usize_saturating_mul _ _ = _ |- context [core_num_Usize_saturating_mul _ _] => rewrite H
      end
    )
  | rewrite if_false_elim
  | rewrite if_true_elim
  | rewrite scalar_eqb_refl
  | rewrite scalar_neqb_irrefl
  ].

(** [MODEL]
    空スライス表現。 *)
Definition slice_empty : slice u8 :=
  exist _ [] le_0_usize_max.

(** [MODEL]
    既知エントリペイロードの有効長条件。
    暗号文長 + 認証タグ長(16) が 1 バイト (255) 以下であること。 *)
Definition tlv_entry_payload_valid_len (ep : tlv_EntryPayload_t) : Prop :=
  to_Z (alloc_vec_Vec_len ep.(tlv_EntryPayload_ciphertext)) + 16 <= 255.

(** [SPEC]
    EntryPayload レコードの構成要素からの再構成補題。 *)
Lemma tlv_entry_payload_eta : forall (ep : tlv_EntryPayload_t),
  {| tlv_EntryPayload_ciphertext := ep.(tlv_EntryPayload_ciphertext);
     tlv_EntryPayload_auth_tag := ep.(tlv_EntryPayload_auth_tag) |} = ep.
Proof.
  destruct ep.
  reflexivity.
Qed.

(** ** レコード連鎖シリアライズ関係 (一般形) と単体への特殊化 *)

(** [MODEL]
    残余スライス rest を後続に伴う既知エントリシリアライズ関係。
    Rust 実装 serialize_record / serialize_record_into の出力スライスが満たすことを想定した、
    スライシング・インデックス・コピー操作の関係をモデル化する。Rust の出力がこの関係を満たすことは示していない。 *)
Record tlv_is_serialized_entry_chain
  (ep : tlv_EntryPayload_t) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_entry_chain {
  ser_chain_valid_len :
    tlv_entry_payload_valid_len ep;

  ser_chain_payload_len_u8 : u8;
  ser_chain_payload_len_usize : usize;
  ser_chain_total_len : usize;

  ser_chain_cast_len :
    scalar_cast U8 Usize ser_chain_payload_len_u8 = Ok ser_chain_payload_len_usize;
  ser_chain_add_total_len :
    usize_add tlv_TLV_HEADER_LEN ser_chain_payload_len_usize = Ok ser_chain_total_len;

  ser_chain_header_parse :
    tlv_parse_tlv_header bytes =
      Ok (Some {| tlv_TlvHeader_tag := tlv_TAG_ENTRY;
                  tlv_TlvHeader_length := ser_chain_payload_len_u8 |});

  ser_chain_bytes_ge_total :
    (slice_len bytes s< ser_chain_total_len) = false;

  ser_chain_payload_bytes : slice u8;
  ser_chain_payload_bytes_len :
    slice_len ser_chain_payload_bytes = ser_chain_payload_len_usize;

  ser_chain_extract_payload :
    core_slice_index_Slice_index
      (core_slice_index_SliceIndexRangeUsizeSliceInst u8) bytes
      {|
        core_ops_range_Range_start := tlv_TLV_HEADER_LEN;
        core_ops_range_Range_end_ := ser_chain_total_len
      |} = Ok ser_chain_payload_bytes;

  ser_chain_extract_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8) bytes
      {|
        core_ops_range_RangeFrom_start := ser_chain_total_len
      |} = Ok rest;

  ser_chain_payload_len_ge_auth :
    (slice_len ser_chain_payload_bytes s< tlv_AUTH_TAG_LEN) = false;

  ser_chain_sub_ciphertext_len :
    usize_sub (slice_len ser_chain_payload_bytes) tlv_AUTH_TAG_LEN =
      Ok (alloc_vec_Vec_len ep.(tlv_EntryPayload_ciphertext));

  ser_chain_ct_slice : slice u8;
  ser_chain_extract_ciphertext :
    core_slice_index_Slice_index
      (core_ops_range_RangeToUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_chain_payload_bytes
      {| core_ops_range_RangeTo_end_ := alloc_vec_Vec_len ep.(tlv_EntryPayload_ciphertext) |} =
    Ok ser_chain_ct_slice;

  ser_chain_restore_ciphertext :
    alloc_vec_Vec_Insts_CoreConvertFromShared0Slice_from
      core_clone_CloneU8 ser_chain_ct_slice =
    Ok ep.(tlv_EntryPayload_ciphertext);

  ser_chain_tag_slice : slice u8;
  ser_chain_extract_tag :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_chain_payload_bytes
      {| core_ops_range_RangeFrom_start := alloc_vec_Vec_len ep.(tlv_EntryPayload_ciphertext) |} =
    Ok ser_chain_tag_slice;

  ser_chain_tag_copied_slice : slice u8;
  ser_chain_copy_tag :
    core_slice_Slice_copy_from_slice
      core_marker_CopyU8
      (array_to_slice (array_repeat 16%usize 0%u8))
      ser_chain_tag_slice =
    Ok ser_chain_tag_copied_slice;

  ser_chain_restore_tag :
    array_from_slice (array_repeat 16%usize 0%u8) ser_chain_tag_copied_slice =
    ep.(tlv_EntryPayload_auth_tag);
}.

(** [MODEL]
    残余スライス rest を後続に伴う未知タグシリアライズ関係。
    Rust 実装 serialize_record の TlvRecord::Unknown 分岐の出力を想定した関係で、Rust の出力が満たすことは示していない。 *)
Record tlv_is_serialized_unknown_chain
  (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_unknown_chain {
  ser_unk_chain_valid_len :
    to_Z (alloc_vec_Vec_len raw_bytes) <= 255;

  ser_unk_chain_tag_not_entry :
    (tag s= tlv_TAG_ENTRY) = false;

  ser_unk_chain_payload_len_u8 : u8;
  ser_unk_chain_payload_len_usize : usize;
  ser_unk_chain_total_len : usize;

  ser_unk_chain_cast_len :
    scalar_cast U8 Usize ser_unk_chain_payload_len_u8 = Ok ser_unk_chain_payload_len_usize;
  ser_unk_chain_add_total_len :
    usize_add tlv_TLV_HEADER_LEN ser_unk_chain_payload_len_usize = Ok ser_unk_chain_total_len;

  ser_unk_chain_header_parse :
    tlv_parse_tlv_header bytes =
      Ok (Some {| tlv_TlvHeader_tag := tag;
                  tlv_TlvHeader_length := ser_unk_chain_payload_len_u8 |});

  ser_unk_chain_bytes_ge_total :
    (slice_len bytes s< ser_unk_chain_total_len) = false;

  ser_unk_chain_payload_bytes : slice u8;
  ser_unk_chain_payload_bytes_len :
    slice_len ser_unk_chain_payload_bytes = ser_unk_chain_payload_len_usize;

  ser_unk_chain_extract_payload :
    core_slice_index_Slice_index
      (core_slice_index_SliceIndexRangeUsizeSliceInst u8) bytes
      {|
        core_ops_range_Range_start := tlv_TLV_HEADER_LEN;
        core_ops_range_Range_end_ := ser_unk_chain_total_len
      |} = Ok ser_unk_chain_payload_bytes;

  ser_unk_chain_extract_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8) bytes
      {|
        core_ops_range_RangeFrom_start := ser_unk_chain_total_len
      |} = Ok rest;

  ser_unk_chain_restore_raw_bytes :
    alloc_vec_Vec_Insts_CoreConvertFromShared0Slice_from
      core_clone_CloneU8 ser_unk_chain_payload_bytes =
    Ok raw_bytes;
}.

(** [MODEL]
    残余スライス rest を後続に伴うレコード単体の直和型シリアライズ関係。 *)
Inductive tlv_is_serialized_record_chain : tlv_TlvRecord_t -> slice u8 -> slice u8 -> Type :=
| Tlv_is_serialized_record_chain_Entry :
    forall (ep : tlv_EntryPayload_t) (bytes rest : slice u8),
      tlv_is_serialized_entry_chain ep bytes rest ->
      tlv_is_serialized_record_chain (Tlv_TlvRecord_Entry ep) bytes rest
| Tlv_is_serialized_record_chain_Unknown :
    forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes rest : slice u8),
      tlv_is_serialized_unknown_chain tag raw_bytes bytes rest ->
      tlv_is_serialized_record_chain (Tlv_TlvRecord_Unknown tag raw_bytes) bytes rest.

(** [SPEC]
    補題 10: 残余スライスを保持する単一 TlvRecord に対するラウンドトリップ補題。 *)
Lemma tlv_record_chain_roundtrip :
  forall (r : tlv_TlvRecord_t) (bytes rest : slice u8),
    tlv_is_serialized_record_chain r bytes rest ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (r, rest)).
Proof.
  intros r bytes rest Hrec.
  destruct Hrec as [ep b rst Hser | tag raw_bytes b rst Hser]; destruct Hser.
  - (* 既知エントリ *)
    unfold tlv_deserialize_record.
    repeat tlv_monad_step.
    unfold array_to_slice_mut, tlv_EntryPayload_new.
    repeat tlv_monad_step.
    rewrite tlv_entry_payload_eta.
    reflexivity.
  - (* 未知タグ *)
    unfold tlv_deserialize_record.
    repeat tlv_monad_step.
    reflexivity.
Qed.

(** [MODEL]
    単体既知エントリシリアライズ関係 (残余スライスを slice_empty に特殊化)。 *)
Definition tlv_is_serialized_entry
  (ep : tlv_EntryPayload_t) (bytes : slice u8) : Type :=
  tlv_is_serialized_entry_chain ep bytes slice_empty.

(** ヘッダー宣言および補題との後方互換性のための射影関数。 *)
Definition ser_payload_len_u8
  (ep : tlv_EntryPayload_t) (bytes : slice u8)
  (Hser : tlv_is_serialized_entry ep bytes) : u8 :=
  ser_chain_payload_len_u8 ep bytes slice_empty Hser.

(** [MODEL]
    単体未知タグシリアライズ関係 (残余スライスを slice_empty に特殊化)。 *)
Definition tlv_is_serialized_unknown
  (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8) : Type :=
  tlv_is_serialized_unknown_chain tag raw_bytes bytes slice_empty.

(** [MODEL]
    レコード全体のシリアライズ関係 (既知エントリおよび未知タグの直和型)。 *)
Inductive tlv_is_serialized_record : tlv_TlvRecord_t -> slice u8 -> Type :=
| Tlv_is_serialized_record_Entry :
    forall (ep : tlv_EntryPayload_t) (bytes : slice u8),
      tlv_is_serialized_entry ep bytes ->
      tlv_is_serialized_record (Tlv_TlvRecord_Entry ep) bytes
| Tlv_is_serialized_record_Unknown :
    forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8),
      tlv_is_serialized_unknown tag raw_bytes bytes ->
      tlv_is_serialized_record (Tlv_TlvRecord_Unknown tag raw_bytes) bytes.

(** [SPEC]
    補題 1: 既知タグエントリに対するヘッダーパースの整合性。 *)
Lemma tlv_parse_header_of_serialized_entry :
  forall (ep : tlv_EntryPayload_t) (bytes : slice u8) (Hser : tlv_is_serialized_entry ep bytes),
    tlv_parse_tlv_header bytes =
      Ok (Some {| tlv_TlvHeader_tag := tlv_TAG_ENTRY;
                  tlv_TlvHeader_length := (ser_payload_len_u8 ep bytes Hser) |}).
Proof.
  intros ep bytes Hser.
  exact (ser_chain_header_parse ep bytes slice_empty Hser).
Qed.

(** [SPEC]
    補題 2: 既知タグエントリに対する最小ラウンドトリップ補題。
    既知エントリペイロード ep のシリアライズ関係を満たすバイト列 bytes に対し、
    tlv_deserialize_record を実行すると、元のエントリレコードと空の残余スライスが
    完全に復元される。 *)
Lemma tlv_record_roundtrip_entry_minimal :
  forall (ep : tlv_EntryPayload_t) (bytes : slice u8),
    tlv_is_serialized_entry ep bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Entry ep, slice_empty)).
Proof.
  intros ep bytes Hser.
  apply (tlv_record_chain_roundtrip (Tlv_TlvRecord_Entry ep) bytes slice_empty).
  apply Tlv_is_serialized_record_chain_Entry.
  exact Hser.
Qed.

(** [SPEC]
    補題 3: TlvRecord レベルでの既知タグ最小ラウンドトリップ補題。 *)
Lemma tlv_record_roundtrip_known :
  forall (ep : tlv_EntryPayload_t) (bytes : slice u8),
    tlv_is_serialized_record (Tlv_TlvRecord_Entry ep) bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Entry ep, slice_empty)).
Proof.
  intros ep bytes Hrec.
  inv Hrec.
  apply tlv_record_roundtrip_entry_minimal.
  assumption.
Qed.

(** [SPEC]
    補題 4: 未知タグレコードに対する最小ラウンドトリップ補題。
    未知タグレコード (tag, raw_bytes) のシリアライズ関係を満たすバイト列 bytes に対し、
    tlv_deserialize_record を実行すると、
    元の未知タグレコードと空の残余スライスが完全に復元される。 *)
Lemma tlv_record_roundtrip_unknown_minimal :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8),
    tlv_is_serialized_unknown tag raw_bytes bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Unknown tag raw_bytes, slice_empty)).
Proof.
  intros tag raw_bytes bytes Hser.
  apply (tlv_record_chain_roundtrip (Tlv_TlvRecord_Unknown tag raw_bytes) bytes slice_empty).
  apply Tlv_is_serialized_record_chain_Unknown.
  exact Hser.
Qed.

(** [SPEC]
    補題 5: TlvRecord レベルでの未知タグ最小ラウンドトリップ補題。 *)
Lemma tlv_record_roundtrip_unknown :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8),
    tlv_is_serialized_record (Tlv_TlvRecord_Unknown tag raw_bytes) bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Unknown tag raw_bytes, slice_empty)).
Proof.
  intros tag raw_bytes bytes Hrec.
  inv Hrec.
  apply tlv_record_roundtrip_unknown_minimal.
  assumption.
Qed.

(** ** VaultHeader のラウンドトリップ検証 *)

(** [SPEC]
    VaultHeader レコードの構成要素からの再構成補題。 *)
Lemma tlv_vault_header_eta : forall (h : tlv_VaultHeader_t),
  {| tlv_VaultHeader_magic := h.(tlv_VaultHeader_magic);
     tlv_VaultHeader_version := h.(tlv_VaultHeader_version);
     tlv_VaultHeader_suite_id := h.(tlv_VaultHeader_suite_id);
     tlv_VaultHeader_epoch_id := h.(tlv_VaultHeader_epoch_id) |} = h.
Proof.
  destruct h.
  reflexivity.
Qed.

(** [MODEL]
    残余スライス rest を後続に伴う VaultHeader シリアライズ関係。
    有効なマジックバイト ("FVAU") を保持し、14バイト固定長のヘッダー構造を満たすことを規定する。 *)
Record tlv_is_serialized_header_chain
  (h : tlv_VaultHeader_t) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_header_chain {
  ser_hdr_chain_valid_magic :
    h.(tlv_VaultHeader_magic) = tlv_VAULT_MAGIC;

  ser_hdr_chain_bytes_ge_hdr :
    (slice_len bytes s< tlv_VAULT_HEADER_LEN) = false;

  ser_hdr_chain_b0 : u8;
  ser_hdr_chain_b1 : u8;
  ser_hdr_chain_b2 : u8;
  ser_hdr_chain_b3 : u8;
  ser_hdr_chain_b6 : u8;
  ser_hdr_chain_b7 : u8;
  ser_hdr_chain_b8 : u8;
  ser_hdr_chain_b9 : u8;
  ser_hdr_chain_b10 : u8;
  ser_hdr_chain_b11 : u8;
  ser_hdr_chain_b12 : u8;
  ser_hdr_chain_b13 : u8;

  ser_hdr_chain_idx0 : slice_index_usize bytes 0%usize = Ok ser_hdr_chain_b0;
  ser_hdr_chain_idx1 : slice_index_usize bytes 1%usize = Ok ser_hdr_chain_b1;
  ser_hdr_chain_idx2 : slice_index_usize bytes 2%usize = Ok ser_hdr_chain_b2;
  ser_hdr_chain_idx3 : slice_index_usize bytes 3%usize = Ok ser_hdr_chain_b3;
  ser_hdr_chain_idx4 : slice_index_usize bytes 4%usize = Ok h.(tlv_VaultHeader_version);
  ser_hdr_chain_idx5 : slice_index_usize bytes 5%usize = Ok h.(tlv_VaultHeader_suite_id);
  ser_hdr_chain_idx6 : slice_index_usize bytes 6%usize = Ok ser_hdr_chain_b6;
  ser_hdr_chain_idx7 : slice_index_usize bytes 7%usize = Ok ser_hdr_chain_b7;
  ser_hdr_chain_idx8 : slice_index_usize bytes 8%usize = Ok ser_hdr_chain_b8;
  ser_hdr_chain_idx9 : slice_index_usize bytes 9%usize = Ok ser_hdr_chain_b9;
  ser_hdr_chain_idx10 : slice_index_usize bytes 10%usize = Ok ser_hdr_chain_b10;
  ser_hdr_chain_idx11 : slice_index_usize bytes 11%usize = Ok ser_hdr_chain_b11;
  ser_hdr_chain_idx12 : slice_index_usize bytes 12%usize = Ok ser_hdr_chain_b12;
  ser_hdr_chain_idx13 : slice_index_usize bytes 13%usize = Ok ser_hdr_chain_b13;

  ser_hdr_chain_reconstruct_epoch :
    core_num_U64_from_be_bytes
      (mk_array 8%usize [ser_hdr_chain_b6; ser_hdr_chain_b7; ser_hdr_chain_b8; ser_hdr_chain_b9;
                         ser_hdr_chain_b10; ser_hdr_chain_b11; ser_hdr_chain_b12; ser_hdr_chain_b13]) =
      h.(tlv_VaultHeader_epoch_id);

  ser_hdr_chain_reconstruct_magic :
    mk_array 4%usize [ser_hdr_chain_b0; ser_hdr_chain_b1; ser_hdr_chain_b2; ser_hdr_chain_b3] = tlv_VAULT_MAGIC;

  ser_hdr_chain_magic_idx0 : array_index_usize tlv_VAULT_MAGIC 0%usize = Ok ser_hdr_chain_b0;
  ser_hdr_chain_magic_idx1 : array_index_usize tlv_VAULT_MAGIC 1%usize = Ok ser_hdr_chain_b1;
  ser_hdr_chain_magic_idx2 : array_index_usize tlv_VAULT_MAGIC 2%usize = Ok ser_hdr_chain_b2;
  ser_hdr_chain_magic_idx3 : array_index_usize tlv_VAULT_MAGIC 3%usize = Ok ser_hdr_chain_b3;

  ser_hdr_chain_extract_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8) bytes
      {| core_ops_range_RangeFrom_start := tlv_VAULT_HEADER_LEN |} = Ok rest;
}.

(** [SPEC]
    補題 7: 残余スライスを保持する VaultHeader に対するラウンドトリップ補題。 *)
Lemma tlv_header_chain_roundtrip :
  forall (h : tlv_VaultHeader_t) (bytes rest : slice u8),
    tlv_is_serialized_header_chain h bytes rest ->
    tlv_deserialize_header bytes =
      Ok (Core_result_Result_Ok (h, rest)).
Proof.
  intros h bytes rest Hser.
  destruct Hser.
  unfold tlv_deserialize_header.
  repeat tlv_monad_step.
  match goal with
  | H : tlv_VaultHeader_magic _ = _ |- _ => rewrite <- H
  end.
  rewrite tlv_vault_header_eta.
  reflexivity.
Qed.

(** [MODEL]
    単体 VaultHeader シリアライズ関係 (残余スライスを slice_empty に特殊化)。 *)
Definition tlv_is_serialized_header
  (h : tlv_VaultHeader_t) (bytes : slice u8) : Type :=
  tlv_is_serialized_header_chain h bytes slice_empty.

(** [SPEC]
    補題 6: VaultHeader に対する最小ラウンドトリップ補題。
    有効なマジックバイトを持つ VaultHeader h のシリアライズ関係を満たすバイト列 bytes に対し、
    tlv_deserialize_header を実行すると、
    元のヘッダー h と空の残余スライスが完全に復元される。 *)
Lemma tlv_header_roundtrip :
  forall (h : tlv_VaultHeader_t) (bytes : slice u8),
    tlv_is_serialized_header h bytes ->
    tlv_deserialize_header bytes =
      Ok (Core_result_Result_Ok (h, slice_empty)).
Proof.
  intros h bytes Hser.
  apply (tlv_header_chain_roundtrip h bytes slice_empty Hser).
Qed.

(** [SPEC]
    VaultHeader シリアライザーの評価計算補題。
    有効なマジックバイトを持つ VaultHeader h に対し、tlv_serialize_header は必ず成功し、
    マジック 4 バイト、バージョン、暗号スイートID、および世代カウンター(8バイト)から成る 14 バイト配列を返す。 *)
Lemma tlv_serialize_header_eval :
  forall (h : tlv_VaultHeader_t),
    h.(tlv_VaultHeader_magic) = tlv_VAULT_MAGIC ->
    tlv_serialize_header h =
      let z := to_Z h.(tlv_VaultHeader_epoch_id) in
      let z6 := z / 256 in
      let z5 := z6 / 256 in
      let z4 := z5 / 256 in
      let z3 := z4 / 256 in
      let z2 := z3 / 256 in
      let z1 := z2 / 256 in
      let b0 := u8_of_Z (z1 / 256) in
      let b1 := u8_of_Z (z1 mod 256) in
      let b2 := u8_of_Z (z2 mod 256) in
      let b3 := u8_of_Z (z3 mod 256) in
      let b4 := u8_of_Z (z4 mod 256) in
      let b5 := u8_of_Z (z5 mod 256) in
      let b6 := u8_of_Z (z6 mod 256) in
      let b7 := u8_of_Z (z mod 256) in
      Ok (mk_array 14%usize [
            70%u8; 86%u8; 65%u8; 85%u8;
            h.(tlv_VaultHeader_version);
            h.(tlv_VaultHeader_suite_id);
            b0; b1; b2; b3; b4; b5; b6; b7
         ]).
Proof.
  intros h Hmagic.
  unfold tlv_serialize_header.
  rewrite Hmagic.
  unfold tlv_VAULT_MAGIC, core_num_U64_to_be_bytes.
  repeat (erewrite (mk_array_index_nth _ _ _ _); [| reflexivity ]; monad_cbn).
  reflexivity.
Qed.

(** [SPEC]
    VaultHeader シリアライザーのシリアライズ関係充足補題 (構成的実在性 / Realizability)。
    有効なマジックバイトを持つ VaultHeader h に対し、tlv_serialize_header が出力する 14 バイト配列を
    スライス化したバイト列は、前提 Record (tlv_is_serialized_header) の全契約を満たす。
    これにより、tlv_is_serialized_header がヘッダーについて空虚な仮定ではなく、
    Rust から抽出したシリアライザーの出力で充足されることを示す。 *)
Lemma tlv_serialize_header_is_serialized :
  forall (h : tlv_VaultHeader_t) (serialized : array u8 14%usize),
    h.(tlv_VaultHeader_magic) = tlv_VAULT_MAGIC ->
    tlv_serialize_header h = Ok serialized ->
    tlv_is_serialized_header h (array_to_slice serialized).
Proof.
  intros h serialized Hmagic Hser.
  pose proof (tlv_serialize_header_eval h Hmagic) as Heval.
  rewrite Heval in Hser.
  inv Hser.
  refine {|
    ser_hdr_chain_valid_magic := Hmagic;
    ser_hdr_chain_bytes_ge_hdr := _;
    ser_hdr_chain_b0 := 70%u8;
    ser_hdr_chain_b1 := 86%u8;
    ser_hdr_chain_b2 := 65%u8;
    ser_hdr_chain_b3 := 85%u8;
    ser_hdr_chain_b6 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 / 256 / 256 / 256 / 256 / 256);
    ser_hdr_chain_b7 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 / 256 / 256 / 256 / 256 mod 256);
    ser_hdr_chain_b8 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 / 256 / 256 / 256 mod 256);
    ser_hdr_chain_b9 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 / 256 / 256 mod 256);
    ser_hdr_chain_b10 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 / 256 mod 256);
    ser_hdr_chain_b11 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 / 256 mod 256);
    ser_hdr_chain_b12 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) / 256 mod 256);
    ser_hdr_chain_b13 := u8_of_Z (to_Z (tlv_VaultHeader_epoch_id h) mod 256);
    ser_hdr_chain_idx0 := _;
    ser_hdr_chain_idx1 := _;
    ser_hdr_chain_idx2 := _;
    ser_hdr_chain_idx3 := _;
    ser_hdr_chain_idx4 := _;
    ser_hdr_chain_idx5 := _;
    ser_hdr_chain_idx6 := _;
    ser_hdr_chain_idx7 := _;
    ser_hdr_chain_idx8 := _;
    ser_hdr_chain_idx9 := _;
    ser_hdr_chain_idx10 := _;
    ser_hdr_chain_idx11 := _;
    ser_hdr_chain_idx12 := _;
    ser_hdr_chain_idx13 := _;
    ser_hdr_chain_reconstruct_epoch := _;
    ser_hdr_chain_reconstruct_magic := _;
    ser_hdr_chain_magic_idx0 := _;
    ser_hdr_chain_magic_idx1 := _;
    ser_hdr_chain_magic_idx2 := _;
    ser_hdr_chain_magic_idx3 := _;
    ser_hdr_chain_extract_rest := _
  |}.
  - rewrite array_to_slice_len.
    apply scalar_ltb_irrefl.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 0%usize 70%u8); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 1%usize 86%u8); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 2%usize 65%u8); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 3%usize 85%u8); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 4%usize (tlv_VaultHeader_version h)); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 5%usize (tlv_VaultHeader_suite_id h)); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 6%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 7%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 8%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 9%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 10%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 11%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 12%usize); reflexivity.
  - rewrite array_to_slice_index.
    apply (mk_array_index_nth 14%usize _ 13%usize); reflexivity.
  - apply (core_num_U64_be_bytes_roundtrip (tlv_VaultHeader_epoch_id h)).
  - unfold tlv_VAULT_MAGIC. reflexivity.
  - unfold tlv_VAULT_MAGIC.
    apply (mk_array_index_nth 4%usize _ 0%usize 70%u8); reflexivity.
  - unfold tlv_VAULT_MAGIC.
    apply (mk_array_index_nth 4%usize _ 1%usize 86%u8); reflexivity.
  - unfold tlv_VAULT_MAGIC.
    apply (mk_array_index_nth 4%usize _ 2%usize 65%u8); reflexivity.
  - unfold tlv_VAULT_MAGIC.
    apply (mk_array_index_nth 4%usize _ 3%usize 85%u8); reflexivity.
  - eapply array_to_slice_range_from_end.
    reflexivity.
Qed.

(** [SPEC]
    最上位定理: VaultHeader のラウンドトリップ定理。
    有効なマジックバイトを持つ VaultHeader h に対し、tlv_serialize_header でシリアライズした配列 serialized を
    スライス化したバイト列 (array_to_slice serialized) を tlv_deserialize_header でデシリアライズすると、
    元の VaultHeader h と空の残余スライスが完全に復元される。
    (Aeneas で抽出した tlv_serialize_header と tlv_deserialize_header の合成を検証する)。 *)
Theorem tlv_header_roundtrip_sound :
  forall (h : tlv_VaultHeader_t) (serialized : array u8 14%usize),
    h.(tlv_VaultHeader_magic) = tlv_VAULT_MAGIC ->
    tlv_serialize_header h = Ok serialized ->
    tlv_deserialize_header (array_to_slice serialized) =
      Ok (Core_result_Result_Ok (h, slice_empty)).
Proof.
  intros h serialized Hmagic Hser.
  apply tlv_header_roundtrip.
  apply (tlv_serialize_header_is_serialized h serialized Hmagic Hser).
Qed.

(** ** KEKスロット単体およびスロット列のラウンドトリップ検証 *)

(** [SPEC]
    KekSlotEntry レコードの構成要素からの再構成補題。 *)
Lemma tlv_kek_slot_entry_eta : forall (slot : tlv_KekSlotEntry_t),
  {| tlv_KekSlotEntry_slot_id := slot.(tlv_KekSlotEntry_slot_id);
     tlv_KekSlotEntry_kdf_kind := slot.(tlv_KekSlotEntry_kdf_kind);
     tlv_KekSlotEntry_wrapped_dek := slot.(tlv_KekSlotEntry_wrapped_dek) |} = slot.
Proof.
  destruct slot.
  reflexivity.
Qed.

(** [MODEL]
    KekSlotEntry に対するシリアライズ結果バイト列 bytes の振る舞い規定。 *)
Record tlv_is_serialized_slot
  (slot : tlv_KekSlotEntry_t) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_slot {
  ser_slot_bytes_ge_hdr :
    (slice_len bytes s< tlv_KEK_SLOT_HEADER_LEN) = false;

  ser_slot_idx0 :
    slice_index_usize bytes 0%usize = Ok slot.(tlv_KekSlotEntry_slot_id);
  ser_slot_idx1 :
    slice_index_usize bytes 1%usize = Ok slot.(tlv_KekSlotEntry_kdf_kind);

  ser_slot_b2 : u8;
  ser_slot_b3 : u8;

  ser_slot_idx2 :
    slice_index_usize bytes 2%usize = Ok ser_slot_b2;
  ser_slot_idx3 :
    slice_index_usize bytes 3%usize = Ok ser_slot_b3;

  ser_slot_reconstruct_len :
    core_num_U16_from_be_bytes (mk_array 2%usize [ser_slot_b2; ser_slot_b3]) =
      tlv_KekSlotEntry_wrapped_dek_len slot;

  ser_slot_dek_len_usize : usize;
  ser_slot_cast_dek_len :
    scalar_cast U16 Usize (tlv_KekSlotEntry_wrapped_dek_len slot) =
      Ok ser_slot_dek_len_usize;

  ser_slot_payload_bytes : slice u8;
  ser_slot_extract_payload :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8) bytes
      {| core_ops_range_RangeFrom_start := tlv_KEK_SLOT_HEADER_LEN |} =
    Ok ser_slot_payload_bytes;

  ser_slot_payload_len_ge_dek :
    (slice_len ser_slot_payload_bytes s< ser_slot_dek_len_usize) = false;

  ser_slot_dek_slice : slice u8;
  ser_slot_extract_dek :
    core_slice_index_Slice_index
      (core_ops_range_RangeToUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_slot_payload_bytes
      {| core_ops_range_RangeTo_end_ := ser_slot_dek_len_usize |} =
    Ok ser_slot_dek_slice;

  ser_slot_restore_dek :
    alloc_slice_Slice_to_vec core_clone_CloneU8 ser_slot_dek_slice =
      Ok slot.(tlv_KekSlotEntry_wrapped_dek);

  ser_slot_extract_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_slot_payload_bytes
      {| core_ops_range_RangeFrom_start := ser_slot_dek_len_usize |} =
    Ok rest;
}.

(** [SPEC]
    補題 8: 単一 KekSlotEntry に対するラウンドトリップ補題。 *)
Lemma tlv_slot_roundtrip :
  forall (slot : tlv_KekSlotEntry_t) (bytes rest : slice u8),
    tlv_is_serialized_slot slot bytes rest ->
    tlv_deserialize_slot_entry bytes =
      Ok (Core_result_Result_Ok (slot, rest)).
Proof.
  intros slot bytes rest Hser.
  destruct Hser.
  unfold tlv_deserialize_slot_entry.
  repeat tlv_monad_step.
  rewrite tlv_kek_slot_entry_eta.
  reflexivity.
Qed.

(** [MODEL]
    スロットリストに対する帰納的シリアライズ関係。 *)
Inductive tlv_is_serialized_slots : list tlv_KekSlotEntry_t -> slice u8 -> slice u8 -> Type :=
| Tlv_is_serialized_slots_nil :
    forall (bytes : slice u8),
      tlv_is_serialized_slots [] bytes bytes
| Tlv_is_serialized_slots_cons :
    forall (slot : tlv_KekSlotEntry_t) (slots : list tlv_KekSlotEntry_t)
           (bytes mid rest : slice u8),
      tlv_is_serialized_slot slot bytes mid ->
      tlv_is_serialized_slots slots mid rest ->
      tlv_is_serialized_slots (slot :: slots) bytes rest.

(** [SPEC]
    補題 9: スロットリスト全体に対するリスト帰納的ラウンドトリップ補題。 *)
Lemma tlv_slots_roundtrip :
  forall (slots : list tlv_KekSlotEntry_t) (bytes rest : slice u8),
    tlv_is_serialized_slots slots bytes rest ->
    tlv_deserialize_slots (length slots) bytes =
      Ok (Core_result_Result_Ok (slots, rest)).
Proof.
  intros slots bytes rest Hser.
  induction Hser as [b | slot slots' b mid r Hslot Hslots' IH].
  - reflexivity.
  - cbn [tlv_deserialize_slots length].
    unfold bind.
    rewrite (tlv_slot_roundtrip slot b mid Hslot).
    monad_cbn.
    rewrite IH.
    reflexivity.
Qed.

(** ** 未知タグ・既知タグ混在レコード列の連鎖シリアライズ関係とラウンドトリップ検証 *)

(** [MODEL]
    混在レコードリストに対する帰納的シリアライズ関係。 *)
Inductive tlv_is_serialized_records : list tlv_TlvRecord_t -> slice u8 -> slice u8 -> Type :=
| Tlv_is_serialized_records_nil :
    forall (bytes : slice u8),
      tlv_is_serialized_records [] bytes bytes
| Tlv_is_serialized_records_cons :
    forall (r : tlv_TlvRecord_t) (records : list tlv_TlvRecord_t)
           (bytes mid rest : slice u8),
      tlv_is_serialized_record_chain r bytes mid ->
      tlv_is_serialized_records records mid rest ->
      tlv_is_serialized_records (r :: records) bytes rest.

(** [SPEC]
    補題 11: 未知・既知混在レコードリスト全体に対するリスト帰納的ラウンドトリップ補題。 *)
Lemma tlv_records_roundtrip :
  forall (records : list tlv_TlvRecord_t) (bytes rest : slice u8),
    tlv_is_serialized_records records bytes rest ->
    tlv_deserialize_records (length records) bytes =
      Ok (Core_result_Result_Ok (records, rest)).
Proof.
  intros records bytes rest Hser.
  induction Hser as [b | r rs b mid rst Hr Hrs IH].
  - reflexivity.
  - cbn [tlv_deserialize_records length].
    unfold bind.
    rewrite (tlv_record_chain_roundtrip r b mid Hr).
    monad_cbn.
    rewrite IH.
    reflexivity.
Qed.

(** ** Vault 全体のラウンドトリップ検証 *)

(** [SPEC]
    Vault レコードの構成要素からの再構成補題。 *)
Lemma tlv_vault_eta : forall (v : tlv_Vault_t),
  {| tlv_Vault_header := v.(tlv_Vault_header);
     tlv_Vault_slots := v.(tlv_Vault_slots);
     tlv_Vault_records := v.(tlv_Vault_records) |} = v.
Proof.
  destruct v.
  reflexivity.
Qed.

(** [MODEL]
    1バイトプレフィックスと残余スライスの分割結合関係。
    スライスの先頭要素へのインデックスアクセスと 1 以降の RangeFrom 抽出契約をモデル化する。 *)
Record slice_split_at_1 (bytes : slice u8) (b0 : u8) (rest : slice u8) : Type :=
mkslice_split_at_1 {
  split_1_len_ge_1 :
    (slice_len bytes s< 1%usize) = false;
  split_1_idx_0 :
    slice_index_usize bytes 0%usize = Ok b0;
  split_1_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      bytes {| core_ops_range_RangeFrom_start := 1%usize |} = Ok rest;
}.

(** [MODEL]
    2バイトプレフィックスと残余スライスの分割結合関係。
    スライスの先頭2要素へのインデックスアクセスと 2 以降の RangeFrom 抽出契約をモデル化する。 *)
Record slice_split_at_2 (bytes : slice u8) (b0 b1 : u8) (rest : slice u8) : Type :=
mkslice_split_at_2 {
  split_2_len_ge_2 :
    (slice_len bytes s< 2%usize) = false;
  split_2_idx_0 :
    slice_index_usize bytes 0%usize = Ok b0;
  split_2_idx_1 :
    slice_index_usize bytes 1%usize = Ok b1;
  split_2_rest :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      bytes {| core_ops_range_RangeFrom_start := 2%usize |} = Ok rest;
}.

(** [MODEL]
    スロットセクション全体のシリアライズ関係。
    スロット数 (1バイト) のプレフィックス、必要長判定、およびスロット列の直列化を束ねる階層化仕様。 *)
Record tlv_is_serialized_slots_section
  (slots : list tlv_KekSlotEntry_t) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_slots_section {
  ser_slots_sec_count_u8 : u8;
  ser_slots_sec_data_slice : slice u8;
  ser_slots_sec_split :
    slice_split_at_1 bytes ser_slots_sec_count_u8 ser_slots_sec_data_slice;

  ser_slots_sec_count_usize : usize;
  ser_slots_sec_cast_count :
    scalar_cast U8 Usize ser_slots_sec_count_u8 = Ok ser_slots_sec_count_usize;

  ser_slots_sec_count_nat :
    usize_to_nat ser_slots_sec_count_usize = length slots;

  ser_slots_sec_needed_len : usize;
  ser_slots_sec_mul_needed_len :
    core_num_Usize_saturating_mul ser_slots_sec_count_usize tlv_KEK_SLOT_HEADER_LEN =
      ser_slots_sec_needed_len;

  ser_slots_sec_len_ge_needed :
    (slice_len ser_slots_sec_data_slice s< ser_slots_sec_needed_len) = false;

  ser_slots_sec_chain :
    tlv_is_serialized_slots slots ser_slots_sec_data_slice rest;
}.

(** [MODEL]
    レコードセクション全体のシリアライズ関係。
    レコード数 (2バイト big-endian) のプレフィックス、必要長判定、およびレコード列の直列化を束ねる階層化仕様。 *)
Record tlv_is_serialized_records_section
  (records : list tlv_TlvRecord_t) (bytes rest : slice u8) : Type :=
mktlv_is_serialized_records_section {
  ser_records_sec_b0 : u8;
  ser_records_sec_b1 : u8;
  ser_records_sec_data_slice : slice u8;
  ser_records_sec_split :
    slice_split_at_2 bytes ser_records_sec_b0 ser_records_sec_b1 ser_records_sec_data_slice;

  ser_records_sec_count_usize : usize;
  ser_records_sec_cast_count :
    scalar_cast U16 Usize
      (core_num_U16_from_be_bytes (mk_array 2%usize [ser_records_sec_b0; ser_records_sec_b1])) =
      Ok ser_records_sec_count_usize;

  ser_records_sec_count_nat :
    usize_to_nat ser_records_sec_count_usize = length records;

  ser_records_sec_needed_len : usize;
  ser_records_sec_mul_needed_len :
    core_num_Usize_saturating_mul ser_records_sec_count_usize tlv_TLV_HEADER_LEN =
      ser_records_sec_needed_len;

  ser_records_sec_len_ge_needed :
    (slice_len ser_records_sec_data_slice s< ser_records_sec_needed_len) = false;

  ser_records_sec_chain :
    tlv_is_serialized_records records ser_records_sec_data_slice rest;
}.

(** [MODEL]
    未知タグと既知タグが混在する Vault 構造全体に対する構造化シリアライズ結果仕様。
    ヘッダーチェーン、スロットセクション、およびレコードセクションの3階層で構成される。 *)
Record tlv_is_serialized_vault_structured
  (v : tlv_Vault_t) (bytes : slice u8) : Type :=
mktlv_is_serialized_vault_structured {
  ser_vault_struct_rest_header : slice u8;
  ser_vault_struct_header :
    tlv_is_serialized_header_chain v.(tlv_Vault_header) bytes ser_vault_struct_rest_header;

  ser_vault_struct_rest_slots : slice u8;
  ser_vault_struct_slots_sec :
    tlv_is_serialized_slots_section v.(tlv_Vault_slots) ser_vault_struct_rest_header ser_vault_struct_rest_slots;

  ser_vault_struct_records_sec :
    tlv_is_serialized_records_section v.(tlv_Vault_records) ser_vault_struct_rest_slots slice_empty;
}.

(** [SPEC]
    構造化 Vault シリアライズ仕様に対する完全ラウンドトリップ定理。
    ヘッダー・スロット・レコードの各階層的セクション仕様を満たすバイト列から、
    元の Vault 構造体 v と空の残余スライスが完全に復元される。 *)
Theorem tlv_vault_roundtrip_structured :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault_structured v bytes ->
    tlv_deserialize bytes = Ok (Core_result_Result_Ok (v, slice_empty)).
Proof.
  intros v bytes Hstruct.
  destruct Hstruct as [rest1 Hhdr rest3 Hslots_sec Hrecords_sec].
  destruct Hslots_sec as [
    slot_count_u8 rest2 [Hlen1 Hidx_slot_count Hext_rest2]
    slot_count_usize Hcast_slot_count Hnat_slot_count
    needed_slot_len Hmul_slot_len Hlen_slots
    Hslots
  ].
  destruct Hrecords_sec as [
    b0 b1 rest4 [Hlen3 Hidx_b0 Hidx_b1 Hext_rest4]
    rec_count_usize Hcast_rec_count Hnat_rec_count
    needed_record_len Hmul_rec_len Hlen_records
    Hrecords
  ].
  pose proof (tlv_header_chain_roundtrip _ _ _ Hhdr) as Hhdr_rt.
  pose proof (tlv_slots_roundtrip _ _ _ Hslots) as Hslots_rt.
  pose proof (tlv_records_roundtrip _ _ _ Hrecords) as Hrecords_rt.
  unfold tlv_deserialize.
  repeat tlv_monad_step.
  rewrite tlv_vault_eta.
  reflexivity.
Qed.

(** [MODEL]
    未知タグと既知タグが混在する Vault 構造全体に対するシリアライズ結果バイト列 bytes の振る舞い規定。 *)
Record tlv_is_serialized_vault
  (v : tlv_Vault_t) (bytes : slice u8) : Type :=
mktlv_is_serialized_vault {
  ser_vault_rest1 : slice u8;
  ser_vault_header :
    tlv_is_serialized_header_chain v.(tlv_Vault_header) bytes ser_vault_rest1;

  ser_vault_rest1_len_ge_1 :
    (slice_len ser_vault_rest1 s< 1%usize) = false;

  ser_vault_slot_count_u8 : u8;
  ser_vault_idx_slot_count :
    slice_index_usize ser_vault_rest1 0%usize = Ok ser_vault_slot_count_u8;

  ser_vault_slot_count_usize : usize;
  ser_vault_cast_slot_count :
    scalar_cast U8 Usize ser_vault_slot_count_u8 = Ok ser_vault_slot_count_usize;

  ser_vault_slot_count_nat :
    usize_to_nat ser_vault_slot_count_usize = length v.(tlv_Vault_slots);

  ser_vault_rest2 : slice u8;
  ser_vault_extract_rest2 :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_vault_rest1 {| core_ops_range_RangeFrom_start := 1%usize |} =
    Ok ser_vault_rest2;

  ser_vault_needed_slot_len : usize;
  ser_vault_mul_needed_slot_len :
    core_num_Usize_saturating_mul ser_vault_slot_count_usize tlv_KEK_SLOT_HEADER_LEN =
      ser_vault_needed_slot_len;

  ser_vault_rest2_len_ge_slots :
    (slice_len ser_vault_rest2 s< ser_vault_needed_slot_len) = false;

  ser_vault_rest3 : slice u8;
  ser_vault_slots_chain :
    tlv_is_serialized_slots v.(tlv_Vault_slots) ser_vault_rest2 ser_vault_rest3;

  ser_vault_rest3_len_ge_2 :
    (slice_len ser_vault_rest3 s< 2%usize) = false;

  ser_vault_b0 : u8;
  ser_vault_b1 : u8;
  ser_vault_idx_b0 :
    slice_index_usize ser_vault_rest3 0%usize = Ok ser_vault_b0;
  ser_vault_idx_b1 :
    slice_index_usize ser_vault_rest3 1%usize = Ok ser_vault_b1;

  ser_vault_record_count_usize : usize;
  ser_vault_cast_record_count :
    scalar_cast U16 Usize
      (core_num_U16_from_be_bytes (mk_array 2%usize [ser_vault_b0; ser_vault_b1])) =
      Ok ser_vault_record_count_usize;

  ser_vault_record_count_nat :
    usize_to_nat ser_vault_record_count_usize = length v.(tlv_Vault_records);

  ser_vault_rest4 : slice u8;
  ser_vault_extract_rest4 :
    core_slice_index_Slice_index
      (core_ops_range_RangeFromUsize_Insts_CoreSliceIndexSliceIndexSliceSlice u8)
      ser_vault_rest3 {| core_ops_range_RangeFrom_start := 2%usize |} =
    Ok ser_vault_rest4;

  ser_vault_needed_record_len : usize;
  ser_vault_mul_needed_record_len :
    core_num_Usize_saturating_mul ser_vault_record_count_usize tlv_TLV_HEADER_LEN =
      ser_vault_needed_record_len;

  ser_vault_rest4_len_ge_records :
    (slice_len ser_vault_rest4 s< ser_vault_needed_record_len) = false;

  ser_vault_records_chain :
    tlv_is_serialized_records v.(tlv_Vault_records) ser_vault_rest4 slice_empty;
}.

(** [SPEC]
    フラットな Vault シリアライズ関係から構造化シリアライズ関係への射影・変換補題。 *)
Lemma tlv_is_serialized_vault_to_structured :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault v bytes ->
    tlv_is_serialized_vault_structured v bytes.
Proof.
  intros v bytes Hser.
  destruct Hser as [
    rest1 Hhdr Hlen1
    slot_count_u8 Hidx_slot_count slot_count_usize Hcast_slot_count Hnat_slot_count
    rest2 Hext_rest2 needed_slot_len Hmul_slot_len Hlen_slots
    rest3 Hslots Hlen3
    b0 b1 Hidx_b0 Hidx_b1 rec_count_usize Hcast_rec_count Hnat_rec_count
    rest4 Hext_rest4 needed_record_len Hmul_rec_len Hlen_records
    Hrecords
  ].
  refine {|
    ser_vault_struct_rest_header := rest1;
    ser_vault_struct_header := Hhdr;
    ser_vault_struct_rest_slots := rest3;
    ser_vault_struct_slots_sec := {|
      ser_slots_sec_count_u8 := slot_count_u8;
      ser_slots_sec_data_slice := rest2;
      ser_slots_sec_split := {|
        split_1_len_ge_1 := Hlen1;
        split_1_idx_0 := Hidx_slot_count;
        split_1_rest := Hext_rest2
      |};
      ser_slots_sec_count_usize := slot_count_usize;
      ser_slots_sec_cast_count := Hcast_slot_count;
      ser_slots_sec_count_nat := Hnat_slot_count;
      ser_slots_sec_needed_len := needed_slot_len;
      ser_slots_sec_mul_needed_len := Hmul_slot_len;
      ser_slots_sec_len_ge_needed := Hlen_slots;
      ser_slots_sec_chain := Hslots
    |};
    ser_vault_struct_records_sec := {|
      ser_records_sec_b0 := b0;
      ser_records_sec_b1 := b1;
      ser_records_sec_data_slice := rest4;
      ser_records_sec_split := {|
        split_2_len_ge_2 := Hlen3;
        split_2_idx_0 := Hidx_b0;
        split_2_idx_1 := Hidx_b1;
        split_2_rest := Hext_rest4
      |};
      ser_records_sec_count_usize := rec_count_usize;
      ser_records_sec_cast_count := Hcast_rec_count;
      ser_records_sec_count_nat := Hnat_rec_count;
      ser_records_sec_needed_len := needed_record_len;
      ser_records_sec_mul_needed_len := Hmul_rec_len;
      ser_records_sec_len_ge_needed := Hlen_records;
      ser_records_sec_chain := Hrecords
    |}
  |}.
Qed.

(** [SPEC]
    構造化 Vault シリアライズ関係からフラットなシリアライズ関係への復元・変換補題。 *)
Lemma tlv_is_serialized_vault_of_structured :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault_structured v bytes ->
    tlv_is_serialized_vault v bytes.
Proof.
  intros v bytes Hstruct.
  destruct Hstruct as [rest1 Hhdr rest3 Hslots_sec Hrecords_sec].
  destruct Hslots_sec as [
    slot_count_u8 rest2 [Hlen1 Hidx_slot_count Hext_rest2]
    slot_count_usize Hcast_slot_count Hnat_slot_count
    needed_slot_len Hmul_slot_len Hlen_slots
    Hslots
  ].
  destruct Hrecords_sec as [
    b0 b1 rest4 [Hlen3 Hidx_b0 Hidx_b1 Hext_rest4]
    rec_count_usize Hcast_rec_count Hnat_rec_count
    needed_record_len Hmul_rec_len Hlen_records
    Hrecords
  ].
  refine {|
    ser_vault_rest1 := rest1;
    ser_vault_header := Hhdr;
    ser_vault_rest1_len_ge_1 := Hlen1;
    ser_vault_slot_count_u8 := slot_count_u8;
    ser_vault_idx_slot_count := Hidx_slot_count;
    ser_vault_slot_count_usize := slot_count_usize;
    ser_vault_cast_slot_count := Hcast_slot_count;
    ser_vault_slot_count_nat := Hnat_slot_count;
    ser_vault_rest2 := rest2;
    ser_vault_extract_rest2 := Hext_rest2;
    ser_vault_needed_slot_len := needed_slot_len;
    ser_vault_mul_needed_slot_len := Hmul_slot_len;
    ser_vault_rest2_len_ge_slots := Hlen_slots;
    ser_vault_rest3 := rest3;
    ser_vault_slots_chain := Hslots;
    ser_vault_rest3_len_ge_2 := Hlen3;
    ser_vault_b0 := b0;
    ser_vault_b1 := b1;
    ser_vault_idx_b0 := Hidx_b0;
    ser_vault_idx_b1 := Hidx_b1;
    ser_vault_record_count_usize := rec_count_usize;
    ser_vault_cast_record_count := Hcast_rec_count;
    ser_vault_record_count_nat := Hnat_rec_count;
    ser_vault_rest4 := rest4;
    ser_vault_extract_rest4 := Hext_rest4;
    ser_vault_needed_record_len := needed_record_len;
    ser_vault_mul_needed_record_len := Hmul_rec_len;
    ser_vault_rest4_len_ge_records := Hlen_records;
    ser_vault_records_chain := Hrecords
  |}.
Qed.

(** [SPEC]
    最上位定理: 未知タグと既知タグが混在する Vault 構造全体に対する完全ラウンドトリップ定理。
    シリアライズ仕様を満たすバイト列 bytes に対し、tlv_deserialize を実行すると、
    元の Vault 構造体 v と空の残余スライスが完全に復元される。 *)
Theorem tlv_vault_roundtrip :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault v bytes ->
    tlv_deserialize bytes = Ok (Core_result_Result_Ok (v, slice_empty)).
Proof.
  intros v bytes Hser.
  apply tlv_vault_roundtrip_structured.
  apply (tlv_is_serialized_vault_to_structured v bytes Hser).
Qed.

(** ** 未知タグ構造保存 (UnknownTag Preservation) の検証。 *)

(** [SPEC]
    補題 12: 単一未知タグレコードに対する構造保存 (raw_bytes の不変性) 補題。
    未知タグのシリアライズ関係を満たすバイト列をパースして得た Unknown レコードは、
    元のバイナリから tag および raw_bytes が変質・欠損なく復元される。
    結論のうち、最大長 255 バイト以下と tag <> TAG_ENTRY は、前提の関係に含まれる条件を取り出したものである。
    再シリアライズが成功することは扱わない。 *)
Lemma tlv_unknown_tag_structure_preservation :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes rest : slice u8)
         (Hser : tlv_is_serialized_unknown_chain tag raw_bytes bytes rest),
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Unknown tag raw_bytes, rest)) /\
    to_Z (alloc_vec_Vec_len raw_bytes) <= 255 /\
    (tag s= tlv_TAG_ENTRY) = false.
Proof.
  intros tag raw_bytes bytes rest Hser.
  split; [| split].
  - apply (tlv_record_chain_roundtrip (Tlv_TlvRecord_Unknown tag raw_bytes) bytes rest).
    apply Tlv_is_serialized_record_chain_Unknown.
    exact Hser.
  - exact (ser_unk_chain_valid_len tag raw_bytes bytes rest Hser).
  - exact (ser_unk_chain_tag_not_entry tag raw_bytes bytes rest Hser).
Qed.

(** [SPEC]
    補題 13: 最小未知タグレコードに対する構造保存 (raw_bytes の不変性) 補題。
    後続データのない単一未知タグバイト列をパースした場合、
    tag および raw_bytes が完全に復元され、空の残余スライスが返される。
    結論のうち、最大長 255 バイト以下と tag <> TAG_ENTRY は、前提の関係に含まれる条件を取り出したものである。 *)
Lemma tlv_unknown_tag_structure_preservation_minimal :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8)
         (Hser : tlv_is_serialized_unknown tag raw_bytes bytes),
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Unknown tag raw_bytes, slice_empty)) /\
    to_Z (alloc_vec_Vec_len raw_bytes) <= 255 /\
    (tag s= tlv_TAG_ENTRY) = false.
Proof.
  intros tag raw_bytes bytes Hser.
  apply (tlv_unknown_tag_structure_preservation tag raw_bytes bytes slice_empty Hser).
Qed.

(** [MODEL]
    レコード列から未知タグレコードの (tag, raw_bytes) のみを順序通り抽出する射影関数。 *)
Fixpoint extract_unknown_records (records : list tlv_TlvRecord_t) : list (u8 * alloc_vec_Vec u8) :=
  match records with
  | [] => []
  | Tlv_TlvRecord_Entry _ :: rs => extract_unknown_records rs
  | Tlv_TlvRecord_Unknown tag raw :: rs => (tag, raw) :: extract_unknown_records rs
  end.

(** [SPEC]
    補題 14: 混在レコード列に対する未知フィールド保存 (脱落・破損防止) 補題。
    未知レコードを含むシリアライズ関係を満たすバイト列をパースした結果では、
    レコード列中に含まれるすべての未知フィールド (tag および raw_bytes) は、
    1 つも脱落せず、順序や内容が破損することなく保存される。
    これは解析結果についての性質で、再直列化は扱わない。 *)
Lemma tlv_records_preserve_unknown_fields :
  forall (records : list tlv_TlvRecord_t) (bytes rest : slice u8),
    tlv_is_serialized_records records bytes rest ->
    forall (records' : list tlv_TlvRecord_t) (rest' : slice u8),
      tlv_deserialize_records (length records) bytes = Ok (Core_result_Result_Ok (records', rest')) ->
      extract_unknown_records records' = extract_unknown_records records.
Proof.
  intros records bytes rest Hser records' rest' Hdeser.
  pose proof (tlv_records_roundtrip records bytes rest Hser) as Hrt.
  rewrite Hrt in Hdeser.
  inv Hdeser.
  reflexivity.
Qed.

(** [SPEC]
    最上位定理: Vault 全体に対する未知フィールド構造保存定理。
    シリアライズ関係 tlv_is_serialized_vault v bytes を満たすバイト列の解析に成功した場合、
    結果の未知レコード (tag, raw_bytes) の列は、元の Vault 構造体 v のものと一致する。
    これは解析結果についての性質で、再直列化は扱わない。 *)
Theorem tlv_vault_preserve_unknown_fields :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault v bytes ->
    forall (v' : tlv_Vault_t) (rest' : slice u8),
      tlv_deserialize bytes = Ok (Core_result_Result_Ok (v', rest')) ->
      extract_unknown_records v'.(tlv_Vault_records) =
        extract_unknown_records v.(tlv_Vault_records).
Proof.
  intros v bytes Hser v' rest' Hdeser.
  pose proof (tlv_vault_roundtrip v bytes Hser) as Hrt.
  rewrite Hrt in Hdeser.
  inv Hdeser.
  reflexivity.
Qed.

(** ** 純粋関数型シリアライザー仕様モデル *)

(** Z 整数から u8 へのモジュロ 256 全域変換関数。 *)
Lemma Z_mod_256_in_u8_bounds : forall (x : Z),
  scalar_bounds U8 (x mod 256) = true.
Proof.
  intros x.
  apply scalar_bounds_iff.
  change (scalar_min U8) with 0.
  change (scalar_max U8) with 255.
  pose proof (Z.mod_pos_bound x 256).
  lia.
Qed.

Definition u8_of_Z (x : Z) : u8 :=
  exist _ (x mod 256) (Z_mod_256_in_u8_bounds x).

(** [MODEL]
    スロット単体の純粋関数型直列化バイト列生成仕様。
    Rust 実装 serialize_slot_entry_into に対応する手書きの純粋関数モデル。
    スロットの長さのフィールドは、tlv_KekSlotEntry_wrapped_dek_len (u16_of_Z) が 65535 に飽和させた値を、上位と下位の 1 バイトに分ける。
    分けるときの u8_of_Z は剰余である。Rust は超過をエラーにする。Rust の実装との一致は証明していない。 *)
Definition tlv_serialize_slot_bytes (slot : tlv_KekSlotEntry_t) : list u8 :=
  let b2 := u8_of_Z (Z.shiftr (to_Z (tlv_KekSlotEntry_wrapped_dek_len slot)) 8) in
  let b3 := u8_of_Z (to_Z (tlv_KekSlotEntry_wrapped_dek_len slot)) in
  [ slot.(tlv_KekSlotEntry_slot_id);
    slot.(tlv_KekSlotEntry_kdf_kind);
    b2;
    b3 ] ++ alloc_vec_Vec_to_list slot.(tlv_KekSlotEntry_wrapped_dek).

(** [MODEL]
    未知タグレコード単体の純粋関数型直列化バイト列生成仕様。
    Rust 実装 serialize_record_into の TlvRecord::Unknown 分岐に対応する手書きのモデル。
    長さは剰余で切り詰める。tag が TAG_ENTRY の場合は Rust がエラーにするが、モデルは表さない。
    Rust の実装との一致は証明していない。 *)
Definition tlv_serialize_unknown_bytes (tag : u8) (raw_bytes : alloc_vec_Vec u8) : list u8 :=
  [ tag;
    u8_of_Z (Z.of_nat (length (alloc_vec_Vec_to_list raw_bytes))) ]
  ++ alloc_vec_Vec_to_list raw_bytes.

(** [MODEL]
    既知エントリ単体の純粋関数型直列化バイト列生成仕様。
    Rust 実装 serialize_record_into の TlvRecord::Entry 分岐に対応する手書きのモデル。
    長さは剰余で切り詰める。Rust の実装との一致は証明していない。 *)
Definition tlv_serialize_entry_bytes (ep : tlv_EntryPayload_t) : list u8 :=
  let payload_len := (16 + length (alloc_vec_Vec_to_list ep.(tlv_EntryPayload_ciphertext)))%nat in
  [ tlv_TAG_ENTRY;
    u8_of_Z (Z.of_nat payload_len) ]
  ++ alloc_vec_Vec_to_list ep.(tlv_EntryPayload_ciphertext)
  ++ proj1_sig ep.(tlv_EntryPayload_auth_tag).

(** [MODEL]
    任意の TlvRecord に対する純粋関数型直列化バイト列生成仕様。 *)
Definition tlv_serialize_record_bytes (r : tlv_TlvRecord_t) : list u8 :=
  match r with
  | Tlv_TlvRecord_Entry ep => tlv_serialize_entry_bytes ep
  | Tlv_TlvRecord_Unknown tag raw_bytes => tlv_serialize_unknown_bytes tag raw_bytes
  end.

(** [MODEL]
    VaultHeader の純粋関数型直列化バイト列生成仕様。
    マジックが VAULT_MAGIC の場合の tlv_serialize_header の出力 (tlv_serialize_header_eval の右辺) と文面は同じだが、
    この節の u8_of_Z (剰余) を使うため、Primitives の u8_of_Z (飽和) を使う右辺とは別の式である。値の一致は、このファイルでは示さない。
    マジックは定数で、h の値を使わない。 *)
Definition tlv_serialize_header_bytes (h : tlv_VaultHeader_t) : list u8 :=
  let z := to_Z h.(tlv_VaultHeader_epoch_id) in
  let z6 := z / 256 in
  let z5 := z6 / 256 in
  let z4 := z5 / 256 in
  let z3 := z4 / 256 in
  let z2 := z3 / 256 in
  let z1 := z2 / 256 in
  let b0 := u8_of_Z (z1 / 256) in
  let b1 := u8_of_Z (z1 mod 256) in
  let b2 := u8_of_Z (z2 mod 256) in
  let b3 := u8_of_Z (z3 mod 256) in
  let b4 := u8_of_Z (z4 mod 256) in
  let b5 := u8_of_Z (z5 mod 256) in
  let b6 := u8_of_Z (z6 mod 256) in
  let b7 := u8_of_Z (z mod 256) in
  [ 70%u8; 86%u8; 65%u8; 85%u8;
    h.(tlv_VaultHeader_version);
    h.(tlv_VaultHeader_suite_id);
    b0; b1; b2; b3; b4; b5; b6; b7 ].

(** [MODEL]
    Vault 全体の純粋関数型直列化バイト列生成仕様。
    Rust 実装 serialize に対応する手書きの純粋関数モデル。件数と長さは剰余で切り詰める (Rust は超過をエラーにする)。
    Rust の実装との一致は証明していない。 *)
Definition tlv_serialize_vault_bytes (v : tlv_Vault_t) : list u8 :=
  let slot_count := u8_of_Z (Z.of_nat (length v.(tlv_Vault_slots))) in
  let rec_count := length v.(tlv_Vault_records) in
  let rec_b0 := u8_of_Z (Z.shiftr (Z.of_nat rec_count) 8) in
  let rec_b1 := u8_of_Z (Z.land (Z.of_nat rec_count) 255) in
  tlv_serialize_header_bytes v.(tlv_Vault_header)
  ++ [ slot_count ]
  ++ flat_map tlv_serialize_slot_bytes v.(tlv_Vault_slots)
  ++ [ rec_b0; rec_b1 ]
  ++ flat_map tlv_serialize_record_bytes v.(tlv_Vault_records).

(** [SPEC]
    補題 15: スロットシリアライズ仕様モデルの出力長整合性補題。
    シリアライズ結果バイト列の長さは、ヘッダー長(4バイト)と wrapped_dek 長の和に厳密に一致する。 *)
Lemma tlv_serialize_slot_bytes_length :
  forall (slot : tlv_KekSlotEntry_t),
    length (tlv_serialize_slot_bytes slot) =
      (4 + length (alloc_vec_Vec_to_list slot.(tlv_KekSlotEntry_wrapped_dek)))%nat.
Proof.
  intros slot.
  unfold tlv_serialize_slot_bytes.
  rewrite length_app.
  reflexivity.
Qed.

(** [SPEC]
    補題 16: 未知タグレコードシリアライズ仕様モデルの出力長整合性補題。
    シリアライズ結果バイト列の長さは、ヘッダー長(2バイト)と raw_bytes 長の和に厳密に一致する。 *)
Lemma tlv_serialize_unknown_bytes_length :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8),
    length (tlv_serialize_unknown_bytes tag raw_bytes) =
      (2 + length (alloc_vec_Vec_to_list raw_bytes))%nat.
Proof.
  intros tag raw_bytes.
  unfold tlv_serialize_unknown_bytes.
  rewrite length_app.
  reflexivity.
Qed.

(** [SPEC]
    補題 17: 既知エントリレコードシリアライズ仕様モデルの出力長整合性補題。
    シリアライズ結果バイト列の長さは、ヘッダー長(2バイト)、暗号文長、および認証タグ長(16バイト)の和に一致する。 *)
Lemma tlv_serialize_entry_bytes_length :
  forall (ep : tlv_EntryPayload_t),
    length (tlv_serialize_entry_bytes ep) =
      (2 + length (alloc_vec_Vec_to_list ep.(tlv_EntryPayload_ciphertext)) + 16)%nat.
Proof.
  intros ep.
  unfold tlv_serialize_entry_bytes.
  repeat rewrite length_app.
  destruct (tlv_EntryPayload_auth_tag ep) as [tag_l Htag_len].
  cbn [proj1_sig].
  assert (Hlen16 : length tag_l = 16%nat).
  { apply Nat2Z.inj. rewrite Htag_len. reflexivity. }
  rewrite Hlen16.
  reflexivity.
Qed.

(** [SPEC]
    補題 18: レコードシリアライズ仕様モデルの直和長整合性補題。 *)
Lemma tlv_serialize_record_bytes_length :
  forall (r : tlv_TlvRecord_t),
    length (tlv_serialize_record_bytes r) =
      match r with
      | Tlv_TlvRecord_Entry ep =>
          (2 + length (alloc_vec_Vec_to_list ep.(tlv_EntryPayload_ciphertext)) + 16)%nat
      | Tlv_TlvRecord_Unknown tag raw_bytes =>
          (2 + length (alloc_vec_Vec_to_list raw_bytes))%nat
      end.
Proof.
  intros [ep | tag raw_bytes].
  - apply tlv_serialize_entry_bytes_length.
  - apply tlv_serialize_unknown_bytes_length.
Qed.

(** [SPEC]
    補題 19: Vault 全体シリアライズ仕様モデルのヘッダー先頭一致補題。
    シリアライズ結果バイト列の先頭 14 バイトは、VaultHeader のシリアライズバイト列と厳密に一致する。 *)
Lemma tlv_serialize_vault_bytes_header :
  forall (v : tlv_Vault_t),
    firstn 14 (tlv_serialize_vault_bytes v) =
      tlv_serialize_header_bytes v.(tlv_Vault_header).
Proof.
  intros v.
  unfold tlv_serialize_vault_bytes, tlv_serialize_header_bytes.
  reflexivity.
Qed.

(** [SPEC]
    最上位完全定理: 単一 KekSlotEntry に対するラウンドトリップ健全性定理。
    シリアライズ仕様関係を満たすバイト列 bytes に対し、tlv_deserialize_slot_entry を実行すると、
    元の KekSlotEntry slot と残余スライス rest が完全に復元される。
    シリアライズ仕様関係を前提とした、デシリアライザーの復元性である。 *)
Theorem tlv_slot_roundtrip_sound :
  forall (slot : tlv_KekSlotEntry_t) (bytes rest : slice u8),
    tlv_is_serialized_slot slot bytes rest ->
    tlv_deserialize_slot_entry bytes =
      Ok (Core_result_Result_Ok (slot, rest)).
Proof.
  intros slot bytes rest Hser.
  apply (tlv_slot_roundtrip slot bytes rest Hser).
Qed.

(** [SPEC]
    最上位完全定理: 既知エントリレコードに対するラウンドトリップ健全性定理。
    既知エントリシリアライズ関係を満たすバイト列 bytes に対し、tlv_deserialize_record を実行すると、
    元のエントリレコードと空の残余スライスが完全に復元される。 *)
Theorem tlv_record_roundtrip_entry_sound :
  forall (ep : tlv_EntryPayload_t) (bytes : slice u8),
    tlv_is_serialized_entry ep bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Entry ep, slice_empty)).
Proof.
  intros ep bytes Hser.
  apply (tlv_record_roundtrip_entry_minimal ep bytes Hser).
Qed.

(** [SPEC]
    最上位完全定理: 未知タグレコードに対するラウンドトリップ健全性定理。
    未知タグシリアライズ関係を満たすバイト列 bytes に対し、tlv_deserialize_record を実行すると、
    元の未知タグレコードと空の残余スライスが完全に復元される。 *)
Theorem tlv_record_roundtrip_unknown_sound :
  forall (tag : u8) (raw_bytes : alloc_vec_Vec u8) (bytes : slice u8),
    tlv_is_serialized_unknown tag raw_bytes bytes ->
    tlv_deserialize_record bytes =
      Ok (Core_result_Result_Ok (Tlv_TlvRecord_Unknown tag raw_bytes, slice_empty)).
Proof.
  intros tag raw_bytes bytes Hser.
  apply (tlv_record_roundtrip_unknown_minimal tag raw_bytes bytes Hser).
Qed.

(** [SPEC]
    最上位完全定理: Vault 構造全体に対する完全ラウンドトリップ健全性定理。
    シリアライズ仕様関係を満たすバイト列 bytes に対し、tlv_deserialize を実行すると、
    元の Vault 構造体 v と空の残余スライスが完全に復元される。
    シリアライズ仕様関係を前提とした、デシリアライザーの復元性である。
    この関係を満たすバイト列の存在は示していない (示すのはヘッダーの関係だけ)。 *)
Theorem tlv_vault_roundtrip_sound :
  forall (v : tlv_Vault_t) (bytes : slice u8),
    tlv_is_serialized_vault v bytes ->
    tlv_deserialize bytes = Ok (Core_result_Result_Ok (v, slice_empty)).
Proof.
  intros v bytes Hser.
  apply (tlv_vault_roundtrip v bytes Hser).
Qed.

