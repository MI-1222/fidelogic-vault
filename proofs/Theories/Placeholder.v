(** * 疎通確認用の補題だけを置くモジュール。 *)

From Stdlib Require Import Arith.PeanoNat.

(** [SPEC]
    恒等命題の健全性確認用補題。 *)
Lemma sanity_placeholder : forall (n : nat), n = n.
Proof.
  intros n.
  reflexivity.
Qed.
