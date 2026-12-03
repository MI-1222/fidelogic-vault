"""公理監査スクリプト (audit_axioms.py) の解析と判定を確かめるテスト。

Rocq を起動せず、`Print Assumptions` の出力の写しと、REPL の実行を差し替えた入力だけで確かめる。
出力の写しは、Rocq 9.1.0 で検査を切った定義に対して取得したものである。

実行はリポジトリのルートで `python3 -m unittest discover -s scripts/tests -v` とする。
"""

import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# 読み込み対象が scripts/ 直下にあるため、検索パスへ加えてから読み込む。
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import audit_axioms

# 検査を切った不動点だけに依存する定義の出力。
GUARD_ONLY_OUTPUT = "Axioms:\nloop is assumed to be guarded.\n"

# 検査を切った不動点と、承認済みの名前の公理の両方に依存する定義の出力。
GUARD_AND_APPROVED_AXIOM_OUTPUT = (
    "Axioms:\nloop is assumed to be guarded.\nPrimitives.Primitives.usize_max : Primitives.Primitives.usize\n"
)

# 正値性の検査を切った帰納型だけに依存する定義の出力。
POSITIVITY_ONLY_OUTPUT = "Axioms:\nbad is assumed to be positive.\n"

# 宇宙の検査を切った定義だけに依存する定義の出力。
UNIVERSE_ONLY_OUTPUT = "Axioms:\ntit relies on an unsafe hierarchy.\n"

# 修飾された名前の、検査を切った定義に依存する出力。
QUALIFIED_GUARD_OUTPUT = (
    "Axioms:\nFidelogic.Theories.Unsafe.loop is assumed to be guarded.\n"
)


def audit_with_output(stdout_text: str, **allowed: bool) -> dict[str, Any]:
    """REPL の実行を差し替えて、指定した出力で単一の定理を監査する。

    Args:
        stdout_text: `Print Assumptions` の標準出力として扱う文字列。
        **allowed: `allow_standard`、`allow_tlc`、`allow_aeneas` の上書き。

    Returns:
        `audit_single_theorem` の戻り値。
    """
    options = {"allow_standard": False, "allow_tlc": False, "allow_aeneas": False}
    options.update(allowed)
    with mock.patch.object(
        audit_axioms,
        "execute_print_assumptions",
        return_value=(0, stdout_text, ""),
    ):
        return audit_axioms.audit_single_theorem(
            repl_cmd=["rocq", "repl"],
            module_path="Fidelogic.Probe",
            theorem_name="probe_theorem",
            project_args=[],
            project_dir=".",
            timeout=1.0,
            **options,
        )


class ParseContextSummaryTest(unittest.TestCase):
    """`parse_context_summary` が、検査を切った定義への依存を読み取ることの確認。"""

    def test_guard_assumption_is_reported(self) -> None:
        """ガード検査を切った不動点の行を `unsafe_fixpoints` に集める。"""
        summary = audit_axioms.parse_context_summary(GUARD_ONLY_OUTPUT)
        self.assertEqual(summary["unsafe_fixpoints"], ["loop"])
        self.assertEqual(summary["axioms"], [])

    def test_guard_assumption_with_axiom_keeps_both(self) -> None:
        """公理の行と併記されても、不動点の行を読み飛ばさない。"""
        summary = audit_axioms.parse_context_summary(GUARD_AND_APPROVED_AXIOM_OUTPUT)
        self.assertEqual(summary["unsafe_fixpoints"], ["loop"])
        self.assertEqual(summary["axioms"], ["Primitives.Primitives.usize_max"])

    def test_positivity_assumption_is_reported(self) -> None:
        """正値性の検査を切った帰納型の行を `nonpositive_inductives` に集める。"""
        summary = audit_axioms.parse_context_summary(POSITIVITY_ONLY_OUTPUT)
        self.assertEqual(summary["nonpositive_inductives"], ["bad"])

    def test_unsafe_hierarchy_is_reported(self) -> None:
        """宇宙の検査を切った定義の行を `type_in_type` に集める。"""
        summary = audit_axioms.parse_context_summary(UNIVERSE_ONLY_OUTPUT)
        self.assertEqual(summary["type_in_type"], ["tit"])

    def test_qualified_name_is_kept(self) -> None:
        """修飾された名前は、そのまま記録する。"""
        summary = audit_axioms.parse_context_summary(QUALIFIED_GUARD_OUTPUT)
        self.assertEqual(
            summary["unsafe_fixpoints"], ["Fidelogic.Theories.Unsafe.loop"]
        )

    def test_unicode_name_is_kept(self) -> None:
        """Unicode を含む名前も、読み飛ばさずに記録する。"""
        summary = audit_axioms.parse_context_summary(
            "Axioms:\nℓoop is assumed to be guarded.\n"
        )
        self.assertEqual(summary["unsafe_fixpoints"], ["ℓoop"])

    def test_guard_assumption_is_a_recognized_output(self) -> None:
        """検査を切った定義の行だけの出力も、解析できた出力として扱う。"""
        summary = audit_axioms.parse_context_summary(
            GUARD_ONLY_OUTPUT + "\nRocq < \nRocq < "
        )
        self.assertTrue(summary["has_context_summary"])

    def test_closed_context_has_no_findings(self) -> None:
        """公理に依存しない出力では、何も報告しない。"""
        summary = audit_axioms.parse_context_summary(
            "Closed under the global context\n"
        )
        self.assertEqual(summary["unsafe_fixpoints"], [])
        self.assertEqual(summary["nonpositive_inductives"], [])
        self.assertEqual(summary["type_in_type"], [])

    def test_ordinary_axiom_line_is_not_a_finding(self) -> None:
        """通常の公理の行は、検査を切った定義として扱わない。"""
        summary = audit_axioms.parse_context_summary(
            "Axioms:\nfunctional_extensionality_dep : forall A B f g, f = g\n"
        )
        self.assertEqual(summary["unsafe_fixpoints"], [])
        self.assertEqual(summary["nonpositive_inductives"], [])
        self.assertEqual(summary["type_in_type"], [])
        self.assertEqual(summary["axioms"], ["functional_extensionality_dep"])


class AuditSingleTheoremTest(unittest.TestCase):
    """`audit_single_theorem` が、検査を切った定義への依存を失敗にすることの確認。"""

    def test_guard_only_is_rejected_with_reason(self) -> None:
        """不動点だけに依存する定義は、理由つきで失敗にする。"""
        result = audit_with_output(GUARD_ONLY_OUTPUT)
        self.assertFalse(result["sound"])
        self.assertEqual(result["unsafe_fixpoints"], ["loop"])
        self.assertIsNotNone(result["rejection_reason"])

    def test_guard_with_approved_axiom_is_rejected(self) -> None:
        """承認済みの公理を許可しても、不動点への依存は失敗にする。"""
        result = audit_with_output(
            GUARD_AND_APPROVED_AXIOM_OUTPUT, allow_aeneas=True
        )
        self.assertEqual(result["unapproved_axioms"], [])
        self.assertFalse(result["sound"])
        self.assertEqual(result["unsafe_fixpoints"], ["loop"])
        self.assertIsNotNone(result["rejection_reason"])

    def test_positivity_with_allowed_axioms_is_rejected(self) -> None:
        """公理を許可しても、正値性の検査を切った帰納型への依存は失敗にする。"""
        result = audit_with_output(
            POSITIVITY_ONLY_OUTPUT, allow_standard=True, allow_aeneas=True
        )
        self.assertFalse(result["sound"])
        self.assertEqual(result["nonpositive_inductives"], ["bad"])
        self.assertIsNotNone(result["rejection_reason"])

    def test_unsafe_hierarchy_with_allowed_axioms_is_rejected(self) -> None:
        """公理を許可しても、宇宙の検査を切った定義への依存は失敗にする。"""
        result = audit_with_output(
            UNIVERSE_ONLY_OUTPUT, allow_standard=True, allow_aeneas=True
        )
        self.assertFalse(result["sound"])
        self.assertEqual(result["type_in_type"], ["tit"])
        self.assertIsNotNone(result["rejection_reason"])

    def test_rejection_reason_names_the_dependency(self) -> None:
        """失敗の理由に、依存先の名前を含める。"""
        result = audit_with_output(GUARD_ONLY_OUTPUT)
        self.assertIn("loop", result["rejection_reason"])

    def test_unicode_name_with_approved_axiom_is_rejected(self) -> None:
        """Unicode を含む名前の不動点も、承認済みの公理との併用で失敗にする。"""
        result = audit_with_output(
            "Axioms:\nℓoop is assumed to be guarded.\n"
            "Primitives.Primitives.usize_max : Primitives.Primitives.usize\n",
            allow_aeneas=True,
        )
        self.assertFalse(result["sound"])
        self.assertEqual(result["unsafe_fixpoints"], ["ℓoop"])

    def test_approved_axiom_alone_is_accepted(self) -> None:
        """承認済みの公理だけに依存する定義は、引き続き通す。"""
        result = audit_with_output(
            "Axioms:\nPrimitives.Primitives.usize_max : Primitives.Primitives.usize\n",
            allow_aeneas=True,
        )
        self.assertTrue(result["sound"])
        self.assertIsNone(result["rejection_reason"])

    def test_closed_context_is_accepted(self) -> None:
        """公理に依存しない定義は、引き続き通す。"""
        result = audit_with_output("Closed under the global context\n")
        self.assertTrue(result["sound"])
        self.assertIsNone(result["rejection_reason"])


if __name__ == "__main__":
    unittest.main()
