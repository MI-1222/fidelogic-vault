#!/usr/bin/env python3
"""Unicode 文字データベースから、PRECIS の小文字化と幅の写像の表を生成する。

`UnicodeData.txt` を読み、`crates/fidelogic-core/src/precis/tables.rs` を書き出す。
入力のファイルと版は `gen_nfc_tables.py` と共有し、SHA-256 で照合する。

- 小文字化の表: 第 13 欄 (`Simple_Lowercase_Mapping`) の 1 対 1 の写像。
- 幅の写像の表: 分解の写像が `<wide>` または `<narrow>` の文字の、1 文字への写像 (UAX #11)。

使い方:

    # 入力が無ければ unicode.org から取得し、表を書き出す。
    python3 scripts/gen_precis_tables.py --download

    # 書き出し済みの表が入力と一致するかだけを確かめる。一致しなければ終了コード 1 で終わる。
    python3 scripts/gen_precis_tables.py --check
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from gen_nfc_tables import (
    CODE_POINT_BITS,
    DEFAULT_UCD_DIR,
    REPO_ROOT,
    UNICODE_VERSION,
    VERSION_TEXT,
    format_array,
    prepare_sources,
)

DEFAULT_OUTPUT = REPO_ROOT / "crates" / "fidelogic-core" / "src" / "precis" / "tables.rs"

# 連なりの符号化。`開始 << START_SHIFT | (個数 - 1) << COUNT_SHIFT | (間隔 - 1) << STEP_SHIFT | 写像先の開始`。
TARGET_BITS = CODE_POINT_BITS
STEP_SHIFT = TARGET_BITS + 13
COUNT_SHIFT = STEP_SHIFT + 1
START_SHIFT = COUNT_SHIFT + 8
COUNT_MAX = 1 << 8
STEPS = (1, 2)

# `UnicodeData.txt` の欄の位置。
FIELD_DECOMPOSITION = 5
FIELD_SIMPLE_LOWERCASE = 13


@dataclass(frozen=True)
class Run:
    """同じ差で写る、一定の間隔のコードポイントの連なり。"""

    start: int
    count: int
    step: int
    target: int

    def encode(self) -> int:
        """表の 1 項目 (64 ビット) に詰める。"""
        return (
            self.start << START_SHIFT
            | (self.count - 1) << COUNT_SHIFT
            | (self.step - 1) << STEP_SHIFT
            | self.target
        )

    def expand(self) -> dict[int, int]:
        """連なりが表す写像を返す。"""
        return {
            self.start + index * self.step: self.target + index * self.step
            for index in range(self.count)
        }


def load_mappings(ucd_dir: Path) -> tuple[dict[int, int], dict[int, int]]:
    """UCD から、小文字化と幅の写像を読む。

    Returns:
        `(小文字化, 幅の写像)`。どちらも `{文字: 写像先}` で、写像先は 1 文字である。

    Raises:
        ValueError: 幅の写像の先が 1 文字でない場合。
    """
    lowercase: dict[int, int] = {}
    width: dict[int, int] = {}
    with (ucd_dir / "UnicodeData.txt").open(encoding="utf-8") as source:
        for line in source:
            fields = line.rstrip("\n").split(";")
            code_point = int(fields[0], 16)
            if fields[FIELD_SIMPLE_LOWERCASE]:
                lowercase[code_point] = int(fields[FIELD_SIMPLE_LOWERCASE], 16)
            decomposition = fields[FIELD_DECOMPOSITION]
            if decomposition.startswith(("<wide>", "<narrow>")):
                parts = decomposition.split()[1:]
                if len(parts) != 1:
                    raise ValueError(
                        f"U+{code_point:04X} の幅の写像の先が 1 文字ではありません。"
                    )
                width[code_point] = int(parts[0], 16)
    return lowercase, width


def build_runs(mapping: dict[int, int]) -> list[Run]:
    """写像を、同じ差で一定の間隔の連なりにまとめる。

    連なりは、写像のあるコードポイントを昇順に並べたときに隣り合う要素だけで作る。
    このため、連なりの範囲は互いに重ならず、開始の昇順に並ぶ。
    """
    keys = sorted(mapping)
    runs: list[Run] = []
    index = 0
    while index < len(keys):
        start = keys[index]
        delta = mapping[start] - start
        end = index
        step = 1
        while (
            end + 1 < len(keys)
            and end + 1 - index < COUNT_MAX
            and mapping[keys[end + 1]] - keys[end + 1] == delta
            and keys[end + 1] - keys[end] in STEPS
            and (end == index or keys[end + 1] - keys[end] == step)
        ):
            if end == index:
                step = keys[end + 1] - keys[end]
            end += 1
        runs.append(Run(start, end - index + 1, step, mapping[start]))
        index = end + 1
    return runs


def validate(name: str, mapping: dict[int, int], runs: list[Run]) -> None:
    """連なりの符号化が、元の写像と一致することを確かめる。

    Raises:
        ValueError: 符号化できない値があるか、連なりが元の写像と一致しない場合。
    """
    expanded: dict[int, int] = {}
    previous_end = -1
    for run in runs:
        if run.start <= previous_end:
            raise ValueError(f"{name} の連なりが重なっています。")
        if not 1 <= run.count <= COUNT_MAX or run.step not in STEPS:
            raise ValueError(f"{name} の連なりが符号化に収まりません。")
        if run.start >> CODE_POINT_BITS or run.target >> TARGET_BITS:
            raise ValueError(f"{name} のコードポイントが符号化に収まりません。")
        pairs = run.expand()
        previous_end = max(pairs)
        expanded.update(pairs)
    if expanded != mapping:
        raise ValueError(f"{name} の連なりが元の写像と一致しません。")


def render(lowercase_runs: list[Run], width_runs: list[Run]) -> str:
    """生成する Rust のソースを返す。"""
    major, minor, patch = UNICODE_VERSION
    return f"""\
//! # Unicode {VERSION_TEXT} の PRECIS の写像の表
//!
//! `scripts/gen_precis_tables.py` が `UnicodeData.txt` から生成した。手で編集しない。

/// 表の元にした Unicode の版 (メジャー、マイナー、パッチ)。
pub(super) const UNICODE_VERSION: (u8, u8, u8) = ({major}, {minor}, {patch});

/// 小文字化の連なり。
///
/// 各要素は `開始 << {START_SHIFT} | (個数 - 1) << {COUNT_SHIFT} | (間隔 - 1) << {STEP_SHIFT} | 写像先の開始` で、開始の昇順に並ぶ。
/// 連なりの `n` 番目 (0 から数える) の文字 `開始 + n * 間隔` は、`写像先の開始 + n * 間隔` に写る。
/// 連なりに含まれない文字は、写らない。
#[rustfmt::skip]
pub(super) static LOWERCASE_RUNS: [u64; {len(lowercase_runs)}] = [
{format_array([f"0x{run.encode():016x}" for run in lowercase_runs])}
];

/// 幅の写像の連なり。符号化は [`LOWERCASE_RUNS`] と同じである。
#[rustfmt::skip]
pub(super) static WIDTH_RUNS: [u64; {len(width_runs)}] = [
{format_array([f"0x{run.encode():016x}" for run in width_runs])}
];
"""


def main() -> int:
    """引数を解釈し、表を書き出すか照合する。"""
    parser = argparse.ArgumentParser(
        description="コアの PRECIS の小文字化と幅の写像の表を生成する。"
    )
    parser.add_argument(
        "--ucd-dir",
        type=Path,
        default=DEFAULT_UCD_DIR,
        help="UCD のファイルの置き場所。",
    )
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT, help="書き出す Rust のファイル。"
    )
    parser.add_argument(
        "--download", action="store_true", help="無い UCD のファイルを取得する。"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="書き出さずに、既存のファイルとの一致を確かめる。",
    )
    args = parser.parse_args()

    try:
        prepare_sources(args.ucd_dir, args.download)
        lowercase, width = load_mappings(args.ucd_dir)
        lowercase_runs = build_runs(lowercase)
        width_runs = build_runs(width)
        validate("小文字化", lowercase, lowercase_runs)
        validate("幅の写像", width, width_runs)
    except (OSError, ValueError) as error:
        # 取得の失敗 (urllib.error.URLError は OSError の派生)、ファイルの欠落、照合と検証の失敗。
        print(f"表の生成に失敗しました: {error}", file=sys.stderr)
        return 1
    rendered = render(lowercase_runs, width_runs)

    if args.check:
        current = (
            args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        )
        if current != rendered:
            print(
                f"{args.output} が UCD {VERSION_TEXT} から生成した内容と一致しません。",
                file=sys.stderr,
            )
            return 1
        print(f"{args.output} の照合に成功。")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"{args.output} を書き出しました。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
