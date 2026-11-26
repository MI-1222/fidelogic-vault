#!/usr/bin/env python3
"""Unicode 文字データベースから、コアの NFC の表を生成する。

`UnicodeData.txt` (正準結合クラスと正準分解) と `DerivedNormalizationProps.txt`
(`Full_Composition_Exclusion`) を読み、`crates/fidelogic-core/src/nfc/tables.rs` を書き出す。
入力のファイルは SHA-256 で照合し、版の取り違えと改変を拒否する。

使い方:

    # 入力が無ければ unicode.org から取得し、表を書き出す。
    python3 scripts/gen_nfc_tables.py --download

    # 書き出し済みの表が入力と一致するかだけを確かめる。一致しなければ終了コード 1 で終わる。
    python3 scripts/gen_nfc_tables.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

# 表の元にする Unicode の版。変更する場合は、
# SOURCE_SHA256 と試験用の `tests/vectors/unicode/NormalizationTest-<版>.txt` も同じ版にそろえる。
UNICODE_VERSION: tuple[int, int, int] = (18, 0, 0)

# 入力のファイル名と SHA-256。
SOURCE_SHA256: dict[str, str] = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "DerivedNormalizationProps.txt": "98ac7f67d985fe781e317f6182e885e94cabb0c314769e6dd73e48b226931ccd",
}

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "crates" / "fidelogic-core" / "src" / "nfc" / "tables.rs"
VERSION_TEXT = ".".join(str(part) for part in UNICODE_VERSION)
DEFAULT_UCD_DIR = REPO_ROOT / "target" / "ucd" / VERSION_TEXT
BASE_URL = f"https://www.unicode.org/Public/{VERSION_TEXT}/ucd/"
DOWNLOAD_TIMEOUT_SECONDS = 60

# 表の 1 項目に詰めるコードポイントのビット幅。Unicode の最大値 U+10FFFF は 21 ビットに収まる。
CODE_POINT_BITS = 21
CODE_POINT_MASK = (1 << CODE_POINT_BITS) - 1

# ハングル音節は正準分解を計算で求めるため、表に入れない。
HANGUL_SYLLABLE_FIRST = 0xAC00
HANGUL_SYLLABLE_LAST = 0xD7A3

# Rust の配列を 1 行に並べる要素数。
VALUES_PER_LINE = 8


@dataclass(frozen=True)
class NormalizationData:
    """表の生成に使う、UCD から読んだ値。"""

    combining_classes: dict[int, int]
    decompositions: dict[int, tuple[int, ...]]
    composition_exclusions: frozenset[int]


def sha256_of(path: Path) -> str:
    """ファイルの SHA-256 を 16 進数の文字列で返す。"""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_sources(ucd_dir: Path, download: bool) -> None:
    """入力のファイルを用意し、SHA-256 を照合する。

    Args:
        ucd_dir: 入力のファイルを置くディレクトリ。
        download: 無いファイルを unicode.org から取得するか。

    Raises:
        FileNotFoundError: ファイルが無く、`download` が偽の場合。
        ValueError: SHA-256 が一致しない場合。
    """
    ucd_dir.mkdir(parents=True, exist_ok=True)
    for name, expected in SOURCE_SHA256.items():
        path = ucd_dir / name
        if not path.exists():
            if not download:
                raise FileNotFoundError(
                    f"{path} がありません。--download を付けて実行してください。"
                )
            url = BASE_URL + name
            with urllib.request.urlopen(
                url, timeout=DOWNLOAD_TIMEOUT_SECONDS
            ) as response:
                path.write_bytes(response.read())
        actual = sha256_of(path)
        if actual != expected:
            raise ValueError(
                f"{path} の SHA-256 が一致しません (期待値 {expected}、実際 {actual})。"
            )


def parse_code_point_range(field: str) -> range:
    """`0300` または `0300..036F` の形のコードポイントの範囲を読む。"""
    first, _, last = field.strip().partition("..")
    start = int(first, 16)
    end = int(last, 16) if last else start
    return range(start, end + 1)


def load_normalization_data(ucd_dir: Path) -> NormalizationData:
    """UCD のファイルから、正準結合クラス、正準分解、合成の除外を読む。"""
    combining_classes: dict[int, int] = {}
    decompositions: dict[int, tuple[int, ...]] = {}
    with (ucd_dir / "UnicodeData.txt").open(encoding="utf-8") as source:
        for line in source:
            fields = line.rstrip("\n").split(";")
            code_point = int(fields[0], 16)
            combining_class = int(fields[3])
            if combining_class != 0:
                combining_classes[code_point] = combining_class
            mapping = fields[5]
            # `<compat>` などのタグ付きの写像は互換分解であり、NFC では使わない。
            if mapping and not mapping.startswith("<"):
                decompositions[code_point] = tuple(
                    int(part, 16) for part in mapping.split()
                )

    exclusions: set[int] = set()
    with (ucd_dir / "DerivedNormalizationProps.txt").open(encoding="utf-8") as source:
        for line in source:
            content = line.split("#", 1)[0].strip()
            if not content:
                continue
            fields = [field.strip() for field in content.split(";")]
            if fields[1] == "Full_Composition_Exclusion":
                exclusions.update(parse_code_point_range(fields[0]))

    return NormalizationData(
        combining_classes=combining_classes,
        decompositions=decompositions,
        composition_exclusions=frozenset(exclusions),
    )


def decomposition_depth(data: NormalizationData, code_point: int) -> int:
    """正準分解を繰り返し適用する回数の最大値を返す。分解を持たない文字は 0。"""
    mapping = data.decompositions.get(code_point)
    if mapping is None:
        return 0
    return 1 + max(decomposition_depth(data, part) for part in mapping)


def validate(data: NormalizationData) -> None:
    """表の符号化と、Rust 側の実装が置いている前提を確かめる。

    Raises:
        ValueError: 前提を満たさない値がある場合。
    """
    for code_point, mapping in data.decompositions.items():
        if HANGUL_SYLLABLE_FIRST <= code_point <= HANGUL_SYLLABLE_LAST:
            raise ValueError(
                f"U+{code_point:04X} はハングル音節で、表に入れられません。"
            )
        if len(mapping) not in (1, 2):
            raise ValueError(
                f"U+{code_point:04X} の正準分解の長さが 1 または 2 ではありません。"
            )
        if any(part == 0 or part > CODE_POINT_MASK for part in (code_point, *mapping)):
            raise ValueError(f"U+{code_point:04X} の値が表の符号化に収まりません。")
    if any(value > 0xFF for value in data.combining_classes.values()):
        raise ValueError("正準結合クラスが 8 ビットに収まりません。")


def combining_class_boundaries(data: NormalizationData) -> list[int]:
    """正準結合クラスが変わる位置の一覧を `開始 << 8 | クラス` の形で返す。"""
    boundaries: list[int] = []
    previous: int | None = None
    for code_point in range(0x110000):
        combining_class = data.combining_classes.get(code_point, 0)
        if combining_class != previous:
            boundaries.append(code_point << 8 | combining_class)
            previous = combining_class
    return boundaries


def decomposition_entries(data: NormalizationData) -> list[tuple[int, int, int]]:
    """コードポイントの昇順に並べた `(文字, 1 文字目, 2 文字目)` の一覧を返す。

    1 文字に分解される場合、2 文字目は 0 である。
    """
    entries: list[tuple[int, int, int]] = []
    for code_point in sorted(data.decompositions):
        mapping = data.decompositions[code_point]
        second = mapping[1] if len(mapping) == 2 else 0
        entries.append((code_point, mapping[0], second))
    return entries


def primary_composite_indices(
    data: NormalizationData, entries: list[tuple[int, int, int]]
) -> list[int]:
    """合成に使う項目の添字を、`(1 文字目, 2 文字目)` の昇順に並べて返す。

    2 文字に分解され、`Full_Composition_Exclusion` に含まれない文字 (一次合成文字) だけを対象にする。
    """
    indices = [
        index
        for index, (code_point, _first, second) in enumerate(entries)
        if second != 0 and code_point not in data.composition_exclusions
    ]
    indices.sort(key=lambda index: (entries[index][1], entries[index][2]))
    pairs = [(entries[index][1], entries[index][2]) for index in indices]
    if len(set(pairs)) != len(pairs):
        raise ValueError("合成の対象に、同じ組が複数あります。")
    if len(entries) > 0xFFFF:
        raise ValueError("分解の項目数が u16 の添字に収まりません。")
    return indices


def format_array(values: list[str]) -> str:
    """Rust の配列の要素を、1 行に `VALUES_PER_LINE` 個ずつ並べる。"""
    lines = []
    for start in range(0, len(values), VALUES_PER_LINE):
        chunk = values[start : start + VALUES_PER_LINE]
        lines.append("    " + " ".join(f"{value}," for value in chunk))
    return "\n".join(lines)


def render(data: NormalizationData) -> str:
    """生成する Rust のソースを返す。"""
    boundaries = combining_class_boundaries(data)
    entries = decomposition_entries(data)
    composites = primary_composite_indices(data, entries)
    max_depth = max(
        decomposition_depth(data, code_point) for code_point in data.decompositions
    )
    packed_entries = [
        code_point << (2 * CODE_POINT_BITS) | first << CODE_POINT_BITS | second
        for code_point, first, second in entries
    ]
    major, minor, patch = UNICODE_VERSION
    sources = ", ".join(f"`{name}`" for name in SOURCE_SHA256)
    return f"""\
//! # Unicode {VERSION_TEXT} の正規化の表
//!
//! `scripts/gen_nfc_tables.py` が {sources} から生成した。手で編集しない。

/// 表の元にした Unicode の版 (メジャー、マイナー、パッチ)。
pub(super) const UNICODE_VERSION: (u8, u8, u8) = ({major}, {minor}, {patch});

/// 正準分解を繰り返し適用する回数の最大値。
#[cfg(feature = "alloc")]
pub(super) const MAX_DECOMPOSITION_DEPTH: usize = {max_depth};

/// 正準結合クラスが変わる位置。
///
/// 各要素は `開始のコードポイント << 8 | 正準結合クラス` で、開始の昇順に並ぶ。
/// クラスは、次の要素の開始の直前まで続く。
#[rustfmt::skip]
pub(super) static COMBINING_CLASS_BOUNDARIES: [u32; {len(boundaries)}] = [
{format_array([f"0x{value:08x}" for value in boundaries])}
];

/// ハングル音節を除く、1 段の正準分解。
///
/// 各要素は `文字 << 42 | 1 文字目 << 21 | 2 文字目` で、文字の昇順に並ぶ。
/// 1 文字に分解される場合、2 文字目は 0 である。
#[rustfmt::skip]
pub(super) static CANONICAL_DECOMPOSITIONS: [u64; {len(packed_entries)}] = [
{format_array([f"0x{value:016x}" for value in packed_entries])}
];

/// 一次合成文字の、[`CANONICAL_DECOMPOSITIONS`] での添字。
///
/// `(1 文字目, 2 文字目)` の昇順に並ぶ。ハングル音節の合成は含まない。
#[rustfmt::skip]
pub(super) static PRIMARY_COMPOSITES: [u16; {len(composites)}] = [
{format_array([str(index) for index in composites])}
];
"""


def main() -> int:
    """引数を解釈し、表を書き出すか照合する。"""
    parser = argparse.ArgumentParser(description="コアの NFC の表を生成する。")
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
        data = load_normalization_data(args.ucd_dir)
        validate(data)
    except (OSError, ValueError) as error:
        # 取得の失敗 (urllib.error.URLError は OSError の派生)、ファイルの欠落、照合と検証の失敗。
        print(f"表の生成に失敗しました: {error}", file=sys.stderr)
        return 1
    rendered = render(data)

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
