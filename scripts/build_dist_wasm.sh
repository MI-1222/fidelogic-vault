#!/usr/bin/env bash
# 配布する `vault.wasm` を作り、SHA-256を出力する。
#
# 使い方: `./scripts/build_dist_wasm.sh <出力先のディレクトリ>`
#
# 成果物はOSとCPUアーキテクチャで変わるため、基準の成果物は `scripts/docker_build_dist.sh` で作る。
# ビルドの中間生成物は `CARGO_TARGET_DIR` (省略時は `target/`) の下に置く。
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <output-dir>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/ci/lib_wasm_build.sh
source "${SCRIPT_DIR}/ci/lib_wasm_build.sh"

if ! command -v wasm-opt >/dev/null 2>&1; then
  echo "Error: 'wasm-opt' が無いため、配布物のビルドに失敗しました。" >&2
  exit 1
fi

# 相対パスは呼び出し元のディレクトリを起点にする。
mkdir -p "$1"
OUT_DIR="$(cd "$1" && pwd)"
TARGET_DIR="$(absolute_path "${CARGO_TARGET_DIR:-${REPO_ROOT}/target}")/wasm-size/vault_prod_build"
OUTPUT="${OUT_DIR}/vault.wasm"

build_wasm "${REPO_ROOT}" "${DIST_WASM_FEATURES}" "${TARGET_DIR}"
optimize_wasm "${TARGET_DIR}/wasm32-unknown-unknown/release/fidelogic_wasm.wasm" "${OUTPUT}"
assert_no_host_paths "${OUTPUT}" "${REPO_ROOT}" "${TARGET_DIR}"

echo "$(sha256_of "${OUTPUT}")  vault.wasm"
