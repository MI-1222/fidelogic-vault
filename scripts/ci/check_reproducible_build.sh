#!/usr/bin/env bash
# 配布する本番ビルドのWasmが、チェックアウト先と `CARGO_HOME` を変えても再現できることの検査。
#
# このリポジトリでのビルドと、一時ディレクトリへ複製したソースを空の `CARGO_HOME` でビルドしたものを比べる。
# 次のいずれかで失敗する。
#   - 2つの最適化後のバイナリが一致しない。
#   - どちらかのバイナリに、ビルドした環境の絶対パスが残っている。
#   - サイズゲートの本番ビルドの成果物があり、このリポジトリでのビルドと一致しない。
# 確かめるのは、同じOSとCPUアーキテクチャの中での一致である。
# クレートの取得にネットワークを使う。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"
# shellcheck source=scripts/ci/lib_wasm_build.sh
source "${SCRIPT_DIR}/lib_wasm_build.sh"

for tool in cargo git wasm-opt; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Error: '${tool}' が無いため、再現性の検査に失敗しました。" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fidelogic-repro.XXXXXX")"
# シンボリックリンクを解いた表記にそろえ、置き換えの指定とコンパイラが使うパスを一致させる。
WORK_DIR="$(cd "${WORK_DIR}" && pwd -P)"

# 一時ディレクトリの後始末。`trash` がある環境では、復元できる形で削除する。
cleanup() {
  if command -v trash >/dev/null 2>&1; then
    trash "${WORK_DIR}"
  else
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

# 指定のリポジトリを本番の構成でビルドして最適化し、絶対パスが残っていないことを確かめる。
build_dist() { # <リポジトリ> <出力するWasm>
  local repo_root="$1" output="$2"
  local target_dir="${repo_root}/target/wasm-size/vault_prod_build"
  build_wasm "${repo_root}" "${DIST_WASM_FEATURES}" "${target_dir}"
  optimize_wasm "${target_dir}/wasm32-unknown-unknown/release/fidelogic_wasm.wasm" "${output}"
  assert_no_host_paths "${output}" "${repo_root}" "${target_dir}"
}

echo "==> Building in this repository..."
build_dist "${REPO_ROOT}" "${WORK_DIR}/original.wasm"

# 追跡中のファイルと、無視されていない未追跡のファイルを、作業ツリーの内容で複製する。
COPY_DIR="${WORK_DIR}/relocated/checkout"
mkdir -p "${COPY_DIR}"
git ls-files -z --cached --others --exclude-standard |
  tar --null -T - -cf - |
  tar -xf - -C "${COPY_DIR}"

echo "==> Building a relocated copy with an empty CARGO_HOME..."
(
  export CARGO_HOME="${WORK_DIR}/cargo-home"
  build_dist "${COPY_DIR}" "${WORK_DIR}/relocated.wasm"
)

ORIGINAL_HASH="$(sha256_of "${WORK_DIR}/original.wasm")"
RELOCATED_HASH="$(sha256_of "${WORK_DIR}/relocated.wasm")"
echo "このリポジトリ: ${ORIGINAL_HASH}"
echo "複製した場所  : ${RELOCATED_HASH}"

if [ "${ORIGINAL_HASH}" != "${RELOCATED_HASH}" ]; then
  echo "Error: 場所を変えたビルドの成果物が一致しないため失敗しました。" >&2
  exit 1
fi

# サイズゲートが作る本番ビルド (サイズとエクスポートの検査の対象) と、配布するビルドが同じバイナリであることの確認。
# 逆アセンブル検査は、このビルドと、検査用の関数を加えた別のビルドの両方を対象にする。
GATE_WASM="${REPO_ROOT}/target/wasm-size/fidelogic_vault_prod_opt.wasm"
if [ -f "${GATE_WASM}" ] && [ "$(sha256_of "${GATE_WASM}")" != "${ORIGINAL_HASH}" ]; then
  echo "Error: サイズゲートの本番ビルドと一致しないため失敗しました。check_wasm_size.sh を実行し直してください。" >&2
  exit 1
fi

echo "==> [SUCCESS] Wasmの再現可能なビルドの検査に成功。"
