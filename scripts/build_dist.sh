#!/usr/bin/env bash
# 配布する `vault.wasm` と、`packages/vault` のnpmパッケージ (tarball) を作る。
#
# 使い方: `./scripts/build_dist.sh <出力先のディレクトリ>`
#
# 成果物はOSとCPUアーキテクチャで変わるため、基準の成果物は `scripts/docker_build_dist.sh` で作る。
# パッケージは一時ディレクトリへ複製して組み立てるため、作業ツリーの `node_modules` と `dist` は使わない。
# クレートとnpmの依存の取得にネットワークを使う。
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <output-dir>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/ci/lib_wasm_build.sh
source "${SCRIPT_DIR}/ci/lib_wasm_build.sh"

for tool in node npm; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "Error: '${tool}' が無いため、配布物のビルドに失敗しました。" >&2
    exit 1
  fi
done

# tarballに記録するファイルの権限を、実行する環境の `umask` に依存させない。
umask 022

mkdir -p "$1"
OUT_DIR="$(cd "$1" && pwd)"

"${SCRIPT_DIR}/build_dist_wasm.sh" "${OUT_DIR}"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fidelogic-dist.XXXXXX")"

# 一時ディレクトリの後始末。`trash` がある環境では、復元できる形で削除する。
cleanup() {
  if command -v trash >/dev/null 2>&1; then
    trash "${WORK_DIR}"
  else
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

PACKAGE_COPY="${WORK_DIR}/packages/vault"
mkdir -p "${PACKAGE_COPY}"
for item in package.json package-lock.json .npmrc tsconfig.json tsconfig.build.json \
  THIRD_PARTY_LICENSES.txt src scripts; do
  cp -R "${REPO_ROOT}/packages/vault/${item}" "${PACKAGE_COPY}/${item}"
done
# 組み立てのスクリプトは、2つ上のディレクトリの `LICENSE` を同梱する。
if [ -f "${REPO_ROOT}/LICENSE" ]; then
  cp "${REPO_ROOT}/LICENSE" "${WORK_DIR}/LICENSE"
fi

(
  cd "${PACKAGE_COPY}"
  npm ci --ignore-scripts --no-audit --no-fund
  node scripts/build.ts --wasm "${OUT_DIR}/vault.wasm"
  npm pack --ignore-scripts --pack-destination "${OUT_DIR}" >/dev/null
)

echo "==> SHA-256"
for artifact in "${OUT_DIR}/vault.wasm" "${OUT_DIR}"/fidelogic-vault-*.tgz; do
  echo "$(sha256_of "${artifact}")  ${artifact##*/}"
done
