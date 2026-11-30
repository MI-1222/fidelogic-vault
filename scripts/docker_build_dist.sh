#!/usr/bin/env bash
# 配布する `vault.wasm` とnpmパッケージを、基準の環境 (linux/amd64) のコンテナで作る。
#
# 使い方: `./scripts/docker_build_dist.sh [出力先のディレクトリ]` (省略時は `dist/`)
#
# 作業ツリーを読み取り専用でコンテナに渡す。クレートとnpmの依存の取得にネットワークを使う。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_NAME="fidelogic-dist-builder"

mkdir -p "${1:-${REPO_ROOT}/dist}"
OUT_DIR="$(cd "${1:-${REPO_ROOT}/dist}" && pwd)"

if [ -n "$(git -C "${REPO_ROOT}" status --porcelain)" ]; then
  echo "Warning: 未コミットの変更があります。成果物は、コミットだけから作ったものと一致しない可能性があります。" >&2
fi

echo "==> Building Docker image for the distribution build..."
docker build --platform linux/amd64 -f "${REPO_ROOT}/Dockerfile.dist" -t "${IMAGE_NAME}" \
  "${REPO_ROOT}/scripts/ci"

echo "==> Building the distribution in the container..."
docker run --rm --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  --env CARGO_TARGET_DIR=/tmp/target \
  --volume "${REPO_ROOT}:/work:ro" \
  --volume "${OUT_DIR}:/out" \
  "${IMAGE_NAME}"

echo "==> [SUCCESS] ${OUT_DIR}"
