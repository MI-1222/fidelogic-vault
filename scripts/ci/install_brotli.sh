#!/usr/bin/env bash
# CI向けに、版を固定したBrotliのコマンドをソースからビルドして導入するスクリプト。
# Brotliの版はサイズゲートのWireサイズの値に影響する。公式の配布物にLinux向けのバイナリが無いため、
# 版のタグが指すコミットを指定して取得する。取得した内容は、コミットのハッシュでgitが照合する。
# 対象はLinuxのGitHub Actionsランナー (`git`、`cmake`、Cのコンパイラを使う)。後続のステップ向けに `GITHUB_PATH` へ追記する。
set -euo pipefail

# 版を上げる場合は、コミットも併せて更新し、サイズゲートのWireサイズの変化を確認すること。
BROTLI_VERSION="1.2.0"
BROTLI_COMMIT="028fb5a23661f123017c060daa546b55cf4bde29"

if [ -z "${GITHUB_PATH:-}" ] || [ -z "${RUNNER_TEMP:-}" ]; then
  echo "Error: GitHub Actions以外では実行できません (GITHUB_PATH と RUNNER_TEMP が必要です)。" >&2
  exit 1
fi

INSTALL_DIR="$(mktemp -d "${RUNNER_TEMP}/brotli.XXXXXX")"
SOURCE_DIR="${INSTALL_DIR}/source"
BUILD_DIR="${INSTALL_DIR}/build"

echo "==> Fetching Brotli ${BROTLI_VERSION} (${BROTLI_COMMIT})..."
git init --quiet "${SOURCE_DIR}"
git -C "${SOURCE_DIR}" -c protocol.version=2 fetch --quiet --depth 1 \
  https://github.com/google/brotli.git "${BROTLI_COMMIT}"
git -C "${SOURCE_DIR}" checkout --quiet --detach FETCH_HEAD
if [ "$(git -C "${SOURCE_DIR}" rev-parse HEAD)" != "${BROTLI_COMMIT}" ]; then
  echo "Error: 取得したコミットが指定と一致しないため、Brotliの導入に失敗しました。" >&2
  exit 1
fi

echo "==> Building Brotli..."
# 共有ライブラリを使わず、実行ファイルだけで動くようにする。
cmake -S "${SOURCE_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
  >/dev/null
cmake --build "${BUILD_DIR}" --target brotli --parallel >/dev/null

# ビルドした実行ファイルがランナー上で起動することと、版の確認。
INSTALLED="$("${BUILD_DIR}/brotli" --version)"
if [ "${INSTALLED}" != "brotli ${BROTLI_VERSION}" ]; then
  echo "Error: 版が ${BROTLI_VERSION} でないため、Brotliの導入に失敗しました (${INSTALLED})。" >&2
  exit 1
fi
echo "${INSTALLED}"
echo "${BUILD_DIR}" >> "${GITHUB_PATH}"

echo "==> [SUCCESS] Pinned Brotli installed."
