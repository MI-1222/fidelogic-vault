#!/usr/bin/env bash
# CI向けに、版を固定したBinaryen、wabt、wasm-toolsを導入するスクリプト。
# 公式リリースの配布物を取得し、SHA-256が一致した場合にだけ展開する。
# 対象はLinux (x86_64) のGitHub Actionsランナー。後続のステップ向けに `GITHUB_PATH` へ追記する。
set -euo pipefail

# 版を上げる場合は、SHA-256も併せて更新し、Wasm の各検査と命令セットの検査の結果を確認すること。
BINARYEN_VERSION="133"
BINARYEN_SHA256="2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489"
WABT_VERSION="1.0.42"
WABT_SHA256="84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131"
WASM_TOOLS_VERSION="1.263.0"
WASM_TOOLS_SHA256="21c036c1740a0552124c79c6e2170cb61c5b016005671a6d5bc06cf642165431"

if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "Error: このスクリプトはLinux (x86_64) 専用です。" >&2
  exit 1
fi

if [ -z "${GITHUB_PATH:-}" ] || [ -z "${RUNNER_TEMP:-}" ]; then
  echo "Error: GitHub Actions以外では実行できません (GITHUB_PATH と RUNNER_TEMP が必要です)。" >&2
  exit 1
fi

INSTALL_DIR="$(mktemp -d "${RUNNER_TEMP}/wasm-tools.XXXXXX")"
GITHUB_RELEASES="https://github.com"

# 配布物を取得し、SHA-256の一致を確認してから展開する。
fetch_and_extract() {
  local url="$1"
  local expected_sha256="$2"
  local archive="${INSTALL_DIR}/${url##*/}"

  echo "==> Downloading ${url}..."
  # 配信側の一時的な失敗 (HTTP 618 など) も再試行する。取得物は次の行の SHA-256 で照合するため、再試行で別の内容を受け入れることはない。
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --retry-all-errors \
    --output "${archive}" "${url}"
  echo "${expected_sha256}  ${archive}" | sha256sum --check --strict -
  tar -xzf "${archive}" -C "${INSTALL_DIR}"
}

fetch_and_extract \
  "${GITHUB_RELEASES}/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/binaryen-version_${BINARYEN_VERSION}-x86_64-linux.tar.gz" \
  "${BINARYEN_SHA256}"
fetch_and_extract \
  "${GITHUB_RELEASES}/WebAssembly/wabt/releases/download/${WABT_VERSION}/wabt-${WABT_VERSION}-linux-x64.tar.gz" \
  "${WABT_SHA256}"
fetch_and_extract \
  "${GITHUB_RELEASES}/bytecodealliance/wasm-tools/releases/download/v${WASM_TOOLS_VERSION}/wasm-tools-${WASM_TOOLS_VERSION}-x86_64-linux.tar.gz" \
  "${WASM_TOOLS_SHA256}"

BIN_DIRS=(
  "${INSTALL_DIR}/binaryen-version_${BINARYEN_VERSION}/bin"
  "${INSTALL_DIR}/wabt-${WABT_VERSION}/bin"
  "${INSTALL_DIR}/wasm-tools-${WASM_TOOLS_VERSION}-x86_64-linux"
)
for bin_dir in "${BIN_DIRS[@]}"; do
  echo "${bin_dir}" >> "${GITHUB_PATH}"
done

# 展開した実行ファイルがランナー上で起動することと、版の記録。
"${BIN_DIRS[0]}/wasm-opt" --version
"${BIN_DIRS[1]}/wasm2wat" --version
"${BIN_DIRS[2]}/wasm-tools" --version

echo "==> [SUCCESS] Pinned Wasm tools installed."
