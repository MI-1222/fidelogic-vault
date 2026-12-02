#!/usr/bin/env bash
# Wasmバイナリの最適化および静的容量上限の判定スクリプト。
# `profile-lite` (Raw 70,000 B 以下) および `profile-vault` (Raw 225,280 B = 220 KiB 以下) のサイズ超過を機械的に遮断する。
# 上限は、検査用ビルドと本番ビルドの両方に適用する。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"
# shellcheck source=scripts/ci/lib_wasm_build.sh
source "${SCRIPT_DIR}/lib_wasm_build.sh"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
mkdir -p "${TARGET_DIR}"

MAX_LITE_RAW=70000       # 70,000 B
MAX_VAULT_RAW=225280     # 220 KiB
MAX_LITE_WIRE=25600      # 25 KiB
MAX_VAULT_WIRE=71680     # 70 KiB

# 計測の対象。"出力名|プロファイル|ビルド種別|フィーチャー|Raw 上限|Wire 上限" の順。
# `inspection` は `ci-inspection` を有効にした検査用ビルドで、検査用の関数を起点にする逆アセンブル検査の対象。
# `production` は `ci-inspection` を含まない、配布する構成の本番ビルド。
TARGETS=(
  "lite|profile-lite|inspection|profile-lite,ci-inspection|${MAX_LITE_RAW}|${MAX_LITE_WIRE}"
  "vault|profile-vault|inspection|profile-vault,ci-inspection|${MAX_VAULT_RAW}|${MAX_VAULT_WIRE}"
  "lite_prod|profile-lite|production|profile-lite|${MAX_LITE_RAW}|${MAX_LITE_WIRE}"
  "vault_prod|profile-vault|production|${DIST_WASM_FEATURES}|${MAX_VAULT_RAW}|${MAX_VAULT_WIRE}"
)

for target in "${TARGETS[@]}"; do
  IFS='|' read -r name profile kind features _ _ <<< "${target}"
  echo "==> Building fidelogic-wasm (${profile}, ${kind})..."
  # 構成ごとに出力先を分け、成果物の上書きを防ぐ。
  build_wasm "${REPO_ROOT}" "${features}" "${TARGET_DIR}/${name}_build"
  optimize_wasm "${TARGET_DIR}/${name}_build/wasm32-unknown-unknown/release/fidelogic_wasm.wasm" \
    "${TARGET_DIR}/fidelogic_${name}_opt.wasm"
done

# ファイルサイズの取得関数。
get_file_size() {
  local file_path="$1"
  if [[ "${OSTYPE:-}" == "darwin"* ]]; then
    stat -f%z "${file_path}"
  else
    stat -c%s "${file_path}"
  fi
}

if ! command -v brotli >/dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では 'brotli' が必須です。" >&2
    exit 1
  fi
  echo "Warning: 'brotli' が見つかりません。Wire容量ゲートの判定をスキップします。" >&2
fi

TABLE_ROWS=()
SUMMARY_ROWS=()
FAILED=0

for target in "${TARGETS[@]}"; do
  IFS='|' read -r name profile kind _ max_raw max_wire <<< "${target}"
  opt_bin="${TARGET_DIR}/fidelogic_${name}_opt.wasm"

  raw_size=$(get_file_size "${opt_bin}")
  raw_status="PASS"
  if [ "${raw_size}" -ge "${max_raw}" ]; then
    raw_status="FAIL"
    FAILED=1
  fi

  # Brotli圧縮サイズの取得。
  wire_size="N/A"
  wire_status="SKIP"
  if command -v brotli >/dev/null 2>&1; then
    brotli -q 11 -c "${opt_bin}" > "${opt_bin}.br"
    wire_size=$(get_file_size "${opt_bin}.br")
    wire_status="PASS"
    if [ "${wire_size}" -ge "${max_wire}" ]; then
      wire_status="FAIL"
      FAILED=1
    fi
  fi

  TABLE_ROWS+=("$(printf "%-15s | %-10s | %8d B | %8d B | %-6s | %8s B | %8d B | %-6s" \
    "${profile}" "${kind}" "${raw_size}" "${max_raw}" "${raw_status}" \
    "${wire_size}" "${max_wire}" "${wire_status}")")
  SUMMARY_ROWS+=("| **${profile}** | ${kind} | ${raw_size} bytes | < ${max_raw} bytes | ${raw_status} | ${wire_size} bytes | < ${max_wire} bytes | ${wire_status} |")
done

echo ""
echo "============================== Wasm Binary Size Report =============================="
printf "%-15s | %-10s | %-10s | %-10s | %-6s | %-10s | %-10s | %-6s\n" \
  "Profile" "Build" "Raw Size" "Raw Limit" "Raw" "Wire Size" "Wire Limit" "Wire"
printf -- "-------------------------------------------------------------------------------------\n"
printf "%s\n" "${TABLE_ROWS[@]}"
echo "====================================================================================="
echo ""

# GitHub Actions Step Summary の出力。
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Wasm Binary Size Gate Results"
    echo ""
    echo "| Profile | Build | Raw Size | Raw Limit | Raw Status | Wire (Brotli) | Wire Limit | Wire Status |"
    echo "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
    printf "%s\n" "${SUMMARY_ROWS[@]}"
    echo ""
  } >> "${GITHUB_STEP_SUMMARY}"
fi

# 失敗時の診断出力およびプロセス終了。
if [ "${FAILED}" -ne 0 ]; then
  echo "Error: Wasmバイナリサイズが規定の上限値を超過しました。" >&2
  if command -v cargo-bloat >/dev/null 2>&1; then
    echo "==> Symbol breakdown via cargo-bloat:"
    cargo bloat --target wasm32-unknown-unknown --release -p fidelogic-wasm -n 20 || true
  fi
  exit 1
fi

echo "==> [SUCCESS] All Wasm size gate constraints satisfied."
