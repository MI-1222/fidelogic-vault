#!/usr/bin/env bash
# 最適化済みWasmバイナリが、許可した命令セットの範囲に収まることを判定するスクリプト。
# `wasm-tools validate` で、MVPと許可した拡張だけを有効にして検証する。
# 許可していない拡張 (`v128.*` などのSIMD、参照型、複数値など) の命令があれば失敗する。
# 対象は検査用ビルド (`*_opt.wasm`) と、`ci-inspection` を含まない本番ビルド (`*_prod_opt.wasm`) である。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
LITE_WASM="${TARGET_DIR}/fidelogic_lite_opt.wasm"
VAULT_WASM="${TARGET_DIR}/fidelogic_vault_opt.wasm"
LITE_PROD_WASM="${TARGET_DIR}/fidelogic_lite_prod_opt.wasm"
VAULT_PROD_WASM="${TARGET_DIR}/fidelogic_vault_prod_opt.wasm"

# 許可する命令セット。MVPに、現在のバイナリが必要とする拡張だけを加えたもの。
# 拡張の追加は検査の緩和にあたる。追加の条件は、命令の出どころと、逆アセンブル検査への影響が確かめられていることである。
ALLOWED_FEATURES="mvp,sign-extension,bulk-memory"

# ビルド成果物が存在しない場合は先にサイズゲートスクリプトでビルドを実行。
if [ ! -f "${LITE_WASM}" ] || [ ! -f "${VAULT_WASM}" ] || [ ! -f "${LITE_PROD_WASM}" ] || [ ! -f "${VAULT_PROD_WASM}" ]; then
  echo "==> Building target Wasm binaries via check_wasm_size.sh..."
  "${SCRIPT_DIR}/check_wasm_size.sh"
fi

if ! command -v wasm-tools >/dev/null 2>&1; then
  echo "Warning: 'wasm-tools' が見つかりません。環境にwasm-toolsをインストールしてください。" >&2
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では wasm-tools が必須です。" >&2
    exit 1
  else
    echo "Skipping Wasm feature inspection on local environment without wasm-tools."
    exit 0
  fi
fi

FAILED=0

validate_wasm() {
  local wasm_file="$1"
  local profile_name="$2"

  echo "==> [${profile_name}] Validating Wasm features (allowed: ${ALLOWED_FEATURES})..."
  if wasm-tools validate --features="${ALLOWED_FEATURES}" "${wasm_file}"; then
    echo "==> [${profile_name}] [SUCCESS] Verified no instructions outside the allowed features."
  else
    echo "Error: [${profile_name}] 許可していない拡張の命令が含まれているか、バイナリが不正です。" >&2
    FAILED=1
  fi
}

validate_wasm "${LITE_WASM}" "profile-lite"
validate_wasm "${VAULT_WASM}" "profile-vault"
validate_wasm "${LITE_PROD_WASM}" "profile-lite (production)"
validate_wasm "${VAULT_PROD_WASM}" "profile-vault (production)"

if [ "${FAILED}" -ne 0 ]; then
  exit 1
fi

echo ""
echo "==> [SUCCESS] All target Wasm binaries (inspection and production builds) stay within the allowed Wasm features."
