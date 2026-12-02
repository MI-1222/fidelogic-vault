#!/usr/bin/env bash
# 本番ビルドのWasmのエクスポートとインポートが、許可リストと完全に一致することを判定するスクリプト。
# `wasm2wat` で逆アセンブルし、`ci-inspection` を含まない最適化後のバイナリを検査する。
# 許可リストに無い項目 (検査用の関数、鍵をホストと受け渡す関数、生成されたシンボルなど) があるか、
# 許可リストの項目が欠けていれば失敗する。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
LITE_WASM="${TARGET_DIR}/fidelogic_lite_prod_opt.wasm"
VAULT_WASM="${TARGET_DIR}/fidelogic_vault_prod_opt.wasm"

# 許可リスト。1行に "種類 名前" を書く。インポートの名前は "モジュール.名前" の形式。
# 項目の追加はホストとの境界を広げる変更にあたる。
# DEK、KEK、秘密鍵、鍵導出と鍵共有の出力は、ホストと受け渡さないことが、項目の追加の条件になる。
# パスワード、リカバリーコード、秘密のフィールドの値の受け渡しは、許可済みのエクスポートに限る。
LITE_EXPORTS="
func fidelogic_wasm_abi_version
func fidelogic_wasm_header_parse
func fidelogic_wasm_status
memory memory
"

LITE_IMPORTS=""

VAULT_EXPORTS="
func fidelogic_wasm_abi_version
func fidelogic_wasm_alloc
func fidelogic_wasm_dealloc
func fidelogic_wasm_header_parse
func fidelogic_wasm_status
func fidelogic_wasm_vault_add_prf_slot
func fidelogic_wasm_vault_change_password
func fidelogic_wasm_vault_create
func fidelogic_wasm_vault_delete_entry
func fidelogic_wasm_vault_deserialize
func fidelogic_wasm_vault_destroy
func fidelogic_wasm_vault_elapse
func fidelogic_wasm_vault_get_secret_field
func fidelogic_wasm_vault_is_unlocked
func fidelogic_wasm_vault_list_entries
func fidelogic_wasm_vault_lock
func fidelogic_wasm_vault_lock_all
func fidelogic_wasm_vault_open
func fidelogic_wasm_vault_prf_salt
func fidelogic_wasm_vault_reauth_password
func fidelogic_wasm_vault_reauth_recovery_code
func fidelogic_wasm_vault_remove_prf_slot
func fidelogic_wasm_vault_seal
func fidelogic_wasm_vault_set_timing
func fidelogic_wasm_vault_unlock_password
func fidelogic_wasm_vault_unlock_prf
func fidelogic_wasm_vault_unlock_recovery_code
func fidelogic_wasm_vault_upsert_entry
memory memory
"

VAULT_IMPORTS="
func env.fidelogic_host_random
"

# ビルド成果物が存在しない場合は先にサイズゲートスクリプトでビルドを実行。
if [ ! -f "${LITE_WASM}" ] || [ ! -f "${VAULT_WASM}" ]; then
  echo "==> Building target Wasm binaries via check_wasm_size.sh..."
  "${SCRIPT_DIR}/check_wasm_size.sh"
fi

if ! command -v wasm2wat >/dev/null 2>&1; then
  echo "Warning: 'wasm2wat' (wabt) が見つかりません。環境にwabtをインストールしてください。" >&2
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では wasm2wat が必須です。" >&2
    exit 1
  else
    echo "Skipping Wasm export inspection on local environment without wabt."
    exit 0
  fi
fi

FAILED=0

# 空行を除き、比較できる順序に並べ替える。
normalize_list() {
  sed '/^[[:space:]]*$/d' | LC_ALL=C sort
}

# WATから、指定した区画の項目を "種類 名前" の形式で取り出す。
# 解析できない行を見落とすと検査をすり抜けるため、区画の行数と取り出した件数の不一致は失敗とする。
extract_items() {
  local wat_file="$1"
  local section="$2"
  local pattern items line_count item_count

  case "${section}" in
    export) pattern='s/^[[:space:]]*\(export "([^"]*)" \(([a-z]+)[ )].*$/\2 \1/p' ;;
    import) pattern='s/^[[:space:]]*\(import "([^"]*)" "([^"]*)" \(([a-z]+)[ )].*$/\3 \1.\2/p' ;;
  esac

  items="$(sed -nE "${pattern}" "${wat_file}")"
  # `grep -c` は一致が無いと終了コード 1 を返す。
  line_count="$(grep -cE "^[[:space:]]*\(${section} " "${wat_file}" || true)"
  item_count="$(printf '%s\n' "${items}" | normalize_list | wc -l | tr -d '[:space:]')"

  if [ "${line_count}" -ne "${item_count}" ]; then
    echo "Error: ${wat_file} の ${section} の解析に失敗しました (${line_count} 行中 ${item_count} 件)。" >&2
    return 1
  fi
  printf '%s\n' "${items}"
}

compare_items() {
  local profile_name="$1"
  local section="$2"
  local wat_file="$3"
  local allowed="$4"
  local expected actual

  actual="$(extract_items "${wat_file}" "${section}" | normalize_list)"
  expected="$(printf '%s\n' "${allowed}" | normalize_list)"

  if [ "${expected}" = "${actual}" ]; then
    echo "==> [${profile_name}] [SUCCESS] Verified ${section}s match the allowlist."
  else
    echo "Error: [${profile_name}] 本番ビルドの ${section} が許可リストと一致しません。" >&2
    echo "('<' は許可リストだけ、'>' はバイナリだけにある項目)" >&2
    # 片方の一覧が空の場合に出る空行の差分は、項目ではないため除く。
    { diff <(printf '%s\n' "${expected}") <(printf '%s\n' "${actual}") || true; } | sed '/^[<>] $/d' >&2
    FAILED=1
  fi
}

inspect_wasm() {
  local wasm_file="$1"
  local profile_name="$2"
  local allowed_exports="$3"
  local allowed_imports="$4"
  local wat_file="${wasm_file%.wasm}.wat"

  echo "==> [${profile_name}] Disassembling Wasm to WAT via wasm2wat..."
  wasm2wat "${wasm_file}" -o "${wat_file}"

  compare_items "${profile_name}" "export" "${wat_file}" "${allowed_exports}"
  compare_items "${profile_name}" "import" "${wat_file}" "${allowed_imports}"
}

inspect_wasm "${LITE_WASM}" "profile-lite" "${LITE_EXPORTS}" "${LITE_IMPORTS}"
inspect_wasm "${VAULT_WASM}" "profile-vault" "${VAULT_EXPORTS}" "${VAULT_IMPORTS}"

STATUS="PASS"
if [ "${FAILED}" -ne 0 ]; then
  STATUS="FAIL"
fi

# GitHub Actions Step Summary の出力。
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Wasm Production Export Allowlist"
    echo ""
    echo "| Profile | Target | Status |"
    echo "| :--- | :--- | :--- |"
    echo "| \`profile-lite\`, \`profile-vault\` | Exports and imports of production builds | **${STATUS}** |"
    echo ""
  } >> "${GITHUB_STEP_SUMMARY}"
fi

if [ "${FAILED}" -ne 0 ]; then
  exit 1
fi

echo ""
echo "==> [SUCCESS] Production Wasm exports and imports match the allowlists."
