#!/usr/bin/env bash
# 最適化済みWasmバイナリに対する Zeroize / Dead Store Elimination (DSE) 抑止静的検査スクリプト。
# `wasm2wat` を用いて逆アセンブルし、
# `fidelogic_wasm_zeroize_test` 関数のブロック内部およびその呼び出し先において、
# ストア命令 (`i32.store8`、`i32.store16`、`i32.store`、`i64.store`、`memory.fill`) およびゼロクリア処理がコンパイラ最適化で
# 除去されていないかを関数スコープ限定で機械的に検証する。
# 秘密を扱う本番のエクスポートは、同関数が直接呼ぶ消去の関数を起点に、
# 消去する長さを指定した呼び出し、または消去の関数への到達も検証する。
# 配布する本番ビルド (`profile-vault`) にも、同じ対象の判定を掛ける。
# 本番に `fidelogic_wasm_zeroize_test` は無いため、消去の関数は `fidelogic_wasm_dealloc` の呼び出し先から特定する。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
LITE_WASM="${TARGET_DIR}/fidelogic_lite_opt.wasm"
VAULT_WASM="${TARGET_DIR}/fidelogic_vault_opt.wasm"
VAULT_PROD_WASM="${TARGET_DIR}/fidelogic_vault_prod_opt.wasm"

# ビルド成果物が存在しない場合は先にサイズゲートスクリプトでビルドを実行。
if [ ! -f "${LITE_WASM}" ] || [ ! -f "${VAULT_WASM}" ] || [ ! -f "${VAULT_PROD_WASM}" ]; then
  echo "==> Building target Wasm binaries via check_wasm_size.sh..."
  "${SCRIPT_DIR}/check_wasm_size.sh"
fi

if ! command -v wasm2wat >/dev/null 2>&1; then
  echo "Warning: 'wasm2wat' (wabt) が見つかりません。環境にwabtをインストールしてください。" >&2
  # CI環境では必須だが、ローカル端末で未インストールの場合はガイダンスを出してスキップまたは警告。
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では wasm2wat が必須です。" >&2
    exit 1
  else
    echo "Skipping zeroize WAT inspection on local environment without wabt."
    exit 0
  fi
fi

TARGET_SYMBOL="fidelogic_wasm_zeroize_test"

inspect_wat() {
  local wasm_file="$1"
  local wat_file="$2"
  local profile_name="$3"

  echo "==> [${profile_name}] Disassembling Wasm to WAT via wasm2wat..."
  wasm2wat "${wasm_file}" -o "${wat_file}"

  echo "==> [${profile_name}] Inspecting WAT for zeroize instructions and DSE prevention in ${TARGET_SYMBOL}..."

  python3 - "${wat_file}" "${TARGET_SYMBOL}" "${profile_name}" <<'EOF'
import re
import sys
from collections import deque

wat_path, target_sym, profile = sys.argv[1:4]

with open(wat_path, "r", encoding="utf-8") as f:
    content = f.read()

# 1. エクスポートシンボルを収集.
export_re = re.compile(r'\(export\s+"([^"]+)"\s+\(func\s+(?:\$)?([0-9a-zA-Z_.]+)\)\)')
exports = {m.group(1): m.group(2) for m in export_re.finditer(content)}

def resolve_export(sym):
    if sym in exports:
        return exports[sym]
    named_func_pattern = r'\(func\s+\$' + re.escape(sym) + r'\b'
    if re.search(named_func_pattern, content):
        return sym
    return None

func_id = resolve_export(target_sym)
if not func_id:
    print(f"Error: [{profile}] WAT内にエクスポートシンボル '{target_sym}' が見つかりません。", file=sys.stderr)
    sys.exit(1)

# 2. 関数本体ブロックをパース.
lines = content.splitlines()
funcs = {}
current_func_id = None
current_func_lines = []
current_start_line = 0
paren_depth = 0
in_func = False

func_start_re = re.compile(r'^\s*\(func(?:\s+(?:\(;(\d+);\)|\$([0-9a-zA-Z_.]+)))?')

for idx, line in enumerate(lines, start=1):
    if not in_func:
        m = func_start_re.match(line)
        if m:
            in_func = True
            current_start_line = idx
            current_func_lines = [line]
            paren_depth = line.count('(') - line.count(')')
            fid = m.group(1) or m.group(2)
            if not fid:
                fid = str(len(funcs))
            current_func_id = fid
            if paren_depth <= 0:
                funcs[current_func_id] = (current_start_line, current_func_lines)
                in_func = False
    else:
        current_func_lines.append(line)
        paren_depth += line.count('(') - line.count(')')
        if paren_depth <= 0:
            funcs[current_func_id] = (current_start_line, current_func_lines)
            in_func = False

if func_id not in funcs:
    print(f"Error: [{profile}] 関数 '{target_sym}' (id: {func_id}) の定義ブロックが見つかりませんでした。", file=sys.stderr)
    sys.exit(1)

# 3. 関数スコープ内のメモリ消去ストア命令(i32.store8, i32.store, memory.fill等)の検出.
store_pattern = re.compile(r'\b(i32\.store8|i32\.store16|i32\.store|i64\.store|memory\.fill)\b')
call_pattern = re.compile(r'\bcall\s+(?:\$)?([0-9a-zA-Z_.]+)\b')

def trace_reachable(root_id):
    visited = set()
    queue = deque([root_id])
    matched_stores = []
    call_chain = []
    while queue:
        curr_id = queue.popleft()
        if curr_id in visited:
            continue
        visited.add(curr_id)
        call_chain.append(curr_id)
        if curr_id not in funcs:
            continue
        start_line, f_lines = funcs[curr_id]
        for rel_idx, line in enumerate(f_lines):
            abs_line = start_line + rel_idx
            m_store = store_pattern.search(line)
            if m_store:
                matched_stores.append((curr_id, abs_line, line.strip(), m_store.group(1)))
            for m_call in call_pattern.finditer(line):
                callee_id = m_call.group(1)
                if callee_id not in visited:
                    queue.append(callee_id)
    return call_chain, matched_stores

call_chain, matched_stores = trace_reachable(func_id)

if not matched_stores:
    print(f"Error: [{profile}] '{target_sym}' のスコープ内(呼び出しチェーン: {' -> '.join(call_chain)})にストア命令(i32.store8 / i32.store / memory.fill)が検出されませんでした！", file=sys.stderr)
    print("コンパイラの最適化 (Dead Store Elimination) によりゼロクリア処理が消去された可能性があります。", file=sys.stderr)
    sys.exit(1)

# zeroize ゼロクリアストア関数群(i32.const 0 に続く i32.store8 ループ、または memory.fill によるゼロ埋め)を抽出.
zero_loop_funcs = set()
for fid, (_, f_lines) in funcs.items():
    body = "\n".join(f_lines)
    if ("loop" in body and re.search(r'i32\.const\s+0\s*\n\s*i32\.store8\b', body)) or re.search(r'i32\.const\s+0\s*\n[^\n]*\n\s*memory\.fill\b', body):
        zero_loop_funcs.add(fid)

target_callees = set(call_chain) - {func_id}
if not (target_callees & zero_loop_funcs):
    print(f"Error: [{profile}] '{target_sym}' の呼び出し先にゼロクリアストア命令を特定できませんでした。", file=sys.stderr)
    sys.exit(1)

print(f"==> [{profile}] [SUCCESS] Verified zeroize stores preserved in '{target_sym}' scope (call chain: {' -> '.join(call_chain)}):")
for fid, line_no, code, inst in matched_stores:
    print(f"  Line {line_no} in func {fid}: [{inst}] -> {code}")

# 4. 検査用ビルドの暗号・鍵導出のエクスポート関数 (x25519_dh、vault_encrypt、vault_decrypt、kdf_derive_key は検査用ビルドだけにある) からの、
# ゼロ消去処理への到達の検証(DSE/DCE バイパス防止).
# 到達先は、実際のゼロ消去処理(zero_loop_funcs)に限る。この判定は消去でない命令列にも一致しうるため、正確な確認は次の節で行う.
inspection_only_symbols = ["fidelogic_wasm_x25519_dh"]
if profile == "profile-vault":
    inspection_only_symbols.extend([
        "fidelogic_wasm_vault_encrypt",
        "fidelogic_wasm_vault_decrypt",
        "fidelogic_wasm_kdf_derive_key",
    ])

for inspection_sym in inspection_only_symbols:
    inspection_fid = resolve_export(inspection_sym)
    if not inspection_fid:
        print(f"Error: [{profile}] 検査用ビルドのシンボル '{inspection_sym}' が WAT 内に見つかりません。", file=sys.stderr)
        sys.exit(1)
    inspection_chain, _ = trace_reachable(inspection_fid)
    reached = sorted(set(inspection_chain) & zero_loop_funcs)
    if not reached:
        print(f"Error: [{profile}] 検査用ビルドの関数 '{inspection_sym}' (func {inspection_fid}) から zeroize 処理 (zero_loop_funcs) への到達が DSE または DCE により消失しました！", file=sys.stderr)
        sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified '{inspection_sym}' (inspection build) preserves zeroize reachability -> funcs {reached}")

# 5. 対象ごとの消去の呼び出しの検証 (検査用ビルド)。`x25519_dh` は検査用ビルドだけにあり、ほかは本番ビルドにもある。
# 本番ビルドの検証は、後の本番ビルドの検査で行う.
# 上の到達の判定は、ロックの解放など消去でない命令列にも一致するため、消去の関数を特定して確かめる.
# fidelogic_wasm_zeroize_test が直接呼ぶ唯一の関数を、volatile_zeroize とする.
# 同関数が、ゼロ書き込みのループを持ち、他の関数を呼ばないことも確かめる.
def direct_calls(fid):
    return [m.group(1) for line in funcs[fid][1] for m in call_pattern.finditer(line)]

anchor_calls = sorted(set(direct_calls(func_id)))
zeroize_fid = anchor_calls[0] if len(anchor_calls) == 1 else None
if zeroize_fid not in zero_loop_funcs or direct_calls(zeroize_fid):
    print(f"Error: [{profile}] '{target_sym}' から消去の関数を特定できません (直接の呼び出し先: {anchor_calls})。", file=sys.stderr)
    sys.exit(1)

def resolve_target(sym):
    fid = resolve_export(sym)
    if not fid or fid not in funcs:
        print(f"Error: [{profile}] 対象のシンボル '{sym}' が WAT 内に見つかりません。", file=sys.stderr)
        sys.exit(1)
    return fid

# 値は、消去の関数の第 2 引数 (消去する長さ) を積む命令である.
# local.get はエクスポートの長さの引数を指すため、本体でその引数が書き換えられていないことも確かめる.
direct_targets = {"fidelogic_wasm_x25519_dh": ["i32.const 32"]}  # 失敗時に消去する共有秘密の出力.
reach_targets = []
if profile == "profile-vault":
    direct_targets.update({
        "fidelogic_wasm_dealloc": ["local.get 1"],  # 解放する領域.
        "fidelogic_wasm_vault_create": ["local.get 1"],  # 入力のパスワード.
        "fidelogic_wasm_vault_unlock_password": ["local.get 2"],  # 入力のパスワード.
        "fidelogic_wasm_vault_unlock_recovery_code": ["local.get 2", "i32.const 30"],  # 入力と、読み取りに失敗した場合のコード.
        "fidelogic_wasm_vault_reauth_password": ["local.get 2"],  # 入力のパスワード.
        "fidelogic_wasm_vault_reauth_recovery_code": ["local.get 2", "i32.const 30"],  # 入力と、読み取りに失敗した場合のコード.
        "fidelogic_wasm_vault_change_password": ["local.get 2"],  # 入力の新しいパスワード.
        "fidelogic_wasm_vault_unlock_prf": ["local.get 2"],  # 入力の PRF の出力.
        "fidelogic_wasm_vault_add_prf_slot": ["local.get 2"],  # 入力の PRF の出力.
        "fidelogic_wasm_vault_upsert_entry": ["local.get 4"],  # 入力のフィールド列.
    })
    reach_targets = [
        "fidelogic_wasm_vault_lock",
        "fidelogic_wasm_vault_destroy",
        "fidelogic_wasm_vault_seal",
    ]

for sym, length_args in direct_targets.items():
    fid = resolve_target(sym)
    body = [line.strip() for line in funcs[fid][1]]
    passed = set()
    for idx in range(1, len(body)):
        m_call = call_pattern.fullmatch(body[idx])
        if m_call and m_call.group(1) == zeroize_fid:
            passed.add(body[idx - 1])
    for length_arg in length_args:
        if length_arg not in passed:
            print(f"Error: [{profile}] '{sym}' (func {fid}) の本体に、長さ '{length_arg}' を指定した消去の呼び出しがありません (検出した指定: {sorted(passed)})。", file=sys.stderr)
            sys.exit(1)
        if length_arg.startswith("local.get "):
            local = length_arg.split()[1]
            if any(line in (f"local.set {local}", f"local.tee {local}") for line in body):
                print(f"Error: [{profile}] '{sym}' (func {fid}) の長さの引数 {local} が本体で書き換えられており、消去する長さを確認できません。", file=sys.stderr)
                sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified '{sym}' calls zeroize (func {zeroize_fid}) directly with lengths {length_args}")

for sym in reach_targets:
    fid = resolve_target(sym)
    chain, _ = trace_reachable(fid)
    if zeroize_fid not in chain:
        print(f"Error: [{profile}] '{sym}' (func {fid}) から消去の関数 (func {zeroize_fid}) への到達が消失しました！", file=sys.stderr)
        sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified '{sym}' reaches zeroize (func {zeroize_fid})")
EOF
}


# 本番ビルドの検査。`profile-lite` の本番は秘密を扱わないため、対象にしない。
# 本番の WAT に関数名は無く、消去の関数は番号で表れる。
# 消去の関数は、`fidelogic_wasm_dealloc` の直接の呼び出し先のうち、ゼロ書き込みのループを持ち、他の関数を呼ばないただ 1 つの関数とする。
inspect_production_wat() {
  local wasm_file="$1"
  local wat_file="$2"

  echo "==> [profile-vault (production)] Disassembling Wasm to WAT via wasm2wat..."
  wasm2wat "${wasm_file}" -o "${wat_file}"

  echo "==> [profile-vault (production)] Inspecting WAT for zeroize calls in the production exports..."

  python3 - "${wat_file}" <<'EOF'
import re
import sys
from collections import deque

wat_path = sys.argv[1]
profile = "profile-vault (production)"

with open(wat_path, "r", encoding="utf-8") as f:
    content = f.read()

export_re = re.compile(r'\(export\s+"([^"]+)"\s+\(func\s+(?:\$)?([0-9a-zA-Z_.]+)\)\)')
exports = {m.group(1): m.group(2) for m in export_re.finditer(content)}

# 関数本体ブロックをパース.
lines = content.splitlines()
funcs = {}
current_func_id = None
current_func_lines = []
current_start_line = 0
paren_depth = 0
in_func = False

func_start_re = re.compile(r'^\s*\(func(?:\s+(?:\(;(\d+);\)|\$([0-9a-zA-Z_.]+)))?')

for idx, line in enumerate(lines, start=1):
    if not in_func:
        m = func_start_re.match(line)
        if m:
            in_func = True
            current_start_line = idx
            current_func_lines = [line]
            paren_depth = line.count('(') - line.count(')')
            fid = m.group(1) or m.group(2)
            if not fid:
                fid = str(len(funcs))
            current_func_id = fid
            if paren_depth <= 0:
                funcs[current_func_id] = (current_start_line, current_func_lines)
                in_func = False
    else:
        current_func_lines.append(line)
        paren_depth += line.count('(') - line.count(')')
        if paren_depth <= 0:
            funcs[current_func_id] = (current_start_line, current_func_lines)
            in_func = False

call_pattern = re.compile(r'\bcall\s+(?:\$)?([0-9a-zA-Z_.]+)\b')

def trace_reachable(root_id):
    visited = set()
    queue = deque([root_id])
    while queue:
        curr_id = queue.popleft()
        if curr_id in visited:
            continue
        visited.add(curr_id)
        if curr_id not in funcs:
            continue
        for line in funcs[curr_id][1]:
            for m_call in call_pattern.finditer(line):
                if m_call.group(1) not in visited:
                    queue.append(m_call.group(1))
    return visited

def direct_calls(fid):
    return [m.group(1) for line in funcs[fid][1] for m in call_pattern.finditer(line)]

def resolve_target(sym):
    fid = exports.get(sym)
    if not fid or fid not in funcs:
        print(f"Error: [{profile}] 本番シンボル '{sym}' が WAT 内に見つかりません。", file=sys.stderr)
        sys.exit(1)
    return fid

# ゼロ書き込みのループ、または memory.fill によるゼロ埋めを持つ関数.
zero_loop_funcs = set()
for fid, (_, f_lines) in funcs.items():
    body = "\n".join(f_lines)
    if ("loop" in body and re.search(r'i32\.const\s+0\s*\n\s*i32\.store8\b', body)) or re.search(r'i32\.const\s+0\s*\n[^\n]*\n\s*memory\.fill\b', body):
        zero_loop_funcs.add(fid)

# 消去の関数の特定. `dealloc` が消去を外すと候補が無くなり、失敗になる.
dealloc_fid = resolve_target("fidelogic_wasm_dealloc")
candidates = sorted(
    fid for fid in set(direct_calls(dealloc_fid))
    if fid in zero_loop_funcs and fid in funcs and not direct_calls(fid)
)
if len(candidates) != 1:
    print(f"Error: [{profile}] 'fidelogic_wasm_dealloc' (func {dealloc_fid}) から消去の関数を特定できません (候補: {candidates})。", file=sys.stderr)
    print("dealloc の消去がコンパイラ最適化 (DSE) により除去された可能性があります。", file=sys.stderr)
    sys.exit(1)
zeroize_fid = candidates[0]
print(f"==> [{profile}] Identified zeroize function: func {zeroize_fid} (called directly by 'fidelogic_wasm_dealloc')")

# 値は、消去の関数の第 2 引数 (消去する長さ) を積む命令である.
# local.get はエクスポートの長さの引数を指すため、本体でその引数が書き換えられていないことも確かめる.
# 対象と長さの指定は、検査用ビルドの節と同じである.
direct_targets = {
    "fidelogic_wasm_dealloc": ["local.get 1"],  # 解放する領域.
    "fidelogic_wasm_vault_create": ["local.get 1"],  # 入力のパスワード.
    "fidelogic_wasm_vault_unlock_password": ["local.get 2"],  # 入力のパスワード.
    "fidelogic_wasm_vault_unlock_recovery_code": ["local.get 2", "i32.const 30"],  # 入力と、読み取りに失敗した場合のコード.
    "fidelogic_wasm_vault_reauth_password": ["local.get 2"],  # 入力のパスワード.
    "fidelogic_wasm_vault_reauth_recovery_code": ["local.get 2", "i32.const 30"],  # 入力と、読み取りに失敗した場合のコード.
    "fidelogic_wasm_vault_change_password": ["local.get 2"],  # 入力の新しいパスワード.
    "fidelogic_wasm_vault_unlock_prf": ["local.get 2"],  # 入力の PRF の出力.
    "fidelogic_wasm_vault_add_prf_slot": ["local.get 2"],  # 入力の PRF の出力.
    "fidelogic_wasm_vault_upsert_entry": ["local.get 4"],  # 入力のフィールド列.
}
reach_targets = [
    "fidelogic_wasm_vault_lock",
    "fidelogic_wasm_vault_destroy",
    "fidelogic_wasm_vault_seal",
]

for sym, length_args in direct_targets.items():
    fid = resolve_target(sym)
    body = [line.strip() for line in funcs[fid][1]]
    passed = set()
    for idx in range(1, len(body)):
        m_call = call_pattern.fullmatch(body[idx])
        if m_call and m_call.group(1) == zeroize_fid:
            passed.add(body[idx - 1])
    for length_arg in length_args:
        if length_arg not in passed:
            print(f"Error: [{profile}] '{sym}' (func {fid}) の本体に、長さ '{length_arg}' を指定した消去の呼び出しがありません (検出した指定: {sorted(passed)})。", file=sys.stderr)
            sys.exit(1)
        if length_arg.startswith("local.get "):
            local = length_arg.split()[1]
            if any(line in (f"local.set {local}", f"local.tee {local}") for line in body):
                print(f"Error: [{profile}] '{sym}' (func {fid}) の長さの引数 {local} が本体で書き換えられており、消去する長さを確認できません。", file=sys.stderr)
                sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified '{sym}' calls zeroize (func {zeroize_fid}) directly with lengths {length_args}")

for sym in reach_targets:
    fid = resolve_target(sym)
    if zeroize_fid not in trace_reachable(fid):
        print(f"Error: [{profile}] '{sym}' (func {fid}) から消去の関数 (func {zeroize_fid}) への到達が消失しました！", file=sys.stderr)
        sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified '{sym}' reaches zeroize (func {zeroize_fid})")
EOF
}

LITE_WAT="${TARGET_DIR}/fidelogic_lite.wat"
VAULT_WAT="${TARGET_DIR}/fidelogic_vault.wat"
VAULT_PROD_WAT="${TARGET_DIR}/fidelogic_vault_prod_opt.wat"

inspect_wat "${LITE_WASM}" "${LITE_WAT}" "profile-lite"
inspect_wat "${VAULT_WASM}" "${VAULT_WAT}" "profile-vault"
inspect_production_wat "${VAULT_PROD_WASM}" "${VAULT_PROD_WAT}"

# GitHub Actions Step Summary の出力
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Zeroize & DSE Prevention Verification Summary"
    echo ""
    echo "| Profile | Checked Targets | Memory Clearing Stores | Result |"
    echo "| :--- | :--- | :--- | :--- |"
    echo "| \`profile-lite\` (inspection) | \`${TARGET_SYMBOL}\`, \`fidelogic_wasm_x25519_dh\` | Preserved | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`${TARGET_SYMBOL}\`, \`fidelogic_wasm_x25519_dh\`, \`fidelogic_wasm_vault_encrypt\`, \`fidelogic_wasm_vault_decrypt\`, \`fidelogic_wasm_kdf_derive_key\` | Preserved | **PASS** |"
    echo "| \`profile-lite\`, \`profile-vault\` (inspection) | \`fidelogic_wasm_x25519_dh\` | Direct zeroize call with length | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`dealloc\`, \`vault_create\`, \`vault_unlock_password\`, \`vault_unlock_recovery_code\`, \`vault_reauth_password\`, \`vault_reauth_recovery_code\`, \`vault_change_password\`, \`vault_unlock_prf\`, \`vault_add_prf_slot\`, \`vault_upsert_entry\` | Direct zeroize call with length | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_lock\`, \`vault_destroy\`, \`vault_seal\` | Zeroize reachable | **PASS** |"
    echo "| \`profile-vault\` (production) | \`dealloc\`, \`vault_create\`, \`vault_unlock_password\`, \`vault_unlock_recovery_code\`, \`vault_reauth_password\`, \`vault_reauth_recovery_code\`, \`vault_change_password\`, \`vault_unlock_prf\`, \`vault_add_prf_slot\`, \`vault_upsert_entry\` | Direct zeroize call with length | **PASS** |"
    echo "| \`profile-vault\` (production) | \`vault_lock\`, \`vault_destroy\`, \`vault_seal\` | Zeroize reachable | **PASS** |"
    echo ""
    echo "WebAssembly逆アセンブル解析により、検証用スタブおよび検査用ビルドの暗号・鍵導出エクスポート関数からのゼロ消去処理への到達(DSE抑止)と、本番ビルド (\`profile-vault\`) の秘密を扱うエクスポートからの消去の呼び出しを確認しました。"
  } >> "${GITHUB_STEP_SUMMARY}"
fi

echo ""
echo "==> [SUCCESS] Verified zeroize store instructions are preserved across all target Wasm binaries (inspection and production builds)."
