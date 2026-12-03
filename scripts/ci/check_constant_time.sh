#!/usr/bin/env bash
# 最適化済みの検査用Wasmバイナリ (`*_opt.wasm`) と、配布する本番ビルド (`*_prod_opt.wasm`) に対する、定数時間の照合の静的検査スクリプト。
# `wasm2wat` を用いて逆アセンブルし、`constant_time_eq_32` の呼び出し先に条件分岐命令(`br_if`, `if`, `br_table`)が無いことと、
# タグの照合の処理の分岐が決めた形に収まることを機械的・静的に検証する。
# 対象のエクスポートのコールグラフ全体に、浮動小数点の命令と型 (`f32`, `f64`) が無いことも検証する。
# 本番ビルドには `constant_time_eq_32` と `fidelogic_wasm_vault_decrypt` が無いため、`subtle` のバリアは関数の形で特定する。
# 本番ビルドの検査は、`profile-vault` の解錠の 2 エクスポートのタグの照合と、全エクスポートの浮動小数点の確認である。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
LITE_WASM="${TARGET_DIR}/fidelogic_lite_opt.wasm"
VAULT_WASM="${TARGET_DIR}/fidelogic_vault_opt.wasm"
LITE_PROD_WASM="${TARGET_DIR}/fidelogic_lite_prod_opt.wasm"
VAULT_PROD_WASM="${TARGET_DIR}/fidelogic_vault_prod_opt.wasm"

# ビルド成果物が存在しない場合は先にサイズゲートスクリプトでビルドを実行。
if [ ! -f "${LITE_WASM}" ] || [ ! -f "${VAULT_WASM}" ] || [ ! -f "${LITE_PROD_WASM}" ] || [ ! -f "${VAULT_PROD_WASM}" ]; then
  echo "==> Building target Wasm binaries via check_wasm_size.sh..."
  "${SCRIPT_DIR}/check_wasm_size.sh"
fi

if ! command -v wasm2wat >/dev/null 2>&1; then
  echo "Warning: 'wasm2wat' (wabt) が見つかりません。環境にwabtをインストールしてください。" >&2
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では wasm2wat が必須です。" >&2
    exit 1
  else
    echo "Skipping constant-time WAT inspection on local environment without wabt."
    exit 0
  fi
fi

TARGET_SYMBOL="fidelogic_wasm_constant_time_eq_32"

inspect_wat() {
  local wasm_file="$1"
  local wat_file="$2"
  local profile_name="$3"

  echo "==> [${profile_name}] Disassembling Wasm to WAT via wasm2wat..."
  wasm2wat "${wasm_file}" -o "${wat_file}"

  echo "==> [${profile_name}] Inspecting WAT call graphs for constant-time properties..."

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

ct_func_id = resolve_export(target_sym)
if not ct_func_id:
    print(f"Error: [{profile}] WAT内にエクスポートシンボル '{target_sym}' が見つかりません。", file=sys.stderr)
    sys.exit(1)

dh_func_id = resolve_export("fidelogic_wasm_x25519_dh")
if not dh_func_id:
    print(f"Error: [{profile}] WAT内にエクスポートシンボル 'fidelogic_wasm_x25519_dh' が見つかりません。", file=sys.stderr)
    sys.exit(1)

tag_check_roots = []
if profile == "profile-vault":
    for sym in [
        "fidelogic_wasm_vault_decrypt",
        "fidelogic_wasm_vault_unlock_password",
        "fidelogic_wasm_vault_unlock_recovery_code",
        "fidelogic_wasm_vault_unlock_prf",
        "fidelogic_wasm_vault_reauth_password",
        "fidelogic_wasm_vault_reauth_recovery_code",
    ]:
        root_id = resolve_export(sym)
        if not root_id:
            print(f"Error: [{profile}] WAT内にエクスポートシンボル '{sym}' が見つかりません。", file=sys.stderr)
            sys.exit(1)
        tag_check_roots.append((sym, root_id))

# 2. 全関数の本体ブロックをパース.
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
branch_pattern = re.compile(r'\b(br_if|if|br_table)\b')

def collect_reachable(root_id):
    visited = set()
    queue = deque([root_id])
    order = []
    while queue:
        curr = queue.popleft()
        if curr in visited:
            continue
        visited.add(curr)
        order.append(curr)
        if curr not in funcs:
            continue
        _, f_lines = funcs[curr]
        for line in f_lines:
            for m_call in call_pattern.finditer(line):
                callee = m_call.group(1)
                if callee not in visited:
                    queue.append(callee)
    return order

# 3. fidelogic_wasm_constant_time_eq_32 とその全呼び出し先の完全無分岐検証.
ct_chain = collect_reachable(ct_func_id)
if ct_func_id not in funcs:
    print(f"Error: [{profile}] 関数 '{target_sym}' (id: {ct_func_id}) の定義ブロックを抽出できませんでした。", file=sys.stderr)
    sys.exit(1)

violations = []
for fid in ct_chain:
    if fid not in funcs:
        continue
    start_line, f_lines = funcs[fid]
    for rel_idx, line in enumerate(f_lines):
        m = branch_pattern.search(line)
        if m:
            violations.append((fid, start_line + rel_idx, line.strip(), m.group(1)))

if violations:
    print(f"Error: [{profile}] 暗号照合ブロック '{target_sym}' (call chain: {' -> '.join(ct_chain)}) 内部に条件分岐命令が検出されました！", file=sys.stderr)
    for fid, line_no, code, inst in violations:
        print(f"  Func {fid} Line {line_no}: [{inst}] -> {code}", file=sys.stderr)
    print("サイドチャネル攻撃(タイミング攻撃)への脆弱性リスクがあるため、ビルドを拒否します。", file=sys.stderr)
    sys.exit(1)

print(f"==> [{profile}] [SUCCESS] Verified {target_sym} call chain ({' -> '.join(ct_chain)}) is completely branch-free (0 conditional branches).")

# subtle の最適化バリア関数(i32.store8 + i32.load8_u の葉関数)を特定.
barrier_funcs = set()
for fid in ct_chain:
    if fid not in funcs:
        continue
    _, f_lines = funcs[fid]
    body_text = "\n".join(f_lines)
    if not call_pattern.search(body_text) and "i32.store8" in body_text and "i32.load8_u" in body_text:
        barrier_funcs.add(fid)

ct_callees = set(ct_chain) - {ct_func_id}

# 4. X25519 DH (fidelogic_wasm_x25519_dh。検査用ビルドだけのエクスポート) から、検証した比較関数かバリアへの到達の確認.
dh_chain = set(collect_reachable(dh_func_id))
if not (dh_chain & (ct_callees | barrier_funcs)):
    print(f"Error: [{profile}] 'fidelogic_wasm_x25519_dh' (func {dh_func_id}) が定数時間比較/バリア関数へ到達していません。", file=sys.stderr)
    sys.exit(1)
print(f"==> [{profile}] [SUCCESS] Verified fidelogic_wasm_x25519_dh reaches verified branch-free comparator/barrier ({sorted(dh_chain & (ct_callees | barrier_funcs))}).")

# 5. 検査用の復号と、本番にもある解錠のエクスポートにおける、タグの照合の処理の検査.
def verify_tag_comparison(sym, root_id):
    dec_chain = collect_reachable(root_id)
    dec_set = set(dec_chain)
    if not (dec_set & barrier_funcs):
        print(f"Error: [{profile}] '{sym}' (func {root_id}) が subtle 定数時間バリアへ到達していません。", file=sys.stderr)
        sys.exit(1)

    # バリアを呼び出すタグ照合関数のループ内部の分岐の数と形が、許容する範囲かを検査 (秘密への依存そのものは判定できない).
    checked_tag_funcs = []
    for fid in dec_chain:
        if fid not in funcs or fid in barrier_funcs:
            continue
        start_line, f_lines = funcs[fid]
        direct_calls = {m.group(1) for line in f_lines for m in call_pattern.finditer(line)}
        if not (direct_calls & barrier_funcs):
            continue
        checked_tag_funcs.append(fid)

        # loop ブロックごとに内部の分岐命令数を検査(反復継続用の単一構造化分岐のみ許容).
        # パターン1: 終端条件用 br_if 1件のみ。
        # パターン2: ガード条件用 if 1件のみ (ループ内に無条件の br が 1 つ以上ある。位置は調べない)。
        # 上記以外の追加の if / br_if / br_table による早期脱出を機械的に禁止する.
        loop_stack = []
        block_depth = 0
        barrier_in_loop = False
        for rel_idx, line in enumerate(f_lines):
            stripped = line.strip()
            abs_line = start_line + rel_idx
            if re.match(r'^loop\b', stripped):
                block_depth += 1
                loop_stack.append({
                    'depth': block_depth,
                    'start': abs_line,
                    'branches': [],
                    'has_barrier': False,
                    'has_loop_br': False,
                })
            elif re.match(r'^(block|if)\b', stripped):
                block_depth += 1
                if loop_stack:
                    m_br = branch_pattern.match(stripped)
                    if m_br:
                        loop_stack[-1]['branches'].append((abs_line, stripped, m_br.group(1)))
            elif stripped == "end":
                if loop_stack and loop_stack[-1]['depth'] == block_depth:
                    loop_info = loop_stack.pop()
                    if loop_info['has_barrier']:
                        barrier_in_loop = True
                        branches = loop_info['branches']
                        is_single_br_if = len(branches) == 1 and branches[0][2] == "br_if"
                        is_guard_if = len(branches) == 1 and branches[0][2] == "if" and loop_info['has_loop_br']
                        if not (is_single_br_if or is_guard_if):
                            print(f"Error: [{profile}] {sym} 配下のタグ照合関数 func {fid} (loop L{loop_info['start']}) に不正な分岐が検出されました: {branches}", file=sys.stderr)
                            sys.exit(1)
                block_depth -= 1
            else:
                if loop_stack:
                    for m_call in call_pattern.finditer(line):
                        if m_call.group(1) in barrier_funcs:
                            loop_stack[-1]['has_barrier'] = True
                    m_br = branch_pattern.search(line)
                    if m_br:
                        loop_stack[-1]['branches'].append((abs_line, stripped, m_br.group(1)))
                    if re.search(r'\bbr\s+\d+\b', line):
                        loop_stack[-1]['has_loop_br'] = True

        # 完全アンロール展開等によりループ内にバリア呼び出しが存在しない場合の非ループ展開検証.
        if not barrier_in_loop:
            func_branches = []
            for rel_idx, line in enumerate(f_lines):
                m_br = branch_pattern.search(line)
                if m_br:
                    func_branches.append((start_line + rel_idx, line.strip(), m_br.group(1)))
            non_br_if = [b for b in func_branches if b[2] != "br_if"]
            if non_br_if or len(func_branches) > 1:
                print(f"Error: [{profile}] {sym} 配下の非ループ展開タグ照合関数 func {fid} に秘密依存の分岐が検出されました: {func_branches}", file=sys.stderr)
                sys.exit(1)

    if not checked_tag_funcs:
        print(f"Error: [{profile}] '{sym}' 配下に subtle バリアを直接呼び出すタグ照合関数が検出されませんでした (checked_tag_funcs is empty)。", file=sys.stderr)
        sys.exit(1)

    print(f"==> [{profile}] [SUCCESS] Verified {sym} tag comparison (funcs {checked_tag_funcs}) preserves subtle barrier without early-exit branches.")

for sym, root_id in tag_check_roots:
    verify_tag_comparison(sym, root_id)

# 6. 対象のコールグラフ全体に、浮動小数点の命令と型が無いことの確認.
# 直接の call だけをたどるため、他の形式の呼び出しと本体の無い呼び出し先は、確認できないものとして失敗にする.
untraceable_pattern = re.compile(r'\b(call_indirect|call_ref|return_call\w*)\b')
# 変換の命令 (i32.trunc_f32_s など) と、関数の引数、戻り値、ローカル変数の型も一致させる.
float_pattern = re.compile(r'f32|f64')

def verify_no_float(sym, root_id):
    chain = collect_reachable(root_id)
    violations = []
    for fid in chain:
        if fid not in funcs:
            print(f"Error: [{profile}] '{sym}' から到達する func {fid} の本体が無く、浮動小数点の命令の有無を確認できません。", file=sys.stderr)
            sys.exit(1)
        start_line, f_lines = funcs[fid]
        for rel_idx, line in enumerate(f_lines):
            if untraceable_pattern.search(line):
                violations.append((fid, start_line + rel_idx, "追跡できない呼び出し", line.strip()))
            if float_pattern.search(line):
                violations.append((fid, start_line + rel_idx, "浮動小数点", line.strip()))
    if violations:
        print(f"Error: [{profile}] '{sym}' (func {root_id}) のコールグラフに、浮動小数点の命令か型、または追跡できない呼び出しがあります！", file=sys.stderr)
        for fid, line_no, kind, code in violations:
            print(f"  Func {fid} Line {line_no}: [{kind}] -> {code}", file=sys.stderr)
        sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified {sym} call graph ({len(chain)} funcs) contains no f32/f64 instructions or types.")

float_check_roots = [(target_sym, ct_func_id), ("fidelogic_wasm_x25519_dh", dh_func_id)] + tag_check_roots
for sym, root_id in float_check_roots:
    verify_no_float(sym, root_id)
EOF
}


# 本番ビルドの検査。第 3 引数が `with-secrets` の場合は、解錠の 2 エクスポートのタグの照合も検査する。
# 本番ビルドのホストとの境界は `check_wasm_exports.sh` の許可リストで固定されており、
# 本体の無い呼び出し先として許すのは、そこに載っているインポートだけである。
inspect_production_wat() {
  local wasm_file="$1"
  local wat_file="$2"
  local profile_name="$3"
  local mode="$4"

  echo "==> [${profile_name}] Disassembling Wasm to WAT via wasm2wat..."
  wasm2wat "${wasm_file}" -o "${wat_file}"

  echo "==> [${profile_name}] Inspecting WAT call graphs of the production exports..."

  python3 - "${wat_file}" "${profile_name}" "${mode}" <<'EOF'
import re
import sys
from collections import deque

wat_path = sys.argv[1]
profile = sys.argv[2]
mode = sys.argv[3]

# 本体の無い呼び出し先として許すインポート. `check_wasm_exports.sh` の許可リストと同じ名前にする.
ALLOWED_IMPORTS = {"env.fidelogic_host_random"}

with open(wat_path, "r", encoding="utf-8") as f:
    content = f.read()

export_re = re.compile(r'\(export\s+"([^"]+)"\s+\(func\s+(?:\$)?([0-9a-zA-Z_.]+)\)\)')
exports = {m.group(1): m.group(2) for m in export_re.finditer(content)}

# インポートした関数の番号と名前.
import_re = re.compile(r'\(import\s+"([^"]+)"\s+"([^"]+)"\s+\(func\s+\(;(\d+);\)')
imports = {m.group(3): f"{m.group(1)}.{m.group(2)}" for m in import_re.finditer(content)}
for fid, name in imports.items():
    if name not in ALLOWED_IMPORTS:
        print(f"Error: [{profile}] 許可していないインポート '{name}' (func {fid}) があります。", file=sys.stderr)
        sys.exit(1)

# 全関数の本体ブロックをパース.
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
        if m and "(import" not in line:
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
branch_pattern = re.compile(r'\b(br_if|if|br_table)\b')

def collect_reachable(root_id):
    visited = set()
    queue = deque([root_id])
    order = []
    while queue:
        curr = queue.popleft()
        if curr in visited:
            continue
        visited.add(curr)
        order.append(curr)
        if curr not in funcs:
            continue
        for line in funcs[curr][1]:
            for m_call in call_pattern.finditer(line):
                if m_call.group(1) not in visited:
                    queue.append(m_call.group(1))
    return order

def direct_calls(fid):
    return {m.group(1) for line in funcs[fid][1] for m in call_pattern.finditer(line)}

# 1. subtle の最適化バリア関数を、関数の形で特定する.
# 形は、引数 1 つと戻り値 1 つの i32 の関数で、呼び出しも制御構造も無く、
# 同じオフセットへの i32.store8 と i32.load8_u を 1 回ずつだけ持つ.
control_pattern = re.compile(r'\b(call\w*|loop|block|if|else|br\w*|return\w*)\b')
def is_barrier(fid):
    header = funcs[fid][1][0]
    if "(param i32) (result i32)" not in header:
        return False
    body = [line.strip() for line in funcs[fid][1][1:]]
    body = [line.rstrip(")") if idx == len(body) - 1 else line for idx, line in enumerate(body)]
    instructions = [line for line in body if line and not line.startswith("(local")]
    if len(instructions) > 12 or any(control_pattern.search(line) for line in instructions):
        return False
    stores = [line for line in instructions if line.startswith("i32.store8")]
    loads = [line for line in instructions if line.startswith("i32.load8_u")]
    others = [line for line in instructions if re.search(r'\b(i32|i64)\.(store|load)\w*', line) and line not in stores and line not in loads]
    if len(stores) != 1 or len(loads) != 1 or others:
        return False
    return stores[0].split()[1:] == loads[0].split()[1:]

barrier_funcs = {fid for fid in funcs if is_barrier(fid)}
print(f"==> [{profile}] Identified subtle barrier functions: {sorted(barrier_funcs)}")

# 2. 解錠の 2 エクスポートの、タグの照合の処理の検査 (`with-secrets` のみ).
def verify_tag_comparison(sym, root_id):
    dec_chain = collect_reachable(root_id)
    dec_set = set(dec_chain)
    if not (dec_set & barrier_funcs):
        print(f"Error: [{profile}] '{sym}' (func {root_id}) が subtle 定数時間バリアへ到達していません。", file=sys.stderr)
        sys.exit(1)

    # バリアを呼び出すタグ照合関数のループ内部の分岐の数と形が、許容する範囲かを検査 (秘密への依存そのものは判定できない).
    checked_tag_funcs = []
    for fid in dec_chain:
        if fid not in funcs or fid in barrier_funcs:
            continue
        start_line, f_lines = funcs[fid]
        if not (direct_calls(fid) & barrier_funcs):
            continue
        checked_tag_funcs.append(fid)

        # loop ブロックごとに内部の分岐命令数を検査(反復継続用の単一構造化分岐のみ許容).
        # パターン1: 終端条件用 br_if 1件のみ。
        # パターン2: ガード条件用 if 1件のみ (ループ内に無条件の br が 1 つ以上ある。位置は調べない)。
        # 上記以外の追加の if / br_if / br_table による早期脱出を機械的に禁止する.
        loop_stack = []
        block_depth = 0
        barrier_in_loop = False
        for rel_idx, line in enumerate(f_lines):
            stripped = line.strip()
            abs_line = start_line + rel_idx
            if re.match(r'^loop\b', stripped):
                block_depth += 1
                loop_stack.append({
                    'depth': block_depth,
                    'start': abs_line,
                    'branches': [],
                    'has_barrier': False,
                    'has_loop_br': False,
                })
            elif re.match(r'^(block|if)\b', stripped):
                block_depth += 1
                if loop_stack:
                    m_br = branch_pattern.match(stripped)
                    if m_br:
                        loop_stack[-1]['branches'].append((abs_line, stripped, m_br.group(1)))
            elif stripped == "end":
                if loop_stack and loop_stack[-1]['depth'] == block_depth:
                    loop_info = loop_stack.pop()
                    if loop_info['has_barrier']:
                        barrier_in_loop = True
                        branches = loop_info['branches']
                        is_single_br_if = len(branches) == 1 and branches[0][2] == "br_if"
                        is_guard_if = len(branches) == 1 and branches[0][2] == "if" and loop_info['has_loop_br']
                        if not (is_single_br_if or is_guard_if):
                            print(f"Error: [{profile}] {sym} 配下のタグ照合関数 func {fid} (loop L{loop_info['start']}) に不正な分岐が検出されました: {branches}", file=sys.stderr)
                            sys.exit(1)
                block_depth -= 1
            else:
                if loop_stack:
                    for m_call in call_pattern.finditer(line):
                        if m_call.group(1) in barrier_funcs:
                            loop_stack[-1]['has_barrier'] = True
                    m_br = branch_pattern.search(line)
                    if m_br:
                        loop_stack[-1]['branches'].append((abs_line, stripped, m_br.group(1)))
                    if re.search(r'\bbr\s+\d+\b', line):
                        loop_stack[-1]['has_loop_br'] = True

        # ループ内にバリア呼び出しが存在しない場合の非ループ展開検証.
        if not barrier_in_loop:
            func_branches = []
            for rel_idx, line in enumerate(f_lines):
                m_br = branch_pattern.search(line)
                if m_br:
                    func_branches.append((start_line + rel_idx, line.strip(), m_br.group(1)))
            non_br_if = [b for b in func_branches if b[2] != "br_if"]
            if non_br_if or len(func_branches) > 1:
                print(f"Error: [{profile}] {sym} 配下の非ループ展開タグ照合関数 func {fid} に秘密依存の分岐が検出されました: {func_branches}", file=sys.stderr)
                sys.exit(1)

    if not checked_tag_funcs:
        print(f"Error: [{profile}] '{sym}' 配下に subtle バリアを直接呼び出すタグ照合関数が検出されませんでした (checked_tag_funcs is empty)。", file=sys.stderr)
        sys.exit(1)

    # AEAD のタグの照合: Poly1305 の 26bit のマスク (0x3ffffff) を持つ関数を直接呼ぶ関数 (AEAD の復号) が、
    # スライスの比較 (ループを持ち、バリアを通す 1 バイトの比較を直接呼ぶ関数) も直接呼ぶことを確かめる.
    # 比較が `subtle` を通らない形 (`==` や `memcmp` など) に置き換わった場合に、バリアへの到達だけでは見逃すため.
    byte_compare_funcs = {
        fid for fid in checked_tag_funcs
        if not any(re.search(r'\b(loop|br_if|if|br_table)\b', line) for line in funcs[fid][1])
    }
    slice_compare_funcs = {
        fid for fid in dec_set
        if fid in funcs and any(re.match(r'^loop\b', line.strip()) for line in funcs[fid][1])
        and (direct_calls(fid) & byte_compare_funcs)
    }
    poly_funcs = {fid for fid in dec_set if fid in funcs and any("67108863" in line for line in funcs[fid][1])}
    aead_funcs = [fid for fid in dec_set if fid in funcs and direct_calls(fid) & poly_funcs]
    tag_compare_sites = sorted((fid for fid in aead_funcs if direct_calls(fid) & slice_compare_funcs), key=lambda x: (len(x), x))
    if not tag_compare_sites:
        print(f"Error: [{profile}] '{sym}' 配下に、AEAD の復号がバリアを通すスライスの比較を直接呼ぶ処理が検出されませんでした (復号: {sorted(aead_funcs)}、スライスの比較: {sorted(slice_compare_funcs)})。", file=sys.stderr)
        sys.exit(1)

    print(f"==> [{profile}] [SUCCESS] Verified {sym} tag comparison (barrier callers {checked_tag_funcs}, AEAD decrypt calling the slice comparison {tag_compare_sites}) preserves subtle barrier without early-exit branches.")

if mode == "with-secrets":
    if not barrier_funcs:
        print(f"Error: [{profile}] subtle のバリア関数を特定できません。", file=sys.stderr)
        sys.exit(1)
    for sym in [
        "fidelogic_wasm_vault_unlock_password",
        "fidelogic_wasm_vault_unlock_recovery_code",
        "fidelogic_wasm_vault_unlock_prf",
        "fidelogic_wasm_vault_reauth_password",
        "fidelogic_wasm_vault_reauth_recovery_code",
    ]:
        root_id = exports.get(sym)
        if not root_id or root_id not in funcs:
            print(f"Error: [{profile}] 本番シンボル '{sym}' が見つかりません。", file=sys.stderr)
            sys.exit(1)
        verify_tag_comparison(sym, root_id)

    # 再認証は、一時の状態機械で得た DEK とセッションの DEK を比べる。この比較は解錠の経路に無い。
    # 再認証だけが到達する関数に、バリアを直接呼び、分岐を持たないものがあることを確かめる。
    # 比較が `subtle` を通らない形 (`==` や `memcmp` など) に置き換わると、その関数が無くなり失敗する。
    unlock_reachable = set()
    for sym in ["fidelogic_wasm_vault_unlock_password", "fidelogic_wasm_vault_unlock_recovery_code"]:
        unlock_reachable |= set(collect_reachable(exports[sym]))
    for sym in ["fidelogic_wasm_vault_reauth_password", "fidelogic_wasm_vault_reauth_recovery_code"]:
        reauth_only = set(collect_reachable(exports[sym])) - unlock_reachable
        dek_compare_funcs = sorted(
            (
                fid for fid in reauth_only
                if fid in funcs and (direct_calls(fid) & barrier_funcs)
                and not any(branch_pattern.search(line) for line in funcs[fid][1])
            ),
            key=lambda x: (len(x), x),
        )
        if not dek_compare_funcs:
            print(f"Error: [{profile}] '{sym}' にだけ到達する、バリアを直接呼び、分岐を持たない関数 (DEK の比較) が検出されませんでした (再認証だけが到達する関数: {sorted(reauth_only)})。", file=sys.stderr)
            sys.exit(1)
        print(f"==> [{profile}] [SUCCESS] Verified {sym} compares the DEK through the subtle barrier without branches (funcs {dek_compare_funcs}).")

# 3. 全エクスポートのコールグラフに、浮動小数点の命令と型が無いことの確認.
# 直接の call だけをたどるため、他の形式の呼び出しと、許可していない本体の無い呼び出し先は、確認できないものとして失敗にする.
untraceable_pattern = re.compile(r'\b(call_indirect|call_ref|return_call\w*)\b')
float_pattern = re.compile(r'f32|f64')

def verify_no_float(sym, root_id):
    chain = collect_reachable(root_id)
    violations = []
    for fid in chain:
        if fid not in funcs:
            if fid in imports:
                continue
            print(f"Error: [{profile}] '{sym}' から到達する func {fid} の本体が無く、浮動小数点の命令の有無を確認できません。", file=sys.stderr)
            sys.exit(1)
        start_line, f_lines = funcs[fid]
        for rel_idx, line in enumerate(f_lines):
            if untraceable_pattern.search(line):
                violations.append((fid, start_line + rel_idx, "追跡できない呼び出し", line.strip()))
            if float_pattern.search(line):
                violations.append((fid, start_line + rel_idx, "浮動小数点", line.strip()))
    if violations:
        print(f"Error: [{profile}] '{sym}' (func {root_id}) のコールグラフに、浮動小数点の命令か型、または追跡できない呼び出しがあります！", file=sys.stderr)
        for fid, line_no, kind, code in violations:
            print(f"  Func {fid} Line {line_no}: [{kind}] -> {code}", file=sys.stderr)
        sys.exit(1)
    print(f"==> [{profile}] [SUCCESS] Verified {sym} call graph ({len(chain)} funcs) contains no f32/f64 instructions or types.")

func_exports = {name: fid for name, fid in exports.items() if fid in funcs}
if not func_exports:
    print(f"Error: [{profile}] 関数のエクスポートが見つかりません。", file=sys.stderr)
    sys.exit(1)
for sym, root_id in sorted(func_exports.items()):
    verify_no_float(sym, root_id)
EOF
}

LITE_WAT="${TARGET_DIR}/fidelogic_lite.wat"
VAULT_WAT="${TARGET_DIR}/fidelogic_vault.wat"
LITE_PROD_WAT="${TARGET_DIR}/fidelogic_lite_prod_opt.wat"
VAULT_PROD_WAT="${TARGET_DIR}/fidelogic_vault_prod_opt.wat"

inspect_wat "${LITE_WASM}" "${LITE_WAT}" "profile-lite"
inspect_wat "${VAULT_WASM}" "${VAULT_WAT}" "profile-vault"
inspect_production_wat "${LITE_PROD_WASM}" "${LITE_PROD_WAT}" "profile-lite (production)" "no-secrets"
inspect_production_wat "${VAULT_PROD_WASM}" "${VAULT_PROD_WAT}" "profile-vault (production)" "with-secrets"

# GitHub Actions Step Summary の出力.
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Constant-Time Crypto Verification Summary"
    echo ""
    echo "| Profile | Checked Targets | Result |"
    echo "| :--- | :--- | :--- |"
    echo "| \`profile-lite\` (inspection) | \`${TARGET_SYMBOL}\` (transitive 0-branch), \`fidelogic_wasm_x25519_dh\` | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`${TARGET_SYMBOL}\` (transitive 0-branch), \`fidelogic_wasm_x25519_dh\`, \`fidelogic_wasm_vault_decrypt\`, \`fidelogic_wasm_vault_unlock_password\`, \`fidelogic_wasm_vault_unlock_recovery_code\`, \`fidelogic_wasm_vault_unlock_prf\`, \`fidelogic_wasm_vault_reauth_password\`, \`fidelogic_wasm_vault_reauth_recovery_code\` (tag ct_eq) | **PASS** |"
    echo "| \`profile-lite\` (production) | all exports (floating-point and untraceable calls) | **PASS** |"
    echo "| \`profile-vault\` (production) | \`fidelogic_wasm_vault_unlock_password\`, \`fidelogic_wasm_vault_unlock_recovery_code\`, \`fidelogic_wasm_vault_unlock_prf\`, \`fidelogic_wasm_vault_reauth_password\`, \`fidelogic_wasm_vault_reauth_recovery_code\` (tag ct_eq; reauth also DEK compare), all exports (floating-point and untraceable calls) | **PASS** |"
    echo ""
    echo "本番ビルドは、解錠と再認証のエクスポートのタグの照合の処理の分岐の形と、全エクスポートの浮動小数点の命令と型の有無を確認しました。"
    echo "WebAssembly逆アセンブル解析により、検査用ビルドで、\`constant_time_eq_32\` の呼び出し先の無分岐性と、復号、解錠、鍵共有からの比較関数またはバリアへの到達、タグの照合の処理の分岐の形を確認しました。"
    echo "上の表の対象は、コールグラフ全体に浮動小数点の命令と型 (f32 / f64) が無いことも確認しました。"
  } >> "${GITHUB_STEP_SUMMARY}"
fi

echo ""
echo "==> [SUCCESS] All target Wasm binaries passed constant-time and floating-point inspection (inspection and production builds)."
