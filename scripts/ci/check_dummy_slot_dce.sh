#!/usr/bin/env bash
# 最適化済みWasmバイナリに対するダミー暗号演算 (Argon2id, HKDF-SHA256, XChaCha20-Poly1305 AEAD)
# およびメモリ消去のデッドコード除去 (DCE) 抑止静的検査スクリプト。
# `wasm2wat` を用いて逆アセンブルし、
# `fidelogic_wasm_dummy_slot_eval_test` のコールグラフを追跡して、
# コンパイラ最適化 (LTO/DCE) によりダミー暗号演算パイプラインが除去されていないかを機械的に検証する。
# 本番の解錠の 2 エクスポートは、ダミー演算だけが使う定数を参照する命令への到達も検証する。
# 配布する本番ビルドにも、解錠の 2 エクスポートを起点に、暗号の演算とダミー演算の定数への到達を検証する。
# 本番に `fidelogic_wasm_dummy_slot_eval_test` と `fidelogic_wasm_vault_decrypt` は無いため、暗号の演算は定数の参照で特定する。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

TARGET_DIR="${REPO_ROOT}/target/wasm-size"
VAULT_WASM="${TARGET_DIR}/fidelogic_vault_opt.wasm"
VAULT_WAT="${TARGET_DIR}/fidelogic_vault.wat"
VAULT_PROD_WASM="${TARGET_DIR}/fidelogic_vault_prod_opt.wasm"
VAULT_PROD_WAT="${TARGET_DIR}/fidelogic_vault_prod_opt.wat"

# ビルド成果物が存在しない場合は先にサイズゲートスクリプトでビルドを実行。
if [ ! -f "${VAULT_WASM}" ] || [ ! -f "${VAULT_PROD_WASM}" ]; then
  echo "==> Building target Wasm binaries via check_wasm_size.sh..."
  "${SCRIPT_DIR}/check_wasm_size.sh"
fi

if ! command -v wasm2wat >/dev/null 2>&1; then
  echo "Warning: 'wasm2wat' (wabt) が見つかりません。環境にwabtをインストールしてください。" >&2
  if [ -n "${CI:-}" ]; then
    echo "Error: CI環境では wasm2wat が必須です。" >&2
    exit 1
  else
    echo "Skipping dummy slot DCE WAT inspection on local environment without wabt."
    exit 0
  fi
fi

TARGET_SYMBOL="fidelogic_wasm_dummy_slot_eval_test"

echo "==> [profile-vault] Disassembling Wasm to WAT via wasm2wat..."
wasm2wat "${VAULT_WASM}" -o "${VAULT_WAT}"

echo "==> [profile-vault] Inspecting WAT call graph for dummy slot KDF / AEAD / zeroize preservation in ${TARGET_SYMBOL}..."

python3 - "${VAULT_WAT}" "${TARGET_SYMBOL}" <<'EOF'
import re
import sys
from collections import deque

wat_path, target_sym = sys.argv[1:3]
profile = "profile-vault"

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

dummy_fid = resolve_export(target_sym)
if not dummy_fid:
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

if dummy_fid not in funcs:
    print(f"Error: [{profile}] 関数 '{target_sym}' (id: {dummy_fid}) の定義ブロックが見つかりませんでした。", file=sys.stderr)
    sys.exit(1)

# 3. 到達可能関数コールグラフの探索.
call_pattern = re.compile(r'\bcall\s+(?:\$)?([0-9a-zA-Z_.]+)\b')

def trace_reachable(root_id):
    visited = set()
    queue = deque([root_id])
    while queue:
        curr = queue.popleft()
        if curr in visited:
            continue
        visited.add(curr)
        if curr not in funcs:
            continue
        _, f_lines = funcs[curr]
        for line in f_lines:
            for m_call in call_pattern.finditer(line):
                callee = m_call.group(1)
                if callee not in visited:
                    queue.append(callee)
    return visited

dummy_chain = trace_reachable(dummy_fid)
print(f"==> [{profile}] Traceable functions reachable from '{target_sym}': {len(dummy_chain)}")

# 4. 暗号コア特性の機械的検証.
# (A) SHA-256 (HKDF-SHA256) コア関数の検証: K定数 (0x428a2f98 = 1116352408 または 0x71374491 = 1899447441)
sha_funcs = set()
for fid in dummy_chain:
    body = "\n".join(funcs[fid][1])
    if "1116352408" in body or "1899447441" in body:
        sha_funcs.add(fid)

if not sha_funcs:
    print(f"Error: [{profile}] '{target_sym}' のコールグラフ内に HKDF-SHA256 演算コアが検出されませんでした！", file=sys.stderr)
    print("ダミー HKDF-SHA256 演算がコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
    sys.exit(1)
print(f"==> [{profile}] [SUCCESS] Verified dummy HKDF-SHA256 reachability -> funcs {sorted(sha_funcs)}")

# (B) Argon2id のダミー演算への到達の確認: Blake2b 初期化定数 (7640891576956012808)、または 64bit の回転と排他的論理和を持つ関数への到達 (どちらかで通る)。
argon_funcs = set()
for fid in dummy_chain:
    body = "\n".join(funcs[fid][1])
    if "7640891576956012808" in body or ("i64.rotr" in body and "i64.xor" in body):
        argon_funcs.add(fid)

if not argon_funcs:
    print(f"Error: [{profile}] '{target_sym}' のコールグラフ内に Argon2id 演算コアが検出されませんでした！", file=sys.stderr)
    print("ダミー Argon2id 演算がコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
    sys.exit(1)
print(f"==> [{profile}] [SUCCESS] Verified dummy Argon2id reachability -> funcs {sorted(argon_funcs)}")

# (C) XChaCha20-Poly1305 AEAD 復号コア関数の検証:
# 検査用ビルドの復号シンボル 'fidelogic_wasm_vault_decrypt' と共通の関数への到達数 (5 以上) を確かめる。ChaCha20/Poly1305 の演算そのものは調べない。
dec_fid = resolve_export("fidelogic_wasm_vault_decrypt")
if not dec_fid:
    print(f"Error: [{profile}] 検査用ビルドの復号シンボル 'fidelogic_wasm_vault_decrypt' が見つかりません。", file=sys.stderr)
    sys.exit(1)

dec_chain = trace_reachable(dec_fid)
common_aead = dummy_chain & dec_chain
if len(common_aead) < 5:
    print(f"Error: [{profile}] '{target_sym}' と 'fidelogic_wasm_vault_decrypt' の共通 AEAD 復号関数群 ({len(common_aead)}) が不足しています！", file=sys.stderr)
    print("ダミー AEAD 復号演算がコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
    sys.exit(1)
print(f"==> [{profile}] [SUCCESS] Verified dummy AEAD unwrap reachability -> {len(common_aead)} shared cipher/MAC functions with the decrypt export of the inspection build")

# (D) zeroize (メモリ消去揮発性ストア) への到達検証
zero_loop_funcs = set()
for fid, (_, f_lines) in funcs.items():
    body = "\n".join(f_lines)
    if ("loop" in body and re.search(r'i32\.const\s+0\s*\n\s*i32\.store8\b', body)) or re.search(r'i32\.const\s+0\s*\n[^\n]*\n\s*memory\.fill\b', body):
        zero_loop_funcs.add(fid)

dummy_zero = dummy_chain & zero_loop_funcs
if not dummy_zero:
    print(f"Error: [{profile}] '{target_sym}' のコールグラフ内にゼロ消去処理への到達が検出されませんでした！", file=sys.stderr)
    sys.exit(1)
print(f"==> [{profile}] [SUCCESS] Verified dummy key zeroize reachability -> funcs {sorted(dummy_zero)}")

# (E) 本番の解錠のエクスポートから、ダミー演算の定数を参照する命令への到達を検証.
# 本物の解錠とダミー演算は同じ暗号の関数を使うため、関数への到達ではダミー演算の残存を区別できない.
# 解錠は受け取る資格情報の種類のダミー演算だけを実行するため、エクスポートごとにその定数を確かめる.
# 定数の値は、コアの slots.rs のダミー演算の定数と一致させる.
slot0_password = ("Slot 0 のダミーのパスワード", b"fidelogic-dummy-password-v1")
hkdf_salt = ("HKDF のダミーのソルト", bytes([0x55]) * 32)
hkdf_ikm = ("HKDF のダミーの入力鍵", bytes([0x66]) * 32)
aead_tag = ("AEAD のダミーのタグ", bytes([0xC3]) * 16)
unlock_markers = {
    "fidelogic_wasm_vault_unlock_password": [slot0_password, aead_tag],
    "fidelogic_wasm_vault_unlock_recovery_code": [hkdf_salt, hkdf_ikm, aead_tag],
    "fidelogic_wasm_vault_unlock_prf": [hkdf_salt, hkdf_ikm, aead_tag],
    "fidelogic_wasm_vault_reauth_password": [slot0_password, aead_tag],
    "fidelogic_wasm_vault_reauth_recovery_code": [hkdf_salt, hkdf_ikm, aead_tag],
}

# wasm2wat のデータ区画の文字列は、表示できないバイトを逆斜線と 16 進 2 桁で表す.
# 他の形式の表記があると int の変換に失敗し、検査は失敗で終わる.
def decode_data(text):
    head, *escaped = text.split(chr(92))
    decoded = bytearray(head.encode("utf-8"))
    for part in escaped:
        decoded.append(int(part[:2], 16))
        decoded += part[2:].encode("utf-8")
    return bytes(decoded)

data_re = re.compile(r'^\s*\(data\s+(?:\(;\d+;\)\s+)?\(i32\.const\s+(\d+)\)\s+"(.*)"\)', re.MULTILINE)
segments = [(int(m.group(1)), decode_data(m.group(2))) for m in data_re.finditer(content)]

# 値が置かれたデータ区画の範囲 [開始, 終了) を、重ならない出現ごとにすべて返す.
def data_ranges(marker):
    ranges = []
    for start, data in segments:
        pos = data.find(marker)
        while pos != -1:
            ranges.append((start + pos, start + pos + len(marker)))
            pos = data.find(marker, pos + len(marker))
    return ranges

# 定数の参照の形. wasm2wat は 1 行 1 命令で出力するため、`i32.const` は直後の命令と合わせて読む.
#   (1) `i32.const <アドレス>`: 定数へのポインタとして渡す形. 定数の範囲の内側を指すものも含む.
#   (2) `i32.const <基底>` の直後の `*.load*  offset=<差分>`: コンパイラが差分をオフセットに畳んだ形. 基底 + 差分が範囲に入るものを参照とみなす.
#   (3) `i32.const` 以外が基底の `*.load*  offset=<差分>` (`local.get <添字>` など): 基底の値は追跡できないため、差分だけが範囲に入るものを参照とみなす.
# 定数の値は、実効アドレスの計算に合わせて 32 ビットの符号なしとして扱う.
# 直後の命令が比較や論理演算など数値として使う命令の場合は、同じ数値でもアドレスの参照とみなさない.
const_re = re.compile(r'^i32\.const\s+(-?\d+)$')
load_re = re.compile(r'^[if](?:32|64)\.load\w*(?:\s+offset=(\d+))?')
numeric_ops = {
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u",
    "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr",
    "i32.sub", "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u", "i32.clz", "i32.ctz", "i32.popcnt",
}

# 関数 1 つの中で、範囲を参照する命令の形を、出現順にすべて返す.
def reference_forms(fid, ranges):
    body = [line.strip() for line in funcs[fid][1]]
    forms = []
    for idx, line in enumerate(body):
        const = const_re.match(line)
        loaded = load_re.match(line)
        if const:
            base = int(const.group(1)) & 0xFFFFFFFF
            following = body[idx + 1] if idx + 1 < len(body) else ""
            folded = load_re.match(following)
            if folded:
                address = base + int(folded.group(1) or 0)
                form = f"{line}; {following}"
            elif following.split(" ")[0] in numeric_ops:
                continue
            else:
                address = base
                form = line
        elif loaded and not (idx > 0 and const_re.match(body[idx - 1])):
            address = int(loaded.group(1) or 0)
            form = f"{body[idx - 1] if idx > 0 else ''}; {line}"
        else:
            continue
        if any(start <= address < end for start, end in ranges):
            forms.append(form)
    return forms

for unlock_sym, dummy_markers in unlock_markers.items():
    unlock_fid = resolve_export(unlock_sym)
    if not unlock_fid:
        print(f"Error: [{profile}] 本番シンボル '{unlock_sym}' が見つかりません。", file=sys.stderr)
        sys.exit(1)
    unlock_chain = trace_reachable(unlock_fid)
    for label, marker in dummy_markers:
        ranges = data_ranges(marker)
        if not ranges:
            print(f"Error: [{profile}] {label}の定数がデータ区画に見つかりません。", file=sys.stderr)
            sys.exit(1)
        refs = {fid: reference_forms(fid, ranges) for fid in sorted(unlock_chain) if fid in funcs}
        refs = {fid: forms for fid, forms in refs.items() if forms}
        if not refs:
            print(f"Error: [{profile}] '{unlock_sym}' から{label}を参照する処理に到達できません！", file=sys.stderr)
            print("ダミー演算の呼び出しが、改修またはコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
            sys.exit(1)
        forms = sorted({form for fs in refs.values() for form in fs})
        print(f"==> [{profile}] [SUCCESS] Verified '{unlock_sym}' reaches dummy constant ({label}) -> funcs {sorted(refs)} via {forms}")
EOF

echo "==> [profile-vault (production)] Disassembling Wasm to WAT via wasm2wat..."
wasm2wat "${VAULT_PROD_WASM}" -o "${VAULT_PROD_WAT}"

echo "==> [profile-vault (production)] Inspecting WAT call graphs of the unlock exports for dummy slot operations..."

python3 - "${VAULT_PROD_WAT}" <<'EOF'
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
        curr = queue.popleft()
        if curr in visited:
            continue
        visited.add(curr)
        if curr not in funcs:
            continue
        for line in funcs[curr][1]:
            for m_call in call_pattern.finditer(line):
                if m_call.group(1) not in visited:
                    queue.append(m_call.group(1))
    return visited

# wasm2wat のデータ区画の文字列は、表示できないバイトを逆斜線と 16 進 2 桁で表す.
def decode_data(text):
    head, *escaped = text.split(chr(92))
    decoded = bytearray(head.encode("utf-8"))
    for part in escaped:
        decoded.append(int(part[:2], 16))
        decoded += part[2:].encode("utf-8")
    return bytes(decoded)

data_re = re.compile(r'^\s*\(data\s+(?:\(;\d+;\)\s+)?\(i32\.const\s+(\d+)\)\s+"(.*)"\)', re.MULTILINE)
segments = [(int(m.group(1)), decode_data(m.group(2))) for m in data_re.finditer(content)]

# 値が置かれたデータ区画の範囲 [開始, 終了) を、重ならない出現ごとにすべて返す.
def data_ranges(marker):
    ranges = []
    for start, data in segments:
        pos = data.find(marker)
        while pos != -1:
            ranges.append((start + pos, start + pos + len(marker)))
            pos = data.find(marker, pos + len(marker))
    return ranges

# 定数の参照の形. wasm2wat は 1 行 1 命令で出力するため、`i32.const` は直後の命令と合わせて読む.
#   (1) `i32.const <アドレス>`: 定数へのポインタとして渡す形. 定数の範囲の内側を指すものも含む.
#   (2) `i32.const <基底>` の直後の `*.load*  offset=<差分>`: コンパイラが差分をオフセットに畳んだ形. 基底 + 差分が範囲に入るものを参照とみなす.
#   (3) `i32.const` 以外が基底の `*.load*  offset=<差分>` (`local.get <添字>` など): 基底の値は追跡できないため、差分だけが範囲に入るものを参照とみなす.
# 定数の値は、実効アドレスの計算に合わせて 32 ビットの符号なしとして扱う.
# 直後の命令が比較や論理演算など数値として使う命令の場合は、同じ数値でもアドレスの参照とみなさない.
const_re = re.compile(r'^i32\.const\s+(-?\d+)$')
load_re = re.compile(r'^[if](?:32|64)\.load\w*(?:\s+offset=(\d+))?')
numeric_ops = {
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u",
    "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr",
    "i32.sub", "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u", "i32.clz", "i32.ctz", "i32.popcnt",
}

# 関数 1 つの中で、範囲を参照する命令の形を、出現順にすべて返す.
def reference_forms(fid, ranges):
    body = [line.strip() for line in funcs[fid][1]]
    forms = []
    for idx, line in enumerate(body):
        const = const_re.match(line)
        loaded = load_re.match(line)
        if const:
            base = int(const.group(1)) & 0xFFFFFFFF
            following = body[idx + 1] if idx + 1 < len(body) else ""
            folded = load_re.match(following)
            if folded:
                address = base + int(folded.group(1) or 0)
                form = f"{line}; {following}"
            elif following.split(" ")[0] in numeric_ops:
                continue
            else:
                address = base
                form = line
        elif loaded and not (idx > 0 and const_re.match(body[idx - 1])):
            address = int(loaded.group(1) or 0)
            form = f"{body[idx - 1] if idx > 0 else ''}; {line}"
        else:
            continue
        if any(start <= address < end for start, end in ranges):
            forms.append(form)
    return forms

def funcs_matching(chain, predicate):
    return sorted((fid for fid in chain if fid in funcs and predicate("\n".join(funcs[fid][1]))), key=lambda x: (len(x), x))

# 範囲を参照する関数を、番号の順に {関数: 命令の形の一覧} で返す.
def funcs_referencing(chain, ranges):
    refs = {fid: reference_forms(fid, ranges) for fid in chain if fid in funcs}
    return {fid: forms for fid, forms in sorted(refs.items(), key=lambda x: (len(x[0]), x[0])) if forms}

def distinct_forms(refs):
    return sorted({form for forms in refs.values() for form in forms})

# ゼロ書き込みのループ、または memory.fill によるゼロ埋めを持つ関数.
zero_loop_funcs = set()
for fid, (_, f_lines) in funcs.items():
    body = "\n".join(f_lines)
    if ("loop" in body and re.search(r'i32\.const\s+0\s*\n\s*i32\.store8\b', body)) or re.search(r'i32\.const\s+0\s*\n[^\n]*\n\s*memory\.fill\b', body):
        zero_loop_funcs.add(fid)

# 消去の関数の特定. `fidelogic_wasm_dealloc` の直接の呼び出し先のうち、ゼロ書き込みのループを持ち、他の関数を呼ばないただ 1 つの関数とする.
def direct_calls(fid):
    return [m.group(1) for line in funcs[fid][1] for m in call_pattern.finditer(line)]

dealloc_fid = exports.get("fidelogic_wasm_dealloc")
if not dealloc_fid or dealloc_fid not in funcs:
    print(f"Error: [{profile}] 本番シンボル 'fidelogic_wasm_dealloc' が見つかりません。", file=sys.stderr)
    sys.exit(1)
zeroize_candidates = sorted(fid for fid in set(direct_calls(dealloc_fid)) if fid in zero_loop_funcs and fid in funcs and not direct_calls(fid))
if len(zeroize_candidates) != 1:
    print(f"Error: [{profile}] 'fidelogic_wasm_dealloc' (func {dealloc_fid}) から消去の関数を特定できません (候補: {zeroize_candidates})。", file=sys.stderr)
    sys.exit(1)
zeroize_fid = zeroize_candidates[0]

# XChaCha20 の定数 (データ区画の "expand 32-byte k") を参照する命令.
chacha_ranges = data_ranges(b"expand 32-byte k")
if not chacha_ranges:
    print(f"Error: [{profile}] XChaCha20 の定数 'expand 32-byte k' がデータ区画に見つかりません。", file=sys.stderr)
    sys.exit(1)

# ダミー演算だけが使う定数. 値は、コアの slots.rs のダミー演算の定数と一致させる.
slot0_password = ("Slot 0 のダミーのパスワード", b"fidelogic-dummy-password-v1")
hkdf_salt = ("HKDF のダミーのソルト", bytes([0x55]) * 32)
hkdf_ikm = ("HKDF のダミーの入力鍵", bytes([0x66]) * 32)
aead_tag = ("AEAD のダミーのタグ", bytes([0xC3]) * 16)
unlock_markers = {
    "fidelogic_wasm_vault_unlock_password": [slot0_password, aead_tag],
    "fidelogic_wasm_vault_unlock_recovery_code": [hkdf_salt, hkdf_ikm, aead_tag],
    "fidelogic_wasm_vault_unlock_prf": [hkdf_salt, hkdf_ikm, aead_tag],
    "fidelogic_wasm_vault_reauth_password": [slot0_password, aead_tag],
    "fidelogic_wasm_vault_reauth_recovery_code": [hkdf_salt, hkdf_ikm, aead_tag],
}

for unlock_sym, dummy_markers in unlock_markers.items():
    unlock_fid = exports.get(unlock_sym)
    if not unlock_fid or unlock_fid not in funcs:
        print(f"Error: [{profile}] 本番シンボル '{unlock_sym}' が見つかりません。", file=sys.stderr)
        sys.exit(1)
    chain = trace_reachable(unlock_fid)

    # 本物の解錠とダミー演算は同じ暗号の関数を使うため、次の 4 つは、暗号の演算が解錠の経路に残っていることだけを確かめる.
    # (A) SHA-256 (HKDF-SHA256) の K 定数.
    sha_funcs = funcs_matching(chain, lambda b: "1116352408" in b or "1899447441" in b)
    # (B) Argon2id の Blake2b 初期化定数、または 64bit の回転と排他的論理和.
    argon_funcs = funcs_matching(chain, lambda b: "7640891576956012808" in b or ("i64.rotr" in b and "i64.xor" in b))
    # (C) XChaCha20 の定数の参照と、Poly1305 の 26bit のマスク (0x3ffffff). 検査用ビルドの復号との共通関数の数は、本番では使えない.
    chacha_refs = funcs_referencing(chain, chacha_ranges)
    chacha_funcs = list(chacha_refs)
    poly_funcs = funcs_matching(chain, lambda b: "67108863" in b)
    # (D) 消去の関数 (`dealloc` から特定したもの).
    zero_funcs = [zeroize_fid] if zeroize_fid in chain else []

    for label, found, hint in [
        ("HKDF-SHA256 の演算", sha_funcs, "HKDF-SHA256"),
        ("Argon2id の演算", argon_funcs, "Argon2id"),
        ("XChaCha20 の定数の参照", chacha_funcs, "AEAD"),
        ("Poly1305 の定数", poly_funcs, "AEAD"),
        ("ゼロ消去", zero_funcs, "ゼロ消去"),
    ]:
        if not found:
            print(f"Error: [{profile}] '{unlock_sym}' から{label}に到達できません！", file=sys.stderr)
            print(f"{hint}の演算が、改修またはコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
            sys.exit(1)
        via = f" via {distinct_forms(chacha_refs)}" if found is chacha_funcs else ""
        print(f"==> [{profile}] [SUCCESS] Verified '{unlock_sym}' reaches {label} -> funcs {found}{via}")

    # (E) ダミー演算だけが使う定数を参照する命令への到達.
    for label, marker in dummy_markers:
        ranges = data_ranges(marker)
        if not ranges:
            print(f"Error: [{profile}] {label}の定数がデータ区画に見つかりません。", file=sys.stderr)
            sys.exit(1)
        refs = funcs_referencing(chain, ranges)
        if not refs:
            print(f"Error: [{profile}] '{unlock_sym}' から{label}を参照する処理に到達できません！", file=sys.stderr)
            print("ダミー演算の呼び出しが、改修またはコンパイラ最適化 (DCE) により除去された可能性があります。", file=sys.stderr)
            sys.exit(1)
        print(f"==> [{profile}] [SUCCESS] Verified '{unlock_sym}' reaches dummy constant ({label}) -> funcs {list(refs)} via {distinct_forms(refs)}")
EOF

# GitHub Actions Step Summary の出力
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Dummy Slot Operations & DCE Verification Summary"
    echo ""
    echo "| Profile | Target Symbol | Dummy KDF / AEAD Preserved | Zeroize Stores | Result |"
    echo "| :--- | :--- | :--- | :--- | :--- |"
    echo "| \`profile-vault\` (inspection) | \`${TARGET_SYMBOL}\` | Argon2id, HKDF-SHA256, XChaCha20-Poly1305 | Preserved | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_unlock_password\` | Dummy constants (Slot 0 password, AEAD tag) referenced | - | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_unlock_recovery_code\` | Dummy constants (HKDF, AEAD tag) referenced | - | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_unlock_prf\` | Dummy constants (HKDF, AEAD tag) referenced | - | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_reauth_password\` | Dummy constants (Slot 0 password, AEAD tag) referenced | - | **PASS** |"
    echo "| \`profile-vault\` (inspection) | \`vault_reauth_recovery_code\` | Dummy constants (HKDF, AEAD tag) referenced | - | **PASS** |"
    echo "| \`profile-vault\` (production) | \`vault_unlock_password\`, \`vault_unlock_recovery_code\`, \`vault_unlock_prf\`, \`vault_reauth_password\`, \`vault_reauth_recovery_code\` | HKDF-SHA256, Argon2id, XChaCha20 / Poly1305 constants reachable; dummy constants referenced | Reachable | **PASS** |"
    echo ""
    echo "WebAssembly逆アセンブル解析により、本番ビルド (\`profile-vault\`) の解錠・再認証のエクスポートから暗号の演算とダミー演算の定数への到達を確認しました。以下は検査用ビルドの確認です。ダミー暗号演算パイプライン (Argon2id, HKDF-SHA256, AEAD復号) および鍵メモリ消去処理がコンパイラ最適化 (DCE) で除去されず残存していることを確認しました。検査は定数の参照と関数への到達の確認で、所要時間は確かめません。"
  } >> "${GITHUB_STEP_SUMMARY}"
fi

echo ""
echo "==> [SUCCESS] Verified dummy slot crypto operations (Argon2id, HKDF, AEAD, Zeroize) are preserved in the Wasm inspection and production builds."
