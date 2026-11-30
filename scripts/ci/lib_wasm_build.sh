#!/usr/bin/env bash
# 検査と配布に使うWasmの、ビルドと最適化の関数。`source` して使う。
#
# ビルドは `--locked` とし、成果物に残る絶対パスは固定の名前へ置き換える。
# OS、CPUアーキテクチャ、ツールの版が同じなら、チェックアウト先と `CARGO_HOME` が違っても、同じバイト列になる。

# 配布する本番ビルドのフィーチャー。
DIST_WASM_FEATURES="profile-vault"

# 相対パスを、現在のディレクトリを起点にした絶対パスにする。末尾の `/` は除く。
absolute_path() { # <パス>
  local path="${1%/}"
  case "${path}" in
    /*) printf '%s\n' "${path}" ;;
    *) printf '%s\n' "${PWD}/${path}" ;;
  esac
}

# 成果物に残りうる絶対パスと置き換え先を、1行に1組ずつ `置き換える前=置き換えた後` で出力する。
# rustcは後に指定した組を優先するため、内側になりうるディレクトリを後に並べる。
wasm_path_prefixes() { # <リポジトリ> <出力先>
  local repo_root="$1" target_dir="$2" cargo_home sysroot commit_hash
  cargo_home="$(absolute_path "${CARGO_HOME:-${HOME}/.cargo}")"
  sysroot="$(cd "${repo_root}" && rustc --print sysroot)"
  commit_hash="$(cd "${repo_root}" && rustc -vV | sed -n 's/^commit-hash: //p')"
  if [ -z "${sysroot}" ] || [ -z "${commit_hash}" ]; then
    echo "Error: rustcのsysrootかcommit-hashの取得に失敗しました。" >&2
    return 1
  fi
  # 標準ライブラリのソースは、`rust-src` が無い環境と同じ `/rustc/<commit-hash>` にする。
  printf '%s=%s\n' \
    "${repo_root}" "/src" \
    "${target_dir}" "/target" \
    "${cargo_home}" "/cargo" \
    "${sysroot}/lib/rustlib/src/rust" "/rustc/${commit_hash}"
}

# 指定のフィーチャーで `fidelogic-wasm` をリリースビルドする。
# 成果物は `<出力先>/wasm32-unknown-unknown/release/fidelogic_wasm.wasm` である。
# 呼び出し元の `RUSTFLAGS` は引き継がない。出力先は絶対パスで指定する。
build_wasm() { # <リポジトリ> <フィーチャー> <出力先>
  local repo_root="$1" features="$2" target_dir="$3"
  local prefixes prefix flags="" separator=$'\x1f'
  prefixes="$(wasm_path_prefixes "${repo_root}" "${target_dir}")"
  while IFS= read -r prefix; do
    flags="${flags:+${flags}${separator}}--remap-path-prefix=${prefix}"
  done <<< "${prefixes}"

  # `CARGO_ENCODED_RUSTFLAGS` は区切りが空白でないため、空白を含むパスも渡せる。
  (
    cd "${repo_root}"
    CARGO_ENCODED_RUSTFLAGS="${flags}" cargo build --locked -p fidelogic-wasm \
      --target wasm32-unknown-unknown \
      --release \
      --no-default-features \
      --features "${features}" \
      --target-dir "${target_dir}"
  )
}

# 最適化 (`wasm-opt`) の適用。
# Rust の wasm32-unknown-unknown ターゲット標準機能セット
# (bulk-memory, sign-ext, nontrapping-float-to-int)
# の検証エラーを防ぐため、対応する feature flag を明示指定。
# CI以外で `wasm-opt` が無い場合は、未最適化のバイナリを出力に複製する。
optimize_wasm() { # <入力> <出力>
  local raw_bin="$1" opt_bin="$2"
  if command -v wasm-opt >/dev/null 2>&1; then
    echo "==> Applying wasm-opt -Oz to ${opt_bin##*/}..."
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --strip-debug --strip-producers --vacuum "${raw_bin}" -o "${opt_bin}"
  else
    if [ -n "${CI:-}" ]; then
      echo "Error: CI環境では 'wasm-opt' (binaryen) が必須です。" >&2
      exit 1
    fi
    echo "Warning: 'wasm-opt' が見つかりません。未最適化Rawバイナリを検査対象とします。" >&2
    cp "${raw_bin}" "${opt_bin}"
  fi
}

# 成果物に、ビルドした環境の絶対パスが残っていないことを確かめる。
# `build_wasm` と同じリポジトリ、出力先、`CARGO_HOME` で呼ぶ。
# 置き換えの指定の漏れを検出するため、調べるパスは `wasm_path_prefixes` を使わずに求める。
assert_no_host_paths() { # <成果物> <リポジトリ> <出力先>
  local wasm="$1" repo_root="$2" target_dir="$3" cargo_home sysroot host_path found=0
  cargo_home="$(absolute_path "${CARGO_HOME:-${HOME}/.cargo}")"
  sysroot="$(cd "${repo_root}" && rustc --print sysroot)"
  for host_path in "${repo_root}" "${target_dir}" "${cargo_home}" "${sysroot}"; do
    if [ -z "${host_path}" ]; then
      echo "Error: 調べるパスが空のため、絶対パスの確認に失敗しました。" >&2
      return 1
    fi
    if LC_ALL=C grep -a -q -F -e "${host_path}" "${wasm}"; then
      echo "Error: ${wasm} にビルド環境のパス ${host_path} が残ったため失敗しました。" >&2
      found=1
    fi
  done
  return "${found}"
}

# ファイルのSHA-256 (16進) を出力する。
sha256_of() { # <ファイル>
  local output
  if command -v sha256sum >/dev/null 2>&1; then
    output="$(sha256sum "$1")"
  else
    output="$(shasum -a 256 "$1")"
  fi
  printf '%s\n' "${output%% *}"
}
