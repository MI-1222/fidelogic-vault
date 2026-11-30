#!/usr/bin/env bash
# npmパッケージの `dist/` の内容を、1つの要約値にまとめて出力する。
#
# 使い方: `./scripts/ci/digest_package_dist.sh <dist のディレクトリ>`
#
# CIで検査した `dist/` と、公開するtarballの `dist/` が同じであることを照合するために使う。
# 標準エラー出力に、ファイルごとのSHA-256を相対パスの順に出し、標準出力には、その一覧のSHA-256だけを出す。
# 通常のファイルとディレクトリ以外 (シンボリックリンクなど) があれば失敗する。
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  echo "Usage: $0 <dist-dir>" >&2
  exit 2
fi

sha256_stdin() {
  local output
  if command -v sha256sum >/dev/null 2>&1; then
    output="$(sha256sum)"
  else
    output="$(shasum -a 256)"
  fi
  printf '%s\n' "${output%% *}"
}

cd "$1"

others="$(find . ! -type d ! -type f)"
if [ -n "${others}" ]; then
  echo "Error: 通常のファイル以外があるため、要約値の計算に失敗しました。" >&2
  echo "${others}" >&2
  exit 1
fi

listing="$(
  find . -type f | LC_ALL=C sort | while IFS= read -r path; do
    printf '%s  %s\n' "$(sha256_stdin < "${path}")" "${path#./}"
  done
)"
if [ -z "${listing}" ]; then
  echo "Error: ファイルが無いため、要約値の計算に失敗しました。" >&2
  exit 1
fi

printf '%s\n' "${listing}" >&2
printf '%s\n' "${listing}" | sha256_stdin
