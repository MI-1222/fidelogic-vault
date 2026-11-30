#!/usr/bin/env bash
# 公開するnpmパッケージのtarballを、公開の前に検める。
#
# 使い方: `./scripts/ci/verify_release_package.sh <tarball> <検査した dist の要約値>`
#
# 次のいずれかに当てはまれば失敗する。
# - `package/` の外を指す項目や、通常のファイルとディレクトリ以外の項目がある
# - `package/LICENSE` が無い
# - 含まれる `dist/` の要約値 (`digest_package_dist.sh`) が、CIで検査した `dist/` の値と違う
set -euo pipefail

if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ -z "$2" ]; then
  echo "Usage: $0 <tarball> <expected-dist-digest>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARBALL="$1"
EXPECTED_DIGEST="$2"

entries="$(tar -tzf "${TARBALL}")"
if printf '%s\n' "${entries}" | grep -Ev '^package/' | grep -q . \
  || printf '%s\n' "${entries}" | grep -Eq '(^|/)\.\.(/|$)'; then
  echo "Error: package/ の外を指す項目があるため、パッケージの検証に失敗しました。" >&2
  exit 1
fi
# 項目の種類は、一覧の詳細表示の先頭の文字で判定する (`-` は通常のファイル、`d` はディレクトリ)。
if tar -tvzf "${TARBALL}" | cut -c1 | grep -qv '[-d]'; then
  echo "Error: 通常のファイル以外の項目があるため、パッケージの検証に失敗しました。" >&2
  exit 1
fi
if ! printf '%s\n' "${entries}" | grep -qx 'package/LICENSE'; then
  echo "Error: LICENSE が無いため、パッケージの検証に失敗しました。" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fidelogic-release.XXXXXX")"
# 一時ディレクトリの後始末。`trash` がある環境では、復元できる形で削除する。
cleanup() {
  if command -v trash >/dev/null 2>&1; then
    trash "${WORK_DIR}"
  else
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

tar -xzf "${TARBALL}" -C "${WORK_DIR}" --no-same-owner --no-same-permissions
if [ ! -d "${WORK_DIR}/package/dist" ]; then
  echo "Error: dist/ が無いため、パッケージの検証に失敗しました。" >&2
  exit 1
fi

actual_digest="$("${SCRIPT_DIR}/digest_package_dist.sh" "${WORK_DIR}/package/dist")"
if [ "${actual_digest}" != "${EXPECTED_DIGEST}" ]; then
  echo "Error: dist/ が検査したものと違うため、パッケージの検証に失敗しました。" >&2
  echo "  検査した dist/: ${EXPECTED_DIGEST}" >&2
  echo "  tarball の dist/: ${actual_digest}" >&2
  exit 1
fi

echo "==> [SUCCESS] tarball の dist/ は検査したものと一致しました (${actual_digest})。"
