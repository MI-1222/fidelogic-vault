#!/usr/bin/env bash
# 配布するtarballの版を検め、標準出力に版を出す。
#
# 使い方: `./scripts/ci/check_release_version.sh <tarball>`。
#
# 版は tarball の `package/package.json` から読む。次のいずれかに当てはまれば失敗する。
# - 版が `<major>.<minor>.<patch>` か、それに英数字、`.`、`-` からなる `-<pre-release>` を付けた形でない (ビルドメタデータは認めない。pre-release の細かい形式は調べない)。
# - 版が `0.0.0` である (未公開を表す値)。
# - tarball の名前が `fidelogic-vault-<版>.tgz` でない。
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "Usage: $0 <tarball>" >&2
  exit 2
fi

TARBALL="$1"

if ! manifest="$(tar -xzOf "${TARBALL}" package/package.json)"; then
  echo "Error: package/package.json を読めないため、検証に失敗しました。" >&2
  exit 1
fi
if ! version="$(printf '%s' "${manifest}" | jq -er '.version | strings')"; then
  echo "Error: package.json に文字列の version が無いため、検証に失敗しました。" >&2
  exit 1
fi

semver_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
if ! [[ "${version}" =~ ${semver_pattern} ]]; then
  echo "Error: 版 (${version}) が配布の書式に合わないため、検証に失敗しました。" >&2
  exit 1
fi
if [ "${version}" = "0.0.0" ]; then
  echo "Error: 版が未公開を表す 0.0.0 のため、検証に失敗しました。package.json の version を設定してください。" >&2
  exit 1
fi
if [ "$(basename "${TARBALL}")" != "fidelogic-vault-${version}.tgz" ]; then
  echo "Error: tarball の名前が版 (${version}) と合わないため、検証に失敗しました。" >&2
  exit 1
fi

printf '%s\n' "${version}"
