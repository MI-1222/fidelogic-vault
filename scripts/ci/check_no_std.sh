#!/usr/bin/env bash
# `no_std` 構成でクレートがコンパイルできることを確かめるスクリプト。
# `wasm32-unknown-unknown` ターゲットは `std` を持つため、依存クレートの `std` の使用は検出しない。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

echo "==> [1/5] Checking fidelogic-core with default features disabled (no_std baseline)..."
cargo check -p fidelogic-core --target wasm32-unknown-unknown --no-default-features

echo "==> [2/5] Checking fidelogic-core with profile-lite (no_std)..."
cargo check -p fidelogic-core --target wasm32-unknown-unknown --no-default-features --features profile-lite

echo "==> [3/5] Checking fidelogic-core with profile-vault (no_std)..."
cargo check -p fidelogic-core --target wasm32-unknown-unknown --no-default-features --features profile-vault

echo "==> [4/5] Checking fidelogic-wasm with profile-lite (no_std)..."
cargo check -p fidelogic-wasm --target wasm32-unknown-unknown --no-default-features --features profile-lite

echo "==> [5/5] Checking fidelogic-wasm with profile-vault (no_std)..."
cargo check -p fidelogic-wasm --target wasm32-unknown-unknown --no-default-features --features profile-vault

echo "==> [SUCCESS] All no_std target checks passed successfully."
