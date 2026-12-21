#!/usr/bin/env bash
# 自作の疑似 HSM（pqhsm）で HSM の試験を流す（docs/pqhsm-design.md 8 章）。Windows（Git Bash）でも Linux でも動く。
# 一時フォルダにトークンを作り、SO PIN と利用者の PIN は毎回乱数で作る（トークンの初期化は試験の中で行う）。
#
# 使い方: scripts/hsm-test-pqhsm.sh [cargo test の追加の引数（--features slh-dsa など）]
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --release -p pqhsm
TARGET="${CARGO_TARGET_DIR:-target}"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) MODULE="$TARGET/release/pqhsm.dll" ;;
  Darwin) MODULE="$TARGET/release/libpqhsm.dylib" ;;
  *) MODULE="$TARGET/release/libpqhsm.so" ;;
esac
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
rnd() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
export PQHSM_DIR="$WORK"
export PQCTSA_TEST_PKCS11_MODULE="$(cd "$(dirname "$MODULE")" && pwd)/$(basename "$MODULE")"
export PQCTSA_TEST_PKCS11_TOKEN="pqctsa-test"
export PQCTSA_TEST_PKCS11_SO_PIN="$(rnd)"
export PQCTSA_HSM_PIN="$(rnd)"
echo "== PKCS#11 モジュール: $PQCTSA_TEST_PKCS11_MODULE"
cargo test --release --test hsm_pkcs11 "$@" -- --test-threads=1 ${NOCAPTURE:-}
