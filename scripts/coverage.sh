#!/usr/bin/env bash
# 試験の網羅率を測る。Windows（Git Bash）でも Linux でも動く。
# 要るもの：cargo-llvm-cov と llvm-tools（rustup component add llvm-tools-preview）。
#
# 1. ふつうの試験（cargo test --workspace --features slh-dsa）
# 2. TSA 側の HSM の試験（tests/hsm_pkcs11.rs）を自作の疑似 HSM（pqhsm）で
# をまとめて測り、ファイルごとの表を出す。HTML の詳しい報告は target/llvm-cov/html/index.html。
#
# 使い方: scripts/coverage.sh [--html]
set -euo pipefail
cd "$(dirname "$0")/.."

cargo llvm-cov clean --workspace
cargo llvm-cov --no-report --workspace --features slh-dsa

# HSM の試験（scripts/hsm-test-pqhsm.sh と同じ準備）。モジュール（pqhsm.dll など）自体は測らない
# （pqhsm の網羅率は 1. の pqhsm の試験で測っている）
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
cargo llvm-cov --no-report --features slh-dsa --test hsm_pkcs11 -- --test-threads=1

if [ "${1:-}" = "--html" ]; then
  cargo llvm-cov report --workspace --html
  echo "HTML: target/llvm-cov/html/index.html"
fi
cargo llvm-cov report --workspace --summary-only
