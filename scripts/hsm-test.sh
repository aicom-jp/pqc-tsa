#!/usr/bin/env bash
# HSM（PKCS#11）の試験（docs/hsm-design.md 6 章）。Linux（開発では WSL2 の Ubuntu 26.04）で動かす。
#
# 一時的なトークンを作り、SO PIN と利用者の PIN を毎回乱数で作って試験に渡す。
#   PKCS11_MODULE : 使う PKCS#11 モジュール（既定は Kryoptic）。自作の疑似 HSM に切り替えるときはここを変える
#   CARGO_TARGET_DIR : ビルドの出力先（既定 ~/pqctsa-target。/mnt/c の下は遅いため）
#
# 使い方: scripts/hsm-test.sh [cargo test の追加の引数（--features slh-dsa など）]
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
MODULE="${PKCS11_MODULE:-/opt/src/kryoptic/target/release/libkryoptic_pkcs11.so}"
# PKCS11_MODULE=pqhsm のときは自作の疑似 HSM をビルドして使う（トークンは PQHSM_DIR に置く）
USE_PQHSM=0
if [ "$MODULE" = "pqhsm" ]; then
  USE_PQHSM=1
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/pqctsa-target}"
[ "$MODULE" = "pqhsm" ] || [ -f "$MODULE" ] || { echo "PKCS#11 モジュールがありません: $MODULE"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TOKEN="pqctsa-test"
SO_PIN="$(openssl rand -hex 16)"
USER_PIN="$(openssl rand -hex 16)"

# Kryoptic のトークン（SQLite）。ほかのモジュールでは使われない
cat > "$WORK/kryoptic.conf" <<CONF
[[slots]]
slot = 1
dbtype = "sqlite"
dbargs = "$WORK/token.sql"
CONF
export KRYOPTIC_CONF="$WORK/kryoptic.conf"
export PQHSM_DIR="$WORK"
if [ "$USE_PQHSM" = 1 ]; then
  cargo build -q --release -p pqhsm
  MODULE="$CARGO_TARGET_DIR/release/libpqhsm.so"
fi

pkcs11-tool --module "$MODULE" --init-token --label "$TOKEN" --so-pin "$SO_PIN" >/dev/null
pkcs11-tool --module "$MODULE" --token-label "$TOKEN" --login --login-type so --so-pin "$SO_PIN" \
  --init-pin --pin "$USER_PIN" >/dev/null

export PQCTSA_TEST_PKCS11_MODULE="$MODULE"
export PQCTSA_TEST_PKCS11_TOKEN="$TOKEN"
export PQCTSA_HSM_PIN="$USER_PIN"
echo "== PKCS#11 モジュール: $MODULE"
cargo test --release --test hsm_pkcs11 "$@" -- --test-threads=1 ${NOCAPTURE:-}
