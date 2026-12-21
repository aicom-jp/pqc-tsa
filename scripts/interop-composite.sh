#!/usr/bin/env bash
# Rust のコンポジット署名を、別の実装（Python。OpenSSL 3.5 以降を部品に使う）で検証する。
#
# 使い方: scripts/interop-composite.sh <composite_mldsa.py のあるフォルダ>
#   OpenSSL 3.5 以降が要る（環境変数 OPENSSL で指定。別の実装がこれを使う）。
#   注意：別の実装はこのリポジトリに含まれていないので、この試験はそれを持っている人だけが再現できる。
set -euo pipefail
cd "$(dirname "$0")/.."
proto="${1:?composite_mldsa.py のあるフォルダを指定してください}"
out=target/interop-composite
mkdir -p "$out"
if [ -z "${PYTHON:-}" ]; then
  for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PYTHON=$c; break; }; done
fi
cargo run -q --release --example composite_dump > "$out/rust-signatures.json"
"${PYTHON:?Python が見つかりません}" scripts/interop-composite.py "$proto" "$out/rust-signatures.json"
