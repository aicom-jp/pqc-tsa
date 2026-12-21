#!/usr/bin/env bash
# コンポジットのタイムスタンプを発行し、別の実装（Python。このリポジトリには含まれていない）で検証する。
# OpenSSL 3.5 はコンポジットに対応していないので、openssl ts -verify・cms -verify では検証できない（試して記録する）。
#
# 使い方: scripts/interop-composite-cms.sh <composite_mldsa.py のあるフォルダ>
#   要るもの：scripts/make-test-composite.sh で作った鍵と証明書、Python、OpenSSL（要求の作成。
#   別の実装は OpenSSL 3.5 以降を使う：環境変数 OPENSSL）
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
proto="${1:?composite_mldsa.py のあるフォルダを指定してください}"
OPENSSL="${OPENSSL:-openssl}"
# python3 は Windows ではストアへの案内だけのことがあるので、実際に動くものを選ぶ
if [ -z "${PYTHON:-}" ]; then
  for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PYTHON=$c; break; }; done
fi
cargo build -q --release
T="${CARGO_TARGET_DIR:-target}"
BIN=$T/release/pqctsa; [ -x "$BIN.exe" ] && BIN="$BIN.exe"
W=target/interop-composite-cms; rm -rf "$W" target/tsa-run-composite; mkdir -p "$W" target/tsa-run-composite
CFG=config/tsa.test-composite.toml
"$BIN" serial-init --config $CFG --node-id 1 --generation 1 >/dev/null
echo "PQC TSA composite interop" > "$W/data.txt"
resps=()
for p in 1 2 3; do
  pol=0.1.2.2.$p
  "$OPENSSL" ts -query -data "$W/data.txt" -sha512 -cert -tspolicy $pol -out "$W/req-$p.tsq" 2>/dev/null
  "$BIN" stamp --config $CFG --in "$W/req-$p.tsq" --out "$W/resp-$p.tsr"
  "$BIN" verify --in "$W/resp-$p.tsr" --query "$W/req-$p.tsq" --data "$W/data.txt" \
    --ca testdata/pki/mldsa/root.pem --intermediate testdata/pki/mldsa/inter.pem | sed -n '1,2p'
  resps+=("$W/resp-$p.tsr")
done
"$PYTHON" scripts/interop-composite-cms.py "$proto" "${resps[@]}"
