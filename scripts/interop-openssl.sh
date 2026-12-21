#!/usr/bin/env bash
# OpenSSL との相互運用の確認。
# OpenSSL が作った要求を受け付け、発行したトークンを OpenSSL で検証する。
#   - openssl ts -verify      : RFC 3161 の検証
#   - openssl cms -verify     : CMS としての署名と証明書チェーンの検証
# 使い方: OPENSSL=/path/to/openssl scripts/interop-openssl.sh [--features slh-dsa]
set -uo pipefail
export MSYS_NO_PATHCONV=1
OPENSSL="${OPENSSL:-openssl}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -q --release "$@" || exit 1
BIN=target/release/pqctsa
[ -x "$BIN.exe" ] && BIN="$BIN.exe"
W=target/interop; rm -rf "$W"; mkdir -p "$W"
FAIL=0
trap 'rm -f config/.interop-*.toml' EXIT
echo "$("$OPENSSL" version)"

run() { # name config policy hash root untrusted
  local name=$1 cfg=$2 pol=$3 hash=$4 root=$5 untrusted=$6 d="$W/$1"
  mkdir -p "$d"
  sed -e "s|../target/[a-z-]*/|../$d/|" "$cfg" > "$d/tsa.toml"
  # 設定の相対パスを config/ からのパスのまま使うため、config/ に一時ファイルを置く
  cp "$d/tsa.toml" "config/.interop-$name.toml"
  "$BIN" serial-init --config "config/.interop-$name.toml" --node-id 1 --generation 1 >/dev/null || { echo "[$name] 採番の初期化: 失敗"; FAIL=1; return; }
  echo "PQC TSA interop $name" > "$d/data.txt"
  "$OPENSSL" ts -query -data "$d/data.txt" "-$hash" -cert -tspolicy "$pol" -out "$d/req.tsq" 2>/dev/null
  "$BIN" stamp --config "config/.interop-$name.toml" --in "$d/req.tsq" --out "$d/resp.tsr" >/dev/null || { echo "[$name] 発行: 失敗"; FAIL=1; return; }
  rm -f "config/.interop-$name.toml"
  "$OPENSSL" ts -reply -in "$d/resp.tsr" -token_out -out "$d/token.der" 2>/dev/null
  local u=(); [ -n "$untrusted" ] && u=(-untrusted "$untrusted")
  local ts cms
  ts=$("$OPENSSL" ts -verify -in "$d/resp.tsr" -queryfile "$d/req.tsq" -CAfile "$root" "${u[@]}" 2>&1 | grep -E "^Verification" || true)
  local c=(); [ -n "$untrusted" ] && c=(-certfile "$untrusted")
  cms=$("$OPENSSL" cms -verify -inform DER -in "$d/token.der" -binary -CAfile "$root" "${c[@]}" -purpose timestampsign -out "$d/content.out" 2>&1 | grep -E "Verification|verification failure" | head -1)
  rm -f "$d/content.out"
  printf '[%s] 大きさ %s バイト / ts -verify: %s / cms -verify: %s\n' "$name" "$(wc -c < "$d/resp.tsr" | tr -d ' ')" "${ts:-失敗}" "${cms:-失敗}"
  # ts -verify は OpenSSL が ML-DSA・SLH-DSA の TSA に対応していないため失敗する（既知の制約）。cms -verify の失敗だけを失敗とする
  [[ "$cms" == *"successful"* ]] || FAIL=1
}

P=testdata/pki
run ml-dsa-65 config/tsa.test.toml 0.1.2.1.1 sha512 $P/mldsa/root.pem $P/mldsa/inter.pem
run ml-dsa-87 config/tsa.test.toml 0.1.2.1.2 sha512 $P/mldsa/root.pem $P/mldsa/inter.pem
run ml-dsa-44 config/tsa.test.toml 0.1.2.1.3 sha256 $P/mldsa/root.pem $P/mldsa/inter.pem
if [[ " $* " == *"slh-dsa"* ]]; then
  run slh-dsa-128s config/tsa.test-slhdsa.toml 0.1.2.1.4 sha256 $P/slhdsa/root.pem ""
fi
[ "$FAIL" = 0 ] || { echo "失敗があります"; exit 1; }
