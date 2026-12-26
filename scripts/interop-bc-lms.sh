#!/usr/bin/env bash
# Bouncy Castle（Java）との HSS/LMS（RFC 8554・RFC 9708・RFC 9802）の相互運用の確認。
#
#  1. pqctsa が鍵ファイルの HSS の鍵（`pqctsa lms-keygen`）でトークンを発行し、BC で検証する。
#     TSA 証明書は試験用の SLH-DSA のルート（testdata/pki/slhdsa/root.*）で発行する。2 層と 3 層、W1・W2・W4・W8
#  2. BC で HSS/LMS の鍵（H10・H15・H20 を含む）と TSA 証明書を作り、BC が TSA になって発行したトークンを pqctsa で検証する
#     （pqctsa の検証は自分で書いたものなので、pqctsa では作れない H15・H20 の木をここで確かめる）
#  3. すべてハッシュベースの系統：BC で HSS のルート CA を作り、
#     a. pqctsa の HSS の鍵に、そのルートで TSA 証明書を発行する → pqctsa が発行 → BC と pqctsa で検証する
#     b. BC の HSS の TSA の鍵に、そのルートで TSA 証明書を発行する → BC が発行 → pqctsa で検証する
#
# 鍵と状態ファイルは target/interop-bc-lms に作り、毎回作り直す（状態のある鍵なので、残して使い回さない）。
# 要るもの：Java 17 以降、OpenSSL（要求の作成。1.1.1 でもよい）、BC の jar（scripts/interop-bc.sh と同じ。BC_DIR）。
# BC の jar がないときは、先に scripts/interop-bc.sh を実行する（jar を取得して照合する）。
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
BC_VERSION="${BC_VERSION:-1.87}"
BC_DIR="${BC_DIR:-target/bc}"
OPENSSL="${OPENSSL:-openssl}"
for a in bcprov bcpkix bcutil; do
  [ -f "$BC_DIR/$a-jdk18on-$BC_VERSION.jar" ] || { echo "BC の jar がありません: $BC_DIR（先に scripts/interop-bc.sh を実行してください）"; exit 1; }
done
. scripts/bc-classpath.sh
CP=$(bc_classpath "$BC_DIR" "$BC_VERSION") || { echo "BC の jar がそろっていません: $BC_DIR"; exit 1; }
J=(java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" scripts/bc-interop/BcInterop.java)
bc() { "${J[@]}" "$@" 2>&1 | grep -v "^ノート:\|^Note:"; return "${PIPESTATUS[0]}"; }

cargo build -q --release --features slh-dsa,lms --bin pqctsa --example tsa_cert
T="${CARGO_TARGET_DIR:-target}"
BIN=$T/release/pqctsa; [ -x "$BIN.exe" ] && BIN="$BIN.exe"
CERT=$T/release/examples/tsa_cert; [ -x "$CERT.exe" ] && CERT="$CERT.exe"
W=target/interop-bc-lms; rm -rf "$W"; mkdir -p "$W"
SLH=testdata/pki/slhdsa
echo "PQC TSA Bouncy Castle HSS/LMS interop" > "$W/data.txt"
query() { "$OPENSSL" ts -query -data "$W/data.txt" -sha256 -cert -tspolicy "$1" -out "$2" 2>/dev/null; }

# config <ファイル> <ポリシー OID> <鍵> <状態> <証明書>（パスは設定ファイルからの相対）
config() {
  printf '[tsa]\ndefault_policy = "%s"\n[serial]\nstate_file = "serial-%s.state"\nregistry_file = "serial-%s.registry"\n[[policy]]\noid = "%s"\nalgorithm = "HSS-LMS"\nkey = "%s"\nlms_state = "%s"\nlms_reserve = 1\ncert = "%s"\n' \
    "$2" "$2" "$2" "$2" "$3" "$4" "$5" > "$1"
  "$BIN" serial-init --config "$1" --node-id 1 --generation 1 >/dev/null
}

echo "== 1. pqctsa の HSS の鍵（鍵ファイル）で発行 → BC で検証"
i=0
for levels in "H5/W8,H10/W4" "H5/W1,H5/W2,H5/W8"; do
  i=$((i+1))
  name="pq$i"
  "$BIN" lms-keygen --levels "$levels" --key-out "$W/$name.p8" --state-out "$W/$name.state" --pub-out "$W/$name.spki.der"
  bc spki-info "$W/$name.spki.der"
  "$CERT" "$SLH/root.der" "$SLH/root.key" "$W/$name.spki.der" "$W/$name"
  config "$W/$name.toml" "0.1.2.8.$i" "$name.p8" "$name.state" "$name.der"
  query "0.1.2.8.$i" "$W/$name.tsq"
  "$BIN" stamp --config "$W/$name.toml" --in "$W/$name.tsq" --out "$W/$name.tsr" >/dev/null
  echo "-- $levels"
  bc verify-tsr "$W/$name.tsr" "$W/$name.tsq" "$SLH/root.pem" -
done

echo "== 2. BC の HSS/LMS の鍵で BC が発行 → pqctsa で検証"
i=0
for levels in "H10/W8" "H15/W4" "H20/W1" "H10/W2,H5/W8"; do
  i=$((i+1))
  name="bc$i"
  bc make-tsa "LMS:$levels" "$SLH/root.key" "$SLH/root.pem" "$W/$name"
  query "0.1.2.8.1$i" "$W/$name.tsq"
  bc stamp "$W/$name" LMS "$W/$name.tsq" "$W/$name.tsr" -
  echo "-- $levels"
  "$BIN" verify --in "$W/$name.tsr" --query "$W/$name.tsq" --data "$W/data.txt" --ca "$SLH/root.pem" | sed -n '1,3s/^/    /p'
done

echo "== 3. BC の HSS のルート CA の下の系統（すべてハッシュベース）"
bc make-root "LMS:H10/W8,H5/W8" "$W/hssroot"
echo "-- 3a. pqctsa の HSS の鍵に BC の HSS のルートが発行 → pqctsa が発行 → BC と pqctsa で検証"
"$BIN" lms-keygen --levels "H5/W8,H5/W8" --key-out "$W/pq3.p8" --state-out "$W/pq3.state" --pub-out "$W/pq3.spki.der"
bc issue-tsa "$W/hssroot.p8" "$W/hssroot.pem" "$W/pq3.spki.der" "$W/pq3"
config "$W/pq3.toml" 0.1.2.8.9 pq3.p8 pq3.state pq3.der
query 0.1.2.8.9 "$W/pq3.tsq"
"$BIN" stamp --config "$W/pq3.toml" --in "$W/pq3.tsq" --out "$W/pq3.tsr" >/dev/null
bc verify-tsr "$W/pq3.tsr" "$W/pq3.tsq" "$W/hssroot.pem" -
"$BIN" verify --in "$W/pq3.tsr" --query "$W/pq3.tsq" --data "$W/data.txt" --ca "$W/hssroot.pem" | sed -n '1,3s/^/    /p'
echo "-- 3b. BC の HSS の TSA の鍵に BC の HSS のルートが発行 → BC が発行 → pqctsa で検証"
bc make-tsa "LMS:H5/W8,H5/W4" "$W/hssroot.p8" "$W/hssroot.pem" "$W/bc9"
query 0.1.2.8.19 "$W/bc9.tsq"
bc stamp "$W/bc9" LMS "$W/bc9.tsq" "$W/bc9.tsr" -
"$BIN" verify --in "$W/bc9.tsr" --query "$W/bc9.tsq" --data "$W/data.txt" --ca "$W/hssroot.pem" | sed -n '1,3s/^/    /p'
echo "== 完了（Bouncy Castle $BC_VERSION、HSS/LMS）"
