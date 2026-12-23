#!/usr/bin/env bash
# HSM（PKCS#11）を使った端から端までの確認（docs/hsm-design.md 6 章）。Linux（WSL2 の Ubuntu 26.04 など）で動かす。
#
#  1. 一時的なトークンを作る（PIN は毎回乱数）
#  2. pqctsa hsm-keygen で HSM の中に ML-DSA-65 の鍵を作る（秘密鍵は外に出ない）
#  3. 試験用の中間 CA（testdata/pki/mldsa）で、その公開鍵に TSA 証明書を発行する
#  4. HSM の鍵でトークンを発行し、pqctsa verify と openssl cms -verify で検証する
#     コンポジット：方式1（2つの鍵）の MLDSA65-ECDSA-P256-SHA512 と、自作の疑似 HSM では方式2（1つの鍵）の
#     MLDSA87-ECDSA-P384-SHA512 でも発行する。証明書は examples/composite_tsa_cert.rs で発行し、検証は pqctsa verify
#     （OpenSSL 3.5 はコンポジットに対応していない）
#     SLH-DSA（CRYPTREC 暗号リストの改定案（2026年10月の意見募集）の PQC リストに載る SLH-DSA-SHAKE-192s。digestAlgorithm は SHAKE256）でも
#     発行し、openssl cms -verify で検証する。証明書は試験用の SLH-DSA のルート（testdata/pki/slhdsa）で発行する
#  5. HSM の秘密鍵が取り出せない属性になっていることを確かめる
#
#   PKCS11_MODULE : PKCS#11 モジュール（既定は Kryoptic）。自作の疑似 HSM に切り替えるときはここを変える
#   OPENSSL       : OpenSSL 3.5 以降（既定は openssl）
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
MODULE="${PKCS11_MODULE:-/opt/src/kryoptic/target/release/libkryoptic_pkcs11.so}"
# PKCS11_MODULE=pqhsm のときは自作の疑似 HSM をビルドして使う（トークンは PQHSM_DIR に置く）
USE_PQHSM=0
if [ "$MODULE" = "pqhsm" ]; then
  USE_PQHSM=1
fi
OPENSSL="${OPENSSL:-openssl}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/pqctsa-target}"
cargo build -q --release --features slh-dsa
cargo build -q --release --example composite_tsa_cert
BIN="$CARGO_TARGET_DIR/release/pqctsa"
CERTGEN="$CARGO_TARGET_DIR/release/examples/composite_tsa_cert"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TOKEN="pqctsa-e2e"
SO_PIN="$("$OPENSSL" rand -hex 16)"
export PQCTSA_HSM_PIN="$("$OPENSSL" rand -hex 16)"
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
P11=(pkcs11-tool --module "$MODULE" --token-label "$TOKEN")
pkcs11-tool --module "$MODULE" --init-token --label "$TOKEN" --so-pin "$SO_PIN" >/dev/null
"${P11[@]}" --login --login-type so --so-pin "$SO_PIN" --init-pin --pin "$PQCTSA_HSM_PIN" >/dev/null

PKI="$ROOT/testdata/pki/mldsa"
cat > "$WORK/tsa.toml" <<CONF
[tsa]
default_policy = "0.1.2.1.1"
# P-256 を含むコンポジットは既定で使えないので、明示的に有効にする
enable_algorithms = ["MLDSA65-ECDSA-P256-SHA512"]

[serial]
state_file = "$WORK/serial.state"
registry_file = "$WORK/serial.registry"

[hsm]
module = "$MODULE"
token_label = "$TOKEN"

[[policy]]
oid = "0.1.2.1.1"
algorithm = "ml-dsa-65"
hsm_key = "tsa-mldsa65"
cert = "$WORK/tsa.der"
chain = ["$PKI/inter.der"]

[[policy]]
oid = "0.1.2.3.1"
algorithm = "MLDSA65-ECDSA-P256-SHA512"
hsm_key = "comp-p256"
hsm_composite = "pair"
cert = "$WORK/comp.der"
chain = ["$PKI/inter.der"]

[[policy]]
oid = "0.1.2.3.5"
algorithm = "slh-dsa-shake-192s"
hsm_key = "tsa-slh-shake192s"
cert = "$WORK/slh.der"
CONF
if [ "$USE_PQHSM" = 1 ]; then
  cat >> "$WORK/tsa.toml" <<CONF

[[policy]]
oid = "0.1.2.3.2"
algorithm = "MLDSA87-ECDSA-P384-SHA512"
hsm_key = "comp-native"
hsm_composite = "native"
cert = "$WORK/native.der"
chain = ["$PKI/inter.der"]
CONF
fi

echo "== 1. HSM の中で鍵を作る"
"$BIN" hsm-keygen --config "$WORK/tsa.toml" --label tsa-mldsa65 --algorithm ML-DSA-65 --out "$WORK/tsa.pub.der"
"$BIN" hsm-keygen --config "$WORK/tsa.toml" --label tsa-slh-shake192s --algorithm SLH-DSA-SHAKE-192s --out "$WORK/slh.pub.der"
"$BIN" hsm-keygen --config "$WORK/tsa.toml" --label comp-p256 --composite MLDSA65-ECDSA-P256-SHA512 --out "$WORK/comp.pub.der"
if [ "$USE_PQHSM" = 1 ]; then
  "$BIN" hsm-keygen --config "$WORK/tsa.toml" --label comp-native --composite MLDSA87-ECDSA-P384-SHA512 --native --out "$WORK/native.pub.der"
fi

echo "== 2. 試験用の中間 CA で TSA 証明書を発行する（公開鍵だけを使う）"
"$OPENSSL" pkey -pubin -inform DER -in "$WORK/tsa.pub.der" -out "$WORK/tsa.pub.pem"
"$OPENSSL" x509 -new -subj "/O=PQC TSA Test/CN=Test TSA ML-DSA-65 (HSM)" -force_pubkey "$WORK/tsa.pub.pem" \
  -CA "$PKI/inter.pem" -CAkey "$PKI/inter.key" -set_serial "0x$("$OPENSSL" rand -hex 16)" -days 30 \
  -extfile "$ROOT/testdata/pki/ext.cnf" -extensions tsa -outform DER -out "$WORK/tsa.der"
SLH="$ROOT/testdata/pki/slhdsa"
"$OPENSSL" pkey -pubin -inform DER -in "$WORK/slh.pub.der" -out "$WORK/slh.pub.pem"
"$OPENSSL" x509 -new -subj "/O=PQC TSA Test/CN=Test TSA SLH-DSA-SHAKE-192s (HSM)" -force_pubkey "$WORK/slh.pub.pem" \
  -CA "$SLH/root.pem" -CAkey "$SLH/root.key" -set_serial "0x$("$OPENSSL" rand -hex 16)" -days 30 \
  -extfile "$ROOT/testdata/pki/ext.cnf" -extensions tsa -outform DER -out "$WORK/slh.der"
"$CERTGEN" MLDSA65-ECDSA-P256-SHA512 "$PKI/inter.der" "$PKI/inter.key" "$WORK/comp" "$WORK/comp.pub.der"
if [ "$USE_PQHSM" = 1 ]; then
  "$CERTGEN" MLDSA87-ECDSA-P384-SHA512 "$PKI/inter.der" "$PKI/inter.key" "$WORK/native" "$WORK/native.pub.der"
fi

echo "== 3. HSM の鍵でトークンを発行して検証する"
"$BIN" serial-init --config "$WORK/tsa.toml" --node-id 7 --generation 1 >/dev/null
echo "HSM で署名するデータ" > "$WORK/data.txt"
"$OPENSSL" ts -query -data "$WORK/data.txt" -sha512 -cert -out "$WORK/req.tsq"
"$BIN" stamp --config "$WORK/tsa.toml" --in "$WORK/req.tsq" --out "$WORK/resp.tsr"
"$BIN" verify --in "$WORK/resp.tsr" --query "$WORK/req.tsq" --data "$WORK/data.txt" --ca "$PKI/root.pem" --intermediate "$PKI/inter.pem" | sed -n '1,3p'
"$OPENSSL" ts -reply -in "$WORK/resp.tsr" -token_out -out "$WORK/token.der" 2>/dev/null
cat "$PKI/root.pem" > "$WORK/ca.pem"
"$OPENSSL" cms -verify -inform DER -in "$WORK/token.der" -CAfile "$WORK/ca.pem" -certfile "$PKI/inter.pem" \
  -purpose timestampsign -out /dev/null
echo "   openssl cms -verify: 成功"

echo "== 3a. SLH-DSA-SHAKE-192s の鍵（HSM）でトークンを発行して検証する"
"$OPENSSL" ts -query -data "$WORK/data.txt" -sha512 -cert -tspolicy 0.1.2.3.5 -out "$WORK/req-s.tsq"
"$BIN" stamp --config "$WORK/tsa.toml" --in "$WORK/req-s.tsq" --out "$WORK/resp-s.tsr"
"$BIN" verify --in "$WORK/resp-s.tsr" --query "$WORK/req-s.tsq" --data "$WORK/data.txt" --ca "$SLH/root.pem" | sed -n '1,3p'
"$OPENSSL" ts -reply -in "$WORK/resp-s.tsr" -token_out -out "$WORK/token-s.der" 2>/dev/null
"$OPENSSL" cms -verify -inform DER -in "$WORK/token-s.der" -CAfile "$SLH/root.pem" -purpose timestampsign -out /dev/null
"$OPENSSL" cms -cmsout -print -inform DER -in "$WORK/token-s.der" | grep -A1 "digestAlgorithm:" | grep -m1 algorithm | sed 's/^ */   digestAlgorithm: /'
echo "   openssl cms -verify: 成功"

echo "== 3b. コンポジットの鍵（HSM）でトークンを発行して検証する（pqctsa verify）"
pols=("0.1.2.3.1")
[ "$USE_PQHSM" = 1 ] && pols+=("0.1.2.3.2")
for pol in "${pols[@]}"; do
  "$OPENSSL" ts -query -data "$WORK/data.txt" -sha512 -cert -tspolicy "$pol" -out "$WORK/req-c.tsq"
  "$BIN" stamp --config "$WORK/tsa.toml" --in "$WORK/req-c.tsq" --out "$WORK/resp-c.tsr"
  "$BIN" verify --in "$WORK/resp-c.tsr" --query "$WORK/req-c.tsq" --data "$WORK/data.txt" --ca "$PKI/root.pem" --intermediate "$PKI/inter.pem" | sed -n '1,2p'
done

echo "== 4. HSM の鍵の属性（すべての秘密鍵が sensitive かつ never extractable であること）"
# pkcs11-tool --read-object は秘密鍵の読み出しに対応しておらず、何も書かずに成功を返すので使わない。
# 取り出せないことは属性で確かめる（pqctsa も読み込み時に CKA_SENSITIVE・CKA_EXTRACTABLE・CKA_TOKEN・
# CKA_ALWAYS_SENSITIVE・CKA_NEVER_EXTRACTABLE を確かめる）。
"${P11[@]}" --login --pin "$PQCTSA_HSM_PIN" --list-objects --type privkey > "$WORK/objs.txt"
grep -E "Private Key|label|Usage|Access|Allowed" "$WORK/objs.txt" | sed 's/^/   /'
n_keys=$(grep -c "Private Key Object" "$WORK/objs.txt" || true)
n_safe=$(grep -c "Access:.*sensitive.*never extractable" "$WORK/objs.txt" || true)
[ "$n_keys" -gt 0 ] && [ "$n_keys" = "$n_safe" ] || { echo "NG: 取り出せる秘密鍵があります（$n_safe / $n_keys）"; exit 1; }
echo "   秘密鍵 $n_keys 個すべて sensitive・never extractable: OK"

# 成分の鍵の機構の制限（CKA_ALLOWED_MECHANISMS）は tests/hsm_pkcs11.rs で確かめる
echo "== 完了（PKCS#11 モジュール: $MODULE）"
