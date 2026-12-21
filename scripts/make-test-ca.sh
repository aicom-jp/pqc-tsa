#!/usr/bin/env bash
# 試験用の CA と TSA 証明書を作る。
# OpenSSL 3.5 以降が必要。OPENSSL で実行ファイルを指定できる。
# 出力先: testdata/pki/<chain>/
#   mldsa : ルート ML-DSA-87 → 中間 ML-DSA-87 → TSA ML-DSA-44 / 65 / 87
#   slhdsa: ルート SLH-DSA-SHA2-256s → TSA SLH-DSA-SHA2-128s（192・256・SHAKE 系は make-test-slhdsa.sh で足す）
#   negative: 不正な TSA 証明書（EKU が非クリティカル、EKU なし）
set -euo pipefail
# Git Bash が "/O=..." をパスと見なして書き換えないようにする
export MSYS_NO_PATHCONV=1
OPENSSL="${OPENSSL:-openssl}"
"$OPENSSL" version | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)' || { echo "OpenSSL 3.5 以降が必要です: $("$OPENSSL" version)"; exit 1; }

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT_DIR/testdata/pki"
# 試験用の PKI はリポジトリに同梱している。作り直すと、ほかのスクリプトで足した証明書（コンポジット・SLH-DSA の
# 192・256・SHAKE 系）と、他の実装が発行した試験用のトークン（testdata/interop。今の PKI の鍵で発行させたもの）が使えなくなる。
if [ -e "$OUT/mldsa/root.der" ] && [ "${1:-}" != "--force" ]; then
  echo "testdata/pki はすでにあります（同梱のものを使えます）。作り直す場合は --force を付けてください。"
  echo "作り直すと make-test-slhdsa.sh と make-test-composite.sh も続けて実行し、testdata/interop の試験は失敗するようになります。"
  echo "失効の試験用 CA（testdata/pki/revocation、make-test-revocation.sh）は、ほかの CA と関係がないので残します。"
  exit 1
fi
# 失効の試験用 CA（revocation/）はほかの CA と関係がないので残す。説明（README.md）も残す。
# コンポジットの証明書（composite/）は中間 CA で発行するので、作り直すときは消す
rm -rf "$OUT/mldsa" "$OUT/slhdsa" "$OUT/negative" "$OUT/composite" "$OUT/ext.cnf"; mkdir -p "$OUT"
cd "$OUT"

cat > ext.cnf <<'CNF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[tsa]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[tsa_eku_noncritical]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[tsa_no_eku]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF

# 秘密鍵は seed だけの PKCS#8 で出力する（RFC 9881 / RFC 9909 の seed 形式）
genkey() { # alg out
  "$OPENSSL" genpkey -algorithm "$1" -out "$2" 2>/dev/null
}
selfsign() { # key subj out days
  "$OPENSSL" req -new -x509 -key "$1" -subj "$2" -days "$4" -out "$3" \
    -extensions ca -config ext.cnf
}
issue() { # key subj ext ca_cert ca_key out days
  "$OPENSSL" req -new -key "$1" -subj "$2" -config ext.cnf -out "$6.csr"
  "$OPENSSL" x509 -req -in "$6.csr" -CA "$4" -CAkey "$5" -set_serial "0x$("$OPENSSL" rand -hex 16)" \
    -days "$7" -extfile ext.cnf -extensions "$3" -out "$6" 2>/dev/null
  rm -f "$6.csr"
}

# --- ML-DSA ---
mkdir mldsa
genkey ML-DSA-87 mldsa/root.key
selfsign mldsa/root.key "/O=PQC TSA Test/CN=Test Root CA ML-DSA-87" mldsa/root.pem 7300
genkey ML-DSA-87 mldsa/inter.key
issue mldsa/inter.key "/O=PQC TSA Test/CN=Test Intermediate CA ML-DSA-87" ca mldsa/root.pem mldsa/root.key mldsa/inter.pem 3650
for p in 44 65 87; do
  genkey "ML-DSA-$p" "mldsa/tsa-$p.key"
  issue "mldsa/tsa-$p.key" "/O=PQC TSA Test/CN=Test TSA ML-DSA-$p" tsa mldsa/inter.pem mldsa/inter.key "mldsa/tsa-$p.pem" 1825
done

# --- SLH-DSA ---
mkdir slhdsa
genkey SLH-DSA-SHA2-256s slhdsa/root.key
selfsign slhdsa/root.key "/O=PQC TSA Test/CN=Test Root CA SLH-DSA-SHA2-256s" slhdsa/root.pem 7300
genkey SLH-DSA-SHA2-128s slhdsa/tsa-128s.key
issue slhdsa/tsa-128s.key "/O=PQC TSA Test/CN=Test TSA SLH-DSA-SHA2-128s" tsa slhdsa/root.pem slhdsa/root.key slhdsa/tsa-128s.pem 1825

# --- 不正な証明書（ML-DSA-65 の鍵を流用）---
mkdir negative
issue mldsa/tsa-65.key "/O=PQC TSA Test/CN=Test TSA EKU non-critical" tsa_eku_noncritical mldsa/inter.pem mldsa/inter.key negative/tsa-eku-noncritical.pem 1825
issue mldsa/tsa-65.key "/O=PQC TSA Test/CN=Test TSA no EKU" tsa_no_eku mldsa/inter.pem mldsa/inter.key negative/tsa-no-eku.pem 1825

# DER 版（TSA が読む形式）
for f in mldsa/*.pem slhdsa/*.pem negative/*.pem; do "$OPENSSL" x509 -in "$f" -outform DER -out "${f%.pem}.der"; done
for f in mldsa/tsa-*.key slhdsa/tsa-*.key; do "$OPENSSL" pkey -in "$f" -outform DER -out "${f%.key}.p8"; done
echo "作成しました: $OUT"

# ほかのスクリプトで足す証明書も、新しい CA で作り直す
cd "$ROOT_DIR"
OPENSSL="$OPENSSL" scripts/make-test-slhdsa.sh
OPENSSL="$OPENSSL" scripts/make-test-composite.sh
echo "注意：testdata/interop のトークンは前の PKI で発行させたものなので、tests/cms_algorithm_protection.rs は失敗します。"
