#!/usr/bin/env bash
# 試験用の SLH-DSA の TSA 証明書を足す（CRYPTREC 暗号リストの改定案（2026年10月の意見募集）の PQC リストに載る 192・256 と、
# SHAKE128 のダイジェストを試すための SHAKE-128s、f 系の 6 種）。既存のルート（testdata/pki/slhdsa/root.*、SLH-DSA-SHA2-256s）で
# 発行するので、make-test-ca.sh の後に実行する。既存の鍵と証明書は変えない。OpenSSL 3.5 以降が必要。
#   出力：testdata/pki/slhdsa/tsa-<名前>.{key,pem,der,p8}
set -euo pipefail
export MSYS_NO_PATHCONV=1
OPENSSL="${OPENSSL:-openssl}"
"$OPENSSL" version | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)' || { echo "OpenSSL 3.5 以降が必要です: $("$OPENSSL" version)"; exit 1; }

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR/testdata/pki/slhdsa"
[ -f root.key ] && [ -f root.pem ] || { echo "ルート CA がありません。先に make-test-ca.sh を実行してください"; exit 1; }

cat > ext.cnf <<'CNF'
[req]
distinguished_name = dn
[dn]
[tsa]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
CNF

for p in SHA2-192s SHAKE-192s SHA2-256s SHAKE-256s SHAKE-128s SHA2-128f SHAKE-128f SHA2-192f SHAKE-192f SHA2-256f SHAKE-256f; do
  name="tsa-$(echo "$p" | tr 'A-Z' 'a-z')"
  [ -f "$name.der" ] && { echo "既にあります: $name"; continue; }
  "$OPENSSL" genpkey -algorithm "SLH-DSA-$p" -out "$name.key" 2>/dev/null
  "$OPENSSL" req -new -key "$name.key" -subj "/O=PQC TSA Test/CN=Test TSA SLH-DSA-$p" -config ext.cnf -out "$name.csr"
  "$OPENSSL" x509 -req -in "$name.csr" -CA root.pem -CAkey root.key -set_serial "0x$("$OPENSSL" rand -hex 16)" \
    -days 1825 -extfile ext.cnf -extensions tsa -out "$name.pem" 2>/dev/null
  rm -f "$name.csr"
  "$OPENSSL" x509 -in "$name.pem" -outform DER -out "$name.der"
  "$OPENSSL" pkey -in "$name.key" -outform DER -out "$name.p8"
  "$OPENSSL" verify -CAfile root.pem "$name.pem" >/dev/null
  echo "作成しました: $name（証明書 $(wc -c <"$name.der") バイト）"
done
rm -f ext.cnf
