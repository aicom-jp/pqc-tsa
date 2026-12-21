#!/usr/bin/env bash
# 試験用のコンポジット TSA の鍵と証明書を作る（本番には使わない）。
# scripts/make-test-ca.sh で作った中間 CA（ML-DSA-87）が発行する。証明書は Rust で組み立てる
# （OpenSSL 3.5 はコンポジットの公開鍵を読めないため。examples/composite_tsa_cert.rs）。
# OpenSSL 3.5 以降があれば、発行した証明書のチェーンを openssl verify で確かめる（OPENSSL で実行ファイルを指定できる）。
#
# 出力先: testdata/pki/composite/
#   <名前>.p8  : 秘密鍵（OneAsymmetricKey、RFC 10073 5.1 節）
#   <名前>.der : TSA 証明書（DER）、<名前>.pem : 同じもの（PEM）
set -euo pipefail
export MSYS_NO_PATHCONV=1
OPENSSL="${OPENSSL:-openssl}"
cd "$(dirname "$0")/.."
PKI=testdata/pki
OUT=$PKI/composite
test -f $PKI/mldsa/inter.key || { echo "先に scripts/make-test-ca.sh を実行してください"; exit 1; }
rm -rf "$OUT"; mkdir -p "$OUT"
HAVE_OSSL35=0
"$OPENSSL" version 2>/dev/null | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)' && HAVE_OSSL35=1
# python3 は Windows ではストアへの案内だけのことがあるので、実際に動くものを選ぶ
if [ -z "${PYTHON:-}" ]; then
  for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PYTHON=$c; break; }; done
fi
mkdir -p target
[ $HAVE_OSSL35 = 1 ] && "$OPENSSL" x509 -in $PKI/mldsa/inter.pem -pubkey -noout > target/inter-pub.pem
cargo build -q --release --example composite_tsa_cert
BIN="${CARGO_TARGET_DIR:-target}/release/examples/composite_tsa_cert"
# PH が SHA-256 の組（MLDSA44 の RSA-PSS）と、SHA-512 の組（ECDSA の P-256・P-384）
for a in MLDSA44-RSA2048-PSS-SHA256 MLDSA65-ECDSA-P256-SHA512 MLDSA87-ECDSA-P384-SHA512; do
  "$BIN" "$a" $PKI/mldsa/inter.der $PKI/mldsa/inter.key "$OUT/$a"
  # 証明書の署名（ML-DSA-87）を OpenSSL で確かめる。OpenSSL 3.5 はコンポジットの公開鍵を読めず
  # openssl verify が使えないので、署名対象と署名を取り出して中間 CA の公開鍵で検証する
  if [ $HAVE_OSSL35 = 1 ]; then
    "$PYTHON" scripts/split-cert.py "$OUT/$a.der" target/cert-tbs.der target/cert-sig.bin
    "$OPENSSL" pkeyutl -verify -pubin -inkey target/inter-pub.pem -rawin \
      -in target/cert-tbs.der -sigfile target/cert-sig.bin
  fi
done
rm -f target/cert-tbs.der target/cert-sig.bin target/inter-pub.pem
[ $HAVE_OSSL35 = 1 ] || echo "OpenSSL 3.5 以降がないため、証明書の署名の OpenSSL での確認は飛ばしました"
echo "作成しました: $OUT"
