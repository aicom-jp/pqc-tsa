#!/usr/bin/env bash
# 失効と期限切れを試すための PKI を作る。既存の testdata/pki/mldsa などには触れない。
# OpenSSL 3.5 以降が必要。OPENSSL で実行ファイルを指定できる。
# 出力先: testdata/pki/revocation/
#   root.der / root.pem      ルート CA（ML-DSA-65）。CRL も出す
#   tsa.p8                   TSA の鍵（ML-DSA-65。下の証明書はすべてこの鍵）
#   tsa-good.der             失効していない
#   tsa-revoked-key.der      失効：keyCompromise（2025-01-01）
#   tsa-revoked-ceased.der   失効：cessationOfOperation（2025-01-01。発行より前）
#   tsa-revoked-later.der    失効：cessationOfOperation（2049-12-31。発行より後）
#   tsa-revoked-noreason.der 失効：理由なし（2025-01-01）
#   tsa-expired.der          有効期間が 2020〜2021 年
#   root.crl                 上の失効を載せた CRL（DER。次回更新は 10 年後）
# TSA 証明書には CRL の配布点 http://127.0.0.1:3180/pki/root.crl を入れる（pqctsa serve の [publish] で配る）。
set -euo pipefail
export MSYS_NO_PATHCONV=1
OPENSSL="${OPENSSL:-openssl}"
"$OPENSSL" version | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)' || { echo "OpenSSL 3.5 以降が必要です: $("$OPENSSL" version)"; exit 1; }

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT_DIR/testdata/pki/revocation"
if [ -e "$OUT/root.der" ] && [ "${1:-}" != "--force" ]; then
  echo "testdata/pki/revocation はすでにあります。作り直す場合は --force を付けてください。"
  exit 1
fi
rm -rf "$OUT"; mkdir -p "$OUT"
cd "$OUT"
WORK="$(mktemp -d)"
# Windows（Git Bash）の OpenSSL は /tmp/... の形の場所を読めないので、C:/... の形にする
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) WORK="$(cygpath -m "$WORK")" ;; esac
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/ext.cnf" <<'CNF'
[req]
distinguished_name = dn
[dn]
[ca_ext]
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
crlDistributionPoints = URI:http://127.0.0.1:3180/pki/root.crl
[crl_ext]
authorityKeyIdentifier = keyid:always
[ca]
default_ca = root
[root]
database = WORK/index.txt
crlnumber = WORK/crlnumber
default_md = default
crl_extensions = crl_ext
CNF
sed -i "s#WORK#$WORK#g" "$WORK/ext.cnf"
: > "$WORK/index.txt"
echo 01 > "$WORK/crlnumber"

"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/root.key" 2>/dev/null
"$OPENSSL" req -new -x509 -key "$WORK/root.key" -subj "/O=PQC TSA Test/CN=Test Revocation Root CA ML-DSA-65" \
  -days 7300 -out root.pem -extensions ca_ext -config "$WORK/ext.cnf"
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$WORK/tsa.key" 2>/dev/null
"$OPENSSL" pkey -in "$WORK/tsa.key" -outform DER -out tsa.p8

n=0
issue() { # name extra-x509-args...
  local name="$1"; shift
  n=$((n + 1))
  "$OPENSSL" req -new -key "$WORK/tsa.key" -subj "/O=PQC TSA Test/CN=Test TSA $name" -config "$WORK/ext.cnf" -out "$WORK/$name.csr"
  "$OPENSSL" x509 -req -in "$WORK/$name.csr" -CA root.pem -CAkey "$WORK/root.key" -set_serial "$n" \
    -extfile "$WORK/ext.cnf" -extensions tsa -out "tsa-$name.pem" "$@" 2>/dev/null
  "$OPENSSL" x509 -in "tsa-$name.pem" -outform DER -out "tsa-$name.der"
}
revoke() { # name serial date(UTCTime) [reason]
  local subj; subj="$("$OPENSSL" x509 -in "tsa-$1.pem" -noout -subject -nameopt compat | sed 's/^subject=//')"
  local end; end="$("$OPENSSL" x509 -in "tsa-$1.pem" -noout -enddate | sed 's/^notAfter=//')"
  end="$(date -u -d "$end" +%y%m%d%H%M%SZ)"
  printf 'R\t%s\t%s%s\t%02X\tunknown\t%s\n' "$end" "$3" "${4:+,$4}" "$2" "$subj" >> "$WORK/index.txt"
}

issue good -days 1825
issue revoked-key -days 1825
issue revoked-ceased -days 1825
issue revoked-later -days 1825
issue revoked-noreason -days 1825
issue expired -not_before 20200101000000Z -not_after 20210101000000Z

revoke revoked-key 2 250101000000Z keyCompromise
revoke revoked-ceased 3 250101000000Z cessationOfOperation
revoke revoked-later 4 491231000000Z cessationOfOperation
revoke revoked-noreason 5 250101000000Z
"$OPENSSL" ca -gencrl -config "$WORK/ext.cnf" -cert root.pem -keyfile "$WORK/root.key" -crldays 3650 -out root.crl.pem 2>/dev/null
"$OPENSSL" crl -in root.crl.pem -outform DER -out root.crl
"$OPENSSL" x509 -in root.pem -outform DER -out root.der
rm -f root.crl.pem tsa-*.pem
"$OPENSSL" crl -in root.crl -inform DER -noout -text | grep -E 'Serial Number|Revocation Date|Next Update|^ +[A-Z][a-zA-Z ]+$' || true
echo "作成しました: $OUT"
