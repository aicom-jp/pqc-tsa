#!/usr/bin/env bash
# 見本のデータ（samples/）を作る。検証ソフトを作る人・確かめる人のための、PQC のタイムスタンプの見本一式。
# 試験用の PKI（testdata/pki）の鍵で pqctsa にトークンを発行させ、要求・応答・トークン・CA の証明書・CRL・
# 期待する結果の一覧（cases.tsv と expected.json）をまとめる。
# 確かめ方は samples/README.md、確かめるスクリプトは scripts/check-samples.sh。
#
# 使い方: scripts/make-samples.sh
#   OPENSSL  OpenSSL 3.5 以降（既定 openssl。従来方式の CA の見本を作るのに使う）
#
# 状態のある署名（HSS/LMS・XMSS）の鍵と、混在のチェーンの CA（ECDSA・SLH-DSA のルートの下の ML-DSA の TSA 証明書）は、
# 作るたびに新しく作る（鍵は捨てる）。ほかは testdata/pki の鍵と証明書を使う。
#
# - 見本は target/samples-work/out に作り、すべての発行が期待どおりに終わり、一覧が指すファイルがすべてそろったことを
#   確かめてから、samples/ の見本と入れ替える（途中で失敗したら samples/ は変えない）。入れ替えでは、前の見本を
#   $W/old に移してから新しい見本を置き、置けなかったら前の見本に戻す。作ったもの以外（README.md や、自分で
#   置いた pki/root.crl など）は消さない。
# - すべての見本は、1 つの通番の状態ファイル（ノード 1・世代 1）を共有する。見本の一式を 1 つの TSA の履歴として見ても、
#   通番は重ならない（RFC 3161 2.4.2 節）。ただし、失敗すべき見本（neg-*）の多くは ml-dsa-65 の応答を書き換えたもので、
#   ml-dsa-65 と同じ通番を持つ。
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# Windows の pqctsa.exe には C:/... の形でパスを渡す
ROOTP="$(pwd -W 2>/dev/null || pwd)"
OPENSSL="${OPENSSL:-openssl}"
P=testdata/pki

# 見本を消す前に、発行に要る試験用の PKI がそろっているかを確かめる
need=($P/mldsa/root.pem $P/mldsa/inter.pem $P/mldsa/inter.der $P/mldsa/inter.key $P/mldsa/tsa-65.key $P/mldsa/tsa-65.pem
      $P/slhdsa/root.pem $P/slhdsa/root.der $P/slhdsa/root.key $P/negative/tsa-no-eku.der $P/negative/tsa-eku-noncritical.der
      $P/revocation/root.pem $P/revocation/root.crl $P/revocation/tsa.p8 $P/revocation/tsa-good.der $P/revocation/tsa-revoked-key.der
      $P/ext.cnf)
for l in 44 65 87; do need+=("$P/mldsa/tsa-$l.der" "$P/mldsa/tsa-$l.p8"); done
for v in sha2 shake; do for s in 128 192 256; do for k in s f; do
  c=$P/slhdsa/tsa-$v-$s$k; [ "$v$s$k" = sha2128s ] && c=$P/slhdsa/tsa-128s
  need+=("$c.der" "$c.p8")
done; done; done
for c in MLDSA44-RSA2048-PSS-SHA256 MLDSA65-ECDSA-P256-SHA512 MLDSA87-ECDSA-P384-SHA512; do
  need+=("$P/composite/$c.der" "$P/composite/$c.p8")
done
missing=(); for f in "${need[@]}"; do [ -e "$f" ] || missing+=("$f"); done
if [ ${#missing[@]} -gt 0 ]; then
  echo "試験用の PKI が足りないので、見本を作れません（今の見本は消していません）："
  printf '  %s\n' "${missing[@]}"
  echo "make-test-ca.sh・make-test-slhdsa.sh・make-test-composite.sh・make-test-revocation.sh で作ります。"
  exit 1
fi

# 実行ファイルの場所は cargo の出力から取る（CARGO_TARGET_DIR などで出力先を変えていてもよい）
. scripts/cargo-exe.sh
F=(--release --features slh-dsa,lms,xmss)
BIN=$(cargo_exe pqctsa "${F[@]}" --bin pqctsa) || { echo "pqctsa を作れません（今の見本は消していません）" >&2; exit 1; }
CERTGEN=$(cargo_exe tsa_cert "${F[@]}" --example tsa_cert) || { echo "tsa_cert を作れません" >&2; exit 1; }
TAMPER=$(cargo_exe sample_tamper "${F[@]}" --example sample_tamper) || { echo "sample_tamper を作れません" >&2; exit 1; }
FINAL=samples
W=target/samples-work
OUT=$W/out
rm -rf "$W"
mkdir -p "$W" "$OUT/pki"

printf 'PQC TSA sample data\n' > "$OUT/data.txt"
printf 'PQC TSA sample data (changed)\n' > "$OUT/data-other.txt"

CASES="$OUT/cases.tsv"
printf 'name\tcategory\ttsr\ttsq\tdata\tca\tuntrusted\tsigner\tcrl\texpect\treason\tdescription\n' > "$CASES"
# case 名前 分類 応答 要求 データ 信頼点 中間CA（- はなし） CRL（- はなし） 期待（success・failure・rejection・policy） 説明
# policy は、署名としては正しいが、受け入れるかが検証する側の方針で決まるもの
# signer（トークンに入っていない TSA 証明書）は SIGNER で渡す（既定はなし）
# reason（失敗・拒否の理由。道具によらない短い名前。samples/README.md の表）は REASON で渡す（既定はなし）
case_() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${@:1:7}" "${SIGNER:--}" "${@:8:2}" "${REASON:--}" "${@:10}" >> "$CASES"; }

# 1 件発行する。stamp 名前 方式 鍵 証明書 中間CA（- はなし） [query の追加の引数...]
# 設定に足す行は EXTRA で、ポリシーの OID は POLICY で渡す（既定 0.1.2.1.1）。
# ml-dsa-87 などは、前からの見本と同じポリシーにしている（tests/cli.rs が「設定にないポリシーの要求」に使う）
stamp() {
  local name=$1 alg=$2 key=$3 cert=$4 chain=$5; shift 5
  local d="$W/$name" pol="${POLICY:-0.1.2.1.1}"; mkdir -p "$d"
  local chainline=""; [ "$chain" != - ] && chainline="chain = [\"$ROOTP/$chain\"]"
  cat > "$d/tsa.toml" <<EOF
[tsa]
default_policy = "$pol"
accuracy_ms = 1000
enable_algorithms = ["MLDSA65-ECDSA-P256-SHA512"]
[serial]
state_file = "$ROOTP/$W/serial.state"
registry_file = "$ROOTP/$W/serial.registry"
[[policy]]
oid = "$pol"
algorithm = "$alg"
key = "$ROOTP/$key"
cert = "$ROOTP/$cert"
$chainline
tsa_name = true
${EXTRA:-}
EOF
  # 通番の状態は、すべての見本で 1 つを共有する（最初の 1 回だけ初期化する）
  [ -e "$W/serial.state" ] || "$BIN" serial-init --config "$d/tsa.toml" --node-id 1 --generation 1 >/dev/null
  "$BIN" query --data "$OUT/data.txt" --tspolicy "$pol" ${CERTREQ---cert} --out "$OUT/$name.tsq" "$@"
  # 発行は終了コード 0 でなければならない（拒否・失敗なら、見本を入れ替えずに止める）
  local err rc=0
  err=$("$BIN" reply --config "$d/tsa.toml" --queryfile "$OUT/$name.tsq" --out "$OUT/$name.tsr" 2>&1) || rc=$?
  if [ $rc -ne 0 ]; then
    echo "$name の発行に失敗しました（終了コード $rc。samples/ は変えていません）：" >&2
    echo "$err" >&2
    exit 1
  fi
  "$BIN" reply --in "$OUT/$name.tsr" --token_out --out "$OUT/$name.tst"
  echo "  $name.tsr（$(wc -c < "$OUT/$name.tsr" | tr -d ' ') バイト）"
}

MR=pki/mldsa-root.pem; MI=pki/mldsa-inter.pem; SR=pki/slhdsa-root.pem

echo "1. 方式ごとの正しい見本："
for l in 44 65 87; do
  case $l in 44) pp=0.1.2.1.3 ;; 65) pp=0.1.2.1.1 ;; 87) pp=0.1.2.1.2 ;; esac
  POLICY=$pp stamp ml-dsa-$l ml-dsa-$l $P/mldsa/tsa-$l.p8 $P/mldsa/tsa-$l.der $P/mldsa/inter.der
  case_ ml-dsa-$l algorithm ml-dsa-$l.tsr ml-dsa-$l.tsq data.txt $MR $MI - success "ML-DSA-$l（FIPS 204）。CA は ML-DSA の 2 段"
done
for v in sha2 shake; do for s in 128 192 256; do for k in s f; do
  c=$P/slhdsa/tsa-$v-$s$k; [ "$v$s$k" = sha2128s ] && c=$P/slhdsa/tsa-128s
  n=slh-dsa-$v-$s$k
  pp=0.1.2.1.1; [ $n = slh-dsa-sha2-128s ] && pp=0.1.2.1.4
  POLICY=$pp stamp $n $n "$c.p8" "$c.der" -
  V=$(echo "$v" | tr a-z A-Z)
  case_ $n algorithm $n.tsr $n.tsq data.txt $SR - - success "SLH-DSA-$V-$s$k（FIPS 205）。CA は SLH-DSA の 1 段"
done; done; done
for c in MLDSA44-RSA2048-PSS-SHA256:composite-mldsa44-rsa2048pss MLDSA65-ECDSA-P256-SHA512:composite-mldsa65-p256 MLDSA87-ECDSA-P384-SHA512:composite-mldsa87-p384; do
  a=${c%%:*}; n=${c#*:}
  pp=0.1.2.1.1; [ $n = composite-mldsa87-p384 ] && pp=0.1.2.2.3
  POLICY=$pp stamp $n $a $P/composite/$a.p8 $P/composite/$a.der $P/mldsa/inter.der
  case_ $n algorithm $n.tsr $n.tsq data.txt $MR $MI - success "コンポジット $a（RFC 10073・RFC 10082）。CA は ML-DSA の 2 段"
done

# 状態のある署名：鍵をその場で作り、ML-DSA の中間 CA で TSA 証明書を発行する
stateful() { # 名前 方式 keygen のコマンド keygen の引数 状態の設定名
  local name=$1 alg=$2 cmd=$3 arg=$4 statekey=$5 d="$W/keys"
  mkdir -p "$d"
  "$BIN" "$cmd" $arg --key-out "$d/$name.p8" --state-out "$d/$name.state" --pub-out "$d/$name.pub.der" >/dev/null
  "$CERTGEN" $P/mldsa/inter.der $P/mldsa/inter.key "$d/$name.pub.der" "$d/$name-cert" >/dev/null
  EXTRA="$statekey = \"$ROOTP/$d/$name.state\"" stamp $name $alg "$d/$name.p8" "$d/$name-cert.der" $P/mldsa/inter.der
}
stateful hss-lms-h10w8 hss-lms lms-keygen "--levels H10/W8" lms_state
case_ hss-lms-h10w8 algorithm hss-lms-h10w8.tsr hss-lms-h10w8.tsq data.txt $MR $MI - success "HSS/LMS 1 層 H10/W8（RFC 8554・RFC 9708）。CA は ML-DSA の 2 段"
stateful hss-lms-h5w8-h5w8 hss-lms lms-keygen "--levels H5/W8,H5/W8" lms_state
case_ hss-lms-h5w8-h5w8 algorithm hss-lms-h5w8-h5w8.tsr hss-lms-h5w8-h5w8.tsq data.txt $MR $MI - success "HSS/LMS 2 層 H5/W8,H5/W8。CA は ML-DSA の 2 段"
stateful xmss-sha2_10_256 xmss xmss-keygen "--param XMSS-SHA2_10_256" xmss_state
case_ xmss-sha2_10_256 algorithm xmss-sha2_10_256.tsr xmss-sha2_10_256.tsq data.txt $MR $MI - success "XMSS-SHA2_10_256（RFC 8391・RFC 9802。CMS の RFC はない）。CA は ML-DSA の 2 段"
stateful xmssmt-sha2_20-2_256 xmssmt xmss-keygen "--param XMSSMT-SHA2_20/2_256" xmss_state
case_ xmssmt-sha2_20-2_256 algorithm xmssmt-sha2_20-2_256.tsr xmssmt-sha2_20-2_256.tsq data.txt $MR $MI - success "XMSS^MT XMSSMT-SHA2_20/2_256。CA は ML-DSA の 2 段"

echo "2. 形の違い（ML-DSA-65）："
M65=($P/mldsa/tsa-65.p8 $P/mldsa/tsa-65.der $P/mldsa/inter.der)
CERTREQ= stamp form-no-certs ml-dsa-65 "${M65[@]}"
SIGNER=pki/mldsa-tsa-65.pem case_ form-no-certs form form-no-certs.tsr form-no-certs.tsq data.txt $MR $MI - success "証明書を入れない（certReq なし）。TSA 証明書と中間 CA は別に渡す"
stamp form-no-nonce ml-dsa-65 "${M65[@]}" --no_nonce
case_ form-no-nonce form form-no-nonce.tsr form-no-nonce.tsq data.txt $MR $MI - success "nonce なし"
for h in sha256 sha384 sha3-256 sha3-384 sha3-512 shake128 shake256; do
  stamp form-$h ml-dsa-65 "${M65[@]}" --$h
  case_ form-$h form form-$h.tsr form-$h.tsq data.txt $MR $MI - success "データのハッシュが $(echo $h | tr a-z A-Z)（ほかの見本は SHA-512）"
done

echo "3. 上位の証明書の組み合わせ（PQC に特有のもの）："
K=$W/chain; mkdir -p "$K"
# 従来方式（ECDSA P-384）のルートの下の ML-DSA-65 の TSA 証明書
"$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$K/ecdsa-root.key" 2>/dev/null
"$OPENSSL" req -x509 -new -key "$K/ecdsa-root.key" -subj "/O=PQC TSA Test/CN=Test ECDSA P-384 Root CA" \
  -config $P/ext.cnf -extensions ca -days 3650 -out "$K/ecdsa-root.pem"
"$OPENSSL" req -new -key $P/mldsa/tsa-65.key -subj "/O=PQC TSA Test/CN=Test TSA ML-DSA-65 under ECDSA" -config $P/ext.cnf -out "$K/tsa.csr"
"$OPENSSL" x509 -req -in "$K/tsa.csr" -CA "$K/ecdsa-root.pem" -CAkey "$K/ecdsa-root.key" -set_serial 0x$("$OPENSSL" rand -hex 8) \
  -extfile $P/ext.cnf -extensions tsa -days 1825 -outform DER -out "$K/tsa-under-ecdsa.der" 2>/dev/null
stamp chain-ecdsa-root ml-dsa-65 $P/mldsa/tsa-65.p8 "$K/tsa-under-ecdsa.der" -
# Windows の OpenSSL は PEM を CRLF で書くので、ほかの PEM に合わせて LF にする
tr -d '\r' < "$K/ecdsa-root.pem" > "$OUT/pki/ecdsa-root.pem"
REASON=classical-signature case_ chain-ecdsa-root chain chain-ecdsa-root.tsr chain-ecdsa-root.tsq data.txt pki/ecdsa-root.pem - - policy "従来方式（ECDSA P-384）のルート CA の下の ML-DSA-65 の TSA 証明書。署名としては正しいが、チェーンに従来方式の署名があるので量子計算機に耐えない。受け入れるかは検証する側の方針しだい（pqctsa は受け入れない）"
# SLH-DSA のルートの下の ML-DSA-65 の TSA 証明書（方式の違う PQC）
"$OPENSSL" x509 -in $P/mldsa/tsa-65.der -inform DER -noout -pubkey | "$OPENSSL" pkey -pubin -outform DER -out "$K/tsa-65.pub.der"
"$CERTGEN" $P/slhdsa/root.der $P/slhdsa/root.key "$K/tsa-65.pub.der" "$K/tsa-under-slhdsa" >/dev/null
stamp chain-slhdsa-root ml-dsa-65 $P/mldsa/tsa-65.p8 "$K/tsa-under-slhdsa.der" -
case_ chain-slhdsa-root chain chain-slhdsa-root.tsr chain-slhdsa-root.tsq data.txt $SR - - success "SLH-DSA のルート CA の下の ML-DSA-65 の TSA 証明書（方式の違う PQC の組み合わせ）"

echo "4. 失効（CRL）："
revstamp() { stamp revocation-$1 ml-dsa-65 $P/revocation/tsa.p8 $P/revocation/$2 -; }
revstamp good tsa-good.der
case_ revocation-good chain revocation-good.tsr revocation-good.tsq data.txt pki/revocation-root.pem - pki/revocation-root.crl success "CRL で失効を確かめても成功（失効していない TSA 証明書）"
revstamp revoked tsa-revoked-key.der
REASON=revoked case_ revocation-revoked negative revocation-revoked.tsr revocation-revoked.tsq data.txt pki/revocation-root.pem - pki/revocation-root.crl failure "TSA 証明書が keyCompromise で失効している（CRL を渡すと失敗）"

echo "5. 失敗すべきもの："
cp "$OUT/ml-dsa-65.tsq" "$OUT/neg-bad-signature.tsq"
"$TAMPER" flip-sig "$OUT/ml-dsa-65.tsr" "$OUT/neg-bad-signature.tsr"
REASON=bad-signature case_ neg-bad-signature negative neg-bad-signature.tsr neg-bad-signature.tsq data.txt $MR $MI - failure "署名の値を 1 バイト変えた"
REASON=message-imprint case_ neg-wrong-data negative ml-dsa-65.tsr ml-dsa-65.tsq data-other.txt $MR $MI - failure "データが違う（messageImprint が合わない。応答と要求は ml-dsa-65 のもの）"
"$BIN" query --data "$OUT/data.txt" --tspolicy 0.1.2.1.1 --cert --out "$OUT/neg-nonce-mismatch.tsq"
REASON=nonce case_ neg-nonce-mismatch negative ml-dsa-65.tsr neg-nonce-mismatch.tsq data.txt $MR $MI - failure "要求と nonce が合わない（応答は ml-dsa-65 のもの）"
REASON=untrusted case_ neg-wrong-anchor negative ml-dsa-65.tsr ml-dsa-65.tsq data.txt $SR $MI - failure "信頼点が違う（ML-DSA の CA の見本を SLH-DSA のルートで確かめる）"
for c in no-eku:tsa-no-eku eku-noncritical:tsa-eku-noncritical; do
  n=neg-${c%%:*}
  cp "$OUT/ml-dsa-65.tsq" "$OUT/$n.tsq"
  "$TAMPER" swap-cert "$OUT/ml-dsa-65.tsr" "$OUT/$n.tsr" ml-dsa-65 $P/mldsa/tsa-65.p8 $P/negative/${c#*:}.der $P/mldsa/inter.der
done
REASON=eku-missing case_ neg-no-eku negative neg-no-eku.tsr neg-no-eku.tsq data.txt $MR $MI - failure "TSA 証明書に拡張鍵用途（timeStamping）がない（同じ鍵で署名し直した）"
REASON=eku-noncritical case_ neg-eku-noncritical negative neg-eku-noncritical.tsr neg-eku-noncritical.tsq data.txt $MR $MI - failure "TSA 証明書の拡張鍵用途が critical でない（RFC 3161 2.3 節。同じ鍵で署名し直した）"
cp "$OUT/ml-dsa-65.tsq" "$OUT/neg-ess-mismatch.tsq"
"$TAMPER" ess-mismatch "$OUT/ml-dsa-65.tsr" "$OUT/neg-ess-mismatch.tsr" ml-dsa-65 $P/mldsa/tsa-65.p8 $P/mldsa/tsa-87.der
REASON=ess-mismatch case_ neg-ess-mismatch negative neg-ess-mismatch.tsr neg-ess-mismatch.tsq data.txt $MR $MI - failure "signingCertificateV2 が署名者と別の証明書を指す（同じ鍵で署名し直した）"
cp "$OUT/ml-dsa-65.tsq" "$OUT/neg-tsa-name.tsq"
"$TAMPER" tsa-name "$OUT/ml-dsa-65.tsr" "$OUT/neg-tsa-name.tsr" ml-dsa-65 $P/mldsa/tsa-65.p8 "Another TSA"
REASON=tsa-name case_ neg-tsa-name negative neg-tsa-name.tsr neg-tsa-name.tsq data.txt $MR $MI - failure "TSTInfo の TSA 名が署名者の証明書と違う（RFC 3161 2.4.2 節。同じ鍵で署名し直した）"
for f in neg-bad-signature neg-no-eku neg-eku-noncritical neg-ess-mismatch neg-tsa-name; do
  "$BIN" reply --in "$OUT/$f.tsr" --token_out --out "$OUT/$f.tst"
done
# 拒否の応答（トークンなし）：知らないポリシー。終了コード 2（拒否）で、拒否の理由が UnacceptedPolicy でなければならない
"$BIN" query --data "$OUT/data.txt" --tspolicy 0.1.2.9.9 --cert --out "$OUT/rej-unknown-policy.tsq"
rc=0; "$BIN" reply --config "$W/ml-dsa-65/tsa.toml" --queryfile "$OUT/rej-unknown-policy.tsq" --out "$OUT/rej-unknown-policy.tsr" 2>/dev/null || rc=$?
if [ $rc -ne 2 ] || ! "$BIN" reply --in "$OUT/rej-unknown-policy.tsr" --text | grep -q UnacceptedPolicy; then
  echo "rej-unknown-policy が期待どおりの拒否（終了コード 2、UnacceptedPolicy）になりません（終了コード $rc。samples/ は変えていません）" >&2
  exit 1
fi
REASON=unaccepted-policy case_ rej-unknown-policy negative rej-unknown-policy.tsr rej-unknown-policy.tsq data.txt $MR $MI - rejection "TSA が知らないポリシーを求めた要求への拒否の応答（status は rejection、トークンなし）"

# 信頼点・中間 CA・CRL
cp $P/mldsa/root.pem "$OUT/pki/mldsa-root.pem"
cp $P/mldsa/inter.pem "$OUT/pki/mldsa-inter.pem"
cp $P/mldsa/tsa-65.pem "$OUT/pki/mldsa-tsa-65.pem"
cp $P/slhdsa/root.pem "$OUT/pki/slhdsa-root.pem"
cp $P/revocation/root.pem "$OUT/pki/revocation-root.pem"
cp $P/revocation/root.crl "$OUT/pki/revocation-root.crl"

# 期待する結果の一覧を JSON にもする（cases.tsv と同じ中身）
awk -F'\t' 'NR==1 {for (i=1;i<=NF;i++) h[i]=$i; next}
  function q(s) { gsub(/\\/,"\\\\",s); gsub(/"/,"\\\"",s); return "\"" s "\"" }
  { printf "%s  {", (NR>2?",\n":"[\n");
    for (i=1;i<=NF;i++) {
      v=$i
      if (h[i]=="untrusted") { n=split(v,a," "); s="["; for (j=1;j<=n;j++) if (a[j]!="-") s=s (s=="["?"":", ") q(a[j]); v=s "]"; printf "%s: %s", q(h[i]), v }
      else if (v=="-") printf "%s: null", q(h[i])
      else printf "%s: %s", q(h[i]), q(v)
      if (i<NF) printf ", "
    }
    printf "}" }
  END { print "\n]" }' "$CASES" > "$OUT/expected.json"

# 一覧が指すファイルがすべてあること、名前が重ならないこと、トークンのある見本（拒否の応答のほか）は .tst もあることを確かめる
bad=0
while IFS=$'\t' read -r name _ tsr tsq data ca untrusted signer crl expect _; do
  for f in $tsr $tsq $data $ca $untrusted $signer $crl; do
    if [ "$f" != - ] && [ ! -s "$OUT/$f" ]; then echo "$name：$f がありません" >&2; bad=1; fi
  done
  if [ "$expect" != rejection ] && [ ! -s "$OUT/${tsr%.tsr}.tst" ]; then echo "$name：${tsr%.tsr}.tst がありません" >&2; bad=1; fi
done < <(tail -n +2 "$CASES")
dup=$(tail -n +2 "$CASES" | cut -f1 | sort | uniq -d)
[ -z "$dup" ] || { echo "見本の名前が重なっています：$dup" >&2; bad=1; }
[ $bad -eq 0 ] || { echo "見本がそろわないので、samples/ は変えていません" >&2; exit 1; }

(cd "$OUT" && sha256sum data.txt data-other.txt cases.tsv expected.json ./*.tsq ./*.tsr ./*.tst pki/* | sed 's| \./| |' > SHA256SUMS)

# そろったので、samples/ の見本を入れ替える。消すのは前に作ったもの（前の SHA256SUMS に載っているものと、
# 見本の名前の形のもの）だけで、README.md や、自分で置いたファイル（pki/root.crl など）は残す。
# 前の見本は消さずに $W/old に移しておき、新しい見本を置けなかったら元に戻す。
OLD=$W/old
mkdir -p "$OLD/pki"
old=(); moved=(); copied=()
while IFS= read -r f; do old+=("$f"); done < <(
  { [ -f "$FINAL/SHA256SUMS" ] && awk '{sub(/^\*/, "", $2); print $2}' "$FINAL/SHA256SUMS"
    (cd "$FINAL" && ls -1 -- *.tsq *.tsr *.tst 2>/dev/null)
    printf '%s\n' cases.tsv expected.json SHA256SUMS data.txt data-other.txt; } | sort -u)
restore() {
  local f
  for f in "${copied[@]}"; do rm -f "$FINAL/$f"; done
  for f in "${moved[@]}"; do mv -f "$OLD/$f" "$FINAL/$f"; done
  echo "新しい見本を置けなかったので、前の見本に戻しました（samples/ は変えていません）" >&2
}
for f in "${old[@]}"; do
  [ -e "$FINAL/$f" ] || continue
  if ! mv -f "$FINAL/$f" "$OLD/$f"; then restore; exit 1; fi
  moved+=("$f")
done
copy_new() {
  local f
  while read -r _ f; do
    f=${f#\*} # sha256sum が Windows で付ける「*」（バイナリの印）を除く
    mkdir -p "$(dirname "$FINAL/$f")" || return 1
    cp "$OUT/$f" "$FINAL/$f" || return 1
    copied+=("$f")
  done < "$OUT/SHA256SUMS"
  cp "$OUT/SHA256SUMS" "$FINAL/SHA256SUMS" || return 1
  copied+=(SHA256SUMS)
}
if ! copy_new; then restore; exit 1; fi
echo "作成しました: $FINAL（$(($(wc -l < "$CASES") - 1)) 件。確かめ方は samples/README.md）"
