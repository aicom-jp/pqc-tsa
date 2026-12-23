#!/usr/bin/env bash
# Bouncy Castle（Java）との相互運用の確認。ML-DSA・SLH-DSA・コンポジットの3つのモード。
#
#  1. RFC 10073 付録E の 18 種（証明書、署名、ctx 付きの署名、公開鍵の符号化）を BC で検証する
#  2. pqctsa が発行したトークン（OpenSSL の要求）を BC で検証する：ML-DSA-44/65/87（SHA-512、SHAKE256、SHA3-512）、
#     SLH-DSA-SHA2-128s・SHA2/SHAKE-192s・256s・SHAKE-128s、
#     コンポジット 3 種。署名、要求との対応、ESSCertIDv2、証明書チェーン、EKU、改ざんの拒否、
#     SignerInfo の digestAlgorithm・signatureAlgorithm を差し替えたものの拒否
#  3. BC で鍵と TSA 証明書を作り（ML-DSA-65、SLH-DSA-SHA2-128s・SHAKE-192s、コンポジット 3 種）、BC で要求を作って、
#     a. pqctsa がその鍵と証明書でトークンを発行し、BC で検証する
#     b. BC が TSA になってトークンを発行し、pqctsa で検証する
#
# 要るもの：Java 17 以降、Python、OpenSSL（要求の作成。1.1.1 でもよい）。
# BC の jar（bcprov・bcpkix・bcutil の jdk18on）は BC_DIR（既定 target/bc）に置く。ないときは Maven Central から
# 取得し、Maven Central の SHA-1 と照合する。版は BC_VERSION（既定 1.87）。
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
BC_VERSION="${BC_VERSION:-1.87}"
BC_DIR="${BC_DIR:-target/bc}"
OPENSSL="${OPENSSL:-openssl}"
# python3 は Windows ではストアへの案内だけのことがあるので、実際に動くものを選ぶ
if [ -z "${PYTHON:-}" ]; then
  for c in python3 python; do "$c" -c "import sys" >/dev/null 2>&1 && { PYTHON=$c; break; }; done
fi
mkdir -p "$BC_DIR"
for a in bcprov bcpkix bcutil; do
  jar="$BC_DIR/$a-jdk18on-$BC_VERSION.jar"
  if [ ! -f "$jar" ]; then
    u="https://repo1.maven.org/maven2/org/bouncycastle/$a-jdk18on/$BC_VERSION/$a-jdk18on-$BC_VERSION.jar"
    curl -sfL -o "$jar.tmp" "$u"
    want=$(curl -sfL "$u.sha1" | cut -c1-40)
    got=$(sha1sum "$jar.tmp" | cut -c1-40)
    [ "$want" = "$got" ] || { echo "SHA-1 が Maven Central と一致しません: $a"; rm -f "$jar.tmp"; exit 1; }
    mv "$jar.tmp" "$jar"
  fi
done
SEP=":"; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";";; esac
CP="$BC_DIR/bcprov-jdk18on-$BC_VERSION.jar$SEP$BC_DIR/bcpkix-jdk18on-$BC_VERSION.jar$SEP$BC_DIR/bcutil-jdk18on-$BC_VERSION.jar"
J=(java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" scripts/bc-interop/BcInterop.java)
bc() { "${J[@]}" "$@" 2>&1 | grep -v "^ノート:\|^Note:"; return "${PIPESTATUS[0]}"; }

cargo build -q --release --features slh-dsa
T="${CARGO_TARGET_DIR:-target}"
BIN=$T/release/pqctsa; [ -x "$BIN.exe" ] && BIN="$BIN.exe"
W=target/interop-bc; rm -rf "$W"; mkdir -p "$W"
PKI=testdata/pki/mldsa
ALGS=(MLDSA44-RSA2048-PSS-SHA256 MLDSA65-ECDSA-P256-SHA512 MLDSA87-ECDSA-P384-SHA512)
echo "PQC TSA Bouncy Castle interop" > "$W/data.txt"

echo "== 1. RFC 10073 付録E を BC $BC_VERSION で検証する"
"$PYTHON" - "$W/vectors.tsv" <<'PY'
import json, sys
d = json.load(open("testdata/rfc/rfc10073-testvectors.json"))
rows = [d["m"], d["ctx"]] + ["\t".join([t["tcId"], t["x5c"], t["pk"], t["s"], t["sWithContext"]]) for t in d["tests"]]
open(sys.argv[1], "w").write("\n".join(rows) + "\n")
PY
bc vectors "$W/vectors.tsv"

echo "== 2. pqctsa のトークンを BC で検証する"
# run <設定> <ポリシー OID> <要求のハッシュ> <ルート> <中間 CA|-> <名前>
run2() {
  query_ossl "$2" "$W/req-$6.tsq" "$3"
  "$BIN" stamp --config "$1" --in "$W/req-$6.tsq" --out "$W/pqctsa-$6.tsr" >/dev/null
  bc verify-tsr "$W/pqctsa-$6.tsr" "$W/req-$6.tsq" "$4" "$5"
}
query_ossl() { "$OPENSSL" ts -query -data "$W/data.txt" "-$3" -cert -tspolicy "$1" -out "$2" 2>/dev/null; }
for d in tsa-run tsa-run-slh tsa-run-composite; do rm -rf target/$d; mkdir -p target/$d; done
for c in config/tsa.test.toml config/tsa.test-slhdsa.toml config/tsa.test-composite.toml; do
  "$BIN" serial-init --config $c --node-id 1 --generation 1 >/dev/null
done
run2 config/tsa.test.toml 0.1.2.1.3 sha512 $PKI/root.pem $PKI/inter.pem ml-dsa-44
run2 config/tsa.test.toml 0.1.2.1.1 sha512 $PKI/root.pem $PKI/inter.pem ml-dsa-65
run2 config/tsa.test.toml 0.1.2.1.2 sha512 $PKI/root.pem $PKI/inter.pem ml-dsa-87
run2 config/tsa.test-slhdsa.toml 0.1.2.1.4 sha256 testdata/pki/slhdsa/root.pem - slh-dsa-128s
# CRYPTREC 暗号リストの改定案（2026年10月の意見募集）の PQC リストに載る SLH-DSA-192・256（SHA2・SHAKE）と SHAKE-128s（digestAlgorithm が SHAKE128・SHAKE256）
i=0
for n in sha2-192s shake-192s sha2-256s shake-256s shake-128s; do
  i=$((i+1))
  run2 config/tsa.test-slhdsa.toml 0.1.2.5.$i sha512 testdata/pki/slhdsa/root.pem - slh-dsa-$n
done
# ML-DSA の digestAlgorithm を SHAKE256・SHA3-512 にしたもの
run2 config/tsa.test.toml 0.1.2.6.1 sha512 $PKI/root.pem $PKI/inter.pem ml-dsa-65-shake256
run2 config/tsa.test.toml 0.1.2.6.2 sha512 $PKI/root.pem $PKI/inter.pem ml-dsa-87-sha3-512
for i in 1 2 3; do
  run2 config/tsa.test-composite.toml 0.1.2.2.$i sha512 $PKI/root.pem $PKI/inter.pem "${ALGS[$((i-1))]}"
done

echo "== 3. BC の鍵・証明書・要求"
mkdir -p "$W/bc"
SLH=testdata/pki/slhdsa
# 名前 アルゴリズム（pqctsa の設定） CA の鍵 CA の証明書 中間 CA（チェーン）
BC_KEYS=("ML-DSA-65|ml-dsa-65|$PKI/inter.key|$PKI/inter.pem|$PKI/inter.der"
         "SLH-DSA-SHA2-128S|slh-dsa-sha2-128s|$SLH/root.key|$SLH/root.pem|-"
         "SLH-DSA-SHAKE-192S|slh-dsa-shake-192s|$SLH/root.key|$SLH/root.pem|-")
for a in "${ALGS[@]}"; do BC_KEYS+=("$a|$a|$PKI/inter.key|$PKI/inter.pem|$PKI/inter.der"); done
{
  printf '[tsa]\ndefault_policy = "0.1.2.4.1"\nenable_algorithms = ["MLDSA65-ECDSA-P256-SHA512"]\n[serial]\nstate_file = "serial.state"\nregistry_file = "serial.registry"\n'
  i=0
  for k in "${BC_KEYS[@]}"; do
    IFS='|' read -r name alg cakey capem chain <<<"$k"
    i=$((i+1))
    printf '[[policy]]\noid = "0.1.2.4.%d"\nalgorithm = "%s"\nkey = "%s.p8"\ncert = "%s.der"\n' $i "$alg" "$name" "$name"
    [ "$chain" != "-" ] && printf 'chain = ["../../../%s"]\n' "$chain"
  done
} > "$W/bc/tsa.toml"
for k in "${BC_KEYS[@]}"; do
  IFS='|' read -r name alg cakey capem chain <<<"$k"
  bc make-tsa "$name" "$cakey" "$capem" "$W/bc/$name"
done
"$BIN" serial-init --config "$W/bc/tsa.toml" --node-id 1 --generation 1 >/dev/null
i=0
for k in "${BC_KEYS[@]}"; do
  IFS='|' read -r name alg cakey capem chain <<<"$k"
  i=$((i+1))
  root=$PKI/root.pem; inter=$PKI/inter.pem
  [ "$chain" = "-" ] && { root=$capem; inter=-; }
  bc query 0.1.2.4.$i "$W/data.txt" "$W/bc/req-$i.tsq"
  echo "-- 3a. pqctsa が BC の鍵で発行（BC の要求）→ BC で検証（$name）"
  "$BIN" stamp --config "$W/bc/tsa.toml" --in "$W/bc/req-$i.tsq" --out "$W/bc/pqctsa-$i.tsr" >/dev/null
  bc verify-tsr "$W/bc/pqctsa-$i.tsr" "$W/bc/req-$i.tsq" "$root" "$inter"
  echo "-- 3b. BC が発行 → pqctsa で検証（$name）"
  bc stamp "$W/bc/$name" "$name" "$W/bc/req-$i.tsq" "$W/bc/bc-$i.tsr" "$inter"
  trust=(--ca "$root"); [ "$inter" != "-" ] && trust+=(--intermediate "$inter")
  "$BIN" verify --in "$W/bc/bc-$i.tsr" --query "$W/bc/req-$i.tsq" --data "$W/data.txt" "${trust[@]}" | sed -n '1,2s/^/    /p'
done
echo "== 完了（Bouncy Castle $BC_VERSION）"
