#!/usr/bin/env bash
# Bouncy Castle（Java）との XMSS・XMSS^MT（RFC 8391・SP 800-208・RFC 9802）の相互運用の確認。
#
#  1. BC で XMSS・XMSS^MT の鍵と TSA 証明書（試験用の SLH-DSA のルートが発行）を作り、BC が TSA になって
#     発行したトークンを pqctsa で検証する
#  2. すべてハッシュベースの系統：BC で XMSS^MT のルート CA を作り、その下で BC の XMSS の TSA が発行したトークンを
#     pqctsa で検証する（証明書の XMSS^MT の署名も pqctsa が検証する）
#  3. n = 24 の組（_192）：BC 1.87 はハッシュの前に付ける値を n バイトにしていて SP 800-208（4 バイト）と違うので、
#     pqctsa が拒否することを確かめる
#  4. pqctsa の鍵ファイル（xmss-keygen）の XMSS・XMSS^MT で pqctsa が発行したトークンを、BC で検証する
#     （BC 1.87 の標準の検証の部品は XMSS の名前を作れないので、BcInterop は名前の対応を差し替えて検証する）
#  5. pqctsa の署名の処理を、7 つのハッシュの組それぞれで BC で検証する（署名だけ。n = 24 は BC で検証できない）
#  6. n = 24 の組で pqctsa が発行したトークン：pqctsa では検証でき、BC 1.87 では検証できない
#
# HSM（pqhsm）での発行は scripts/hsm-test-pqhsm.sh で確かめる（署名の処理は鍵ファイルと同じ）。BC では確かめていない。
#
# XMSS の CMS での使い方を決めた RFC はない。BC は digestAlgorithm を決められないので、木のハッシュを指定する
# （RFC 9708 の HSS/LMS と同じ考え方）。
# 鍵は target/interop-bc-xmss に作り、毎回作り直す（状態のある鍵なので、残して使い回さない）。
# pqctsa は slh-dsa と xmss の機能つきで作る（試験用のルート CA が SLH-DSA のため。XMSS の検証に機能は要らない）。
# 要るもの：Java 17 以降、OpenSSL（要求の作成。1.1.1 でもよい）、BC の jar（scripts/interop-bc.sh と同じ。BC_DIR）。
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
bc() { "${J[@]}" "$@" 2>&1 | grep -av "^ノート:\|^Note:"; return "${PIPESTATUS[0]}"; }

cargo build -q --release --features slh-dsa,xmss --bin pqctsa --example tsa_cert --example xmss_vectors
T="${CARGO_TARGET_DIR:-target}"
BIN=$T/release/pqctsa; [ -x "$BIN.exe" ] && BIN="$BIN.exe"
W=target/interop-bc-xmss; rm -rf "$W"; mkdir -p "$W"
SLH=testdata/pki/slhdsa
echo "PQC TSA Bouncy Castle XMSS interop" > "$W/data.txt"
query() { "$OPENSSL" ts -query -data "$W/data.txt" -sha256 -cert -tspolicy "$1" -out "$2" 2>/dev/null; }
if command -v py >/dev/null 2>&1; then PY="py -3"; else PY=python3; fi
pass=0; fail=0
ok() { echo "    PASS $1"; pass=$((pass+1)); }
ng() { echo "    FAIL $1"; fail=$((fail+1)); }

# stamp_verify <名前> <組> <ポリシー OID> <CA の鍵> <CA の証明書> <信頼点>
stamp_verify() {
  bc make-tsa "$2" "$4" "$5" "$W/$1"
  query "$3" "$W/$1.tsq"
  bc stamp "$W/$1" "${2%%:*}" "$W/$1.tsq" "$W/$1.tsr" -
  echo "-- $2"
  if out=$("$BIN" verify --in "$W/$1.tsr" --query "$W/$1.tsq" --data "$W/data.txt" --ca "$6"); then
    echo "$out" | sed -n '1,2s/^/    /p'; ok "$2：pqctsa で検証できる"
  else
    ng "$2：pqctsa で検証できない"
  fi
  # 署名の末尾の 1 バイトを変えたトークン（トークンの最後は署名値）
  $PY -c 'import sys;b=bytearray(open(sys.argv[1],"rb").read());b[-1]^=1;open(sys.argv[2],"wb").write(b)' "$W/$1.tsr" "$W/$1.bad.tsr"
  if "$BIN" verify --in "$W/$1.bad.tsr" --query "$W/$1.tsq" --data "$W/data.txt" --ca "$6" >/dev/null 2>&1; then
    ng "$2：署名を変えたトークンを受け入れた"
  else
    ok "$2：署名を変えたトークンを拒否する"
  fi
}

echo "== 1. BC の XMSS・XMSS^MT の鍵で BC が発行 → pqctsa で検証"
i=0
for set in XMSS:SHA2_10_256 XMSS:SHA2_16_256 XMSS:SHAKE256_10_256 XMSS:SHA2_10_512 XMSS:SHAKE_10_256 \
           XMSSMT:SHA2_20d2_256 XMSSMT:SHA2_40d8_256 XMSSMT:SHAKE256_60d12_256 XMSSMT:SHAKE_20d4_512; do
  i=$((i+1))
  stamp_verify "bc$i" "$set" "0.1.2.10.$i" "$SLH/root.key" "$SLH/root.pem" "$SLH/root.pem"
done

echo "== 2. BC の XMSS^MT のルート CA の下の系統（すべてハッシュベース）"
bc make-root XMSSMT:SHA2_20d4_256 "$W/mtroot"
stamp_verify bc20 XMSS:SHAKE256_10_256 0.1.2.10.20 "$W/mtroot.p8" "$W/mtroot.pem" "$W/mtroot.pem"

echo "== 3. n = 24 の組：BC 1.87 は SP 800-208 と違うので、pqctsa は拒否する"
for set in XMSS:SHA2_10_192 XMSSMT:SHAKE256_20d4_192; do
  i=$((i+1))
  bc make-tsa "$set" "$SLH/root.key" "$SLH/root.pem" "$W/bc$i"
  query "0.1.2.10.$i" "$W/bc$i.tsq"
  bc stamp "$W/bc$i" "${set%%:*}" "$W/bc$i.tsq" "$W/bc$i.tsr" -
  if "$BIN" verify --in "$W/bc$i.tsr" --query "$W/bc$i.tsq" --data "$W/data.txt" --ca "$SLH/root.pem" >/dev/null 2>&1; then
    ng "$set：受け入れた（BC が SP 800-208 に合わせた可能性。確かめること）"
  else
    ok "$set：拒否する（BC 1.87 の n = 24 は SP 800-208 と違う）"
  fi
done

# pq_issue <名前> <組> <ポリシー OID>：pqctsa の鍵ファイルの鍵と、試験用の SLH-DSA のルートが発行した TSA 証明書で、
# pqctsa がトークンを 2 つ発行する（2 つめを使う。番号 1）
pq_issue() {
  local d="$W/$1"; mkdir -p "$d"
  "$BIN" xmss-keygen --param "$2" --key-out "$d/k.p8" --state-out "$d/k.state" --pub-out "$d/k.spki.der" | sed 's/^/    /'
  "$T/release/examples/tsa_cert" "$SLH/root.der" "$SLH/root.key" "$d/k.spki.der" "$d/k" >/dev/null
  case "$2" in XMSSMT-*) alg=XMSSMT;; *) alg=XMSS;; esac
  printf '[tsa]\ndefault_policy = "%s"\n[serial]\nstate_file = "serial.state"\nregistry_file = "serial.registry"\n[[policy]]\noid = "%s"\nalgorithm = "%s"\nkey = "k.p8"\nxmss_state = "k.state"\nxmss_reserve = 1\ncert = "k.der"\n' "$3" "$3" "$alg" > "$d/tsa.toml"
  "$BIN" serial-init --config "$d/tsa.toml" --node-id 1 --generation 1 >/dev/null
  query "$3" "$d/q.tsq"
  "$BIN" stamp --config "$d/tsa.toml" --in "$d/q.tsq" --out "$d/r0.tsr" >/dev/null
  "$BIN" stamp --config "$d/tsa.toml" --in "$d/q.tsq" --out "$d/r.tsr" >/dev/null
}

echo "== 4. pqctsa の鍵ファイルの XMSS・XMSS^MT で pqctsa が発行 → BC で検証"
for set in XMSS-SHA2_10_256 XMSS-SHAKE256_10_256 XMSS-SHA2_10_512 XMSS-SHAKE_10_256 \
           XMSSMT-SHA2_20/2_256 XMSSMT-SHAKE256_40/8_256 XMSSMT-SHAKE_20/4_512; do
  i=$((i+1)); name="pq$i"
  echo "-- $set"
  pq_issue "$name" "$set" "0.1.2.10.$i"
  if "$BIN" verify --in "$W/$name/r.tsr" --query "$W/$name/q.tsq" --data "$W/data.txt" --ca "$SLH/root.pem" >/dev/null; then
    ok "$set：pqctsa で検証できる"
  else
    ng "$set：pqctsa で検証できない"
  fi
  if out=$(bc verify-tsr "$W/$name/r.tsr" "$W/$name/q.tsq" "$SLH/root.pem" -); then
    echo "$out" | grep -a "署名を検証できる" | sed 's/^ *\[PASS\] /    (BC) /'
    ok "$set：BC で検証できる（応答、署名、チェーン、EKU、改ざんの拒否）"
  else
    echo "$out" | grep -a "FAIL\|Exception" | sed 's/^/    /'
    ng "$set：BC で検証できない"
  fi
done

echo "== 5. pqctsa の署名（7 つのハッシュの組と XMSS^MT）を BC で検証する"
"$T/release/examples/xmss_vectors" "$W/pq-vectors.txt" \
  "XMSS-SHA2_10_256,XMSS-SHA2_10_512,XMSS-SHAKE_10_256,XMSS-SHAKE_10_512,XMSS-SHA2_10_192,XMSS-SHAKE256_10_256,XMSS-SHAKE256_10_192,XMSSMT-SHA2_20/2_256,XMSSMT-SHA2_60/12_256,XMSSMT-SHAKE256_40/8_192" 777 2>/dev/null
if out=$(bc xmss-verify-vectors "$W/pq-vectors.txt"); then
  echo "$out" | sed 's/^ *\[PASS\] /    /'
  ok "pqctsa の署名を BC で検証できる（n = 24 は BC で検証できないことを含めて期待どおり）"
else
  echo "$out" | sed 's/^/    /'
  ng "pqctsa の署名の一部を BC で検証できない"
fi

echo "== 6. n = 24 の組で pqctsa が発行：pqctsa では検証でき、BC 1.87 では検証できない"
for set in XMSS-SHA2_10_192 XMSSMT-SHAKE256_20/4_192; do
  i=$((i+1)); name="pq$i"
  pq_issue "$name" "$set" "0.1.2.10.$i"
  if "$BIN" verify --in "$W/$name/r.tsr" --query "$W/$name/q.tsq" --data "$W/data.txt" --ca "$SLH/root.pem" >/dev/null; then
    ok "$set：pqctsa で検証できる"
  else
    ng "$set：pqctsa で検証できない"
  fi
  if bc verify-tsr "$W/$name/r.tsr" "$W/$name/q.tsq" "$SLH/root.pem" - >/dev/null 2>&1; then
    ng "$set：BC で検証できた（BC が SP 800-208 に合わせた可能性。確かめること）"
  else
    ok "$set：BC 1.87 では検証できない（BC の n = 24 は SP 800-208 と違う）"
  fi
done

echo "== 完了（Bouncy Castle $BC_VERSION、XMSS・XMSS^MT）：PASS $pass、FAIL $fail"
[ "$fail" -eq 0 ]
