#!/usr/bin/env bash
# 見本のデータ（samples/）を作る。
# 試験用の PKI（testdata/pki）の鍵で pqctsa にトークンを発行させ、要求・応答・CA の証明書・CRL をまとめる。
# 確かめ方は samples/README.md、確かめるスクリプトは scripts/check-samples.sh。
# 使い方: scripts/make-samples.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# 見本を消す前に、発行に要る試験用の PKI がそろっているかを確かめる
need=(testdata/pki/mldsa/root.pem testdata/pki/mldsa/inter.pem testdata/pki/slhdsa/root.pem
      testdata/pki/revocation/root.pem testdata/pki/revocation/root.crl testdata/pki/revocation/tsa.p8
      testdata/pki/revocation/tsa-good.der testdata/pki/revocation/tsa-revoked-key.der)
for c in config/tsa.test.toml config/tsa.test-slhdsa.toml config/tsa.test-composite.toml; do
  while read -r p; do need+=("${p#../}"); done < <(grep -oE '"\.\./testdata/pki/[^"]+"' "$c" | tr -d '"')
done
missing=(); for f in "${need[@]}"; do [ -e "$f" ] || missing+=("$f"); done
if [ ${#missing[@]} -gt 0 ]; then
  echo "試験用の PKI が足りないので、見本を作れません（今の見本は消していません）："
  printf '  %s\n' "${missing[@]}"
  echo "testdata/pki/revocation は make-test-revocation.sh、composite は make-test-composite.sh、"
  echo "SLH-DSA の 192・256・SHAKE 系は make-test-slhdsa.sh で作ります。"
  exit 1
fi

cargo build -q --release --features slh-dsa --bin pqctsa
BIN=target/release/pqctsa
[ -x "$BIN.exe" ] && BIN="$BIN.exe"
OUT=samples
W=target/samples-work
rm -rf "$W" "$OUT"/*.tsq "$OUT"/*.tsr "$OUT"/pki
mkdir -p "$W" "$OUT/pki"
trap 'rm -f config/.sample-*.toml' EXIT

printf 'PQC TSA sample data\n' > "$OUT/data.txt"

# 設定の相対パスを config/ からのまま使うため、config/ に一時ファイルを置く（状態は target/samples-work）
stamp() { # name config policy hash
  local name=$1 cfg=$2 pol=$3 hash=$4
  sed -e "s|../target/[a-z-]*/|../$W/$name/|" "$cfg" > "config/.sample-$name.toml"
  "$BIN" serial-init -config "config/.sample-$name.toml" -node-id 1 -generation 1 >/dev/null
  "$BIN" query -data "$OUT/data.txt" "-$hash" -tspolicy "$pol" -cert -out "$OUT/$name.tsq"
  "$BIN" reply -config "config/.sample-$name.toml" -queryfile "$OUT/$name.tsq" -out "$OUT/$name.tsr" 2>/dev/null
  echo "  $name.tsr（$(wc -c < "$OUT/$name.tsr" | tr -d ' ') バイト）"
}

# 失効の見本の設定（testdata/pki/revocation。CA は 1 段）
revcfg() { # name cert
  cat > "$W/rev-$1.toml" <<EOF
[tsa]
default_policy = "0.1.2.1.1"
[serial]
state_file = "../target/tsa-run-x/serial.state"
registry_file = "../target/tsa-run-x/serial.registry"
[[policy]]
oid = "0.1.2.1.1"
algorithm = "ml-dsa-65"
key = "../testdata/pki/revocation/tsa.p8"
cert = "../testdata/pki/revocation/$2"
tsa_name = true
EOF
  echo "$W/rev-$1.toml"
}

echo "発行しています："
stamp ml-dsa-65 config/tsa.test.toml 0.1.2.1.1 sha512
stamp ml-dsa-87 config/tsa.test.toml 0.1.2.1.2 sha512
stamp ml-dsa-44 config/tsa.test.toml 0.1.2.1.3 sha256
stamp slh-dsa-sha2-128s config/tsa.test-slhdsa.toml 0.1.2.1.4 sha256
stamp composite-mldsa87-p384 config/tsa.test-composite.toml 0.1.2.2.3 sha512
stamp revocation-good "$(revcfg good tsa-good.der)" 0.1.2.1.1 sha512
stamp revocation-revoked "$(revcfg revoked tsa-revoked-key.der)" 0.1.2.1.1 sha512

P=testdata/pki
cp $P/mldsa/root.pem "$OUT/pki/mldsa-root.pem"
cp $P/mldsa/inter.pem "$OUT/pki/mldsa-inter.pem"
cp $P/slhdsa/root.pem "$OUT/pki/slhdsa-root.pem"
cp $P/revocation/root.pem "$OUT/pki/revocation-root.pem"
cp $P/revocation/root.crl "$OUT/pki/revocation-root.crl"
(cd "$OUT" && sha256sum data.txt ./*.tsq ./*.tsr pki/* | sed 's| \./| |' > SHA256SUMS)
echo "作成しました: $OUT（確かめ方は samples/README.md）"
