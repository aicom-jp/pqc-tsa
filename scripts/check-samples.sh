#!/usr/bin/env bash
# 見本のデータ（samples/）を、pqctsa・OpenSSL・Bouncy Castle で確かめる。
# 使い方: scripts/check-samples.sh
#   PQCTSA  pqctsa の実行ファイル（既定 target/release/pqctsa。なければ確かめない）
#   OPENSSL OpenSSL 3.5 以降（既定 openssl。3.5 より古ければ確かめない）
#   BC_DIR  Bouncy Castle の jar（scripts/interop-bc.sh が置くもの。既定 target/bc。なければ確かめない）
# 期待する結果：失効させた証明書の見本（revocation-revoked）は CRL を渡すと失敗、ほかは成功。
# OpenSSL の ts -verify は ML-DSA・SLH-DSA・コンポジットの TSA に未対応なので、cms -verify で署名と証明書を確かめる。
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../samples"
PQCTSA="${PQCTSA:-../target/release/pqctsa}"
[ -x "$PQCTSA.exe" ] && PQCTSA="$PQCTSA.exe"
OPENSSL="${OPENSSL:-openssl}"
BC_DIR="${BC_DIR:-../target/bc}"
FAIL=0
RAN=(); SKIPPED=()   # 確かめた道具と、なくて飛ばした道具
ok() { printf '  %-28s %-14s %s\n' "$1" "$2" "$3"; }
ng() { ok "$1" "$2" "失敗：$3"; FAIL=1; }

# 見本の名前 → 信頼点、中間 CA
anchor() {
  case $1 in
    ml-dsa-*|composite-*) echo "pki/mldsa-root.pem pki/mldsa-inter.pem" ;;
    slh-dsa-*) echo "pki/slhdsa-root.pem -" ;;
    revocation-*) echo "pki/revocation-root.pem -" ;;
  esac
}
NAMES="ml-dsa-65 ml-dsa-87 ml-dsa-44 slh-dsa-sha2-128s composite-mldsa87-p384 revocation-good revocation-revoked"

echo "SHA-256 の照合"
sha256sum -c --quiet SHA256SUMS && echo "  一致" || { echo "  一致しません"; FAIL=1; }

if [ -x "$PQCTSA" ]; then
  echo "pqctsa verify"
  RAN+=(pqctsa)
  for n in $NAMES; do
    read -r root inter <<< "$(anchor "$n")"
    args=(-in "$n.tsr" -queryfile "$n.tsq" -data data.txt -CAfile "$root")
    [ "$inter" != - ] && args+=(-untrusted "$inter")
    [[ $n == revocation-* ]] && args+=(-CRLfile pki/revocation-root.crl)
    out=$("$PQCTSA" verify "${args[@]}" 2>&1)
    if [ "$n" = revocation-revoked ]; then
      [[ $out == *"失効しています"* ]] && ok "$n" "期待どおり失敗" "$(grep -o '理由：[a-zA-Z]*' <<< "$out" | head -1)" || ng "$n" "" "失効を検出しません"
    else
      [[ $out == "検証に成功しました"* ]] && ok "$n" "成功" "$(grep -o 'CRL で確かめました' <<< "$out")" || ng "$n" "" "$(tail -1 <<< "$out")"
    fi
  done
else
  echo "pqctsa がないので確かめません（cargo build --release --features slh-dsa を先に）"; SKIPPED+=(pqctsa)
fi

if "$OPENSSL" version 2>/dev/null | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)'; then
  echo "$("$OPENSSL" version)：cms -verify（署名・証明書チェーン・EKU）と ts -verify"
  RAN+=(OpenSSL)
  for n in $NAMES; do
    read -r root inter <<< "$(anchor "$n")"
    "$OPENSSL" ts -reply -in "$n.tsr" -token_out -out "$n.token.tmp" 2>/dev/null
    c=(); [ "$inter" != - ] && c=(-certfile "$inter")
    # openssl cms には -CRLfile がないので、CRL は CA の証明書と同じ PEM のファイルに入れて渡す
    crl=(); ca="$root"
    if [[ $n == revocation-* ]]; then
      ca="$n.ca.tmp"; cat "$root" > "$ca"; "$OPENSSL" crl -inform DER -in pki/revocation-root.crl >> "$ca"; crl=(-crl_check)
    fi
    cms=$("$OPENSSL" cms -verify -inform DER -in "$n.token.tmp" -binary -CAfile "$ca" "${c[@]}" "${crl[@]}" -purpose timestampsign -out "$n.content.tmp" 2>&1)
    u=(); [ "$inter" != - ] && u=(-untrusted "$inter")
    ts=$("$OPENSSL" ts -verify -in "$n.tsr" -queryfile "$n.tsq" -CAfile "$root" "${u[@]}" 2>&1 | grep -E "^Verification" || true)
    rm -f "$n.token.tmp" "$n.ca.tmp" "$n.content.tmp"
    case $n in
      composite-*) [[ $cms != *successful* ]] && ok "$n" "未対応" "この OpenSSL はコンポジットを扱えない" || ok "$n" "cms 成功" "" ;;
      revocation-revoked) [[ $cms == *"certificate revoked"* ]] && ok "$n" "期待どおり失敗" "certificate revoked" || ng "$n" "" "失効を検出しません" ;;
      *) [[ $cms == *successful* ]] && ok "$n" "cms 成功" "ts -verify: ${ts:-失敗（未対応）}" || ng "$n" "" "$(tail -1 <<< "$cms")" ;;
    esac
  done
else
  echo "OpenSSL 3.5 以降がないので確かめません（OPENSSL で指定できます）"; SKIPPED+=(OpenSSL)
fi

# クラスパスの区切りは Windows では ;（BC_DIR の Z: などのドライブ文字の : を変えないよう、先に区切りを決めてつなぐ）
SEP=":"; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";" ;; esac
CP="$BC_DIR/bcprov-jdk18on-1.87.jar$SEP$BC_DIR/bcpkix-jdk18on-1.87.jar$SEP$BC_DIR/bcutil-jdk18on-1.87.jar"
if [ -f "$BC_DIR/bcpkix-jdk18on-1.87.jar" ] && command -v java >/dev/null; then
  echo "Bouncy Castle 1.87：TimeStampResponse.validate・署名・証明書（失効は確かめない）"
  RAN+=("Bouncy Castle")
  for n in $NAMES; do
    read -r root inter <<< "$(anchor "$n")"
    out=$(java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" ../scripts/bc-interop/BcInterop.java verify-tsr "$n.tsr" "$n.tsq" "$root" "$inter" 2>&1)
    if [ $? -eq 0 ] && [[ $out != *FAIL* ]]; then ok "$n" "成功" ""; else ng "$n" "" "$(grep -m1 -E 'FAIL|Exception' <<< "$out")"; fi
  done
else
  echo "Bouncy Castle がないので確かめません（scripts/interop-bc.sh が $BC_DIR に置きます）"; SKIPPED+=("Bouncy Castle")
fi
echo "確かめた道具：${RAN[*]:-なし}"
[ ${#SKIPPED[@]} -gt 0 ] && echo "飛ばした道具：${SKIPPED[*]}"
if [ ${#RAN[@]} -eq 0 ]; then echo "確かめられる道具が 1 つもありません（SHA-256 の照合だけをしました）"; exit 1; fi
[ "$FAIL" = 0 ] && echo "すべて期待どおりです" || { echo "期待と違う結果があります"; exit 1; }
