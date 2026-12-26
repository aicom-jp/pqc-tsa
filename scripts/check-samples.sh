#!/usr/bin/env bash
# 見本のデータ（samples/）を、期待する結果の一覧（samples/cases.tsv）に沿って、pqctsa・OpenSSL・Bouncy Castle で確かめる。
# 使い方: scripts/check-samples.sh
#   PQCTSA  pqctsa の実行ファイル。指定しなければ、ここで cargo build --release --features slh-dsa,lms,xmss で作って使う
#           （ほかのスクリプトが少ない機能で作り直した pqctsa を使わないため。作った場所は cargo の出力から取るので、
#           CARGO_TARGET_DIR などで出力先を変えていてもよい）
#   OPENSSL OpenSSL 3.5 以降（既定 openssl。3.5 より古ければ確かめない）
#   BC_DIR  Bouncy Castle の jar（scripts/interop-bc.sh が置くもの）。指定しなければ target/bc を使い、jar か Java が
#           なければ確かめない。指定したのに jar（bcprov・bcpkix・bcutil）か Java が足りなければ失敗とする
#
# - 一覧（cases.tsv）は、まず次のことを確かめる。足りなければ失敗として記録し、ほかの確認は続けて、最後に
#   終了コード 1 で終える（足りないものをまとめて知らせるため）。
#   - 見本が 1 件以上あり、名前が重ならず、expected.json の見本の名前とそろっていること
#   - 一覧が指すファイルがあること、失敗すべき見本の理由（reason）を知っていること
# - pqctsa で確かめた見本の数が、一覧の見本の数と合わなければ失敗とする。
# - pqctsa：期待が success なら終了コード 0、failure・policy・rejection なら終了コード 3（検証で不合格）で、
#   誤りの文が一覧の reason に合うことを確かめる。合わなければ失敗とする。ファイルを読めない（終了コード 1）、
#   引数の誤り（64）などは、期待が failure でも失敗とする。policy（受け入れるかが方針で決まるもの）は、
#   pqctsa の方針（チェーンのすべての署名が PQC かコンポジット）により不合格を期待する。
# - OpenSSL（cms -verify）・Bouncy Castle：道具ごとに確かめる範囲が違う（データとの照合や nonce を見ないなど）ので、
#   結果を表に出すだけで、期待と違っても失敗にはしない。ただし、道具を動かす準備（Java が BC を読めるかなど）に
#   失敗したときは失敗とする。
# - 表は target/samples-check/results.tsv にも書く（UTF-8。詳細は切り詰めない。タブと改行は空白にする）。
set -uo pipefail
export MSYS_NO_PATHCONV=1
# 指定されたパスは、実行したフォルダからのものとして読む（このあと samples/ に移るので、先に絶対パスにする）
abs() { case $1 in /*|[A-Za-z]:*) printf '%s' "$1" ;; */*) printf '%s' "$PWD/$1" ;; *) printf '%s' "$1" ;; esac; }
[ -n "${PQCTSA:-}" ] && PQCTSA=$(abs "$PQCTSA")
[ -n "${OPENSSL:-}" ] && OPENSSL=$(abs "$OPENSSL")
BC_GIVEN=${BC_DIR:+1}
[ -n "${BC_DIR:-}" ] && BC_DIR=$(abs "$BC_DIR")
cd "$(dirname "$0")/../samples"
OPENSSL="${OPENSSL:-openssl}"
BC_DIR="${BC_DIR:-../target/bc}"
WORK=../target/samples-check; rm -rf "$WORK"; mkdir -p "$WORK"
RES="$WORK/results.tsv"
printf 'name\texpect\ttool\tresult\tdetail\n' > "$RES"
FAIL=0
RAN=(); SKIPPED=()
row() {
  local d=${4//$'\t'/ }; d=${d//$'\r'/}; d=${d//$'\n'/ }
  printf '  %-28s %-10s %-8s %s\n' "$1" "$2" "$3" "$d"
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$5" "$3" "$d" >> "$RES"
}
# 一覧を読む（見出しの行を飛ばす）。空の欄は - になっている
cases() { tail -n +2 cases.tsv; }

# reason（道具によらない理由の名前）に対応する、pqctsa の誤りの文の一部
reason_text() {
  case $1 in
    bad-signature) echo "署名の検証に失敗しました" ;;
    message-imprint) echo "messageImprint と一致しません" ;;
    nonce) echo "nonce が要求と一致しません" ;;
    untrusted) echo "の証明書が見つかりません" ;;
    eku-missing) echo "拡張鍵用途（timeStamping）がありません" ;;
    eku-noncritical) echo "拡張鍵用途がクリティカルではありません" ;;
    ess-mismatch) echo "signingCertificateV2 が署名者の証明書と一致しません" ;;
    tsa-name) echo "TSA 名）が署名者の証明書の名前と一致しません" ;;
    revoked) echo "に失効しています" ;;
    classical-signature) echo "PQC（またはコンポジット）の署名方式ではない" ;;
    unaccepted-policy) echo "UnacceptedPolicy" ;;
    *) return 1 ;;
  esac
}

echo "SHA-256 の照合"
sha256sum -c --quiet SHA256SUMS && echo "  一致" || { echo "  一致しません"; FAIL=1; }

echo "一覧と、一覧が指すファイル"
missing=0
ncases=$(cases | grep -c .)
if [ "$ncases" -eq 0 ]; then echo "  一覧（cases.tsv）に見本が 1 件もありません"; missing=1; fi
dup=$(cases | cut -f1 | sort | uniq -d)
[ -z "$dup" ] || { echo "  見本の名前が重なっています：$dup"; missing=1; }
# expected.json の見本の名前（"name": "..."）が、cases.tsv とそろっていること
if ! diff <(cases | cut -f1 | sort) <(grep -oE '"name": "[^"]*"' expected.json 2>/dev/null | sed -E 's/"name": "(.*)"/\1/' | sort) >/dev/null; then
  echo "  cases.tsv と expected.json の見本の名前がそろっていません"; missing=1
fi
while IFS=$'\t' read -r name cat tsr tsq data ca untrusted signer crl expect reason desc; do
  for f in $tsr $tsq $data $ca $untrusted $signer $crl; do
    if [ "$f" != - ] && [ ! -s "$f" ]; then echo "  $name：$f がありません"; missing=1; fi
  done
  if [ "$expect" != rejection ] && [ ! -s "${tsr%.tsr}.tst" ]; then echo "  $name：${tsr%.tsr}.tst がありません"; missing=1; fi
  if [ "$expect" != success ] && ! reason_text "$reason" >/dev/null; then echo "  $name：理由（reason）「$reason」を知りません"; missing=1; fi
done < <(cases)
[ $missing -eq 0 ] && echo "  そろっています" || FAIL=1

if [ -n "${PQCTSA:-}" ]; then
  [ -x "$PQCTSA.exe" ] && PQCTSA="$PQCTSA.exe"
elif command -v cargo >/dev/null; then
  echo "pqctsa を作ります（cargo build --release --features slh-dsa,lms,xmss）"
  if ! PQCTSA=$(cd .. && . scripts/cargo-exe.sh && cargo_exe pqctsa --release --features slh-dsa,lms,xmss --bin pqctsa); then
    echo "  pqctsa を作れません"; FAIL=1; PQCTSA=
  fi
else
  PQCTSA=
fi
if [ -n "$PQCTSA" ] && [ -x "$PQCTSA" ]; then
  echo "pqctsa verify（期待と合わなければ失敗）"
  RAN+=(pqctsa)
  checked=0
  while IFS=$'\t' read -r name cat tsr tsq data ca untrusted signer crl expect reason desc; do
    checked=$((checked + 1))
    args=(--in "$tsr" --query "$tsq" --data "$data" --ca "$ca")
    for u in $untrusted; do [ "$u" != - ] && args+=(--intermediate "$u"); done
    [ "$signer" != - ] && args+=(--cert "$signer")
    [ "$crl" != - ] && args+=(--crl "$crl")
    out=$("$PQCTSA" verify "${args[@]}" 2>&1); rc=$?
    detail=$(grep -v '^\s*$' <<< "$out" | tail -1)
    ok=0
    if [ "$expect" = success ]; then
      [ $rc -eq 0 ] && ok=1
    else
      # 不合格（終了コード 3）で、理由が一覧の reason に合うこと
      want=$(reason_text "$reason")
      [ $rc -eq 3 ] && [[ $out == *"$want"* ]] && ok=1
    fi
    if [ $ok -eq 1 ]; then row "$name" "$expect" "期待どおり" "$detail" pqctsa
    else row "$name" "$expect" "期待と違う" "終了コード $rc：$detail" pqctsa; FAIL=1; fi
  done < <(cases)
  if [ "$checked" -ne "$ncases" ] || [ "$checked" -eq 0 ]; then
    echo "  pqctsa で確かめた見本は $checked 件で、一覧の $ncases 件と合いません"; FAIL=1
  fi
elif [ -n "$PQCTSA" ]; then
  echo "指定した pqctsa（$PQCTSA）がありません"; FAIL=1; SKIPPED+=(pqctsa)
else
  echo "pqctsa がないので確かめません（cargo がないときは PQCTSA で実行ファイルを指定します）"; SKIPPED+=(pqctsa)
fi

if "$OPENSSL" version 2>/dev/null | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.|[1-9][0-9]+\.)'; then
  echo "$("$OPENSSL" version)：cms -verify（署名・証明書チェーン・EKU・CRL。データ・nonce・ESS は見ない。結果を出すだけ）"
  RAN+=(OpenSSL)
  while IFS=$'\t' read -r name cat tsr tsq data ca untrusted signer crl expect reason desc; do
    tst="${tsr%.tsr}.tst"
    if [ ! -f "$tst" ]; then row "$name" "$expect" "トークンなし" "応答の status だけを見る" openssl; continue; fi
    certs="$WORK/$name.certs.pem"; : > "$certs"
    for u in $untrusted $signer; do [ "$u" != - ] && cat "$u" >> "$certs"; done
    c=(); [ -s "$certs" ] && c=(-certfile "$certs")
    cafile="$ca"; crlopt=()
    if [ "$crl" != - ]; then
      cafile="$WORK/$name.ca.pem"; cat "$ca" > "$cafile"; "$OPENSSL" crl -inform DER -in "$crl" >> "$cafile"; crlopt=(-crl_check)
    fi
    # 出力は作業用のファイルに書く（Windows のネイティブ版 OpenSSL は /dev/null を開けない）
    out=$("$OPENSSL" cms -verify -inform DER -in "$tst" -binary -CAfile "$cafile" "${c[@]}" "${crlopt[@]}" \
      -purpose timestampsign -out "$WORK/content.bin" 2>&1)
    rm -f "$WORK/content.bin"
    if [[ $out == *"Verification successful"* ]]; then r=成功; d=""
    else r=失敗; d=$(grep -m1 -oE 'error:[^:]*:[^:]*:[^:]*:[^:]*' <<< "$out" | sed 's/^error:[^:]*:[^:]*:[^:]*://' ; true); [ -z "$d" ] && d=$(head -1 <<< "$out"); fi
    row "$name" "$expect" "$r" "$d" openssl
  done < <(cases)
else
  echo "OpenSSL 3.5 以降がないので確かめません（OPENSSL で指定できます）"; SKIPPED+=(OpenSSL)
fi

. ../scripts/bc-classpath.sh
if CP=$(bc_classpath "$BC_DIR") && command -v java >/dev/null; then
  J=(java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" ../scripts/bc-interop/BcInterop.java)
  # 準備の確認：Java が BC を読み込めること（クラスパスの誤りを、検証の失敗と取り違えないため）
  # 引数なしで動かすと、コンパイルと BC の読み込みに成功したときだけ、引数がないこと（ArrayIndexOutOfBounds）で止まる
  prep=$("${J[@]}" 2>&1)
  if [[ $prep != *ArrayIndexOutOfBounds* ]]; then
    echo "Bouncy Castle：Java が jar を読み込めません（クラスパス：$CP）"
    grep -m3 -E 'error|エラー|Exception' <<< "$prep" | sed 's/^/  /'
    FAIL=1; SKIPPED+=("Bouncy Castle")
  else
    echo "Bouncy Castle 1.87：TimeStampResponse.validate・署名・証明書（データ・失効は見ない。結果を出すだけ）"
    RAN+=("Bouncy Castle")
    while IFS=$'\t' read -r name cat tsr tsq data ca untrusted signer crl expect reason desc; do
      inter=-; for u in $untrusted; do inter=$u; break; done
      # BcInterop.java の verify-tsr は、署名者の証明書の入ったトークンだけを扱う
      if [ ! -f "${tsr%.tsr}.tst" ]; then row "$name" "$expect" "対象外" "トークンなし" bc; continue; fi
      if [ "$signer" != - ]; then row "$name" "$expect" "対象外" "証明書の入っていないトークン" bc; continue; fi
      out=$("${J[@]}" verify-tsr "$tsr" "$tsq" "$ca" "$inter" 2>&1)
      if [ $? -eq 0 ] && [[ $out != *FAIL* ]]; then row "$name" "$expect" 成功 "" bc
      else row "$name" "$expect" 失敗 "$(grep -m1 -E 'FAIL|Exception' <<< "$out")" bc; fi
    done < <(cases)
  fi
elif [ -n "$BC_GIVEN" ]; then
  # 指定したのに使えないのは、準備の失敗として扱う
  echo "Bouncy Castle：指定した BC_DIR（$BC_DIR）で確かめられません"
  for a in bcprov bcpkix bcutil; do
    [ -f "$BC_DIR/$a-jdk18on-1.87.jar" ] || echo "  $a-jdk18on-1.87.jar がありません"
  done
  command -v java >/dev/null || echo "  java がありません"
  FAIL=1; SKIPPED+=("Bouncy Castle")
else
  echo "Bouncy Castle がないので確かめません（scripts/interop-bc.sh が $BC_DIR に置きます）"; SKIPPED+=("Bouncy Castle")
fi
rm -f "$WORK"/*.pem
echo "確かめた道具：${RAN[*]:-なし}（表：target/samples-check/results.tsv）"
[ ${#SKIPPED[@]} -gt 0 ] && echo "飛ばした道具：${SKIPPED[*]}"
if [ ${#RAN[@]} -eq 0 ]; then echo "確かめられる道具が 1 つもありません"; exit 1; fi
if [ "$FAIL" != 0 ]; then echo "期待と違う結果、または足りないものがあります"; exit 1; fi
[[ " ${RAN[*]} " == *" pqctsa "* ]] && echo "pqctsa はすべて期待どおりです" || echo "照合は終わりました（pqctsa は動かしていません）"
