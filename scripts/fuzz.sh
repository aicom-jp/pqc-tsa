#!/bin/sh
# 要求・応答・CRL、状態のある署名（HSS/LMS・XMSS）の公開鍵と署名の解析を、4 つ並べてファジングする（docs/fuzzing.md）。
# 使い方：scripts/fuzz.sh [秒数（既定 86400 = 24 時間）] [対象（既定はすべて。例：hbs）]
# 要るもの：rustup の nightly、cargo-fuzz、Windows では clang_rt.asan_dynamic-x86_64.dll（VS の MSVC）が PATH にあること
set -eu
SECS="${1:-86400}"
ONLY="${2:-}"
cd "$(dirname "$0")/../fuzz"
mkdir -p logs corpus/request corpus/response corpus/crl corpus/hbs
# 種（最初の入力）：samples/ の要求・応答と CRL
cp -n ../samples/*.tsq corpus/request/ 2>/dev/null || true
cp -n ../samples/*.tsr corpus/response/ 2>/dev/null || true
cp -n ../samples/pki/*.crl corpus/crl/ 2>/dev/null || true
# 状態のある署名：RFC 8554 付録 F の試験ケースと、Bouncy Castle 1.87 の XMSS・XMSS^MT のベクタ（fuzz/seeds/hbs）。
# XMSS の応答（BC が発行したトークン）は応答の種にもする
cp -n seeds/hbs/* corpus/hbs/ 2>/dev/null || true
cp -n ../testdata/interop/bc-1.87-*.tsr corpus/response/ 2>/dev/null || true
cargo +nightly fuzz build
STAMP="$(date +%Y%m%d-%H%M%S)"
run() { # 対象 最大の長さ
  [ -z "$ONLY" ] || [ "$ONLY" = "$1" ] || return 0
  rc=0
  cargo +nightly fuzz run "$1" "corpus/$1" -- \
    -max_total_time="$SECS" -max_len="$2" -print_final_stats=1 \
    > "logs/$1-$STAMP.log" 2>&1 || rc=$?
  echo "$1: 終了コード $rc（0 ならクラッシュなし）" >> "logs/summary-$STAMP.txt"
}
# 要求は TSA が 16 KiB までしか受け付けない。応答は SLH-DSA の署名が大きいので 64 KiB まで
run request 16384 &
run response 65536 &
run crl 65536 &
# 状態のある署名は、XMSS^MT の署名が大きい（いちばん大きい種で約 28 KB）ので 64 KiB まで
run hbs 65536 &
wait
cat "logs/summary-$STAMP.txt"
echo "クラッシュなどの記録（fuzz/artifacts）：$(find artifacts -type f 2>/dev/null | wc -l) 件"
