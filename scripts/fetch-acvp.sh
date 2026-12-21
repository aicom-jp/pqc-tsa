#!/bin/sh
# NIST の ACVP の試験ベクタ（ML-DSA・SLH-DSA）を取ってくる（tests/acvp.rs が使う）。
# 取得元は usnistgov/ACVP-Server の gen-val/json-files。版はコミットで固定し、SHA-256 を確かめる。
# 使い方：scripts/fetch-acvp.sh [置き場所（既定 ../acvp-vectors）]
# 試験：PQCTSA_ACVP_DIR=<置き場所> cargo test --features slh-dsa --test acvp
set -eu

COMMIT=c719d09ba78c58c8a2083f0967c23fafb2e088bc
DEST=${1:-"$(dirname "$0")/../../acvp-vectors"}
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$COMMIT/gen-val/json-files"

mkdir -p "$DEST"
cd "$DEST"
for d in ML-DSA-keyGen-FIPS204 ML-DSA-sigGen-FIPS204 ML-DSA-sigVer-FIPS204 \
         SLH-DSA-keyGen-FIPS205 SLH-DSA-sigGen-FIPS205 SLH-DSA-sigVer-FIPS205; do
    mkdir -p "$d"
    curl -sSfL -o "$d/internalProjection.json" "$BASE/$d/internalProjection.json"
done
echo "$COMMIT" > SOURCE-COMMIT

sha256sum -c <<'EOF'
d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c  ML-DSA-keyGen-FIPS204/internalProjection.json
ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6  ML-DSA-sigGen-FIPS204/internalProjection.json
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a  ML-DSA-sigVer-FIPS204/internalProjection.json
37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592  SLH-DSA-keyGen-FIPS205/internalProjection.json
88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347  SLH-DSA-sigGen-FIPS205/internalProjection.json
fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0  SLH-DSA-sigVer-FIPS205/internalProjection.json
EOF
