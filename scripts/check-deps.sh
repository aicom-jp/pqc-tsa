#!/usr/bin/env bash
# 依存クレートの検査：脆弱性（cargo-audit）と、ライセンス・取得元・取り下げ（cargo-deny、deny.toml）。
# 道具は配布済みの実行ファイルを使う（cargo-audit 0.23.0、cargo-deny 0.22.3 で確認）。
# どちらも RustSec の勧告データベースを GitHub から取得する（初回は数十 MB）。
# CI（.github/workflows/ci.yml）でも、プッシュのたびと毎日 1 回動かす。
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== cargo audit（RustSec の脆弱性）"
cargo audit
echo "== cargo deny check（勧告・禁止・ライセンス・取得元）"
cargo deny check
echo "== 依存の検査に合格しました"
