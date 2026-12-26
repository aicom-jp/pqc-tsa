# cargo build で作った実行ファイル（bin・example）の場所を、cargo 自身の出力から取る（ほかのスクリプトが . で読み込む）。
#   BIN=$(cargo_exe pqctsa --release --features slh-dsa,lms,xmss --bin pqctsa) || exit 1
# - CARGO_TARGET_DIR や .cargo/config の build.target-dir で出力先を変えていても、作ったものを使う
#   （target/release を決め打ちすると、見つからなかったり、古い実行ファイルを使ったりする）。
# - 最初の引数は実行ファイルの名前（拡張子なし）。残りは cargo build にそのまま渡す。
# - 作れなかったとき、その名前の実行ファイルが出力になかったときは、1 を返す。
cargo_exe() {
  local name=$1 out
  shift
  out=$(cargo build -q --message-format=json-render-diagnostics "$@") || return 1
  out=$(grep -F '"executable":"' <<< "$out" | grep -F "\"name\":\"$name\"" | tail -1 |
    sed -E 's/.*"executable":"([^"]*)".*/\1/; s/\\\\/\//g')
  [ -n "$out" ] || return 1
  printf '%s' "$out"
}
