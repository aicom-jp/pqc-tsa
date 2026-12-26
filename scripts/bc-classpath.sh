# Bouncy Castle の jar のクラスパスを作る（ほかのスクリプトが . で読み込む）。
#   CP=$(bc_classpath <BC_DIR> [版（既定 1.87）]) || { echo "jar がありません"; exit 1; }
# - Windows（Git Bash など）では、/c/... の形のパスを Java が読めないので、cygpath -am で C:/... の形にする。
#   クラスパスの区切りは ;（ドライブ文字の : と区別するため、パスを直してから区切りでつなぐ）。
# - 3 つの jar（bcprov・bcpkix・bcutil）がそろっていなければ、何も出さずに 1 を返す。
bc_classpath() {
  local dir=$1 v=${2:-1.87} sep=":"
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
      sep=";"
      command -v cygpath >/dev/null && dir=$(cygpath -am "$dir")
      ;;
  esac
  local a
  for a in bcprov bcpkix bcutil; do [ -f "$dir/$a-jdk18on-$v.jar" ] || return 1; done
  printf '%s' "$dir/bcprov-jdk18on-$v.jar$sep$dir/bcpkix-jdk18on-$v.jar$sep$dir/bcutil-jdk18on-$v.jar"
}
