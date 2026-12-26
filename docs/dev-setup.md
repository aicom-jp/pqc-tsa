# 開発環境の作り方（Windows と WSL）

pqctsa をビルドし、試験と相互運用の確認ができる環境を作る手順です。Windows 11 で確かめました（2026年12月）。

## 何に何が要るか

| 組 | 道具 | 使い道 | 大きさの目安（入れた後） |
| --- | --- | --- | --- |
| A（最低限） | Git for Windows | ソースの取得。scripts の `.sh` を動かす Git Bash も入る | 約 0.4 GB |
| A | Visual Studio 2022 Build Tools（C++ によるデスクトップ開発） | Rust が Windows で使うリンカーと C コンパイラー（AWS-LC のビルドに要る） | 約 4〜7 GB |
| A | Rust（rustup、stable。1.100 以降が要る。1.100.1 で確かめた） | pqctsa のビルドと試験。clippy・rustfmt を含む | 約 1.5 GB |
| A | CMake | AWS-LC のビルド | 約 0.1 GB |
| B（相互運用） | Java 17（Amazon Corretto 17 など） | Bouncy Castle 1.87 での確認（`scripts/interop-bc.sh`・`interop-bc-lms.sh`・`interop-bc-xmss.sh`） | 約 0.3 GB |
| C（FIPS 版・OpenSSL） | WSL 2 と Ubuntu 26.04 | FIPS 版の試験、OpenSSL 3.5 での確認、試験用の CA を作るスクリプト | 約 2 GB |
| C | （Ubuntu の中）Rust、Go、CMake、clang、OpenSSL 3.5 | 同上。FIPS 版のビルドに Go と CMake が要る | 約 2 GB、ビルドで +4 GB |
| D（必要なときだけ） | cargo-audit 0.23.0、cargo-deny 0.22.3 | 依存の検査（`scripts/check-deps.sh`） | 約 0.1 GB |
| D | Python 3 | コンポジットを別の実装で確かめる試験（`scripts/interop-composite*.sh`）。別の実装はこのリポジトリに含まれていない | 約 0.1 GB |

NASM は要りません（`.cargo/config.toml` で aws-lc-sys 同梱のオブジェクトを使います）。

## 手順（A）

PowerShell で、上から順に実行します。Visual Studio Build Tools は、インストーラーで「C++ によるデスクトップ開発」を選びます。

```powershell
winget install --id Git.Git -e
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
winget install --id Kitware.CMake -e
winget install --id Rustlang.Rustup -e
```

すでに Rust を入れてある場合は、`rustup update stable` で新しくします（1.100 より古いとビルドできません）。

新しい PowerShell を開いて確かめます。

```powershell
git --version
cargo --version
cmake --version
```

リポジトリを取ってきたフォルダで、試験を流します。すべて合格すれば準備はできています。

```powershell
cargo test --workspace --features slh-dsa,lms,xmss
```

ほかの PC で作った `target` フォルダを写した場合は、ビルドが失敗することがあります。そのときは `cargo clean` してから試します。

## 手順（B）

```powershell
winget install --id Amazon.Corretto.17.JDK -e
```

`scripts/interop-bc.sh` は、Bouncy Castle の jar がないとき、Maven Central から取ってきて SHA-1 を照合し、`target/bc` に置きます。

## 手順（C）

```powershell
wsl --install -d Ubuntu-26.04
```

Ubuntu の中で（root で）必要な道具を入れます。

```sh
apt-get update && apt-get install -y build-essential clang cmake golang-go openssl pkg-config curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y -c clippy,rustfmt
```

Windows のフォルダー（`/mnt/c/...`）を直接使うと遅く、Windows のビルドとも混ざります。Ubuntu の中に写して試験します。

```sh
git clone /mnt/c/<リポジトリのフォルダ> ~/pqctsa && cd ~/pqctsa
cargo test --workspace --features slh-dsa,lms,xmss
scripts/hsm-test-pqhsm.sh --features slh-dsa,lms,xmss
```

OpenSSL と Bouncy Castle との相互運用、見本のデータの確認：

```sh
scripts/interop-openssl.sh --features slh-dsa
scripts/interop-bc.sh          # Ubuntu では apt-get install -y openjdk-17-jdk-headless で Java を入れる
scripts/interop-bc-lms.sh      # HSS/LMS（先に interop-bc.sh で Bouncy Castle の jar を取る）
scripts/interop-bc-xmss.sh     # XMSS・XMSS^MT
scripts/check-samples.sh
```

`openssl ts -verify` は、OpenSSL が PQC のタイムスタンプに対応していないため失敗します（既知の制約。`samples/README.md`）。

### FIPS 版の試験

```sh
CARGO_TARGET_DIR=~/fips/target cargo run --example fips_check --features fips
CARGO_TARGET_DIR=~/fips/target cargo test --workspace --features fips,slh-dsa
```

`CARGO_TARGET_DIR` は、名前が `target` のフォルダにします（pqhsm の試験が、モジュールを `target/<profile>` の下で探すため）。Windows でのビルドと Docker の手順は、FIPS 版に対応していません。

### 確かめた環境

Ubuntu 26.04、OpenSSL 3.5.5、Go 1.26.8、CMake 4.2.3、clang 21、Java 17（openjdk-17-jdk-headless 17.0.21）。ふつうの版、SLH-DSA あり、FIPS 版、疑似 HSM での HSM の試験、OpenSSL・Bouncy Castle との相互運用が、すべて期待どおりでした。

HSS/LMS・XMSS を加えた後は、Ubuntu では `cargo test --workspace --features slh-dsa,lms,xmss`（332 件すべて合格）と clippy を確かめました（2026年12月26日）。疑似 HSM での HSS/LMS・XMSS の試験と、Bouncy Castle との HSS/LMS・XMSS の相互運用は、Ubuntu では確かめていません。
