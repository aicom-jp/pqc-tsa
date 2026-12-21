# ファジング

TSA と検証の道具は、外から来るデータを読みます。壊れたデータや、わざと変に作ったデータを大量に与えても、落ちたり止まったりしないかを、ファジングで確かめます。

## 何を試すか

| 対象（`fuzz/fuzz_targets/`） | 外から来る入力 | 呼ぶ関数 |
|---|---|---|
| `request` | TSA が受け取る要求（TimeStampReq） | `request::parse`、`text::request_text` |
| `response` | 検証する人が受け取る応答（TimeStampResp） | `verify::verify_response`、`verify::check_against_data`、`text::response_text`、`certs::extract` |
| `crl` | 検証のときに渡す CRL（DER と PEM） | `crl::parse_crls` |

- 最初の入力（種）には、`samples/` の要求・応答と CRL を使います。
- 要求の長さは、TSA が受け付ける上限（16 KiB）までにしています。応答と CRL は、SLH-DSA の署名が大きいので 64 KiB までです。
- `slh-dsa` feature を入れてビルドするので、SLH-DSA の検証も通ります。
- AddressSanitizer（メモリの誤りを見つける仕組み）を入れてビルドします。本体は `#![forbid(unsafe_code)]` ですが、AWS-LC（C）と、`mldsa-lc` の FFI は Rust の外です。なお、AWS-LC の C のコードには計測（どこを通ったかの記録）を入れていないので、ファジングが入力を工夫するのは Rust の側のコードだけです。

## 動かす

要るもの：rustup の nightly、cargo-fuzz（`cargo install cargo-fuzz --locked`）。Windows では、AddressSanitizer の実行時ライブラリ（`clang_rt.asan_dynamic-x86_64.dll`、VS の MSVC に入っている）を PATH に入れます。

Git Bash で：

```sh
export PATH="$PATH:/c/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64"
scripts/fuzz.sh          # 3 つを並べて 24 時間（86400 秒）
scripts/fuzz.sh 600      # 10 分だけ
```

- 記録は `fuzz/logs/`、見つかった入力は `fuzz/artifacts/`（`crash-`、`timeout-`、`oom-`、`slow-unit-`）、育った入力の集まりは `fuzz/corpus/` に残ります。どれもコミットしません。
- 次に動かすと、`fuzz/corpus/` に残った入力から続きを始めます。
- 見つかった入力を流し直すとき：`fuzz/target/x86_64-pc-windows-msvc/release/request.exe fuzz/artifacts/request/<ファイル>`

### ノート PC で長く動かすときの注意

- 3 つを並べると CPU が休みなく全力で動きます。小さい充電器では電気が足りず、充電器をつないでいても電池が減ります（2026年12月16日に、98% から 4 時間で 3% になり、PC が眠りました）。PC に付いてきた充電器（65 W ほど）を使います。
- PC が眠ると、目覚めたときに眠っていた時間を 1 回の処理の時間として数え、`slow-unit-` が残ることがあります。流し直して速ければ、不具合ではありません。
- Windows Update の自動の再起動で止まらないよう、更新を一時停止しておきます。

## 結果（2026年12月の実行）

環境：Core Ultra 7 155U、Windows 11、rustc 1.102.0-nightly、cargo-fuzz 0.13.2、AWS-LC（aws-lc-rs 1.19）、`slh-dsa` feature あり。

2026年12月16日 1 時 21 分から 24 時間、3 つを並べて動かした。途中で PC が約 3.8 時間眠った（記録の `slowest_unit_time_sec` が 13797 秒）ので、実際に動いたのは約 20.2 時間。足りない分を補うため、12月17日 1 時 22 分から 4 時間、育った入力の集まりから続けて動かした。合わせて約 24.2 時間（87005 秒）。

| 対象 | 動かした時間 | 与えた入力の数 | 通ったコードの数（cov） | クラッシュ |
|---|---|---|---|---|
| `request` | 約 24.2 時間 | 880,976,891（約 8.8 億） | 954 | なし |
| `response` | 約 24.2 時間 | 168,940,139（約 1.7 億） | 5,327 | なし |
| `crl` | 約 24.2 時間 | 648,015,128（約 6.5 億） | 1,665 | なし |

- 3 つとも、クラッシュ・メモリの誤り（AddressSanitizer）・時間切れ・メモリの使いすぎは見つからなかった（終了コード 0、新しい `crash-`・`timeout-`・`oom-` はなし）。
- 1 回あたりの速さ（平均）は、`request` 約 8,300〜11,000 回/秒、`response` 約 1,600〜1,900 回/秒、`crl` 約 6,100〜8,500 回/秒。`response` は署名の検証をするので遅い。
- 通ったコードの数は、最初の 20 時間の終わり近くには増え方がほぼ止まっていた（入力の数が最後に 2 倍になってから終わるまでに増えたのは、`request` 0、`response` 5、`crl` 2）。表の数は追加の 4 時間の終わりのもの。追加の分はコードを作り直したので、最初の分の数（919・5,239・1,619）とそのままは比べられない。
- 最初の 20 時間と追加の 4 時間では、試したコードの版が違う（追加の 4 時間は、いくつかの修正を入れた後のコード）。

- 途中で PC が眠ったときに残った `slow-unit-` の 3 件は、流し直すとどれも 20 回で 70 ms 以内（1 回あたり 4 ms 以内）でした。眠っていた時間を数えたもので、不具合ではありません。
