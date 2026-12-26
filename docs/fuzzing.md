# ファジング

TSA と検証の道具は、外から来るデータを読みます。壊れたデータや、わざと変に作ったデータを大量に与えても、落ちたり止まったりしないかを、ファジングで確かめます。

## 何を試すか

| 対象（`fuzz/fuzz_targets/`） | 外から来る入力 | 呼ぶ関数 |
|---|---|---|
| `request` | TSA が受け取る要求（TimeStampReq） | `request::parse`、`text::request_text` |
| `response` | 検証する人が受け取る応答（TimeStampResp） | `verify::verify_response`、`verify::check_against_data`、`text::response_text`、`certs::extract` |
| `crl` | 検証のときに渡す CRL（DER と PEM） | `crl::parse_crls` |
| `hbs` | 状態のある署名（HSS/LMS・XMSS・XMSS^MT）の、証明書の公開鍵とトークンの署名 | `lms::parse_public_key`・`describe_public_key`・`verify`、`xmss::parse_public_key`・`describe_public_key`・`cms_digest`・`verify`、鍵ファイルの読み取り（`HssPrivateKey`・`XmssPrivateKey` の `from_pkcs8_der`） |

- 最初の入力（種）には、`samples/` の要求・応答と CRL を使います。`hbs` の種は `fuzz/seeds/hbs/`（RFC 8554 付録 F の 2 つの試験ケースと、Bouncy Castle 1.87 の XMSS・XMSS^MT の 14 の組のベクタを、`hbs` の入力の形にしたもの）です。応答の種には、Bouncy Castle が XMSS で発行したトークン（`testdata/interop/bc-1.87-*.tsr`）も加えます。
- `hbs` の入力の形：方式（1 バイト。3 で割った余りが 0 = HSS/LMS、1 = XMSS、2 = XMSS^MT）‖ 公開鍵の長さ（2 バイト）‖ メッセージの長さ（2 バイト）‖ 公開鍵 ‖ メッセージ ‖ 署名。
- 要求の長さは、TSA が受け付ける上限（16 KiB）までにしています。応答と CRL は、SLH-DSA の署名が大きいので 64 KiB までです。
- `slh-dsa`・`lms`・`xmss` feature を入れてビルドするので、SLH-DSA・HSS/LMS・XMSS の検証も通ります。
- AddressSanitizer（メモリの誤りを見つける仕組み）を入れてビルドします。本体は `#![forbid(unsafe_code)]` ですが、AWS-LC（C）と、`mldsa-lc` の FFI は Rust の外です。なお、AWS-LC の C のコードには計測（どこを通ったかの記録）を入れていないので、ファジングが入力を工夫するのは Rust の側のコードだけです。

## 動かす

要るもの：rustup の nightly、cargo-fuzz（`cargo install cargo-fuzz --locked`）。Windows では、AddressSanitizer の実行時ライブラリ（`clang_rt.asan_dynamic-x86_64.dll`、VS の MSVC に入っている）を PATH に入れます。

Git Bash で：

```sh
export PATH="$PATH:/c/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64"
scripts/fuzz.sh          # 4 つを並べて 24 時間（86400 秒）
scripts/fuzz.sh 600      # 10 分だけ
scripts/fuzz.sh 600 hbs  # 1 つだけ（hbs）を 10 分
```

- 記録は `fuzz/logs/`、見つかった入力は `fuzz/artifacts/`（`crash-`、`timeout-`、`oom-`、`slow-unit-`）、育った入力の集まりは `fuzz/corpus/` に残ります。どれもコミットしません。
- 次に動かすと、`fuzz/corpus/` に残った入力から続きを始めます。
- 見つかった入力を流し直すとき：`fuzz/target/x86_64-pc-windows-msvc/release/request.exe fuzz/artifacts/request/<ファイル>`

### ノート PC で長く動かすときの注意

- いくつも並べると CPU が休みなく全力で動きます。小さい充電器では電気が足りず、充電器をつないでいても電池が減ります（2026年12月16日に、98% から 4 時間で 3% になり、PC が眠りました）。PC に付いてきた充電器（65 W ほど）を使います。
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

## 結果（2026年12月24日、`hbs` を足したとき）

環境は上と同じ。`hbs` だけを、AddressSanitizer を入れて 10 分動かした（`scripts/fuzz.sh 600 hbs`）。

| 対象 | 動かした時間 | 与えた入力の数 | 通ったコードの数（cov） | クラッシュ |
|---|---|---|---|---|
| `hbs` | 10 分 | 23,200 | 1,017 | なし |

- クラッシュ・メモリの誤り・時間切れ・メモリの使いすぎはなかった（終了コード 0、新しい `crash-`・`timeout-`・`oom-` はなし）。
- 1 秒あたり約 38 回と遅い。種に XMSS^MT の大きい組（60/12 など）があり、1 回ごとに署名を検証するため。メモリは最大 513 MB（AddressSanitizer の分を含む）。
- 10 分は短いので、続けて 24 時間動かした（下）。

## 結果（2026年12月24〜25日、`hbs` を 24 時間）

環境は上と同じ。2026年12月24日 20 時 27 分から 24 時間、`hbs` だけを AddressSanitizer を入れて動かした（`scripts/fuzz.sh 86400 hbs`）。10 分の実行で育った入力の集まりから続けた。PC は眠らなかった（`slowest_unit_time_sec` が 0 秒、1 秒あたりの回数から見積もった時間が 24 時間と合う）。

| 対象 | 動かした時間 | 与えた入力の数 | 通ったコードの数（cov） | クラッシュ |
|---|---|---|---|---|
| `hbs` | 24 時間 | 6,064,455（約 610 万） | 1,491 | なし |

- クラッシュ・メモリの誤り・時間切れ・メモリの使いすぎはなかった（終了コード 0、`fuzz/artifacts/hbs/` は空）。
- 1 秒あたり約 70 回。ほかの 3 つより 2 桁遅いので、入力の数も 2 桁少ない。メモリは最大 860 MB（AddressSanitizer の分を含む）。
- 通ったコードの数は、10 分の実行の 1,017 から 1,491 に増えた。ただし終わる直前まで少しずつ増えていた（入力 419 万件で 1,478、583 万件で 1,491）。ほかの 3 つのように増え方が止まるところまでは届いていない。
- 動かしたのは 12月24日 20 時ごろのコード。その後に変えた `src/lms.rs`・`src/xmss/sign.rs` は、試験と説明のコメントだけで、`hbs` が呼ぶ関数は変わっていない。
