# pqctsa — PQC タイムスタンプ局（RFC 3161）

> **実証用のソフトウェアです。本番のタイムスタンプ事業には使えません。無保証です（ライセンスを見てください）。**
> 時刻は、動作環境の OS の時計をそのまま使います。時刻の正しさは、動作環境の時刻合わせ（NTP など）で決まります。pqctsa は、時刻源とのずれの監視、ずれたときの発行の停止、うるう秒の扱いをしません。
> `testdata/pki` と `samples/pki` の鍵と証明書は、誰でも手に入る試験専用のものです。信頼したり、試験以外に使ったりしてはいけません。

ML-DSA（FIPS 204）、SLH-DSA（FIPS 205）、コンポジット ML-DSA（RFC 10073）と、状態のある署名の HSS/LMS（RFC 8554）・XMSS（RFC 8391）で署名する、RFC 3161（RFC 5816 による更新を含む）のタイムスタンプ局と、その検証の道具です。
PQC のタイムスタンプを発行し、ほかの実装（Bouncy Castle、SignServer など）と相互に検証できることを確かめるために作りました。OpenSSL では、署名（CMS）の検証まで確かめています（`ts -verify` は PQC に未対応。下の「相互運用と、分かったこと」）。

使い方の手順は [docs/manual.md](docs/manual.md)（操作マニュアル）にあります。
新しい暗号方式が加わるときの課題の整理は [docs/crypto-agility-2026-12.md](docs/crypto-agility-2026-12.md)（暗号アジリティの考察）にあります。
実装して分かったことの 1 枚の要約は [docs/findings-2026-12.md](docs/findings-2026-12.md)、仕組みと使い方のくわしい説明は [docs/explanation-2026-12.md](docs/explanation-2026-12.md)（PQC タイムスタンプの説明）にあります。

## ライセンス

[Apache License 2.0](LICENSE-APACHE) と [MIT License](LICENSE-MIT) のどちらかを選んで使えます。著作権者は AIcom Co., Ltd. です。
`testdata/rfc` の RFC の見本のデータは、RFC から写したものです（[testdata/rfc/README.md](testdata/rfc/README.md)）。

不具合や脆弱性の連絡のしかたは [SECURITY.md](SECURITY.md) にあります。対応は努力目標です。

## 開発とレビューでの AI の利用

pqctsa の設計・コード・試験・文書は、AI（Claude）の支援を受けて作りました。
2026年12月25日のレビュー・再レビュー・最終確認（`CHANGELOG.md` の 0.2.0）も、別の AI に実証機の全体を確かめてもらったものです。
人の専門家による第三者のレビューや監査は受けていません。

## できること

- **要求の作成・発行・検証：** `query`・`reply`・`verify` の 3 つのコマンドで、`openssl ts` の `-query`・`-reply`・`-verify` と同じ流れで使えます。オプションの名前も合わせています。
- **署名方式：**
  - ML-DSA-44・65・87（pure、context は空）
  - SLH-DSA の 12 種（SHA2・SHAKE × 128・192・256 × s・f）
  - コンポジット ML-DSA の 15 種（RFC 10082 に沿った形）
  - HSS/LMS（RFC 8554・RFC 9708・RFC 9802。SHA-256、1〜8 層。`lms` 機能）。状態のある方式なので、鍵ファイルでは状態ファイルを使い、HSM では HSM が状態を持ちます（`docs/lms-design.md`）。
  - XMSS・XMSS^MT（RFC 8391・SP 800-208・RFC 9802。すべての組）。検証は機能なしで使えます。発行は `xmss` 機能で、鍵ファイル（状態ファイル）と HSM に対応します。**発行は試験と評価のためで、規格で決まっていないこと・確かめていないことが多くあります**（`docs/xmss-design.md` 7 章）。
  - 方式は、ポリシー（OID）ごとに設定で選びます。
- **トークンの中身：**
  - genTime はミリ秒まで書き、accuracy と nonce も入れます。
  - 署名属性は signingCertificateV2 と CMSAlgorithmProtection（RFC 6211）です。
  - 同梱する証明書の範囲（TSA 証明書だけ・中間 CA まで・ルートまで）を選べます。
  - TSA 名（tsa）を入れることもできます。
- **検証：**
  - 署名と署名属性を確かめます。
  - 要求とデータとの一致を確かめます。
  - 信頼する CA までの証明書のチェーンをたどります。
  - TSA 証明書の拡張鍵用途（timeStamping だけで、クリティカル）を確かめます。
  - CRL で失効を確かめます。
  - 応答（.tsr）でも、トークン（.tst）だけのファイルでも読めます。
- **HTTP での受け付け（`serve`）：**
  - RFC 3161 §3.4 の形で要求を受け付けます。
  - 大きさの上限、レート制限、タイムアウトを設定できます。
  - 検証に要る CA・TSA の証明書と CRL を `GET /pki/<ファイル名>` で配れます。
- **鍵：**
  - 鍵ファイルのほか、PKCS#11 3.2 の HSM の鍵でも署名できます。
  - 本物の HSM では確かめていません（試験は疑似 HSM の Kryoptic と pqhsm で行いました）。
  - 試験用の疑似 HSM（`pqhsm/`）を同梱しています。
- **運用の部品：**
  - 署名方式やハッシュを設定で止められます。
  - 台ごとに別のノード番号を割り当てれば、通番は重なりません（割り当ては運用で行います。複数の台での運転は試していません）。
  - 暗号の構成の一覧（CBOM、CycloneDX 1.6）を出せます。
  - コンテナで動かせます（`docs/docker.md`）。コンテナの版には、状態のある署名（HSS/LMS・XMSS）を入れていません。

## 必要なもの

- Rust 1.100 以降（`Cargo.toml` の `rust-version`。古い場合は `rustup update stable`）
- OpenSSL 3.5 以降。試験用 CA の作成と、相互運用の確認だけに使います。
- 動作を確かめた OS は Linux（Ubuntu）と Windows です。
- HSM を使うときは、PKCS#11 3.2 のモジュール。試験では次の 2 つを使います。
  - Kryoptic 1.5.5（Linux。`cargo build --release --features standard,dynamic,pqc` でビルド）
  - OpenSC の `pkcs11-tool`
- Windows でのビルドについて：NASM を入れずにビルドできるよう、`.cargo/config.toml` で aws-lc-sys に同梱の、アセンブル済みのオブジェクトを使う設定にしています。
- `fips` 機能（AWS-LC の FIPS 版）を使うときは、Go と CMake が要ります。Linux で確かめています。
- 道具の入れ方（Windows と WSL）は [docs/dev-setup.md](docs/dev-setup.md) にあります。

## 使い方

```sh
# 試験用の CA と TSA 証明書は testdata/pki/ に同梱している（試験専用。これらの鍵と CA を信頼してはならない）。
# 作り直す場合だけ：OPENSSL=/path/to/openssl scripts/make-test-ca.sh --force（testdata/interop の試験は失敗するようになる）

cargo build --release                       # ML-DSA とコンポジット（XMSS の検証も）
cargo build --release --features slh-dsa    # SLH-DSA も使う
cargo build --release --features slh-dsa,lms,xmss   # HSS/LMS と、XMSS の発行も使う

# 採番の初期化（ノード番号と世代。一度使った組は使えない）
target/release/pqctsa serial-init --config config/tsa.test.toml --node-id 1 --generation 1

# 要求を作って発行し、検証する。使い勝手は openssl ts に合わせている（query＝-query、reply＝-reply、verify＝-verify）。
# オプションは openssl と同じく「-」1 つでも「--」でも書ける
echo hello > file.txt                                                  # タイムスタンプを付けるデータ（例）
target/release/pqctsa query  -data file.txt -sha512 -cert -out req.tsq      # openssl ts -query でもよい
target/release/pqctsa reply  -config config/tsa.test.toml -queryfile req.tsq -out resp.tsr
# 検証：信頼する CA（-CAfile）か TSA の証明書（-cert）を指定する。トークンに中間 CA が入っていなければ -untrusted も
target/release/pqctsa verify -in resp.tsr -queryfile req.tsq -data file.txt \
  -CAfile testdata/pki/mldsa/root.pem -untrusted testdata/pki/mldsa/inter.pem
# 失効も確かめる：-CRLfile に CRL（DER か PEM）を渡すと、チェーンの各証明書について発行者の CRL が要る（-CAfile と一緒に）。
# 見本の revocation-revoked は TSA 証明書が失効しているので、失効の日時と理由（keyCompromise）を示して失敗する
target/release/pqctsa verify -in samples/revocation-revoked.tsr -queryfile samples/revocation-revoked.tsq \
  -CAfile samples/pki/revocation-root.pem -CRLfile samples/pki/revocation-root.crl
# 中身を見る（署名は検証しない）
target/release/pqctsa query  -in req.tsq -text
target/release/pqctsa reply  -in resp.tsr -text
# 応答（.tsr）から中のトークン（.tst）だけを取り出す（openssl ts -reply -token_out に当たる）
target/release/pqctsa reply  -in resp.tsr -token_out -out token.tst
# トークンに入っている証明書を取り出す（署名は検証しない。openssl ts -reply -token_out と pkcs7 -print_certs に当たる）
target/release/pqctsa certs -in resp.tsr -out certs.pem                 # 全部を PEM で
target/release/pqctsa certs -in resp.tsr -signer -der -out tsa-cert.der # TSA 証明書だけを DER で（-der を外すと PEM）
# verify・reply -text・certs の -in は、トークン（.tst）だけのファイルも形で見分けて読む。
# openssl と同じく -token_in を付けて、トークンとして読むよう指定してもよい
target/release/pqctsa verify -in token.tst -token_in -queryfile req.tsq -data file.txt -CAfile testdata/pki/mldsa/root.pem
# 別の書き方（stamp --in、verify --query・--ca・--intermediate）も使える

# HTTP で受け付ける（RFC 3161 §3.4）。POST / に Content-Type: application/timestamp-query で要求を送る
target/release/pqctsa serve -config config/tsa.test.toml -listen 127.0.0.1:3180
curl -H "Content-Type: application/timestamp-query" --data-binary @req.tsq -o resp.tsr http://127.0.0.1:3180/
# 調整できるもの：-rate-limit（1 秒の要求数。既定 50）、-read-timeout（秒。既定 10）、
# -connection-timeout（秒。既定 60）、-max-connections（既定 256）。TLS は持たないので、外に開くときは前に TLS のリバースプロキシを置く
# 設定に [publish] dir = "<フォルダ>" を書くと、そこに置いた CA・TSA の証明書と CRL を GET /pki/<ファイル名> で配る
# コンテナ（Docker）で動かす手順は docs/docker.md（Dockerfile、config/tsa.docker.toml）

# 暗号の構成の一覧（CBOM、CycloneDX 1.6 の JSON）。設定と証明書を読む（鍵は読まない）
target/release/pqctsa cbom -config config/tsa.test.toml -out cbom.json

# 見本のデータ（samples/）と、OpenSSL・Bouncy Castle での確かめ方は samples/README.md

# HSM（PKCS#11 3.2）の鍵を使う：設定に [hsm] を書き、ポリシーの key の代わりに hsm_key を書く（docs/hsm-design.md）。
# 鍵は HSM の中で作る（秘密鍵は外に出ない）。出力された公開鍵に CA が証明書を発行する
PQCTSA_HSM_PIN=... target/release/pqctsa hsm-keygen --config tsa.toml --label tsa-mldsa65 --algorithm ML-DSA-65 --out tsa.pub.der
PQCTSA_HSM_PIN=... target/release/pqctsa hsm-keygen --config tsa.toml --label comp-p256 --composite MLDSA65-ECDSA-P256-SHA512 --out comp.pub.der
# --native を付けると方式2（CKM_COMP_SIG の1つの鍵。同梱の疑似 HSM だけ）。ポリシーに hsm_composite = "native" を書く

# コンポジット（RFC 10073 / RFC 10082）のタイムスタンプ：algorithm に RFC 10073 の名前を書く
scripts/make-test-composite.sh       # 試験用のコンポジットの鍵と TSA 証明書（testdata/pki/composite/。作成済みのものを同梱）
target/release/pqctsa serial-init --config config/tsa.test-composite.toml --node-id 1 --generation 1
target/release/pqctsa stamp  --config config/tsa.test-composite.toml --in req.tsq --out resp.tsr
target/release/pqctsa verify --in resp.tsr --query req.tsq --data file.txt \
  --ca testdata/pki/mldsa/root.pem --intermediate testdata/pki/mldsa/inter.pem
```

### 終了コード

スクリプトから使うときは、終了コードで結果を見分けられます（`tests/exit_codes.rs` で確かめています）。

| 終了コード | 意味 | 例 |
| --- | --- | --- |
| 0 | 成功 | 発行した、検証に成功した、`--help` |
| 1 | 失敗（下のどれにも当たらないもの） | ファイルを読めない、設定の誤り、HSM の誤り、採番の不整合、信頼点の証明書や CRL のファイルが壊れている |
| 2 | 要求を拒否した（`reply`・`stamp`） | 設定にないポリシー、弱いハッシュ。拒否の応答（`.tsr`）は書く |
| 3 | 検証で不合格（`verify`） | 形式の誤り、署名の不一致、信頼点まで検証できない、失効、データ・要求・ハッシュ値と一致しない、発行が拒否された応答 |
| 64 | コマンドの引数の誤り | 知らないオプション、必須の引数がない、一緒に使えないオプション（`verify` の `--no-trust-anchor` と `--crl` など） |

誤りの文は標準エラーに出ます。ライブラリとして使うときは、誤りの種類を `pqctsa::Error::kind()`（`pqctsa::ErrorKind`）で見分けられます。

### 試験用のポリシー OID

同梱の設定と試験では、試験用のダミーの OID（0.1.2.x）を使います。実際に運用するときは、自分の組織の OID に置き換えてください。

| OID | 使う場所 |
| --- | --- |
| 0.1.2.1.1〜4 | ML-DSA-65・ML-DSA-87・ML-DSA-44・SLH-DSA-SHA2-128s（`config/tsa.test.toml`、`config/tsa.test-slhdsa.toml`） |
| 0.1.2.2.1〜3 | コンポジット 3 種（`config/tsa.test-composite.toml`） |
| 0.1.2.3.x | HSM の鍵（`scripts/hsm-e2e.sh`、`tests/hsm_pkcs11.rs`） |
| 0.1.2.4.x | Bouncy Castle で作った鍵（`scripts/interop-bc.sh`） |
| 0.1.2.5.x、0.1.2.6.x | SLH-DSA の 192・256・SHAKE 系、ML-DSA の SHAKE256・SHA3-512 のダイジェスト（`tests/shake_slhdsa.rs`、`scripts/interop-bc.sh`） |
| 0.1.2.8.x | HSS/LMS（`tests/lms_issue.rs`、`tests/cli.rs`、`scripts/interop-bc-lms.sh`） |
| 0.1.2.10.x | Bouncy Castle が XMSS で発行したもの（`scripts/interop-bc-xmss.sh`） |
| 0.1.2.9.x、0.1.2.99.9 | 試験の中だけで使う値（証明書の範囲、知らないポリシーの拒否など） |

RustCrypto の const-oid は 32 ビットを超える数を OID に使えないため、2.25（UUID）の形の OID はポリシー OID に使えません（設定にも、要求の reqPolicy にも）。

### 署名方式ごとの時間と大きさ

ポリシーは、TSA が出すタイムスタンプの「メニューの 1 品」です。OID・署名方式・鍵と証明書の組で、設定の `[[policy]]` に書きます。
下の表は、どの方式を使うかを検討するための事実を並べたものです。どの方式も、発行と検証ができます。

| 署名方式 | CRYPTREC 暗号リスト（2026年12月25日改定）の PQC リスト（表2） | 1 件の発行の時間（95%） | 大きさ（証明書あり） | 備考 |
| --- | --- | ---: | ---: | --- |
| ML-DSA-44 | 掲載（Category 1 または 2。鍵生成の乱数生成器の強度で決まる。可能な限り 65・87 の利用を推奨する注記あり） | 2.5 ms 以内 | 16.6 KiB | |
| ML-DSA-65 | 掲載（Category 3） | 2.5 ms 以内 | 18.1 KiB | |
| ML-DSA-87 | 掲載（Category 5） | 2.5 ms 以内 | 20.0 KiB | 同梱の設定の既定 |
| コンポジット：ML-DSA-44 との組（4 種） | ML-DSA の部分は ML-DSA-44 と同じ | 2.5 ms 以内（RSA2048-PSS の組で測定） | 17.1 KiB（RSA2048-PSS） | P-256・Ed25519 の組は、設定で明示したときだけ使える |
| コンポジット：ML-DSA-65 との組（7 種） | ML-DSA の部分は Category 3 | 2.5 ms 以内（ECDSA-P256 の組で測定） | 18.2 KiB（ECDSA-P256） | 同上 |
| コンポジット：ML-DSA-87 との組（4 種） | ML-DSA の部分は Category 5 | 2.5 ms 以内（ECDSA-P384 の組で測定） | 20.2 KiB（ECDSA-P384） | |
| SLH-DSA-SHA2-128s | 掲載なし | 150 ms | 37.8 KiB | 見本のデータと、SLH-DSA の試験用の設定の既定 |
| SLH-DSA-SHAKE-128s | 掲載なし | 635 ms | 37.8 KiB | |
| SLH-DSA-SHA2-192s | 掲載（Category 3） | 299 ms | 46.0 KiB | |
| SLH-DSA-SHAKE-192s | 掲載（Category 3） | 1,123 ms | 46.0 KiB | SignServer・Bouncy Castle との相互運用に使った |
| SLH-DSA-SHA2-256s | 掲載（Category 5） | 292 ms | 59.3 KiB | |
| SLH-DSA-SHAKE-256s | 掲載（Category 5） | 961 ms | 59.3 KiB | |
| SLH-DSA-SHA2-128f | 掲載なし | 8 ms | 46.8 KiB | |
| SLH-DSA-SHAKE-128f | 掲載なし | 101 ms | 46.8 KiB | |
| SLH-DSA-SHA2-192f | 掲載（Category 3） | 14 ms | 65.0 KiB | 受信上限 64 KiB のクライアントは、証明書ありでは受け取れない |
| SLH-DSA-SHAKE-192f | 掲載（Category 3） | 154 ms | 65.0 KiB | 同上 |
| SLH-DSA-SHA2-256f | 掲載（Category 5） | 53 ms | 78.9 KiB | 同上 |
| SLH-DSA-SHAKE-256f | 掲載（Category 5） | 213 ms | 78.9 KiB | 同上 |
| HSS/LMS（H10/W8、1 層） | 掲載なし | 1.3 ms 以内 | 31.6 KiB | 状態のある署名。起動の後の 1 件目だけ約 0.4 秒 |
| HSS/LMS（H10/W8 を 2 層） | 掲載なし | 2.4 ms 以内 | 33.0 KiB | 同上。1 件目だけ約 0.9 秒 |
| XMSS-SHA2_10_256 | 掲載なし | 1.2 ms 以内 | 32.6 KiB | 状態のある署名 |
| XMSS^MT-SHA2_20/2_256 | 掲載なし | 1.7 ms 以内 | 35.0 KiB | 状態のある署名。1 件目だけ約 0.1 秒 |

- **時間：** Core Ultra 7 155U の PC で測った値です（`docs/performance-2026-12.md`）。SLH-DSA は、CPU や PC の状態で大きく変わります。コンポジットは、測った 3 種のほかは測っていません。HSS/LMS・XMSS は鍵ファイルの鍵で測りました。起動の後の 1 件目は木を計算するので遅くなります（備考の値）。木の高さが 15・20 の組は測っていません。
- **大きさ：** 応答全体の大きさです（`docs/token-size-2026-12.md`）。
  - ML-DSA とコンポジットは、TSA 証明書と中間 CA の 2 枚を入れています。
  - SLH-DSA と HSS/LMS・XMSS は、TSA 証明書の 1 枚を入れています。この証明書は試験用の SLH-DSA-SHA2-256s のルートが署名したもので、証明書の大きさの大半（約 29 KiB）はその署名です。
  - 証明書を入れなければ、ML-DSA とコンポジットは 3〜5 KiB、HSS/LMS・XMSS は 2〜6 KiB になります。
- **CRYPTREC 暗号リスト：** 2026年12月25日に全面改定されたリスト（CRYPTREC LS-0001-2026）の表2（耐量子計算機暗号（PQC）リスト）です。Category 3 以上の利用を推奨しています。署名方式の掲載は、10月の意見募集で示された改定案と同じです。
  - 表2 のハッシュ関数は、SHA-384・SHA-512・SHA3-384・SHA3-512・SHAKE256（出力 384 ビット以上）です。pqctsa がトークンの中で使うハッシュ（ML-DSA と SLH-DSA-192・256 の digestAlgorithm、signingCertificateV2）は、この中に入っています。要求のハッシュ（messageImprint）も表2 に合わせるなら、設定の `disabled_hashes` で SHA-256 などを止めます。
  - コンポジットという組み合わせの扱いは書かれていません。HSS/LMS・XMSS は載っていません。
  - 古典成分（RSA・ECDSA・EdDSA）は、電子政府推奨暗号リストの表1（現行暗号リスト）に載っています。
- **SLH-DSA の 2 回署名：** 表の SLH-DSA の時間は、2 回署名をしないときの値です。
  - 鍵ファイルの SLH-DSA は、既定で同じ乱数で 2 回署名し、一致を確かめます（故障注入への対策。`[tsa] slh_dsa_double_sign` でオン・オフ）。そのため、時間はほぼ 2 倍になります。
  - HSM の鍵では、HSM の対策に任せるので、2 回署名しません。
- **同梱の設定の既定：** ML-DSA-87 にしています。既定は、ポリシーを指定しない要求に使う方式です。タイムスタンプは長く証拠として使うので、安全性の余裕が大きいほう（Category 5）を既定にしています。

## 試験

```sh
cargo test --workspace --features slh-dsa,lms,xmss              # 単体・結合・RFC の試験データ（lms・xmss を付けると HSS/LMS・XMSS の発行も試す）
OPENSSL=/path/to/openssl scripts/interop-openssl.sh --features slh-dsa   # OpenSSL との相互運用
scripts/interop-bc.sh                                # Bouncy Castle 1.87（Java 17 以降）と双方向に確かめる（ML-DSA・SLH-DSA・コンポジット）
scripts/interop-bc-lms.sh                            # Bouncy Castle 1.87 と HSS/LMS を双方向に確かめる（先に interop-bc.sh で BC の jar を取る）
scripts/interop-bc-xmss.sh                           # Bouncy Castle 1.87 と XMSS・XMSS^MT を双方向に確かめる（n = 24 の組は BC が SP 800-208 と違う）
OPENSSL=/path/to/openssl scripts/check-samples.sh    # 見本のデータを pqctsa・OpenSSL・Bouncy Castle で確かめる（pqctsa は slh-dsa,lms,xmss の機能で作り直して使う）
scripts/check-deps.sh                                # 依存の検査（cargo-audit と cargo-deny。設定は deny.toml）
scripts/fetch-acvp.sh                                # NIST の ACVP の試験ベクタを ../acvp-vectors に取ってくる（試験は cargo test --features slh-dsa --test acvp）
cargo run --release --features slh-dsa --example latency   # 1 件の発行の時間を測る（結果の例は docs/performance-2026-12.md）
cargo run --release --features slh-dsa,lms,xmss --example latency_hbs   # HSS/LMS・XMSS の発行と起動の時間を測る
cargo run --release --features slh-dsa,lms,xmss --example token_size    # 方式ごとの応答の大きさと、転送・保存・受信上限への影響（docs/token-size-2026-12.md）

# HSM（Linux。Kryoptic で確かめている）。PKCS11_MODULE でモジュールを切り替える
scripts/hsm-test.sh --features slh-dsa   # 一時的なトークンで tests/hsm_pkcs11.rs を動かす
scripts/hsm-e2e.sh                       # HSM の鍵（ML-DSA、コンポジット）で発行し、検証する
PKCS11_MODULE=pqhsm scripts/hsm-test.sh  # 同梱の疑似 HSM（pqhsm）に切り替える（hsm-e2e.sh も同じ）

# 同梱の疑似 HSM の試験（Windows の Git Bash でも動く）
cargo test -p pqhsm                                  # pqhsm の単体の試験と、属性・PIN・署名の試験
scripts/hsm-test-pqhsm.sh --features slh-dsa,lms,xmss   # TSA 側の HSM の試験を pqhsm で流す（HSS/LMS・XMSS を含む）

# 網羅率（cargo-llvm-cov と llvm-tools が要る）。ふつうの試験と pqhsm での HSM の試験を合わせて測る。--html で詳しい報告
scripts/coverage.sh

# ファジング（nightly と cargo-fuzz が要る。docs/fuzzing.md）
scripts/fuzz.sh
```

- `scripts/interop-composite.sh` と `scripts/interop-composite-cms.sh` は、コンポジットの署名とトークンを別の実装で確かめるためのものです。その実装は、このリポジトリに含まれていません。
- GitHub Actions（`.github/workflows/ci.yml`）では、書式、静的解析、試験（Linux・Windows）、疑似 HSM での HSM の試験、依存の検査を流します。

## 未対応のもの

### 時刻の管理

genTime は、動作環境の OS の時計（UTC）をそのまま使います。時刻の正しさは、動作環境の時刻合わせ（NTP など）で決まります。トークンに書く精度（`accuracy_ms`、既定は ±1 秒）は設定の値で、pqctsa が確かめた値ではありません。
本番のタイムスタンプ事業には、少なくとも次のものが要りますが、pqctsa にはありません。

- 時刻源とのずれを監視し、宣言した精度を超えたら発行を止めて timeNotAvailable を返すこと
- うるう秒の前後で発行を止めること、genTime の重複・逆行を防ぐこと
- 時刻の手動変更を検知して発行を止めること
- 時刻同期の状態を、改ざんを検知できる監査ログに残すこと
- 追跡可能な複数の時刻源（pqctsa の外の、時刻同期の設定と運用）

### そのほか

- 失効の確認は CRL だけです（OCSP は未対応）。証明書のチェーンの検証は、ML-DSA・SLH-DSA・HSS/LMS・XMSS の CA で確かめています。コンポジットの CA は、方針として受け入れ、検証の処理もありますが、試験と見本では確かめていません。RSA・ECDSA などの従来方式の CA は、方針として受け入れません（チェーンに従来方式の署名があると、量子計算機に耐えないため）。
- signingCertificateV2 に入れる ESSCertIDv2 は、TSA 証明書を指す 1 件だけです（`include_certs` が `root` でも同じ）。
  - RFC 5035 では、2 件目以降に中間 CA・ルートの ESSCertIDv2 を入れ、経路を署名で固定することも認められていますが、pqctsa は未対応です。
  - RFC 3161・RFC 5816・ETSI EN 319 422 が求めるのは、TSA 証明書の 1 件です。検証器の多く（Bouncy Castle の `TimeStampToken.validate` を含む）も、1 件目しか照合しません。
- 本物の HSM の製品では確かめていません。製品が PKCS#11 3.2 の標準の ML-DSA・SLH-DSA の方式（CKM_ML_DSA・CKM_SLH_DSA）に対応している必要があります。製品独自の番号の場合は、手直しが要ります。
- HSS/LMS：
  - 鍵ファイルでは、1 層の木の高さを 10 までにしています（使っている lms-signature の制限）。回数は層を重ねて増やします。検証は高さ 25 まで対応しています。
  - 本物の HSM の `CKM_HSS` では確かめていません。
  - 上の層が下の層の公開鍵に付ける署名は、動いている間だけ覚えていて、保存しません。再起動すると同じ署名を作り直します（決まった値になるように作るので、同じ鍵で違う内容に署名することにはなりません）。SP 800-208 8.1 節（脚注 9）は、この署名を 1 回だけ作るよう求めていて、これには沿っていません（`docs/lms-design.md` 2 章）。
  - RFC 8554 付録 F の 2 つの試験ケースは、検証でき、ケース 2 は鍵の生成と署名でそのまま再現できます（`src/lms.rs` の試験）。
- XMSS・XMSS^MT（一覧は `docs/xmss-design.md` 7 章）：
  - 発行（`xmss` 機能）は試験と評価のためのものです。鍵の生成と署名は自分で書いたコードで、監査を受けていません。
  - CMS（タイムスタンプのトークン）での XMSS の使い方を決めた RFC はありません。pqctsa は、RFC 9708（HSS/LMS）と同じく、署名属性にそのまま署名し、digestAlgorithm を木のハッシュにしています。
  - 鍵ファイルの秘密鍵の形は pqctsa だけのものです。XMSS^MT の木ごとに別の S_XMSS を作るという SP 800-208 6.2 節の求めには沿っていません（1 つの S_XMSS からすべての木の鍵を作る）。
  - XMSS^MT の上の層の署名も、HSS/LMS と同じく保存せず、再起動すると作り直します。SP 800-208 8.1 節（脚注 9）には沿っていません（`docs/xmss-design.md` 7.3 節）。
  - RFC 8391 には試験ベクタの付録がないため、Bouncy Castle 1.87 との相互の検証だけで確かめています。n = 24 の組は BC 1.87 が SP 800-208 と違うので、外の実装では確かめられていません。
  - 本物の HSM の `CKM_XMSS`・`CKM_XMSSMT` では確かめていません。PKCS#11 には XMSS の残りの回数の属性がないので、HSM の鍵の残りの回数は表示しません。
  - 1 層の木の高さが 20 の組は、鍵の生成と TSA の起動にそれぞれ約 2 分かかり、約 130 MB を使います。
- 長時間の運転や、多くの要求を同時に受ける試験はしていません。

## 相互運用と、分かったこと

詳しい手順と結果は `testdata/interop/README.md` と `samples/README.md` にあります。

- **ほかの PQC タイムスタンプ局と、両方向に相互運用できました。**
  - SignServer CE 7.7.1：ML-DSA-65・87、SLH-DSA-SHAKE-192s、コンポジット（SignServer は MLDSA87-RSA3072-PSS-SHA512、pqctsa は 3 種）のすべてで、両方向に検証できました。コンポジットは、OID（RFC 10073 の最終版）・鍵・署名まで一致しました。
  - Sigstore timestamp-authority v2.2.2（ML-DSA-65・87）：pqctsa のトークンを Sigstore が検証できました。Sigstore のトークン（CMSAlgorithmProtection なし）も、pqctsa は警告つきで検証できます。
  - Sigstore は、digestAlgorithm が SHAKE256 のトークンを検証できません。Go の標準ライブラリ（Go 1.27）は、ML-DSA の秘密鍵を seed だけの形式でしか読めません。
- **Bouncy Castle 1.87 と、ML-DSA・SLH-DSA・コンポジットの 3 つのモードで相互運用できました**（`scripts/interop-bc.sh`、218 項目）。
  - pqctsa のトークンを、BC の TSP API で検証できました（チェーンと EKU を含む）。BC が作った要求・鍵・トークンも、pqctsa で扱えました。
  - SHAKE も同じです。SLH-DSA-SHA2/SHAKE の 192s・256s・SHAKE-128s と、digestAlgorithm を SHAKE256・SHA3-512 にした ML-DSA のトークンを、BC で検証できました。
  - BC は、SignerInfo の digestAlgorithm の差し替えを、CMSAlgorithmProtection の照合で拒否します。RFC 9882 3.3 節のハッシュの制限（ML-DSA-87 に SHA-256・SHA-384 を使わない、など）も、検証で強制します。pqctsa の検証もこの制限を確かめます（`tests/digest_strength.rs`）。
  - コンポジットでは、BC は RFC 10073 付録E の 18 種をすべて検証できました。BC で作った鍵（OneAsymmetricKey、`seed ‖ tradSK`）と証明書を、pqctsa でそのまま使えました。
- **Bouncy Castle 1.87 と、HSS/LMS でも両方向に相互運用できました**（`scripts/interop-bc-lms.sh`、30 項目。結果は `docs/lms-design.md` 7 章）。
  - pqctsa の 2 層・3 層の HSS のトークンを BC で検証でき、BC の HSS/LMS の鍵（高さ 10・15・20、2 層）で BC が発行したトークンを pqctsa で検証できました。
  - BC で作った HSS のルート CA の下で、TSA 証明書とトークンまですべてハッシュベースの系統も組めました。
  - BC 1.87 の `JcaSimpleSignerInfoGeneratorBuilder` は LMS の digestAlgorithm を決められません。`setContentDigest(SHA-256)` を指定すれば発行できます。
- **Bouncy Castle 1.87 と、XMSS・XMSS^MT でも両方向に相互運用できました**（`scripts/interop-bc-xmss.sh`、41 項目。結果は `docs/xmss-design.md` 6 章）。
  - BC が作った署名とトークン、pqctsa が作った署名とトークンを、n = 32・64 の組で互いに検証できました。BC で作った XMSS^MT のルート CA の下の、すべてハッシュベースの系統も検証できました。
  - n = 24 の組（SHA2_*_192、SHAKE256_*_192）は、BC 1.87 が SP 800-208 と違う（前に付ける値の長さ）ので、互いに検証できません。
  - BC 1.87 の標準の検証の部品は、XMSS の署名方式の名前を作れず、BC 自身が発行した XMSS のトークンも検証できません。確かめるときは、名前の対応だけを差し替えた部品を使いました。
- **OpenSSL の `openssl ts -verify` は、ML-DSA・SLH-DSA のトークンを検証できません**（3.5.4・3.5.5・4.1.0 で確認）。
  - TS の検証は、内部で PKCS#7 の処理（ハッシュしてから署名を検証する方式）を使っており、ML-DSA の `verify_init` が「provider signature not supported」で失敗します。
  - 同じトークンは、`openssl cms -verify`（証明書チェーンと `-purpose timestampsign` を含む）で検証できます。
  - 3.6.0・4.0.0 のソースコードでも、`ts -verify` の署名の検証は `PKCS7_signatureVerify` を通ります。ハッシュを分けない署名を扱う処理はないので、これらの版でも検証できないと見られます。
- **OpenSSL 3.5.5 は、コンポジットのトークンも証明書も検証できません。** コンポジットの公開鍵を読めず、`ts -verify`・`cms -verify`・`verify` のどれも「X509_PUBKEY_get0:decode error」で失敗します。コンポジットの TSA 証明書の署名（ML-DSA-87）は、署名対象を取り出せば `openssl pkeyutl -verify -rawin` で検証できます。
- **Kryoptic（PKCS#11 3.2）で、ML-DSA・SLH-DSA・コンポジットの成分の鍵が使えました。**
  - ML-DSA の context（CK_SIGN_ADDITIONAL_CONTEXT）も渡せるので、コンポジットの ML-DSA 部も HSM の中で署名できます。
  - ただし、Kryoptic は Linux だけで動きます。`pkcs11-tool` は、秘密鍵の読み出しの確認には使えません（`docs/hsm-design.md` 7 章）。
- **aws-lc-rs は、RFC 9881 付録C.4 の不整合な鍵を 3 つとも、読み込むときに拒否します。** ただし、AWS-LC の FIPS 版 4.x は expandedKey だけの鍵の不整合を拒否しないため、`fips` 機能のときは expandedKey だけの形式を受け付けません。
- **aws-lc-rs 1.19 の安全な API は、ML-DSA の context 文字列を指定できません**（FIPS 版 4.x の EVP は context を無視します）。コンポジットの ML-DSA 部は、context に Label を入れた μ（FIPS 204 の external μ）を自分で作り、AWS-LC に署名させます（`mldsa-lc/`）。
- **`fips` 機能で、AWS-LC の FIPS 版（4.3.0、NIST の証明書 #5595・#5596 の系列）を使えます。**
  - ただし、FIPS 140-3 の認証どおりに動くことを示すものではありません。
  - SLH-DSA は、`fips` 機能でも RustCrypto の実装のままで、認証を受けていません。
  - 試した環境は WSL の Ubuntu で、認証の試験の環境（Amazon Linux 2023）とは違います。
  - 承認されたサービスを使ったか（サービスインジケーター）は確かめていません。
- **ACVP の試験ベクタ**（usnistgov/ACVP-Server、コミット c719d09）で、暗号の部品を確かめました。1,137 件すべてに合格しています（`tests/acvp.rs`）。
  - ベクタは約 80 MB あるので同梱せず、`scripts/fetch-acvp.sh` で取ってきます。
  - pqctsa が使わない HashML-DSA・HashSLH-DSA、ML-DSA の internal 署名は確かめていません。
- **ファジング：** 要求・応答・CRL の解析に、合わせて約 17 億の入力（約 24 時間）を与えました。クラッシュ、メモリの誤り、時間切れはありませんでした。状態のある署名（HSS/LMS・XMSS）の公開鍵と署名の解析には、別に約 610 万の入力（24 時間）を与え、同じく問題はありませんでした（署名の検証をするので遅く、入力の数は少ない。`docs/fuzzing.md`）。

## 構成

```
src/
  request.rs   要求の解析と検証
  token.rs     TSTInfo への署名と SignedData の組み立て
  signer.rs    署名のトレイトと実装（aws-lc-rs の ML-DSA、RustCrypto の SLH-DSA）
  serial.rs    通番の採番
  tsa.rs       設定の読み込み、応答
  http.rs      HTTP での受け付け（serve）
  text.rs      要求と応答の中身の表示（-text）
  verify.rs    検証
  crl.rs       CRL による失効の確認
  certs.rs     トークンの中の証明書の取り出し（certs）
  rawcert.rs   証明書を読み込んだときのバイト列のまま書き出す
  cbom.rs      暗号の構成の一覧（CBOM）
  asn1.rs      RFC 3161 / ESS / RFC 6211 の ASN.1 構造
  gentime.rs   ミリ秒付きの GeneralizedTime
  composite.rs コンポジット ML-DSA（RFC 10073）の部品と鍵の生成
  certgen.rs   試験用の TSA 証明書の発行（コンポジットの証明書を OpenSSL で作れないため）
  hsm.rs       HSM（PKCS#11 3.2）の鍵による署名と鍵の生成
  lms.rs       HSS/LMS（RFC 8554）の検証、鍵ファイルでの署名と状態ファイル
  xmss.rs      XMSS・XMSS^MT（RFC 8391・SP 800-208）の検証（xmss/sign.rs に鍵の生成と署名）
  hbs_state.rs 状態のある署名（HSS/LMS・XMSS）の鍵ファイルの状態ファイル
pqhsm/         試験用の疑似 HSM（PKCS#11 3.2 のモジュール）
mldsa-lc/      コンポジットの ML-DSA 部を ctx つきで AWS-LC に署名させる小さなクレート（AWS-LC を呼ぶ unsafe を本体から分ける）
p11-hss/       PKCS#11 の HSS・XMSS の機構（CKM_HSS・CKM_XMSS など）を呼ぶ小さなクレート（cryptoki にないため。unsafe を本体から分ける）
docs/          操作マニュアル、設計書、測定の結果
examples/      コンポジットの突き合わせ用の出力、試験用の TSA 証明書の発行（コンポジット、公開鍵の SPKI から）、発行の時間と大きさの測定
fuzz/          ファジング（nightly で動かす別のワークスペース）
samples/       見本のデータ（要求・応答・CA の証明書・CRL）と確かめ方
scripts/       試験用 CA の作成、相互運用の確認、HSM の試験
testdata/pki/  試験用の鍵と証明書（本番に使わない）
testdata/rfc/  RFC 9881・9882 の例、RFC 10073 付録E の試験データ、RFC 10082 付録B の例
```

## 商標

本文書と同梱の文書に記載の会社名・製品名は、各社の商標または登録商標です。
