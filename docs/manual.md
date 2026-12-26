# pqctsa 操作マニュアル

pqctsa は、耐量子計算機暗号（PQC）の署名でタイムスタンプを発行し、検証するソフトウェアです。形式は RFC 3161（RFC 5816 による更新を含む）に従います。このマニュアルでは、入れ方から、発行と検証の一連の流れ、TSA（タイムスタンプ局）として動かす方法までを説明します。

## 0. はじめに読んでください

- **実証用です。** 本番のタイムスタンプ事業には使えません。無保証です。
- **時刻：** 時刻は、動作環境の OS の時計をそのまま使います。時刻の正しさは、動作環境の時刻合わせ（NTP など）で決まります。pqctsa は、時刻源とのずれの監視、ずれたときの発行の停止、うるう秒の扱いをしません。トークンに書く精度（既定は ±1 秒）は設定の値で、pqctsa が確かめた値ではありません。
- **試験用の鍵と証明書：** `testdata/pki` と `samples/pki` の鍵・CA・証明書は、誰でも手に入る試験専用のものです。これらを信頼したり、試験以外に使ったりしてはいけません。
- **ポリシーの OID：** 設定の例にある `0.1.2.x` は、実証用の仮の値です。
- **ライセンス：** Apache License 2.0（`LICENSE-APACHE`）と MIT License（`LICENSE-MIT`）のどちらかを選んで使えます。不具合や脆弱性の連絡のしかたは `SECURITY.md` にあります。

## 1. 何ができるか

| できること | コマンド |
| --- | --- |
| タイムスタンプの要求を作る | `pqctsa query` |
| 要求に応答して、タイムスタンプを発行する | `pqctsa reply`（1 件ずつ）、`pqctsa serve`（HTTP で受け付ける） |
| タイムスタンプを検証する | `pqctsa verify` |
| 応答やトークンの中身を見る、取り出す | `pqctsa query -text`、`pqctsa reply -text`、`pqctsa reply -token_out`、`pqctsa certs` |
| 採番（通番）の準備をする | `pqctsa serial-init` |
| 暗号の構成の一覧（CBOM）を出す | `pqctsa cbom` |
| HSM の中で鍵を作る | `pqctsa hsm-keygen` |
| 状態のある署名（HSS/LMS・XMSS）の鍵を鍵ファイルで作る | `pqctsa lms-keygen`、`pqctsa xmss-keygen`（5.7.1・5.7.2 節） |

使える署名方式は次のとおりです。

| 署名方式 | 標準 | 設定に書く名前の例 |
| --- | --- | --- |
| ML-DSA-44・65・87 | FIPS 204、RFC 9882 | `ml-dsa-87` |
| SLH-DSA（SHA2・SHAKE の 128・192・256、s・f の 12 種） | FIPS 205、RFC 9814 | `slh-dsa-sha2-128s` |
| コンポジット ML-DSA（RFC 10073 の 18 種のうち 15 種） | RFC 10073、RFC 10082 | `MLDSA87-ECDSA-P384-SHA512` |
| HSS/LMS（SHA-256、1〜8 層。`lms` 機能） | RFC 8554、RFC 9708、RFC 9802 | `HSS-LMS` |
| XMSS・XMSS^MT（発行は `xmss` 機能で、試験と評価のため） | RFC 8391、NIST SP 800-208、RFC 9802 | `XMSS`、`XMSSMT` |

使い勝手は `openssl ts` に合わせています（`query` は `-query`、`reply` は `-reply`、`verify` は `-verify` に当たります）。オプションは `-data` のように「-」1 つでも、`--data` のように「--」でも書けます。

## 2. 入れ方

### 必要なもの

- Rust（stable。1.100 で確かめています）
- Windows では、Visual Studio Build Tools（C++ によるデスクトップ開発）と CMake。暗号の部品（AWS-LC）のビルドに使います。NASM は要りません
- Linux では、C コンパイラーと CMake
- OpenSSL 3.5 以降（なくても動きます。自分の鍵と証明書を作るときと、OpenSSL で確かめるときに使います）

### ビルド

リポジトリのフォルダで実行します。

```sh
cargo build --release                       # ML-DSA とコンポジット
cargo build --release --features slh-dsa    # SLH-DSA も使う
cargo build --release --features slh-dsa,lms,xmss   # HSS/LMS・XMSS も使う（5.7.1・5.7.2 節）
```

HSS/LMS は、発行にも検証にも `lms` の機能が要ります。XMSS・XMSS^MT の検証は機能なしでもでき、発行には `xmss` の機能が要ります。

実行ファイルは `target/release/pqctsa`（Windows では `target\release\pqctsa.exe`）にできます。このマニュアルでは、`pqctsa` と書きます。

コマンドの説明は、`pqctsa --help` と `pqctsa <コマンド> --help` でも見られます。

## 3. はじめての発行と検証

同梱の試験用の設定（`config/tsa.test.toml`）で、要求を作る → 発行する → 検証する、までを試します。

### 3.1 採番を準備する（最初の 1 回だけ）

```sh
pqctsa serial-init -config config/tsa.test.toml -node-id 1 -generation 1
```

「採番を初期化しました（ノード番号 1、世代 1）」と出れば成功です。

- タイムスタンプの通番が重ならないように、ノード番号と世代の組で採番します。一度使った組は、もう使えません。
- もう一度同じコマンドを実行すると、「採番の状態ファイルがすでにあります」と出て止まります。作り直すときは、状態ファイルを別の場所に移してから、世代を 1 つ上げて初期化します。
- 状態ファイルは、停電に強い形（大きさの決まった 1024 バイトのファイルに、チェックサム付きの 2 つの枠）で書きます。手で書き換えないでください。片方の枠のチェックサムが合わなくなると、その枠は壊れたものとして扱い、注意を表示して、1 回分の予約（`reserve`）を飛ばして続けます。注意が出たら、ディスクの故障がないか確かめてください。両方が合わなくなると起動しません。予約の幅を書いていない以前の形の枠しか読めないときも、どこまで使ったか分からないので起動しません。
- 0.1.0（2026年12月24日より前の pqctsa）で作った状態ファイル（TOML だけの形）は読めません（「採番の状態ファイルの形が違います」）。状態ファイルを別の場所に移し、世代を 1 つ上げて初期化し直してください。

### 3.2 要求を作る

```sh
echo hello > file.txt
pqctsa query -data file.txt -sha512 -cert -out req.tsq
```

- `-data` のファイルのハッシュ値（ここでは SHA-512）を計算して、要求（`req.tsq`）に入れます。データそのものは要求に入りません。
- `-cert` は、TSA の証明書をトークンに入れるよう求める指定です。付けておくと、検証が簡単になります。
- 要求には、既定で乱数（nonce）が入ります。応答が自分の要求に対するものかを、後で確かめるためです。
- `openssl ts -query` で作った要求も使えます。

### 3.3 発行する

```sh
pqctsa reply -config config/tsa.test.toml -queryfile req.tsq -out resp.tsr
```

「発行しました: 通番 …、genTime …、ポリシー 0.1.2.1.2、ML-DSA-87、… バイト」と出ます。応答（`resp.tsr`）の中に、タイムスタンプの本体（トークン）が入っています。

- 要求でポリシーを指定しないと、設定の既定のポリシー（この設定では ML-DSA-87）で発行します。
- `reply` は 1 回ごとに通番をまとめて予約するので、続けて発行すると、通番が大きく飛びます（例：…0000 の次が …2710）。同じ通番を二度出さないための動きで、異常ではありません。

### 3.4 検証する

```sh
pqctsa verify -in resp.tsr -queryfile req.tsq -data file.txt -CAfile testdata/pki/mldsa/root.pem
```

「検証に成功しました」と、署名方式、ポリシー、通番、時刻（genTime）、nonce、署名者が出ます。

- `-CAfile` は、信頼する CA（信頼の起点）の証明書です。トークンの署名者（TSA の証明書）から、ここまでの連なりを確かめます。
- `-queryfile` を付けると、応答が要求と対応しているか（ハッシュ値、nonce、ポリシー）を確かめます。
- `-data` を付けると、手元のデータのハッシュ値と一致するかを確かめます。
- 信頼する CA か TSA の証明書（`-cert`）のどちらかを指定しないと、検証は止まります。

これで、一連の流れは終わりです。発行したトークンは、元のデータと一緒に保管します。

### 3.5 署名方式を選ぶ

要求でポリシーの OID を指定すると、そのポリシーの署名方式で発行します。

```sh
pqctsa query -data file.txt -tspolicy 0.1.2.1.1 -cert -out req65.tsq     # ML-DSA-65
pqctsa reply -config config/tsa.test.toml -queryfile req65.tsq -out resp65.tsr
```

SLH-DSA とコンポジットは、それぞれの試験用の設定で試せます（SLH-DSA は `--features slh-dsa` でビルドしたときだけ）。

| 設定 | 既定の方式 | 検証に使う CA |
| --- | --- | --- |
| `config/tsa.test-slhdsa.toml` | SLH-DSA-SHA2-128s | `testdata/pki/slhdsa/root.pem` |
| `config/tsa.test-composite.toml` | MLDSA87-ECDSA-P384-SHA512 | `testdata/pki/mldsa/root.pem` |

どちらも、使う前に `serial-init` を 1 回実行します（設定ごとに状態ファイルが別です）。

## 4. 検証する側の手順

### 4.1 何を残すか

タイムスタンプを何十年後に検証するには、トークンだけでなく、次のものも残しておきます。

| もの | 中身 |
| --- | --- |
| トークン（応答） | 時刻、ハッシュ値、TSA の署名 |
| 証明書パス | TSA の証明書から、信頼するルート CA までの証明書 |
| 失効情報（CRL） | 証明書が取り消されていないかの一覧 |
| 元のデータ | ハッシュ値を計算し直すために要る |
| 元の電子署名の検証情報 | 署名済みのデータにタイムスタンプを付けたときは、その署名者の証明書と失効情報 |

### 4.2 検証で確かめること

`pqctsa verify` は、指定したものに応じて次を確かめます。

- TSA の署名が正しいこと
- TSA の証明書が、信頼する CA までたどれること。タイムスタンプの時刻に有効だったこと
- TSA の証明書がタイムスタンプ専用であること（拡張鍵用途が Time Stamping だけで、critical が付いていること）
- 失効していないこと（`-CRLfile` を指定したとき）
- 要求と対応していること（`-queryfile` を指定したとき）
- 手元のデータと一致すること（`-data` か `-digest` を指定したとき）

### 4.3 失効も確かめる

```sh
cd samples
pqctsa verify -in revocation-revoked.tsr -queryfile revocation-revoked.tsq \
  -CAfile pki/revocation-root.pem -CRLfile pki/revocation-root.crl
```

この見本の TSA 証明書は「鍵の漏えい（keyCompromise）」で失効しているので、失効の日時と理由を示して失敗します。

- `-CRLfile` を指定すると、連なりの各証明書について、その発行者の CRL が要ります。
- 失効の理由が「業務の終了」などで、タイムスタンプの時刻が失効より前なら、有効と判断します（警告を出します）。理由が「鍵の漏えい」のときや、理由が書かれていないときは、いつのタイムスタンプも無効と判断します（RFC 3161 4 章）。

### 4.4 トークンに証明書が入っていないとき

要求で `-cert` を付けなかったときは、トークンに証明書が入っていません。その場合は、TSA の証明書と中間 CA を別に渡します。

```sh
pqctsa verify -in resp.tsr -queryfile req.tsq -data file.txt \
  -cert tsa.der -CAfile root.pem -untrusted inter.pem
```

- `-cert`：信頼する TSA の証明書。署名者は、この証明書でなければなりません。
- `-untrusted`：連なりを作るのに使う中間 CA の証明書。

### 4.5 中身を見る・取り出す

```sh
pqctsa query -in req.tsq -text                        # 要求の中身
pqctsa reply -in resp.tsr -text                       # 応答の中身（署名は検証しない）
pqctsa reply -in resp.tsr -token_out -out token.tst   # 応答からトークンだけを取り出す
pqctsa certs -in resp.tsr -out certs.pem              # トークンの中の証明書を PEM で取り出す
pqctsa certs -in resp.tsr -signer -der -out tsa.der   # TSA の証明書だけを DER で取り出す
```

`certs` は署名を検証しません。取り出した証明書を信頼するかどうかは、別に判断します。

### 4.6 トークンだけのファイルを使う

電子署名に埋め込まれたタイムスタンプのように、応答（.tsr）ではなくトークン（.tst）だけで保管することもあります。`verify`、`reply -in`（`-text`・`-token_out`）、`certs` の `-in` には、トークンだけのファイルも渡せます。どちらの形かは、pqctsa がファイルの中身で見分けます。

```sh
pqctsa verify -in token.tst -queryfile req.tsq -data file.txt -CAfile testdata/pki/mldsa/root.pem
pqctsa reply -in token.tst -text      # トークンには応答の状態がないので、TST info だけを出す
```

OpenSSL と同じく `-token_in` を付けて、トークンとして読むよう指定することもできます。付けたときに応答のファイルを渡すと、誤りになります。

### 4.7 OpenSSL で確かめる

OpenSSL 3.5 以降の `openssl ts -verify` は、PQC の署名のタイムスタンプを検証できません。代わりに、トークンを取り出して `openssl cms -verify` で、署名と証明書の連なりを確かめられます。

```sh
openssl ts -reply -in resp.tsr -token_out -out token.der
openssl cms -verify -inform DER -in token.der -binary \
  -CAfile testdata/pki/mldsa/root.pem -purpose timestampsign > /dev/null
```

署名したデータ（TSTInfo）は標準出力に出るので、シェルで捨てます。Windows のネイティブ版の OpenSSL では、`-out /dev/null` はファイルを開けずに失敗することがあります。

`cms -verify` は、要求との対応や、データのハッシュ値との照合はしません。コンポジットの証明書は、OpenSSL ではまだ読めません。詳しくは `samples/README.md` を見てください。

## 5. TSA として動かす

### 5.1 自分の鍵と証明書を使う

試験用の鍵の代わりに、自分の鍵と証明書を使うときの例です（OpenSSL 3.5 以降。ML-DSA-87 の例）。

```sh
openssl genpkey -algorithm ML-DSA-87 -out tsa.key
openssl req -new -key tsa.key -subj "/O=Example/CN=Example TSA" -config ext.cnf -out tsa.csr
# CA が TSA の証明書を発行する（ext.cnf の [tsa] の拡張を付ける）
openssl x509 -req -in tsa.csr -CA ca.pem -CAkey ca.key -set_serial 0x$(openssl rand -hex 16) \
  -days 365 -extfile ext.cnf -extensions tsa -outform DER -out tsa.der
# pqctsa は秘密鍵を DER の PKCS#8 で読む
openssl pkey -in tsa.key -outform DER -out tsa.p8
```

- `ext.cnf` は `testdata/pki/ext.cnf` を参考にしてください。TSA の証明書には、拡張鍵用途 Time Stamping を critical で付けます（`extendedKeyUsage = critical, timeStamping`）。鍵用途は digitalSignature です。
- 試験用の CA 一式を作る手順は、`scripts/make-test-ca.sh` にあります。
- コンポジットの鍵と証明書は OpenSSL では作れません。`scripts/make-test-composite.sh` を参考にしてください。
- Windows の Git Bash では、`-subj "/O=…"` の「/」がファイルの場所に読み替えられて失敗します。先に `export MSYS_NO_PATHCONV=1` を実行してください。

### 5.2 設定ファイルを書く

最小の例です。設定ファイルの中の相対的な場所は、設定ファイルの置き場所から数えます。

```toml
[tsa]
default_policy = "0.1.2.1.2"      # ポリシーを指定しない要求に使う OID

[serial]
state_file = "state/serial.state"
registry_file = "state/serial.registry"

[[policy]]
oid = "0.1.2.1.2"
algorithm = "ml-dsa-87"
key = "tsa.p8"                    # 秘密鍵（DER の PKCS#8）
cert = "tsa.der"                  # TSA の証明書（DER）
chain = ["inter.der"]             # 中間 CA（TSA の証明書の発行元から順に、ルートの直下まで）
root = "root.der"                 # ルート CA。書くと起動時に連なりを確かめる
```

`[[policy]]` を並べると、1 つの TSA で複数の署名方式を出せます。項目の一覧は「6. 設定ファイルの項目」にあります。

書いたら、`serial-init` を 1 回実行してから使います。

### 5.3 HTTP で受け付ける

```sh
pqctsa serve -config tsa.toml -listen 127.0.0.1:3180
```

「待ち受けています」と出たら、`POST /` に `Content-Type: application/timestamp-query` で要求を送ると、応答が返ります。Ctrl+C で止まります。

```sh
curl -H "Content-Type: application/timestamp-query" --data-binary @req.tsq -o resp.tsr http://127.0.0.1:3180/
```

- 発行のたびに、相手のアドレス、通番、ポリシー、方式、大きさを 1 行ずつ出します。
- pqctsa は TLS を持ちません。ほかのマシンから使うときは、前に TLS のリバースプロキシ（nginx、Caddy など）を置き、HTTPS で受けてください。
- 調整できるもの：

| オプション | 意味 | 既定 |
| --- | --- | --- |
| `-listen` | 待ち受けるアドレスとポート | `127.0.0.1:3180` |
| `-rate-limit` | 1 秒に受け付ける要求の数（全体で。0 なら制限しない） | 50 |
| `-read-timeout` | ヘッダーと本文を受け取るまでの時間の上限（秒） | 10 |
| `-connection-timeout` | 1 つの接続を保つ時間の上限（秒） | 60 |
| `-max-connections` | 同時接続数の上限 | 256 |

### 5.4 証明書と CRL を配る

設定に `[publish]` を書くと、そのフォルダに置いた CA と TSA の証明書、CRL を、`GET /pki/<ファイル名>` で配ります。

```toml
[publish]
dir = "pub"
```

- 配るのは、拡張子が `.crl`・`.der`・`.cer`・`.crt`・`.pem`・`.p7c` のファイルだけです（サブフォルダは配りません）。
- ファイルは要求のたびに読むので、CRL を置き換えれば、次の要求から新しいものを返します。
- 古い TSA の証明書や CRL も消さずに置いておくと、過去のタイムスタンプの検証に使えます。

### 5.5 方式やハッシュを止める

弱点が見つかった署名方式や、要求のハッシュを止めるときは、設定に書きます。

```toml
[tsa]
disabled_algorithms = ["ml-dsa-44"]   # この方式のポリシーを求める要求を拒否する
disabled_hashes = ["SHA-256"]         # このハッシュの要求を拒否する
```

- 止めた方式のポリシーを求める要求には、拒否の応答（unacceptedPolicy）を返します。止めたハッシュの要求には、badAlg を返します。
- `reply` は 1 回ごとに設定を読みます。`serve` は起動のときに読むので、書き換えたら起動し直します。
- 止めても発行を続けるには、別の方式のポリシーを並べておく必要があります。

### 5.6 コンテナで動かす

Docker で `serve` を動かす手順は、`docs/docker.md` にあります（`Dockerfile`、`config/tsa.docker.toml`）。

### 5.7 HSM の鍵を使う

PKCS#11 3.2 の HSM に鍵を置けます。秘密鍵は HSM の外に出ません。

```sh
# HSM の中で鍵を作り、公開鍵を書き出す（PIN は環境変数で渡す）
PQCTSA_HSM_PIN=... pqctsa hsm-keygen -config tsa.toml -label tsa-mldsa87 -algorithm ML-DSA-87 -out tsa.pub.der
```

書き出した公開鍵に、CA が TSA の証明書を発行します。設定には `[hsm]` を書き、ポリシーの `key` の代わりに `hsm_key`（鍵のラベル）を書きます。

```toml
[hsm]
module = "/usr/lib/pkcs11/module.so"   # PKCS#11 モジュール
token_label = "tsa"                    # トークンのラベル
# pin_env = "PQCTSA_HSM_PIN"           # PIN を入れた環境変数の名前（既定）

[[policy]]
oid = "0.1.2.3.1"
algorithm = "ml-dsa-87"
hsm_key = "tsa-mldsa87"
cert = "tsa.der"
```

詳しくは `docs/hsm-design.md` を見てください。

HSS/LMS の鍵は `-lms-levels` で層の型を上の層から指定して作ります（`lms` 機能でビルドしたとき）。

```sh
PQCTSA_HSM_PIN=... pqctsa hsm-keygen -config tsa.toml -label tsa-lms -lms-levels H10/W8,H10/W8 -out tsa-lms.pub.der
```

XMSS・XMSS^MT の鍵は `-xmss-param` で組の名前を指定して作ります（`xmss` 機能でビルドしたとき）。HSM が `CKM_XMSS_KEY_PAIR_GEN`・`CKM_XMSSMT_KEY_PAIR_GEN` に対応している必要があります（本物の HSM では確かめていません）。

```sh
PQCTSA_HSM_PIN=... pqctsa hsm-keygen -config tsa.toml -label tsa-xmss -xmss-param XMSSMT-SHA2_20/2_256 -out tsa-xmss.pub.der
```

### 5.7.1 HSS/LMS を鍵ファイルで使う（試験と評価）

HSS/LMS は状態のある署名方式です。同じ葉で 2 回署名すると、署名を偽造されるおそれがあります。
鍵ファイルで使うときは、秘密鍵と一緒に状態ファイルを作り、設定の `lms_state` に書きます。

```sh
# 2^20 回署名できる鍵（1 層の高さは 10 まで。層を重ねて回数を増やす）
pqctsa lms-keygen -levels H10/W8,H10/W8 -key-out tsa-lms.p8 -state-out tsa-lms.state -pub-out tsa-lms.pub.der
```

- **状態ファイルをバックアップから戻したり、別の台に写して使ったりしてはいけません。** 使った葉をもう一度使うことになります。仮想マシンのスナップショットからの復元も同じです。
- 状態ファイルを失ったら、その鍵は使わずに新しい鍵に切り替えます。
- 同じ鍵ファイルを 2 つのポリシーに書くと、設定の読み込みで拒否します。
- 状態ファイルは手で書き換えません。片方の枠のチェックサムが合わなくなると、注意を表示して、1 回分の予約を飛ばして続けます（その分の葉は使えなくなります）。両方が合わなくなったとき、予約の幅を書いていない以前の形の枠しか読めないときは起動しません。
- 詳しくは `docs/lms-design.md` を見てください。

### 5.7.2 XMSS・XMSS^MT を鍵ファイルで使う（試験と評価）

XMSS も状態のある署名方式です。使い方と注意は HSS/LMS と同じで、設定には `xmss_state` を書きます（`xmss` 機能でビルドしたとき）。

```sh
# 2^20 回署名できる鍵（XMSS^MT、2 層、1 層の高さ 10）
pqctsa xmss-keygen -param XMSSMT-SHA2_20/2_256 -key-out tsa-xmss.p8 -state-out tsa-xmss.state -pub-out tsa-xmss.pub.der
```

- 組の名前は RFC 8391・SP 800-208 のもの（`XMSS-SHA2_10_256`、`XMSSMT-SHAKE256_40/4_256` など）。SP 800-208 が承認しない組（SHA-512・SHAKE128 など）では注意を表示します。
- 1 層の木の高さが 20 の組（`XMSS-SHA2_20_256`、`XMSSMT-SHA2_40/2_256` など）は、鍵の生成と TSA の起動にそれぞれ約 2 分かかり、約 130 MB を使います。
- **状態ファイルをバックアップから戻したり、別の台に写して使ったりしてはいけません。**
- 秘密鍵の形は pqctsa だけのもので、ほかの実装では読めません。CMS での XMSS の使い方には規格がありません。決まっていないこと・確かめていないことは `docs/xmss-design.md` 7 章を見てください。

### 5.8 暗号の構成の一覧（CBOM）を出す

```sh
pqctsa cbom -config tsa.toml -out cbom.json
```

設定と証明書を読んで、使っている署名方式やハッシュの一覧を CycloneDX 1.6 の JSON で出します。鍵は読みません。

## 6. 設定ファイルの項目

設定ファイルは TOML です。知らない項目があると、起動しません。

### [tsa]

| 項目 | 意味 | 既定 |
| --- | --- | --- |
| `default_policy` | ポリシーを指定しない要求に使うポリシーの OID | （必須） |
| `accuracy_ms` | トークンに書く精度（ミリ秒）。1000 以上は秒で書く。設定の値で、pqctsa が確かめた値ではない | 1000 |
| `disabled_algorithms` | 止める署名方式の一覧 | なし |
| `disabled_hashes` | 止める要求のハッシュの一覧 | なし |
| `enable_algorithms` | 既定では使えない方式を、明示して使えるようにする。対象は P-256・brainpoolP256r1・Ed25519 を含むコンポジット 5 種 | なし |
| `slh_dsa_double_sign` | SLH-DSA の署名を同じ乱数で 2 回作り、一致を確かめてから使う（故障注入への対策）。鍵ファイルの SLH-DSA だけに効く。オフにすると、署名の時間がほぼ半分になる | true |

### [serial]

| 項目 | 意味 | 既定 |
| --- | --- | --- |
| `state_file` | 採番の状態ファイル | （必須） |
| `registry_file` | 使ったノード番号と世代の記録 | （必須） |
| `reserve` | 1 回に予約する通番の数（0 は不可） | 10000 |

### [[policy]]（1 つ以上）

| 項目 | 意味 | 既定 |
| --- | --- | --- |
| `oid` | ポリシーの OID。トークンに書き、要求の指定と照らし合わせる | （必須） |
| `algorithm` | 署名方式（大文字小文字は区別しない。`ml-dsa-87`、`slh-dsa-sha2-128s`、`MLDSA87-ECDSA-P384-SHA512`、`HSS-LMS`、`XMSS`、`XMSSMT` など） | （必須） |
| `key` | 秘密鍵のファイル（DER の PKCS#8）。`hsm_key` とどちらか一方 | — |
| `hsm_key` | HSM の鍵のラベル。`key` とどちらか一方 | — |
| `hsm_composite` | HSM でのコンポジットの鍵の持ち方（`pair` か `native`） | — |
| `lms_state` | HSS-LMS の鍵ファイルの状態ファイル。HSS-LMS を `key` で使うときは必須。バックアップから戻さない | — |
| `lms_reserve` | HSS-LMS の鍵ファイルで、一度に予約する番号の数。再起動すると、予約して使わなかった番号は捨てる | 100 |
| `xmss_state` | XMSS・XMSSMT の鍵ファイルの状態ファイル。XMSS・XMSSMT を `key` で使うときは必須。バックアップから戻さない | — |
| `xmss_reserve` | XMSS・XMSSMT の鍵ファイルで、一度に予約する番号の数 | 100 |
| `cert` | TSA の証明書（DER） | （必須） |
| `chain` | 中間 CA の証明書（DER）。TSA の証明書の発行元から順に、ルートの直下まで | なし |
| `root` | ルート CA の証明書（DER）。書くと起動時に連なりを確かめる。`include_certs = "root"` のときは必須 | なし |
| `digest` | TSA が署名するときに中で使うハッシュ（ML-DSA だけ）。署名方式の強さに見合わないものは起動しない（RFC 9882 3.3 節） | SHA-512 |
| `include_certs` | 要求が証明書を求めたときに、トークンへ入れる証明書：`tsa`（TSA の証明書だけ）、`chain`（＋中間 CA）、`root`（＋ルート） | `chain` |
| `tsa_name` | トークンに TSA の名前（TSA の証明書の subject）を入れるか | false |

### [hsm]（HSM の鍵を使うとき）

| 項目 | 意味 | 既定 |
| --- | --- | --- |
| `module` | PKCS#11 モジュール（共有ライブラリ） | （必須） |
| `token_label` | トークンのラベル | （必須） |
| `pin_env` | PIN を入れた環境変数の名前（PIN は設定ファイルに書かない） | `PQCTSA_HSM_PIN` |

### [publish]（証明書と CRL を配るとき。`serve` だけが使う）

| 項目 | 意味 | 既定 |
| --- | --- | --- |
| `dir` | 配るファイルを置くフォルダ | （必須） |

### ハッシュの名前

`SHA-256`、`SHA-384`、`SHA-512`、`SHA3-256`、`SHA3-384`、`SHA3-512`、`SHAKE128`、`SHAKE256`（大文字小文字は区別しない）。SHA-1 と MD5 の要求は拒否します。

## 7. コマンドの一覧と終了コード

| コマンド | 主なオプション |
| --- | --- |
| `query` | `-data`・`-digest`、ハッシュの指定（`-sha256`〜`-shake256`）、`-tspolicy`、`-cert`、`-no_nonce`、`-in`・`-text`、`-out` |
| `reply` | `-config`・`-queryfile`（発行）、`-in`・`-text`（中身を見る）、`-token_in`、`-token_out`、`-out` |
| `verify` | `-in`、`-token_in`、`-queryfile`、`-data`・`-digest`、`-CAfile`、`-cert`、`-untrusted`、`-CRLfile`、`-no-trust-anchor`（信頼の起点なしで署名だけ。試験用）、`-require-cms-algorithm-protection` |
| `certs` | `-in`、`-token_in`、`-signer`、`-der`、`-out` |
| `serial-init` | `-config`、`-node-id`、`-generation` |
| `serve` | `-config`、`-listen`、`-rate-limit`、`-read-timeout`、`-connection-timeout`、`-max-connections` |
| `cbom` | `-config`、`-out` |
| `hsm-keygen` | `-config`、`-label`、`-algorithm`・`-composite`・`-lms-levels`・`-xmss-param` のどれか、`-native`、`-out` |
| `lms-keygen` | `-levels`、`-key-out`、`-state-out`、`-pub-out`（`lms` 機能） |
| `xmss-keygen` | `-param`、`-key-out`、`-state-out`、`-pub-out`（`xmss` 機能） |

各オプションの説明は `pqctsa <コマンド> --help` で見られます。

スクリプトから使うときは、終了コードで結果を見分けられます。

| 終了コード | 意味 | 例 |
| --- | --- | --- |
| 0 | 成功 | 発行した、検証に成功した |
| 1 | 失敗（下のどれにも当たらないもの） | ファイルを読めない、設定の誤り、HSM の誤り、採番の状態の誤り |
| 2 | 要求を拒否した（`reply`） | 設定にないポリシー、止めた方式やハッシュ、弱いハッシュ。拒否の応答は書く |
| 3 | 検証で不合格（`verify`） | 署名の不一致、信頼の起点までたどれない、失効、データや要求と一致しない |
| 64 | コマンドの引数の誤り | 知らないオプション、必須の引数がない、一緒に使えないオプション |

誤りの文は、標準エラーに出ます。

## 8. 付属の道具と見本

| もの | 使い道 |
| --- | --- |
| `samples/` | 見本のタイムスタンプ 44 件（ML-DSA・SLH-DSA・コンポジット・HSS/LMS・XMSS の正しいもの、要求の形の違い、証明書の連なり、失効、検証で拒否すべきもの）と、その確かめ方（`samples/README.md`） |
| `cargo run --release --features slh-dsa,lms,xmss --example token_size` | トークンの大きさが、転送の時間、保存容量、受け取る側の上限に与える影響を、方式ごとに計算する（`lms`・`xmss` を付けないと HSS/LMS・XMSS は飛ばす） |
| `cargo run --release --features slh-dsa --example latency` | 1 件の発行にかかる時間を、方式ごとに測る |
| `cargo run --release --features slh-dsa,lms,xmss --example latency_hbs` | HSS/LMS・XMSS の鍵の生成、起動、1 件の発行にかかる時間を測る |
| `scripts/make-test-ca.sh` など | 試験用の CA と証明書を作り直す |
| `scripts/check-samples.sh` | 見本を pqctsa・OpenSSL・Bouncy Castle で確かめる |
| `scripts/interop-openssl.sh`、`scripts/interop-bc.sh` | OpenSSL、Bouncy Castle との相互運用を確かめる |
| `scripts/interop-bc-lms.sh`、`scripts/interop-bc-xmss.sh` | Bouncy Castle との HSS/LMS・XMSS の相互運用を確かめる（先に `interop-bc.sh` で Bouncy Castle の jar を取る） |

## 9. 困ったとき

| 表示 | 原因と対処 |
| --- | --- |
| 採番の状態ファイルがすでにあります | `serial-init` をもう一度実行した。初期化は最初の 1 回だけでよい。作り直すときは、状態ファイルを移してから世代を上げる |
| 採番の状態ファイルの形が違います | 0.1.0（2026年12月24日より前の pqctsa）で作った状態ファイル。状態ファイルを移し、世代を 1 つ上げて `serial-init` する |
| 採番の状態ファイルが壊れています | 2 つの枠のどちらのチェックサムも合わない（手で書き換えた、ディスクの故障）。どこまで通番を出したか分からないので、状態ファイルを移し、世代を 1 つ上げて `serial-init` する |
| （採番・HSS-LMS・XMSS などの）状態ファイルの 2 つの枠の片方が読めず、読める枠に予約の幅が書かれていない（以前の版で書いた枠か、作ってから一度も使っていない状態ファイル）ため、予約の幅を確かめられません | 片方の枠が読めなくなったうえ、残った枠が 2026年12月25日より前の版で書いたものか、作ってから一度も起動していない状態ファイルのもの。番号を二度使わないよう、起動しない。通番なら状態ファイルを移し、世代を 1 つ上げて `serial-init` する。HSS/LMS・XMSS なら、この鍵ではもう署名せず、新しい鍵と証明書に切り替える |
| （HSS-LMS・XMSS などの）状態ファイルが壊れています | 鍵ファイルの状態ファイルの、2 つの枠のどちらのチェックサムも合わない（手で書き換えた、ディスクの故障）。どこまで番号を使ったか分からないので、この鍵ではもう署名しない。状態ファイルを作り直したり、バックアップから戻したりせず、新しい鍵と証明書に切り替える |
| （HSS-LMS・XMSS などの）状態ファイルが、この鍵のものではありません | 設定の `lms_state`・`xmss_state` が別の鍵の状態ファイルを指している。鍵を作ったときの状態ファイルを指定する |
| 署名者の証明書が見つかりません | トークンに証明書が入っていない。`-cert` で TSA の証明書を渡すか、要求に `-cert` を付けて発行し直す |
| 要求を拒否しました | 設定にないポリシー、止めた方式やハッシュ。`pqctsa reply -in <応答> -text` で理由（Failure info）を見る |
| 失効の確認に失敗しました | TSA の証明書が失効している。表示の日時と理由を確かめる |
| 証明書を読めません | 設定の `cert`・`chain`・`root` の場所の誤り。相対的な場所は、設定ファイルの置き場所から数える |
| （Git Bash で）subject name is expected to be in the format … | `-subj` の「/」が読み替えられた。`export MSYS_NO_PATHCONV=1` を実行する |
