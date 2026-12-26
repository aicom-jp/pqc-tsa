# コンテナで動かす

pqctsa の HTTP の受け付け（`serve`）を、利用者が自分の環境で立てる手順です。
Docker（Linux。Windows では WSL2 の中の Docker）で確かめています。
2026年12月13日に、WSL2 の Docker で次を確かめました：
- この手順のとおりに動かせた。
- OpenSSL 3.5 の要求に ML-DSA-65 と SLH-DSA-SHA2-128s で応答し、トークンを `openssl cms -verify` とコンテナの中の `pqctsa verify` で検証できた。
- 再起動しても通番が重ならなかった。

> 試験用・実証用です。同梱の試験用の鍵と CA（`testdata/pki`）は誰でも持っているので、信頼してはいけません。
> 時刻は、動作環境（コンテナでは、それを動かすホスト）の OS の時計をそのまま使います。時刻の正しさは、ホストの時刻合わせ（NTP など）で決まります。pqctsa は、時刻源とのずれの監視、ずれたときの発行の停止、うるう秒の扱いをしません（README の「未対応のもの」）。

## 1. イメージを作る

```sh
git clone <このリポジトリ> pqctsa && cd pqctsa
docker build -t pqctsa .
```

- ビルドには公式の Rust イメージ（`rust:1.100.1-slim-trixie`）を、実行には distroless（`gcr.io/distroless/cc-debian13:nonroot`）を使います。
- できるイメージは、pqctsa の実行ファイルだけを入れた小さなものです。シェルはなく、root ではない利用者（65532）で動きます。
- ML-DSA・SLH-DSA・コンポジットのすべてを使えます。
- 状態のある署名（HSS/LMS・XMSS）は入れていません（`lms`・`xmss` の機能を付けずにビルドしています）。
  - HSS/LMS のトークンは、発行も検証もできません。XMSS・XMSS^MT のトークンは、検証はできますが、発行はできません。
  - 入れていないのは、同じ番号で二度署名しないための状態ファイルが、コンテナでよく行う操作（ボリュームの作り直し、スナップショットやバックアップからの復元、同じボリュームでの複数のコンテナの起動）で壊れやすく、二度使うと署名を偽造されるおそれがあるためです。また、Docker の版でこれらの方式を試していません。
  - これらの方式を試すときは、コンテナではなく、`cargo build --release --features slh-dsa,lms,xmss` で作った pqctsa を使ってください（`docs/manual.md` 5.7.1・5.7.2 節）。
- 鍵と証明書はイメージに入れません。実行時にマウントします。

## 2. 採番を初期化する（最初の 1 回だけ）

通番の状態は、ボリューム `pqctsa-state`（コンテナの中の `/var/lib/pqctsa`）に置きます。

```sh
docker volume create pqctsa-state
docker run --rm \
  -v "$PWD/config/tsa.docker.toml:/etc/pqctsa/tsa.toml:ro" \
  -v "$PWD/testdata/pki:/etc/pqctsa/pki:ro" \
  -v pqctsa-state:/var/lib/pqctsa \
  pqctsa serial-init -config /etc/pqctsa/tsa.toml -node-id 1 -generation 1
```

ノード番号と世代の組は、一度使ったら使えません。ボリュームを消して作り直すときは、世代を 1 つ上げます。
2026年12月24日より前のイメージで作ったボリュームの状態ファイルは、形が違うので読めません。ボリュームを作り直し、世代を 1 つ上げて初期化します。

再起動すると、通番が大きく飛びます（例：…0001 の次が …2710）。通番は 1 万件ずつ予約して使うので、再起動の前に使い残した分は捨てるためです。
同じ通番を二度出さないための動きで、異常ではありません。

## 3. 起動する

```sh
docker run -d --name pqctsa -p 127.0.0.1:3180:3180 \
  -v "$PWD/config/tsa.docker.toml:/etc/pqctsa/tsa.toml:ro" \
  -v "$PWD/testdata/pki:/etc/pqctsa/pki:ro" \
  -v pqctsa-state:/var/lib/pqctsa \
  --read-only \
  pqctsa
docker logs pqctsa    # 「待ち受けています」と、発行のたびの記録
```

- `-p 127.0.0.1:3180:3180` は、自分のマシンからだけ使えるようにする指定です。
- ほかのマシンから使うときは、前に TLS のリバースプロキシ（nginx、Caddy など）を置き、HTTPS で受けてください。pqctsa 自身は TLS を持ちません。
- `--read-only` でコンテナの中を書き込み禁止にしています。書き込めるのは採番のボリュームだけです。
- 調整できるもの：
  - レート制限、タイムアウト、同時接続数は、`serve` のオプションで変えます（`-rate-limit`、`-read-timeout`、`-connection-timeout`、`-max-connections`）。
  - 変えるときは、イメージ名の後ろにコマンド全体を書きます：
    ```sh
    ... pqctsa serve -config /etc/pqctsa/tsa.toml -listen 0.0.0.0:3180 -rate-limit 10
    ```

## 4. 要求を送って検証する

OpenSSL 3.5 以降か pqctsa で要求を作り、curl で送ります。

```sh
echo "hello" > data.txt
openssl ts -query -data data.txt -sha512 -cert -out req.tsq      # または pqctsa query -data data.txt -cert -out req.tsq
curl -H "Content-Type: application/timestamp-query" --data-binary @req.tsq -o resp.tsr http://127.0.0.1:3180/
```

返ったトークンは、OpenSSL 3.5 の `cms -verify` で検証できます。OpenSSL の `ts -verify` は、ML-DSA・SLH-DSA のトークンをまだ検証できません。

```sh
openssl ts -reply -in resp.tsr -text                                   # 中身を見る
openssl ts -reply -in resp.tsr -token_out -out token.der
openssl cms -verify -inform DER -in token.der -CAfile testdata/pki/mldsa/root.pem -purpose timestampsign > /dev/null
```

pqctsa の `verify` を使えば、要求・データとの対応まで確かめられます。コンテナの中の pqctsa でも動きます。

```sh
docker run --rm -v "$PWD:/w:ro" pqctsa verify -in /w/resp.tsr -queryfile /w/req.tsq -data /w/data.txt -CAfile /w/testdata/pki/mldsa/root.pem
```

マウントするファイルは、ほかの利用者からも読めるようにしておいてください。コンテナの中の pqctsa は root ではない利用者（65532）で動くので、
自分だけが読めるファイル（権限 600 のものや、`mktemp -d` で作ったフォルダ）は読めず、「Permission denied」になります。

## 5. 自分の鍵と証明書を使う

1. `config/tsa.docker.toml` を写し、ポリシーの `key`・`cert`・`chain`・`root` を自分のファイルのパス（`/etc/pqctsa/pki/...`）に書き換えます。
2. そのファイルを置いたフォルダを `/etc/pqctsa/pki` にマウントします。
   秘密鍵のファイルは利用者 65532 だけが読めるようにします（例：`sudo chown 65532 tsa.p8 && chmod 400 tsa.p8`）。
3. ポリシー OID は、自分の組織の OID にします。

TSA 証明書には、次が要ります。満たさなければ起動しません。

- 拡張鍵用途：timeStamping だけで、クリティカル
- 鍵用途：digitalSignature だけ

HSM（PKCS#11）を使うときは、モジュール（共有ライブラリ）をマウントし、`[hsm]` を書きます（`docs/hsm-design.md`）。

## 6. 止める・消す

```sh
docker stop pqctsa && docker rm pqctsa
docker volume rm pqctsa-state   # 採番の状態も消す（次は世代を上げて初期化する）
docker image rm pqctsa
```
