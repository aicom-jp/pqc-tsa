# 見本のデータ

PQC の署名を使った RFC 3161 のタイムスタンプの見本です。タイムスタンプを**検証する側**のソフトを作る人・確かめる人が、手元の道具で「正しいものを受け入れるか」「おかしいものを拒否するか」を確かめられるようにまとめました。

- 見本はすべて pqctsa が発行したものです（失敗すべき見本は、それを改変したもの）。
- 鍵は試験用の PKI（`testdata/pki`）のものです。本番には使えません。ポリシーの OID（`0.1.2.x`）も仮のものです。
- 作り直すときは `scripts/make-samples.sh` を、まとめて確かめるときは `scripts/check-samples.sh` を実行します。状態のある署名（HSS/LMS・XMSS）の鍵と、ECDSA のルート CA は、作り直すたびに新しく作ります。
  - `make-samples.sh` は、別のフォルダ（`target/samples-work/out`）に作り、すべての発行が期待どおりに終わり、一覧が指すファイルがそろったことを確かめてから、ここの見本と入れ替えます。生成や事前の確認に失敗したら、ここの見本は変えません。入れ替えでは、前の見本を `target/samples-work/old` に移してから新しい見本を置き、置けなかったら前の見本に戻します。
  - 入れ替えで消すのは、前に作った見本（前の `SHA256SUMS` に載っているものと、見本の名前の形のもの）だけです。この README や、自分で置いたファイル（下の `pki/root.crl` など）は残します。
- すべての見本は 1 つの通番の状態を共有しているので、見本の一式を 1 つの TSA の履歴として見ても、通番は重なりません（RFC 3161 2.4.2 節）。ただし、`ml-dsa-65` の応答を書き換えて作った失敗すべき見本（`neg-bad-signature`・`neg-no-eku`・`neg-eku-noncritical`・`neg-ess-mismatch`・`neg-tsa-name`）は、`ml-dsa-65` と同じ通番を持ちます。

## 星取表

検証する側の見本として本来そろえておくとよいものと、ここで用意したものを並べました。

- ○：ここにある　△：一部だけ、または条件つき　×：用意できない　—：この見本の範囲外

### 方式ごとの正しいトークン

| 項目 | 状態 | 見本 | 補足 |
| --- | --- | --- | --- |
| ML-DSA-44・65・87（FIPS 204、RFC 9882） | ○ | `ml-dsa-44`・`ml-dsa-65`・`ml-dsa-87` | |
| SLH-DSA の 12 方式（FIPS 205、RFC 9814） | ○ | `slh-dsa-{sha2,shake}-{128,192,256}{s,f}` | |
| HSS/LMS（RFC 8554、RFC 9708） | ○ | `hss-lms-h10w8`（1 層）・`hss-lms-h5w8-h5w8`（2 層） | |
| XMSS・XMSS^MT（RFC 8391、証明書は RFC 9802） | ○ | `xmss-sha2_10_256`・`xmssmt-sha2_20-2_256` | CMS で使う RFC はありません。形は HSS/LMS に合わせています |
| コンポジット ML-DSA（RFC 10073・RFC 10082） | △ | `composite-mldsa44-rsa2048pss`・`composite-mldsa65-p256`・`composite-mldsa87-p384` | RFC 10073 の組み合わせのうち 3 つ |
| HashML-DSA・HashSLH-DSA | × | | pqctsa は発行しません（RFC 9882・9814 は CMS では Pure 版を使う） |
| FN-DSA（FIPS 206） | × | | 規格がまだ確定していません |
| 従来方式（RSA・ECDSA）だけの署名 | — | | PQC の見本の範囲外 |

### 形の違い（ML-DSA-65）

| 項目 | 状態 | 見本 |
| --- | --- | --- |
| 証明書を入れない（certReq なし） | ○ | `form-no-certs`（TSA 証明書は `pki/mldsa-tsa-65.pem` を別に渡す） |
| nonce なし | ○ | `form-no-nonce` |
| データのハッシュ：SHA-256・384・512、SHA3-256・384・512、SHAKE128・256 | ○ | `form-sha256` など（ほかの見本は SHA-512） |
| accuracy・ordering・TSA 名 | △ | どの見本にも accuracy（1 秒）と TSA 名が入っています。ordering は入れていません |
| 外部の実装が発行したトークン | — | 見本は pqctsa が発行したものに限っています。ほかの実装が発行したトークンは、相互運用の確認用に `testdata/interop` にあります |

### 上位の証明書の組み合わせ

PQC に特有の組み合わせだけを用意しました。一般的な証明書パスの検証（名前の制約、ポリシー、長いパス、相互認証など）は、PQC に関係なく RFC 5280 の問題なので、この見本の範囲外です。NIST の PKITS や x509-limbo などの既存の試験集を使ってください。pqctsa の証明書の検証も、RFC 5280 のパス検証をすべて行うものではありません。

| 項目 | 状態 | 見本 |
| --- | --- | --- |
| すべて PQC（ML-DSA のルート → 中間 CA → TSA） | ○ | `ml-dsa-*` など |
| 中間 CA なし（ルート → TSA） | ○ | `slh-dsa-*` |
| 従来方式のルート（ECDSA P-384）→ ML-DSA の TSA | ○ | `chain-ecdsa-root`（受け入れるかは方針しだい。下を参照） |
| 別の PQC のルート（SLH-DSA）→ ML-DSA の TSA | ○ | `chain-slhdsa-root` |
| コンポジットの CA | × | 用意していません（pqctsa は方針として受け入れ、検証の処理もありますが、見本と試験では確かめていません） |
| 失効（CRL） | ○ | `revocation-good`・`revocation-revoked` |
| 失効（OCSP） | × | 用意していません |

`chain-ecdsa-root` は、署名としては正しいものの、受け入れるかどうかが検証する側の方針で決まる見本です。証明書チェーンの強さは、チェーンの中でいちばん弱い署名で決まります。TSA 証明書が ML-DSA でも、上の CA の署名が ECDSA であれば、量子計算機で CA の署名を偽造して偽の TSA 証明書を作れます。そうなると、どの時刻のタイムスタンプも偽造できるので、量子計算機に耐えるタイムスタンプとしては、ルートまで PQC かコンポジットで組む必要があります。一方で、新しい PQC のルートを既存のルートが相互認証するなど、検証の途中で従来方式の署名に出会う場面はありえます。そのときにどう扱うかを確かめるための見本です。pqctsa は、チェーンのすべての署名が PQC かコンポジットでなければ受け入れません。

### 失敗すべきもの

署名属性を変えたものは、同じ鍵で署名し直してあります。署名そのものは正しいので、署名以外の検査で拒否できるかを確かめられます。

| 項目 | 状態 | 見本 |
| --- | --- | --- |
| 署名の値が壊れている | ○ | `neg-bad-signature` |
| データが違う（messageImprint が合わない） | ○ | `neg-wrong-data`（`ml-dsa-65` を `data-other.txt` で確かめる） |
| 要求と nonce が合わない | ○ | `neg-nonce-mismatch`（`ml-dsa-65` の応答を別の要求で確かめる） |
| 信頼点が違う | ○ | `neg-wrong-anchor`（`ml-dsa-65` を SLH-DSA のルートで確かめる） |
| TSA 証明書に拡張鍵用途（timeStamping）がない | ○ | `neg-no-eku` |
| 拡張鍵用途が critical でない（RFC 3161 2.3 節） | ○ | `neg-eku-noncritical` |
| signingCertificateV2 が別の証明書を指す | ○ | `neg-ess-mismatch` |
| TSTInfo の TSA 名が署名者と違う | ○ | `neg-tsa-name` |
| TSA 証明書が失効している | ○ | `revocation-revoked` |
| 拒否の応答（トークンなし） | ○ | `rej-unknown-policy`（知らないポリシー） |
| 証明書の有効期間の外の時刻 | × | 用意していません |
| digestAlgorithm・署名方式の取り違え（CMSAlgorithmProtection） | × | pqctsa の試験にはありますが、見本にはしていません |

### 範囲外

長期検証（ERS・アーカイブタイムスタンプ）、本物の HSM での発行、ETSI EN 319 422 への適合の確認は、この見本の範囲外です。

## ファイル

- `<見本>.tsq`：要求（`pqctsa query` で作成。`openssl ts -query` と同じ形）
- `<見本>.tsr`：応答
- `<見本>.tst`：応答から取り出したトークン（TimeStampToken。`openssl cms` などにそのまま渡せる）
- `data.txt`：タイムスタンプを付けたデータ。`data-other.txt` は「データが違う」の確かめに使う
- `pki/`：信頼点と中間 CA の証明書（PEM）、CRL（DER）
  - `pki/revocation-root.crl` は、試験用の失効の CA の CRL（`testdata/pki/revocation/root.crl` と同じもの）です。失効の見本の TSA 証明書の CRL 配布点は `http://127.0.0.1:3180/pki/root.crl` なので、pqctsa の `[publish]` などで HTTP で配るときは、`root.crl` の名前で置きます（`revocation-root.crl` の名前のままでは見つかりません）。`--crl` などでファイルを直接渡すときは、名前はどちらでもかまいません。
- `cases.tsv`・`expected.json`：見本ごとの、確かめ方と期待する結果の一覧（中身は同じ）
- `SHA256SUMS`：各ファイルの SHA-256

`cases.tsv` の列：

| 列 | 意味 |
| --- | --- |
| `name` | 見本の名前 |
| `category` | `algorithm`（方式）・`form`（形）・`chain`（上位の証明書）・`negative`（失敗すべきもの） |
| `tsr`・`tsq`・`data` | 確かめる応答・要求・データ |
| `ca` | 信頼点 |
| `untrusted` | 中間 CA（空白区切り。`-` はなし） |
| `signer` | トークンに入っていない TSA 証明書（`-` はなし） |
| `crl` | 失効を確かめる CRL（`-` はなし） |
| `expect` | `success`（成功）・`failure`（失敗）・`rejection`（拒否の応答。トークンなし）・`policy`（署名としては正しいが、受け入れるかは検証する側の方針しだい） |
| `reason` | 失敗・拒否の理由（道具によらない短い名前。下の表。`success` は `-`） |
| `description` | 説明 |

`reason` の値：

| 値 | 理由 |
| --- | --- |
| `bad-signature` | 署名の値が正しくない |
| `message-imprint` | データのハッシュが messageImprint と合わない |
| `nonce` | 要求と nonce が合わない |
| `untrusted` | 信頼点までの証明書のパスを作れない |
| `eku-missing` | TSA 証明書に拡張鍵用途（timeStamping）がない（RFC 3161 2.3 節） |
| `eku-noncritical` | TSA 証明書の拡張鍵用途が critical でない（RFC 3161 2.3 節） |
| `ess-mismatch` | signingCertificateV2 が署名者の証明書を指していない |
| `tsa-name` | TSTInfo の TSA 名が署名者の証明書と合わない（RFC 3161 2.4.2 節） |
| `revoked` | TSA 証明書が失効している |
| `classical-signature` | チェーンに従来方式（ECDSA など）の署名がある（受け入れるかは方針しだい） |
| `unaccepted-policy` | TSA が知らないポリシーを求めたので拒否された（failInfo の unacceptedPolicy。RFC 3161 2.4.2 節） |

## 確かめ方

### pqctsa

```sh
pqctsa verify --in ml-dsa-65.tsr --query ml-dsa-65.tsq --data data.txt \
  --ca pki/mldsa-root.pem --intermediate pki/mldsa-inter.pem
pqctsa verify --in revocation-revoked.tsr --query revocation-revoked.tsq --data data.txt \
  --ca pki/revocation-root.pem --crl pki/revocation-root.crl
```

1 つ目は「検証に成功しました」と出ます。2 つ目は、失効の日時と理由（keyCompromise）を示して失敗します。pqctsa は発行と検証の両方を受け持つので、相互運用の確かめには、ほかの道具の結果をあわせて見てください。

### OpenSSL 3.5 以降

`openssl ts -verify` は PQC の TSA に対応していません（署名を古い PKCS#7 の処理で確かめていて、そこから ML-DSA・SLH-DSA を呼べない）。代わりにトークンを `openssl cms -verify` で確かめます。署名、証明書チェーン、タイムスタンプ用の証明書であること（EKU）を確かめられます。

```sh
openssl ts -reply -in ml-dsa-65.tsr -text     # 中身を見る
openssl cms -verify -inform DER -in ml-dsa-65.tst -binary \
  -CAfile pki/mldsa-root.pem -certfile pki/mldsa-inter.pem -purpose timestampsign > /dev/null
```

失効も確かめるときは、CRL を PEM にして CA の証明書と同じファイルに入れ、`-crl_check` を付けます（`openssl cms` には `-CRLfile` がありません）。

```sh
cat pki/revocation-root.pem > ca+crl.pem
openssl crl -inform DER -in pki/revocation-root.crl >> ca+crl.pem
openssl cms -verify -inform DER -in revocation-revoked.tst -binary -CAfile ca+crl.pem -crl_check \
  -purpose timestampsign > /dev/null     # → certificate revoked
```

- 署名したデータ（TSTInfo）は標準出力に出るので、シェルで `> /dev/null` に捨てます。Windows のネイティブ版の OpenSSL では、`-out /dev/null` は（Git Bash の `MSYS_NO_PATHCONV=1` のときなどに）ファイルを開けずに失敗することがあります。
- `cms -verify` は、データ・要求との照合（messageImprint・nonce）、signingCertificateV2、TSA 名を見ません。

### Bouncy Castle 1.87

`scripts/interop-bc.sh` を一度動かすと、Bouncy Castle の jar が `target/bc` に置かれます。そのあと `scripts/check-samples.sh` を実行すると、`TimeStampResponse.validate`（要求との対応）、署名、signingCertificateV2、証明書チェーン、EKU を確かめます。データとの照合と失効は見ません。

### まとめて確かめる

```sh
scripts/check-samples.sh
```

`cases.tsv` に沿って、pqctsa・OpenSSL・Bouncy Castle で確かめます。

- はじめに、SHA-256 の照合と、一覧が指すファイルがそろっていることを確かめます。足りなければ失敗とします。
- pqctsa は、`PQCTSA` で実行ファイルを指定しなければ、`cargo build --release --features slh-dsa,lms,xmss` で作って使います（ほかのスクリプトが少ない機能で作り直したものを使わないため）。
- pqctsa は、期待が `success` なら終了コード 0、それ以外（`failure`・`policy`・`rejection`）なら終了コード 3（検証で不合格）で、誤りの文が `reason` に合うことを求めます。ファイルを読めない（終了コード 1）などは、期待が `failure` でも失敗とします。`policy` の見本は、pqctsa の方針により不合格を期待します。
- OpenSSL と Bouncy Castle は、道具ごとに確かめる範囲が違うので、結果を表に出すだけです。ただし、Java が Bouncy Castle の jar を読み込めないなど、道具を動かす準備に失敗したときは失敗とします。`BC_DIR` は `/c/...` の形でも `C:/...` の形でもかまいません。
- 表は `target/samples-check/results.tsv` にも書きます（UTF-8。詳細は切り詰めません）。

## 2026年12月25日の結果

見本は 44 件。「成功」「失敗」は道具が出した結果で、期待と合うかどうかは道具が確かめる範囲によります。

| 見本 | 期待 | pqctsa | OpenSSL 3.5.5・4.1.0（`cms -verify`） | Bouncy Castle 1.87 |
| --- | --- | --- | --- | --- |
| ML-DSA（3 件）・SLH-DSA（12 件） | 成功 | 成功 | 成功 | 成功 |
| コンポジット（3 件） | 成功 | 成功 | 読めない（decode error。未対応） | 成功 |
| HSS/LMS（2 件）・XMSS・XMSS^MT | 成功 | 成功 | 読めない（decode error。未対応） | 成功 |
| `form-no-certs` | 成功 | 成功 | 成功 | 確かめていない（スクリプトが証明書の入ったトークンだけを扱う） |
| `form-no-nonce`・SHA-2・SHA-3 の 6 件 | 成功 | 成功 | 成功 | 成功 |
| `form-shake128`・`form-shake256` | 成功 | 成功 | 成功 | 失敗（messageImprint の SHAKE を受け付けない） |
| `chain-ecdsa-root` | 方針しだい | 失敗（チェーンに従来方式の署名があるので受け入れない） | 成功 | 成功 |
| `chain-slhdsa-root` | 成功 | 成功 | 成功 | 成功 |
| `revocation-good` | 成功 | 成功（CRL で確認） | 成功 | 成功 |
| `revocation-revoked` | 失敗 | 失敗（失効を検出） | 失敗（certificate verify error） | 成功（失効を見ない） |
| `neg-bad-signature` | 失敗 | 失敗 | 失敗 | 失敗 |
| `neg-wrong-data` | 失敗 | 失敗 | 成功（データを見ない） | 成功（データを見ない） |
| `neg-nonce-mismatch` | 失敗 | 失敗 | 成功（要求を見ない） | 失敗 |
| `neg-wrong-anchor` | 失敗 | 失敗 | 失敗 | 失敗 |
| `neg-no-eku`・`neg-eku-noncritical` | 失敗 | 失敗 | 失敗 | 失敗 |
| `neg-ess-mismatch` | 失敗 | 失敗 | 成功（signingCertificateV2 を見ない） | 失敗 |
| `neg-tsa-name` | 失敗 | 失敗 | 成功（TSA 名を見ない） | 成功（TSA 名を見ない） |
| `rej-unknown-policy` | 拒否 | 拒否を検出 | トークンなし | 確かめていない |

- OpenSSL は 3.5.5（WSL の Ubuntu。12月24日の見本）と 4.1.0（Git for Windows。12月25日に作り直した見本）で同じ結果でした。
- 失敗すべき見本を「成功」とした道具は、その項目を確かめる範囲の外です（表のかっこの中）。その道具だけで検証するときは、範囲の外の項目を別に確かめる必要があります。
