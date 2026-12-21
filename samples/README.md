# 見本のデータ

pqctsa が発行したタイムスタンプの見本です。手元の道具（OpenSSL・Bouncy Castle・pqctsa）で、PQC の署名のタイムスタンプを確かめられます。

- 鍵は試験用の PKI（`testdata/pki`）のものです。本番には使えません。
- ポリシーの OID（`0.1.2.x`）は仮のものです。
- 作り直すときは `scripts/make-samples.sh` を、まとめて確かめるときは `scripts/check-samples.sh` を実行します。

## 中身

どの見本も、`data.txt` のハッシュに対するタイムスタンプです。要求（`.tsq`）は `pqctsa query` で作りました。要求の形は `openssl ts -query` と同じで、nonce があり、certReq は true です。

| 見本 | 署名方式 | 応答の大きさ | 信頼点（中間 CA） | 期待する結果 |
| --- | --- | --- | --- | --- |
| `ml-dsa-65` | ML-DSA-65 | 約 18 KB | `pki/mldsa-root.pem`（`pki/mldsa-inter.pem`） | 成功 |
| `ml-dsa-87` | ML-DSA-87 | 約 20 KB | 同上 | 成功 |
| `ml-dsa-44` | ML-DSA-44 | 約 17 KB | 同上 | 成功 |
| `slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s | 約 38 KB | `pki/slhdsa-root.pem`（なし） | 成功 |
| `composite-mldsa87-p384` | コンポジット MLDSA87-ECDSA-P384-SHA512 | 約 20 KB | `pki/mldsa-root.pem`（`pki/mldsa-inter.pem`） | 成功（OpenSSL 3.5 は未対応） |
| `revocation-good` | ML-DSA-65 | 約 10 KB | `pki/revocation-root.pem`（なし） | 成功（CRL で失効を確かめても成功） |
| `revocation-revoked` | ML-DSA-65 | 約 10 KB | 同上 | CRL を渡すと失敗（TSA 証明書が keyCompromise で失効している） |

- 応答の大きさの大部分は、トークンに入れた証明書（TSA と中間 CA）です。
- `pki/revocation-root.crl` は失効の見本の CRL（DER）です。TSA 証明書の CRL 配布点は `http://127.0.0.1:3180/pki/root.crl` です。pqctsa の `serve` で配るときは、`[publish]` のフォルダに **`root.crl` という名前で** 置いてください（`revocation-root.crl` のままでは、配布点の名前と合わず 404 になります）。
- `SHA256SUMS` は各ファイルの SHA-256 です。

## pqctsa で確かめる

```sh
pqctsa verify -in ml-dsa-65.tsr -queryfile ml-dsa-65.tsq -data data.txt \
  -CAfile pki/mldsa-root.pem -untrusted pki/mldsa-inter.pem
pqctsa verify -in revocation-revoked.tsr -queryfile revocation-revoked.tsq \
  -CAfile pki/revocation-root.pem -CRLfile pki/revocation-root.crl
```

1 つ目は「検証に成功しました」と出ます。2 つ目は、失効の日時と理由（keyCompromise）を示して失敗します。

## OpenSSL 3.5 で確かめる

`openssl ts -verify` は PQC の TSA に対応していないので失敗します。OpenSSL 3.5 の `ts -verify` は署名を古い PKCS#7 の処理で確かめていて、その処理から ML-DSA・SLH-DSA を呼べないためです（`provider signature not supported` と出ます）。

代わりに、トークンを取り出して `openssl cms -verify` で確かめます。署名、証明書チェーン、タイムスタンプ用の証明書であること（EKU）を確かめられます。

```sh
# 応答の中身を見る（状態・ポリシー・通番・時刻・nonce・TSA 名）
openssl ts -reply -in ml-dsa-65.tsr -text
# トークンを取り出して、署名と証明書を確かめる
openssl ts -reply -in ml-dsa-65.tsr -token_out -out token.der
openssl cms -verify -inform DER -in token.der -binary \
  -CAfile pki/mldsa-root.pem -certfile pki/mldsa-inter.pem -purpose timestampsign -out /dev/null
```

失効も確かめるときは、CRL を PEM にして CA の証明書と同じファイルに入れ、`-crl_check` を付けます（`openssl cms` には `-CRLfile` がありません）。

```sh
cat pki/revocation-root.pem > ca+crl.pem
openssl crl -inform DER -in pki/revocation-root.crl >> ca+crl.pem
openssl ts -reply -in revocation-revoked.tsr -token_out -out token.der
openssl cms -verify -inform DER -in token.der -binary -CAfile ca+crl.pem -crl_check \
  -purpose timestampsign -out /dev/null     # → certificate revoked
```

`cms -verify` では、要求との対応（messageImprint・nonce）と、データのハッシュとの照合はしません。これらは `pqctsa verify` か Bouncy Castle で確かめてください。

## Bouncy Castle 1.87 で確かめる

`scripts/interop-bc.sh` を一度動かすと、Bouncy Castle の jar が `target/bc` に置かれます。そのあと `scripts/check-samples.sh` を実行すると、`TimeStampResponse.validate`（要求との対応）、署名、証明書を Bouncy Castle で確かめます。この確かめ方では失効は見ないので、`revocation-revoked` も成功と出ます。

## 2026年12月13日の結果

| 道具 | 結果 |
| --- | --- |
| pqctsa | 7 件とも期待どおり（`revocation-revoked` は失効を検出して失敗） |
| OpenSSL 3.5.5 の `cms -verify` | ML-DSA・SLH-DSA の 5 件は成功。`revocation-revoked` は `certificate revoked`（失効を検出）。コンポジットは未対応 |
| OpenSSL 3.5.5 の `ts -verify` | すべて失敗（上の理由による） |
| Bouncy Castle 1.87 | 7 件とも成功（失効は見ない） |
