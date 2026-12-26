# コンポジット署名（RFC 10073）の設計

コンポジット ML-DSA の部品（M′、鍵と署名の連結と分割、成分の鍵の検査、署名と検証）の設計。使える実装がないため自前で実装する。
タイムスタンプの発行（ポリシー、証明書、HSM の鍵）は 10 章にある。

## 1. 方針

- 自前で書くのは「組み合わせ」の部分だけにする。
  - M′ の組み立て（RFC 10073 2.2 節、3.2 節 手順2）
  - 鍵と署名の連結と分割（4 章）
  - 成分の鍵の読み込みと検査（4 章の符号化規則）
  - 成分の署名・検証の呼び出し（3.2 節、3.3 節）
- 暗号の計算は自前で書かない。
  - ML-DSA：AWS-LC（`mldsa-lc` クレート）。aws-lc-rs 1.19 の安全な API は context を指定できず、AWS-LC の FIPS 版 4.x の EVP も context を無視するため、μ = SHAKE256(SHAKE256(pk, 64) ‖ 0 ‖ |ctx| ‖ ctx ‖ M′, 64)（FIPS 204 の external μ）を AWS-LC の SHAKE256 で作り、AWS-LC に μ を署名・検証させる。試験では RustCrypto の `ml-dsa` と突き合わせる。
  - RSA、ECDSA、Ed25519、ハッシュ、乱数：aws-lc-rs。
- 使える実装が出たら（AWS-LC の context 対応、HSM の対応など）、同じ試験に通るのを確かめて移る。そのため、成分の呼び出しは `trad` と `mldsa` の小さな関数に閉じ込め、差し替えやすくしておく。

## 2. 対応するアルゴリズム

RFC 10073 6 章の 18 種のうち、aws-lc-rs で成分を扱える 15 種に対応する。

| OID | 名前 | PH | ML-DSA | 古典成分 |
|---|---|---|---|---|
| .37 | MLDSA44-RSA2048-PSS-SHA256 | SHA-256 | 44 | RSA-PSS 2048（SHA-256、MGF1-SHA-256、salt 32） |
| .38 | MLDSA44-RSA2048-PKCS15-SHA256 | SHA-256 | 44 | RSA PKCS#1 v1.5 2048（SHA-256） |
| .39 | MLDSA44-Ed25519-SHA512 | SHA-512 | 44 | Ed25519 |
| .40 | MLDSA44-ECDSA-P256-SHA256 | SHA-256 | 44 | ECDSA P-256（SHA-256） |
| .41 | MLDSA65-RSA3072-PSS-SHA512 | SHA-512 | 65 | RSA-PSS 3072（SHA-256、salt 32） |
| .42 | MLDSA65-RSA3072-PKCS15-SHA512 | SHA-512 | 65 | RSA PKCS#1 v1.5 3072（SHA-256） |
| .43 | MLDSA65-RSA4096-PSS-SHA512 | SHA-512 | 65 | RSA-PSS 4096（SHA-384、salt 48） |
| .44 | MLDSA65-RSA4096-PKCS15-SHA512 | SHA-512 | 65 | RSA PKCS#1 v1.5 4096（SHA-384） |
| .45 | MLDSA65-ECDSA-P256-SHA512 | SHA-512 | 65 | ECDSA P-256（SHA-256） |
| .46 | MLDSA65-ECDSA-P384-SHA512 | SHA-512 | 65 | ECDSA P-384（SHA-384） |
| .48 | MLDSA65-Ed25519-SHA512 | SHA-512 | 65 | Ed25519 |
| .49 | MLDSA87-ECDSA-P384-SHA512 | SHA-512 | 87 | ECDSA P-384（SHA-384） |
| .52 | MLDSA87-RSA3072-PSS-SHA512 | SHA-512 | 87 | RSA-PSS 3072（SHA-256、salt 32） |
| .53 | MLDSA87-RSA4096-PSS-SHA512 | SHA-512 | 87 | RSA-PSS 4096（SHA-384、salt 48） |
| .54 | MLDSA87-ECDSA-P521-SHA512 | SHA-512 | 87 | ECDSA P-521（SHA-512） |

対応しない 3 種（.47 brainpoolP256r1、.50 brainpoolP384r1、.51 Ed448）は、aws-lc-rs に成分がない。OID は認識し、署名も検証も「未対応」というエラーを返す（「署名が不正」とは区別する）。

- PH（名前の末尾）と古典成分の内部ハッシュは別物で、取り違えやすい。表は RFC 10073 6 章と 6.1 節の表2・表3 に合わせ、試験データで確かめる。
- aws-lc-rs の RSA-PSS は salt 長がハッシュ長と同じ（SHA-256 で 32、SHA-384 で 48）で、6.1 節の値と一致する。
- TSA が実際に使う候補は、RFC 10073 10.4 節の推奨にある .45（MLDSA65-ECDSA-P256-SHA512）、.41（RSA が要る場合）、.49（レベル5）である。本番のポリシーを決めるときに絞る。

## 3. 処理

### 3.1 M′ の組み立て

```
M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)
Prefix = "CompositeAlgorithmSignatures2025"（ASCII、32 バイト）
```

- len(ctx) は 1 バイト。ctx が 255 バイトを超えたら、署名も検証もエラーにする（3.2 節・3.3 節の手順1）。
- Label は ASCII のバイト列。brainpool の Label は「BP256」「BP384」で、名前（brainpoolP256r1）と違う点に注意する。

### 3.2 署名

1. ctx の長さを検査する。
2. M′ を組み立てる。
3. 秘密鍵は読み込むときに分割と検査をすませておく（4 章）。
4. `mldsaSig = ML-DSA.Sign(seed から作った鍵, M′, ctx = Label)`。乱数つき（hedged）の署名で、乱数は aws-lc-rs の DRBG から取る。
5. `tradSig = Trad.Sign(tradSK, M′)`。
6. どちらかが失敗したら全体をエラーにし、片方だけの署名は返さない。
7. `mldsaSig ‖ tradSig` を返す。
8. 署名したら、自分の公開鍵で検証し直してから返す（故障やメモリ化けで誤った署名を出さないため）。

### 3.3 検証

1. ctx の長さを検査する（超えたらエラー）。
2. 公開鍵を分割する。ML-DSA 部の長さ（1312/1952/2592）より短い公開鍵は不正にする。
3. 署名を分割する。ML-DSA 部の長さ（2420/3309/4627）以下の署名は不正にする（古典成分が空になるため）。
4. 古典成分の公開鍵と署名の形を検査する（4.2 節）。
5. M′ を組み立てる。
6. ML-DSA 部を ctx = Label で検証し、古典成分を M′ で検証する。両方とも通ったときだけ有効にする（AND）。
7. 失敗の理由（どちらの成分か、形の誤りか）は外に出さず、「署名が不正」の一つにまとめる。試験ではまとめた結果だけを見る。

## 4. 鍵と署名の形の検査

RFC 10073 4 章は「分割では形を検査せず、成分の実装に任せる」としている。この実装では、成分の実装に渡す前に次を検査する。受け入れる形を狭くすることで、成分の実装の解釈の違い（DER の甘さなど）に頼らないようにする。

### 4.1 秘密鍵（署名用）

- 全体：`OneAsymmetricKey`（RFC 5958）。version は 0、algorithm は対応するコンポジット OID で parameters は absent、privateKey は `seed(32) ‖ tradSK`。attributes と publicKey があれば拒否する。生の `seed ‖ tradSK` も読めるようにする（試験データ用）。
- ML-DSA：先頭 32 バイトの seed。ここから公開鍵を作る。
- RSA：`RSAPrivateKey`（version 0、otherPrimeInfos なし）。DER として厳密に読み、法の長さがアルゴリズムの値（2048/3072/4096）と一致することと、公開指数が 65537 であることを確かめる（6 章は 65537 だけを受け入れてよいとしている。自分で作る鍵は 65537 にする）。
- ECDSA：`ECPrivateKey`（RFC 5915）。version 1、parameters は曲線の OID で、アルゴリズムの曲線と一致すること、publicKey はないこと。privateKey の長さは曲線の大きさ（32/48/66）と一致すること。
- Ed25519：生の 32 バイト。
- 読み込んだら、成分ごとに公開鍵を作って `mldsaPK ‖ tradPK` を組み立てる。証明書と組み合わせるときは、証明書の公開鍵とバイト単位で一致することを確かめる（TSA の起動時の検査と同じ）。

### 4.2 公開鍵と署名（検証用）

- ML-DSA：長さが表1 の値と一致すること。
- RSA：公開鍵は `RSAPublicKey` として厳密に読み、法の長さがアルゴリズムの値と一致すること。署名の長さは法の長さと一致すること。
- ECDSA：公開鍵は `0x04 ‖ X ‖ Y` で長さが曲線の値（65/97/133）と一致すること。署名は `Ecdsa-Sig-Value` の DER（DER の厳密さは aws-lc-rs の検証に任せる）。
- Ed25519：公開鍵は 32 バイト、署名は 64 バイト。

### 4.3 X.509 での扱い

- SubjectPublicKeyInfo：algorithm はコンポジット OID で parameters は absent、subjectPublicKey は `mldsaPK ‖ tradPK`。
- 証明書の署名：signatureAlgorithm の OID と parameters absent を確かめ、TBSCertificate の DER を M、ctx を空として検証する。

## 5. 秘密鍵の扱い

- seed と古典成分の秘密鍵のバイト列は `Zeroizing` に入れ、使い終わったら消す。ML-DSA の seed は AWS-LC に直接渡し、写しを作らない（AWS-LC の鍵は EVP_PKEY_free で消される）。
- 秘密鍵はファイルに書かない。エラーメッセージに鍵や署名のバイト列を入れない。
- 秘密鍵は、鍵ファイル（OneAsymmetricKey）か HSM に置く（10.2 節）。RFC 10073 3.1.1 節は、成分の鍵を別々のモジュールに置くことを認めている。

## 6. 鍵の生成

部品の試験は RFC 10073 付録E の鍵で行う。鍵の生成は、成分の鍵を両方とも新しく作る（3.1 節、9.3 節：成分の鍵の使い回しの禁止。10.3 節）。

## 7. 試験

| 区分 | 内容 |
|---|---|
| 既知解（付録D） | M′ の2つの例（ctx なし、ctx あり）がバイト単位で一致する |
| 既知解（付録E） | 対応する 15 種について：`s`（ctx 空）と `sWithContext` の検証、`sk` から作った公開鍵が `pk` と一致、`sk` で署名して `pk` で検証、`sk_pkcs8` の読み込み、自己署名証明書 `x5c` の署名の検証 |
| 既知解（付録E、素の ML-DSA） | id-ML-DSA-44/65/87 の `s` と `sWithContext` が RustCrypto の ml-dsa で検証でき、seed から作った公開鍵が `pk` と一致する（ML-DSA 部の土台の確認） |
| 未対応 | brainpool・Ed448 の 3 種は「未対応」のエラーになり、「有効」にも「不正」にもならない |
| 負の試験 | ctx が 256 バイト、ctx 違い、メッセージ改変、ML-DSA 部だけ改変、古典成分だけ改変、署名の切り詰め（ML-DSA 部の長さちょうど、それ未満）、末尾に1バイト追加、別のアルゴリズムの OID で検証、公開鍵の長さ違い、公開鍵の取り違え |
| 秘密鍵の負の試験 | seed が短い、RSA の法の長さ違い、ECDSA の曲線違い・publicKey あり、Ed25519 の長さ違い、PKCS#8 の OID 違い・parameters あり、公開鍵と一致しない秘密鍵 |
| 性質 | ML-DSA 部は ctx 空の素の ML-DSA として検証に失敗し、ctx = Label でだけ通る（9.2.3 節の非分離性）。ML-DSA 部は乱数つきで、同じ入力でも毎回違う署名になる |
| 表の整合 | OID が .37〜.54 で重複しない、Label が重複しない、Label が名前と対応する |
| 突き合わせ | Rust で作った署名を、別の実装（OpenSSL 3.5.4 を部品にしたもの。このリポジトリには含まれていない）で検証する（`scripts/interop-composite.sh`） |

試験データは RFC 10073 付録E を `testdata/rfc/rfc10073-testvectors.json` に置く（RFC の本文から写したもの。別の実装でも全件合格した）。

## 8. 使う側で選ぶこと

- TSA のポリシーで使うコンポジットのアルゴリズム（候補は 2 章の末尾）。実装は対応する 15 種すべてを設定できる。
- 本物の HSM での鍵の持ち方（方式1・方式2）。疑似 HSM では両方を作って確かめた（docs/hsm-design.md、docs/pqhsm-design.md）。

## 9. 結果

- `cargo test --test composite_vectors`：12 件すべて合格（付録D、付録E の 15 種と素の ML-DSA 3 種、未対応 3 種、負の試験、性質）。
- `scripts/interop-composite.sh`：Rust で作った 15 種の署名（ctx 空・ctx あり）を、別の実装（OpenSSL 3.5.4 を部品にしたもの）がすべて検証し、ctx 違いと古典成分の改変は拒否した。
- 試験が誤りを見つけられるかを、実装をわざと壊して確かめた（7 通り）。ML-DSA の ctx を空にする（署名側・検証側）、AND を OR にする、ECPrivateKey の publicKey を許す、len(ctx) を落とす、RSA の鍵長の検査を外す、の 6 通りは試験が失敗した。「古典成分が空の署名を許す」は、古典成分の検証でも同じく拒否されるため結果が変わらない（二重の検査の片方）。

## 10. タイムスタンプの発行

### 10.1 CMS での署名（RFC 10082）

- SignerInfo の signatureAlgorithm はコンポジットの OID（parameters なし）。digestAlgorithm はそのコンポジットの PH と同じにする
  （MLDSA44 の組は SHA-256、ほかは SHA-512。RFC 10082 の MUST）。SignedData の digestAlgorithms にも同じものを入れる。
- 署名対象は、ML-DSA・SLH-DSA と同じく、署名属性の DER（タグを SET の 0x31 にしたもの）。ctx は空（RFC 10082 の規定）。
  ハッシュは2段になる：messageDigest 属性＝PH(TSTInfo)、コンポジットの中で PH(M)。
- 署名属性は ML-DSA・SLH-DSA と同じ（contentType、messageDigest、signingCertificateV2、CMSAlgorithmProtection）。
  CMSAlgorithmProtection は RFC 10082 の SHOULD で、signatureAlgorithm が署名の外にある CMS では、コンポジットの取り違えを検出する。
- 検証では、digestAlgorithm が PH と違えば拒否する（コンポジットだけ。RFC 10082 の MUST）。
- 署名後の自己検証は、2つの成分の両方を検証する（composite.rs の `sign` と、HSM の方式2の署名器が行う）。

### 10.2 設定

- `algorithm` に RFC 10073 の名前（例 `MLDSA65-ECDSA-P256-SHA512`、大文字小文字は区別しない）を書く。対応する 15 種だけを受け付ける。
- 鍵は次のどれか。
  - `key`：OneAsymmetricKey（RFC 10073 5.1 節）のファイル。**試験用**（本番では HSM を使う）。
  - `hsm_key`：HSM の鍵のラベル。`hsm_composite = "pair"`（既定）は方式1（ML-DSA と古典暗号の2つの標準の鍵）、
    `"native"` は方式2（CKM_COMP_SIG の1つの鍵。自作の疑似 HSM だけ）。
- 起動時に、鍵から導いた公開鍵が TSA 証明書の公開鍵と一致することを確かめる（ML-DSA・SLH-DSA と同じ検査）。

### 10.3 鍵の生成

- `CompositeSigningKey::generate`：ML-DSA の seed（32 バイト）と古典成分の鍵を、そのたびに新しく作る（RFC 10073 3.1 節。使い回さない）。
  乱数は aws-lc-rs。作った鍵は `from_bytes` に通し（形の検査と試しの署名）、OneAsymmetricKey にも書き出せる（`to_pkcs8_der`）。
- 自作の疑似 HSM（pqhsm）の方式2の鍵の生成も、この関数を使う（実装を1つにする）。

### 10.4 試験用の TSA 証明書

- OpenSSL 3.5 はコンポジットの公開鍵を読めないため、証明書は Rust で発行する（`examples/composite_tsa_cert.rs`）。
  試験用の中間 CA（ML-DSA-87）の鍵で、ML-DSA の TSA 証明書と同じ拡張（basicConstraints、keyUsage、EKU timeStamping（クリティカル）、
  SKI、AKI）を付ける。
- `scripts/make-test-composite.sh`：`testdata/pki/composite/` に、3 種（MLDSA44-RSA2048-PSS-SHA256（PH が SHA-256 の例）、
  MLDSA65-ECDSA-P256-SHA512、MLDSA87-ECDSA-P384-SHA512）の鍵と証明書を作る。HSM で作った鍵には、公開鍵（SPKI）を渡して発行する。
- 発行した証明書のチェーンは `openssl verify` で確かめる（署名は ML-DSA-87 なので OpenSSL で検証できる）。

### 10.5 試験

- 発行と検証（`tests/issue.rs`）：3 種で発行し、pqctsa の検証に合格すること。digestAlgorithm の取り違え、CMSAlgorithmProtection の
  取り違え、成分の署名の改ざん、別のコンポジットの証明書は拒否されること。
- RFC 10082 付録B の例（`testdata/rfc/rfc10082-example.cms.pem`）の署名を、RFC 10073 付録E の証明書で検証できること
  （署名属性の取り出し方と M の作り方が RFC と同じであることの確認）。
- 相互運用：発行したトークンを別の実装（RFC 10082 の検証。このリポジトリには含まれていない）で検証する。
  OpenSSL 3.5 はコンポジットに対応していないので検証できない（確かめて記録する）。
- HSM：方式1・方式2の鍵でトークンを発行し、検証する（`scripts/hsm-e2e.sh`。方式2は自作の疑似 HSM だけ）。

### 10.6 結果

- 試験用のコンポジット TSA 証明書を 3 種で作った。OpenSSL 3.5.5 の `pkeyutl -verify -rawin` で証明書の署名（ML-DSA-87）を
  検証でき、改ざんしたものは拒否された。`openssl verify` はコンポジットの公開鍵を読めず使えない（`X509_PUBKEY_get0:decode error`）。
- `tests/composite_issue.rs`（6 件）：3 種の発行と検証（certReq の有無）、成分の署名の改ざん・成分だけの署名・signatureAlgorithm の
  すり替え・digestAlgorithm が PH と違うもの（正しく署名し直したもの）の拒否、設定の誤りの拒否、RFC 10082 付録B の例の検証に合格。
- 変異の確認：PH の検査を外す、digestAlgorithm を常に SHA-512 にする、発行と検証の両方で ctx を空でなくする、の 3 つとも試験で検出された
  （3 つめは RFC 10082 付録B の例の検証が検出する。発行と検証を同じ実装で揃えて間違えても見つけられる）。
- 相互運用：発行したトークン 3 件を別の実装（RFC 10082 の検証）で検証でき、属性の改ざんと ctx の違いは拒否された。
  OpenSSL 3.5.5 の `ts -verify`・`cms -verify` は検証できない（公開鍵を読めない）。
- HSM：Kryoptic（方式1）と pqhsm（方式1・方式2）の鍵で発行し、検証できた（`tests/hsm_pkcs11.rs` の
  `composite_tokens_from_hsm_keys`、`scripts/hsm-e2e.sh`）。方式を取り違えた設定では起動しない。
- トークンの大きさ（証明書と中間 CA の証明書を含む）：MLDSA44-RSA2048-PSS 約 17.5 KB、MLDSA65-ECDSA-P256 約 18.7 KB、
  MLDSA87-ECDSA-P384 約 20.7 KB。

### 10.7 Bouncy Castle との相互運用（2026年12月、BC 1.87、Java 17）

`scripts/interop-bc.sh`（Java の部分は `scripts/bc-interop/BcInterop.java`）。BC の jar は Maven Central から取り、SHA-1 を照合する。

- RFC 10073 付録E：BC 1.87 は 18 種すべての自己署名証明書、署名、ctx 付きの署名を検証でき、公開鍵の符号化も付録E と一致した
  （OID は 1.3.6.1.5.5.7.6.37〜54。BC は最終版に対応している）。
- pqctsa → BC：pqctsa が発行した 3 種のトークンを BC で検証できた（`TimeStampResponse.validate` による要求との対応、
  `TimeStampToken.validate` による署名と ESSCertIDv2、PKIX の証明書チェーン、EKU）。署名値の 1 ビットの改ざんは拒否された。
- BC → pqctsa：BC で作ったコンポジットの鍵（OneAsymmetricKey v1、`seed ‖ tradSK`、publicKey なし）と、BC で発行した TSA 証明書を、
  pqctsa の鍵ファイルと証明書としてそのまま使えた（起動時の検査にも合格）。そのトークンを BC で検証できた。
- BC が TSA（`TimeStampTokenGenerator`）として発行したトークンを pqctsa で検証できた。BC も digestAlgorithm を PH に合わせ
  （MLDSA44 の組は SHA-256）、CMSAlgorithmProtection を付ける。
- 合計 66 項目（コンポジットだけを確かめた段階の数）の確認がすべて PASS（付録E 18、トークンの検証 6 件 × 8）、BC のトークン 3 件を pqctsa で検証。
- 同じスクリプトを ML-DSA・SLH-DSA にも広げた（ML-DSA-44/65/87、SLH-DSA-SHA2-128s。BC で作った鍵と、BC で作った要求も
  使う）。SignerInfo の digestAlgorithm・signatureAlgorithm の差し替えも BC が拒否することを確かめた。合計 138 項目（この段階の数。その後に足した確認を含む、今の `scripts/interop-bc.sh` は 218 項目）がすべて PASS、
  BC のトークン 5 件を pqctsa で検証。
- BC が拒否の理由に使った RFC 9882 3.3 節のハッシュの制限を、pqctsa の検証にも入れた（`Algorithm::min_digest_len`）。ML-DSA は
  パラメータセットの強さ λ に対し 2λ ビット以上の出力（44：256、65：384、87：512 ビット）、SLH-DSA は木のハッシュの 2 倍以上
  （RFC 9814 4 章の MUST）。コンポジットは従来どおり PH との一致。digestAlgorithm・messageDigest・CMSAlgorithmProtection を
  揃えて署名し直した、署名としては正しいトークンで確かめた（`tests/digest_strength.rs`）。
