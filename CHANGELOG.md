# 変更の記録

## 0.2.0（2026年12月26日）

状態のある署名（HSS/LMS・XMSS）を加えた版です。実証用です。

### 0.1.0 から上げるときに気をつけること

- 通番の状態ファイル（`[serial]` の `state_file`）の形が変わった。0.1.0 で作った状態ファイルは読めない（「採番の状態ファイルの形が違います」）。状態ファイルを別の場所に移し、世代を 1 つ上げて `serial-init` し直す（`docs/manual.md`）
- 検証が厳しくなった。証明書・CRL の署名方式の parameters、keyUsage（役割ごとに認める用途だけ）、CA の証明書の keyUsage の有無を確かめるので、0.1.0 で合格した証明書のチェーンが不合格になることがある（下の「レビュー（2026年12月25日）の指摘の修正」と「再レビュー」）

### 変わったこと

- HSS/LMS（RFC 8554・RFC 9708・RFC 9802）での発行と検証（`lms` 機能）
  - 鍵ファイル（`lms-keygen`、状態ファイル `lms_state`）と、PKCS#11 の `CKM_HSS` の HSM の鍵（`hsm-keygen --lms-levels`。疑似 HSM `pqhsm` も対応）
  - Bouncy Castle 1.87 との相互運用の確認（`scripts/interop-bc-lms.sh`）
- XMSS・XMSS^MT（RFC 8391・SP 800-208・RFC 9802）の検証（機能の指定は要らない）と発行（`xmss` 機能。試験と評価のため）
  - トークンと証明書の XMSS の署名を検証する
  - 鍵ファイル（`xmss-keygen`、状態ファイル `xmss_state`）と、PKCS#11 の `CKM_XMSS`・`CKM_XMSSMT` の HSM の鍵（`hsm-keygen --xmss-param`。疑似 HSM `pqhsm` も対応）で発行する
  - Bouncy Castle 1.87 との双方向の確認（`scripts/interop-bc-xmss.sh`）。BC 1.87 の n = 24 の組は SP 800-208 と違う
  - 規格で決まっていないこと・確かめていないこと・制約は `docs/xmss-design.md` 7 章
  - 状態ファイルの仕組みを HSS/LMS と共通にした（`src/hbs_state.rs`）
- 状態のある署名（HSS/LMS・XMSS）の品質の確認（2026年12月24日）による修正
  - 状態ファイルを、2 つの枠をその場で書き換える形にした（Windows で停電のときに予約が前の値に戻るのを防ぐ）。開発の途中の形の状態ファイルは読めない（0.1.0 には HSS/LMS・XMSS がないので、公開した版で作ったものはない）
  - 通番の状態ファイルも同じ形にした（`src/slot_file.rs` を共通に使う）。それより前に作った通番の状態ファイルは読めないので、世代を 1 つ上げて `serial-init` し直す
  - 鍵を作る前に秘密鍵と状態ファイルがまだないことを確かめ、秘密鍵を書けなければ状態ファイルを消す
  - 同じ鍵ファイルを 2 つのポリシーで使う設定を拒否する
  - 疑似 HSM `pqhsm` は、1 つのトークンを 1 つのプロセスだけが使えるようにした（`token.lock`）
  - `lms`・`xmss` の公開の関数の誤りを `pqctsa::Error`（種類付き）にした
  - XMSS の発行から検証までの通しの試験、`xmss-keygen`・`hsm-keygen --xmss-param` の試験、ファジングの対象 `hbs` を加えた
- レビュー（2026年12月25日）の指摘の修正
  - 状態ファイル（通番・HSS/LMS・XMSS）の片方の枠しか読めないときは、読める枠の値に 1 回分の予約の幅を足した値から続ける。以前は前の値から続けていたので、書き終えて番号を使ったあとで新しい枠が読めなくなると、同じ番号を二度使いえた。枠に予約の幅（`step`）を書く（以前の枠は読める）
  - 検証：HSS/LMS の digestAlgorithm は木のハッシュ（SHA-256）だけを受け入れる（RFC 9708 5 章）。SHA-2 の digestAlgorithm の parameters は NULL も受け入れる（RFC 5754 2 章）
  - 検証：証明書の公開鍵・証明書と CRL の署名方式の parameters が省略であること、証明書の署名方式が内外で同じであること、keyUsage に暗号化・鍵共有の用途がないこと、TSA の証明書の keyUsage に digitalSignature か nonRepudiation があることを確かめる
  - Docker のイメージを作れなかった（ワークスペースの `p11-hss` をイメージに入れていなかった）のを直し、CI で Docker のビルドを確かめる
  - 見本：すべての見本で 1 つの通番の状態を共有し、通番が重ならないようにした。作るときは別のフォルダに作って、そろったことを確かめてから入れ替える。`cases.tsv` に失敗・拒否の理由（`reason`）の列を足した
  - `check-samples.sh`：pqctsa を必要な機能で作り直して使う。不合格は終了コード 3 と理由で確かめる。一覧が指すファイルがなければ失敗とする。Bouncy Castle を動かす準備の失敗を失敗とする。結果の表で日本語を途中で切らない
  - Bouncy Castle のクラスパスの作り方を共通にし、Windows では `/c/...` の形のパスを Java が読める形に直す（`scripts/bc-classpath.sh`）
  - `HssTrees`・`XmssTrees`（番号を外から受け取る低い水準の部品）と、上の層の署名を保存しないこと（SP 800-208 8.1 節との違い）を文書に書いた
  - 状態ファイルの片方の枠しか読めないときは、注意を表示する（ディスクの故障などに気づけるように）
  - README の制約の節に上の層の署名のことを足し、マニュアルの「困ったとき」に鍵ファイルの状態ファイルの誤り（壊れている、別の鍵のもの）を足した
- 再レビュー（2026年12月25日）の指摘の修正
  - 状態ファイル：予約の幅（`step`）を書いていない以前の形の枠しか読めないときは、起動しない。以前は今の予約数を足して続けていたので、予約数の設定を小さくしていると、使った番号に戻りえた
  - 検証：keyUsage は役割ごとに認める用途だけを受け入れる（TSA は digitalSignature・nonRepudiation・cRLSign、CA はこれに keyCertSign）。TSA の証明書の keyCertSign を拒否する。CA の証明書に keyUsage がなければ拒否する（RFC 5280 4.2.1.3）
  - `make-samples.sh`：入れ替えのときに前の見本を退避し、新しい見本を置けなければ戻す。自分で置いたファイル（`pki/root.crl` など）を消さない
  - `check-samples.sh`：一覧が 0 件・名前の重なり・`expected.json` との食い違いを失敗とし、pqctsa で確かめた件数が一覧と合うことを確かめる。`BC_DIR` を指定したのに jar や Java が足りなければ失敗とする
  - `make-samples.sh`・`check-samples.sh`：実行ファイルの場所を cargo の出力から取る（`scripts/cargo-exe.sh`）。`CARGO_TARGET_DIR` などで出力先を変えていても動く
- 最終確認（2026年12月25日。重い指摘は 0 件）の軽い指摘の修正
  - 予約の幅を確かめられない状態ファイルの誤りの文を、作ってから一度も使っていない状態ファイルにも合う言い方にした（動きは同じ）
  - 証明書のチェーンの確認のコメントを、CA の keyUsage が必須であることに合わせた
- 文書：CRYPTREC 暗号リストの改定（2026年12月25日、CRYPTREC LS-0001-2026）に合わせて、「改定案」としていた書き方を確定したリストに直した（掲載の中身は改定案と同じ）
- CI：Linux の clippy が止まっていたのを直した。HSS の残りの回数を u64 にする変換（`src/hsm.rs`・`pqhsm/src/lib.rs`）が、CK_ULONG が u64 の Linux では同じ型の変換になり、警告になっていた（動きは同じ）
- HSS/LMS・XMSS の発行と起動の時間を測る `examples/latency_hbs.rs` を足し、結果を `docs/performance-2026-12.md` に書いた
- `examples/token_size.rs` で HSS/LMS・XMSS の応答の大きさも測れるようにし、結果を `docs/token-size-2026-12.md` と README の「署名方式ごとの時間と大きさ」の表に足した
- HSS/LMS・XMSS を加えたことを、README の冒頭と試験の命令、マニュアル（ビルド、付属の道具と見本）、開発の準備の文書、説明の文書（`docs/explanation-2026-12.md`）に反映した
- Docker の版には HSS/LMS・XMSS を入れていないこと（HSS/LMS は検証もできない）と、その理由を `docs/docker.md` に書いた
- 暗号アジリティの考察（`docs/crypto-agility-2026-12.md`）に、HSS/LMS・XMSS の事実と、それを足してみて分かったこと（「実例」の節）を足した
- ファジング：状態のある署名の解析（対象 `hbs`）を 24 時間動かした（入力約 610 万、クラッシュなし。`docs/fuzzing.md`）
- CI：actions/checkout を v4 から v7 に上げた（v4 は Node.js 20 で動き、GitHub が廃止を予告している。v7 は Node.js 24。v7 の互換性のない変更は pull_request_target・workflow_run だけに関わり、この CI は使っていない）

## 0.1.0（2026年12月21日）

最初の公開の版です。実証用です。2026年12月23日に、文書の CRYPTREC 暗号リストの改定案の日付と用語を直した。

- RFC 3161（RFC 5816 による更新を含む）のタイムスタンプを、ML-DSA（FIPS 204）、SLH-DSA（FIPS 205）、コンポジット ML-DSA（RFC 10073・10082）で発行・検証する
- `openssl ts` に合わせたコマンド（`query`・`reply`・`verify`・`certs`）と、HTTP での受け付け（`serve`）
- 証明書と CRL の配布（`[publish]`）、CRL による失効の確認
- PKCS#11 3.2 の HSM の鍵での署名（試験用の疑似 HSM `pqhsm` を含む）
- 暗号の構成の一覧（CBOM、CycloneDX 1.6）
- OpenSSL 3.5、Bouncy Castle 1.87 などとの相互運用の確認と、見本のデータ（`samples/`）
