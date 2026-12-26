# 自作の疑似 HSM（pqhsm）の設計

pqctsa の試験で使う、試験用の PKCS#11 3.2 モジュール。本物の HSM がなくても試せるよう、Kryoptic と並ぶ
2つめの疑似 HSM として作る。TSA からは `[hsm] module` を差し替えるだけで切り替わる（docs/hsm-design.md）。

**本番には使わない。** 鍵の保護はファイルの暗号化だけで、耐タンパ性も FIPS 140-3 の認証もない。

## 1. 目的と範囲

- Kryoptic と同じ試験（`tests/hsm_pkcs11.rs`、`scripts/hsm-e2e.sh`）が通る、PKCS#11 3.2 のモジュールを作る。
  TSA が「特定の製品に依存せず、標準の機構だけで動く」ことを、2つの実装で確かめるため。
- Kryoptic にない機能として、**コンポジット ML-DSA を1つの鍵として HSM の中で扱う方式（方式2）** を試す。
  PKCS#11 v3.3 の作業中の案（CKK_COMP_SIG、CKM_COMP_SIG）にならう。
- 状態のある署名（HSS/LMS の `CKM_HSS`、XMSS・XMSS^MT の `CKM_XMSS`・`CKM_XMSSMT`）を、HSM が状態を持つ形で試す（5.1 節）。
  これらを Kryoptic で試したことはない。
- Windows でも Linux でも動かす（Kryoptic は Linux だけ）。Windows の `cargo test` で HSM の試験も流せるようにする。

範囲外：複数のスロット、セッションオブジェクト、鍵の取り出し・ラップ、検証（C_Verify）、暗号化、
多段の署名以外のメッセージ API、SO による利用者 PIN の再設定以外の PIN の管理。

## 2. 構成

- 同じリポジトリの別クレート `pqhsm/`（cdylib。`libpqhsm.so` / `pqhsm.dll`）。ワークスペースにする。
- 暗号の計算は自前で書かない。ML-DSA は RustCrypto の `ml-dsa`（context とヘッジの指定のため）、SLH-DSA は
  RustCrypto の `slh-dsa`、RSA・ECDSA・Ed25519・AES-GCM・PBKDF2 は aws-lc-rs、コンポジットは pqctsa の
  `composite.rs`（RFC 10073 の試験データに合格済み）、HSS/LMS は pqctsa の `lms`（中は RustCrypto の `lms-signature`）、
  XMSS は pqctsa の `xmss`（自分で書いたもの）を使う。
- PKCS#11 の型と定数は `cryptoki-sys`（TSA 側の cryptoki と同じ定義）を使う。
- 関数表は v2.40 の形（`C_GetFunctionList`）で出す。3.2 の機構と引数（CKM_ML_DSA と CK_SIGN_ADDITIONAL_CONTEXT など）は
  C_SignInit の引数として受け取るので、関数表の版によらず使える。C_GetInterface は出さない（呼び出し側は v2 の表に戻る）。

## 3. トークンと保存

- スロットは1つ（ID 0）。トークンの状態は、環境変数 `PQHSM_DIR` のフォルダの `token.json` に保存する。
  なければ未初期化のトークンとして見せる。書き込みは一時ファイルへ書いてから置き換える。
- C_Initialize で `PQHSM_DIR/token.lock` を排他でロックし、C_Finalize まで持つ。1 つのトークンを使えるのは 1 つのプロセスだけ
  （ほかのプロセスが使っていれば C_Initialize が CKR_DEVICE_ERROR を返す）。トークンは C_Initialize で読み込み、保存のたびに
  ファイル全体を書き直すので、2 つのプロセスが同じトークンを使うと、片方の保存がもう片方の HSS・XMSS の番号を古い値に戻し、
  同じ番号を二度使いうる。それを防ぐ（2026年12月24日の品質の確認で見つけて直した）。
- 制約：保存は一時ファイルへ書いて名前を付け替える形のまま。Windows では、停電で付け替えが失われると、HSS・XMSS の番号が
  前の値に戻りうる（pqctsa の鍵ファイルの状態ファイルは直したが、疑似 HSM は試験用なので直していない。本物の HSM は自分で守る）。
- C_InitToken：SO PIN とラベルでトークンを作り直す（既存の鍵はすべて消える）。初期化済みなら、SO PIN が一致するときだけ許す。
  このとき、鍵を暗号化する **トークン鍵**（AES-256、乱数）を作る。
- C_InitPIN（SO でログイン中）：利用者 PIN を設定する（ロックも解く）。トークン鍵は変わらないので、作った鍵はそのまま使える。
  C_SetPIN は、ログイン中の利用者または SO の PIN を変える。
- PIN は PBKDF2-HMAC-SHA256（ソルト 16 バイト、20 万回）で検証値と KEK を作る。PIN そのものは保存しない。
  トークン鍵は、SO の KEK と利用者の KEK のそれぞれで AES-256-GCM で包んで保存する。
  SO はトークン鍵を持てるが、秘密鍵のオブジェクトは利用者でログインしたときだけ見え、使える（SO は署名できない）。
- 秘密鍵は、トークン鍵で AES-256-GCM で暗号化して保存する（付加データにオブジェクトの ID を入れ、入れ替えを防ぐ）。
  平文の秘密鍵は署名のときだけ作り、使い終わったら消す（zeroize）。
- ログアウト、C_Finalize、最後のセッションを閉じたときに、メモリ上のトークン鍵を消す。
- PIN を続けて 5 回間違えると、その PIN をロックする（CKR_PIN_LOCKED）。利用者 PIN のロックは SO の C_InitPIN で解く。

## 4. オブジェクトと属性

- トークンオブジェクトだけを扱う（`CKA_TOKEN=false` は拒否）。秘密鍵は `CKA_PRIVATE=true`。ログインしていないと見えない。
- 秘密鍵は、テンプレートの指定によらず `CKA_SENSITIVE=true`、`CKA_EXTRACTABLE=false` とする
  （`CKA_SENSITIVE=false` や `CKA_EXTRACTABLE=true` の指定は CKR_ATTRIBUTE_VALUE_INVALID で拒否する）。
  `CKA_ALWAYS_SENSITIVE`・`CKA_NEVER_EXTRACTABLE`・`CKA_LOCAL` は true。秘密の値の属性（CKA_VALUE など）は返さない（CKR_ATTRIBUTE_SENSITIVE）。
- `CKA_ALLOWED_MECHANISMS` が指定されたら守る。それ以外の機構の C_SignInit は CKR_MECHANISM_INVALID にする。
- 公開鍵の値：ML-DSA・SLH-DSA は `CKA_VALUE`（FIPS 204・205 の符号化）、EC は `CKA_EC_POINT`（DER の OCTET STRING で包んだ点）と
  `CKA_EC_PARAMS`（曲線の OID）、RSA は `CKA_MODULUS`・`CKA_PUBLIC_EXPONENT`・`CKA_MODULUS_BITS`、コンポジットは `CKA_VALUE`（RFC 10073 4 章）、
  HSS は `CKA_VALUE`（RFC 8554 の HSS の公開鍵）、XMSS は `CKA_VALUE`（RFC 8391 の公開鍵）。
- 秘密鍵の中身：ML-DSA は seed（32 バイト）、SLH-DSA は FIPS 205 の秘密鍵（4n バイト）、ECDSA は ECPrivateKey、RSA は RSAPrivateKey、
  Ed25519 は 32 バイトの秘密鍵、コンポジットは RFC 10073 の形（seed ‖ 古典成分の秘密鍵）、
  HSS と XMSS は pqctsa の鍵ファイルと同じ PKCS#8（どちらも pqctsa だけの形。`docs/lms-design.md` 2 章、`docs/xmss-design.md` 4.2 節）。

## 5. 機構

| 機構 | 鍵 | 備考 |
| --- | --- | --- |
| CKM_ML_DSA_KEY_PAIR_GEN / CKM_ML_DSA | CKK_ML_DSA（44/65/87） | CK_SIGN_ADDITIONAL_CONTEXT（ヘッジ、context ≤ 255 バイト）。CKH_DETERMINISTIC_REQUIRED は決定的署名 |
| CKM_SLH_DSA_KEY_PAIR_GEN / CKM_SLH_DSA | CKK_SLH_DSA（SHA2・SHAKE の 12 種） | 同上 |
| CKM_EC_KEY_PAIR_GEN / CKM_ECDSA_SHA256・384・512 | CKK_EC（P-256・P-384・P-521） | 曲線とハッシュの組は P-256＋SHA-256、P-384＋SHA-384、P-521＋SHA-512 だけ。出力は r‖s |
| CKM_EC_EDWARDS_KEY_PAIR_GEN / CKM_EDDSA | CKK_EC_EDWARDS（Ed25519） | pure だけ（CK_EDDSA_PARAMS の phFlag=false、context なし） |
| CKM_RSA_PKCS_KEY_PAIR_GEN / CKM_SHA256・384_RSA_PKCS、CKM_SHA256・384_RSA_PKCS_PSS | CKK_RSA（2048・3072・4096、e=65537） | PSS は MGF1 が同じハッシュ、ソルト長がハッシュ長のときだけ |
| コンポジットの鍵の生成 / 署名（方式2） | コンポジットの鍵 | 下の 6 章 |
| CKM_HSS_KEY_PAIR_GEN / CKM_HSS | CKK_HSS（SHA-256 の n = 32 だけ。1 層の高さ 5・10、W 1・2・4・8、1〜8 層） | 層の型は公開鍵のテンプレート（CKA_HSS_*）。残りの回数は秘密鍵の CKA_HSS_KEYS_REMAINING（`docs/lms-design.md` 4 章。n = 24 と SHAKE に対応しない理由は 1.1 節） |
| CKM_XMSS_KEY_PAIR_GEN・CKM_XMSSMT_KEY_PAIR_GEN / CKM_XMSS・CKM_XMSSMT | CKK_XMSS・CKK_XMSSMT（RFC 8391・SP 800-208 のすべての組） | 組は公開鍵のテンプレートの CKA_PARAMETER_SET。次に使う番号は pqhsm だけのベンダー定義の属性 CKA_PQHSM_XMSS_NEXT（0xD0510001、u64）に置き、署名の前に進めて保存する。秘密の値は pqctsa の鍵ファイルと同じ形（`docs/xmss-design.md` 4.3 節） |

機構は、鍵の生成が 9 種、署名が 14 種（合わせて 23 種。C_GetMechanismList が返す数）。

C_Sign と、C_SignUpdate・C_SignFinal（中でデータをためて最後に署名する）に対応する。署名の長さだけを問い合わせた場合は、
その時点で署名を作ってとっておき、次の呼び出しで同じ署名を返す（乱数付きの署名でも長さと中身が食い違わないように）。

### 5.1 状態のある署名（HSS/LMS、XMSS・XMSS^MT）

- 秘密の値は、ほかの鍵と同じくトークン鍵で暗号化して置く。計算した木は、秘密鍵のハンドルごとにメモリに覚えておき、ログアウトで捨てる。
- 状態（次に使う番号）はトークンのファイルに置き、**署名の前に進めて書き切ってから（fsync）署名する**。署名に失敗しても番号は戻さない（同じ番号を二度使わないことを優先する）。
  - HSS：PKCS#11 の標準の属性 `CKA_HSS_KEYS_REMAINING`（秘密鍵）を 1 減らす。
  - XMSS：PKCS#11 に残りの回数の属性がないので、pqhsm だけのベンダー定義の属性 `CKA_PQHSM_XMSS_NEXT`（0xD0510001、u64 のリトルエンディアン）を 1 進める。読み出せるが、テンプレートで指定はできない。
- 使い切った鍵では署名しない（CKR_KEY_EXHAUSTED）。
- 1 つのトークンを同時に使えるのは 1 つのプロセスだけ。ほかのプロセスが同じトークンを使っていれば、C_Initialize を拒否する（3 章の `token.lock`）。
- 鍵の生成と署名の部品が、pqctsa の鍵ファイルと同じものなので、pqhsm の試験は HSM の経路（属性、機構、状態の扱い）の確認であり、署名の計算を別の実装で確かめることにはならない。

## 6. コンポジット（方式2）

- PKCS#11 v3.3 の作業中の案の番号（CKK_COMP_SIG=0x4d、CKM_COMP_SIG_KEY_PAIR_GEN=0x403d、CKM_COMP_SIG=0x403e）は、
  公開前で変わりうるため、そのままは使わない。ベンダー定義の範囲に `0xD0510000 | 案の番号` として置く
  （CKK 0xD051004D、CKM 0xD051403D・0xD051403E）。パラメータセット（CKA_PARAMETER_SET）は RFC 10073 の表の順の 1〜18。
  定数は pqctsa の `hsm::comp_sig` にまとめ、TSA と pqhsm で共有する。v3.3 が出たら、そこだけを標準の番号に替える。
- 鍵の生成：ML-DSA の seed と古典成分の鍵を、そのたびに新しく作る（RFC 10073 3.1 節。既存の鍵を使い回さない）。
  作った秘密鍵は pqctsa の `CompositeSigningKey::from_bytes` に通し、形の検査と試しの署名をしてから保存する。
- 署名：CKM_COMP_SIG の引数は CK_SIGN_ADDITIONAL_CONTEXT（context はコンポジットの ctx、≤ 255 バイト）。
  中では `CompositeSigningKey::sign`（M′ の組み立て、2つの成分の署名、自己検証）を使う。ヘッジの指定は ML-DSA 部に効くが、
  pqctsa の実装はヘッジ付きだけなので、CKH_DETERMINISTIC_REQUIRED は CKR_MECHANISM_PARAM_INVALID にする。
- 方式1（2つの標準の鍵）も、pqhsm では Kryoptic と同じに動く。

## 7. 失敗のしかた

- すべての入り口で panic を捕まえて CKR_GENERAL_ERROR を返す（呼び出し側のプロセスを落とさない）。
- 引数の NULL、長さの誤りは CKR_ARGUMENTS_BAD。バッファが足りないときは CKR_BUFFER_TOO_SMALL と必要な長さを返し、署名の操作は続ける。
- 署名の失敗、鍵の復号の失敗（ファイルの改ざん）は CKR_FUNCTION_FAILED。その後の操作は打ち切る。

## 8. 試験

- `tests/hsm_pkcs11.rs` を pqhsm で流す（`scripts/hsm-test.sh` は `PKCS11_MODULE` で切り替え、pqhsm 用の一時フォルダを作る）。
  Windows（Git Bash）でも Linux でも `scripts/hsm-test-pqhsm.sh` で同じ試験を流せる（トークンの初期化は試験の中で行う）。
- 方式2の試験（pqhsm だけ）：15 種のコンポジットで鍵を作り、CKM_COMP_SIG で署名して `composite.rs` で検証する。ctx あり・なし、改ざんの拒否。
- pqhsm だけの試験：属性の強制（取り出せる秘密鍵を作れない、CKA_VALUE を返さない）、許可していない機構の拒否、
  PIN の誤りとロック、ログインしていないときに秘密鍵が見えないこと、保存ファイルに秘密鍵の平文がないこと、ファイルの改ざんの検出。
- `scripts/hsm-e2e.sh` を pqhsm で流す（HSM の鍵で発行したトークンを `openssl cms -verify` で検証する）。
- 誤りの扱いの試験（`pqhsm/tests/errors.rs`。cryptoki を通さずモジュールの関数を直接呼ぶ）：引数の誤り・状態の誤り・対応しない関数・
  保存の失敗・テンプレートの誤り・機構の一覧（23 種）などで、PKCS#11 3.2 の戻り値を返すこと。
- 状態のある署名（TSA 側の `tests/hsm_pkcs11.rs`）：HSS と XMSS・XMSS^MT の鍵を作って署名し、HSM の外で検証する。番号が前から順に進み戻らないこと、使い切り（HSS）、取り違えの拒否。

## 9. 結果（2026-12）

件数は 2026-12-24（XMSS を加えた後）に数え直したもの。

- 単体の試験（`cargo test -p pqhsm` のうちモジュールの中の試験）：7 件合格（PIN の検証、秘密鍵の暗号化と改ざん・入れ替えの検出、保存の往復、DER、各方式の鍵の生成と署名、機構と鍵の組み合わせ、壊れた状態からの回復）。
- 誤りの扱いの試験（`pqhsm/tests/errors.rs`）：27 件合格。
- pqhsm だけの試験（`pqhsm/tests/pkcs11.rs`、cryptoki で読み込む）：4 件合格。
  - 取り出せる秘密鍵（CKA_EXTRACTABLE=true、CKA_SENSITIVE=false）やセッションオブジェクト、署名以外の用途は作れない。秘密鍵の CKA_VALUE は返さない。
  - ログインしていないと秘密鍵は見えず、使えない。
  - PIN を 5 回間違えるとロックされ、正しい PIN も拒否される。SO が設定し直すと解け、前に作った鍵もそのまま使える。
  - 分割署名、決定的署名（毎回同じ）とヘッジ付き（毎回違う）、context の受け渡し、機構と鍵の型の不一致の拒否。
- TSA 側の試験（`tests/hsm_pkcs11.rs`）：Windows（`scripts/hsm-test-pqhsm.sh --features slh-dsa,lms,xmss`）で 10 件合格（2026-12-24）。
  WSL（`PKCS11_MODULE=pqhsm scripts/hsm-test.sh`、トークンの初期化は OpenSC の pkcs11-tool）でも合格したのは 5 件のときの記録で、その後に加えた試験（HSS・XMSS を含む）の WSL での結果は記録していない。
  - ML-DSA 3 種・SLH-DSA、コンポジット 15 種の方式1（2つの鍵）、**方式2（CKM_COMP_SIG で1つの鍵）の 15 種**（ctx は空・6 バイト・255 バイト、256 バイトは拒否、改ざんの拒否）。
  - CKA_ALLOWED_MECHANISMS の強制。同じ試験は Kryoptic でも合格する（方式2の試験は、対応しないモジュールでは飛ばす）。
  - HSS（2 層の鍵で 40 回署名して外で検証、残りの回数が減ること、使い切り、取り違えの拒否）。
  - XMSS・XMSS^MT（XMSS-SHA2_10_256、XMSSMT-SHA2_20/4_256、XMSS-SHAKE256_10_192 で 41 回ずつ署名して外で検証、番号が順に進み読み込み直しても戻らないこと、取り違えの拒否）。
- 端から端まで（`PKCS11_MODULE=pqhsm scripts/hsm-e2e.sh`）：pqhsm の鍵で発行したトークンを `openssl cms -verify` で検証できた。
  pkcs11-tool から見た秘密鍵の属性は Kryoptic と同じ（sensitive, always sensitive, never extractable, local）。
- 変異の確認：次の4つの変異は、どれも試験で検出された。CKA_ALLOWED_MECHANISMS を無視する、CKA_EXTRACTABLE=true を受け付ける、
  ログインなしで秘密鍵が見える、PIN の失敗を数えない。
- 分かったこと
  - cryptoki は、PKCS#11 3.2 で定義されていない機構の番号（CKM_VENDOR_DEFINED 未満）を受け付けない。v3.3 の案の番号を
    そのまま使うには cryptoki を通さずに呼ぶ必要があり、ベンダー定義の番号に置いたのは、その点でも都合がよい。
  - cargo はワークスペース全体の試験で、cdylib の写し（target/debug/pqhsm.dll）を作り直さないことがある。
    pqhsm の試験は、いちばん新しいモジュールを探し、ソースより古ければ止める。

## 10. OpenSSL から使う試み（pkcs11-provider、2026-12-24）

pqhsm を、pqctsa 以外の利用者である OpenSSL から使えるかを試した。試験の手順はリポジトリに入れていない（一度だけの確認）。

- 環境：WSL の Ubuntu 26.04、OpenSSL 3.5.5、pkcs11-provider 1.2.0（Ubuntu の apt のパッケージ）、pqhsm は 0.2.0 の開発中（2026年12月24日）の版。
  トークンの初期化は `tests/cli.rs` の `pqhsm_init_token_helper`、鍵の生成は `pqctsa hsm-keygen` で行った。
- pkcs11-provider の対応（リリースノートによる）：ML-DSA は 1.1 から、ML-KEM は 1.2.0 から、SLH-DSA は 1.3.0 から。
  HSS/LMS と XMSS はどの版にもない。

| 試したこと | 結果 |
|---|---|
| pqhsm の読み込み | ○ pqhsm は `C_GetFunctionList`（v2.40 の形）だけを出すが、pkcs11-provider は `C_GetInterface` がないとき `C_GetFunctionList` に切り替える（ソースの `src/interface.c` で確認） |
| 鍵の一覧（`openssl storeutl -keys`） | ML-DSA の鍵だけのときは ○。SLH-DSA の鍵が 1 つでもあると、何も返さない（「Failed to store object」） |
| ML-DSA-44・65・87 で署名（`openssl pkeyutl -sign`） | ○ 長さは 2,420・3,309・4,627 バイト。C_SignInit・C_SignUpdate・C_SignFinal（分割署名）で呼ばれる |
| その署名を default プロバイダで検証 | ○ |
| トークンの公開鍵を指定して検証 | ○ ただし pqhsm の検証の関数は呼ばれない。pkcs11-provider が公開鍵を取り出し、OpenSSL の中で検証している |
| 公開鍵の取り出しを止めて検証（`pkcs11-module-allow-export = 1`） | × pqhsm に検証の関数（C_VerifyInit など）がないため |
| context を付けて署名（`-pkeyopt context-string:…`） | × context は署名に入らず、context なしで検証が通る。エラーは出ない |
| 決定的署名（`-pkeyopt deterministic:1`） | × 2 回の署名が別々になる（ヘッジ付きのまま）。エラーは出ない |
| HSM の鍵で自己署名の証明書（`openssl req -x509`）を作り `openssl verify` | ○ |
| HSM の鍵で CMS の署名（`openssl cms -sign`）、`openssl cms -verify` | ○ |
| SLH-DSA の鍵で署名 | × 1.2.0 は SLH-DSA に対応していない |
| ML-DSA の鍵を名前で指定して署名（SLH-DSA の鍵があるトークンで） | ○ |

- context と決定的署名：pqhsm は CK_SIGN_ADDITIONAL_CONTEXT の context と hedgeVariant を読む（9 章の試験で確認済み）ので、
  pkcs11-provider 1.2.0 が HSM に渡していないと考えられる。ただし、pqhsm が受け取った値は記録しておらず、どちらの側かは確かめていない。
  pqctsa のタイムスタンプは context を使わない（RFC 9882）ので、pqctsa の用途には影響しない。
- 確かめていないこと：pkcs11-provider 1.3.0（SLH-DSA）、ML-KEM、Windows での動作（Windows 対応の記載は見つからない）、`openssl ts -reply` での発行。
- Java（OpenJDK の課題管理システム JBS と openjdk.org で 2026-12-24 に確認）：
  - いま出ている最新の版は JDK 27（2026-09-15 公開）。JDK 28・29 は開発中。
  - SunPKCS11 で ML-DSA・ML-KEM を使えるようにする課題（JDK-8399921「Support ML-DSA in SunPKCS11 provider」、
    JDK-8399922「Support ML-KEM in SunPKCS11 provider」）は、2026-12-14 に作られたばかりで未着手（Open、担当者なし、対象の版は 29）。
    対象の版は予定で、変わりうる。
  - JDK 28（b09）で、SunPKCS11 が使う PKCS#11 の定義（ヘッダ）が v3.2 に更新された（JDK-8388412。JDK 27.0.2 にも移植、JDK-8389890）。
    これは定義の更新で、ML-DSA などの署名を使えるようにするものではない。
  - SLH-DSA、HSS/LMS、XMSS を SunPKCS11 で使えるようにする課題は、検索した範囲（題名に SLH-DSA を含むもの、
    2026 年に作られた SunPKCS11 の課題）では見つからなかった。
  - JDK の ML-DSA（JDK 24 から）はソフトウェアの SUN プロバイダだけ。JDK 26 の量子計算機対策の変更（秘密鍵の符号化、ML-DSA で署名した JAR）も
    HSM には関係しない。
  - したがって、いまの JDK からは pqhsm を含む HSM の ML-DSA を標準の機能では使えない。早くても JDK 29 の予定で、
    それまでは PKCS#11 を直接呼ぶ部品が別に要る。Java からは試していない。
