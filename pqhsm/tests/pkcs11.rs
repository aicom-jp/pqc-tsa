//! pqhsm だけの試験（docs/pqhsm-design.md 8 章）。ビルドしたモジュールを cryptoki で読み込んで確かめる。
//! トークンは一時フォルダに作る。ログインの状態はプロセスで共有なので、試験は排他で動かす。
use std::{
    path::PathBuf,
    sync::{Mutex, MutexGuard, OnceLock},
};

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error, RvError},
    mechanism::{
        Mechanism,
        dsa::{HedgeType, SignAdditionalContext},
    },
    object::{Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    slot::Slot,
    types::AuthPin,
};
use pqctsa::signer::{Algorithm, verify_signature};

// ctx は cryptoki の Pkcs11（PKCS#11 の文脈）を指す慣用の名前なので、構造体名との重なりの規則を外す
#[allow(clippy::struct_field_names)]
struct Ctx {
    ctx: Pkcs11,
    slot: Slot,
    so_pin: String,
    user_pin: Mutex<String>,
}

fn module_path() -> PathBuf {
    let name = if cfg!(windows) {
        "pqhsm.dll"
    } else if cfg!(target_os = "macos") {
        "libpqhsm.dylib"
    } else {
        "libpqhsm.so"
    };
    // cargo はモジュールを target/<profile>/ の下の機能ごとのフォルダに作り、上のフォルダへの写しは
    // 作り直さないことがある。target/<profile>/ の下でいちばん新しいものを使い、ソースより古ければ止める。
    let exe = std::env::current_exe().unwrap();
    let profile_dir = exe
        .ancestors()
        .find(|d| {
            d.parent()
                .is_some_and(|p| p.file_name() == Some("target".as_ref()))
        })
        .expect("target/<profile> の下で動かしてください");
    let mut found = vec![];
    let mut stack = vec![profile_dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name() == Some(name.as_ref()) {
                found.push((e.metadata().unwrap().modified().unwrap(), p));
            }
        }
    }
    let (built, path) = found
        .into_iter()
        .max()
        .unwrap_or_else(|| panic!("{name} がありません（cargo build -p pqhsm）"));
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for e in std::fs::read_dir(src).unwrap().flatten() {
        assert!(
            e.metadata().unwrap().modified().unwrap() <= built,
            "{} がソースより古い（cargo build -p pqhsm）",
            path.display()
        );
    }
    path
}

fn rnd() -> String {
    let mut b = [0u8; 12];
    aws_lc_rs::rand::fill(&mut b).unwrap();
    hex::encode(b)
}

fn ctx() -> &'static Ctx {
    static C: OnceLock<Ctx> = OnceLock::new();
    C.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("pqhsm-test-{}", rnd()));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: 試験の初め、モジュールを読み込む前に1回だけ設定する
        unsafe { std::env::set_var("PQHSM_DIR", &dir) };
        let ctx = Pkcs11::new(module_path()).expect("pqhsm のモジュールを読み込めません");
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        let slot = ctx.get_slots_with_token().unwrap()[0];
        let so_pin = rnd();
        let user_pin = rnd();
        ctx.init_token(slot, &AuthPin::from(so_pin.as_str()), "pqhsm-test")
            .unwrap();
        let s = ctx.open_rw_session(slot).unwrap();
        s.login(UserType::So, Some(&AuthPin::from(so_pin.as_str())))
            .unwrap();
        s.init_pin(&AuthPin::from(user_pin.as_str())).unwrap();
        s.logout().unwrap();
        Ctx {
            ctx,
            slot,
            so_pin,
            user_pin: Mutex::new(user_pin),
        }
    })
}

fn lock() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 利用者でログインしたセッション
fn user_session(c: &Ctx) -> Session {
    let s = c.ctx.open_rw_session(c.slot).unwrap();
    let pin = c.user_pin.lock().unwrap().clone();
    s.login(UserType::User, Some(&AuthPin::from(pin))).unwrap();
    s
}

fn rv(e: Error) -> RvError {
    match e {
        Error::Pkcs11(rv, _) => rv,
        other => panic!("PKCS#11 のエラーではありません: {other}"),
    }
}

fn mldsa_templates(label: &str, priv_extra: Vec<Attribute>) -> (Vec<Attribute>, Vec<Attribute>) {
    let pub_t = vec![
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(label.as_bytes().to_vec()),
        Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
    ];
    let mut priv_t = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sign(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(label.as_bytes().to_vec()),
    ];
    priv_t.extend(priv_extra);
    (pub_t, priv_t)
}

fn gen_mldsa(s: &Session, label: &str) -> (ObjectHandle, ObjectHandle) {
    let (p, q) = mldsa_templates(label, vec![]);
    s.generate_key_pair(&Mechanism::MlDsaKeyPairGen, &p, &q)
        .unwrap()
}

fn public_value(s: &Session, h: ObjectHandle) -> Vec<u8> {
    match s.get_attributes(h, &[AttributeType::Value]).unwrap().pop() {
        Some(Attribute::Value(v)) => v,
        other => panic!("CKA_VALUE がありません: {other:?}"),
    }
}

/// 秘密鍵は、指定によらず取り出せない設定になる。取り出せる設定の指定は拒否する（設計 4 章）
#[test]
fn private_key_policy_is_enforced() {
    let _g = lock();
    let c = ctx();
    let s = user_session(c);
    for (bad, what) in [
        (Attribute::Extractable(true), "CKA_EXTRACTABLE=true"),
        (Attribute::Sensitive(false), "CKA_SENSITIVE=false"),
        (Attribute::Token(false), "CKA_TOKEN=false"),
        (Attribute::Decrypt(true), "CKA_DECRYPT=true"),
    ] {
        let (p, q) = mldsa_templates("bad", vec![bad]);
        let e = s
            .generate_key_pair(&Mechanism::MlDsaKeyPairGen, &p, &q)
            .expect_err(what);
        assert_eq!(rv(e), RvError::AttributeValueInvalid, "{what}");
    }
    // パラメータセットがないと作れない
    let (mut p, q) = mldsa_templates("noparam", vec![]);
    p.retain(|a| !matches!(a, Attribute::ParameterSet(_)));
    assert_eq!(
        rv(s.generate_key_pair(&Mechanism::MlDsaKeyPairGen, &p, &q)
            .unwrap_err()),
        RvError::TemplateIncomplete
    );

    let (_, k) = gen_mldsa(&s, "policy");
    let attrs = s
        .get_attributes(
            k,
            &[
                AttributeType::Sensitive,
                AttributeType::Extractable,
                AttributeType::AlwaysSensitive,
                AttributeType::NeverExtractable,
                AttributeType::Local,
                AttributeType::Value,
            ],
        )
        .unwrap();
    assert!(attrs.contains(&Attribute::Sensitive(true)));
    assert!(attrs.contains(&Attribute::Extractable(false)));
    assert!(attrs.contains(&Attribute::AlwaysSensitive(true)));
    assert!(attrs.contains(&Attribute::NeverExtractable(true)));
    assert!(attrs.contains(&Attribute::Local(true)));
    assert!(
        !attrs.iter().any(|a| matches!(a, Attribute::Value(_))),
        "秘密鍵の CKA_VALUE を返してしまう"
    );
    s.logout().unwrap();
}

/// ログインしていないと、秘密鍵は見えず、使えない
#[test]
fn private_objects_need_login() {
    let _g = lock();
    let c = ctx();
    let s = user_session(c);
    let (_, k) = gen_mldsa(&s, "login");
    s.logout().unwrap();
    let find = |class| {
        s.find_objects(&[Attribute::Class(class), Attribute::Label(b"login".to_vec())])
            .unwrap()
            .len()
    };
    assert_eq!(find(ObjectClass::PRIVATE_KEY), 0);
    assert_eq!(find(ObjectClass::PUBLIC_KEY), 1);
    let mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
    assert!(s.sign(&mech, k, b"x").is_err());
    assert!(s.get_attributes(k, &[AttributeType::Label]).is_err());
}

/// PIN を 5 回間違えるとロックされ、SO が PIN を設定し直すと解ける
#[test]
fn pin_failures_lock_and_so_resets() {
    let _g = lock();
    let c = ctx();
    let s = c.ctx.open_rw_session(c.slot).unwrap();
    // 前の鍵がこの後も使えることを確かめるため、先に作っておく
    let s2 = user_session(c);
    let (pubk, _) = gen_mldsa(&s2, "pin");
    let pk = public_value(&s2, pubk);
    s2.logout().unwrap();
    drop(s2);

    for _ in 0..5 {
        let e = s
            .login(UserType::User, Some(&AuthPin::from("wrong-pin")))
            .unwrap_err();
        assert_eq!(rv(e), RvError::PinIncorrect);
    }
    let right = c.user_pin.lock().unwrap().clone();
    let e = s
        .login(UserType::User, Some(&AuthPin::from(right.as_str())))
        .unwrap_err();
    assert_eq!(rv(e), RvError::PinLocked, "正しい PIN でもロック中は拒否");
    assert!(c.ctx.get_token_info(c.slot).unwrap().user_pin_locked());

    s.login(UserType::So, Some(&AuthPin::from(c.so_pin.as_str())))
        .unwrap();
    let new_pin = rnd();
    s.init_pin(&AuthPin::from(new_pin.as_str())).unwrap();
    s.logout().unwrap();
    *c.user_pin.lock().unwrap() = new_pin;

    // 新しい PIN でログインでき、前に作った鍵も使える（トークン鍵は変わらない）
    let s3 = user_session(c);
    let k = s3
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(b"pin".to_vec()),
        ])
        .unwrap()[0];
    let mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
    let sig = s3.sign(&mech, k, b"after reset").unwrap();
    verify_signature(Algorithm::MlDsa65, &pk, b"after reset", &sig).unwrap();
    s3.logout().unwrap();
}

/// 分割署名（C_SignUpdate・C_SignFinal）、決定的署名、context の受け渡し
#[test]
fn sign_variants() {
    let _g = lock();
    let c = ctx();
    let s = user_session(c);
    let (pubk, k) = gen_mldsa(&s, "variants");
    let pk = public_value(&s, pubk);
    let mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));

    s.sign_init(&mech, k).unwrap();
    s.sign_update(b"PQC ").unwrap();
    s.sign_update(b"TSA").unwrap();
    let sig = s.sign_final().unwrap();
    verify_signature(Algorithm::MlDsa65, &pk, b"PQC TSA", &sig).unwrap();

    let det = Mechanism::MlDsa(SignAdditionalContext::new(
        HedgeType::DeterministicRequired,
        None,
    ));
    assert_eq!(
        s.sign(&det, k, b"m").unwrap(),
        s.sign(&det, k, b"m").unwrap(),
        "決定的署名は毎回同じ"
    );
    assert_ne!(
        s.sign(&mech, k, b"m").unwrap(),
        s.sign(&mech, k, b"m").unwrap(),
        "ヘッジ付きは毎回違う"
    );

    // context つきの署名は、context なしでは検証できない（context が中に渡っている）
    let ctx_mech = Mechanism::MlDsa(SignAdditionalContext::new(
        HedgeType::Preferred,
        Some(b"pqhsm"),
    ));
    let sig = s.sign(&ctx_mech, k, b"m").unwrap();
    assert!(verify_signature(Algorithm::MlDsa65, &pk, b"m", &sig).is_err());

    // 機構と鍵の型の不一致
    let e = s.sign(&Mechanism::EcdsaSha256, k, b"m").unwrap_err();
    assert_eq!(rv(e), RvError::KeyTypeInconsistent);
    let e = s
        .find_objects(&[Attribute::KeyType(KeyType::ML_DSA)])
        .map(|v| v.len());
    assert!(e.unwrap() >= 2);
    s.logout().unwrap();
}
