//! 暗号の構成の一覧（CBOM）の試験。
use std::{fs, path::PathBuf};

use pqctsa::{cbom, config::Config};

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

#[test]
fn lists_algorithms_certificates_keys_and_hashes() {
    let dir = std::env::temp_dir().join(format!("pqctsa-cbom-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\ndisabled_hashes = [\"sha3-256\"]\ndisabled_algorithms = [\"ml-dsa-87\"]\n\
         [serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\nroot = \"{}\"\n\
         [[policy]]\noid = \"0.1.2.1.2\"\nalgorithm = \"ml-dsa-87\"\nkey = \"{}\"\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der"),
        pki("mldsa/root.der"),
        pki("mldsa/tsa-87.p8"),
        pki("mldsa/tsa-87.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    let bom = cbom::build(&cfg, "2026-12-13T00:00:00Z").unwrap();

    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    assert!(
        bom["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:")
    );
    let comps = bom["components"].as_array().unwrap();
    let find = |name: &str| {
        comps
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name} がありません"))
    };
    let alg = |name: &str| &find(name)["cryptoProperties"]["algorithmProperties"];
    assert_eq!(alg("ML-DSA-65")["nistQuantumSecurityLevel"], 3);
    assert_eq!(alg("ML-DSA-87")["nistQuantumSecurityLevel"], 5);
    assert_eq!(alg("SHA-512")["primitive"], "hash");
    assert_eq!(alg("SHAKE256")["primitive"], "xof");
    // 止めたハッシュは受け付けるものに入れない
    assert!(comps.iter().all(|c| c["name"] != "SHA3-256"));

    // 証明書：TSA・中間 CA・ルート
    let tsa = find("CN=Test TSA ML-DSA-65,O=PQC TSA Test");
    let cp = &tsa["cryptoProperties"]["certificateProperties"];
    assert_eq!(
        cp["issuerName"],
        "CN=Test Intermediate CA ML-DSA-87,O=PQC TSA Test"
    );
    assert_eq!(cp["signatureAlgorithmRef"], "crypto/algorithm/ML-DSA-87");
    find("CN=Test Root CA ML-DSA-87,O=PQC TSA Test");

    // 署名鍵：中身は出さない。止めた方式の鍵は suspended
    let k65 =
        &find("ポリシー 0.1.2.1.1 の署名鍵")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(k65["type"], "private-key");
    assert_eq!(k65["state"], "active");
    assert_eq!(k65["securedBy"]["mechanism"], "Software");
    assert!(k65.get("value").is_none());
    let k87 =
        &find("ポリシー 0.1.2.1.2 の署名鍵")["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(k87["state"], "suspended");
    let json = serde_json::to_string(&bom).unwrap();
    let key = fs::read(pki("mldsa/tsa-65.p8")).unwrap();
    assert!(!json.contains(&hex::encode(&key[key.len() - 32..])));

    // すべての部品が dependencies に載っている
    let deps = bom["dependencies"][0]["dependsOn"].as_array().unwrap();
    assert_eq!(deps.len(), comps.len());
}
