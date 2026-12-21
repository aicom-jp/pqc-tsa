//! pqhsm のビルドの設定。
//!
//! Linux などの ELF では、モジュールを `-z nodelete` で作る。PKCS#11 の利用者は使い終えたモジュールを
//! dlclose することが多いが、Rust の標準ライブラリや aws-lc はスレッドごとの後始末（スレッドローカルの
//! デストラクタ）を登録するので、メモリから外されたあとにスレッドが終わると、外されたコードを呼んで落ちる。
//! nodelete にすると dlclose してもメモリに残るので落ちない（試験用のモジュールなので残っても困らない）。
fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if matches!(
        os.as_str(),
        "linux" | "android" | "freebsd" | "netbsd" | "openbsd"
    ) {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
}
