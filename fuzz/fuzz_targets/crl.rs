//! CRL：検証のときに外から渡される入力。解析がどんな入力でもパニックせずに終わることを確かめる。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pqctsa::crl::parse_crls(data);
});
