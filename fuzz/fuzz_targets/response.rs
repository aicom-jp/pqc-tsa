//! 応答（TimeStampResp）：検証する側が外から受け取る入力。検証・表示・証明書の
//! 取り出しが、どんな入力でもパニックせずに終わることを確かめる。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = pqctsa::verify::verify_response(data, None) {
        let _ = pqctsa::verify::check_against_data(&v, b"");
    }
    let _ = pqctsa::text::response_text(data);
    let _ = pqctsa::certs::extract(data);
});
