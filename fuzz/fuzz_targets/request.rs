//! 要求（TimeStampReq）：TSA が外から受け取る入力。解析と表示が、どんな入力でも
//! パニックせずに終わることを確かめる。
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pqctsa::request::parse(data);
    let _ = pqctsa::text::request_text(data);
});
