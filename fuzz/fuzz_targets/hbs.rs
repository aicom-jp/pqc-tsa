//! 状態のある署名（HSS/LMS・XMSS・XMSS^MT）の公開鍵と署名：検証する側が証明書とトークンから受け取る入力。
//! 公開鍵の読み取り・表示・digestAlgorithm の決定・署名の検証が、どんな入力でもパニックせずに終わることを確かめる。
//! あわせて、鍵ファイル（PKCS#8）の読み取りも試す（鍵ファイルは TSA の運用者が置くものだが、壊れていても落ちないこと）。
//!
//! 入力の形：方式（1 バイト。3 で割った余りが 0 = HSS/LMS、1 = XMSS、2 = XMSS^MT）‖ 公開鍵の長さ（2 バイト）‖
//! メッセージの長さ（2 バイト）‖ 公開鍵 ‖ メッセージ ‖ 署名。長さが足りなければ、ある分だけを使う。
#![no_main]
use libfuzzer_sys::fuzz_target;
use pqctsa::{lms, xmss};

fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = b.split_at(n.min(b.len()));
    *b = tail;
    head
}

fuzz_target!(|data: &[u8]| {
    let mut b = data;
    let kind = take(&mut b, 1).first().copied().unwrap_or(0) % 3;
    let len = |b: &mut &[u8]| {
        let h = take(b, 2);
        usize::from(u16::from_be_bytes([
            h.first().copied().unwrap_or(0),
            h.get(1).copied().unwrap_or(0),
        ]))
    };
    let (pk_len, msg_len) = (len(&mut b), len(&mut b));
    let pk = take(&mut b, pk_len);
    let msg = take(&mut b, msg_len);
    let sig = b;
    match kind {
        0 => {
            let _ = lms::parse_public_key(pk);
            let _ = lms::describe_public_key(pk);
            let _ = lms::verify(pk, msg, sig);
            let _ = lms::HssPrivateKey::from_pkcs8_der(data);
        }
        _ => {
            let mt = kind == 2;
            let _ = xmss::parse_public_key(mt, pk);
            let _ = xmss::describe_public_key(mt, pk);
            let _ = xmss::cms_digest(mt, pk);
            let _ = xmss::verify(mt, pk, msg, sig);
            let _ = xmss::XmssPrivateKey::from_pkcs8_der(data);
        }
    }
});
