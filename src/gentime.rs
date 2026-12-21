//! 秒未満（ミリ秒）を含む GeneralizedTime。
//!
//! `der::asn1::GeneralizedTime` は RFC 5280 の形式（秒まで）しか扱えないため自作する。
//! DER の規則（X.690 11.7）に従い、末尾の 0 は書かず、小数部が 0 なら小数点も書かない。
use der::{DecodeValue, EncodeValue, ErrorKind, FixedTag, Header, Length, Reader, Tag, Writer};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// genTime に使う UTC の時刻。ミリ秒までを持ち、DER の GeneralizedTime として符号化・復号する。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct GenTime(OffsetDateTime);

impl GenTime {
    /// UTC に直し、ミリ秒に切り捨てて作る。
    ///
    /// # Panics
    ///
    /// 起こりえない：ナノ秒に入れる値はミリ秒（0〜999）の 100 万倍で、常に 10 億未満のため。
    pub fn from_datetime(t: OffsetDateTime) -> Self {
        let t = t.to_offset(time::UtcOffset::UTC);
        let ms = t.millisecond();
        GenTime(
            t.replace_nanosecond(u32::from(ms) * 1_000_000)
                .expect("valid"),
        )
    }
    /// 現在時刻（UTC、ミリ秒に切り捨て）
    pub fn now() -> Self {
        Self::from_datetime(OffsetDateTime::now_utc())
    }
    /// 中の時刻（UTC）を返す。
    pub fn datetime(&self) -> OffsetDateTime {
        self.0
    }
    fn to_string_der(self) -> String {
        let t = self.0;
        let mut s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        );
        let ms = t.millisecond();
        if ms != 0 {
            let frac = format!("{ms:03}");
            s.push('.');
            s.push_str(frac.trim_end_matches('0'));
        }
        s.push('Z');
        s
    }
}

impl std::fmt::Display for GenTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = self.0;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second(),
            t.millisecond()
        )
    }
}

impl FixedTag for GenTime {
    const TAG: Tag = Tag::GeneralizedTime;
}

impl EncodeValue for GenTime {
    fn value_len(&self) -> der::Result<Length> {
        Length::try_from(self.to_string_der().len())
    }
    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(self.to_string_der().as_bytes())
    }
}

impl<'a> DecodeValue<'a> for GenTime {
    type Error = der::Error;
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        let len = usize::try_from(header.length())?;
        if !(15..=64).contains(&len) {
            return Err(reader.error(Tag::GeneralizedTime.value_error()));
        }
        let mut buf = vec![0u8; len];
        reader.read_into(&mut buf)?;
        parse_der(&buf).ok_or_else(|| reader.error(ErrorKind::DateTime))
    }
}

/// DER の GeneralizedTime（Z 終わり、小数部は末尾 0 なし）を解析する。ミリ秒より細かい桁は拒否する。
fn parse_der(b: &[u8]) -> Option<GenTime> {
    if *b.last()? != b'Z' || b.len() < 15 {
        return None;
    }
    let body = &b[..b.len() - 1];
    let (main, frac) = match body.iter().position(|&c| c == b'.') {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    if main.len() != 14 || !main.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> u32 {
        main[r].iter().fold(0, |a, &c| a * 10 + u32::from(c - b'0'))
    };
    let mut ms = 0u16;
    if let Some(f) = frac {
        // 空、末尾 0、3 桁超えは DER として不正（またはこの実装では扱わない）
        if f.is_empty() || f.len() > 3 || *f.last()? == b'0' || !f.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut v = 0u16;
        for i in 0..3 {
            v = v * 10 + f.get(i).map_or(0, |&c| u16::from(c - b'0'));
        }
        ms = v;
    }
    let date = Date::from_calendar_date(
        i32::try_from(num(0..4)).ok()?,
        Month::try_from(u8::try_from(num(4..6)).ok()?).ok()?,
        u8::try_from(num(6..8)).ok()?,
    )
    .ok()?;
    let time = Time::from_hms_milli(
        u8::try_from(num(8..10)).ok()?,
        u8::try_from(num(10..12)).ok()?,
        u8::try_from(num(12..14)).ok()?,
        ms,
    )
    .ok()?;
    Some(GenTime(PrimitiveDateTime::new(date, time).assume_utc()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{Decode, Encode};

    fn at(ms: u16) -> GenTime {
        let d = Date::from_calendar_date(2026, Month::December, 11).unwrap();
        let t = Time::from_hms_milli(1, 2, 3, ms).unwrap();
        GenTime(PrimitiveDateTime::new(d, t).assume_utc())
    }

    #[test]
    fn encodes_without_trailing_zeros() {
        assert_eq!(at(0).to_string_der(), "20261211010203Z");
        assert_eq!(at(500).to_string_der(), "20261211010203.5Z");
        assert_eq!(at(120).to_string_der(), "20261211010203.12Z");
        assert_eq!(at(7).to_string_der(), "20261211010203.007Z");
    }

    #[test]
    fn roundtrip() {
        for ms in [0, 1, 10, 100, 999, 450] {
            let g = at(ms);
            let der = g.to_der().unwrap();
            assert_eq!(GenTime::from_der(&der).unwrap(), g);
        }
    }

    #[test]
    fn rejects_non_der() {
        for s in [
            "20261211010203.50Z",
            "20261211010203.Z",
            "20261211010203.1234Z",
            "202612110102Z",
            "20261211010203+0900",
        ] {
            assert!(parse_der(s.as_bytes()).is_none(), "{s}");
        }
    }
}
