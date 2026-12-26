//! The dates ISO/IEC 18013-5 writes: a `full-date` (RFC 8943; §7.2.1) and a `tdate` of the form
//! `YYYY-MM-DDThh:mm:ssZ` (§9.1.2.4), each on a day of the proleptic Gregorian calendar.

use time::Date;

/// A UTC second: the seconds from 1970-01-01T00:00:00Z, negative before it, as RFC 8949 §3.4.2
/// counts an epoch-based time. A `tdate` reads to one for the years 0000 to 9999 and the seconds
/// 00 to 59. `UnixTime::from_tdate` refuses the leap second 60 that RFC 3339 §5.6 admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnixTime(i64);

impl UnixTime {
    /// ISO/IEC 18013-5 §9.1.2.4 uses UTC whole seconds and a literal Z.
    pub(crate) fn from_tdate(text: &str) -> Option<Self> {
        let (date, time) = text.split_once('T')?;
        let [h1, h2, b':', m1, m2, b':', s1, s2, b'Z'] = *time.as_bytes() else {
            return None;
        };
        let instant = full_date(date)?
            .with_hms(two(h1, h2)?, two(m1, m2)?, two(s1, s2)?)
            .ok()?;
        Some(Self(instant.as_utc().unix_timestamp()))
    }

    /// The seconds from 1970-01-01T00:00:00Z.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        self.0
    }
}

/// The number two ASCII digits write.
fn two(tens: u8, ones: u8) -> Option<u8> {
    (tens.is_ascii_digit() && ones.is_ascii_digit()).then(|| (tens - b'0') * 10 + (ones - b'0'))
}

/// RFC 8943 requires exactly four year digits and two digits per component.
pub(crate) fn full_date(text: &str) -> Option<Date> {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *text.as_bytes() else {
        return None;
    };
    let year = i32::from(two(y1, y2)?) * 100 + i32::from(two(y3, y4)?);
    let month = two(m1, m2)?.try_into().ok()?;
    Date::from_calendar_date(year, month, two(d1, d2)?).ok()
}
