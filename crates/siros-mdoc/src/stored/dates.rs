//! The dates ISO/IEC 18013-5 writes: a `full-date` (RFC 8943; §7.2.1) and a `tdate` of the form
//! `YYYY-MM-DDThh:mm:ssZ` (§9.1.2.4), each on a day of the proleptic Gregorian calendar.

use siros_openid4vp::host::Timestamp;

/// A day of the proleptic Gregorian calendar, of the years 0 to 9999.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Day {
    year: u64,
    month: u64,
    day: u64,
}

/// A `tdate`: its day and its second of that day in UTC, 0 to 86,399.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tdate {
    day: Day,
    second: u64,
}

/// The number two ASCII digits write.
fn two(tens: u8, ones: u8) -> Option<u64> {
    (tens.is_ascii_digit() && ones.is_ascii_digit())
        .then(|| u64::from(tens - b'0') * 10 + u64::from(ones - b'0'))
}

/// Whether `year` has a 29 February.
const fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

/// The days of `month` in `year`; `None` for a number that is no month.
const fn length(year: u64, month: u64) -> Option<u64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap(year) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

impl Day {
    /// The day a `full-date` writes; `None` for another text.
    pub(crate) fn full_date(text: &str) -> Option<Self> {
        let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = *text.as_bytes() else {
            return None;
        };
        let year = two(y1, y2)? * 100 + two(y3, y4)?;
        let month = two(m1, m2)?;
        let day = two(d1, d2)?;
        (day >= 1 && day <= length(year, month)?).then_some(Self { year, month, day })
    }

    /// The days from 1970-01-01 to the day; `None` for a day before it.
    fn since_epoch(self) -> Option<u64> {
        if self.year < 1970 {
            return None;
        }
        let years: u64 = (1970..self.year)
            .map(|year| if leap(year) { 366 } else { 365 })
            .sum();
        let months = (1..self.month)
            .map(|month| length(self.year, month))
            .sum::<Option<u64>>()?;
        Some(years + months + self.day - 1)
    }
}

impl Tdate {
    /// The `tdate` `text` writes; `None` for another text, a leap second included.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (date, time) = text.split_once('T')?;
        let day = Day::full_date(date)?;
        let [h1, h2, b':', m1, m2, b':', s1, s2, b'Z'] = *time.as_bytes() else {
            return None;
        };
        let (hour, minute, second) = (two(h1, h2)?, two(m1, m2)?, two(s1, s2)?);
        (hour <= 23 && minute <= 59 && second <= 59).then_some(Self {
            day,
            second: (hour * 60 + minute) * 60 + second,
        })
    }

    /// The instant: the seconds from 1970-01-01T00:00:00Z; `None` for a `tdate` before it.
    pub(crate) fn instant(self) -> Option<Timestamp> {
        Some(Timestamp(self.day.since_epoch()? * 86_400 + self.second))
    }
}
