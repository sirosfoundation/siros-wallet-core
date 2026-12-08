//! The dates ISO/IEC 18013-5 writes: a `full-date` (RFC 8943; §7.2.1) and a `tdate` of the form
//! `YYYY-MM-DDThh:mm:ssZ` (§9.1.2.4), each on a day of the proleptic Gregorian calendar.

/// A day of the proleptic Gregorian calendar, of the years 0 to 9999.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Day {
    year: u16,
    month: u8,
    day: u8,
}

/// A `tdate`: its day and its second of that day in UTC, 0 to 86,399.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tdate {
    day: Day,
    second: u32,
}

/// A UTC second: the seconds from 1970-01-01T00:00:00Z, negative before it, as RFC 8949 §3.4.2
/// counts an epoch-based time. A `tdate` reads to one for the years 0000 to 9999 and the seconds
/// 00 to 59. `Tdate::parse` refuses the leap second 60 that RFC 3339 §5.6 admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnixTime(i64);

impl UnixTime {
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

/// Whether `year` has a 29 February.
const fn leap(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

/// The days of `month` in `year`; `None` for a number that is no month.
const fn length(year: u16, month: u8) -> Option<u8> {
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
        let year = u16::from(two(y1, y2)?) * 100 + u16::from(two(y3, y4)?);
        let month = two(m1, m2)?;
        let day = two(d1, d2)?;
        (day >= 1 && day <= length(year, month)?).then_some(Self { year, month, day })
    }

    /// The days from 1970-01-01 to the day, negative before it: H. Hinnant's `days_from_civil`
    /// ("chrono-Compatible Low-Level Date Algorithms"), which counts the years from 1 March.
    fn since_epoch(self) -> i64 {
        let (month, day) = (i64::from(self.month), i64::from(self.day));
        let year = i64::from(self.year) - i64::from(month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year.rem_euclid(400);
        let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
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
            second: (u32::from(hour) * 60 + u32::from(minute)) * 60 + u32::from(second),
        })
    }

    /// The second the `tdate` names.
    pub(crate) fn instant(self) -> UnixTime {
        UnixTime(self.day.since_epoch() * 86_400 + i64::from(self.second))
    }
}
