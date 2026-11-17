//! `:date`, `:time` and `:datetime` at every length, for each day of 2000
//! to 2030 at 00:00, 09:05, 12:00 and 23:59, against ICU4X's `DateTimeFormatter` with the field
//! set each length stands for:
//!
//! | length | date | time | date and time |
//! | :-- | :-- | :-- | :-- |
//! | short | `YMD` short | `T` short, minutes | `YMDT` short, minutes |
//! | medium | `YMD` medium | `T` medium | `YMDT` medium |
//! | long | `YMD` long | `T` medium, the short offset when given | `YMDT` long, likewise |
//! | full | `YMDE` long | `T` medium, the long offset when given | `YMDET` long, likewise |
//!
//! Offsets are compared on the first day of each month. Dates and dates with times at each
//! length are also compared on 4 March and 31 December of each year from 0 to 3000 and of 9999.

use icu_calendar::{Date as IsoDate, Iso};
use icu_datetime::DateTimeFormatter;
use icu_datetime::fieldsets::{self, zone};
use icu_datetime::options::TimePrecision;
use icu_locale_core::Locale;
use icu_time::zone::models::Base;
use icu_time::zone::{TimeZone, UtcOffset};
use icu_time::{DateTime as IcuDateTime, Time as IsoTime, TimeZoneInfo, ZonedDateTime};
use siros_i18n::Context;
use siros_syntax::Value;

use crate::{Differences, LANGUAGES, cldr, context, plain};

#[derive(Debug, siros_i18n::Message)]
enum Probe {
    #[message(id = "date_short")]
    DateShort { d: Value },
    #[message(id = "date_medium")]
    DateMedium { d: Value },
    #[message(id = "date_long")]
    DateLong { d: Value },
    #[message(id = "date_full")]
    DateFull { d: Value },
    #[message(id = "time_short")]
    TimeShort { t: Value },
    #[message(id = "time_medium")]
    TimeMedium { t: Value },
    #[message(id = "time_long")]
    TimeLong { t: Value },
    #[message(id = "time_full")]
    TimeFull { t: Value },
    #[message(id = "both_short")]
    BothShort { d: Value },
    #[message(id = "both_medium")]
    BothMedium { d: Value },
    #[message(id = "both_long")]
    BothLong { d: Value },
    #[message(id = "both_full")]
    BothFull { d: Value },
}

const MESSAGES: &str = "\
[probe]
date_short = {$d :date length=short}
date_medium = {$d :date length=medium}
date_long = {$d :date length=long}
date_full = {$d :date length=full}
time_short = {$t :time length=short}
time_medium = {$t :time length=medium}
time_long = {$t :time length=long}
time_full = {$t :time length=full}
both_short = {$d :datetime length=short}
both_medium = {$d :datetime length=medium}
both_long = {$d :datetime length=long}
both_full = {$d :datetime length=full}";

const TIMES: [(u8, u8); 4] = [(0, 0), (9, 5), (12, 0), (23, 59)];

/// Offsets compared, in minutes.
const OFFSETS: [i16; 4] = [60, -330, 0, 345];

type Plain = Box<dyn Fn(&IcuDateTime<Iso>) -> String>;
type Zoned = Box<dyn Fn(&ZonedDateTime<Iso, TimeZoneInfo<Base>>) -> String>;

macro_rules! icu {
    ($locale:expr, $set:expr, $input:ty) => {{
        let formatter = DateTimeFormatter::try_new($locale.into(), $set).expect("data");
        Box::new(move |input: &$input| formatter.format(input).to_string())
    }};
}

/// ICU4X's formatters of one language, by length: short, medium, long, full.
struct Theirs {
    date: [Plain; 4],
    time: [Plain; 4],
    both: [Plain; 4],
    time_zoned: [Zoned; 2],
    both_zoned: [Zoned; 2],
}

impl Theirs {
    fn of(locale: &Locale) -> Self {
        let minute = TimePrecision::Minute;
        Self {
            date: [
                icu!(locale, fieldsets::YMD::short(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::YMD::medium(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::YMD::long(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::YMDE::long(), IcuDateTime<Iso>),
            ],
            time: [
                icu!(
                    locale,
                    fieldsets::T::short().with_time_precision(minute),
                    IcuDateTime<Iso>
                ),
                icu!(locale, fieldsets::T::medium(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::T::medium(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::T::medium(), IcuDateTime<Iso>),
            ],
            both: [
                icu!(
                    locale,
                    fieldsets::YMDT::short().with_time_precision(minute),
                    IcuDateTime<Iso>
                ),
                icu!(locale, fieldsets::YMDT::medium(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::YMDT::long(), IcuDateTime<Iso>),
                icu!(locale, fieldsets::YMDET::long(), IcuDateTime<Iso>),
            ],
            time_zoned: [
                icu!(locale, fieldsets::T::medium().with_zone(zone::LocalizedOffsetShort), ZonedDateTime<Iso, TimeZoneInfo<Base>>),
                icu!(locale, fieldsets::T::medium().with_zone(zone::LocalizedOffsetLong), ZonedDateTime<Iso, TimeZoneInfo<Base>>),
            ],
            both_zoned: [
                icu!(locale, fieldsets::YMDT::long().with_zone(zone::LocalizedOffsetShort), ZonedDateTime<Iso, TimeZoneInfo<Base>>),
                icu!(locale, fieldsets::YMDET::long().with_zone(zone::LocalizedOffsetLong), ZonedDateTime<Iso, TimeZoneInfo<Base>>),
            ],
        }
    }
}

/// A day: its numbers for ICU4X, and its ISO text.
#[derive(Debug, Clone)]
struct Day {
    year: u16,
    month: u8,
    day: u8,
    text: String,
}

impl Day {
    /// The day, when the ISO schema `date` reads it.
    fn new(year: u16, month: u8, day: u8) -> Option<Self> {
        let text = format!("{year:04}-{month:02}-{day:02}");
        cldr::read("date", &text).map(|_| Self {
            year,
            month,
            day,
            text,
        })
    }

    fn date(&self) -> Value {
        cldr::read("date", &self.text).expect("a date")
    }

    /// The day at `hour`:`minute`, with the offset `offset` writes.
    fn at(&self, hour: u8, minute: u8, offset: &str) -> Value {
        let text = format!("{}T{hour:02}:{minute:02}:00{offset}", self.text);
        cldr::read("date_time", &text).expect("a date and time")
    }
}

/// Every day of 2000 to 2030.
fn days() -> Vec<Day> {
    (2000..=2030u16)
        .flat_map(|year| {
            (1..=12u8)
                .flat_map(move |month| (1..=31u8).filter_map(move |day| Day::new(year, month, day)))
        })
        .collect()
}

fn icu_at(date: &Day, hour: u8, minute: u8) -> IcuDateTime<Iso> {
    IcuDateTime {
        date: IsoDate::try_new_iso(i32::from(date.year), date.month, date.day).expect("a date"),
        time: IsoTime::try_new(hour, minute, 0, 0).expect("a time"),
    }
}

/// The time `hour`:`minute`, with the offset `offset` writes.
fn time(hour: u8, minute: u8, offset: &str) -> Value {
    let text = format!("{hour:02}:{minute:02}:00{offset}");
    cldr::read("offset_time", &text).expect("a time")
}

/// The ISO text of an offset of `minutes`.
fn offset(minutes: i16) -> String {
    if minutes == 0 {
        return "Z".to_owned();
    }
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

#[test]
#[ignore = "the per-merge tier: CI's per-merge job runs it with --ignored"]
fn dates_and_times_equal_icu4x() {
    let days = days();
    let mut differences = Differences::default();
    for language in LANGUAGES {
        let context = context(language, MESSAGES);
        let locale: Locale = language.parse().expect("a locale");
        let theirs = Theirs::of(&locale);
        let lengths = ["short", "medium", "long", "full"];
        for &(hour, minute) in &TIMES {
            let t = time(hour, minute, "");
            let ours = [
                Probe::TimeShort { t: t.clone() },
                Probe::TimeMedium { t: t.clone() },
                Probe::TimeLong { t: t.clone() },
                Probe::TimeFull { t },
            ];
            let input = icu_at(&Day::new(2000, 1, 1).expect("a date"), hour, minute);
            for ((message, theirs), length) in ours.iter().zip(&theirs.time).zip(lengths) {
                let at = format!("{language} time {length} {hour:02}:{minute:02}");
                differences.check(&at, &plain(&context, message), &theirs(&input));
            }
        }
        for day in &days {
            let midnight = icu_at(day, 0, 0);
            let d = day.date();
            let ours = [
                Probe::DateShort { d: d.clone() },
                Probe::DateMedium { d: d.clone() },
                Probe::DateLong { d: d.clone() },
                Probe::DateFull { d },
            ];
            for ((message, theirs), length) in ours.iter().zip(&theirs.date).zip(lengths) {
                let at = format!("{language} date {length} {}", day.text);
                differences.check(&at, &plain(&context, message), &theirs(&midnight));
            }
            for &(hour, minute) in &TIMES {
                let both = day.at(hour, minute, "");
                let input = icu_at(day, hour, minute);
                let ours = [
                    Probe::BothShort { d: both.clone() },
                    Probe::BothMedium { d: both.clone() },
                    Probe::BothLong { d: both.clone() },
                    Probe::BothFull { d: both },
                ];
                for ((message, theirs), length) in ours.iter().zip(&theirs.both).zip(lengths) {
                    let at = format!(
                        "{language} datetime {length} {} {hour:02}:{minute:02}",
                        day.text
                    );
                    differences.check(&at, &plain(&context, message), &theirs(&input));
                }
            }
            if day.day == 1 {
                zoned(&context, &theirs, language, day, &mut differences);
            }
        }
    }
    differences.assert_none("dates and times");
}

/// The long and full lengths of a time and a date and time at each offset.
fn zoned(
    context: &Context,
    theirs: &Theirs,
    language: &str,
    d: &Day,
    differences: &mut Differences,
) {
    for minutes in OFFSETS {
        let offset = offset(minutes);
        let at = icu_at(d, 9, 5);
        let zone = TimeZone::UNKNOWN.with_offset(Some(
            UtcOffset::try_from_seconds(i32::from(minutes) * 60).expect("an offset"),
        ));
        let input = ZonedDateTime {
            date: at.date,
            time: at.time,
            zone,
        };
        let t = time(9, 5, &offset);
        let both = d.at(9, 5, &offset);
        let ours = [
            Probe::TimeLong { t: t.clone() },
            Probe::TimeFull { t },
            Probe::BothLong { d: both.clone() },
            Probe::BothFull { d: both },
        ];
        let theirs = theirs.time_zoned.iter().chain(&theirs.both_zoned);
        for (message, theirs) in ours.iter().zip(theirs) {
            let at = format!("{language} {message:?}");
            differences.check(&at, &plain(context, message), &theirs(&input));
        }
    }
}

/// Years where ICU4X writes a two-digit year in full (1000 to 1949 and from 2050) or adds the
/// era (to 999), each on 4 March and 31 December, and 1 January of year 0, whose weekday counts
/// from the year before.
fn years() -> Vec<Day> {
    (0..=3000u16)
        .chain([9999])
        .flat_map(|year| [Day::new(year, 3, 4), Day::new(year, 12, 31)])
        .chain([Day::new(0, 1, 1)])
        .flatten()
        .collect()
}

/// ICU4X's text, with the year of the era in place of the letter `Y` where its pattern is
/// CLDR 49's German `GyMMMMEd`, `d MMMM Y G, E`: ICU4X 2.4 writes its week-based year `Y` as
/// the letter, and the fixture writes the year of the era. That pattern writes the full length
/// before year 1000.
fn week_year(language: &str, length: &str, year: u16, theirs: String) -> String {
    if language == "de" && length == "full" && year < 1000 {
        theirs.replace(" Y ", &format!(" {} ", year.max(1)))
    } else {
        theirs
    }
}

#[test]
#[ignore = "the per-merge tier: CI's per-merge job runs it with --ignored"]
fn years_equal_icu4x() {
    let mut differences = Differences::default();
    for language in LANGUAGES {
        let context = context(language, MESSAGES);
        let theirs = Theirs::of(&language.parse().expect("a locale"));
        let lengths = ["short", "medium", "long", "full"];
        for day in years() {
            let (d, both) = (day.date(), day.at(9, 5, ""));
            let ours = [
                Probe::DateShort { d: d.clone() },
                Probe::DateMedium { d: d.clone() },
                Probe::DateLong { d: d.clone() },
                Probe::DateFull { d },
                Probe::BothShort { d: both.clone() },
                Probe::BothMedium { d: both.clone() },
                Probe::BothLong { d: both.clone() },
                Probe::BothFull { d: both },
            ];
            let input = icu_at(&day, 9, 5);
            let theirs = theirs.date.iter().chain(&theirs.both);
            for ((message, theirs), length) in ours.iter().zip(theirs).zip(lengths.iter().cycle()) {
                let theirs = week_year(language, length, day.year, theirs(&input));
                let at = format!("{language} {length} {message:?}");
                differences.check(&at, &plain(&context, message), &theirs);
            }
        }
    }
    differences.assert_none("years");
}
