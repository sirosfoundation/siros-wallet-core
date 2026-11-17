//! `:date`, `:time` and `:datetime` with each value of their options against ICU4X's
//! `DateTimeFormatter` with the field set each call stands for:
//!
//! | call | field set | compared over |
//! | :-- | :-- | :-- |
//! | `:date fields length` | `E` `DE` `MD` `MDE` `YMD` `YMDE` at the length | each day of 2000 to 2030; the years below for a field set with a year |
//! | `:time precision` | `T` at the precision | 00:00, 09:05, 12:00 and 23:59 |
//! | `:time precision timeZoneStyle` | `T` `with_zone` `LocalizedOffsetLong` or `LocalizedOffsetShort` | those times at each offset |
//! | `:datetime dateFields dateLength timePrecision` | `ET` `DET` `MDT` `MDET` `YMDT` `YMDET` | the first day of each month at those times; the years below at 09:05 at `minute` for a field set with a year; the first day of each month as a date alone, at 00:00 |
//! | `:datetime … timeZoneStyle` | those `with_zone` | 1 January of each year at 09:05 at each offset |
//!
//! The years are those where ICU4X writes a two-digit year in full (1000 to 1949 and from
//! 2050) or adds the era (to 999), each on 4 March and 31 December, and 1 January of year 0,
//! whose weekday counts from the year before.

use icu_calendar::{Date as IsoDate, Gregorian, Iso};
use icu_datetime::DateTimeFormatter;
use icu_datetime::fieldsets::{self, zone};
use icu_datetime::options::{Length, TimePrecision};
use icu_datetime::pattern::FixedCalendarDateTimeNames;
use icu_locale_core::Locale;
use icu_time::zone::models::Base;
use icu_time::zone::{TimeZone, UtcOffset};
use icu_time::{DateTime as IcuDateTime, Time as IsoTime, TimeZoneInfo, ZonedDateTime};
use siros_i18n::{Arg, Message};
use siros_syntax::Value;
use writeable::TryWriteable;

use crate::{Differences, LANGUAGES, cldr, context, plain};

/// ICU4X's input.
type Zoned = ZonedDateTime<Iso, TimeZoneInfo<Base>>;

/// ICU4X's text of an input.
type Theirs = Box<dyn Fn(&Zoned) -> String>;

const TIMES: [(u8, u8); 4] = [(0, 0), (9, 5), (12, 0), (23, 59)];

/// Offsets compared, in minutes.
const OFFSETS: [i16; 4] = [60, -330, 0, 345];

const LENGTHS: [(&str, Length); 3] = [
    ("long", Length::Long),
    ("medium", Length::Medium),
    ("short", Length::Short),
];

const PRECISIONS: [(&str, TimePrecision); 3] = [
    ("hour", TimePrecision::Hour),
    ("minute", TimePrecision::Minute),
    ("second", TimePrecision::Second),
];

/// A `fields` value and the ICU4X field set it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fields {
    Weekday,
    DayWeekday,
    MonthDay,
    MonthDayWeekday,
    YearMonthDay,
    YearMonthDayWeekday,
}

const FIELDS: [(&str, Fields); 6] = [
    ("weekday", Fields::Weekday),
    ("day-weekday", Fields::DayWeekday),
    ("month-day", Fields::MonthDay),
    ("month-day-weekday", Fields::MonthDayWeekday),
    ("year-month-day", Fields::YearMonthDay),
    ("year-month-day-weekday", Fields::YearMonthDayWeekday),
];

impl Fields {
    const fn year(self) -> bool {
        matches!(self, Self::YearMonthDay | Self::YearMonthDayWeekday)
    }
}

/// A `timeZoneStyle` value and ICU4X's zone field set.
#[derive(Debug, Clone, Copy)]
enum Style {
    Long,
    Short,
}

const STYLES: [(&str, Style); 2] = [("long", Style::Long), ("short", Style::Short)];

/// ICU4X's formatter of a field set, over a date and time or over a zoned one.
macro_rules! icu {
    ($locale:expr, $set:expr) => {{
        let formatter = DateTimeFormatter::try_new($locale.into(), $set).expect("data");
        Box::new(move |input: &Zoned| {
            let plain = IcuDateTime {
                date: input.date,
                time: input.time,
            };
            formatter.format(&plain).to_string()
        }) as Theirs
    }};
    ($locale:expr, $set:expr, zoned) => {{
        let formatter = DateTimeFormatter::try_new($locale.into(), $set).expect("data");
        Box::new(move |input: &Zoned| formatter.format(input).to_string()) as Theirs
    }};
}

fn date_set(locale: &Locale, fields: Fields, length: Length) -> Theirs {
    match fields {
        Fields::Weekday => icu!(locale, fieldsets::E::for_length(length)),
        Fields::DayWeekday => icu!(locale, fieldsets::DE::for_length(length)),
        Fields::MonthDay => icu!(locale, fieldsets::MD::for_length(length)),
        Fields::MonthDayWeekday => icu!(locale, fieldsets::MDE::for_length(length)),
        Fields::YearMonthDay => icu!(locale, fieldsets::YMD::for_length(length)),
        Fields::YearMonthDayWeekday => icu!(locale, fieldsets::YMDE::for_length(length)),
    }
}

fn time_set(locale: &Locale, precision: TimePrecision, style: Option<Style>) -> Theirs {
    let set = fieldsets::T::medium().with_time_precision(precision);
    match style {
        None => icu!(locale, set),
        Some(Style::Long) => icu!(locale, set.with_zone(zone::LocalizedOffsetLong), zoned),
        Some(Style::Short) => icu!(locale, set.with_zone(zone::LocalizedOffsetShort), zoned),
    }
}

fn datetime_set(
    locale: &Locale,
    fields: Fields,
    length: Length,
    precision: TimePrecision,
    style: Option<Style>,
) -> Theirs {
    macro_rules! of {
        ($set:ty) => {{
            let set = <$set>::for_length(length).with_time_precision(precision);
            match style {
                None => icu!(locale, set),
                Some(Style::Long) => icu!(locale, set.with_zone(zone::LocalizedOffsetLong), zoned),
                Some(Style::Short) => {
                    icu!(locale, set.with_zone(zone::LocalizedOffsetShort), zoned)
                }
            }
        }};
    }
    match fields {
        Fields::Weekday if style.is_none() => overlap(locale, length, precision),
        Fields::Weekday => of!(fieldsets::ET),
        Fields::DayWeekday => of!(fieldsets::DET),
        Fields::MonthDay => of!(fieldsets::MDT),
        Fields::MonthDayWeekday => of!(fieldsets::MDET),
        Fields::YearMonthDay => of!(fieldsets::YMDT),
        Fields::YearMonthDayWeekday => of!(fieldsets::YMDET),
    }
}

/// ICU4X's `ET` without a zone: its formatter's pattern, written by ICU4X with the names that
/// pattern loads. ICU4X 2.4's `ET` formatter loads the names of its pattern with seconds alone,
/// and the pattern its data generator chooses at `TimePrecision::Hour` in de, es, fr and he is
/// CLDR's 12-hour `Eh`, whose day period it then lacks.
fn overlap(locale: &Locale, length: Length, precision: TimePrecision) -> Theirs {
    let set = fieldsets::ET::for_length(length).with_time_precision(precision);
    let formatter = DateTimeFormatter::try_new(locale.into(), set).expect("data");
    let locale = locale.clone();
    Box::new(move |input: &Zoned| {
        let plain = IcuDateTime {
            date: input.date,
            time: input.time,
        };
        let pattern = formatter.format(&plain).pattern();
        let mut names =
            FixedCalendarDateTimeNames::<Gregorian>::try_new((&locale).into()).expect("data");
        let gregorian = IcuDateTime {
            date: input.date.to_calendar(Gregorian),
            time: input.time,
        };
        names
            .include_for_pattern(&pattern)
            .expect("the pattern's names")
            .format(&gregorian)
            .try_write_to_string()
            .expect("every name loaded")
            .into_owned()
    })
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
}

/// An instant compared: a day, a time, and an offset in minutes.
#[derive(Debug, Clone)]
struct Instant {
    day: Day,
    hour: u8,
    minute: u8,
    offset: Option<i16>,
}

impl Instant {
    /// The ISO text of the offset.
    fn offset(&self) -> String {
        match self.offset {
            None => String::new(),
            Some(0) => "Z".to_owned(),
            Some(minutes) => {
                let sign = if minutes < 0 { '-' } else { '+' };
                let minutes = minutes.unsigned_abs();
                format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
            }
        }
    }

    /// The value of `operand`'s schema at the instant.
    fn value(&self, operand: Operand) -> Value {
        let clock = format!("{:02}:{:02}:00{}", self.hour, self.minute, self.offset());
        let (kind, text) = match operand {
            Operand::Date => ("date", self.day.text.clone()),
            Operand::Time => ("offset_time", clock),
            Operand::DateTime => ("date_time", format!("{}T{clock}", self.day.text)),
        };
        cldr::read(kind, &text).expect("an ISO value")
    }

    /// The instant as ICU4X takes it.
    fn icu(&self) -> Zoned {
        let date = IsoDate::try_new_iso(i32::from(self.day.year), self.day.month, self.day.day)
            .expect("a date");
        let seconds = i32::from(self.offset.unwrap_or(0)) * 60;
        ZonedDateTime {
            date,
            time: IsoTime::try_new(self.hour, self.minute, 0, 0).expect("a time"),
            zone: TimeZone::UNKNOWN.with_offset(Some(
                UtcOffset::try_from_seconds(seconds).expect("an offset"),
            )),
        }
    }
}

/// The schema of a call's operand.
#[derive(Debug, Clone, Copy)]
enum Operand {
    Date,
    Time,
    DateTime,
}

/// The instants of each kind compared.
struct Instants {
    /// Each day of 2000 to 2030, at 00:00.
    days: Vec<Instant>,
    /// The days of the years, at 09:05.
    years: Vec<Instant>,
    /// The times on 1 January 2000.
    times: Vec<Instant>,
    /// The times on 1 January 2000 at each offset.
    zoned_times: Vec<Instant>,
    /// The first day of each month of 2000 to 2030 at each time.
    firsts: Vec<Instant>,
    /// The first day of each month of 2000 to 2030 at 00:00.
    midnights: Vec<Instant>,
    /// 1 January of each year of 2000 to 2030 at 09:05 at each offset.
    zoned_firsts: Vec<Instant>,
}

impl Instants {
    fn new() -> Self {
        let at = |day: &Day, (hour, minute): (u8, u8), offset| Instant {
            day: day.clone(),
            hour,
            minute,
            offset,
        };
        let days: Vec<Day> = (2000..=2030u16)
            .flat_map(|year| {
                (1..=12u8).flat_map(move |month| {
                    (1..=31u8).filter_map(move |day| Day::new(year, month, day))
                })
            })
            .collect();
        let years: Vec<Day> = (0..=3000u16)
            .chain([9999])
            .flat_map(|year| [Day::new(year, 3, 4), Day::new(year, 12, 31)])
            .chain([Day::new(0, 1, 1)])
            .flatten()
            .collect();
        let firsts: Vec<&Day> = days.iter().filter(|day| day.day == 1).collect();
        let new_year = Day::new(2000, 1, 1).expect("a day");
        Self {
            days: days.iter().map(|day| at(day, (0, 0), None)).collect(),
            years: years.iter().map(|day| at(day, (9, 5), None)).collect(),
            times: TIMES
                .iter()
                .map(|time| at(&new_year, *time, None))
                .collect(),
            zoned_times: TIMES
                .iter()
                .flat_map(|time| OFFSETS.map(|offset| at(&new_year, *time, Some(offset))))
                .collect(),
            firsts: firsts
                .iter()
                .flat_map(|day| TIMES.map(|time| at(day, time, None)))
                .collect(),
            midnights: firsts.iter().map(|day| at(day, (0, 0), None)).collect(),
            zoned_firsts: firsts
                .iter()
                .filter(|day| day.month == 1)
                .flat_map(|day| OFFSETS.map(|offset| at(day, (9, 5), Some(offset))))
                .collect(),
        }
    }
}

/// One call compared: its options, its operand's schema, the instants, and ICU4X's formatter.
struct Case<'i> {
    call: String,
    operand: Operand,
    instants: &'i [Instant],
    theirs: Theirs,
    /// Whether ICU4X's pattern is CLDR 49's German `GyMMMMEd` before year 1000.
    week_year: bool,
}

/// The cases of one language.
fn cases<'i>(locale: &Locale, instants: &'i Instants) -> Vec<Case<'i>> {
    let mut cases = Vec::new();
    for (fields_name, fields) in FIELDS {
        for (length_name, length) in LENGTHS {
            let week_year = fields == Fields::YearMonthDayWeekday && length == Length::Long;
            let call = format!(":date fields={fields_name} length={length_name}");
            cases.push(Case {
                call: call.clone(),
                operand: Operand::Date,
                instants: &instants.days,
                theirs: date_set(locale, fields, length),
                week_year,
            });
            if fields.year() {
                cases.push(Case {
                    call,
                    operand: Operand::Date,
                    instants: &instants.years,
                    theirs: date_set(locale, fields, length),
                    week_year,
                });
            }
            for (precision_name, precision) in PRECISIONS {
                let call = format!(
                    ":datetime dateFields={fields_name} dateLength={length_name} timePrecision={precision_name}"
                );
                let theirs = || datetime_set(locale, fields, length, precision, None);
                cases.push(Case {
                    call: call.clone(),
                    operand: Operand::DateTime,
                    instants: &instants.firsts,
                    theirs: theirs(),
                    week_year,
                });
                cases.push(Case {
                    call: call.clone(),
                    operand: Operand::Date,
                    instants: &instants.midnights,
                    theirs: theirs(),
                    week_year,
                });
                if fields.year() && precision == TimePrecision::Minute {
                    cases.push(Case {
                        call: call.clone(),
                        operand: Operand::DateTime,
                        instants: &instants.years,
                        theirs: theirs(),
                        week_year,
                    });
                }
                for (style_name, style) in STYLES {
                    cases.push(Case {
                        call: format!("{call} timeZoneStyle={style_name}"),
                        operand: Operand::DateTime,
                        instants: &instants.zoned_firsts,
                        theirs: datetime_set(locale, fields, length, precision, Some(style)),
                        week_year,
                    });
                }
            }
        }
    }
    for (precision_name, precision) in PRECISIONS {
        let call = format!(":time precision={precision_name}");
        for (style_name, style) in STYLES {
            cases.push(Case {
                call: format!("{call} timeZoneStyle={style_name}"),
                operand: Operand::Time,
                instants: &instants.zoned_times,
                theirs: time_set(locale, precision, Some(style)),
                week_year: false,
            });
        }
        cases.push(Case {
            call,
            operand: Operand::Time,
            instants: &instants.times,
            theirs: time_set(locale, precision, None),
            week_year: false,
        });
    }
    cases
}

/// The message `probe.c<index>` over the argument `v`.
struct Probe {
    id: String,
    value: Value,
}

impl Message for Probe {
    fn id(&self) -> &str {
        &self.id
    }

    fn arg(&self, key: &str) -> Option<&dyn Arg> {
        (key == "v").then_some(&self.value as &dyn Arg)
    }
}

/// ICU4X's text, with the year of the era in place of the letter `Y` where its pattern is
/// CLDR 49's German `GyMMMMEd`, `d MMMM Y G, E`: ICU4X 2.4 writes its week-based year `Y` as
/// the letter, and the fixture writes the year of the era.
fn week_year(language: &str, case: &Case<'_>, year: u16, theirs: String) -> String {
    if language == "de" && case.week_year && year < 1000 {
        theirs.replace(" Y ", &format!(" {} ", year.max(1)))
    } else {
        theirs
    }
}

#[test]
#[ignore = "the per-merge tier: CI's per-merge job runs it with --ignored"]
fn dates_and_times_equal_icu4x() {
    let instants = Instants::new();
    let mut differences = Differences::default();
    for language in LANGUAGES {
        let locale: Locale = language.parse().expect("a locale");
        let cases = cases(&locale, &instants);
        let mut messages = String::from("[probe]\n");
        for (index, case) in cases.iter().enumerate() {
            messages.push_str(&format!("c{index} = {{$v {}}}\n", case.call));
        }
        let context = context(language, &messages);
        for (index, case) in cases.iter().enumerate() {
            for instant in case.instants {
                let probe = Probe {
                    id: format!("probe.c{index}"),
                    value: instant.value(case.operand),
                };
                let theirs = (case.theirs)(&instant.icu());
                let theirs = week_year(language, case, instant.day.year, theirs);
                let at = format!(
                    "{language} {{{} {}}} {:?}",
                    instant.value(case.operand).text(),
                    case.call,
                    case.operand
                );
                differences.check(&at, &plain(&context, &probe), &theirs);
            }
        }
    }
    differences.assert_none("dates and times");
}
