//! The calendar's names and the formats `date`, `siros:offset`, `time` and `datetime`: MF2's
//! `:date`, `:time` and `:datetime` (spec/functions/datetime.md), their patterns chosen as
//! ICU4X 2.4's data generator chooses them for the semantic field sets (icu_provider_source
//! 2.4.0, `datetime/semantic_skeletons.rs`; icu_datetime 2.4.0, `raw/neo.rs`):
//!
//! - a date is the field set its `fields` name, at its `length`: `weekday` `E`, `day-weekday`
//!   `DE`, `month-day` `MD`, `month-day-weekday` `MDE`, `year-month-day` `YMD`,
//!   `year-month-day-weekday` `YMDE`. The year, the month and the day take the widths of the
//!   Gregorian `dateSkeletons` of the length; without a year the month is wide at `long` and
//!   abbreviated at `medium`, and the day numeric at both; the weekday is wide at `long` and
//!   abbreviated at the other lengths (`gen_date_components`). The Gregorian `availableFormats`
//!   give the pattern. A field set with a year has three patterns: the year as the length
//!   writes it, the full year, and the full year with its era (`make_packed_skeleton_data`); a
//!   year from 1950 to 2049 takes the first, a year before 1000 the third, every other year the
//!   second (`resolve_date_variant`, and icu_calendar's Gregorian year ambiguity).
//! - a time is the hour, with minutes at `precision=minute` and with minutes and seconds at
//!   `precision=second`, from the generic calendar's `availableFormats`, its hour cycle that of
//!   the generic `timeSkeletons` (`gen_time_components`, `preferred_hour_cycle`). A
//!   `timeZoneStyle` joins the offset, `long` or `short`, by the Gregorian `appendItems`
//!   `Timezone` pattern (ICU4X's `with_zone` of `LocalizedOffsetLong` and
//!   `LocalizedOffsetShort`). A value without an offset gives Bad Operand with a
//!   `timeZoneStyle`.
//! - an offset writes the `gmtFormat` around the number's sign, the hours and the minutes after
//!   the `units.json` duration separator: `short` pads no hours and writes minutes other than
//!   zero, `long` pads the hours and always writes the minutes (icu_datetime 2.4.0,
//!   `format/time_zone.rs`, `LocalizedOffsetFormat`; icu_provider_source,
//!   `time_zones/convert.rs`).
//! - a date and time joins the date of `dateFields` at `dateLength` and the time of
//!   `timePrecision` with the Gregorian `dateTimeFormats-atTime` pattern of the date's length,
//!   the time joining its offset first under a `timeZoneStyle` (`datetimepattern_convert` in
//!   `datetime/names.rs`). The weekday and a time without an offset take one pattern, the field
//!   set `ET` of the Gregorian `availableFormats` (`try_new_overlap_with_skeleton`). A date
//!   without a time takes 00:00:00 (spec/functions/datetime.md, "Date and Time Operands").
//! - `hour12` requests the skeleton hour `h` (`true`) or `H` (`false`), and sets every hour of
//!   the chosen pattern to that symbol (icu_datetime 2.4.0's `naively_apply_hour_cycle`); a date
//!   and time under `hour12` joins the weekday and the time with `dateTimeFormats-atTime`. A
//!   flexible day period `B` writes the language's `dayPeriodRuleSet` name of the hour where a
//!   pattern writes one, and the period elsewhere (`needs_flexible_day_periods`). `:date` takes
//!   `hour12` and writes nothing of it, so its resolved value carries it to a later call.
//! - `timeZone` moves a value with an offset, its date with it, to `UTC` or `±hh:mm` by the
//!   civil-day arithmetic of Hinnant's `days_from_civil` and `civil_from_days`, and gives a value
//!   without one the zone; `input` on a value without an offset gives Bad Operand.

use crate::cldr::{Cldr, CldrError, File};
use crate::skeleton::{self, Chosen, Entry, Field, Glue, Item, Joint, Skeleton, Symbol};

use super::message::{
    Choice, Declarations, Format, Part, Pattern, Piece, Selector, join, parts, text, var,
};
use super::number::Signs;
use super::{CATEGORIES, Out, joined};

/// The date fields of `:date`, the default first.
const FIELDS: Choice = Choice {
    name: "fields",
    default: "year-month-day",
    others: &[
        "weekday",
        "day-weekday",
        "month-day",
        "month-day-weekday",
        "year-month-day-weekday",
    ],
};

/// The lengths of `:date`.
const LENGTH: Choice = Choice {
    name: "length",
    default: "medium",
    others: &["short", "long"],
};

/// The precisions of `:time`.
const PRECISION: Choice = Choice {
    name: "precision",
    default: "minute",
    others: &["hour", "second"],
};

/// The date fields of `:datetime`.
const DATE_FIELDS: Choice = Choice {
    name: "dateFields",
    ..FIELDS
};

/// The date lengths of `:datetime`.
const DATE_LENGTH: Choice = Choice {
    name: "dateLength",
    ..LENGTH
};

/// The time precisions of `:datetime`.
const TIME_PRECISION: Choice = Choice {
    name: "timePrecision",
    ..PRECISION
};

/// The widths of an offset.
const WIDTH: Choice = Choice {
    name: "width",
    default: "short",
    others: &["long"],
};

/// The setting of the option `timeZoneStyle`, which has no default.
const ZONE_STYLE: (&str, &str) = ("optional.timeZoneStyle", "long short");

/// The `let` field that names a call's `timeZoneStyle`, `none` without one.
fn zone_style(declared: &mut Declarations) -> Selector {
    declared.field("zone_style", "timeZoneStyle else 'none'", &[]);
    Selector::field("zone_style", "none", &["long", "short"])
}

/// A selector value the tool defines no pattern for.
fn undefined(value: &str) -> CldrError {
    CldrError::Value {
        value: value.to_owned(),
    }
}

/// A value of `fields` and `dateFields`: an ICU4X date field set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DateFields {
    Weekday,
    DayWeekday,
    MonthDay,
    MonthDayWeekday,
    YearMonthDay,
    YearMonthDayWeekday,
}

impl DateFields {
    fn named(text: &str) -> Result<Self, CldrError> {
        Ok(match text {
            "weekday" => Self::Weekday,
            "day-weekday" => Self::DayWeekday,
            "month-day" => Self::MonthDay,
            "month-day-weekday" => Self::MonthDayWeekday,
            "year-month-day" => Self::YearMonthDay,
            "year-month-day-weekday" => Self::YearMonthDayWeekday,
            other => return Err(undefined(other)),
        })
    }

    const fn year(self) -> bool {
        matches!(self, Self::YearMonthDay | Self::YearMonthDayWeekday)
    }

    const fn month(self) -> bool {
        matches!(
            self,
            Self::MonthDay | Self::MonthDayWeekday | Self::YearMonthDay | Self::YearMonthDayWeekday
        )
    }

    const fn day(self) -> bool {
        !matches!(self, Self::Weekday)
    }

    const fn weekday(self) -> bool {
        matches!(
            self,
            Self::Weekday | Self::DayWeekday | Self::MonthDayWeekday | Self::YearMonthDayWeekday
        )
    }
}

/// A value of `length` and `dateLength`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
    Long,
    Medium,
    Short,
}

impl Length {
    fn named(text: &str) -> Result<Self, CldrError> {
        Ok(match text {
            "long" => Self::Long,
            "medium" => Self::Medium,
            "short" => Self::Short,
            other => return Err(undefined(other)),
        })
    }

    /// Its CLDR key.
    const fn key(self) -> &'static str {
        match self {
            Self::Long => "long",
            Self::Medium => "medium",
            Self::Short => "short",
        }
    }
}

/// A value for each length.
struct Lengths<T> {
    long: T,
    medium: T,
    short: T,
}

impl<T> Lengths<T> {
    fn try_new(mut of: impl FnMut(Length) -> Result<T, CldrError>) -> Result<Self, CldrError> {
        Ok(Self {
            long: of(Length::Long)?,
            medium: of(Length::Medium)?,
            short: of(Length::Short)?,
        })
    }

    const fn of(&self, length: Length) -> &T {
        match length {
            Length::Long => &self.long,
            Length::Medium => &self.medium,
            Length::Short => &self.short,
        }
    }
}

/// A value of `precision` and `timePrecision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Precision {
    Hour,
    Minute,
    Second,
}

impl Precision {
    fn named(text: &str) -> Result<Self, CldrError> {
        Ok(match text {
            "hour" => Self::Hour,
            "minute" => Self::Minute,
            "second" => Self::Second,
            other => return Err(undefined(other)),
        })
    }
}

/// A value for each precision.
struct Precisions<T> {
    hour: T,
    minute: T,
    second: T,
}

impl<T> Precisions<T> {
    const fn of(&self, precision: Precision) -> &T {
        match precision {
            Precision::Hour => &self.hour,
            Precision::Minute => &self.minute,
            Precision::Second => &self.second,
        }
    }
}

/// A value of the `let` field `zone_style`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Zone {
    None,
    Long,
    Short,
}

impl Zone {
    fn named(text: &str) -> Result<Self, CldrError> {
        Ok(match text {
            "none" => Self::None,
            "long" => Self::Long,
            "short" => Self::Short,
            other => return Err(undefined(other)),
        })
    }

    /// The call that writes the offset; `None` for no zone.
    const fn call(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Long => Some("siros:offset width=long"),
            Self::Short => Some("siros:offset"),
        }
    }
}

/// The value of each date field set.
struct ByFields<T> {
    weekday: T,
    day_weekday: T,
    month_day: T,
    month_day_weekday: T,
    year_month_day: T,
    year_month_day_weekday: T,
}

impl<T> ByFields<T> {
    fn try_new(mut of: impl FnMut(DateFields) -> Result<T, CldrError>) -> Result<Self, CldrError> {
        Ok(Self {
            weekday: of(DateFields::Weekday)?,
            day_weekday: of(DateFields::DayWeekday)?,
            month_day: of(DateFields::MonthDay)?,
            month_day_weekday: of(DateFields::MonthDayWeekday)?,
            year_month_day: of(DateFields::YearMonthDay)?,
            year_month_day_weekday: of(DateFields::YearMonthDayWeekday)?,
        })
    }

    const fn of(&self, fields: DateFields) -> &T {
        match fields {
            DateFields::Weekday => &self.weekday,
            DateFields::DayWeekday => &self.day_weekday,
            DateFields::MonthDay => &self.month_day,
            DateFields::MonthDayWeekday => &self.month_day_weekday,
            DateFields::YearMonthDay => &self.year_month_day,
            DateFields::YearMonthDayWeekday => &self.year_month_day_weekday,
        }
    }
}

/// The `let` field a time field's variable reads, declared: the value's clock, 00:00:00 for a
/// date without a time (spec/functions/datetime.md, "Date and Time Operands"), and absent for a
/// value with neither; `None` for a field of the date.
fn clock(symbol: Symbol, declared: &mut Declarations) -> Option<&'static str> {
    const HOUR: &str = "if(day? and not hour?, 0, hour)";
    let (name, expression) = match symbol {
        Symbol::Second => {
            declared.field("seconds", "second else 0", &[]);
            return Some("seconds");
        }
        Symbol::Minute => {
            declared.field("clock_minute", "minute else 0", &[]);
            return Some("clock_minute");
        }
        Symbol::Hour23 => {
            declared.field("clock_hour", HOUR, &[]);
            return Some("clock_hour");
        }
        Symbol::Hour12 => ("clock_hour12", "(clock_hour + 11) % 12 + 1"),
        Symbol::Hour11 => ("clock_hour11", "clock_hour % 12"),
        Symbol::AmPm => ("clock_period", "clock_hour >= 12"),
        _ => return None,
    };
    declared.field("clock_hour", HOUR, &[]);
    declared.field(name, expression, &["clock_hour"]);
    Some(name)
}

/// A value of the `let` field `cycle`: MF2's `hour12` (spec/functions/datetime.md, "Date and
/// Time Override Options"), the language's hour cycle without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cycle {
    Language,
    /// `hour12=true`: ICU4X's `h12`, hours 1 to 12.
    Twelve,
    /// `hour12=false`: ICU4X's `h23`, hours 0 to 23.
    TwentyThree,
}

impl Cycle {
    fn named(text: &str) -> Result<Self, CldrError> {
        Ok(match text {
            "language" => Self::Language,
            "true" => Self::Twelve,
            "false" => Self::TwentyThree,
            other => return Err(undefined(other)),
        })
    }

    /// The hour symbol it gives each hour field; `None` for the language's own.
    const fn hour(self) -> Option<Symbol> {
        match self {
            Self::Language => None,
            Self::Twelve => Some(Symbol::Hour12),
            Self::TwentyThree => Some(Symbol::Hour23),
        }
    }
}

/// The `let` field that names a call's `hour12`, `language` without one.
fn cycle(declared: &mut Declarations) -> Selector {
    declared.field("cycle", "hour12 else 'language'", &[]);
    Selector::field("cycle", "language", &["true", "false"])
}

/// Each hour field of `chosen` written with `hour`: ICU4X's patterns of an explicit hour cycle
/// (`naively_apply_hour_cycle` in `provider/pattern/hour_cycle.rs`, and `iter_items` in
/// `raw/neo.rs`, which gives each hour field the preferences' cycle).
fn cycled(mut chosen: Chosen, hour: Option<Symbol>) -> Chosen {
    if let Some(hour) = hour {
        for item in &mut chosen.items {
            if let Item::Field(field) = item
                && matches!(
                    field.symbol,
                    Symbol::Hour11 | Symbol::Hour12 | Symbol::Hour23
                )
            {
                field.symbol = hour;
            }
        }
    }
    chosen
}

/// The `let` fields of MF2's `timeZone` (spec/functions/datetime.md, "Date and Time Override
/// Options"), declared first: a value with an offset moves to the option's offset, its date with
/// it; a value without one takes the option's offset as its own. The days count from
/// 0000-03-01 (Hinnant's `days_from_civil` and `civil_from_days`, floored).
fn zoned(declared: &mut Declarations) {
    declared.field("moved", "to_offset? and utc_offset?", &[]);
    declared.field(
        "moved_minute",
        "hour * 60 + minute - utc_offset + to_offset",
        &[],
    );
    let civil: [(&str, &str, &[&str]); 11] = [
        ("civil_year", "year - (month <= 2)", &[]),
        ("civil_era", "civil_year / 400", &["civil_year"]),
        (
            "civil_yoe",
            "civil_year - civil_era * 400",
            &["civil_year", "civil_era"],
        ),
        (
            "civil_doy",
            "(153 * (month + if(month > 2, -3, 9)) + 2) / 5 + day - 1",
            &[],
        ),
        (
            "moved_days",
            "civil_era * 146097 + civil_yoe * 365 + civil_yoe / 4 - civil_yoe / 100 + civil_doy + moved_minute / 1440",
            &["civil_era", "civil_yoe", "civil_doy", "moved_minute"],
        ),
        ("moved_era", "moved_days / 146097", &["moved_days"]),
        (
            "moved_doe",
            "moved_days - moved_era * 146097",
            &["moved_days", "moved_era"],
        ),
        (
            "moved_yoe",
            "(moved_doe - moved_doe / 1460 + moved_doe / 36524 - moved_doe / 146096) / 365",
            &["moved_doe"],
        ),
        (
            "moved_doy",
            "moved_doe - (365 * moved_yoe + moved_yoe / 4 - moved_yoe / 100)",
            &["moved_doe", "moved_yoe"],
        ),
        ("moved_mp", "(5 * moved_doy + 2) / 153", &["moved_doy"]),
        (
            "moved_month",
            "moved_mp + if(moved_mp < 10, 3, -9)",
            &["moved_mp"],
        ),
    ];
    for (name, expression, needs) in civil {
        declared.field(name, expression, needs);
    }
    declared.replace(
        "year",
        "if(moved, moved_yoe + moved_era * 400 + (moved_month <= 2), year)",
        &["moved", "moved_yoe", "moved_era", "moved_month"],
    );
    declared.replace(
        "month",
        "if(moved, moved_month, month)",
        &["moved", "moved_month"],
    );
    declared.replace(
        "day",
        "if(moved, moved_doy - (153 * moved_mp + 2) / 5 + 1, day)",
        &["moved", "moved_doy", "moved_mp"],
    );
    let moved = ["moved", "moved_minute"];
    declared.replace("hour", "if(moved, moved_minute % 1440 / 60, hour)", &moved);
    declared.replace("minute", "if(moved, moved_minute % 60, minute)", &moved);
    for (field, given) in [
        ("zulu", "to_utc"),
        ("unknown_offset", "to_unknown"),
        ("zone_sign", "to_sign"),
        ("zone_hours", "to_hours"),
        ("zone_minutes", "to_minutes"),
    ] {
        declared.replace(field, &format!("if(to_offset?, {given}, {field})"), &[]);
    }
}

/// A value for each hour cycle.
struct Cycles<T> {
    language: T,
    twelve: T,
    twenty_three: T,
}

impl<T> Cycles<T> {
    fn try_new(mut of: impl FnMut(Cycle) -> Result<T, CldrError>) -> Result<Self, CldrError> {
        Ok(Self {
            language: of(Cycle::Language)?,
            twelve: of(Cycle::Twelve)?,
            twenty_three: of(Cycle::TwentyThree)?,
        })
    }

    const fn of(&self, cycle: Cycle) -> &T {
        match cycle {
            Cycle::Language => &self.language,
            Cycle::Twelve => &self.twelve,
            Cycle::TwentyThree => &self.twenty_three,
        }
    }
}

/// The settings of MF2's `timeZone`: a time zone other than a name, inherited, and Bad Operand
/// for `input` on a value without an offset.
const TIME_ZONE: [(&str, &str); 2] = [
    ("optional.timeZone", "{:time_zone}"),
    ("check", "to_input: utc_offset?"),
];

/// The setting of MF2's `hour12`.
const HOUR12: (&str, &str) = ("optional.hour12", "true false");

/// What a pattern's variables read: which stand-alone weekday names differ from the format
/// names, and whether the `[tables]` hold flexible day period names.
#[derive(Debug, Clone, Copy)]
struct Vars {
    standalone: StandAlone,
    flexible: bool,
}

/// Whether the stand-alone weekday names of each width differ from the format names: the
/// `[tables]` hold them where they do.
#[derive(Debug, Clone, Copy)]
struct StandAlone {
    abbreviated: bool,
    wide: bool,
}

/// One calendar file of the language and the path of its calendar.
struct Doc {
    file: File,
    base: Vec<String>,
}

impl Doc {
    fn read(cldr: &Cldr, calendar: &str) -> Result<Self, CldrError> {
        let file = cldr.main("cldr-dates-full", &format!("ca-{calendar}.json"))?;
        let base = ["main", &cldr.language, "dates", "calendars", calendar]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        Ok(Self { file, base })
    }

    fn at(&self, rest: &[&str]) -> Vec<String> {
        self.base
            .iter()
            .cloned()
            .chain(rest.iter().map(|s| (*s).to_owned()))
            .collect()
    }

    fn text(&self, rest: &[&str]) -> Result<&str, CldrError> {
        let path = self.at(rest);
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        self.file.text(&path)
    }

    fn object(
        &self,
        rest: &[&str],
    ) -> Result<&serde_json::Map<String, serde_json::Value>, CldrError> {
        let path = self.at(rest);
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        self.file.object(&path)
    }

    fn refused(&self, rest: &[&str], value: &str) -> CldrError {
        let path = self.at(rest);
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        self.file.form(&path, value)
    }

    /// The pattern at `rest`, read as ICU4X reads it.
    fn pattern(&self, rest: &[&str]) -> Result<Vec<Item>, CldrError> {
        let text = self.text(rest)?;
        skeleton::pattern(text).map_err(|_| self.refused(rest, text))
    }

    /// The calendar's `availableFormats`, ordered by skeleton (`parse_skeletons` in
    /// `datetime/available_formats.rs`): `-alt-ascii` patterns dropped, `-count-` variants one
    /// skeleton's, and of two keys with one skeleton the later key's.
    fn available(&self) -> Result<Vec<(Skeleton, Entry)>, CldrError> {
        let at = ["dateTimeFormats", "availableFormats"];
        let mut keyed: Vec<(&str, &str, &str)> = Vec::new();
        for (key, value) in self.object(&at)? {
            let key_at = joined(&at, &[key.as_str()]);
            let pattern = value.as_str().ok_or_else(|| self.refused(&key_at, key))?;
            if key.ends_with("-alt-ascii") {
                continue;
            }
            let (skeleton, category) = key.split_once("-count-").unwrap_or((key, "other"));
            if !CATEGORIES.contains(&category) {
                return Err(self.refused(&key_at, category));
            }
            keyed.push((skeleton, category, pattern));
        }
        keyed.sort_unstable();
        let mut skeletons: Vec<(Skeleton, Entry)> = Vec::new();
        let mut rest = keyed.as_slice();
        while let Some((first, _)) = rest.split_first() {
            let count = rest.iter().take_while(|(key, ..)| *key == first.0).count();
            let (group, tail) = rest.split_at_checked(count).unwrap_or((rest, &[]));
            rest = tail;
            let key_at = joined(&at, &[first.0]);
            if let Some((fields, entry)) = self.entry(&key_at, first.0, group)? {
                match skeletons.iter_mut().find(|(known, _)| *known == fields) {
                    Some((_, known)) => *known = entry,
                    None => skeletons.push((fields, entry)),
                }
            }
        }
        skeletons.sort_by(|(a, _), (b, _)| a.cmp(b));
        Ok(skeletons)
    }

    /// The entry of one skeleton's patterns, its `other` pattern the one ICU4X matches; `None`
    /// for a skeleton ICU4X skips.
    fn entry(
        &self,
        key_at: &[&str],
        key: &str,
        group: &[(&str, &str, &str)],
    ) -> Result<Option<(Skeleton, Entry)>, CldrError> {
        let mut other = None;
        for (_, category, text) in group {
            let items = skeleton::pattern(text).map_err(|_| self.refused(key_at, text))?;
            if *category == "other" {
                other = Some(items);
            }
        }
        let items = other.ok_or_else(|| self.refused(key_at, key))?;
        let Some(fields) = skeleton::skeleton(key).map_err(|_| self.refused(key_at, key))? else {
            return Ok(None);
        };
        let entry = Entry {
            items,
            plural: group.len() > 1,
        };
        Ok(Some((fields, entry)))
    }

    /// The pattern of a pattern chosen for the field set at `at`, its variables declared.
    fn variant(
        &self,
        chosen: &Chosen,
        at: &[&str],
        vars: Vars,
        declared: &mut Declarations,
    ) -> Result<Pattern, CldrError> {
        if chosen.plural {
            return Err(self.refused(at, "a pattern with plural variants"));
        }
        let mut pattern = Pattern::new();
        for item in &chosen.items {
            let field = match item {
                Item::Text(run) => {
                    pattern.push(text(run));
                    continue;
                }
                Item::Field(field) => *field,
                // CLDR 49's German `GyMMMMEd` writes its year as the week-based year `Y`,
                // which ICU4X 2.4 writes as the letter; the pattern writes the year of the era.
                Item::Unread('Y', width) => Field {
                    symbol: Symbol::Year,
                    width: u8::try_from(*width).map_err(|_| self.refused(at, "Y"))?,
                },
                Item::Unread(letter, width) => {
                    return Err(self.refused(at, &letter.to_string().repeat(*width)));
                }
            };
            let piece =
                variable(field, vars, declared).ok_or_else(|| self.refused(at, &shown(field)))?;
            pattern.push(piece);
        }
        Ok(pattern)
    }

    /// The `dateFormats` of each length ICU4X reads, refused where CLDR gives a numbering system
    /// to a pattern (`apply_numeric_overrides` in `datetime/names.rs`).
    fn numbering(&self) -> Result<(), CldrError> {
        for length in ["short", "medium", "long"] {
            let at = self.at(&["dateFormats", length]);
            let at: Vec<&str> = at.iter().map(String::as_str).collect();
            let value = self.file.value(&at)?;
            if !value.is_string() {
                return Err(self.file.form(&at, &value.to_string()));
            }
        }
        Ok(())
    }

    /// The hour of the first `timeSkeletons` pattern, from `full`, that has one
    /// (`preferred_hour_cycle`): `h` for a 12-hour cycle, `H` for a 24-hour one.
    fn hour(&self) -> Result<Symbol, CldrError> {
        for length in ["full", "long", "medium", "short"] {
            let at = ["timeSkeletons", length];
            for item in self.pattern(&at)? {
                if let Item::Field(Field { symbol, .. }) = item {
                    match symbol {
                        Symbol::Hour11 | Symbol::Hour12 => return Ok(Symbol::Hour12),
                        Symbol::Hour23 => return Ok(Symbol::Hour23),
                        _ => {}
                    }
                }
            }
        }
        Err(self.refused(&["timeSkeletons"], "no hour"))
    }

    /// Whether a pattern writes a flexible day period `B`: a `timeFormats` or `timeSkeletons`
    /// pattern, or an `availableFormats` pattern whose skeleton has none
    /// (`needs_flexible_day_periods` in icu_provider_source 2.4.0's `datetime/names.rs`).
    fn flexes(&self) -> Result<bool, CldrError> {
        for group in ["timeFormats", "timeSkeletons"] {
            for length in ["full", "long", "medium", "short"] {
                if self.text(&[group, length])?.contains('B') {
                    return Ok(true);
                }
            }
        }
        let at = ["dateTimeFormats", "availableFormats"];
        for (key, value) in self.object(&at)? {
            let key_at = joined(&at, &[key.as_str()]);
            let pattern = value.as_str().ok_or_else(|| self.refused(&key_at, key))?;
            if pattern.contains('B') && !key.contains('B') {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The `dateTimeFormats-atTime` patterns, `{0}` the time and `{1}` the date.
    fn glue(&self) -> Result<Glue, CldrError> {
        let joints = |length: &str| {
            let at = ["dateTimeFormats-atTime", "standard", length];
            let written = self.text(&at)?;
            let parts = parts(written, &['0', '1']).ok_or_else(|| self.refused(&at, written))?;
            Ok(parts
                .into_iter()
                .map(|part| match part {
                    Part::Text(run) => Joint::Text(run),
                    Part::Slot('0') => Joint::Time,
                    Part::Slot(_) => Joint::Date,
                })
                .collect())
        };
        Ok(Glue {
            full: joints("full")?,
            long: joints("long")?,
            medium: joints("medium")?,
            short: joints("short")?,
        })
    }
}

/// The text of a field: its letter, repeated to its width.
fn shown(field: Field) -> String {
    field
        .symbol
        .letter()
        .to_string()
        .repeat(usize::from(field.width))
}

/// The local of a number field: the letter repeated to the width, the number of `source` with
/// `options`, padded to two digits at width 2. `None` at a width past 2.
fn number(field: Field, source: &str, options: &str, declared: &mut Declarations) -> Option<Piece> {
    let pad = match field.width {
        1 => "",
        2 => " minimumIntegerDigits=2",
        _ => return None,
    };
    let name = shown(field);
    declared.local(
        &name,
        &format!("${source} :number{options}{pad}"),
        &[source],
    );
    Some(var(&name))
}

/// The `let` field `name = expression` of a name table, which reads `needs`.
fn named(name: &str, expression: &str, needs: &[&str], declared: &mut Declarations) -> Piece {
    declared.field(name, expression, needs);
    var(name)
}

/// The variable of a field (TR35 Part 4, "Date Field Symbol Table"), declared; `None` for a
/// field the module has no field or table for. A year `y` is the year of the era, written
/// without grouping; `yy` its last two digits.
fn variable(field: Field, vars: Vars, declared: &mut Declarations) -> Option<Piece> {
    let weekday = |table: &str, standalone: bool, declared: &mut Declarations| {
        let (name, table) = if standalone {
            (
                format!("weekday_standalone_{table}"),
                format!("days.standalone.{table}"),
            )
        } else {
            (format!("weekday_{table}"), format!("days.{table}"))
        };
        named(&name, &format!("{table}[weekday]"), &[], declared)
    };
    Some(match (field.symbol, field.width) {
        (Symbol::Era, 1..=3) => named("era_name", "eras[era]", &[], declared),
        (Symbol::Year, 2) => {
            declared.field("year2", "era_year % 100", &[]);
            number(field, "year2", "", declared)?
        }
        (Symbol::Year, 1) => number(field, "era_year", " useGrouping=never", declared)?,
        (Symbol::Year, width) => {
            let name = shown(field);
            let expression =
                format!("$era_year :number useGrouping=never minimumIntegerDigits={width}");
            declared.local(&name, &expression, &[]);
            var(&name)
        }
        (Symbol::Month, 1..=2) => number(field, "month", "", declared)?,
        (Symbol::Month, 3) => named(
            "month_abbreviated",
            "months.abbreviated[month]",
            &[],
            declared,
        ),
        (Symbol::Month, 4) => named("month_wide", "months.wide[month]", &[], declared),
        (Symbol::Day, _) => number(field, "day", "", declared)?,
        (Symbol::Weekday, 1..=3) => weekday("abbreviated", false, declared),
        (Symbol::Weekday, 4) => weekday("wide", false, declared),
        (Symbol::StandAloneWeekday, 3) => {
            weekday("abbreviated", vars.standalone.abbreviated, declared)
        }
        (Symbol::StandAloneWeekday, 4) => weekday("wide", vars.standalone.wide, declared),
        // A flexible day period without names is the period (`get_name_for_day_period` in
        // icu_datetime 2.4.0's `pattern/names.rs`).
        (Symbol::FlexiblePeriod, 1..=3) if vars.flexible => {
            let hour = clock(Symbol::Hour23, declared)?;
            named(
                "period_flexible",
                &format!("periods.flexible[{hour}]"),
                &[hour],
                declared,
            )
        }
        (Symbol::AmPm | Symbol::FlexiblePeriod, 1..=3) => {
            let period = clock(Symbol::AmPm, declared)?;
            named(
                "period_name",
                &format!("periods[{period}]"),
                &[period],
                declared,
            )
        }
        (Symbol::Second, _) => {
            let seconds = clock(Symbol::Second, declared)?;
            let options = " maximumFractionDigits=0 roundingMode=trunc";
            number(field, seconds, options, declared)?
        }
        (Symbol::Hour12 | Symbol::Hour23 | Symbol::Hour11 | Symbol::Minute, _) => {
            let source = clock(field.symbol, declared)?;
            number(field, source, "", declared)?
        }
        _ => return None,
    })
}

/// The separator of a duration pattern's runs of `letters` (`strip_separated_padded_characters`
/// in icu_provider_source's `duration/mod.rs`): one text between each run.
fn separator<'a>(pattern: &'a str, letters: &[char]) -> Option<&'a str> {
    let mut rest = pattern;
    let mut found: Option<&str> = None;
    let (last, leading) = letters.split_last()?;
    for (index, letter) in leading.iter().enumerate() {
        rest = rest.trim_start_matches(*letter);
        let next = letters.get(index + 1)?;
        let (between, after) = rest.split_once(*next)?;
        if found.is_some_and(|known| known != between) {
            return None;
        }
        found = Some(between);
        rest = after;
    }
    rest.trim_start_matches(*last)
        .is_empty()
        .then_some(found)
        .flatten()
}

/// A date's patterns by its year (`resolve_date_variant`).
#[derive(Clone)]
struct Years {
    /// The year as the length writes it, from 1950 to 2049.
    two: Pattern,
    /// The full year.
    full: Pattern,
    /// The full year and its era, before year 1000.
    era: Pattern,
}

impl Years {
    /// The pattern of the `let` field `years`.
    fn of(&self, years: &str) -> Result<Pattern, CldrError> {
        match years {
            "era" => Ok(self.era.clone()),
            "two" => Ok(self.two.clone()),
            "full" => Ok(self.full.clone()),
            other => Err(undefined(other)),
        }
    }
}

/// The fields of a date field set at a length: the era and the year, and the others.
struct Requested {
    era: Option<Field>,
    year: Option<Field>,
    fields: Vec<Field>,
}

/// The date fields of a `dateSkeletons` pattern, at the widths `components::Bag::from` gives
/// them: the era, the year, the month and the day.
#[derive(Default)]
struct Skeletal {
    era: Option<Field>,
    year: Option<Field>,
    month: Option<Field>,
    day: Option<Field>,
}

/// The language's names and its date and time patterns, before the formats declare them.
pub(super) struct Calendar {
    gregorian: Doc,
    generic: Doc,
    /// The Gregorian `availableFormats`, for dates and for a weekday with a time.
    dates: Vec<(Skeleton, Entry)>,
    /// The generic calendar's `availableFormats`, for times.
    times: Vec<(Skeleton, Entry)>,
    /// The hour of the Gregorian hour cycle, `h` or `H`.
    date_hour: Symbol,
    /// The hour of the generic calendar's hour cycle.
    time_hour: Symbol,
    /// The `dateTimeFormats-atTime` patterns.
    glue: Glue,
    months_wide: Vec<String>,
    months_abbreviated: Vec<String>,
    days_wide: Vec<String>,
    days_abbreviated: Vec<String>,
    standalone_wide: Vec<String>,
    standalone_abbreviated: Vec<String>,
    periods: Vec<String>,
    eras: Vec<String>,
    /// The flexible day period name of each hour, when a pattern writes one.
    flexible: Option<Vec<String>>,
    /// The `gmtFormat`'s text before the offset and after it.
    gmt: (String, String),
    /// The text between an offset's hours and its minutes.
    separator: String,
}

impl Calendar {
    pub(super) fn read(cldr: &Cldr) -> Result<Self, CldrError> {
        let gregorian = Doc::read(cldr, "gregorian")?;
        let generic = Doc::read(cldr, "generic")?;
        gregorian.numbering()?;
        generic.numbering()?;
        let names = |path: &[&str], keys: &[&str], numbered: &[&str]| {
            keys.iter()
                .zip(numbered)
                .map(|(key, number)| {
                    let full = joined(path, &[key]);
                    Ok(format!("{number} {}", gregorian.text(&full)?))
                })
                .collect::<Result<Vec<String>, CldrError>>()
        };
        let months = [
            "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12",
        ];
        // The weekdays from Monday, numbered as ISO 8601 numbers them.
        let days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
        let iso = ["1", "2", "3", "4", "5", "6", "7"];
        Ok(Self {
            dates: gregorian.available()?,
            times: generic.available()?,
            date_hour: gregorian.hour()?,
            time_hour: generic.hour()?,
            glue: gregorian.glue()?,
            months_wide: names(&["months", "format", "wide"], &months, &months)?,
            months_abbreviated: names(&["months", "format", "abbreviated"], &months, &months)?,
            days_wide: names(&["days", "format", "wide"], &days, &iso)?,
            days_abbreviated: names(&["days", "format", "abbreviated"], &days, &iso)?,
            standalone_wide: names(&["days", "stand-alone", "wide"], &days, &iso)?,
            standalone_abbreviated: names(&["days", "stand-alone", "abbreviated"], &days, &iso)?,
            periods: names(
                &["dayPeriods", "format", "abbreviated"],
                &["am", "pm"],
                &["0", "1"],
            )?,
            eras: names(&["eras", "eraAbbr"], &["0", "1"], &["0", "1"])?,
            // The generic calendar stands for the calendars ICU4X checks that inherit from it.
            flexible: if gregorian.flexes()? || generic.flexes()? {
                Some(Self::flexible(cldr, &gregorian)?)
            } else {
                None
            },
            gmt: Self::gmt(cldr)?,
            separator: Self::separator(cldr)?,
            gregorian,
            generic,
        })
    }

    /// The abbreviated flexible day period of each hour, `<hour> <name>`
    /// (`compute_day_periods` in icu_provider_source 2.4.0's `datetime/day_periods.rs`): the
    /// language's `dayPeriodRuleSet` periods other than `am`, `pm`, `noon` and `midnight`, each
    /// from its hour to the hour before its end, named in the Gregorian format names.
    fn flexible(cldr: &Cldr, gregorian: &Doc) -> Result<Vec<String>, CldrError> {
        let rules = cldr.file("cldr-core/supplemental/dayPeriods.json")?;
        let at = ["supplemental", "dayPeriodRuleSet", &cldr.language];
        let names = ["dayPeriods", "format", "abbreviated"];
        let mut hours: [Option<&str>; 24] = [None; 24];
        for period in rules.object(&at)?.keys() {
            if matches!(period.as_str(), "am" | "pm" | "noon" | "midnight") {
                continue;
            }
            let rule_at = joined(&at, &[period.as_str()]);
            let hour = |key: &str| {
                let bound = joined(&rule_at, &[key]);
                let text = rules.text(&bound)?;
                text.strip_suffix(":00")
                    .and_then(|hour| hour.parse::<usize>().ok())
                    .filter(|hour| *hour <= 24)
                    .ok_or_else(|| rules.form(&bound, text))
            };
            let (from, before) = (hour("_from")?, hour("_before")?);
            let name = gregorian.text(&joined(&names, &[period.as_str()]))?;
            let mut at_hour = from % 24;
            loop {
                let slot = hours
                    .get_mut(at_hour)
                    .ok_or_else(|| rules.form(&rule_at, period))?;
                if slot.replace(name).is_some() {
                    return Err(rules.form(&rule_at, period));
                }
                at_hour = (at_hour + 1) % 24;
                if at_hour == before % 24 {
                    break;
                }
            }
        }
        hours
            .iter()
            .enumerate()
            .map(|(hour, name)| {
                name.map(|name| format!("{hour} {name}"))
                    .ok_or_else(|| rules.form(&at, "a gap between the day periods"))
            })
            .collect()
    }

    /// The `gmtFormat`'s text before its offset and after it.
    fn gmt(cldr: &Cldr) -> Result<(String, String), CldrError> {
        let zones = cldr.main("cldr-dates-full", "timeZoneNames.json")?;
        let at = [
            "main",
            &cldr.language,
            "dates",
            "timeZoneNames",
            "gmtFormat",
        ];
        let gmt = zones.text(&at)?;
        let (before, after) = gmt
            .split_once("{0}")
            .filter(|(_, after)| !after.contains("{0}"))
            .ok_or_else(|| zones.form(&at, gmt))?;
        Ok((before.to_owned(), after.to_owned()))
    }

    /// The separator of the duration patterns `hm`, `ms` and `hms`, one text for each.
    fn separator(cldr: &Cldr) -> Result<String, CldrError> {
        let units = cldr.main("cldr-units-full", "units.json")?;
        let mut separators = Vec::new();
        for (key, letters) in [
            ("hm", &['h', 'm'][..]),
            ("ms", &['m', 's']),
            ("hms", &['h', 'm', 's']),
        ] {
            let unit = format!("durationUnit-type-{key}");
            let at = [
                "main",
                &cldr.language,
                "units",
                &unit,
                "durationUnitPattern",
            ];
            let pattern = units.text(&at)?;
            separators.push(separator(pattern, letters).ok_or_else(|| units.form(&at, pattern))?);
        }
        match separators.as_slice() {
            [hm, rest @ ..] if rest.iter().all(|other| other == hm) => Ok((*hm).to_owned()),
            _ => Err(units.form(&["main", &cldr.language, "units"], &separators.join(" "))),
        }
    }

    /// Which stand-alone weekday names differ from the format names.
    fn standalone(&self) -> StandAlone {
        StandAlone {
            abbreviated: self.standalone_abbreviated != self.days_abbreviated,
            wide: self.standalone_wide != self.days_wide,
        }
    }

    /// What the variables of a pattern read.
    fn vars(&self) -> Vars {
        Vars {
            standalone: self.standalone(),
            flexible: self.flexible.is_some(),
        }
    }

    pub(super) fn tables(&self, out: &mut Out) -> Result<(), CldrError> {
        let standalone = self.standalone();
        out.lines("months.wide", &self.months_wide)?;
        out.lines("months.abbreviated", &self.months_abbreviated)?;
        out.lines("days.wide", &self.days_wide)?;
        out.lines("days.abbreviated", &self.days_abbreviated)?;
        if standalone.wide {
            out.lines("days.standalone.wide", &self.standalone_wide)?;
        }
        if standalone.abbreviated {
            out.lines("days.standalone.abbreviated", &self.standalone_abbreviated)?;
        }
        out.lines("periods", &self.periods)?;
        if let Some(flexible) = &self.flexible {
            out.lines("periods.flexible", flexible)?;
        }
        out.lines("eras", &self.eras)
    }

    /// The date fields of the Gregorian `dateSkeletons` of `length`, at the widths
    /// `components::Bag::from` and `to_vec_fields` give them (icu_datetime 2.4.0,
    /// `provider/fields/components.rs`).
    fn skeletal(&self, length: Length) -> Result<Skeletal, CldrError> {
        let at = ["dateSkeletons", length.key()];
        let mut found = Skeletal::default();
        for item in self.gregorian.pattern(&at)? {
            let Item::Field(field) = item else { continue };
            let width = field.width;
            let with = |symbol, width| Some(Field { symbol, width });
            match field.symbol {
                Symbol::Era => found.era = with(Symbol::Era, width.clamp(3, 5)),
                Symbol::Year => found.year = with(Symbol::Year, if width == 2 { 2 } else { 1 }),
                Symbol::ExtendedYear | Symbol::CyclicYear | Symbol::RelatedYear => {
                    found.year = with(Symbol::Year, 1);
                }
                Symbol::Month | Symbol::StandAloneMonth => {
                    found.month = with(Symbol::Month, width.min(5));
                }
                Symbol::Day => found.day = with(Symbol::Day, if width == 2 { 2 } else { 1 }),
                Symbol::DayOfYear | Symbol::WeekdayInMonth | Symbol::ModifiedJulianDay => {
                    found.day = with(field.symbol, 1);
                }
                // A numeric stand-alone weekday, a local weekday and milliseconds of the day
                // are `unimplemented!` in ICU4X's `Bag::from`.
                Symbol::LocalWeekday | Symbol::MillisInDay => {
                    return Err(self.gregorian.refused(&at, &shown(field)));
                }
                Symbol::StandAloneWeekday if width <= 2 => {
                    return Err(self.gregorian.refused(&at, &shown(field)));
                }
                // `gen_date_components` takes the weekday from the length, and no time field.
                Symbol::Weekday
                | Symbol::StandAloneWeekday
                | Symbol::AmPm
                | Symbol::NoonMidnight
                | Symbol::FlexiblePeriod
                | Symbol::Hour11
                | Symbol::Hour12
                | Symbol::Hour23
                | Symbol::Minute
                | Symbol::Second
                | Symbol::DecimalSecond(_)
                | Symbol::SpecificZone
                | Symbol::OffsetZone
                | Symbol::GenericZone
                | Symbol::LocationZone
                | Symbol::IsoZone
                | Symbol::IsoZoneWithZ => {}
            }
        }
        Ok(found)
    }

    /// The fields `gen_date_components` requests for `fields` at `length`: those of the
    /// `dateSkeletons` of the length; without a year, the month wide at `long`, abbreviated at
    /// `medium`, and the day numeric at both; the weekday wide at `long`, abbreviated at the
    /// other lengths.
    fn requested(&self, fields: DateFields, length: Length) -> Result<Requested, CldrError> {
        let skeletal = self.skeletal(length)?;
        let field = |symbol, width| Field { symbol, width };
        let (era, year) = if fields.year() {
            (skeletal.era, skeletal.year)
        } else {
            (None, None)
        };
        let alone = !fields.year();
        let month = match length {
            _ if !fields.month() => None,
            Length::Long if alone => Some(field(Symbol::Month, 4)),
            Length::Medium if alone => Some(field(Symbol::Month, 3)),
            Length::Short if alone && !fields.day() => Some(field(Symbol::Month, 1)),
            Length::Long | Length::Medium | Length::Short => skeletal.month,
        };
        let day = match length {
            _ if !fields.day() => None,
            Length::Long | Length::Medium if alone => Some(field(Symbol::Day, 1)),
            Length::Short if alone && !fields.month() => Some(field(Symbol::Day, 1)),
            Length::Long | Length::Medium | Length::Short => skeletal.day,
        };
        let weekday = fields.weekday().then(|| match length {
            Length::Long => field(Symbol::Weekday, 4),
            Length::Medium | Length::Short => field(Symbol::Weekday, 1),
        });
        Ok(Requested {
            era,
            year,
            fields: [month, day, weekday].into_iter().flatten().collect(),
        })
    }

    /// The patterns of the date field set `fields` at `length`.
    fn date(
        &self,
        fields: DateFields,
        length: Length,
        declared: &mut Declarations,
    ) -> Result<Years, CldrError> {
        let at = ["dateSkeletons", length.key()];
        let vars = self.vars();
        let Requested {
            era,
            year,
            fields: others,
        } = self.requested(fields, length)?;
        let with = |extra: &[Field]| {
            let mut all: Vec<Field> = extra.to_vec();
            all.extend(&others);
            all.sort();
            all
        };
        let requested = with(&[era, year].into_iter().flatten().collect::<Vec<_>>());
        let mut standard = skeleton::choose(&self.dates, &requested);
        let (None, Some(_)) = (era, year) else {
            skeleton::consistent(&mut [&mut standard]);
            let only = self.gregorian.variant(&standard, &at, vars, declared)?;
            return Ok(Years {
                two: only.clone(),
                full: only.clone(),
                era: only,
            });
        };
        let full_year = Field {
            symbol: Symbol::Year,
            width: 1,
        };
        let era = Field {
            symbol: Symbol::Era,
            width: 3,
        };
        let mut full = skeleton::choose(&self.dates, &with(&[full_year]));
        let mut with_era = skeleton::choose(&self.dates, &with(&[era, full_year]));
        skeleton::consistent(&mut [&mut standard, &mut full, &mut with_era]);
        Ok(Years {
            two: self.gregorian.variant(&standard, &at, vars, declared)?,
            full: self.gregorian.variant(&full, &at, vars, declared)?,
            era: self.gregorian.variant(&with_era, &at, vars, declared)?,
        })
    }

    /// The time at each precision in the hour cycle `cycle`, from the generic calendar's
    /// `availableFormats`, the names each kind loads kept to the best match's. An explicit
    /// cycle requests its hour (`gen_time_components` with the `h` or `h0` attribute).
    fn times(
        &self,
        cycle: Cycle,
        declared: &mut Declarations,
    ) -> Result<Precisions<Pattern>, CldrError> {
        let field = |symbol| Field { symbol, width: 1 };
        let (hour, minute, second) = (
            field(cycle.hour().unwrap_or(self.time_hour)),
            field(Symbol::Minute),
            field(Symbol::Second),
        );
        let choose = |fields: &[Field]| cycled(skeleton::choose(&self.times, fields), cycle.hour());
        let mut hours = choose(&[hour]);
        let mut minutes = choose(&[hour, minute]);
        let mut seconds = choose(&[hour, minute, second]);
        skeleton::consistent(&mut [&mut hours, &mut minutes, &mut seconds]);
        let at = ["dateTimeFormats", "availableFormats"];
        let vars = self.vars();
        Ok(Precisions {
            hour: self.generic.variant(&hours, &at, vars, declared)?,
            minute: self.generic.variant(&minutes, &at, vars, declared)?,
            second: self.generic.variant(&seconds, &at, vars, declared)?,
        })
    }

    /// The weekday at `length` with the time at each precision: the field set `ET`, from the
    /// Gregorian `availableFormats` (`gen_date_components` with `j`).
    fn overlap(
        &self,
        length: Length,
        declared: &mut Declarations,
    ) -> Result<Precisions<Pattern>, CldrError> {
        let field = |symbol, width| Field { symbol, width };
        let weekday = match length {
            Length::Long => field(Symbol::Weekday, 4),
            Length::Medium | Length::Short => field(Symbol::Weekday, 1),
        };
        let hour = field(self.date_hour, 1);
        let (minute, second) = (field(Symbol::Minute, 1), field(Symbol::Second, 1));
        let choose = |fields: &[Field]| skeleton::choose_joined(&self.dates, fields, &self.glue);
        let mut hours = choose(&[weekday, hour]);
        let mut minutes = choose(&[weekday, hour, minute]);
        let mut seconds = choose(&[weekday, hour, minute, second]);
        skeleton::consistent(&mut [&mut hours, &mut minutes, &mut seconds]);
        let at = ["dateTimeFormats", "availableFormats"];
        let vars = self.vars();
        Ok(Precisions {
            hour: self.gregorian.variant(&hours, &at, vars, declared)?,
            minute: self.gregorian.variant(&minutes, &at, vars, declared)?,
            second: self.gregorian.variant(&seconds, &at, vars, declared)?,
        })
    }

    /// The Gregorian joining pattern at `rest`, its slots `{0}` and `{1}`.
    fn parts(&self, rest: &[&str]) -> Result<Vec<Part>, CldrError> {
        let text = self.gregorian.text(rest)?;
        parts(text, &['0', '1']).ok_or_else(|| self.gregorian.refused(rest, text))
    }

    /// The section `[formats.date]`: `years` names the pattern a year takes.
    fn date_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        zoned(&mut declared);
        declared.field(
            "years",
            "if(year < 1000, 'era', if(year >= 1950 and year < 2050, 'two', 'full'))",
            &[],
        );
        let dates = ByFields::try_new(|fields| {
            Lengths::try_new(|length| self.date(fields, length, &mut declared))
        })?;
        let [time_zone, check] = TIME_ZONE;
        let format = Format {
            name: "date",
            of: "date_time",
            default: Some("date"),
            options: &[&FIELDS, &LENGTH],
            // `hour12` is an override option: the resolved value carries it to a later call
            // (spec/functions/datetime.md, "`:date` Options").
            settings: &[
                ("reads", "date"),
                time_zone,
                HOUR12,
                ("literal", "fields length"),
                ("inherits", "timeZone hour12"),
                check,
            ],
            declarations: declared,
        };
        let selectors = [
            Selector::option(&FIELDS),
            Selector::option(&LENGTH),
            Selector::field("years", "full", &["era", "two"]),
        ];
        format.write(out, selectors, &|[fields, length, years]| {
            let fields = DateFields::named(fields)?;
            dates.of(fields).of(Length::named(length)?).of(years)
        })
    }

    /// The section `[formats.siros\:offset]`: the `gmtFormat` around the sign, the hours, and the
    /// minutes after the separator. `signs` are the number symbols of the sign.
    fn offset_format(&self, signs: &Signs, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        declared.field("zone", "if(offset_sign, 'west', 'east')", &[]);
        declared.field("minutes", "if(offset_minutes > 0, 'shown', 'hidden')", &[]);
        declared.local("h", "$offset_hours :number", &[]);
        declared.local("hh", "$offset_hours :number minimumIntegerDigits=2", &[]);
        declared.local("mm", "$offset_minutes :number minimumIntegerDigits=2", &[]);
        let format = Format {
            name: "siros:offset",
            of: "offset",
            default: None,
            options: &[&WIDTH],
            settings: &[],
            declarations: declared,
        };
        let selectors = [
            Selector::option(&WIDTH),
            Selector::field("zone", "east", &["west"]),
            Selector::field("minutes", "hidden", &["shown"]),
        ];
        format.write(out, selectors, &|[width, zone, minutes]| {
            let long = width == "long";
            let sign = if zone == "west" {
                &signs.minus
            } else {
                &signs.plus
            };
            let mut pattern = vec![text(&self.gmt.0), text(sign)];
            pattern.push(var(if long { "hh" } else { "h" }));
            if long || minutes == "shown" {
                pattern.extend([text(&self.separator), var("mm")]);
            }
            pattern.push(text(&self.gmt.1));
            Ok(pattern)
        })
    }

    /// `time` and, under a `timeZoneStyle`, the offset, joined by the Gregorian `appendItems`
    /// `Timezone` pattern.
    fn zoned(append: &[Part], time: &Pattern, zone: Zone) -> Pattern {
        match zone.call() {
            None => time.clone(),
            Some(call) => join(append, &|slot| match slot {
                '0' => time.clone(),
                _ => vec![Piece::Call(call.to_owned())],
            }),
        }
    }

    /// The section `[formats.time]`.
    fn time_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        zoned(&mut declared);
        let zone = zone_style(&mut declared);
        let cycle = cycle(&mut declared);
        let times = Cycles::try_new(|cycle| self.times(cycle, &mut declared))?;
        let append = self.parts(&["dateTimeFormats", "appendItems", "Timezone"])?;
        let [time_zone, check] = TIME_ZONE;
        let format = Format {
            name: "time",
            // A date's fields tell a date from a value with no time.
            of: "date_time",
            default: Some("offset_time"),
            options: &[&PRECISION],
            settings: &[
                ("reads", "offset_time date"),
                ZONE_STYLE,
                time_zone,
                HOUR12,
                ("literal", "precision timeZoneStyle"),
                ("inherits", "timeZone hour12"),
                check,
            ],
            declarations: declared,
        };
        let selectors = [Selector::option(&PRECISION), zone, cycle];
        format.write(out, selectors, &|[precision, zone, cycle]| {
            let time = times
                .of(Cycle::named(cycle)?)
                .of(Precision::named(precision)?);
            Ok(Self::zoned(&append, time, Zone::named(zone)?))
        })
    }

    /// The section `[formats.datetime]`: the `atTime` pattern of the date's length, `{1}` the
    /// date and `{0}` the time, which joins its offset first; the field set `ET` for the
    /// weekday and a time without one.
    fn datetime_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        zoned(&mut declared);
        let zone = zone_style(&mut declared);
        let cycle = cycle(&mut declared);
        let times = Cycles::try_new(|cycle| self.times(cycle, &mut declared))?;
        let overlaps = Lengths::try_new(|length| self.overlap(length, &mut declared))?;
        let append = self.parts(&["dateTimeFormats", "appendItems", "Timezone"])?;
        let [time_zone, check] = TIME_ZONE;
        let format = Format {
            name: "datetime",
            of: "date_time",
            default: Some("date_time"),
            options: &[&DATE_FIELDS, &DATE_LENGTH, &TIME_PRECISION],
            settings: &[
                ("reads", "date"),
                ZONE_STYLE,
                time_zone,
                HOUR12,
                (
                    "literal",
                    "dateFields dateLength timePrecision timeZoneStyle",
                ),
                ("inherits", "timeZone hour12"),
                check,
            ],
            declarations: declared,
        };
        let selectors = [
            Selector::option(&DATE_FIELDS),
            Selector::option(&DATE_LENGTH),
            Selector::option(&TIME_PRECISION),
            zone,
            cycle,
        ];
        let date = Piece::Call("date fields=$dateFields length=$dateLength".to_owned());
        format.write(out, selectors, &|[
            fields,
            length,
            precision,
            zone,
            cycle,
        ]| {
            let (fields, length) = (DateFields::named(fields)?, Length::named(length)?);
            let (precision, zone) = (Precision::named(precision)?, Zone::named(zone)?);
            let cycle = Cycle::named(cycle)?;
            // ICU4X loads the overlap pattern only without an explicit hour cycle
            // (`try_new_with_skeleton` in `raw/neo.rs`).
            if fields == DateFields::Weekday && zone == Zone::None && cycle == Cycle::Language {
                return Ok(overlaps.of(length).of(precision).clone());
            }
            let time = Self::zoned(&append, times.of(cycle).of(precision), zone);
            let glue = match length {
                Length::Long => &self.glue.long,
                Length::Medium => &self.glue.medium,
                Length::Short => &self.glue.short,
            };
            let mut pattern = Pattern::new();
            for joint in glue {
                match joint {
                    Joint::Text(run) => pattern.push(text(run)),
                    Joint::Date => pattern.push(date.clone()),
                    Joint::Time => pattern.extend(time.iter().cloned()),
                }
            }
            Ok(pattern)
        })
    }

    /// The sections of the date and time formats, each after the formats it applies.
    pub(super) fn formats(&self, signs: &Signs, out: &mut Out) -> Result<(), CldrError> {
        self.date_format(out)?;
        self.offset_format(signs, out)?;
        self.time_format(out)?;
        self.datetime_format(out)
    }
}
