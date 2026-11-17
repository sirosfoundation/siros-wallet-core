//! The calendar's names and the formats `date`, `siros:offset`, `time` and `datetime`, their
//! patterns chosen as ICU4X 2.4's data generator chooses them (icu_provider_source 2.4.0,
//! `datetime/semantic_skeletons.rs`):
//!
//! - a date is the field set `YMD` at its length, and `YMDE` long at `full`; its fields take the
//!   widths of the Gregorian `dateSkeletons` of the length, and the Gregorian `availableFormats`
//!   give the pattern. A date has three patterns: the year as the length writes it, the full
//!   year, and the full year with its era (`make_packed_skeleton_data`); a year from 1950 to 2049
//!   takes the first, a year before 1000 the third, every other year the second
//!   (icu_datetime 2.4.0, `raw/neo.rs`, `resolve_date_variant`, and icu_calendar's Gregorian
//!   year ambiguity).
//! - a time is the hour, with minutes at `short` and with seconds at the other lengths, from
//!   the generic calendar's `availableFormats`, its hour cycle that of the generic
//!   `timeSkeletons` (`gen_time_components`, `preferred_hour_cycle`). A time with an offset
//!   joins the offset at `long` and `full` by the Gregorian `appendItems` `Timezone` pattern.
//! - an offset writes the `gmtFormat` around the number's sign, the hours and the minutes after
//!   the `units.json` duration separator: `short` pads no hours and writes minutes other than
//!   zero, `long` pads the hours and always writes the minutes (icu_datetime 2.4.0,
//!   `format/time_zone.rs`, `LocalizedOffsetFormat`; icu_provider_source,
//!   `time_zones/convert.rs`).
//! - a date and time joins the date and the time with the Gregorian `dateTimeFormats-atTime`
//!   pattern of the date's length, `long` at `full` (`datetimepattern_convert` in
//!   `datetime/names.rs`).

use crate::cldr::{Cldr, CldrError, File};
use crate::skeleton::{self, Chosen, Entry, Field, Item, Skeleton, Symbol};

use super::message::{
    Choice, Declarations, Format, Part, Pattern, Piece, Selector, join, parts, text, var,
};
use super::number::Signs;
use super::{CATEGORIES, Out, joined};

/// The lengths of the date and time formats.
const LENGTH: Choice = Choice {
    name: "length",
    default: "medium",
    others: &["short", "long", "full"],
};

/// The widths of an offset.
const WIDTH: Choice = Choice {
    name: "width",
    default: "short",
    others: &["long"],
};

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
            let piece = variable(field, declared).ok_or_else(|| self.refused(at, &shown(field)))?;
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
fn number(
    field: Field,
    source: &str,
    options: &str,
    needs: &[&str],
    declared: &mut Declarations,
) -> Option<Piece> {
    let pad = match field.width {
        1 => "",
        2 => " minimumIntegerDigits=2",
        _ => return None,
    };
    let name = shown(field);
    declared.local(&name, &format!("${source} :number{options}{pad}"), needs);
    Some(var(&name))
}

/// The `let` field `name = expression` of a name table.
fn named(name: &str, expression: &str, declared: &mut Declarations) -> Piece {
    declared.field(name, expression, &[]);
    var(name)
}

/// The variable of a field (TR35 Part 4, "Date Field Symbol Table"), declared; `None` for a
/// field the module has no field or table for. A year `y` is the year of the era, written
/// without grouping; `yy` its last two digits.
fn variable(field: Field, declared: &mut Declarations) -> Option<Piece> {
    Some(match (field.symbol, field.width) {
        (Symbol::Era, 1..=3) => named("era_name", "eras[era]", declared),
        (Symbol::Year, 2) => {
            declared.field("year2", "era_year % 100", &[]);
            number(field, "year2", "", &["year2"], declared)?
        }
        (Symbol::Year, 1) => number(field, "era_year", " useGrouping=never", &[], declared)?,
        (Symbol::Year, width) => {
            let name = shown(field);
            let expression =
                format!("$era_year :number useGrouping=never minimumIntegerDigits={width}");
            declared.local(&name, &expression, &[]);
            var(&name)
        }
        (Symbol::Month, 1..=2) => number(field, "month", "", &[], declared)?,
        (Symbol::Month, 3) => named("month_abbreviated", "months.abbreviated[month]", declared),
        (Symbol::Month, 4) => named("month_wide", "months.wide[month]", declared),
        (Symbol::Day, _) => number(field, "day", "", &[], declared)?,
        (Symbol::Weekday, 1..=3) => {
            named("weekday_abbreviated", "days.abbreviated[weekday]", declared)
        }
        (Symbol::Weekday, 4) => named("weekday_wide", "days.wide[weekday]", declared),
        (Symbol::AmPm, 1..=3) => named("period_name", "periods[period]", declared),
        (Symbol::Hour12, _) => number(field, "hour12", "", &[], declared)?,
        (Symbol::Hour23, _) => number(field, "hour", "", &[], declared)?,
        (Symbol::Hour11, _) => number(field, "hour11", "", &[], declared)?,
        (Symbol::Minute, _) => number(field, "minute", "", &[], declared)?,
        (Symbol::Second, _) => {
            declared.field("seconds", "second else 0", &[]);
            let options = " maximumFractionDigits=0 roundingMode=trunc";
            number(field, "seconds", options, &["seconds"], declared)?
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
    /// The pattern of the `let` field `years`; `full`, the default, for another.
    fn of(&self, years: &str) -> Pattern {
        match years {
            "era" => self.era.clone(),
            "two" => self.two.clone(),
            _ => self.full.clone(),
        }
    }
}

/// The date fields a length requests: the era, the year, and the month and day.
struct Requested {
    era: Option<Field>,
    year: Option<Field>,
    fields: Vec<Field>,
}

/// A value for each length.
#[derive(Clone)]
struct Lengths<T> {
    medium: T,
    short: T,
    long: T,
    full: T,
}

impl<T> Lengths<T> {
    fn try_new(
        mut of: impl FnMut(&'static str) -> Result<T, CldrError>,
    ) -> Result<Self, CldrError> {
        Ok(Self {
            medium: of("medium")?,
            short: of("short")?,
            long: of("long")?,
            full: of("full")?,
        })
    }

    /// The value of the length option `length`; `medium`'s, the default, for another.
    fn of(&self, length: &str) -> &T {
        match length {
            "short" => &self.short,
            "long" => &self.long,
            "full" => &self.full,
            _ => &self.medium,
        }
    }
}

/// The language's names and its date and time patterns, before the formats declare them.
pub(super) struct Calendar {
    gregorian: Doc,
    generic: Doc,
    /// The Gregorian `availableFormats`, for dates.
    dates: Vec<(Skeleton, Entry)>,
    /// The generic calendar's `availableFormats`, for times.
    times: Vec<(Skeleton, Entry)>,
    /// The hour of the language's hour cycle, `h` or `H`.
    hour: Symbol,
    months_wide: Vec<String>,
    months_abbreviated: Vec<String>,
    days_wide: Vec<String>,
    days_abbreviated: Vec<String>,
    periods: Vec<String>,
    eras: Vec<String>,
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
            hour: Self::hour(&generic)?,
            months_wide: names(&["months", "format", "wide"], &months, &months)?,
            months_abbreviated: names(&["months", "format", "abbreviated"], &months, &months)?,
            days_wide: names(&["days", "format", "wide"], &days, &iso)?,
            days_abbreviated: names(&["days", "format", "abbreviated"], &days, &iso)?,
            periods: names(
                &["dayPeriods", "format", "abbreviated"],
                &["am", "pm"],
                &["0", "1"],
            )?,
            eras: names(&["eras", "eraAbbr"], &["0", "1"], &["0", "1"])?,
            gmt: Self::gmt(cldr)?,
            separator: Self::separator(cldr)?,
            gregorian,
            generic,
        })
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

    /// The hour of the first `timeSkeletons` pattern, from `full`, that has one
    /// (`preferred_hour_cycle`): `h` for a 12-hour cycle, `H` for a 24-hour one.
    fn hour(generic: &Doc) -> Result<Symbol, CldrError> {
        for length in ["full", "long", "medium", "short"] {
            let at = ["timeSkeletons", length];
            for item in generic.pattern(&at)? {
                if let Item::Field(Field { symbol, .. }) = item {
                    match symbol {
                        Symbol::Hour11 | Symbol::Hour12 => return Ok(Symbol::Hour12),
                        Symbol::Hour23 => return Ok(Symbol::Hour23),
                        _ => {}
                    }
                }
            }
        }
        Err(generic.refused(&["timeSkeletons"], "no hour"))
    }

    pub(super) fn tables(&self, out: &mut Out) -> Result<(), CldrError> {
        out.lines("months.wide", &self.months_wide)?;
        out.lines("months.abbreviated", &self.months_abbreviated)?;
        out.lines("days.wide", &self.days_wide)?;
        out.lines("days.abbreviated", &self.days_abbreviated)?;
        out.lines("periods", &self.periods)?;
        out.lines("eras", &self.eras)
    }

    /// The date fields the Gregorian `dateSkeletons` of `length` request, at the widths
    /// `components::Bag::from` and `to_vec_fields` give them (icu_datetime 2.4.0,
    /// `provider/fields/components.rs`): the era, the year, and the month and day.
    fn requested(&self, length: &str) -> Result<Requested, CldrError> {
        let at = ["dateSkeletons", length];
        let (mut era, mut year, mut month, mut day) = (None, None, None, None);
        for item in self.gregorian.pattern(&at)? {
            let Item::Field(field) = item else { continue };
            let width = field.width;
            let with = |symbol, width| Some(Field { symbol, width });
            match field.symbol {
                Symbol::Era => era = with(Symbol::Era, width.clamp(3, 5)),
                Symbol::Year => year = with(Symbol::Year, if width == 2 { 2 } else { 1 }),
                Symbol::ExtendedYear | Symbol::CyclicYear | Symbol::RelatedYear => {
                    year = with(Symbol::Year, 1);
                }
                Symbol::Month | Symbol::StandAloneMonth => {
                    month = with(Symbol::Month, width.min(5));
                }
                Symbol::Day => day = with(Symbol::Day, if width == 2 { 2 } else { 1 }),
                Symbol::DayOfYear | Symbol::WeekdayInMonth | Symbol::ModifiedJulianDay => {
                    day = with(field.symbol, 1);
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
        Ok(Requested {
            era,
            year,
            fields: [month, day].into_iter().flatten().collect(),
        })
    }

    /// The date of `length`: `YMD` at its length, `YMDE` long at `full`.
    fn date(&self, length: &str, declared: &mut Declarations) -> Result<Years, CldrError> {
        let (skeleton_length, weekday) = match length {
            "full" => ("long", true),
            other => (other, false),
        };
        let at = ["dateSkeletons", skeleton_length];
        let Requested {
            era,
            year,
            mut fields,
        } = self.requested(skeleton_length)?;
        if weekday {
            fields.push(Field {
                symbol: Symbol::Weekday,
                width: 4,
            });
        }
        let with = |extra: &[Field]| {
            let mut all: Vec<Field> = extra.to_vec();
            all.extend(&fields);
            all.sort();
            all
        };
        let requested = with(&[era, year].into_iter().flatten().collect::<Vec<_>>());
        let mut standard = skeleton::choose(&self.dates, &requested);
        let (None, Some(_)) = (era, year) else {
            skeleton::consistent(&mut [&mut standard]);
            let only = self.gregorian.variant(&standard, &at, declared)?;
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
            two: self.gregorian.variant(&standard, &at, declared)?,
            full: self.gregorian.variant(&full, &at, declared)?,
            era: self.gregorian.variant(&with_era, &at, declared)?,
        })
    }

    /// The time with minutes and the time with seconds, the names each kind loads kept to the
    /// best match's among them and the hour alone.
    fn times(&self, declared: &mut Declarations) -> Result<(Pattern, Pattern), CldrError> {
        let field = |symbol| Field { symbol, width: 1 };
        let (hour, minute, second) = (
            field(self.hour),
            field(Symbol::Minute),
            field(Symbol::Second),
        );
        let mut hours = skeleton::choose(&self.times, &[hour]);
        let mut minutes = skeleton::choose(&self.times, &[hour, minute]);
        let mut seconds = skeleton::choose(&self.times, &[hour, minute, second]);
        skeleton::consistent(&mut [&mut hours, &mut minutes, &mut seconds]);
        let at = ["dateTimeFormats", "availableFormats"];
        Ok((
            self.generic.variant(&minutes, &at, declared)?,
            self.generic.variant(&seconds, &at, declared)?,
        ))
    }

    /// The Gregorian joining pattern at `rest`, its slots `{0}` and `{1}`.
    fn parts(&self, rest: &[&str]) -> Result<Vec<Part>, CldrError> {
        let text = self.gregorian.text(rest)?;
        parts(text, &['0', '1']).ok_or_else(|| self.gregorian.refused(rest, text))
    }

    /// The section `[formats.date]`: `years` names the pattern a year takes.
    fn date_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        declared.field(
            "years",
            "if(year < 1000, 'era', if(year >= 1950 and year < 2050, 'two', 'full'))",
            &[],
        );
        let dates = Lengths::try_new(|length| self.date(length, &mut declared))?;
        let format = Format {
            name: "date",
            of: "date",
            default: true,
            options: &[&LENGTH],
            settings: &[],
            declarations: declared,
        };
        let selectors = [
            Selector::option(&LENGTH),
            Selector::field("years", "full", &["era", "two"]),
        ];
        format.write(out, selectors, &|[length, years]| {
            Ok(dates.of(length).of(years))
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
            default: false,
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

    /// The section `[formats.time]`: `zoned` names whether the value has an offset, which
    /// `long` and `full` join.
    fn time_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let mut declared = Declarations::default();
        declared.field("zoned", "if(offset?, 'yes', 'no')", &[]);
        let (minutes, seconds) = self.times(&mut declared)?;
        let append = self.parts(&["dateTimeFormats", "appendItems", "Timezone"])?;
        let format = Format {
            name: "time",
            of: "offset_time",
            default: true,
            options: &[&LENGTH],
            settings: &[],
            declarations: declared,
        };
        let selectors = [
            Selector::option(&LENGTH),
            Selector::field("zoned", "no", &["yes"]),
        ];
        format.write(out, selectors, &|[length, zoned]| {
            let time = if length == "short" {
                &minutes
            } else {
                &seconds
            };
            let offset = match length {
                "long" => "siros:offset",
                "full" => "siros:offset width=long",
                _ => return Ok(time.clone()),
            };
            if zoned == "no" {
                return Ok(time.clone());
            }
            Ok(join(&append, &|slot| match slot {
                '0' => time.clone(),
                _ => vec![Piece::Call(offset.to_owned())],
            }))
        })
    }

    /// The section `[formats.datetime]`: the `atTime` pattern of the date's length, `{0}` the
    /// time and `{1}` the date.
    fn datetime_format(&self, out: &mut Out) -> Result<(), CldrError> {
        let glue = Lengths::try_new(|length| {
            let length = if length == "full" { "long" } else { length };
            self.parts(&["dateTimeFormats-atTime", "standard", length])
        })?;
        let format = Format {
            name: "datetime",
            of: "date_time",
            default: true,
            options: &[&LENGTH],
            settings: &[],
            declarations: Declarations::default(),
        };
        format.write(out, [Selector::option(&LENGTH)], &|[length]| {
            Ok(join(glue.of(length), &|slot| match slot {
                '0' => vec![Piece::Call("time length=$length".to_owned())],
                _ => vec![Piece::Call("date length=$length".to_owned())],
            }))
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
