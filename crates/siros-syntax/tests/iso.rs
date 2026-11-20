//! The schemas of `ISO` against the forms they state: ISO 8601 and RFC 3339 for dates and
//! times, ISO 4217 List One for currencies. Each text a form holds reads into the fields the
//! form gives it; each text outside is refused at the byte where it leaves the form.

use siros_syntax::{Entry, ISO, Keyed, Malformed, Repeated, Schemas};

fn iso() -> Schemas {
    Schemas::new().source(ISO).expect("the ISO schemas load")
}

/// The fields `names` of `text` as the schema `of` reads it: a read field as the text writes
/// it, a computed field as its value, `-` for a field the value lacks.
fn read(schemas: &Schemas, of: &str, text: &str, names: &[&str]) -> Result<Vec<String>, Malformed> {
    let schema = schemas
        .schema(of)
        .expect("the schema decodes")
        .expect("an ISO schema");
    let fields = schema.try_read(text).expect("the schema decodes")?;
    let field = |name: &&str| {
        let slot = schema
            .slot(name)
            .unwrap_or_else(|| panic!("{of} has no field {name}"));
        fields
            .get(slot)
            .map_or_else(|| "-".to_owned(), |field| field.to_string())
    };
    Ok(names.iter().map(field).collect())
}

/// The days of `month` in `year` by the Gregorian rule; 0 for a month outside 1 to 12.
fn month_days(year: u32, month: u32) -> u32 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => 0,
    }
}

#[test]
fn a_text_of_the_form_reads_into_its_fields() {
    let schemas = iso();
    let date = "year month day weekday era era_year";
    let clock = "hour minute second h12 h11 h24 period";
    let offset = "offset offset_sign offset_hours offset_minutes";
    // The weekdays are the calendar's: 2026-09-02 was a Wednesday, 2024-02-29 a Thursday,
    // 2000-02-29 a Tuesday; the proleptic 0000-01-01 is a Saturday, 9999-12-31 a Friday.
    let reads = [
        ("count", "0", "number", "0"),
        (
            "count",
            "18446744073709551616",
            "number",
            "18446744073709551616",
        ),
        ("digits", "007", "digits", "007"),
        ("decimal", "0.00", "number", "0.00"),
        ("decimal", "-0.05", "number", "-0.05"),
        ("decimal", "1234.5", "number", "1234.5"),
        ("currency", "EUR", "currency", "EUR"),
        // MF2's currency codes are case-insensitive (spec/functions/number.md).
        ("currency_code", "eUr", "currency", "EUR"),
        ("amount", "42.50 EUR", "number currency", "42.50 EUR"),
        ("amount", "-3 JPY", "number currency", "-3 JPY"),
        ("date", "2026-09-02", date, "2026 09 02 3 1 2026"),
        ("date", "0000-01-01", date, "0000 01 01 6 0 1"),
        ("date", "9999-12-31", date, "9999 12 31 5 1 9999"),
        ("date", "2024-02-29", date, "2024 02 29 4 1 2024"),
        ("date", "2000-02-29", date, "2000 02 29 2 1 2000"),
        ("time", "00:00", clock, "00 00 - 12 0 24 0"),
        ("time", "23:59:59", clock, "23 59 59 11 11 23 1"),
        ("time", "12:30:15.5", clock, "12 30 15.5 12 0 12 1"),
        ("time", "12:30:00.000", clock, "12 30 00.000 12 0 12 1"),
        // RFC 3339's time-secfrac is `"." 1*DIGIT`.
        (
            "time",
            "12:30:15.12345678901234567890",
            "second",
            "15.12345678901234567890",
        ),
        (
            "date_time",
            "2024-01-01T12:00:00.1234567890Z",
            "second",
            "00.1234567890",
        ),
        ("offset", "Z", offset, "0 0 0 0"),
        ("offset", "+05:30", offset, "330 0 5 30"),
        ("offset", "-00:01", offset, "-1 1 0 1"),
        ("offset", "-23:59", offset, "-1439 1 23 59"),
        ("offset", "+00:00", offset, "0 0 0 0"),
        // RFC 3339 §4.3: `-00:00` places the instant in UTC, its local offset unknown.
        ("rfc3339_offset", "-00:00", "offset utc_offset", "- 0"),
        // RFC 3339 §5.6: `z` for `Z`.
        ("rfc3339_offset", "z", offset, "0 0 0 0"),
        (
            "offset_time",
            "12:30",
            "hour minute second offset",
            "12 30 - -",
        ),
        (
            "offset_time",
            "12:30:15.5+02:00",
            "hour minute second offset",
            "12 30 15.5 120",
        ),
        (
            "date_time",
            "2026-09-02T12:30",
            "year month day hour minute offset",
            "2026 09 02 12 30 -",
        ),
        (
            "date_time",
            "2026-09-02T12:30:15.5Z",
            "day hour second offset",
            "02 12 15.5 0",
        ),
        // RFC 3339 §5.8's leap seconds, and §5.7's rule at other offsets and month ends.
        (
            "date_time",
            "1990-12-31T15:59:60-08:00",
            "second offset",
            "60 -480",
        ),
        (
            "date_time",
            "1990-12-31T23:59:60.25Z",
            "second offset",
            "60.25 0",
        ),
        ("date_time", "1972-06-30T23:59:60Z", "second", "60"),
        ("date_time", "1991-01-01T00:59:60+01:00", "second", "60"),
        ("date_time", "0000-01-01T00:00:60+00:01", "second", "60"),
        // RFC 3339 §5.6: `t` for `T` and `z` for `Z` in a date-time with seconds and an offset.
        (
            "date_time",
            "2026-09-02t12:30:00z",
            "day hour offset",
            "02 12 0",
        ),
        (
            "date_time",
            "2026-09-02T12:30:00z",
            "day hour offset",
            "02 12 0",
        ),
        ("offset_time", "12:30:00z", "hour minute offset", "12 30 0"),
        (
            "date_time",
            "2026-09-02T12:30:00-00:00",
            "hour offset utc_minute",
            "12 - 750",
        ),
        // MF2's timeZone values (spec/functions/datetime.md) other than a time-zone-name.
        ("time_zone", "input", "to_input to_offset", "i -"),
        ("time_zone", "UTC", "to_offset to_unknown", "0 -"),
        ("time_zone", "-00:00", "to_offset to_unknown", "0 -"),
        ("time_zone", "+05:30", "to_offset", "330"),
        ("time_zone", "-23:59", "to_offset", "-1439"),
    ];
    for (of, text, names, expected) in reads {
        let names: Vec<&str> = names.split(' ').collect();
        let expected: Vec<String> = expected.split(' ').map(str::to_owned).collect();
        assert_eq!(
            read(&schemas, of, text, &names),
            Ok(expected),
            "{of} {text:?}"
        );
    }
}

#[test]
fn a_text_outside_the_form_is_refused_where_it_leaves_it() {
    let schemas = iso();
    let refused = [
        ("count", "", 0),
        ("count", "007", 1),
        ("count", "12a", 2),
        ("count", "-1", 0),
        ("count", "1 ", 1),
        ("digits", "", 0),
        ("digits", "12a", 2),
        ("digits", "-1", 0),
        ("digits", " 1", 0),
        ("decimal", "-", 1),
        ("decimal", "01", 1),
        ("decimal", "1.", 2),
        ("decimal", ".5", 0),
        ("decimal", "1.5.", 3),
        ("decimal", "1e5", 1),
        ("decimal", "+1", 0),
        ("decimal", "-0", 0),
        ("decimal", "-0.00", 0),
        ("currency", "eUR", 0),
        ("currency", "EuR", 1),
        ("currency", "EU", 2),
        ("currency", "EURO", 3),
        ("currency_code", "xyz", 0),
        ("amount", "42.50EUR", 5),
        ("amount", "42.50  EUR", 6),
        ("amount", "42.50 eur", 6),
        ("amount", "EUR 42.50", 0),
        ("date", "26-09-02", 2),
        ("date", "20260902", 4),
        ("date", "2026-9-02", 6),
        ("date", "2026-00-01", 5),
        ("date", "2026-13-01", 5),
        ("date", "2026-09-00", 8),
        ("date", "2026-04-31", 8),
        ("date", "2023-02-29", 8),
        ("date", "1900-02-29", 8),
        ("date", "2026-09-02T", 10),
        ("time", "1:30", 1),
        ("time", "12", 2),
        ("time", "24:00", 0),
        ("time", "12:60", 3),
        ("time", "12:30:5", 7),
        ("time", "12:30:60", 6),
        ("time", "12:30:61", 6),
        ("time", "12:30:15.", 9),
        ("time", "12:30Z", 5),
        ("offset", "", 0),
        ("offset", "05:30", 0),
        ("offset", "+24:00", 1),
        ("offset", "+0530", 3),
        ("offset", "+05:60", 4),
        ("offset", "z", 0),
        // ISO 8601 writes a zero offset `+00:00`; RFC 3339 gives `-00:00` to full-time alone.
        ("offset", "-00:00", 0),
        ("offset_time", "10:00-00:00", 5),
        ("date_time", "2024-01-01T10:00-00:00", 16),
        ("offset_time", "12:30z", 5),
        ("offset_time", "12:30 Z", 5),
        ("offset_time", "12:30:15.5+2:00", 12),
        ("date_time", "2026-09-02", 10),
        ("date_time", "2026-09-02 12:30", 10),
        ("date_time", "2026-09-02T12:30Zx", 17),
        // RFC 3339's date-time holds seconds and an offset (§5.6).
        ("date_time", "2026-09-02t12:30", 16),
        ("date_time", "2026-09-02t12:30z", 16),
        ("date_time", "2026-09-02T12:30z", 16),
        // A second 60 outside 23:59:60 UTC on a month's last day (RFC 3339 §5.7).
        ("date_time", "1990-12-31T23:59:60", 17),
        ("date_time", "1990-12-31T23:59:61Z", 17),
        ("date_time", "1990-12-30T23:59:60Z", 17),
        ("date_time", "1990-12-30T00:59:60+01:00", 17),
        ("date_time", "1990-12-31T23:58:60Z", 17),
        ("date_time", "1990-12-31T23:59:60+01:00", 17),
        ("date_time", "1990-12-31T15:59:60Z", 17),
        ("time_zone", "Europe/Paris", 0),
        ("time_zone", "utc", 0),
        ("time_zone", "+24:00", 1),
        ("time_zone", "+05:60", 4),
    ];
    for (of, text, at) in refused {
        let expected = Malformed {
            of: of.to_owned(),
            at,
        };
        assert_eq!(
            read(&schemas, of, text, &[]),
            Err(expected),
            "{of} {text:?}"
        );
    }
}

/// Every offset of ±23:59 and every candidate date of years around the Gregorian rules: a date
/// the calendar lacks is refused at its month or its day.
#[test]
fn offsets_and_dates_are_the_calendars() {
    let schemas = iso();
    for minutes in -1439..=1439_i32 {
        let (sign, size) = (if minutes < 0 { '-' } else { '+' }, minutes.abs());
        let text = match minutes {
            0 => "Z".to_owned(),
            _ => format!("{sign}{:02}:{:02}", size / 60, size % 60),
        };
        let read = read(&schemas, "offset", &text, &["offset"]);
        assert_eq!(read, Ok(vec![minutes.to_string()]), "{text}");
    }
    for year in [0, 1, 1900, 2000, 2023, 2024, 9999] {
        for month in 0..=13 {
            for day in 0..=32 {
                let text = format!("{year:04}-{month:02}-{day:02}");
                let refused = |at| {
                    Err(Malformed {
                        of: "date".to_owned(),
                        at,
                    })
                };
                let expected = match month_days(year, month) {
                    0 => refused(5),
                    days if (1..=days).contains(&day) => Ok(vec![
                        format!("{year:04}"),
                        format!("{month:02}"),
                        format!("{day:02}"),
                    ]),
                    _ => refused(8),
                };
                let read = read(&schemas, "date", &text, &["year", "month", "day"]);
                assert_eq!(read, expected, "{text}");
            }
        }
    }
}

/// The text between `<name>` and `</name>` in `entry`.
fn element<'a>(entry: &'a str, name: &str) -> Option<&'a str> {
    let (_, after) = entry.split_once(&format!("<{name}>"))?;
    let (text, _) = after.split_once(&format!("</{name}>"))?;
    Some(text)
}

/// A second reading of List One, `list-one.xml`: `currency` reads each listed code, the table
/// `iso4217` gives it the minor units the file writes, and every other three-letter code is
/// refused.
#[test]
fn the_currencies_are_list_one() {
    let mut listed = Vec::new();
    for entry in include_str!("../list-one.xml").split("<CcyNtry>").skip(1) {
        let entry = entry.split_once("</CcyNtry>").expect("a closed entry").0;
        if let Some(code) = element(entry, "Ccy") {
            listed.push((code, element(entry, "CcyMnrUnts").expect("minor units")));
        }
    }
    listed.sort_unstable();
    listed.dedup();
    assert!(listed.len() > 150, "List One lists {} codes", listed.len());
    let units = "---\n[schemas.listed]\nread = {:currency}\nlet = units = iso4217[currency]\n";
    let schemas = iso().source(units).expect("a schema over the table");
    let mut wrong = Vec::new();
    for a in 'A'..='Z' {
        for b in 'A'..='Z' {
            for c in 'A'..='Z' {
                let code: String = [a, b, c].into_iter().collect();
                let units = listed
                    .binary_search_by_key(&code.as_str(), |&(code, _)| code)
                    .map(|index| listed[index].1);
                let expected = units
                    .map(|units| vec![units.to_owned()])
                    .map_err(|_| Malformed {
                        of: "listed".to_owned(),
                        at: 0,
                    });
                let read = read(&schemas, "listed", &code, &["units"]);
                if read != expected {
                    wrong.push(format!("{code}: {read:?}, List One {expected:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `Keyed` holds each key once: a repeated key is refused with the key, and distinct keys keep
/// their order.
#[test]
fn keyed_refuses_a_repeated_key() {
    let entries = |pairs: &[(&'static str, u8)]| {
        pairs
            .iter()
            .map(|&(key, value)| Entry::new(key, value))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        Keyed::new(entries(&[("en", 1), ("de", 2), ("en", 3)])),
        Err(Repeated { key: "en" })
    );
    let keyed = Keyed::new(entries(&[("en", 1), ("de", 2)])).expect("distinct keys");
    assert_eq!(
        (keyed.get(&"de"), keyed.entries()),
        (Some(&2), &entries(&[("en", 1), ("de", 2)])[..])
    );
}

/// `key(table, value)` over keys that count up gives the key as the table writes it: of a text
/// that writes a key, of a number read with a leading zero, and nothing for a text with a
/// leading zero.
#[test]
fn key_of_counted_keys_is_the_key_written() {
    let source = "---\n[tables]\ncounted =\n  1 one\n  2 two\n\n[schemas.k]\nread = {t:[0-9]1-}\nlet = key = key(counted, t)\n\n[schemas.n]\nread = {n:2}\nlet = key = key(counted, n)\n";
    let schemas = Schemas::new().source(source).expect("the schemas load");
    for (of, text, want) in [
        ("k", "2", "2"),
        ("k", "02", "-"),
        ("n", "01", "1"),
        ("n", "02", "2"),
    ] {
        let read = read(&schemas, of, text, &["key"]);
        assert_eq!(read, Ok(vec![want.to_owned()]), "{of} {text}");
    }
}
