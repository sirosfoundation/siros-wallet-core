//! Writes `ISO`, the schema source `src/iso.schemas` with the rows of its table `iso4217` read
//! from SIX's ISO 4217 List One, `list-one.xml`: one row per alphabetic code, the code and its
//! minor units as the file writes them (`N.A.` for a code without), ascending by code. An entry
//! is a country without a universal currency, or a currency with its alphabetic code, numeric
//! code and minor units. Any other text fails the build, as does a code listed with two minor
//! units, and a source without one `iso4217 =` line.

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

use std::fmt::Write as _;

/// One currency: its alphabetic code, then its minor units as written, so rows sort by code.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Row<'a> {
    code: &'a str,
    minor: &'a str,
}

/// The line of `src/iso.schemas` the table's rows follow.
const TABLE: &str = "iso4217 =\n";

/// The file's text from byte `at` on.
struct Cursor<'a> {
    rest: &'a str,
    at: usize,
}

/// The refusal at byte `at`, which names what List One's form holds there.
fn refusal(at: usize, expected: &str) -> String {
    format!("list-one.xml, byte {at}: {expected} expected")
}

impl<'a> Cursor<'a> {
    /// The refusal at the cursor.
    fn refuse(&self, expected: &str) -> String {
        refusal(self.at, expected)
    }

    /// The next `length` bytes, taken.
    fn take(&mut self, length: usize) -> Option<&'a str> {
        let (taken, rest) = self.rest.split_at_checked(length)?;
        self.rest = rest;
        self.at += length;
        Some(taken)
    }

    /// Whether the text starts with `literal`, taken.
    fn eat(&mut self, literal: &str) -> bool {
        self.rest.starts_with(literal) && self.take(literal.len()).is_some()
    }

    /// Takes `literal`.
    fn expect(&mut self, literal: &str) -> Result<(), String> {
        if self.eat(literal) {
            Ok(())
        } else {
            Err(self.refuse(&format!("`{literal}`")))
        }
    }

    /// Takes XML's white space.
    fn space(&mut self) {
        let kept = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
        self.at += self.rest.len() - kept.len();
        self.rest = kept;
    }

    /// Takes white space and the start tag `<name>`.
    fn open(&mut self, name: &str) -> Result<(), String> {
        self.space();
        self.expect(&format!("<{name}>"))
    }

    /// The text before `</name>`, which `read` takes, and the end tag. The text holds neither
    /// markup nor a reference.
    fn text<T>(&mut self, name: &str, read: fn(&'a str) -> Option<T>) -> Result<T, String> {
        let at = self.at;
        let length = self
            .rest
            .find(['<', '&'])
            .ok_or_else(|| refusal(self.at + self.rest.len(), &format!("`</{name}>`")))?;
        let value = self
            .take(length)
            .and_then(read)
            .ok_or_else(|| refusal(at, &format!("the text of a `<{name}>`")))?;
        self.expect(&format!("</{name}>"))?;
        Ok(value)
    }

    /// The element `<name>`, after white space, its text taken by `read`.
    fn element<T>(&mut self, name: &str, read: fn(&'a str) -> Option<T>) -> Result<T, String> {
        self.open(name)?;
        self.text(name, read)
    }
}

/// A name: some text.
fn named(text: &str) -> Option<()> {
    (!text.is_empty()).then_some(())
}

/// An alphabetic code: three uppercase letters.
fn code(code: &str) -> Option<&str> {
    (code.len() == 3 && code.bytes().all(|letter| letter.is_ascii_uppercase())).then_some(code)
}

/// A numeric code: three digits.
fn numeric(code: &str) -> Option<()> {
    (code.len() == 3 && code.bytes().all(|digit| digit.is_ascii_digit())).then_some(())
}

/// Minor units: one digit, or `N.A.`.
fn minor(units: &str) -> Option<&str> {
    let digit = matches!(units.as_bytes(), [digit] if digit.is_ascii_digit());
    (digit || units == "N.A.").then_some(units)
}

/// A date: `YYYY-MM-DD`.
fn date(text: &str) -> Option<()> {
    let digits = |part: &str| part.bytes().all(|digit| digit.is_ascii_digit());
    match text.split('-').collect::<Vec<_>>().as_slice() {
        [year, month, day] if year.len() == 4 && month.len() == 2 && day.len() == 2 => {
            (digits(year) && digits(month) && digits(day)).then_some(())
        }
        _ => None,
    }
}

/// The row of the entry after `<CcyNtry>`, `None` for a country without a universal currency.
fn entry<'a>(cursor: &mut Cursor<'a>) -> Result<Option<Row<'a>>, String> {
    cursor.element("CtryNm", named)?;
    cursor.space();
    if !cursor.eat("<CcyNm>") {
        cursor.expect("<CcyNm IsFund=\"true\">")?;
    }
    cursor.text("CcyNm", named)?;
    cursor.space();
    if cursor.eat("</CcyNtry>") {
        return Ok(None);
    }
    let code = cursor.element("Ccy", code)?;
    cursor.element("CcyNbr", numeric)?;
    let minor = cursor.element("CcyMnrUnts", minor)?;
    cursor.space();
    cursor.expect("</CcyNtry>")?;
    Ok(Some(Row { code, minor }))
}

/// The rows of `file`, one per entry with a currency.
fn rows(file: &str) -> Result<Vec<Row<'_>>, String> {
    let mut cursor = Cursor { rest: file, at: 0 };
    cursor.expect(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#)?;
    cursor.space();
    cursor.expect(r#"<ISO_4217 Pblshd=""#)?;
    let at = cursor.at;
    cursor
        .take(10)
        .and_then(date)
        .ok_or_else(|| refusal(at, "the publication date"))?;
    cursor.expect(r#"">"#)?;
    cursor.open("CcyTbl")?;
    let mut rows = Vec::new();
    loop {
        cursor.space();
        if cursor.eat("</CcyTbl>") {
            break;
        }
        cursor.expect("<CcyNtry>")?;
        rows.extend(entry(&mut cursor)?);
    }
    cursor.space();
    cursor.expect("</ISO_4217>")?;
    cursor.space();
    if cursor.rest.is_empty() {
        Ok(rows)
    } else {
        Err(cursor.refuse("the end of the file"))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=list-one.xml");
    println!("cargo::rerun-if-changed=src/iso.schemas");
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let file = std::fs::read_to_string(manifest.join("list-one.xml"))?;
    let mut rows = rows(&file)?;
    rows.sort_unstable();
    rows.dedup();
    if let Some([row, _]) = rows
        .windows(2)
        .find(|pair| matches!(pair, [a, b] if a.code == b.code))
    {
        return Err(format!("list-one.xml lists {} with two minor units", row.code).into());
    }
    let source = std::fs::read_to_string(manifest.join("src/iso.schemas"))?;
    let (before, after) = source
        .split_once(TABLE)
        .filter(|(_, after)| !after.contains(TABLE))
        .ok_or("src/iso.schemas: one `iso4217 =` line expected")?;
    let mut out = format!("{before}{TABLE}");
    for row in rows {
        writeln!(out, "  {} {}", row.code, row.minor)?;
    }
    out.push_str(after);
    let path = std::path::Path::new(&std::env::var("OUT_DIR")?).join("iso.schemas");
    std::fs::write(path, out)?;
    Ok(())
}
