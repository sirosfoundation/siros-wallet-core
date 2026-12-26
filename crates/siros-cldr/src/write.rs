//! The module the tool writes: its head with the language's locale and direction, the
//! `[number]` section of siros-i18n-formats' `Numbers`, one `[tables]` section of currency data
//! and calendar names, and the `[formats.<name>]` sections `currency`, `date`, `siros:offset`, `time`
//! and `datetime`, each an MF2 message whose variants write CLDR's patterns.

use crate::cldr::{Cldr, CldrError};

mod calendar;
mod currency;
mod message;
mod number;

use calendar::Calendar;
use currency::Currencies;
use number::Numbers;

/// TR35's plural categories, in its order.
const CATEGORIES: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

/// The text being written.
struct Out {
    text: String,
}

/// A text's characters escaped for a resource value line: a line's leading and trailing space and
/// tab, and every character a resource line takes only escaped. A backslash or a line break is
/// refused.
fn escaped(line: &str) -> Result<String, CldrError> {
    if line.contains(['\\', '\n', '\r']) {
        return Err(CldrError::Unwritable {
            text: line.to_owned(),
        });
    }
    let count = line.chars().count();
    let mut out = String::new();
    for (index, c) in line.chars().enumerate() {
        match c {
            ' ' | '\t' if index == 0 || index + 1 == count => {
                out.push('\\');
                out.push(c);
            }
            c if matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}' | '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04X}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

impl Out {
    /// A line as given, its escapes written.
    fn line(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
    }

    /// A setting of one line.
    fn setting(&mut self, name: &str, value: &str) -> Result<(), CldrError> {
        let value = escaped(value)?;
        if value.is_empty() {
            self.line(&format!("{name} ="));
        } else {
            self.line(&format!("{name} = {value}"));
        }
        Ok(())
    }

    /// A setting of several lines, each on an indented continuation line.
    fn lines(&mut self, name: &str, lines: &[String]) -> Result<(), CldrError> {
        self.line(&format!("{name} ="));
        for line in lines {
            self.line(&format!("  {}", escaped(line)?));
        }
        Ok(())
    }

    fn section(&mut self, name: &str) {
        self.line("");
        self.line(&format!("[{name}]"));
    }
}

/// `base` then `rest`.
fn joined<'a>(base: &[&'a str], rest: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(rest).copied().collect()
}

/// The module of the language's formats.
pub(crate) fn resource(cldr: &Cldr, release: &str) -> Result<String, CldrError> {
    let language = cldr.language.as_str();
    let mut out = Out {
        text: String::new(),
    };
    out.line(&format!(
        "# The formats of {language} from CLDR {release} (unicode-org/cldr-json), written by siros-cldr."
    ));
    out.line(&format!("@locale {language}"));
    let layout = cldr.main("cldr-misc-full", "layout.json")?;
    let order_at = ["main", language, "layout", "orientation", "characterOrder"];
    let order = layout.text(&order_at)?;
    out.line(match order {
        "left-to-right" => "@dir ltr",
        "right-to-left" => "@dir rtl",
        other => return Err(layout.form(&order_at, other)),
    });
    out.line("---");
    let numbers = Numbers::read(cldr)?;
    let currencies = Currencies::read(cldr, &numbers)?;
    let calendar = Calendar::read(cldr)?;
    out.section("number");
    numbers.section(&mut out)?;
    out.section("tables");
    currencies.tables(&mut out)?;
    calendar.tables(&mut out)?;
    currencies.format(&numbers, &mut out)?;
    calendar.formats(&numbers.signs()?, &mut out)?;
    Ok(out.text)
}
