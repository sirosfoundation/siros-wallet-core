//! Writes a language's formats module for siros-i18n from CLDR's JSON release 49.0.0
//! (github.com/unicode-org/cldr-json, tag `49.0.0`), the release ICU4X 2.4's compiled data was
//! generated from. The module holds:
//!
//! - `[number]`: the number symbols, the grouping, the percent pattern with its percent sign,
//!   and the plural rules as conditions over the operands `i v w f t e`, which
//!   siros-i18n-formats' `Numbers` reads;
//! - `[tables]`: currency digits, symbols and names, and the calendar's month, weekday, period
//!   and era names, with the flexible day period of each hour where a pattern writes one;
//! - `[formats.currency]`, `[formats.date]`, `[formats.siros\:offset]`, `[formats.time]` and
//!   `[formats.datetime]`: each an MF2 message over a value's fields. Its variants write CLDR's
//!   patterns, chosen as ICU4X's data generator chooses them.
//!
//! The date and time formats are MF2's `:date`, `:time` and `:datetime`
//! (spec/functions/datetime.md). `:date` takes `fields` (`weekday`, `day-weekday`, `month-day`,
//! `month-day-weekday`, `year-month-day`, `year-month-day-weekday`) and `length` (`long`,
//! `medium`, `short`); `:time` takes `precision` (`hour`, `minute`, `second`) and
//! `timeZoneStyle` (`long`, `short`), which joins the offset and has no default; `:datetime`
//! takes `dateFields`, `dateLength`, `timePrecision` and `timeZoneStyle`. A call sets each by a
//! literal. `:date` and `:time` take a date and time too. `:time` and `:datetime` take a date
//! at 00:00:00. A `timeZoneStyle` on a value without an offset gives Bad Operand.
//!
//! The override options take a literal or a variable, and a call on another call's value
//! inherits them. `hour12` (`true`, `false`) of `:time` and `:datetime` writes the 12-hour or
//! the 23-hour clock, as ICU4X writes the hour cycles `h12` and `h23`. `timeZone` of each
//! format takes `UTC`, `±hh:mm` and `input`: a value with an offset converts to the zone, a
//! value without one takes it, and `input` keeps the value's offset. `input` on a value without
//! an offset gives Bad Operand. A named IANA zone gives Bad Option.
//!
//! A wallet's author loads the output as the language's formats module, or copies and edits it.
//! The context checks it as it loads.
//!
//! Usage: `siros-cldr <cldr-json directory> <language>`. The directory holds `cldr-core`,
//! `cldr-numbers-full`, `cldr-dates-full` (with the language's `ca-gregorian.json`,
//! `ca-generic.json` and `timeZoneNames.json`), `cldr-misc-full` and `cldr-units-full`;
//! `cldr-core/supplemental` holds `currencyData.json`, `dayPeriods.json`,
//! `numberingSystems.json`, `ordinals.json` and `plurals.json`. The
//! module goes to standard output. The shared fixtures
//! `crates/siros-testkit/locales/cldr/<language>.mf2` use this output. The wallet's
//! Portuguese catalogue uses the pt-PT formats under its pt language tag.

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types,
    clippy::cognitive_complexity
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod cldr;
mod skeleton;
mod write;

use std::io::Write as _;
use std::path::PathBuf;

use cldr::{Cldr, CldrError};

siros_explain::scope!("cldr");

/// The CLDR release the tool reads.
const RELEASE: &str = "49.0.0";

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [root, language] = args.as_slice() else {
        eprintln!("usage: siros-cldr <cldr-json directory> <language>");
        return std::process::ExitCode::from(2);
    };
    match run(PathBuf::from(root), language) {
        Ok(text) => match std::io::stdout().write_all(text.as_bytes()) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("siros-cldr: {error}");
                std::process::ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("siros-cldr: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(root: PathBuf, language: &str) -> Result<String, CldrError> {
    let cldr = Cldr::open(root, language, RELEASE)?;
    write::resource(&cldr, RELEASE)
}
