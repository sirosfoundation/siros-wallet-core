//! MF2's number functions for siros-i18n: `:number` and `:integer`
//! (spec/functions/number.md), which write the number their operand's text writes and select
//! by its plural category. Give [`Numbers`] to a context's builder; a module's `[number]`
//! section configures it, and defines the two functions.
//!
//! # `[number]`
//!
//! - `digits` (required): the ten digit characters, zero first.
//! - `decimal`, `minus`, `plus` (required): the decimal separator and the signs.
//! - `groups`: the size of the group nearest the decimal separator, then that of each group
//!   before it when it differs (`3`, `3 2`); a locale without it groups no digits.
//! - `group`: the group separator, required with `groups`.
//! - `grouping`: the fewest digits, 1 to 9, of the highest group of a grouped integer; 1 when
//!   absent.
//! - `plural.cardinal`, `plural.ordinal`: CLDR plural rules, one `<category>: <condition>` per
//!   line.
//!
//! # Calls
//!
//! A call takes MF2's numeric options, and `part`, which writes one part of the rounded
//! number: `sign`, `integer` or `fraction` (the separator and the fraction digits). A selector
//! matches an exact number literal first, then the plural category.

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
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

mod digit;
mod number;
mod numbers;

pub use numbers::Numbers;
