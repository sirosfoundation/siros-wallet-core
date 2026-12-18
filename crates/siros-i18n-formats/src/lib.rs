//! MF2's number functions for siros-i18n: `:number`, `:integer`, `:offset` and `:percent`
//! (spec/functions/number.md), which write the number their operand is or writes and select by
//! it. Give [`Numbers`] to a context's builder (feature `write`) or to the [`Functions`] a
//! catalog opens over; a module's `[number]` section configures it, and defines the four
//! functions.
//!
//! [`Functions`]: siros_i18n::Functions
//!
//! # `[number]`
//!
//! - `digits` (required): the ten digit characters, zero first.
//! - `decimal`, `minus`, `plus` (required): the decimal separator and the signs.
//! - `percent` (required): a percentage's text, `{0}` once for its digits; its sign stands
//!   before the text. English writes `{0}%`, and German `{0}`, U+00A0 and `%`.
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
//! Each function takes the options spec/functions/number.md gives it, and `siros:part`, which
//! writes one part of the rounded number for a format that places the parts itself: `sign`,
//! `integer` or `fraction` (the separator and the fraction digits).
//!
//! - `:number` writes every fraction digit its number has but trailing zeros:
//!   `minimumFractionDigits` is 0 by default, and with no `maximumFractionDigits` it rounds no
//!   digit. `{-4.20 :number}` writes `-4.2`.
//! - `:integer` writes and selects on its number rounded to an integer, its resolved value.
//! - `:offset` adds `add` to its number or subtracts `subtract`; a call gives exactly one.
//! - `:percent` writes its number times 100 by the `percent` text, rounded to an integer unless
//!   the call says otherwise, and selects by the plural category of that. `siros:part` writes
//!   the part alone, without the text around the digits.
//!
//! A call's resolved value carries the options it applies, so a later call on it applies them
//! under its own: `.local $n = {1.5 :number minimumFractionDigits=2} {{{$n :number}}}` writes
//! `1.50`. `:integer` discards `minimumFractionDigits`, `maximumFractionDigits` and
//! `minimumSignificantDigits`; `:percent` discards `minimumIntegerDigits`, `roundingIncrement`
//! and `select`. `select` (`plural`, `ordinal` or `exact`) takes a literal: a variable is a Bad
//! Option when the module loads, and a `select` the operand's value carries is a Bad Option when
//! the call selects. A selector matches an exact number literal first, then the plural category.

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
