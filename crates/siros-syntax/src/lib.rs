#![doc = include_str!("../README.md")]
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

siros_explain::scope!("syntax");

mod checked;
pub mod code;
mod expr;
mod keyed;
mod list;
mod number;
mod pattern;
mod schema;
#[cfg(feature = "write")]
mod schemas;
pub mod source;
mod table;

/// The schemas of ISO 8601 and RFC 3339 dates and times, ISO 4217 currencies and amounts, counts,
/// digits and decimals: `count`, `digits`, `decimal`, `currency`, `currency_code`, `amount`,
/// `date`, `seconds_clock`, `clock`, `time`, `offset`, `rfc3339_offset`, `offset_time`,
/// `date_time` and `time_zone`.
pub const ISO: &str = include_str!(concat!(env!("OUT_DIR"), "/iso.schemas"));

pub use keyed::{Entry, Keyed, Repeated};
pub use list::AllOf;
pub use number::{Digits, Field, Number};
pub use schema::{Conditions, Fields, Malformed, Refused, Rules, Schema, Value, Words};
#[cfg(feature = "write")]
pub use schemas::{RuleSet, SchemaError, Schemas};
#[cfg(feature = "write")]
pub use table::HeldTables;
pub use table::{Index, Tables};
