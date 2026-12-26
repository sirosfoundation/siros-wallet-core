//! MessageFormat 2: its syntax, its data model, and the data model's rules.

pub(crate) mod ast;
#[cfg(feature = "check")]
pub(crate) mod nfc;
pub(crate) mod parse;
pub(crate) mod valid;
