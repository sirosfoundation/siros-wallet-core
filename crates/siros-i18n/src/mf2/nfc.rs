//! The texts of a message outside Unicode Normalization Form C (UAX #15). MF2 compares names,
//! identifiers and keys in NFC (spec/syntax.md "Key" and "Names and Identifiers",
//! spec/formatting.md "NormalizeKey"); the parser holds the first text it reads outside NFC, and
//! the check tool refuses it, so the runtime compares the accepted wordings code point by code
//! point.

use icu_normalizer::ComposingNormalizerBorrowed;

/// A text of a message outside NFC, by what it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unnormalized {
    /// A variable's name.
    Name(String),
    /// A function's, an option's, a markup's or an attribute's identifier.
    Identifier(String),
    /// A variant key.
    Key(String),
    /// A literal operand, option value or attribute value.
    Literal(String),
}

/// Whether `text` is in NFC.
pub(crate) fn normal(text: &str) -> bool {
    ComposingNormalizerBorrowed::new_nfc().is_normalized(text)
}
