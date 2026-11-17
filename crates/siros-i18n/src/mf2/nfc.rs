//! The first variable name, variant key or literal of a message outside Unicode Normalization
//! Form C (UAX #15). MF2 compares names and keys in NFC (spec/syntax.md "Key" and "Names
//! and Identifiers", spec/formatting.md "NormalizeKey"); the check tool refuses each such
//! text, so the runtime compares the accepted wordings code point by code point.

use icu_normalizer::ComposingNormalizerBorrowed;

use crate::mf2::ast::{Body, Declaration, Expression, Function, Key, Message, Operand, Part};

/// A text of a message outside NFC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unnormalized {
    Name(String),
    Key(String),
    Literal(String),
}

/// Whether `text` is in NFC.
fn normal(text: &str) -> bool {
    ComposingNormalizerBorrowed::new_nfc().is_normalized(text)
}

/// The first of an operand's texts outside NFC.
fn operand(operand: &Operand<'_>) -> Option<Unnormalized> {
    match operand {
        Operand::Variable(name) if !normal(name) => Some(Unnormalized::Name(name.to_string())),
        Operand::Literal(text) if !normal(text) => Some(Unnormalized::Literal(text.to_string())),
        Operand::Variable(_) | Operand::Literal(_) => None,
    }
}

/// The first of a function's option values outside NFC.
fn function(function: &Function<'_>) -> Option<Unnormalized> {
    function
        .options
        .iter()
        .find_map(|option| operand(&option.value))
}

/// The first of an expression's texts outside NFC.
fn expression(expression: &Expression<'_>) -> Option<Unnormalized> {
    let (written, called) = expression.parts();
    written
        .and_then(operand)
        .or_else(|| called.and_then(function))
}

/// The first of a pattern's texts outside NFC.
fn pattern(parts: &[Part<'_>]) -> Option<Unnormalized> {
    parts.iter().find_map(|part| match part {
        Part::Text(_) => None,
        Part::Expression(written) => expression(written),
        Part::Markup(markup) => markup
            .options
            .iter()
            .find_map(|option| operand(&option.value)),
    })
}

/// The first variable name, variant key or literal of `message` outside NFC, in source order.
pub(crate) fn first(message: &Message<'_>) -> Option<Unnormalized> {
    let name = |name: &str| (!normal(name)).then(|| Unnormalized::Name(name.to_owned()));
    let declared = message
        .declarations
        .iter()
        .find_map(|declaration| match declaration {
            Declaration::Input {
                name: input,
                function: called,
            } => name(input).or_else(|| called.as_ref().and_then(function)),
            Declaration::Local {
                name: local,
                expression: written,
            } => name(local).or_else(|| expression(written)),
        });
    declared.or_else(|| match &message.body {
        Body::Pattern(parts) => pattern(parts),
        Body::Matcher {
            selectors,
            variants,
        } => selectors
            .iter()
            .find_map(|selector| name(selector))
            .or_else(|| {
                variants.iter().find_map(|variant| {
                    let key = variant.keys.iter().find_map(|key| match key {
                        Key::Literal(key) if !normal(key) => {
                            Some(Unnormalized::Key(key.to_string()))
                        }
                        Key::Literal(_) | Key::CatchAll => None,
                    });
                    key.or_else(|| pattern(&variant.pattern))
                })
            }),
    })
}
