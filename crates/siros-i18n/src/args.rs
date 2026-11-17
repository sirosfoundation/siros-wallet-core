//! The arguments of one resolution, each under the key the message names it by: a message's
//! arguments with their texts, or the fields of a value a format writes.

use std::fmt::Write as _;

use siros_explain::Arg;
use siros_syntax::{Digits, Field, Fields, Number};

use crate::message::Message;

/// The arguments a resolution reads.
pub(crate) struct Args<'k>(Vec<(&'k str, Given<'k>)>);

/// An argument: a message's, with the text it displays as, or a field.
enum Given<'k> {
    Arg { value: &'k dyn Arg, text: String },
    Text(&'k str),
    Number(Number<'k>),
    Int(i64, Digits),
}

/// An argument as a function's operand.
#[derive(Clone, Copy)]
pub(crate) enum Operand<'k> {
    /// A message's argument.
    Arg(&'k dyn Arg),
    /// A field of the value a format writes.
    Field(Field<'k>),
}

impl<'k> Args<'k> {
    /// The arguments `message` gives under `keys`.
    ///
    /// # Errors
    ///
    /// The key of an argument that does not display.
    pub(crate) fn of(
        message: &'k dyn Message,
        keys: impl IntoIterator<Item = &'k str>,
    ) -> Result<Self, &'k str> {
        let mut args = Vec::new();
        for key in keys {
            if let Some(value) = message.arg(key) {
                let mut text = String::new();
                write!(text, "{value}").map_err(|_| key)?;
                args.push((key, Given::Arg { value, text }));
            }
        }
        Ok(Self(args))
    }

    /// The fields of `fields` a format's message names: each key with its slot.
    pub(crate) fn fields(
        fields: &Fields<'k>,
        keys: impl IntoIterator<Item = (&'k str, usize)>,
    ) -> Self {
        let given = |field| match field {
            Field::Text(text) => Given::Text(text),
            Field::Number(number) => Given::Number(number),
            Field::Int(value) => Given::Int(value, Digits::of(value)),
        };
        let args = keys
            .into_iter()
            .filter_map(|(key, slot)| Some((key, given(fields.get(slot)?))));
        Self(args.collect())
    }

    fn given(&self, key: &str) -> Option<&Given<'k>> {
        self.0
            .iter()
            .find(|(held, _)| *held == key)
            .map(|(_, given)| given)
    }

    /// The text of the argument `key`: a number's as its text writes it.
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.given(key).map(|given| match given {
            Given::Arg { text, .. } => text.as_str(),
            Given::Text(text) => text,
            Given::Number(number) => number.written(),
            Given::Int(_, digits) => digits.as_str(),
        })
    }

    /// The argument `key` as an operand.
    pub(crate) fn operand(&self, key: &str) -> Option<Operand<'k>> {
        self.given(key).map(|given| match given {
            Given::Arg { value, .. } => Operand::Arg(*value),
            Given::Text(text) => Operand::Field(Field::Text(text)),
            Given::Number(number) => Operand::Field(Field::Number(*number)),
            Given::Int(value, _) => Operand::Field(Field::Int(*value)),
        })
    }
}
