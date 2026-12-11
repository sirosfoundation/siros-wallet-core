//! The arguments of one resolution, each under the key the message names it by: a message's
//! arguments with their texts, or the fields of a value a format writes.

use std::any::Any;
use std::fmt::Write as _;

use siros_explain::Arg;
use siros_syntax::code::Writer;
use siros_syntax::{Digits, Field, Fields, Number, Value};

use crate::message::Message;

/// The arguments a resolution reads.
pub(crate) struct Args<'k>(Vec<(&'k str, Given<'k>)>);

/// An argument: a message's, with the text it displays as, or a field, or a format's option
/// the call leaves without a value.
enum Given<'k> {
    Arg { value: &'k dyn Arg, text: String },
    Text(&'k str),
    Number(Number<'k>),
    Int(i64, Digits),
    Omitted,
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
    /// No argument.
    #[cfg(feature = "write")]
    pub(crate) const fn none() -> Self {
        Self(Vec::new())
    }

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
    ///
    /// A key whose slot holds no field is no argument; `omitted` tells the slots of a format's
    /// options without a default, whose key an option's value leaves out of its call.
    pub(crate) fn fields(
        fields: &'k Fields<'_>,
        keys: impl IntoIterator<Item = (&'k str, usize)>,
        omitted: impl Fn(usize) -> bool,
    ) -> Self {
        let given = |field| match field {
            Field::Text(text) => Given::Text(text),
            Field::Number(number) => Given::Number(number),
            Field::Int(value) => Given::Int(value, Digits::of(value)),
        };
        let args = keys
            .into_iter()
            .filter_map(|(key, slot)| match fields.get(slot) {
                Some(field) => Some((key, given(field))),
                None if omitted(slot) => Some((key, Given::Omitted)),
                None => None,
            });
        Self(args.collect())
    }

    /// The key a catalog holds the text of the message `id` under, whose wording names the
    /// arguments `keys`: the id, then per key a tag, `0` for an argument the message lacks, `1`
    /// before an argument's text, `2` before the schema and the text of a value a schema read.
    /// What a resolution reads of an argument is its text and the schema of a value, so two
    /// messages of one key resolve to one text.
    pub(crate) fn key<'s>(&self, id: &str, keys: impl IntoIterator<Item = &'s str>) -> Vec<u8> {
        let mut out = Writer::new();
        out.str(id);
        for key in keys {
            match self.given(key) {
                Some(Given::Arg { value, text }) => {
                    let any: &dyn Any = *value;
                    match any.downcast_ref::<Value>() {
                        Some(value) => {
                            out.byte(2);
                            out.str(value.schema());
                        }
                        None => out.byte(1),
                    }
                    out.str(text);
                }
                Some(_) | None => out.byte(0),
            }
        }
        out.into_bytes()
    }

    /// Whether an option whose value is the argument `key` is left out of its call: a format's
    /// option without a default that the format's call does not give.
    pub(crate) fn omits(&self, key: &str) -> bool {
        matches!(self.given(key), Some(Given::Omitted))
    }

    fn given(&self, key: &str) -> Option<&Given<'k>> {
        self.0
            .iter()
            .find(|(held, _)| *held == key)
            .map(|(_, given)| given)
    }

    /// The text of the argument `key`: a number's as its text writes it.
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.given(key).and_then(|given| match given {
            Given::Arg { text, .. } => Some(text.as_str()),
            Given::Text(text) => Some(*text),
            Given::Number(number) => Some(number.written()),
            Given::Int(_, digits) => Some(digits.as_str()),
            Given::Omitted => None,
        })
    }

    /// The argument `key` as an operand.
    pub(crate) fn operand(&self, key: &str) -> Option<Operand<'k>> {
        self.given(key).and_then(|given| match given {
            Given::Arg { value, .. } => Some(Operand::Arg(*value)),
            Given::Text(text) => Some(Operand::Field(Field::Text(text))),
            Given::Number(number) => Some(Operand::Field(Field::Number(*number))),
            Given::Int(value, _) => Some(Operand::Field(Field::Int(*value))),
            Given::Omitted => None,
        })
    }
}
