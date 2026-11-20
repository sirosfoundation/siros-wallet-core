//! What one resolution of a message reads beside the message.

use std::borrow::Cow;

use siros_syntax::Fields;

use crate::args::{Args, Operand};
use crate::chain::{self, Chain, Declared, Failure, Value};
use crate::format::Formatters;
use crate::formats::Over;

/// The value a format's message writes: its schema's number, its schema and its fields, and
/// the count of format applications its message resolves within, its own included.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Object<'m> {
    pub(crate) number: usize,
    pub(crate) schema: &'m Over<'m>,
    pub(crate) fields: &'m Fields<'m>,
    pub(crate) depth: usize,
}

/// What one resolution of a message reads beside the message: the arguments, the context's
/// formatters, the declared calls, the value a format's message writes, and the value of each
/// variable an option reads.
pub(crate) struct Scope<'m> {
    args: &'m Args<'m>,
    pub(crate) formatters: &'m Formatters<'m>,
    pub(crate) declared: Declared<'m>,
    pub(crate) object: Option<Object<'m>>,
    /// Each variable's value, the latest held last.
    values: Vec<(&'m str, Result<Cow<'m, str>, Failure>)>,
}

impl<'m> Scope<'m> {
    /// The resolution over `args` of a message whose declared calls are `declared`, in a
    /// context whose formatters are `formatters`: a format's message writing `object`.
    pub(crate) fn new(
        args: &'m Args<'m>,
        formatters: &'m Formatters<'m>,
        declared: Declared<'m>,
        object: Option<Object<'m>>,
    ) -> Self {
        Self {
            args,
            formatters,
            declared,
            object,
            values: Vec::new(),
        }
    }

    /// The count of format applications the message resolves within: 0 outside a format.
    pub(crate) fn depth(&self) -> usize {
        self.object.map_or(0, |object| object.depth)
    }

    /// Holds the value of the variable `name`, over the values held before it.
    pub(crate) fn hold(&mut self, name: &'m str) {
        let value = self
            .declared
            .variable(name)
            .map_err(|rule| Failure::Catalog(chain::undecoded(rule)))
            .and_then(|chain| self.typed(chain))
            .and_then(|chain| crate::format::value(&chain, self).map_err(|failed| failed.failure));
        self.values.push((name, value));
    }

    /// The chain over its argument: a call the wording leaves unwritten is the argument's
    /// default function's.
    ///
    /// # Errors
    ///
    /// [`Failure::Unresolved`] for an argument the message does not give.
    pub(crate) fn typed(&self, chain: Chain<'m>) -> Result<Chain<'m>, Failure> {
        let Some((key, true)) = chain.argument() else {
            return Ok(chain);
        };
        let call = self
            .formatters
            .default_for(self.operand(key)?)
            .map_err(Failure::Catalog)?;
        Ok(chain.written(call))
    }

    /// The text of the argument `key`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unresolved`] for an argument the message does not give.
    pub(crate) fn argument(&self, key: &str) -> Result<&'m str, Failure> {
        self.args
            .get(key)
            .ok_or_else(|| Failure::Unresolved(key.to_owned()))
    }

    /// The argument `key` as an operand.
    ///
    /// # Errors
    ///
    /// [`Failure::Unresolved`] for an argument the message does not give.
    pub(crate) fn operand(&self, key: &str) -> Result<Operand<'m>, Failure> {
        self.args
            .operand(key)
            .ok_or_else(|| Failure::Unresolved(key.to_owned()))
    }

    /// Whether an option whose value is `given` is left out: in a format's message, a variable
    /// that names an option of the format without a default the call does not give.
    pub(crate) fn omits(&self, given: Value<'_>) -> bool {
        match given {
            Value::Variable(name) => self.value(name).is_none() && self.args.omits(name),
            Value::Literal(_) | Value::Bound(_) => false,
        }
    }

    /// The text of an option's value: a literal as written, a held value, an argument's text.
    ///
    /// # Errors
    ///
    /// The held value's [`Failure`], and [`Failure::Unresolved`] for an argument the message
    /// does not give.
    pub(crate) fn text<'s>(&'s self, given: Value<'s>) -> Result<&'s str, Failure> {
        let name = match given {
            Value::Literal(text) | Value::Bound(text) => return Ok(text),
            Value::Variable(name) => name,
        };
        match self.value(name) {
            Some(Ok(value)) => Ok(value),
            Some(Err(failure)) => Err(failure.clone()),
            None => self.argument(name),
        }
    }

    /// The value of the variable `name` held last.
    fn value(&self, name: &str) -> Option<&Result<Cow<'m, str>, Failure>> {
        self.values
            .iter()
            .rev()
            .find(|(held, _)| *held == name)
            .map(|(_, value)| value)
    }
}
