//! A context's functions: `:string`, the formats its modules define, and those its formatters
//! define. The load checks each [`Chain`] for the use a placeholder, a selector or an option
//! makes of it; a resolution formats the chain's value, selects on it, or takes its text.
//!
//! A chain's outermost call names the function. That function formats the value the chain starts
//! from, with the options of every call of the same function along the chain, an outer call's
//! option over an inner one's.

use std::any::Any;
use std::fmt;

use siros_syntax::{Field, Schemas, Value};

use crate::args::Operand;
use crate::chain::{Call, Chain, Failure, Root};
use crate::error::Refusal;
use crate::formats::{Format, Frame, Written};
use crate::formatter::{Direction, Formatter, FunctionId, Selection, Setting};
use crate::scope::Scope;

/// A function of a context: `:string`, a format of its modules, or one a formatter defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Function {
    String,
    Format(usize),
    Formatted { by: usize, id: FunctionId },
}

/// The name of `:string`.
pub(crate) const STRING: &str = "string";

/// A context's functions beyond `:string`: its schemas and the formats over their values, in
/// the order its modules define them, and its formatters, in the order its builder gives them.
#[derive(Clone, Default)]
pub(crate) struct Formatters {
    coded: Vec<Box<dyn Formatter>>,
    pub(crate) schemas: Schemas,
    formats: Vec<Format>,
}

impl fmt::Debug for Formatters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Formatters({} formats, {} coded)",
            self.formats.len(),
            self.coded.len()
        )
    }
}

impl Formatters {
    /// Adds `formatter` after the others.
    pub(crate) fn push(&mut self, formatter: Box<dyn Formatter>) {
        self.coded.push(formatter);
    }

    /// Adds `format` after the others.
    pub(crate) fn define(&mut self, format: Format) {
        self.formats.push(format);
    }

    /// The format a function names.
    pub(crate) fn format(&self, at: usize) -> Option<&Format> {
        self.formats.get(at)
    }

    /// The format that is the default of the schema `of`.
    pub(crate) fn default_of(&self, of: &str) -> Option<usize> {
        self.formats
            .iter()
            .position(|format| format.default && *format.of == *of)
    }

    /// Loads `settings` into the formatter that reads `section`; `false` for a section no
    /// formatter reads.
    ///
    /// # Errors
    ///
    /// The formatter's [`FormatRule`](crate::FormatRule).
    pub(crate) fn load(
        &mut self,
        section: &str,
        settings: &[Setting<'_>],
        direction: Direction,
    ) -> Result<bool, crate::FormatRule> {
        match self
            .coded
            .iter_mut()
            .find(|formatter| formatter.reads(section))
        {
            Some(formatter) => formatter.load(section, settings, direction).map(|()| true),
            None => Ok(false),
        }
    }

    /// The function `name` calls: `:string`, else a format's, else the first formatter's that
    /// defines it.
    pub(crate) fn named(&self, name: &str) -> Option<Function> {
        if name == STRING {
            return Some(Function::String);
        }
        if let Some(at) = self.formats.iter().position(|format| *format.name == *name) {
            return Some(Function::Format(at));
        }
        self.coded.iter().enumerate().find_map(|(by, formatter)| {
            formatter
                .function(name)
                .map(|id| Function::Formatted { by, id })
        })
    }

    fn formatter(&self, by: usize) -> Option<&dyn Formatter> {
        self.coded.get(by).map(|formatter| &**formatter)
    }

    /// The name of `function`.
    pub(crate) fn name(&self, function: Function) -> &str {
        match function {
            Function::String => STRING,
            Function::Format(at) => self.format(at).map_or(STRING, |format| &format.name),
            Function::Formatted { by, id } => self.formatter(by).map_or(STRING, |f| f.name(id)),
        }
    }

    /// The function `operand` takes where the wording names none: the default format of the
    /// schema that read a value, else `:string`.
    pub(crate) fn default_for(&self, operand: Operand<'_>) -> Function {
        let Operand::Arg(value) = operand else {
            return Function::String;
        };
        let any: &dyn Any = value;
        any.downcast_ref::<Value>()
            .and_then(|value| self.default_of(value.schema()))
            .map_or(Function::String, Function::Format)
    }

    /// Checks a call's option: `:string` ignores the options a call writes, as
    /// spec/functions/README.md permits.
    ///
    /// # Errors
    ///
    /// The function's [`Refusal`].
    pub(crate) fn option(
        &self,
        function: Function,
        name: &str,
        text: Option<&str>,
    ) -> Result<(), Refusal> {
        match function {
            Function::String => Ok(()),
            Function::Format(at) => self.format(at).ok_or(Refusal::Operand)?.option(name, text),
            Function::Formatted { by, id } => self
                .formatter(by)
                .ok_or(Refusal::Operand)?
                .option(id, name, text),
        }
    }

    /// Checks a literal operand of a call of `function`: `:string` takes every literal, a
    /// format the literals its schema reads.
    ///
    /// # Errors
    ///
    /// The function's [`Refusal`].
    pub(crate) fn literal(&self, function: Function, text: &str) -> Result<(), Refusal> {
        match function {
            Function::String => Ok(()),
            Function::Format(at) => {
                let format = self.format(at).ok_or(Refusal::Operand)?;
                if format.reads_text(text, &self.schemas) {
                    Ok(())
                } else {
                    Err(Refusal::Operand)
                }
            }
            Function::Formatted { by, id } => self
                .formatter(by)
                .ok_or(Refusal::Operand)?
                .literal(id, text),
        }
    }

    /// Checks a variant key of a selector calling `function`: `:string` matches any key.
    ///
    /// # Errors
    ///
    /// The function's [`Refusal`].
    pub(crate) fn key(&self, function: Function, key: &str) -> Result<(), Refusal> {
        match function {
            Function::String => Ok(()),
            Function::Format(_) => Err(Refusal::Selector),
            Function::Formatted { by, id } => {
                self.formatter(by).ok_or(Refusal::Operand)?.key(id, key)
            }
        }
    }

    /// Whether `function` selects: `:string` selects by the operand's text, and a format's text
    /// selects no variant.
    pub(crate) fn selects(&self, function: Function) -> bool {
        match function {
            Function::String => true,
            Function::Format(_) => false,
            Function::Formatted { by, id } => self.formatter(by).is_some_and(|f| f.selects(id)),
        }
    }
}

/// Checks the chain for its use at a placeholder or as an option's value, in a format's message
/// when `frame` is its frame.
///
/// # Errors
///
/// [`Refusal::Operand`] for a chain without an operand, a chain of `:string` with a call of
/// another function, and a literal operand the function refuses. In a format's message a call
/// of a format without an operand applies to the value the message writes, and is refused when
/// that value's schema lacks a field the called format reads.
pub(crate) fn check(
    chain: &Chain<'_>,
    formatters: &Formatters,
    frame: Option<&Frame<'_>>,
) -> Result<(), Refusal> {
    let function = chain.outer.function;
    match (function, chain.root) {
        (Function::String, _) => crate::string::check(chain),
        (Function::Format(at), Root::None) => {
            let format = formatters.format(at).ok_or(Refusal::Operand)?;
            let fields = frame.ok_or(Refusal::Operand)?.fields;
            if format.reads().all(|read| fields.contains(&read)) {
                Ok(())
            } else {
                Err(Refusal::Operand)
            }
        }
        (Function::Formatted { .. }, Root::None) => Err(Refusal::Operand),
        (_, Root::Literal(text)) => formatters.literal(function, text),
        (_, Root::Argument(_)) => Ok(()),
    }
}

/// Checks the chain for its use as a selector, and gives its function.
///
/// # Errors
///
/// The [`Refusal`] of [`check`], and [`Refusal::Selector`] for a function that does not select.
pub(crate) fn selecting(
    chain: &Chain<'_>,
    formatters: &Formatters,
    frame: Option<&Frame<'_>>,
) -> Result<Function, Refusal> {
    check(chain, formatters, frame)?;
    let function = chain.outer.function;
    if formatters.selects(function) {
        Ok(function)
    } else {
        Err(Refusal::Selector)
    }
}

/// The chain's value as an option's value: the text of the operand it starts from.
///
/// # Errors
///
/// [`Failure::Operand`] for a chain without an operand, and [`Failure::Unresolved`] for an
/// argument the message does not give.
pub(crate) fn value<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<&'m str, Failure> {
    crate::string::value(chain, scope)
}

/// The value the chain starts from, for a formatter: a field as it is, any other operand as its
/// text.
fn operand<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<Field<'m>, Failure> {
    match chain.root {
        Root::None => Err(Failure::Operand),
        Root::Literal(text) => Ok(Field::Text(text)),
        Root::Argument(key) => match scope.operand(key)? {
            Operand::Field(field) => Ok(field),
            Operand::Arg(_) => scope.argument(key).map(Field::Text),
        },
    }
}

/// The failure at resolution of a function's refusal.
fn failure(refusal: Refusal) -> Failure {
    match refusal {
        Refusal::Option { option } => Failure::Option(option),
        Refusal::Operand | Refusal::Key { .. } | Refusal::Selector => Failure::Operand,
    }
}

/// The chain's value written by the format at `at`: the value the message writes for a call
/// without an operand, a value a schema read by that schema, and any other operand's text by
/// the format's schema.
fn written(
    at: usize,
    chain: &Chain<'_>,
    scope: &Scope<'_>,
) -> Result<(String, Direction), Failure> {
    let formatters = scope.formatters;
    let format = formatters.format(at).ok_or(Failure::Operand)?;
    let options = chain.options(scope)?;
    let text = match chain.root {
        Root::None => {
            let object = scope.object.ok_or(Failure::Operand)?;
            let value = Written::Fields(object.schema, object.fields);
            return format.apply(value, &options, formatters);
        }
        Root::Literal(text) => text.as_ref(),
        Root::Argument(key) => {
            if let Operand::Arg(value) = scope.operand(key)? {
                let any: &dyn Any = value;
                if let Some(value) = any
                    .downcast_ref::<Value>()
                    .filter(|v| *v.schema() != *format.of)
                {
                    let schema = formatters
                        .schemas
                        .schema(value.schema())
                        .ok_or(Failure::Operand)?;
                    let fields = schema.read(value.text()).map_err(|_| Failure::Operand)?;
                    return format.apply(Written::Fields(schema, &fields), &options, formatters);
                }
            }
            scope.argument(key)?
        }
    };
    format.apply(Written::Text(text), &options, formatters)
}

/// The chain's value formatted, and the formatted text's direction.
///
/// # Errors
///
/// [`Failure`] for an operand or an option text the function refuses, or an argument the
/// message does not give.
pub(crate) fn format(chain: &Chain<'_>, scope: &Scope<'_>) -> Result<(String, Direction), Failure> {
    match chain.outer.function {
        Function::String => {
            crate::string::value(chain, scope).map(|text| (text.to_owned(), Direction::Unknown))
        }
        Function::Format(at) => written(at, chain, scope),
        Function::Formatted { by, id } => {
            let options = chain.options(scope)?;
            let value = operand(chain, scope)?;
            let formatter = scope.formatters.formatter(by).ok_or(Failure::Operand)?;
            let mut out = String::new();
            let direction = formatter
                .format(id, value, &options, &mut out)
                .map_err(failure)?;
            Ok((out, direction))
        }
    }
}

/// What the chain's value selects with.
///
/// # Errors
///
/// [`Failure`] as [`format`].
pub(crate) fn selected<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<Selection<'m>, Failure> {
    match chain.outer.function {
        Function::String => {
            crate::string::value(chain, scope).map(|text| Selection::new(text.to_owned(), None))
        }
        Function::Format(_) => Err(Failure::Operand),
        Function::Formatted { by, id } => {
            let options = chain.options(scope)?;
            let value = operand(chain, scope)?;
            let formatter = scope.formatters.formatter(by).ok_or(Failure::Operand)?;
            formatter.select(id, value, &options).map_err(failure)
        }
    }
}

/// The call of `function` without options, named `name`.
pub(crate) fn bare(function: Function, name: &str) -> Call {
    Call::new(
        function,
        std::borrow::Cow::Owned(name.to_owned()),
        Vec::new(),
    )
}
