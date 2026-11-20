//! What decoding a catalog's compiled message or format reads beside its bytes: the context's
//! formatters, whose functions a call names, the count of formats a call may name, and the
//! schemas a format may name.

#[cfg(feature = "load")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};

use crate::format::{Coded, Function};
use crate::formatter::Direction;

/// What a decoded call may name: the context's formatters, and the formats numbered below
/// `formats`; and what a decoded format may name: the schemas numbered below `schemas`.
#[derive(Clone, Copy)]
pub(crate) struct Decoding<'d> {
    pub(crate) coded: &'d [Coded],
    pub(crate) formats: usize,
    pub(crate) schemas: usize,
}

impl std::fmt::Debug for Decoding<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoding")
            .field("formatters", &self.coded.len())
            .field("formats", &self.formats)
            .field("schemas", &self.schemas)
            .finish()
    }
}

impl Decoding<'_> {
    /// A function and its name: a tag, `0` `:string`, `1` a format and its number, `2` a
    /// formatter's function and the formatter's number, then the name.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Number`] for a format numbered at or past `formats`, and
    /// [`Undecoded::Value`] for a formatter the context lacks or a name it defines no function
    /// under.
    pub(crate) fn function<'b>(
        &self,
        input: &mut Reader<'b>,
    ) -> Result<(Function, &'b str), Undecoded> {
        let tag = input.byte()?;
        let function = match tag {
            0 => None,
            1 => {
                let at = input.usize()?;
                if at >= self.formats {
                    return Err(Undecoded::Number);
                }
                Some(Function::Format(at))
            }
            2 => {
                let by = input.usize()?;
                let name = input.str()?;
                let coded = self.coded.get(by).ok_or(Undecoded::Value)?;
                let id = coded.formatter().function(name).ok_or(Undecoded::Value)?;
                return Ok((Function::Formatted { by, id }, name));
            }
            tag => return Err(Undecoded::Tag { tag }),
        };
        let name = input.str()?;
        Ok((function.unwrap_or(Function::String), name))
    }

    /// The number of a schema, below `schemas`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Number`] for a schema numbered at or past `schemas`.
    pub(crate) fn schema(&self, input: &mut Reader<'_>) -> Result<usize, Undecoded> {
        let number = input.usize()?;
        if number < self.schemas {
            Ok(number)
        } else {
            Err(Undecoded::Number)
        }
    }
}

/// Writes `function`, named `name`, as [`Decoding::function`] reads it.
#[cfg(feature = "load")]
pub(crate) fn encode_function(out: &mut Writer, function: Function, name: &str) {
    match function {
        Function::String => out.byte(0),
        Function::Format(at) => {
            out.byte(1);
            out.usize(at);
        }
        Function::Formatted { by, .. } => {
            out.byte(2);
            out.usize(by);
        }
    }
    out.str(name);
}

/// Writes a direction: `0` left to right, `1` right to left, `2` unknown.
#[cfg(feature = "load")]
pub(crate) fn encode_direction(out: &mut Writer, direction: Direction) {
    out.byte(match direction {
        Direction::Ltr => 0,
        Direction::Rtl => 1,
        Direction::Unknown => 2,
    });
}

/// Reads a direction [`encode_direction`] wrote.
pub(crate) fn decode_direction(input: &mut Reader<'_>) -> Result<Direction, Undecoded> {
    match input.byte()? {
        0 => Ok(Direction::Ltr),
        1 => Ok(Direction::Rtl),
        2 => Ok(Direction::Unknown),
        tag => Err(Undecoded::Tag { tag }),
    }
}
