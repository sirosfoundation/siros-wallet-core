//! Calls and the chains they form, read where a message's bytes lie. A message holds each call
//! once: a declared call under its variable, a placeholder's with the placeholder. A call's
//! operand names a declared call by its place, before a declaration's own, so a [`Chain`], a
//! call with the calls its
//! operand's value applies and what the innermost starts from, is followed through the
//! declarations, by the load to check it and by a resolution to resolve each call on the value
//! of the one before it.
//!
//! One rule gives a variable its meaning, as an operand and as an option's value: the call
//! declared under its name, else the argument of that key.

#[cfg(feature = "load")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};

use crate::catalog::{CatalogError, Part};
use crate::code::Decoding;
#[cfg(feature = "load")]
use crate::error::Fault;
use crate::error::{Refusal, Refused, ResolveError};
use crate::format::{Function, STRING};
use crate::formatter::Direction;
#[cfg(feature = "load")]
use crate::formatter::OptionValue;
use crate::scope::Scope;

/// The [`CatalogError`] of a message's bytes that break `rule`.
pub(crate) const fn undecoded(rule: Undecoded) -> CatalogError {
    CatalogError::Undecoded {
        part: Part::Message,
        rule,
    }
}

/// What a call applies to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Operand<'m> {
    /// No operand: `{:function}`.
    None,
    /// A literal's string value.
    Literal(&'m str),
    /// The argument of this key, which an `.input` declaration's call applies to.
    Argument(&'m str),
    /// The value of the declared call at this place among the declarations, which comes before
    /// the declaration whose operand it is.
    Declared(usize),
}

impl<'m> Operand<'m> {
    /// Writes a tag, `0` none, `1` literal, `2` argument, `3` declared call, then its text or
    /// the call's place.
    #[cfg(feature = "load")]
    pub(crate) fn encode(self, out: &mut Writer) {
        let (tag, text) = match self {
            Self::None => return out.byte(0),
            Self::Literal(text) => (1, text),
            Self::Argument(key) => (2, key),
            Self::Declared(place) => {
                out.byte(3);
                return out.usize(place);
            }
        };
        out.byte(tag);
        out.str(text);
    }

    /// The operand whose bytes `input` holds next.
    fn read(input: &mut Reader<'m>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::None,
            1 => Self::Literal(input.str()?),
            2 => Self::Argument(input.str()?),
            3 => Self::Declared(input.usize()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

/// A call on its operand.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Link<'m> {
    pub(crate) operand: Operand<'m>,
    pub(crate) call: Call<'m>,
}

impl<'m> Link<'m> {
    /// The link whose bytes `input` holds next: its operand, then its call.
    pub(crate) fn read(input: &mut Reader<'m>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        Ok(Self {
            operand: Operand::read(input)?,
            call: Call::read(input, decoding)?,
        })
    }
}

/// What a placeholder formats: a call, or a literal or a variable without one, which formats
/// as its declared call does, else with `:string`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Site<'m> {
    Call(Link<'m>),
    Literal(&'m str),
    Variable(&'m str),
}

impl<'m> Site<'m> {
    /// The site whose bytes `input` holds next: a tag, `0` call, `1` literal, `2` variable, then
    /// its link or its text.
    pub(crate) fn read(input: &mut Reader<'m>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Call(Link::read(input, decoding)?),
            1 => Self::Literal(input.str()?),
            2 => Self::Variable(input.str()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

/// The call of a placeholder without a function.
const STRING_CALL: Call<'static> = Call::bare(Function::String, STRING);

/// A message's declared calls, each under its variable, in declaration order, read where their
/// bytes lie. A call's operand names a declared call by its place, which the reader checks is
/// before its own, so every chain ends; the writer checks that a variable is declared once.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Declared<'m> {
    count: usize,
    bytes: &'m [u8],
    decoding: Decoding<'m>,
}

impl<'m> Declared<'m> {
    /// The `count` calls `bytes` hold, each a variable and a link, naming what `decoding`
    /// holds.
    pub(crate) const fn new(count: usize, bytes: &'m [u8], decoding: Decoding<'m>) -> Self {
        Self {
            count,
            bytes,
            decoding,
        }
    }

    /// The calls whose list `input` holds next.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule their bytes break.
    pub(crate) fn read(input: &mut Reader<'m>, decoding: Decoding<'m>) -> Result<Self, Undecoded> {
        let count = input.count()?;
        let ((), bytes) = input.span(|input| {
            for _ in 0..count {
                let _: &str = input.str()?;
                let _: Link<'_> = Link::read(input, &decoding)?;
            }
            Ok(())
        })?;
        Ok(Self::new(count, bytes, decoding))
    }

    /// Each declared call under its variable, in declaration order.
    pub(crate) fn each(self) -> impl Iterator<Item = Result<(&'m str, Link<'m>), Undecoded>> {
        let mut input = Reader::new(self.bytes);
        (0..self.count).map(move |_| Ok((input.str()?, Link::read(&mut input, &self.decoding)?)))
    }

    /// The place and the call of the declaration under `name`.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub(crate) fn call(self, name: &str) -> Result<Option<(usize, Link<'m>)>, Undecoded> {
        for (place, declared) in self.each().enumerate() {
            let (variable, link) = declared?;
            if variable == name {
                return Ok(Some((place, link)));
            }
        }
        Ok(None)
    }

    /// The call of the declaration at `place`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Number`] past the declarations, and the rule the bytes break.
    fn at(self, place: usize) -> Result<Link<'m>, Undecoded> {
        let declared = self.each().nth(place).ok_or(Undecoded::Number)?;
        Ok(declared?.1)
    }

    /// The chain of `link`: its call, and the calls of its operand's value through the
    /// declarations, each before the one it gives its value to and the first before `below`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Order`] for an operand that names a declaration at or after `below` or its
    /// own, and as [`Declared::call`].
    fn chain(self, link: Link<'m>, mut below: usize) -> Result<Chain<'m>, Undecoded> {
        let mut inner = Vec::new();
        let mut operand = link.operand;
        let root = loop {
            match operand {
                Operand::None => break Root::None,
                Operand::Literal(text) => break Root::Literal(text),
                Operand::Argument(key) => break Root::Argument(key),
                Operand::Declared(place) if place < below => {
                    let declared = self.at(place)?;
                    inner.push(declared.call);
                    operand = declared.operand;
                    below = place;
                }
                Operand::Declared(_) => return Err(Undecoded::Order),
            }
        };
        Ok(Chain {
            root,
            inner,
            outer: link.call,
            unwritten: false,
        })
    }

    /// The count of the declarations.
    #[cfg(feature = "write")]
    pub(crate) const fn len(self) -> usize {
        self.count
    }

    /// The chain of the call declared at `place`.
    ///
    /// # Errors
    ///
    /// As [`Declared::chain`].
    #[cfg(feature = "write")]
    pub(crate) fn chain_at(self, place: usize) -> Result<Chain<'m>, Undecoded> {
        self.chain(self.at(place)?, place)
    }

    /// The chain of the call declared under `name`.
    ///
    /// # Errors
    ///
    /// As [`Declared::chain`].
    pub(crate) fn declaration(self, name: &str) -> Result<Option<Chain<'m>>, Undecoded> {
        match self.call(name)? {
            Some((place, link)) => self.chain(link, place).map(Some),
            None => Ok(None),
        }
    }

    /// The chain of the variable `name`: its declared call's, else the argument's, whose call
    /// the wording leaves unwritten: `:string` at the load, the argument type's default
    /// formatter at resolution.
    ///
    /// # Errors
    ///
    /// As [`Declared::chain`].
    pub(crate) fn variable(self, name: &'m str) -> Result<Chain<'m>, Undecoded> {
        match self.declaration(name)? {
            Some(chain) => Ok(chain),
            None => Ok(Chain {
                root: Root::Argument(name),
                inner: Vec::new(),
                outer: STRING_CALL,
                unwritten: true,
            }),
        }
    }

    /// The chain a placeholder formats.
    ///
    /// # Errors
    ///
    /// As [`Declared::chain`].
    pub(crate) fn site(self, site: Site<'m>) -> Result<Chain<'m>, Undecoded> {
        match site {
            Site::Call(link) => self.chain(link, self.count),
            Site::Variable(name) => self.variable(name),
            Site::Literal(text) => Ok(Chain {
                root: Root::Literal(text),
                inner: Vec::new(),
                outer: STRING_CALL,
                unwritten: false,
            }),
        }
    }
}

/// What a chain of calls starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root<'m> {
    /// No operand: `{:function}`.
    None,
    /// A literal's string value.
    Literal(&'m str),
    /// The argument of this key.
    Argument(&'m str),
}

/// An option's value (spec/formatting.md, "Option Resolution").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value<'m> {
    /// The literal written as the value.
    Literal(&'m str),
    /// The literal a declaration binds to the variable written as the value.
    Bound(&'m str),
    /// A variable no declaration binds to a literal: at resolution, the value of the declared
    /// call of this name, else the argument of this key.
    Variable(&'m str),
}

impl<'m> Value<'m> {
    /// The variable it names; `None` for a literal.
    #[cfg(feature = "write")]
    pub(crate) const fn variable(self) -> Option<&'m str> {
        match self {
            Self::Variable(name) => Some(name),
            Self::Literal(_) | Self::Bound(_) => None,
        }
    }

    #[cfg(feature = "load")]
    /// The value as the load sees it: a literal, or a variable with the literal a declaration
    /// binds to it.
    pub(crate) const fn given(self) -> OptionValue<'m> {
        match self {
            Self::Literal(text) => OptionValue::Literal(text),
            Self::Bound(text) => OptionValue::Variable(Some(text)),
            Self::Variable(_) => OptionValue::Variable(None),
        }
    }

    /// Writes a tag, `0` literal, `1` bound, `2` variable, then its text.
    #[cfg(feature = "load")]
    pub(crate) fn encode(self, out: &mut Writer) {
        let (tag, text) = match self {
            Self::Literal(text) => (0, text),
            Self::Bound(text) => (1, text),
            Self::Variable(name) => (2, name),
        };
        out.byte(tag);
        out.str(text);
    }

    /// The value whose bytes `input` holds next.
    fn read(input: &mut Reader<'m>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Literal(input.str()?),
            1 => Self::Bound(input.str()?),
            2 => Self::Variable(input.str()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

/// An option of a call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Opt<'m> {
    pub(crate) name: &'m str,
    pub(crate) value: Value<'m>,
}

impl<'m> Opt<'m> {
    /// Writes its name, then its value.
    #[cfg(feature = "load")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.str(self.name);
        self.value.encode(out);
    }

    /// The option whose bytes `input` holds next.
    fn read(input: &mut Reader<'m>) -> Result<Self, Undecoded> {
        Ok(Self {
            name: input.str()?,
            value: Value::read(input)?,
        })
    }
}

/// A call's options, read where their bytes lie: their count, and their bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Options<'m> {
    count: usize,
    bytes: &'m [u8],
}

impl<'m> Options<'m> {
    /// No option.
    const NONE: Self = Self {
        count: 0,
        bytes: &[],
    };

    /// The options whose list `input` holds next.
    fn read(input: &mut Reader<'m>) -> Result<Self, Undecoded> {
        let count = input.count()?;
        let ((), bytes) = input.span(|input| {
            for _ in 0..count {
                let _: Opt<'_> = Opt::read(input)?;
            }
            Ok(())
        })?;
        Ok(Self { count, bytes })
    }

    /// Each option, in the order written.
    pub(crate) fn each(self) -> impl Iterator<Item = Result<Opt<'m>, Undecoded>> {
        let mut input = Reader::new(self.bytes);
        (0..self.count).map(move |_| Opt::read(&mut input))
    }
}

/// The name of the option `u:dir`.
pub(crate) const DIR: &str = "u:dir";

/// The direction a `u:dir` text gives the value (spec/u-namespace.md): `ltr` and `rtl` theirs,
/// `auto` none known, and `inherit` none, so the value stays unisolated; the outer `None` for a
/// text that is no value of the option.
pub(crate) fn dir(text: &str) -> Option<Option<Direction>> {
    Some(match text {
        "ltr" => Some(Direction::Ltr),
        "rtl" => Some(Direction::Rtl),
        "auto" => Some(Direction::Unknown),
        "inherit" => None,
        _ => return None,
    })
}

/// A call: its function, the function's name as the wording writes it, its options outside the
/// `u:` namespace, in the order written, and the value of its `u:dir` option.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Call<'m> {
    pub(crate) function: Function,
    pub(crate) name: &'m str,
    pub(crate) options: Options<'m>,
    pub(crate) dir: Option<Value<'m>>,
}

impl<'m> Call<'m> {
    /// The call of `function` without options, named `name`.
    pub(crate) const fn bare(function: Function, name: &'m str) -> Self {
        Self {
            function,
            name,
            options: Options::NONE,
            dir: None,
        }
    }

    /// The call whose bytes `input` holds next, naming what `decoding` holds: its function and
    /// name, its options, each name and value, and its `u:dir` value.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break.
    pub(crate) fn read(input: &mut Reader<'m>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        let (function, name) = decoding.function(input)?;
        Ok(Self {
            function,
            name,
            options: Options::read(input)?,
            dir: input.option(Value::read)?,
        })
    }

    /// Its options, each name and text: a literal as written, a variable's value from `scope`
    /// (spec/formatting.md, "Option Resolution"). In a format's message, an option whose value
    /// names an option of the format the call leaves without a value is left out.
    ///
    /// # Errors
    ///
    /// [`Failure::Unresolved`] for an argument the message does not give,
    /// [`Failure::Option`] for a variable whose value fails, and [`Failure::Catalog`] for
    /// options that break a rule of their encoding.
    pub(crate) fn options<'s>(
        &self,
        scope: &'s Scope<'_>,
    ) -> Result<Vec<(&'s str, &'s str)>, Failure>
    where
        'm: 's,
    {
        let mut options = Vec::with_capacity(self.options.count);
        for option in self.options.each() {
            let option = option.map_err(|rule| Failure::Catalog(undecoded(rule)))?;
            if scope.omits(option.value) {
                continue;
            }
            let text = scope
                .text(option.value)
                .map_err(|failure| failure.under(option.name))?;
            options.push((option.name, text));
        }
        Ok(options)
    }

    /// The variables its options' values name, `u:dir`'s included, in the order written.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its options' bytes break.
    #[cfg(feature = "write")]
    pub(crate) fn variables(&self) -> Result<Vec<&'m str>, Undecoded> {
        let mut variables = Vec::new();
        for option in self.options.each() {
            variables.extend(option?.value.variable());
        }
        variables.extend(self.dir.and_then(Value::variable));
        Ok(variables)
    }

    /// The direction its `u:dir` option gives its value, `Some` when the option isolates the
    /// value (spec/formatting.md, "Handling Bidirectional Text"); `None` for `inherit` and for
    /// a call without the option.
    ///
    /// # Errors
    ///
    /// [`Failure::Option`] for a variable whose text is none of `ltr`, `rtl`, `auto` and
    /// `inherit`, and [`Failure::Unresolved`] for an argument the message does not give.
    pub(crate) fn dir(&self, scope: &Scope<'_>) -> Result<Option<Direction>, Failure> {
        let Some(value) = self.dir else {
            return Ok(None);
        };
        let text = scope.text(value).map_err(|failure| failure.under(DIR))?;
        dir(text).ok_or_else(|| Failure::Option(DIR.to_owned()))
    }
}

/// A call's chain: what it starts from, the calls its operand's value applies, outermost
/// first, and the call itself, whose function formats, selects or gives the value.
#[derive(Debug)]
pub(crate) struct Chain<'m> {
    pub(crate) root: Root<'m>,
    inner: Vec<Call<'m>>,
    pub(crate) outer: Call<'m>,
    /// An argument's chain whose call the wording does not write.
    unwritten: bool,
}

impl<'m> Chain<'m> {
    /// The argument the chain starts from and whether the wording writes no call on it.
    pub(crate) fn argument(&self) -> Option<(&'m str, bool)> {
        match self.root {
            Root::Argument(key) => Some((key, self.unwritten)),
            Root::None | Root::Literal(_) => None,
        }
    }

    /// The chain with `call` for the call the wording leaves unwritten.
    pub(crate) fn written(self, call: Call<'m>) -> Self {
        Self {
            outer: call,
            unwritten: false,
            ..self
        }
    }

    /// The calls, innermost first.
    #[cfg(feature = "load")]
    pub(crate) fn calls(&self) -> impl DoubleEndedIterator<Item = &Call<'m>> {
        self.inner.iter().rev().chain([&self.outer])
    }

    /// The calls before the outermost, innermost first: those that resolve the value the
    /// outermost applies to.
    pub(crate) fn inner(&self) -> impl Iterator<Item = &Call<'m>> {
        self.inner.iter().rev()
    }
}

/// A failure at resolution, under the function of the call that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failed {
    function: String,
    pub(crate) failure: Failure,
}

impl Failed {
    /// The resolution error of the failure in the message `id`.
    pub(crate) fn error(self, id: &str) -> ResolveError {
        let id = id.to_owned();
        let function = self.function;
        match self.failure {
            Failure::Operand => ResolveError::Operand { id, function },
            Failure::Option(option) => ResolveError::Option {
                id,
                function,
                option,
            },
            Failure::Unresolved(key) => ResolveError::Unresolved { id, key },
            Failure::Selector => ResolveError::Selector { id, function },
            Failure::Catalog(cause) => ResolveError::Catalog { id, cause },
        }
    }
}

/// Why a call does not resolve, format, select or give a value at resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The function refuses the operand's value (Bad Operand).
    Operand,
    /// The function's selection of the value fails (Bad Selector).
    Selector,
    /// The function refuses an option's text, which a variable gives, or an option the
    /// operand's value carries (Bad Option).
    Option(String),
    /// The argument of this key, which the message does not give: the operand's or an
    /// option's (Unresolved Variable).
    Unresolved(String),
    /// A catalog that breaks a rule of its format, read as the call resolves.
    Catalog(CatalogError),
}

impl Failure {
    /// The failure of the option `name` whose variable's value failed so: an argument the value
    /// reads stays unresolved, and any other failure refuses the option.
    pub(crate) fn under(self, name: &str) -> Self {
        match self {
            Self::Unresolved(key) => Self::Unresolved(key),
            Self::Catalog(cause) => Self::Catalog(cause),
            Self::Operand | Self::Option(_) | Self::Selector => Self::Option(name.to_owned()),
        }
    }

    /// The failure, at a call of `call`'s function.
    pub(crate) fn at(self, call: &Call<'_>) -> Failed {
        Failed {
            function: call.name.to_owned(),
            failure: self,
        }
    }

    /// The failure at resolution of a function's refusal.
    pub(crate) fn of(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Option { option } => Self::Option(option),
            Refusal::Selector => Self::Selector,
            Refusal::Operand | Refusal::Key { .. } => Self::Operand,
        }
    }

    /// The failure of a call `refused`.
    pub(crate) fn refused(refused: Refused) -> Self {
        match refused {
            Refused::Refusal(refusal) => Self::of(refusal),
            Refused::Catalog(cause) => Self::Catalog(cause),
        }
    }
}

/// The fault of `refused` of a chain whose outermost call is `call`.
#[cfg(feature = "load")]
pub(crate) fn fault(call: &Call<'_>, refused: Refused) -> Fault {
    match refused {
        Refused::Refusal(refusal) => Fault::Call(call.name.to_owned(), refusal),
        Refused::Catalog(cause) => Fault::Catalog(cause),
    }
}
