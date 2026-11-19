//! Calls and the chains they form. A message holds each call once: a declared call under its
//! variable, a placeholder's with the placeholder. A call's operand names a declared call by its
//! variable, so a [`Chain`], a call with the calls its operand's value applies and what the
//! innermost starts from, is followed through the declarations, by the load to check it and by
//! a resolution to resolve each call on the value of the one before it.
//!
//! One rule gives a variable its meaning, as an operand and as an option's value: the call
//! declared under its name, else the argument of that key.

use std::borrow::Cow;

#[cfg(feature = "write")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};

use crate::catalog::CatalogError;
use crate::code::Decoding;
#[cfg(feature = "load")]
use crate::error::Fault;
use crate::error::{Refusal, Refused, ResolveError};
use crate::format::{Function, STRING};
use crate::formatter::Direction;
#[cfg(feature = "load")]
use crate::formatter::OptionValue;
use crate::scope::Scope;

/// What a call applies to.
#[derive(Debug, Clone)]
pub(crate) enum Operand {
    /// No operand: `{:function}`.
    None,
    /// A literal's string value.
    Literal(Box<str>),
    /// The argument of this key, which an `.input` declaration's call applies to.
    Argument(Box<str>),
    /// A variable: the value of the call declared under this name, else the argument of this
    /// key.
    Variable(Box<str>),
}

/// A call on its operand.
#[derive(Debug, Clone)]
pub(crate) struct Link {
    pub(crate) operand: Operand,
    pub(crate) call: Call,
}

/// What a placeholder formats: a call, or a literal or a variable without one, which formats
/// as its declared call does, else with `:string`.
#[derive(Debug, Clone)]
pub(crate) enum Site {
    Call(Link),
    Literal(Box<str>),
    Variable(Box<str>),
}

/// The call of a placeholder without a function.
static STRING_CALL: Call = Call::new(Function::String, Cow::Borrowed(STRING), Vec::new(), None);

/// A message's declared calls, each under its variable, in declaration order. A call's operand
/// names no call declared after it, and a variable is declared once.
#[derive(Debug, Clone)]
pub(crate) struct Declared(Vec<(Box<str>, Link)>);

impl Declared {
    #[cfg(feature = "load")]
    /// No call, with room for `calls`.
    pub(crate) fn with_capacity(calls: usize) -> Self {
        Self(Vec::with_capacity(calls))
    }

    #[cfg(feature = "load")]
    /// Declares `link` under `name`.
    pub(crate) fn declare(&mut self, name: &str, link: Link) {
        self.0.push((name.into(), link));
    }

    /// Each declared call under its variable, in declaration order.
    #[cfg(feature = "write")]
    pub(crate) fn links(&self) -> impl Iterator<Item = (&str, &Link)> {
        self.0.iter().map(|(name, link)| (&**name, link))
    }

    /// The call declared under `name`.
    pub(crate) fn call(&self, name: &str) -> Option<&Link> {
        self.0
            .iter()
            .find(|(declared, _)| **declared == *name)
            .map(|(_, link)| link)
    }

    /// The chain of `link`: its call, and the calls of its operand's value through the
    /// declarations.
    pub(crate) fn chain<'m>(&'m self, link: &'m Link) -> Chain<'m> {
        let mut inner = Vec::new();
        let mut operand = &link.operand;
        let root = loop {
            match operand {
                Operand::None => break Root::None,
                Operand::Literal(text) => break Root::Literal(text),
                Operand::Argument(key) => break Root::Argument(key),
                Operand::Variable(name) => match self.call(name) {
                    Some(declared) => {
                        inner.push(&declared.call);
                        operand = &declared.operand;
                    }
                    None => break Root::Argument(name),
                },
            }
        };
        Chain {
            root,
            inner,
            outer: Cow::Borrowed(&link.call),
            unwritten: false,
        }
    }

    /// The chain of the variable `name`: its declared call's, else the argument's, whose call
    /// the wording leaves unwritten: `:string` at the load, the argument type's default
    /// formatter at resolution.
    pub(crate) fn variable<'m>(&'m self, name: &'m str) -> Chain<'m> {
        match self.call(name) {
            Some(link) => self.chain(link),
            None => Chain {
                root: Root::Argument(name),
                inner: Vec::new(),
                outer: Cow::Borrowed(&STRING_CALL),
                unwritten: true,
            },
        }
    }

    /// The chain a placeholder formats.
    pub(crate) fn site<'m>(&'m self, site: &'m Site) -> Chain<'m> {
        match site {
            Site::Call(link) => self.chain(link),
            Site::Variable(name) => self.variable(name),
            Site::Literal(text) => Chain {
                root: Root::Literal(text),
                inner: Vec::new(),
                outer: Cow::Borrowed(&STRING_CALL),
                unwritten: false,
            },
        }
    }
}

/// What a chain of calls starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Root<'m> {
    /// No operand: `{:function}`.
    None,
    /// A literal's string value.
    #[expect(
        clippy::borrowed_box,
        reason = "the message holds the literal boxed, and the chain borrows it"
    )]
    Literal(&'m Box<str>),
    /// The argument of this key.
    Argument(&'m str),
}

/// An option's value (spec/formatting.md, "Option Resolution").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// The literal written as the value.
    Literal(Box<str>),
    /// The literal a declaration binds to the variable written as the value.
    Bound(Box<str>),
    /// A variable no declaration binds to a literal: at resolution, the value of the declared
    /// call of this name, else the argument of this key.
    Variable(Box<str>),
}

impl Value {
    /// The variable it names; `None` for a literal.
    #[cfg(feature = "write")]
    fn variable(&self) -> Option<&str> {
        match self {
            Self::Variable(name) => Some(name),
            Self::Literal(_) | Self::Bound(_) => None,
        }
    }

    #[cfg(feature = "load")]
    /// The value as the load sees it: a literal, or a variable with the literal a declaration
    /// binds to it.
    pub(crate) fn given(&self) -> OptionValue<'_> {
        match self {
            Self::Literal(text) => OptionValue::Literal(text),
            Self::Bound(text) => OptionValue::Variable(Some(text)),
            Self::Variable(_) => OptionValue::Variable(None),
        }
    }
}

/// An option of a call.
#[derive(Debug, Clone)]
pub(crate) struct Opt {
    pub(crate) name: Box<str>,
    pub(crate) value: Value,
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
/// `u:` namespace, each name once, in the order written, and the value of its `u:dir` option.
#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub(crate) function: Function,
    pub(crate) name: Cow<'static, str>,
    options: Vec<Opt>,
    dir: Option<Value>,
}

impl Call {
    /// The call of `function`, named `name`, with `options` and the `u:dir` value `dir`.
    pub(crate) const fn new(
        function: Function,
        name: Cow<'static, str>,
        options: Vec<Opt>,
        dir: Option<Value>,
    ) -> Self {
        Self {
            function,
            name,
            options,
            dir,
        }
    }

    /// Its options, each name and text: a literal as written, a variable's value from `scope`
    /// (spec/formatting.md, "Option Resolution"). In a format's message, an option whose value
    /// names an option of the format the call leaves without a value is left out.
    ///
    /// # Errors
    ///
    /// [`Failure::Unresolved`] for an argument the message does not give, and
    /// [`Failure::Option`] for a variable whose value fails.
    pub(crate) fn options<'s>(
        &'s self,
        scope: &'s Scope<'_>,
    ) -> Result<Vec<(&'s str, &'s str)>, Failure> {
        self.options
            .iter()
            .filter(|option| !scope.omits(&option.value))
            .map(|option| {
                let text = scope
                    .text(&option.value)
                    .map_err(|failure| failure.under(&option.name))?;
                Ok((&*option.name, text))
            })
            .collect()
    }

    /// The variables its options' values name, `u:dir`'s included, in the order written.
    #[cfg(feature = "write")]
    pub(crate) fn variables(&self) -> impl Iterator<Item = &str> {
        let options = self.options.iter().map(|option| &option.value);
        options.chain(&self.dir).filter_map(Value::variable)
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
        let Some(value) = &self.dir else {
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
    inner: Vec<&'m Call>,
    pub(crate) outer: Cow<'m, Call>,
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
    pub(crate) fn written(self, call: Call) -> Self {
        Self {
            outer: Cow::Owned(call),
            unwritten: false,
            ..self
        }
    }

    /// The calls, innermost first.
    #[cfg(feature = "load")]
    pub(crate) fn calls(&self) -> impl DoubleEndedIterator<Item = &Call> {
        self.inner.iter().rev().copied().chain([&*self.outer])
    }

    /// The calls before the outermost, innermost first: those that resolve the value the
    /// outermost applies to.
    pub(crate) fn inner(&self) -> impl Iterator<Item = &'m Call> + '_ {
        self.inner.iter().rev().copied()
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
    pub(crate) fn at(self, call: &Call) -> Failed {
        Failed {
            function: call.name.to_string(),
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
pub(crate) fn fault(call: &Call, refused: Refused) -> Fault {
    match refused {
        Refused::Refusal(refusal) => Fault::Call(call.name.to_string(), refusal),
        Refused::Catalog(cause) => Fault::Catalog(cause),
    }
}

impl Operand {
    /// Writes a tag, `0` none, `1` literal, `2` argument, `3` variable, then its text.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        match self {
            Self::None => out.byte(0),
            Self::Literal(text) => {
                out.byte(1);
                out.str(text);
            }
            Self::Argument(key) => {
                out.byte(2);
                out.str(key);
            }
            Self::Variable(name) => {
                out.byte(3);
                out.str(name);
            }
        }
    }

    /// Reads an operand [`Operand::encode`] wrote.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::None,
            1 => Self::Literal(input.boxed()?),
            2 => Self::Argument(input.boxed()?),
            3 => Self::Variable(input.boxed()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

impl Link {
    /// Writes its operand, then its call.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        self.operand.encode(out);
        self.call.encode(out);
    }

    /// Reads a link [`Link::encode`] wrote.
    pub(crate) fn decode(
        input: &mut Reader<'_>,
        decoding: &Decoding<'_>,
    ) -> Result<Self, Undecoded> {
        Ok(Self {
            operand: Operand::decode(input)?,
            call: Call::decode(input, decoding)?,
        })
    }
}

impl Site {
    /// Writes a tag, `0` call, `1` literal, `2` variable, then its call or its text.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        match self {
            Self::Call(link) => {
                out.byte(0);
                link.encode(out);
            }
            Self::Literal(text) => {
                out.byte(1);
                out.str(text);
            }
            Self::Variable(name) => {
                out.byte(2);
                out.str(name);
            }
        }
    }

    /// Reads a site [`Site::encode`] wrote.
    pub(crate) fn decode(
        input: &mut Reader<'_>,
        decoding: &Decoding<'_>,
    ) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Call(Link::decode(input, decoding)?),
            1 => Self::Literal(input.boxed()?),
            2 => Self::Variable(input.boxed()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

impl Value {
    /// Writes a tag, `0` literal, `1` bound, `2` variable, then its text.
    #[cfg(feature = "write")]
    fn encode(&self, out: &mut Writer) {
        let (tag, text) = match self {
            Self::Literal(text) => (0, text),
            Self::Bound(text) => (1, text),
            Self::Variable(name) => (2, name),
        };
        out.byte(tag);
        out.str(text);
    }

    /// Reads a value [`Value::encode`] wrote.
    fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Literal(input.boxed()?),
            1 => Self::Bound(input.boxed()?),
            2 => Self::Variable(input.boxed()?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

impl Call {
    /// Writes its function and name, its options, each name and value, and its `u:dir` value.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        crate::code::encode_function(out, self.function, &self.name);
        out.list(&self.options, |out, option| {
            out.str(&option.name);
            option.value.encode(out);
        });
        out.option(self.dir.as_ref(), |out, dir| dir.encode(out));
    }

    /// Reads a call [`Call::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, and [`Undecoded::Value`] for an option named twice.
    pub(crate) fn decode(
        input: &mut Reader<'_>,
        decoding: &Decoding<'_>,
    ) -> Result<Self, Undecoded> {
        let (function, name) = decoding.function(input)?;
        let options: Vec<Opt> = input.list(|input| {
            Ok(Opt {
                name: input.boxed()?,
                value: Value::decode(input)?,
            })
        })?;
        if crate::seen::repeated(options.iter().map(|option| &*option.name)).is_some() {
            return Err(Undecoded::Value);
        }
        let dir = input.option(Value::decode)?;
        Ok(Self::new(function, Cow::Owned(name.into()), options, dir))
    }
}

impl Declared {
    /// Writes each declared call under its variable, in declaration order.
    #[cfg(feature = "write")]
    pub(crate) fn encode(&self, out: &mut Writer) {
        out.list(&self.0, |out, (name, link)| {
            out.str(name);
            link.encode(out);
        });
    }

    /// Reads the calls [`Declared::encode`] wrote.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes break, [`Undecoded::Value`] for a variable declared
    /// twice, and [`Undecoded::Order`] for an operand that names a call declared after its own.
    pub(crate) fn decode(
        input: &mut Reader<'_>,
        decoding: &Decoding<'_>,
    ) -> Result<Self, Undecoded> {
        let declared =
            Self(input.list(|input| Ok((input.boxed()?, Link::decode(input, decoding)?)))?);
        let position = |name: &str| declared.0.iter().position(|(held, _)| **held == *name);
        for (at, (name, link)) in declared.0.iter().enumerate() {
            if position(name) != Some(at) {
                return Err(Undecoded::Value);
            }
            if let Operand::Variable(operand) = &link.operand
                && position(operand).is_some_and(|declared| declared >= at)
            {
                return Err(Undecoded::Order);
            }
        }
        Ok(declared)
    }
}
