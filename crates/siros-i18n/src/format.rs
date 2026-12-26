//! A context's functions: `:string`, the formats its modules define, and those its formatters
//! define. The load checks each [`Chain`] for the use a placeholder, a selector or an option
//! makes of it; a resolution resolves the chain's calls, innermost first, each on the value the
//! one before it resolved to, then formats the outermost's value, selects on it, or takes its
//! text.
//!
//! A call's value is its operand's value and the options it resolved (spec/formatting.md
//! "Function Resolution", spec/functions/number.md "`:number` Resolved Value"): a formatter's
//! call gives the value its formatter resolves, a format's call keeps its operand's value with
//! the options it declares, and `:string`'s keeps the text.

use std::any::Any;
use std::borrow::Cow;
use std::fmt;

use siros_syntax::code::Undecoded;
use siros_syntax::{Field, Value};

use crate::args::Operand as Given;
use crate::catalog::{CatalogError, FormatTable};
use crate::chain::{Call, Chain, Failed, Failure, Root};
use crate::code::Decoding;
#[cfg(feature = "write")]
use crate::error::LoadError;
use crate::error::{Refusal, Refused};
#[cfg(feature = "load")]
use crate::formats::Format;
#[cfg(feature = "load")]
use crate::formats::Frame;
#[cfg(feature = "write")]
use crate::formats::Loaded;
use crate::formats::{Body, Bound, Written};
use crate::formatter::{Direction, Formatter, FunctionId, Operand, OptionValue, Selection};
#[cfg(feature = "write")]
use crate::formatter::{Load, Setting};
use crate::schemas::Kinds;
use crate::scope::Scope;

/// The most format applications a message resolves within: a format's message applies formats
/// at most this deep, counting itself.
pub(crate) const FORMAT_DEPTH: usize = 16;

/// The most format applications in all one application of a format resolves, its own included.
#[cfg(feature = "write")]
pub(crate) const FORMAT_EXPANSION: u64 = 256;

/// Checks that each format, whose applications `applications` gives by number, applies formats
/// at most [`FORMAT_DEPTH`] deep and [`FORMAT_EXPANSION`] in all, each counting itself. A format
/// applies formats before it alone ([`Decoding::function`]), so one pass in number order knows
/// the depth and the expansion of each format it applies.
///
/// # Errors
///
/// [`Undecoded::Depth`] for a format deeper than its bound, [`Undecoded::Size`] for one that
/// expands past its bound, and [`Undecoded::Order`] for an application of a format at or after
/// its own.
#[cfg(feature = "write")]
fn bounded(applications: &[Vec<usize>]) -> Result<(), Undecoded> {
    let mut known: Vec<(usize, u64)> = Vec::with_capacity(applications.len());
    for applied in applications {
        let (mut depth, mut expansion) = (1, 1_u64);
        for &called in applied {
            let &(below, under) = known.get(called).ok_or(Undecoded::Order)?;
            depth = depth.max(below + 1);
            expansion = expansion.saturating_add(under);
        }
        if depth > FORMAT_DEPTH {
            return Err(Undecoded::Depth);
        }
        if expansion > FORMAT_EXPANSION {
            return Err(Undecoded::Size);
        }
        known.push((depth, expansion));
    }
    Ok(())
}

/// A function of a context: `:string`, a format of its modules, or one a formatter defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Function {
    String,
    Format(usize),
    Formatted { by: usize, id: FunctionId },
}

/// The name of `:string`.
pub(crate) const STRING: &str = "string";

/// A formatter of a context: the formatter, its state restored from its sections' loads, and,
/// in the wallet's context, the half that loads them.
#[derive(Clone)]
pub(crate) struct Coded {
    formatter: Box<dyn Formatter>,
    #[cfg(feature = "write")]
    loader: Option<Loader>,
}

/// The half of a wallet's formatter that loads its sections, and the sections it loaded, in
/// load order.
#[cfg(feature = "write")]
#[derive(Clone)]
struct Loader {
    load: Box<dyn Load>,
    sections: Vec<Box<str>>,
}

impl Coded {
    /// `formatter` with the state `state` its loads of `sections` gave.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the state breaks.
    pub(crate) fn restored(
        mut formatter: Box<dyn Formatter>,
        state: &[u8],
    ) -> Result<Self, Undecoded> {
        formatter.restore(state)?;
        Ok(Self {
            formatter,
            #[cfg(feature = "write")]
            loader: None,
        })
    }

    /// `formatter` before any section loads, which loads sections.
    #[cfg(feature = "write")]
    pub(crate) fn loading<F: Formatter + Load + Clone>(formatter: F) -> Self {
        Self {
            formatter: Box::new(formatter.clone()),
            loader: Some(Loader {
                load: Box::new(formatter),
                sections: Vec::new(),
            }),
        }
    }

    /// The formatter.
    pub(crate) fn formatter(&self) -> &dyn Formatter {
        &*self.formatter
    }

    /// The sections its state comes from, in load order, and the state's bytes; `None` for a
    /// formatter restored from a catalog.
    #[cfg(feature = "write")]
    pub(crate) fn state(&self) -> Option<(&[Box<str>], Vec<u8>)> {
        self.loader
            .as_ref()
            .map(|loader| (&*loader.sections, loader.load.state()))
    }
}

/// The formats of a context, in the order its modules define them: loaded from its modules,
/// with the number of the format that is a schema's default under the schema's number, or read
/// on demand from the catalog it opened.
#[derive(Debug, Clone)]
pub(crate) enum Formats<'a> {
    Loaded {
        formats: Vec<Body<'static>>,
        defaults: Vec<(usize, usize)>,
    },
    Compiled(FormatTable<'a>),
}

/// A context's functions beyond `:string`: its schemas and the formats over their values, in
/// the order its modules define them, and its formatters, in the order its builder gives them.
#[derive(Clone)]
pub(crate) struct Formatters<'a> {
    coded: Vec<Coded>,
    pub(crate) schemas: Kinds<'a>,
    formats: Formats<'a>,
}

impl Default for Formatters<'_> {
    fn default() -> Self {
        Self {
            coded: Vec::new(),
            schemas: Kinds::default(),
            formats: Formats::Loaded {
                formats: Vec::new(),
                defaults: Vec::new(),
            },
        }
    }
}

impl fmt::Debug for Formatters<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Formatters({} formats, {} coded)",
            self.count(),
            self.coded.len()
        )
    }
}

impl<'a> Formatters<'a> {
    /// The formatters `coded`, the schemas `schemas` and the formats `formats` of a catalog.
    pub(crate) const fn new(coded: Vec<Coded>, schemas: Kinds<'a>, formats: Formats<'a>) -> Self {
        Self {
            coded,
            schemas,
            formats,
        }
    }

    /// Adds `coded` after the others.
    #[cfg(feature = "write")]
    pub(crate) fn push(&mut self, coded: Coded) {
        self.coded.push(coded);
    }

    /// The formatters, in order.
    #[cfg(feature = "write")]
    pub(crate) fn coded(&self) -> &[Coded] {
        &self.coded
    }

    /// Adds `format` after the others, the default of the schemas numbered `defaults`; `None`
    /// for formats of a catalog and a schema number past a `u16`.
    #[cfg(feature = "write")]
    pub(crate) fn define(&mut self, format: &Loaded, defaults: &[usize]) -> Option<()> {
        let Formats::Loaded {
            formats,
            defaults: held,
        } = &mut self.formats
        else {
            return None;
        };
        let number = formats.len();
        formats.push(format.body()?);
        held.extend(defaults.iter().map(|schema| (*schema, number)));
        Some(())
    }

    /// Whether its formats are loaded, and a module may add to them.
    #[cfg(feature = "write")]
    pub(crate) const fn loads(&self) -> bool {
        matches!(self.formats, Formats::Loaded { .. })
    }

    /// The formats, loaded; `None` for those of a catalog.
    #[cfg(feature = "write")]
    pub(crate) fn formats(&self) -> Option<&[Body<'static>]> {
        match &self.formats {
            Formats::Loaded { formats, .. } => Some(formats),
            Formats::Compiled(_) => None,
        }
    }

    /// The numbers of each schema that has a default format and of the format, loaded; `None`
    /// for those of a catalog.
    #[cfg(feature = "write")]
    pub(crate) fn defaults(&self) -> Option<&[(usize, usize)]> {
        match &self.formats {
            Formats::Loaded { defaults, .. } => Some(defaults),
            Formats::Compiled(_) => None,
        }
    }

    /// The count of formats.
    pub(crate) fn count(&self) -> usize {
        match &self.formats {
            Formats::Loaded { formats, .. } => formats.len(),
            Formats::Compiled(table) => table.count(),
        }
    }

    /// What a call decoded from a catalog may name: these formatters, and the formats numbered
    /// below `formats`; and what a decoded format may name: the context's schemas.
    pub(crate) fn decoding(&self, formats: usize) -> Decoding<'_> {
        Decoding {
            coded: &self.coded,
            formats,
            schemas: self.schemas.count(),
        }
    }

    /// The body of the format numbered `at`; `None` past the formats.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a read of a catalog's format.
    pub(crate) fn format(&self, at: usize) -> Result<Option<Body<'_>>, CatalogError> {
        match &self.formats {
            Formats::Loaded { formats, .. } => Ok(formats.get(at).map(Body::borrowed)),
            Formats::Compiled(table) => table.format(at),
        }
    }

    /// The body of the format numbered `at`, for a call.
    ///
    /// # Errors
    ///
    /// [`Failure::Operand`] past the formats, and [`Failure::Catalog`] for a read that fails.
    fn body(&self, at: usize) -> Result<Body<'_>, Failure> {
        self.format(at)
            .map_err(Failure::Catalog)?
            .ok_or(Failure::Operand)
    }

    /// The format numbered `at`, whose body is `body`, with the schemas it reads.
    ///
    /// # Errors
    ///
    /// The [`CatalogError`] of a format or a schema that breaks a rule of its encoding.
    pub(crate) fn bound<'b>(
        &'b self,
        at: usize,
        body: &'b Body<'_>,
    ) -> Result<Bound<'b>, CatalogError> {
        Bound::new(body, self.decoding(at), self.schemas.handle())
    }

    /// Checks what a catalog's reader trusts of its formats and schemas (feature `write`):
    /// [`SchemaTable::check`], [`FormatTable::check`], and each format of the shape a load
    /// gives it against the schemas it reads, writing the values of each schema whose default
    /// it is. A context its modules loaded holds what its loads checked.
    ///
    /// # Errors
    ///
    /// As [`FormatTable::check`], [`SchemaTable::check`] and [`Formatters::bound`], and
    /// [`CatalogError::Undecoded`] for a format of another shape.
    #[cfg(feature = "write")]
    pub(crate) fn check(&self) -> Result<(), CatalogError> {
        let (Formats::Compiled(formats), Kinds::Compiled(schemas)) = (&self.formats, &self.schemas)
        else {
            return Ok(());
        };
        schemas.check(formats.count())?;
        formats.check()?;
        let undecoded = |rule| CatalogError::Undecoded {
            part: crate::catalog::Part::Format,
            rule,
        };
        let number = |number| CatalogError::Number {
            table: crate::catalog::Table::Formats,
            number,
        };
        // The schemas whose default each format is, by format.
        let mut defaults: Vec<Vec<usize>> = vec![Vec::new(); formats.count()];
        for schema in 0..schemas.count() {
            if let Some(format) = schemas.default_of(schema) {
                defaults
                    .get_mut(format)
                    .ok_or_else(|| number(format))?
                    .push(schema);
            }
        }
        let mut applications: Vec<Vec<usize>> = Vec::with_capacity(formats.count());
        for (at, defaulted) in defaults.iter().enumerate() {
            let body = self.format(at)?.ok_or_else(|| number(at))?;
            let decoding = self.decoding(at);
            let loaded = Loaded::decode(&body, &decoding).map_err(undecoded)?;
            loaded.check(decoding).map_err(undecoded)?;
            applications.push(loaded.applications(decoding).map_err(undecoded)?);
            for &applied in loaded.applied() {
                let applies = self.format(applied)?.ok_or_else(|| number(applied))?;
                let needs = applies.needs().map_err(undecoded)?;
                if !needs
                    .iter()
                    .all(|need| loaded.needs().any(|held| held == *need))
                {
                    return Err(undecoded(Undecoded::Value));
                }
            }
            if !defaulted.iter().all(|schema| loaded.writes(*schema)) {
                return Err(undecoded(Undecoded::Value));
            }
            Bound::new(&body, decoding, self.schemas.handle())?.check(&loaded)?;
        }
        bounded(&applications).map_err(undecoded)
    }

    /// Its formatters, in order (feature `write`), for [`Context::open`](crate::Context::open).
    #[cfg(feature = "write")]
    pub(crate) fn functions(&self) -> crate::catalog::Functions {
        crate::catalog::Functions::of(
            self.coded
                .iter()
                .map(|coded| coded.formatter.clone())
                .collect(),
        )
    }

    /// The number of the format that is the default of the schema numbered `schema`.
    pub(crate) fn default_of(&self, schema: usize) -> Option<usize> {
        match &self.formats {
            Formats::Loaded { defaults, .. } => defaults
                .iter()
                .find(|(held, _)| *held == schema)
                .map(|(_, format)| *format),
            Formats::Compiled(_) => self.schemas.default_of(schema),
        }
    }

    /// The name of the format numbered `at`; `None` past the formats.
    fn format_name(&self, at: usize) -> Option<&str> {
        match &self.formats {
            Formats::Loaded { formats, .. } => formats.get(at).map(|format| &*format.name),
            Formats::Compiled(table) => table.name(at),
        }
    }

    /// Loads `settings` into the formatter that reads `section`, and restores the formatter's state
    /// from what the load gave; `Ok(None)` for a section no formatter reads, `Ok(Some(false))` for
    /// one a formatter restored from a catalog reads.
    ///
    /// # Errors
    ///
    /// The formatter's [`FormatRule`](crate::FormatRule), and as a [`LoadError::State`] the
    /// [`Undecoded`] rule its own state breaks.
    #[cfg(feature = "write")]
    pub(crate) fn load(
        &mut self,
        section: &str,
        settings: &[Setting<'_>],
        direction: Direction,
    ) -> Result<Option<bool>, LoadError> {
        let Some(coded) = self
            .coded
            .iter_mut()
            .find(|coded| coded.formatter.reads(section))
        else {
            return Ok(None);
        };
        let Some(loader) = &mut coded.loader else {
            return Ok(Some(false));
        };
        loader
            .load
            .load(section, settings, direction)
            .map_err(|rule| LoadError::Format {
                section: section.to_owned(),
                rule,
            })?;
        coded
            .formatter
            .restore(&loader.load.state())
            .map_err(|cause| LoadError::State {
                section: section.to_owned(),
                cause,
            })?;
        loader.sections.push(section.into());
        Ok(Some(true))
    }

    #[cfg(feature = "load")]
    /// Whether a formatter reads `section`.
    pub(crate) fn reads_section(&self, section: &str) -> bool {
        self.coded
            .iter()
            .any(|coded| coded.formatter.reads(section))
    }

    #[cfg(feature = "load")]
    /// The function `name` calls: `:string`, else a format's, else the first formatter's that
    /// defines it.
    pub(crate) fn named(&self, name: &str) -> Option<Function> {
        if name == STRING {
            return Some(Function::String);
        }
        let format = match &self.formats {
            Formats::Loaded { formats, .. } => {
                formats.iter().position(|format| format.name == name)
            }
            Formats::Compiled(table) => table.named(name),
        };
        if let Some(at) = format {
            return Some(Function::Format(at));
        }
        self.coded.iter().enumerate().find_map(|(by, coded)| {
            coded
                .formatter
                .function(name)
                .map(|id| Function::Formatted { by, id })
        })
    }

    fn formatter(&self, by: usize) -> Option<&dyn Formatter> {
        self.coded.get(by).map(|coded| &*coded.formatter)
    }

    /// The call `operand` takes where the wording names none: the default format of the schema
    /// that read a value, else `:string`, without options.
    ///
    /// # Errors
    ///
    /// As [`Formatters::format`].
    pub(crate) fn default_for(&self, operand: Given<'_>) -> Result<Call<'_>, CatalogError> {
        let Given::Arg(value) = operand else {
            return Ok(Call::bare(Function::String, STRING));
        };
        let any: &dyn Any = value;
        let Some(value) = any.downcast_ref::<Value>() else {
            return Ok(Call::bare(Function::String, STRING));
        };
        let Some(at) = self
            .schemas
            .number(value.schema())
            .and_then(|schema| self.default_of(schema))
        else {
            return Ok(Call::bare(Function::String, STRING));
        };
        let name = self.format_name(at).ok_or(CatalogError::Number {
            table: crate::catalog::Table::Formats,
            number: at,
        })?;
        Ok(Call::bare(Function::Format(at), name))
    }

    /// Checks a call's option: `:string` ignores the options a call writes, as
    /// spec/functions/README.md permits.
    ///
    /// # Errors
    ///
    /// The function's [`Refusal`], and the [`CatalogError`] of a format read.
    pub(crate) fn option(
        &self,
        function: Function,
        name: &str,
        value: OptionValue<'_>,
    ) -> Result<(), Refused> {
        match function {
            Function::String => Ok(()),
            Function::Format(at) => {
                let body = self.format(at)?.ok_or(Refusal::Operand)?;
                self.bound(at, &body)?.option(name, value, self)
            }
            Function::Formatted { by, id } => Ok(self
                .formatter(by)
                .ok_or(Refusal::Operand)?
                .option(id, name, value)?),
        }
    }

    #[cfg(feature = "load")]
    /// Whether the option `name` of `function` takes every text the schema numbered `schema`
    /// reads:
    /// `:string` ignores its options, a format's option that takes that schema's texts does,
    /// and a formatter's option is no option a schema's texts are known to feed.
    ///
    /// # Errors
    ///
    /// As [`Formatters::format`].
    pub(crate) fn reads(
        &self,
        function: Function,
        name: &str,
        schema: usize,
    ) -> Result<bool, CatalogError> {
        Ok(match function {
            Function::String => true,
            Function::Format(at) => match self.format(at)? {
                Some(body) => {
                    let format = Format::new(&body, &self.decoding(at)).map_err(|rule| {
                        CatalogError::Undecoded {
                            part: crate::catalog::Part::Format,
                            rule,
                        }
                    })?;
                    format.schema_of(name) == Some(schema)
                }
                None => false,
            },
            Function::Formatted { .. } => false,
        })
    }

    #[cfg(feature = "load")]
    /// Checks a literal operand of a call of `function`: `:string` takes every literal, a
    /// format the literals its schemas read.
    ///
    /// # Errors
    ///
    /// The function's [`Refusal`], and the [`CatalogError`] of a format read.
    pub(crate) fn literal(&self, function: Function, text: &str) -> Result<(), Refused> {
        match function {
            Function::String => Ok(()),
            Function::Format(at) => {
                let body = self.format(at)?.ok_or(Refusal::Operand)?;
                if self.bound(at, &body)?.reads_text(text)? {
                    Ok(())
                } else {
                    Err(Refusal::Operand.into())
                }
            }
            Function::Formatted { by, id } => Ok(self
                .formatter(by)
                .ok_or(Refusal::Operand)?
                .literal(id, text)?),
        }
    }

    #[cfg(feature = "load")]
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

    #[cfg(feature = "load")]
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

#[cfg(feature = "load")]
/// Checks the chain for its use at a placeholder or as an option's value, in a format's message
/// when `frame` is its frame.
///
/// # Errors
///
/// [`Refusal::Operand`] for a chain without an operand, a chain of `:string` with a call of
/// another function, and a literal operand the innermost function refuses. In a format's message
/// a call of a format without an operand applies to the value the message writes, and is refused
/// when that value's schema lacks a field the called format reads.
pub(crate) fn check(
    chain: &Chain<'_>,
    formatters: &Formatters<'_>,
    frame: Option<&Frame<'_>>,
) -> Result<(), Refused> {
    let first = chain
        .calls()
        .next()
        .map_or(chain.outer.function, |call| call.function);
    match (chain.outer.function, first, chain.root) {
        (Function::String, _, _) => Ok(crate::string::check(chain)?),
        (_, Function::Format(at), Root::None) => {
            let format = formatters.format(at)?.ok_or(Refusal::Operand)?;
            let fields = frame.ok_or(Refusal::Operand)?.fields;
            let needs = format.needs().map_err(|rule| CatalogError::Undecoded {
                part: crate::catalog::Part::Format,
                rule,
            })?;
            if needs.iter().all(|read| fields.contains(read)) {
                Ok(())
            } else {
                Err(Refusal::Operand.into())
            }
        }
        (_, _, Root::None) => Err(Refusal::Operand.into()),
        (_, first, Root::Literal(text)) => formatters.literal(first, text),
        (_, _, Root::Argument(_)) => Ok(()),
    }
}

#[cfg(feature = "load")]
/// Checks the chain for its use as a selector, and gives its function.
///
/// # Errors
///
/// The [`Refusal`] of [`check`], and [`Refusal::Selector`] for a function that does not select.
pub(crate) fn selecting(
    chain: &Chain<'_>,
    formatters: &Formatters<'_>,
    frame: Option<&Frame<'_>>,
) -> Result<Function, Refused> {
    check(chain, formatters, frame)?;
    let function = chain.outer.function;
    if formatters.selects(function) {
        Ok(function)
    } else {
        Err(Refusal::Selector.into())
    }
}

/// What a value at resolution is: no operand, a literal, an argument, or the text a formatter's
/// call resolved to.
#[derive(Debug, Clone)]
enum Base<'m> {
    None,
    Literal(&'m str),
    Argument(&'m str),
    Text(String),
}

/// A value at resolution: what it is, and the options its resolution gave it, each name and
/// text.
#[derive(Debug, Clone)]
struct Resolution<'m> {
    base: Base<'m>,
    options: Vec<(String, String)>,
}

impl<'m> Resolution<'m> {
    /// The value the chain starts from, without options.
    const fn root(root: Root<'m>) -> Self {
        let base = match root {
            Root::None => Base::None,
            Root::Literal(text) => Base::Literal(text),
            Root::Argument(key) => Base::Argument(key),
        };
        Self {
            base,
            options: Vec::new(),
        }
    }

    /// Its text: a literal's, an argument's or a resolved text.
    ///
    /// # Errors
    ///
    /// [`Failure::Operand`] for no operand, and [`Failure::Unresolved`] for an argument the
    /// message does not give.
    fn text<'s>(&'s self, scope: &Scope<'m>) -> Result<&'s str, Failure>
    where
        'm: 's,
    {
        match &self.base {
            Base::None => Err(Failure::Operand),
            Base::Literal(text) => Ok(text),
            Base::Argument(key) => scope.argument(key),
            Base::Text(text) => Ok(text),
        }
    }

    /// Its value as a formatter's operand: a field as it is, any other value as its text.
    ///
    /// # Errors
    ///
    /// As [`Resolution::text`].
    fn field<'s>(&'s self, scope: &Scope<'m>) -> Result<Field<'s>, Failure>
    where
        'm: 's,
    {
        if let Base::Argument(key) = self.base
            && let Given::Field(field) = scope.operand(key)?
        {
            return Ok(field);
        }
        self.text(scope).map(Field::Text)
    }

    /// Its options, borrowed.
    fn borrowed(&self) -> Vec<(&str, &str)> {
        self.options
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect()
    }

    /// The value as a format writes it: the value the message writes for no operand, a value
    /// of another schema than the format's with that schema, the format's own or the context's,
    /// and any other value's text by the format's schemas.
    ///
    /// # Errors
    ///
    /// As [`Resolution::text`], [`Failure::Operand`] for a value of a schema the context lacks,
    /// and [`Failure::Catalog`] for a schema that breaks a rule of its format.
    fn written<'s>(
        &'s self,
        format: &'s Bound<'s>,
        scope: &'s Scope<'m>,
    ) -> Result<Written<'s>, Failure>
    where
        'm: 's,
    {
        if let Base::None = self.base {
            let object = scope.object.ok_or(Failure::Operand)?;
            return Ok(Written::Fields(object.number, object.schema, object.fields));
        }
        if let Base::Argument(key) = self.base
            && let Given::Arg(value) = scope.operand(key)?
        {
            let any: &dyn Any = value;
            if let Some(value) = any.downcast_ref::<Value>() {
                let schemas = &scope.formatters.schemas;
                let number = schemas.number(value.schema()).ok_or(Failure::Operand)?;
                if number != format.number() {
                    let schema = match format.reading(number).map_err(Failure::Catalog)? {
                        Some(schema) => schema.borrowed(),
                        None => schemas
                            .at(number)
                            .map_err(Failure::Catalog)?
                            .ok_or(Failure::Operand)?,
                    };
                    return Ok(Written::Value(schema, value.text()));
                }
            }
        }
        self.text(scope).map(Written::Text)
    }
}

/// The value of `chain`'s operand: the chain's root with each call before the outermost
/// resolved on it, innermost first.
///
/// # Errors
///
/// The [`Failure`] of the first call that does not resolve, at that call.
fn operand<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<Resolution<'m>, Failed> {
    let mut value = Resolution::root(chain.root);
    for call in chain.inner() {
        value = resolve(call, value, scope).map_err(|failure| failure.at(call))?;
    }
    Ok(value)
}

/// A formatter's operand: `value`'s field and the options it carries.
fn coded<'s, 'm: 's>(
    value: &'s Resolution<'m>,
    inherited: &'s [(&'s str, &'s str)],
    scope: &Scope<'m>,
) -> Result<Operand<'s>, Failure> {
    Ok(Operand {
        value: value.field(scope)?,
        options: inherited,
    })
}

/// The resolved value of `call` on `value`: `:string` keeps its text and drops its options, a
/// format keeps it with the options it declares, and a formatter gives its own.
///
/// # Errors
///
/// The [`Failure`] of an operand or an option the function refuses, or of an argument the
/// message does not give.
fn resolve<'m>(
    call: &Call<'_>,
    value: Resolution<'m>,
    scope: &Scope<'m>,
) -> Result<Resolution<'m>, Failure> {
    let own = call.options(scope)?;
    match call.function {
        Function::String => {
            value.text(scope).map(|_| ())?;
            Ok(Resolution {
                base: value.base,
                options: Vec::new(),
            })
        }
        Function::Format(at) => {
            let body = scope.formatters.body(at)?;
            let format = scope
                .formatters
                .bound(at, &body)
                .map_err(Failure::Catalog)?;
            let inherited = value.borrowed();
            let written = value.written(&format, scope)?;
            format.resolve(&written, &inherited, &own, scope.formatters)?;
            let options = owned(&format.options(&inherited, &own).map_err(Failure::Catalog)?);
            drop(inherited);
            Ok(Resolution {
                base: value.base,
                options,
            })
        }
        Function::Formatted { by, id } => {
            let formatter = scope.formatters.formatter(by).ok_or(Failure::Operand)?;
            let inherited = value.borrowed();
            let resolved = formatter
                .resolve(id, coded(&value, &inherited, scope)?, &own)
                .map_err(Failure::of)?;
            let options: Vec<(&str, &str)> = resolved.options().collect();
            Ok(Resolution {
                base: Base::Text(resolved.value().to_owned()),
                options: owned(&options),
            })
        }
    }
}

/// `options`, owned.
fn owned(options: &[(&str, &str)]) -> Vec<(String, String)> {
    options
        .iter()
        .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
        .collect()
}

/// The chain's value as an option's value: the text of the value its calls resolve to.
///
/// # Errors
///
/// The [`Failed`] call that does not resolve.
pub(crate) fn value<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<Cow<'m, str>, Failed> {
    let value = operand(chain, scope)?;
    let call = &chain.outer;
    let value = resolve(call, value, scope).map_err(|failure| failure.at(call))?;
    let text = match value.base {
        Base::Text(text) => Ok(Cow::Owned(text)),
        Base::Literal(text) => Ok(Cow::Borrowed(text)),
        Base::Argument(key) => scope.argument(key).map(Cow::Borrowed),
        Base::None => Err(Failure::Operand),
    };
    text.map_err(|failure| failure.at(call))
}

/// The chain's value formatted, and the formatted text's direction.
///
/// # Errors
///
/// The [`Failed`] call: an operand or an option text its function refuses, or an argument the
/// message does not give.
pub(crate) fn format(chain: &Chain<'_>, scope: &Scope<'_>) -> Result<(String, Direction), Failed> {
    let value = operand(chain, scope)?;
    let call = &chain.outer;
    formatted(call, &value, scope).map_err(|failure| failure.at(call))
}

/// `value` formatted by `call`, and the formatted text's direction.
fn formatted(
    call: &Call<'_>,
    value: &Resolution<'_>,
    scope: &Scope<'_>,
) -> Result<(String, Direction), Failure> {
    let own = call.options(scope)?;
    match call.function {
        Function::String => value
            .text(scope)
            .map(|text| (text.to_owned(), Direction::Unknown)),
        Function::Format(at) => {
            let depth = scope.depth();
            if depth >= FORMAT_DEPTH {
                return Err(Failure::Catalog(CatalogError::Undecoded {
                    part: crate::catalog::Part::Format,
                    rule: Undecoded::Depth,
                }));
            }
            let body = scope.formatters.body(at)?;
            let format = scope
                .formatters
                .bound(at, &body)
                .map_err(Failure::Catalog)?;
            let inherited = value.borrowed();
            let written = value.written(&format, scope)?;
            format.apply(&written, &inherited, &own, scope.formatters, depth + 1)
        }
        Function::Formatted { by, id } => {
            let formatter = scope.formatters.formatter(by).ok_or(Failure::Operand)?;
            let inherited = value.borrowed();
            let mut out = String::new();
            let direction = formatter
                .format(id, coded(value, &inherited, scope)?, &own, &mut out)
                .map_err(Failure::of)?;
            Ok((out, direction))
        }
    }
}

/// What the chain's value selects with.
///
/// # Errors
///
/// As [`format`], and [`Failure::Selector`] for a value whose selection fails.
pub(crate) fn selected<'m>(chain: &Chain<'m>, scope: &Scope<'m>) -> Result<Selection<'m>, Failed> {
    let value = operand(chain, scope)?;
    let call = &chain.outer;
    selection(call, &value, scope).map_err(|failure| failure.at(call))
}

/// What `value` selects with under `call`.
fn selection<'m>(
    call: &Call<'_>,
    value: &Resolution<'_>,
    scope: &Scope<'m>,
) -> Result<Selection<'m>, Failure> {
    let own = call.options(scope)?;
    match call.function {
        Function::String => value
            .text(scope)
            .map(|text| Selection::new(text.to_owned(), None)),
        Function::Format(_) => Err(Failure::Selector),
        Function::Formatted { by, id } => {
            let formatter = scope.formatters.formatter(by).ok_or(Failure::Operand)?;
            let inherited = value.borrowed();
            formatter
                .select(id, coded(value, &inherited, scope)?, &own)
                .map_err(Failure::refused)
        }
    }
}
