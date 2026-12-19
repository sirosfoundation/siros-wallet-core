//! A message compiled for a context, and resolved where its bytes lie. A compiled message holds
//! each declared call under its variable, and what each placeholder formats and each selector
//! selects on: the load follows each variable to its declaration, so a variable left in the
//! message names a declared call or an argument. The load checks the chain of each placeholder,
//! each selector and each declared call an option reads. Markup opens and closes the styles in
//! nested order.
//!
//! A message resolves lazily: a placeholder formats when the pattern writes it, and a selector
//! selects when the matcher picks a variant (spec/formatting.md "Pattern Selection"). A variable
//! an option reads gives its value once per resolution.

#[cfg(feature = "load")]
use std::borrow::Cow;

#[cfg(feature = "load")]
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};
use siros_syntax::Words;
#[cfg(feature = "load")]
use siros_syntax::code::Writer;
use siros_syntax::code::{Reader, Undecoded};

use crate::args::Args;
#[cfg(feature = "load")]
use crate::chain::Operand;
#[cfg(feature = "load")]
use crate::chain::{self, Opt, Root, Value, fault};
#[cfg(feature = "write")]
use crate::chain::{Call, Chain, Link};
use crate::chain::{Declared, Site, undecoded};
use crate::code::Decoding;
use crate::context::Bidi;
use crate::error::ResolveError;
#[cfg(feature = "load")]
use crate::error::{Fault, Refusal, Refused};
use crate::format::Formatters;
#[cfg(feature = "load")]
use crate::format::Function;
#[cfg(feature = "load")]
use crate::formats::Frame;
#[cfg(feature = "load")]
use crate::formatter::OptionValue;
use crate::formatter::{Direction, Selection};
#[cfg(feature = "load")]
use crate::mf2::ast::{self, MarkupKind};
#[cfg(feature = "load")]
use crate::mf2::valid::{Shape, Valid};
use crate::scope::{Object, Scope};
use crate::text::{Style, Text, TextWriter};

/// A message a module's load compiled (feature `load`): the keys of the arguments it names, and
/// the rest of its bytes, which [`Message::read`] reads: its direction, its declared calls, the
/// variables of those its options read, each after those its own value reads, and its body, a
/// tag `0` pattern or `1` `.match`.
#[cfg(feature = "load")]
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    arguments: Box<[Box<str>]>,
    rest: Box<[u8]>,
}

/// A message, read where its bytes lie: its module's direction, its declared calls, the
/// variables of those its options read, and its body.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Message<'m> {
    direction: Direction,
    declared: Declared<'m>,
    read: Texts<'m>,
    body: &'m [u8],
    decoding: Decoding<'m>,
}

/// Texts of a list, read where their bytes lie: their count, and their bytes.
#[derive(Debug, Clone, Copy)]
struct Texts<'m> {
    count: usize,
    bytes: &'m [u8],
}

impl<'m> Texts<'m> {
    /// The texts whose list `input` holds next.
    fn read(input: &mut Reader<'m>) -> Result<Self, Undecoded> {
        let count = input.count()?;
        let ((), bytes) = input.span(|input| {
            for _ in 0..count {
                let _: &str = input.str()?;
            }
            Ok(())
        })?;
        Ok(Self { count, bytes })
    }

    /// Each text, in order.
    fn each(self) -> impl Iterator<Item = Result<&'m str, Undecoded>> {
        let mut input = Reader::new(self.bytes);
        (0..self.count).map(move |_| input.str())
    }
}

/// A part of a pattern, read where its bytes lie.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(feature = "styled", feature = "write")),
    expect(
        dead_code,
        reason = "markup styles nothing without `styled`, and `write` alone checks it"
    )
)]
enum Part<'m> {
    Text(&'m str),
    Placeholder(Site<'m>),
    Open(Style),
    Close(Style),
}

impl<'m> Part<'m> {
    /// The part whose bytes `input` holds next: a tag, `0` text, `1` placeholder, `2` open, `3`
    /// close, then its text, site or style.
    fn read(input: &mut Reader<'m>, decoding: &Decoding<'_>) -> Result<Self, Undecoded> {
        Ok(match input.byte()? {
            0 => Self::Text(input.str()?),
            1 => Self::Placeholder(Site::read(input, decoding)?),
            2 => Self::Open(Style::of(input.byte()?)?),
            3 => Self::Close(Style::of(input.byte()?)?),
            tag => return Err(Undecoded::Tag { tag }),
        })
    }
}

/// Reads past the pattern whose bytes `input` holds next.
fn skip(input: &mut Reader<'_>, decoding: &Decoding<'_>) -> Result<(), Undecoded> {
    for _ in 0..input.count()? {
        let _: Part<'_> = Part::read(input, decoding)?;
    }
    Ok(())
}

/// How well a variant's key matches its selector's value: a literal key by its rank among the
/// keys the value matches, before `*`.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Key(usize),
    CatchAll,
}

/// The keys of the arguments a message names, whose text `input` holds next, each key followed
/// by a space.
///
/// # Errors
///
/// The [`Undecoded`] rule the bytes break.
pub(crate) fn arguments<'m>(input: &mut Reader<'m>) -> Result<Keys<'m>, Undecoded> {
    input.str().map(Words::of)
}

/// The keys of the arguments a message names, as [`arguments`] reads them.
pub(crate) type Keys<'m> = Words<'m>;

/// Checks the text of argument keys [`arguments`] reads (feature `write`): each key followed by a
/// space, none empty.
///
/// # Errors
///
/// [`Undecoded::Value`] for a text that does not end with a space and an empty key.
#[cfg(feature = "write")]
pub(crate) fn spaced(keys: &str) -> Result<Vec<&str>, Undecoded> {
    let split: Vec<&str> = keys.split_terminator(' ').collect();
    if (keys.is_empty() || keys.ends_with(' ')) && split.iter().all(|key| !key.is_empty()) {
        Ok(split)
    } else {
        Err(Undecoded::Value)
    }
}

#[cfg(feature = "load")]
/// What a declared variable stands for where a later expression names it: the literal its
/// declaration binds, or a variable, its own when its declaration binds a call or an argument.
#[derive(Debug, Clone, Copy)]
enum Bound<'a> {
    Literal(&'a str),
    Variable(&'a str),
}

#[cfg(feature = "load")]
/// The compilation of one message: the context's formatters and what its calls may name, what
/// each declared variable stands for, the declared calls written so far and their count, the
/// variables of those options read, and the keys of the arguments the message names.
struct Compiler<'c, 'a> {
    formatters: &'c Formatters<'c>,
    decoding: Decoding<'c>,
    frame: Option<&'c Frame<'c>>,
    #[cfg(feature = "write")]
    applied: Vec<usize>,
    bound: FxHashMap<&'a str, Bound<'a>>,
    places: FxHashMap<&'a str, usize>,
    declared: Writer,
    calls: usize,
    reading: FxHashSet<&'a str>,
    read: Vec<&'a str>,
    arguments: Vec<Box<str>>,
}

#[cfg(feature = "load")]
/// Compiles a message of a module whose direction is `direction`.
///
/// # Errors
///
/// The [`Fault`] of a function no formatter defines, a call its function refuses, and markup
/// outside the styles or not nested.
pub(crate) fn compile(
    message: &Valid<'_, '_>,
    direction: Direction,
    formatters: &Formatters<'_>,
) -> Result<Compiled, Fault> {
    compiled(message, direction, formatters, None).map(|(compiled, _applied)| compiled)
}

/// Compiles a format's message of a module whose direction is `direction` over the format's
/// `frame`, and gives the formats it applies to the value it writes: its calls of a format
/// without an operand.
///
/// # Errors
///
/// As [`compile`], and a variable outside its frame.
#[cfg(feature = "write")]
pub(crate) fn compile_format(
    message: &Valid<'_, '_>,
    direction: Direction,
    formatters: &Formatters<'_>,
    frame: &Frame<'_>,
) -> Result<(Compiled, Applied), Fault> {
    compiled(message, direction, formatters, Some(frame))
}

/// The formats a format's message applies to the value it writes: what [`Loaded::load`]
/// reads of them (feature `write`).
///
/// [`Loaded::load`]: crate::formats::Loaded::load
#[cfg(feature = "write")]
pub(crate) type Applied = Vec<usize>;

/// Nothing, in a build that loads no format.
#[cfg(all(feature = "load", not(feature = "write")))]
pub(crate) type Applied = ();

#[cfg(feature = "load")]
/// The message compiled, and the formats it applies.
fn compiled<'a>(
    message: &Valid<'a, '_>,
    direction: Direction,
    formatters: &Formatters<'_>,
    frame: Option<&Frame<'_>>,
) -> Result<(Compiled, Applied), Fault> {
    let declarations = message.declarations;
    let mut compiler = Compiler {
        formatters,
        decoding: formatters.decoding(formatters.count()),
        frame,
        #[cfg(feature = "write")]
        applied: Vec::new(),
        bound: FxHashMap::with_capacity_and_hasher(declarations.len(), FxBuildHasher),
        places: FxHashMap::with_capacity_and_hasher(declarations.len(), FxBuildHasher),
        declared: Writer::new(),
        calls: 0,
        reading: FxHashSet::default(),
        read: Vec::new(),
        arguments: Vec::new(),
    };
    for declaration in declarations {
        compiler.declare(declaration)?;
    }
    let mut body = Writer::new();
    match &message.body {
        Shape::Pattern(pattern) => {
            body.byte(0);
            compiler.pattern(pattern, &mut body)?;
        }
        Shape::Matcher {
            selectors,
            variants,
            fallback,
        } => compiler.matcher(selectors, variants, fallback, &mut body)?,
    }
    if let Some(frame) = frame
        && let Some(variable) = compiler
            .arguments
            .iter()
            .find(|name| !frame.names.contains(&&***name))
    {
        return Err(Fault::Variable(variable.to_string()));
    }
    let mut rest = Writer::new();
    crate::code::encode_direction(&mut rest, direction);
    rest.usize(compiler.calls);
    rest.raw(compiler.declared.written());
    rest.list(&compiler.read, |out, name| out.str(name));
    rest.raw(body.written());
    let compiled = Compiled {
        arguments: compiler.arguments.into(),
        rest: rest.into_bytes().into(),
    };
    #[cfg(feature = "write")]
    return Ok((compiled, compiler.applied));
    #[cfg(not(feature = "write"))]
    Ok((compiled, ()))
}

#[cfg(feature = "load")]
/// The fault of a compiled message's bytes that break `rule`.
const fn broken(rule: Undecoded) -> Fault {
    Fault::Catalog(undecoded(rule))
}

#[cfg(feature = "load")]
impl<'c, 'a> Compiler<'c, 'a> {
    /// The calls declared so far.
    fn declared(&self) -> Declared<'_> {
        Declared::new(self.calls, self.declared.written(), self.decoding)
    }

    /// Holds `key` as an argument the message names.
    fn argument(&mut self, key: &str) {
        if self.arguments.iter().all(|held| **held != *key) {
            self.arguments.push(key.into());
        }
    }

    /// Declares the call `call`, encoded, on `operand` under `name`, at the next place.
    fn push(&mut self, name: &'a str, operand: Operand<'_>, call: &[u8]) {
        self.declared.str(name);
        operand.encode(&mut self.declared);
        self.declared.raw(call);
        self.places.extend([(name, self.calls)]);
        self.calls += 1;
    }

    /// Holds what a declaration's variable stands for, and its call.
    fn declare(&mut self, declaration: &'a ast::Declaration<'_>) -> Result<(), Fault> {
        let (name, bound) = match declaration {
            ast::Declaration::Input { name, function } => {
                self.argument(name);
                if let Some(function) = function {
                    let (_, call) = self.call(function)?;
                    self.push(name, Operand::Argument(name), &call);
                }
                (name, Bound::Variable(name))
            }
            ast::Declaration::Local { name, expression } => match expression {
                ast::Expression::Operand {
                    operand,
                    function: None,
                } => (name, self.bound(operand)),
                ast::Expression::Operand {
                    function: Some(function),
                    ..
                }
                | ast::Expression::Function(function) => {
                    let operand = self.operand(expression);
                    let (called, call) = self.call(function)?;
                    self.applies(operand, called);
                    self.push(name, operand, &call);
                    (name, Bound::Variable(name))
                }
            },
        };
        self.bound.extend([(name.as_ref(), bound)]);
        Ok(())
    }

    /// Holds the format a call of `called` on `operand` applies to the value the message
    /// writes: a format's call without an operand (feature `write`).
    #[cfg_attr(
        not(feature = "write"),
        expect(
            clippy::unused_self,
            clippy::needless_pass_by_ref_mut,
            reason = "a build that loads no format holds no applied format"
        )
    )]
    fn applies(&mut self, operand: Operand<'_>, called: Function) {
        #[cfg(feature = "write")]
        if let (Operand::None, Function::Format(at)) = (operand, called)
            && !self.applied.contains(&at)
        {
            self.applied.push(at);
        }
        #[cfg(not(feature = "write"))]
        let _: (Operand<'_>, Function) = (operand, called);
    }

    /// What an operand stands for: a literal; what its variable's declaration binds; or its
    /// variable, which no declaration binds: an argument the message names.
    fn bound(&mut self, operand: &'a ast::Operand<'_>) -> Bound<'a> {
        match operand {
            ast::Operand::Literal(text) => Bound::Literal(text),
            ast::Operand::Variable(name) => match self.bound.get(name.as_ref()).copied() {
                Some(bound) => bound,
                None => {
                    self.argument(name);
                    Bound::Variable(name)
                }
            },
        }
    }

    /// What an expression's call applies to.
    fn operand(&mut self, expression: &'a ast::Expression<'_>) -> Operand<'a> {
        match expression {
            ast::Expression::Function(_) => Operand::None,
            ast::Expression::Operand { operand, .. } => match self.bound(operand) {
                Bound::Literal(text) => Operand::Literal(text),
                Bound::Variable(name) => match self.places.get(name) {
                    Some(&place) => Operand::Declared(place),
                    None => Operand::Argument(name),
                },
            },
        }
    }

    /// The function `function` calls, and the call encoded, its options checked by the
    /// function, `u:dir` and `u:id` taken out (spec/u-namespace.md).
    fn call(&mut self, function: &'a ast::Function<'_>) -> Result<(Function, Vec<u8>), Fault> {
        let name = function.name.as_ref();
        let called = self
            .formatters
            .named(name)
            .ok_or_else(|| Fault::Function(name.to_owned()))?;
        let refused = |refused: Refused| match refused {
            Refused::Refusal(refusal) => Fault::Call(name.to_owned(), refusal),
            Refused::Catalog(cause) => Fault::Catalog(cause),
        };
        let mut options: Vec<Opt<'a>> = Vec::with_capacity(function.options.len());
        let mut dir = None;
        for option in &function.options {
            let value = self.value(&option.value)?;
            match option.name.as_ref() {
                chain::DIR => {
                    if value
                        .given()
                        .text()
                        .is_some_and(|text| chain::dir(text).is_none())
                    {
                        let option = chain::DIR.to_owned();
                        return Err(refused(Refusal::Option { option }.into()));
                    }
                    dir = Some(value);
                }
                // Its value names a placeholder among formatted parts, which a text has none
                // of: it is dropped (spec/u-namespace.md "`u:id`").
                "u:id" => {}
                other if other.starts_with("u:") => {
                    let option = other.to_owned();
                    return Err(refused(Refusal::Option { option }.into()));
                }
                other => {
                    self.checked(called, other, &option.value, value)
                        .map_err(refused)?;
                    options.push(Opt { name: other, value });
                }
            }
        }
        let mut out = Writer::new();
        crate::code::encode_function(&mut out, called, name);
        out.list(&options, |out, option| option.encode(out));
        out.option(dir.as_ref(), |out, dir| dir.encode(out));
        Ok((called, out.into_bytes()))
    }

    /// Checks the option `option` of a call of `called`, written `written`, whose value is
    /// `value`. In a format's message, an option whose value is one of the format's options
    /// takes each value that option lists, and a variable where a call sets that option by a
    /// variable; an option that takes a function option's values is that function's option
    /// alone, an option that takes a schema's texts is a format's option that takes that
    /// schema's texts, and a format's option takes its value from a literal or the format's
    /// options alone.
    fn checked(
        &self,
        called: Function,
        option: &str,
        written: &ast::Operand<'_>,
        value: Value<'_>,
    ) -> Result<(), Refused> {
        let given = value.given();
        let refused = || -> Refused {
            Refusal::Option {
                option: option.to_owned(),
            }
            .into()
        };
        let (Some(frame), OptionValue::Variable(None)) = (self.frame, given) else {
            return self.formatters.option(called, option, given);
        };
        let Some(source) = self.source(written).map_err(undecoded)? else {
            return self.formatters.option(called, option, given);
        };
        match frame.options.iter().find(|choice| *choice.name == *source) {
            Some(choice) => {
                if !choice.literal {
                    self.formatters.option(called, option, given)?;
                }
                let values = &choice.values;
                values.listed.iter().try_for_each(|text| {
                    self.formatters
                        .option(called, option, OptionValue::Literal(text))
                })?;
                if let Some(schema) = values.read
                    && !self.formatters.reads(called, option, schema)?
                {
                    return Err(refused());
                }
                match &values.of {
                    Some(of) if of.function == called && *of.option == *option => Ok(()),
                    Some(_) => Err(refused()),
                    None => Ok(()),
                }
            }
            None if matches!(called, Function::Format(_)) => Err(refused()),
            None => self.formatters.option(called, option, given),
        }
    }

    /// The variable of a format's message that gives an option's value its text: the value's
    /// own, or the one its declarations start from. `None` for a literal.
    ///
    /// In a format's message the called function takes each value of a format's option that
    /// gives one of its options, and a format takes its options from literals and the format's
    /// options alone: its values are checked when the module loads.
    fn source(&self, value: &ast::Operand<'_>) -> Result<Option<String>, Undecoded> {
        let ast::Operand::Variable(name) = value else {
            return Ok(None);
        };
        let bound = match self.bound.get(name.as_ref()) {
            None => return Ok(Some(name.to_string())),
            Some(Bound::Literal(_)) => return Ok(None),
            Some(Bound::Variable(bound)) => *bound,
        };
        Ok(match self.declared().declaration(bound)? {
            None => Some(bound.to_owned()),
            Some(chain) => match chain.root {
                Root::Argument(key) => Some(key.to_owned()),
                Root::None | Root::Literal(_) => None,
            },
        })
    }

    /// An option's value: a literal, or a variable, whose declared call is checked to give a
    /// value.
    fn value(&mut self, written: &'a ast::Operand<'_>) -> Result<Value<'a>, Fault> {
        Ok(match (written, self.bound(written)) {
            (ast::Operand::Literal(_), Bound::Literal(text)) => Value::Literal(text),
            (_, Bound::Literal(text)) => Value::Bound(text),
            (_, Bound::Variable(name)) => {
                let called = match self.declared().declaration(name).map_err(broken)? {
                    Some(chain) => {
                        crate::format::check(&chain, self.formatters, self.frame)
                            .map_err(|refusal| fault(&chain.outer, refusal))?;
                        true
                    }
                    None => false,
                };
                if called && self.reading.insert(name) {
                    self.read.push(name);
                }
                Value::Variable(name)
            }
        })
    }

    /// What a placeholder formats, encoded, its chain checked.
    fn placeholder(&mut self, expression: &'a ast::Expression<'_>) -> Result<Vec<u8>, Fault> {
        let mut out = Writer::new();
        match expression {
            ast::Expression::Operand {
                operand,
                function: None,
            } => match self.bound(operand) {
                Bound::Literal(text) => {
                    out.byte(1);
                    out.str(text);
                }
                Bound::Variable(name) => {
                    out.byte(2);
                    out.str(name);
                }
            },
            ast::Expression::Operand {
                function: Some(function),
                ..
            }
            | ast::Expression::Function(function) => {
                let operand = self.operand(expression);
                let (called, call) = self.call(function)?;
                self.applies(operand, called);
                out.byte(0);
                operand.encode(&mut out);
                out.raw(&call);
            }
        }
        let site = out.into_bytes();
        let read = Site::read(&mut Reader::new(&site), &self.decoding).map_err(broken)?;
        let chain = self.declared().site(read).map_err(broken)?;
        crate::format::check(&chain, self.formatters, self.frame)
            .map_err(|refusal| fault(&chain.outer, refusal))?;
        Ok(site)
    }

    /// The selector of the variable `name`: its variable, and the function of the call its
    /// declaration binds, directly or through local declarations, checked to select
    /// (spec/errors.md "Missing Selector Annotation").
    fn selector(&self, name: &'a str) -> Result<(&'a str, Function), Fault> {
        let missing = || Fault::MissingSelectorAnnotation(name.to_owned());
        let Some(Bound::Variable(variable)) = self.bound.get(name).copied() else {
            return Err(missing());
        };
        let chain = self
            .declared()
            .declaration(variable)
            .map_err(broken)?
            .ok_or_else(missing)?;
        let selecting = crate::format::selecting(&chain, self.formatters, self.frame)
            .map_err(|refusal| fault(&chain.outer, refusal))?;
        Ok((variable, selecting))
    }

    /// Writes a `.match` body: the tag `1`, each selector's variable, each variant with a
    /// literal key, its keys, which its selector's selection reads, and its pattern, then the
    /// pattern of the variant whose keys are all `*`.
    fn matcher(
        &mut self,
        selectors: &'a [Cow<'_, str>],
        variants: &'a [ast::Variant<'_>],
        fallback: &'a ast::Pattern<'_>,
        out: &mut Writer,
    ) -> Result<(), Fault> {
        let selectors = selectors
            .iter()
            .map(|name| self.selector(name))
            .collect::<Result<Vec<_>, _>>()?;
        out.byte(1);
        out.list(&selectors, |out, (variable, _)| out.str(variable));
        let keyed: Vec<&ast::Variant<'_>> = variants
            .iter()
            .filter(|variant| !variant.catches_all())
            .collect();
        out.usize(keyed.len());
        for variant in keyed {
            let keys: Vec<_> = selectors.iter().zip(&variant.keys).collect();
            out.usize(keys.len());
            for (&(variable, selecting), key) in keys {
                match key {
                    ast::Key::CatchAll => out.byte(1),
                    ast::Key::Literal(key) => {
                        if let Err(refusal) = self.formatters.key(selecting, key) {
                            let chain = self.declared().variable(variable).map_err(broken)?;
                            return Err(fault(&chain.outer, refusal.into()));
                        }
                        out.byte(0);
                        out.str(key);
                    }
                }
            }
            self.pattern(&variant.pattern, out)?;
        }
        self.pattern(fallback, out)
    }

    /// Writes a pattern, its markup checked to open and close each style in nested order, once:
    /// each part a tag, `0` text, `1` placeholder, `2` open, `3` close, then its text, site or
    /// style.
    fn pattern(&mut self, pattern: &'a ast::Pattern<'_>, out: &mut Writer) -> Result<(), Fault> {
        out.usize(pattern.len());
        let mut open: Vec<(Style, &str)> = Vec::new();
        for part in pattern {
            match part {
                ast::Part::Text(text) => {
                    out.byte(0);
                    out.str(text);
                }
                ast::Part::Expression(expression) => {
                    let site = self.placeholder(expression)?;
                    out.byte(1);
                    out.raw(&site);
                }
                ast::Part::Markup(markup) => {
                    let name = markup.name.as_ref();
                    // Markup takes `u:id` alone, which a text drops; `u:dir` on markup is a Bad
                    // Option (spec/u-namespace.md).
                    if markup.options.iter().any(|option| option.name != "u:id") {
                        return Err(Fault::MarkupOption(name.to_owned()));
                    }
                    // A format writes text: its message styles nothing.
                    let style = Style::named(name)
                        .filter(|_| self.frame.is_none())
                        .ok_or_else(|| Fault::Markup(name.to_owned()))?;
                    let tag = match markup.kind {
                        MarkupKind::Open if open.iter().all(|(earlier, _)| *earlier != style) => {
                            open.push((style, name));
                            2
                        }
                        MarkupKind::Close => match open.pop() {
                            Some((last, _)) if last == style => 3,
                            Some(_) | None => return Err(Fault::Nesting(name.to_owned())),
                        },
                        MarkupKind::Open | MarkupKind::Standalone => {
                            return Err(Fault::Nesting(name.to_owned()));
                        }
                    };
                    out.byte(tag);
                    out.byte(style.code());
                }
            }
        }
        match open.last() {
            Some((_, name)) => Err(Fault::Nesting((*name).to_owned())),
            None => Ok(()),
        }
    }
}

/// The isolating character a placeholder opens under MF2's Default Bidi Strategy; `None` for a
/// placeholder it does not isolate. `value` is its formatted value's direction, `message` the
/// message's, and `dir` the direction its `u:dir` option gives, which isolates it
/// (spec/formatting.md "Handling Bidirectional Text").
fn isolation(
    bidi: Bidi,
    value: Direction,
    message: Direction,
    dir: Option<Direction>,
) -> Option<&'static str> {
    if bidi == Bidi::None {
        return None;
    }
    match dir.unwrap_or(value) {
        Direction::Ltr if message == Direction::Ltr && dir.is_none() => None,
        Direction::Ltr => Some("\u{2066}"),
        Direction::Rtl => Some("\u{2067}"),
        Direction::Unknown => Some("\u{2068}"),
    }
}

#[cfg(feature = "load")]
impl Compiled {
    /// The keys of the arguments the message names: each `.input` declaration's, and each
    /// variable no declaration binds.
    pub(crate) fn arguments(&self) -> impl Iterator<Item = &str> + Clone {
        self.arguments.iter().map(|key| &**key)
    }

    /// The message, read where its bytes lie, its calls naming the formatters and the formats
    /// `formatters` holds.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub(crate) fn message<'m>(
        &'m self,
        formatters: &'m Formatters<'m>,
    ) -> Result<Message<'m>, Undecoded> {
        Message::read(
            &mut Reader::new(&self.rest),
            formatters.decoding(formatters.count()),
        )
    }

    /// The message `id` resolved over its arguments `args`, with the context's formatters.
    ///
    /// # Errors
    ///
    /// As [`Message::resolve`], and [`ResolveError::Catalog`] for bytes that break a rule of
    /// their encoding.
    pub(crate) fn resolve(
        &self,
        id: &str,
        args: &Args<'_>,
        formatters: &Formatters<'_>,
        bidi: Bidi,
    ) -> Result<Text, ResolveError> {
        let message = self
            .message(formatters)
            .map_err(|rule| ResolveError::Catalog {
                id: id.to_owned(),
                cause: undecoded(rule),
            })?;
        message.resolve(id, args, formatters, bidi, None)
    }
}

#[cfg(feature = "write")]
impl Compiled {
    /// Writes the message: its argument keys, then the rest of its bytes.
    pub(crate) fn encode(&self, out: &mut Writer) {
        self.encode_arguments(out);
        out.raw(&self.rest);
    }

    /// Writes the keys of the arguments it names.
    pub(crate) fn encode_arguments(&self, out: &mut Writer) {
        let keys: String = self
            .arguments
            .iter()
            .flat_map(|key| [&**key, " "])
            .collect();
        out.str(&keys);
    }

    /// The rest of its bytes: its direction, declared calls, variables read and body.
    pub(crate) fn rest(&self) -> &[u8] {
        &self.rest
    }

    /// Reads a message [`Compiled::encode`] wrote, the last bytes `input` holds.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes of its argument keys break.
    pub(crate) fn decode(input: &mut Reader<'_>) -> Result<Self, Undecoded> {
        let arguments: Vec<Box<str>> = spaced(input.str()?)?.into_iter().map(Box::from).collect();
        let rest = input.raw(input.remaining())?;
        Ok(Self {
            arguments: arguments.into(),
            rest: rest.into(),
        })
    }

    /// Checks the shape a load gives it, its calls naming what `decoding` holds, as
    /// [`Message::check`] does.
    ///
    /// # Errors
    ///
    /// As [`Message::check`].
    pub(crate) fn check(&self, decoding: Decoding<'_>) -> Result<(), Undecoded> {
        let arguments: Vec<&str> = self.arguments().collect();
        Message::read(&mut Reader::new(&self.rest), decoding)?.check(&arguments)
    }

    /// The format of each format call a resolution of it may resolve, its calls naming what
    /// `decoding` holds, as [`Message::applications`] gives them.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub(crate) fn applications(&self, decoding: Decoding<'_>) -> Result<Vec<usize>, Undecoded> {
        Message::read(&mut Reader::new(&self.rest), decoding)?.applications()
    }

    /// The formats it applies to the value a format's message writes, its calls naming what
    /// `decoding` holds, as [`Message::applied`] gives them.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub(crate) fn applied(&self, decoding: Decoding<'_>) -> Result<Vec<usize>, Undecoded> {
        Message::read(&mut Reader::new(&self.rest), decoding)?.applied()
    }

    /// Whether it names no argument: its text is the same for every message of its id.
    pub(crate) fn constant(&self) -> bool {
        self.arguments.is_empty()
    }
}

/// What stops a resolution: bytes that break a rule of their encoding, or a refusal.
enum Stop {
    Broken(Undecoded),
    Refused(ResolveError),
}

impl From<Undecoded> for Stop {
    fn from(rule: Undecoded) -> Self {
        Self::Broken(rule)
    }
}

impl From<ResolveError> for Stop {
    fn from(error: ResolveError) -> Self {
        Self::Refused(error)
    }
}

impl<'m> Message<'m> {
    /// The message whose bytes `input` holds to their end, its calls naming what `decoding`
    /// holds: its direction, its declared calls, the variables read, and its body.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule the bytes before its body break.
    pub(crate) fn read(input: &mut Reader<'m>, decoding: Decoding<'m>) -> Result<Self, Undecoded> {
        Ok(Self {
            direction: crate::code::decode_direction(input)?,
            declared: Declared::read(input, decoding)?,
            read: Texts::read(input)?,
            body: input.raw(input.remaining())?,
            decoding,
        })
    }

    /// The message `id` resolved over its arguments `args`, with the context's formatters: a
    /// format's message writing `object`.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] for an argument the message does not give, a text a function refuses,
    /// and bytes that break a rule of their encoding.
    pub(crate) fn resolve(
        &self,
        id: &str,
        args: &Args<'_>,
        formatters: &Formatters<'_>,
        bidi: Bidi,
        object: Option<Object<'_>>,
    ) -> Result<Text, ResolveError> {
        let scope = Scope::new(args, formatters, self.declared, object);
        self.written(scope, id, bidi).map_err(|stop| match stop {
            Stop::Broken(rule) => ResolveError::Catalog {
                id: id.to_owned(),
                cause: undecoded(rule),
            },
            Stop::Refused(error) => error,
        })
    }

    /// The text [`Message::resolve`] gives, over `scope`.
    fn written<'s>(&self, mut scope: Scope<'s>, id: &str, bidi: Bidi) -> Result<Text, Stop>
    where
        'm: 's,
    {
        for variable in self.read.each() {
            scope.hold(variable?);
        }
        let mut input = Reader::new(self.body);
        match input.byte()? {
            0 => {}
            1 => input = self.select(input, &scope, id)?,
            tag => return Err(Undecoded::Tag { tag }.into()),
        }
        let mut writer = TextWriter::default();
        for _ in 0..input.count()? {
            match Part::read(&mut input, &self.decoding)? {
                Part::Text(text) => writer.push_str(text),
                #[cfg(feature = "styled")]
                Part::Open(style) => writer.open(style),
                #[cfg(feature = "styled")]
                Part::Close(style) => writer.close(style),
                #[cfg(not(feature = "styled"))]
                Part::Open(_) | Part::Close(_) => {}
                Part::Placeholder(site) => {
                    let (text, value, dir) = self.placeholder(site, &scope, id)?;
                    match isolation(bidi, value, self.direction, dir) {
                        Some(open) => {
                            writer.push_str(open);
                            writer.push_str(&text);
                            writer.push_str("\u{2069}");
                        }
                        None => writer.push_str(&text),
                    }
                }
            }
        }
        Ok(writer.finish())
    }

    /// The reader at the pattern of the variant a `.match` body selects, whose bytes after its
    /// tag `input` holds: of the variants whose keys all match their selectors' values, the
    /// first of the best keys, else the variant whose keys are all `*`.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] as [`Message::resolve`], and [`Undecoded::Value`] for a variant with
    /// another count of keys than selectors.
    fn select(
        &self,
        mut input: Reader<'m>,
        scope: &Scope<'_>,
        id: &str,
    ) -> Result<Reader<'m>, Stop> {
        let mut selected: Vec<Selection<'_>> = Vec::new();
        for _ in 0..input.count()? {
            let variable = input.str()?;
            let chain = self.declared.variable(variable)?;
            selected
                .push(crate::format::selected(&chain, scope).map_err(|failed| failed.error(id))?);
        }
        let mut best: Option<(Vec<Rank>, Reader<'m>)> = None;
        for _ in 0..input.count()? {
            if input.count()? != selected.len() {
                return Err(Undecoded::Value.into());
            }
            let mut ranks = Some(Vec::with_capacity(selected.len()));
            for selection in &selected {
                let rank = match input.byte()? {
                    0 => selection.rank(input.str()?).map(Rank::Key),
                    1 => Some(Rank::CatchAll),
                    tag => return Err(Undecoded::Tag { tag }.into()),
                };
                ranks = ranks.zip(rank).map(|(mut ranks, rank)| {
                    ranks.push(rank);
                    ranks
                });
            }
            let pattern = input.clone();
            skip(&mut input, &self.decoding)?;
            if let Some(ranks) = ranks
                && best.as_ref().is_none_or(|(held, _)| ranks < *held)
            {
                best = Some((ranks, pattern));
            }
        }
        Ok(best.map_or(input, |(_, pattern)| pattern))
    }

    /// The text of the placeholder `site`, its value's direction, and the direction its
    /// `u:dir` option gives it.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] as [`Message::resolve`].
    fn placeholder(
        &self,
        site: Site<'m>,
        scope: &Scope<'_>,
        id: &str,
    ) -> Result<(String, Direction, Option<Direction>), Stop> {
        let unwritten = self.declared.site(site)?;
        let outer = unwritten.outer;
        let chain = scope
            .typed(unwritten)
            .map_err(|failure| failure.at(&outer).error(id))?;
        let dir = chain
            .outer
            .dir(scope)
            .map_err(|failure| failure.at(&chain.outer).error(id))?;
        let (text, direction) =
            crate::format::format(&chain, scope).map_err(|failed| failed.error(id))?;
        Ok((text, direction, dir))
    }
}

#[cfg(feature = "write")]
impl<'m> Message<'m> {
    /// Calls `visit` on each pattern of its body, `visit` reading it whole: the pattern, or each
    /// variant's and the fallback, each selector's variable given to `selector` first.
    fn patterns(
        &self,
        mut selector: impl FnMut(&'m str) -> Result<(), Undecoded>,
        mut visit: impl FnMut(&mut Reader<'m>) -> Result<(), Undecoded>,
    ) -> Result<(), Undecoded> {
        let mut input = Reader::new(self.body);
        match input.byte()? {
            0 => visit(&mut input)?,
            1 => {
                let selectors = input.count()?;
                for _ in 0..selectors {
                    selector(input.str()?)?;
                }
                for _ in 0..input.count()? {
                    if input.count()? != selectors {
                        return Err(Undecoded::Value);
                    }
                    for _ in 0..selectors {
                        match input.byte()? {
                            0 => {
                                let _: &str = input.str()?;
                            }
                            1 => {}
                            tag => return Err(Undecoded::Tag { tag }),
                        }
                    }
                    visit(&mut input)?;
                }
                visit(&mut input)?;
            }
            tag => return Err(Undecoded::Tag { tag }),
        }
        input.finish()
    }

    /// The links of its declared calls and of its placeholders.
    fn links(&self) -> Result<Vec<Link<'m>>, Undecoded> {
        let mut links = Vec::new();
        for declared in self.declared.each() {
            links.push(declared?.1);
        }
        self.patterns(
            |_| Ok(()),
            |input| {
                for _ in 0..input.count()? {
                    if let Part::Placeholder(Site::Call(link)) = Part::read(input, &self.decoding)?
                    {
                        links.push(link);
                    }
                }
                Ok(())
            },
        )?;
        Ok(links)
    }

    /// The format of each format call a resolution of it may resolve, once per resolution of
    /// the call: the calls of each variable's chain it reads, each selector's and each
    /// placeholder's.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub(crate) fn applications(&self) -> Result<Vec<usize>, Undecoded> {
        let mut chains: Vec<Chain<'m>> = Vec::new();
        for name in self.read.each() {
            chains.push(self.declared.variable(name?)?);
        }
        let mut selectors: Vec<&'m str> = Vec::new();
        let mut sites: Vec<Site<'m>> = Vec::new();
        self.patterns(
            |variable| {
                selectors.push(variable);
                Ok(())
            },
            |input| {
                for _ in 0..input.count()? {
                    if let Part::Placeholder(site) = Part::read(input, &self.decoding)? {
                        sites.push(site);
                    }
                }
                Ok(())
            },
        )?;
        for selector in selectors {
            chains.push(self.declared.variable(selector)?);
        }
        for site in sites {
            chains.push(self.declared.site(site)?);
        }
        Ok(chains
            .iter()
            .flat_map(Chain::calls)
            .filter_map(|call| match call.function {
                Function::Format(at) => Some(at),
                Function::String | Function::Formatted { .. } => None,
            })
            .collect())
    }

    /// The formats it applies to the value a format's message writes, by number, each once:
    /// its calls of a format without an operand.
    ///
    /// # Errors
    ///
    /// The [`Undecoded`] rule its bytes break.
    pub(crate) fn applied(&self) -> Result<Vec<usize>, Undecoded> {
        let mut applied = Vec::new();
        for link in self.links()? {
            if let (Operand::None, Function::Format(at)) = (link.operand, link.call.function)
                && !applied.contains(&at)
            {
                applied.push(at);
            }
        }
        Ok(applied)
    }

    /// Checks the shape a load gives a message naming the arguments `arguments`, which
    /// [`Message::read`] and [`Message::resolve`] trust: argument keys given once, among them
    /// each argument the message reads; declared variables declared once; options
    /// named once in each call; variables read each declared, read once, each declared
    /// variable an option of a call names among them, each after those the options of its own
    /// chain name; selectors of declared variables; variants with one key per selector; and
    /// markup that opens a style closed and closes the innermost open style, leaving none open.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Value`] for a key, a variable or an option given twice, an argument the
    /// message reads that its keys lack, a variable read that no call declares, a variable an
    /// option names that the variables read lack, and a selector of a variable no call
    /// declares; [`Undecoded::Order`] for an operand that names its own declared call or one
    /// after it, a variable read before one its chain's options name, and markup out of order;
    /// and the rule the bytes break.
    pub(crate) fn check(&self, arguments: &[&str]) -> Result<(), Undecoded> {
        let value = |holds: bool| if holds { Ok(()) } else { Err(Undecoded::Value) };
        value(crate::seen::repeated(arguments.iter().copied()).is_none())?;
        let declared = self.declared;
        let mut places: FxHashMap<&str, usize> = FxHashMap::default();
        let mut links: Vec<Link<'m>> = Vec::with_capacity(declared.len());
        for (place, entry) in declared.each().enumerate() {
            let (name, link) = entry?;
            value(places.insert(name, place).is_none())?;
            if let Operand::Declared(operand) = link.operand
                && operand >= place
            {
                return Err(Undecoded::Order);
            }
            links.push(link);
        }
        let mut read: FxHashMap<&str, usize> = FxHashMap::default();
        let mut order: Vec<usize> = Vec::new();
        for name in self.read.each() {
            let name = name?;
            let place = places.get(name).copied().ok_or(Undecoded::Value)?;
            value(read.insert(name, order.len()).is_none())?;
            order.push(place);
        }
        let mut calls: Vec<Call<'m>> = Vec::new();
        for link in self.links()? {
            match link.operand {
                Operand::Declared(operand) if operand >= declared.len() => {
                    return Err(Undecoded::Order);
                }
                Operand::Argument(key) => value(arguments.contains(&key))?,
                Operand::None | Operand::Literal(_) | Operand::Declared(_) => {}
            }
            let options: Vec<&str> = link
                .call
                .options
                .each()
                .map(|option| option.map(|option| option.name))
                .collect::<Result<_, _>>()?;
            value(crate::seen::repeated(options).is_none())?;
            calls.push(link.call);
        }
        let given = |key: &str| value(arguments.contains(&key));
        for call in &calls {
            for name in call.variables()? {
                if places.contains_key(name) {
                    value(read.contains_key(name))?;
                } else {
                    given(name)?;
                }
            }
        }
        // The place among the variables read from which each declared variable may be read:
        // after each declared variable the options of its chain name; `None` where one of them
        // is never read. Each operand names a declaration before its own, so one pass in order
        // knows each chain's.
        let mut from: Vec<Option<usize>> = Vec::with_capacity(links.len());
        for link in &links {
            let mut earliest = match link.operand {
                Operand::Declared(operand) => from.get(operand).copied().flatten(),
                Operand::None | Operand::Literal(_) | Operand::Argument(_) => Some(0),
            };
            for named in link.call.variables()? {
                if places.contains_key(named) {
                    earliest = earliest
                        .zip(read.get(named))
                        .map(|(earliest, read)| earliest.max(read + 1));
                }
            }
            from.push(earliest);
        }
        for (at, place) in order.into_iter().enumerate() {
            if from
                .get(place)
                .copied()
                .flatten()
                .is_none_or(|from| from > at)
            {
                return Err(Undecoded::Order);
            }
        }
        let mut selectors: Vec<&str> = Vec::new();
        let mut variables: Vec<&str> = Vec::new();
        self.patterns(
            |variable| {
                selectors.push(variable);
                Ok(())
            },
            |input| {
                let mut open = OpenStyles::default();
                for _ in 0..input.count()? {
                    match Part::read(input, &self.decoding)? {
                        Part::Open(style) => open.open(style)?,
                        Part::Close(style) => open.close(style)?,
                        Part::Placeholder(Site::Variable(name)) => variables.push(name),
                        Part::Text(_) | Part::Placeholder(_) => {}
                    }
                }
                if open.is_empty() {
                    Ok(())
                } else {
                    Err(Undecoded::Order)
                }
            },
        )?;
        for selector in selectors {
            value(places.contains_key(selector))?;
        }
        for name in variables {
            if !places.contains_key(name) {
                given(name)?;
            }
        }
        Ok(())
    }
}

/// The styles open at a point of a pattern, outermost first, the open ones a prefix. A style
/// opens once at a time, so three slots hold every nesting.
#[cfg(feature = "write")]
#[derive(Default)]
struct OpenStyles([Option<Style>; 3]);

#[cfg(feature = "write")]
impl OpenStyles {
    /// Opens `style`; [`Undecoded::Order`] when it is open already.
    fn open(&mut self, style: Style) -> Result<(), Undecoded> {
        if self.0.contains(&Some(style)) {
            return Err(Undecoded::Order);
        }
        let slot = self
            .0
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Undecoded::Order)?;
        *slot = Some(style);
        Ok(())
    }

    /// Closes `style`; [`Undecoded::Order`] when it is not the innermost open style.
    fn close(&mut self, style: Style) -> Result<(), Undecoded> {
        let last = self
            .0
            .iter_mut()
            .rev()
            .find(|slot| slot.is_some())
            .ok_or(Undecoded::Order)?;
        if *last != Some(style) {
            return Err(Undecoded::Order);
        }
        *last = None;
        Ok(())
    }

    /// Whether no style is open.
    fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }
}
