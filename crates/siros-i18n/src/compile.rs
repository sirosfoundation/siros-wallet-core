//! A message compiled for a context, and resolved. A compiled message holds each declared call
//! under its variable, and what each placeholder formats and each selector selects on: the load
//! follows each variable to its declaration, so a variable left in the message names a declared
//! call or an argument. The load checks the chain of each placeholder, each selector and each
//! declared call an option reads. Markup opens and closes the styles in nested order.
//!
//! A message resolves lazily: a placeholder formats when the pattern writes it, and a selector
//! selects when the matcher picks a variant (spec/formatting.md "Pattern Selection"). A variable
//! an option reads gives its value once per resolution.

use std::borrow::Cow;

use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

use crate::args::Args;
use crate::chain::{self, Call, Declared, Link, Operand, Opt, Root, Site, Value, fault};
use crate::context::Bidi;
use crate::error::{Fault, Refusal, ResolveError};
use crate::format::{Formatters, Function};
use crate::formats::Frame;
use crate::formatter::{Direction, OptionValue, Selection};
use crate::mf2::ast::{self, MarkupKind};
use crate::mf2::valid::{Shape, Valid};
use crate::scope::{Object, Scope};
use crate::text::{Style, Text, Writer};

/// A message, compiled: its module's direction, its declared calls, the variables of those its
/// options read, each after those its own value reads, the keys of the arguments it names, the
/// formats it applies to the value it writes, and its body.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    direction: Direction,
    declared: Declared,
    read: Vec<Box<str>>,
    arguments: Box<[Box<str>]>,
    applied: Box<[usize]>,
    body: Body,
}

/// A message's body.
#[derive(Debug, Clone)]
enum Body {
    Pattern(Pattern),
    Select(Box<Select>),
}

/// `.match`: its selectors, its variants with a literal key, and the pattern of the variant
/// whose keys are all `*`.
#[derive(Debug, Clone)]
struct Select {
    selectors: Vec<Selector>,
    variants: Vec<Variant>,
    fallback: Pattern,
}

/// A selector: its variable, and the function of the call its declaration binds.
#[derive(Debug, Clone)]
struct Selector {
    variable: Box<str>,
    selecting: Function,
}

/// A variant with a literal key: one key per selector, and its pattern.
#[derive(Debug, Clone)]
struct Variant {
    keys: Vec<Key>,
    pattern: Pattern,
}

/// A variant key.
#[derive(Debug, Clone)]
enum Key {
    Literal(Box<str>),
    CatchAll,
}

/// How well a variant's key matches its selector's value: a literal key by its rank among the
/// keys the value matches, before `*`.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Key(usize),
    CatchAll,
}

impl Variant {
    /// The rank of each key over its selector's value; `None` for a key the value does not
    /// match.
    fn ranks(&self, selected: &[Selection<'_>]) -> impl Iterator<Item = Option<Rank>> {
        self.keys
            .iter()
            .zip(selected)
            .map(|(key, selected)| match key {
                Key::CatchAll => Some(Rank::CatchAll),
                Key::Literal(key) => selected.rank(key).map(Rank::Key),
            })
    }
}

type Pattern = Vec<Part>;

/// A part of a compiled pattern.
#[derive(Debug, Clone)]
enum Part {
    Text(Box<str>),
    Placeholder(Site),
    Open(Style),
    Close(Style),
}

/// What a declared variable stands for where a later expression names it: the literal its
/// declaration binds, or a variable, its own when its declaration binds a call or an argument.
#[derive(Debug, Clone, Copy)]
enum Bound<'a> {
    Literal(&'a str),
    Variable(&'a str),
}

/// The compilation of one message: the context's formatters, what each declared variable stands
/// for, the declared calls, the variables of those options read, and the keys of the arguments
/// the message names.
struct Compiler<'c, 'a> {
    formatters: &'c Formatters,
    frame: Option<&'c Frame<'c>>,
    applied: Vec<usize>,
    bound: FxHashMap<&'a str, Bound<'a>>,
    declared: Declared,
    reading: FxHashSet<&'a str>,
    read: Vec<Box<str>>,
    arguments: Vec<Box<str>>,
}

/// Compiles a message of a module whose direction is `direction`: a format's message when
/// `frame` is its frame.
///
/// # Errors
///
/// The [`Fault`] of a function no formatter defines, a call its function refuses, markup
/// outside the styles or not nested, and, in a format's message, a variable outside its frame.
pub(crate) fn compile<'a>(
    message: &Valid<'a, '_>,
    direction: Direction,
    formatters: &Formatters,
    frame: Option<&Frame<'_>>,
) -> Result<Compiled, Fault> {
    let declarations = message.declarations;
    let calls = declarations
        .iter()
        .filter(|declaration| match declaration {
            ast::Declaration::Input { function, .. } => function.is_some(),
            ast::Declaration::Local { expression, .. } => expression.parts().1.is_some(),
        })
        .count();
    let mut compiler = Compiler {
        formatters,
        frame,
        applied: Vec::new(),
        bound: FxHashMap::with_capacity_and_hasher(declarations.len(), FxBuildHasher),
        declared: Declared::with_capacity(calls),
        reading: FxHashSet::default(),
        read: Vec::new(),
        arguments: Vec::new(),
    };
    for declaration in declarations {
        compiler.declare(declaration)?;
    }
    let body = match &message.body {
        Shape::Pattern(pattern) => Body::Pattern(compiler.pattern(pattern)?),
        Shape::Matcher {
            selectors,
            variants,
            fallback,
        } => compiler.matcher(selectors, variants, fallback)?,
    };
    if let Some(frame) = frame
        && let Some(variable) = compiler
            .arguments
            .iter()
            .find(|name| !frame.names.contains(&&***name))
    {
        return Err(Fault::Variable(variable.to_string()));
    }
    Ok(Compiled {
        direction,
        declared: compiler.declared,
        read: compiler.read,
        arguments: compiler.arguments.into(),
        applied: compiler.applied.into(),
        body,
    })
}

impl<'c, 'a> Compiler<'c, 'a> {
    /// Holds `key` as an argument the message names.
    fn argument(&mut self, key: &str) {
        if self.arguments.iter().all(|held| **held != *key) {
            self.arguments.push(key.into());
        }
    }

    /// Holds what a declaration's variable stands for, and its call.
    fn declare(&mut self, declaration: &'a ast::Declaration<'_>) -> Result<(), Fault> {
        let (name, bound) = match declaration {
            ast::Declaration::Input { name, function } => {
                self.argument(name);
                if let Some(function) = function {
                    let link = Link {
                        operand: Operand::Argument(name.as_ref().into()),
                        call: self.call(function)?,
                    };
                    self.declared.declare(name, link);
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
                    let link = Link {
                        operand: self.operand(expression),
                        call: self.call(function)?,
                    };
                    self.applies(&link);
                    self.declared.declare(name, link);
                    (name, Bound::Variable(name))
                }
            },
        };
        self.bound.extend([(name.as_ref(), bound)]);
        Ok(())
    }

    /// Holds the format `link` applies to the value the message writes: a format's call
    /// without an operand.
    fn applies(&mut self, link: &Link) {
        if let (Operand::None, Function::Format(at)) = (&link.operand, link.call.function)
            && !self.applied.contains(&at)
        {
            self.applied.push(at);
        }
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
    fn operand(&mut self, expression: &'a ast::Expression<'_>) -> Operand {
        match expression {
            ast::Expression::Function(_) => Operand::None,
            ast::Expression::Operand { operand, .. } => match self.bound(operand) {
                Bound::Literal(text) => Operand::Literal(text.into()),
                Bound::Variable(name) => Operand::Variable(name.into()),
            },
        }
    }

    /// The call of `function`, its options checked by the function, `u:dir` and `u:id` taken
    /// out (spec/u-namespace.md).
    fn call(&mut self, function: &'a ast::Function<'_>) -> Result<Call, Fault> {
        let name = function.name.as_ref();
        let called = self
            .formatters
            .named(name)
            .ok_or_else(|| Fault::Function(name.to_owned()))?;
        let refused = |refusal| Fault::Call(name.to_owned(), refusal);
        let mut options = Vec::with_capacity(function.options.len());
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
                        return Err(refused(Refusal::Option { option }));
                    }
                    dir = Some(value);
                }
                // Its value names a placeholder among formatted parts, which a text has none
                // of: it is dropped (spec/u-namespace.md "`u:id`").
                "u:id" => {}
                other if other.starts_with("u:") => {
                    let option = other.to_owned();
                    return Err(refused(Refusal::Option { option }));
                }
                other => {
                    self.checked(called, other, &option.value, &value)
                        .map_err(refused)?;
                    options.push(Opt {
                        name: other.into(),
                        value,
                    });
                }
            }
        }
        Ok(Call::new(called, Cow::Owned(name.to_owned()), options, dir))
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
        value: &Value,
    ) -> Result<(), Refusal> {
        let given = value.given();
        let refused = || Refusal::Option {
            option: option.to_owned(),
        };
        let (Some(frame), OptionValue::Variable(None)) = (self.frame, given) else {
            return self.formatters.option(called, option, given);
        };
        let Some(source) = self.source(written) else {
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
                if let Some(schema) = values.read()
                    && !self.formatters.reads(called, option, schema)
                {
                    return Err(refused());
                }
                match &values.of {
                    Some((function, of)) if *function == called && **of == *option => Ok(()),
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
    fn source(&self, value: &ast::Operand<'_>) -> Option<String> {
        let ast::Operand::Variable(name) = value else {
            return None;
        };
        let bound = match self.bound.get(name.as_ref()) {
            None => return Some(name.to_string()),
            Some(Bound::Literal(_)) => return None,
            Some(Bound::Variable(bound)) => *bound,
        };
        match self.declared.call(bound) {
            None => Some(bound.to_owned()),
            Some(link) => match self.declared.chain(link).root {
                Root::Argument(key) => Some(key.to_owned()),
                Root::None | Root::Literal(_) => None,
            },
        }
    }

    /// An option's value: a literal, or a variable, whose declared call is checked to give a
    /// value.
    fn value(&mut self, written: &'a ast::Operand<'_>) -> Result<Value, Fault> {
        Ok(match (written, self.bound(written)) {
            (ast::Operand::Literal(_), Bound::Literal(text)) => Value::Literal(text.into()),
            (_, Bound::Literal(text)) => Value::Bound(text.into()),
            (_, Bound::Variable(name)) => {
                if let Some(link) = self.declared.call(name) {
                    let chain = self.declared.chain(link);
                    crate::format::check(&chain, self.formatters, self.frame)
                        .map_err(|refusal| fault(&chain.outer, refusal))?;
                    if self.reading.insert(name) {
                        self.read.push(name.into());
                    }
                }
                Value::Variable(name.into())
            }
        })
    }

    /// What a placeholder formats, its chain checked.
    fn placeholder(&mut self, expression: &'a ast::Expression<'_>) -> Result<Site, Fault> {
        let site = match expression {
            ast::Expression::Operand {
                operand,
                function: None,
            } => match self.bound(operand) {
                Bound::Literal(text) => Site::Literal(text.into()),
                Bound::Variable(name) => Site::Variable(name.into()),
            },
            ast::Expression::Operand {
                function: Some(function),
                ..
            }
            | ast::Expression::Function(function) => {
                let link = Link {
                    operand: self.operand(expression),
                    call: self.call(function)?,
                };
                self.applies(&link);
                Site::Call(link)
            }
        };
        let chain = self.declared.site(&site);
        crate::format::check(&chain, self.formatters, self.frame)
            .map_err(|refusal| fault(&chain.outer, refusal))?;
        Ok(site)
    }

    /// The selector of the variable `name`: the call its declaration binds, directly or
    /// through local declarations, checked to select (spec/errors.md "Missing Selector
    /// Annotation").
    fn selector(&mut self, name: &'a str) -> Result<Selector, Fault> {
        let missing = || Fault::MissingSelectorAnnotation(name.to_owned());
        let Some(Bound::Variable(variable)) = self.bound.get(name).copied() else {
            return Err(missing());
        };
        let link = self.declared.call(variable).ok_or_else(missing)?;
        let chain = self.declared.chain(link);
        let selecting = crate::format::selecting(&chain, self.formatters, self.frame)
            .map_err(|refusal| fault(&chain.outer, refusal))?;
        Ok(Selector {
            variable: variable.into(),
            selecting,
        })
    }

    /// A `.match` body: each selector, each variant's keys, which its selector's selection
    /// reads, and each pattern.
    fn matcher(
        &mut self,
        selectors: &'a [Cow<'_, str>],
        variants: &'a [ast::Variant<'_>],
        fallback: &'a ast::Pattern<'_>,
    ) -> Result<Body, Fault> {
        let selectors = selectors
            .iter()
            .map(|name| self.selector(name))
            .collect::<Result<Vec<_>, _>>()?;
        let variants = variants
            .iter()
            .filter(|variant| !variant.catches_all())
            .map(|variant| {
                let keys = selectors
                    .iter()
                    .zip(&variant.keys)
                    .map(|(selector, key)| match key {
                        ast::Key::CatchAll => Ok(Key::CatchAll),
                        ast::Key::Literal(key) => {
                            match self.formatters.key(selector.selecting, key) {
                                Ok(()) => Ok(Key::Literal(key.as_ref().into())),
                                Err(refusal) => {
                                    let chain = self.declared.variable(&selector.variable);
                                    Err(fault(&chain.outer, refusal))
                                }
                            }
                        }
                    })
                    .collect::<Result<_, _>>()?;
                let pattern = self.pattern(&variant.pattern)?;
                Ok(Variant { keys, pattern })
            })
            .collect::<Result<_, Fault>>()?;
        Ok(Body::Select(Box::new(Select {
            selectors,
            variants,
            fallback: self.pattern(fallback)?,
        })))
    }

    /// A pattern, its markup checked to open and close each style in nested order, once.
    fn pattern(&mut self, pattern: &'a ast::Pattern<'_>) -> Result<Pattern, Fault> {
        let mut parts = Vec::with_capacity(pattern.len());
        let mut open: Vec<(Style, &str)> = Vec::new();
        for part in pattern {
            parts.push(match part {
                ast::Part::Text(text) => Part::Text(text.as_ref().into()),
                ast::Part::Expression(expression) => {
                    Part::Placeholder(self.placeholder(expression)?)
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
                    match markup.kind {
                        MarkupKind::Open if open.iter().all(|(earlier, _)| *earlier != style) => {
                            open.push((style, name));
                            Part::Open(style)
                        }
                        MarkupKind::Close => match open.pop() {
                            Some((last, _)) if last == style => Part::Close(style),
                            Some(_) | None => return Err(Fault::Nesting(name.to_owned())),
                        },
                        MarkupKind::Open | MarkupKind::Standalone => {
                            return Err(Fault::Nesting(name.to_owned()));
                        }
                    }
                }
            });
        }
        match open.last() {
            Some((_, name)) => Err(Fault::Nesting((*name).to_owned())),
            None => Ok(parts),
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

impl Compiled {
    /// The message `id` resolved over its arguments `args`, with the context's formatters: a
    /// format's message writing `object`.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] for an argument the message does not give, or a text a function
    /// refuses.
    pub(crate) fn resolve(
        &self,
        id: &str,
        args: &Args<'_>,
        formatters: &Formatters,
        bidi: Bidi,
        object: Option<Object<'_>>,
    ) -> Result<Text, ResolveError> {
        let mut scope = Scope::new(args, formatters, &self.declared, object);
        for variable in &self.read {
            scope.hold(variable);
        }
        let pattern = match &self.body {
            Body::Pattern(pattern) => pattern,
            Body::Select(select) => {
                let selected = select.selected(&self.declared, &scope, id)?;
                select
                    .variants
                    .iter()
                    .filter(|variant| variant.ranks(&selected).all(|rank| rank.is_some()))
                    .min_by(|a, b| a.ranks(&selected).cmp(b.ranks(&selected)))
                    .map_or(&select.fallback, |variant| &variant.pattern)
            }
        };
        let mut writer = Writer::default();
        for part in pattern {
            match part {
                Part::Text(text) => writer.text(text),
                Part::Open(style) => writer.open(*style),
                Part::Close(style) => writer.close(*style),
                Part::Placeholder(site) => {
                    let (text, value, dir) = self.placeholder(site, &scope, id)?;
                    match isolation(bidi, value, self.direction, dir) {
                        Some(open) => {
                            writer.text(open);
                            writer.text(&text);
                            writer.text("\u{2069}");
                        }
                        None => writer.text(&text),
                    }
                }
            }
        }
        Ok(writer.finish())
    }

    /// The text of the placeholder `site`, its value's direction, and the direction its
    /// `u:dir` option gives it.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] as [`Compiled::resolve`].
    fn placeholder<'m>(
        &'m self,
        site: &'m Site,
        scope: &Scope<'m>,
        id: &str,
    ) -> Result<(String, Direction, Option<Direction>), ResolveError> {
        let unwritten = self.declared.site(site);
        let chain = scope
            .typed(unwritten)
            .map_err(|failure| failure.at(&self.declared.site(site).outer).error(id))?;
        let dir = chain
            .outer
            .dir(scope)
            .map_err(|failure| failure.at(&chain.outer).error(id))?;
        let (text, direction) =
            crate::format::format(&chain, scope).map_err(|failed| failed.error(id))?;
        Ok((text, direction, dir))
    }

    /// The formats the message applies to the value it writes.
    pub(crate) fn applied(&self) -> impl Iterator<Item = usize> {
        self.applied.iter().copied()
    }

    /// The keys of the arguments the message names: each `.input` declaration's, and each
    /// variable no declaration binds.
    pub(crate) fn arguments(&self) -> impl Iterator<Item = &str> {
        self.arguments.iter().map(|key| &**key)
    }
}

impl Select {
    /// What each selector's value selects with.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] as [`Compiled::resolve`].
    fn selected<'m>(
        &'m self,
        declared: &'m Declared,
        scope: &Scope<'m>,
        id: &str,
    ) -> Result<Vec<Selection<'m>>, ResolveError> {
        self.selectors
            .iter()
            .map(|selector| {
                let chain = declared.variable(&selector.variable);
                crate::format::selected(&chain, scope).map_err(|failed| failed.error(id))
            })
            .collect()
    }
}
