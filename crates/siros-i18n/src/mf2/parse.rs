//! MF2's syntax (spec/message.abnf), parsed by recursive descent into a data model that borrows
//! from the source.

use std::borrow::Cow;

use super::ast::{
    Body, Declaration, Expression, Function, Key, Markup, MarkupKind, Message, Operand, Opt, Part,
    Pattern, Variant,
};
#[cfg(feature = "check")]
use super::nfc::{self, Unnormalized};
use crate::error::Fault;

/// Parses a message.
///
/// # Errors
///
/// [`Fault::Syntax`] where the message leaves MF2's grammar.
pub(crate) fn parse(source: &str) -> Result<Message<'_>, Fault> {
    parsed(
        source,
        Parser {
            source,
            rest: source,
            #[cfg(feature = "check")]
            noting: false,
            #[cfg(feature = "check")]
            unnormalized: None,
        },
    )
}

/// The first name, identifier, key or literal the message `source` writes outside NFC.
///
/// # Errors
///
/// As [`parse`].
#[cfg(feature = "check")]
pub(crate) fn unnormalized(source: &str) -> Result<Option<Unnormalized>, Fault> {
    let parser = Parser {
        source,
        rest: source,
        noting: true,
        unnormalized: None,
    };
    parsed(source, parser).map(|message| message.unnormalized)
}

/// The message `parser` parses from the start of `source`.
fn parsed<'s>(source: &'s str, mut parser: Parser<'s>) -> Result<Message<'s>, Fault> {
    parser.o();
    let (declarations, body) = if parser.rest.starts_with('.') || parser.rest.starts_with("{{") {
        parser.complex()?
    } else {
        parser.rest = source;
        (Vec::new(), Body::Pattern(parser.pattern(false)?))
    };
    if parser.rest.is_empty() {
        Ok(Message {
            declarations,
            body,
            #[cfg(feature = "check")]
            unnormalized: parser.unnormalized,
        })
    } else {
        parser.fail()
    }
}

/// A parser of `source`; `rest` is the suffix of `source` it has yet to read. Under `check`, when
/// `noting`, it holds the first name, identifier, key or literal it read outside NFC.
struct Parser<'s> {
    source: &'s str,
    rest: &'s str,
    #[cfg(feature = "check")]
    noting: bool,
    #[cfg(feature = "check")]
    unnormalized: Option<Unnormalized>,
}

impl<'s> Parser<'s> {
    /// The next character, and the text after it.
    fn next(&self) -> Option<(char, &'s str)> {
        let mut chars = self.rest.chars();
        chars.next().map(|c| (c, chars.as_str()))
    }

    fn peek(&self) -> Option<char> {
        self.rest.chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let (c, rest) = self.next()?;
        self.rest = rest;
        Some(c)
    }

    /// Steps over the longest prefix of `rest` whose characters `admitted` admits; returns it.
    fn run(&mut self, admitted: impl Fn(char) -> bool) -> &'s str {
        let run = self
            .rest
            .split_once(|c| !admitted(c))
            .map_or(self.rest, |(run, _)| run);
        self.rest = self.rest.trim_start_matches(admitted);
        run
    }

    /// Steps over one bidi mark, when the next character is one.
    fn skip_bidi(&mut self) {
        if let Some((c, rest)) = self.next()
            && bidi(c)
        {
            self.rest = rest;
        }
    }

    fn eat(&mut self, c: char) -> bool {
        self.eat_str(c.encode_utf8(&mut [0; 4]))
    }

    fn eat_str(&mut self, text: &str) -> bool {
        match self.rest.strip_prefix(text) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn expect(&mut self, c: char) -> Result<(), Fault> {
        if self.eat(c) { Ok(()) } else { self.fail() }
    }

    /// An error at the start of `rest`.
    const fn fail<T>(&self) -> Result<T, Fault> {
        Err(Fault::Syntax(self.source.len() - self.rest.len()))
    }

    /// `o`: optional whitespace and bidi marks.
    fn o(&mut self) {
        self.rest = self.rest.trim_start_matches(|c| ws(c) || bidi(c));
    }

    /// `s`: required whitespace, with bidi marks around it; the position stays when it fails.
    fn s(&mut self) -> bool {
        let after = self.rest.trim_start_matches(bidi);
        if after.starts_with(ws) {
            self.rest = after;
            self.o();
            true
        } else {
            false
        }
    }

    /// `s` followed by a character `next` admits; the position stays when either fails.
    fn s_then(&mut self, next: impl Fn(char) -> bool) -> bool {
        let start = self.rest;
        if self.s() && self.peek().is_some_and(next) {
            true
        } else {
            self.rest = start;
            false
        }
    }

    /// Holds `text`, which `kind` names, when it is the first text read outside NFC.
    #[cfg(feature = "check")]
    fn note(&mut self, kind: fn(String) -> Unnormalized, text: &str) {
        if self.noting && self.unnormalized.is_none() && !nfc::normal(text) {
            self.unnormalized = Some(kind(text.to_owned()));
        }
    }

    /// A message's declarations and body, after its first character.
    fn complex(&mut self) -> Result<(Vec<Declaration<'s>>, Body<'s>), Fault> {
        let mut declarations = Vec::new();
        loop {
            self.o();
            if self.eat_str(".input") {
                self.o();
                self.expect('{')?;
                self.o();
                let name = self.variable()?;
                let function = self.annotation()?;
                self.close()?;
                declarations.push(Declaration::Input { name, function });
            } else if self.eat_str(".local") {
                if !self.s() {
                    return self.fail();
                }
                let name = self.variable()?;
                self.o();
                self.expect('=')?;
                self.o();
                self.expect('{')?;
                let expression = self.expression()?;
                declarations.push(Declaration::Local { name, expression });
            } else if self.eat_str(".match") {
                let body = self.matcher()?;
                return Ok((declarations, body));
            } else if self.eat_str("{{") {
                let pattern = self.pattern(true)?;
                self.quoted_end()?;
                return Ok((declarations, Body::Pattern(pattern)));
            } else {
                return self.fail();
            }
        }
    }

    fn quoted_end(&mut self) -> Result<(), Fault> {
        if self.eat_str("}}") {
            self.o();
            Ok(())
        } else {
            self.fail()
        }
    }

    fn matcher(&mut self) -> Result<Body<'s>, Fault> {
        let mut selectors = Vec::new();
        while self.s_then(|c| c == '$') {
            selectors.push(self.variable()?);
        }
        if selectors.is_empty() || !self.s() {
            return self.fail();
        }
        let mut variants = Vec::new();
        loop {
            let mut keys = vec![self.key()?];
            while self.s_then(|c| c == '*' || c == '|' || name_char(c)) {
                keys.push(self.key()?);
            }
            self.o();
            if !self.eat_str("{{") {
                return self.fail();
            }
            let pattern = self.pattern(true)?;
            if !self.eat_str("}}") {
                return self.fail();
            }
            variants.push(Variant { keys, pattern });
            self.o();
            if self.peek().is_none() {
                return Ok(Body::Matcher {
                    selectors,
                    variants,
                });
            }
        }
    }

    fn key(&mut self) -> Result<Key<'s>, Fault> {
        if self.eat('*') {
            Ok(Key::CatchAll)
        } else {
            let key = self.literal()?;
            #[cfg(feature = "check")]
            self.note(Unnormalized::Key, &key);
            Ok(Key::Literal(key))
        }
    }

    /// A pattern, up to the end of the message or, in a quoted pattern, to its `}`.
    fn pattern(&mut self, quoted: bool) -> Result<Pattern<'s>, Fault> {
        let mut parts = Vec::new();
        loop {
            let text = self.text()?;
            if !text.is_empty() {
                parts.push(Part::Text(text));
            }
            match self.next() {
                Some(('{', rest)) => {
                    self.rest = rest;
                    parts.push(self.placeholder()?);
                }
                Some(('}', _)) if quoted => return Ok(parts),
                None if !quoted => return Ok(parts),
                Some(_) | None => return self.fail(),
            }
        }
    }

    /// A pattern's text up to a `{`, a `}`, a NUL or the end of the message, its escapes
    /// resolved.
    fn text(&mut self) -> Result<Cow<'s, str>, Fault> {
        let written = |c| !matches!(c, '{' | '}' | '\\' | '\0');
        let mut text = Cow::Borrowed(self.run(written));
        while self.eat('\\') {
            let escaped = self.escaped()?;
            let text = text.to_mut();
            text.push(escaped);
            text.push_str(self.run(written));
        }
        Ok(text)
    }

    /// The character after a backslash: `\`, `{`, `|` or `}`.
    fn escaped(&mut self) -> Result<char, Fault> {
        match self.next() {
            Some((c @ ('\\' | '{' | '|' | '}'), rest)) => {
                self.rest = rest;
                Ok(c)
            }
            _ => self.fail(),
        }
    }

    /// A placeholder after its `{`.
    fn placeholder(&mut self) -> Result<Part<'s>, Fault> {
        self.o();
        let kind = if self.eat('#') {
            MarkupKind::Open
        } else if self.eat('/') {
            MarkupKind::Close
        } else {
            return Ok(Part::Expression(self.expression_body()?));
        };
        let name = self.identifier()?;
        let options = self.options()?;
        self.attributes()?;
        self.o();
        let kind = if kind == MarkupKind::Open && self.eat('/') {
            MarkupKind::Standalone
        } else {
            kind
        };
        self.expect('}')?;
        Ok(Part::Markup(Markup {
            kind,
            name,
            options,
        }))
    }

    /// An expression after its `{`.
    fn expression(&mut self) -> Result<Expression<'s>, Fault> {
        self.o();
        self.expression_body()
    }

    fn expression_body(&mut self) -> Result<Expression<'s>, Fault> {
        if self.peek() == Some(':') {
            let function = self.function()?;
            self.close()?;
            return Ok(Expression::Function(function));
        }
        let operand = self.operand()?;
        let function = self.annotation()?;
        self.close()?;
        Ok(Expression::Operand { operand, function })
    }

    /// `[s function]` after an operand.
    fn annotation(&mut self) -> Result<Option<Function<'s>>, Fault> {
        if self.s_then(|c| c == ':') {
            self.function().map(Some)
        } else {
            Ok(None)
        }
    }

    /// `*(s attribute) o "}"`.
    fn close(&mut self) -> Result<(), Fault> {
        self.attributes()?;
        self.o();
        self.expect('}')
    }

    fn operand(&mut self) -> Result<Operand<'s>, Fault> {
        if self.peek() == Some('$') {
            Ok(Operand::Variable(self.variable()?))
        } else {
            Ok(Operand::Literal(self.value()?))
        }
    }

    /// `variable`: `$` and a name.
    fn variable(&mut self) -> Result<Cow<'s, str>, Fault> {
        self.expect('$')?;
        let name = self.name()?;
        #[cfg(feature = "check")]
        self.note(Unnormalized::Name, &name);
        Ok(name)
    }

    /// A literal operand, option value or attribute value.
    fn value(&mut self) -> Result<Cow<'s, str>, Fault> {
        let literal = self.literal()?;
        #[cfg(feature = "check")]
        self.note(Unnormalized::Literal, &literal);
        Ok(literal)
    }

    fn function(&mut self) -> Result<Function<'s>, Fault> {
        self.expect(':')?;
        let name = self.identifier()?;
        let options = self.options()?;
        Ok(Function { name, options })
    }

    /// `*(s option)`.
    fn options(&mut self) -> Result<Vec<Opt<'s>>, Fault> {
        let mut options = Vec::new();
        while self.s_then(|c| name_start(c) || bidi(c)) {
            let name = self.identifier()?;
            self.o();
            self.expect('=')?;
            self.o();
            let value = self.operand()?;
            options.push(Opt { name, value });
        }
        Ok(options)
    }

    /// `*(s attribute)`: read and dropped.
    fn attributes(&mut self) -> Result<(), Fault> {
        while self.s_then(|c| c == '@') {
            self.expect('@')?;
            drop(self.identifier()?);
            let start = self.rest;
            self.o();
            if self.eat('=') {
                self.o();
                drop(self.value()?);
            } else {
                self.rest = start;
            }
        }
        Ok(())
    }

    /// `[namespace ":"] name`: a function's, an option's, a markup's or an attribute's.
    fn identifier(&mut self) -> Result<Cow<'s, str>, Fault> {
        let name = self.name()?;
        let identifier = if self.eat(':') {
            let mut identifier = name.into_owned();
            identifier.push(':');
            identifier.push_str(&self.name()?);
            Cow::Owned(identifier)
        } else {
            name
        };
        #[cfg(feature = "check")]
        self.note(Unnormalized::Identifier, &identifier);
        Ok(identifier)
    }

    /// `[bidi] name-start *name-char [bidi]`.
    fn name(&mut self) -> Result<Cow<'s, str>, Fault> {
        self.skip_bidi();
        if !self.peek().is_some_and(name_start) {
            return self.fail();
        }
        let name = self.run(name_char);
        self.skip_bidi();
        Ok(Cow::Borrowed(name))
    }

    /// A quoted or an unquoted literal's string value.
    fn literal(&mut self) -> Result<Cow<'s, str>, Fault> {
        if !self.eat('|') {
            let literal = self.run(name_char);
            return if literal.is_empty() {
                self.fail()
            } else {
                Ok(Cow::Borrowed(literal))
            };
        }
        let written = |c| !matches!(c, '|' | '\\' | '\0');
        let mut value = Cow::Borrowed(self.run(written));
        loop {
            match self.bump() {
                Some('|') => return Ok(value),
                Some('\\') => {
                    let escaped = self.escaped()?;
                    let value = value.to_mut();
                    value.push(escaped);
                    value.push_str(self.run(written));
                }
                Some(_) | None => return self.fail(),
            }
        }
    }
}

/// `ws`.
const fn ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\u{3000}')
}

/// `bidi`: ALM, LRM, RLM, LRI, RLI, FSI and PDI.
const fn bidi(c: char) -> bool {
    matches!(
        c,
        '\u{61C}' | '\u{200E}' | '\u{200F}' | '\u{2066}'..='\u{2069}'
    )
}

/// `name-start`.
const fn name_start(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic() || c == '+' || c == '_';
    }
    let code = c as u32;
    // Every plane's last two code points are noncharacters.
    if code >= 0x10000 && code & 0xFFFE == 0xFFFE {
        return false;
    }
    matches!(c, '\u{A1}'..='\u{61B}' | '\u{61D}'..='\u{167F}' | '\u{1681}'..='\u{1FFF}'
        | '\u{200B}'..='\u{200D}' | '\u{2010}'..='\u{2027}' | '\u{2030}'..='\u{205E}'
        | '\u{2060}'..='\u{2065}' | '\u{206A}'..='\u{2FFF}' | '\u{3001}'..='\u{D7FF}'
        | '\u{E000}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFD}')
}

/// `name-char`.
const fn name_char(c: char) -> bool {
    name_start(c) || c.is_ascii_digit() || c == '-' || c == '.'
}
