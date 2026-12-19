//! The source format of every configuration text: the W3C i18n-discuss message resource syntax
//! (`explainers/message-resource.abnf`). `@name value` metadata lines come before the `---`
//! frontmatter; then `[section]` heads start sections of `key = text` settings, and an indented
//! line continues a setting's text. A parsed source borrows from its text each name, and each
//! setting's text written without an escape on one line.

use std::borrow::Cow;

use siros_explain::Explain;

/// A source, parsed: its metadata and its sections, in source order.
#[derive(Debug)]
pub struct Source<'s> {
    /// The metadata before the frontmatter: each name as a key, with its value.
    pub metadata: Vec<Setting<'s>>,
    /// The settings before the first section head, under no name, then each section.
    pub sections: Vec<Section<'s>>,
}

/// The settings under one `[section]` head, or those before the first head.
#[derive(Debug)]
pub struct Section<'s> {
    /// The name between the brackets; `None` before the first head.
    pub name: Option<Cow<'s, str>>,
    /// The settings, in source order.
    pub settings: Vec<Setting<'s>>,
}

/// A setting: its key, its text, and the line, from 1, where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting<'s> {
    /// The key.
    pub key: Cow<'s, str>,
    /// The text: its lines trimmed and joined by LF, its escapes resolved.
    pub text: Cow<'s, str>,
    /// The line where the setting starts.
    pub line: usize,
}

/// A source that leaves the syntax: the line, from 1, and the rule it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
#[error("line {line}: {rule}")]
#[explain(id = "source")]
pub struct SourceError {
    /// The line.
    pub line: usize,
    /// The rule.
    #[source]
    pub rule: SourceRule,
}

/// A rule of the source syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum SourceRule {
    /// A line that is no comment, metadata, frontmatter, section head or setting.
    #[error("the line is no comment, metadata, frontmatter, section head or setting")]
    #[explain(id = "source.line")]
    Line,
    /// A backslash that starts no escape.
    #[error("a backslash starts no escape")]
    #[explain(id = "source.escape")]
    Escape,
    /// No frontmatter, or a second one.
    #[error("the source has no frontmatter, or two")]
    #[explain(id = "source.frontmatter")]
    Frontmatter,
    /// A section head or a setting before the frontmatter, or metadata after it.
    #[error("a section head or a setting comes before the frontmatter, or metadata after it")]
    #[explain(id = "source.order")]
    Order,
}

/// The lines of `text`, each without its line ending: `newline = CRLF / LF`, so a line an LF
/// ends drops the CR before it, and the last line keeps one.
///
/// # Errors
///
/// The number, from 1, of the first line that holds a character a line may not hold.
fn lines(text: &str) -> Result<Vec<&str>, usize> {
    let ends = text.bytes().filter(|byte| *byte == b'\n').count();
    let mut lines = Vec::with_capacity(ends + 1);
    for line in text.split('\n') {
        let line = match line.strip_suffix('\r') {
            Some(stripped) if lines.len() < ends => stripped,
            Some(_) | None => line,
        };
        lines.push(line);
        if !admitted(line) {
            return Err(lines.len());
        }
    }
    Ok(lines)
}

/// Whether `line` holds whitespace alone.
fn blank(line: &str) -> bool {
    line.bytes().all(|byte| matches!(byte, b' ' | b'\t'))
}

/// Whether `line` starts with whitespace.
fn indented(line: &str) -> bool {
    matches!(line.as_bytes().first(), Some(b' ' | b'\t'))
}

/// Whether every character of `line` is one a line may hold.
fn admitted(line: &str) -> bool {
    // Every byte is read: a loop without an exit takes several bytes a step.
    let plain = |plain: bool, byte: u8| plain & matches!(byte, b'\t' | b' '..=b'~');
    line.bytes().fold(true, plain) || line.chars().all(allowed)
}

impl<'s> Source<'s> {
    /// Parses `text`.
    ///
    /// # Errors
    ///
    /// [`SourceError`] at the first line that leaves the syntax.
    pub fn parse(text: &'s str) -> Result<Self, SourceError> {
        let refuse = |line: usize, rule: SourceRule| SourceError { line, rule };
        let lines = lines(text).map_err(|line| refuse(line, SourceRule::Line))?;
        let mut metadata = Vec::new();
        let mut body: Option<Section<'s>> = None;
        let mut left: Vec<Section<'s>> = Vec::new();
        let mut at = 0;
        while let Some(&line) = lines.get(at) {
            at += 1;
            let number = at;
            if blank(line) || line.starts_with('#') {
                continue;
            }
            if indented(line) {
                return Err(refuse(number, SourceRule::Line));
            }
            if line.starts_with("---") && line.trim_end_matches(is_ws) == "---" {
                if body.is_some() {
                    return Err(refuse(number, SourceRule::Frontmatter));
                }
                body = Some(Section {
                    name: None,
                    settings: Vec::new(),
                });
                continue;
            }
            if let Some(rest) = line.strip_prefix('@') {
                if body.is_some() {
                    return Err(refuse(number, SourceRule::Order));
                }
                let (key, after) = part(rest).map_err(|rule| refuse(number, rule))?;
                if !after.is_empty() && !after.starts_with(is_ws) {
                    return Err(refuse(number, SourceRule::Line));
                }
                let text = value(&lines, &mut at, after).map_err(|rule| refuse(number, rule))?;
                metadata.push(Setting {
                    key,
                    text,
                    line: number,
                });
                continue;
            }
            let Some(section) = &mut body else {
                return Err(refuse(number, SourceRule::Order));
            };
            if let Some(rest) = line.strip_prefix('[') {
                let next = head(rest).map_err(|rule| refuse(number, rule))?;
                left.push(std::mem::replace(section, next));
                continue;
            }
            let (key, rest) = id(line).map_err(|rule| refuse(number, rule))?;
            let Some(first) = rest.trim_start_matches(is_ws).strip_prefix('=') else {
                return Err(refuse(number, SourceRule::Line));
            };
            let text = value(&lines, &mut at, first).map_err(|rule| refuse(number, rule))?;
            section.settings.push(Setting {
                key,
                text,
                line: number,
            });
        }
        let Some(last) = body else {
            return Err(refuse(lines.len(), SourceRule::Frontmatter));
        };
        left.push(last);
        Ok(Self {
            metadata,
            sections: left,
        })
    }
}

/// A section head after its `[`.
fn head(rest: &str) -> Result<Section<'_>, SourceRule> {
    let (path, after) = id(rest.trim_start_matches(is_ws))?;
    let Some(tail) = after.trim_start_matches(is_ws).strip_prefix(']') else {
        return Err(SourceRule::Line);
    };
    if !tail.trim_start_matches(is_ws).is_empty() {
        return Err(SourceRule::Line);
    }
    Ok(Section {
        name: Some(path),
        settings: Vec::new(),
    })
}

/// The longest prefix of `text` whose characters `admitted` admits, and the text after it.
fn run(text: &str, admitted: impl Fn(char) -> bool) -> (&str, &str) {
    let run = text
        .split_once(|c| !admitted(c))
        .map_or(text, |(run, _)| run);
    (run, text.trim_start_matches(admitted))
}

/// An id at the start of `text`: its parts joined by `.`, and the text after it.
fn id(text: &str) -> Result<(Cow<'_, str>, &str), SourceRule> {
    if text.starts_with("---") {
        return Err(SourceRule::Line);
    }
    // An id written in ASCII without an escape or a space around its dots is a slice of the
    // line.
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.');
    let length = text
        .bytes()
        .position(|byte| !plain(byte))
        .unwrap_or(text.len());
    if let Some((plain, after)) = text.split_at_checked(length)
        && !plain.is_empty()
        && !plain.starts_with('.')
        && !plain.ends_with('.')
        && !plain.contains("..")
        && after
            .as_bytes()
            .first()
            .is_none_or(|byte| byte.is_ascii() && *byte != b'\\')
        && !after.trim_start_matches(is_ws).starts_with('.')
    {
        return Ok((Cow::Borrowed(plain), after));
    }
    let (mut path, mut rest) = part(text)?;
    loop {
        let after = rest.trim_start_matches(is_ws);
        let Some(dotted) = after.strip_prefix('.') else {
            return Ok((path, rest));
        };
        let (next, left) = part(dotted.trim_start_matches(is_ws))?;
        let path = path.to_mut();
        path.push('.');
        path.push_str(&next);
        rest = left;
    }
}

/// One id part: `1*(id-char / "-")`, its escapes resolved.
fn part(text: &str) -> Result<(Cow<'_, str>, &str), SourceRule> {
    let written = |c| id_safe(c) || c == '-';
    let (first, mut rest) = run(text, written);
    let mut out = Cow::Borrowed(first);
    while let Some(after) = rest.strip_prefix('\\') {
        let mut chars = after.chars();
        let escaped = chars.next().ok_or(SourceRule::Escape)?;
        let c = match escape(escaped, &mut chars)? {
            Some(c) => c,
            None if symbol(escaped) => escaped,
            None => return Err(SourceRule::Escape),
        };
        let (next, left) = run(chars.as_str(), written);
        let out = out.to_mut();
        out.push(c);
        out.push_str(next);
        rest = left;
    }
    if out.is_empty() {
        Err(SourceRule::Line)
    } else {
        Ok((out, rest))
    }
}

/// One character of a value's line: escaped, and so kept from trimming, or as written.
#[derive(Clone, Copy)]
enum Char {
    Escaped(char),
    Written(char),
}

/// A value from `first`, the rest of its first line, through its continuation lines, those of
/// `lines` from `next`, which it moves past them: each line trimmed, empty lines trimmed from
/// both ends, lines joined by LF. MF2's escapes `\\`, `\{`, `\|` and `\}` pass through intact.
fn value<'s>(
    lines: &[&'s str],
    next: &mut usize,
    first: &'s str,
) -> Result<Cow<'s, str>, SourceRule> {
    let start = *next;
    let mut escaped = first.as_bytes().contains(&b'\\');
    let mut length = first.len();
    for (at, line) in lines.iter().enumerate().skip(start) {
        if blank(line) {
            continue;
        }
        if !indented(line) {
            break;
        }
        escaped |= line.as_bytes().contains(&b'\\');
        length += line.len() + 1;
        *next = at + 1;
    }
    let rest = lines.get(start..*next).unwrap_or_default().iter().copied();
    let continued = *next > start;
    if !continued && !escaped {
        return Ok(Cow::Borrowed(first.trim_matches(is_ws)));
    }
    if escaped {
        let mut text = String::with_capacity(length);
        text.push_str(first);
        for line in rest {
            text.push('\n');
            text.push_str(line);
        }
        return resolve(&text).map(Cow::Owned);
    }
    // Each line trimmed, the empty ones at either end dropped, the others joined by LF.
    let mut value = String::with_capacity(length);
    let mut empty = 0;
    for line in std::iter::once(first).chain(rest) {
        let line = line.trim_matches(is_ws);
        if line.is_empty() {
            empty += 1;
            continue;
        }
        if !value.is_empty() {
            value.extend(std::iter::repeat_n('\n', empty + 1));
        }
        empty = 0;
        value.push_str(line);
    }
    Ok(Cow::Owned(value))
}

/// The value's text, its escapes resolved and its lines trimmed.
fn resolve(text: &str) -> Result<String, SourceRule> {
    let mut chars = text.chars().peekable();
    let mut lines: Vec<Vec<Char>> = Vec::new();
    let mut line: Vec<Char> = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\n' => lines.push(std::mem::take(&mut line)),
            '\\' => {
                let escaped = chars.next().ok_or(SourceRule::Escape)?;
                if matches!(escaped, '\\' | '{' | '|' | '}') {
                    line.extend([Char::Escaped('\\'), Char::Escaped(escaped)]);
                } else if escaped == '\n' {
                    while chars.next_if(|&c| is_ws(c)).is_some() {}
                } else {
                    line.push(Char::Escaped(
                        escape(escaped, &mut chars)?.ok_or(SourceRule::Escape)?,
                    ));
                }
            }
            c => line.push(Char::Written(c)),
        }
    }
    lines.push(line);
    let blank = |c: &Char| matches!(c, Char::Written(c) if is_ws(*c));
    let lines: Vec<&[Char]> = lines.iter().map(|line| trim(line, blank)).collect();
    let mut value = String::new();
    for (index, line) in trim(&lines, |line| line.is_empty()).iter().enumerate() {
        if index > 0 {
            value.push('\n');
        }
        value.extend(line.iter().map(|c| match *c {
            Char::Escaped(c) | Char::Written(c) => c,
        }));
    }
    Ok(value)
}

/// `items` without the blank items at either end.
fn trim<T>(mut items: &[T], blank: impl Fn(&T) -> bool) -> &[T] {
    while let [first, rest @ ..] = items
        && blank(first)
    {
        items = rest;
    }
    while let [rest @ .., last] = items
        && blank(last)
    {
        items = rest;
    }
    items
}

/// The character an escape after its backslash stands for, reading its hex digits from `chars`;
/// `None` for a character that starts no escape of `escaped`.
fn escape(
    escaped: char,
    chars: &mut impl Iterator<Item = char>,
) -> Result<Option<char>, SourceRule> {
    let digits = match escaped {
        '\\' => return Ok(Some('\\')),
        ' ' | '\t' => return Ok(Some(escaped)),
        'n' => return Ok(Some('\n')),
        'r' => return Ok(Some('\r')),
        't' => return Ok(Some('\t')),
        'x' => 2,
        'u' => 4,
        'U' => 6,
        _ => return Ok(None),
    };
    let mut code = 0u32;
    for _ in 0..digits {
        let digit = chars
            .next()
            .and_then(|c| c.to_digit(16))
            .ok_or(SourceRule::Escape)?;
        code = code * 16 + digit;
    }
    char::from_u32(code).map(Some).ok_or(SourceRule::Escape)
}

/// `symbols`: the characters an id escapes.
const fn symbol(c: char) -> bool {
    matches!(c, '\u{21}'..='\u{2F}' | '\u{3A}'..='\u{40}' | '\u{5B}'..='\u{60}' | '\u{7B}'..='\u{7E}'
        | '\u{A1}'..='\u{BF}' | '\u{D7}' | '\u{F7}' | '\u{2010}'..='\u{2027}' | '\u{2030}'..='\u{205E}'
        | '\u{2190}'..='\u{2BFF}')
}

/// `id-safe`.
const fn id_safe(c: char) -> bool {
    matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_' | '\u{A1}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}'
        | '\u{2030}'..='\u{205E}' | '\u{2070}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}'
        | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}' | '\u{10000}'..='\u{EFFFF}')
}

/// `ws`.
const fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

/// A character a line may hold before its line ending: `content` or a backslash.
const fn allowed(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{21}'..='\u{7E}' | '\u{A0}'..='\u{2027}' | '\u{202A}'..='\u{10FFFF}')
}
