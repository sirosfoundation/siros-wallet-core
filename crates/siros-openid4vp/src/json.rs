//! JSON as requests, entries, records and registrations carry it: RFC 8259 text whose objects
//! name each member once (RFC 8259 §4 leaves a repeated name's meaning undefined). A [`Node`]
//! borrows its strings and number texts from the parsed text.

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use siros_explain::Explain;

mod decimal;
mod python;
mod write;

pub use decimal::Decimal;
use python::FiniteDouble;
pub use python::PythonRepr;
pub use write::{WrittenJson, quote};

/// Why a text is no JSON with unique member names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum JsonError {
    /// The text is no JSON value.
    #[error("{0}")]
    #[explain(id = "json.syntax")]
    Syntax(#[explain(skip)] String),
    /// An object names a member twice: the first such name in code point order. The reader
    /// reports the first fault to complete, reading left to right; a repeat completes at its
    /// object's end.
    #[error("an object repeats a member name: {member}")]
    #[explain(id = "json.duplicate_member")]
    DuplicateMember {
        /// The name.
        member: String,
    },
    /// Arrays and objects nest deeper than [`MAX_DEPTH`] levels.
    #[error("arrays and objects nest deeper than {} levels", MAX_DEPTH)]
    #[explain(id = "json.too_deep")]
    TooDeep,
    /// The text is longer than [`MAX_TEXT`] bytes.
    #[error("the text is longer than {} bytes", MAX_TEXT)]
    #[explain(id = "json.too_long")]
    TooLong,
}

/// The deepest nesting of arrays and objects the reader reads. RFC 8259 §9 lets an implementation
/// limit it; this is the wallet's bound. Each level is one frame of the reader's recursion.
pub const MAX_DEPTH: usize = 64;

/// The longest JSON text the reader reads: 8 MiB. RFC 8259 §9 lets an implementation limit a
/// text's size; this is the wallet's bound. A reading of a text this long asks for at most
/// `MAX_TEXT * HEAP_PER_BYTE` heap bytes, which `isize::MAX` holds on every target.
pub const MAX_TEXT: usize = 8 << 20;

/// The most heap bytes a reading asks for per byte of text, on an allocator that never frees. A
/// vector that grows by doubling from four slots has asked for at most four slots per item.
///
/// - serde_json's validation keeps a byte per open array or object, and a level takes 2 bytes: 4.
/// - A string with an escape decodes into serde_json's scratch, then into its own text: 5.
/// - An array's item takes four slots of its vector, and an item and its separator take 2 bytes.
/// - An object's member takes four slots of its vector, the reader's or a `RawObject`'s. It takes
///   one slot of the names sorted to find a repeat. A member and its separator take 5 bytes.
const HEAP_PER_BYTE: usize = 4 + 5 + larger(ARRAY_PER_BYTE, OBJECT_PER_BYTE);

const ARRAY_PER_BYTE: usize = 2 * size_of::<Node<'static>>();

const OBJECT_PER_BYTE: usize = (4 * larger(
    size_of::<Member<'static>>(),
    size_of::<(Cow<'static, str>, &RawValue)>(),
) + size_of::<&str>())
.div_ceil(5);

const _: () = assert!(MAX_TEXT <= isize::MAX as usize / HEAP_PER_BYTE);

const fn larger(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// The text, when it is [`MAX_TEXT`] bytes long at most.
const fn bounded(text: &str) -> Result<&str, JsonError> {
    if text.len() <= MAX_TEXT {
        Ok(text)
    } else {
        Err(JsonError::TooLong)
    }
}

impl From<serde_json::Error> for JsonError {
    fn from(error: serde_json::Error) -> Self {
        Self::Syntax(error.to_string())
    }
}

/// A JSON value borrowing from its text.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<'a> {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as written.
    Number(Number<'a>),
    /// A string.
    String(Cow<'a, str>),
    /// An array.
    Array(Vec<Node<'a>>),
    /// An object.
    Object(Object<'a>),
}

/// An object's members in text order, each name once. Two objects are equal when they hold the
/// same names with equal values, in any order.
#[derive(Debug, Clone, Default)]
pub struct Object<'a>(Vec<Member<'a>>);

impl PartialEq for Object<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .all(|member| other.get(&member.name) == Some(&member.value))
    }
}

/// One member of an [`Object`].
#[derive(Debug, Clone, PartialEq)]
pub struct Member<'a> {
    /// The member name.
    pub name: Cow<'a, str>,
    /// The member value.
    pub value: Node<'a>,
}

/// A JSON number as written. Two numbers are equal as Python's `json` reads them: integers by
/// value, other numbers as IEEE 754 doubles, an integer equal to integers alone.
#[derive(Debug, Clone)]
pub struct Number<'a> {
    text: Cow<'a, str>,
    /// Python's `float` of the value: the nearest double, infinite beyond the double range.
    double: f64,
}

impl<'a> Node<'a> {
    /// Parses a JSON text whose objects name each member once.
    pub fn parse(text: &'a str) -> Result<Self, JsonError> {
        let raw: &'a RawValue = serde_json::from_str(bounded(text)?)?;
        Self::from_raw(raw)
    }

    /// Parses a JSON value already delimited by `serde_json`, read as a text of its own.
    pub fn from_raw(raw: &'a RawValue) -> Result<Self, JsonError> {
        Reader::new(bounded(raw.get())?).document(0)
    }

    /// Parses a member's value of a text's top-level object: its nesting counts that object's
    /// level.
    pub(crate) fn from_member(raw: &'a RawValue) -> Result<Self, JsonError> {
        Reader::new(bounded(raw.get())?).document(1)
    }

    /// The object of these members in their order; refused when a name repeats.
    pub fn object(
        members: impl IntoIterator<Item = (Cow<'a, str>, Node<'a>)>,
    ) -> Result<Self, JsonError> {
        Object::new(
            members
                .into_iter()
                .map(|(name, value)| Member { name, value })
                .collect(),
        )
        .map(Node::Object)
    }

    /// The value, owning its strings and number texts.
    #[must_use]
    pub fn into_owned(self) -> Node<'static> {
        match self {
            Node::Null => Node::Null,
            Node::Bool(value) => Node::Bool(value),
            Node::Number(number) => Node::Number(number.into_owned()),
            Node::String(text) => Node::String(Cow::Owned(text.into_owned())),
            Node::Array(items) => Node::Array(items.into_iter().map(Node::into_owned).collect()),
            Node::Object(object) => Node::Object(object.into_owned()),
        }
    }

    /// The string as the text holds it, when the value is one: borrowed from the text when it
    /// holds no escape.
    pub(crate) fn string(&self) -> Option<Cow<'a, str>> {
        match self {
            Node::String(text) => Some(text.clone()),
            _ => None,
        }
    }

    /// The JSON type's name.
    const fn kind(&self) -> &'static str {
        match self {
            Node::Null => "null",
            Node::Bool(_) => "boolean",
            Node::Number(_) => "number",
            Node::String(_) => "string",
            Node::Array(_) => "array",
            Node::Object(_) => "object",
        }
    }

    /// The fault of a value that is no object where an object belongs.
    pub(crate) fn not_object(&self) -> JsonError {
        JsonError::Syntax(format!(
            "invalid type: {}, expected a JSON object",
            self.kind()
        ))
    }

    /// The string, when the value is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::String(text) => Some(text),
            _ => None,
        }
    }

    /// The object, when the value is one.
    #[must_use]
    pub fn as_object(&self) -> Option<&Object<'a>> {
        match self {
            Node::Object(object) => Some(object),
            _ => None,
        }
    }

    /// The array's items, when the value is one.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Node<'a>]> {
        match self {
            Node::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The member of that name, when the value is an object holding it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Node<'a>> {
        self.as_object().and_then(|object| object.get(name))
    }
}

impl Node<'static> {
    /// The integer as a JSON number.
    #[must_use]
    pub fn integer(value: i128) -> Self {
        Node::Number(Number {
            text: Cow::Owned(value.to_string()),
            double: value as f64,
        })
    }

    /// A natural number: a length or a position.
    #[must_use]
    pub fn natural(value: usize) -> Self {
        Node::Number(Number {
            text: Cow::Owned(value.to_string()),
            double: value as f64,
        })
    }
}

impl<'a> Object<'a> {
    /// The object of one member.
    #[must_use]
    pub fn single(name: Cow<'a, str>, value: Node<'a>) -> Self {
        Object(vec![Member { name, value }])
    }

    /// The object of members whose names the caller wrote distinct.
    #[cfg(feature = "signed")]
    pub(crate) const fn distinct(members: Vec<Member<'a>>) -> Self {
        Object(members)
    }

    /// The object of these members in their order; refused when a name repeats.
    pub fn new(members: Vec<Member<'a>>) -> Result<Self, JsonError> {
        match first_repeated(&members) {
            Some(name) => Err(JsonError::DuplicateMember {
                member: name.to_owned(),
            }),
            None => Ok(Object(members)),
        }
    }

    /// The member of that name takes `value`, in its place; a new name comes last.
    pub fn set(&mut self, name: Cow<'a, str>, value: Node<'a>) {
        match self.0.iter_mut().find(|member| member.name == name) {
            Some(member) => member.value = value,
            None => self.0.push(Member { name, value }),
        }
    }

    /// The value of the member of that name, which the object no longer holds.
    #[cfg(feature = "claims")]
    pub(crate) fn take(&mut self, name: &str) -> Option<Node<'a>> {
        let (taken, kept): (Vec<Member<'a>>, Vec<Member<'a>>) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|member| member.name == name);
        self.0 = kept;
        taken.into_iter().next().map(|member| member.value)
    }

    /// The object without the members `keep` refuses.
    pub fn retain(&mut self, mut keep: impl FnMut(&Member<'a>) -> bool) {
        self.0.retain(|member| keep(member));
    }

    /// The object, owning its names, strings and number texts.
    #[must_use]
    pub fn into_owned(self) -> Object<'static> {
        Object(
            self.0
                .into_iter()
                .map(|Member { name, value }| Member {
                    name: Cow::Owned(name.into_owned()),
                    value: value.into_owned(),
                })
                .collect(),
        )
    }

    /// The value of the member of that name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Node<'a>> {
        self.0
            .iter()
            .find(|member| member.name == name)
            .map(|member| &member.value)
    }

    /// The members in text order.
    #[must_use]
    pub fn members(&self) -> &[Member<'a>] {
        &self.0
    }

    /// The member names in text order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|member| member.name.as_ref())
    }
}

/// What a [`Distinct`] tells its values apart by.
pub trait Named {
    /// The name.
    fn name(&self) -> &str;
}

impl Named for Member<'_> {
    fn name(&self) -> &str {
        &self.name
    }
}

/// The first repeated name in code point order, which is the order of the UTF-8 bytes.
fn first_repeated<T: Named>(values: &[T]) -> Option<&str> {
    let mut names: Vec<&str> = values.iter().map(T::name).collect();
    names.sort_unstable();
    names.windows(2).find_map(|pair| match pair {
        [a, b] if a == b => Some(*a),
        _ => None,
    })
}

/// A name a [`Distinct`] was given twice.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "json.repeated_name")]
#[error("the name {name} repeats")]
pub struct RepeatedName {
    /// The name.
    pub name: String,
}

/// Values of distinct names, in their order. Each writes an [`Object`] member without a second
/// check of its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distinct<T>(Vec<T>);

impl<T> Default for Distinct<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Distinct<T> {
    /// Values whose names a parser already holds distinct.
    #[cfg(feature = "cbor")]
    pub(crate) fn known(values: Vec<T>) -> Self {
        Self(values)
    }
}

impl<T: Named> Distinct<T> {
    /// These values in their order.
    ///
    /// # Errors
    ///
    /// [`RepeatedName`]: the first repeated name in code point order.
    pub fn new(values: Vec<T>) -> Result<Self, RepeatedName> {
        match first_repeated(&values) {
            Some(name) => Err(RepeatedName {
                name: name.to_owned(),
            }),
            None => Ok(Self(values)),
        }
    }

    /// The values in their order.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// The value of that name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&T> {
        self.0.iter().find(|value| value.name() == name)
    }

    /// The object of a member per value, under the value's name.
    #[must_use]
    pub fn object<'a>(&self, mut value: impl FnMut(&T) -> Node<'a>) -> Object<'a> {
        Object(
            self.0
                .iter()
                .map(|item| Member {
                    name: Cow::Owned(item.name().to_owned()),
                    value: value(item),
                })
                .collect(),
        )
    }

    /// The object of a member per value, under the value's name.
    ///
    /// # Errors
    ///
    /// The first error of `value`.
    pub fn try_object<'a, E>(
        &self,
        mut value: impl FnMut(&T) -> Result<Node<'a>, E>,
    ) -> Result<Object<'a>, E> {
        self.0
            .iter()
            .map(|item| {
                Ok(Member {
                    name: Cow::Owned(item.name().to_owned()),
                    value: value(item)?,
                })
            })
            .collect::<Result<Vec<_>, E>>()
            .map(Object)
    }
}

/// Member names the build checked distinct: `known_object!` makes one, each name beside its value.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct FieldNames<const N: usize>([&'static str; N]);

impl<const N: usize> FieldNames<N> {
    /// These names; `None` when one repeats.
    #[must_use]
    pub const fn new(names: [&'static str; N]) -> Option<Self> {
        if any_repeats(&names) {
            return None;
        }
        Some(Self(names))
    }

    /// The object of a member per value present, each under the name at its position, in that
    /// order.
    #[must_use]
    pub fn object<'a>(&self, mut values: [Option<Node<'a>>; N]) -> Object<'a> {
        members_present(&self.0, &mut values)
    }
}

/// The object of a member per value present: one body for every `FieldNames<N>`.
fn members_present<'a>(names: &[&'static str], values: &mut [Option<Node<'a>>]) -> Object<'a> {
    Object(
        names
            .iter()
            .zip(values)
            .filter_map(|(name, value)| {
                Some(Member {
                    name: Cow::Borrowed(*name),
                    value: value.take()?,
                })
            })
            .collect(),
    )
}

const fn any_repeats(names: &[&str]) -> bool {
    match names {
        [] => false,
        [first, rest @ ..] => holds(rest, first.as_bytes()) || any_repeats(rest),
    }
}

const fn holds(names: &[&str], name: &[u8]) -> bool {
    match names {
        [] => false,
        [first, rest @ ..] => same_bytes(first.as_bytes(), name) || holds(rest, name),
    }
}

const fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    match (a, b) {
        ([], []) => true,
        ([x, a @ ..], [y, b @ ..]) => *x == *y && same_bytes(a, b),
        _ => false,
    }
}

/// The [`Object`](crate::json::Object) of a member per value present, in the written order, from
/// `"name" => Option<Node>` rows: a repeated name fails the build.
#[macro_export]
macro_rules! known_object {
    ($($name:literal => $value:expr),+ $(,)?) => {
        const {
            match $crate::json::FieldNames::new([$($name),+]) {
                ::core::option::Option::Some(names) => names,
                #[allow(
                    clippy::panic,
                    reason = "a panic in a constant fails the build (E0080)"
                )]
                ::core::option::Option::None => {
                    ::core::panic!("a member name repeats")
                }
            }
        }
        .object([$($value),+])
    };
}
impl<'a> Number<'a> {
    /// The number of a JSON number's text (RFC 8259 §6).
    fn parse(text: &'a str) -> Result<Self, std::num::ParseFloatError> {
        let double: f64 = text.parse()?;
        let number = Self {
            text: Cow::Borrowed(text),
            double,
        };
        // Python reads `-0` as the integer 0, whose `float` is 0.0.
        Ok(if number.is_integer() && double == 0.0 {
            Self {
                double: 0.0,
                ..number
            }
        } else {
            number
        })
    }
}

impl Number<'_> {
    /// The number, owning its text.
    #[must_use]
    pub fn into_owned(self) -> Number<'static> {
        Number {
            text: Cow::Owned(self.text.into_owned()),
            double: self.double,
        }
    }

    /// The number as written.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The number Python's `repr` writes for a finite double; `None` for an infinite one or NaN.
    #[must_use]
    pub fn of_double(value: f64) -> Option<Number<'static>> {
        FiniteDouble::of(value).map(|finite| Number {
            text: Cow::Owned(finite.to_string()),
            double: value,
        })
    }

    /// Whether the number is an integer: written without a fraction or an exponent.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        !self.text.contains(['.', 'e', 'E'])
    }

    /// Python's `float` of the value `json` reads: an integer rounded to the nearest double,
    /// `None` beyond the double range; another number as its double.
    #[must_use]
    pub fn to_double(&self) -> Option<f64> {
        (!self.is_integer() || self.double.is_finite()).then_some(self.double)
    }

    /// The integer's digits without a sign for zero, when the number is an integer.
    fn integer(&self) -> Option<&str> {
        self.is_integer()
            .then(|| if self.text == "-0" { "0" } else { self.text() })
    }

    /// The value as a `u64`, when it is an integer in range.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        self.integer().and_then(|digits| digits.parse().ok())
    }
}

impl PartialEq for Number<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self.integer(), other.integer()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.double == other.double,
            _ => false,
        }
    }
}

/// A number's text holds RFC 8259 §6's grammar or `FiniteDouble`'s `repr`, so its double is never
/// NaN and every number equals itself.
impl Eq for Number<'_> {}

/// A JSON string borrowed from the text when it holds no escape.
struct Text<'a>(Cow<'a, str>);

impl<'de: 'a, 'a> Deserialize<'de> for Text<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(TextVisitor)
    }
}

struct TextVisitor;

impl<'de> Visitor<'de> for TextVisitor {
    type Value = Text<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Self::Value, E> {
        Ok(Text(Cow::Borrowed(text)))
    }

    fn visit_str<E>(self, text: &str) -> Result<Self::Value, E> {
        Ok(Text(Cow::Owned(text.to_owned())))
    }
}

/// A JSON value's text that serde_json accepted, read once in document order. Each string
/// decodes through [`Text`], each number keeps its token, and each object refuses a repeated
/// name when it ends.
struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Reader<'a> {
    const fn new(text: &'a str) -> Self {
        Self { text, at: 0 }
    }

    /// The text's one value, with white space around it alone, `depth` levels inside the
    /// document.
    fn document(mut self, depth: usize) -> Result<Node<'a>, JsonError> {
        let value = self.value(depth)?;
        self.space();
        match self.peek() {
            None => Ok(value),
            Some(_) => Err(self.unexpected()),
        }
    }

    /// The value at the position, `depth` levels inside the document.
    fn value(&mut self, depth: usize) -> Result<Node<'a>, JsonError> {
        self.space();
        match self.peek() {
            Some(b'{') => self.object(deeper(depth)?).map(Node::Object),
            Some(b'[') => self.array(deeper(depth)?).map(Node::Array),
            Some(b'"') => self.string().map(Node::String),
            Some(b't') => self.literal("true", Node::Bool(true)),
            Some(b'f') => self.literal("false", Node::Bool(false)),
            Some(b'n') => self.literal("null", Node::Null),
            _ => self.number(),
        }
    }

    /// The object at the position, its members `depth` levels inside the document.
    fn object(&mut self, depth: usize) -> Result<Object<'a>, JsonError> {
        self.expect(b'{')?;
        let mut members = Vec::new();
        self.space();
        if !self.eat(b'}') {
            loop {
                self.space();
                let name = self.string()?;
                self.space();
                self.expect(b':')?;
                let value = self.value(depth)?;
                members.push(Member { name, value });
                self.space();
                if self.eat(b'}') {
                    break;
                }
                self.expect(b',')?;
            }
        }
        Object::new(members)
    }

    /// The array at the position, its items `depth` levels inside the document.
    fn array(&mut self, depth: usize) -> Result<Vec<Node<'a>>, JsonError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.space();
        if self.eat(b']') {
            return Ok(items);
        }
        loop {
            items.push(self.value(depth)?);
            self.space();
            if self.eat(b']') {
                return Ok(items);
            }
            self.expect(b',')?;
        }
    }

    /// The string from its quote to the quote that ends it, a backslash escaping the byte after
    /// it (RFC 8259 §7).
    fn string(&mut self) -> Result<Cow<'a, str>, JsonError> {
        let start = self.at;
        self.expect(b'"')?;
        loop {
            match self.next() {
                Some(b'"') => break,
                Some(b'\\') => {
                    if self.next().is_none() {
                        return Err(self.unexpected());
                    }
                }
                Some(_) => {}
                None => return Err(self.unexpected()),
            }
        }
        let token = self
            .text
            .get(start..self.at)
            .ok_or_else(|| self.unexpected())?;
        serde_json::from_str::<Text<'a>>(token)
            .map(|Text(text)| text)
            .map_err(|e| JsonError::Syntax(format!("the string at byte {start}: {e}")))
    }

    /// The number's token: the bytes RFC 8259 §6's grammar draws on.
    fn number(&mut self) -> Result<Node<'a>, JsonError> {
        let start = self.at;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.at += 1;
        }
        let token = self
            .text
            .get(start..self.at)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| self.unexpected())?;
        Number::parse(token)
            .map(Node::Number)
            .map_err(|e| JsonError::Syntax(e.to_string()))
    }

    fn literal(&mut self, word: &str, node: Node<'a>) -> Result<Node<'a>, JsonError> {
        let rest = self.text.as_bytes().get(self.at..).unwrap_or_default();
        if rest.starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(node)
        } else {
            Err(self.unexpected())
        }
    }

    /// Skips RFC 8259 §2's white space.
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    /// A byte serde_json's acceptance rules out: the reader and serde_json disagree.
    fn unexpected(&self) -> JsonError {
        JsonError::Syntax(format!("unexpected input at byte {}", self.at))
    }
}

/// The level of an array's or an object's content, the container `depth` levels inside the
/// document.
const fn deeper(depth: usize) -> Result<usize, JsonError> {
    if depth < MAX_DEPTH {
        Ok(depth + 1)
    } else {
        Err(JsonError::TooDeep)
    }
}

/// An object's members as written, values still unparsed.
struct Members<'a>(Vec<(Cow<'a, str>, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Members<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(MembersVisitor)
    }
}

struct MembersVisitor;

impl<'de> Visitor<'de> for MembersVisitor {
    type Value = Members<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members = Vec::new();
        while let Some(Text(name)) = map.next_key()? {
            members.push((name, map.next_value::<&'de RawValue>()?));
        }
        Ok(Members(members))
    }
}

/// An object's members as written, each name once, values still unparsed.
#[derive(Debug, Clone)]
pub struct RawObject<'a>(Vec<(Cow<'a, str>, &'a RawValue)>);

impl<'a> RawObject<'a> {
    /// Parses an object, refusing a repeated member name at its own level.
    pub fn parse(text: &'a str) -> Result<Self, JsonError> {
        let Members(members) = serde_json::from_str(bounded(text)?)?;
        let mut names: Vec<&str> = members.iter().map(|(name, _)| name.as_ref()).collect();
        names.sort_unstable();
        if let Some([name, _]) = names
            .windows(2)
            .find(|pair| matches!(pair, [a, b] if a == b))
        {
            return Err(JsonError::DuplicateMember {
                member: (*name).to_owned(),
            });
        }
        Ok(Self(members))
    }

    /// The raw value of the member of that name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a RawValue> {
        self.0
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, value)| *value)
    }

    /// The members in text order, each name as the text holds it.
    #[must_use]
    pub fn members(&self) -> &[(Cow<'a, str>, &'a RawValue)] {
        &self.0
    }
}

/// The raw value of an object's member. The reading keeps no other member.
pub(crate) fn member<'a>(raw: &'a RawValue, name: &str) -> Result<Option<&'a RawValue>, JsonError> {
    let mut reader = serde_json::Deserializer::from_str(bounded(raw.get())?);
    let found = Find(name).deserialize(&mut reader)?;
    reader.end()?;
    Ok(found)
}

/// The member a [`member`] reading looks for.
struct Find<'n>(&'n str);

impl<'de> DeserializeSeed<'de> for Find<'_> {
    type Value = Option<&'de RawValue>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Find<'_> {
    type Value = Option<&'de RawValue>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = None;
        while let Some(Text(name)) = map.next_key()? {
            if name == self.0 {
                found = Some(map.next_value()?);
            } else {
                let IgnoredAny = map.next_value()?;
            }
        }
        Ok(found)
    }
}

/// Parses a JSON string value borrowing from its text when it holds no escape.
pub fn string(raw: &RawValue) -> Result<Cow<'_, str>, JsonError> {
    serde_json::from_str::<Text<'_>>(bounded(raw.get())?)
        .map(|Text(text)| text)
        .map_err(JsonError::from)
}

/// Delimits a JSON text's value, left unparsed.
pub fn value(text: &str) -> Result<&RawValue, JsonError> {
    serde_json::from_str(bounded(text)?).map_err(JsonError::from)
}

/// Parses a JSON array into its items, each left unparsed.
pub fn items(raw: &RawValue) -> Result<Vec<&RawValue>, JsonError> {
    serde_json::from_str(bounded(raw.get())?).map_err(JsonError::from)
}

/// Parses a JSON `true` or `false`.
pub fn boolean(raw: &RawValue) -> Result<bool, JsonError> {
    serde_json::from_str(bounded(raw.get())?).map_err(JsonError::from)
}
