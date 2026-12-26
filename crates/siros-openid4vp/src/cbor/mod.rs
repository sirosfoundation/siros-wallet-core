//! CBOR as the wallet reads it: one RFC 8949 data item with nothing after it, each map holding
//! each key once at every depth (RFC 8949 §5.6.1); and the conversions between the core's JSON
//! and CBOR (RFC 8949 §6). [`cose`] reads COSE structures and re-exports coset for plug-ins'
//! phase-2 code.

mod composed;
pub mod cose;
mod read;
mod written;

use std::borrow::Cow;
use std::cmp::Ordering;
use std::io;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
pub use ciborium::Value;
use ciborium::value::Integer;
use siros_explain::Explain;

use crate::json::{Distinct, JsonError, Node, Number};
pub use crate::plugins::members::Item;
pub use composed::Composed;
use read::{Lengths, Reader};
pub use written::{Content, Written};

/// The deepest nesting of arrays, maps and tags [`decode`] reads: the wallet's bound. RFC 8949 §10
/// asks a decoder to guard its stack against deep nesting.
///
/// - ISO/IEC 18013-5 Annex D's DeviceResponse nests 7 levels. Each item it embeds nests 4 at most.
/// - siros-zkp-req's presentation reader reads 32 levels.
/// - Each level takes a frame of the reader and a frame of the key check.
pub const MAX_DEPTH: usize = 32;

/// The longest input [`decode`], [`decode_definite`] and [`Written::read`] read: 8 MiB, the
/// wallet's bound. RFC 8949 §10 asks a decoder to guard its memory against large items. A
/// credential the store holds reads under the bound of a JSON text, `json::MAX_TEXT`, in either
/// encoding. A [`decode`] of an input this long asks for at most `MAX_INPUT * HEAP_PER_BYTE` heap
/// bytes, which `isize::MAX` holds on every target ([`HEAP_PER_BYTE`]).
pub const MAX_INPUT: usize = 8 << 20;

/// The most heap bytes a [`decode`] asks for per byte of input, on an allocator that never frees.
/// A vector that grows by doubling from four slots has asked for at most four slots per item.
///
/// - An item takes four slots of its array, and a pair four slots of its map, 2 values each. An
///   item takes a byte, and a pair 2 bytes.
/// - A tag's item takes a box, and a tag takes a byte. A string's bytes take 2 bytes per byte in
///   chunks, and one in one piece.
/// - A map outside keys sorts a reference to each key. A map inside a key sorts its pairs in
///   place.
/// - A repeated key is copied into its refusal: a value per item, and its bytes. The input holds
///   the key twice, so the copy takes half of that per byte of input.
pub const HEAP_PER_BYTE: usize =
    4 * size_of::<Value>() + size_of::<&Value>() / 2 + (size_of::<Value>() + 1).div_ceil(2);

const _: () = assert!(MAX_INPUT <= isize::MAX as usize / HEAP_PER_BYTE);

/// Why bytes are no CBOR data item the wallet reads, or a value does not convert.
#[derive(Debug, thiserror::Error, Explain)]
pub enum CborError {
    /// The bytes end inside the data item.
    #[error("the bytes end inside the data item")]
    #[explain(id = "cbor.truncated")]
    Truncated,
    /// A head RFC 8949 §3 makes not well-formed: additional information 28 to 30, an indefinite
    /// length on an integer, a tag or a string chunk, a break where an item belongs, a chunk of
    /// another major type, or a simple value below 32 in two bytes. For [`decode_definite`]
    /// this includes an overlong integer, length or tag under RFC 8949 §4.2.1.
    #[error("the head at byte {at} is not well-formed")]
    #[explain(id = "cbor.malformed")]
    Malformed {
        /// The item's offset.
        at: usize,
    },
    /// A text string, or a chunk of one, that is no UTF-8.
    #[error("the text at byte {at} is no UTF-8")]
    #[explain(id = "cbor.utf8")]
    Utf8 {
        /// The string's offset.
        at: usize,
    },
    /// Arrays, maps and tags nested deeper than the reading admits.
    #[error("the data item nests deeper than {levels} levels")]
    #[explain(id = "cbor.depth")]
    Depth {
        /// The most levels.
        levels: usize,
    },
    /// An indefinite length, or the break that ends one, where the reading admits definite
    /// lengths alone.
    #[error("the head at byte {at} has an indefinite length")]
    #[explain(id = "cbor.indefinite")]
    Indefinite {
        /// The item's offset.
        at: usize,
    },
    /// `undefined` (23) or an unassigned simple value, which ciborium's `Value` cannot hold.
    #[error("the simple value {value}")]
    #[explain(id = "cbor.simple")]
    Simple {
        /// The simple value.
        value: u8,
    },
    /// Bytes after the data item.
    #[error("{bytes} bytes after the data item")]
    #[explain(id = "cbor.trailing")]
    Trailing {
        /// The bytes left.
        bytes: usize,
    },
    /// A map holds one key twice under RFC 8949 §5.6.1's equivalence, at any depth.
    #[error("a map holds the key {0:?} twice")]
    #[explain(id = "cbor.repeated_key")]
    RepeatedKey(#[explain(skip)] Value),
    /// ciborium could not write the value.
    #[error("the value does not encode")]
    #[explain(id = "cbor.encode")]
    Encode(#[source] ciborium::ser::Error<io::Error>),
    /// An integer beyond CBOR's major types 0 and 1 (-2^64 to 2^64-1).
    #[error("the integer {number} is beyond CBOR's major types 0 and 1")]
    #[explain(id = "cbor.integer_range")]
    IntegerRange {
        /// The number.
        number: String,
    },
    /// A JSON number beyond the double range.
    #[error("the number {number} is beyond the double range")]
    #[explain(id = "cbor.double_range")]
    DoubleRange {
        /// The number.
        number: String,
    },
    /// A map key other than a text string, which a JSON object cannot name.
    #[error("the map key {0:?} is no text a JSON object can name")]
    #[explain(id = "cbor.key")]
    Key(#[explain(skip)] Value),
    /// A map whose text keys a JSON object cannot hold.
    #[error("a map converts to no JSON object")]
    #[explain(id = "cbor.object")]
    Object(#[source] JsonError),
    /// A value of a kind ciborium adds after 0.2.2.
    #[error("the CBOR value {0:?} is of an unknown kind")]
    #[explain(id = "cbor.unknown")]
    Unknown(#[explain(skip)] Value),
    /// The input is longer than [`MAX_INPUT`] bytes.
    #[error("the input is longer than {} bytes", MAX_INPUT)]
    #[explain(id = "cbor.too_long")]
    TooLong,
}

/// One data item: well-formed, nothing after it, no map holding a key twice at any depth. Each
/// tag stays as written, a bignum among them. A map inside a key holds its pairs in the order the
/// key check sorts them; RFC 8949 §5.6 gives a map's order no meaning.
///
/// # Errors
///
/// The bytes are longer than [`MAX_INPUT`] ([`CborError::TooLong`]), before a byte is read. They
/// are no data item ciborium's `Value` holds, bytes follow it, or a map repeats a key.
pub fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    read(reader(bytes, MAX_DEPTH, Lengths::Any)?, 0)
}

/// One data item as [`decode`] reads it, held inside `depth` levels of another item. Its levels
/// count on from there, so the two items nest within one bound (RFC 8949 §10).
fn decode_inside(bytes: &[u8], depth: usize) -> Result<Value, CborError> {
    read(reader(bytes, MAX_DEPTH, Lengths::Any)?, depth)
}

/// One data item as [`decode`] reads it, with definite lengths and shortest integer, length
/// and tag heads (RFC 8949 §4.2.1), nested at most `depth` levels. Map order is unrestricted.
///
/// # Errors
///
/// [`decode`]'s, an indefinite length ([`CborError::Indefinite`]), an overlong argument
/// ([`CborError::Malformed`]), and nesting deeper than `depth` ([`CborError::Depth`]).
pub fn decode_definite(bytes: &[u8], depth: usize) -> Result<Value, CborError> {
    read(reader(bytes, depth, Lengths::Definite)?, 0)
}

/// A reader of `bytes` that nests at most `depth` levels, once the bytes are within
/// [`MAX_INPUT`]. Each reading of this module reads through it.
fn reader(bytes: &[u8], depth: usize, lengths: Lengths) -> Result<Reader<'_>, CborError> {
    if bytes.len() > MAX_INPUT {
        return Err(CborError::TooLong);
    }
    Ok(Reader::new(bytes, depth, lengths))
}

/// The data item `reader` reads, starting `depth` levels deep.
fn read(mut reader: Reader<'_>, depth: usize) -> Result<Value, CborError> {
    let mut value = reader.item(depth)?;
    reader.end()?;
    distinct_keys(&mut value)?;
    Ok(value)
}

/// One value per pair of `pairs`, the map of a value [`decode`] or [`Written::read`] returned, which
/// holds each key once: `read` names each value after its key alone.
///
/// # Errors
///
/// The first error of `read`.
pub fn distinct_map<K, V, T, E>(
    pairs: &[(K, V)],
    mut read: impl FnMut(&K, &V) -> Result<T, E>,
) -> Result<Distinct<T>, E> {
    pairs
        .iter()
        .map(|(key, item)| read(key, item))
        .collect::<Result<Vec<_>, E>>()
        .map(Distinct::known)
}

/// The value's encoding: definite lengths, the shortest heads (RFC 8949 §4.1).
///
/// # Errors
///
/// ciborium cannot write the value.
pub fn encode(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(CborError::Encode)?;
    Ok(out)
}

/// The deterministic encoding of RFC 8949 §4.2.1: the shortest heads, definite lengths, each
/// float in its shortest form that keeps its value, and each map's keys in the bytewise
/// lexicographic order of their encodings.
///
/// # Errors
///
/// A map holds one key twice under that encoding, or ciborium cannot write a scalar.
pub fn encode_deterministic(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    write(value, Floats::AsGiven, &mut out)?;
    Ok(out)
}

/// `#6.24(bstr .cbor item)`: an embedded data item, its bytes kept as written (RFC 8949
/// §3.4.5.1).
#[must_use]
pub fn embedded(bytes: Vec<u8>) -> Value {
    Value::Tag(24, Box::new(Value::Bytes(bytes)))
}

/// Every map in the value, at any depth, holds each key once (RFC 8949 §5.6.1). Each map inside
/// a key takes its pairs in the order of [`compare`], in place, so that two keys compare item by
/// item. A map outside keys keeps its order and sorts references to its keys.
fn distinct_keys(value: &mut Value) -> Result<(), CborError> {
    match value {
        Value::Array(items) => items.iter_mut().try_for_each(distinct_keys),
        Value::Tag(_, inner) => distinct_keys(inner),
        Value::Map(pairs) => {
            for (key, item) in pairs.iter_mut() {
                in_order(key)?;
                distinct_keys(item)?;
            }
            let mut keys: Vec<&Value> = pairs.iter().map(|(key, _)| key).collect();
            keys.sort_unstable_by(|a, b| compare(a, b));
            each_once(&keys)
        }
        _ => Ok(()),
    }
}

/// Puts the pairs of each map inside a key in the order of [`compare`], innermost first. A map
/// that holds a key twice is refused, and so is a kind ciborium adds after 0.2.2.
fn in_order(key: &mut Value) -> Result<(), CborError> {
    match key {
        Value::Integer(_)
        | Value::Bytes(_)
        | Value::Text(_)
        | Value::Float(_)
        | Value::Bool(_)
        | Value::Null => Ok(()),
        Value::Tag(_, inner) => in_order(inner),
        Value::Array(items) => items.iter_mut().try_for_each(in_order),
        Value::Map(pairs) => {
            for (key, item) in pairs.iter_mut() {
                in_order(key)?;
                in_order(item)?;
            }
            pairs.sort_unstable_by(|(a, _), (b, _)| compare(a, b));
            match pairs.windows(2).find_map(|pair| match pair {
                [(first, _), (again, _)] if compare(first, again).is_eq() => Some(again),
                _ => None,
            }) {
                Some(again) => Err(CborError::RepeatedKey(again.clone())),
                None => Ok(()),
            }
        }
        other => Err(CborError::Unknown(other.clone())),
    }
}

/// Keys sorted by [`compare`], each once.
fn each_once(sorted: &[&Value]) -> Result<(), CborError> {
    match sorted.windows(2).find_map(|pair| match pair {
        [first, again] if compare(first, again).is_eq() => Some(again),
        _ => None,
    }) {
        Some(again) => Err(CborError::RepeatedKey((*again).clone())),
        None => Ok(()),
    }
}

/// A total order on keys whose maps [`in_order`] ordered: two keys are equal exactly when their
/// forms are (RFC 8949 §5.6.1). A float compares by the bits of [`normal`]'s float: ciborium
/// writes a float in the shortest width that keeps its bits, so equal bits make one form. A map
/// compares pair by pair, its keys distinct and in this order.
fn compare(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Integer(a), Value::Integer(b)) => i128::from(*a).cmp(&i128::from(*b)),
        (Value::Bytes(a), Value::Bytes(b)) => a.cmp(b),
        (Value::Text(a), Value::Text(b)) => a.cmp(b),
        (Value::Float(a), Value::Float(b)) => normal(*a).to_bits().cmp(&normal(*b).to_bits()),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Tag(tag, a), Value::Tag(other, b)) => tag.cmp(other).then_with(|| compare(a, b)),
        (Value::Array(a), Value::Array(b)) => a.len().cmp(&b.len()).then_with(|| {
            a.iter()
                .zip(b)
                .map(|(a, b)| compare(a, b))
                .find(|order| order.is_ne())
                .unwrap_or(Ordering::Equal)
        }),
        (Value::Map(a), Value::Map(b)) => a.len().cmp(&b.len()).then_with(|| {
            a.iter()
                .zip(b)
                .map(|((key, item), (other, value))| {
                    compare(key, other).then_with(|| compare(item, value))
                })
                .find(|order| order.is_ne())
                .unwrap_or(Ordering::Equal)
        }),
        _ => kind(a).cmp(&kind(b)),
    }
}

/// The rank of a value's kind in [`compare`]'s order. [`in_order`] refuses a kind ciborium adds
/// after 0.2.2 before a comparison reads it.
const fn kind(value: &Value) -> u8 {
    match value {
        Value::Integer(_) => 0,
        Value::Bytes(_) => 1,
        Value::Text(_) => 2,
        Value::Array(_) => 3,
        Value::Map(_) => 4,
        Value::Tag(..) => 5,
        Value::Float(_) => 6,
        Value::Bool(_) => 7,
        Value::Null => 8,
        _ => 9,
    }
}

/// A map key and its form.
struct Keyed<'v> {
    form: Vec<u8>,
    key: &'v Value,
}

impl<'v> Keyed<'v> {
    fn of(key: &'v Value) -> Result<Self, CborError> {
        Ok(Self {
            form: form(key)?,
            key,
        })
    }
}

/// Keys sorted by form, each form once.
fn once<'a, 'v: 'a>(sorted: impl Iterator<Item = &'a Keyed<'v>>) -> Result<(), CborError> {
    let mut previous: Option<&Keyed<'_>> = None;
    for keyed in sorted {
        if previous.is_some_and(|before| before.form == keyed.form) {
            return Err(CborError::RepeatedKey(keyed.key.clone()));
        }
        previous = Some(keyed);
    }
    Ok(())
}

/// A key's form under RFC 8949 §5.6.1, which [`encode_deterministic`] writes for each map key: the
/// encoding of the key with -0.0 as 0.0, a NaN without its sign, and each map's pairs in the order
/// of their keys' forms. Equal forms make one key. Refused when a map inside the key holds a key
/// twice, or when ciborium cannot write a scalar.
fn form(value: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    write(value, Floats::Normal, &mut out)?;
    Ok(out)
}

/// How [`write`] writes a float.
#[derive(Debug, Clone, Copy)]
enum Floats {
    /// As given.
    AsGiven,
    /// -0.0 as 0.0, a NaN without its sign: a key's form.
    Normal,
}

/// Appends the value's deterministic encoding, its floats as `floats` says. Each map's keys get
/// their forms once, which the map's own form copies: the work grows with the size times the
/// nesting.
fn write(value: &Value, floats: Floats, out: &mut Vec<u8>) -> Result<(), CborError> {
    match value {
        Value::Float(float) => {
            let float = match floats {
                Floats::AsGiven => *float,
                Floats::Normal => normal(*float),
            };
            out.extend(encode(&Value::Float(float))?);
        }
        Value::Bytes(bytes) => {
            head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            head(4, items.len() as u64, out);
            for item in items {
                write(item, floats, out)?;
            }
        }
        Value::Tag(tag, inner) => {
            head(6, *tag, out);
            write(inner, floats, out)?;
        }
        Value::Map(pairs) => {
            let mut entries = pairs
                .iter()
                .map(|(key, item)| {
                    let mut written = Vec::new();
                    write(item, floats, &mut written)?;
                    Ok(Pair {
                        key: Keyed::of(key)?,
                        item: written,
                    })
                })
                .collect::<Result<Vec<_>, CborError>>()?;
            entries.sort_by(|a, b| a.key.form.cmp(&b.key.form));
            once(entries.iter().map(|pair| &pair.key))?;
            head(5, entries.len() as u64, out);
            for pair in entries {
                out.extend(pair.key.form);
                out.extend(pair.item);
            }
        }
        other => out.extend(encode(other)?),
    }
    Ok(())
}

/// A map pair with the forms of its key and its item.
struct Pair<'v> {
    key: Keyed<'v>,
    item: Vec<u8>,
}

/// -0.0 as 0.0, a NaN without its sign.
fn normal(float: f64) -> f64 {
    if float == 0.0 {
        0.0
    } else if float.is_nan() {
        f64::from_bits(float.to_bits() & !(1 << 63))
    } else {
        float
    }
}

/// A head with the shortest argument (RFC 8949 §4.2.1).
fn head(major: u8, argument: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    match (
        u8::try_from(argument),
        u16::try_from(argument),
        u32::try_from(argument),
    ) {
        (Ok(small), _, _) if small < 24 => out.push(major | small),
        (Ok(byte), _, _) => out.extend([major | 24, byte]),
        (_, Ok(short), _) => {
            out.push(major | 25);
            out.extend(short.to_be_bytes());
        }
        (_, _, Ok(word)) => {
            out.push(major | 26);
            out.extend(word.to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(argument.to_be_bytes());
        }
    }
}

/// RFC 8949 §6.2 for the core's JSON: an integer as Python's `json` reads one (written without a
/// fraction or exponent) becomes an integer, another number a double, an object a map of text
/// keys in member order.
///
/// # Errors
///
/// An integer is beyond CBOR's major types 0 and 1, or a number beyond the double range.
pub fn of_json(node: &Node<'_>) -> Result<Value, CborError> {
    Ok(match node {
        Node::Null => Value::Null,
        Node::Bool(value) => Value::Bool(*value),
        Node::Number(number) if number.is_integer() => {
            let range = || CborError::IntegerRange {
                number: number.text().to_owned(),
            };
            let value: i128 = number.text().parse().map_err(|_| range())?;
            Value::Integer(Integer::try_from(value).map_err(|_| range())?)
        }
        Node::Number(number) => {
            Value::Float(number.to_double().ok_or_else(|| CborError::DoubleRange {
                number: number.text().to_owned(),
            })?)
        }
        Node::String(text) => Value::Text(text.to_string()),
        Node::Array(items) => Value::Array(items.iter().map(of_json).collect::<Result<_, _>>()?),
        Node::Object(object) => Value::Map(
            object
                .members()
                .iter()
                .map(|member| {
                    Ok((
                        Value::Text(member.name.to_string()),
                        of_json(&member.value)?,
                    ))
                })
                .collect::<Result<_, CborError>>()?,
        ),
    })
}

/// How a byte string becomes text: RFC 8949 §3.4.5.2's tags 21 to 23, base64url without padding
/// otherwise (§6.1).
#[derive(Debug, Clone, Copy)]
enum Hint {
    Base64Url,
    Base64,
    Base16,
}

impl Hint {
    fn text(self, bytes: &[u8]) -> String {
        match self {
            Self::Base64Url => URL_SAFE_NO_PAD.encode(bytes),
            Self::Base64 => STANDARD.encode(bytes),
            Self::Base16 => bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
        }
    }
}

/// RFC 8949 §6.1 into the core's JSON: integers and finite doubles as numbers, a non-finite
/// double as null, byte strings in base64url (or a tag's hint), bignums as base64url text ("~"
/// first for a negative one), other tags as their content, maps of text keys as objects.
///
/// # Errors
///
/// A map key is no text, a map's keys make no JSON object, or a value is of an unknown kind.
pub fn to_json(value: &Value) -> Result<Node<'static>, CborError> {
    view(value, Hint::Base64Url)
}

fn view(value: &Value, hint: Hint) -> Result<Node<'static>, CborError> {
    Ok(match value {
        Value::Integer(integer) => Node::integer(i128::from(*integer)),
        Value::Float(float) => Number::of_double(*float).map_or(Node::Null, Node::Number),
        Value::Bytes(bytes) => Node::String(Cow::Owned(hint.text(bytes))),
        Value::Text(text) => Node::String(Cow::Owned(text.clone())),
        Value::Bool(value) => Node::Bool(*value),
        Value::Null => Node::Null,
        Value::Tag(2, inner) if inner.is_bytes() => view(inner, Hint::Base64Url)?,
        Value::Tag(3, inner) => match inner.as_ref() {
            Value::Bytes(bytes) => {
                Node::String(Cow::Owned(format!("~{}", URL_SAFE_NO_PAD.encode(bytes))))
            }
            other => view(other, hint)?,
        },
        Value::Tag(21, inner) => view(inner, Hint::Base64Url)?,
        Value::Tag(22, inner) => view(inner, Hint::Base64)?,
        Value::Tag(23, inner) => view(inner, Hint::Base16)?,
        Value::Tag(_, inner) => view(inner, hint)?,
        Value::Array(items) => Node::Array(
            items
                .iter()
                .map(|item| view(item, hint))
                .collect::<Result<_, _>>()?,
        ),
        Value::Map(pairs) => Node::object(
            pairs
                .iter()
                .map(|(key, item)| match key {
                    Value::Text(name) => Ok((Cow::Owned(name.clone()), view(item, hint)?)),
                    other => Err(CborError::Key(other.clone())),
                })
                .collect::<Result<Vec<_>, CborError>>()?,
        )
        .map_err(CborError::Object)?,
        other => return Err(CborError::Unknown(other.clone())),
    })
}
