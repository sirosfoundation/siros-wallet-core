//! One data item read into ciborium's `Value` (RFC 8949 §3), each tag kept as written: a bignum
//! stays tag 2 or 3 over its bytes. `undefined` and the unassigned simple values have no `Value`
//! and are refused. The same reading gives a [`Written`], each part with the bytes that write it.

use ciborium::value::{Integer, Value};

use super::CborError;
use super::written::{Content, Written};

/// `undefined` (RFC 8949 §3.3).
const UNDEFINED: u8 = 23;

/// A head's argument (RFC 8949 §3).
enum Argument {
    /// Additional information 0 to 27: a value or a length.
    Definite(u64),
    /// Additional information 31: an indefinite length.
    Indefinite,
}

/// What a data item's head starts: a scalar, read whole, or an array, a map or a tag, with the
/// depth of its content.
enum Start {
    /// An integer, a string, a float, a boolean or null.
    Scalar(Value),
    /// An array of the argument's items.
    Array(Argument, usize),
    /// A map of the argument's pairs.
    Map(Argument, usize),
    /// A tag over one item.
    Tag(u64, usize),
}

/// The lengths a reading admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lengths {
    /// Definite and indefinite lengths.
    Any,
    /// Definite lengths and shortest argument heads (RFC 8949 §4.2.1).
    Definite,
}

/// The bytes holding a data item, the part not read yet, and what the reading admits.
pub(super) struct Reader<'b> {
    bytes: &'b [u8],
    rest: &'b [u8],
    depth: usize,
    lengths: Lengths,
}

impl<'b> Reader<'b> {
    /// A reading of `bytes` that nests at most `depth` levels and admits `lengths`.
    pub(super) fn new(bytes: &'b [u8], depth: usize, lengths: Lengths) -> Self {
        Self {
            bytes,
            rest: bytes,
            depth,
            lengths,
        }
    }

    /// Nothing after the data item.
    pub(super) fn end(&self) -> Result<(), CborError> {
        match self.rest.len() {
            0 => Ok(()),
            bytes => Err(CborError::Trailing { bytes }),
        }
    }

    fn offset(&self) -> usize {
        self.bytes.len().saturating_sub(self.rest.len())
    }

    fn take(&mut self, count: u64) -> Result<&'b [u8], CborError> {
        let count = usize::try_from(count).map_err(|_| CborError::Truncated)?;
        let (taken, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or(CborError::Truncated)?;
        self.rest = rest;
        Ok(taken)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], CborError> {
        let (taken, rest) = self.rest.split_first_chunk().ok_or(CborError::Truncated)?;
        self.rest = rest;
        Ok(*taken)
    }

    /// Reads a break (`0xff`) when one comes next.
    fn at_break(&mut self) -> bool {
        match self.rest.split_first() {
            Some((0xff, rest)) => {
                self.rest = rest;
                true
            }
            _ => false,
        }
    }

    /// `count` items each take a byte at least; more than the bytes left cannot be read.
    fn count(&self, count: u64) -> Result<usize, CborError> {
        usize::try_from(count)
            .ok()
            .filter(|count| *count <= self.rest.len())
            .ok_or(CborError::Truncated)
    }

    fn argument(&mut self, info: u8, at: usize) -> Result<Argument, CborError> {
        let value = match info {
            0..=23 => u64::from(info),
            24 => u64::from(u8::from_be_bytes(self.fixed()?)),
            25 => u64::from(u16::from_be_bytes(self.fixed()?)),
            26 => u64::from(u32::from_be_bytes(self.fixed()?)),
            27 => u64::from_be_bytes(self.fixed()?),
            31 if self.lengths == Lengths::Any => return Ok(Argument::Indefinite),
            31 => return Err(CborError::Indefinite { at }),
            _ => return Err(CborError::Malformed { at }),
        };
        // RFC 8949 §4.2.1. Only the strict reader requires preferred argument widths.
        // Signed mdocs retain the original encoding (ISO/IEC 18013-5:2021 §8.1).
        if self.lengths == Lengths::Definite {
            let overlong = match info {
                24 => value < 24,
                25 => value <= u64::from(u8::MAX),
                26 => value <= u64::from(u16::MAX),
                27 => value <= u64::from(u32::MAX),
                _ => false,
            };
            if overlong {
                return Err(CborError::Malformed { at });
            }
        }
        Ok(Argument::Definite(value))
    }

    /// The depth of an array's, a map's or a tag's content.
    fn deeper(&self, depth: usize) -> Result<usize, CborError> {
        if depth < self.depth {
            Ok(depth + 1)
        } else {
            Err(CborError::Depth { levels: self.depth })
        }
    }

    /// One data item at `depth` levels of nesting.
    pub(super) fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        Ok(match self.start(depth)? {
            Start::Scalar(value) => value,
            Start::Array(length, inner) => Value::Array(self.array(length, inner, Self::item)?),
            Start::Map(length, inner) => Value::Map(self.map(length, inner, Self::item)?),
            Start::Tag(tag, inner) => Value::Tag(tag, Box::new(self.item(inner)?)),
        })
    }

    /// One data item at `depth` levels of nesting, each part with the bytes that write it.
    pub(super) fn written(&mut self, depth: usize) -> Result<Written<'b>, CborError> {
        let start = self.rest;
        let content = match self.start(depth)? {
            Start::Scalar(value) => Content::Scalar(value),
            Start::Array(length, inner) => {
                Content::Array(self.array(length, inner, Self::written)?)
            }
            Start::Map(length, inner) => Content::Map(self.map(length, inner, Self::written)?),
            Start::Tag(tag, inner) => Content::Tag(tag, Box::new(self.written(inner)?)),
        };
        let read = start.len().saturating_sub(self.rest.len());
        let encoding = start.get(..read).ok_or(CborError::Truncated)?;
        Ok(Written::new(encoding, content))
    }

    /// The head of a data item at `depth` levels of nesting, and a scalar's content.
    fn start(&mut self, depth: usize) -> Result<Start, CborError> {
        let at = self.offset();
        let [initial] = self.fixed()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == 7 {
            return self.other(info, at).map(Start::Scalar);
        }
        Ok(match (major, self.argument(info, at)?) {
            (0, Argument::Definite(value)) => Start::Scalar(Value::Integer(value.into())),
            (1, Argument::Definite(value)) => {
                let value = -1 - i128::from(value);
                Start::Scalar(Value::Integer(Integer::try_from(value).map_err(|_| {
                    CborError::IntegerRange {
                        number: value.to_string(),
                    }
                })?))
            }
            (2, Argument::Definite(length)) => {
                Start::Scalar(Value::Bytes(self.take(length)?.to_vec()))
            }
            (2, Argument::Indefinite) => {
                let mut bytes = Vec::new();
                while let Some(chunk) = self.chunk(major)? {
                    bytes.extend_from_slice(chunk.bytes);
                }
                Start::Scalar(Value::Bytes(bytes))
            }
            (3, Argument::Definite(length)) => Start::Scalar(Value::Text(
                Chunk::read(self.take(length)?, at).text()?.to_owned(),
            )),
            (3, Argument::Indefinite) => {
                let mut text = String::new();
                while let Some(chunk) = self.chunk(major)? {
                    text.push_str(chunk.text()?);
                }
                Start::Scalar(Value::Text(text))
            }
            (4, length) => Start::Array(length, self.deeper(depth)?),
            (5, length) => Start::Map(length, self.deeper(depth)?),
            (6, Argument::Definite(tag)) => Start::Tag(tag, self.deeper(depth)?),
            _ => return Err(CborError::Malformed { at }),
        })
    }

    /// Major type 7: false, true, null and the floats.
    fn other(&mut self, info: u8, at: usize) -> Result<Value, CborError> {
        Ok(match info {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 => Value::Null,
            0..=19 | UNDEFINED => return Err(CborError::Simple { value: info }),
            24 => match u8::from_be_bytes(self.fixed()?) {
                simple @ 32.. => return Err(CborError::Simple { value: simple }),
                _ => return Err(CborError::Malformed { at }),
            },
            25 => Value::Float(half(u16::from_be_bytes(self.fixed()?))),
            26 => Value::Float(f64::from(f32::from_be_bytes(self.fixed()?))),
            27 => Value::Float(f64::from_be_bytes(self.fixed()?)),
            31 if self.lengths == Lengths::Definite => return Err(CborError::Indefinite { at }),
            _ => return Err(CborError::Malformed { at }),
        })
    }

    /// The next chunk of an indefinite-length string: a definite-length string of its major type
    /// (RFC 8949 §3.2.3), or none at the break.
    fn chunk(&mut self, major: u8) -> Result<Option<Chunk<'b>>, CborError> {
        if self.at_break() {
            return Ok(None);
        }
        let at = self.offset();
        let [initial] = self.fixed()?;
        match self.argument(initial & 0x1f, at)? {
            Argument::Definite(length) if initial >> 5 == major => {
                Ok(Some(Chunk::read(self.take(length)?, at)))
            }
            _ => Err(CborError::Malformed { at }),
        }
    }

    /// An array's items, each read by `item` at `depth`.
    fn array<T>(
        &mut self,
        length: Argument,
        depth: usize,
        mut item: impl FnMut(&mut Self, usize) -> Result<T, CborError>,
    ) -> Result<Vec<T>, CborError> {
        match length {
            Argument::Definite(count) => {
                (0..self.count(count)?).map(|_| item(self, depth)).collect()
            }
            Argument::Indefinite => {
                let mut items = Vec::new();
                while !self.at_break() {
                    items.push(item(self, depth)?);
                }
                Ok(items)
            }
        }
    }

    /// A map's pairs, each key and item read by `item` at `depth`.
    fn map<T>(
        &mut self,
        length: Argument,
        depth: usize,
        mut item: impl FnMut(&mut Self, usize) -> Result<T, CborError>,
    ) -> Result<Vec<(T, T)>, CborError> {
        match length {
            Argument::Definite(count) => (0..self.count(count.saturating_mul(2))? / 2)
                .map(|_| Ok((item(self, depth)?, item(self, depth)?)))
                .collect(),
            Argument::Indefinite => {
                let mut pairs = Vec::new();
                while !self.at_break() {
                    pairs.push((item(self, depth)?, item(self, depth)?));
                }
                Ok(pairs)
            }
        }
    }
}

/// A string's bytes and the offset of its head.
struct Chunk<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl<'b> Chunk<'b> {
    fn read(bytes: &'b [u8], at: usize) -> Self {
        Self { bytes, at }
    }

    /// The chunk as text: each chunk of a text string is UTF-8 on its own.
    fn text(&self) -> Result<&'b str, CborError> {
        std::str::from_utf8(self.bytes).map_err(|_| CborError::Utf8 { at: self.at })
    }
}

/// A half-precision float's value (RFC 8949 Appendix D), a NaN keeping its sign and payload.
fn half(bits: u16) -> f64 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = (bits >> 10) & 0x1f;
    let mantissa = bits & 0x3ff;
    match (exponent, mantissa) {
        (0, _) => sign * f64::from(mantissa) * f64::powi(2.0, -24),
        (31, 0) => sign * f64::INFINITY,
        (31, _) => f64::from_bits(
            (u64::from(bits & 0x8000) << 48) | (0x7ff << 52) | (u64::from(mantissa) << 42),
        ),
        _ => sign * f64::from(mantissa + 1024) * f64::powi(2.0, i32::from(exponent) - 25),
    }
}
