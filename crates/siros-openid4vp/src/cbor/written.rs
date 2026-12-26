//! A data item with the bytes that write it, at every depth. A digest or a signature covers the
//! bytes its author wrote (ISO/IEC 18013-5:2021 §8.1). RFC 8949 §4.1 admits heads longer than the
//! shortest, and a second encoding of the item's `Value` writes the shortest.

use super::read::Lengths;
use super::{CborError, MAX_DEPTH, Value, compare, each_once, in_order, reader};

/// One data item as [`decode`](super::decode) reads it, with its encoding as written.
#[derive(Debug, Clone, PartialEq)]
pub struct Written<'b> {
    encoding: &'b [u8],
    content: Content<'b>,
}

/// What a written data item holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Content<'b> {
    /// An array's items.
    Array(Vec<Written<'b>>),
    /// A map's pairs, in the order written.
    Map(Vec<(Written<'b>, Written<'b>)>),
    /// A tag and its content.
    Tag(u64, Box<Written<'b>>),
    /// An integer, a byte or text string, a float, a boolean or null.
    Scalar(Value),
}

impl<'b> Written<'b> {
    /// The item `encoding` writes, read from that encoding.
    pub(super) fn new(encoding: &'b [u8], content: Content<'b>) -> Self {
        Self { encoding, content }
    }

    /// One data item, read by [`decode`](super::decode)'s rules: well-formed, nothing after it,
    /// no map holding a key twice at any depth.
    ///
    /// It reads within [`MAX_INPUT`](super::MAX_INPUT) and [`MAX_DEPTH`]. Each part keeps its span,
    /// and the key check copies each map key, so it asks for more heap per byte than
    /// [`HEAP_PER_BYTE`](super::HEAP_PER_BYTE): 260 bytes per byte for a map of 2^21 + 1 pairs
    /// `0: 0`, the heaviest shape measured.
    ///
    /// # Errors
    ///
    /// [`decode`](super::decode)'s.
    pub fn read(bytes: &'b [u8]) -> Result<Self, CborError> {
        let mut reader = reader(bytes, MAX_DEPTH, Lengths::Any)?;
        let written = reader.written(0)?;
        reader.end()?;
        written.distinct()?;
        Ok(written)
    }

    /// The bytes that write the item, its head and its content's.
    #[must_use]
    pub fn encoding(&self) -> &'b [u8] {
        self.encoding
    }

    /// What the item holds.
    #[must_use]
    pub fn content(&self) -> &Content<'b> {
        &self.content
    }

    /// The item as ciborium's `Value`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        match &self.content {
            Content::Array(items) => Value::Array(items.iter().map(Self::to_value).collect()),
            Content::Map(pairs) => Value::Map(
                pairs
                    .iter()
                    .map(|(key, item)| (key.to_value(), item.to_value()))
                    .collect(),
            ),
            Content::Tag(tag, inner) => Value::Tag(*tag, Box::new(inner.to_value())),
            Content::Scalar(value) => value.clone(),
        }
    }

    /// Every map, at any depth, holds each key once (RFC 8949 §5.6.1), as
    /// [`decode`](super::decode) checks a `Value`.
    fn distinct(&self) -> Result<(), CborError> {
        match &self.content {
            Content::Array(items) => items.iter().try_for_each(Self::distinct),
            Content::Tag(_, inner) => inner.distinct(),
            Content::Map(pairs) => {
                let keys = pairs
                    .iter()
                    .map(|(key, item)| {
                        item.distinct()?;
                        let mut key = key.to_value();
                        in_order(&mut key)?;
                        Ok(key)
                    })
                    .collect::<Result<Vec<_>, CborError>>()?;
                let mut sorted: Vec<&Value> = keys.iter().collect();
                sorted.sort_unstable_by(|a, b| compare(a, b));
                each_once(&sorted)
            }
            Content::Scalar(_) => Ok(()),
        }
    }
}
