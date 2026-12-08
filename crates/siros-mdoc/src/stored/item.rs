//! The reading of a CBOR data item as the stored mdoc's structures name their members: a `Value`,
//! or a `Written` that keeps each part's encoding as the issuer wrote it.

use siros_openid4vp::cbor::{self, CborError, Content, Value, Written};

/// A data item read for its members, elements and scalars.
pub(crate) trait Read: Sized {
    /// The integer, string, float, boolean or null the item is.
    fn scalar(&self) -> Option<&Value>;
    /// The content of the tag `tag`.
    fn untag(&self, tag: u64) -> Option<&Self>;
    /// The items of an array.
    fn items(&self) -> Option<&[Self]>;
    /// The pairs of a map.
    fn pairs(&self) -> Option<&[(Self, Self)]>;

    /// The member of a map under a text key.
    fn get(&self, key: &str) -> Option<&Self> {
        self.pairs()?
            .iter()
            .find(|(name, _)| name.text() == Some(key))
            .map(|(_, value)| value)
    }

    /// The member of a map under an integer label.
    fn get_int(&self, label: i64) -> Option<&Self> {
        self.pairs()?
            .iter()
            .find(|(name, _)| name.as_int() == Some(label))
            .map(|(_, value)| value)
    }

    /// An integer that fits an `i64`.
    fn as_int(&self) -> Option<i64> {
        self.scalar()?
            .as_integer()
            .and_then(|n| i64::try_from(n).ok())
    }

    /// An unsigned integer.
    fn as_unsigned(&self) -> Option<u64> {
        self.scalar()?
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
    }

    /// A text string.
    fn text(&self) -> Option<&str> {
        self.scalar()?.as_text()
    }

    /// The bytes of a byte string.
    fn bytes(&self) -> Option<&[u8]> {
        self.scalar()?.as_bytes().map(Vec::as_slice)
    }
}

impl Read for Value {
    fn scalar(&self) -> Option<&Value> {
        Some(self)
    }

    fn untag(&self, tag: u64) -> Option<&Value> {
        match self {
            Value::Tag(found, inner) if *found == tag => Some(inner),
            _ => None,
        }
    }

    fn items(&self) -> Option<&[Value]> {
        self.as_array().map(Vec::as_slice)
    }

    fn pairs(&self) -> Option<&[(Value, Value)]> {
        self.as_map().map(Vec::as_slice)
    }
}

impl Read for Written<'_> {
    fn scalar(&self) -> Option<&Value> {
        match self.content() {
            Content::Scalar(value) => Some(value),
            _ => None,
        }
    }

    fn untag(&self, tag: u64) -> Option<&Self> {
        match self.content() {
            Content::Tag(found, inner) if *found == tag => Some(inner),
            _ => None,
        }
    }

    fn items(&self) -> Option<&[Self]> {
        match self.content() {
            Content::Array(items) => Some(items),
            _ => None,
        }
    }

    fn pairs(&self) -> Option<&[(Self, Self)]> {
        match self.content() {
            Content::Map(pairs) => Some(pairs),
            _ => None,
        }
    }
}

/// The value's encoding with the shortest heads (RFC 8949 §4.1): a byte string of the
/// `Sig_structure` RFC 9052 §9 has the wallet write.
pub(crate) fn raw(value: &Value) -> Result<Vec<u8>, CborError> {
    cbor::encode(value)
}
