//! A data item the wallet writes around data items it holds in their encoding. ISO/IEC
//! 18013-5:2021 §8.1 has the wallet use the bytes of a signed structure "as they were sent or
//! received, without attempting to re-create them".

use super::{CborError, Item, Keyed, Value, distinct_keys, encode, head, once};

/// A data item to write: the wallet's own parts, and the items it holds.
#[derive(Debug, Clone, PartialEq)]
pub enum Composed<'a> {
    /// A data item the wallet writes.
    Value(Value),
    /// A data item the wallet holds, written in its encoding.
    Item(&'a Item),
    /// An array of the items, in their order.
    Array(Vec<Composed<'a>>),
    /// A map of the pairs, in their order.
    Map(Vec<(Value, Composed<'a>)>),
}

impl Composed<'_> {
    /// The encoding. Each held item keeps its encoding. The rest takes definite lengths and the
    /// shortest heads, which meet ISO/IEC 18013-5:2021 §8.1's rules for integers, lengths and
    /// indefinite-length items. Each map keeps its pairs' order. §8.1 states: "The fourth rule
    /// regarding sorting of map keys is not required."
    ///
    /// # Errors
    ///
    /// A map holds one key twice at any depth (RFC 8949 §5.6.1), or ciborium cannot write a
    /// value.
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        let mut out = Vec::new();
        self.write(&mut out)?;
        Ok(out)
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), CborError> {
        match self {
            Self::Value(value) => {
                distinct_keys(&mut value.clone())?;
                out.extend(encode(value)?);
            }
            Self::Item(item) => out.extend_from_slice(item.as_bytes()),
            Self::Array(items) => {
                head(4, items.len() as u64, out);
                items.iter().try_for_each(|item| item.write(out))?;
            }
            Self::Map(pairs) => {
                let mut keys = pairs
                    .iter()
                    .map(|(key, _)| Keyed::of(key))
                    .collect::<Result<Vec<_>, CborError>>()?;
                keys.sort_by(|a, b| a.form.cmp(&b.form));
                once(keys.iter())?;
                head(5, pairs.len() as u64, out);
                for (key, item) in pairs {
                    out.extend(encode(key)?);
                    item.write(out)?;
                }
            }
        }
        Ok(())
    }
}
