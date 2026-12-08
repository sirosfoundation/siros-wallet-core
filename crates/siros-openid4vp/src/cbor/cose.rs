//! COSE as the wallet reads it: coset, which refuses a label twice in one header bucket, and
//! RFC 9052 §3's rule that no label sits in both buckets. Plug-ins' phase-2 code builds and reads
//! COSE through the re-exported coset.

pub use coset;

use coset::{AsCborValue, CoseEncrypt, CoseSign1};
use siros_explain::Explain;

use super::{CborError, Value, compare, decode};

/// Why a value is no COSE structure the wallet reads.
#[derive(Debug, thiserror::Error, Explain)]
pub enum CoseShape {
    /// The protected header's bytes are no CBOR data item with distinct keys.
    #[error("the protected header")]
    #[explain(id = "cose.protected")]
    Protected(#[source] CborError),
    /// The value is no `[bstr, map, ...]`, the protected header no map, or a header key no label
    /// (RFC 9052 §1.5).
    #[error("no COSE structure: {rule}")]
    #[explain(id = "cose.layout")]
    Layout {
        /// The rule.
        rule: &'static str,
    },
    /// A label in both buckets (RFC 9052 §3: "MUST NOT occur in both").
    #[error("the label {0:?} is in both the protected and the unprotected header")]
    #[explain(id = "cose.both_buckets")]
    BothBuckets(#[explain(skip)] Value),
    /// coset's refusal, a label twice in one bucket among them.
    #[error("coset refuses the structure")]
    #[explain(id = "cose.cose")]
    Cose(#[source] coset::CoseError),
}

/// RFC 9052 §3: no label in both the protected and the unprotected bucket. The protected bucket's
/// bytes are read with distinct keys. A key of either bucket that is no label is refused before any
/// two labels are compared. Labels compare by value (RFC 8949 §5.6.1): the protected ones are
/// sorted once, and each unprotected one is searched among them.
fn disjoint_buckets(structure: &Value) -> Result<(), CoseShape> {
    let Value::Array(items) = structure else {
        return Err(CoseShape::Layout { rule: "no array" });
    };
    let [Value::Bytes(protected), Value::Map(unprotected), ..] = items.as_slice() else {
        return Err(CoseShape::Layout {
            rule: "no protected bstr and unprotected map",
        });
    };
    let protected = match protected.as_slice() {
        [] => Vec::new(),
        bytes => match decode(bytes).map_err(CoseShape::Protected)? {
            Value::Map(pairs) => pairs,
            _ => {
                return Err(CoseShape::Layout {
                    rule: "a protected header that is no map",
                });
            }
        },
    };
    let mut labels = protected
        .iter()
        .map(|(key, _)| label(key))
        .collect::<Result<Vec<_>, _>>()?;
    unprotected
        .iter()
        .try_for_each(|(key, _)| label(key).map(drop))?;
    labels.sort_unstable_by(|a, b| compare(a, b));
    match unprotected
        .iter()
        .find(|(key, _)| labels.binary_search_by(|label| compare(label, key)).is_ok())
    {
        Some((key, _)) => Err(CoseShape::BothBuckets(key.clone())),
        None => Ok(()),
    }
}

/// A header key that is a label. RFC 9052 §1.5: "the presence a label that is neither a text
/// string nor an integer is an error".
fn label(key: &Value) -> Result<&Value, CoseShape> {
    match key {
        Value::Integer(_) | Value::Text(_) => Ok(key),
        _ => Err(CoseShape::Layout {
            rule: "a header key that is no int and no tstr",
        }),
    }
}

/// An untagged COSE_Sign1 (RFC 9052 §4.2), the form ISO/IEC 18013-5's `IssuerAuth` takes, read
/// from a value [`decode`] returned.
///
/// # Errors
///
/// A label sits in both buckets, the protected header is unreadable, or coset refuses it.
pub fn read_sign1(value: Value) -> Result<CoseSign1, CoseShape> {
    disjoint_buckets(&value)?;
    CoseSign1::from_cbor_value(value).map_err(CoseShape::Cose)
}

/// An untagged COSE_Encrypt (RFC 9052 §5.1), read from a value [`decode`] returned.
///
/// # Errors
///
/// A label sits in both buckets, the protected header is unreadable, or coset refuses it.
pub fn read_encrypt(value: Value) -> Result<CoseEncrypt, CoseShape> {
    disjoint_buckets(&value)?;
    CoseEncrypt::from_cbor_value(value).map_err(CoseShape::Cose)
}
