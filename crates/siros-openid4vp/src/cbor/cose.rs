//! COSE as the wallet reads it.
//!
//! - [`read_sign1`] reads a COSE_Sign1 by the rules of RFC 9052 §3, §3.1 and §4.2, and coset writes
//!   its Sig_structure (§4.4).
//! - [`read_encrypt`] reads a COSE_Encrypt through coset, which also refuses a label twice in one
//!   header bucket.
//!
//! RFC 9052 §3 states: "Applications SHOULD verify that the same label does not occur in both the
//! protected and unprotected header parameters." Both readers refuse such a label, by the
//! wallet's choice. Plug-ins' phase-2 code builds and reads COSE through the re-exported coset.

use std::fmt;

pub use coset;

use coset::iana::{self, EnumI64 as _};
use coset::{AsCborValue, CoseEncrypt, ProtectedHeader, SignatureContext, sig_structure_data};
use siros_explain::Explain;

use super::{CborError, Value, compare, decode, decode_inside};

/// Why a value is no COSE_Encrypt the wallet reads.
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
    /// A label in both buckets, which the wallet refuses on RFC 9052 §3's "SHOULD verify".
    #[error("the label {0:?} is in both the protected and the unprotected header")]
    #[explain(id = "cose.both_buckets")]
    BothBuckets(#[explain(skip)] Value),
    /// coset's refusal, a label twice in one bucket among them.
    #[error("coset refuses the structure")]
    #[explain(id = "cose.cose")]
    Cose(#[source] coset::CoseError),
}

/// A header parameter's label (RFC 9052 §3: `label = int / tstr`). An integer label takes CBOR's
/// whole range, -2^64 to 2^64 - 1.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Label {
    /// An integer label.
    Int(i128),
    /// A text label.
    Text(String),
}

impl Label {
    /// The label a map key writes; `None` for a key of another type.
    fn of(key: &Value) -> Option<Self> {
        match key {
            Value::Integer(integer) => Some(Self::Int(i128::from(*integer))),
            Value::Text(text) => Some(Self::Text(text.clone())),
            _ => None,
        }
    }

    /// The number of an integer label inside `i64`. Table 3 and RFC 8152 §3.1 give rules to such
    /// labels alone.
    fn ruled(&self) -> Option<i64> {
        match self {
            Self::Int(number) => i64::try_from(*number).ok(),
            Self::Text(_) => None,
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(label) => write!(f, "{label}"),
            Self::Text(label) => write!(f, "{label:?}"),
        }
    }
}

/// One of a COSE structure's two header buckets (RFC 9052 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bucket {
    /// The protected bucket, a byte string of a serialized map.
    Protected,
    /// The unprotected bucket, a map.
    Unprotected,
}

impl fmt::Display for Bucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Protected => "protected",
            Self::Unprotected => "unprotected",
        })
    }
}

/// The part of RFC 9052 §4.2's `COSE_Sign1 = [protected: bstr, unprotected: map, payload: bstr /
/// nil, signature: bstr]`, or of RFC 8152 §4.1's `COSE_Signature = [protected: bstr, unprotected:
/// map, signature: bstr]`, that breaks its layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LayoutRule {
    /// The value is no array of four items. A tagged COSE_Sign1 is none.
    Sign1,
    /// The protected bucket is no `bstr`.
    ProtectedBucket,
    /// The protected bucket's bytes hold no map (RFC 9052 §3: `bstr .cbor header_map / bstr .size
    /// 0`).
    ProtectedMap,
    /// The unprotected bucket is no map.
    UnprotectedBucket,
    /// The payload is no `bstr` and no nil.
    Payload,
    /// The signature is no `bstr`.
    Signature,
    /// A counter signature is no array.
    CounterSignature,
    /// A counter signature is no `[bstr, map, bstr]`.
    CounterSignatureParts,
}

impl fmt::Display for LayoutRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sign1 => "no array of four",
            Self::ProtectedBucket => "a protected bucket that is no bstr",
            Self::ProtectedMap => "a protected bucket that holds no map",
            Self::UnprotectedBucket => "an unprotected bucket that is no map",
            Self::Payload => "a payload that is no bstr and no nil",
            Self::Signature => "a signature that is no bstr",
            Self::CounterSignature => "a counter signature that is no array",
            Self::CounterSignatureParts => "a counter signature that is no [bstr, map, bstr]",
        })
    }
}

/// The rule of RFC 9052 §3.1's Table 3, or of RFC 8152 §3.1 for the counter signature, that a
/// parameter breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParameterRule {
    /// `alg` is no int of the COSE Algorithms registry or of its private range, and no tstr.
    Algorithm,
    /// `crit` sits in the unprotected bucket. §3.1: it "MUST be placed in the
    /// protected-header-parameters bucket".
    CritBucket,
    /// `crit` is no non-empty array. §3.1: "The array MUST have at least one value in it."
    CritArray,
    /// A `crit` label lies outside the COSE Header Parameters registry: no tstr, no negative int
    /// and no int the registry assigns.
    CritLabel,
    /// `content type` is an int outside the CoAP Content-Formats registry.
    ContentFormat,
    /// `content type` is a tstr of another form than `type/subtype`, or with whitespace at an end.
    MediaType,
    /// `content type` is no tstr and no int.
    ContentType,
    /// `kid`, `IV` or `Partial IV` is no `bstr`.
    Bstr,
    /// `counter signature` is no array.
    CounterSignatureArray,
    /// `counter signature` is no COSE_Signature and no non-empty array of them.
    CounterSignatures,
}

impl fmt::Display for ParameterRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Algorithm => {
                "no int of the COSE Algorithms registry or its private range, and no tstr"
            }
            Self::CritBucket => "crit in the unprotected bucket",
            Self::CritArray => "no non-empty array of labels",
            Self::CritLabel => "a label outside the COSE Header Parameters registry",
            Self::ContentFormat => "an int outside the CoAP Content-Formats registry",
            Self::MediaType => "a tstr of another form than type/subtype",
            Self::ContentType => "no tstr and no uint",
            Self::Bstr => "no bstr",
            Self::CounterSignatureArray => "no array",
            Self::CounterSignatures => "no COSE_Signature and no non-empty array of them",
        })
    }
}

/// Why a value is no COSE_Sign1 the wallet reads.
#[derive(Debug, thiserror::Error, Explain)]
pub enum Sign1Fault {
    /// The value, or a counter signature in it, breaks its layout. The rule names the part.
    #[error("no COSE_Sign1: {rule}")]
    #[explain(id = "cose.sign1.layout")]
    Layout {
        /// The rule.
        rule: LayoutRule,
    },
    /// The protected bucket's bytes are no CBOR data item with distinct keys, or they nest past
    /// the bound that the COSE_Sign1 and each protected bucket inside it share.
    #[error("the protected bucket's bytes")]
    #[explain(id = "cose.sign1.protected")]
    Protected(#[source] CborError),
    /// A key of the bucket is no `int` or `tstr` (RFC 9052 §3: `label = int / tstr`).
    #[error("a key of the {bucket} bucket is no label")]
    #[explain(id = "cose.sign1.label")]
    Label {
        /// The bucket.
        bucket: Bucket,
    },
    /// A label in both buckets, which the wallet refuses on RFC 9052 §3's "SHOULD verify".
    #[error("the label {label} is in both the protected and the unprotected bucket")]
    #[explain(id = "cose.sign1.both_buckets")]
    BothBuckets {
        /// The label.
        label: Label,
    },
    /// A parameter of RFC 9052 §3.1's Table 3, or RFC 8152 §3.1's counter signature, breaks its
    /// rule.
    #[error("the {bucket} bucket's parameter {label}: {rule}")]
    #[explain(id = "cose.sign1.parameter")]
    Parameter {
        /// The bucket.
        bucket: Bucket,
        /// The parameter's label.
        label: i64,
        /// The rule.
        rule: ParameterRule,
    },
    /// `crit` names a label that the protected bucket lacks. RFC 9052 §3.1: "this is a fatal
    /// error in processing the message".
    #[error("crit names the label {label}, which the protected bucket lacks")]
    #[explain(id = "cose.sign1.critical")]
    Critical {
        /// The label.
        label: Label,
    },
    /// IV (label 5) and Partial IV (label 6) in one layer. RFC 9052 §3.1: they "MUST NOT both be
    /// present in the same security layer".
    #[error("IV and Partial IV in one layer")]
    #[explain(id = "cose.sign1.iv_and_partial_iv")]
    IvAndPartialIv,
}

/// The label of `alg` (RFC 9052 §3.1).
const ALG: i64 = 1;
/// The label of `crit`.
const CRIT: i64 = 2;
/// The label of `content type`.
const CONTENT_TYPE: i64 = 3;
/// The label of `kid`.
const KID: i64 = 4;
/// The label of `IV`.
const IV: i64 = 5;
/// The label of `Partial IV`.
const PARTIAL_IV: i64 = 6;
/// The label of `counter signature` (RFC 8152 §3.1).
const COUNTER_SIGNATURE: i64 = 7;
/// The COSE Algorithms registry keeps the integers below this one for private use (RFC 8152
/// §16.4).
const PRIVATE_BELOW: i128 = -65536;
/// The depth of a COSE_Sign1's parts: its array holds them.
const PARTS: usize = 1;

/// One header bucket's parameters, sorted by label.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Header(Vec<(Label, Value)>);

impl Header {
    /// The parameters, sorted by label.
    #[must_use]
    pub fn parameters(&self) -> &[(Label, Value)] {
        &self.0
    }

    /// The value of the integer label `label`.
    #[must_use]
    pub fn get(&self, label: i64) -> Option<&Value> {
        self.find(&Label::Int(i128::from(label)))
    }

    fn find(&self, label: &Label) -> Option<&Value> {
        let at = self.0.binary_search_by(|(key, _)| key.cmp(label)).ok()?;
        self.0.get(at).map(|(_, value)| value)
    }

    /// The bucket `pairs` write, `depth` levels deep: each key a label, each parameter of Table 3
    /// of the type and value its rule admits. `pairs` hold each key once, as [`decode`] reads a
    /// map.
    fn read(bucket: Bucket, pairs: Vec<(Value, Value)>, depth: usize) -> Result<Self, Sign1Fault> {
        let mut parameters = Vec::with_capacity(pairs.len());
        for (key, value) in pairs {
            let label = Label::of(&key).ok_or(Sign1Fault::Label { bucket })?;
            parameter(bucket, &label, &value, depth + 1)?;
            parameters.push((label, value));
        }
        parameters.sort_by(|(a, _), (b, _)| a.cmp(b));
        Ok(Self(parameters))
    }

    /// The protected bucket a byte string `depth` levels deep holds: none for no bytes, else one
    /// serialized map. Its levels count on from the byte string's, so each protected bucket of a
    /// counter signature nests within the COSE_Sign1's one bound (RFC 8949 §10).
    fn read_protected(bytes: &[u8], depth: usize) -> Result<Self, Sign1Fault> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let Value::Map(pairs) = decode_inside(bytes, depth).map_err(Sign1Fault::Protected)? else {
            return Err(Sign1Fault::Layout {
                rule: LayoutRule::ProtectedMap,
            });
        };
        let header = Self::read(Bucket::Protected, pairs, depth)?;
        header.critical()?;
        Ok(header)
    }

    /// RFC 9052 §3.1: "If the 'crit' value list includes a label for which the header parameter
    /// is not in the protected-header-parameters bucket, this is a fatal error".
    fn critical(&self) -> Result<(), Sign1Fault> {
        let Some(Value::Array(labels)) = self.get(CRIT) else {
            return Ok(());
        };
        labels.iter().try_for_each(|label| match Label::of(label) {
            Some(label) if self.find(&label).is_some() => Ok(()),
            Some(label) => Err(Sign1Fault::Critical { label }),
            None => Err(Sign1Fault::Parameter {
                bucket: Bucket::Protected,
                label: CRIT,
                rule: ParameterRule::CritLabel,
            }),
        })
    }
}

/// An `alg`: an int of the COSE Algorithms registry or of its private range, or a tstr.
fn algorithm(value: &Value) -> bool {
    match value {
        Value::Integer(integer) => {
            let number = i128::from(*integer);
            number < PRIVATE_BELOW
                || i64::try_from(number).is_ok_and(|alg| iana::Algorithm::from_i64(alg).is_some())
        }
        Value::Text(_) => true,
        _ => false,
    }
}

/// A label of the COSE Header Parameters registry, Table 3's registry for `crit`. RFC 8152 §16.2
/// delegates the labels -1 to -65536 to the COSE Header Algorithm Parameters registry, and keeps
/// those below for private use. So each negative int and each tstr is one, and an int from 0 is
/// one when the registry assigns it.
fn critical_label(label: &Value) -> bool {
    match label {
        Value::Integer(integer) => {
            let number = i128::from(*integer);
            number < 0
                || i64::try_from(number)
                    .is_ok_and(|label| iana::HeaderParameter::from_i64(label).is_some())
        }
        Value::Text(_) => true,
        _ => false,
    }
}

/// Table 3's rule for the parameter `label`, and RFC 8152 §3.1's for the counter signature. The
/// value sits `depth` levels deep.
fn parameter(bucket: Bucket, label: &Label, value: &Value, depth: usize) -> Result<(), Sign1Fault> {
    let Some(label) = label.ruled() else {
        return Ok(());
    };
    let refused = |rule| {
        Err(Sign1Fault::Parameter {
            bucket,
            label,
            rule,
        })
    };
    match (label, value) {
        (ALG, value) if algorithm(value) => Ok(()),
        (ALG, _) => refused(ParameterRule::Algorithm),
        (CRIT, _) if bucket == Bucket::Unprotected => refused(ParameterRule::CritBucket),
        (CRIT, Value::Array(labels)) if labels.is_empty() => refused(ParameterRule::CritArray),
        (CRIT, Value::Array(labels)) if labels.iter().all(critical_label) => Ok(()),
        (CRIT, Value::Array(_)) => refused(ParameterRule::CritLabel),
        (CRIT, _) => refused(ParameterRule::CritArray),
        (CONTENT_TYPE, Value::Integer(format)) => {
            let format = i64::try_from(i128::from(*format)).ok();
            if format.and_then(iana::CoapContentFormat::from_i64).is_some() {
                Ok(())
            } else {
                refused(ParameterRule::ContentFormat)
            }
        }
        // RFC 9052 §3.1: "<type-name>/<subtype-name>"; "Leading and trailing whitespace is not
        // permitted."
        (CONTENT_TYPE, Value::Text(text)) => {
            if !text.is_empty() && text.trim() == text && text.matches('/').count() == 1 {
                Ok(())
            } else {
                refused(ParameterRule::MediaType)
            }
        }
        (CONTENT_TYPE, _) => refused(ParameterRule::ContentType),
        (KID | IV | PARTIAL_IV, Value::Bytes(_)) => Ok(()),
        (KID | IV | PARTIAL_IV, _) => refused(ParameterRule::Bstr),
        (COUNTER_SIGNATURE, Value::Array(signatures)) => match signatures.first() {
            Some(Value::Bytes(_)) => counter_signature(value, depth),
            Some(Value::Array(_)) => signatures
                .iter()
                .try_for_each(|signature| counter_signature(signature, depth + 1)),
            _ => refused(ParameterRule::CounterSignatures),
        },
        (COUNTER_SIGNATURE, _) => refused(ParameterRule::CounterSignatureArray),
        _ => Ok(()),
    }
}

/// RFC 8152 §4.1's `COSE_Signature = [protected: bstr, unprotected: map, signature: bstr]`,
/// `depth` levels deep, its buckets read by the rules of a COSE_Sign1's. The unprotected bucket
/// is read where the value holds it.
fn counter_signature(value: &Value, depth: usize) -> Result<(), Sign1Fault> {
    let Value::Array(parts) = value else {
        return Err(Sign1Fault::Layout {
            rule: LayoutRule::CounterSignature,
        });
    };
    let [
        Value::Bytes(protected),
        Value::Map(unprotected),
        Value::Bytes(_),
    ] = parts.as_slice()
    else {
        return Err(Sign1Fault::Layout {
            rule: LayoutRule::CounterSignatureParts,
        });
    };
    let protected = Header::read_protected(protected, depth + 1)?;
    for (key, value) in unprotected {
        let label = Label::of(key).ok_or(Sign1Fault::Label {
            bucket: Bucket::Unprotected,
        })?;
        parameter(Bucket::Unprotected, &label, value, depth + 2)?;
    }
    let unprotected_holds = |label: i64| {
        unprotected.iter().any(|(key, _)| {
            matches!(key, Value::Integer(integer) if i128::from(*integer) == i128::from(label))
        })
    };
    one_iv(|label| protected.get(label).is_some() || unprotected_holds(label))
}

/// RFC 9052 §3.1: IV and Partial IV are not both in the layer, whose buckets `holds` searches.
fn one_iv(holds: impl Fn(i64) -> bool) -> Result<(), Sign1Fault> {
    if holds(IV) && holds(PARTIAL_IV) {
        Err(Sign1Fault::IvAndPartialIv)
    } else {
        Ok(())
    }
}

/// A COSE_Sign1 (RFC 9052 §4.2): its protected bucket's bytes as written and their reading, its
/// unprotected bucket, its payload and its signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Sign1 {
    protected_bytes: Vec<u8>,
    protected: Header,
    unprotected: Header,
    payload: Option<Vec<u8>>,
    signature: Vec<u8>,
}

impl Sign1 {
    /// The protected bucket.
    #[must_use]
    pub fn protected(&self) -> &Header {
        &self.protected
    }

    /// The unprotected bucket.
    #[must_use]
    pub fn unprotected(&self) -> &Header {
        &self.unprotected
    }

    /// The payload; `None` for a detached one (nil).
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// The signature.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// RFC 9052 §4.4's `Sig_structure = ["Signature1", body_protected, external_aad, payload]`.
    /// It holds the protected bucket's bytes as written, under §9's definite lengths and
    /// shortest heads.
    #[must_use]
    pub fn sig_structure(&self, external_aad: &[u8], payload: &[u8]) -> Vec<u8> {
        let body = ProtectedHeader {
            original_data: Some(self.protected_bytes.clone()),
            header: coset::Header::default(),
        };
        sig_structure_data(
            SignatureContext::CoseSign1,
            body,
            None,
            external_aad,
            payload,
        )
    }
}

/// An untagged COSE_Sign1 (RFC 9052 §4.2), the form ISO/IEC 18013-5's `IssuerAuth` takes, read
/// from a value [`decode`] returned. It also refuses a label in both buckets.
///
/// The rules are coset 0.4.2's, with these changes:
///
/// - `kid`, `IV` and `Partial IV` may be empty, as RFC 9052 §3.1's Table 3 types them `bstr`.
/// - An integer label or value may lie outside `i64`, as RFC 8949 §3.1's major types 0 and 1
///   admit.
/// - IV and Partial IV stay apart across the layer's two buckets, as §3.1 states. coset checks
///   one bucket.
/// - `crit` sits in the protected bucket, and so does each label it names (§3.1). A `crit` label
///   may lie in the range RFC 8152 §16.2 delegates, -1 to -65536.
/// - The value and the protected buckets of its counter signatures nest within one bound of
///   [`decode`]'s levels (RFC 8949 §10).
///
/// # Errors
///
/// [`Sign1Fault`]: the first rule the value breaks.
pub fn read_sign1(value: Value) -> Result<Sign1, Sign1Fault> {
    let layout = |rule| Err(Sign1Fault::Layout { rule });
    let Value::Array(items) = value else {
        return layout(LayoutRule::Sign1);
    };
    let Ok([protected, unprotected, payload, signature]) = <[Value; 4]>::try_from(items) else {
        return layout(LayoutRule::Sign1);
    };
    let Value::Bytes(protected_bytes) = protected else {
        return layout(LayoutRule::ProtectedBucket);
    };
    let Value::Map(unprotected) = unprotected else {
        return layout(LayoutRule::UnprotectedBucket);
    };
    let payload = match payload {
        Value::Bytes(payload) => Some(payload),
        Value::Null => None,
        _ => return layout(LayoutRule::Payload),
    };
    let Value::Bytes(signature) = signature else {
        return layout(LayoutRule::Signature);
    };
    let protected = Header::read_protected(&protected_bytes, PARTS)?;
    let unprotected = Header::read(Bucket::Unprotected, unprotected, PARTS)?;
    if let Some((label, _)) = unprotected
        .parameters()
        .iter()
        .find(|(label, _)| protected.find(label).is_some())
    {
        return Err(Sign1Fault::BothBuckets {
            label: label.clone(),
        });
    }
    one_iv(|label| protected.get(label).is_some() || unprotected.get(label).is_some())?;
    Ok(Sign1 {
        protected_bytes,
        protected,
        unprotected,
        payload,
        signature,
    })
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

/// An untagged COSE_Encrypt (RFC 9052 §5.1), read from a value [`decode`] returned.
///
/// # Errors
///
/// A label sits in both buckets, the protected header is unreadable, or coset refuses it.
pub fn read_encrypt(value: Value) -> Result<CoseEncrypt, CoseShape> {
    disjoint_buckets(&value)?;
    CoseEncrypt::from_cbor_value(value).map_err(CoseShape::Cose)
}
