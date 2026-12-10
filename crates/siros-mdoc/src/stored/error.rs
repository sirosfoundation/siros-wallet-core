//! The refusals of reading and of disclosing, each with a stable code and its cause.

use std::fmt;

use base64::DecodeError;
use siros_explain::Explain;
use siros_openid4vp::cbor::CborError as Core;
use siros_openid4vp::cbor::cose::{Bucket, Label, LayoutRule, ParameterRule, Sign1Fault};

use super::names::{DigestId, ElementIdentifier, NameSpace};

/// Why a stored credential is no mdoc [`StoredMdoc::parse`](super::StoredMdoc::parse) reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("mso_mdoc: {}: {:?}", self.code(), self)]
pub enum MdocError {
    /// The text is not base64url without padding.
    #[explain(id = "stored.mdoc_error.encoding")]
    Encoding(#[source] DecodeError),
    /// The bytes are not one CBOR item the strict reader accepts.
    #[error("mso_mdoc: cbor: {0}")]
    #[explain(id = "stored.mdoc_error.cbor")]
    Cbor(#[source] CborError),
    /// The top level is no `IssuerSigned`, `Document` or one-document `DeviceResponse`.
    #[explain(id = "stored.mdoc_error.envelope")]
    Envelope(#[source] EnvelopeFault),
    /// `issuerAuth` is absent, no untagged `COSE_Sign1` the core reads, or without its payload.
    #[explain(id = "stored.mdoc_error.issuer_auth")]
    IssuerAuth(#[source] IssuerAuthFault),
    /// The protected header names no algorithm (label 1) as an `i64` integer.
    #[explain(id = "stored.mdoc_error.algorithm")]
    Algorithm(#[source] AlgorithmFault),
    /// The unprotected header has no `x5chain` (label 33) of DER certificates.
    #[explain(id = "stored.mdoc_error.x5chain")]
    X5chain(#[source] MemberFault),
    /// The payload is not `#6.24(bstr .cbor MobileSecurityObject)`.
    #[explain(id = "stored.mdoc_error.payload")]
    Payload(#[source] PayloadFault),
    /// The MSO has no `docType`, or the `Document` names another.
    #[explain(id = "stored.mdoc_error.doc_type")]
    DocType(#[source] DocTypeFault),
    /// `digestAlgorithm` is not `SHA-256`, `SHA-384` or `SHA-512`.
    #[explain(id = "stored.mdoc_error.digest_algorithm")]
    DigestAlgorithm(#[source] NameFault),
    /// `valueDigests` is no non-empty map from namespaces to non-empty maps from `digestID` to
    /// digests of the algorithm's length, each namespace and `digestID` once.
    #[explain(id = "stored.mdoc_error.value_digests")]
    ValueDigests(#[source] ValueDigestsFault),
    /// `deviceKeyInfo.deviceKey` is no P-256 `COSE_Key` with 32-byte coordinates.
    #[explain(id = "stored.mdoc_error.device_key")]
    DeviceKey(#[source] DeviceKeyFault),
    /// `keyAuthorizations` breaks its CDDL, repeats a name, or names a namespace both whole and
    /// by its elements.
    #[explain(id = "stored.mdoc_error.key_authorizations")]
    KeyAuthorizations(#[source] KeyAuthorizationsFault),
    /// `validityInfo` lacks `signed`, `validFrom` or `validUntil` as a 20-character `tdate`, or
    /// `validFrom` precedes `signed` or does not precede `validUntil`.
    #[explain(id = "stored.mdoc_error.validity")]
    Validity(#[source] ValidityFault),
    /// `nameSpaces` is no non-empty map from namespaces to non-empty arrays of
    /// `IssuerSignedItemBytes`, each namespace once.
    #[explain(id = "stored.mdoc_error.name_spaces")]
    NameSpaces(#[source] NameSpacesFault),
    /// An `IssuerSignedItem` is no map, keys a member by no text, or lacks `digestID`, `random`,
    /// `elementIdentifier` or `elementValue`.
    #[explain(id = "stored.mdoc_error.item")]
    Item(#[source] ItemFault),
    /// A namespace holds an element identifier twice.
    #[explain(id = "stored.mdoc_error.repeated_element")]
    RepeatedElement {
        /// The namespace.
        namespace: NameSpace,
        /// The element identifier.
        element: ElementIdentifier,
    },
    /// The digest of an `IssuerSignedItemBytes` is not the one `valueDigests` lists under its
    /// namespace and `digestID`.
    #[explain(id = "stored.mdoc_error.item_digest")]
    ItemDigest,
}

/// Why the top level is no envelope [`StoredMdoc::parse`](super::StoredMdoc::parse) reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum EnvelopeFault {
    /// `documents` holds this many documents, where one is read.
    #[error("`documents` holds {count} documents, where one is read")]
    #[explain(id = "stored.envelope_fault.documents")]
    Documents {
        /// The number of documents.
        count: usize,
    },
    /// The `Document` has no `issuerSigned`.
    #[error("the `Document` has no `issuerSigned`")]
    #[explain(id = "stored.envelope_fault.issuer_signed")]
    IssuerSigned,
    /// `IssuerSigned` is no map.
    #[error("`IssuerSigned` is no map")]
    #[explain(id = "stored.envelope_fault.not_map")]
    NotMap,
    /// `IssuerSigned` keys a member by no text. ISO/IEC 18013-5:2021 §8.3.2.1.2.2 keys each of
    /// its members by a `tstr`, and so does the second edition's DIS (§10.3.3).
    #[error("`IssuerSigned` keys a member by no text")]
    #[explain(id = "stored.envelope_fault.key")]
    Key,
}

/// Why `issuerAuth` is no `COSE_Sign1` with its payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum IssuerAuthFault {
    /// `IssuerSigned` has no `issuerAuth`.
    #[error("`IssuerSigned` has no `issuerAuth`")]
    #[explain(id = "stored.issuer_auth_fault.absent")]
    Absent,
    /// The core's COSE_Sign1 reading refuses it (`cose::read_sign1`).
    #[error("the core's COSE_Sign1 reading refuses it")]
    #[explain(id = "stored.issuer_auth_fault.cose")]
    Cose(#[source] CoseFault),
    /// The payload is nil. ISO/IEC 18013-5:2021 §9.1.2.4: "the payload shall be
    /// MobileSecurityObjectBytes".
    #[error("the payload is detached")]
    #[explain(id = "stored.issuer_auth_fault.detached")]
    Detached,
}

/// The rule of RFC 9052 or RFC 8152 a `COSE_Sign1` breaks: the core's [`Sign1Fault`], with its
/// CBOR cause as the stored reader names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum CoseFault {
    /// No `[protected: bstr, unprotected: map, payload: bstr / nil, signature: bstr]` (RFC 9052
    /// §4.2), or a counter signature of another layout (RFC 8152 §4.1). `rule` names the part.
    #[error("no COSE_Sign1: {rule}")]
    #[explain(id = "stored.cose_fault.layout")]
    Layout {
        /// The rule.
        rule: LayoutRule,
    },
    /// The protected bucket's bytes are no CBOR data item with distinct keys (RFC 9052 §3), or
    /// they nest past the bound of the COSE_Sign1.
    #[error("the protected bucket's bytes")]
    #[explain(id = "stored.cose_fault.protected")]
    Protected(#[source] CborError),
    /// A key of the bucket is no `int` or `tstr` (RFC 9052 §3).
    #[error("a key of the {bucket} bucket is no label")]
    #[explain(id = "stored.cose_fault.label")]
    Label {
        /// The bucket.
        bucket: Bucket,
    },
    /// A label in both buckets, which the wallet refuses on RFC 9052 §3's "SHOULD verify".
    #[error("the label {label} is in both the protected and the unprotected bucket")]
    #[explain(id = "stored.cose_fault.both_buckets")]
    BothBuckets {
        /// The label.
        label: Label,
    },
    /// A parameter breaks its rule of RFC 9052 §3.1's Table 3, or of RFC 8152 §3.1 for the
    /// counter signature. `rule` names it.
    #[error("the {bucket} bucket's parameter {label}: {rule}")]
    #[explain(id = "stored.cose_fault.parameter")]
    Parameter {
        /// The bucket.
        bucket: Bucket,
        /// The parameter's label.
        label: i64,
        /// The rule.
        rule: ParameterRule,
    },
    /// `crit` names a label that the protected bucket lacks (RFC 9052 §3.1).
    #[error("crit names the label {label}, which the protected bucket lacks")]
    #[explain(id = "stored.cose_fault.critical")]
    Critical {
        /// The label.
        label: Label,
    },
    /// IV (label 5) and Partial IV (label 6) in one layer (RFC 9052 §3.1).
    #[error("IV and Partial IV in one layer")]
    #[explain(id = "stored.cose_fault.iv_and_partial_iv")]
    IvAndPartialIv,
}

impl From<Sign1Fault> for CoseFault {
    fn from(fault: Sign1Fault) -> Self {
        match fault {
            Sign1Fault::Layout { rule } => Self::Layout { rule },
            Sign1Fault::Protected(e) => Self::Protected(e.into()),
            Sign1Fault::Label { bucket } => Self::Label { bucket },
            Sign1Fault::BothBuckets { label } => Self::BothBuckets { label },
            Sign1Fault::Parameter {
                bucket,
                label,
                rule,
            } => Self::Parameter {
                bucket,
                label,
                rule,
            },
            Sign1Fault::Critical { label } => Self::Critical { label },
            Sign1Fault::IvAndPartialIv => Self::IvAndPartialIv,
        }
    }
}

/// Why the protected header names no algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum AlgorithmFault {
    /// The protected header has no `alg` (label 1).
    #[error("the protected header has no label 1")]
    #[explain(id = "stored.algorithm_fault.absent")]
    Absent,
    /// The protected header's `alg` is a `tstr`, or an integer outside `i64`. ISO/IEC
    /// 18013-5:2021 §9.1.2.4's four algorithms are integers inside it.
    #[error("the protected header's label 1 is no integer inside i64")]
    #[explain(id = "stored.algorithm_fault.not_i64")]
    NotI64,
}

/// Why the payload is no MSO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum PayloadFault {
    /// The payload is not one CBOR item.
    #[error("the payload is not one CBOR item")]
    #[explain(id = "stored.payload_fault.cbor")]
    Cbor(#[source] CborError),
    /// It is not a byte string under tag 24.
    #[error("it is not a byte string under tag 24")]
    #[explain(id = "stored.payload_fault.not_tagged")]
    NotTagged,
    /// The tagged bytes are not one CBOR item.
    #[error("the tagged bytes are not one CBOR item")]
    #[explain(id = "stored.payload_fault.mso")]
    Mso(#[source] CborError),
}

/// Why the `docType` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum DocTypeFault {
    /// The MSO has no `docType` text.
    #[error("the MSO has no `docType` text")]
    #[explain(id = "stored.doc_type_fault.mso")]
    Mso,
    /// The `Document` has no `docType` text.
    #[error("the `Document` has no `docType` text")]
    #[explain(id = "stored.doc_type_fault.document")]
    Document,
    /// The `Document` names another `docType` than its MSO.
    #[error("the `Document` names another `docType` than its MSO")]
    #[explain(id = "stored.doc_type_fault.mismatch")]
    Mismatch,
}

/// Why a member names nothing this crate knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum NameFault {
    /// It is absent or not text.
    #[error("it is absent or not text")]
    #[explain(id = "stored.name_fault.member")]
    Member(#[source] MemberFault),
    /// It names none of the values this crate reads.
    #[error("it names none of the values this crate reads")]
    #[explain(id = "stored.name_fault.unknown")]
    Unknown,
}

/// Why `valueDigests` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum ValueDigestsFault {
    /// `valueDigests` is no non-empty map.
    #[error("`valueDigests` is no non-empty map")]
    #[explain(id = "stored.value_digests_fault.member")]
    Member(#[source] MemberFault),
    /// A namespace is not text.
    #[error("a namespace is not text")]
    #[explain(id = "stored.value_digests_fault.name_space")]
    NameSpace,
    /// The namespace's digests are no non-empty map.
    #[error("the digests of namespace `{namespace}` are no non-empty map")]
    #[explain(id = "stored.value_digests_fault.digests")]
    Digests {
        /// The namespace.
        namespace: NameSpace,
        /// The rule its digests break.
        #[source]
        cause: MemberFault,
    },
    /// A `digestID` of the namespace is not an unsigned integer.
    #[error("a `digestID` of namespace `{namespace}` is not an unsigned integer")]
    #[explain(id = "stored.value_digests_fault.digest_id")]
    DigestId {
        /// The namespace.
        namespace: NameSpace,
    },
    /// The digest under this `digestID` is not a byte string.
    #[error(
        "the digest under `digestID` {digest_id} of namespace `{namespace}` is not a byte string"
    )]
    #[explain(id = "stored.value_digests_fault.digest")]
    Digest {
        /// The namespace.
        namespace: NameSpace,
        /// The `digestID`.
        digest_id: DigestId,
    },
    /// The digest under this `digestID` has this many bytes, another length than the
    /// algorithm's.
    #[error(
        "the digest under `digestID` {digest_id} of namespace `{namespace}` has {length} bytes, another length than the algorithm's"
    )]
    #[explain(id = "stored.value_digests_fault.digest_length")]
    DigestLength {
        /// The namespace.
        namespace: NameSpace,
        /// The `digestID`.
        digest_id: DigestId,
        /// The number of the digest's bytes.
        length: usize,
    },
}

/// Why `deviceKeyInfo.deviceKey` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum DeviceKeyFault {
    /// The MSO has no `deviceKeyInfo`.
    #[error("the MSO has no `deviceKeyInfo`")]
    #[explain(id = "stored.device_key_fault.info")]
    Info,
    /// `deviceKeyInfo` has no `deviceKey`.
    #[error("`deviceKeyInfo` has no `deviceKey`")]
    #[explain(id = "stored.device_key_fault.absent")]
    Absent,
    /// `kty` (label 1) is not the curve's: 2, EC2, or 1, OKP. A key of `kty` 7, AKP, names no
    /// curve (RFC 9964 §8.1.2).
    #[error("`kty` (label 1) is not the curve's")]
    #[explain(id = "stored.device_key_fault.key_type")]
    KeyType,
    /// `crv` (label -1) names no curve of ISO/IEC 18013-5 Table 22.
    #[error("`crv` (label -1) names no curve of Table 22")]
    #[explain(id = "stored.device_key_fault.curve")]
    Curve,
    /// The key's `x` (label -2) is no byte string of its curve's size, or an EC2 key's `y`
    /// (label -3) is neither one nor a boolean (RFC 9053 §7.1.1, §7.2).
    #[error(
        "the key's `x` (label -2) is no byte string of its curve's size, or its `y` (label -3) neither one nor a boolean"
    )]
    #[explain(id = "stored.device_key_fault.coordinate")]
    Coordinate,
    /// `alg` (label 3) is a signature algorithm the curve does not make (RFC 9052 §7.1; RFC 9053
    /// §2.1, §2.2, §7.1; RFC 9864 §2). An AKP key's `alg` is absent or no ML-DSA parameter set
    /// (RFC 9964 §8.1.1).
    #[error("`alg` (label 3) is a signature algorithm the key does not make")]
    #[explain(id = "stored.device_key_fault.algorithm")]
    Algorithm,
    /// An AKP key's `pub` (label -1) is no byte string of its parameter set's size (RFC 9964 §5,
    /// §8.1.3).
    #[error("an AKP key's `pub` (label -1) is no byte string of its parameter set's size")]
    #[explain(id = "stored.device_key_fault.public")]
    Public,
    /// The key's CBOR does not encode, or an encoded key does not decode (RFC 8949).
    #[error("the key's CBOR does not encode or decode")]
    #[explain(id = "stored.device_key_fault.encoding")]
    Encoding,
}

/// Why a list of names in `keyAuthorizations` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum NamesFault {
    /// It is no non-empty array.
    #[error("it is no non-empty array")]
    #[explain(id = "stored.names_fault.member")]
    Member(#[source] MemberFault),
    /// A name is not text.
    #[error("a name is not text")]
    #[explain(id = "stored.names_fault.not_text")]
    NotText,
    /// It holds this name twice.
    #[error("it holds the name {name:?} twice")]
    #[explain(id = "stored.names_fault.repeated")]
    Repeated {
        /// The name.
        name: String,
    },
}

/// Why `keyAuthorizations` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum KeyAuthorizationsFault {
    /// It is not a map.
    #[error("it is not a map")]
    #[explain(id = "stored.key_authorizations_fault.not_map")]
    NotMap,
    /// `nameSpaces`.
    #[error("`nameSpaces`")]
    #[explain(id = "stored.key_authorizations_fault.name_spaces")]
    NameSpaces(#[source] NamesFault),
    /// `dataElements` is no non-empty map.
    #[error("`dataElements` is no non-empty map")]
    #[explain(id = "stored.key_authorizations_fault.data_elements")]
    DataElements(#[source] MemberFault),
    /// A namespace of `dataElements` is not text.
    #[error("a namespace of `dataElements` is not text")]
    #[explain(id = "stored.key_authorizations_fault.name_space")]
    NameSpace,
    /// The element identifiers of this namespace.
    #[error("the element identifiers of namespace `{namespace}`")]
    #[explain(id = "stored.key_authorizations_fault.elements")]
    Elements {
        /// The namespace.
        namespace: NameSpace,
        /// The rule its element identifiers break.
        #[source]
        cause: NamesFault,
    },
    /// This namespace is in `nameSpaces` and in `dataElements`.
    #[error("namespace `{namespace}` is in `nameSpaces` and in `dataElements`")]
    #[explain(id = "stored.key_authorizations_fault.overlap")]
    Overlap {
        /// The namespace.
        namespace: NameSpace,
    },
}

/// A time of `validityInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidityTime {
    /// `signed`.
    Signed,
    /// `validFrom`.
    ValidFrom,
    /// `validUntil`.
    ValidUntil,
}

impl ValidityTime {
    /// The member's name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::ValidFrom => "validFrom",
            Self::ValidUntil => "validUntil",
        }
    }
}

/// The member's name.
impl fmt::Display for ValidityTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why `validityInfo` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum ValidityFault {
    /// The MSO has no `validityInfo`.
    #[error("the MSO has no `validityInfo`")]
    #[explain(id = "stored.validity_fault.absent")]
    Absent,
    /// This time is absent or no 20-character `tdate`.
    #[error("`{time}` is absent or no 20-character `tdate`")]
    #[explain(id = "stored.validity_fault.time")]
    Time {
        /// The time.
        time: ValidityTime,
    },
    /// `validFrom` precedes `signed`, or does not precede `validUntil`.
    #[error("`validFrom` precedes `signed`, or does not precede `validUntil`")]
    #[explain(id = "stored.validity_fault.order")]
    Order,
}

/// Why `nameSpaces` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum NameSpacesFault {
    /// `nameSpaces` is no non-empty map.
    #[error("`nameSpaces` is no non-empty map")]
    #[explain(id = "stored.name_spaces_fault.member")]
    Member(#[source] MemberFault),
    /// A namespace is not text.
    #[error("a namespace is not text")]
    #[explain(id = "stored.name_spaces_fault.name_space")]
    NameSpace,
    /// The namespace's items are no non-empty array.
    #[error("the items of namespace `{namespace}` are no non-empty array")]
    #[explain(id = "stored.name_spaces_fault.items")]
    Items {
        /// The namespace.
        namespace: NameSpace,
        /// The rule its items break.
        #[source]
        cause: MemberFault,
    },
    /// An item of the namespace is no byte string under tag 24.
    #[error("an item of namespace `{namespace}` is no byte string under tag 24")]
    #[explain(id = "stored.name_spaces_fault.not_tagged")]
    NotTagged {
        /// The namespace.
        namespace: NameSpace,
    },
}

/// A member of `IssuerSignedItem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemMember {
    /// `digestID`, an unsigned integer.
    DigestId,
    /// `random`, a byte string.
    Random,
    /// `elementIdentifier`, text.
    ElementIdentifier,
    /// `elementValue`.
    ElementValue,
}

/// Why an `IssuerSignedItem` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum ItemFault {
    /// The tagged bytes are not one CBOR item.
    #[error("the tagged bytes are not one CBOR item")]
    #[explain(id = "stored.item_fault.cbor")]
    Cbor(#[source] CborError),
    /// This member is absent or of another CBOR type.
    #[error("`{member}` is absent or of another CBOR type")]
    #[explain(id = "stored.item_fault.member")]
    Member {
        /// The member.
        member: ItemMember,
    },
    /// The tagged bytes hold no map.
    #[error("the tagged bytes hold no map")]
    #[explain(id = "stored.item_fault.not_map")]
    NotMap,
    /// The item keys a member by no text. ISO/IEC 18013-5:2021 §8.3.2.1.2.2 keys each of its
    /// members by a `tstr`, and so does the second edition's DIS (§10.3.3).
    #[error("the item keys a member by no text")]
    #[explain(id = "stored.item_fault.key")]
    Key,
}

impl ItemMember {
    /// The member's name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::DigestId => "digestID",
            Self::Random => "random",
            Self::ElementIdentifier => "elementIdentifier",
            Self::ElementValue => "elementValue",
        }
    }
}

/// The member's name.
impl fmt::Display for ItemMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl MdocError {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Encoding(_) => "encoding",
            Self::Cbor(_) => "cbor",
            Self::Envelope(_) => "envelope",
            Self::IssuerAuth(_) => "issuer_auth",
            Self::Algorithm(_) => "algorithm",
            Self::X5chain(_) => "x5chain",
            Self::Payload(_) => "payload",
            Self::DocType(_) => "doc_type",
            Self::DigestAlgorithm(_) => "digest_algorithm",
            Self::ValueDigests(_) => "value_digests",
            Self::DeviceKey(_) => "device_key",
            Self::KeyAuthorizations(_) => "key_authorizations",
            Self::Validity(_) => "validity",
            Self::NameSpaces(_) => "name_spaces",
            Self::Item(_) => "item",
            Self::RepeatedElement { .. } => "repeated_element",
            Self::ItemDigest => "item_digest",
        }
    }
}

super::position!(
    /// The position of an entry in an array member.
    pub ArrayIndex
);

/// What breaks the rule of a member of a decoded CBOR map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum MemberFault {
    /// The member is absent.
    #[error("the member is absent")]
    #[explain(id = "stored.member_fault.absent")]
    Absent,
    /// The member has another type than its rule gives it.
    #[error("the member has another type than its rule gives it")]
    #[explain(id = "stored.member_fault.wrong_type")]
    WrongType,
    /// The member is an empty string, array or map.
    #[error("the member is an empty string, array or map")]
    #[explain(id = "stored.member_fault.empty")]
    Empty,
    /// The array entry at this position breaks the rule of the entries.
    #[error("the array entry at position {position} breaks the rule of the entries")]
    #[explain(id = "stored.member_fault.entry")]
    Entry {
        /// The entry's position.
        position: ArrayIndex,
    },
}

/// Why bytes are no CBOR data item the core reads (RFC 8949): the kind of the core's
/// [`CborError`](siros_openid4vp::cbor::CborError).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum CborError {
    /// The bytes end inside the data item.
    #[error("the bytes end inside the data item")]
    #[explain(id = "stored.cbor_error.truncated")]
    Truncated,
    /// A head that is not well-formed, or a value the reading refuses.
    #[error("a head that is not well-formed")]
    #[explain(id = "stored.cbor_error.malformed")]
    Malformed,
    /// A text string that is no UTF-8.
    #[error("a text string that is no UTF-8")]
    #[explain(id = "stored.cbor_error.utf8")]
    Utf8,
    /// Nesting deeper than the reading admits.
    #[error("nesting deeper than the reading admits")]
    #[explain(id = "stored.cbor_error.depth")]
    Depth,
    /// Bytes after the data item.
    #[error("bytes after the data item")]
    #[explain(id = "stored.cbor_error.trailing")]
    Trailing,
    /// A map holds one key twice.
    #[error("a map holds one key twice")]
    #[explain(id = "stored.cbor_error.repeated_key")]
    RepeatedKey,
    /// An input longer than the core's [`MAX_INPUT`](siros_openid4vp::cbor::MAX_INPUT).
    #[error("an input longer than the reading admits")]
    #[explain(id = "stored.cbor_error.too_long")]
    TooLong,
}

impl From<Core> for CborError {
    fn from(error: Core) -> Self {
        match error {
            Core::Truncated => Self::Truncated,
            Core::Utf8 { .. } => Self::Utf8,
            Core::Depth { .. } => Self::Depth,
            Core::Trailing { .. } => Self::Trailing,
            Core::RepeatedKey { .. } => Self::RepeatedKey,
            Core::TooLong => Self::TooLong,
            Core::Malformed { .. }
            | Core::Indefinite { .. }
            | Core::Simple { .. }
            | Core::Encode { .. }
            | Core::IntegerRange { .. }
            | Core::DoubleRange { .. }
            | Core::Key { .. }
            | Core::Object { .. }
            | Core::Unknown { .. } => Self::Malformed,
        }
    }
}
