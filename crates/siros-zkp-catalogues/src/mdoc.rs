//! The nym_auth form of an ISO/IEC 18013-5 attestation (nym_auth catalogue, "Attestation" and
//! "ISO/IEC 18013-5 encoding"), read from a stored credential.

use std::fmt;

use crate::date::{Date, DateTime};
use crate::key::{EcCurve, EcKey, PublicKey};
use crate::signature::{Signature, SignatureAlgorithm, SignatureLength};
use siros_mdoc::stored::{
    CoseAlgorithm, DigestAlgorithm, ElementIdentifier, IssuerSignedItem, SigStructure, StoredMdoc,
    UnixTime,
};
use siros_openid4vp::cbor::Value;

use crate::catalogue::MDOC_DOCTYPE;
use crate::curve::{CircuitCurves, Curve};
use crate::system::NymAuthSystem;

/// Why an element of the nym_auth namespace is refused: `F` is why its value has another form
/// than the catalogue gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ElementFault<F> {
    /// The namespace lacks it.
    #[error("the namespace lacks it")]
    Absent,
    /// Its value has another form.
    #[error("its value has another form")]
    Form(#[source] F),
}

/// Why a value is no `full-date = #6.1004(tstr)` (RFC 8943).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum FullDateFault {
    /// The value is not under tag 1004.
    #[error("the value is not under tag 1004")]
    Tag,
    /// The tagged value is not a text string.
    #[error("the tagged value is not a text string")]
    NotText,
    /// The text is no RFC 3339 `full-date`.
    #[error("the text is no RFC 3339 `full-date`")]
    Date,
}

/// Why a value is no 32-byte commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum CommitmentFault {
    /// The value is not a byte string.
    #[error("the value is not a byte string")]
    NotBytes,
    /// The byte string has this many bytes.
    #[error("the byte string has {0} bytes")]
    Length(usize),
}

/// Why an mdoc is out of the nym_auth form.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("nym_auth mdoc: {}", self.code())]
pub enum FormError {
    /// The issuer signs with this algorithm, and no system has a circuit for its curve with
    /// the device key's.
    Algorithm(CoseAlgorithm),
    /// The issuer's signature is no ES256 signature.
    Signature(#[source] SignatureLength),
    /// The device key signs with this algorithm, or with none, where the circuits take ES256
    /// (P-256).
    DeviceAlgorithm(Option<siros_mdoc::stored::SignatureAlgorithm>),
    /// `digestAlgorithm` is this algorithm, where the form takes `SHA-256`.
    DigestAlgorithm(DigestAlgorithm),
    /// The device key is not on P-256.
    DeviceKey,
    /// The nym_auth namespace is missing.
    NameSpace,
    /// The namespace holds this element, other than `birth_date`, `ssc` and `psc`.
    Element(ElementIdentifier),
    /// `psc` is not a 32-byte string.
    Psc(#[source] CommitmentFault),
    /// `birth_date` is missing or not a tag-1004 `full-date`.
    BirthDate(#[source] ElementFault<FullDateFault>),
    /// `ssc` is missing or not a 32-byte string.
    Ssc(#[source] ElementFault<CommitmentFault>),
    /// A validity time of the MSO lies outside the years 0000 to 9999.
    Validity,
}

impl FormError {
    /// A stable identifier: the rule of the nym_auth form.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Algorithm(_) => "issuer_algorithm",
            Self::Signature(_) => "issuer_signature_length",
            Self::DeviceAlgorithm(_) => "device_key_algorithm",
            Self::DigestAlgorithm(_) => "nym_auth_digest_algorithm",
            Self::DeviceKey => "device_key_curve",
            Self::NameSpace => "nym_auth_name_space",
            Self::Element(_) | Self::Psc(_) => "nym_auth_element",
            Self::BirthDate(_) => "birth_date",
            Self::Ssc(_) => "ssc",
            Self::Validity => "validity",
        }
    }
}

/// A salted commitment of the nym_auth namespace: `ssc` or `psc`, 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Commitment([u8; 32]);

impl Commitment {
    /// The commitment's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A signed data element and the bytes its digest covers.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedElement<T> {
    value: T,
    bytes: Vec<u8>,
}

impl<T> SignedElement<T> {
    /// The element's value.
    #[must_use]
    pub fn value(&self) -> &T {
        &self.value
    }

    /// `IssuerSignedItemBytes`: the tag-24 item, as issued.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A nym_auth attestation in the ISO/IEC 18013-5 form.
#[derive(Clone, PartialEq, Eq)]
pub struct NymAuthMdoc {
    issuer_signed: Vec<u8>,
    sig_structure: SigStructure,
    issuer_signature: Signature,
    device_key: PublicKey,
    valid_from: DateTime,
    valid_until: DateTime,
    birth_date: SignedElement<Date>,
    ssc: SignedElement<Commitment>,
    psc: Option<SignedElement<Commitment>>,
}

impl NymAuthMdoc {
    /// The additive instance seam of the standard pattern (#198): the rulebook config's
    /// assembly closure builds the typed attestation from the pattern's read parts. Pure
    /// field assembly — the pattern's reading ran every check this type's own reader runs.
    #[allow(clippy::too_many_arguments)] // the attestation's own member set; the assembly seam takes what the type holds
    pub(crate) fn from_parts(
        issuer_signed: Vec<u8>,
        sig_structure: SigStructure,
        issuer_signature: Signature,
        device_key: PublicKey,
        valid_from: DateTime,
        valid_until: DateTime,
        birth_date: (Date, Vec<u8>),
        ssc: ([u8; 32], Vec<u8>),
        psc: Option<([u8; 32], Vec<u8>)>,
    ) -> Self {
        Self {
            issuer_signed,
            sig_structure,
            issuer_signature,
            device_key,
            valid_from,
            valid_until,
            birth_date: SignedElement {
                value: birth_date.0,
                bytes: birth_date.1,
            },
            ssc: SignedElement {
                value: Commitment(ssc.0),
                bytes: ssc.1,
            },
            psc: psc.map(|(value, bytes)| SignedElement {
                value: Commitment(value),
                bytes,
            }),
        }
    }

    /// The `IssuerSigned` structure, as issued.
    #[must_use]
    pub fn issuer_signed(&self) -> &[u8] {
        &self.issuer_signed
    }

    /// The COSE `Sig_structure` the issuer signed.
    #[must_use]
    pub fn sig_structure(&self) -> &SigStructure {
        &self.sig_structure
    }

    /// The issuer's ES256 signature.
    #[must_use]
    pub fn issuer_signature(&self) -> &Signature {
        &self.issuer_signature
    }

    /// `deviceKeyInfo.deviceKey`.
    #[must_use]
    pub fn device_key(&self) -> &PublicKey {
        &self.device_key
    }

    /// `validityInfo.validFrom`.
    #[must_use]
    pub fn valid_from(&self) -> DateTime {
        self.valid_from
    }

    /// `validityInfo.validUntil`.
    #[must_use]
    pub fn valid_until(&self) -> DateTime {
        self.valid_until
    }

    /// `birth_date`.
    #[must_use]
    pub fn birth_date(&self) -> &SignedElement<Date> {
        &self.birth_date
    }

    /// `ssc`.
    #[must_use]
    pub fn ssc(&self) -> &SignedElement<Commitment> {
        &self.ssc
    }

    /// `psc`, when issued.
    #[must_use]
    pub fn psc(&self) -> Option<&SignedElement<Commitment>> {
        self.psc.as_ref()
    }
}

/// Shows nothing: `birth_date`, `ssc` and `psc` are undisclosable.
impl<T> fmt::Debug for SignedElement<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedElement").finish_non_exhaustive()
    }
}

/// Shows nothing: the commitments are undisclosable.
impl fmt::Debug for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commitment").finish_non_exhaustive()
    }
}

/// Shows the device key and the validity: the elements are undisclosable.
impl fmt::Debug for NymAuthMdoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NymAuthMdoc")
            .field("device_key", &self.device_key)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// Whether a stored credential is a nym_auth mdoc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// It is.
    NymAuth(Box<NymAuthMdoc>),
    /// It is an mdoc of another `docType`.
    OtherDocType,
}

/// Reads an mdoc `siros-mdoc` parsed.
///
/// # Errors
///
/// [`FormError`]: what puts the mdoc out of the nym_auth form.
pub fn read_mdoc(mdoc: &StoredMdoc) -> Result<Reading, FormError> {
    if *mdoc.doc_type() != MDOC_DOCTYPE {
        return Ok(Reading::OtherDocType);
    }
    let auth = mdoc.issuer_auth();
    // The MSO holds a P-256 device key: siros-mdoc reads no other.
    let curves = Curve::of_cose_algorithm(auth.algorithm().value()).map(|issuer| CircuitCurves {
        issuer,
        device: Curve::P256,
    });
    if !curves.is_some_and(NymAuthSystem::any_has_circuit) {
        return Err(FormError::Algorithm(auth.algorithm()));
    }
    let issuer_signature = Signature::parse(SignatureAlgorithm::Es256, auth.signature().as_bytes())
        .map_err(FormError::Signature)?;
    let mso = mdoc.mso();
    // The circuits verify an ES256 device signature: a P-256 device key.
    match mso.device_key().algorithm() {
        Some(siros_mdoc::stored::SignatureAlgorithm::Es256) => {}
        other => return Err(FormError::DeviceAlgorithm(other)),
    }
    if mso.digest_algorithm() != DigestAlgorithm::Sha256 {
        return Err(FormError::DigestAlgorithm(mso.digest_algorithm()));
    }
    let name_space = mdoc
        .name_spaces()
        .iter()
        .find(|n| *n.name() == MDOC_DOCTYPE)
        .ok_or(FormError::NameSpace)?;
    let elements = read_elements(name_space.items())?;
    Ok(Reading::NymAuth(Box::new(NymAuthMdoc {
        issuer_signed: mdoc.issuer_signed().to_vec(),
        sig_structure: auth.sig_structure().clone(),
        issuer_signature,
        device_key: PublicKey::from(
            EcKey::from_sec1(
                EcCurve::P256,
                &mso.device_key().p256().ok_or(FormError::DeviceKey)?.sec1(),
            )
            .map_err(|_| FormError::DeviceKey)?,
        ),
        valid_from: instant(mso.validity().valid_from())?,
        valid_until: instant(mso.validity().valid_until())?,
        birth_date: elements
            .birth_date
            .ok_or(FormError::BirthDate(ElementFault::Absent))?,
        ssc: elements.ssc.ok_or(FormError::Ssc(ElementFault::Absent))?,
        psc: elements.psc,
    })))
}

#[derive(Default)]
struct Elements {
    birth_date: Option<SignedElement<Date>>,
    ssc: Option<SignedElement<Commitment>>,
    psc: Option<SignedElement<Commitment>>,
}

/// The nym_auth namespace: `birth_date`, `ssc` and an optional `psc`. The mdoc holds each
/// element identifier once.
fn read_elements(items: &[IssuerSignedItem]) -> Result<Elements, FormError> {
    let mut elements = Elements::default();
    for item in items {
        let bytes = item.bytes().to_vec();
        match item.identifier().as_str() {
            "birth_date" => {
                let value = full_date(item.value())
                    .map_err(|fault| FormError::BirthDate(ElementFault::Form(fault)))?;
                elements.birth_date = Some(SignedElement { value, bytes });
            }
            "ssc" => {
                let value = commitment(item.value())
                    .map(Commitment)
                    .map_err(|fault| FormError::Ssc(ElementFault::Form(fault)))?;
                elements.ssc = Some(SignedElement { value, bytes });
            }
            "psc" => {
                let value = commitment(item.value())
                    .map(Commitment)
                    .map_err(FormError::Psc)?;
                elements.psc = Some(SignedElement { value, bytes });
            }
            _ => return Err(FormError::Element(item.identifier().clone())),
        }
    }
    Ok(elements)
}

/// `full-date = #6.1004(tstr)` (RFC 8943).
pub(crate) fn full_date(value: &Value) -> Result<Date, FullDateFault> {
    let Value::Tag(1004, text) = value else {
        return Err(FullDateFault::Tag);
    };
    let Value::Text(text) = text.as_ref() else {
        return Err(FullDateFault::NotText);
    };
    Date::parse(text).ok_or(FullDateFault::Date)
}

/// A 32-byte string.
pub(crate) fn commitment(value: &Value) -> Result<[u8; 32], CommitmentFault> {
    let Value::Bytes(value) = value else {
        return Err(CommitmentFault::NotBytes);
    };
    <[u8; 32]>::try_from(value.as_slice()).map_err(|_| CommitmentFault::Length(value.len()))
}

/// The MSO's validity time `time` as a [`DateTime`].
fn instant(time: UnixTime) -> Result<DateTime, FormError> {
    DateTime::from_unix(time.seconds()).ok_or(FormError::Validity)
}
