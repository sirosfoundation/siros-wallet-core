//! The mdoc form flow: the machinery that reads an ISO/IEC 18013-5 attestation in the
//! rulebook's form — the doctype, the issuer's COSE algorithm and signature, the MSO's
//! digest algorithm, the namespace, and one signed element per claim of the rulebook's
//! table. The review's finding holds: the claims table IS the rulebook's attestation
//! section (correct as config); the reading machinery is the pattern's.
//!
//! The [`ClaimSpec`] table is the rulebook's: which elements the namespace holds, in which
//! form their values read, and how a fault becomes the rulebook's form error — for nym_auth,
//! the very [`FormError`](crate::mdoc::FormError)s the reference's `read_mdoc` produces.

use crate::date::{Date, DateTime};
use crate::key::{EcCurve, EcKey, PublicKey};
use crate::signature::{Signature, SignatureAlgorithm, SignatureLength};
use siros_mdoc::stored::{
    CoseAlgorithm, DigestAlgorithm, ElementIdentifier, IssuerSignedItem, SigStructure,
    StoredMdoc as Mdoc,
};
use siros_openid4vp::cbor::Value;

use crate::curve::{CircuitCurves, Curve};
use crate::mdoc::{CommitmentFault, ElementFault, FullDateFault};

use super::systems::has_circuit;
use super::Rulebook;

/// The mdoc's own fields beside the claims: the parts every mdoc form shares, read once for
/// the flows that need them — the device binding, the validity, the statement's issuer, the
/// seed's commitment and the prover's `IssuerSigned`.
#[derive(Clone)]
pub struct MdocParts {
    /// The `IssuerSigned` structure, as issued.
    pub issuer_signed: Vec<u8>,
    /// The COSE `Sig_structure` the issuer signed.
    pub sig_structure: SigStructure,
    /// The issuer's ES256 signature.
    pub issuer_signature: Signature,
    /// `deviceKeyInfo.deviceKey`.
    pub device_key: PublicKey,
    /// `validityInfo.validFrom`.
    pub valid_from: DateTime,
    /// `validityInfo.validUntil`.
    pub valid_until: DateTime,
}

/// Shows the device key and the validity: the issuer-signed bytes carry the claims, which
/// are undisclosable.
impl core::fmt::Debug for MdocParts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MdocParts")
            .field("device_key", &self.device_key)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

/// An element and the bytes its digest covers.
#[derive(Clone)]
pub struct SignedElement<T> {
    /// The element's value.
    pub value: T,
    /// `IssuerSignedItemBytes`: the tag-24 item, as issued.
    pub bytes: Vec<u8>,
}

/// Shows nothing: the claims are undisclosable (R-G6).
impl<T> core::fmt::Debug for SignedElement<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedElement").finish_non_exhaustive()
    }
}

/// One read claim: its value in the form its row declares.
#[derive(Clone)]
pub enum Claim {
    /// A `full-date = #6.1004(tstr)` (RFC 8943).
    Date(SignedElement<Date>),
    /// A 32-byte commitment.
    Commitment(SignedElement<[u8; 32]>),
}

/// Shows nothing: the claims are undisclosable (R-G6).
impl core::fmt::Debug for Claim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Claim").finish_non_exhaustive()
    }
}

/// The rulebook's claims, read: one cell per row of its table, in its order. A required
/// row's cell is never empty when the read succeeded.
#[derive(Clone)]
pub struct Claims(Vec<Option<Claim>>);

/// Shows nothing: the claims are undisclosable (R-G6).
impl core::fmt::Debug for Claims {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Claims").finish_non_exhaustive()
    }
}

impl Claims {
    /// The `full-date` claim at the table position `position`.
    #[must_use]
    pub fn date(&self, position: usize) -> Option<&SignedElement<Date>> {
        match self.0.get(position) {
            Some(Some(Claim::Date(element))) => Some(element),
            _ => None,
        }
    }

    /// The commitment claim at the table position `position`.
    #[must_use]
    pub fn commitment(&self, position: usize) -> Option<&SignedElement<[u8; 32]>> {
        match self.0.get(position) {
            Some(Some(Claim::Commitment(element))) => Some(element),
            _ => None,
        }
    }
}

/// One row of the rulebook's claims table: the element identifier, the form its value
/// reads, and the closure that maps the claim's fault to the rulebook's form error.
#[derive(Clone, Copy)]
pub struct ClaimSpec<E> {
    /// The element identifier.
    pub identifier: &'static str,
    /// The value's form: the parser the pattern runs, and the fault's mapping.
    pub form: ClaimForm<E>,
}

/// The form of a claim's value — the standard pattern's two — and how the claim's faults
/// become the rulebook's form error.
#[derive(Clone, Copy)]
pub enum ClaimForm<E> {
    /// A `full-date = #6.1004(tstr)` (RFC 8943). The claim is required: absent is a fault.
    FullDate(fn(ElementFault<FullDateFault>) -> E),
    /// A 32-byte commitment. The claim is required: absent is a fault.
    Commitment(fn(ElementFault<CommitmentFault>) -> E),
    /// A 32-byte commitment the issuer may leave out: only a malformed value is a fault.
    OptionalCommitment(fn(CommitmentFault) -> E),
}

/// A rule of the mdoc form that a credential breaks. The rulebook maps the fault to its own
/// form error ([`Rulebook::form_error_of`]); the per-claim faults map through the claim's
/// row ([`ClaimForm`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormFault {
    /// The issuer signs with another algorithm than the form takes.
    Algorithm(CoseAlgorithm),
    /// The issuer's signature is no ES256 signature.
    Signature(SignatureLength),
    /// The device key signs with another algorithm than the circuits take, or with none.
    DeviceAlgorithm(Option<siros_mdoc::stored::SignatureAlgorithm>),
    /// The device key is not on P-256.
    DeviceKey,
    /// `validFrom` or `validUntil` lies outside the instants this crate's dates hold.
    Validity,
    /// The MSO's digest algorithm is another than the form takes.
    DigestAlgorithm(DigestAlgorithm),
    /// The form's namespace is missing.
    NameSpace,
    /// The namespace holds an element outside the rulebook's claims.
    Element(ElementIdentifier),
}

/// Whether a stored credential is an attestation of the rulebook's form.
pub enum Reading<R: Rulebook + ?Sized> {
    /// It is: the mdoc's parts, its read claims, and the rulebook's typed attestation —
    /// the instance the witness chain and the prover's job carry.
    Form(Box<Read<R>>),
    /// It is an mdoc of another `docType`.
    OtherDocType,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Reading<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Form(read) => f.debug_tuple("Form").field(read).finish(),
            Self::OtherDocType => f.debug_tuple("OtherDocType").finish(),
        }
    }
}

/// An attestation read in the rulebook's form.
pub struct Read<R: Rulebook + ?Sized> {
    parts: MdocParts,
    claims: Claims,
    attestation: R::Attestation,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Read<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Read")
            .field("parts", &self.parts)
            .field("claims", &self.claims)
            .field("attestation", &self.attestation)
            .finish()
    }
}

impl<R: Rulebook + ?Sized> Read<R> {
    /// The mdoc's parts.
    #[must_use]
    pub fn parts(&self) -> &MdocParts {
        &self.parts
    }

    /// The read claims, by the table's positions.
    #[must_use]
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The rulebook's typed attestation.
    #[must_use]
    pub fn attestation(&self) -> &R::Attestation {
        &self.attestation
    }
}

/// Reads an mdoc `siros-mdoc` parsed, in the rulebook's form.
///
/// # Errors
///
/// [`Rulebook::FormError`]: what puts the mdoc out of the rulebook's form — for nym_auth,
/// the [`FormError`](crate::mdoc::FormError) the reference's `read_mdoc` gives.
pub fn read_mdoc<R: Rulebook + ?Sized>(mdoc: &Mdoc) -> Result<Reading<R>, R::FormError> {
    if *mdoc.doc_type() != R::DOCTYPE {
        return Ok(Reading::OtherDocType);
    }
    let auth = mdoc.issuer_auth();
    let fault = R::form_error_of;
    // The MSO holds a P-256 device key: siros-mdoc reads no other.
    let curves = Curve::of_cose_algorithm(auth.algorithm().value()).map(|issuer| CircuitCurves {
        issuer,
        device: Curve::P256,
    });
    if !curves.is_some_and(has_circuit::<R>) {
        return Err(fault(FormFault::Algorithm(auth.algorithm())));
    }
    let issuer_signature = Signature::parse(SignatureAlgorithm::Es256, auth.signature().as_bytes())
        .map_err(|e| fault(FormFault::Signature(e)))?;
    let mso = mdoc.mso();
    // The circuits verify an ES256 device signature: a P-256 device key.
    match mso.device_key().algorithm() {
        Some(siros_mdoc::stored::SignatureAlgorithm::Es256) => {}
        other => return Err(fault(FormFault::DeviceAlgorithm(other))),
    }
    let device_point = mso
        .device_key()
        .p256()
        .ok_or_else(|| fault(FormFault::DeviceKey))?;
    let device_key = EcKey::from_sec1(EcCurve::P256, &device_point.sec1())
        .map_err(|_| fault(FormFault::DeviceKey))?;
    let instant = |time: siros_mdoc::stored::UnixTime| {
        DateTime::from_unix(time.seconds()).ok_or_else(|| fault(FormFault::Validity))
    };
    if mso.digest_algorithm() != R::DIGEST_ALGORITHM {
        return Err(fault(FormFault::DigestAlgorithm(mso.digest_algorithm())));
    }
    let name_space = mdoc
        .name_spaces()
        .iter()
        .find(|n| *n.name() == R::DOCTYPE)
        .ok_or_else(|| fault(FormFault::NameSpace))?;
    let claims = read_claims::<R>(name_space.items())?;
    let parts = MdocParts {
        issuer_signed: mdoc.issuer_signed().to_vec(),
        sig_structure: auth.sig_structure().clone(),
        issuer_signature,
        device_key: PublicKey::from(device_key),
        valid_from: instant(mso.validity().valid_from())?,
        valid_until: instant(mso.validity().valid_until())?,
    };
    let attestation = R::attestation_of(&parts, &claims)?;
    Ok(Reading::Form(Box::new(Read {
        parts,
        claims,
        attestation,
    })))
}

/// The namespace's items, read per the rulebook's claims table: one cell per row, in the
/// table's order, each with its value and the bytes its digest covers.
fn read_claims<R: Rulebook + ?Sized>(items: &[IssuerSignedItem]) -> Result<Claims, R::FormError> {
    let table = R::CLAIMS;
    let mut cells: Vec<Option<Claim>> = vec![None; table.len()];
    for item in items {
        let bytes = item.bytes().to_vec();
        let row = table
            .iter()
            .enumerate()
            .find(|(_, claim)| claim.identifier == item.identifier().as_str());
        let Some((position, claim)) = row else {
            return Err(R::form_error_of(FormFault::Element(
                item.identifier().clone(),
            )));
        };
        let claim = match claim.form {
            ClaimForm::FullDate(fault) => Claim::Date(SignedElement {
                value: full_date(item.value()).map_err(|f| fault(ElementFault::Form(f)))?,
                bytes,
            }),
            ClaimForm::Commitment(fault) => Claim::Commitment(SignedElement {
                value: commitment(item.value()).map_err(|f| fault(ElementFault::Form(f)))?,
                bytes,
            }),
            ClaimForm::OptionalCommitment(fault) => Claim::Commitment(SignedElement {
                value: commitment(item.value()).map_err(fault)?,
                bytes,
            }),
        };
        // The position is the table's own; `get_mut` is total here.
        if let Some(slot) = cells.get_mut(position) {
            *slot = Some(claim);
        }
    }
    // The required rows, in the table's order: the namespace must hold each one.
    for (slot, claim) in cells.iter_mut().zip(table.iter()) {
        if slot.is_none() {
            match claim.form {
                ClaimForm::FullDate(fault) => return Err(fault(ElementFault::Absent)),
                ClaimForm::Commitment(fault) => return Err(fault(ElementFault::Absent)),
                ClaimForm::OptionalCommitment(_) => {}
            }
        }
    }
    Ok(Claims(cells))
}

/// `full-date = #6.1004(tstr)` (RFC 8943).
fn full_date(value: &Value) -> Result<Date, FullDateFault> {
    let Value::Tag(1004, text) = value else {
        return Err(FullDateFault::Tag);
    };
    let Value::Text(text) = text.as_ref() else {
        return Err(FullDateFault::NotText);
    };
    Date::parse(text).ok_or(FullDateFault::Date)
}

/// A 32-byte string.
fn commitment(value: &Value) -> Result<[u8; 32], CommitmentFault> {
    let Value::Bytes(value) = value else {
        return Err(CommitmentFault::NotBytes);
    };
    <[u8; 32]>::try_from(value.as_slice()).map_err(|_| CommitmentFault::Length(value.len()))
}
