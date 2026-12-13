//! The witness-chain flow: a credential tested at a proof time (the form, the issuer
//! signature under the Document Signer's P-256 key, the validity), its Document Signer
//! admitted for the query, and the delivered seed that opens its commitment — the third and
//! fourth phases of the standard pattern (witness → seed).
//!
//! The flow mirrors the reference's `TestedAttestation::of`, `UsableAttestation::new` and
//! `OpenedSeed::open` over the rulebook's claims table; the rulebook's typed attestation —
//! the instance the prover's job carries — is assembled by its [`Rulebook::attestation_of`]
//! closure.

use std::fmt;

use siros_codec::date::DateTime;
use siros_mdoc::{signature_verifies, Mdoc};
use siros_trust::AdmittedIssuer;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::attestation::{DocumentSigner, DocumentSignerError, SecretSeed};
use crate::outcome::CredentialCode;
use crate::verifier_id::sha256;

use super::grammar::Query;
use super::mdoc_form::{self, Claims, MdocParts, Read, Reading};
use super::Rulebook;

/// A credential that reads in the rulebook's form: its parts, its claims, its Document
/// Signer and the rulebook's typed attestation.
pub struct Tested<R: Rulebook + ?Sized> {
    read: Read<R>,
    signer: DocumentSigner,
    proof_time: DateTime,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Tested<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tested")
            .field("read", &self.read)
            .field("signer", &self.signer)
            .field("proof_time", &self.proof_time)
            .finish()
    }
}

/// Why an mdoc is no tested attestation of the rulebook at the proof time.
#[derive(thiserror::Error)]
#[error("{}", self.code())]
pub enum Unusable<R: Rulebook + ?Sized> {
    /// An mdoc of another `docType`: it does not match the query.
    OtherDocType,
    /// The credential cannot be read in the rulebook's form, or its Document Signer is
    /// none. `credential_form`.
    Unreadable(#[source] Unreadable<R>),
    /// The credential reads and fails the tests: their codes, in the order
    /// `issuer_signature`, `validity`. It holds at least one.
    Fails {
        /// The codes of the failed tests.
        codes: Vec<CredentialCode>,
    },
}

/// The credential that failed its tests, with their codes.
impl<R: Rulebook + ?Sized> core::fmt::Debug for Unusable<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OtherDocType => f.debug_tuple("OtherDocType").finish(),
            Self::Unreadable(unreadable) => f.debug_tuple("Unreadable").field(unreadable).finish(),
            Self::Fails { codes } => f.debug_tuple("Fails").field(codes).finish(),
        }
    }
}

/// Why a credential cannot be read: the rulebook's form, or the Document Signer.
#[derive(thiserror::Error)]
#[error("the credential cannot be read in the rulebook's form")]
pub enum Unreadable<R: Rulebook + ?Sized> {
    /// The mdoc is out of the rulebook's form.
    Form(#[source] R::FormError),
    /// The Document Signer's certificate or its key.
    Signer(#[source] DocumentSignerError),
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Unreadable<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Form(e) => f.debug_tuple("Form").field(e).finish(),
            Self::Signer(e) => f.debug_tuple("Signer").field(e).finish(),
        }
    }
}

impl<R: Rulebook + ?Sized> Unusable<R> {
    /// The codes of the failed tests: empty for another `docType`, `credential_form` for
    /// an unreadable credential.
    #[must_use]
    pub fn codes(&self) -> &[CredentialCode] {
        match self {
            Self::OtherDocType => &[],
            Self::Unreadable(_) => &[CredentialCode::CredentialForm],
            Self::Fails { codes } => codes,
        }
    }

    /// A stable identifier: `other_doc_type`, `credential_form`, or `credential` for the
    /// failed tests.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::OtherDocType => "other_doc_type",
            Self::Unreadable(_) => CredentialCode::CredentialForm.code(),
            Self::Fails { .. } => "credential",
        }
    }
}

impl<R: Rulebook + ?Sized> Tested<R> {
    /// Tests `mdoc` at `proof_time`: the rulebook's form, the issuer signature under the
    /// Document Signer's key, and the validity.
    ///
    /// # Errors
    ///
    /// [`Unusable`]: another `docType`, a credential out of the rulebook's form, or the
    /// failed tests.
    pub fn of(mdoc: &Mdoc, proof_time: DateTime) -> Result<Self, Unusable<R>> {
        let document_signer = mdoc.issuer_auth().x5chain().first();
        let read = match mdoc_form::read_mdoc::<R>(mdoc) {
            Ok(Reading::Form(read)) => *read,
            Ok(Reading::OtherDocType) => return Err(Unusable::OtherDocType),
            Err(e) => return Err(Unusable::Unreadable(Unreadable::Form(e))),
        };
        let signer = DocumentSigner::parse(document_signer)
            .map_err(|e| Unusable::Unreadable(Unreadable::Signer(e)))?;
        let signed = signature_verifies(
            &signer.public_key(),
            read.parts().sig_structure.as_bytes(),
            &read.parts().issuer_signature,
        );
        let valid = read.parts().valid_from <= proof_time && proof_time < read.parts().valid_until;
        let codes: Vec<CredentialCode> = [
            (signed, CredentialCode::IssuerSignature),
            (valid, CredentialCode::Validity),
        ]
        .into_iter()
        .filter(|(passed, _)| !passed)
        .map(|(_, code)| code)
        .collect();
        let tested = Self {
            read,
            signer,
            proof_time,
        };
        if codes.is_empty() {
            Ok(tested)
        } else {
            Err(Unusable::Fails { codes })
        }
    }

    /// The credential's parts.
    #[must_use]
    pub fn parts(&self) -> &MdocParts {
        self.read.parts()
    }

    /// The read claims.
    #[must_use]
    pub fn claims(&self) -> &Claims {
        self.read.claims()
    }

    /// The rulebook's typed attestation.
    #[must_use]
    pub fn attestation(&self) -> &R::Attestation {
        self.read.attestation()
    }

    /// The Document Signer.
    #[must_use]
    pub fn signer(&self) -> &DocumentSigner {
        &self.signer
    }

    /// The proof time the credential passes the tests at.
    #[must_use]
    pub fn proof_time(&self) -> DateTime {
        self.proof_time
    }
}

/// Why an admitted issuer does not make a tested attestation usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum OtherIssuer {
    /// The admission names another certificate than the attestation's Document Signer.
    Certificate,
    /// The admission is for the authorities of another query: another `id`, or other
    /// `trusted_authorities`.
    Query,
}

impl OtherIssuer {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Certificate => "admission_other_certificate",
            Self::Query => "admission_other_query",
        }
    }
}

/// A tested attestation whose Document Signer the query's `trusted_authorities` admit
/// (N3, TR3). Proving requires it.
pub struct Usable<R: Rulebook + ?Sized> {
    tested: Tested<R>,
    issuer: AdmittedIssuer,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Usable<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Usable")
            .field("tested", &self.tested)
            .field("issuer", &self.issuer)
            .finish()
    }
}

impl<R: Rulebook + ?Sized> Usable<R> {
    /// `tested`, usable for `query` because `issuer` admits its Document Signer.
    ///
    /// # Errors
    ///
    /// [`OtherIssuer`]: `issuer` names another certificate than `tested`'s Document Signer,
    /// or other authorities than those of `query`.
    pub fn new(
        tested: Tested<R>,
        issuer: AdmittedIssuer,
        query: &Query<R>,
    ) -> Result<Self, OtherIssuer> {
        if issuer.leaf() != Some(tested.signer().certificate()) {
            return Err(OtherIssuer::Certificate);
        }
        if !issuer
            .authorities()
            .are_those_of(query.query().credential_query())
        {
            return Err(OtherIssuer::Query);
        }
        Ok(Self { tested, issuer })
    }

    /// The tested attestation.
    #[must_use]
    pub fn tested(&self) -> &Tested<R> {
        &self.tested
    }

    /// The admission of the Document Signer.
    #[must_use]
    pub fn issuer(&self) -> &AdmittedIssuer {
        &self.issuer
    }
}

/// `SHA-256(secret_seed)` is not the credential's seed commitment: `seed_mismatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub struct SeedMismatch;

impl SeedMismatch {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        "seed_mismatch"
    }
}

/// The 16-byte `secret_seed` an issuer delivered with a credential (privatedata, Section
/// 5A), opened again for each use. It is zeroed on drop.
pub struct Opened(Zeroizing<[u8; 16]>);

impl Opened {
    /// The seed that opens the seed commitment of `attestation`, at the rulebook's
    /// [`Rulebook::SEED_CLAIM`] row of its claims table.
    ///
    /// # Errors
    ///
    /// [`SeedMismatch`] when `SHA-256(secret_seed)` is not the commitment.
    pub fn open<R: Rulebook + ?Sized>(
        attestation: &Usable<R>,
        secret_seed: &SecretSeed,
    ) -> Result<Self, SeedMismatch> {
        let commitment = attestation
            .tested()
            .claims()
            .commitment(R::SEED_CLAIM)
            .map(|element| element.value);
        match commitment {
            Some(commitment)
                if bool::from(
                    sha256(secret_seed.as_bytes())
                        .as_slice()
                        .ct_eq(commitment.as_slice()),
                ) =>
            {
                Ok(Self(Zeroizing::new(*secret_seed.as_bytes())))
            }
            _ => Err(SeedMismatch),
        }
    }

    /// The 16-byte `secret_seed`.
    #[must_use]
    pub fn secret_seed(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Shows nothing: the seed is a delivered secret.
impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened").finish_non_exhaustive()
    }
}
