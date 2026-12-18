//! The Wallet's tests of a credential (system rulebooks, Section 7, step 1), with the codes of
//! Section 9 (N3). [`TestedAttestation`] is the credential that passes them at a proof time;
//! [`UsableAttestation`] adds the admission of its Document Signer for one query; [`OpenedSeed`]
//! is a delivered `secret_seed` that opens its `ssc` (privatedata, Section 5A.2).
//!
//! These modules — with [`crate::presenter`] and [`crate::verify`] — are the **native
//! plugin** of the rulebook [`registry`](crate::registry): the `native nym_auth` entry, a
//! rulebook implemented in Rust over the primitives (#198, the operator's design
//! directive). The registry's native arm composes them; the standard pattern
//! ([`crate::pattern`], the default entry) composes the same flow from the config.

use std::fmt;

use crate::date::DateTime;
use crate::key::{EcCurve, EcKey, PointError, PublicKey};
use crate::signature::verifies;
use siros_mdoc::stored::StoredMdoc;
use siros_trust::{AdmittedIssuer, Certificate, CertificateError};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::catalogue::NymAuthQuery;
use crate::catalogue::MDOC_DOCTYPE;
use crate::curve::Curve;
use crate::date::Date;
use crate::layout::{Attested, DecoyFault, DecoyMdoc, ItemFault, ItemMdoc, Layout, V07_NAMESPACE};
use crate::mdoc::{self, FormError, Reading};
use crate::outcome::CredentialCode;
use crate::pattern::receipt;
use crate::rulebook::NymAuthRulebook;
use crate::system::NymAuthSystem;
use crate::verifier_id::{aes128, aes128_decrypt, halves};

/// A Document Signer certificate with the key the issuer signs with, on an issuer curve a
/// circuit of the catalog is built for: the first of an mdoc's `x5chain`, or the
/// `issuer_key_set` of a presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentSigner {
    certificate: Certificate,
    key: EcKey,
}

/// Why a certificate's key is no issuer key in the systems' form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum KeyError {
    /// The key is on no curve a system has a circuit for as the issuer's: it is not
    /// `id-ecPublicKey`, or its curve is no issuer curve of the catalog.
    #[error("the key is on no issuer curve a system has a circuit for")]
    NoCircuit,
    /// The key is not an uncompressed point.
    #[error("the key is not an uncompressed point")]
    Point(#[source] PointError),
}

/// Why bytes are no Document Signer certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum DocumentSignerError {
    /// The certificate does not parse.
    Certificate(#[source] CertificateError),
    /// Its key.
    Key(#[source] KeyError),
}

impl DocumentSignerError {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Certificate(e) => e.code(),
            Self::Key(KeyError::NoCircuit) => "certificate_key_algorithm",
            Self::Key(KeyError::Point(_)) => "certificate_key_point",
        }
    }
}

impl DocumentSigner {
    /// The Document Signer of the DER certificate `der`, whose key is an uncompressed point on
    /// an issuer curve of the catalog's circuits.
    ///
    /// # Errors
    ///
    /// [`DocumentSignerError`]: the certificate or its key.
    pub fn parse(der: &[u8]) -> Result<Self, DocumentSignerError> {
        let certificate = Certificate::parse(der).map_err(DocumentSignerError::Certificate)?;
        let no_circuit = DocumentSignerError::Key(KeyError::NoCircuit);
        let (curve, point) = match (certificate.p256_key(), certificate.p384_key()) {
            (Some(point), _) => (Curve::P256, point.as_bytes()),
            (None, Some(point)) => (Curve::P384, point.as_bytes()),
            (None, None) => return Err(no_circuit),
        };
        if !NymAuthSystem::ALL
            .into_iter()
            .any(|system| system.curves().issuer == curve)
        {
            return Err(no_circuit);
        }
        // The issuer key Q, in the generic key type of sirosfoundation/siros-wallet-core#272:
        // a circuit for a P-384 issuer takes the P-384 form of it.
        let ec_curve = match curve {
            Curve::P256 => EcCurve::P256,
            Curve::P384 => EcCurve::P384,
        };
        let key = EcKey::from_sec1(ec_curve, point)
            .map_err(|e| DocumentSignerError::Key(KeyError::Point(e)))?;
        Ok(Self { certificate, key })
    }

    /// The certificate.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// The issuer key Q.
    pub fn key(&self) -> &EcKey {
        &self.key
    }

    /// The issuer key Q, as a key that verifies the issuer's signature.
    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey::Ec2(self.key.clone())
    }
}

/// A nym_auth credential with its Document Signer read.
#[derive(Debug, Clone)]
pub struct Credential {
    attested: Attested,
    signer: DocumentSigner,
}

impl Credential {
    /// The attestation, in its layout.
    pub fn attested(&self) -> &Attested {
        &self.attested
    }

    /// The Document Signer.
    pub fn signer(&self) -> &DocumentSigner {
        &self.signer
    }
}

/// Why a credential cannot be read in the nym_auth form: `credential_form`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unreadable {
    /// The mdoc, read as the v1 items.
    Form(#[source] FormError),
    /// The mdoc, read in the decoy-digest layout.
    Decoy(#[source] DecoyFault),
    /// The mdoc, read in the item layout.
    Item(#[source] ItemFault),
    /// The Document Signer.
    Signer(#[source] DocumentSignerError),
}

impl Unreadable {
    /// A stable identifier: the code of the mdoc's or the Document Signer's rule.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Form(e) => e.code(),
            Self::Decoy(e) => e.code(),
            Self::Item(e) => e.code(),
            Self::Signer(e) => e.code(),
        }
    }
}

/// A credential that reads and fails tests at the proof time.
#[derive(Debug, Clone)]
pub struct Failures {
    credential: Credential,
    codes: Vec<CredentialCode>,
}

impl Failures {
    /// The credential. The item tests still apply to it.
    pub fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The codes of the failed tests, in the order `issuer_signature`, `validity`. It holds at
    /// least one.
    pub fn codes(&self) -> &[CredentialCode] {
        &self.codes
    }
}

/// Why an mdoc is no tested attestation at the proof time.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unusable {
    /// An mdoc of another `docType`: it does not match the query.
    OtherDocType,
    /// The credential cannot be read in the nym_auth form: `credential_form`.
    Unreadable(#[source] Unreadable),
    /// The credential reads and fails the tests of [`Failures::codes`].
    Fails(Box<Failures>),
}

impl Unusable {
    /// The codes of Section 9 of the failed tests. An mdoc of another `docType` has none.
    pub fn codes(&self) -> &[CredentialCode] {
        match self {
            Self::OtherDocType => &[],
            Self::Unreadable(_) => &[CredentialCode::CredentialForm],
            Self::Fails(failures) => failures.codes(),
        }
    }

    /// The credential, when it reads in the nym_auth form.
    pub fn credential(&self) -> Option<&Credential> {
        match self {
            Self::Fails(failures) => Some(failures.credential()),
            Self::OtherDocType | Self::Unreadable(_) => None,
        }
    }

    /// A stable identifier: `other_doc_type`, `credential_form`, or `credential` for the tests
    /// of [`Failures`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::OtherDocType => "other_doc_type",
            Self::Unreadable(_) => CredentialCode::CredentialForm.code(),
            Self::Fails(_) => "credential",
        }
    }
}

/// A credential that passes the credential tests at a proof time (N3): the nym_auth form, the
/// issuer signature under the Document Signer's key, and the validity. A parsed [`StoredMdoc`] lists
/// the digest of every item it holds.
#[derive(Debug, Clone)]
pub struct TestedAttestation {
    credential: Credential,
    proof_time: DateTime,
}

impl TestedAttestation {
    /// Tests `mdoc` at `proof_time`.
    ///
    /// # Errors
    ///
    /// [`Unusable`]: another `docType`, a credential out of the nym_auth form, or the failed
    /// tests.
    pub fn of(mdoc: &StoredMdoc, proof_time: DateTime) -> Result<Self, Unusable> {
        let document_signer = mdoc.issuer_auth().x5chain().first();
        let attested = match Layout::of(mdoc) {
            None => return Err(Unusable::OtherDocType),
            Some(Layout::V1Items) => match mdoc::read_mdoc(mdoc) {
                Ok(Reading::NymAuth(mdoc)) => Attested::V1(mdoc),
                Ok(Reading::OtherDocType) => return Err(Unusable::OtherDocType),
                Err(e) => return Err(Unusable::Unreadable(Unreadable::Form(e))),
            },
            Some(Layout::DecoyDigest) => Attested::Decoy(Box::new(
                DecoyMdoc::read(mdoc).map_err(|e| Unusable::Unreadable(Unreadable::Decoy(e)))?,
            )),
            Some(Layout::Item) => Attested::Item(Box::new(
                ItemMdoc::read(mdoc).map_err(|e| Unusable::Unreadable(Unreadable::Item(e)))?,
            )),
        };
        let signer = DocumentSigner::parse(document_signer.as_bytes())
            .map_err(|e| Unusable::Unreadable(Unreadable::Signer(e)))?;
        let signed = verifies(
            &signer.public_key(),
            attested.sig_structure(),
            attested.issuer_signature(),
        );
        let valid = attested.valid_at(proof_time);
        let codes: Vec<CredentialCode> = [
            (signed, CredentialCode::IssuerSignature),
            (valid, CredentialCode::Validity),
        ]
        .into_iter()
        .filter(|(passed, _)| !passed)
        .map(|(_, code)| code)
        .collect();
        let credential = Credential { attested, signer };
        if codes.is_empty() {
            Ok(Self {
                credential,
                proof_time,
            })
        } else {
            Err(Unusable::Fails(Box::new(Failures { credential, codes })))
        }
    }

    /// The credential.
    pub fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The proof time the credential passes the tests at.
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

/// A tested attestation whose Document Signer the query's `trusted_authorities` admit (N3,
/// TR3). Proving requires it.
#[derive(Debug, Clone)]
pub struct UsableAttestation {
    tested: TestedAttestation,
    issuer: AdmittedIssuer,
}

impl UsableAttestation {
    /// `tested`, usable for `query` because `issuer` admits its Document Signer.
    ///
    /// # Errors
    ///
    /// [`OtherIssuer`]: `issuer` names another certificate than `tested`'s Document Signer, or
    /// other authorities than those of `query`.
    pub fn new(
        tested: TestedAttestation,
        issuer: AdmittedIssuer,
        query: &NymAuthQuery,
    ) -> Result<Self, OtherIssuer> {
        if issuer.leaf() != Some(tested.credential().signer().certificate()) {
            return Err(OtherIssuer::Certificate);
        }
        if !issuer.is_for(query.query().id(), query.query().trusted_authorities()) {
            return Err(OtherIssuer::Query);
        }
        Ok(Self { tested, issuer })
    }

    /// The credential.
    pub fn credential(&self) -> &Credential {
        self.tested.credential()
    }

    /// The proof time the credential passes the tests at.
    pub fn proof_time(&self) -> DateTime {
        self.tested.proof_time()
    }

    /// The admission of the Document Signer.
    pub fn issuer(&self) -> &AdmittedIssuer {
        &self.issuer
    }
}

/// The delivered seed opens no commitment of the credential: `seed_mismatch`. For the v1
/// items, `SHA-256(secret_seed)` is not `ssc`. For nym_auth 0.7, `secret_seed` and no
/// `birth_date` open `bsc` (`systems/longfellow-nym_auth-0.7.md`, Section 9).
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

/// The 16-byte `secret_seed` an issuer delivered with a credential (privatedata, Section 5A;
/// nym_auth 0.7, "Issuance of the seeds"). It is zeroed on drop.
#[derive(Clone)]
pub struct SecretSeed(Zeroizing<[u8; 16]>);

impl SecretSeed {
    /// The seed `seed`.
    pub fn new(seed: Zeroizing<[u8; 16]>) -> Self {
        Self(seed)
    }

    /// The additive instance seam of the standard pattern (#198): the pattern's flows read
    /// the delivered seed's bytes without owning the type.
    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Shows nothing: the seed is a delivered secret.
impl fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSeed").finish_non_exhaustive()
    }
}

/// What a delivered seed opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// `ssc` of the v1 items, `SHA-256(secret_seed)`.
    Ssc,
    /// `bsc` of nym_auth 0.7, with the `birth_date` it commits to.
    Bsc(BirthDate),
}

/// The 10 ASCII bytes `YYYY-MM-DD` that `bsc` commits to, a calendar date. It is zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct BirthDate {
    text: Zeroizing<[u8; 10]>,
    date: Date,
}

impl BirthDate {
    /// The 10 ASCII bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 10] {
        &self.text
    }

    /// The date.
    #[must_use]
    pub fn date(&self) -> Date {
        self.date
    }
}

/// Shows nothing: the birth date stays private.
impl fmt::Debug for BirthDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BirthDate").finish_non_exhaustive()
    }
}

/// A delivered `secret_seed` that opens its credential's commitment. The Wallet opens it again
/// for each use (privatedata, Section 5A.2). It is zeroed on drop.
#[derive(Clone)]
pub struct OpenedSeed {
    seed: Zeroizing<[u8; 16]>,
    opening: Opening,
}

/// `"nym/b"`, the 5 ASCII bytes of `bsc`'s blocks (nym_auth 0.7, "Attributes").
const BSC_TAG: &[u8; 5] = b"nym/b";

impl OpenedSeed {
    /// The additive instance seam of the standard pattern (#198): the rulebook config's job
    /// closure assembles the opened seed from the pattern's opened bytes. Pure field
    /// assembly — the pattern's flow checked the opening of `ssc`.
    #[cfg(feature = "request")]
    pub(crate) fn opened(seed: Zeroizing<[u8; 16]>) -> Self {
        Self {
            seed,
            opening: Opening::Ssc,
        }
    }

    /// Opens the commitment of `credential` with `secret_seed`: `ssc` of the v1 items, `bsc` of
    /// nym_auth 0.7. Gives the opened seed and the birth date the `age_check` items read: the
    /// v1 items' `birth_date` element, or the date `bsc` commits to.
    ///
    /// `bsc = AES-128-Enc(secret_seed, "nym/b" ‖ 0x01 ‖ birth_date) ‖ AES-128-Enc(secret_seed,
    /// "nym/b" ‖ 0x02 ‖ 0x00×10)` (nym_auth 0.7, "Attributes"). The Wallet Unit decrypts the
    /// first block to obtain `birth_date` ("Issuance of the seeds"), and checks the second.
    ///
    /// # Errors
    ///
    /// [`SeedMismatch`] when the seed opens no commitment, or `bsc` commits to no calendar date.
    pub fn open(
        credential: &Credential,
        secret_seed: &SecretSeed,
    ) -> Result<(Self, Date), SeedMismatch> {
        let (opening, birth_date) = match credential.attested() {
            Attested::V1(mdoc) => {
                if !receipt::opens_ssc(secret_seed.as_bytes(), mdoc.ssc().value().as_bytes()) {
                    return Err(SeedMismatch);
                }
                (Opening::Ssc, *mdoc.birth_date().value())
            }
            Attested::Decoy(mdoc) => {
                let birth_date = open_bsc(&secret_seed.0, mdoc.bsc())?;
                let date = birth_date.date();
                (Opening::Bsc(birth_date), date)
            }
            Attested::Item(mdoc) => {
                let birth_date = open_bsc(&secret_seed.0, mdoc.bsc())?;
                let date = birth_date.date();
                (Opening::Bsc(birth_date), date)
            }
        };
        let seed = Self {
            seed: secret_seed.0.clone(),
            opening,
        };
        Ok((seed, birth_date))
    }

    /// The 16-byte `secret_seed`.
    pub fn secret_seed(&self) -> &[u8; 16] {
        &self.seed
    }

    /// What the seed opened.
    pub fn opening(&self) -> &Opening {
        &self.opening
    }
}

/// Why the receipt check cannot judge a delivered seed against a credential. A seed stored
/// unjudged fails at proof time, so each is an error (privatedata-spec 5A.2: "The wallet MUST
/// verify the commitment (below) before storing the seed"; Credential Auxiliary Data §7.1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum SeedCheckError {
    /// The credential holds no nym_auth attestation: another `docType`, without an item-layout
    /// `bsc`.
    NoAttestation,
    /// The credential's layout is another than the one the opening's location names.
    Layout {
        /// The layout the location names.
        expected: Layout,
        /// The credential's layout.
        found: Option<Layout>,
    },
    /// The credential's reader refuses it: `credential_form`.
    Unreadable(#[source] Unreadable),
    /// The rulebook's claims table names no seed row.
    NoSeedRow,
    /// The opening has this many bytes, where a seed has 16.
    OpeningLength(usize),
}

impl SeedCheckError {
    /// A stable identifier.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoAttestation => "other_doc_type",
            Self::Layout { .. } => "seed_location_layout",
            Self::Unreadable(e) => e.code(),
            Self::NoSeedRow => "seed_row",
            Self::OpeningLength(_) => "seed_length",
        }
    }
}

/// Whether `secret_seed` opens the commitment of `mdoc`'s nym_auth attestation: the
/// receipt-time check of a delivered seed.
///
/// - The decoy-digest and item layouts open `bsc` by [`OpenedSeed::open`]'s rule (nym_auth 0.7,
///   "Issuance of the seeds").
/// - The v1 items read `ssc` through the rulebook's seed path
///   ([`receipt::seed_commits`]).
///
/// # Errors
///
/// [`SeedCheckError`] when the check cannot judge the mdoc: another `docType`, or a form its
/// reader refuses.
pub fn seed_opens(mdoc: &StoredMdoc, secret_seed: &SecretSeed) -> Result<bool, SeedCheckError> {
    SeedLocation::of_secret_seed(mdoc)
        .ok_or(SeedCheckError::NoAttestation)?
        .opens(mdoc, secret_seed.as_bytes())
}

/// A commitment of nym_auth that a seed opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeedCommitment {
    /// `bsc`, which `secret_seed` opens with `birth_date`.
    Bsc,
    /// `psc`, which `private_seed` opens.
    Psc,
}

/// A location of a Credential Auxiliary Data entry that holds a nym_auth seed's commitment, with
/// the `alg` the rulebook gives it. nym_auth is the location's specification (Credential
/// Auxiliary Data §4.1), and it fixes the commitment's constant blocks (§4.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeedLocation {
    /// A data element of [`V07_NAMESPACE`] in the item layout, in a credential of any `docType`
    /// (nym_auth 0.7, "Layouts"). `alg` `aes-128`.
    Item(SeedCommitment),
    /// The MSO's digest 0 (`bsc`) or 1 (`psc`) of [`V07_NAMESPACE`] in the decoy-digest layout,
    /// whose `docType` is nym_auth's. `alg` `aes-128`.
    DecoyDigest(SeedCommitment),
    /// `ssc` of the v1 items, in nym_auth's `docType` namespace. `alg` `sha-256`.
    V1Ssc,
}

impl SeedLocation {
    /// The location an entry's `path` names in a credential of `doc_type`, when it holds a seed's
    /// commitment of `alg`: `["eu.nym_auth.v1", "bsc"]` or `["eu.nym_auth.v1", "psc"]` with
    /// `aes-128` (nym_auth 0.7, "Issuance of the seeds"), or the v1 items' seed path with
    /// `sha-256` ([`receipt::seed_path`]).
    #[must_use]
    pub fn of_element(doc_type: &str, alg: &str, namespace: &str, element: &str) -> Option<Self> {
        let v1 = receipt::seed_path::<NymAuthRulebook>();
        match (alg, namespace, element) {
            ("aes-128", V07_NAMESPACE, "bsc") => Some(Self::Item(SeedCommitment::Bsc)),
            ("aes-128", V07_NAMESPACE, "psc") => Some(Self::Item(SeedCommitment::Psc)),
            ("sha-256", _, _)
                if v1 == Some((namespace, element)) && v1.map(|(d, _)| d) == Some(doc_type) =>
            {
                Some(Self::V1Ssc)
            }
            _ => None,
        }
    }

    /// The location an entry's `value_digest` names in a credential of `doc_type`, when it holds
    /// a seed's commitment of `alg`: digest 0 (`bsc`) or 1 (`psc`) of `eu.nym_auth.v1` with
    /// `aes-128`, in the decoy-digest layout's `docType` (nym_auth 0.7, "Decoy-digest layout").
    #[must_use]
    pub fn of_value_digest(
        doc_type: &str,
        alg: &str,
        namespace: &str,
        digest_id: u64,
    ) -> Option<Self> {
        if alg != "aes-128" || namespace != V07_NAMESPACE || doc_type != MDOC_DOCTYPE {
            return None;
        }
        match digest_id {
            0 => Some(Self::DecoyDigest(SeedCommitment::Bsc)),
            1 => Some(Self::DecoyDigest(SeedCommitment::Psc)),
            _ => None,
        }
    }

    /// The location of the commitment that `mdoc`'s issuer-known `secret_seed` opens, by the
    /// layout of its nym_auth attestation: `bsc` of nym_auth 0.7, or the v1 items' `ssc`.
    /// `None` for an mdoc that holds no nym_auth attestation.
    #[must_use]
    pub fn of_secret_seed(mdoc: &StoredMdoc) -> Option<Self> {
        Layout::of(mdoc).map(|layout| match layout {
            Layout::DecoyDigest => Self::DecoyDigest(SeedCommitment::Bsc),
            Layout::Item => Self::Item(SeedCommitment::Bsc),
            Layout::V1Items => Self::V1Ssc,
        })
    }

    /// The layout of a credential that holds this location.
    #[must_use]
    pub fn layout(self) -> Layout {
        match self {
            Self::Item(_) => Layout::Item,
            Self::DecoyDigest(_) => Layout::DecoyDigest,
            Self::V1Ssc => Layout::V1Items,
        }
    }

    /// Whether `opening` opens the commitment this location holds in `mdoc` (Credential
    /// Auxiliary Data §4.1: "The Wallet MUST check the opening against the commitment that the
    /// entry's location holds in the Credential the entry accompanies").
    ///
    /// - `aes-128` (§4.1.2): `opening` decrypts the commitment to blocks that hold the constant
    ///   blocks of nym_auth 0.7's "Issuance of the seeds". `bsc`'s first block also holds a
    ///   calendar date.
    /// - `sha-256` (§4.1.1): `SHA-256(opening)` is the v1 items' `ssc`.
    ///
    /// # Errors
    ///
    /// [`SeedCheckError`] when the check cannot judge: the credential is in another layout, its
    /// reader refuses it, or the opening is no 16 bytes.
    pub fn opens(self, mdoc: &StoredMdoc, opening: &[u8]) -> Result<bool, SeedCheckError> {
        let found = Layout::of(mdoc);
        if found != Some(self.layout()) {
            return Err(match found {
                None => SeedCheckError::NoAttestation,
                Some(_) => SeedCheckError::Layout {
                    expected: self.layout(),
                    found,
                },
            });
        }
        let seed = Zeroizing::new(
            <[u8; 16]>::try_from(opening)
                .map_err(|_| SeedCheckError::OpeningLength(opening.len()))?,
        );
        let unreadable = SeedCheckError::Unreadable;
        Ok(match self {
            Self::DecoyDigest(commitment) => {
                let decoy = DecoyMdoc::read(mdoc).map_err(|e| unreadable(Unreadable::Decoy(e)))?;
                opens(&seed, commitment, decoy.bsc(), Some(decoy.psc()))
            }
            Self::Item(commitment) => {
                let item = ItemMdoc::read(mdoc).map_err(|e| unreadable(Unreadable::Item(e)))?;
                opens(&seed, commitment, item.bsc(), item.psc())
            }
            Self::V1Ssc => match receipt::seed_commits::<NymAuthRulebook>(mdoc, &seed) {
                Ok(commits) => commits,
                Err(receipt::ReceiptError::OtherDocType) => {
                    return Err(SeedCheckError::NoAttestation);
                }
                Err(receipt::ReceiptError::Form(e)) => return Err(unreadable(Unreadable::Form(e))),
                Err(receipt::ReceiptError::NoSeedRow) => return Err(SeedCheckError::NoSeedRow),
            },
        })
    }
}

/// Whether `seed` opens `commitment`, of nym_auth 0.7's `bsc` and `psc`.
fn opens(
    seed: &[u8; 16],
    commitment: SeedCommitment,
    bsc: &[u8; 32],
    psc: Option<&[u8; 32]>,
) -> bool {
    match commitment {
        SeedCommitment::Bsc => open_bsc(seed, bsc).is_ok(),
        SeedCommitment::Psc => psc.is_some_and(|value| opens_psc(seed, value)),
    }
}

/// `"nym/p"`, the 5 ASCII bytes of `psc`'s blocks (nym_auth 0.7, "Attributes").
const PSC_TAG: &[u8; 5] = b"nym/p";

/// Whether `private_seed` opens `psc = AES-128-Enc(private_seed, "nym/p" ‖ 0x01 ‖ 0x00×10) ‖
/// AES-128-Enc(private_seed, "nym/p" ‖ 0x02 ‖ 0x00×10)` (nym_auth 0.7, "Attributes"). Both
/// blocks are constant.
fn opens_psc(private_seed: &[u8; 16], psc: &[u8; 32]) -> bool {
    let block = |counter: u8| {
        let mut block = [0u8; 16];
        for (to, from) in block.iter_mut().zip(PSC_TAG.iter().chain(&[counter])) {
            *to = *from;
        }
        aes128(private_seed, &block)
    };
    let [first, second] = halves(psc);
    bool::from(block(0x01).ct_eq(&first) & block(0x02).ct_eq(&second))
}

/// The `birth_date` that `secret_seed` opens `bsc` with.
fn open_bsc(seed: &[u8; 16], bsc: &[u8; 32]) -> Result<BirthDate, SeedMismatch> {
    let [first, second] = halves(bsc);
    let mut constant = [0u8; 16];
    for (to, from) in constant.iter_mut().zip(BSC_TAG.iter().chain(&[0x02])) {
        *to = *from;
    }
    let second_matches = aes128(seed, &constant).ct_eq(&second);
    let message = Zeroizing::new(aes128_decrypt(seed, &first));
    let (prefix, text) = message.split_first_chunk::<6>().ok_or(SeedMismatch)?;
    let mut tag = [0x01; 6];
    for (to, from) in tag.iter_mut().zip(BSC_TAG) {
        *to = *from;
    }
    if !bool::from(second_matches & prefix.ct_eq(&tag)) {
        return Err(SeedMismatch);
    }
    let text = Zeroizing::new(<[u8; 10]>::try_from(text).map_err(|_| SeedMismatch)?);
    let date = std::str::from_utf8(&*text)
        .ok()
        .and_then(Date::parse)
        .ok_or(SeedMismatch)?;
    Ok(BirthDate { text, date })
}

/// Shows nothing: the seed is a delivered secret.
impl fmt::Debug for OpenedSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedSeed").finish_non_exhaustive()
    }
}
