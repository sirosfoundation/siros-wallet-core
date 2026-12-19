//! The Verifier's identity, and `verifier_input` and the `sha-256` pseudonym it selects
//! (nym_auth catalogue, `pseudonym`: "Verifier identity" and "Configurations").

use sha2::{Digest, Sha256};
use siros_openid4vp::ids::ClientId;
use siros_openid4vp::json::{Node, Object};

use crate::semantic::{SemanticIdError, SemanticIdentifier};

use crate::catalogue::Config;

/// `verifier_id`: a UTF-8 string naming the Verifier, in the one form its trust framework
/// fixes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifierId(String);

/// Why the `verifier_id` of the fixed form cannot be obtained. Each makes the query invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum VerifierIdRule {
    /// The form is `semantic` and no semantic identifier comes from an authenticated source.
    SemanticIdMissing,
    /// The form is `semantic` and the authenticated certificate's subject gives no semantics
    /// identifier.
    SemanticId(#[source] SemanticIdError),
    /// The form is `x509_san_dns` and the Client Identifier has another prefix.
    ClientIdPrefix,
    /// The form is `x509_san_dns` and the registration certificate names an intermediary.
    Intermediary,
    /// The request carries a registration certificate, and the trust decision states no verdict
    /// on it ([`REGISTRATION_CERT`]), or a verdict that is no object. The semantic identifier
    /// and the intermediary it names then come from no authenticated source.
    RegistrationCertificate,
}

impl VerifierIdRule {
    /// A stable identifier.
    pub fn code(self) -> &'static str {
        match self {
            Self::SemanticIdMissing => "semantic_id_missing",
            Self::SemanticId(e) => e.code(),
            Self::ClientIdPrefix => "client_id_prefix",
            Self::Intermediary => "intermediary",
            Self::RegistrationCertificate => "registration_certificate",
        }
    }
}

/// Whether the Verifier's registration certificate names an intermediary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Intermediary {
    /// It names none, or the request carries no registration certificate.
    Absent,
    /// It names one.
    Named,
}

/// The member of the trust decision's facts that states the access certificate's semantics
/// identifier (ETSI TS 119 475, Clause 5.1.3), a string. Inside [`REGISTRATION_CERT`], the
/// member states the end Relying Party's identifier from the registration certificate.
pub const SEMANTICS_IDENTIFIER: &str = "semantics_identifier";

/// The member of the trust decision's facts that holds the trust service's verdict on the
/// registration certificate it validated (design doc, reading 22), an object. The verdict holds
/// [`SEMANTICS_IDENTIFIER`] and, when the certificate names one, [`INTERMEDIARY`].
pub const REGISTRATION_CERT: &str = "registration_cert";

/// The member of the [`REGISTRATION_CERT`] verdict that names the intermediary the
/// registration certificate names. Any value is a named intermediary.
pub const INTERMEDIARY: &str = "intermediary";

/// What the trust decision's facts state for the `verifier_id` rules (nym_auth catalogue,
/// "Verifier identity").
#[derive(Debug, Clone, Copy)]
pub struct Stated<'f> {
    facts: Option<&'f Object<'static>>,
    verdict: Option<&'f Object<'static>>,
}

impl<'f> Stated<'f> {
    /// The statements of `facts` for a request that carries a registration certificate in
    /// `verifier_info` when `carried`.
    ///
    /// # Errors
    ///
    /// [`VerifierIdRule::RegistrationCertificate`]: the request carries a registration
    /// certificate and `facts` hold no [`REGISTRATION_CERT`] verdict, or the verdict is no
    /// object. OpenID4VP 1.0, Section 5.1 lets the wallet use `verifier_info` only after it
    /// validates the signature and the binding, which the trust service does.
    pub fn of(facts: Option<&'f Object<'static>>, carried: bool) -> Result<Self, VerifierIdRule> {
        let verdict = match facts.and_then(|facts| facts.get(REGISTRATION_CERT)) {
            Some(Node::Object(verdict)) => Some(verdict),
            Some(_) => return Err(VerifierIdRule::RegistrationCertificate),
            None if carried => return Err(VerifierIdRule::RegistrationCertificate),
            None => None,
        };
        Ok(Self { facts, verdict })
    }

    /// Whether the verdict names an intermediary. Without a verdict there is no registration
    /// certificate, so none.
    #[must_use]
    pub fn intermediary(&self) -> Intermediary {
        match self.verdict.and_then(|verdict| verdict.get(INTERMEDIARY)) {
            Some(_) => Intermediary::Named,
            None => Intermediary::Absent,
        }
    }

    /// The end Relying Party's semantics identifier: the verdict's when there is a verdict,
    /// else the access certificate's (nym_auth catalogue, "Verifier identity").
    ///
    /// # Errors
    ///
    /// [`VerifierIdRule::SemanticIdMissing`] when that source states no string, and
    /// [`VerifierIdRule::SemanticId`] for a text that is no semantics identifier.
    pub fn semantic_identifier(&self) -> Result<SemanticIdentifier, VerifierIdRule> {
        let source = match self.verdict {
            Some(verdict) => Some(verdict),
            None => self.facts,
        };
        let text = source
            .and_then(|source| source.get(SEMANTICS_IDENTIFIER))
            .and_then(Node::as_str)
            .ok_or(VerifierIdRule::SemanticIdMissing)?;
        SemanticIdentifier::parse_stated(text).map_err(VerifierIdRule::SemanticId)
    }
}

/// The Client Identifier Prefix of `x509_san_dns` (OpenID4VP 1.0, Section 5.9.3).
pub(crate) const X509_SAN_DNS: &str = "x509_san_dns";

impl VerifierId {
    /// The `semantic` form: `"semantic_id:"` and the end Relying Party's semantics identifier,
    /// from the registration certificate when present, else from the access certificate.
    pub fn semantic(identifier: &SemanticIdentifier) -> Self {
        Self(format!("semantic_id:{}", identifier.as_str()))
    }

    /// The `x509_san_dns` form: the Client Identifier itself, whose prefix gives its DNS name.
    ///
    /// # Errors
    ///
    /// [`VerifierIdRule::ClientIdPrefix`] for another prefix, and
    /// [`VerifierIdRule::Intermediary`] when the registration certificate names an
    /// intermediary.
    pub fn x509_san_dns(
        client_id: &ClientId<'_>,
        intermediary: Intermediary,
    ) -> Result<Self, VerifierIdRule> {
        if client_id.prefixed().map(|(prefix, _)| prefix) != Some(X509_SAN_DNS) {
            return Err(VerifierIdRule::ClientIdPrefix);
        }
        if intermediary == Intermediary::Named {
            return Err(VerifierIdRule::Intermediary);
        }
        Ok(Self(client_id.as_str().to_owned()))
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The form of `verifier_id` the Verifier's trust framework fixes (nym_auth catalogue,
/// "Verifier identity"). The default is `x509_san_dns`, the form `main`'s presenter takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum VerifierIdForm {
    /// `semantic`: `"semantic_id:"` and the end Relying Party's semantic identifier.
    Semantic,
    /// `x509_san_dns`: the Client Identifier.
    #[default]
    X509SanDns,
}

impl VerifierIdForm {
    /// The form the catalogue names `name`: `semantic` or `x509_san_dns`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "semantic" => Some(Self::Semantic),
            X509_SAN_DNS => Some(Self::X509SanDns),
            _ => None,
        }
    }
}

/// Declares 32 bytes with one role in the `pseudonym` function.
macro_rules! bytes32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            /// The value `bytes`.
            #[must_use]
            pub const fn new(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// The bytes.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = LengthError;

            fn try_from(bytes: &[u8]) -> Result<Self, LengthError> {
                bytes
                    .try_into()
                    .map(Self)
                    .map_err(|_| LengthError(bytes.len()))
            }
        }
    };
}

/// Bytes of this length, where the value has 32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{0} bytes, where the value has 32")]
pub struct LengthError(pub usize);

bytes32!(
    /// `verifier_input`: what the configuration derives from the Verifier (the table of
    /// "Configurations").
    VerifierInput
);

bytes32!(
    /// `prover_input`: what the configuration derives from the attestation; 32 zero bytes for
    /// the `ssc` configurations.
    ProverInput
);

bytes32!(
    /// A pseudonym: the result of a `pseudonym` item.
    PseudonymValue
);

impl ProverInput {
    /// The `prover_input` of the `ssc` configurations.
    pub const ZEROS: Self = Self([0; 32]);
}

/// `verifier_input` of a `pseudonym` with the configuration `config`.
#[must_use]
pub fn verifier_input(config: &Config, verifier_id: &VerifierId) -> VerifierInput {
    let id = sha256(verifier_id.as_str().as_bytes());
    VerifierInput(match config {
        Config::UserManagedPseudonymXsiteSsc => [0; 32],
        Config::AccountRecoverySsc { verifier_context } => {
            sha256(&[id, sha256(verifier_context.as_str().as_bytes())].concat())
        }
        Config::KnownOffenderMatchingSsc | Config::KnownOffenderMatchingPsc => id,
    })
}

/// `pseudonym = SHA256(DST ‖ seed ‖ prover_input ‖ verifier_input)` with
/// `DST = UTF-8("nym_auth/v1/<config>")`, the `sha-256` PRF of `ver` 1. `seed` is the 16-byte
/// `secret_seed`.
#[must_use]
pub fn pseudonym_sha256(
    config: &Config,
    seed: &[u8; 16],
    prover_input: &ProverInput,
    verifier_input: &VerifierInput,
) -> PseudonymValue {
    let mut hash = Sha256::new();
    hash.update(b"nym_auth/v1/");
    hash.update(config.as_str().as_bytes());
    hash.update(seed);
    hash.update(prover_input.0);
    hash.update(verifier_input.0);
    PseudonymValue(hash.finalize().into())
}

/// H of the `aes-128` PRF: `SHA-256(DST ‖ prover_input ‖ verifier_input)` with
/// `DST = "nym_auth/v1/aes-128/" ‖ <config>` for `ver` 1 (nym_auth 0.7, "PRF `aes-128`"). Both
/// sides compute it; it is a public value of the statement.
#[must_use]
pub fn aes_block(
    config: &Config,
    prover_input: &ProverInput,
    verifier_input: &VerifierInput,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"nym_auth/v1/aes-128/");
    hash.update(config.as_str().as_bytes());
    hash.update(prover_input.0);
    hash.update(verifier_input.0);
    hash.finalize().into()
}

/// `pseudonym = AES-128-Enc(seed, H[0..16]) ‖ AES-128-Enc(seed, H[16..32])`, the `aes-128` PRF
/// of `ver` 1 with H from [`aes_block`] (nym_auth 0.7, "PRF `aes-128`").
#[cfg(feature = "credential")]
#[must_use]
pub fn pseudonym_aes128(seed: &[u8; 16], block: &[u8; 32]) -> PseudonymValue {
    let [first, second] = halves(block);
    let mut value = [0; 32];
    for (to, from) in value
        .iter_mut()
        .zip(aes128(seed, &first).iter().chain(&aes128(seed, &second)))
    {
        *to = *from;
    }
    PseudonymValue(value)
}

/// The two 16-byte halves of 32 bytes.
#[cfg(feature = "credential")]
#[must_use]
pub fn halves(bytes: &[u8; 32]) -> [[u8; 16]; 2] {
    let mut halves = [[0; 16]; 2];
    for (to, from) in halves.iter_mut().flatten().zip(bytes) {
        *to = *from;
    }
    halves
}

/// `AES-128-Enc(key, block)`: the block cipher of FIPS 197 on one block, without a mode.
#[cfg(feature = "credential")]
#[must_use]
pub fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut out = aes::Block::from(*block);
    aes::Aes128::new(key.into()).encrypt_block(&mut out);
    out.into()
}

/// `AES-128-Dec(key, block)`: the inverse of [`aes128`].
#[cfg(feature = "credential")]
#[must_use]
pub fn aes128_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{BlockDecrypt, KeyInit};
    let mut out = aes::Block::from(*block);
    aes::Aes128::new(key.into()).decrypt_block(&mut out);
    out.into()
}

/// SHA-256.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
