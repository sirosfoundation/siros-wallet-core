//! The `verifier_attestation` Client Identifier Prefix (OpenID4VP 1.0 §5.9.3, §12) for the SIROS
//! wallet core. The signed request carries a Verifier Attestation JWT in its `jwt` header. The
//! attestation's `sub` is the original Client Identifier, and its `cnf` key signs the request.
//! The attestation verifies under its issuer's key: the leaf of its own `x5c`, or the key the
//! trust service resolves for the issuer. The caller's trust service decides two questions
//! (§5.9.3: "If the Wallet cannot establish trust, it MUST refuse the request"):
//! - whether it trusts the issuer for Verifier Attestations. Its `Permit` asserts that the
//!   resource's key belongs to the issuer: the chain's leaf, the `kid`'s key, or the issuer's JWK
//!   Set;
//! - whether it trusts the Client Identifier as a credential Verifier under the `cnf` key. Its
//!   decision names the Verifier.
//!
//! The core verifies the attestation under the issuer's key and binds the `cnf` key of the
//! verified claims.
//!
//! ```
//! use siros_attestation::VerifierAttestation;
//! use siros_openid4vp::plugins::Registry;
//! use siros_testkit::TestHost;
//!
//! let mut builder = Registry::<TestHost>::builder();
//! builder.client_prefix(VerifierAttestation);
//! let registry = builder.build().expect("a registry");
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

mod claim;

use siros_explain::Explain;
use siros_openid4vp::authenticate::{
    ClientClaim, ClientPrefix, MetadataSource, PrefixClaim, PrefixHost, PrefixName,
};
use siros_openid4vp::jose::{JwsError, NotPublicJwk, TimeError};
use siros_openid4vp::json::JsonError;
use siros_x509::X509Refusal;

use claim::AttestationClaim;

siros_explain::scope!("attestation");

const VERIFIER_ATTESTATION: PrefixName = siros_syntax::checked!(PrefixName, "verifier_attestation");

/// Why a claim or its decision breaks the `verifier_attestation` prefix's rule: A5 for the
/// attestation as received, A6 for its signature, its validity and the issuer's key
/// (`Unbound::Rule`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum AttestationRefusal {
    /// A5: the protected header holds no `jwt` string (§12: "This JOSE header MUST contain a
    /// JWT"; §5.9.3: "The Verifier attestation JWT MUST be added to the jwt JOSE Header").
    #[error("the protected header holds no jwt")]
    #[explain(id = "jwt")]
    Jwt,
    /// A5: `jwt` is no JWS in compact serialization (RFC 7519 §7.2).
    #[error("the attestation is no compact JWS: {0}")]
    #[explain(id = "jws")]
    Jws(#[source] JwsError),
    /// A5: the attestation's `typ` is not `verifier-attestation+jwt` (§12).
    #[error("the attestation's typ {typ:?} is not verifier-attestation+jwt")]
    #[explain(id = "typ")]
    Typ {
        /// The `typ` as received.
        typ: Option<String>,
    },
    /// A5: the attestation's payload is no JSON with unique member names.
    #[error("the attestation's claims are no JSON: {0}")]
    #[explain(id = "json")]
    Json(#[source] JsonError),
    /// A5: the attestation's payload is no JSON object.
    #[error("the attestation's claims are no JSON object")]
    #[explain(id = "claims")]
    Claims,
    /// A5: `iss` is absent or no string (§12: REQUIRED).
    #[error("the attestation holds no iss")]
    #[explain(id = "iss")]
    Iss,
    /// A5: `sub` is absent or no string (§12: REQUIRED).
    #[error("the attestation holds no sub")]
    #[explain(id = "sub")]
    Sub,
    /// A5: `sub` is not the original Client Identifier (§5.9.3: "the original Client Identifier
    /// ... MUST equal the sub claim value").
    #[error("the attestation's sub {sub:?} is not the Client Identifier {original:?}")]
    #[explain(id = "subject")]
    Subject {
        /// The attestation's `sub`.
        sub: String,
        /// The original Client Identifier.
        original: String,
    },
    /// A5: `exp` is absent (§12: REQUIRED).
    #[error("the attestation holds no exp")]
    #[explain(id = "exp")]
    Exp,
    /// A5: `exp` or `nbf` is no NumericDate; A6: the attestation is used outside its validity
    /// (§12: "The Wallet MUST reject any Verifier Attestation JWT with an expiration time that
    /// has passed").
    #[error("the attestation's validity: {0}")]
    #[explain(id = "validity")]
    Validity(#[source] TimeError),
    /// A5: `cnf` holds no `jwk` (§12; RFC 7800 §3.2).
    #[error("the attestation's cnf holds no jwk")]
    #[explain(id = "cnf")]
    Cnf,
    /// A5: `cnf.jwk` is no public JWK (RFC 7800 §3.2).
    #[error("the attestation's cnf.jwk is no public JWK: {0}")]
    #[explain(id = "cnf_key")]
    CnfKey(#[source] NotPublicJwk),
    /// A5: `redirect_uris` is no array of strings.
    #[error("the attestation's redirect_uris is no array of strings")]
    #[explain(id = "redirect_uris")]
    RedirectUris,
    /// A5: the attestation's `x5c` breaks its rule (RFC 7515 §4.1.6).
    #[error("the attestation's x5c: {0}")]
    #[explain(id = "chain")]
    Chain(#[source] X509Refusal),
    /// A5: the attestation's `kid` is empty. An empty `kid` names no key (RFC 7515 §4.1.4).
    #[error("the attestation's kid is empty")]
    #[explain(id = "kid")]
    Kid,
    /// A6: the attestation holds no `x5c`, and the issuer's trust decision states no `jwk`. The
    /// core refuses a `jwk` that is no public JWK with its `NotPublicJwk`.
    #[error("the trust service resolved no key for the issuer {iss:?}")]
    #[explain(id = "issuer_key_absent")]
    IssuerKeyAbsent {
        /// The issuer.
        iss: String,
    },
    /// A6: the attestation holds an `x5c`, and the issuer's trust decision states a `jwk` beside
    /// it.
    #[error("the trust service resolved a key for the issuer {iss:?} beside the attestation's x5c")]
    #[explain(id = "issuer_key_twice")]
    IssuerKeyTwice {
        /// The issuer.
        iss: String,
    },
    /// A6: the attestation's `alg` is one the verifying module does not state.
    #[error("the attestation's alg {alg} is one the wallet does not verify")]
    #[explain(id = "algorithm")]
    Algorithm {
        /// The `alg`.
        alg: String,
    },
    /// A6: the attestation does not verify under its issuer's key (§5.9.3: "The Wallet MUST
    /// validate the signature on the Verifier attestation JWT").
    #[error("the attestation does not verify under its issuer's key")]
    #[explain(id = "signature")]
    Signature,
}

/// The `verifier_attestation` prefix. The attestation's `redirect_uris` constrain the
/// `response_uri` (§5.9.3); the trust decision's `endpoints` do too. Without either, the
/// request's `response_uri` stands once authenticated (`EndpointBasis::Request`).
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifierAttestation;

pub(crate) fn refused(rule: AttestationRefusal) -> Box<dyn Explain> {
    Box::new(rule)
}

impl ClientPrefix for VerifierAttestation {
    fn name(&self) -> PrefixName {
        VERIFIER_ATTESTATION
    }

    /// §5.9.3: "All Verifier metadata other than the public key MUST be obtained from the
    /// client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for VerifierAttestation {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        AttestationClaim::read(claim)
            .map(|claim| Box::new(claim) as Box<dyn PrefixClaim + 'c>)
            .map_err(refused)
    }
}
