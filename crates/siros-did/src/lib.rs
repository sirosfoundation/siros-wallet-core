//! The `decentralized_identifier` Client Identifier Prefix (OpenID4VP 1.0 §5.9.3) for the SIROS
//! wallet core. The original Client Identifier is a DID (DID Core 1.0 §3.1). The `kid` of the
//! signed request names a verification method of the DID's document. `authentication` or
//! `assertionMethod` references the method (DID Core §5.3), and the request verifies under its
//! `publicKeyJwk`. The crate asks the caller's trust service two questions:
//!
//! - the DID's resolution, in the shape of the AuthZEN Trust Registry Profile
//!   (draft-johansson-authzen-trust): a subject of type `key` whose id is the DID, and nothing
//!   else;
//! - the Verifier's trust: the full Client Identifier as the subject, the action
//!   `credential-verifier`, the `kid` as the resource, `verifier_info` and the DCQL query in the
//!   context. Its decision carries the DID document under `trust_metadata`.
//!
//! A resolution's `Permit` grants nothing, so the crate reads the trust decision's document and
//! binds the key from it. The trust service resolves the DID and decides the trust. With the
//! feature `mls`, `DecentralizedIdentifierMls` also reads `did:mls`, whose Verifier signs under
//! its `x5c` leaf (wmp-mls §9). `DidMls` reads the drafts' `did` prefix,
//! which WMP's `did:mls` Client Identifier uses.
//!
//! ```
//! use siros_did::DecentralizedIdentifier;
//! use siros_openid4vp::plugins::Registry;
//! use siros_testkit::TestHost;
//!
//! let mut builder = Registry::<TestHost>::builder();
//! builder.client_prefix(DecentralizedIdentifier);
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
mod did;
#[cfg(feature = "mls")]
mod mls;

use siros_explain::Explain;
use siros_openid4vp::authenticate::{
    ClientClaim, ClientPrefix, MetadataSource, PrefixClaim, PrefixHost, PrefixName,
};
use siros_openid4vp::effects::EntityId;

pub use did::{Did, DidUrl};

use claim::DidClaim;

siros_explain::scope!("did");

const DECENTRALIZED_IDENTIFIER: PrefixName =
    siros_syntax::checked!(PrefixName, "decentralized_identifier");
#[cfg(feature = "mls")]
const DID: PrefixName = siros_syntax::checked!(PrefixName, "did");

/// Why a claim or its decisions break the `decentralized_identifier` prefix's rule: A5 for the
/// claim, A6 for the decisions (`Unbound::Rule`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum DidRefusal {
    /// A5: the original Client Identifier is no DID (DID Core §3.1).
    #[error("{original:?} is no DID")]
    #[explain(id = "syntax")]
    Syntax {
        /// The original Client Identifier.
        original: String,
    },
    /// A5: the protected header holds no `kid`. §5.9.3: "a particular public key used to sign the
    /// request in question MUST be identified by the kid in the JOSE Header".
    #[error("the protected header holds no kid")]
    #[explain(id = "kid_absent")]
    KidAbsent,
    /// A5: `kid` is no DID URL of the DID: the DID, `#`, and a fragment (DID Core §3.2).
    #[error("kid {kid:?} is no DID URL of {did}")]
    #[explain(id = "kid")]
    Kid {
        /// The `kid`.
        kid: String,
        /// The DID.
        did: String,
    },
    /// A6: the trust decision holds no DID document under `trust_metadata`.
    #[error("the trust decision on {did} holds no DID document")]
    #[explain(id = "document_absent")]
    DocumentAbsent {
        /// The DID.
        did: String,
    },
    /// A6: the document's `id` is not the DID. DID Core §7.1: "The value of id in the
    /// resolved DID document MUST match the DID that was resolved".
    #[error("the DID document's id {id:?} is not {did}")]
    #[explain(id = "document_id")]
    DocumentId {
        /// The document's `id`, when a string.
        id: Option<String>,
        /// The DID.
        did: String,
    },
    /// A6: `verificationMethod` is absent, or no set of maps each with a string `id` (DID Core
    /// §5.2).
    #[error("the DID document's verificationMethod is no set of verification methods")]
    #[explain(id = "methods")]
    Methods,
    /// A6: no verification method's `id` is the `kid` (§5.9.3: "A public key to verify the
    /// signature MUST be obtained from the verificationMethod property of a DID Document").
    #[error("the DID document holds no verification method {kid}")]
    #[explain(id = "method_absent")]
    MethodAbsent {
        /// The `kid`.
        kid: String,
    },
    /// A6: two verification methods have the `kid` as their `id`. DID Core §5.2 makes
    /// `verificationMethod` a set, so the `kid` names one key.
    #[error("the DID document holds the verification method {kid} twice")]
    #[explain(id = "method_twice")]
    MethodTwice {
        /// The `kid`.
        kid: String,
    },
    /// A6: `authentication` or `assertionMethod` is no set of verification methods, each a DID
    /// URL or a map with a string `id` (DID Core §5.3.1, §5.3.2).
    #[error("the DID document's {property} is no set of verification methods")]
    #[explain(id = "relationship")]
    Relationship {
        /// The relationship's property.
        property: String,
    },
    /// A6: neither `authentication` nor `assertionMethod` references the `kid`'s verification
    /// method. DID Core §5.3: "Verification methods that are not associated with a particular
    /// verification relationship cannot be used for that verification relationship".
    #[error("neither authentication nor assertionMethod references the verification method {kid}")]
    #[explain(id = "unauthorized")]
    Unauthorized {
        /// The `kid`.
        kid: String,
    },
    /// A6: the verification method holds no `publicKeyJwk` (DID Core §5.2.1), the one key form
    /// a JWS verifies under. The core refuses a `publicKeyJwk` that is no public JWK (DID Core
    /// §5.2.1: "The map MUST NOT contain "d", or any other members of the private information
    /// class") with its `NotPublicJwk`.
    #[error("the verification method {kid} holds no publicKeyJwk")]
    #[explain(id = "jwk_absent")]
    JwkAbsent {
        /// The `kid`.
        kid: String,
    },
}

/// The `decentralized_identifier` prefix: every DID resolved through the trust service. Without
/// `endpoints` in the trust decision, the request's `response_uri` stands once authenticated
/// (`EndpointBasis::Request`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DecentralizedIdentifier;

/// `decentralized_identifier` with the `did:mls` method (wmp-mls §9; wmp-openid4x §7.9 option 3;
/// spec PRs #49 and #60). A `did:mls` request verifies under its `x5c` leaf. The trust service
/// evaluates the leaf's `x509_hash` Client Identifier, and resolves nothing. Every other method
/// reads as [`DecentralizedIdentifier`] reads it. A build registers one of the two, since the
/// registry refuses a prefix name twice.
#[cfg(feature = "mls")]
#[derive(Debug, Clone, Copy, Default)]
pub struct DecentralizedIdentifierMls;

/// The `did` prefix of the OpenID4VP drafts, in which WMP writes a `did:mls` Client Identifier
/// (wmp-mls §9.2). Draft 22 §5.10.4: "Since the DID URI is already defined to start with `did:`,
/// this Client Identifier Scheme MUST NOT be prefixed additionally." The whole Client Identifier
/// is the DID, and [`DecentralizedIdentifierMls`]'s rules read it. The Verifier keeps the Client
/// Identifier as written, which a request by URI binds as the presentation's audience.
#[cfg(feature = "mls")]
#[derive(Debug, Clone, Copy, Default)]
pub struct DidMls;

pub(crate) fn refused(rule: DidRefusal) -> Box<dyn Explain> {
    Box::new(rule)
}

/// The DID `original` writes (A5).
fn did(original: &str) -> Result<Did, Box<dyn Explain>> {
    Did::parse(original).ok_or_else(|| {
        refused(DidRefusal::Syntax {
            original: original.to_owned(),
        })
    })
}

/// The claim of a DID the trust service resolves: its `kid` a DID URL of the DID (A5).
fn resolved<'c>(
    claim: ClientClaim<'c>,
    did: Did,
) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
    let syntax = || {
        refused(DidRefusal::Syntax {
            original: did.to_string(),
        })
    };
    let kid = claim
        .signed()
        .header()
        .kid()
        .ok_or_else(|| refused(DidRefusal::KidAbsent))?;
    let kid = DidUrl::of(&did, kid.as_str()).ok_or_else(|| {
        refused(DidRefusal::Kid {
            kid: kid.as_str().to_owned(),
            did: did.to_string(),
        })
    })?;
    let (Some(did_id), Some(kid_id)) = (
        EntityId::parse(did.to_string()),
        EntityId::parse(kid.to_string()),
    ) else {
        return Err(syntax());
    };
    Ok(Box::new(DidClaim {
        claim,
        did,
        kid,
        did_id,
        kid_id,
    }))
}

impl ClientPrefix for DecentralizedIdentifier {
    fn name(&self) -> PrefixName {
        DECENTRALIZED_IDENTIFIER
    }

    /// §5.9.3: "All Verifier metadata other than the public key MUST be obtained from the
    /// client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for DecentralizedIdentifier {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let did = did(claim.original())?;
        resolved(claim, did)
    }
}

#[cfg(feature = "mls")]
impl ClientPrefix for DecentralizedIdentifierMls {
    fn name(&self) -> PrefixName {
        DECENTRALIZED_IDENTIFIER
    }

    /// §5.9.3: "All Verifier metadata other than the public key MUST be obtained from the
    /// client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

#[cfg(feature = "mls")]
impl<H> PrefixHost<H> for DecentralizedIdentifierMls {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let did = did(claim.original())?;
        mls_or_resolved(claim, did)
    }
}

#[cfg(feature = "mls")]
impl ClientPrefix for DidMls {
    fn name(&self) -> PrefixName {
        DID
    }

    /// Draft 22 §5.10.4 `did`: "All Verifier metadata other than the public key MUST be
    /// obtained from the client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

#[cfg(feature = "mls")]
impl<H> PrefixHost<H> for DidMls {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let did = did(claim.client_id().as_str())?;
        mls_or_resolved(claim, did)
    }
}

/// A `did:mls` claim, read under its `x5c` leaf; another DID's claim, resolved.
#[cfg(feature = "mls")]
fn mls_or_resolved<'c>(
    claim: ClientClaim<'c>,
    did: Did,
) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
    if did.method() == mls::MLS {
        return mls::MlsClaim::read(claim, &did)
            .map(|claim| Box::new(claim) as Box<dyn PrefixClaim + 'c>);
    }
    resolved(claim, did)
}
