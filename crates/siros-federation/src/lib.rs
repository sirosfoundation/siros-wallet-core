//! The `openid_federation` Client Identifier Prefix (OpenID4VP 1.0 §5.9.3) for the SIROS wallet
//! core. The original Client Identifier is an Entity Identifier (OpenID Federation 1.0 §1.2). The
//! crate asks the caller's trust service two questions:
//!
//! - the Entity's resolution, in the shape of the AuthZEN Trust Registry Profile
//!   (draft-johansson-authzen-trust): a subject of type `key` whose id is the Entity Identifier,
//!   with the request's `trust_chain` in the context;
//! - the Verifier's trust: the full Client Identifier as the subject, the action
//!   `credential-verifier`, the `kid` as the resource, the claim's context with the
//!   `trust_chain`. Its decision carries the Verifier's final metadata, with the policies
//!   applied, under `trust_metadata.metadata.openid_credential_verifier`.
//!
//! A resolution's `Permit` grants nothing, so the crate reads the metadata of the trust decision.
//! That metadata replaces the request's `client_metadata` (§5.9.3: "The client_metadata
//! parameter, if present in the Authorization Request, MUST be ignored"). The Request Object
//! verifies under the key of the metadata's `jwks` that its `kid` names.
//!
//! The feature `signed`, a default, holds the claim and its refusals. Without it the crate
//! declares the prefix alone, for a matcher's `RegistryBuilder::declared_prefix`.
//!
//! ```
//! use siros_federation::OpenidFederation;
//! use siros_openid4vp::plugins::Registry;
//! use siros_testkit::TestHost;
//!
//! let mut builder = Registry::<TestHost>::builder();
//! builder.client_prefix(OpenidFederation);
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

#[cfg(feature = "signed")]
mod claim;
#[cfg(feature = "signed")]
mod stated;

use siros_openid4vp::ids::PrefixName;
use siros_openid4vp::plugins::{ClientPrefix, MetadataSource};

#[cfg(feature = "signed")]
pub use signed::FederationRefusal;
#[cfg(feature = "signed")]
pub use stated::{FederationMetadata, TrustChain};

#[cfg(feature = "signed")]
siros_explain::scope!("federation");

const OPENID_FEDERATION: PrefixName = siros_syntax::checked!(PrefixName, "openid_federation");

/// The `openid_federation` prefix. The metadata's `response_uris` and the trust decision's
/// `endpoints`, each when present, list the `response_uri` (A12 otherwise). Without either list,
/// the request's `response_uri` stands once authenticated (`EndpointBasis::Request`).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenidFederation;

/// The trust framework supplies the Verifier's metadata (§5.9.3: "The final Verifier metadata is
/// obtained from the Trust Chain after applying the policies").
impl ClientPrefix for OpenidFederation {
    fn name(&self) -> PrefixName {
        OPENID_FEDERATION
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Framework
    }
}

#[cfg(feature = "signed")]
mod signed {
    use siros_explain::Explain;
    use siros_openid4vp::authenticate::{ClientClaim, PrefixClaim, PrefixHost};

    use crate::OpenidFederation;
    use crate::claim::FederationClaim;

    /// Why a claim or its decisions break the `openid_federation` prefix's rule: A5 for the claim,
    /// A6 for the metadata the trust decision states (`Unbound::Rule`).
    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
    pub enum FederationRefusal {
        /// A5: the original Client Identifier is no Entity Identifier. OpenID Federation §1.2
        /// admits a URL of the `https` scheme with a host, a port and a path. A userinfo, a query
        /// or a fragment refuses it.
        #[error("{original:?} is no Entity Identifier")]
        #[explain(id = "entity_identifier")]
        EntityIdentifier {
            /// The original Client Identifier.
            original: String,
        },
        /// A5: `trust_chain` is no non-empty array of strings. OpenID Federation §4.3: "a JSON
        /// array containing the sequence of Entity Statements".
        #[error("trust_chain is no array of Entity Statements")]
        #[explain(id = "trust_chain")]
        TrustChain,
        /// A5: the protected header's `trust_chain` differs from the request's parameter. The
        /// request names two Trust Chains, and the trust service resolves one.
        #[error("the protected header's trust_chain differs from the request's")]
        #[explain(id = "trust_chain_differs")]
        TrustChainDiffers,
        /// A5: the protected header's `kid` is empty, which names no key (RFC 7515 §4.1.4).
        #[error("the protected header's kid is empty")]
        #[explain(id = "kid")]
        Kid,
        /// A5: the Request Object holds `sub`. OpenID Federation 1.0 §12.1.1.1: "MUST NOT be
        /// present".
        #[error("the Request Object holds sub")]
        #[explain(id = "sub")]
        Sub,
        /// A5: the Request Object holds no `jti` string. OpenID Federation 1.0 §12.1.1.1:
        /// "REQUIRED. JWT ID"; RFC 7519 §4.1.7: "a case-sensitive string".
        #[error("the Request Object holds no jti string")]
        #[explain(id = "jti")]
        Jti,
        /// A5: the Request Object holds no `exp`. OpenID Federation 1.0 §12.1.1.1: "REQUIRED".
        #[error("the Request Object holds no exp")]
        #[explain(id = "exp")]
        Exp,
        /// A6: the trust decision states no member of the Entity Type read under
        /// `trust_metadata.metadata`. The prefix reads `openid_credential_verifier`, the
        /// Verifier's final metadata (§5.9.3).
        #[error("the trust decision on {entity} states no {entity_type} metadata")]
        #[explain(id = "metadata_absent")]
        MetadataAbsent {
            /// The Entity Identifier.
            entity: String,
            /// The Entity Type whose metadata the reader looked for.
            entity_type: String,
        },
        /// A6: the resolved metadata holds no `jwks`, `jwks_uri` or `signed_jwks_uri`. OpenID
        /// Federation for Wallet Architectures §6.4.1: Wallets "MUST use the keys obtained from
        /// the federation metadata".
        #[error("the resolved metadata of {entity} holds no keys")]
        #[explain(id = "jwks_absent")]
        JwksAbsent {
            /// The Entity Identifier.
            entity: String,
        },
        /// A6: the resolved metadata names its keys by `jwks_uri` alone (OpenID Federation
        /// §5.2.1). The wallet fetches no JWK Set.
        #[error("the resolved metadata names its keys by jwks_uri alone")]
        #[explain(id = "jwks_uri")]
        JwksUri,
        /// A6: the resolved metadata names its keys by `signed_jwks_uri` alone (OpenID Federation
        /// §5.2.1). The wallet fetches no JWK Set.
        #[error("the resolved metadata names its keys by signed_jwks_uri alone")]
        #[explain(id = "signed_jwks_uri")]
        SignedJwksUri,
        /// A6: no key of the metadata's `jwks` is the one the Request Object's `kid` names.
        /// Without a `kid`, the metadata holds no signing key, or several.
        #[error("the resolved metadata holds no single key for kid {kid:?}")]
        #[explain(id = "key")]
        Key {
            /// The Request Object's `kid`.
            kid: Option<String>,
        },
        /// A6: the key the `kid` names is for encryption (RFC 7517 §4.2).
        #[error("the resolved key {kid:?} is for encryption")]
        #[explain(id = "key_use")]
        KeyUse {
            /// The `kid`.
            kid: String,
        },
        /// A6: the metadata's `request_uris` omit the `request_uri` the Request Object came from.
        /// OpenID Federation for Wallet Architectures §7.1.1: "Any request_uri ... that is not
        /// contained in the corresponding list MUST cause the Wallet to reject the request".
        #[error("the resolved request_uris omit {request_uri}")]
        #[explain(id = "request_uri")]
        RequestUri {
            /// The `request_uri`.
            request_uri: String,
        },
        /// A6: the metadata's `request_uris`, `response_uris` or `redirect_uris` is no array of
        /// strings.
        #[error("the resolved {member} is no array of strings")]
        #[explain(id = "uris")]
        Uris {
            /// The member's name.
            member: &'static str,
        },
    }

    pub(crate) fn refused(rule: FederationRefusal) -> Box<dyn Explain> {
        Box::new(rule)
    }

    impl<H> PrefixHost<H> for OpenidFederation {
        fn claim<'c>(
            &'c self,
            claim: ClientClaim<'c>,
            _host: &H,
        ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
            FederationClaim::read(claim)
                .map(|claim| Box::new(claim) as Box<dyn PrefixClaim + 'c>)
                .map_err(refused)
        }
    }
}
