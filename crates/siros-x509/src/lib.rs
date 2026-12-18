//! The `x509_hash` and `x509_san_dns` Client Identifier Prefixes (OpenID4VP 1.0 §5.9.3) for the
//! SIROS wallet core: HAIP §5 requires `x509_hash`, and nym_auth's `x509_san_dns` form of
//! `verifier_id` needs `x509_san_dns`. The crate also serves draft 22's `x509_san_uri` (§5.10.4),
//! which the WMP profile lists (wmp-openid4x §7.5). Each prefix reads the signed request's `x5c`
//! header (RFC 7515 §4.1.6) and the leaf's key (RFC 5480). `x509_san_dns` reads the leaf's
//! dNSName entries, and `x509_san_uri` its uniformResourceIdentifier entries (RFC 5280
//! §4.2.1.6). Each asks the caller's trust service one evaluation in AuthZEN's shape, with
//! `verifier_info` and the DCQL query in its context. It binds the leaf's key and the endpoints
//! the decision lists. The trust service validates the chain (RFC 5280 path validation and
//! revocation); the crate parses it.
//!
//! ```
//! use siros_openid4vp::plugins::Registry;
//! use siros_testkit::TestHost;
//! use siros_x509::{X509Hash, X509SanDns, X509SanUri};
//!
//! let mut builder = Registry::<TestHost>::builder();
//! builder.client_prefix(X509Hash);
//! builder.client_prefix(X509SanDns);
//! builder.client_prefix(X509SanUri);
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

mod chain;
mod claim;
mod names;

use siros_explain::Explain;
use siros_openid4vp::authenticate::{
    ClientClaim, ClientPrefix, MetadataSource, PrefixClaim, PrefixHost, PrefixName,
};

pub use chain::{ChainCertificate, SpkiKey, X5c, X5cItem};
pub use der::Error as DerError;
pub use names::{HashText, LeafHash, SanDnsName, SanUri};

use claim::{Rule, X509Claim};

siros_explain::scope!("x509");

const X509_HASH: PrefixName = siros_syntax::checked!(PrefixName, "x509_hash");
const X509_SAN_DNS: PrefixName = siros_syntax::checked!(PrefixName, "x509_san_dns");
const X509_SAN_URI: PrefixName = siros_syntax::checked!(PrefixName, "x509_san_uri");

/// Why a claim breaks an X.509 prefix's rule (A5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum X509Refusal {
    /// The protected header holds no `x5c`.
    #[error("x5c is absent")]
    #[explain(id = "x5c_absent")]
    X5cAbsent,
    /// `x5c` is no array of strings.
    #[error("x5c is no array of strings")]
    #[explain(id = "x5c_not_array")]
    X5cNotArray,
    /// `x5c` is empty.
    #[error("x5c is empty")]
    #[explain(id = "x5c_empty")]
    X5cEmpty,
    /// An item is no base64 (RFC 7515 §4.1.6: base64, not base64url).
    #[error("x5c item {item} is no base64")]
    #[explain(id = "base64")]
    Base64 {
        /// The item.
        item: X5cItem,
    },
    /// An item is no DER certificate: x509-cert refuses it, a trailing byte or a non-minimal
    /// length included.
    #[error("x5c item {item} is no DER certificate: {cause}")]
    #[explain(id = "certificate")]
    Certificate {
        /// The item.
        item: X5cItem,
        /// der's reason.
        #[source]
        cause: der::Error,
    },
    /// The leaf's key is none [`SpkiKey::key`] reads: an uncompressed point under
    /// id-ecPublicKey and secp256r1, secp384r1 or secp521r1 (RFC 5480 §2.1.1, §2.2), or an
    /// id-Ed25519 or id-Ed448 key (RFC 8410 §3).
    #[error("the leaf's key is no EC or EdDSA public key the wallet reads")]
    #[explain(id = "key")]
    Key,
    /// The original Client Identifier is no base64url without padding of 32 octets.
    #[error("x509_hash {original:?} is no base64url SHA-256 hash")]
    #[explain(id = "hash_syntax")]
    HashSyntax {
        /// The original Client Identifier.
        original: String,
    },
    /// The leaf's SHA-256 is another hash than the identifier.
    #[error("x509_hash {:?} is not the leaf certificate's hash", .original.as_str())]
    #[explain(id = "hash")]
    Hash {
        /// The original Client Identifier.
        original: HashText,
    },
    /// The original Client Identifier is no DNS name in preferred name syntax (RFC 1034 §3.5).
    #[error("x509_san_dns {original:?} is no DNS name")]
    #[explain(id = "san_syntax")]
    SanSyntax {
        /// The original Client Identifier.
        original: String,
    },
    /// No dNSName entry of the leaf's subjectAltName names the DNS name (RFC 5280 §4.2.1.6,
    /// §7.2).
    #[error("x509_san_dns {:?} is named by no dNSName of the leaf", .original.as_str())]
    #[explain(id = "san")]
    San {
        /// The original Client Identifier.
        original: SanDnsName,
    },
    /// The original Client Identifier is no URI (draft 22 §5.10.4: "the Client Identifier MUST be
    /// a URI").
    #[error("x509_san_uri {original:?} is no URI")]
    #[explain(id = "san_uri_syntax")]
    SanUriSyntax {
        /// The original Client Identifier.
        original: String,
    },
    /// No uniformResourceIdentifier entry of the leaf's subjectAltName names the URI, compared as
    /// RFC 5280 §7.4 requires.
    #[error("x509_san_uri {:?} is named by no uniformResourceIdentifier of the leaf", .original.as_str())]
    #[explain(id = "san_uri")]
    SanUri {
        /// The original Client Identifier.
        original: SanUri,
    },
    /// The leaf's subjectAltName extension is no DER SubjectAltName, or appears twice (RFC 5280
    /// §4.2).
    #[error("the leaf's subjectAltName is unreadable: {0}")]
    #[explain(id = "subject_alt_name")]
    SubjectAltName(#[source] der::Error),
}

/// The `x509_hash` prefix: the original Client Identifier is the base64url SHA-256 of the leaf
/// certificate's DER. Without `endpoints` in the decision, the request's `response_uri` stands
/// once authenticated (`EndpointBasis::Request`).
#[derive(Debug, Clone, Copy, Default)]
pub struct X509Hash;

/// The `x509_san_dns` prefix: the original Client Identifier is a DNS name a dNSName of the leaf
/// names. Without `endpoints` in the decision, the `response_uri` must be on that host
/// (`EndpointBasis::Framework`, since the certificate names the host).
#[derive(Debug, Clone, Copy, Default)]
pub struct X509SanDns;

/// The `x509_san_uri` prefix (draft 22 §5.10.4): the original Client Identifier is a URI a
/// uniformResourceIdentifier of the leaf names. Without `endpoints` in the decision, the
/// `response_uri` must be that URI (`EndpointBasis::Framework`, since the certificate names it).
#[derive(Debug, Clone, Copy, Default)]
pub struct X509SanUri;

fn refused(rule: X509Refusal) -> Box<dyn Explain> {
    Box::new(rule)
}

impl ClientPrefix for X509Hash {
    fn name(&self) -> PrefixName {
        X509_HASH
    }

    /// §5.9.3: "All Verifier metadata other than the public key MUST be obtained from the
    /// client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for X509Hash {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let chain = X5c::of(claim.signed().header()).map_err(refused)?;
        let hash = LeafHash::parse(claim.original()).map_err(refused)?;
        if hash != chain.leaf().hash() {
            return Err(refused(X509Refusal::Hash {
                original: hash.text(),
            }));
        }
        // A5 refuses a leaf whose key no verifying module reads; the binding derives the key
        // again, from the resource the trust service permits.
        chain.leaf().key().map(drop).map_err(refused)?;
        Ok(Box::new(X509Claim::new(claim, chain, Rule::Hash)))
    }
}

impl ClientPrefix for X509SanDns {
    fn name(&self) -> PrefixName {
        X509_SAN_DNS
    }

    /// §5.9.3: "All Verifier metadata other than the public key MUST be obtained from the
    /// client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for X509SanDns {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let chain = X5c::of(claim.signed().header()).map_err(refused)?;
        let name = SanDnsName::parse(claim.original()).map_err(refused)?;
        if !name.names(chain.leaf()).map_err(refused)? {
            return Err(refused(X509Refusal::San { original: name }));
        }
        chain.leaf().key().map(drop).map_err(refused)?;
        Ok(Box::new(X509Claim::new(claim, chain, Rule::San(name))))
    }
}

impl ClientPrefix for X509SanUri {
    fn name(&self) -> PrefixName {
        X509_SAN_URI
    }

    /// Draft 22 §5.10.4: "All Verifier metadata other than the public key MUST be obtained from
    /// the client_metadata parameter".
    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for X509SanUri {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let chain = X5c::of(claim.signed().header()).map_err(refused)?;
        let uri = SanUri::parse(claim.original()).map_err(refused)?;
        if !uri.names(chain.leaf()).map_err(refused)? {
            return Err(refused(X509Refusal::SanUri { original: uri }));
        }
        chain.leaf().key().map(drop).map_err(refused)?;
        Ok(Box::new(X509Claim::new(claim, chain, Rule::SanUri(uri))))
    }
}
