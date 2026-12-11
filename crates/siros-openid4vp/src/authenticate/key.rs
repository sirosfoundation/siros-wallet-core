//! The key and the metadata a prefix binds. Only the core makes them, from the decisions on the
//! claim's access evaluations. A key is one of these:
//! - a member of such a decision's context;
//! - the key the core reads of a permitted resource;
//! - a member of a JWS's claims that verified under such a key.
//!
//! The metadata is a member of such a decision's context. The core records where the key came
//! from, and the authenticated Verifier carries the record.

use std::ptr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use siros_explain::Explain;

use super::{PrefixFault, Unbound};
use crate::effects::{Decided, Entity, Evaluation, Reply};
use crate::host::{Haip, SignatureInvalid};
use crate::jose::{CompactJws, JwsAlgorithms, PublicJwk, VerificationKey};
use crate::json::{JsonError, Node, Object};
use crate::request::{ClientMetadata, MetadataError};

/// The key a signature verifies under (A8), with where it came from. Only [`Decided::stated`]
/// and [`Decided::derived`] make one, so a prefix binds no key that the decisions do not give.
#[derive(Debug, Clone)]
pub struct BoundKey {
    key: VerificationKey,
    source: KeySource,
}

impl BoundKey {
    /// Where the key came from.
    #[must_use]
    pub const fn source(&self) -> &KeySource {
        &self.source
    }

    pub(crate) const fn key(&self) -> &VerificationKey {
        &self.key
    }
}

/// Where a bound key came from, among the decisions on a claim's evaluations, each named by its
/// place in the order the claim asked them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// A member of an access evaluation's decision context: the trust service states the key.
    Stated {
        /// The evaluation's place.
        evaluation: usize,
    },
    /// The resource of an access evaluation: the trust service's `Permit` asserts that the
    /// resource's key belongs to the subject.
    Resource {
        /// The evaluation's place.
        evaluation: usize,
    },
    /// A member of a JWS's claims, such as a Verifier Attestation's `cnf` (OpenID4VP 1.0 §12).
    /// The JWS verified under the issuer's bound key ([`Verifying::verify`]).
    Attested {
        /// Where the issuer's key came from.
        issuer: Box<KeySource>,
    },
}

/// The verifying part of the `Haip` the prefix's registration reached: the algorithms it states
/// and its signature check. A binding verifies through it under a bound key alone.
#[derive(Clone, Copy)]
pub struct Verifying<'h>(&'h dyn Haip);

impl<'h> Verifying<'h> {
    pub(crate) const fn of(haip: &'h dyn Haip) -> Self {
        Self(haip)
    }

    /// The algorithms the module verifies (`Haip::verifies`).
    #[must_use]
    pub fn verifies(&self) -> JwsAlgorithms {
        self.0.verifies()
    }

    /// The claims of `jws`, verified under `key`: an `alg` the module states, the signature, and
    /// a payload that is a JSON object.
    ///
    /// # Errors
    ///
    /// The module states no `alg` of the JWS, the signature does not verify under the key, or the
    /// payload is no JSON object ([`Unverified`]).
    pub fn verify(&self, key: &BoundKey, jws: &CompactJws<'_>) -> Result<Verified, Unverified> {
        let alg = jws.header().alg();
        if !self.0.verifies().accepts(alg) {
            return Err(Unverified::Algorithm {
                alg: alg.as_str().to_owned(),
            });
        }
        self.0
            .verify(&key.key, &jws.signed())
            .map_err(Unverified::Signature)?;
        let claims = match Node::parse(jws.payload()).map_err(Unverified::Json)? {
            Node::Object(claims) => claims.into_owned(),
            Node::Null | Node::Bool(_) | Node::Number(_) | Node::String(_) | Node::Array(_) => {
                return Err(Unverified::Claims);
            }
        };
        Ok(Verified {
            claims,
            issuer: key.source.clone(),
        })
    }
}

/// Why a JWS does not verify under a bound key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Unverified {
    /// The module states no `alg` of the JWS (`Haip::verifies`; RFC 8725 §3.1).
    #[error("the JWS's alg {alg} is none the module verifies")]
    #[explain(id = "authenticate.unverified.algorithm")]
    Algorithm {
        /// The JWS's `alg`.
        alg: String,
    },
    /// The signature does not verify under the key.
    #[error("{0}")]
    #[explain(id = "authenticate.unverified.signature")]
    Signature(#[source] SignatureInvalid),
    /// The payload is no JSON with unique member names.
    #[error("the JWS's payload is no JSON: {0}")]
    #[explain(id = "authenticate.unverified.json")]
    Json(#[source] JsonError),
    /// The payload is no JSON object.
    #[error("the JWS's payload is no JSON object")]
    #[explain(id = "authenticate.unverified.claims")]
    Claims,
}

/// The claims of a JWS that verified under a bound key. Only [`Verifying::verify`] makes one.
#[derive(Debug, Clone)]
pub struct Verified {
    claims: Object<'static>,
    issuer: KeySource,
}

impl Verified {
    /// The claims, as the verified payload writes them.
    #[must_use]
    pub const fn claims(&self) -> &Object<'static> {
        &self.claims
    }

    /// The key the claims state: the public JWK `member` (RFC 7517), a node of the claims.
    ///
    /// # Errors
    ///
    /// `member` lies outside the claims, which ends the authentication with the wallet's fault
    /// ([`PrefixFault::Unattested`]); the member is no public JWK, which breaks the prefix's rule
    /// (A6, [`Unbound::Rule`]).
    pub fn key(&self, member: &Node<'static>) -> Result<BoundKey, Unbound> {
        if !holds(&self.claims, member) {
            return Err(Unbound::Fault(PrefixFault::Unattested));
        }
        let jwk = PublicJwk::parse(member.clone()).map_err(|e| Unbound::Rule(Box::new(e)))?;
        Ok(BoundKey {
            key: VerificationKey::of(jwk),
            source: KeySource::Attested {
                issuer: Box::new(self.issuer.clone()),
            },
        })
    }
}

/// The Verifier's metadata a trust framework resolved (§5.9.3 `openid_federation`), a member of
/// an access evaluation's decision context. Only [`Decided::metadata`] makes one.
#[derive(Debug, Clone)]
pub struct StatedMetadata(ClientMetadata<'static>);

impl StatedMetadata {
    pub(crate) fn into_metadata(self) -> ClientMetadata<'static> {
        self.0
    }
}

impl<'a> Decided<'a> {
    /// The claim's `N` decisions, each with its evaluation, in the order the claim asked them.
    ///
    /// # Errors
    ///
    /// The claim asked another count of evaluations: the prefix reads other decisions than its
    /// `questions` asked, which ends the authentication with the wallet's fault
    /// ([`PrefixFault::Miscounted`]).
    pub fn replies<const N: usize>(&self) -> Result<&'a [Reply<Evaluation>; N], Unbound> {
        let each = self.each();
        <&[Reply<Evaluation>; N]>::try_from(each).map_err(|_| {
            Unbound::Fault(PrefixFault::Miscounted {
                read: N,
                asked: each.len(),
            })
        })
    }

    /// The key an access evaluation's decision states: the public JWK `member` (RFC 7517), a node
    /// of that decision's context. A resolution's `Permit` grants nothing (AuthZEN Trust Registry
    /// Profile), so a node of a resolution's context binds no key.
    ///
    /// # Errors
    ///
    /// `member` lies in no access evaluation's decision context, which ends the authentication
    /// with the wallet's fault ([`PrefixFault::Unstated`]); the member is no public JWK, which
    /// breaks the prefix's rule (A6, [`Unbound::Rule`]).
    pub fn stated(&self, member: &Node<'static>) -> Result<BoundKey, Unbound> {
        let evaluation = self
            .decision_holding(member)
            .ok_or(Unbound::Fault(PrefixFault::Unstated))?;
        let jwk = PublicJwk::parse(member.clone()).map_err(|e| Unbound::Rule(Box::new(e)))?;
        Ok(BoundKey {
            key: VerificationKey::of(jwk),
            source: KeySource::Stated { evaluation },
        })
    }

    /// The Verifier's metadata an access evaluation's decision states: the object `member`, a
    /// node of that decision's context. A node of a resolution's context binds no metadata.
    ///
    /// # Errors
    ///
    /// `member` lies in no access evaluation's decision context, which ends the authentication
    /// with the wallet's fault ([`PrefixFault::Unstated`]). The member is no object, or its
    /// `vp_formats_supported` or `jwks` breaks C6 (A6, [`Unbound::Rule`] with a
    /// [`MetadataError`]).
    pub fn metadata(&self, member: &Node<'static>) -> Result<StatedMetadata, Unbound> {
        if self.decision_holding(member).is_none() {
            return Err(Unbound::Fault(PrefixFault::Unstated));
        }
        let object = member
            .as_object()
            .ok_or(Unbound::Rule(Box::new(MetadataError::NotObject)))?;
        ClientMetadata::of(object.clone())
            .map(StatedMetadata)
            .map_err(|breach| Unbound::Rule(Box::new(breach)))
    }

    /// The place of the access evaluation whose decision context holds `member`.
    fn decision_holding(&self, member: &Node<'static>) -> Option<usize> {
        self.each().iter().position(|reply| {
            matches!(reply.question(), Evaluation::Decide { .. })
                && reply
                    .answer()
                    .context
                    .as_ref()
                    .is_some_and(|context| holds(context, member))
        })
    }

    /// The key the core reads of the resource of the claim's access evaluation at `evaluation`:
    /// the key the resource's type names, the one the trust service evaluated.
    /// - `x5c`: the key of `properties.x5c`'s first certificate. RFC 7515 §4.1.6: "The
    ///   certificate containing the public key corresponding to the key used to digitally sign
    ///   the JWS MUST be the first certificate."
    /// - `jwk`: the public JWK `properties.jwk` (RFC 7517).
    ///
    /// # Errors
    ///
    /// The claim asked no access evaluation at `evaluation` ([`PrefixFault::Unasked`]); the
    /// resource's type has no reader, or the resource holds no key its reader reads
    /// ([`PrefixFault::Underived`]). Each ends the authentication with the wallet's fault.
    pub fn derived(&self, evaluation: usize) -> Result<BoundKey, Unbound> {
        let Some(Evaluation::Decide { resource, .. }) =
            self.each().get(evaluation).map(Reply::question)
        else {
            return Err(Unbound::Fault(PrefixFault::Unasked { evaluation }));
        };
        let key =
            resource_key(resource).ok_or(Unbound::Fault(PrefixFault::Underived { evaluation }))?;
        Ok(BoundKey {
            key,
            source: KeySource::Resource { evaluation },
        })
    }
}

/// The key a resource of a type the core reads names ([`Decided::derived`]); `None` for
/// another type, and for a resource without that key.
fn resource_key(resource: &Entity) -> Option<VerificationKey> {
    let properties = resource.properties.as_ref()?;
    match resource.kind.as_str() {
        "x5c" => {
            let first = properties.get("x5c")?.as_array()?.first()?.as_str()?;
            VerificationKey::of_certificate(&STANDARD.decode(first).ok()?)
        }
        "jwk" => PublicJwk::parse(properties.get("jwk")?.clone())
            .ok()
            .map(VerificationKey::of),
        _ => None,
    }
}

/// Whether `target` is a node of `object`.
fn holds(object: &Object<'static>, target: &Node<'static>) -> bool {
    object
        .members()
        .iter()
        .any(|member| within(&member.value, target))
}

/// Whether `target` is `node` or a node below it.
fn within(node: &Node<'static>, target: &Node<'static>) -> bool {
    ptr::eq(node, target)
        || match node {
            Node::Object(object) => holds(object, target),
            Node::Array(items) => items.iter().any(|item| within(item, target)),
            Node::Null | Node::Bool(_) | Node::Number(_) | Node::String(_) => false,
        }
}
