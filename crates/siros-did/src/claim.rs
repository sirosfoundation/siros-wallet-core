//! A claim the `decentralized_identifier` prefix read: the DID's resolution and the Verifier's
//! trust as two evaluations, then the key of the `kid`'s verification method from the document
//! the trust decision states (§5.9.3).

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    BoundKey, ClientBinding, ClientClaim, EndpointBasis, PrefixClaim, Unbound, Verifying,
    Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::Skew;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::uri::ResponseUri;

use crate::DidRefusal;
use crate::did::{Did, DidUrl};

/// The Trust Registry Profile's subject type for a resolution: a DID or a URL.
const KEY: EntityType = siros_syntax::checked!(EntityType, "key");
const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const KID: EntityType = siros_syntax::checked!(EntityType, "kid");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");
/// The verification relationships under which a method signs a Request Object: authentication
/// (DID Core §5.3.1) and assertion (§5.3.2).
const RELATIONSHIPS: [&str; 2] = ["authentication", "assertionMethod"];

/// A claim read by the `decentralized_identifier` prefix: the claim, its DID and its `kid`, and
/// each as an evaluation's id.
pub(crate) struct DidClaim<'c> {
    pub(crate) claim: ClientClaim<'c>,
    pub(crate) did: Did,
    pub(crate) kid: DidUrl,
    pub(crate) did_id: EntityId,
    pub(crate) kid_id: EntityId,
}

impl DidClaim<'_> {
    /// The key of the `kid`'s verification method in the document the trust decision states, as
    /// the core binds it from that decision. A resolution's `Permit` grants nothing (AuthZEN
    /// Trust Registry Profile), so the key comes from the decision that grants.
    fn key(&self, decided: &Decided<'_>, trust: &Decision) -> Result<BoundKey, Unbound> {
        let document = trust
            .context
            .as_ref()
            .and_then(|context| context.get("trust_metadata"))
            .and_then(Node::as_object)
            .ok_or_else(|| {
                broken(DidRefusal::DocumentAbsent {
                    did: self.did.to_string(),
                })
            })?;
        let id = document.get("id").and_then(Node::as_str);
        if id != Some(self.did.as_str()) {
            return Err(broken(DidRefusal::DocumentId {
                id: id.map(ToOwned::to_owned),
                did: self.did.to_string(),
            }));
        }
        let methods = document
            .get("verificationMethod")
            .and_then(Node::as_array)
            .ok_or_else(|| broken(DidRefusal::Methods))?;
        let method = self.method(methods)?;
        self.authorized(document)?;
        let jwk = method.get("publicKeyJwk").ok_or_else(|| {
            broken(DidRefusal::JwkAbsent {
                kid: self.kid.to_string(),
            })
        })?;
        decided.stated(jwk)
    }

    /// The one verification method whose `id` is the `kid`, written in full or relative.
    fn method<'d>(&self, methods: &'d [Node<'static>]) -> Result<&'d Object<'static>, Unbound> {
        let mut named = Vec::new();
        for method in methods {
            let object = method
                .as_object()
                .ok_or_else(|| broken(DidRefusal::Methods))?;
            let id = object
                .get("id")
                .and_then(Node::as_str)
                .ok_or_else(|| broken(DidRefusal::Methods))?;
            if self.kid.named_by(id) {
                named.push(object);
            }
        }
        match named.as_slice() {
            [method] => Ok(method),
            [] => Err(broken(DidRefusal::MethodAbsent {
                kid: self.kid.to_string(),
            })),
            [_, _, ..] => Err(broken(DidRefusal::MethodTwice {
                kid: self.kid.to_string(),
            })),
        }
    }

    /// `authentication` or `assertionMethod` references the `kid`'s method, in full or relative
    /// (DID Core §5.3). A method embedded in a relationship authorizes only itself, and it lies
    /// outside `verificationMethod`, where §5.9.3 takes the key from.
    fn authorized(&self, document: &Object<'static>) -> Result<(), Unbound> {
        let mut referenced = false;
        for property in RELATIONSHIPS {
            let Some(value) = document.get(property) else {
                continue;
            };
            let malformed = || {
                broken(DidRefusal::Relationship {
                    property: property.to_owned(),
                })
            };
            for item in value.as_array().ok_or_else(malformed)? {
                match item {
                    Node::String(reference) => referenced |= self.kid.named_by(reference),
                    Node::Object(embedded)
                        if embedded.get("id").and_then(Node::as_str).is_some() => {}
                    Node::Object(_)
                    | Node::Null
                    | Node::Bool(_)
                    | Node::Number(_)
                    | Node::Array(_) => return Err(malformed()),
                }
            }
        }
        if referenced {
            Ok(())
        } else {
            Err(broken(DidRefusal::Unauthorized {
                kid: self.kid.to_string(),
            }))
        }
    }
}

/// The rule the decisions break (A6).
fn broken(rule: DidRefusal) -> Unbound {
    Unbound::Rule(Box::new(rule) as Box<dyn Explain>)
}

/// The trust decision, the claim's second; the resolution's `Permit` before it grants nothing.
fn trust<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    let [_, trust] = decided.replies::<2>()?;
    Ok(trust.answer())
}

impl PrefixClaim for DidClaim<'_> {
    /// The DID's resolution, its subject alone (the Trust Registry Profile's resolution request,
    /// origin/main 55275730's shape); then the full Client Identifier as the subject, the action
    /// `credential-verifier`, the `kid` as the resource, the claim's context.
    fn questions(&self) -> Vec<Evaluation> {
        vec![
            Evaluation::Resolve {
                subject: Entity {
                    kind: KEY,
                    id: self.did_id.clone(),
                    properties: None,
                },
                context: None,
            },
            Evaluation::Decide {
                subject: Entity {
                    kind: CLIENT_ID,
                    id: EntityId::from(self.claim.client_id()),
                    properties: None,
                },
                action: Action {
                    name: VERIFIER,
                    properties: None,
                },
                resource: Entity {
                    kind: KID,
                    id: self.kid_id.clone(),
                    properties: None,
                },
                context: Some(self.claim.context()),
            },
        ]
    }

    /// The key of the `kid`'s verification method in the document the trust decision states
    /// under `trust_metadata`, the decision's `name` as written (`ClaimText::Text`) and its
    /// `facts`. A document that names no single key for the `kid` breaks the rule (A6,
    /// [`DidRefusal`]); the core refuses a `publicKeyJwk` that is no public JWK (A6).
    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        context: &Context,
        _verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let trust = trust(&decided)?;
        let key = self.key(&decided, trust)?;
        let vocabulary = Vocabulary::read(trust)?;
        Ok(ClientBinding {
            key,
            name: vocabulary.worded(context)?,
            facts: vocabulary.facts().cloned(),
            host: None,
            metadata: None,
            redirect_uris: None,
        })
    }

    /// The trust decision's `endpoints` vouch for a `response_uri` they list exactly
    /// (`Framework`); without them the request vouches.
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        Vocabulary::read(trust(&decided)?)?
            .vouches(response_uri)
            .unwrap_or(Ok(EndpointBasis::Request))
    }
}
