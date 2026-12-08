//! A claim the `openid_federation` prefix read: the Entity's resolution and the Verifier's trust
//! as two evaluations, then the key and the metadata the trust decision states (§5.9.3).

use std::borrow::Cow;

use fluent_uri::Uri;
use fluent_uri::component::{Host, Scheme};
use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    BoundKey, ClaimChannel, ClientBinding, ClientClaim, EndpointBasis, PrefixClaim, Unbound,
    Verifying, Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::Skew;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::request::MetadataError;
use siros_openid4vp::uri::ResponseUri;

use crate::FederationRefusal;

const HTTPS: &Scheme = Scheme::new_or_panic("https");
/// The Trust Registry Profile's subject type for a resolution: a DID or a URL.
const KEY: EntityType = siros_syntax::checked!(EntityType, "key");
const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const KID: EntityType = siros_syntax::checked!(EntityType, "kid");
const JWKS: EntityType = siros_syntax::checked!(EntityType, "jwks");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");
/// The Entity Type of a Credential Verifier's metadata (OpenID Federation for Wallet
/// Architectures §6.4).
const VERIFIER_METADATA: &str = "openid_credential_verifier";

/// Whether a text is an Entity Identifier (OpenID Federation §1.2): a URL of the `https` scheme
/// with a non-empty host. A port and a path may follow the host. A userinfo, a query or a
/// fragment refuses it.
fn entity_identifier(text: &str) -> bool {
    Uri::parse(text).is_ok_and(|uri| {
        uri.scheme() == HTTPS
            && uri.query().is_none()
            && uri.fragment().is_none()
            && uri.authority().is_some_and(|authority| {
                authority.userinfo().is_none()
                    && match authority.host_parsed() {
                        Host::RegName(name) => !name.as_str().is_empty(),
                        _ => true,
                    }
            })
    })
}

/// A claim read by the `openid_federation` prefix: the claim, its Entity Identifier, its
/// `trust_chain` as received and its `kid`.
pub(crate) struct FederationClaim<'c> {
    claim: ClientClaim<'c>,
    entity: EntityId,
    trust_chain: Option<Node<'static>>,
    kid: Option<EntityId>,
}

impl<'c> FederationClaim<'c> {
    /// The claim. The original identifier is an Entity Identifier. A `trust_chain` is a non-empty
    /// array of strings. It comes from the protected header (OpenID Federation §4.3) or the
    /// Request Object's parameter (§5.9.3: "The Authorization Request MAY also contain a
    /// trust_chain parameter"). When both hold one, they are equal. A `kid` is non-empty.
    ///
    /// The Request Object follows OpenID Federation 1.0 §12.1.1.1 (§5.9.3: "Processing rules
    /// given in [OpenID.Federation] MUST be followed"):
    /// - `sub` is absent;
    /// - `jti` is a string (RFC 7519 §4.1.7);
    /// - `exp` is present. The core checks its value (A9).
    pub(crate) fn read(claim: ClientClaim<'c>) -> Result<Self, FederationRefusal> {
        let original = claim.original();
        let entity = Some(original)
            .filter(|original| entity_identifier(original))
            .and_then(|original| EntityId::parse(original.to_owned()))
            .ok_or_else(|| FederationRefusal::EntityIdentifier {
                original: original.to_owned(),
            })?;
        let header = claim.signed().header();
        let chain = match (
            header.member("trust_chain"),
            claim.parameters().json("trust_chain"),
        ) {
            (Some(header), Some(parameter)) if header != parameter => {
                return Err(FederationRefusal::TrustChainDiffers);
            }
            (Some(chain), _) | (None, Some(chain)) => Some(chain),
            (None, None) => None,
        };
        let trust_chain = chain
            .map(|chain| {
                chain
                    .as_array()
                    .filter(|statements| {
                        !statements.is_empty() && statements.iter().all(|s| s.as_str().is_some())
                    })
                    .map(|_| chain.clone().into_owned())
                    .ok_or(FederationRefusal::TrustChain)
            })
            .transpose()?;
        let kid = header
            .kid()
            .map(|kid| EntityId::parse(kid.as_str().to_owned()).ok_or(FederationRefusal::Kid))
            .transpose()?;
        let parameters = claim.parameters();
        if parameters.json("sub").is_some() {
            return Err(FederationRefusal::Sub);
        }
        if parameters.json("jti").and_then(Node::as_str).is_none() {
            return Err(FederationRefusal::Jti);
        }
        if parameters.json("exp").is_none() {
            return Err(FederationRefusal::Exp);
        }
        Ok(Self {
            claim,
            entity,
            trust_chain,
            kid,
        })
    }

    /// The Verifier's final metadata: the trust decision's
    /// `trust_metadata.metadata.openid_credential_verifier` member. A resolution's `Permit`
    /// grants nothing (AuthZEN Trust Registry Profile), so the metadata comes from the decision
    /// that grants.
    fn metadata<'d>(&self, trust: &'d Decision) -> Result<&'d Node<'static>, Unbound> {
        trust
            .context
            .as_ref()
            .and_then(|context| context.get("trust_metadata"))
            .and_then(|trust| trust.get("metadata"))
            .and_then(|metadata| metadata.get(VERIFIER_METADATA))
            .ok_or_else(|| {
                broken(FederationRefusal::MetadataAbsent {
                    entity: self.entity.as_str().to_owned(),
                })
            })
    }

    /// The keys of the metadata's `jwks`. A `jwks` that is no JWK Set breaks C6, which the
    /// core's reading of the metadata finds first (`Decided::metadata`).
    fn jwks<'m>(&self, metadata: &'m Node<'static>) -> Result<&'m [Node<'static>], Unbound> {
        match metadata.get("jwks") {
            Some(jwks) => jwks
                .get("keys")
                .and_then(Node::as_array)
                .ok_or_else(|| Unbound::Rule(Box::new(MetadataError::Jwks))),
            None if metadata.get("jwks_uri").is_some() => Err(broken(FederationRefusal::JwksUri)),
            None if metadata.get("signed_jwks_uri").is_some() => {
                Err(broken(FederationRefusal::SignedJwksUri))
            }
            None => Err(broken(FederationRefusal::JwksAbsent {
                entity: self.entity.as_str().to_owned(),
            })),
        }
    }

    /// The metadata's `jwks` key the `kid` names, for signatures. Without a `kid`, its one key
    /// that is not for encryption. The core binds it from the trust decision.
    fn key(&self, decided: &Decided<'_>, metadata: &Node<'static>) -> Result<BoundKey, Unbound> {
        let keys = self.jwks(metadata)?;
        let Some(kid) = &self.kid else {
            let signing: Vec<&Node<'static>> = keys
                .iter()
                .filter(|key| text(key, "use") != Some("enc"))
                .collect();
            let [key] = signing.as_slice() else {
                return Err(broken(FederationRefusal::Key { kid: None }));
            };
            return decided.stated(key);
        };
        let named: Vec<&Node<'static>> = keys
            .iter()
            .filter(|key| text(key, "kid") == Some(kid.as_str()))
            .collect();
        let [key] = named.as_slice() else {
            return Err(broken(FederationRefusal::Key {
                kid: Some(kid.as_str().to_owned()),
            }));
        };
        if text(key, "use") == Some("enc") {
            return Err(broken(FederationRefusal::KeyUse {
                kid: kid.as_str().to_owned(),
            }));
        }
        decided.stated(key)
    }
}

/// A JWK's string member.
fn text<'k>(key: &'k Node<'static>, name: &str) -> Option<&'k str> {
    key.get(name).and_then(Node::as_str)
}

/// The strings of a metadata member, when present.
fn uris<'m>(
    metadata: &'m Node<'static>,
    member: &'static str,
) -> Result<Option<Vec<&'m str>>, FederationRefusal> {
    metadata
        .get(member)
        .map(|uris| {
            uris.as_array()
                .and_then(|uris| uris.iter().map(Node::as_str).collect::<Option<Vec<_>>>())
                .ok_or(FederationRefusal::Uris { member })
        })
        .transpose()
}

/// The rule the decisions break (A6).
fn broken(rule: FederationRefusal) -> Unbound {
    Unbound::Rule(Box::new(rule) as Box<dyn Explain>)
}

/// The trust decision, the claim's second; the resolution's `Permit` before it grants nothing.
fn trust<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    let [_, trust] = decided.replies::<2>()?;
    Ok(trust.answer())
}

impl PrefixClaim for FederationClaim<'_> {
    /// The Entity's resolution: a subject of type `key` with the Entity Identifier, and the
    /// `trust_chain` in the context when the request carries one. Then the full Client
    /// Identifier as the subject, the action `credential-verifier`, and the claim's context with
    /// the `trust_chain`. The resource is the `kid` when the request names one, else the Entity's
    /// `jwks`.
    fn questions(&self) -> Vec<Evaluation> {
        let chained = |mut context: Object<'static>| {
            if let Some(chain) = &self.trust_chain {
                context.set(Cow::Borrowed("trust_chain"), chain.clone());
            }
            context
        };
        let resource = match &self.kid {
            Some(kid) => Entity {
                kind: KID,
                id: kid.clone(),
                properties: None,
            },
            None => Entity {
                kind: JWKS,
                id: self.entity.clone(),
                properties: None,
            },
        };
        vec![
            Evaluation::Resolve {
                subject: Entity {
                    kind: KEY,
                    id: self.entity.clone(),
                    properties: None,
                },
                context: self
                    .trust_chain
                    .is_some()
                    .then(|| chained(Object::default())),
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
                resource,
                context: Some(chained(self.claim.context())),
            },
        ]
    }

    /// From the trust decision:
    /// - the key of the metadata's `jwks` that the `kid` names;
    /// - the metadata, which replaces `client_metadata`;
    /// - the metadata's `redirect_uris` (Wallet Architectures draft 06 §6.4.1);
    /// - the decision's `name` as written (`ClaimText::Text`) and its `facts`.
    ///
    /// Metadata that names no key or omits the `request_uri` breaks the rule (A6,
    /// [`FederationRefusal`]). The core refuses metadata that breaks C6 and a key that is no
    /// public JWK (A6).
    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        context: &Context,
        _verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let trust = trust(&decided)?;
        let metadata = self.metadata(trust)?;
        let resolved = decided.metadata(metadata)?;
        let key = self.key(&decided, metadata)?;
        if let ClaimChannel::Uri { request_uri, .. } = self.claim.channel() {
            let listed = uris(metadata, "request_uris").map_err(broken)?;
            if listed.is_some_and(|uris| !uris.contains(&request_uri.as_str())) {
                return Err(broken(FederationRefusal::RequestUri {
                    request_uri: request_uri.as_str().to_owned(),
                }));
            }
        }
        let redirect_uris = uris(metadata, "redirect_uris")
            .map_err(broken)?
            .map(|uris| uris.into_iter().map(ToOwned::to_owned).collect());
        let vocabulary = Vocabulary::read(trust)?;
        Ok(ClientBinding {
            key,
            name: vocabulary.worded(context)?,
            facts: vocabulary.facts().cloned(),
            host: None,
            metadata: Some(resolved),
            redirect_uris,
        })
    }

    /// The metadata's `response_uris`, when present, list the `response_uri` exactly. The trust
    /// decision's `endpoints`, when present, list it too. A12 otherwise. Either list vouches
    /// (`Framework`). Without either list, the request vouches (`Request`).
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        let trust = trust(&decided)?;
        let listed = uris(self.metadata(trust)?, "response_uris").map_err(broken)?;
        let resolved = listed.map(|uris| uris.contains(&response_uri.as_str()));
        if resolved == Some(false) {
            return Err(Unbound::Endpoint);
        }
        match Vocabulary::read(trust)?.vouches(response_uri) {
            Some(vouched) => vouched,
            None if resolved == Some(true) => Ok(EndpointBasis::Framework),
            None => Ok(EndpointBasis::Request),
        }
    }
}
