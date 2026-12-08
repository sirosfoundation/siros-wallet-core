//! A claim the `verifier_attestation` prefix read: the attestation's claims, its issuer's key and
//! trust and the Verifier's trust as evaluations, then its signature and validity and the `cnf`
//! key bound (§5.9.3, §12).

use std::borrow::Cow;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    BoundKey, ClientBinding, ClientClaim, EndpointBasis, PrefixClaim, Unbound, Unverified,
    Verifying, Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::{CompactJws, PublicJwk, Skew, Validity};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::uri::ResponseUri;
use siros_x509::X5c;

use crate::AttestationRefusal;

const ISSUER: EntityType = siros_syntax::checked!(EntityType, "attestation_issuer");
const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const KID: EntityType = siros_syntax::checked!(EntityType, "kid");
const JWKS: EntityType = siros_syntax::checked!(EntityType, "jwks");
const JWK: EntityType = siros_syntax::checked!(EntityType, "jwk");
const ATTESTS: ActionName = siros_syntax::checked!(ActionName, "verifier-attestation");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// How the attestation names its issuer's key: its own `x5c`, whose leaf the trust service
/// permits; else the key the trust service resolves for the issuer, by the `kid` when the
/// attestation names one.
enum IssuerKey {
    /// The attestation's `x5c`.
    Chain(Box<X5c>),
    /// The trust service resolves the key; the attestation's `kid`, when it names one.
    Resolved(Option<EntityId>),
}

/// A claim read by the `verifier_attestation` prefix: the claim, the attestation as received,
/// and its claims as read.
pub(crate) struct AttestationClaim<'c> {
    claim: ClientClaim<'c>,
    attestation: CompactJws<'c>,
    iss: String,
    issuer: EntityId,
    validity: Validity,
    cnf: Node<'static>,
    redirect_uris: Option<Vec<String>>,
    issuer_key: IssuerKey,
}

impl<'c> AttestationClaim<'c> {
    /// The claim's attestation: the `jwt` header a compact JWS of `typ` `verifier-attestation+jwt`,
    /// its claims `iss`, `sub` the original Client Identifier, `exp`, `nbf` when present,
    /// `cnf.jwk` a public JWK, `redirect_uris` when present an array of strings, and its `x5c`
    /// when present. Without `x5c`, a `kid` is non-empty: an empty `kid` names no key (RFC 7515
    /// §4.1.4).
    pub(crate) fn read(claim: ClientClaim<'c>) -> Result<Self, AttestationRefusal> {
        let header = claim.signed().header();
        let jwt = header
            .member("jwt")
            .and_then(Node::as_str)
            .ok_or(AttestationRefusal::Jwt)?;
        let attestation = CompactJws::parse(jwt).map_err(AttestationRefusal::Jws)?;
        if !attestation.header().typ_is("verifier-attestation+jwt") {
            return Err(AttestationRefusal::Typ {
                typ: attestation
                    .header()
                    .typ()
                    .map(|typ| typ.as_str().to_owned()),
            });
        }
        let payload = Node::parse(attestation.payload()).map_err(AttestationRefusal::Json)?;
        let claims = payload.as_object().ok_or(AttestationRefusal::Claims)?;
        let text = |name: &str| claims.get(name).and_then(Node::as_str);
        let iss = text("iss").ok_or(AttestationRefusal::Iss)?.to_owned();
        let sub = text("sub").ok_or(AttestationRefusal::Sub)?;
        if sub != claim.original() {
            return Err(AttestationRefusal::Subject {
                sub: sub.to_owned(),
                original: claim.original().to_owned(),
            });
        }
        let validity = Validity::of(claims).map_err(AttestationRefusal::Validity)?;
        if validity.exp().is_none() {
            return Err(AttestationRefusal::Exp);
        }
        let jwk = claims
            .get("cnf")
            .and_then(|cnf| cnf.get("jwk"))
            .ok_or(AttestationRefusal::Cnf)?;
        // A5 refuses a `cnf.jwk` that is no public JWK; the binding reads it again from the
        // verified claims.
        PublicJwk::parse(jwk.clone())
            .map(drop)
            .map_err(AttestationRefusal::CnfKey)?;
        let redirect_uris = claims
            .get("redirect_uris")
            .map(|uris| {
                uris.as_array()
                    .and_then(|uris| {
                        uris.iter()
                            .map(|uri| uri.as_str().map(ToOwned::to_owned))
                            .collect::<Option<Vec<_>>>()
                    })
                    .ok_or(AttestationRefusal::RedirectUris)
            })
            .transpose()?;
        let issuer_key = match attestation.header().member("x5c") {
            None => IssuerKey::Resolved(
                attestation
                    .header()
                    .kid()
                    .map(|kid| {
                        EntityId::parse(kid.as_str().to_owned()).ok_or(AttestationRefusal::Kid)
                    })
                    .transpose()?,
            ),
            Some(_) => {
                let chain = X5c::of(attestation.header()).map_err(AttestationRefusal::Chain)?;
                // A5 refuses a leaf whose key no verifying module reads; the binding derives the
                // key again, from the resource the trust service permits.
                chain
                    .leaf()
                    .key()
                    .map(drop)
                    .map_err(AttestationRefusal::Chain)?;
                IssuerKey::Chain(Box::new(chain))
            }
        };
        let issuer = EntityId::parse(iss.clone()).ok_or(AttestationRefusal::Iss)?;
        let cnf = jwk.clone().into_owned();
        Ok(Self {
            claim,
            attestation,
            iss,
            issuer,
            validity,
            cnf,
            redirect_uris,
            issuer_key,
        })
    }

    /// The issuer's key: the leaf of the `x5c` the trust service permits, or the `jwk` the
    /// issuer's trust decision states; one and not both. A resolution's `Permit` grants nothing
    /// (AuthZEN Trust Registry Profile), so the key comes from the decision that grants.
    fn issuer_key(&self, decided: &Decided<'_>) -> Result<BoundKey, Unbound> {
        match &self.issuer_key {
            IssuerKey::Chain(_) => {
                let [issuer, _] = decided.replies::<2>()?;
                if stated(issuer.answer()).is_some() {
                    return Err(broken(AttestationRefusal::IssuerKeyTwice {
                        iss: self.iss.clone(),
                    }));
                }
                decided.derived(0)
            }
            IssuerKey::Resolved(_) => {
                let [_, issuer, _] = decided.replies::<3>()?;
                let jwk = stated(issuer.answer()).ok_or_else(|| {
                    broken(AttestationRefusal::IssuerKeyAbsent {
                        iss: self.iss.clone(),
                    })
                })?;
                decided.stated(jwk)
            }
        }
    }

    /// The `cnf` key of the attestation, verified under the issuer's key and inside its validity
    /// at `now`.
    fn cnf(
        &self,
        decided: &Decided<'_>,
        now: Timestamp,
        skew: Skew,
        verifying: Verifying<'_>,
    ) -> Result<BoundKey, Unbound> {
        let issuer = self.issuer_key(decided)?;
        let verified = verifying
            .verify(&issuer, &self.attestation)
            .map_err(|unverified| {
                broken(match unverified {
                    Unverified::Algorithm { alg } => AttestationRefusal::Algorithm { alg },
                    Unverified::Signature(_) => AttestationRefusal::Signature,
                    Unverified::Json(e) => AttestationRefusal::Json(e),
                    Unverified::Claims => AttestationRefusal::Claims,
                })
            })?;
        self.validity
            .check(now, skew)
            .map_err(|e| broken(AttestationRefusal::Validity(e)))?;
        let jwk = verified
            .claims()
            .get("cnf")
            .and_then(|cnf| cnf.get("jwk"))
            .ok_or_else(|| broken(AttestationRefusal::Cnf))?;
        verified.key(jwk)
    }
}

/// The rule the decisions break (A6).
fn broken(rule: AttestationRefusal) -> Unbound {
    Unbound::Rule(Box::new(rule) as Box<dyn Explain>)
}

/// The `jwk` a decision states for the issuer.
fn stated(decision: &Decision) -> Option<&Node<'static>> {
    decision
        .context
        .as_ref()
        .and_then(|context| context.get("jwk"))
}

impl AttestationClaim<'_> {
    /// The decision on the Verifier: the claim's last.
    fn verifier<'d>(&self, decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
        let verifier = match &self.issuer_key {
            IssuerKey::Chain(_) => {
                let [_, verifier] = decided.replies::<2>()?;
                verifier
            }
            IssuerKey::Resolved(_) => {
                let [_, _, verifier] = decided.replies::<3>()?;
                verifier
            }
        };
        Ok(verifier.answer())
    }

    /// The issuer as the evaluations' subject.
    fn subject(&self) -> Entity {
        Entity {
            kind: ISSUER,
            id: self.issuer.clone(),
            properties: None,
        }
    }
}

impl PrefixClaim for AttestationClaim<'_> {
    /// The issuer's trust for Verifier Attestations, then the Verifier's trust.
    ///
    /// With the attestation's `x5c`, the issuer's access evaluation takes the chain as the
    /// resource. Without it, the issuer's resolution comes first, with the attestation's `kid` in
    /// its context when it names one. The access evaluation then takes the `kid` as the resource,
    /// else the issuer's JWK Set. Its subject is the issuer and its action `verifier-attestation`.
    /// Its `Permit` asserts that the resource's key belongs to the issuer.
    ///
    /// The Verifier's access evaluation takes the full Client Identifier as the subject, the
    /// action `credential-verifier`, and the attestation's `cnf` JWK as a `jwk` resource. Its
    /// decision names the Verifier: `name`, `facts` and `endpoints` describe the Client
    /// Identifier.
    ///
    /// Each context is the claim's, with the attestation and its `sub`.
    fn questions(&self) -> Vec<Evaluation> {
        let text = |value: &str| Node::String(Cow::Owned(value.to_owned()));
        let mut context = self.claim.context();
        context.set(
            Cow::Borrowed("attestation_jwt"),
            text(self.attestation.text()),
        );
        context.set(
            Cow::Borrowed("attestation_subject"),
            text(self.claim.original()),
        );
        let verifier = Evaluation::Decide {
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
                kind: JWK,
                id: EntityId::from(self.claim.client_id()),
                properties: Some(Object::single(Cow::Borrowed("jwk"), self.cnf.clone())),
            },
            context: Some(context.clone()),
        };
        let decide = |resource| Evaluation::Decide {
            subject: self.subject(),
            action: Action {
                name: ATTESTS,
                properties: None,
            },
            resource,
            context: Some(context),
        };
        match &self.issuer_key {
            IssuerKey::Chain(chain) => vec![decide(chain.resource()), verifier],
            IssuerKey::Resolved(kid) => {
                let resolution = Evaluation::Resolve {
                    subject: self.subject(),
                    context: kid.as_ref().map(|kid| {
                        let mut named = Object::default();
                        named.set(
                            Cow::Borrowed("kid"),
                            Node::String(Cow::Owned(kid.as_str().to_owned())),
                        );
                        named
                    }),
                };
                let resource = match kid {
                    Some(kid) => Entity {
                        kind: KID,
                        id: kid.clone(),
                        properties: None,
                    },
                    None => Entity {
                        kind: JWKS,
                        id: self.issuer.clone(),
                        properties: None,
                    },
                };
                vec![resolution, decide(resource), verifier]
            }
        }
    }

    /// The attestation verified under its issuer's key at `now`: the `cnf` key of its verified
    /// claims, which the core verifies the Request Object under (A8). The decision on the
    /// Verifier gives its `name` as written (`ClaimText::Text`) and its `facts`. An attestation
    /// that does not verify breaks the rule (A6, [`AttestationRefusal`]).
    fn bind(
        &self,
        decided: Decided<'_>,
        now: Timestamp,
        skew: Skew,
        context: &Context,
        verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let key = self.cnf(&decided, now, skew, verifying)?;
        let vocabulary = Vocabulary::read(self.verifier(&decided)?)?;
        Ok(ClientBinding {
            key,
            name: vocabulary.worded(context)?,
            facts: vocabulary.facts().cloned(),
            host: None,
            metadata: None,
            redirect_uris: None,
        })
    }

    /// The attestation's `redirect_uris`, when present, list the `response_uri` exactly
    /// (§5.9.3); the decision on the Verifier's `endpoints`, when present, list it too. Either
    /// list vouches (`Framework`); without both the request vouches. A12 otherwise.
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        let attested = self
            .redirect_uris
            .as_ref()
            .map(|uris| uris.iter().any(|uri| uri == response_uri.as_str()));
        if attested == Some(false) {
            return Err(Unbound::Endpoint);
        }
        match Vocabulary::read(self.verifier(&decided)?)?.vouches(response_uri) {
            Some(vouched) => vouched,
            None if attested == Some(true) => Ok(EndpointBasis::Framework),
            None => Ok(EndpointBasis::Request),
        }
    }
}
