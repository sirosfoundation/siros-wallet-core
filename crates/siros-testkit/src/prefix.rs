//! The test Verifier's Client Identifier Prefix (`test:`) and a trust service double, for the
//! tests of Verifier authentication: the prefix asks about the test Verifier's key
//! ([`verifier_key`]) as its resource and binds it from there, and vouches for the `response_uri` as the decision's `endpoints` list it, else on the basis it
//! was made with; the trust service answers as configured, and under a WE BUILD build refuses a
//! request without a registration certificate in its `verifier_info` (CS-02 §7.1). A
//! [`FederatedPrefix`] declares that its trust framework supplies the Verifier's metadata. A
//! [`FaultyPrefix`] breaks the core's contract with its plug-ins, for the core's faults.
//!
//! [`verifier_key`]: crate::jose::verifier_key

use std::borrow::Cow;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    ClientBinding, ClientClaim, ClientPrefix, EndpointBasis, MetadataSource, PrefixClaim,
    PrefixHost, PrefixName, Unbound, Verifying, Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation, Reply, Verdict,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::ids::DnsName;
use siros_openid4vp::jose::Skew;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::uri::ResponseUri;

use crate::format::DoubleText;
use crate::jose::verifier_key;

const TEST: PrefixName = siros_syntax::checked!(PrefixName, "test");
const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const JWK: EntityType = siros_syntax::checked!(EntityType, "jwk");
const X5C: EntityType = siros_syntax::checked!(EntityType, "x5c");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// The `test` prefix. Without `endpoints` in the decision, `Request` vouches for any
/// `response_uri` the request names, as `x509_hash` does; `Framework(host)` for one on the host,
/// as `x509_san_dns` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestPrefix {
    /// The request names the endpoint.
    Request,
    /// The identifier names the endpoint's host.
    Framework(DnsName<'static>),
}

impl ClientPrefix for TestPrefix {
    fn name(&self) -> PrefixName {
        TEST
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for TestPrefix {
    /// The claim, with the test Verifier's key; the test doubles' fault when the key does not
    /// derive.
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let key = verifier_key().map_err(|fault| Box::new(fault) as Box<dyn Explain>)?;
        Ok(Box::new(TestClaim {
            prefix: self,
            claim,
            jwk: Node::Object(key.jwk().object().clone()),
        }))
    }
}

/// The test prefix under another name: a Client Identifier of a registered prefix's name, its key
/// and endpoint the test prefix's.
#[derive(Debug, Clone)]
pub struct NamedPrefix {
    /// The name.
    pub name: PrefixName,
    /// What it binds and vouches for.
    pub prefix: TestPrefix,
}

impl ClientPrefix for NamedPrefix {
    fn name(&self) -> PrefixName {
        self.name
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for NamedPrefix {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        self.prefix.claim(claim, host)
    }
}

/// The test prefix under the declaration that its trust framework supplies the Verifier's
/// metadata: the trust service's `metadata` replaces `client_metadata`.
#[derive(Debug, Clone)]
pub struct FederatedPrefix(pub TestPrefix);

impl ClientPrefix for FederatedPrefix {
    fn name(&self) -> PrefixName {
        TEST
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Framework
    }
}

impl<H> PrefixHost<H> for FederatedPrefix {
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        self.0.claim(claim, host)
    }
}

/// A `test` prefix that breaks the core's contract with its plug-ins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultyPrefix {
    /// It asks a resolution of the Client Identifier alone, and binds the `jwk` its decision
    /// states.
    ResolutionAlone,
    /// It asks about the test Verifier's key as the test prefix does, and binds a copy of the
    /// key it holds itself.
    KeyOutside,
    /// It asks a resolution of the Client Identifier, then about the test Verifier's key as the
    /// test prefix does, and binds the `jwk` the resolution's decision states.
    ResolutionKey,
    /// It asks about an `x5c` resource that carries the protected header's `x5c` and, beside
    /// it, the header's `jwk`; it binds the key the core reads of that resource.
    HeaderJwk,
}

impl ClientPrefix for FaultyPrefix {
    fn name(&self) -> PrefixName {
        TEST
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}

impl<H> PrefixHost<H> for FaultyPrefix {
    /// The claim, with the test Verifier's key; the test doubles' fault when the key does not
    /// derive.
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        _host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>> {
        let key = verifier_key().map_err(|fault| Box::new(fault) as Box<dyn Explain>)?;
        Ok(Box::new(FaultyClaim {
            prefix: *self,
            claim,
            jwk: Node::Object(key.jwk().object().clone()),
        }))
    }
}

/// A claim the faulty prefix read, with the test Verifier's public JWK.
struct FaultyClaim<'c> {
    prefix: FaultyPrefix,
    claim: ClientClaim<'c>,
    jwk: Node<'static>,
}

impl FaultyClaim<'_> {
    /// The resolution of the Client Identifier.
    fn resolution(&self) -> Evaluation {
        Evaluation::Resolve {
            subject: client(&self.claim),
            context: Some(self.claim.context()),
        }
    }

    /// The access evaluation of an `x5c` resource with the header's `x5c` and `jwk`.
    fn header_question(&self) -> Evaluation {
        let header = self.claim.signed().header();
        let mut properties = Object::default();
        for name in ["x5c", "jwk"] {
            if let Some(member) = header.member(name) {
                properties.set(Cow::Borrowed(name), member.clone().into_owned());
            }
        }
        Evaluation::Decide {
            subject: client(&self.claim),
            action: Action {
                name: VERIFIER,
                properties: None,
            },
            resource: Entity {
                kind: X5C,
                id: EntityId::from(self.claim.client_id()),
                properties: Some(properties),
            },
            context: Some(self.claim.context()),
        }
    }
}

impl PrefixClaim for FaultyClaim<'_> {
    fn questions(&self) -> Vec<Evaluation> {
        match self.prefix {
            FaultyPrefix::ResolutionAlone => vec![self.resolution()],
            FaultyPrefix::KeyOutside => vec![key_question(&self.claim, &self.jwk)],
            FaultyPrefix::ResolutionKey => {
                vec![self.resolution(), key_question(&self.claim, &self.jwk)]
            }
            FaultyPrefix::HeaderJwk => vec![self.header_question()],
        }
    }

    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        _context: &Context,
        _verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let key = match self.prefix {
            FaultyPrefix::ResolutionAlone => {
                let [resolution] = decided.replies::<1>()?;
                decided.stated(resolved(resolution)?)?
            }
            FaultyPrefix::KeyOutside => decided.stated(&self.jwk)?,
            FaultyPrefix::ResolutionKey => {
                let [resolution, _] = decided.replies::<2>()?;
                decided.stated(resolved(resolution)?)?
            }
            FaultyPrefix::HeaderJwk => decided.derived(0)?,
        };
        Ok(ClientBinding {
            key,
            name: None,
            facts: None,
            host: None,
            metadata: None,
            redirect_uris: None,
        })
    }

    fn endpoint(
        &self,
        _decided: Decided<'_>,
        _response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        Ok(EndpointBasis::Request)
    }
}

/// A claim the test prefix read, with the test Verifier's public JWK.
struct TestClaim<'c> {
    prefix: &'c TestPrefix,
    claim: ClientClaim<'c>,
    jwk: Node<'static>,
}

/// The Client Identifier as the subject.
fn client(claim: &ClientClaim<'_>) -> Entity {
    Entity {
        kind: CLIENT_ID,
        id: EntityId::from(claim.client_id()),
        properties: None,
    }
}

/// The access evaluation of the test prefix: the Client Identifier as the subject, the test key
/// as a `jwk` resource, the claim's context.
fn key_question(claim: &ClientClaim<'_>, jwk: &Node<'static>) -> Evaluation {
    Evaluation::Decide {
        subject: client(claim),
        action: Action {
            name: VERIFIER,
            properties: None,
        },
        resource: Entity {
            kind: JWK,
            id: EntityId::from(claim.client_id()),
            properties: Some(Object::single(Cow::Borrowed("jwk"), jwk.clone())),
        },
        context: Some(claim.context()),
    }
}

fn text(value: &str) -> Node<'static> {
    Node::String(Cow::Owned(value.to_owned()))
}

/// The `jwk` a resolution's decision states.
fn resolved(resolution: &Reply<Evaluation>) -> Result<&Node<'static>, Unbound> {
    resolution
        .answer()
        .context
        .as_ref()
        .and_then(|context| context.get("jwk"))
        .ok_or(Unbound::Denied)
}

/// The claim's one decision.
fn decision<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    let [reply] = decided.replies::<1>()?;
    Ok(reply.answer())
}

impl PrefixClaim for TestClaim<'_> {
    /// One evaluation: the Client Identifier as the subject, the test key as a `jwk` resource,
    /// the claim's context.
    fn questions(&self) -> Vec<Evaluation> {
        vec![key_question(&self.claim, &self.jwk)]
    }

    /// The key of the resource, the test Verifier's; the decision's `name` as written, worded by
    /// `context`, once display text admits it as a label (A6); its `facts`; its `metadata`, which
    /// replaces the request's under a [`FederatedPrefix`]; and under `Framework(host)` the host, as
    /// `x509_san_dns` binds its DNS name.
    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        context: &Context,
        _verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let decision = decision(&decided)?;
        let vocabulary = Vocabulary::read(decision)?;
        let metadata = decision
            .context
            .as_ref()
            .and_then(|context| context.get("metadata"))
            .map(|metadata| decided.metadata(metadata))
            .transpose()?;
        Ok(ClientBinding {
            key: decided.derived(0)?,
            name: vocabulary
                .name()
                .map(|name| context.resolve(&DoubleText::written(name)))
                .transpose()?,
            facts: vocabulary.facts().cloned(),
            host: match self.prefix {
                TestPrefix::Request => None,
                TestPrefix::Framework(host) => Some(host.clone()),
            },
            metadata,
            redirect_uris: None,
        })
    }

    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        if let Some(vouched) = Vocabulary::read(decision(&decided)?)?.vouches(response_uri) {
            return vouched;
        }
        match self.prefix {
            TestPrefix::Request => Ok(EndpointBasis::Request),
            TestPrefix::Framework(host)
                if response_uri.host().eq_ignore_ascii_case(host.as_str()) =>
            {
                Ok(EndpointBasis::Framework)
            }
            TestPrefix::Framework(_) => Err(Unbound::Endpoint),
        }
    }
}

/// Whether the trust service requires a registration certificate (CS-02 §7.1; reading 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration {
    /// HAIP's width: `verifier_info` is ignored.
    Ignored,
    /// The WE BUILD build: a request whose `verifier_info` holds no `registration_cert` is
    /// denied.
    Required,
}

/// The trust service double: its verdict, the name and facts it states, the endpoints it lists,
/// the metadata it resolved, and its registration rule.
#[derive(Debug, Clone)]
pub struct TestTrust {
    /// Permit or deny.
    pub verdict: Verdict,
    /// The name the consent shows.
    pub name: Option<String>,
    /// What the framework states about the Verifier.
    pub facts: Option<Object<'static>>,
    /// The endpoints the framework lists; `None` lists none.
    pub endpoints: Option<Vec<String>>,
    /// The Verifier's metadata the framework resolved, which replaces the request's
    /// `client_metadata`; `None` states none.
    pub metadata: Option<Object<'static>>,
    /// The registration rule.
    pub registration: Registration,
}

impl Default for TestTrust {
    /// Permits, names nothing, lists no endpoint, states no metadata, ignores `verifier_info`.
    fn default() -> Self {
        Self {
            verdict: Verdict::Permit,
            name: None,
            facts: None,
            endpoints: None,
            metadata: None,
            registration: Registration::Ignored,
        }
    }
}

impl TestTrust {
    /// The decision on an evaluation.
    #[must_use]
    pub fn decide(&self, evaluation: &Evaluation) -> Decision {
        let registered = evaluation
            .context()
            .and_then(|context| context.get("verifier_info"))
            .is_some_and(|info| {
                info.json_compact()
                    .to_string()
                    .contains("registration_cert")
            });
        let verdict = match self.registration {
            Registration::Required if !registered => Verdict::Deny,
            Registration::Ignored | Registration::Required => self.verdict,
        };
        let mut context = Object::default();
        if let Some(name) = &self.name {
            context.set(Cow::Borrowed("name"), text(name));
        }
        if let Some(facts) = &self.facts {
            context.set(Cow::Borrowed("facts"), Node::Object(facts.clone()));
        }
        if let Some(endpoints) = &self.endpoints {
            context.set(
                Cow::Borrowed("endpoints"),
                Node::Array(endpoints.iter().map(|uri| text(uri)).collect()),
            );
        }
        if let Some(metadata) = &self.metadata {
            context.set(Cow::Borrowed("metadata"), Node::Object(metadata.clone()));
        }
        Decision {
            verdict,
            context: (!context.members().is_empty()).then_some(context),
        }
    }
}
