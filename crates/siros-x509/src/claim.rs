//! A claim an X.509 prefix read: its evaluation in AuthZEN's shape, the binding of the leaf's key
//! from the decision, and the endpoint rule (§5.9.3, §15.8.2).

use std::borrow::Cow;

use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    ClientBinding, ClientClaim, EndpointBasis, PrefixClaim, Unbound, Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation, Verdict,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::{Skew, VerificationKey};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::uri::ResponseUri;

use crate::chain::X5c;
use crate::names::SanDnsName;

const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const X5C: EntityType = siros_syntax::checked!(EntityType, "x5c");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// What vouches for the `response_uri` without `endpoints` in the decision.
pub(crate) enum Rule {
    /// `x509_hash`: the request names it.
    Hash,
    /// `x509_san_dns`: the certificate names its host.
    San(SanDnsName),
}

/// A claim read by an X.509 prefix: the claim, its chain, the leaf's key, the endpoint rule.
pub(crate) struct X509Claim<'c> {
    claim: ClientClaim<'c>,
    chain: X5c,
    key: VerificationKey,
    rule: Rule,
}

impl<'c> X509Claim<'c> {
    pub(crate) const fn new(
        claim: ClientClaim<'c>,
        chain: X5c,
        key: VerificationKey,
        rule: Rule,
    ) -> Self {
        Self {
            claim,
            chain,
            key,
            rule,
        }
    }
}

/// The decision on the claim's one evaluation; another count binds nothing (A6).
fn decision<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    match decided.replies() {
        [reply] => Ok(reply.answer()),
        _ => Err(Unbound::Denied),
    }
}

impl PrefixClaim for X509Claim<'_> {
    /// One evaluation: the full Client Identifier as the subject, the action
    /// `credential-verifier`, the leaf hash as the resource with each `x5c` item as received.
    fn questions(&self) -> Vec<Evaluation> {
        let items = Node::Array(
            self.chain
                .certificates()
                .map(|certificate| Node::String(Cow::Owned(certificate.text().to_owned())))
                .collect(),
        );
        vec![Evaluation::Decide {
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
                kind: X5C,
                id: EntityId::digest(self.chain.leaf().hash().octets()),
                properties: Some(Object::single(Cow::Borrowed("x5c"), items)),
            },
            context: Some(self.claim.context()),
        }]
    }

    /// `Permit` binds the leaf's key, the decision's `name` as written (`ClaimText::Text`) and
    /// its `facts`. `x509_san_dns` binds its DNS name as the host (§5.9.3). `Deny`, a context
    /// outside the vocabulary and a name that display text refuses as a label bind nothing (A6).
    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        context: &Context,
    ) -> Result<ClientBinding, Unbound> {
        let decision = decision(&decided)?;
        if decision.verdict != Verdict::Permit {
            return Err(Unbound::Denied);
        }
        let vocabulary = Vocabulary::read(decision)?;
        Ok(ClientBinding {
            key: self.key.clone(),
            name: vocabulary.worded(context)?,
            facts: vocabulary.facts().cloned(),
            host: match &self.rule {
                Rule::Hash => None,
                Rule::San(name) => Some(name.dns_name().clone()),
            },
        })
    }

    /// The decision's `endpoints` vouch for a `response_uri` they list exactly (`Framework`).
    /// Without them, `x509_hash` vouches by the request; `x509_san_dns` for a `response_uri` on
    /// the DNS name (`Framework`).
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        if let Some(vouched) = Vocabulary::read(decision(&decided)?)?.vouches(response_uri) {
            return vouched;
        }
        match &self.rule {
            Rule::Hash => Ok(EndpointBasis::Request),
            Rule::San(name) if name.hosts(response_uri) => Ok(EndpointBasis::Framework),
            Rule::San(_) => Err(Unbound::Endpoint),
        }
    }
}
