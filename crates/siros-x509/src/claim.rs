//! A claim an X.509 prefix read: its evaluation in AuthZEN's shape, the binding of the leaf's key
//! from the decision, and the endpoint rule (§5.9.3, §15.8.2).

use siros_i18n::Context;
use siros_openid4vp::authenticate::{
    ClientBinding, ClientClaim, EndpointBasis, PrefixClaim, Unbound, Verifying, Vocabulary,
};
use siros_openid4vp::effects::{
    Action, ActionName, Decided, Decision, Entity, EntityId, EntityType, Evaluation,
};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::Skew;
use siros_openid4vp::uri::ResponseUri;

use crate::chain::X5c;
use crate::names::{SanDnsName, SanUri};

const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// What vouches for the `response_uri` without `endpoints` in the decision.
pub(crate) enum Rule {
    /// `x509_hash`: the request names it.
    Hash,
    /// `x509_san_dns`: the certificate names its host.
    San(SanDnsName),
    /// `x509_san_uri`: the certificate names it.
    SanUri(SanUri),
}

/// A claim read by an X.509 prefix: the claim, its chain, the endpoint rule.
pub(crate) struct X509Claim<'c> {
    claim: ClientClaim<'c>,
    chain: X5c,
    rule: Rule,
}

impl<'c> X509Claim<'c> {
    pub(crate) const fn new(claim: ClientClaim<'c>, chain: X5c, rule: Rule) -> Self {
        Self { claim, chain, rule }
    }
}

/// The decision on the claim's one evaluation.
fn decision<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    let [reply] = decided.replies::<1>()?;
    Ok(reply.answer())
}

impl PrefixClaim for X509Claim<'_> {
    /// One evaluation: the full Client Identifier as the subject, the action
    /// `credential-verifier`, the leaf hash as the resource with each `x5c` item as received.
    fn questions(&self) -> Vec<Evaluation> {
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
            resource: self.chain.resource(),
            context: Some(self.claim.context()),
        }]
    }

    /// The decision binds the key the core reads of the `x5c` resource, its first certificate's,
    /// the decision's `name` as written (`ClaimText::Text`) and its `facts`. `x509_san_dns` binds
    /// its DNS name as the host (§5.9.3). A context outside the vocabulary and a name that display
    /// text refuses as a label bind nothing (A6).
    fn bind(
        &self,
        decided: Decided<'_>,
        _now: Timestamp,
        _skew: Skew,
        context: &Context,
        _verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound> {
        let vocabulary = Vocabulary::read(decision(&decided)?)?;
        Ok(ClientBinding {
            key: decided.derived(0)?,
            name: vocabulary.worded(context)?,
            facts: vocabulary.facts().cloned(),
            host: match &self.rule {
                Rule::Hash | Rule::SanUri(_) => None,
                Rule::San(name) => Some(name.dns_name().clone()),
            },
            metadata: None,
            redirect_uris: None,
        })
    }

    /// The decision's `endpoints` vouch for a `response_uri` they list exactly (`Framework`).
    /// Without them, `x509_hash` vouches by the request; `x509_san_dns` for a `response_uri` on
    /// the DNS name, and `x509_san_uri` for the URI itself (`Framework`).
    ///
    /// Draft 22 §7.2 sets `x509_san_uri`'s rule: the `response_uri` "MUST be a value that the
    /// client would be permitted to use as redirect_uri" under §5.10. Section 5.10.4 says "the
    /// redirect_uri value MUST match the Client Identifier". The certificate vouches for the
    /// endpoint, so the match is RFC 5280 §7.4's comparison. That comparison decides which URI a
    /// uniformResourceIdentifier entry names ([`SanUri::locates`]).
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
            Rule::SanUri(uri) if uri.locates(response_uri) => Ok(EndpointBasis::Framework),
            Rule::SanUri(_) => Err(Unbound::Endpoint),
        }
    }
}
