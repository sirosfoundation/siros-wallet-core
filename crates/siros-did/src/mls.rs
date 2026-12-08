//! The `did:mls` method (wmp-mls §9; wmp-openid4x §7.9 option 3; spec PRs #49 and #60). A
//! `did:mls` DID names an MLS group by its RFC 9420 GroupId in base64url. The group is the
//! presentation's audience. Its DID document derives from the DID alone and holds no verification
//! method (spec PR #60). The Verifier signs the Request Object under its `x5c` leaf. The trust
//! service evaluates the Verifier by the leaf's `x509_hash` (origin/main efd6410e, issue #210).

use siros_explain::Explain;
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
use siros_x509::X5c;

use crate::{Did, DidRefusal, refused};

/// The method name of `did:mls`.
pub(crate) const MLS: &str = "mls";

const CLIENT_ID: EntityType = siros_syntax::checked!(EntityType, "client_id");
const VERIFIER: ActionName = siros_syntax::checked!(ActionName, "credential-verifier");

/// A `did:mls` claim: the claim, the chain of its protected header, and the Verifier's
/// `x509_hash` Client Identifier.
pub(crate) struct MlsClaim<'c> {
    claim: ClientClaim<'c>,
    chain: X5c,
    verifier: EntityId,
}

impl<'c> MlsClaim<'c> {
    /// The claim's `x5c` chain and its leaf's key (A5, `X509Refusal`). The `kid` stays unread: the
    /// document holds no verification method, and the `x5c` leaf names the key.
    pub(crate) fn read(claim: ClientClaim<'c>, did: &Did) -> Result<Self, Box<dyn Explain>> {
        let chain = X5c::of(claim.signed().header()).map_err(|rule| Box::new(rule) as _)?;
        // A5 refuses a leaf whose key no verifying module reads; the binding derives the key
        // again, from the resource the trust service permits.
        chain
            .leaf()
            .key()
            .map(drop)
            .map_err(|rule| Box::new(rule) as _)?;
        // The Verifier's identity in the form of an x509_hash Client Identifier (§5.9.3), so that
        // the trust service evaluates the Verifier as it evaluates an x509_hash request.
        let verifier = EntityId::parse(format!("x509_hash:{}", chain.leaf().hash().text()))
            .ok_or_else(|| {
                refused(DidRefusal::Syntax {
                    original: did.to_string(),
                })
            })?;
        Ok(Self {
            claim,
            chain,
            verifier,
        })
    }
}

/// The claim's one decision.
fn decision<'d>(decided: &Decided<'d>) -> Result<&'d Decision, Unbound> {
    let [reply] = decided.replies::<1>()?;
    Ok(reply.answer())
}

impl PrefixClaim for MlsClaim<'_> {
    /// One evaluation: the Verifier's `x509_hash` Client Identifier as the subject, the action
    /// `credential-verifier`, the chain as the resource, the claim's context. The group never
    /// reaches the subject: no registry lists a group the caller generated.
    fn questions(&self) -> Vec<Evaluation> {
        vec![Evaluation::Decide {
            subject: Entity {
                kind: CLIENT_ID,
                id: self.verifier.clone(),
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

    /// The key the core reads of the permitted `x5c` resource, its first certificate's, the
    /// decision's `name` as written (`ClaimText::Text`) and its `facts`.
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
            host: None,
            metadata: None,
            redirect_uris: None,
        })
    }

    /// The decision's `endpoints` vouch for a `response_uri` they list exactly (`Framework`);
    /// without them the request vouches.
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound> {
        Vocabulary::read(decision(&decided)?)?
            .vouches(response_uri)
            .unwrap_or(Ok(EndpointBasis::Request))
    }
}
