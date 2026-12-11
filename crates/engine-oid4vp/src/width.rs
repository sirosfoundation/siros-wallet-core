//! The width list (design §10.4): the core's refusals of a request that `main`'s flow serves.
//! The dispatcher restarts a flow on `main`'s path for these alone. Every other refusal is
//! final, and its reply waits for the End-User. The list is closed: adding a rule is the
//! owner's decision.

use std::error::Error;

use siros_openid4vp::arrival::Unreadable;
use siros_openid4vp::authenticate::Unauthenticated;
use siros_openid4vp::jose::JwsError;
use siros_openid4vp::json::Node;
use siros_openid4vp::matching::CoreRule;
use siros_openid4vp::modes::KeyRule;
use siros_openid4vp::refusal::{Refusal, Refused};
use siros_openid4vp::request::Request;
use siros_openid4vp::routing::RoutingRule;

/// A rule of the width list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidthRule {
    /// U18: an Authorization Request URI that holds its parameters and no `request_uri` (HAIP
    /// §5.1). The core path reads such a URI under the `redirect_uri` prefix (OpenID4VP 1.0
    /// §5.9.3).
    ParametersInUri,
    /// U19: `request` by value (RFC 9101 §7).
    RequestByValue,
    /// U10, unsigned: a Request Object whose `alg` is `none` (RFC 8725 §3.2), or a body that is
    /// a JSON object; the core reads signed Request Objects alone (HAIP §5.1), and an Unsecured
    /// JWS under the `redirect_uri` prefix (OpenID4VP 1.0 §5.9.3).
    Unsigned,
    /// A2: a Client Identifier Prefix the core path registers no plug-in for, or none (§5.9.2,
    /// §5.9.3). The core path registers `x509_hash`, `x509_san_dns`, `x509_san_uri` and
    /// `decentralized_identifier`. `verifier_attestation` and `openid_federation` stay here: the
    /// PDP proxy's rules refuse the `verifier-attestation` action, a federation's key ids and
    /// its resolutions do not fit the PDP port's mapping, and `Pdp::resolve` carries no request
    /// context. A bare `https` Client Identifier, the drafts' `client_id_scheme=redirect_uri`, a
    /// pre-registered client, `did:mls` and the drafts' `did` stay here too, the last two WMP's.
    /// The core path serves the `redirect_uri` prefix, and refuses a signed request under it
    /// finally (A15).
    Prefix,
    /// A7: a Request Object signed under an `alg` outside HAIP's ES256 (HAIP §7) that `main`'s
    /// path verifies, such as ES384, ES512 or EdDSA. `main`'s path verifies the signature under
    /// the key the prefix binds, as `main` does. An `alg` neither path verifies is final.
    Algorithm,
    /// A12: a request by URI without `response_uri` (§8.2).
    NoEndpoint,
    /// C5: a `response_mode` the core path registers no mode for, such as `fragment` or `query`
    /// (§5.2, HAIP §5.1).
    Mode,
    /// C7: no key of `client_metadata.jwks` the JWE mode's key rule accepts (§8.3, HAIP §5).
    Key,
    /// O8: an `owf_payment_initiation` entry that the core's scheme of the type refuses, the
    /// core's C3 or C4 over such entries, or a credential a profile excludes for a query such an
    /// entry names. PaSO's rules narrow the type on the core path, and `main`'s path hands each
    /// entry to the host as received (the owner's decision O8; `crate::owf` states why no rule of
    /// them guards security).
    Owf,
    /// TS12: a TS12 entry of an unsigned request, or one whose `transaction_data_hashes_alg` is a
    /// string. siros-ts12 refuses both, and `main`'s path hands each entry to the host as
    /// received (TS12 §3.1; CS-12 §8.1; `crate::ts12` states why neither guards security).
    Ts12,
}

impl WidthRule {
    /// The rule's name, as the flow's progress reports it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParametersInUri => "U18",
            Self::RequestByValue => "U19",
            Self::Unsigned => "U10",
            Self::Prefix => "A2",
            Self::Algorithm => "A7",
            Self::NoEndpoint => "A12",
            Self::Mode => "C5",
            Self::Key => "C7",
            Self::Owf => "O8",
            Self::Ts12 => "TS12",
        }
    }
}

/// The width rule of an arrival's refusal; `body` is the Request Object's text when the core
/// read one.
pub(crate) fn of_arrival(cause: &Unreadable, body: Option<&str>) -> Option<WidthRule> {
    match cause {
        Unreadable::ParametersInUri => Some(WidthRule::ParametersInUri),
        Unreadable::RequestByValue => Some(WidthRule::RequestByValue),
        Unreadable::Jws(JwsError::Algorithm { alg: Some(alg) }) if alg == "none" => {
            Some(WidthRule::Unsigned)
        }
        Unreadable::Jws(_) if body.is_some_and(json_object) => Some(WidthRule::Unsigned),
        _ => None,
    }
}

/// Whether a text is a JSON object: an unsigned Request Object (RFC 9101 §5.2.3's
/// `application/json` form, which `main` reads).
pub(crate) fn json_object(text: &str) -> bool {
    matches!(Node::parse(text), Ok(Node::Object(_)))
}

/// The width rule of an authentication's refusal: a signature's (A2 or A7), a multisigned
/// request each of whose signatures one of them refuses (A11; the first's rule), or A12 without
/// a `response_uri`.
pub(crate) fn of_authentication(cause: &Unauthenticated) -> Option<WidthRule> {
    match cause {
        Unauthenticated::NoSignature(each) => {
            let mut rules = each.items().iter().map(of_signature);
            let first = rules.next()??;
            rules.all(|rule| rule.is_some()).then_some(first)
        }
        Unauthenticated::Endpoint { response_uri: None } => Some(WidthRule::NoEndpoint),
        other => of_signature(other),
    }
}

/// The width rule of one signature's refusal: A2, or A7 for an `alg` `main`'s path verifies.
fn of_signature(cause: &Unauthenticated) -> Option<WidthRule> {
    match cause {
        Unauthenticated::UnknownPrefix { .. } => Some(WidthRule::Prefix),
        Unauthenticated::Algorithm { alg } if crate::dispatch::main_verifies(alg) => {
            Some(WidthRule::Algorithm)
        }
        _ => None,
    }
}

/// A refusal as phase 1 reports it: its rule's id and its text.
pub(crate) fn key(refusal: &Refusal) -> (&'static str, String) {
    (refusal.rule().id(), refusal.text())
}

/// The width rule of phase 1's refusals, when each is C5, C7, O8 or TS12; `None` when one is
/// another rule, which is final. `request` is the request phase 1 read, `None` when it did not
/// read.
///
/// The schemes' narrowing refusals ([`crate::owf::narrowings`], [`crate::ts12::narrowings`]) each
/// match one of phase 1's refusals by its key, then leave. An equal refusal of another profile,
/// such as PaSO's own `Unsigned`, stays unmatched and final.
pub(crate) fn of_refused(refused: &Refused, request: Option<&Request<'_>>) -> Option<WidthRule> {
    let mut narrowings: Vec<Option<(WidthRule, (&'static str, String))>> = match request {
        Some(request) => crate::owf::narrowings(request)
            .into_iter()
            .map(|key| (WidthRule::Owf, key))
            .chain(
                crate::ts12::narrowings(request)
                    .into_iter()
                    .map(|key| (WidthRule::Ts12, key)),
            )
            .map(Some)
            .collect(),
        None => Vec::new(),
    };
    let mut rules = refused.refusals().iter().map(|refusal| {
        let made = key(refusal);
        if let Some((width, _)) = narrowings
            .iter_mut()
            .find(|narrowing| narrowing.as_ref().is_some_and(|(_, key)| *key == made))
            .and_then(Option::take)
        {
            return Some(width);
        }
        let rule: &dyn Error = refusal.rule();
        if let Some(routing) = rule.downcast_ref::<RoutingRule>() {
            matches!(routing, RoutingRule::DcApi { .. } | RoutingRule::Uri { .. })
                .then_some(WidthRule::Mode)
        } else if rule.downcast_ref::<KeyRule>().is_some() {
            Some(WidthRule::Key)
        } else if let Some(core) = rule.downcast_ref::<CoreRule>() {
            request
                .is_some_and(|request| crate::owf::core(request, core))
                .then_some(WidthRule::Owf)
        } else {
            None
        }
    });
    let first = rules.next()??;
    rules.all(|rule| rule.is_some()).then_some(first)
}
