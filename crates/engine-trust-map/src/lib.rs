//! The wallet core's trust questions put to the engine's PDP port (design §10.4).
//!
//! The core asks each trust question as an [`Evaluation`], in the shape of the AuthZEN Trust
//! Registry Profile, and takes one [`Decision`] per question (design §4.2, Effects). The engine's
//! [`Pdp`] port keeps `main`'s request shape, which the backend's trust proxy binds.
//! [`TrustMap::answer`] puts one question to the port and reads the port's answer:
//!
//! - A `Decide` becomes [`Pdp::evaluate`], and a `Resolve` becomes [`Pdp::resolve`].
//! - Only an answer that trusts the subject gives `Permit`.
//! - Every port error gives `Deny`, and so does every question or answer the map cannot read.
//!
//! On the Verifier's own evaluation, the deployment's registration policy applies `main`'s
//! decision table (issue #194) in its three modes: `off`, `notify` and `enforce`.
//!
//! The crate is the engine's side of the trust service, which owns every rule on
//! `verifier_info` (design reading 22). It reads `verifier_info` as `main`'s engine reads it, to
//! give the PDP the context keys it evaluates. No `siros-*` crate depends on it.

#![deny(missing_docs)]
#![forbid(unsafe_code)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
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

mod decision;
mod question;
mod registration;
mod verifier_info;

use engine_ports::{
    EvaluationResponse, Pdp, PdpError, RegistrationFinding, RegistrationPolicyMode, ResolveResponse,
};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};

use question::{Asked, Role};
use registration::Policy;

/// The core's trust questions over a PDP port, under the deployment's registration policy.
pub struct TrustMap<'p> {
    pdp: &'p dyn Pdp,
    policy: RegistrationPolicyMode,
}

impl<'p> TrustMap<'p> {
    /// The map over `pdp`, under the deployment's registration policy mode. A tenant value in
    /// the PDP's answer can only tighten the mode (`main`
    /// `crates/engine-core/src/oid4vp/registration.rs:61-73`).
    #[must_use]
    pub const fn new(pdp: &'p dyn Pdp, policy: RegistrationPolicyMode) -> Self {
        Self { pdp, policy }
    }

    /// One question put to the port, and the decision on the port's answer.
    pub async fn answer(&self, evaluation: &Evaluation) -> Answered {
        match Asked::of(evaluation) {
            Err(unread) => Answered::denied(Reason::Unread(unread)),
            Ok(Asked::Resolution(request)) => decision::resolved(self.pdp.resolve(request).await),
            Ok(Asked::Evaluation { request, role }) => {
                let policy = match role {
                    Role::Verifier(certificate) => Some(Policy {
                        deployment: self.policy,
                        certificate,
                    }),
                    Role::Other => None,
                };
                decision::evaluated(self.pdp.evaluate(request).await, policy)
            }
        }
    }
}

/// The decision on one question, and the reason the map took it.
#[derive(Debug)]
pub struct Answered {
    decision: Decision,
    reason: Reason,
}

impl Answered {
    /// `Deny` for a reason.
    fn denied(reason: Reason) -> Self {
        Self {
            decision: Decision {
                verdict: Verdict::Deny,
                context: None,
            },
            reason,
        }
    }

    /// The decision the core takes.
    #[must_use]
    pub const fn decision(&self) -> &Decision {
        &self.decision
    }

    /// The decision the core takes, for `Pending::authenticate`.
    #[must_use]
    pub fn into_decision(self) -> Decision {
        self.decision
    }

    /// Why the map took the decision: what the engine reports to its host.
    #[must_use]
    pub const fn reason(&self) -> &Reason {
        &self.reason
    }
}

/// Why the map took its decision.
#[derive(Debug)]
pub enum Reason {
    /// The port evaluated the subject. `finding` is the registration finding the policy recorded
    /// on the Verifier's evaluation. Under `enforce` the finding gives `Deny`.
    Evaluated {
        /// The port's answer.
        response: EvaluationResponse,
        /// The finding, as `main`'s engine records it on its `VerifierInfo`.
        finding: Option<RegistrationFinding>,
    },
    /// The port resolved the subject.
    Resolved(ResolveResponse),
    /// The port failed, and the map fails closed (`main`
    /// `crates/engine-core/src/oid4vp/trust.rs:262-266`).
    Failed(PdpError),
    /// The map could not read the question or the port's answer.
    Unread(Unread),
}

/// What the map could not read. Each gives `Deny`.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// An `x5c` or `jwk` resource without its key, the member its type names.
    #[error("the {kind} resource holds no `{kind}` key")]
    Key {
        /// The resource's type.
        kind: &'static str,
    },
    /// A property the port has no place for: the subject's, the action's, or the resource's
    /// beside its key.
    #[error("the {entity}'s properties have no place in the port's request")]
    Properties {
        /// `subject`, `action` or `resource`.
        entity: &'static str,
    },
    /// A `client_id` subject whose id names no prefix (OpenID4VP 1.0 §5.9.1).
    #[error("the client_id subject {id} names no prefix")]
    Prefix {
        /// The subject's id.
        id: String,
    },
    /// `verifier_info` breaks a rule `main`'s engine refuses it under.
    #[error("verifier_info {0}")]
    VerifierInfo(&'static str),
    /// `attestation_jwt` in the context is no JWT whose payload is a JSON object.
    #[error("attestation_jwt holds no readable payload")]
    Attestation,
    /// The PDP's context is no JSON object.
    #[error("the PDP's context is no JSON object")]
    Context,
    /// The PDP's context holds `facts` that are no JSON object, where the finding goes.
    #[error("the PDP's facts are no JSON object")]
    Facts,
    /// The resolved document is no JSON text.
    #[error("the resolved document is no JSON text")]
    Document,
    /// A JSON value that does not convert between the core's reader and `serde_json`.
    #[error("a JSON value does not convert: {0}")]
    Json(String),
}
