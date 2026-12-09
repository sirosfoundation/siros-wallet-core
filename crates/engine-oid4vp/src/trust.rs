//! The trust service the core path asks (design §4.2, Effects; reading 22): each of the core's
//! trust questions, put to the engine's ports, and the decision the core takes. [`PdpTrust`] is
//! the engine's mapping onto its `Pdp` port (design §10.4, gap G5).

use engine_core::Ports;
use engine_trust_map::{Reason, TrustMap};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};

/// The core's trust questions over the engine's ports.
///
/// # Implementing
///
/// `decide` answers one question. Every port error and every answer it cannot read is a `Deny`,
/// so the core fails closed. `refused` marks a `Deny` that the deployment's own policy took on a
/// Verifier the trust framework trusts, such as `main`'s registration policy under `enforce`
/// (issue #194): the core path answers it `access_denied`, as `main` does.
#[async_trait::async_trait]
pub trait TrustService: Send + Sync {
    /// The answer to one question, over the flow's ports.
    async fn decide(&self, ports: &Ports, evaluation: &Evaluation) -> TrustAnswer;
}

/// A trust service's answer.
#[derive(Debug, Clone)]
pub struct TrustAnswer {
    /// The decision the core takes.
    pub decision: Decision,
    /// The deployment's policy refused a Verifier the trust framework trusts.
    pub refused: bool,
}

/// The trust service over the flow's `Pdp` port, under the deployment's registration policy
/// (`Ports::registration_policy`). engine-trust-map puts each question to the port in `main`'s
/// request shape (design §10.4, "The trust questions over the PDP port").
#[derive(Debug, Clone, Copy, Default)]
pub struct PdpTrust;

#[async_trait::async_trait]
impl TrustService for PdpTrust {
    /// `refused` holds for a `Deny` that the registration policy's `enforce` took on a trusted
    /// Verifier: the evaluation carries a finding. The core path then answers `access_denied`,
    /// as `main` answers a registration refusal (issue #194).
    async fn decide(&self, ports: &Ports, evaluation: &Evaluation) -> TrustAnswer {
        let answered = TrustMap::new(ports.pdp.as_ref(), ports.registration_policy)
            .answer(evaluation)
            .await;
        let refused = matches!(answered.decision().verdict, Verdict::Deny)
            && matches!(
                answered.reason(),
                Reason::Evaluated {
                    finding: Some(_),
                    ..
                }
            );
        TrustAnswer {
            decision: answered.into_decision(),
            refused,
        }
    }
}
