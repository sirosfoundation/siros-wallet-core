//! The trust service the core path asks (design §4.2, Effects; reading 22): each of the core's
//! trust questions, put to the engine's ports, and the decision the core takes. The engine's
//! mapping onto its `Pdp` port implements it (design §10.4, gap G5).

use engine_core::Ports;
use siros_openid4vp::effects::{Decision, Evaluation};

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
