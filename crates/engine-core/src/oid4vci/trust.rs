//! Trust evaluation through the PDP port: the issuer's key material, the
//! PDP evaluate call, and the fail-closed rule — S3's core.

use engine_ports::{Pdp, PdpError};

use super::issuer_keys::IssuerKeys;

/// The trust decision the PDP answered.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TrustInfo {
    /// Whether the issuer (or verifier) is trusted.
    pub trusted: bool,
    /// The trust framework that made the decision, when there is one.
    #[serde(default)]
    pub framework: String,
    /// Why the decision was made (the PDP's reason).
    #[serde(default)]
    pub reason: String,
}

/// Why trust evaluation refused.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// The PDP is unreachable; the engine fails closed.
    #[error("oid4vci: PDP unreachable")]
    PdpUnreachable,
    /// The PDP answered an error; the engine fails closed.
    #[error("oid4vci: PDP error: {0}")]
    PdpError(String),
    /// The PDP answered untrusted; the flow refuses.
    #[error("oid4vci: untrusted issuer {issuer}: {reason}")]
    Untrusted {
        /// The issuer that was refused.
        issuer: String,
        /// The PDP's reason.
        reason: String,
    },
}

/// Evaluates the issuer's trust through the PDP port: one evaluation per key set
/// [`IssuerKeys::evaluations`] judges. The issuer is trusted when each evaluation trusts it.
///
/// The P0.6-verified behaviour:
/// - **Fail closed**: a PDP that is unreachable or answers an error fails
///   the flow — never a fallback to client-asserted trust. The Go code's
///   exact words: "A configured PDP that errors returns above and never
///   falls through."
/// - The first untrusted answer refuses the flow with the PDP's reason.
///
/// The decision's reason is the first evaluation's.
pub async fn evaluate_issuer_trust(
    pdp: &dyn Pdp,
    issuer: &str,
    keys: &IssuerKeys,
) -> Result<TrustInfo, TrustError> {
    let mut reason = None;
    for request in keys.evaluations(issuer) {
        let response = pdp.evaluate(request).await.map_err(|err| match err {
            PdpError::Unreachable => TrustError::PdpUnreachable,
            PdpError::Error(detail) => TrustError::PdpError(detail),
            PdpError::NotImplemented => TrustError::PdpError("PDP not implemented".to_owned()),
        })?;
        if !response.trusted {
            return Err(TrustError::Untrusted {
                issuer: issuer.to_owned(),
                reason: response
                    .decision
                    .filter(|d| !d.is_empty())
                    .unwrap_or_else(|| "issuer not trusted".to_owned()),
            });
        }
        if reason.is_none() {
            reason = Some(response.decision.unwrap_or_default());
        }
    }
    Ok(TrustInfo {
        trusted: true,
        framework: String::new(),
        reason: reason.unwrap_or_default(),
    })
}

/// The typed `-31006` data for an untrusted issuer: go-wmp's
/// `NewUntrustedIssuerData` shape — the class reason and the retryable
/// flag — plus the refused issuer and the PDP's detail, which the string
/// form carried and the consent UI shows.
pub fn untrusted_issuer_data(issuer: &str, detail: &str) -> serde_json::Value {
    serde_json::json!({
        "reason": "untrusted_issuer",
        "issuer": issuer,
        "detail": detail,
        "retryable": false,
    })
}
