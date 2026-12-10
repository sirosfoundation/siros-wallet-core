//! Trust evaluation through the PDP port: the issuer's key material, the
//! PDP evaluate call, and the fail-closed rule — S3's core.

use engine_ports::{EvaluationRequest, Pdp, PdpError};

use super::types::IssuerMetadata;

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

/// Evaluates the issuer's trust through the PDP port.
///
/// The P0.6-verified behaviour:
/// - A signed metadata gives the key its signature verified under as the
///   key material. A metadata without a signature gives its first
///   configuration's `jwks` or `jwks_uri`, else nothing.
/// - The PDP is called with the issuer's identifier and the key material.
/// - **Fail closed**: a PDP that is unreachable or answers an error fails
///   the flow — never a fallback to client-asserted trust. The Go code's
///   exact words: "A configured PDP that errors returns above and never
///   falls through."
/// - An untrusted issuer refuses the flow with the PDP's reason.
pub async fn evaluate_issuer_trust(
    pdp: &dyn Pdp,
    issuer: &str,
    metadata: &IssuerMetadata,
) -> Result<TrustInfo, TrustError> {
    // Extract the key material from the signed metadata.
    let key_material = extract_key_material(metadata);

    // Call the PDP with the issuer and the key material.
    let response = pdp
        .evaluate(EvaluationRequest {
            subject: issuer.to_owned(),
            key_material,
            mdoc_iacas: Vec::new(),
            // The subject's role for the evaluator: the issuer side of
            // the issuance. The backend's proxy maps this to the
            // AuthZEN action name (credential-issuer — one of the
            // default rules' allowed set); a plain PDP ignores it.
            resource_type: Some("credential-issuer".to_owned()),
            // The issuer evaluation carries no context (the Go
            // engine's EvaluateIssuer has none — the verifier's
            // buildVerifierEvalContext is the presentation side's).
            context: serde_json::json!({}),
        })
        .await
        .map_err(|err| match err {
            PdpError::Unreachable => TrustError::PdpUnreachable,
            PdpError::Error(detail) => TrustError::PdpError(detail),
            PdpError::NotImplemented => TrustError::PdpError("PDP not implemented".to_owned()),
        })?;

    // The PDP answered. An untrusted issuer refuses the flow.
    if !response.trusted {
        let reason = response
            .decision
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "issuer not trusted".to_owned());
        return Err(TrustError::Untrusted {
            issuer: issuer.to_owned(),
            reason,
        });
    }

    Ok(TrustInfo {
        trusted: response.trusted,
        framework: String::new(),
        reason: response.decision.unwrap_or_default(),
    })
}

/// The key material of the issuer's trust decision. [`Pdp::evaluate`]
/// receives it, and so does the entitlement evaluation, which reads the
/// WRPAC that signed the document.
/// - A signed metadata gives the key its signature verified under: the
///   `x5c` chain or the `jwk`. OpenID4VCI 1.0 §12.2.3: "the Wallet MUST
///   establish trust in the signer of the metadata". A key the payload
///   names never replaces the signer's.
/// - A metadata without a signature gives the first configuration's `jwks`,
///   else its `jwks_uri`.
/// - Otherwise the material is empty. The PDP then decides on the
///   identifier alone, as some trust frameworks do.
pub(crate) fn extract_key_material(metadata: &IssuerMetadata) -> Vec<u8> {
    if let Some(signer) = &metadata.signer {
        return signer.key_material();
    }

    if let Some(configs) = metadata.credential_configurations.as_object() {
        for (_id, config) in configs {
            if let Some(jwks) = config.get("jwks") {
                return jwks.to_string().into_bytes();
            }
            if let Some(jwks_uri) = config.get("jwks_uri").and_then(|v| v.as_str()) {
                return jwks_uri.as_bytes().to_vec();
            }
        }
    }

    Vec::new()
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
