//! AuthZEN for native wallet hosts. Only posting the body requires a host callback.
use crate::{EvaluationRequest, EvaluationResponse, ResolveRequest, ResolveResponse, SdkError};
use engine_core::authzen;
use engine_ports::EvaluationEvidence;

fn invalid(_: impl std::fmt::Display) -> SdkError {
    SdkError::Cannot("Invalid trust message".into())
}

/// Body for the wallet backend's evaluation route.
///
/// # Errors
/// Invalid key material or evaluation context.
#[uniffi::export]
pub fn authzen_evaluation(request: EvaluationRequest) -> Result<String, SdkError> {
    let request = engine_ports::EvaluationRequest {
        subject: request.subject,
        evidence: EvaluationEvidence::from_slots(request.key_material, request.mdoc_iacas)
            .map_err(invalid)?,
        resource_type: request.resource_type,
        context: serde_json::from_str(&request.context).map_err(invalid)?,
    };
    Ok(authzen::evaluation(&request).to_string())
}

/// Read a backend verdict and its registration context.
///
/// # Errors
/// Invalid response or missing decision.
#[uniffi::export]
pub fn authzen_decision(reply: String) -> Result<EvaluationResponse, SdkError> {
    let response =
        authzen::decision(serde_json::from_str(&reply).map_err(invalid)?).map_err(invalid)?;
    Ok(EvaluationResponse {
        trusted: response.trusted,
        decision: response.decision,
        context: response.context.map(|c| c.to_string()),
    })
}

/// Body for the wallet backend's resolution route.
#[uniffi::export]
pub fn authzen_resolution(request: ResolveRequest) -> String {
    authzen::resolution(&request.into()).to_string()
}

/// Read a resolved document.
///
/// # Errors
/// Invalid response or denied resolution.
#[uniffi::export]
pub fn authzen_resolved(reply: String) -> Result<ResolveResponse, SdkError> {
    let resolved =
        authzen::resolved(serde_json::from_str(&reply).map_err(invalid)?).map_err(invalid)?;
    Ok(ResolveResponse {
        metadata: resolved.metadata,
        trust_info: resolved.trust_info,
    })
}
