//! AuthZEN request and response bodies shared by the wallet and backend adapters.

use engine_ports::{
    EvaluationEvidence, EvaluationRequest, EvaluationResponse, PdpError, ResolveRequest,
    ResolveResponse,
};
use serde_json::{json, Map, Value};
use wmp_core::authzen::Decision;

/// Build the proxy's `/v1/evaluate` body. The subject identifies the key holder
/// even when its identifier is a URL or DID.
#[must_use]
pub fn evaluation(request: &EvaluationRequest) -> Value {
    let (kind, key) = match &request.evidence {
        EvaluationEvidence::SubjectOnly => ("x5c", Value::Null),
        EvaluationEvidence::Kid(id) => ("kid", json!([id])),
        EvaluationEvidence::Jwk(object) => (
            "jwk",
            match object.get("keys") {
                Some(keys @ Value::Array(_)) => keys.clone(),
                _ => json!([object]),
            },
        ),
        EvaluationEvidence::X5c(certs) | EvaluationEvidence::MdocIacas(certs) => {
            ("x5c", json!(certs.as_slice()))
        }
    };
    json!({
        "subject": {"type": "key", "id": request.subject},
        "resource": {"type": kind, "id": request.subject, "key": key},
        "action": {"name": request.resource_type.as_deref().unwrap_or("credential-issuer")},
        "context": request.context,
    })
}

/// Build the `/v1/resolve` body. An omitted resource type selects the proxy's default.
#[must_use]
pub fn resolution(request: &ResolveRequest) -> Value {
    let kind = if request.uri.starts_with("did:") {
        "key"
    } else {
        "url"
    };
    let mut body = Map::new();
    body.insert("subject_id".into(), json!(request.uri));
    body.insert("subject_type".into(), json!(kind));
    if !request.resource_type.is_empty() {
        body.insert("resource_type".into(), json!(request.resource_type));
    }
    Value::Object(body)
}

fn verdict(answer: &Value) -> Result<Decision, PdpError> {
    Decision::parse(answer).map_err(|err| PdpError::Error(err.to_string()))
}

/// Read the decision and retain the registry's context for the wallet.
///
/// # Errors
/// Returns a PDP error for an invalid AuthZEN decision.
pub fn decision(answer: Value) -> Result<EvaluationResponse, PdpError> {
    let decision = verdict(&answer)?;
    Ok(EvaluationResponse {
        trusted: decision.allowed,
        decision: answer
            .pointer("/context/reason/0/message")
            .or_else(|| answer.pointer("/context/reason/message"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        context: decision.context.map(Value::Object),
    })
}

/// Read a composite proxy response or a PDP's direct metadata document.
///
/// # Errors
/// Rejects a denial, a malformed decision, or a missing document.
pub fn resolved(answer: Value) -> Result<ResolveResponse, PdpError> {
    if answer.get("decision").is_some() && !verdict(&answer)?.allowed {
        return Err(PdpError::Error("PDP denied resolution".into()));
    }
    let metadata = answer
        .pointer("/context/trust_metadata")
        .or_else(|| answer.get("metadata"))
        .filter(|value| !value.is_null())
        .ok_or_else(|| PdpError::Error("PDP returned no metadata".into()))?;
    Ok(ResolveResponse {
        metadata: serde_json::to_vec(metadata).map_err(|err| PdpError::Error(err.to_string()))?,
        trust_info: None,
    })
}
