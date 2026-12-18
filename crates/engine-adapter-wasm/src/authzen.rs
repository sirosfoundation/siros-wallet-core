//! The browser posts the shared AuthZEN requests with the current account's HTTP client.
use engine_core::authzen;
use wasm_bindgen::prelude::*;

use crate::ports::{from_js_value, to_js_value};

/// Encode an evaluation for the backend.
///
/// # Errors
/// Invalid evaluation or key material.
#[wasm_bindgen(js_name = authzenEvaluation, skip_typescript)]
pub fn evaluation(request: JsValue) -> Result<JsValue, JsValue> {
    to_js_value(&authzen::evaluation(&from_js_value(&request)?)).map_err(Into::into)
}

/// Read the decision and any additional context.
///
/// # Errors
/// Missing or malformed decision.
#[wasm_bindgen(js_name = authzenDecision, skip_typescript)]
pub fn decision(reply: JsValue) -> Result<JsValue, JsValue> {
    let answer = authzen::decision(from_js_value(&reply)?).map_err(|e| e.to_string())?;
    to_js_value(&answer).map_err(Into::into)
}

/// Encode a resolution for the backend.
///
/// # Errors
/// Invalid resolution request.
#[wasm_bindgen(js_name = authzenResolution, skip_typescript)]
pub fn resolution(request: JsValue) -> Result<JsValue, JsValue> {
    to_js_value(&authzen::resolution(&from_js_value(&request)?)).map_err(Into::into)
}

/// Read the resolved document.
///
/// # Errors
/// Denied resolution or invalid document.
#[wasm_bindgen(js_name = authzenResolved, skip_typescript)]
pub fn resolved(reply: JsValue) -> Result<JsValue, JsValue> {
    let answer = authzen::resolved(from_js_value(&reply)?).map_err(|e| e.to_string())?;
    let metadata: serde_json::Value =
        serde_json::from_slice(&answer.metadata).map_err(|e| e.to_string())?;
    to_js_value(&serde_json::json!({ "metadata": metadata })).map_err(Into::into)
}
