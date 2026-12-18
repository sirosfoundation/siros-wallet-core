// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The consent policy: the headless holder's answer to the engine's
//! consent ask — AuthZEN to the PDP, fail-closed (the design §5: SPOCP
//! rules where a human wallet asks its user; a transport error, an
//! unconfigured PDP, or a denial are all refusals, never a silent yes).

use crate::presentation::now;
use engine_ports::{AuthenticationResult, HostError};
use serde_json::json;

/// The PDP's answer to a disclosure ask.
pub struct ConsentPolicy {
    client: reqwest::Client,
    url: String,
    token: Option<String>,
}

impl ConsentPolicy {
    /// The policy endpoint (go-trust's `/v1/evaluate`, or the wallet
    /// backend's proxy of it). An EMPTY URL is the unconfigured state —
    /// every ask refuses (fail-closed), so a deployment that wants any
    /// disclosure must name its policy.
    pub fn new(url: &str, token: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .use_rustls_tls()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            url: url.trim_end_matches('/').to_owned(),
            token: (!token.is_empty()).then(|| token.to_owned()),
        }
    }

    /// Whether the PDP is configured at all.
    pub fn configured(&self) -> bool {
        !self.url.is_empty()
    }

    /// AuthZEN Trust Registry Profile: subject and resource identify the same flow.
    /// A permit authorizes exactly the presented disclosure. Strong authentication
    /// additionally requires evidence from this evaluation, in the engine's wire form.
    pub(crate) async fn approve(
        &self,
        flow_id: &str,
        mut resource: serde_json::Value,
    ) -> Result<Option<AuthenticationResult>, HostError> {
        if !self.configured() {
            return Err(HostError::Cannot(
                "no disclosure policy configured".to_owned(),
            ));
        }
        let subject_id = format!("headless-holder:{flow_id}");
        resource
            .as_object_mut()
            .ok_or_else(|| HostError::Cannot("invalid policy resource".into()))?
            .insert("id".into(), json!(subject_id));
        // The AuthZEN Trust Registry Profile requires matching flow ids.
        // Bind both entities to the same OpenID4VP §5.2 verifier as well.
        let verifier = resource
            .get("verifier")
            .filter(|value| value.is_object())
            .ok_or_else(|| HostError::Cannot("missing policy verifier".into()))?;
        let body = json!({
            "subject": { "type": "key", "id": subject_id, "verifier": verifier },
            "resource": resource,
            "action": { "name": "disclose" },
        });
        let requested_at = now()?;
        let endpoint = self
            .url
            .split('#')
            .next()
            .unwrap_or(&self.url)
            .trim_end_matches('/');
        let path = match self.url.split('#').nth(1) {
            Some(fragment) if !fragment.is_empty() => {
                format!("/{}", fragment.trim_start_matches('/'))
            }
            _ => "/v1/evaluate".to_owned(),
        };
        let mut request = self.client.post(format!("{endpoint}{path}")).json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .await
            .map_err(|e| HostError::Cannot(format!("the consent policy is unreachable: {e}")))?;
        if !response.status().is_success() {
            return Err(HostError::Cannot(format!(
                "the consent policy answered {}: a non-200 is a refusal",
                response.status()
            )));
        }
        let decision: serde_json::Value = response.json().await.map_err(|e| {
            HostError::Cannot(format!("the consent policy's answer is unreadable: {e}"))
        })?;
        // Accept the boolean, textual or nested AuthZEN decision used by the
        // deployments. All other shapes fail closed.
        let allowed = decision
            .get("decision")
            .and_then(|d| match d {
                serde_json::Value::Bool(allowed) => Some(*allowed),
                serde_json::Value::String(text) => {
                    Some(text.eq_ignore_ascii_case("allow") || text.eq_ignore_ascii_case("permit"))
                }
                serde_json::Value::Object(_) => d
                    .get("decision")
                    .and_then(serde_json::Value::as_str)
                    .map(|text| {
                        text.eq_ignore_ascii_case("allow") || text.eq_ignore_ascii_case("permit")
                    }),
                _ => None,
            })
            .unwrap_or(false);
        if !allowed {
            return Err(HostError::Declined);
        }
        let Some(evidence) = decision.get("authentication") else {
            return Ok(None);
        };
        let authentication: AuthenticationResult = serde::Deserialize::deserialize(evidence)
            .map_err(|_| HostError::Cannot("invalid authentication evidence".into()))?;
        if !(requested_at..=now()?).contains(&authentication.completed_at) {
            return Err(HostError::Declined);
        }
        Ok(Some(authentication))
    }
}
