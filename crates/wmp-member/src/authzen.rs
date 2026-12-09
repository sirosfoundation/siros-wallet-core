// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The AuthZEN wire contract + the go-spocp PDP client (the design's
//! 11.13: one documented contract, both go-trust-class and
//! spocp-class evaluators can serve it).

use anyhow::{anyhow, Result};

/// One AuthZEN entity: the evaluation request's subject or resource
/// shape (`{type, id, properties?}`).
#[derive(Debug, Clone)]
pub struct AuthZenEntity {
    pub kind: &'static str,
    pub id: String,
    pub properties: Option<serde_json::Value>,
}

impl AuthZenEntity {
    /// The entity as the wire JSON.
    pub fn to_json(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "type": self.kind,
            "id": self.id,
        });
        if let Some(properties) = &self.properties {
            if let serde_json::Value::Object(map) = &mut value {
                map.insert("properties".to_string(), properties.clone());
            }
        }
        value
    }
}

/// One AuthZEN evaluation request: the go-spocp PDP's exact wire shape
/// (`POST <url>`, the `EvaluationRequest` of its pkg/authzen). The
/// subject is the resource owner — the member — for every decision
/// this surface makes; the counterpart rides the context.
#[derive(Debug, Clone)]
pub struct AuthZenRequest {
    pub subject: AuthZenEntity,
    pub resource: AuthZenEntity,
    pub action: &'static str,
    pub context: serde_json::Value,
}

impl AuthZenRequest {
    /// The request as the wire JSON.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "subject": self.subject.to_json(),
            "resource": self.resource.to_json(),
            "action": {"name": self.action},
            "context": self.context,
        })
    }

    /// The persistent-group join's request: may **the member** join
    /// the group named X, established through the orchestrator `via`?
    pub fn join_group(member_id: &str, group: &crate::join::WmpGroupDeclaration) -> Self {
        Self {
            subject: AuthZenEntity {
                kind: "member",
                id: member_id.to_string(),
                properties: None,
            },
            resource: AuthZenEntity {
                kind: "wmp_group",
                id: group.id.clone(),
                properties: None,
            },
            action: "join",
            context: serde_json::json!({
                "via": group.via,
                "source": "config",
            }),
        }
    }

    /// The join decision's request: may **the member** join this
    /// group, given the invite's attributes in context.
    pub fn join(member_id: &str, invite: &crate::invite::ParsedInvite) -> Self {
        Self {
            subject: AuthZenEntity {
                kind: "member",
                id: member_id.to_string(),
                properties: None,
            },
            resource: AuthZenEntity {
                kind: "wmp_group",
                id: invite.provider.clone(),
                properties: None,
            },
            action: "join",
            context: serde_json::json!({
                "provider": invite.provider,
                "sender": invite.sender,
                "relay": invite.relay,
                "purpose": invite.purpose,
            }),
        }
    }
}

/// The evaluation's outcome. Fail-closed: every failure mode — the
/// PDP unreachable, its evaluation refused (a non-2xx status, issue
/// #290), the response malformed, the decision not a boolean — denies,
/// with the reason named for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Parse an AuthZEN `EvaluationResponse`: `{"decision": <bool>,
/// "context"?: ...}`. A present-but-non-boolean decision is malformed
/// (refused), never guessed.
pub fn parse_authzen_decision(response: &serde_json::Value) -> Result<Decision> {
    match response.get("decision") {
        Some(serde_json::Value::Bool(true)) => Ok(Decision::Allow),
        Some(serde_json::Value::Bool(false)) => Ok(Decision::Deny),
        Some(other) => Err(anyhow!(
            "the PDP answered a non-boolean decision ({other}) — refusing rather than guessing"
        )),
        None => Err(anyhow!(
            "the PDP answered no decision — refusing rather than guessing"
        )),
    }
}

/// The go-spocp PDP client: the deployment's external rules engine,
/// self-contained (no verifier-core dependency — the AuthZEN wire is a
/// plain HTTP POST; the contract is HERE, pinned, not implied by
/// whichever HTTP client a service happens to carry).
#[cfg(feature = "pdp")]
pub struct SpocpPdp {
    url: String,
    client: reqwest::Client,
}

#[cfg(feature = "pdp")]
impl SpocpPdp {
    /// Build the client from the config: the URL's scheme is enforced
    /// here (HTTPS or loopback; plain HTTP only when the explicit
    /// `allow_insecure` is set).
    pub fn new(url: &str, allow_insecure: bool) -> Result<Self> {
        let parsed = url::Url::parse(url).map_err(|e| anyhow!("the PDP URL: {e}"))?;
        let is_https = parsed.scheme() == "https";
        let is_loopback = parsed
            .host_str()
            .is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "::1");
        if !is_https && !is_loopback && !allow_insecure {
            return Err(anyhow!(
                "the PDP URL {url} is plain HTTP on a non-loopback address — the deployment's explicit allow_insecure_pdp switch is required"
            ));
        }
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| anyhow!("the PDP client: {e}"))?;
        Ok(Self {
            url: url.trim_end_matches('/').to_string(),
            client,
        })
    }

    /// Evaluate one request, fail-closed: any transport failure, any
    /// non-2xx status, and any parse failure denies.
    ///
    /// A non-2xx is an evaluation failure, never a decision (issue
    /// #290): the AuthZEN Authorization API's HTTP binding carries a
    /// decision only in a 200 — "a successful request that results in
    /// a deny is indicated by a 200 OK status code with a
    /// `{\"decision\": false}` payload", and a 4xx/5xx body is "an
    /// error message string ... unrelated to the outcome of an
    /// authorization decision" (AuthZEN 1.0 §10.1.2). The body a
    /// refusal status carries is therefore never parsed for a
    /// decision — before this, an error document quoting
    /// `"decision": true` (an echo of the request, a proxy's
    /// passthrough, a debug endpoint) read as an allow and joined the
    /// member. Every caller treats [`Decision::Deny`] as the refusal,
    /// so a PDP outage is a closed door, never an open one.
    pub async fn evaluate(&self, request: &AuthZenRequest) -> Decision {
        match self
            .client
            .post(&self.url)
            .json(&request.to_json())
            .send()
            .await
        {
            Ok(response) => {
                let status = response.status();
                if !status.is_success() {
                    tracing::warn!(
                        "the PDP answered {status} — an evaluation failure, \
                         not a decision (AuthZEN 1.0 §10.1.2) — denying"
                    );
                    return Decision::Deny;
                }
                match response.json::<serde_json::Value>().await {
                    Ok(body) => match parse_authzen_decision(&body) {
                        Ok(decision) => decision,
                        Err(e) => {
                            tracing::warn!(
                                "the PDP answered malformed ({status}): {e:#} — denying"
                            );
                            Decision::Deny
                        }
                    },
                    Err(e) => {
                        tracing::warn!("the PDP body unreadable ({status}): {e} — denying");
                        Decision::Deny
                    }
                }
            }
            Err(e) => {
                tracing::warn!("the PDP unreachable: {e} — denying");
                Decision::Deny
            }
        }
    }
}
