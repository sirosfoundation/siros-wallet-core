//! The engine's MCP tool surface (issue #76): the tool registry as a
//! [`Profile`], `tools/list` and `tools/call` over the WMP JSON-RPC transport
//! — the envelope MCP shares by design (wmp-core.md §2: "MCP Compatibility —
//! share the JSON-RPC 2.0 envelope format and capability negotiation
//! pattern").
//!
//! The methods ride the registry's custom-method dispatch (peer.rs
//! `dispatch_method_internal`'s `lookup_method` arm), so no wmp-core table
//! entry is needed; the method names are the MCP spec's own.
//!
//! The negotiation (core §10.3): the `mcp` capability is active on a session
//! only when BOTH sides offered it — the session create's
//! `capabilities_offered.mcp` and the engine's supported set (the `mcp`
//! params [`McpToolProfile::capability`] builds, merged into the session
//! service's supported set at handler build). A `tools/*` call on a session
//! that did not negotiate it answers `-31005` (capability not supported),
//! exactly as the flows gate refuses.
//!
//! The first registry: the `wallet.debug` toolset — the engine's live
//! state as tools an agent (the MCP client; the first acceptance test
//! joins it via a wallet-to-wallet invitation, #77) can call. The
//! state the tools answer is threaded through the profile's
//! construction ([`DebugState`], issue #236): every number is read
//! from its named source at call time, and a source this engine's
//! shape does not carry answers "unavailable", never a fabricated
//! text. Later tools — QERDS records, the address book — register on
//! the same surface.

use std::sync::Arc;

use wmp_core::context::RequestContext;
use wmp_core::error::{
    RpcError, ERR_CAPABILITY_NOT_SUPPORTED, ERR_INVALID_PARAMS, ERR_SESSION_EXPIRED,
    ERR_SESSION_NOT_FOUND,
};
use wmp_core::handler::HandlerError;
use wmp_core::profile::{DispatchResult, PeerContext, Profile};
use wmp_core::types::McpCap;

/// `tools/list` — the MCP discovery method (the spec's own name, riding the
/// registry's custom-method dispatch).
pub const METHOD_TOOLS_LIST: &str = "tools/list";
/// `tools/call` — the MCP invocation method.
pub const METHOD_TOOLS_CALL: &str = "tools/call";

/// The capability name (`capabilities_offered` / the negotiated set).
pub const CAPABILITY_MCP: &str = "mcp";

/// One registered tool.
#[derive(Debug, Clone)]
pub struct Tool {
    /// The tool's name (the `tools/call` argument): namespaced
    /// `wallet.debug.status`-style.
    pub name: String,
    /// The human description (the `tools/list` answer's `description`).
    pub description: String,
    /// The input schema, JSON (the `tools/list` answer's `inputSchema`).
    pub input_schema: serde_json::Value,
}

/// The `wallet.debug` toolset: the engine's live state as tools. Read-only;
/// each answer reads the state its description names at call time
/// (issue #236), and a described source the engine's shape does not
/// carry answers [`UNAVAILABLE`] — the description stays the promise,
/// the answer stays honest about which parts of it exist.
fn debug_tools() -> Vec<Tool> {
    vec![
        Tool {
            name: "wallet.debug.status".to_owned(),
            description: "The engine's live state: the sessions, the in-flight flows \
                          (type, step, age), the ask queue depth, the outbox backlog."
                .to_owned(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
            }),
        },
        Tool {
            name: "wallet.debug.config".to_owned(),
            description: "The engine's negotiated capabilities and settings, redacted \
                          (no secrets, no key material)."
                .to_owned(),
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {},
            }),
        },
    ]
}

/// The engine's live state the debug tools read (issue #236): the
/// handles the registration site threads — `build_peer` holds every
/// one. The tools read at CALL time, so an answer is the state the
/// engine is in when the agent asks, never a constant text about it.
#[derive(Clone)]
pub struct DebugState {
    /// The session store: the status tool's "the sessions".
    pub store: std::sync::Arc<dyn wmp_core::session::SessionStore>,
    /// The outbound event log: the status tool's "the outbox backlog".
    pub outbox: std::sync::Arc<crate::outbox::Outbox>,
    /// The engine's configuration: the config tool's redacted settings.
    pub config: crate::config::Config,
}

/// The MCP tool registry as a profile: the engine's `tools/list` answer and
/// `tools/call` dispatch, gated on the session's negotiated `mcp`
/// capability.
pub struct McpToolProfile {
    tools: Vec<Tool>,
    /// Whether this engine answers MCP tools at all (`ENGINE_MCP_TOOLS`):
    /// false opts the engine out — the supported set carries no `mcp` params
    /// so no session negotiates the capability, and every `tools/*` call
    /// answers `-31005`.
    enabled: bool,
    /// The clock the gate's expired-session check reads (issue #104): set
    /// by the registration site (the peer's own clock); `None` keeps the
    /// pre-#104 behaviour (no expiry pre-check, only the resolution check).
    clock: Option<wmp_core::sessionservice::Clock>,
    /// The engine's live state the debug tools read (issue #236): `None`
    /// — a profile built bare, the unit tests' shape — answers
    /// [`UNAVAILABLE`] for every source, never a fabricated value.
    state: Option<DebugState>,
}

impl McpToolProfile {
    /// The registry with the `wallet.debug` toolset.
    pub fn new(enabled: bool) -> Self {
        Self {
            tools: debug_tools(),
            enabled,
            clock: None,
            state: None,
        }
    }

    /// Sets the clock the gate's expired-session check reads. The
    /// registration site passes the peer's clock — one time source for
    /// every session-bound gate.
    pub fn with_clock(mut self, clock: wmp_core::sessionservice::Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Threads the engine's live state the debug tools read (issue #236):
    /// the registration site passes the handles it holds — without one,
    /// the tools answer [`UNAVAILABLE`] for every source, never a
    /// fabricated value.
    pub fn with_state(mut self, state: DebugState) -> Self {
        self.state = Some(state);
        self
    }

    /// The `mcp` capability's supported-side params — merged into the
    /// session service's supported set at handler build, so the negotiation
    /// (core §10.3) picks them for any session that offered the capability.
    pub fn capability(&self) -> McpCap {
        McpCap {
            tools: self.enabled,
            resources: false,
            prompts: false,
        }
    }

    /// The gate: whether the session negotiated the `mcp` capability.
    ///
    /// Issue #104: a session the request NAMED but the store no longer
    /// resolves is the session's own semantics — `-31000` Session not
    /// found — not the capability's `-31005`. The engine restarted and
    /// lost its in-memory session table, or the id went stale; the
    /// clients' session recovery (both SDKs' `WmpSession`) re-creates
    /// the session and retries on the session code, while `-31005`
    /// reads as "the server does not support this" and bricks the
    /// wallet until a hard app restart (gdc 2026-11-24: a routine
    /// engine redeploy, every connected wallet answered "Capability
    /// not supported" and stayed there). The flows gate answers the
    /// same distinction for `wmp.flow.start` (#48, peer.rs).
    ///
    /// A live-but-expired record answers `-31001` Session expired
    /// (#48's mirror): the store resolved it, but the gate's clock
    /// says the session is dead — the same recovery path.
    ///
    /// A call that names no session at all keeps the fail-closed
    /// `-31005`: nothing counts as negotiated there (core §10.3), and
    /// the client lost no session it could re-create.
    fn session_negotiated(
        &self,
        ctx: &RequestContext,
        params: &serde_json::Value,
    ) -> Result<(), HandlerError> {
        if !self.enabled {
            return Err(not_supported("this engine answers no MCP tools"));
        }
        let named = params
            .pointer("/wmp/session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let Some(session) = ctx.session.as_ref() else {
            if named.is_empty() {
                return Err(not_supported(
                    "no session: the tools surface rides a session",
                ));
            }
            return Err(HandlerError::Rpc(RpcError::new(
                ERR_SESSION_NOT_FOUND,
                Some(serde_json::json!({
                    "session_id": named,
                    "capability": CAPABILITY_MCP,
                })),
            )));
        };
        if let Some(clock) = &self.clock {
            if session.is_expired(clock()) {
                return Err(HandlerError::Rpc(RpcError::new(
                    ERR_SESSION_EXPIRED,
                    Some(serde_json::json!({
                        "session_id": named,
                        "capability": CAPABILITY_MCP,
                    })),
                )));
            }
        }
        if !session.capabilities.0.contains_key(CAPABILITY_MCP) {
            return Err(not_supported(
                "the session did not negotiate the mcp capability",
            ));
        }
        Ok(())
    }

    /// `tools/list`: every tool's name, description and schema.
    fn list(&self, ctx: &RequestContext, params: &serde_json::Value) -> DispatchResult {
        self.session_negotiated(ctx, params)?;
        Ok(Some(serde_json::json!({
            "tools": self.tools.iter().map(|tool| {
                serde_json::json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                })
            }).collect::<Vec<_>>(),
        })))
    }

    /// `tools/call`: one tool by name, its `arguments`, the answer.
    /// `-32602` for an unknown tool (the envelope's invalid-params code).
    fn call(&self, ctx: &RequestContext, params: &serde_json::Value) -> DispatchResult {
        self.session_negotiated(ctx, params)?;
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_INVALID_PARAMS)))?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or(serde_json::json!({}));
        let Some(_tool) = self.tools.iter().find(|tool| tool.name == name) else {
            return Err(not_a_tool(name));
        };
        let _ = arguments; // the debug tools' schemas carry no properties
        self.debug_call(name)
    }
}

impl Profile for McpToolProfile {
    fn name(&self) -> String {
        "mcp-tools".to_owned()
    }

    /// The profile needs no peer context: the tools answer from the engine's
    /// own state; nothing is sent unprompted.
    fn init(&self, _ctx: Arc<dyn PeerContext>) -> Result<(), HandlerError> {
        Ok(())
    }

    /// The `mcp` capability this profile provides — the negotiation's
    /// profile-activation names (`ENGINE_MCP_TOOLS=false` carries none, so
    /// the capability is never active).
    fn capabilities(&self) -> Vec<String> {
        if self.enabled {
            vec![CAPABILITY_MCP.to_owned()]
        } else {
            Vec::new()
        }
    }

    /// The custom methods this profile handles: the MCP spec's own two.
    fn methods(&self) -> Vec<String> {
        vec![METHOD_TOOLS_LIST.to_owned(), METHOD_TOOLS_CALL.to_owned()]
    }

    /// The dispatch. The `tools/*` methods answer only as requests — a
    /// notification is dropped by the envelope before the profile sees it
    /// (`RequestContext::is_notification`), which is correct for MCP: both
    /// methods return answers.
    fn handle_method(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
    ) -> DispatchResult {
        match method {
            METHOD_TOOLS_LIST => self.list(ctx, params),
            METHOD_TOOLS_CALL => self.call(ctx, params),
            _ => Err(HandlerError::Rpc(RpcError::code(
                wmp_core::error::ERR_METHOD_NOT_FOUND,
            ))),
        }
    }
}

/// The `-31005` refusal: the session may not use the tools surface.
fn not_supported(reason: &str) -> HandlerError {
    HandlerError::Rpc(RpcError::new(
        ERR_CAPABILITY_NOT_SUPPORTED,
        Some(serde_json::json!({ "reason": reason })),
    ))
}

/// The `-32602` for an unknown tool.
fn not_a_tool(name: &str) -> HandlerError {
    HandlerError::Rpc(RpcError::new(
        ERR_INVALID_PARAMS,
        Some(serde_json::json!({ "reason": "unknown tool", "tool": name })),
    ))
}

/// The honest answer for a described source the engine's shape does
/// not carry (issue #236): the tool's text never fabricates a value.
const UNAVAILABLE: &str = "unavailable";

impl McpToolProfile {
    /// The read-only debug answers, from the live state the construction
    /// threaded (issue #236 — the constant texts the tools answered
    /// before named state they never read). Each answer is the named
    /// sources as JSON text — parseable by the agent, the
    /// MCP tool-result content shape — with [`UNAVAILABLE`] where no
    /// source exists.
    fn debug_call(&self, name: &str) -> DispatchResult {
        let report = match name {
            "wallet.debug.status" => self.status_report(),
            "wallet.debug.config" => self.config_report(),
            _ => return Err(not_a_tool(name)),
        };
        // The MCP tool-result content: text that carries the JSON report.
        let text = serde_json::to_string(&report).unwrap_or_else(|_| UNAVAILABLE.to_owned());
        Ok(Some(serde_json::json!({
            "content": [{ "type": "text", "text": text }],
        })))
    }

    /// `wallet.debug.status`: the engine's live state, one member per
    /// source the description names.
    ///
    /// - **the sessions** — the store's live count, read at call time.
    /// - **the in-flight flows (type, step, age)** — no source tracks
    ///   them: the adapter's flow bookkeeping is the flow→session notes
    ///   the host bridge routes its asks under, not an in-flight
    ///   registry, and a count read off notes that completed flows
    ///   outlive would be fabricated — [`UNAVAILABLE`].
    /// - **the ask queue depth** — the asks' queue lives in the host
    ///   bridge, which exists only after the peer (it sends through
    ///   it), so the profile built before it cannot hold it — and the
    ///   headless host never builds one at all — [`UNAVAILABLE`].
    /// - **the outbox backlog** — the log's fill level
    ///   ([`Outbox::backlog`]): how many session logs, how many
    ///   retained events.
    fn status_report(&self) -> serde_json::Value {
        let sessions = match &self.state {
            Some(state) => {
                let now = self
                    .clock
                    .as_ref()
                    .map(|clock| clock())
                    .unwrap_or_else(|| crate::handler::system_clock()());
                match state.store.list(now) {
                    // The live sessions, never a stale count: the read is
                    // the probe the readiness route reads.
                    Ok(sessions) => serde_json::json!(sessions.len()),
                    Err(_) => serde_json::json!(UNAVAILABLE),
                }
            }
            None => serde_json::json!(UNAVAILABLE),
        };
        let outbox_backlog = match &self.state {
            Some(state) => match state.outbox.backlog() {
                Ok(backlog) => serde_json::json!({
                    "session_logs": backlog.session_logs,
                    "retained_events": backlog.retained_events,
                }),
                // A poisoned log is UNAVAILABLE (issue #237): the debug
                // tool never reports a stale fill level as if it were
                // read — the same honest shape as the store's Err above.
                Err(crate::PoisonedLock) => serde_json::json!(UNAVAILABLE),
            },
            None => serde_json::json!(UNAVAILABLE),
        };
        serde_json::json!({
            "sessions": sessions,
            "in_flight_flows": UNAVAILABLE,
            "ask_queue_depth": UNAVAILABLE,
            "outbox_backlog": outbox_backlog,
        })
    }

    /// `wallet.debug.config`: the engine's supported capabilities (the
    /// set a session's negotiation takes for every name both sides
    /// offered, core §10.3 — the same set the well-known document
    /// advertises), its security modes, and its settings — REDACTED:
    /// the PDP bearer, the participant key, the PKCS#11 material and
    /// the certificate chain are the config's secrets and key
    /// material, and they never answer. Every member is named here —
    /// nothing rides by default, so a future secret cannot leak by
    /// being added to `Config` and forgotten here.
    fn config_report(&self) -> serde_json::Value {
        let Some(state) = &self.state else {
            return serde_json::json!(UNAVAILABLE);
        };
        let config = &state.config;
        let supported_capabilities = crate::handler::supported_capabilities(config)
            .ok()
            .and_then(|capabilities| serde_json::to_value(capabilities).ok())
            .unwrap_or_else(|| serde_json::json!(UNAVAILABLE));
        serde_json::json!({
            "participant_id": config.participant_id,
            "public_url": config.public_url,
            "listen_addr": config.listen_addr,
            "relay_mode": config.relay_mode,
            "mcp_tools": config.mcp_tools,
            "max_message_size": config.max_message_size,
            "max_concurrent_flows": config.max_concurrent_flows,
            "default_session_ttl_secs": config.default_session_ttl_secs,
            "invitation_ttl_secs": config.invitation_ttl_secs,
            "metadata_type": config.metadata_type,
            "require_authorization_response_issuer":
                config.require_authorization_response_issuer,
            "allow_plaintext": config.allow_plaintext,
            "principal_mode": config.principal_mode,
            "persistence_path": config.persistence_path,
            "supported_capabilities": supported_capabilities,
            "security_modes": crate::handler::security_modes(),
        })
    }
}
