//! The MCP tool surface's tests (issue #76): `tools/list`/`tools/call` as
//! profile-registered methods on the peer's registry, gated on the
//! session's negotiated `mcp` capability.
//!
//! The gate's three refusals, each `-31005`:
//!
//! - the engine answers no tools (`ENGINE_MCP_TOOLS=false` — the profile
//!   advertises no capability, so no session ever negotiates it)
//! - the session did not offer `mcp` at the create
//! - the call names no session (the peer resolved none)
//!
//! And the two answers: the list (every tool's name, description, schema)
//! and the call (`wallet.debug.status`/`config`), plus the `-32602` an
//! unknown tool answers.

use std::sync::Arc;

use serde_json::{json, Value};
use wmp_core::context::RequestContext;
use wmp_core::peer::{Peer, PeerBuilder};
use wmp_core::principal::Principal;
use wmp_core::session::MemorySessionStore;
use wmp_core::sessionservice::{SessionHandler, SessionService, SessionServiceConfig};
use wmp_core::types::Capabilities;

use engine_adapter_server::config::Config;
use engine_adapter_server::mcp_tools::{DebugState, McpToolProfile, CAPABILITY_MCP};
use engine_adapter_server::outbox::Outbox;

/// A fixed clock (the session service's `now`).
fn fixed_clock() -> wmp_core::sessionservice::Clock {
    let now = std::sync::atomic::AtomicI64::new(1_000_000);
    Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
}

/// Deterministic "randomness" (the session id entropy): a counter.
fn counter_entropy() -> wmp_core::sessionservice::EntropyFn {
    let counter = std::sync::atomic::AtomicU64::new(0);
    Arc::new(move |bytes: &mut [u8]| {
        let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (n.wrapping_shr(i as u32 * 8) & 0xff) as u8;
        }
        true
    })
}

/// The engine-side peer shape: a session service advertising the engine's
/// supported set (flows + `mcp` when `mcp_tools`), the MCP profile registered
/// on the peer's registry — [crate::build_peer]'s wiring, in test form. The
/// debug state (issue #236) is the same handles build_peer threads; a bare
/// profile answers "unavailable" for every source.
fn mcp_peer(mcp_tools: bool) -> Arc<Peer> {
    peer_over(mcp_tools, Arc::new(MemorySessionStore::new()), None)
}

/// The peer over caller-held state: the session service and the debug
/// tools read the SAME store (the sessions the status tool counts are
/// the sessions the peer serves).
fn peer_over(
    mcp_tools: bool,
    store: Arc<MemorySessionStore>,
    state: Option<DebugState>,
) -> Arc<Peer> {
    let mut supported = Capabilities(
        [(
            "flows".to_owned(),
            serde_json::from_str::<Box<serde_json::value::RawValue>>(r#"{"max_flows":16}"#)
                .expect("parse flows capability"),
        )]
        .into_iter()
        .collect(),
    );
    if mcp_tools {
        let params = serde_json::to_value(McpToolProfile::new(true).capability())
            .expect("the mcp capability serializes");
        let raw = serde_json::from_str::<Box<serde_json::value::RawValue>>(
            &serde_json::to_string(&params).expect("serializes"),
        )
        .expect("the mcp capability round-trips");
        supported.0.insert(CAPABILITY_MCP.to_owned(), raw);
    }
    let service = Arc::new(
        SessionService::new(SessionServiceConfig {
            store: Some(store.clone()),
            supported,
            entropy: Some(counter_entropy()),
            ..SessionServiceConfig::default()
        })
        .expect("the service config is valid"),
    );
    let handler = Arc::new(SessionHandler::new(service, fixed_clock()));
    let mut profile = McpToolProfile::new(mcp_tools).with_clock(fixed_clock());
    if let Some(state) = state {
        profile = profile.with_state(state);
    }
    PeerBuilder::new(handler)
        .session_store(store.clone())
        .profile(Arc::new(profile))
        .expect("register the mcp profile")
        .build()
}

/// The request context a principal rides.
fn ctx() -> RequestContext {
    RequestContext {
        principal: Some(Principal::new("wallet", "")),
        ..RequestContext::default()
    }
}

/// `wmp.session.create` offering `mcp` (unless `offer_mcp` is false),
/// answering the negotiated session id. The negotiated capabilities ride
/// the result too (the assertions' source).
fn create_session(peer: &Arc<Peer>, offer_mcp: bool) -> (String, RequestContext) {
    let mut params = json!({
        "wmp": { "version": "0.1" },
        "capabilities_offered": { "flows": {} },
    });
    if offer_mcp {
        params["capabilities_offered"][CAPABILITY_MCP] = json!({});
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": "c1",
        "method": "wmp.session.create",
        "params": params,
    });
    let response = peer
        .handle_request_sync(&ctx(), &serde_json::to_vec(&body).expect("serializes"))
        .expect("create answers a response")
        .expect("create answers a result");
    let value: Value = serde_json::from_slice(&response).expect("a JSON response");
    let session_id = value["result"]["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    // The per-session context: the session the tools calls name.
    let mut session_ctx = ctx();
    session_ctx.session = Some(wmp_core::session::Session {
        id: session_id.clone(),
        capabilities: serde_json::from_value(value["result"]["capabilities"].clone())
            .expect("the negotiated capabilities parse"),
        ..Default::default()
    });
    (session_id, session_ctx)
}

/// One request against the peer, answering the parsed result or the
/// JSON-RPC error object. A request whose context holds a session names
/// it (core §3.2's no-session rule, spec #80: a session-scoped request
/// names its session on every binding) unless its params already do.
fn request(
    peer: &Arc<Peer>,
    ctx: &RequestContext,
    method: &str,
    params: Value,
) -> Result<Value, Value> {
    let mut params = params;
    if let (Some(session), None) = (&ctx.session, params.get("wmp")) {
        let mut named = params;
        if let Some(map) = named.as_object_mut() {
            map.insert(
                "wmp".to_owned(),
                json!({"version": "0.1", "session_id": session.id}),
            );
        }
        params = named;
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": "r1",
        "method": method,
        "params": params,
    });
    let response = peer
        .handle_request_sync(ctx, &serde_json::to_vec(&body).expect("serializes"))
        .expect("the request answers a response")
        .expect("the request answers a payload");
    let value: Value = serde_json::from_slice(&response).expect("a JSON response");
    match value.get("error") {
        Some(_) => Err(value),
        None => Ok(value["result"].clone()),
    }
}

#[test]
fn a_session_offering_mcp_negotiates_the_capability_and_lists_tools() {
    let peer = mcp_peer(true);
    let (_, session_ctx) = create_session(&peer, true);
    // The negotiation carried the `mcp` params (the supported side's).
    let session = session_ctx.session.as_ref().expect("the session");
    assert!(
        session.capabilities.0.contains_key(CAPABILITY_MCP),
        "the session negotiated the mcp capability"
    );
    let list = request(&peer, &session_ctx, "tools/list", json!({})).expect("the list answers");
    let tools = list["tools"].as_array().expect("the list carries tools");
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "wallet.debug.status"));
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "wallet.debug.config"));
    // Every tool carries its description and schema.
    for tool in tools {
        assert!(!tool["description"].as_str().unwrap_or("").is_empty());
        assert!(tool["inputSchema"].is_object());
    }
}

#[test]
fn a_session_not_offering_mcp_refuses_every_tools_call() {
    let peer = mcp_peer(true);
    let (_, session_ctx) = create_session(&peer, false);
    let err = request(&peer, &session_ctx, "tools/list", json!({})).expect_err("the list refuses");
    assert_eq!(
        err["error"]["code"],
        wmp_core::error::ERR_CAPABILITY_NOT_SUPPORTED
    );
    let err = request(
        &peer,
        &session_ctx,
        "tools/call",
        json!({ "name": "wallet.debug.status" }),
    )
    .expect_err("the call refuses");
    assert_eq!(
        err["error"]["code"],
        wmp_core::error::ERR_CAPABILITY_NOT_SUPPORTED
    );
}

#[test]
fn a_call_naming_no_session_refuses() {
    let peer = mcp_peer(true);
    let _ = create_session(&peer, true);
    let err =
        request(&peer, &ctx(), "tools/list", json!({})).expect_err("the no-session call refuses");
    // The no-session rule of core §3.2 (spec #80): a session-scoped
    // request that names no session is refused -32602 and is not run —
    // the responder does not choose a session for it, so the capability's
    // own -31005 gate is never reached.
    assert_eq!(err["error"]["code"], wmp_core::error::ERR_INVALID_PARAMS);
    assert_eq!(
        err.pointer("/error/data/reason"),
        Some(&json!("session id required"))
    );
}

/// Issue #104: a session the call NAMED but the store no longer holds
/// (the engine restarted and lost its in-memory table, or the id went
/// stale) answers the session's own `-31000` — the code the SDKs'
/// session recovery re-creates and retries on — not the capability's
/// `-31005`, which reads as "the server does not support this" and
/// bricked the wallet until a hard app restart (gdc 2026-11-24).
#[test]
fn a_call_naming_a_session_the_store_lost_answers_the_sessions_own_not_found() {
    let peer = mcp_peer(true);
    let _ = create_session(&peer, true);
    let err = request(
        &peer,
        &ctx(),
        "tools/list",
        json!({ "wmp": { "session_id": "ses-lost-in-the-restart" } }),
    )
    .expect_err("the lost-session call refuses");
    assert_eq!(
        err["error"]["code"],
        wmp_core::error::ERR_SESSION_NOT_FOUND,
        "the named-but-unresolved session is the session's semantics: {err}"
    );
    assert_eq!(
        err["error"]["data"]["session_id"], "ses-lost-in-the-restart",
        "the refusal names the lost session: {err}"
    );
    assert_eq!(
        err["error"]["data"]["capability"], CAPABILITY_MCP,
        "the refusal names the capability the recovery re-negotiates: {err}"
    );
}

/// Issue #104, the #48 mirror: a resolved but expired record answers
/// `-31001` Session expired — the recovery path re-creates the session —
/// instead of running the tool against a dead record.
#[test]
fn an_expired_sessions_tools_call_answers_session_expired() {
    let peer = mcp_peer(true);
    let _ = create_session(&peer, true);
    // A session the store resolved but whose TTL the clock has passed:
    // the fixed clock reads 1_000_000, the record expired at 999_000.
    let mut expired_ctx = ctx();
    expired_ctx.session = Some(wmp_core::session::Session {
        id: "ses-expired".to_owned(),
        expires_at: Some(999_000),
        capabilities: Capabilities::default(),
        ..Default::default()
    });
    let err = request(
        &peer,
        &expired_ctx,
        "tools/list",
        json!({ "wmp": { "session_id": "ses-expired" } }),
    )
    .expect_err("the expired-session call refuses");
    assert_eq!(
        err["error"]["code"],
        wmp_core::error::ERR_SESSION_EXPIRED,
        "the expired record answers the session's semantics: {err}"
    );
}

#[test]
fn an_engine_opting_out_refuses_even_the_offering_session() {
    let peer = mcp_peer(false);
    let (_, session_ctx) = create_session(&peer, true);
    let err = request(&peer, &session_ctx, "tools/list", json!({}))
        .expect_err("the opted-out engine refuses");
    assert_eq!(
        err["error"]["code"],
        wmp_core::error::ERR_CAPABILITY_NOT_SUPPORTED
    );
}

#[test]
fn a_call_answers_the_debug_tool_and_an_unknown_tool_refuses() {
    let peer = mcp_peer(true);
    let (_, session_ctx) = create_session(&peer, true);
    let call = request(
        &peer,
        &session_ctx,
        "tools/call",
        json!({ "name": "wallet.debug.status", "arguments": {} }),
    )
    .expect("the debug call answers");
    let content = call["content"].as_array().expect("the answer's content");
    assert_eq!(content[0]["type"], "text");
    assert!(!content[0]["text"].as_str().unwrap_or("").is_empty());

    let err = request(
        &peer,
        &session_ctx,
        "tools/call",
        json!({ "name": "wallet.not-a-tool" }),
    )
    .expect_err("the unknown tool refuses");
    assert_eq!(err["error"]["code"], wmp_core::error::ERR_INVALID_PARAMS);
}

/// The report a tool call answers, parsed out of its text content (the
/// MCP tool-result shape: the report rides as JSON text).
fn call_report(peer: &Arc<Peer>, ctx: &RequestContext, tool: &str) -> serde_json::Value {
    let call = request(
        peer,
        ctx,
        "tools/call",
        json!({ "name": tool, "arguments": {} }),
    )
    .expect("the tool call answers");
    let text = call["content"][0]["text"]
        .as_str()
        .expect("the tool's text answer");
    serde_json::from_str(text).expect("the answer's text is a JSON report")
}

/// Issue #236: the status tool answers the live state its description
/// names — the sessions the store holds and the outbox's fill level,
/// read at call time — and names "unavailable" for the sources this
/// engine's shape does not carry (the in-flight flow registry, the ask
/// queue behind the host bridge), never a constant text.
#[test]
fn the_status_tool_answers_the_live_state() {
    let store = Arc::new(MemorySessionStore::new());
    let outbox = Arc::new(Outbox::new());
    let peer = peer_over(
        true,
        store.clone(),
        Some(DebugState {
            store: store.clone(),
            outbox: outbox.clone(),
            config: Config::default(),
        }),
    );
    let (session_id, session_ctx) = create_session(&peer, true);
    // Two events on the session's log: the outbox's fill level the
    // status tool must read (the same write the SSE transport does).
    let event = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "wmp.flow.progress",
        "params": { "wmp": { "session_id": session_id, "version": "0.1" } }
    })
    .to_string();
    outbox.write(event.as_bytes()).expect("the log writes");
    outbox.write(event.as_bytes()).expect("the log writes");

    let report = call_report(&peer, &session_ctx, "wallet.debug.status");
    // One session created, two events written — the known answers, read
    // back through the tool.
    assert_eq!(
        report["sessions"].as_i64(),
        Some(1),
        "the live session count: {report}"
    );
    assert_eq!(
        report["outbox_backlog"]["session_logs"].as_i64(),
        Some(1),
        "one session's log: {report}"
    );
    assert_eq!(
        report["outbox_backlog"]["retained_events"].as_i64(),
        Some(2),
        "the two written events: {report}"
    );
    assert_eq!(
        report["in_flight_flows"], "unavailable",
        "no in-flight registry exists to read: {report}"
    );
    assert_eq!(
        report["ask_queue_depth"], "unavailable",
        "the ask queue is the host bridge's, built after the peer: {report}"
    );
}

/// Issue #236's redaction: the config tool answers the settings the
/// engine runs under and the capabilities it supports, and the config's
/// secrets and key material — the PDP bearer, the participant key, the
/// PKCS#11 material, the certificate chain — never answer, not even as
/// a presence marker.
#[test]
fn the_config_tool_answers_the_redacted_settings() {
    let config = Config {
        participant_id: "x509:san:dns:engine.example.com".to_owned(),
        relay_mode: true,
        pdp_token: "secret-pdp-bearer".to_owned(),
        participant_cert_pem: "-----BEGIN CERTIFICATE-----".to_owned(),
        participant_key_pem: "-----BEGIN PRIVATE KEY-----".to_owned(),
        pkcs11_module: "/lib/softhsm.so".to_owned(),
        pkcs11_pin: "the-pin".to_owned(),
        pkcs11_key_label: "the-key".to_owned(),
        ..Config::default()
    };
    let peer = peer_over(
        true,
        Arc::new(MemorySessionStore::new()),
        Some(DebugState {
            store: Arc::new(MemorySessionStore::new()),
            outbox: Arc::new(Outbox::new()),
            config,
        }),
    );
    let (_, session_ctx) = create_session(&peer, true);

    let report = call_report(&peer, &session_ctx, "wallet.debug.config");
    assert_eq!(
        report["participant_id"], "x509:san:dns:engine.example.com",
        "the settings answer: {report}"
    );
    assert_eq!(report["relay_mode"], true, "the settings answer: {report}");
    // The supported set the negotiation takes from (core §10.3) and the
    // security modes the well-known advertises — the real capabilities,
    // not a "mcp tools enabled" string.
    assert!(
        report["supported_capabilities"]
            .as_object()
            .is_some_and(|capabilities| capabilities.contains_key("flows")),
        "the supported set answers: {report}"
    );
    assert!(
        report["security_modes"]
            .as_array()
            .is_some_and(|modes| !modes.is_empty()),
        "the security modes answer: {report}"
    );
    for withheld in [
        "pdp_token",
        "participant_cert_pem",
        "participant_key_pem",
        "pkcs11_module",
        "pkcs11_slot_id",
        "pkcs11_pin",
        "pkcs11_key_label",
        "pkcs11_alg",
    ] {
        assert!(
            report.get(withheld).is_none(),
            "the redaction withholds {withheld}: {report}"
        );
    }
    let call = request(
        &peer,
        &session_ctx,
        "tools/call",
        json!({ "name": "wallet.debug.config" }),
    )
    .expect("the config call answers");
    let text = call["content"][0]["text"].as_str().expect("the text");
    for secret in ["secret-pdp-bearer", "the-pin", "the-key", "PRIVATE"] {
        assert!(
            !text.contains(secret),
            "the redacted material leaks into the answer: {text}"
        );
    }
}

/// Issue #236's no-fabrication arm: a profile built bare (no state
/// threaded — the unit-test shape, no engine behind it) answers
/// "unavailable" for every source, never an invented value.
#[test]
fn a_bare_profile_answers_unavailable_rather_than_fabricated_state() {
    let peer = mcp_peer(true);
    let (_, session_ctx) = create_session(&peer, true);
    let report = call_report(&peer, &session_ctx, "wallet.debug.status");
    assert_eq!(
        report["sessions"], "unavailable",
        "no store to read: {report}"
    );
    assert_eq!(
        report["outbox_backlog"], "unavailable",
        "no outbox to read: {report}"
    );
    let report = call_report(&peer, &session_ctx, "wallet.debug.config");
    assert_eq!(report, "unavailable", "no config to answer: {report}");
}
