//! The transports the WMP binding (wmp-transport.md) defines, wired to the
//! engine's peer:
//!
//! **HTTPS binding (§4):**
//! - `POST /wmp` — one JSON-RPC message from the wallet client; the response
//!   is the JSON-RPC reply (or empty for a notification).
//! - `GET  /wmp/events?session_id=` — the SSE stream the engine's
//!   notifications flow on (`event: wmp\ndata: {json}`).
//!
//! **WebSocket binding (§3):**
//! - `GET  /wmp` with `Upgrade: websocket` — the persistent bidirectional
//!   channel. Each text frame is one JSON-RPC message; the subprotocol is
//!   `wmp.v1`; ping every 30 s, close after 90 s without a pong. The
//!   engine's notifications ride the connection as text frames too (§1:
//!   all transports carry the same JSON-RPC 2.0 messages) — a WebSocket
//!   client opens no `GET /wmp/events` stream to receive them.
//!
//! **Probes:**
//! - `GET  /healthz` and `GET /readyz`.

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use tokio_stream::StreamExt;

use crate::EngineServer;
use wmp_core::context::RequestContext;

/// The router of the engine's HTTP endpoints: the WMP transport routes,
/// the authzen proxy routes, and the probes.
pub fn router(server: Arc<EngineServer>) -> Router {
    Router::new()
        .route("/wmp", get(get_wmp_ws).post(post_wmp))
        .route("/wmp/events", get(get_events))
        // Issue #77: the invitation create — the QR/deep-link the
        // counterparty consumes out-of-band to bootstrap a session.
        .route("/wmp/invitation", post(post_invitation))
        // CS-15 §7.2: the WMP configuration document — the discovery
        // source `discover_config` (wmp-core's discovery) fetches. The
        // engine's own live shape: the versions it speaks, its public
        // endpoints, its supported capabilities (the same set the
        // session create negotiates), its security modes.
        .route("/.well-known/wmp-configuration", get(get_wmp_configuration))
        .route("/wmp/jwks", get(get_invitation_jwks))
        .route("/v1/evaluate", post(post_evaluate))
        .route("/v1/resolve", post(post_resolve))
        .route("/healthz", get(get_healthz))
        .route("/readyz", get(get_readyz))
        .with_state(server)
}

/// `POST /v1/evaluate` — the authzen proxy's evaluate route: authorizes
/// the query against SPOCP policies, looks up the tenant's PDP URL, and
/// forwards. The engine's `BackendProxyPdp` port calls this.
async fn post_evaluate(
    State(_server): State<Arc<EngineServer>>,
    _headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Response {
    // The full SPOCP authorization and PDP forwarding arrive with the
    // backend adapter; the route exists so the proxy path is addressable.
    (
        StatusCode::NOT_IMPLEMENTED,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"error":"the authzen proxy arrives with the backend adapter"}"#,
    )
        .into_response()
}

/// `POST /v1/resolve` — the authzen proxy's resolve route.
async fn post_resolve(
    State(_server): State<Arc<EngineServer>>,
    _headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"error":"the authzen proxy arrives with the backend adapter"}"#,
    )
        .into_response()
}

/// `POST /wmp` — the WMP HTTPS binding's request/response mode
/// (wmp-transport.md §4.2). One JSON-RPC message in, the reply out; a
/// notification answers empty.
async fn post_wmp(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // The body as the peer decodes it, without the peer's size limit. A
    // body that this decode refuses, the peer refuses too.
    let options = wmp_core::jsonrpc::DecodeOptions {
        max_size: Some(usize::MAX),
        max_depth: None,
    };
    let message = match wmp_core::jsonrpc::decode_message(&body, options) {
        Ok(message) => message,
        Err(_) => {
            return rpc_refused(
                None,
                wmp_core::error::RpcError::code(wmp_core::error::ERR_PARSE_ERROR),
            )
        }
    };
    let request = (!message.is_response()).then(|| message.as_request());
    let in_body = match request
        .as_ref()
        .map(wmp_core::jsonrpc::Request::named_session)
    {
        Some(Ok(session)) => session,
        Some(Err(refusal)) => return rpc_refused(request.as_ref(), refusal),
        None => None,
    };
    let session = match named_session(&headers, in_body) {
        Ok(session) => session,
        Err(reason) => return rpc_refused(request.as_ref(), invalid_params(reason)),
    };
    let is_session_create = request
        .as_ref()
        .is_some_and(|request| request.method == wmp_core::methods::METHOD_SESSION_CREATE);
    let invited = match request.as_ref().filter(|_| is_session_create) {
        Some(request) => match carries_invitation_nonce(request) {
            Ok(invited) => invited,
            Err(refusal) => return rpc_refused(Some(request), refusal),
        },
        None => false,
    };
    // A create runs without a session. wmp-transport §4.3.1 refuses a create
    // that names one, and wmp-invitation §5.3 lets a join create name its
    // group session. The transport ignores the name, and the proof of a
    // create binds no session.
    let proven = if is_session_create {
        None
    } else {
        session.as_deref()
    };

    // The principal: a bearer token validated against the AS's JWKS (the
    // config's `as_external_url`), or a DPoP proof bound to `proven`.
    let route = crate::dpop::ProvenRequest {
        method: "POST",
        path: "/wmp",
        session_id: proven,
        is_session_create,
    };
    let principal = match request_principal(&server, &headers, &route, invited) {
        Ok(principal) => principal,
        Err(refusal) => return refusal.response(),
    };

    let ctx = wmp_core::context::RequestContext {
        principal,
        ..RequestContext::default()
    };

    let response = server
        .peer
        .handle_request_sync(&ctx, &body)
        .unwrap_or_else(|err| {
            // The peer answered with an internal error; the response is
            // the JSON-RPC error it named.
            let rpc = err.to_rpc();
            let json = serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {
                    "code": rpc.code,
                    "message": rpc.message,
                }
            });
            Some(serde_json::to_vec(&json).unwrap_or_default())
        });

    match response {
        Some(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            bytes,
        )
            .into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

/// `GET /wmp` with `Upgrade: websocket` — the WMP WebSocket binding
/// (wmp-transport.md §3). Each text frame carries one JSON-RPC message; the
/// engine's replies and notifications go back as text frames. The
/// subprotocol is `wmp.v1` when the client asks for it.
///
/// The WebSocket binding is bidirectional: the same connection carries
/// client-to-engine requests and engine-to-client notifications (§1: "All
/// transports carry the same JSON-RPC 2.0 messages" — the WebSocket
/// binding is a persistent bidirectional channel), and the session
/// lifecycle survives reconnection (`wmp.session.resume`).
async fn get_wmp_ws(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    // The principal from the upgrade request's bearer token, as §3.4
    // allows ("authentication MAY be performed at the HTTP level before
    // the upgrade"). Without one the engine's session methods refuse.
    let Ok(session) = named_session(&headers, None) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let route = crate::dpop::ProvenRequest {
        method: "GET",
        path: "/wmp",
        session_id: session.as_deref(),
        is_session_create: false,
    };
    let principal = match request_principal(&server, &headers, &route, false) {
        Ok(principal) => principal,
        Err(refusal) => return refusal.response(),
    };
    let ctx = RequestContext {
        principal,
        ..RequestContext::default()
    };

    // Accept the `wmp.v1` subprotocol (§3.1: "Clients SHOULD request the
    // `wmp.v1` WebSocket subprotocol"): the upgrade negotiates it — the
    // 101 answer echoes it when the client offered it.
    let upgrade = ws.protocols(["wmp.v1"]);
    upgrade.on_upgrade(move |socket| ws_loop(server, ctx, socket))
}

/// The live outbox event streams the WebSocket loop carries, keyed by
/// session id: one per session the connection names.
type OutboxStreams = tokio_stream::StreamMap<
    String,
    tokio_stream::wrappers::BroadcastStream<crate::outbox::LoggedEvent>,
>;

/// Subscribes the loop to a session's outbox events: from here on the
/// connection carries the session's notifications — the same redacted
/// JSON-RPC messages the SSE route streams (§4.3), one text frame each
/// (§3.2: one JSON-RPC message per frame; §1: all transports carry the
/// same JSON-RPC 2.0 messages). Nothing to do for an id no frame names,
/// or a session the connection already carries.
fn carry_session(server: &Arc<EngineServer>, streams: &mut OutboxStreams, session: Option<&str>) {
    let Some(session) = session else { return };
    if session.is_empty() || streams.contains_key(session) {
        return;
    }
    let live = tokio_stream::wrappers::BroadcastStream::new(server.outbox.subscribe(session));
    streams.insert(session.to_owned(), live);
}

/// The `wmp.session_id` a request's params name — §3.6's routing field
/// ("messages are routed by the `session_id` field in the `wmp` metadata
/// object"). `None` when the frame names no session.
fn session_of_params(frame: &serde_json::Value) -> Option<&str> {
    frame.pointer("/params/wmp/session_id")?.as_str()
}

/// The `wmp.session_id` a reply's result names — a `wmp.session.create`
/// answer carries the session it minted.
fn session_of_result(frame: &serde_json::Value) -> Option<&str> {
    frame.pointer("/result/wmp/session_id")?.as_str()
}

/// The WebSocket message loop: reads JSON-RPC frames, dispatches through
/// the peer, writes replies and notifications back. The notifications are
/// the outbox events of every session the connection names — forwarded as
/// text frames, the same messages the SSE route streams (§4.3), so the
/// client needs no second connection to `GET /wmp/events` (§1: all
/// transports carry the same JSON-RPC 2.0 messages). Ping every 30 s;
/// close after 90 s without a pong (§3.3).
async fn ws_loop(
    server: Arc<EngineServer>,
    ctx: RequestContext,
    mut socket: axum::extract::ws::WebSocket,
) {
    use axum::extract::ws::Message;
    use std::time::Duration;

    // The sessions this connection carries (§3.6: "A single WebSocket
    // connection MAY carry messages for multiple WMP sessions"): one live
    // outbox stream each, subscribed as the client's frames name a
    // session — a frame naming one picks it up (§7.2: a session started
    // on another transport migrates here by being named), and a create
    // reply names the session it minted.
    let mut streams = OutboxStreams::new();

    let mut last_pong = tokio::time::Instant::now();
    let ping_interval = Duration::from_secs(30);
    let pong_timeout = Duration::from_secs(90);

    loop {
        tokio::select! {
            // A frame from the client.
            frame = socket.recv() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        // The session the frame names, subscribed BEFORE
                        // the dispatch: a notification the handling itself
                        // emits is already carried, not missed.
                        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text.as_str()) {
                            carry_session(&server, &mut streams, session_of_params(&value));
                        }

                        let response = server
                            .peer
                            .handle_request_sync(&ctx, text.as_bytes())
                            .unwrap_or_else(|err| {
                                let rpc = err.to_rpc();
                                let json = serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": null,
                                    "error": {
                                        "code": rpc.code,
                                        "message": rpc.message,
                                    }
                                });
                                Some(serde_json::to_vec(&json).unwrap_or_default())
                            });

                        // A notification answers no frame; a request's
                        // reply goes back as a text frame.
                        if let Some(bytes) = response {
                            // A create reply names the session it minted
                            // in its result: the connection carries it
                            // from here on.
                            if let Ok(value) =
                                serde_json::from_slice::<serde_json::Value>(&bytes)
                            {
                                carry_session(&server, &mut streams, session_of_result(&value));
                            }
                            let reply = String::from_utf8_lossy(&bytes).into_owned();
                            if socket.send(Message::Text(reply.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Ping(_))) => {
                        // axum answers pings automatically; record it so
                        // the keepalive does not double-ping.
                        last_pong = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }

            // An outbox event: the engine sent a notification for a
            // session this connection carries (§1) — the same redacted
            // event the SSE route streams (§4.3), as one text frame
            // (§3.2).
            Some((_session, event)) = streams.next(), if !streams.is_empty() => {
                let event = match event {
                    Ok(event) => event,
                    // A lagged receiver: the client stopped reading and
                    // the log's broadcast overtook it. Closing beats
                    // silently dropping the engine's asks (the #72
                    // class): the client reconnects (§3.5) and recovers
                    // through `wmp.session.resume`.
                    Err(_) => break,
                };
                let notification = String::from_utf8_lossy(&event.data).into_owned();
                if socket.send(Message::Text(notification.into())).await.is_err() {
                    break;
                }
            }

            // The keepalive ping (§3.3): every 30 s, close after 90 s
            // without a pong.
            _ = tokio::time::sleep(ping_interval) => {
                if last_pong.elapsed() > pong_timeout {
                    break;
                }
                let payload: &str = "keepalive";
                if socket.send(Message::Ping(payload.into())).await.is_err() {
                    break;
                }
            }
        }
    }
}
/// (wmp-transport.md §4.3). The stream stays open until the client
/// disconnects or the server shuts down.
///
/// **The replay (§4.3.2):** a client reconnecting with `Last-Event-ID: <n>`
/// gets the events it missed first, then the live stream. A `Last-Event-ID`
/// the log no longer retains — the retention window passed it, or the
/// session's log is empty and the client is not at 0 — answers `410 Gone`
/// (the client must resume the session instead).
///
/// **The redaction:** the log itself withholds `refresh_token`, `dpop_jwk`
/// and `dpop_key_id` from `wmp.flow.complete` results (go-wmp's replay
/// redaction), so nothing streams or replays them.
async fn get_events(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    query: axum::extract::Query<rustc_hash::FxHashMap<String, String>>,
) -> Response {
    // The session the stream belongs to: the `session_id` query parameter.
    let Some(session) = query.get("session_id").cloned() else {
        return (StatusCode::BAD_REQUEST, "session_id is required").into_response();
    };
    // The session must exist: a stream for a session nobody created has
    // nothing to stream and nothing to resume into.
    match wmp_core::session::SessionStore::get(&*server.store, &session) {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::NOT_FOUND, "no such session").into_response(),
        Err(err) => return store_failed(&err),
    }

    // The client's last received event id: the `Last-Event-ID` header
    // (§4.3.2), else a fresh stream from now.
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);

    // The replayed gap, oldest first. A gap the log cannot fill is `410
    // Gone`: the client is behind the retention window and must resume the
    // session (the resumption token carries the state forward).
    let replayed = match server.outbox.replay(&session, last_id) {
        Ok(events) => events,
        Err(_) => {
            return (
                StatusCode::GONE,
                "the event log cannot replay from the last event id; resume the session",
            )
                .into_response();
        }
    };

    // The stream: the replayed events, then the live broadcast.
    let live = server.outbox.subscribe(&session);
    let replayed_stream = tokio_stream::iter(replayed);
    let live_stream =
        tokio_stream::wrappers::BroadcastStream::new(live).filter_map(|event| event.ok());
    let stream = replayed_stream
        .chain(live_stream)
        .map(|event: crate::outbox::LoggedEvent| {
            Ok::<Event, Infallible>(
                Event::default()
                    .event("wmp")
                    .id(event.id.to_string())
                    .data(String::from_utf8_lossy(&event.data)),
            )
        });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// `GET /healthz` — liveness: the process is up.
async fn get_healthz() -> &'static str {
    "ok"
}

/// `GET /readyz` — readiness: the session store answers a read (issue
/// #229). The probe is a `list`, not the `get` it was: `get` answers an
/// `Option` that flattens "no such session" — the probe id was never
/// created, so `None` was the HEALTHY answer too — and "the backend is
/// dead" into the same `None`, and no 503 could come of it. `list`
/// answers a `Result`: a poisoned lock, the file store's IO, a valkey
/// connection all surface as `Err`. The Kubernetes probe contract
/// (Container Probes: readiness gates traffic, liveness does not):
/// `Ok` answers the `200` that routes requests to this replica, `Err`
/// the `503` that drains it — `/healthz` stays the process's own
/// answer.
///
/// The invitation store answers its probe too. A dead invitation backend
/// fails every invited create and every mint, so it drains the replica.
async fn get_readyz(State(server): State<Arc<EngineServer>>) -> Response {
    // The store answers a read: a poisoned lock or a dead backend surfaces
    // here, not in a client's flow.
    let Ok(now) = wmp_core::sessionservice::system_now() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "not ready: the clock does not read",
        )
            .into_response();
    };
    if wmp_core::session::SessionStore::list(&*server.store, now).is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "not ready: the session store does not answer",
        )
            .into_response();
    }
    if let Err(err) = server.invitations.probe() {
        eprintln!("engine-server: readyz: the invitation store failed: {err}");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "the invitation store failed",
        )
            .into_response();
    }
    (StatusCode::OK, "ready").into_response()
}

/// The `500` of a session store that failed to answer.
fn store_failed(err: &wmp_core::session::StoreError) -> Response {
    eprintln!("engine-server: the session store failed: {err}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "the session store failed",
    )
        .into_response()
}

/// `GET /.well-known/wmp-configuration` (CS-15 §7.2): the discovery
/// document — the versions the engine speaks, its endpoints, the
/// capabilities a session can negotiate (the same supported set the
/// session create answers from), the security modes it accepts, and
/// the participant's own identifier (`ENGINE_PARTICIPANT_ID`, issue
/// #100: who this endpoint is, beside where it is).
///
/// Two forms (CS-15 §17's conformance table: `application/json` or
/// `application/jwt`): the plain JSON for the default request, and —
/// on `Accept: application/jwt` — the same document as a JWS signed
/// under the participant credential the server holds, the chain in
/// the `x5c` header (the configuration as attestation, verifiable
/// without the TLS session). The credential comes from the config —
/// the PEM pair, or a PKCS#11 token (CS-15 §8.4: the key's home is
/// deployment material) — or the deployment's own injection; without
/// one the negotiation answers `406`, and serving the unsigned
/// document in its place would hand the checker a body it cannot
/// verify.
///
/// The endpoints name the engine's PUBLIC routes: the `public_url`
/// (`ENGINE_PUBLIC_URL`) prefix when configured (the wallet-proxy's
/// `/wmp-engine/` location is the deployed shape), else the relative
/// paths (a local dial answers them on the listen address itself).
async fn get_wmp_configuration(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
) -> Response {
    let base = server.config.public_url.trim_end_matches('/').to_owned();
    let prefixed = |path: &str| {
        if base.is_empty() {
            path.to_owned()
        } else {
            format!("{base}{path}")
        }
    };
    let capabilities = crate::handler::supported_capabilities(&server.config)
        .ok()
        .and_then(|supported| serde_json::to_value(&supported.0).ok());
    let config = wmp_core::discovery::WellKnownConfig {
        supported_versions: wmp_core::version::SUPPORTED_VERSIONS.to_vec(),
        participant_id: server.config.participant_id.clone(),
        endpoints: [
            ("wmp".to_owned(), prefixed("/wmp")),
            ("events".to_owned(), prefixed("/wmp/events")),
            ("invitation".to_owned(), prefixed("/wmp/invitation")),
            ("jwks".to_owned(), prefixed("/wmp/jwks")),
        ]
        .into_iter()
        .collect(),
        capabilities,
        // The security modes (issue #110): the same list the session
        // create accepts — handler::security_modes(), the one truth.
        // `tls` always; `mls` when the build carries the MLS handler
        // (the `mls` feature). A wallet that reads this advertisement
        // and offers the advertised mode must never meet a -32602.
        security_modes: crate::handler::security_modes(),
        invitation_jwks: server.invitation_jwks(),
        ..wmp_core::discovery::WellKnownConfig::default()
    };
    match serde_json::to_value(&config) {
        Ok(value) => {
            if crate::well_known::wants_signed_form(&headers) {
                match server
                    .participant_credential
                    .as_deref()
                    .and_then(|credential| crate::well_known::signed_document(credential, &value))
                {
                    Some(jwt) => (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/jwt")],
                        jwt,
                    )
                        .into_response(),
                    // The credential's absence is a deployment state, not
                    // an error: `406` names the negotiation the server
                    // cannot answer. A held credential that fails at sign
                    // time is an error: `500`, the operator learns their
                    // signing material does not hold together.
                    None if server.participant_credential.is_none() => (
                        StatusCode::NOT_ACCEPTABLE,
                        "the signed configuration form is not configured",
                    )
                        .into_response(),
                    None => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "the signing material does not produce a verifiable document",
                    )
                        .into_response(),
                }
            } else {
                (StatusCode::OK, axum::Json(value)).into_response()
            }
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the configuration does not serialize",
        )
            .into_response(),
    }
}

/// `GET /wmp/jwks`: the invitation signing keys as a JWKS (RFC 7517).
///
/// The invitation JWS's `kid` (the public JWK's thumbprint) resolves
/// here — the cross-provider verification path (wmp-core §12.2: the
/// kid MUST be resolvable; found live in the Cleverbase interop: the
/// key existed and signed, but nothing served it, so an external
/// parser could not verify a minted invitation). Also embedded in the
/// well-known document (`invitation_jwks`), for verifiers that fetch
/// one document.
async fn get_invitation_jwks(State(server): State<Arc<EngineServer>>) -> Response {
    match server.invitation_jwks() {
        Some(jwks) => (StatusCode::OK, axum::Json(jwks)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            "the invitation endpoint is not configured",
        )
            .into_response(),
    }
}

/// `POST /wmp/invitation` (issue #77): mints, signs and stores one
/// invitation, answering its URI + the invitation object.
///
/// The principal: the bearer token or the DPoP proof (the same
/// `request_principal` gate the POST route uses — the invitation's sender
/// IS the authenticated caller). The provider: the deployment's `public_url`
/// (`ENGINE_PUBLIC_URL`); unset answers `-32601` (the deployment opted
/// out of the invitation endpoint).
///
/// The TTL: the caller's `ttl_secs` when carried (capped at the config's
/// `invitation_ttl_secs`), else the config's default. The nonce:
/// `generate_nonce` (128 entropy bits). The signature: the engine's
/// `InvitationKey` signs the JCS payload (the §2.3 detached unencoded
/// JWS, the `signature` field). The store: `put` (the consume path's
/// single-use source).
///
/// The answer: `{ invitation, uri }` — the `wmp://invite?data=` form
/// (the QR/deep-link), the invitation itself for the caller's records.
/// The HTTPS fallback form is derivable (`invitation.https_uri()`).
async fn post_invitation(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    use wmp_core::invitation::new_invitation;

    let request = match MintRequest::parse(&body) {
        Ok(request) => request,
        Err((code, reason)) => return error_response(code as i64, &reason),
    };
    // The session the request names: the header, and the join target.
    let in_body = request.session_id.clone().filter(|id| !id.is_empty());
    let session = match named_session(&headers, in_body) {
        Ok(session) => session,
        Err(reason) => return error_response(wmp_core::error::ERR_INVALID_PARAMS as i64, reason),
    };
    // The principal: the bearer token the AS validated (the sender).
    let route = crate::dpop::ProvenRequest {
        method: "POST",
        path: "/wmp/invitation",
        session_id: session.as_deref(),
        is_session_create: false,
    };
    let principal = match request_principal(&server, &headers, &route, false) {
        Ok(principal) => principal,
        Err(refusal) => return refusal.response(),
    };
    // wmp-transport §4.3.1: a request without valid credentials answers
    // 401. RFC 6750 §3.1 omits the error code when the request carries
    // none.
    let Some(principal) = principal.filter(|p| p.is_authenticated()) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer, DPoP algs=\"ES256\"")],
        )
            .into_response();
    };
    // The provider: the deployment's public URL. Unset: the endpoint opts
    // out (the invitation names a provider the counterparty resolves).
    if server.config.public_url.is_empty() {
        return error_response(
            wmp_core::error::ERR_METHOD_NOT_FOUND as i64,
            "the invitation endpoint is not configured",
        );
    }
    let Some(key) = server.invitation_key.as_ref() else {
        return error_response(
            wmp_core::error::ERR_INTERNAL_ERROR as i64,
            "the invitation key is unavailable",
        );
    };

    // The caller's ttl, else the default, capped.
    let default_ttl = server.config.invitation_ttl_secs;
    let ttl_secs = match request.ttl_secs {
        None => default_ttl,
        Some(ttl) if ttl > 0 => ttl.min(default_ttl),
        Some(_) => {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "ttl_secs is not a positive integer",
            )
        }
    };

    // Mint, sign, store.
    let now = match wmp_core::sessionservice::system_now() {
        Ok(now) => now,
        Err(err) => {
            return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string())
        }
    };
    // The engine's own OS RNG port (ports::OsRng): the same source the
    // flows' random choices use, wrapped in the entropy closure the
    // invitation nonce wants.
    let entropy: wmp_core::sessionservice::EntropyFn = {
        let rng = crate::ports::OsRng;
        std::sync::Arc::new(move |bytes: &mut [u8]| {
            use engine_ports::Rng;
            rng.fill(bytes)
        })
    };
    let mut invitation = match new_invitation(
        &server.config.public_url,
        &principal.key(),
        ttl_secs,
        now,
        &entropy,
    ) {
        Ok(invitation) => invitation,
        Err(err) => {
            return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string())
        }
    };
    // The relay (spec 3.1's field): WHERE to reach the sender - this
    // engine's own WMP endpoint. Generic consumers (the inspector, another
    // vendor's wallet) skip discovery when it is set; without it they
    // discover via the provider's well-known, which on a path-prefixed
    // deployment (the wallet-proxy's /wmp-engine/ location) 404s at the
    // domain root. Found live 2026-11-22: the wmp-inspector refused every
    // invite ("discovery failed ... HTTP 404") until this.
    invitation.relay = format!("{}/wmp", server.config.public_url.trim_end_matches('/'));
    // The `join` purpose (issue #77's group shape): the create names the
    // group session the invitation bootstraps its consumer into. The
    // purpose defaults to `session` (the 1:1 shape); anything else the
    // core names is refused (`-32602`) — an unknown purpose is a client
    // error, never a silent session invitation.
    let purpose = request
        .purpose
        .clone()
        .unwrap_or_else(|| wmp_core::invitation::INVITATION_PURPOSE_SESSION.to_owned());
    match purpose.as_str() {
        wmp_core::invitation::INVITATION_PURPOSE_SESSION
        | wmp_core::invitation::INVITATION_PURPOSE_JOIN => {}
        _ => {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the invitation purpose is not one the engine serves",
            )
        }
    }
    if purpose == wmp_core::invitation::INVITATION_PURPOSE_JOIN {
        // The group the invitation joins its consumer into: a session the
        // caller owns. wmp-invitation §5.3 step 2 requires the responder to
        // be authorized to add participants. An unknown session and a
        // foreign one answer the same `-32602` (wmp-transport §4.3.1).
        let Some(session_id) = session else {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the join invitation names no session",
            );
        };
        let owner = principal.key();
        let group = match server.store.get(&session_id) {
            Ok(group) => group,
            Err(err) => {
                return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string())
            }
        };
        if !group.is_some_and(|session| session.owned_by(&owner)) {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the join invitation names no session the caller owns",
            );
        }
        invitation.session_id = session_id;
        // The group's display name (the front's `group_name`, wmp-mcp's
        // two-random-words label or the operator's rename): rides the
        // invitation's `label` — INSIDE the signing payload (set before
        // `key.sign` below), so a consumer renders the name without
        // trusting an unsigned field. Optional: an absent or empty name
        // leaves the label unset and the consumer falls back to the
        // group's session id.
        if let Some(group_name) = &request.group_name {
            let group_name = group_name.trim().chars().take(40).collect::<String>();
            if !group_name.is_empty() {
                invitation.label = group_name;
            }
        }
    }
    invitation.purpose = purpose;
    if let Err(err) = key.sign(&mut invitation) {
        return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string());
    }
    if let Err(err) = server.invitations.put(&invitation.nonce, &invitation) {
        return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string());
    }
    let uri = match invitation.uri() {
        Ok(uri) => uri,
        Err(err) => {
            return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string())
        }
    };

    let invitation_json = match serde_json::to_value(&invitation) {
        Ok(json) => json,
        Err(err) => {
            return error_response(wmp_core::error::ERR_INTERNAL_ERROR as i64, &err.to_string())
        }
    };
    let json = serde_json::json!({
        "invitation": invitation_json,
        "uri": uri,
    });
    (StatusCode::OK, axum::Json(json)).into_response()
}

/// The body of `POST /wmp/invitation`. Every member is optional. The route
/// ignores a member it does not name.
#[derive(Debug, Default, serde::Deserialize)]
struct MintRequest {
    /// The group session that a `join` invitation names. The empty string
    /// names none.
    session_id: Option<String>,
    /// The invitation's lifetime in seconds, capped at the configured
    /// `invitation_ttl_secs`.
    ttl_secs: Option<i64>,
    /// `session` (the default) or `join`.
    purpose: Option<String>,
    /// The display name of a `join` invitation's group.
    group_name: Option<String>,
}

impl MintRequest {
    /// Reads the body. The empty body is the request without members.
    ///
    /// # Errors
    ///
    /// The JSON-RPC code and the reason:
    /// - `-32700` for a body that is not JSON;
    /// - `-32602` for a JSON value that is not such an object, or a member
    ///   of the wrong type.
    fn parse(body: &[u8]) -> Result<Self, (i32, String)> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_slice(body).map_err(|err| {
            let code = if err.is_data() {
                wmp_core::error::ERR_INVALID_PARAMS
            } else {
                wmp_core::error::ERR_PARSE_ERROR
            };
            (code, format!("the request body: {err}"))
        })
    }
}

/// A JSON-RPC error body as an HTTP response (the endpoint's form — the
/// invitation route is plain HTTP, not a JSON-RPC call, so the codes ride
/// a simple error object). `-32603` answers `500`, and every other code
/// answers `400`.
fn error_response(code: i64, message: &str) -> Response {
    let status = if code == i64::from(wmp_core::error::ERR_INTERNAL_ERROR) {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    };
    let json = serde_json::json!({
        "error": { "code": code, "message": message },
    });
    (status, axum::Json(json)).into_response()
}

/// Why a request's credentials refuse it with HTTP `401` (wmp-transport
/// §4.3.1: "A request with no valid credentials MUST be answered with HTTP
/// `401`").
enum CredentialRefusal {
    /// A DPoP proof failed this check of wmp-core §4.4.8.
    Dpop(wmp_core::proof::ProofError),
    /// The bearer token failed validation, or the `Authorization` header
    /// carries neither a bearer token nor a DPoP proof.
    Bearer,
    /// The server cannot read its clock, so it cannot check a proof's
    /// `iat`.
    Clock(wmp_core::sessionservice::ClockError),
}

impl CredentialRefusal {
    /// The `401` answer with the challenge of the refused scheme. A clock
    /// that the server cannot read is its own failure, which answers `500`.
    fn response(self) -> Response {
        match self {
            Self::Dpop(refusal) => dpop_refused(refusal),
            Self::Clock(err) => {
                eprintln!("engine-server: a DPoP proof meets an unreadable clock: {err}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
            // RFC 6750 §3.1: `invalid_token` names an expired, revoked,
            // malformed or otherwise invalid token.
            Self::Bearer => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
            )
                .into_response(),
        }
    }
}

/// The principal from the `Authorization` header.
///
/// - No header answers `Ok(None)`. The anonymous request meets the
///   engine's session methods, which refuse it with `-31002`.
/// - A DPoP proof answers its principal, or the check it fails (wmp-core
///   §4.4.8). The proof binds `route`.
/// - A bearer token answers its principal. A token that fails validation
///   refuses the request, and so does a header with neither scheme.
///
/// `invited` marks a `wmp.session.create` that carries an
/// `invitation_nonce`. The nonce authenticates that create (wmp-invitation
/// §4.2 step 6), so a bearer token that fails validation leaves it
/// anonymous.
///
/// The principal is stamped with the deployment's ownership mode
/// (engine-parity.md §8): `user` — the historic `tenant/subject` owner key —
/// or `tenant` — W10's tenant-bound tokens, whose rotating pseudonym
/// subject cannot key a session, so the tenant owns it.
fn request_principal(
    server: &EngineServer,
    headers: &HeaderMap,
    route: &crate::dpop::ProvenRequest<'_>,
    invited: bool,
) -> Result<Option<wmp_core::principal::Principal>, CredentialRefusal> {
    let Some(auth_value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let parsed = auth_value
        .to_str()
        .ok()
        .and_then(wmp_core::proof::ParsedAuth::parse);
    let token = match parsed {
        Some(parsed) if matches!(parsed.scheme, wmp_core::proof::AuthScheme::Dpop) => {
            return dpop_principal(server, parsed.credential, route).map(Some);
        }
        Some(parsed) if matches!(parsed.scheme, wmp_core::proof::AuthScheme::Bearer) => {
            parsed.credential
        }
        Some(_) | None if invited => return Ok(None),
        Some(_) | None => return Err(CredentialRefusal::Bearer),
    };
    match server.validator.validate(token) {
        // The full token identity: the subject, the tenant, the token's
        // `jti` and `tac`, and its lifecycle claims (`iat`, the
        // `auth_invalid_before` stamp) — the #319 gate's stateless
        // inputs, stamped here so the flow-start gate reads them off the
        // principal.
        Ok(validated) => Ok(Some(
            wmp_core::principal::Principal::with_token_claims(
                validated.subject,
                validated.tenant,
                validated.jti,
                validated.tac,
                validated.iat,
                validated.auth_invalid_before,
            )
            .in_mode(server.config.principal_mode),
        )),
        Err(_) if invited => Ok(None),
        Err(err) => {
            eprintln!("engine-server: bearer token refused: {err}");
            Err(CredentialRefusal::Bearer)
        }
    }
}

/// Whether the create `request` carries an `invitation_nonce`
/// (wmp-invitation §5.2).
///
/// # Errors
///
/// `-32602` when the params are not JSON, or the nonce is not a string.
fn carries_invitation_nonce(
    request: &wmp_core::jsonrpc::Request,
) -> Result<bool, wmp_core::error::RpcError> {
    let Some(params) = request.params.as_ref() else {
        return Ok(false);
    };
    let params: serde_json::Value =
        serde_json::from_str(params.get()).map_err(|_| invalid_params("params is not JSON"))?;
    match params.get("invitation_nonce") {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::String(nonce)) => Ok(!nonce.is_empty()),
        Some(_) => Err(invalid_params("invitation_nonce is not a string")),
    }
}

/// The principal of a DPoP proof (wmp-core §4.4.8). The proof's `sid`
/// binds the session that the request names. Whether the principal owns
/// that session is the peer's to answer.
fn dpop_principal(
    server: &EngineServer,
    proof: &str,
    request: &crate::dpop::ProvenRequest<'_>,
) -> Result<wmp_core::principal::Principal, CredentialRefusal> {
    let now = wmp_core::sessionservice::system_now().map_err(CredentialRefusal::Clock)?;
    server
        .dpop
        .verify(proof, request, server.config.principal_mode, now)
        .map_err(CredentialRefusal::Dpop)
}

/// The `401` of a refused DPoP proof (wmp-core §4.4.8). The RFC 9449 §7.1
/// challenge names the failed check in `error_description`.
fn dpop_refused(refusal: wmp_core::proof::ProofError) -> Response {
    eprintln!("engine-server: DPoP proof refused: {refusal}");
    let challenge = format!(
        "DPoP algs=\"ES256\", error=\"invalid_dpop_proof\", error_description=\"{}\"",
        refusal.code()
    );
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
    )
        .into_response()
}

/// The session a request names (wmp-transport §4.5): each
/// `Wmp-Session-Id` header, and `in_body`, the session its body names.
///
/// # Errors
///
/// The reason for a `-32602`: a header is not visible ASCII, or two of
/// these values differ.
fn named_session(
    headers: &HeaderMap,
    in_body: Option<String>,
) -> Result<Option<String>, &'static str> {
    let mut named = in_body;
    for value in headers.get_all("wmp-session-id") {
        let value = value
            .to_str()
            .map_err(|_| "Wmp-Session-Id is not visible ASCII")?;
        match &named {
            Some(session) if session != value => return Err("the request names two sessions"),
            Some(_) => {}
            None => named = Some(value.to_owned()),
        }
    }
    Ok(named)
}

/// A `-32602` refusal that states `reason`.
fn invalid_params(reason: &str) -> wmp_core::error::RpcError {
    wmp_core::error::RpcError::new(
        wmp_core::error::ERR_INVALID_PARAMS,
        Some(serde_json::json!({ "reason": reason })),
    )
}

/// The JSON-RPC answer that refuses `request` with `error`. A refused
/// notification gets no answer.
fn rpc_refused(
    request: Option<&wmp_core::jsonrpc::Request>,
    error: wmp_core::error::RpcError,
) -> Response {
    if request.is_some_and(wmp_core::jsonrpc::Request::is_notification) {
        return StatusCode::NO_CONTENT.into_response();
    }
    let id = request.and_then(|request| request.id.clone());
    match serde_json::to_vec(&wmp_core::jsonrpc::new_error_response(id, error)) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
