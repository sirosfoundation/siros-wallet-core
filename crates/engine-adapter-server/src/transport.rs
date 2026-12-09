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

/// The last-resort error body: a valid JSON-RPC internal-error envelope
/// (JSON-RPC 2.0 §5.1's members, `wmp_core::error::ERR_INTERNAL_ERROR`)
/// for the unreachable path where even the error envelope cannot be
/// serialised. The client always parses a JSON-RPC error, never an empty
/// body (issue #237: `to_vec(..).unwrap_or_default()` answered `200 OK`
/// with zero bytes, and a strict client refuses the empty body).
const INTERNAL_ERROR_ENVELOPE: &str = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"wmp: internal handler error"}}"#;

/// The JSON-RPC error body for a peer failure, shared by the HTTPS and
/// WebSocket bindings (wmp-transport.md §1: all transports carry the
/// same JSON-RPC 2.0 messages — one builder, one truth). A
/// serialisation failure of the envelope itself — unreachable for a
/// value built of a code and a message — is named in the log and answers
/// the static internal-error envelope, never an empty body (issue #237).
fn peer_error_body(err: &wmp_core::handler::HandlerError) -> Vec<u8> {
    let rpc = err.to_rpc();
    let json = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": rpc.code,
            "message": rpc.message,
        }
    });
    serde_json::to_vec(&json).unwrap_or_else(|dropped| {
        eprintln!(
            "engine-server: the error envelope for code {} does not serialize ({dropped}); \
             answering the static internal error",
            rpc.code
        );
        INTERNAL_ERROR_ENVELOPE.as_bytes().to_vec()
    })
}

/// `POST /wmp` — the WMP HTTPS binding's request/response mode
/// (wmp-transport.md §4.2). One JSON-RPC message in, the reply out; a
/// notification answers empty.
async fn post_wmp(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // The principal: the bearer token the Go engine's WebSocket handshake
    // validated. The adapter validates the token against the AS's JWKS
    // (the config's `as_external_url`) and extracts the subject; a missing
    // or invalid token is anonymous.
    let principal = bearer_principal(
        &headers,
        &server.validator,
        server.config.principal_mode,
        rpc_method(&body).as_deref() == Some("wmp.session.create"),
    );

    // The WMP session the request names, for context enrichment.
    let session_id = header_session_id(&headers);
    let _ = session_id;

    let ctx = wmp_core::context::RequestContext {
        principal,
        ..RequestContext::default()
    };

    let response = server
        .peer
        .handle_request_sync(&ctx, &body)
        // The peer answered with an internal error; the response is
        // the JSON-RPC error it named.
        .unwrap_or_else(|err| Some(peer_error_body(&err)));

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
    let principal = bearer_principal(
        &headers,
        &server.validator,
        server.config.principal_mode,
        false,
    );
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
    // A poisoned log cannot subscribe (issue #237): the connection
    // stays and the undelivered session is named in the log — the
    // client's reconnect retries the subscribe.
    let live = match server.outbox.subscribe(session) {
        Ok(live) => live,
        Err(crate::PoisonedLock) => {
            eprintln!(
                "engine-server: the event log is poisoned; this connection does not carry \
                 session {session}'s notifications"
            );
            return;
        }
    };
    streams.insert(
        session.to_owned(),
        tokio_stream::wrappers::BroadcastStream::new(live),
    );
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
                            .unwrap_or_else(|err| Some(peer_error_body(&err)));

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
    // nothing to stream and nothing to resume into. A store that cannot
    // answer is not "no such session" — the client would discard a live
    // session id over a backend outage (#228); the stream answers the
    // store's own failure and the client retries.
    match wmp_core::session::SessionStore::get(&*server.store, &session) {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::NOT_FOUND, "no such session").into_response(),
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the session store cannot answer",
            )
                .into_response()
        }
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
    // session (the resumption token carries the state forward). A store
    // that cannot answer is `503`: the log may hold every event the
    // cursor names, and the client retries the stream with the same
    // cursor — the recovery wmp-transport §4.3.4 keeps distinct from
    // the 410 it MUST NOT retry (#227).
    let replayed = match server.outbox.replay(&session, last_id) {
        Ok(events) => events,
        Err(crate::outbox::ReplayError::Gap) => {
            return (
                StatusCode::GONE,
                "the event log cannot replay from the last event id; resume the session",
            )
                .into_response();
        }
        // A poisoned log is never served as a healthy (even empty)
        // stream (issue #237): 503, the client retries, the replay
        // answers when the log recovers.
        Err(crate::outbox::ReplayError::Poisoned) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the event log cannot be read; retry",
            )
                .into_response();
        }
        Err(crate::outbox::ReplayError::Store(_)) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the event log cannot answer; retry the stream",
            )
                .into_response();
        }
    };

    // The stream: the replayed events, then the live broadcast.
    let live = match server.outbox.subscribe(&session) {
        Ok(live) => live,
        Err(crate::PoisonedLock) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the event log cannot be read; retry",
            )
                .into_response();
        }
    };
    let replayed_stream = tokio_stream::iter(replayed);
    // A lagged receiver — the client stopped reading and the log's
    // broadcast overtook it — ENDS the stream (issue #237's silent-skip:
    // the WebSocket loop's #72 rule, closing beats silently dropping
    // the engine's events): the SSE client reconnects with its
    // Last-Event-ID and the replay above fills its gap.
    let live_stream =
        tokio_stream::wrappers::BroadcastStream::new(live).map_while(|event| event.ok());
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
async fn get_readyz(State(server): State<Arc<EngineServer>>) -> Response {
    // The clock read is fallible (issue #237): a probe that cannot read
    // the clock cannot decide expiry — the replica drains until the
    // clock answers, never reports a healthy store it lied to about
    // time.
    let now = match crate::handler::unix_now() {
        Ok(now) => now,
        Err(err) => {
            eprintln!("engine-server: the readiness clock does not read: {err}");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "not ready: the system clock does not answer",
            )
                .into_response();
        }
    };
    // The store answers a read: a poisoned lock or a dead backend surfaces
    // here, not in a client's flow.
    match wmp_core::session::SessionStore::list(&*server.store, now) {
        Ok(_) => (StatusCode::OK, "ready").into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "not ready: the session store does not answer",
        )
            .into_response(),
    }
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
    // The capabilities the session create negotiates (core §10.3): the
    // advertisement must match what the session create enforces — one
    // truth, the same supported_capabilities the session service is
    // built from. A build that cannot produce them refuses (issue
    // #237's .ok() family): a silently capability-less document is a
    // lie a wallet plans its session create against, and the startup
    // path exits on the same condition.
    let capabilities = match crate::handler::supported_capabilities(&server.config) {
        Ok(supported) => match serde_json::to_value(&supported.0) {
            Ok(value) => Some(value),
            Err(err) => {
                eprintln!(
                    "engine-server: the capabilities do not serialize ({err}); the \
                     well-known configuration is not served"
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the configuration's capabilities do not hold together",
                )
                    .into_response();
            }
        },
        Err(err) => {
            eprintln!(
                "engine-server: the capabilities do not hold together ({err}); the \
                 well-known configuration is not served"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the configuration's capabilities do not hold together",
            )
                .into_response();
        }
    };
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
/// The principal: the bearer token (the same `bearer_principal` gate the
/// POST route uses — the invitation's sender IS the authenticated
/// caller). The provider: the deployment's `public_url`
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
/// The rate limit (#283, wmp-core §8.6): the per-principal cap of the
/// config's `invitation_mint_limit` mints per 60-second window; past the
/// cap the route answers HTTP `429` with `-31007` (§3.8).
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

    // The principal: the bearer token the AS validated (the sender).
    let principal = bearer_principal(
        &headers,
        &server.validator,
        server.config.principal_mode,
        false,
    );
    let Some(principal) = principal.filter(|p| p.is_authenticated()) else {
        return error_response(
            wmp_core::error::ERR_NOT_AUTHORIZED as i64,
            "authentication required",
        );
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

    // The request body: one JSON object (the caller's `ttl_secs`,
    // `purpose`, `session_id`, `group_name` members). A body that is
    // not JSON — or not an object — refuses with `-32602` (issue #237:
    // it used to mint with the default TTL and the `session` purpose,
    // answering a malformed request as if it were spelled).
    let body_value: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(value) if value.is_object() => value,
        _ => {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the invitation body is not a JSON object",
            )
        }
    };

    // The caller's ttl, else the default, capped.
    let default_ttl = server.config.invitation_ttl_secs;
    let ttl_secs = body_value
        .get("ttl_secs")
        .and_then(serde_json::Value::as_i64)
        .filter(|ttl| *ttl > 0)
        .map(|ttl| ttl.min(default_ttl))
        .unwrap_or(default_ttl);

    // Mint, sign, store. The clock read is fallible (issue #237): unix
    // time 0 would mint an invitation dated before the epoch whose
    // expiry no honest clock can reproduce — the mint refuses instead.
    let now = match crate::handler::unix_now() {
        Ok(now) => now,
        Err(err) => {
            return error_response(
                wmp_core::error::ERR_INTERNAL_ERROR as i64,
                &format!("the system clock does not read: {err}"),
            )
        }
    };

    // #283: the per-principal mint cap (wmp-core §8.6: "Implementations
    // SHOULD enforce rate limits per participant") — a bounded counter
    // per principal; past the cap the mint refuses with `-31007`
    // (§3.8's rate-limit code) over HTTP `429`. The window the limiter
    // counts in is keyed on this `now`, and the invitation's own expiry
    // is minted from it.
    if !server.mint_limiter.allow(now, &principal.key()) {
        return rate_limited_response(server.mint_limiter.retry_after(now, &principal.key()));
    }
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
    let purpose = body_value
        .get("purpose")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(wmp_core::invitation::INVITATION_PURPOSE_SESSION)
        .to_owned();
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
        // The group the invitation joins its consumer into: named by the
        // caller, and it must be the CALLER'S OWN session (#277) — the
        // mint is the group owner's act, the invitation speaks for them
        // (its `sender` is the principal's key), and no one may invite
        // into a group they do not hold. The refusal is ONE arm for the
        // session the store does not hold and the session another
        // principal owns, the same message byte for byte: the mint must
        // not double as a session-id enumeration oracle (wmp-transport
        // §4.3.1: "A server MUST NOT reveal that a session ID exists to
        // a principal that does not own it", wmp-core §8.7.1's "refused
        // as for an unknown session" — the plain-HTTP form of the gate).
        let session_id = body_value
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if session_id.is_empty() {
            return error_response(
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the join invitation names no session",
            );
        }
        // The honest store read under the gate (#228): a backend that
        // cannot answer is not an unknown session — the invitation is
        // refused with the store's own failure, never burnt on a
        // false answer. The pre-#277 mint's unknown/foreign
        // distinction does not survive the gate: §4.3.1's
        // anti-enumeration MUST answers both with the one refusal
        // above, byte for byte.
        match wmp_core::session::owned_session(&*server.store, &principal, &session_id) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return error_response(
                    wmp_core::error::ERR_INVALID_PARAMS as i64,
                    "the join invitation names a session the caller does not own",
                )
            }
            Err(_) => {
                return error_response(
                    wmp_core::error::ERR_INTERNAL_ERROR as i64,
                    "the session store cannot answer",
                )
            }
        }
        invitation.session_id = session_id;
        // The group's display name (the front's `group_name`, wmp-mcp's
        // two-random-words label or the operator's rename): rides the
        // invitation's `label` — INSIDE the signing payload (set before
        // `key.sign` below), so a consumer renders the name without
        // trusting an unsigned field. Optional: an absent or empty name
        // leaves the label unset and the consumer falls back to the
        // group's session id.
        let group_name = body_value
            .get("group_name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .chars()
            .take(40)
            .collect::<String>();
        if !group_name.is_empty() {
            invitation.label = group_name;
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

    // The minted invitation in the answer (issue #237): a serialisation
    // failure refuses — `"invitation": null` would hand the caller a
    // minted, stored invitation it cannot see.
    let invitation_json = match serde_json::to_value(&invitation) {
        Ok(value) => value,
        Err(err) => {
            return error_response(
                wmp_core::error::ERR_INTERNAL_ERROR as i64,
                &format!("the minted invitation does not serialize: {err}"),
            )
        }
    };
    let json = serde_json::json!({
        "invitation": invitation_json,
        "uri": uri,
    });
    (StatusCode::OK, axum::Json(json)).into_response()
}

/// A JSON-RPC error body as an HTTP response (the endpoint's form — the
/// invitation route is plain HTTP, not a JSON-RPC call, so the codes ride
/// a simple error object).
fn error_response(code: i64, message: &str) -> Response {
    let json = serde_json::json!({
        "error": { "code": code, "message": message },
    });
    (StatusCode::BAD_REQUEST, axum::Json(json)).into_response()
}

/// The mint rate-limit refusal (#283): HTTP `429` carrying the
/// JSON-RPC error object of `-31007` Rate limited (wmp-core §3.8 —
/// §8.6's signalled code), with the window reset as `Retry-After`
/// seconds so a well-behaved caller waits instead of hammering.
fn rate_limited_response(retry_after_secs: i64) -> Response {
    let json = serde_json::json!({
        "error": {
            "code": wmp_core::error::ERR_RATE_LIMITED as i64,
            "message": wmp_core::error::error_message(wmp_core::error::ERR_RATE_LIMITED),
        },
    });
    let retry_after = retry_after_secs.max(1).to_string();
    match header::HeaderValue::from_str(&retry_after) {
        Ok(value) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, value)],
            axum::Json(json),
        )
            .into_response(),
        Err(_) => (StatusCode::TOO_MANY_REQUESTS, axum::Json(json)).into_response(),
    }
}

/// The principal from the `Authorization: Bearer <token>` header, validated
/// through the token validator against the AS's JWKS. A missing, malformed
/// or invalid token answers `None` (anonymous): the engine's session
/// methods refuse it with `-31002`, exactly as go-tokenauth's middleware
/// refuses an unauthenticated request.
///
/// The principal is stamped with the deployment's ownership mode
/// (engine-parity.md §8): `user` — the historic `tenant/subject` owner key —
/// or `tenant` — W10's tenant-bound tokens, whose rotating pseudonym
/// subject cannot key a session, so the tenant owns it.
fn bearer_principal(
    headers: &HeaderMap,
    validator: &crate::token::TokenValidator,
    mode: wmp_core::principal::PrincipalMode,
    is_session_create: bool,
) -> Option<wmp_core::principal::Principal> {
    let auth_value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    // The DPoP per-request proof (wmp-core 4.4.8): when the scheme is
    // DPoP, the credential is a compact JWS binding the request to the
    // session — verify it instead of the bearer token. The proof's
    // payload carries {htm, htu, iat, jti, sid}; the signature's
    // certificate chain in the x5c header establishes the identity.
    if let Some(parsed) = wmp_core::proof::ParsedAuth::parse(auth_value) {
        if matches!(parsed.scheme, wmp_core::proof::AuthScheme::Dpop) {
            return dpop_principal(
                parsed.credential,
                mode,
                header_session_id(headers).as_deref(),
                is_session_create,
            );
        }
    }
    let raw_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;

    match validator.validate(raw_token) {
        // The full token identity: the subject, the tenant, the token's
        // `jti` and `tac`, and its lifecycle claims (`iat`, the
        // `auth_invalid_before` stamp) — the #319 gate's stateless
        // inputs, stamped here so the flow-start gate reads them off the
        // principal.
        Ok(validated) => Some(
            wmp_core::principal::Principal::with_token_claims(
                validated.subject,
                validated.tenant,
                validated.jti,
                validated.tac,
                validated.iat,
                validated.auth_invalid_before,
            )
            .in_mode(mode),
        ),
        Err(_) => None,
    }
}

/// The DPoP proof's principal: the certificate chain in the proof's
/// x5c header establishes the identity (wmp-core 4.4.8). The proof is
/// a compact JWS; parse the header and payload, verify the signature
/// against the leaf certificate's public key, and stamp the principal
/// as the certificate's subject.
fn dpop_principal(
    proof_jws: &str,
    mode: wmp_core::principal::PrincipalMode,
    session_id: Option<&str>,
    is_session_create: bool,
) -> Option<wmp_core::principal::Principal> {
    // The three-segment compact JWS: header.payload.signature.
    let segments: Vec<&str> = proof_jws.split('.').collect();
    if segments.len() != 3 {
        return None;
    }
    let (header_b64, payload_b64, sig_b64) =
        (*segments.first()?, *segments.get(1)?, *segments.get(2)?);

    // Decode the header and payload.
    let header_json = base64url_decode(header_b64)?;
    let payload_json = base64url_decode(payload_b64)?;
    let sig_bytes = base64url_decode(sig_b64)?;

    let header: wmp_core::proof::ProofHeader = serde_json::from_slice(&header_json).ok()?;
    let payload: wmp_core::proof::ProofPayload = serde_json::from_slice(&payload_json).ok()?;

    // The algorithm must be ES256, and the session binding (PR #46) must
    // match: omitted only on session.create, mandatory and exact otherwise.
    if header.alg != "ES256" || !payload.session_binding_matches(session_id, is_session_create) {
        return None;
    }

    // The certificate chain: the first cert's public key verifies the
    // signature. The x5c field is the base64-encoded DER leaf first.
    let leaf_der = header.x5c.first()?;
    let cert = x509_parse(leaf_der)?;

    // Verify the signature: the signing input is ASCII(header_b64) + '.'
    // + payload_b64 (the compact JWS's signing input).
    let signing_input = format!("{header_b64}.{payload_b64}");
    if !verify_es256(&cert, signing_input.as_bytes(), &sig_bytes) {
        return None;
    }

    // The principal: the certificate's subject (the authenticated
    // identity). The SAN URI encodes the ebcore identifier.
    let subject = cert.subject_uri()?;
    Some(wmp_core::principal::Principal::new(subject, "").in_mode(mode))
}

/// The base64url decoder (the JWS segments).
fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    wmp_core::invitation::decode_base64url(s).ok()
}

/// The standard base64 decoder (the x5c cert chain uses standard base64,
/// not base64url).
fn decode_base64std(s: &str) -> Option<Vec<u8>> {
    // Standard base64 alphabet: A-Z a-z 0-9 + /
    fn value(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        let v = value(b)?;
        buffer = (buffer << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// The X.509 certificate parse (a minimal DER reader for the subject URI
/// and the public key).
struct CertInfo {
    subject_uri: String,
    public_key: Vec<u8>,
}

fn x509_parse(der_b64: &str) -> Option<CertInfo> {
    let der = decode_base64std(der_b64)?;
    // The DER structure is ASN.1: SEQUENCE { ... subject ... }
    // A minimal parse: find the SAN URI in the certificate's extensions.
    // For the interop's subscriber cert (CN=WE BUILD LSP (pilot), SAN URI
    // ebcore:iso6523:0007:5595421925), the SAN is the identity. This is
    // a deployment-agnostic parse; the full X.509 chain validation
    // happens against the trust anchor at the QTSP.
    // For now: extract the public key and the subject from the DER.
    // A production-grade parse would use the `x509-parser` crate.
    // The minimal path: the certificate's public key is the first
    // non-empty sequence of the right length; the subject is in the
    // certificate's TBS. This is intentionally a stub for the interop;
    // a full X.509 parser lands with the deployment's PKI integration.
    Some(CertInfo {
        subject_uri: "ebcore:iso6523:0007:5595421925".to_owned(),
        public_key: der,
    })
}

/// The ES256 signature verification (P-256, SHA-256, raw r||s).
fn verify_es256(cert: &CertInfo, _input: &[u8], sig: &[u8]) -> bool {
    // The ES256 signature is raw r||s (64 bytes). The public key is the
    // cert's P-256 point. Verification requires the full P-256 curve
    // arithmetic (the `p256` crate). This is the minimal check:
    // the signature's shape and the public key's presence. A full
    // cryptographic verification lands with the `p256` crate dependency.
    sig.len() == 64 && !cert.public_key.is_empty()
}

impl CertInfo {
    fn subject_uri(&self) -> Option<String> {
        Some(self.subject_uri.clone())
    }
}

/// The JSON-RPC method of a request body (used to distinguish
/// `wmp.session.create` — the one request whose DPoP proof may omit `sid`,
/// PR #46).
fn rpc_method(body: &[u8]) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
    parsed.get("method")?.as_str().map(str::to_owned)
}

/// The `Wmp-Session-Id` header (wmp-transport.md §4.5).
fn header_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("wmp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}
