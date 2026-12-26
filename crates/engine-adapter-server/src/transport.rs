//! The transports the WMP binding (wmp-transport.md) defines, wired to the
//! engine's peer:
//!
//! **HTTPS binding (§4):**
//! - `POST /wmp` — one JSON-RPC message from the wallet client; the response
//!   is the JSON-RPC reply (or empty for a notification).
//! - `GET  /wmp/events?session_id=` — the SSE stream the engine's
//!   notifications flow on (`event: wmp\ndata: {json}`).
//!
//! **Authentication (wmp-transport §4.3.1, wmp-core §4.4.8):** every
//! route here reads its credential through one gate,
//! `authenticate`: a bearer token validated against the AS's JWKS,
//! or a DPoP proof verified by the [`crate::dpop`] verifier — alone in
//! the `Authorization` header (the WMP form) or beside an access token
//! (RFC 9449 §7.1's form, the proof in the `DPoP` header, bound by
//! `ath` and `cnf.jkt`). A PRESENTED credential that fails its own
//! verification answers `401` and never dispatches (#279); a request
//! with no `Authorization` header dispatches anonymously and the
//! JSON-RPC layer answers its own refusal (`-31002`) — the HTTP answer
//! for the no-credential POST is spec question #265, open. The events
//! route is the exception wmp-transport §4.3.1 names: every GET of the
//! binding is authenticated, and the session it names must be owned by
//! the credential's principal — an unknown session and a foreign
//! session answer the same indistinguishable `404` (#280, #88).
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
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use tokio_stream::StreamExt;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::EngineServer;
use wmp_core::context::RequestContext;

/// The router of the engine's HTTP endpoints: the WMP transport routes,
/// the authzen proxy routes, and the probes.
pub fn router(server: Arc<EngineServer>) -> Router {
    let mut wallet = Router::new()
        .route("/wmp", get(get_wmp_ws).post(post_wmp))
        .route("/wmp/events", get(get_events));
    // Fetch §3.3 and WMP transport §4. Only the two browser binding routes
    // need preflight. The authenticated request still goes through the usual gate.
    if !server.config.wallet_origins.is_empty() {
        let origins = server
            .config
            .wallet_origins
            .iter()
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .filter_map(|s| s.parse().ok());
        wallet = wallet.route_layer(
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([Method::POST, Method::GET])
                .allow_headers([
                    header::AUTHORIZATION,
                    header::CONTENT_TYPE,
                    header::HeaderName::from_static("x-tenant-id"),
                    header::HeaderName::from_static("wmp-session-id"),
                ]),
        );
    }
    wallet
        // The event-stream ticket mint (wmp-transport §4.3.1): a browser
        // EventSource can set no Authorization header, so the stream GET
        // authenticates by a single-use ticket this authenticated POST
        // issues — bound to one session, one principal and the cursor it
        // was issued for, valid for at most 60 seconds.
        .route("/wmp/events/ticket", post(post_events_ticket))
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
    // The body read once: the method name (the session-create question),
    // the session the params name, and the request id for the HTTP-level
    // refusals that answer in the JSON-RPC layer's own shape.
    let parsed_body: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
    let is_session_create = parsed_body
        .as_ref()
        .and_then(|value| value.get("method"))
        .and_then(serde_json::Value::as_str)
        == Some("wmp.session.create");
    let request_id = parsed_body
        .as_ref()
        .and_then(|value| value.get("id"))
        .cloned()
        .unwrap_or(serde_json::Value::Null);

    // wmp-transport §4.5: a request may carry the session id in the
    // `Wmp-Session-Id` header, in the `wmp` metadata object, in a
    // method's own `session_id` parameter (`wmp.session.resume`'s
    // shape — go-wmp's wire form), or in more than one of these — and
    // "when a request carries the ID in more than one place the
    // values MUST be equal, otherwise the server MUST refuse it with
    // -32602".
    let header_session = header_session_id(&headers);
    let metadata_session = parsed_body
        .as_ref()
        .and_then(session_of_params)
        .map(str::to_owned);
    let param_session = parsed_body
        .as_ref()
        .and_then(|value| {
            value
                .pointer("/params/session_id")
                .and_then(serde_json::Value::as_str)
        })
        .map(str::to_owned);
    let named: Vec<&str> = [&header_session, &metadata_session, &param_session]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let disagrees = named
        .first()
        .is_some_and(|first| named.iter().any(|id| id != first));
    if disagrees {
        return rpc_error_response(
            &request_id,
            wmp_core::error::ERR_INVALID_PARAMS as i64,
            "the request names different sessions in different places",
            StatusCode::BAD_REQUEST,
        );
    }
    let session_id = named.first().map(|id| (*id).to_owned());

    // wmp-transport §4.3.1: a `wmp.session.create` MUST NOT carry a
    // session id — in the `Wmp-Session-Id` header or in the `wmp`
    // metadata object; the server assigns it, and one that arrives
    // anyway is refused with `-32602` and creates nothing
    // (wmp-invitation §5.3 names its join session by `join_session_id`
    // only).
    if is_session_create && session_id.is_some() {
        return rpc_error_response(
            &request_id,
            wmp_core::error::ERR_INVALID_PARAMS as i64,
            "session id is assigned by the server",
            StatusCode::BAD_REQUEST,
        );
    }

    // The principal: the credential the Authorization header carries —
    // a bearer token validated against the AS's JWKS, or a DPoP proof
    // verified per wmp-core §4.4.8. A presented credential that fails
    // its own verification is the one refusal answered at the HTTP
    // level: 401, never an anonymous dispatch (#279; wmp-transport
    // §4.3.1). A request with no header dispatches anonymously and the
    // JSON-RPC layer answers -31002 — the no-credential HTTP answer is
    // spec question #265, open.
    let principal = match authenticate(
        &server,
        &headers,
        "POST",
        "/wmp",
        session_id.as_deref(),
        is_session_create,
    ) {
        Credential::Authenticated(principal) => Some(principal),
        Credential::Anonymous => None,
        // The jti replay cache could not be consulted (wmp-core
        // §4.4.8): 503, the proof never accepted unchecked.
        Credential::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the replay cache is unavailable; retry",
            )
                .into_response();
        }
        Credential::Refused(refusal) => {
            return unauthorized_response(
                Some(refusal),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {
                        "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                        "message": "the presented credential does not verify",
                    }
                }),
            );
        }
    };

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
    // The principal from the upgrade request's credential, as §3.4
    // allows ("authentication MAY be performed at the HTTP level before
    // the upgrade"). A credential that fails its own verification
    // answers 401 before the upgrade (wmp-transport §4.3.1); a missing
    // credential is refused too because the channel exposes session events.
    //
    // The upgrade is the session bootstrap: a DPoP proof on it is
    // verified in the session-create form (wmp-core §4.4.8's PR #46
    // allowance — `sid` may be omitted), because the WebSocket
    // binding's own session binding is the connection itself (§8.7.1:
    // "The session is bound to the WebSocket connection"), not a
    // per-request sid.
    let principal = match authenticate(
        &server,
        &headers,
        "GET",
        "/wmp",
        header_session_id(&headers).as_deref(),
        true,
    ) {
        Credential::Authenticated(principal) => Some(principal),
        // Unlike the request/response POST's anonymous dispatch, the
        // bidirectional binding can expose retained session events. It is
        // therefore authenticated before the upgrade (wmp-transport §3.4
        // with §4.3.1), never merely left for per-method refusals.
        Credential::Anonymous => {
            return unauthorized_response(
                None,
                serde_json::json!({
                    "error": {
                        "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                        "message": "authentication required",
                    }
                }),
            );
        }
        // The jti replay cache could not be consulted (wmp-core
        // §4.4.8): 503, the proof never accepted unchecked.
        Credential::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the replay cache is unavailable; retry",
            )
                .into_response();
        }
        Credential::Refused(refusal) => {
            return unauthorized_response(
                Some(refusal),
                serde_json::json!({
                    "error": {
                        "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                        "message": "the presented credential does not verify",
                    }
                }),
            );
        }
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
fn carry_session(
    server: &Arc<EngineServer>,
    ctx: &RequestContext,
    streams: &mut OutboxStreams,
    session: Option<&str>,
) {
    let Some(session) = session else { return };
    if session.is_empty() || streams.contains_key(session) {
        return;
    }
    // Session identifiers route messages; they are not credentials. Check
    // ownership BEFORE creating the outbox log/subscription, including a
    // migration started by a frame that dispatch will subsequently refuse.
    let Some(principal) = ctx
        .principal
        .as_ref()
        .filter(|principal| principal.is_authenticated())
    else {
        return;
    };
    match wmp_core::session::owned_session(&*server.store, principal, session) {
        Ok(Some(_)) => {}
        Ok(None) => return,
        Err(_) => {
            eprintln!(
                "engine-server: the session store cannot authorize the WebSocket subscription; \
                 session {session} was not carried"
            );
            return;
        }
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
                            carry_session(&server, &ctx, &mut streams, session_of_params(&value));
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
                                carry_session(&server, &ctx, &mut streams, session_of_result(&value));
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
/// `POST /wmp/events/ticket` (wmp-transport §4.3.1): mints the event
/// stream's single-use ticket. A browser `EventSource` cannot set an
/// `Authorization` header, so a client that cannot obtain one
/// authenticates its stream with a ticket — minted here, authenticated
/// like any other request, and redeemed by the `GET` that opens the
/// stream.
///
/// The session is named in the `Wmp-Session-Id` header or the
/// `session_id` query parameter (§4.5's agreement when both); the
/// optional body `{"last_event_id": "<cursor>"` names the cursor the
/// ticket is issued for, VALIDATED HERE (§4.3.1: "the page can observe
/// a POST's status, which is the point of validating there") — a
/// cursor this stream did not issue, or one past the retention window,
/// answers `410`. The answer is `{"ticket": ..., "expires_in": ...}`;
/// the ticket is never logged, and the URL carrying it must not be
/// passed on in a `Referer`.
async fn post_events_ticket(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    query: axum::extract::Query<rustc_hash::FxHashMap<String, String>>,
    body: axum::body::Bytes,
) -> Response {
    // §4.5's agreement first, then the credential (§4.3.1: every POST of
    // this binding MUST be authenticated).
    let query_session = query.get("session_id").cloned();
    let header_session = header_session_id(&headers);
    if let (Some(query_id), Some(header_id)) = (&query_session, &header_session) {
        if query_id != header_id {
            return rpc_error_response(
                &serde_json::Value::Null,
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the Wmp-Session-Id header and the session_id parameter name different sessions",
                StatusCode::BAD_REQUEST,
            );
        }
    }
    let session = query_session.or(header_session);
    let principal = match authenticate(
        &server,
        &headers,
        "POST",
        "/wmp/events/ticket",
        session.as_deref(),
        false,
    ) {
        Credential::Authenticated(principal) => principal,
        Credential::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the replay cache is unavailable; retry",
            )
                .into_response();
        }
        Credential::Refused(refusal) => {
            return unauthorized_response(
                Some(refusal),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                        "message": "the presented credential does not verify",
                    }
                }),
            );
        }
        Credential::Anonymous => {
            return unauthorized_response(
                None,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                        "message": "authentication required",
                    }
                }),
            );
        }
    };
    let Some(session) = session else {
        return (StatusCode::BAD_REQUEST, "session_id is required").into_response();
    };
    // The ownership gate, with #88's indistinguishability (§4.3.1): a
    // session that does not exist and one owned by another principal
    // answer the same 404.
    match wmp_core::session::owned_session(&*server.store, &principal, &session) {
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

    // The cursor the ticket is issued for (§4.3.1): optional, and
    // validated HERE — the page can observe this POST's status. A
    // cursor this stream did not issue (`0` or anything the log does
    // not recognise), or one past the retention window, is a gap: the
    // mint answers `410` and no ticket is issued.
    let mut cursor = String::new();
    if !body.is_empty() {
        let parsed: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
        let named = parsed
            .as_ref()
            .and_then(|value| value.get("last_event_id"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if !named.is_empty() {
            let last_id = match named.parse::<u64>() {
                Ok(0) | Err(_) => {
                    // An invented initial value such as `0` (§4.3.3:
                    // "a client MUST NOT invent an initial value") — a
                    // value this stream never issued.
                    return (
                        StatusCode::GONE,
                        "the last event id names no event this stream issued; resume the session",
                    )
                        .into_response();
                }
                Ok(last_id) => last_id,
            };
            match server.outbox.replay(&session, last_id) {
                Ok(_) => cursor = named.to_owned(),
                Err(crate::outbox::ReplayError::Gap) => {
                    return (
                        StatusCode::GONE,
                        "the event log cannot replay from the last event id; resume the session",
                    )
                        .into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the event log cannot answer; retry",
                    )
                        .into_response();
                }
            }
        }
    }

    // The mint: at least 128 bits from the crypto source, single-use, at
    // most 60 seconds (§4.3.1), bound to this session, this principal and
    // the validated cursor. A source that cannot answer mints no ticket —
    // 503, never a guessable one; the ticket itself is never logged.
    let now = match crate::handler::unix_now() {
        Ok(now) => now,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the system clock does not read",
            )
                .into_response()
        }
    };
    let (ticket, expires_in) = match server.tickets.issue(
        &crate::handler::os_entropy(),
        &session,
        &principal.key(),
        &cursor,
        now,
    ) {
        Ok(minted) => minted,
        Err(crate::events_ticket::TicketError::Entropy) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the ticket source is unavailable; retry",
            )
                .into_response()
        }
        Err(crate::events_ticket::TicketError::Poisoned) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "the ticket store cannot answer",
            )
                .into_response()
        }
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        axum::Json(serde_json::json!({
            "ticket": ticket,
            "expires_in": expires_in,
        })),
    )
        .into_response()
}

async fn get_events(
    State(server): State<Arc<EngineServer>>,
    headers: HeaderMap,
    query: axum::extract::Query<rustc_hash::FxHashMap<String, String>>,
) -> Response {
    // The session the stream belongs to: the `session_id` query
    // parameter, agreeing with the `Wmp-Session-Id` header when both
    // are carried (wmp-transport §4.5: the values MUST be equal,
    // otherwise -32602).
    let query_session = query.get("session_id").cloned();
    let header_session = header_session_id(&headers);
    if let (Some(query_id), Some(header_id)) = (&query_session, &header_session) {
        if query_id != header_id {
            return rpc_error_response(
                &serde_json::Value::Null,
                wmp_core::error::ERR_INVALID_PARAMS as i64,
                "the Wmp-Session-Id header and the session_id parameter name different sessions",
                StatusCode::BAD_REQUEST,
            );
        }
    }
    let session = query_session.or(header_session);

    // The ticket path (wmp-transport §4.3.1): a GET that presents a
    // ticket is authenticated BY THE TICKET — a browser EventSource
    // can set no Authorization header — so the Authorization paths
    // never run for it. Redeemed once, bound to one session and one
    // principal, the stream replays from the cursor the ticket was
    // issued for; no long-lived query token is accepted on the stream
    // (the ticket is single-use and expires within 60 seconds).
    let ticket = query.get("ticket").cloned();
    let (principal, ticket_cursor) = match &ticket {
        Some(ticket) if !ticket.is_empty() => {
            let Some(session) = session.as_deref() else {
                return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            };
            // The session must exist, indistinguishably (§4.3.1):
            // unknown and expired sessions answer alike — the
            // credential-less GET can learn nothing else, and the
            // ownership is the ticket's own binding, checked at the
            // redeem against the record's owner.
            let session_record = match server.store.get(session) {
                Ok(Some(record)) => record,
                Ok(None) => return (StatusCode::NOT_FOUND, "no such session").into_response(),
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the session store cannot answer",
                    )
                        .into_response()
                }
            };
            let now = match crate::handler::unix_now() {
                Ok(now) => now,
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the system clock does not read",
                    )
                        .into_response()
                }
            };
            match server
                .tickets
                .redeem(ticket, session, &session_record.owner, now)
            {
                // Expired, used, or bound to another session or
                // principal (§4.3.1): refused with 401.
                Ok(None) => return (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
                // The box cannot be read: the store failure's 503, never a 401.
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the ticket store cannot answer",
                    )
                        .into_response()
                }
                Ok(Some(cursor)) => (
                    wmp_core::principal::Principal::new(&session_record.owner, "")
                        .in_mode(server.config.principal_mode),
                    // An empty cursor is NO cursor (§4.3.3): the ticket
                    // was issued for the stream from now.
                    (!cursor.is_empty()).then_some(cursor),
                ),
            }
        }
        _ => {
            // wmp-transport §4.3.1: "Every POST and every GET of this
            // binding MUST be authenticated" — the credential is
            // demanded BEFORE the session question, so no credential
            // (or one that fails its own verification) answers 401 and
            // learns nothing (#280).
            match authenticate(
                &server,
                &headers,
                "GET",
                "/wmp/events",
                session.as_deref(),
                false,
            ) {
                Credential::Authenticated(principal) => (principal, None),
                Credential::Unavailable => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the replay cache is unavailable; retry",
                    )
                        .into_response();
                }
                _ => {
                    // The no-credential challenge carries no error code
                    // (RFC 9449 §7.2's rule for unauthenticated requests):
                    // both schemes the engine serves are named.
                    return unauthorized_response(
                        None,
                        serde_json::json!({
                            "error": {
                                "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                                "message": "authentication required",
                            }
                        }),
                    );
                }
            }
        }
    };

    // A malformed request first: a GET with no session id has nothing
    // to stream and nothing to authenticate against.
    let Some(session) = session else {
        return (StatusCode::BAD_REQUEST, "session_id is required").into_response();
    };
    // The session-ownership gate, with #88's indistinguishability
    // (wmp-transport §4.3.1): "A request that names a session that
    // does not exist and a request that names a session owned by a
    // different principal MUST be indistinguishable to the caller:
    // same HTTP status (404 for a GET of the event stream), same
    // body". The store answers both arms of that disjunction with the
    // same words. A store that cannot answer is not "no such session"
    // — the client would discard a live session id over a backend
    // outage (#228); the stream answers the store's own failure and
    // the client retries.
    //
    // The ticket path skips this gate: the ticket's own binding IS the
    // ownership — the redeem checked the session's stored owner — and
    // the principal it answers here is that owner key's own
    // reconstruction, which this gate cannot re-derive.
    if ticket.is_none() {
        match wmp_core::session::owned_session(&*server.store, &principal, &session) {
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
    }

    // The cursor (wmp-transport §4.3.3): the ticket's, when one was
    // redeemed — a client that reconnects with a new ticket opens a new
    // EventSource and cannot send the header — else the `Last-Event-ID`
    // header, else the `last_event_id` query parameter (§4.3.3: a server
    // that issues stream tickets MUST accept the query form; this one
    // does). When the request carries both, the header takes precedence.
    let cursor: Option<String> = ticket_cursor.or_else(|| {
        headers
            .get("last-event-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .or_else(|| query.get("last_event_id").cloned())
    });

    // The replayed gap, oldest first — or none at all (§4.3.3: "When
    // the request carries no cursor, the server sends no replay: the
    // stream starts at the next event emitted, and a stream opened
    // with no cursor never presents a gap"). A cursor the client did
    // not receive from this stream — an invented initial value such as
    // `0`, or one the log does not recognise — is a GAP (§4.3.4): 410,
    // and no part of the replay is delivered. A gap past the retention
    // window is the same 410: the client is behind it and must resume
    // the session (the resumption token carries the state forward). A
    // store that cannot answer is `503`: the log may hold every event
    // the cursor names, and the client retries the stream with the same
    // cursor — the recovery §4.3.4 keeps distinct from the 410 it MUST
    // NOT retry (#227).
    let replayed = match cursor.as_deref() {
        None => Vec::new(),
        Some(raw) => {
            // The ids this stream issues are the positive integers the
            // log mints (§4.3.3): a cursor that names no id it ever
            // issued — `0`, or anything that does not parse — is a
            // value the client did not receive from this stream.
            let last_id = match raw.parse::<u64>() {
                Ok(0) | Err(_) => {
                    return (
                        StatusCode::GONE,
                        "the last event id names no event this stream issued; resume the session",
                    )
                        .into_response();
                }
                Ok(last_id) => last_id,
            };
            match server.outbox.replay(&session, last_id) {
                Ok(events) => events,
                Err(crate::outbox::ReplayError::Gap) => {
                    return (
                        StatusCode::GONE,
                        "the event log cannot replay from the last event id; resume the session",
                    )
                        .into_response();
                }
                // A poisoned log is never served as a healthy (even
                // empty) stream (issue #237): 503, the client retries,
                // the replay answers when the log recovers.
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
            }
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
    // Flush the subscription now. Firefox waits for body bytes before it
    // starts the flow. A comment never advances the cursor (WMP Transport §4.3).
    let ready = tokio_stream::once(Ok(Event::default().comment("ready")));
    Sse::new(ready.chain(stream))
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
/// The principal: the credential the Authorization header carries —
/// the same `authenticate` gate every route uses; the invitation's
/// sender IS the authenticated caller, and the missing-credential
/// answer is 401 (#279, wmp-transport §4.3.1). The provider: the
/// deployment's `public_url` (`ENGINE_PUBLIC_URL`); unset answers
/// `-32601` (the deployment opted out of the invitation endpoint).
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
    // The principal: the credential the Authorization header carries —
    // the same `authenticate` gate every route uses; the invitation's
    // sender IS the authenticated caller (#279: the missing-credential
    // answer here is 401, wmp-transport §4.3.1, never the 400 the
    // old error_response pinned).
    match authenticate(&server, &headers, "POST", "/wmp/invitation", None, false) {
        Credential::Authenticated(principal) => {
            // The provider: the deployment's public URL. Unset: the
            // endpoint opts out (the invitation names a provider the
            // counterparty resolves).
            if server.config.public_url.is_empty() {
                return error_response(
                    wmp_core::error::ERR_METHOD_NOT_FOUND as i64,
                    "the invitation endpoint is not configured",
                    StatusCode::NOT_FOUND,
                );
            }
            let Some(key) = server.invitation_key.as_ref() else {
                return error_response(
                    wmp_core::error::ERR_INTERNAL_ERROR as i64,
                    "the invitation key is unavailable",
                    StatusCode::INTERNAL_SERVER_ERROR,
                );
            };
            invitation_route(&server, body, principal, key).await
        }
        Credential::Anonymous | Credential::Refused(_) => unauthorized_response(
            None,
            serde_json::json!({
                "error": {
                    "code": wmp_core::error::ERR_NOT_AUTHORIZED as i64,
                    "message": "authentication required",
                }
            }),
        ),
        // The jti replay cache could not be consulted (wmp-core
        // §4.4.8): 503, the proof never accepted unchecked.
        Credential::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "the replay cache is unavailable; retry",
        )
            .into_response(),
    }
}

/// The invitation mint proper (issue #77): the principal is already
/// authenticated, the public URL is configured, the key exists — mints,
/// signs and stores one invitation, answering its URI + the invitation
/// object.
async fn invitation_route(
    server: &Arc<EngineServer>,
    body: axum::body::Bytes,
    principal: wmp_core::principal::Principal,
    key: &Arc<crate::invitation::InvitationKey>,
) -> Response {
    use wmp_core::invitation::new_invitation;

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
                StatusCode::BAD_REQUEST,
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
                StatusCode::INTERNAL_SERVER_ERROR,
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
    // The invitation's `sender` is the inviter's PARTICIPANT IDENTIFIER
    // — the identity the invitee's wallet renders and any later
    // challenge-response keys on (wmp-invitation §2.1; PR #100: never an
    // internal key such as `tenant/subject` — the raw-bearer deployment's
    // presented subject, the tenant mode's pseudonym, not the ownership
    // key `principal.key()` which in tenant mode is the tenant string).
    let mut invitation = match new_invitation(
        &server.config.public_url,
        &principal.subject,
        ttl_secs,
        now,
        &entropy,
    ) {
        Ok(invitation) => invitation,
        Err(err) => {
            return error_response(
                wmp_core::error::ERR_INTERNAL_ERROR as i64,
                &err.to_string(),
                StatusCode::INTERNAL_SERVER_ERROR,
            )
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
                StatusCode::BAD_REQUEST,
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
                StatusCode::BAD_REQUEST,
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
            Ok(Some(mut group_session)) => {
                // The group becomes a PARTICIPANT of its own session
                // (core §5.1, spec #74): a delivery addressed to the
                // group names a participant identifier of the session it
                // rides — `to` holds participant identifiers, never
                // anything else — and the group id is the one the
                // fan-out is keyed on. Idempotent: a re-mint of the
                // same group's invitation adds nothing.
                if !group_session
                    .participants
                    .iter()
                    .any(|participant| participant == &session_id)
                {
                    group_session.participants.push(session_id.clone());
                    if let Err(err) = server.store.update(group_session) {
                        return error_response(
                            wmp_core::error::ERR_INTERNAL_ERROR as i64,
                            &format!("the group session does not update: {err}"),
                            StatusCode::INTERNAL_SERVER_ERROR,
                        );
                    }
                }
            }
            Ok(None) => {
                return error_response(
                    wmp_core::error::ERR_INVALID_PARAMS as i64,
                    "the join invitation names an unknown session",
                    StatusCode::BAD_REQUEST,
                );
            }
            Err(_) => {
                return error_response(
                    wmp_core::error::ERR_INTERNAL_ERROR as i64,
                    "the session store cannot answer",
                    StatusCode::SERVICE_UNAVAILABLE,
                );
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
        return error_response(
            wmp_core::error::ERR_INTERNAL_ERROR as i64,
            &err.to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    if let Err(err) = server.invitations.put(now, &invitation.nonce, &invitation) {
        return error_response(
            wmp_core::error::ERR_INTERNAL_ERROR as i64,
            &err.to_string(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    let uri = match invitation.uri() {
        Ok(uri) => uri,
        Err(err) => {
            return error_response(
                wmp_core::error::ERR_INTERNAL_ERROR as i64,
                &err.to_string(),
                StatusCode::INTERNAL_SERVER_ERROR,
            )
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
                StatusCode::INTERNAL_SERVER_ERROR,
            )
        }
    };
    let json = serde_json::json!({
        "invitation": invitation_json,
        "uri": uri,
    });
    (StatusCode::OK, axum::Json(json)).into_response()
}

/// A JSON-RPC error body as an HTTP response, in the status the caller
/// names (#279: the credential's refusal is 401, a deployment's
/// opt-out 404, an internal failure 500 — the endpoint's form: the
/// invitation route is plain HTTP, not a JSON-RPC call, so the codes
/// ride a simple error object).
fn error_response(code: i64, message: &str, status: StatusCode) -> Response {
    let json = serde_json::json!({
        "error": { "code": code, "message": message },
    });
    (status, axum::Json(json)).into_response()
}

/// A JSON-RPC error object as an HTTP response, in the wire's own
/// envelope (wmp-transport §4.5's `-32602` refusals answer in the
/// JSON-RPC layer's shape, the request's id echoed).
fn rpc_error_response(
    id: &serde_json::Value,
    code: i64,
    message: &str,
    status: StatusCode,
) -> Response {
    let json = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    });
    (status, axum::Json(json)).into_response()
}

/// How a presented credential failed — which `WWW-Authenticate` error
/// token the 401 carries (RFC 9449 §7.1's error parameters; RFC 6750
/// §3.1 for the Bearer side).
enum Refusal {
    /// The bearer token failed its own validation
    /// (`Bearer error="invalid_token"`), or is a DPoP-bound token
    /// presented as a bearer (RFC 9449 §7.2's downgrade refusal).
    Bearer,
    /// The DPoP proof itself failed its checks
    /// (`DPoP error="invalid_dpop_proof"`).
    DpopProof,
    /// The access token under the DPoP scheme failed — its own
    /// validation, its `ath`, or its key binding
    /// (`DPoP error="invalid_token"`).
    DpopToken,
}

/// The `401` response of a refused or absent credential
/// (wmp-transport §4.3.1), carrying the `WWW-Authenticate` challenge
/// RFC 9449 §7.1/§7.2 name: the no-credential challenge names both
/// schemes with no error parameter, a refusal names the scheme that
/// failed with its error, and the DPoP challenge always carries the
/// `algs` the engine accepts (the registry subset this build
/// implements, wmp-core §5.4a).
fn unauthorized_response(refusal: Option<Refusal>, body: serde_json::Value) -> Response {
    let algs = crate::dpop::SUPPORTED_PROOF_ALGS.join(" ");
    let challenge = match refusal {
        None => format!("Bearer, DPoP algs=\"{algs}\""),
        Some(Refusal::Bearer) => format!("Bearer error=\"invalid_token\", DPoP algs=\"{algs}\""),
        Some(Refusal::DpopProof) => {
            format!("DPoP error=\"invalid_dpop_proof\", algs=\"{algs}\", Bearer")
        }
        Some(Refusal::DpopToken) => {
            format!("DPoP error=\"invalid_token\", algs=\"{algs}\", Bearer")
        }
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
        axum::Json(body),
    )
        .into_response()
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

/// What the `Authorization` header established for a request
/// (wmp-transport §4.3.1).
enum Credential {
    /// No `Authorization` header: the request dispatches anonymously
    /// and the JSON-RPC layer answers its own refusal (`-31002`) —
    /// the HTTP-level answer for the NO-credential POST is spec
    /// question #265, open.
    Anonymous,
    /// The proof could not be CHECKED — the `jti` replay cache could
    /// not be consulted (wmp-core §4.4.8): the request is answered
    /// `503`, never `401` — the proof is not wrong, the receiver cannot
    /// check it, and it is not accepted unchecked.
    Unavailable,
    /// The credential verified: this principal owns what it creates
    /// (wmp-core §8.7.1).
    Authenticated(wmp_core::principal::Principal),
    /// A credential WAS presented and failed its own verification —
    /// the one case the HTTP binding answers `401` for (#279:
    /// wmp-transport §4.3.1 "A request with no valid credentials MUST
    /// be answered with HTTP 401"; wmp-core §4.4.8: a proof that fails
    /// any check MUST be answered `401`).
    Refused(Refusal),
}

/// The principal a validated token stamps: the subject, the tenant,
/// the token's own identity (`jti`, `tac`) and its lifecycle claims
/// (`iat`, the `auth_invalid_before` stamp) — the #319 gate's
/// stateless inputs — in the deployment's ownership mode
/// (engine-parity.md §8).
fn principal_of(
    validated: crate::token::ValidatedToken,
    mode: wmp_core::principal::PrincipalMode,
) -> wmp_core::principal::Principal {
    wmp_core::principal::Principal::with_token_claims(
        validated.subject,
        validated.tenant,
        validated.jti,
        validated.tac,
        validated.iat,
        validated.auth_invalid_before,
    )
    .in_mode(mode)
}

/// The credential of one request: the bearer token validated against
/// the AS's JWKS, or the DPoP proof verified per wmp-core §4.4.8 —
/// alone in the `Authorization` header (the WMP form), or beside an
/// access token (RFC 9449 §7.1: `Authorization: DPoP <access_token>`
/// with the proof in the `DPoP` header, the `ath` and key-binding
/// checks of §4.3 step 12).
fn authenticate(
    server: &EngineServer,
    headers: &HeaderMap,
    method: &str,
    route_path: &str,
    session_id: Option<&str>,
    is_session_create: bool,
) -> Credential {
    let Some(auth_value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Credential::Anonymous;
    };
    let Some(parsed) = wmp_core::proof::ParsedAuth::parse(auth_value) else {
        // A presented credential in no scheme the engine speaks fails
        // its own verification by definition.
        return Credential::Refused(Refusal::Bearer);
    };
    let mode = server.config.principal_mode;
    match parsed.scheme {
        wmp_core::proof::AuthScheme::Bearer => match server.validator.validate(parsed.credential) {
            Ok(validated) => {
                if validated.cnf_jkt.is_some() {
                    // RFC 9449 §7.2: a protected resource supporting
                    // both schemes "MUST reject a DPoP-bound access
                    // token received as a bearer token" — the token
                    // must come under the DPoP scheme with a proof.
                    Credential::Refused(Refusal::Bearer)
                } else {
                    Credential::Authenticated(principal_of(validated, mode))
                }
            }
            Err(_) => Credential::Refused(Refusal::Bearer),
        },
        wmp_core::proof::AuthScheme::Dpop => {
            // RFC 9449 §4.3 step 1: "not more than one DPoP HTTP
            // request header field".
            if headers.get_all("dpop").iter().count() > 1 {
                return Credential::Refused(Refusal::DpopProof);
            }
            let request = proof_request(
                server,
                headers,
                method,
                route_path,
                session_id,
                is_session_create,
            );
            match headers.get("dpop").and_then(|value| value.to_str().ok()) {
                // The RFC 9449 access-token form (#297): the token is
                // the Authorization credential, the proof rides the
                // DPoP header, and the two are bound by `ath` and the
                // token's `cnf.jkt` (§4.3 step 12).
                Some(proof_jws) => match server.validator.validate(parsed.credential) {
                    Ok(validated) => {
                        match server.dpop.verify_token_proof(
                            proof_jws,
                            parsed.credential,
                            &validated,
                            &request,
                        ) {
                            Ok(()) => Credential::Authenticated(principal_of(validated, mode)),
                            Err(wmp_core::proof::ProofError::AthMismatch)
                            | Err(wmp_core::proof::ProofError::TokenKeyMismatch) => {
                                Credential::Refused(Refusal::DpopToken)
                            }
                            // The replay cache could not be consulted
                            // (wmp-core §4.4.8): not a refused proof —
                            // 503, never accepted unchecked.
                            Err(wmp_core::proof::ProofError::CacheUnavailable) => {
                                Credential::Unavailable
                            }
                            Err(_) => Credential::Refused(Refusal::DpopProof),
                        }
                    }
                    Err(_) => Credential::Refused(Refusal::DpopToken),
                },
                // The WMP form (wmp-core §4.4.8): the proof IS the
                // credential, verified over the actual signing input
                // under a registry algorithm, bound to the session the
                // request names (#274).
                None => match server
                    .dpop
                    .verify_session_proof(parsed.credential, &request, mode)
                {
                    Ok(principal) => Credential::Authenticated(principal),
                    // The replay cache could not be consulted
                    // (wmp-core §4.4.8): not a refused proof — 503,
                    // never accepted unchecked.
                    Err(wmp_core::proof::ProofError::CacheUnavailable) => Credential::Unavailable,
                    Err(_) => Credential::Refused(Refusal::DpopProof),
                },
            }
        }
        wmp_core::proof::AuthScheme::Unknown => Credential::Refused(Refusal::Bearer),
    }
}

/// The proof's view of the request it claims to bind to: the `htm` and
/// the `htu` forms (RFC 9449 §4.3 steps 8–9 — the observed request, and
/// the deployment's advertised external form when a proxy rewrote the
/// path between the client and the engine), the session the request
/// names (§4.5's agreement already applied), and the server's now.
fn proof_request<'a>(
    server: &EngineServer,
    headers: &HeaderMap,
    method: &'a str,
    route_path: &str,
    session_id: Option<&'a str>,
    is_session_create: bool,
) -> crate::dpop::ProofRequest<'a> {
    let mut uri_forms = Vec::new();
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    {
        uri_forms.push(format!("https://{host}{route_path}"));
    }
    if !server.config.public_url.is_empty() {
        uri_forms.push(format!(
            "{}{route_path}",
            server.config.public_url.trim_end_matches('/')
        ));
    }
    crate::dpop::ProofRequest {
        method,
        uri_forms,
        session_id,
        is_session_create,
        now: crate::handler::system_clock()(),
    }
}

/// The `Wmp-Session-Id` header (wmp-transport.md §4.5).
fn header_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("wmp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}
