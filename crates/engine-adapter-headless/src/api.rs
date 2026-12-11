// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's admin and presenter API — the acceptance round's
//! drive surface (the relay's three calls: join, store-load, present).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;

use engine_adapter_server::EngineServer;
use wmp_core::context::RequestContext;
use wmp_core::invitation::parse_invitation_uri;
use wmp_core::methods::{FlowStartParams, SessionCreateParams};
use wmp_core::principal::Principal;
use wmp_core::session::{Session, SessionStore};
use wmp_core::types::Metadata;
use wmp_core::version::VERSION;

use crate::store::{SealedStore, StoredRecord};
use crate::wscd::Wscd;

/// The handlers' refusal shape: a real status (a 200 text body is
/// indistinguishable from success to an orchestrator driving this API),
/// with the refusal's text.
type ApiError = (axum::http::StatusCode, String);

fn internal(text: String) -> ApiError {
    (axum::http::StatusCode::INTERNAL_SERVER_ERROR, text)
}

/// The system clock in unix seconds. A clock that reads before the epoch, or beyond `i64`,
/// answers the internal error.
fn unix_now() -> Result<i64, ApiError> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| internal(format!("the system clock reads before the epoch: {e}")))?;
    i64::try_from(since.as_secs())
        .map_err(|e| internal(format!("the system clock reads beyond i64 seconds: {e}")))
}

/// The shared state the routes see.
#[derive(Clone)]
pub struct Api {
    pub server: Arc<EngineServer>,
    pub store: Arc<SealedStore>,
    pub wscd: Arc<Wscd>,
    /// The relay the WMP client joins (the invite's own backend wins):
    /// the full endpoint URL, as the invitation's relay field names its
    /// own (wmp-invitation 2.2) — no path is appended to either.
    pub relay_url: String,
    /// The participant id this holder presents as (ebcore:iso6523:…).
    pub participant_id: String,
    /// The relay's engine bearer, when its /wmp requires one.
    pub relay_token: Option<String>,
    /// The join's result, surfaced by /status.
    pub joined: Arc<tokio::sync::Mutex<Option<serde_json::Value>>>,
    /// The internal engine session the admin API's flows run under: the
    /// flow-start capability gate reads the negotiated `flows` from the
    /// request context's session (WMP core §10.3: with no session
    /// resolvable, nothing counts as negotiated and the start fails
    /// closed), and the flow's events — the progress, the completion
    /// carrying OpenID4VP §14.2's `redirect_uri` + `response_code` — land
    /// in the engine's outbox under the session, where the events route
    /// reads them back. Created lazily by the first present (and
    /// re-created after the session store sweeps an expired one).
    pub session_id: Arc<tokio::sync::Mutex<Option<String>>>,
}

pub fn router(api: Api) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(status))
        .route("/keys/generate", post(generate_key))
        .route("/keys/sign", post(sign))
        .route(
            "/store/credentials",
            get(list_credentials).post(put_credential),
        )
        .route("/join", post(join))
        .route("/present", post(present))
        .route("/flows/{flow_id}/events", get(flow_events))
        .with_state(api)
}

async fn status(State(api): State<Api>) -> Json<serde_json::Value> {
    let joined = api.joined.lock().await.clone();
    let session_id = api.session_id.lock().await.clone();
    Json(json!({
        "participant_id": api.participant_id,
        "relay": api.relay_url,
        "joined": joined,
        "session_id": session_id,
    }))
}

async fn generate_key(State(api): State<Api>) -> Result<Json<serde_json::Value>, ApiError> {
    let (kid, jwk) = api
        .wscd
        .generate_key(siros_wscd_manager::Algorithm::ES256)
        .await
        .map_err(|e| internal(e.to_string()))?;
    Ok(Json(json!({
        "kid": kid,
        "jwk": jwk,
        "note": "the credential issuance must bind cnf to THIS public JWK (kid names the WSCD-held key)",
    })))
}

/// The signing surface: the raw signature, in the key's own algorithm, over
/// the given bytes with the named WSCD-held key (the keys never leave the
/// plugin — the custodian's contract is signatures and public keys out).
/// The response's `alg` names that algorithm. The external
/// orchestration's OID4VCI client assembles the OpenID4VCI 1.0 §7.5.1
/// proof JWT itself — the header naming the key, the issuer-bound payload
/// — and needs exactly this one custodian operation: the signature over
/// the TBS (`<b64url(header)>.<b64url(payload)>`). General by design:
/// any external signing need rides it; the holder's own flows sign
/// through the engine's Host port instead (the machine-grant issuance,
/// when it lands, signs there).
#[derive(Deserialize)]
struct Sign {
    kid: String,
    /// The bytes to sign, base64url (unpadded, the JWS convention): for
    /// a JWT proof, the `header.payload` ASCII.
    data: String,
}

async fn sign(
    State(api): State<Api>,
    Json(body): Json<Sign>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let data = URL_SAFE_NO_PAD.decode(&body.data).map_err(|e| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            format!("the data does not decode as base64url: {e}"),
        )
    })?;
    let algorithm = api
        .wscd
        .key_algorithm(&body.kid)
        .await
        .map_err(|e| internal(format!("the sign failed: {e}")))?;
    let signature = api
        .wscd
        .sign(&body.kid, &data)
        .await
        .map_err(|e| internal(format!("the sign failed: {e}")))?;
    Ok(Json(json!({
        "kid": body.kid,
        "alg": algorithm.as_str(),
        "signature": URL_SAFE_NO_PAD.encode(&signature),
    })))
}

async fn list_credentials(State(api): State<Api>) -> Result<Json<serde_json::Value>, ApiError> {
    let records = api.store.list().map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        serde_json::to_value(records).map_err(|e| internal(e.to_string()))?,
    ))
}

/// The store-load call: the credential + its binding key id into the
/// sealed store. The issuance bound `cnf` to the /keys/generate JWK; the
/// `binding_kid` names the same key.
#[derive(Deserialize)]
struct PutCredential {
    format: String,
    credential: String,
    credential_type: String,
    #[serde(default)]
    display_name: Option<String>,
    binding_kid: String,
}

async fn put_credential(
    State(api): State<Api>,
    Json(body): Json<PutCredential>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let record = api
        .store
        .put(StoredRecord {
            id: String::new(),
            format: body.format,
            credential: body.credential,
            credential_type: body.credential_type,
            display_name: body.display_name,
            binding_kid: body.binding_kid,
            stored_at: 0,
        })
        .map_err(|e| internal(e.to_string()))?;
    Ok(Json(
        serde_json::to_value(record).map_err(|e| internal(e.to_string()))?,
    ))
}

/// The join surface: consume the relay's invitation (the `wmp://invite`
/// URI), creating the session on the minting backend — the group this
/// holder presents into.
#[derive(Deserialize)]
struct Join {
    invitation_uri: String,
}

async fn join(
    State(api): State<Api>,
    Json(body): Json<Join>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let invitation = parse_invitation_uri(&body.invitation_uri)
        .map_err(|e| internal(format!("the invitation does not parse: {e}")))?;
    // The minting backend the invitation names is where the session
    // lives; this holder's configured relay is the fallback when the
    // invite carries none. BOTH name the full endpoint URL
    // (wmp-invitation 2.2: the invitation's relay field IS the
    // endpoint) — the round's live finding, 2026-12-04: appending
    // /wmp to the invitation's own URL posted /wmp/wmp and the engine
    // answered a 404 the holder then failed to parse.
    let backend = if invitation.relay.is_empty() {
        api.relay_url.clone()
    } else {
        invitation.relay.clone()
    };
    // The join's create, in the shape the engine's negotiation contract
    // accepts (the round's live finding, 2026-12-04: the bare default
    // answered -32602 — the empty `wmp.version` is not a MAJOR.MINOR
    // the engine can negotiate, and the create carries no capability
    // the session's flows would ride). The proven reference: the
    // relay's own joiner — the version, the participant, the flows
    // capability (the holder presents through the session), the tls
    // security mode.
    let params = SessionCreateParams {
        wmp: Metadata {
            version: wmp_core::version::VERSION.to_string(),
            sender: api.participant_id.clone(),
            ..Metadata::default()
        },
        participants: vec![api.participant_id.clone()],
        capabilities_offered: Some(
            serde_json::from_value(json!({ "flows": {} }))
                .map_err(|e| internal(format!("the capability offer does not parse: {e}")))?,
        ),
        security: wmp_core::types::SecurityMode {
            mode: "tls".to_owned(),
            ..wmp_core::types::SecurityMode::default()
        },
        invitation_nonce: invitation.nonce.clone(),
        ..SessionCreateParams::default()
    };
    let mut request = reqwest::Client::new()
        .post(backend.trim_end_matches('/'))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "wmp.session.create",
            "params": params,
        }));
    if let Some(token) = &api.relay_token {
        request = request.bearer_auth(token);
    }
    let response = request
        .send()
        .await
        .map_err(|e| internal(format!("the join's session.create failed: {e}")))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|e| internal(format!("the join answer is unreadable: {e}")))?;
    if !status.is_success() {
        return Err(internal(format!("the join answered {status}: {body}")));
    }
    let answer = json!({
        "backend": backend,
        "session": body.get("result").cloned().unwrap_or(body.clone()),
    });
    *api.joined.lock().await = Some(answer.clone());
    Ok(Json(answer))
}

/// The present surface: start the engine's oid4vp flow against the
/// armed authorization request — the holder presents autonomously (the
/// match, the policy consent, the KB-JWT from the WSCD), and the
/// vp_token lands at the verifier's direct_post endpoint.
#[derive(Deserialize)]
struct Present {
    request_uri: String,
}

impl Api {
    /// The internal engine session, (re)created on demand. The create is
    /// the full contract path — version negotiation, capability
    /// negotiation, the create hooks, the store — driven in-process
    /// through the peer's own entry (`handle_request_sync`, the same one
    /// the conformance harness uses), never a hand-rolled session record.
    async fn engine_session(&self) -> Result<Session, ApiError> {
        // The cached id first: the common path is one store read. A store
        // that cannot answer falls through to a fresh create, which the
        // same store answers loudly.
        if let Some(id) = self.session_id.lock().await.clone() {
            if let Ok(Some(session)) = SessionStore::get(&*self.server.store, &id) {
                if !session.is_expired(unix_now()?) {
                    return Ok(session);
                }
            }
        }
        let principal = Principal::new("headless-holder", self.participant_id.clone())
            .in_mode(self.server.config.principal_mode);
        let ctx = RequestContext {
            principal: Some(principal),
            sender: self.participant_id.clone(),
            ..RequestContext::default()
        };
        let body = json!({
            "jsonrpc": "2.0",
            "id": "headless-session",
            "method": "wmp.session.create",
            "params": SessionCreateParams {
                wmp: Metadata {
                    version: VERSION.to_string(),
                    sender: self.participant_id.clone(),
                    ..Metadata::default()
                },
                participants: vec![self.participant_id.clone()],
                capabilities_offered: Some(
                    serde_json::from_value(json!({ "flows": {} }))
                        .map_err(|e| internal(format!("the capability offer does not parse: {e}")))?,
                ),
                ..SessionCreateParams::default()
            },
        });
        let bytes = serde_json::to_vec(&body).map_err(|e| internal(e.to_string()))?;
        let response = self
            .server
            .peer
            .handle_request_sync(&ctx, &bytes)
            .map_err(|e| internal(format!("the internal session create failed: {e}")))?
            .ok_or_else(|| {
                internal("the internal session create answered no response".to_owned())
            })?;
        let value: serde_json::Value =
            serde_json::from_slice(&response).map_err(|e| internal(e.to_string()))?;
        if let Some(err) = value.get("error") {
            return Err(internal(format!(
                "the internal session create answered an error: {err}"
            )));
        }
        let id = value
            .pointer("/result/wmp/session_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                internal("the internal session create carried no session id".to_owned())
            })?
            .to_owned();
        *self.session_id.lock().await = Some(id.clone());
        // A record the store cannot read back — absent or unreadable — is
        // the create's own failure: both answer the internal error, never
        // a half-created session.
        SessionStore::get(&*self.server.store, &id)
            .ok()
            .flatten()
            .ok_or_else(|| internal("the internal session did not persist".to_owned()))
    }
}

async fn present(
    State(api): State<Api>,
    Json(body): Json<Present>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let flow_id = format!("headless-{}", crate::store::uuid_v4());
    let params = FlowStartParams {
        wmp: Metadata::default(),
        flow_type: "oid4vp".to_owned(),
        flow_id: flow_id.clone(),
        params: Some(
            serde_json::value::RawValue::from_string(
                json!({ "request_uri": body.request_uri }).to_string(),
            )
            .map_err(|e| internal(e.to_string()))?,
        ),
        timeout: None,
    };
    // WMP core §10.3: the flow type's capability must be negotiated on
    // the session the start names — with no session resolvable, nothing
    // counts as negotiated and the start fails closed. The internal
    // session carries the negotiated `flows`; the flow's events land in
    // the engine's outbox under the same session, where the events
    // route reads them back.
    let session = api.engine_session().await?;
    let ctx = RequestContext {
        principal: Some(
            Principal::new("headless-holder", api.participant_id.clone())
                .in_mode(api.server.config.principal_mode),
        ),
        session: Some(session),
        sender: api.participant_id.clone(),
        ..RequestContext::default()
    };
    // The start runs without the peer's dispatch, so it passes the peer's flow-start gate here.
    let started = api
        .server
        .runtime
        .start_flow_gated(&ctx, &params, unix_now()?)
        .await
        .map_err(|e| {
            internal(format!(
                "the presentation flow refused to start (flow {flow_id}): {e}"
            ))
        })?;
    Ok(Json(json!({
        "flow_id": flow_id,
        "started": started,
    })))
}

/// The flow's events from the engine's outbox (the same log the WMP
/// surface's SSE route replays): the progress steps and the terminal
/// event. The `wmp.flow.complete` payload carries OpenID4VP §14.2's
/// `redirect_uri` + `response_code` — the material the orchestrator's
/// completion leg needs (the code is one-time, §14.2's cross-device
/// surface; the direct_post answer's user-agent step is the wallet's to
/// relay, and the headless holder has no browser to walk it).
async fn flow_events(
    State(api): State<Api>,
    Path(flow_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let session_id = api
        .session_id
        .lock()
        .await
        .clone()
        .ok_or_else(|| internal("no engine session yet: present first".to_owned()))?;
    let logged = api
        .server
        .outbox
        .replay(&session_id, 0)
        .map_err(|_| internal("the event log cannot replay from zero".to_owned()))?;
    let events: Vec<serde_json::Value> = logged
        .iter()
        .filter_map(|event| {
            let value: serde_json::Value = serde_json::from_slice(&event.data).ok()?;
            let logged_flow = value.pointer("/params/flow_id")?.as_str()?;
            if logged_flow != flow_id {
                return None;
            }
            Some(json!({
                "id": event.id,
                "method": value.get("method"),
                "params": value.get("params"),
            }))
        })
        .collect();
    Ok(Json(json!({
        "flow_id": flow_id,
        "session_id": session_id,
        "events": events,
    })))
}
