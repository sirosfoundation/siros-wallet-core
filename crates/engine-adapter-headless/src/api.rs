// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's admin and presenter API — the acceptance round's
//! drive surface (the relay's three calls: join, store-load, present).

use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use engine_adapter_server::EngineServer;
use wmp_core::context::RequestContext;
use wmp_core::invitation::parse_invitation_uri;
use wmp_core::methods::{FlowStartParams, SessionCreateParams};
use wmp_core::types::Metadata;

use crate::store::{SealedStore, StoredRecord};
use crate::wscd::Wscd;

/// The shared state the routes see.
#[derive(Clone)]
pub struct Api {
    pub server: Arc<EngineServer>,
    pub store: Arc<SealedStore>,
    pub wscd: Arc<Wscd>,
    /// The relay the WMP client joins (the invite's own backend wins).
    pub relay_url: String,
    /// The participant id this holder presents as (ebcore:iso6523:…).
    pub participant_id: String,
    /// The relay's engine bearer, when its /wmp requires one.
    pub relay_token: Option<String>,
    /// The join's result, surfaced by /status.
    pub joined: Arc<tokio::sync::Mutex<Option<serde_json::Value>>>,
}

pub fn router(api: Api) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(status))
        .route("/keys/generate", post(generate_key))
        .route(
            "/store/credentials",
            get(list_credentials).post(put_credential),
        )
        .route("/join", post(join))
        .route("/present", post(present))
        .with_state(api)
}

async fn status(State(api): State<Api>) -> Json<serde_json::Value> {
    let joined = api.joined.lock().await.clone();
    Json(json!({
        "participant_id": api.participant_id,
        "relay": api.relay_url,
        "joined": joined,
    }))
}

async fn generate_key(State(api): State<Api>) -> Result<Json<serde_json::Value>, String> {
    let (kid, jwk) = api.wscd.generate_key().await.map_err(|e| e.to_string())?;
    Ok(Json(json!({
        "kid": kid,
        "jwk": jwk,
        "note": "the credential issuance must bind cnf to THIS public JWK (kid names the WSCD-held key)",
    })))
}

async fn list_credentials(State(api): State<Api>) -> Result<Json<serde_json::Value>, String> {
    let records = api.store.list().map_err(|e| e.to_string())?;
    Ok(Json(
        serde_json::to_value(records).map_err(|e| e.to_string())?,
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
) -> Result<Json<serde_json::Value>, String> {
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
        .map_err(|e| e.to_string())?;
    Ok(Json(
        serde_json::to_value(record).map_err(|e| e.to_string())?,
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
) -> Result<Json<serde_json::Value>, String> {
    let invitation = parse_invitation_uri(&body.invitation_uri)
        .map_err(|e| format!("the invitation does not parse: {e}"))?;
    // The minting backend the invitation names is where the session
    // lives; this holder's configured relay is the fallback when the
    // invite carries none.
    let backend = if invitation.relay.is_empty() {
        api.relay_url.clone()
    } else {
        invitation.relay.clone()
    };
    let params = SessionCreateParams {
        invitation_nonce: invitation.nonce.clone(),
        ..SessionCreateParams::default()
    };
    let mut request = reqwest::Client::new()
        .post(format!("{}/wmp", backend.trim_end_matches('/')))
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
        .map_err(|e| format!("the join's session.create failed: {e}"))?;
    let status = response.status();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|e| format!("the join answer is unreadable: {e}"))?;
    if !status.is_success() {
        return Err(format!("the join answered {status}: {body}"));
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

async fn present(
    State(api): State<Api>,
    Json(body): Json<Present>,
) -> Result<Json<serde_json::Value>, String> {
    let flow_id = format!("headless-{}", crate::store::uuid_v4());
    let params = FlowStartParams {
        wmp: Metadata::default(),
        flow_type: "oid4vp".to_owned(),
        flow_id: flow_id.clone(),
        params: Some(
            serde_json::value::RawValue::from_string(
                json!({ "request_uri": body.request_uri }).to_string(),
            )
            .map_err(|e| e.to_string())?,
        ),
        timeout: None,
    };
    let ctx = RequestContext {
        session: None,
        sender: api.participant_id.clone(),
        ..RequestContext::default()
    };
    let result = api
        .server
        .runtime
        .start_flow(&ctx, &params)
        .await
        .map_err(|e| format!("the presentation flow refused to start: {e}"))?;
    Ok(Json(json!({
        "flow_id": flow_id,
        "started": serde_json::to_value(&result).unwrap_or(json!({})),
    })))
}
