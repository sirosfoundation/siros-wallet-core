//! The issuer's keys for its trust decision, end to end on scripted ports. Each source the
//! metadata names reaches the PDP, and the issuance completes. Each source that fails refuses the
//! flow before the PDP is asked, and the engine never falls back to a later source.
//!
//! The reference is go-wallet-backend's engine: `extractIssuerKeyMaterial` and
//! `fetchIACACertificates` (`internal/engine/oid4vci.go:1936-2035`).

use std::sync::{Arc, Mutex};

use engine_core::oid4vci::issuer_keys::{KeySource, KeySourceRefusal, Malformation};
use engine_core::oid4vci::Oid4vciFlow;
use engine_core::runtime::{FlowContext, FlowHandler};
use engine_core::Ports;
use engine_ports::{
    Clock, ConsentParams, ConsentResult, EntitlementDecision, EvaluationRequest,
    EvaluationResponse, FetchPurpose, Host, HostError, HttpClient, HttpError, HttpRequest,
    HttpResponse, KeyValue, KeyValueEntry, MatchResult, Pdp, PdpError, ResolveRequest,
    ResolveResponse, Rng, SignParams, SignResult,
};
use serde_json::{json, Value};
use wmp_core::handler::HandlerError;
use wmp_core::methods::FlowStartParams;

const ISSUER: &str = "https://issuer.example";
const JWKS_URI: &str = "https://issuer.example/jwks";

/// The limit each key source's fetch declares: the issuer metadata's, 10 MB.
const LIMIT: usize = 10 * 1024 * 1024;

// ─── The fixtures ────────────────────────────────────────────────────────

/// The issuer's JWK Set.
fn issuer_jwks() -> Value {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "issuer", "x": "AQ", "y": "Ag"}]})
}

/// The JWK Set the issuer serves at its `jwks_uri`.
fn served_jwks() -> Value {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "served", "x": "Aw", "y": "BA"}]})
}

/// A configuration's own JWK Set: the source a refusal must never fall back to.
fn configuration_jwks() -> Value {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "configuration", "x": "BQ", "y": "Bg"}]})
}

/// The issuer metadata of one SD-JWT VC configuration, `configuration` merged into it, and the
/// top-level members `members`.
fn metadata(members: Value, configuration: Value) -> Value {
    let mut degree = json!({
        "format": "dc+sd-jwt",
        "vct": "https://vc.siros.example/degree",
    });
    merge(&mut degree, configuration);
    let mut document = json!({
        "credential_issuer": ISSUER,
        "credential_endpoint": "https://issuer.example/credential",
        "authorization_servers": ["https://as.example"],
        "credential_configurations_supported": { "Degree": degree },
    });
    merge(&mut document, members);
    document
}

/// `members` merged into `target`.
fn merge(target: &mut Value, members: Value) {
    if let (Some(target), Value::Object(members)) = (target.as_object_mut(), members) {
        target.extend(members);
    }
}

// ─── The harness ─────────────────────────────────────────────────────────

/// What a scripted URL answers.
#[derive(Clone)]
enum Answer {
    /// A status and a body.
    Body(u16, Vec<u8>),
    /// The adapter's network policy refuses the request.
    Refused,
    /// The transport fails.
    Transport(&'static str),
}

/// A JSON body under status 200.
fn ok(value: &Value) -> Answer {
    Answer::Body(200, value.to_string().into_bytes())
}

/// One fetch the engine made for a key source: its URL, purpose and declared limit.
#[derive(Debug, Clone, PartialEq)]
struct Fetch {
    url: String,
    purpose: FetchPurpose,
    max_response_bytes: usize,
}

/// The URLs a row serves beside the issuance's, each with its answer.
type Served = Vec<(&'static str, Answer)>;

/// The scripted HTTP: the issuer metadata, the URLs a row serves, the AS and the endpoints of a
/// pre-authorized issuance.
struct ScriptedHttp {
    metadata: Value,
    served: Served,
    fetches: Mutex<Vec<Fetch>>,
    credential_requests: Mutex<usize>,
}

#[async_trait::async_trait]
impl HttpClient for ScriptedHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let answer = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-credential-issuer" => ok(&self.metadata),
            "https://as.example/.well-known/oauth-authorization-server" => ok(&json!({
                "issuer": "https://as.example",
                "token_endpoint": "https://as.example/token",
            })),
            "https://as.example/token" => ok(&json!({
                "access_token": "at-1", "token_type": "Bearer", "expires_in": 3600,
                "c_nonce": "nonce-1",
            })),
            "https://issuer.example/credential" => {
                *self.credential_requests.lock().expect("lock") += 1;
                ok(&json!({"credential": "credential-jwt-1"}))
            }
            url => {
                let (_, answer) = self
                    .served
                    .iter()
                    .find(|(served, _)| *served == url)
                    .unwrap_or_else(|| panic!("unexpected fetch: {url}"));
                self.fetches.lock().expect("lock").push(Fetch {
                    url: url.to_owned(),
                    purpose: request.purpose,
                    max_response_bytes: request.max_response_bytes,
                });
                answer.clone()
            }
        };
        match answer {
            Answer::Body(status, body) => Ok(HttpResponse {
                status,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body,
            }),
            Answer::Refused => Err(HttpError::Refused),
            Answer::Transport(detail) => Err(HttpError::Transport(detail.to_owned())),
        }
    }
}

/// The PDP that records each evaluation and trusts the issuer.
#[derive(Default)]
struct RecordingPdp {
    evaluations: Mutex<Vec<EvaluationRequest>>,
}

#[async_trait::async_trait]
impl Pdp for RecordingPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        self.evaluations.lock().expect("lock").push(request);
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: None,
        })
    }
    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
    async fn evaluate_entitlement(
        &self,
        _request: engine_ports::EntitlementRequest,
    ) -> Result<EntitlementDecision, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

struct FakeRng;

impl Rng for FakeRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        true
    }
}

struct FakeClock;

#[async_trait::async_trait]
impl Clock for FakeClock {
    fn now_unix(&self) -> i64 {
        1_000
    }
    async fn sleep(&self, _duration_ms: u64) {}
}

struct MemKv(Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);

#[async_trait::async_trait]
impl KeyValue for MemKv {
    async fn get(&self, key: &str) -> Option<KeyValueEntry> {
        self.0.lock().ok()?.get(key).map(|value| KeyValueEntry {
            value: value.clone(),
            ttl_secs: None,
        })
    }
    async fn put(&self, key: &str, entry: KeyValueEntry) {
        self.0
            .lock()
            .map(|mut map| map.insert(key.to_owned(), entry.value))
            .ok();
    }
    async fn delete(&self, key: &str) {
        self.0.lock().map(|mut map| map.remove(key)).ok();
    }
}

struct NoopTelemetry;

impl engine_ports::Telemetry for NoopTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

/// The host that signs each proof.
struct SigningHost;

#[async_trait::async_trait]
impl Host for SigningHost {
    async fn request_sign(&self, _p: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }
    async fn request_match(
        &self,
        _params: engine_ports::MatchParams,
    ) -> Result<MatchResult, HostError> {
        Ok(MatchResult::default())
    }
    async fn request_consent(&self, _p: ConsentParams) -> Result<ConsentResult, HostError> {
        Ok(ConsentResult { consented: true })
    }
    async fn request_tx_code(&self, _f: &str) -> Result<String, HostError> {
        Ok("1234".to_owned())
    }
    async fn open_authorization(&self, _f: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _f: &str, _s: &str, _d: Option<String>) {}
}

/// The flow context over `http` and `pdp`.
fn context(http: Arc<ScriptedHttp>, pdp: Arc<RecordingPdp>) -> FlowContext {
    let store = Arc::new(wmp_core::session::MemorySessionStore::new());
    let handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(
            wmp_core::sessionservice::SessionService::new(
                wmp_core::sessionservice::SessionServiceConfig {
                    store: Some(store.clone()),
                    entropy: Some(Arc::new(|bytes: &mut [u8]| {
                        for (i, b) in bytes.iter_mut().enumerate() {
                            *b = i as u8;
                        }
                        true
                    })),
                    ..wmp_core::sessionservice::SessionServiceConfig::default()
                },
            )
            .unwrap_or_else(|_| panic!("session service")),
        ),
        Arc::new(|| Ok(0)),
    ));
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .build();
    FlowContext {
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vci".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http,
            clock: Arc::new(FakeClock),
            rng: Arc::new(FakeRng),
            host: Arc::new(SigningHost),
            pdp,
            kv: Arc::new(MemKv(Mutex::new(rustc_hash::FxHashMap::default()))),
            telemetry: Arc::new(NoopTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            require_authorization_response_issuer: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::default(),
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        }),
        peer,
        request_context: wmp_core::context::RequestContext::default(),
    }
}

/// The offer of the configuration `id` under the pre-authorized grant.
fn start_params(id: &str) -> FlowStartParams {
    let params = json!({
        "credential_issuer": ISSUER,
        "credential_configuration_ids": [id],
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                "pre-authorized_code": "code-1"
            }
        },
        "redirect_uri": "https://wallet.example/cb",
        "client_id": "client-1"
    });
    FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vci".to_owned(),
        params: serde_json::value::RawValue::from_string(params.to_string()).ok(),
        timeout: None,
    }
}

/// What one issuance did: its outcome, the PDP's evaluations, the key-source fetches and the
/// credential requests.
struct Run {
    outcome: Result<(), HandlerError>,
    evaluations: Vec<EvaluationRequest>,
    fetches: Vec<Fetch>,
    credential_requests: usize,
}

/// Runs the issuance of the configuration `id` over `metadata` and the URLs `served`.
async fn issue(metadata: Value, served: Served, id: &str) -> Run {
    let http = Arc::new(ScriptedHttp {
        metadata,
        served,
        fetches: Mutex::new(Vec::new()),
        credential_requests: Mutex::new(0),
    });
    let pdp = Arc::new(RecordingPdp::default());
    let ctx = context(Arc::clone(&http), Arc::clone(&pdp));
    let outcome = Oid4vciFlow
        .start_flow(&ctx, &start_params(id))
        .await
        .map(|_| ());
    let evaluations = pdp.evaluations.lock().expect("lock").clone();
    let fetches = http.fetches.lock().expect("lock").clone();
    let credential_requests = *http.credential_requests.lock().expect("lock");
    Run {
        outcome,
        evaluations,
        fetches,
        credential_requests,
    }
}

/// The reason a refused flow states.
fn reason(outcome: Result<(), HandlerError>) -> String {
    let Err(HandlerError::Rpc(rpc)) = outcome else {
        panic!("the flow refuses with an RPC error");
    };
    let data = rpc.data.expect("the refusal carries data");
    let data: Value = serde_json::from_str(data.get()).expect("the data is JSON");
    data["reason"].as_str().expect("a reason").to_owned()
}

/// A key-source fetch of `url` for `purpose` under the issuer metadata's limit.
fn fetched(url: &str, purpose: FetchPurpose) -> Fetch {
    Fetch {
        url: url.to_owned(),
        purpose,
        max_response_bytes: LIMIT,
    }
}

// ─── The honest paths ────────────────────────────────────────────────────

/// One honest issuance per key source: the PDP receives the key material the source gives, and
/// the issuance completes. go-wallet-backend's order decides between sources
/// (`oid4vci.go:1937`): the issuer's `jwks`, then its `jwks_uri`; `main`'s configuration members
/// come last.
#[tokio::test]
async fn each_key_source_reaches_the_pdp_and_the_issuance_completes() {
    struct Row {
        name: &'static str,
        metadata: Value,
        served: Served,
        key_material: Option<Value>,
        fetches: Vec<Fetch>,
    }
    let rows = [
        Row {
            name: "the issuer's jwks (oid4vci.go:1969-1979)",
            metadata: metadata(json!({"jwks": issuer_jwks()}), json!({})),
            served: Vec::new(),
            key_material: Some(issuer_jwks()),
            fetches: Vec::new(),
        },
        Row {
            name: "the issuer's jwks_uri, fetched (oid4vci.go:1981-1994)",
            metadata: metadata(json!({"jwks_uri": JWKS_URI}), json!({})),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            key_material: Some(served_jwks()),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "the issuer's jwks before its jwks_uri",
            metadata: metadata(
                json!({"jwks": issuer_jwks(), "jwks_uri": JWKS_URI}),
                json!({}),
            ),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            key_material: Some(issuer_jwks()),
            fetches: Vec::new(),
        },
        Row {
            name: "the issuer's jwks_uri before a configuration's jwks",
            metadata: metadata(
                json!({"jwks_uri": JWKS_URI}),
                json!({"jwks": configuration_jwks()}),
            ),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            key_material: Some(served_jwks()),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "a configuration's jwks_uri, fetched",
            metadata: metadata(json!({}), json!({"jwks_uri": JWKS_URI})),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            key_material: Some(served_jwks()),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "no key source",
            metadata: metadata(json!({}), json!({})),
            served: Vec::new(),
            key_material: None,
            fetches: Vec::new(),
        },
    ];
    for row in rows {
        let name = row.name;
        let run = issue(row.metadata, row.served, "Degree").await;
        if let Err(err) = run.outcome {
            panic!("{name}: the issuance refused: {err}");
        }
        assert_eq!(run.credential_requests, 1, "{name}: the issuance completes");
        let [evaluation] = run.evaluations.as_slice() else {
            panic!("{name}: one evaluation, got {}", run.evaluations.len());
        };
        let material = (!evaluation.key_material.is_empty()).then(|| {
            serde_json::from_slice::<Value>(&evaluation.key_material).expect("JSON key material")
        });
        assert_eq!(material, row.key_material, "{name}: the key material");
        assert!(evaluation.mdoc_iacas.is_empty(), "{name}: no IACA");
        assert_eq!(run.fetches, row.fetches, "{name}: the fetches");
    }
}

// ─── The refusals ────────────────────────────────────────────────────────

/// One row per rule a key source breaks. The flow refuses with the rule, the PDP is never
/// asked, and no credential is requested. Each row's configuration carries a valid `jwks`, the
/// fallback go-wallet-backend's engine would take after a failure (`oid4vci.go:1983-1987` logs
/// the failure and goes on). The engine never takes it.
#[tokio::test]
async fn a_key_source_that_fails_refuses_before_the_pdp() {
    let refused = |member, malformation| KeySourceRefusal::Malformed {
        member,
        malformation,
    };
    let at_uri = |answer: Answer| {
        (
            metadata(
                json!({"jwks_uri": JWKS_URI}),
                json!({"jwks": configuration_jwks()}),
            ),
            vec![(JWKS_URI, answer)],
        )
    };
    let inline = |jwks: Value| {
        (
            metadata(json!({"jwks": jwks}), json!({"jwks": configuration_jwks()})),
            Vec::new(),
        )
    };
    let rows: Vec<(&str, (Value, Served), KeySourceRefusal)> = vec![
        (
            "a jwks that is a single JWK",
            inline(json!({"kty": "EC", "crv": "P-256"})),
            refused(KeySource::Jwks, Malformation::NotAJwkSet),
        ),
        (
            "a jwks whose key has no kty",
            inline(json!({"keys": [{"crv": "P-256"}]})),
            refused(KeySource::Jwks, Malformation::NotAJwkSet),
        ),
        (
            "a jwks without a key",
            inline(json!({"keys": []})),
            refused(KeySource::Jwks, Malformation::NoKey),
        ),
        (
            "a jwks_uri that is no string",
            (
                metadata(
                    json!({"jwks_uri": 7}),
                    json!({"jwks": configuration_jwks()}),
                ),
                Vec::new(),
            ),
            refused(KeySource::JwksUri, Malformation::NotAString),
        ),
        (
            "the transport fails",
            at_uri(Answer::Transport("connection reset")),
            KeySourceRefusal::Fetch {
                member: KeySource::JwksUri,
                detail: "connection reset".to_owned(),
            },
        ),
        (
            "the adapter's policy refuses",
            at_uri(Answer::Refused),
            KeySourceRefusal::Fetch {
                member: KeySource::JwksUri,
                detail: "refused by the adapter's policy".to_owned(),
            },
        ),
        (
            "HTTP 404",
            at_uri(Answer::Body(404, b"{}".to_vec())),
            KeySourceRefusal::Status {
                member: KeySource::JwksUri,
                status: 404,
            },
        ),
        (
            "one byte over the limit",
            at_uri(Answer::Body(200, vec![b' '; LIMIT + 1])),
            KeySourceRefusal::Oversized {
                member: KeySource::JwksUri,
                limit: LIMIT,
            },
        ),
        (
            "a body that is no JSON",
            at_uri(Answer::Body(200, b"<html>".to_vec())),
            refused(KeySource::JwksUri, Malformation::NotJson),
        ),
        (
            "a fetched document that is no JWK Set",
            at_uri(ok(&json!({"issuer": ISSUER}))),
            refused(KeySource::JwksUri, Malformation::NotAJwkSet),
        ),
    ];
    for (name, (metadata, served), refusal) in rows {
        let run = issue(metadata, served, "Degree").await;
        assert_eq!(reason(run.outcome), refusal.to_string(), "{name}");
        assert!(run.evaluations.is_empty(), "{name}: the PDP is never asked");
        assert_eq!(run.credential_requests, 0, "{name}: nothing is issued");
    }
}
