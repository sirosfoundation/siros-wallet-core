//! The issuer's keys for its trust decision, end to end on scripted ports. Each source the
//! metadata names reaches the PDP, and the issuance completes. Each source that fails refuses the
//! flow before the PDP is asked, and the engine never falls back to a later source.
//!
//! The reference is go-wallet-backend's engine: `extractIssuerKeyMaterial` and
//! `fetchIACACertificates` (`internal/engine/oid4vci.go:1936-2035`).

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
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
use siros_testkit::jose::{compact_jws, key_jwk, P256Scalar};
use siros_testkit::x509::{certificate, point, x5c, Leaf};
use wmp_core::handler::HandlerError;
use wmp_core::methods::FlowStartParams;

const ISSUER: &str = "https://issuer.example";
const JWKS_URI: &str = "https://issuer.example/jwks";
const IACAS_URI: &str = "https://issuer.example/iacas";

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

/// The issuer metadata of an SD-JWT VC configuration `Degree`, `configuration` merged into it,
/// an mdoc configuration `Mdl`, and the top-level members `members`.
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
        "credential_configurations_supported": {
            "Degree": degree,
            "Mdl": {"format": "mso_mdoc", "doctype": "org.iso.18013.5.1.mDL"},
        },
    });
    merge(&mut document, members);
    document
}

/// The issuer's signing key.
const SIGNING: [u8; 32] = [0x11; 32];

/// The issuer's `x5c`: its leaf, issued by siros-testkit's root, then the root.
fn chain() -> Vec<String> {
    let leaf = certificate(&Leaf {
        subject: "issuer.example",
        point: point(&SIGNING).expect("a P-256 scalar"),
        dns: &["issuer.example"],
        uris: &[],
    })
    .expect("the test root signs");
    x5c(&leaf).expect("the test root")
}

/// The IACA certificates: two DER X.509 certificates in standard base64, signed by p256.
fn iacas() -> Vec<String> {
    chain()
}

/// The `mdoc_iacas_uri` document of `certificates`, in go-wallet-backend's shape
/// (`oid4vci.go:2018-2022`).
fn iaca_document(certificates: &[String]) -> Value {
    json!({"iacas": certificates.iter().map(|c| json!({"certificate": c})).collect::<Vec<_>>()})
}

/// `members` served as a signed metadata (OpenID4VCI 1.0 §12.2.3) under the issuer's chain.
fn signed_metadata(members: Value) -> Answer {
    let mut claims = metadata(members, json!({}));
    merge(&mut claims, json!({"sub": ISSUER, "iat": 900}));
    let header = json!({"alg": "ES256", "typ": "openidvci-issuer-metadata+jwt", "x5c": chain()});
    let key = P256Scalar::new(SIGNING).expect("a P-256 scalar");
    Answer::Jwt(compact_jws(&key, &header.to_string(), &claims.to_string()).expect("p256 signs"))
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
    /// A compact JWS served as `application/jwt` under status 200.
    Jwt(String),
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
    metadata: Answer,
    served: Served,
    fetches: Mutex<Vec<Fetch>>,
    credential_requests: Mutex<usize>,
}

#[async_trait::async_trait]
impl HttpClient for ScriptedHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let answer = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-credential-issuer" => self.metadata.clone(),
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
            Answer::Jwt(jws) => Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/jwt".to_owned())],
                body: jws.into_bytes(),
            }),
            Answer::Refused => Err(HttpError::Refused),
            Answer::Transport(detail) => Err(HttpError::Transport(detail.to_owned())),
        }
    }
}

/// The PDP that records each evaluation and trusts the issuer, its answer's context `context`.
#[derive(Default)]
struct RecordingPdp {
    evaluations: Mutex<Vec<EvaluationRequest>>,
    context: Option<Value>,
}

#[async_trait::async_trait]
impl Pdp for RecordingPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        self.evaluations.lock().expect("lock").push(request);
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: self.context.clone(),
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

/// Runs the issuance of the configuration `id` over the issuer metadata `metadata` and the URLs
/// `served`.
async fn issue(metadata: Answer, served: Served, id: &str) -> Run {
    issue_under(metadata, served, id, None).await
}

/// [`issue`] under a PDP whose answers carry the context `stated`.
async fn issue_under(metadata: Answer, served: Served, id: &str, stated: Option<Value>) -> Run {
    let http = Arc::new(ScriptedHttp {
        metadata,
        served,
        fetches: Mutex::new(Vec::new()),
        credential_requests: Mutex::new(0),
    });
    let pdp = Arc::new(RecordingPdp {
        evaluations: Mutex::new(Vec::new()),
        context: stated,
    });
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

/// One honest issuance per key source: the PDP receives the key material and the IACAs the
/// sources give, and the issuance completes. go-wallet-backend's order decides between sources
/// of the key material (`oid4vci.go:1937`): the issuer's `jwks`, then its `jwks_uri`; `main`'s
/// configuration members come last. The IACAs fill the second slot and replace no key.
#[tokio::test]
async fn each_key_source_reaches_the_pdp_and_the_issuance_completes() {
    struct Row {
        name: &'static str,
        metadata: Answer,
        served: Served,
        id: &'static str,
        key_material: Option<Value>,
        iacas: Vec<String>,
        fetches: Vec<Fetch>,
    }
    let rows = [
        Row {
            name: "the issuer's jwks (oid4vci.go:1969-1979)",
            metadata: ok(&metadata(json!({"jwks": issuer_jwks()}), json!({}))),
            served: Vec::new(),
            id: "Degree",
            key_material: Some(issuer_jwks()),
            iacas: Vec::new(),
            fetches: Vec::new(),
        },
        Row {
            name: "the issuer's jwks_uri, fetched (oid4vci.go:1981-1994)",
            metadata: ok(&metadata(json!({"jwks_uri": JWKS_URI}), json!({}))),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            id: "Degree",
            key_material: Some(served_jwks()),
            iacas: Vec::new(),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "the issuer's jwks before its jwks_uri",
            metadata: ok(&metadata(
                json!({"jwks": issuer_jwks(), "jwks_uri": JWKS_URI}),
                json!({}),
            )),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            id: "Degree",
            key_material: Some(issuer_jwks()),
            iacas: Vec::new(),
            fetches: Vec::new(),
        },
        Row {
            name: "the issuer's jwks_uri before a configuration's jwks",
            metadata: ok(&metadata(
                json!({"jwks_uri": JWKS_URI}),
                json!({"jwks": configuration_jwks()}),
            )),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            id: "Degree",
            key_material: Some(served_jwks()),
            iacas: Vec::new(),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "a configuration's jwks_uri, fetched",
            metadata: ok(&metadata(json!({}), json!({"jwks_uri": JWKS_URI}))),
            served: vec![(JWKS_URI, ok(&served_jwks()))],
            id: "Degree",
            key_material: Some(served_jwks()),
            iacas: Vec::new(),
            fetches: vec![fetched(JWKS_URI, FetchPurpose::Jwks)],
        },
        Row {
            name: "no key source",
            metadata: ok(&metadata(json!({}), json!({}))),
            served: Vec::new(),
            id: "Degree",
            key_material: None,
            iacas: Vec::new(),
            fetches: Vec::new(),
        },
        Row {
            name: "an mdoc offer's IACAs, fetched (oid4vci.go:1940-1952)",
            metadata: ok(&metadata(json!({"mdoc_iacas_uri": IACAS_URI}), json!({}))),
            served: vec![(IACAS_URI, ok(&iaca_document(&iacas())))],
            id: "Mdl",
            key_material: None,
            iacas: iacas(),
            fetches: vec![fetched(IACAS_URI, FetchPurpose::IssuerMetadata)],
        },
        Row {
            name: "an mdoc offer's IACAs beside the issuer's jwks",
            metadata: ok(&metadata(
                json!({"mdoc_iacas_uri": IACAS_URI, "jwks": issuer_jwks()}),
                json!({}),
            )),
            served: vec![(IACAS_URI, ok(&iaca_document(&iacas())))],
            id: "Mdl",
            key_material: Some(issuer_jwks()),
            iacas: iacas(),
            fetches: vec![fetched(IACAS_URI, FetchPurpose::IssuerMetadata)],
        },
        Row {
            name: "an mdoc offer's IACAs beside the signer of a signed metadata",
            metadata: signed_metadata(json!({"mdoc_iacas_uri": IACAS_URI})),
            served: vec![(IACAS_URI, ok(&iaca_document(&iacas())))],
            id: "Mdl",
            key_material: Some(json!(chain())),
            iacas: iacas(),
            fetches: vec![fetched(IACAS_URI, FetchPurpose::IssuerMetadata)],
        },
        Row {
            name: "IACAs in unpadded base64url reach the PDP in standard base64",
            metadata: ok(&metadata(json!({"mdoc_iacas_uri": IACAS_URI}), json!({}))),
            served: vec![(
                IACAS_URI,
                ok(&iaca_document(
                    &iacas()
                        .iter()
                        .map(|c| URL_SAFE_NO_PAD.encode(STANDARD.decode(c).expect("base64")))
                        .collect::<Vec<_>>(),
                )),
            )],
            id: "Mdl",
            key_material: None,
            iacas: iacas(),
            fetches: vec![fetched(IACAS_URI, FetchPurpose::IssuerMetadata)],
        },
        Row {
            name: "an SD-JWT VC offer fetches no IACA",
            metadata: ok(&metadata(json!({"mdoc_iacas_uri": IACAS_URI}), json!({}))),
            served: vec![(IACAS_URI, ok(&iaca_document(&iacas())))],
            id: "Degree",
            key_material: None,
            iacas: Vec::new(),
            fetches: Vec::new(),
        },
    ];
    for row in rows {
        let name = row.name;
        let run = issue(row.metadata, row.served, row.id).await;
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
        assert_eq!(evaluation.mdoc_iacas, row.iacas, "{name}: the IACAs");
        assert_eq!(run.fetches, row.fetches, "{name}: the fetches");
    }
}

/// A signed metadata whose header names its key by `kid` and `trust_chain` (OpenID4VCI 1.0
/// §12.2.3), offered with an mdoc configuration. The PDP answers the federation question, the
/// signature verifies under the key its decision states, and the trust decision receives that
/// key, the chain and the IACAs. The issuance completes.
#[tokio::test]
async fn a_federation_signer_reaches_the_pdp_and_the_issuance_completes() {
    let chain = json!(["eyJ.leaf.sig", "eyJ.anchor.sig"]);
    let mut jwk: Value = serde_json::from_str(
        &key_jwk(&P256Scalar::new(SIGNING).expect("a P-256 scalar"))
            .expect("the public JWK")
            .written_compact(),
    )
    .expect("the JWK is JSON");
    jwk["kid"] = json!("issuer-signing");
    let mut claims = metadata(json!({"mdoc_iacas_uri": IACAS_URI}), json!({}));
    merge(&mut claims, json!({"sub": ISSUER, "iat": 900}));
    let header = json!({
        "alg": "ES256",
        "typ": "openidvci-issuer-metadata+jwt",
        "kid": "issuer-signing",
        "trust_chain": chain,
    });
    let jws = compact_jws(
        &P256Scalar::new(SIGNING).expect("a P-256 scalar"),
        &header.to_string(),
        &claims.to_string(),
    )
    .expect("p256 signs");
    // OpenID Federation for Wallet Architectures draft 06 §6.3's Entity Type.
    let stated = json!({"trust_metadata": {"metadata": {
        "openid_credential_issuer": {"jwks": {"keys": [jwk]}}
    }}});
    let run = issue_under(
        Answer::Jwt(jws),
        vec![(IACAS_URI, ok(&iaca_document(&iacas())))],
        "Mdl",
        Some(stated),
    )
    .await;
    if let Err(err) = run.outcome {
        panic!("the issuance refused: {err}");
    }
    assert_eq!(run.credential_requests, 1, "the issuance completes");
    let [question, decision] = run.evaluations.as_slice() else {
        panic!("two evaluations, got {}", run.evaluations.len());
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&question.key_material).expect("JSON"),
        json!("issuer-signing"),
        "the federation question names the kid"
    );
    assert_eq!(question.context, json!({"trust_chain": chain}));
    assert_eq!(
        serde_json::from_slice::<Value>(&decision.key_material).expect("JSON"),
        jwk,
        "the trust decision receives the stated key"
    );
    assert_eq!(decision.context, json!({"trust_chain": chain}));
    assert_eq!(decision.mdoc_iacas, iacas(), "the IACAs beside it");
}

// ─── The refusals ────────────────────────────────────────────────────────

/// One row per rule a key source breaks. The flow refuses with the rule, the PDP is never
/// asked, and no credential is requested. Each row's metadata carries a valid JWK Set as well:
/// the fallback go-wallet-backend's engine takes after a failure (`oid4vci.go:1943-1946` and
/// `:1983-1987` log the failure and go on). The engine never takes it.
#[tokio::test]
async fn a_key_source_that_fails_refuses_before_the_pdp() {
    /// The issuer metadata, the URLs served and the configuration offered.
    struct Case {
        metadata: Value,
        served: Served,
        id: &'static str,
    }
    let refused = |member, malformation| KeySourceRefusal::Malformed {
        member,
        malformation,
    };
    let at_uri = |answer: Answer| Case {
        metadata: metadata(
            json!({"jwks_uri": JWKS_URI}),
            json!({"jwks": configuration_jwks()}),
        ),
        served: vec![(JWKS_URI, answer)],
        id: "Degree",
    };
    let inline = |jwks: Value| Case {
        metadata: metadata(json!({"jwks": jwks}), json!({"jwks": configuration_jwks()})),
        served: Vec::new(),
        id: "Degree",
    };
    let at_iacas = |answer: Answer| Case {
        metadata: metadata(
            json!({"mdoc_iacas_uri": IACAS_URI, "jwks": issuer_jwks()}),
            json!({}),
        ),
        served: vec![(IACAS_URI, answer)],
        id: "Mdl",
    };
    let iaca_list = |certificates: Value| at_iacas(ok(&json!({"iacas": certificates})));
    let rows: Vec<(&str, Case, KeySourceRefusal)> = vec![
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
            Case {
                metadata: metadata(
                    json!({"jwks_uri": 7}),
                    json!({"jwks": configuration_jwks()}),
                ),
                served: Vec::new(),
                id: "Degree",
            },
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
        (
            "an mdoc_iacas_uri that is no string",
            Case {
                metadata: metadata(
                    json!({"mdoc_iacas_uri": ["https://issuer.example/iacas"], "jwks": issuer_jwks()}),
                    json!({}),
                ),
                served: Vec::new(),
                id: "Mdl",
            },
            refused(KeySource::MdocIacasUri, Malformation::NotAString),
        ),
        (
            "the IACA fetch fails",
            at_iacas(Answer::Transport("connection reset")),
            KeySourceRefusal::Fetch {
                member: KeySource::MdocIacasUri,
                detail: "connection reset".to_owned(),
            },
        ),
        (
            "the IACA fetch answers HTTP 500",
            at_iacas(Answer::Body(500, b"{}".to_vec())),
            KeySourceRefusal::Status {
                member: KeySource::MdocIacasUri,
                status: 500,
            },
        ),
        (
            "the IACA document is one byte over the limit",
            at_iacas(Answer::Body(200, vec![b' '; LIMIT + 1])),
            KeySourceRefusal::Oversized {
                member: KeySource::MdocIacasUri,
                limit: LIMIT,
            },
        ),
        (
            "the IACA document is no JSON",
            at_iacas(Answer::Body(200, b"MIIB".to_vec())),
            refused(KeySource::MdocIacasUri, Malformation::NotJson),
        ),
        (
            "the IACA document holds no iacas list",
            at_iacas(ok(&json!({"certificates": iacas()}))),
            refused(KeySource::MdocIacasUri, Malformation::NotAnIacaList),
        ),
        (
            "an IACA entry without a certificate string",
            iaca_list(json!([{"certificate": iacas()[0]}, {"pem": "MIIB"}])),
            refused(KeySource::MdocIacasUri, Malformation::NotAnIacaList),
        ),
        (
            "an empty IACA list",
            iaca_list(json!([])),
            refused(KeySource::MdocIacasUri, Malformation::NoIaca),
        ),
        (
            "an IACA that is no base64",
            iaca_list(json!([{"certificate": "%%%"}])),
            refused(KeySource::MdocIacasUri, Malformation::NotACertificate),
        ),
        (
            "an IACA whose DER is no certificate",
            iaca_list(json!([{"certificate": STANDARD.encode([0x30, 0x03, 0x02, 0x01, 0x01])}])),
            refused(KeySource::MdocIacasUri, Malformation::NotACertificate),
        ),
    ];
    for (name, case, refusal) in rows {
        let run = issue(ok(&case.metadata), case.served, case.id).await;
        assert_eq!(reason(run.outcome), refusal.to_string(), "{name}");
        assert!(run.evaluations.is_empty(), "{name}: the PDP is never asked");
        assert_eq!(run.credential_requests, 0, "{name}: nothing is issued");
    }
}
