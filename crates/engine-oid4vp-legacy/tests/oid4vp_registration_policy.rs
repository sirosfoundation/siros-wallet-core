//! The registration policy (issue #194): what the engine does when a
//! verifier's request goes beyond its registration certificate (the
//! WRPRC) — or carries none. The reference is go-trust's contract
//! (`pkg/registry/x5c_enrichment.go`): the evaluator runs non-strict
//! for `credential-verifier`, answers the parsed entitlements in
//! `trust_metadata.wrprc` and the over-request report in
//! `reason.over_request_warnings`, and the engine decides — notify
//! (the default) records the typed finding on the verifier info and
//! the `trust_evaluated` progress; enforce refuses before the user is
//! asked, the verifier answered `access_denied`; off compares nothing.
//! A certificate that failed evaluation denied the request, so the
//! trust step refuses first — in both modes.

use std::sync::{Arc, Mutex};

use engine_core::runtime::{FlowContext, FlowHandler};
use engine_core::Ports;
use engine_oid4vp_legacy::Oid4vpFlow;
use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, EvaluationRequest, EvaluationResponse, Host, HostError, HttpClient, HttpError,
    HttpRequest, HttpResponse, KeyValue, KeyValueEntry, MatchParams, MatchResult, Pdp, PdpError,
    RegistrationFindingCode, RegistrationPolicyMode, ResolveRequest, ResolveResponse, Rng,
    SignParams, SignResult, VpParams, VpResult, VpSelection,
};
use serde_json::{json, Value};
use wmp_core::methods::*;

// ─── The fixtures ─────────────────────────────────────────────────────────

/// The registration certificate (ETSI TS 119 475): the registrar's
/// compact JWS of `typ` `rc-wrp+jwt` over the RP's registered
/// entitlements. The engine relays it to the PDP (#193), which
/// verifies it — the fixture needs the compact form only.
fn wrprc_jws() -> String {
    let header = json!({"alg": "ES256", "typ": "rc-wrp+jwt"});
    let payload = json!({
        "iss": "https://registrar.example",
        "sub": "VATTR-1234567890",
        "credentials": [
            {"format": "dc+sd-jwt", "claims": [["given_name"]]}
        ],
    });
    format!(
        "{}.{}.{}",
        jose_rs::base64url::encode(header.to_string().as_bytes()),
        jose_rs::base64url::encode(payload.to_string().as_bytes()),
        jose_rs::base64url::encode(b"signature"),
    )
}

/// The `registration_cert` element as the verifier sends it (RO-16):
/// the base64url encoding of the serialized certificate.
fn registration_cert_element(jws: &str) -> Value {
    json!({
        "format": "registration_cert",
        "data": jose_rs::base64url::encode(jws.as_bytes()),
    })
}

/// The PDP's evaluated answer (go-trust's shape): the parsed
/// entitlements in `trust_metadata.wrprc` — the wallet renders them on
/// the consent screen.
fn evaluated_context() -> Value {
    json!({
        "trust_metadata": {
            "wrprc": {
                "fronted_rp_id": "VATTR-1234567890",
                "fronted_rp_legal_name": "Verifier Example AB",
                "entitlements": ["https://verifier.example/intended-use/1"],
                "allowed_attributes": ["given_name"],
                "allowed_claim_paths": [{"format": "dc+sd-jwt", "path": ["given_name"]}],
                "privacy_policy_uri": "https://verifier.example/privacy",
            }
        }
    })
}

/// The PDP's over-request report (go-trust's non-strict warn mode):
/// the evaluated entitlements beside `reason.over_request_warnings` —
/// a whole credential requested without claims reports
/// `"<the entire credential>"` in `over_requested`.
fn over_request_context(over_requested: &[&str]) -> Value {
    let mut context = evaluated_context();
    context
        .as_object_mut()
        .expect("the evaluated context is an object")
        .insert(
            "reason".to_owned(),
            json!({
                "over_request_warnings": {
                    "over_requested": over_requested,
                    "allowed": ["given_name"],
                    "requested": ["given_name", "family_name"],
                }
            }),
        );
    context
}

/// The PDP's intended-use report (go-trust's non-strict warn mode):
/// the evaluated entitlements beside `reason.intended_use_warnings` —
/// the intended use the request's registrar dataset named and the one
/// the WRPRC describes.
fn intended_use_context() -> Value {
    let mut context = evaluated_context();
    context
        .as_object_mut()
        .expect("the evaluated context is an object")
        .insert(
            "reason".to_owned(),
            json!({
                "intended_use_warnings": {
                    "requested": "employment-verification",
                    "wrprc": "age-check",
                }
            }),
        );
    context
}

/// The request params the flow starts with: the DCQL query, and the
/// registration certificate when the verifier sent one.
fn request_params(with_cert: bool, dc_api: bool) -> Value {
    let mut params = json!({
        "client_id": "https://verifier.example",
        "nonce": "nonce-1",
        "response_mode": if dc_api { "dc_api" } else { "direct_post" },
        "state": "state-1",
        "dcql_query": {"credentials": [
            {
                "id": "pid-query",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": ["urn:pid"]},
                "claims": [{"id": "given_name", "path": ["given_name"]}]
            }
        ]},
    });
    if dc_api {
        // The Digital Credentials API channel: no response_uri (the
        // response returns through the browser, §8.4), the caller's
        // origin beside the request.
        params["origin"] = json!("https://verifier.example");
    } else {
        params["response_uri"] = json!("https://verifier.example/response");
    }
    if with_cert {
        params["verifier_info"] = json!([registration_cert_element(&wrprc_jws())]);
    }
    params
}

// ─── The harness ─────────────────────────────────────────────────────────

/// The PDP the tests script: trusted, with the response context the
/// test names (`None` answers no context at all).
struct ScriptedPdp {
    trusted: bool,
    context: Option<Value>,
}

#[async_trait::async_trait]
impl Pdp for ScriptedPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        Ok(EvaluationResponse {
            trusted: self.trusted,
            decision: Some("in the registry".to_owned()),
            context: self.context.clone(),
        })
    }
    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

/// The host that answers the whole ask chain and records every ask.
struct RecordingHost {
    matches: Mutex<Vec<MatchParams>>,
    consents: Mutex<usize>,
    vps: Mutex<usize>,
}

impl RecordingHost {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            matches: Mutex::new(Vec::new()),
            consents: Mutex::new(0),
            vps: Mutex::new(0),
        })
    }
}

#[async_trait::async_trait]
impl Host for RecordingHost {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Err(HostError::Cannot(
            "no plain sign in the policy test".to_owned(),
        ))
    }
    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, HostError> {
        self.matches.lock().map(|mut asks| asks.push(params)).ok();
        Ok(MatchResult {
            selections: vec![VpSelection {
                credential_query_id: "pid-query".to_owned(),
                credential_id: "cred-pid".to_owned(),
                disclosed_claims: vec!["given_name".to_owned()],
            }],
            handle: None,
        })
    }
    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        self.consents.lock().map(|mut asks| *asks += 1).ok();
        Ok(ConsentResult { consented: true })
    }
    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no tx code".to_owned()))
    }
    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, HostError> {
        self.vps.lock().map(|mut asks| *asks += 1).ok();
        Ok(VpResult {
            vp_token: "token-pid".to_owned(),
            refusal: None,
        })
    }
    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Err(HostError::Cannot("no client-held dpop".to_owned()))
    }
    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Err(HostError::Cannot("no attestation".to_owned()))
    }
    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// The HTTP the flow submits through, recording every request.
struct RecordingHttp {
    requests: Mutex<Vec<HttpRequest>>,
}

#[async_trait::async_trait]
impl HttpClient for RecordingHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.requests.lock().map(|mut seen| seen.push(request)).ok();
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: br#"{"redirect_uri":"https://verifier.example/done"}"#.to_vec(),
        })
    }
}

/// The transport that captures what the peer writes.
struct CaptureTransport {
    written: Mutex<Vec<Vec<u8>>>,
}

impl wmp_core::transport::Transport for CaptureTransport {
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        Err(wmp_core::transport::TransportError::Closed)
    }
    fn write_message(&self, data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        self.written.lock().map(|mut w| w.push(data.to_vec())).ok();
        Ok(())
    }
    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}

struct FixedClock;
#[async_trait::async_trait]
impl engine_ports::Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        1_000
    }
    async fn sleep(&self, _duration_ms: u64) {}
}

struct FakeRng;
impl Rng for FakeRng {
    fn fill(&self, _buf: &mut [u8]) -> bool {
        true
    }
}

struct MemKv(Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);
#[async_trait::async_trait]
impl KeyValue for MemKv {
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, engine_ports::KeyValueError> {
        Ok({
            self.0
                .lock()
                .map_err(|e| engine_ports::KeyValueError(e.to_string()))?
                .get(key)
                .map(|value| KeyValueEntry {
                    value: value.clone(),
                    ttl_secs: None,
                })
        })
    }
    async fn put(
        &self,
        key: &str,
        entry: KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        self.0
            .lock()
            .map(|mut store| store.insert(key.to_owned(), entry.value))
            .ok();
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
        self.0.lock().map(|mut store| store.remove(key)).ok();
        Ok(())
    }
}

struct NoTelemetry;
impl engine_ports::Telemetry for NoTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

/// The flow context the tests run in: the deployment's policy mode on
/// the ports, the scripted PDP, the recording host and HTTP, the
/// capturing transport.
fn test_context(
    mode: RegistrationPolicyMode,
    pdp: Arc<ScriptedPdp>,
    host: Arc<RecordingHost>,
    http: Arc<RecordingHttp>,
) -> (FlowContext, Arc<CaptureTransport>) {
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
        Arc::new(|| 0),
    ));
    let transport = Arc::new(CaptureTransport {
        written: Mutex::new(Vec::new()),
    });
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .transport(transport.clone())
        .build();
    let ctx = FlowContext {
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http,
            clock: Arc::new(FixedClock),
            rng: Arc::new(FakeRng),
            host,
            pdp,
            kv: Arc::new(MemKv(Mutex::new(rustc_hash::FxHashMap::default()))),
            telemetry: Arc::new(NoTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: mode,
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
    };
    (ctx, transport)
}

/// Runs one flow over the scripted harness.
async fn run(
    mode: RegistrationPolicyMode,
    context: Option<Value>,
    with_cert: bool,
) -> (
    Arc<RecordingHost>,
    Arc<RecordingHttp>,
    Arc<CaptureTransport>,
) {
    let pdp = Arc::new(ScriptedPdp {
        trusted: true,
        context,
    });
    let host = RecordingHost::new();
    let http = Arc::new(RecordingHttp {
        requests: Mutex::new(Vec::new()),
    });
    let (ctx, transport) = test_context(mode, pdp, host.clone(), http.clone());
    let params = FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: serde_json::value::RawValue::from_string(
            request_params(with_cert, false).to_string(),
        )
        .ok(),
        timeout: None,
    };
    Oid4vpFlow
        .start_flow(&ctx, &params)
        .await
        .expect("the flow completes");
    (host, http, transport)
}

/// The `trust_evaluated` progress payloads the transport captured.
fn trust_reports(transport: &CaptureTransport) -> Vec<Value> {
    messages(transport, "wmp.flow.progress")
        .into_iter()
        .filter(|message| {
            message
                .pointer("/params/step")
                .and_then(Value::as_str)
                .unwrap_or_default()
                == "trust_evaluated"
        })
        .map(|message| {
            message
                .pointer("/params/payload")
                .cloned()
                .unwrap_or(Value::Null)
        })
        .collect()
}

/// The `wmp.flow.complete` payloads the transport captured.
fn completions(transport: &CaptureTransport) -> Vec<Value> {
    messages(transport, "wmp.flow.complete")
        .into_iter()
        .map(|message| {
            message
                .pointer("/params/result")
                .cloned()
                .unwrap_or(Value::Null)
        })
        .collect()
}

/// The JSON-RPC notifications of one method the transport captured.
fn messages(transport: &CaptureTransport, method: &str) -> Vec<Value> {
    transport
        .written
        .lock()
        .expect("lock")
        .iter()
        .filter_map(|raw| serde_json::from_slice::<Value>(raw).ok())
        .filter(|message| message.get("method").and_then(Value::as_str) == Some(method))
        .collect()
}

// ─── The decision table ───────────────────────────────────────────────────

/// A request within its registration proceeds in both modes: the
/// certificate was evaluated, the PDP reported no over-request — no
/// finding, the presentation runs.
#[tokio::test]
async fn a_request_within_the_registration_proceeds_in_both_modes() {
    for mode in [
        RegistrationPolicyMode::Notify,
        RegistrationPolicyMode::Enforce,
    ] {
        let (host, _http, transport) = run(mode, Some(evaluated_context()), true).await;
        let matches = host.matches.lock().expect("lock");
        assert_eq!(matches.len(), 1, "the match ask happened ({mode:?})");
        assert!(
            matches[0].verifier.registration.is_none(),
            "within the registration: no finding ({mode:?})"
        );
        drop(matches);
        assert_eq!(*host.vps.lock().expect("lock"), 1, "the presentation ran");
        let reports = trust_reports(&transport);
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0].get("registration").is_none(),
            "no finding on the trust report ({mode:?})"
        );
    }
}

/// An over-request in notify mode: the typed finding rides the match
/// ask's verifier info and the `trust_evaluated` progress — the SDK
/// consent screens render it without parsing the PDP's context — and
/// the flow proceeds.
#[tokio::test]
async fn an_over_request_is_a_finding_in_notify_mode() {
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Notify,
        Some(over_request_context(&[
            "family_name",
            "<the entire credential>",
        ])),
        true,
    )
    .await;

    let matches = host.matches.lock().expect("lock");
    assert_eq!(matches.len(), 1, "notify proceeds to the match ask");
    let registration = matches[0]
        .verifier
        .registration
        .as_ref()
        .expect("the finding rides the verifier info");
    assert_eq!(registration.code, RegistrationFindingCode::OverRequest);
    assert_eq!(
        registration
            .over_request
            .as_ref()
            .and_then(|report| report.get("over_requested")),
        Some(&json!(["family_name", "<the entire credential>"])),
        "go-trust's report rides the finding verbatim"
    );
    drop(matches);

    let reports = trust_reports(&transport);
    assert_eq!(reports.len(), 1);
    assert_eq!(
        reports[0]
            .pointer("/registration/code")
            .and_then(Value::as_str),
        Some("over_request"),
        "the trust_evaluated progress carries the typed finding"
    );
    assert_eq!(
        *host.vps.lock().expect("lock"),
        1,
        "notify proceeds to present"
    );
}

/// An over-request in enforce mode: the flow refuses before the user
/// is asked — no match, consent or sign ask — the verifier is answered
/// `access_denied`, and the completion carries the finding's code as
/// its reason.
#[tokio::test]
async fn an_over_request_refuses_in_enforce_mode_before_the_user_is_asked() {
    let (host, http, transport) = run(
        RegistrationPolicyMode::Enforce,
        Some(over_request_context(&["family_name"])),
        true,
    )
    .await;

    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "enforce refuses before the match ask"
    );
    assert_eq!(
        *host.consents.lock().expect("lock"),
        0,
        "the user is never asked"
    );
    assert_eq!(*host.vps.lock().expect("lock"), 0, "nothing is signed");

    // The verifier's answer: the access_denied error POST.
    let requests = http.requests.lock().expect("lock");
    assert_eq!(requests.len(), 1, "exactly the error submission");
    let body = String::from_utf8_lossy(&requests[0].body).into_owned();
    assert!(body.contains("error=access_denied"), "the body: {body}");
    drop(requests);

    let reports = trust_reports(&transport);
    assert_eq!(
        reports[0]
            .pointer("/registration/code")
            .and_then(Value::as_str),
        Some("over_request"),
        "the refusal's audit line: the finding rode the progress first"
    );
    let completions = completions(&transport);
    assert_eq!(completions.len(), 1);
    assert_eq!(completions[0]["refused"], json!(true));
    assert_eq!(completions[0]["reason"], json!("over_request"));
}

/// No registration certificate: the "unregistered" finding in notify
/// mode, a refusal in enforce mode.
#[tokio::test]
async fn an_unregistered_verifier_notifies_or_refuses_per_the_mode() {
    // Notify: the finding, and the flow proceeds.
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Notify,
        Some(evaluated_context()),
        false,
    )
    .await;
    {
        let matches = host.matches.lock().expect("lock");
        assert_eq!(
            matches[0]
                .verifier
                .registration
                .as_ref()
                .map(|finding| finding.code),
            Some(RegistrationFindingCode::Unregistered),
            "no certificate: the unregistered finding"
        );
    }
    assert_eq!(
        *host.vps.lock().expect("lock"),
        1,
        "notify proceeds to present"
    );
    assert_eq!(
        trust_reports(&transport)[0]
            .pointer("/registration/code")
            .and_then(Value::as_str),
        Some("unregistered")
    );

    // Enforce: the refusal.
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Enforce,
        Some(evaluated_context()),
        false,
    )
    .await;
    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "enforce refuses the unregistered verifier before the match ask"
    );
    assert_eq!(*host.vps.lock().expect("lock"), 0);
    let completions = completions(&transport);
    assert_eq!(completions[0]["refused"], json!(true));
    assert_eq!(completions[0]["reason"], json!("unregistered"));
}

/// A certificate the PDP did not evaluate (no `wrprc` block in its
/// answer — a PDP without the registration path among them): a finding
/// in notify mode, a refusal in enforce mode.
#[tokio::test]
async fn an_unevaluated_certificate_notifies_or_refuses_per_the_mode() {
    // Notify: the finding, and the flow proceeds.
    let (host, _http, _transport) = run(
        RegistrationPolicyMode::Notify,
        Some(json!({"verifier_ids": []})),
        true,
    )
    .await;
    {
        let matches = host.matches.lock().expect("lock");
        assert_eq!(
            matches[0]
                .verifier
                .registration
                .as_ref()
                .map(|finding| finding.code),
            Some(RegistrationFindingCode::NotEvaluated),
            "a context with no wrprc block: the not_evaluated finding"
        );
    }
    assert_eq!(
        *host.vps.lock().expect("lock"),
        1,
        "notify proceeds to present"
    );

    // Enforce: the refusal.
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Enforce,
        Some(json!({"verifier_ids": []})),
        true,
    )
    .await;
    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "enforce refuses the unevaluated certificate before the match ask"
    );
    let completions = completions(&transport);
    assert_eq!(completions[0]["reason"], json!("not_evaluated"));

    // A PDP that answers no context at all: the same unevaluated
    // situation.
    let (host, _http, _transport) = run(RegistrationPolicyMode::Notify, None, true).await;
    let matches = host.matches.lock().expect("lock");
    assert_eq!(
        matches[0]
            .verifier
            .registration
            .as_ref()
            .map(|finding| finding.code),
        Some(RegistrationFindingCode::NotEvaluated)
    );
}

/// Off compares nothing: no finding, no refusal — even the unregistered
/// over-requesting worst case passes unnoticed.
#[tokio::test]
async fn off_compares_nothing() {
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Off,
        Some(over_request_context(&["family_name"])),
        false,
    )
    .await;
    let matches = host.matches.lock().expect("lock");
    assert_eq!(matches.len(), 1, "off proceeds to the match ask");
    assert!(
        matches[0].verifier.registration.is_none(),
        "off records no finding"
    );
    drop(matches);
    assert_eq!(*host.vps.lock().expect("lock"), 1, "off presents");
    assert!(trust_reports(&transport)[0].get("registration").is_none());
}

/// The backend-supplied tenant value can only tighten: a tenant
/// `enforce` tightens a notify deployment into a refusal; a tenant
/// `off` cannot loosen an enforce deployment; an unrecognised value
/// parses to notify and tightens nothing.
#[tokio::test]
async fn the_tenant_value_can_only_tighten() {
    let tighten = |context: Value| {
        let mut context = context;
        context
            .as_object_mut()
            .expect("the context is an object")
            .insert("registration_policy".to_owned(), json!("enforce"));
        context
    };

    // A notify deployment, tightened by the tenant's enforce: refuse.
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Notify,
        Some(tighten(over_request_context(&["family_name"]))),
        true,
    )
    .await;
    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "the tenant's enforce refuses what the deployment's notify would carry"
    );
    let completions = completions(&transport);
    assert_eq!(completions[0]["reason"], json!("over_request"));

    // An enforce deployment the tenant cannot loosen: still refuse.
    let mut loosen = over_request_context(&["family_name"]);
    loosen
        .as_object_mut()
        .expect("the context is an object")
        .insert("registration_policy".to_owned(), json!("off"));
    let (host, _http, _transport) = run(RegistrationPolicyMode::Enforce, Some(loosen), true).await;
    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "a tenant off cannot loosen an enforce deployment"
    );

    // An unrecognised tenant value parses to notify: no tightening of
    // a notify deployment — the finding rides, the flow proceeds.
    let mut garbage = over_request_context(&["family_name"]);
    garbage
        .as_object_mut()
        .expect("the context is an object")
        .insert("registration_policy".to_owned(), json!("banana"));
    let (host, _http, _transport) = run(RegistrationPolicyMode::Notify, Some(garbage), true).await;
    assert_eq!(
        host.matches.lock().expect("lock").len(),
        1,
        "garbage tightens nothing; notify proceeds"
    );
}

/// A certificate that failed evaluation denied the request (go-trust's
/// strict deny — invalid, expired, or not bound to the access
/// certificate): the trust step refuses it in both modes, before the
/// policy ever runs — the policy never softens a trust denial.
#[tokio::test]
async fn a_denying_pdp_refuses_in_both_modes() {
    for mode in [
        RegistrationPolicyMode::Notify,
        RegistrationPolicyMode::Enforce,
    ] {
        let pdp = Arc::new(ScriptedPdp {
            trusted: false,
            context: Some(evaluated_context()),
        });
        let host = RecordingHost::new();
        let http = Arc::new(RecordingHttp {
            requests: Mutex::new(Vec::new()),
        });
        let (ctx, transport) = test_context(mode, pdp, host.clone(), http.clone());
        let params = FlowStartParams {
            wmp: wmp_core::types::Metadata::default(),
            flow_id: "flow-vp-1".to_owned(),
            flow_type: "oid4vp".to_owned(),
            params: serde_json::value::RawValue::from_string(
                request_params(true, false).to_string(),
            )
            .ok(),
            timeout: None,
        };
        let refusal = Oid4vpFlow
            .start_flow(&ctx, &params)
            .await
            .expect_err("the denying PDP refuses the flow");
        let rpc = match refusal {
            wmp_core::handler::HandlerError::Rpc(rpc) => rpc,
            other => panic!("the refusal is an Rpc error, not {other:?}"),
        };
        // The untrusted-verifier shape (go-wmp's
        // NewUntrustedVerifierData): the trust refusal, not a
        // registration finding.
        let data: Value =
            serde_json::from_str(rpc.data.expect("the typed data").get()).expect("JSON data");
        assert_eq!(data["reason"], "untrusted_verifier", "({mode:?})");
        assert!(
            host.matches.lock().expect("lock").is_empty(),
            "no ask after the denial ({mode:?})"
        );
        assert!(
            trust_reports(&transport).is_empty(),
            "no trust report after the denial ({mode:?})"
        );
    }
}

/// Over the Digital Credentials API channel, the enforce refusal
/// returns through the browser (§8.4): no HTTP POST from the wallet —
/// the error data rides the completion.
#[tokio::test]
async fn the_dc_api_refusal_returns_through_the_browser() {
    let pdp = Arc::new(ScriptedPdp {
        trusted: true,
        context: Some(over_request_context(&["family_name"])),
    });
    let host = RecordingHost::new();
    let http = Arc::new(RecordingHttp {
        requests: Mutex::new(Vec::new()),
    });
    let (ctx, transport) = test_context(
        RegistrationPolicyMode::Enforce,
        pdp,
        host.clone(),
        http.clone(),
    );
    let params = FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: serde_json::value::RawValue::from_string(request_params(true, true).to_string())
            .ok(),
        timeout: None,
    };
    Oid4vpFlow
        .start_flow(&ctx, &params)
        .await
        .expect("the refusal ends the flow, it is not an error");

    assert!(
        http.requests.lock().expect("lock").is_empty(),
        "the Digital Credentials API channel never POSTs from the wallet"
    );
    assert!(
        host.matches.lock().expect("lock").is_empty(),
        "the refusal precedes the match ask"
    );
    let completions = completions(&transport);
    assert_eq!(completions.len(), 1);
    assert_eq!(completions[0]["refused"], json!(true));
    assert_eq!(completions[0]["reason"], json!("over_request"));
    assert_eq!(
        completions[0]
            .pointer("/dc_api_response/error")
            .and_then(Value::as_str),
        Some("access_denied"),
        "the browser returns the error data to the verifier's page"
    );
}

/// An intended-use mismatch is a registration finding like an
/// over-request, under the same policy: notify records it and
/// proceeds; enforce refuses before the user is asked; off compares
/// nothing; the tenant's enforce tightens a notify deployment.
#[tokio::test]
async fn an_intended_use_mismatch_follows_the_registration_policy() {
    // Notify: the typed finding with go-trust's report, and the flow
    // proceeds.
    let (host, _http, transport) = run(
        RegistrationPolicyMode::Notify,
        Some(intended_use_context()),
        true,
    )
    .await;
    {
        let matches = host.matches.lock().expect("lock");
        assert_eq!(matches.len(), 1, "notify proceeds to the match ask");
        let registration = matches[0]
            .verifier
            .registration
            .as_ref()
            .expect("the finding rides the verifier info");
        assert_eq!(
            registration.code,
            RegistrationFindingCode::IntendedUseMismatch
        );
        assert_eq!(
            registration.intended_use,
            Some(json!({"requested": "employment-verification", "wrprc": "age-check"})),
            "go-trust's report rides the finding verbatim"
        );
        assert!(registration.over_request.is_none());
    }
    assert_eq!(
        trust_reports(&transport)[0]
            .pointer("/registration/code")
            .and_then(Value::as_str),
        Some("intended_use_mismatch"),
    );
    assert_eq!(*host.vps.lock().expect("lock"), 1, "notify presents");

    // Enforce: refused before the user is asked, access_denied.
    let (host, http, transport) = run(
        RegistrationPolicyMode::Enforce,
        Some(intended_use_context()),
        true,
    )
    .await;
    assert!(host.matches.lock().expect("lock").is_empty());
    assert_eq!(*host.consents.lock().expect("lock"), 0);
    assert_eq!(*host.vps.lock().expect("lock"), 0);
    let body = String::from_utf8_lossy(&http.requests.lock().expect("lock")[0].body).into_owned();
    assert!(body.contains("error=access_denied"), "the body: {body}");
    let completed = completions(&transport);
    assert_eq!(completed[0]["refused"], json!(true));
    assert_eq!(completed[0]["reason"], json!("intended_use_mismatch"));

    // Off: nothing compared, the flow proceeds without a finding.
    let (host, _http, _transport) = run(
        RegistrationPolicyMode::Off,
        Some(intended_use_context()),
        true,
    )
    .await;
    {
        let matches = host.matches.lock().expect("lock");
        assert_eq!(matches.len(), 1);
        assert!(matches[0].verifier.registration.is_none());
    }

    // The tenant's enforce tightens a notify deployment.
    let mut tightened = intended_use_context();
    tightened
        .as_object_mut()
        .expect("the context is an object")
        .insert("registration_policy".to_owned(), json!("enforce"));
    let (host, _http, transport) = run(RegistrationPolicyMode::Notify, Some(tightened), true).await;
    assert!(host.matches.lock().expect("lock").is_empty());
    assert_eq!(
        completions(&transport)[0]["reason"],
        json!("intended_use_mismatch")
    );
}

/// Both reports at once: the intended-use mismatch is the code — the
/// request is not for the registered use, so its grants are not the
/// measure — and the over-request report still rides the finding.
#[tokio::test]
async fn an_intended_use_mismatch_outranks_an_over_request() {
    let mut context = over_request_context(&["family_name"]);
    context["reason"]["intended_use_warnings"] =
        json!({"requested": "employment-verification", "wrprc": ""});
    let (host, _http, _transport) = run(RegistrationPolicyMode::Notify, Some(context), true).await;
    let matches = host.matches.lock().expect("lock");
    let registration = matches[0]
        .verifier
        .registration
        .as_ref()
        .expect("the finding rides the verifier info");
    assert_eq!(
        registration.code,
        RegistrationFindingCode::IntendedUseMismatch
    );
    assert_eq!(
        registration.intended_use,
        Some(json!({"requested": "employment-verification", "wrprc": ""}))
    );
    assert_eq!(
        registration
            .over_request
            .as_ref()
            .and_then(|report| report.get("over_requested")),
        Some(&json!(["family_name"]))
    );
}
