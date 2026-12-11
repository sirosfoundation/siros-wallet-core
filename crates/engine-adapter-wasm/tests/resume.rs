//! G12: an authorization-code flow resumes after a page reload. The page's `kv` outlives the
//! engine: one engine starts the flow and hands the authorization URL over, a fresh engine over
//! the same `kv` resumes the WMP session (core §4.5.2) and completes the flow.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};

use engine_adapter_wasm::dispatch::Dispatcher;
use engine_ports::{
    ConsentParams, ConsentResult, EvaluationRequest, EvaluationResponse, Host, HostError,
    HttpClient, HttpError, HttpRequest, HttpResponse, KeyValue, KeyValueEntry, MatchParams,
    MatchResult, Pdp, PdpError, ResolveRequest, ResolveResponse, SignParams, SignResult,
};
use serde_json::{json, Value};

const ISSUER: &str = "https://issuer.example";
const AS: &str = "https://as.example";
const REDIRECT: &str = "https://wallet.example/callback";
const FLOW: &str = "flow-resume-1";
const NOW: i64 = 1_700_000_000;

/// The page's persistence: it outlives every engine of the test.
#[derive(Default)]
struct PageKv(Mutex<rustc_hash::FxHashMap<String, Vec<u8>>>);

impl PageKv {
    /// The keys that start with `prefix`.
    fn keys(&self, prefix: &str) -> Vec<String> {
        self.0
            .lock()
            .expect("the kv")
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect()
    }
}

#[async_trait::async_trait]
impl KeyValue for PageKv {
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, engine_ports::KeyValueError> {
        Ok({
            self.0
                .lock()
                .expect("the kv")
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
            .expect("the kv")
            .insert(key.to_owned(), entry.value);
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), engine_ports::KeyValueError> {
        self.0.lock().expect("the kv").remove(key);
        Ok(())
    }
}

/// The issuer and its AS. The token endpoint answers the code `code-1` alone.
struct Issuer;

fn json_reply(body: Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string().into_bytes(),
    }
}

#[async_trait::async_trait]
impl HttpClient for Issuer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let reply = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-credential-issuer" => json_reply(json!({
                "credential_issuer": ISSUER,
                "authorization_servers": [AS],
                "credential_configurations_supported": {
                    "Degree": { "format": "dc+sd-jwt", "vct": "urn:degree", "scope": "degree" }
                }
            })),
            "https://as.example/.well-known/oauth-authorization-server" => json_reply(json!({
                "issuer": AS,
                "authorization_endpoint": "https://as.example/authorize",
                "token_endpoint": "https://as.example/token",
                "code_challenge_methods_supported": ["S256"]
            })),
            "https://as.example/token" => {
                let form = String::from_utf8_lossy(&request.body);
                if !form.contains("code=code-1") || !form.contains("code_verifier=") {
                    return Err(HttpError::Transport(format!("unexpected grant: {form}")));
                }
                json_reply(json!({
                    "access_token": "at-resume", "token_type": "Bearer", "c_nonce": "n-resume"
                }))
            }
            "https://issuer.example/credential" => {
                json_reply(json!({ "credential": "credential-resumed" }))
            }
            other => return Err(HttpError::Transport(format!("unexpected fetch: {other}"))),
        };
        Ok(reply)
    }
}

/// The page's host: it signs, and records the authorization URL it opens.
#[derive(Default)]
struct PageHost {
    opened: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Host for PageHost {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1; 64],
        })
    }
    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Err(HostError::Cannot("no match".to_owned()))
    }
    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Err(HostError::Cannot("no consent".to_owned()))
    }
    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no transaction code".to_owned()))
    }
    async fn open_authorization(&self, _flow_id: &str, url: &str) -> Result<(), HostError> {
        self.opened.lock().expect("opened").push(url.to_owned());
        Ok(())
    }
    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// The PDP: every issuer is trusted.
struct Trusting;

#[async_trait::async_trait]
impl Pdp for Trusting {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: None,
        })
    }
    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        Err(PdpError::NotImplemented)
    }
}

/// The page's notification callback: the messages the engine sent.
#[derive(Default)]
struct Notifications(Mutex<Vec<Value>>);

impl wmp_core::transport::Transport for Notifications {
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        Err(wmp_core::transport::TransportError::Closed)
    }
    fn write_message(&self, data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        let message = serde_json::from_slice(data).unwrap_or(Value::Null);
        self.0.lock().expect("notifications").push(message);
        Ok(())
    }
    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}

impl Notifications {
    /// The `result` of each `wmp.flow.complete` the engine sent.
    fn completions(&self) -> Vec<Value> {
        self.0
            .lock()
            .expect("notifications")
            .iter()
            .filter(|message| message["method"] == "wmp.flow.complete")
            .map(|message| message["params"]["result"].clone())
            .collect()
    }
}

/// One page load's engine over the page's `kv`.
fn engine(kv: &Arc<PageKv>, host: &Arc<PageHost>, sink: &Arc<Notifications>) -> Dispatcher {
    let ports = engine_core::Ports {
        http: Arc::new(Issuer),
        clock: Arc::new(engine_conformance::world::FixedClock::new(NOW)),
        rng: Arc::new(engine_conformance::world::SeededRng::new(0x5eed)),
        host: host.clone(),
        pdp: Arc::new(Trusting),
        kv: kv.clone(),
        telemetry: Arc::new(engine_conformance::world::NoTelemetry),
        consent_check: engine_ports::ConsentCheckMode::Warn,
        registration_policy: engine_ports::RegistrationPolicyMode::Notify,
        require_authorization_response_issuer: false,
        metadata_type: engine_core::oid4vci::types::MetadataType::default(),
        request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(),
        issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
        notifications: Arc::new(
            engine_core::oid4vci::notification::NotificationContexts::default(),
        ),
    };
    // Fresh bytes on every draw of every page load, as the browser's entropy gives: a rotation
    // refuses a token equal to the one it replaces.
    static DRAWS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    let entropy = Arc::new(|bytes: &mut [u8]| {
        let draw = DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = draw.wrapping_add(at as u8);
        }
        true
    });
    Dispatcher::new(
        Arc::new(ports),
        engine_adapter_wasm::dispatch::PageClock::new(|| Ok(NOW)),
        entropy,
        Some(sink.clone() as Arc<dyn wmp_core::transport::Transport>),
    )
    .expect("the engine builds")
}

/// The `state` query parameter of an authorization URL.
fn state_of(url: &str) -> String {
    url.split(['?', '&'])
        .find_map(|pair| pair.strip_prefix("state="))
        .expect("the authorization URL carries a state")
        .to_owned()
}

/// The redirect's answer on `session`: the code and the state.
fn authorization_complete(session: &str, state: &str) -> Value {
    json!({
        "wmp": {"session_id": session, "version": "0.1"},
        "flow_id": FLOW, "action": "authorization_complete",
        "params": {"code": "code-1", "state": state}
    })
}

#[tokio::test]
async fn an_authorization_code_flow_resumes_after_a_page_reload() {
    let kv = Arc::new(PageKv::default());

    // The first page load: the session, then the flow up to the authorization redirect.
    let before = Arc::new(PageHost::default());
    let (session, token, state) = {
        let page = engine(&kv, &before, &Arc::new(Notifications::default()));
        let created = page
            .request(
                "wmp.session.create",
                &json!({
                    "wmp": {"version": "0.1", "sender": "the page"},
                    "capabilities_offered": {"flows": {"max_concurrent": 3}},
                    "security": {"mode": "tls"}
                }),
            )
            .await
            .expect("the session creates");
        let session = created["wmp"]["session_id"]
            .as_str()
            .expect("an id")
            .to_owned();
        let token = created["resumption_token"]
            .as_str()
            .expect("a resumption token")
            .to_owned();
        page.request(
            "wmp.flow.start",
            &json!({
                "wmp": {"session_id": session, "version": "0.1"},
                "flow_id": FLOW, "flow_type": "oid4vci",
                "params": {
                    "credential_issuer": ISSUER,
                    "credential_configuration_ids": ["Degree"],
                    "grants": {"authorization_code": {}},
                    "redirect_uri": REDIRECT
                }
            }),
        )
        .await
        .expect("the flow hands the authorization over");
        let opened = before.opened.lock().expect("opened").clone();
        assert_eq!(opened.len(), 1, "one authorization URL: {opened:?}");
        (session, token, state_of(&opened[0]))
        // The page reloads: this engine and its memory end here.
    };

    // The second page load: a fresh engine over the same kv.
    let sink = Arc::new(Notifications::default());
    let page = engine(&kv, &Arc::new(PageHost::default()), &sink);

    // Refusal: a stale token resumes no session (core §4.5.2).
    let stale = page
        .request(
            "wmp.session.resume",
            &json!({"wmp": {"version": "0.1"}, "session_id": session, "resumption_token": "stale"}),
        )
        .await
        .expect_err("a stale token is refused");
    assert_eq!(stale.to_rpc().code, wmp_core::error::ERR_SESSION_NOT_FOUND);

    let resumed = page
        .request(
            "wmp.session.resume",
            &json!({"wmp": {"version": "0.1"}, "session_id": session, "resumption_token": token}),
        )
        .await
        .expect("the session resumes from the page's kv");
    assert_eq!(resumed["resumed"], json!(true));

    let answer = page
        .request("wmp.flow.action", &authorization_complete(&session, &state))
        .await
        .expect("the flow resumes");
    assert_eq!(answer["status"], json!("completed"));

    let completions = sink.completions();
    assert_eq!(completions.len(), 1, "one completion: {completions:?}");
    let credentials = completions[0]["credentials"]
        .as_array()
        .expect("the issued credentials");
    assert_eq!(credentials.len(), 1, "one credential: {credentials:?}");
    assert_eq!(credentials[0]["credential"], json!("credential-resumed"));

    // The code is spent: no stash entry remains (RFC 6749 §4.1.2), and a replay is refused.
    assert_eq!(kv.keys("oid4vci:auth-code"), Vec::<String>::new());
    let replay = page
        .request("wmp.flow.action", &authorization_complete(&session, &state))
        .await
        .expect_err("a replayed answer is refused");
    assert_eq!(
        replay.to_rpc().data.map(|data| data.get().to_owned()),
        Some(r#"{"reason":"no authorization in progress for this flow"}"#.to_owned())
    );
}
