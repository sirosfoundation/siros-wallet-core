//! G12: an authorization-code flow resumes after a page reload. The page's `kv` outlives the
//! engine: one engine starts the flow and hands the authorization URL over, a fresh engine over
//! the same `kv` resumes the WMP session (core §4.5.2) and completes the flow.
//!
//! The page that the redirect loads may open a new session instead. Its authorization answer
//! moves the flow that waits for the answer's `state` into that session (wmp-core §6.2). A
//! session of another owner finds no such flow.
//!
//! A start's `flow_id` is its session's for good (wmp-core §6.2). The dispatcher refuses a start
//! with a `flow_id` already used in the session, live or ended. The flow that holds the id stays
//! untouched. A moved flow holds its `flow_id` in the session it moved into.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};

use engine_adapter_wasm::dispatch::{DispatchError, Dispatcher};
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
const FLOW_2: &str = "flow-resume-2";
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

/// The page's randomness: fresh bytes on every draw, as the browser's `crypto` gives. A restarted
/// grant mints a new state.
struct PageRng;

impl engine_ports::Rng for PageRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        static DRAWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x5eed);
        let draw = DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        engine_ports::Rng::fill(&engine_conformance::world::SeededRng::new(draw), buf)
    }
}

/// The ports of one page load over the page's `kv`.
fn page_ports(kv: &Arc<PageKv>, host: &Arc<PageHost>) -> engine_core::Ports {
    engine_core::Ports {
        http: Arc::new(Issuer),
        clock: Arc::new(engine_conformance::world::FixedClock::new(NOW)),
        rng: Arc::new(PageRng),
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
    }
}

/// One page load's engine over the page's `kv`.
fn engine(kv: &Arc<PageKv>, host: &Arc<PageHost>, sink: &Arc<Notifications>) -> Dispatcher {
    let ports = page_ports(kv, host);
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

/// The redirect's answer to the flow `flow` on `session`: the code and the state.
fn authorization_complete(session: &str, flow: &str, state: &str) -> Value {
    json!({
        "wmp": {"session_id": session, "version": "0.1"},
        "flow_id": flow, "action": "authorization_complete",
        "params": {"code": "code-1", "state": state}
    })
}

/// The start of the authorization-code flow `flow` on `session`.
fn code_grant_start(session: &str, flow: &str) -> Value {
    json!({
        "wmp": {"session_id": session, "version": "0.1"},
        "flow_id": flow, "flow_type": "oid4vci",
        "params": {
            "credential_issuer": ISSUER,
            "credential_configuration_ids": ["Degree"],
            "grants": {"authorization_code": {}},
            "redirect_uri": REDIRECT
        }
    })
}

/// A new session on `page`: its id and its resumption token.
async fn open_session(page: &Dispatcher) -> (String, String) {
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
    let id = created["wmp"]["session_id"].as_str().expect("an id");
    let token = created["resumption_token"]
        .as_str()
        .expect("a resumption token");
    (id.to_owned(), token.to_owned())
}

/// Starts the flow `flow` on `session` up to the authorization redirect, and answers the `state`
/// of the authorization URL that `host` opens.
async fn hand_over(page: &Dispatcher, host: &PageHost, session: &str, flow: &str) -> String {
    let opened_before = host.opened.lock().expect("opened").len();
    page.request("wmp.flow.start", &code_grant_start(session, flow))
        .await
        .expect("the flow hands the authorization over");
    let opened = host.opened.lock().expect("opened").clone();
    assert_eq!(
        opened.len(),
        opened_before + 1,
        "one authorization URL: {opened:?}"
    );
    state_of(&opened[opened_before])
}

/// The code and the `data` of a refusal.
fn refusal(err: &DispatchError) -> (i32, Option<String>) {
    let rpc = err.to_rpc();
    (rpc.code, rpc.data.map(|data| data.get().to_owned()))
}

/// The refusal of an action on a flow `flow` that is absent from the answering session.
fn flow_not_found(flow: &str) -> (i32, Option<String>) {
    (
        wmp_core::error::ERR_FLOW_ERROR,
        Some(format!(r#"{{"reason":"flow not found: {flow}"}}"#)),
    )
}

/// The refusal of a start with a `flow_id` already used in the session (wmp-core §6.2).
fn flow_id_in_use() -> (i32, Option<String>) {
    (
        wmp_core::error::ERR_FLOW_ERROR,
        Some(r#"{"reason":"flow_id_in_use","retryable":false}"#.to_owned()),
    )
}

/// Ends the flow `flow` on `session` as the page does. The page's `wmp.flow.complete` removes the
/// flow from the runtime's memory and from the kv's flow registry.
async fn end_flow(page: &Dispatcher, kv: &PageKv, session: &str, flow: &str) {
    page.request(
        "wmp.flow.complete",
        &json!({"wmp": {"session_id": session, "version": "0.1"}, "flow_id": flow}),
    )
    .await
    .expect("the page's completion lands");
    let record = format!("runtime:flow:{}:{session}:{flow}", session.len());
    assert!(
        !kv.0.lock().expect("the kv").contains_key(&record),
        "the runtime forgets the ended flow"
    );
}

/// The `state` in the authorization-code stash of the flow `flow` on `session`.
fn stash_state(kv: &PageKv, session: &str, flow: &str) -> String {
    let key = format!("oid4vci:auth-code:{}:{session}:{flow}", session.len());
    let stash = kv.0.lock().expect("the kv").get(&key).cloned();
    let stash: Value =
        serde_json::from_slice(&stash.expect("the flow's stash")).expect("the stash parses");
    stash["state"]
        .as_str()
        .expect("the stash's state")
        .to_owned()
}

#[tokio::test]
async fn an_authorization_code_flow_resumes_after_a_page_reload() {
    let kv = Arc::new(PageKv::default());

    // The first page load: the session, then the flow up to the authorization redirect.
    let (session, token, state) = {
        let host = Arc::new(PageHost::default());
        let page = engine(&kv, &host, &Arc::new(Notifications::default()));
        let (session, token) = open_session(&page).await;
        let state = hand_over(&page, &host, &session, FLOW).await;
        (session, token, state)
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
        .request(
            "wmp.flow.action",
            &authorization_complete(&session, FLOW, &state),
        )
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
        .request(
            "wmp.flow.action",
            &authorization_complete(&session, FLOW, &state),
        )
        .await
        .expect_err("a replayed answer is refused");
    assert_eq!(
        replay.to_rpc().data.map(|data| data.get().to_owned()),
        Some(r#"{"reason":"no authorization in progress for this flow"}"#.to_owned())
    );
}

/// Row 1: the page that the redirect loads opens a new session, and its answer completes the
/// flow. The flow then belongs to the answering session.
#[tokio::test]
async fn an_authorization_answer_from_another_session_completes_the_flow() {
    let kv = Arc::new(PageKv::default());
    let (first, first_token, state) = {
        let host = Arc::new(PageHost::default());
        let page = engine(&kv, &host, &Arc::new(Notifications::default()));
        let (session, token) = open_session(&page).await;
        let state = hand_over(&page, &host, &session, FLOW).await;
        (session, token, state)
    };

    let sink = Arc::new(Notifications::default());
    let page = engine(&kv, &Arc::new(PageHost::default()), &sink);
    let (second, _) = open_session(&page).await;
    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, &state),
        )
        .await
        .expect("the answer from the new session completes the flow");
    assert_eq!(answer["status"], json!("completed"));
    let completions = sink.completions();
    assert_eq!(completions.len(), 1, "one completion: {completions:?}");
    assert_eq!(
        completions[0]["credentials"][0]["credential"],
        json!("credential-resumed")
    );

    // The answering session holds the flow, and the first session holds none.
    let replay = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, &state),
        )
        .await
        .expect_err("the spent flow refuses a replay");
    assert_eq!(
        refusal(&replay),
        (
            wmp_core::error::ERR_FLOW_ERROR,
            Some(r#"{"reason":"no authorization in progress for this flow"}"#.to_owned())
        )
    );
    page.request(
        "wmp.session.resume",
        &json!({"wmp": {"version": "0.1"}, "session_id": first, "resumption_token": first_token}),
    )
    .await
    .expect("the first session resumes");
    let left = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&first, FLOW, &state),
        )
        .await
        .expect_err("the first session no longer holds the flow");
    assert_eq!(refusal(&left), flow_not_found(FLOW));
}

/// Row 2: another session's answer moves no flow whose stash waits for another state. An unknown
/// state and a spent one are each refused as a flow the answering session does not hold. The
/// spent state is the grant of a flow that completed before the waiting flow started.
#[tokio::test]
async fn another_sessions_answer_with_an_unknown_or_spent_state_is_refused() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let sink = Arc::new(Notifications::default());
    let page = engine(&kv, &host, &sink);
    let (first, _) = open_session(&page).await;
    let spent = hand_over(&page, &host, &first, FLOW).await;
    let completed = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&first, FLOW, &spent),
        )
        .await
        .expect("the first grant completes");
    assert_eq!(completed["status"], json!("completed"));
    let current = hand_over(&page, &host, &first, FLOW_2).await;
    assert_ne!(spent, current, "each grant mints its own state");

    let (second, _) = open_session(&page).await;
    for state in ["a-state-no-grant-carries", spent.as_str()] {
        let refused = page
            .request(
                "wmp.flow.action",
                &authorization_complete(&second, FLOW_2, state),
            )
            .await
            .expect_err("the answer reaches no flow");
        assert_eq!(
            refusal(&refused),
            flow_not_found(FLOW_2),
            "the state {state}"
        );
    }

    // The refused answers left the flow waiting in its own session.
    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&first, FLOW_2, &current),
        )
        .await
        .expect("the flow's own session completes it");
    assert_eq!(answer["status"], json!("completed"));
}

/// The flow runtime over the page's ports, with the OpenID4VCI family. The page's dispatcher
/// gives each session the one local owner, so a test of two owners calls the runtime itself.
fn runtime(kv: &Arc<PageKv>, host: &Arc<PageHost>) -> engine_core::runtime::FlowRuntime {
    let store = Arc::new(wmp_core::session::MemorySessionStore::new());
    let service = wmp_core::sessionservice::SessionService::new(
        wmp_core::sessionservice::SessionServiceConfig {
            store: Some(store.clone()),
            entropy: Some(Arc::new(|bytes: &mut [u8]| {
                engine_ports::Rng::fill(&PageRng, bytes)
            })),
            ..wmp_core::sessionservice::SessionServiceConfig::default()
        },
    )
    .expect("the session service builds");
    let handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(service),
        Arc::new(|| NOW),
    ));
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .build();
    let runtime = engine_core::runtime::FlowRuntime::new(Arc::new(page_ports(kv, host)), peer);
    runtime
        .register(Arc::new(engine_core::oid4vci::Oid4vciFlow))
        .expect("the family registers");
    runtime
}

/// A request in the session `id` that the principal `owner` owns, with the flows capability.
fn owned_request(id: &str, owner: &str) -> wmp_core::context::RequestContext {
    wmp_core::context::RequestContext {
        session: Some(wmp_core::session::Session {
            id: id.to_owned(),
            owner: owner.to_owned(),
            capabilities: serde_json::from_value(json!({"flows": {"max_concurrent": 3}}))
                .expect("the capabilities parse"),
            ..wmp_core::session::Session::default()
        }),
        ..wmp_core::context::RequestContext::default()
    }
}

/// The typed form of [`authorization_complete`] to the flow [`FLOW`].
fn typed_answer(session: &str, state: &str) -> wmp_core::methods::FlowActionParams {
    serde_json::from_value(authorization_complete(session, FLOW, state)).expect("the answer parses")
}

/// Row 4: a session of another owner presents a waiting flow's valid `state`. It gets the answer
/// of an unknown `state`, byte for byte, so it learns nothing of the flow (RFC 9700 §2.1,
/// §4.7.1). The flow then still completes from another session of its own owner.
#[tokio::test]
async fn another_owners_answer_gets_the_unknown_state_answer() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let runtime = runtime(&kv, &host);
    let start = owned_request("ses-start", "/alice");
    runtime
        .start_flow(
            &start,
            &serde_json::from_value(code_grant_start("ses-start", FLOW)).expect("the start parses"),
        )
        .await
        .expect("the flow hands the authorization over");
    let opened = host.opened.lock().expect("opened").clone();
    assert_eq!(opened.len(), 1, "one authorization URL: {opened:?}");
    let state = state_of(&opened[0]);

    let other = owned_request("ses-other", "/mallory");
    let valid = runtime
        .handle_action(&other, &typed_answer("ses-other", &state))
        .await
        .expect_err("another owner's session reaches no flow");
    let unknown = runtime
        .handle_action(
            &other,
            &typed_answer("ses-other", "a-state-no-grant-carries"),
        )
        .await
        .expect_err("an unknown state reaches no flow");
    let wire = |err: &wmp_core::handler::HandlerError| {
        serde_json::to_string(&err.to_rpc()).expect("the error serializes")
    };
    assert_eq!(wire(&valid), wire(&unknown));

    let returned = owned_request("ses-return", "/alice");
    let answer = runtime
        .handle_action(&returned, &typed_answer("ses-return", &state))
        .await
        .expect("a session of the flow's owner completes it");
    assert_eq!(answer.status, "completed");
}

/// Row 3: a plain action that names a flow by its id reaches its own session's flows alone
/// (wmp-core §6.2).
#[tokio::test]
async fn another_sessions_plain_action_is_refused() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (first, _) = open_session(&page).await;
    hand_over(&page, &host, &first, FLOW).await;

    let (second, _) = open_session(&page).await;
    let refused = page
        .request(
            "wmp.flow.action",
            &json!({
                "wmp": {"session_id": second, "version": "0.1"},
                "flow_id": FLOW, "action": "authorization_complete",
                "params": {"code": "code-1"}
            }),
        )
        .await
        .expect_err("the other session holds no such flow");
    assert_eq!(refusal(&refused), flow_not_found(FLOW));
}

/// flow_id row 1: a second start with a live flow's `flow_id` is refused (wmp-core §6.2). The
/// waiting flow keeps its stash, and its own answer completes it.
#[tokio::test]
async fn a_start_with_a_live_flows_id_is_refused() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (session, _) = open_session(&page).await;
    let state = hand_over(&page, &host, &session, FLOW).await;

    let refused = page
        .request("wmp.flow.start", &code_grant_start(&session, FLOW))
        .await
        .expect_err("the live flow holds the id");
    assert_eq!(refusal(&refused), flow_id_in_use());

    assert_eq!(stash_state(&kv, &session, FLOW), state);
    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&session, FLOW, &state),
        )
        .await
        .expect("the waiting flow's answer completes it");
    assert_eq!(answer["status"], json!("completed"));
}

/// flow_id row 2: a start with the `flow_id` of an ended flow of the same session is refused. The
/// runtime no longer holds the flow, so the peer's registry alone refuses the start.
#[tokio::test]
async fn a_start_with_an_ended_flows_id_is_refused() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (session, _) = open_session(&page).await;
    let state = hand_over(&page, &host, &session, FLOW).await;
    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&session, FLOW, &state),
        )
        .await
        .expect("the flow completes");
    assert_eq!(answer["status"], json!("completed"));
    end_flow(&page, &kv, &session, FLOW).await;

    let refused = page
        .request("wmp.flow.start", &code_grant_start(&session, FLOW))
        .await
        .expect_err("the ended flow's id stays used");
    assert_eq!(refusal(&refused), flow_id_in_use());
}

/// flow_id row 3: a start that the family refuses creates no flow, so it returns its `flow_id`.
/// A retry with the same `flow_id` runs.
#[tokio::test]
async fn a_start_the_family_refuses_returns_its_id() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (session, _) = open_session(&page).await;
    let mut unreachable = code_grant_start(&session, FLOW);
    unreachable["params"]["credential_issuer"] = json!("https://unreachable.example");
    let refused = page
        .request("wmp.flow.start", &unreachable)
        .await
        .expect_err("the family refuses an issuer it cannot fetch");
    // The family ran: its refusal names the issuer it failed to fetch.
    let (code, data) = refusal(&refused);
    assert_eq!(code, wmp_core::error::ERR_FLOW_ERROR);
    assert!(
        data.as_deref()
            .is_some_and(|data| data.contains("https://unreachable.example/")),
        "the family's refusal: {data:?}"
    );

    hand_over(&page, &host, &session, FLOW).await;
}

/// flow_id row 4: a `flow_id` is scoped to its session. Another session's start with the id of a
/// live flow runs.
#[tokio::test]
async fn the_same_flow_id_runs_in_another_session() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (first, _) = open_session(&page).await;
    hand_over(&page, &host, &first, FLOW).await;

    let (second, _) = open_session(&page).await;
    hand_over(&page, &host, &second, FLOW).await;
}

/// Move row 1: an answer that moves its flow into another session gives the flow's `flow_id` to
/// that session (wmp-core §6.2). The answer completes the moved flow. After the flow ends, a start
/// in that session with the id is refused.
#[tokio::test]
async fn a_moved_flows_id_is_used_in_the_answering_session() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (first, _) = open_session(&page).await;
    let state = hand_over(&page, &host, &first, FLOW).await;
    let (second, _) = open_session(&page).await;
    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, &state),
        )
        .await
        .expect("the answer moves the flow and completes it");
    assert_eq!(answer["status"], json!("completed"));
    end_flow(&page, &kv, &second, FLOW).await;

    let refused = page
        .request("wmp.flow.start", &code_grant_start(&second, FLOW))
        .await
        .expect_err("the moved flow's id is used in the answering session");
    assert_eq!(refusal(&refused), flow_id_in_use());
}

/// Move row 2: an answer moves no flow into a session that already used the flow's `flow_id`, even
/// after that session's own flow ended. The answer gets the unknown-`state` answer, and the flow
/// then completes from its own session.
#[tokio::test]
async fn a_move_into_a_session_that_used_the_id_is_refused() {
    let kv = Arc::new(PageKv::default());
    let host = Arc::new(PageHost::default());
    let page = engine(&kv, &host, &Arc::new(Notifications::default()));
    let (first, _) = open_session(&page).await;
    let state = hand_over(&page, &host, &first, FLOW).await;
    let (second, _) = open_session(&page).await;
    let own = hand_over(&page, &host, &second, FLOW).await;
    let ended = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, &own),
        )
        .await
        .expect("the second session's own flow completes");
    assert_eq!(ended["status"], json!("completed"));
    end_flow(&page, &kv, &second, FLOW).await;

    let unknown = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, "a-state-no-grant-carries"),
        )
        .await
        .expect_err("an unknown state reaches no flow");
    let refused = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&second, FLOW, &state),
        )
        .await
        .expect_err("the second session used the flow's id");
    assert_eq!(refusal(&refused), refusal(&unknown));

    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&first, FLOW, &state),
        )
        .await
        .expect("the flow completes from its own session");
    assert_eq!(answer["status"], json!("completed"));
}

/// Reload row: a fresh engine over the same `kv` refuses a start with a waiting flow's `flow_id`.
/// The new peer's registry does not know the id, and the runtime holds the flow in the KV
/// registry. The waiting flow then completes.
#[tokio::test]
async fn a_reloaded_engine_refuses_a_start_with_a_waiting_flows_id() {
    let kv = Arc::new(PageKv::default());
    let (session, token, state) = {
        let host = Arc::new(PageHost::default());
        let page = engine(&kv, &host, &Arc::new(Notifications::default()));
        let (session, token) = open_session(&page).await;
        let state = hand_over(&page, &host, &session, FLOW).await;
        (session, token, state)
    };

    let page = engine(
        &kv,
        &Arc::new(PageHost::default()),
        &Arc::new(Notifications::default()),
    );
    page.request(
        "wmp.session.resume",
        &json!({"wmp": {"version": "0.1"}, "session_id": session, "resumption_token": token}),
    )
    .await
    .expect("the session resumes from the page's kv");
    let refused = page
        .request("wmp.flow.start", &code_grant_start(&session, FLOW))
        .await
        .expect_err("the waiting flow holds the id");
    assert_eq!(refusal(&refused), flow_id_in_use());

    let answer = page
        .request(
            "wmp.flow.action",
            &authorization_complete(&session, FLOW, &state),
        )
        .await
        .expect("the waiting flow completes");
    assert_eq!(answer["status"], json!("completed"));
}
