//! A presentation on the core path through the dispatcher, on the host target. The dispatcher
//! receives no transport here, as the page gives it none without `onNotification`.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_adapter_wasm::dispatch::{Dispatcher, PageClock};
use engine_conformance::world::{FixedClock, MemoryKv, NoTelemetry, ScriptedPdp, SeededRng};
use engine_ports::{
    Act, ActParams, ActResult, AuthenticationFactor, AuthenticationParams, AuthenticationResult,
    ConsentParams, ConsentResult, CoreConsentParams, CoreConsentResult, Host, HostError,
    HttpClient, HttpError, HttpRequest, HttpResponse, KeyHolder, KnowledgeMethod, MatchParams,
    MatchResult, RegisteredCredential, RegisteredDocument, SignParams, SignResult, WalletParams,
    WalletResult, Wording,
};
use serde_json::json;
use siros_testkit::fixtures::Held;
use siros_testkit::render::Language;

/// The clock: seconds since the Unix epoch.
const NOW: i64 = 1_785_000_000;
/// The Verifier's Response URI, the original part of its `redirect_uri` Client Identifier.
const RESPONSE_URI: &str = "https://client.example.org/post";

/// The Verifier's endpoint: each POST to the Response URI is kept and answered `{}`.
#[derive(Default)]
struct Verifier {
    posts: Mutex<usize>,
}

#[async_trait::async_trait]
impl HttpClient for Verifier {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        if request.method != "POST" || request.url != RESPONSE_URI {
            return Err(HttpError::Transport(format!(
                "no such endpoint: {} {}",
                request.method, request.url
            )));
        }
        *self.posts.lock().expect("the posts") += 1;
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: b"{}".to_vec(),
        })
    }
}

/// The wallet: one PID, the test app's English wording, and an End-User who consents to the
/// preselected options and unlocks with a PIN.
struct Wallet {
    pid: Held,
}

#[async_trait::async_trait]
impl Host for Wallet {
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        siros_testkit::holder::sign(&params.algorithm, &params.to_sign)
            .map(|signature| SignResult { signature })
            .map_err(|err| HostError::Cannot(err.to_string()))
    }

    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Err(HostError::Cannot("the core path asks no match".to_owned()))
    }

    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Err(HostError::Cannot(
            "the core path asks no consent".to_owned(),
        ))
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("a presentation asks no code".to_owned()))
    }

    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Err(HostError::Cannot("direct_post opens nothing".to_owned()))
    }

    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}

    async fn request_wallet(&self, _params: WalletParams) -> Result<WalletResult, HostError> {
        Ok(WalletResult {
            credentials: vec![RegisteredCredential {
                id: self.pid.id.clone(),
                format: self.pid.format.clone(),
                view: self.pid.view.clone(),
                documents: self
                    .pid
                    .documents
                    .iter()
                    .map(|(key, content)| RegisteredDocument {
                        key: key.clone(),
                        content: URL_SAFE_NO_PAD.encode(content),
                    })
                    .collect(),
                bound: true,
                authorities: Vec::new(),
                usable: true,
            }],
            wording: Wording {
                locales: vec!["en".to_owned()],
                sources: Language::English
                    .sources()
                    .iter()
                    .map(|source| (*source).to_owned())
                    .collect(),
            },
            paso: None,
            issuer_trust_store: None,
        })
    }

    /// The first plan's preselected options.
    async fn request_core_consent(
        &self,
        params: CoreConsentParams,
    ) -> Result<CoreConsentResult, HostError> {
        let slots = params.consents["plans"][0]["slots"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let ids = slots
            .iter()
            .flat_map(|slot| {
                slot["selected"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|index| {
                        let index = usize::try_from(index.as_u64()?).ok()?;
                        slot["options"][index]["id"].as_str().map(str::to_owned)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(CoreConsentResult { ids })
    }

    async fn request_authentication(
        &self,
        _params: AuthenticationParams,
    ) -> Result<AuthenticationResult, HostError> {
        Ok(AuthenticationResult {
            completed_at: u64::try_from(NOW - 5).expect("seconds"),
            factors: vec![
                AuthenticationFactor::Knowledge {
                    method: KnowledgeMethod::Pin,
                    length: std::num::NonZeroU32::new(6),
                },
                AuthenticationFactor::Possession {
                    holder: KeyHolder::LocalNativeWscd,
                },
            ],
        })
    }

    async fn request_act(&self, _params: ActParams) -> Result<ActResult, HostError> {
        Ok(ActResult { act: Act::Dismiss })
    }
}

/// Catches a dispatcher whose peer has no transport when the page gives no `onNotification`.
/// The core path awaits each notification it sends, so its first one failed the flow with
/// `-32603`. The config's contract (engine-adapter-wasm's `WasmEngine`) drops the notifications.
#[tokio::test]
async fn a_core_path_presentation_without_notifications_completes() {
    let pid = Held::new(
        "pid",
        "dc+sd-jwt",
        r#"{"type": "urn:eudi:pid:1", "metadata": {}, "values": {"given_name": "Erika"}, "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}"#,
    )
    .with_issued()
    .expect("the issued SD-JWT");
    let verifier = Arc::new(Verifier::default());
    let dispatcher = Dispatcher::new(
        Arc::new(engine_core::Ports {
            http: verifier.clone(),
            clock: Arc::new(FixedClock::new(NOW)),
            rng: Arc::new(SeededRng::new(0x5eed)),
            host: Arc::new(Wallet { pid }),
            pdp: Arc::new(
                ScriptedPdp::new(&json!({"pdp": {"trusted": true}})).expect("the trusting PDP"),
            ),
            kv: Arc::new(MemoryKv::new()),
            telemetry: Arc::new(NoTelemetry),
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
        PageClock::new(|| Ok(NOW)),
        Arc::new(|bytes: &mut [u8]| {
            bytes.fill(7);
            true
        }),
        None,
    )
    .expect("the dispatcher builds");

    let session = dispatcher
        .request(
            "wmp.session.create",
            &json!({
                "wmp": {"version": "0.1", "sender": "wasm-test"},
                "capabilities_offered": {"flows": {"max_concurrent": 4}},
                "security": {"mode": "tls"}
            }),
        )
        .await
        .expect("the session creates");
    // OpenID4VP 1.0 §5.9.3: a `redirect_uri` request by value, answered at the Client
    // Identifier's original part under `direct_post`.
    let query = json!({"credentials": [{"id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": ["given_name"]}]}]});
    let start = dispatcher
        .request(
            "wmp.flow.start",
            &json!({
                "wmp": {"version": "0.1", "session_id": session["wmp"]["session_id"]},
                "flow_id": "flow-core-1",
                "flow_type": "oid4vp",
                "params": {
                    "client_id": format!("redirect_uri:{RESPONSE_URI}"),
                    "response_type": "vp_token",
                    "response_mode": "direct_post",
                    "nonce": "n-0S6_WzA2Mj",
                    "state": "eyJhb-6-sVA",
                    "dcql_query": query.to_string(),
                }
            }),
        )
        .await;
    assert!(start.is_ok(), "{:?}", start.map_err(|err| err.to_rpc()));
    assert_eq!(*verifier.posts.lock().expect("the posts"), 1);
}
