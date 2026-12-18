//! The presentation core's path through the SDK's own surface: `create_engine_with_presentation`
//! over the callback interfaces a Kotlin or Swift app implements, a WMP session, and a
//! presentation by reference that posts its answer to the Verifier's Response URI.
//!
//! The oracle is the specification: the Request Object arrives as
//! `application/oauth-authz-req+jwt` (RFC 9101 §5.2.3), and the wallet answers with one POST of
//! `vp_token` and `state` to the `response_uri` (OpenID4VP 1.0 §8.2).

use std::sync::{Arc, Mutex};

use engine_adapter_sdk::engine::{
    create_engine, create_engine_with_presentation, EngineConfig, WmpEngine,
};
use engine_adapter_sdk::interaction::{
    AuthenticationEvidence, AuthenticationFactor, AuthenticationRequirement,
    AuthenticationStrength, ErrorAction, ErrorRecipient, HeldError, KeyHolder,
};
use engine_adapter_sdk::matcher::{
    InstanceStatus, LiveInstance, LiveWallet, WalletMatcher, WalletReading,
};
use engine_adapter_sdk::registration::StoredCredential;
use engine_adapter_sdk::review::{ReviewChoice, ReviewScreen};
use engine_adapter_sdk::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, CredentialSelectionParams,
    CredentialSelectionResult, DpopProofParams, DpopProofResult, EntitlementDecision,
    EntitlementRequest, EvaluationRequest, EvaluationResponse, HeaderPair, Host, HttpClient,
    HttpRequest, HttpResponse, MatchParams, MatchResult, Pdp, PresentationHost, ResolveRequest,
    ResolveResponse, SdkError, SignParams, SignResult, SigningKeyParams, SigningKeyResult,
    VpParams, VpResult,
};
use serde_json::{json, Value};
use siros_openid4vp::host::RequestDecryption as _;
use siros_openid4vp::json::Node;
use siros_testkit::jose::{compact_jws, VERIFIER_SECRET};
use siros_testkit::render::Language;
use siros_testkit::x509::{certificate, header, point, x5c, Leaf};

/// The test Verifier: its DNS name, its Client Identifier (B.3.6), its endpoints and `state`.
const DNS: &str = "client.example.org";
const SAN: &str = "x509_san_dns:client.example.org";
const REQUEST_URI: &str = "https://client.example.org/request/1";
const RESPONSE_URI: &str = "https://client.example.org/post";
const STATE: &str = "eyJhb-6-sVA";
const NONCE: &str = "n-0S6_WzA2Mj";

/// The app's HTTP: the Verifier's two endpoints, each request kept.
struct VerifierHttp {
    object: String,
    sent: Arc<Mutex<Vec<HttpRequest>>>,
}

#[async_trait::async_trait]
impl HttpClient for VerifierHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, SdkError> {
        self.sent.lock().expect("sent").push(request.clone());
        let (media, body) = match request.url.as_str() {
            REQUEST_URI => ("application/oauth-authz-req+jwt", self.object.clone()),
            RESPONSE_URI => ("application/json", "{}".to_owned()),
            other => return Err(SdkError::Transport(format!("no endpoint {other}"))),
        };
        Ok(HttpResponse {
            status: 200,
            body: body.into_bytes(),
            headers: vec![HeaderPair {
                name: "Content-Type".to_owned(),
                value: media.to_owned(),
            }],
        })
    }
}

/// The app's wallet host: the core path asks it to sign alone.
struct AppHost;

#[async_trait::async_trait]
impl Host for AppHost {
    /// The Key Binding JWT's signature: 64 bytes, which the scripted Verifier does not check.
    /// The test wallet's keystore: the stand-in issuers bind each credential to the test holder
    /// key of its algorithm, and the engine checks the signature under it.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, SdkError> {
        Ok(SignResult {
            signature: siros_testkit::holder::sign(&params.algorithm, &params.to_sign)
                .map_err(|e| SdkError::Cannot(e.to_string()))?,
        })
    }

    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, SdkError> {
        Err(SdkError::Cannot("the core path asks no match".to_owned()))
    }

    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, SdkError> {
        Err(SdkError::Cannot("the core path asks no VP".to_owned()))
    }

    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, SdkError> {
        Err(SdkError::Cannot("no DPoP".to_owned()))
    }

    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, SdkError> {
        Err(SdkError::Cannot(
            "the core path asks the core consent".to_owned(),
        ))
    }

    async fn request_tx_code(&self, _flow_id: String) -> Result<String, SdkError> {
        Err(SdkError::Cannot("no issuance".to_owned()))
    }

    async fn open_authorization(&self, _flow_id: String, _url: String) -> Result<(), SdkError> {
        Ok(())
    }

    async fn request_signing_key(
        &self,
        _params: SigningKeyParams,
    ) -> Result<SigningKeyResult, SdkError> {
        Err(SdkError::Cannot("no issuance".to_owned()))
    }

    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, SdkError> {
        Err(SdkError::Cannot("no issuance".to_owned()))
    }

    async fn request_credential_selection(
        &self,
        _params: CredentialSelectionParams,
    ) -> Result<CredentialSelectionResult, SdkError> {
        Err(SdkError::Cannot("no issuance".to_owned()))
    }

    fn progress(&self, _flow_id: String, _step: String, _detail: Option<String>) {}
}

/// The app's presentation host: its wallet, its End-User's consent to the default plan, a PIN
/// and a device key. The user dismisses held errors.
struct AppPresentation {
    wallet: Arc<WalletMatcher>,
    /// The End-User declines the consent.
    declines: bool,
}

#[async_trait::async_trait]
impl PresentationHost for AppPresentation {
    async fn request_wallet(&self, _flow_id: String) -> Result<WalletReading, SdkError> {
        Ok(WalletReading {
            matcher: self.wallet.clone(),
            current: live(),
        })
    }

    /// The ids the default plan preselects: each slot's `selected` options; the End-User's
    /// decline when the host declines.
    async fn review(&self, screen: ReviewScreen) -> Result<ReviewChoice, SdkError> {
        if self.declines {
            return Err(SdkError::Declined);
        }
        Ok(ReviewChoice {
            plan: 0,
            slots: screen.plans[0]
                .slots
                .iter()
                .map(|slot| slot.selected.clone())
                .collect(),
        })
    }

    async fn authenticate(
        &self,
        requirement: AuthenticationRequirement,
    ) -> Result<AuthenticationEvidence, SdkError> {
        assert!(matches!(
            requirement.strength,
            AuthenticationStrength::Presence
        ));
        let completed_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        Ok(AuthenticationEvidence {
            completed_at,
            factor: AuthenticationFactor::Pin { digits: Some(6) },
            additional_factors: vec![AuthenticationFactor::Possession {
                holder: KeyHolder::LocalNativeWscd,
            }],
        })
    }

    async fn on_held_error(&self, error: HeldError) -> Result<ErrorAction, SdkError> {
        assert_eq!(error.flow_id, "flow-vp-1");
        assert_eq!(error.error, "access_denied");
        assert!(matches!(error.recipient, ErrorRecipient::Verifier { host } if host == DNS));
        Ok(ErrorAction::Dismiss)
    }
}

/// The app's trust stack: it trusts every subject.
struct TrustingPdp;

#[async_trait::async_trait]
impl Pdp for TrustingPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, SdkError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: None,
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, SdkError> {
        Err(SdkError::Cannot("no resolution".to_owned()))
    }

    async fn evaluate_entitlement(
        &self,
        _request: EntitlementRequest,
    ) -> Result<EntitlementDecision, SdkError> {
        Err(SdkError::Cannot("no issuance".to_owned()))
    }
}

/// The wallet's PID, an SD-JWT VC bound to an ES256 key, as the app registers it, and the test
/// app's English wording.
fn wallet() -> Arc<WalletMatcher> {
    let view = Node::parse(r#"{"type": "urn:eudi:pid:1", "metadata": {}, "values": {"given_name": "Erika", "birthdate": "1990-01-01"}, "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}"#).unwrap();
    let matcher = WalletMatcher::new();
    let pid = StoredCredential {
        id: "pid".into(),
        format: "dc+sd-jwt".into(),
        data: siros_testkit::sd_jwt_issuer::issue(&view).unwrap(),
        key_id: Some("key".into()),
        type_metadata: None,
        extends: vec![],
        issuer_display: None,
        configuration: None,
        response: None,
    };
    matcher.register(vec![pid], vec![], vec![]).unwrap();
    matcher
}

fn live() -> LiveWallet {
    LiveWallet {
        instances: vec![LiveInstance {
            id: "pid".into(),
            status: InstanceStatus::Signature {
                key_id: "key".into(),
                algorithm: "ES256".into(),
            },
        }],
        sources: Language::English
            .sources()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        ..LiveWallet::default()
    }
}

/// A signed request by reference for one PID claim, with plain `direct_post`.
fn request_object(claim: &str) -> String {
    let leaf = certificate(&Leaf {
        subject: DNS,
        point: point(VERIFIER_SECRET.octets()).expect("a point"),
        dns: &[DNS],
        uris: &[],
    })
    .expect("the root signs");
    let drawn = siros_testkit::TestRequestDecryption
        .ephemeral_key()
        .expect("a key");
    let mut key: Value = serde_json::from_str(
        &siros_openid4vp::json::Node::Object(drawn.public().object().clone())
            .json_compact()
            .to_string(),
    )
    .expect("JSON");
    key["kid"] = json!("1");
    key["alg"] = json!("ECDH-ES");
    key["use"] = json!("enc");
    let payload = json!({
        "client_id": SAN,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "nonce": NONCE,
        "response_uri": RESPONSE_URI,
        "state": STATE,
        "client_metadata": {"jwks": {"keys": [key]}},
        "dcql_query": {"credentials": [{"id": "pid", "format": "dc+sd-jwt",
            "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": [claim]}]}]},
    });
    compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf).expect("the chain")),
        &payload.to_string(),
    )
    .expect("signs")
}

/// One JSON-RPC request over the transport, answered as a JSON value.
fn rpc(engine: &WmpEngine, id: &str, method: &str, params: Value) -> Value {
    let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let answer = engine
        .send(serde_json::to_vec(&message).expect("the message serializes"))
        .expect("the engine answers")
        .expect("a request answers a reply");
    serde_json::from_slice(&answer).expect("the answer is JSON-RPC")
}

/// One successful request's result.
fn request(engine: &WmpEngine, id: &str, method: &str, params: Value) -> Value {
    let answer = rpc(engine, id, method, params);
    if let Some(error) = answer.get("error") {
        panic!("the engine refused {method}: {error}");
    }
    answer["result"].clone()
}

/// A session without a PresentationHost can issue credentials. OpenID4VP requires
/// a registered wallet before even fetching a one-use Request Object (design §10.4).
#[test]
fn an_engine_without_a_wallet_refuses_before_contacting_the_verifier() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(VerifierHttp {
            object: request_object("given_name"),
            sent: Arc::clone(&sent),
        }),
        Box::new(AppHost),
        Some(Box::new(TrustingPdp)),
        None,
    )
    .expect("the engine");
    let session = request(
        &engine,
        "1",
        "wmp.session.create",
        json!({
            "wmp":{"version":"0.1"},
            "capabilities_offered":{"flows":{"max_concurrent":16}},
            "security":{"mode":"tls"}
        }),
    );
    let response = rpc(
        &engine,
        "2",
        "wmp.flow.start",
        json!({
            "wmp":{"version":"0.1","session_id":session["wmp"]["session_id"]},
            "flow_id":"requires-wallet",
            "flow_type":"oid4vp",
            "params":link()
        }),
    );
    assert_eq!(response["error"]["code"], -31006, "{response}");
    assert_eq!(
        response["error"]["data"]["reason"],
        "request_wallet unavailable"
    );
    assert!(sent.lock().expect("sent").is_empty());
}

/// What a presentation left: its completion, and the app's requests.
struct Presented {
    completion: Value,
    sent: Vec<HttpRequest>,
}

/// The presentation the flow start's `params` carry, on an engine over the app's callbacks.
fn app_engine(
    claim: &str,
    declines: bool,
    wallet: Arc<WalletMatcher>,
    sent: &Arc<Mutex<Vec<HttpRequest>>>,
) -> Arc<WmpEngine> {
    create_engine_with_presentation(
        EngineConfig::default(),
        Box::new(VerifierHttp {
            object: request_object(claim),
            sent: Arc::clone(sent),
        }),
        Box::new(AppHost),
        Some(Box::new(TrustingPdp)),
        Box::new(AppPresentation { wallet, declines }),
        None,
    )
    .expect("the engine")
}

#[test]
fn the_same_registration_answers_standalone_search_and_direct_presentation() {
    use engine_adapter_sdk::local::{Delivery, PresentationOutcome, PresentationRequest};
    let sent = Arc::new(Mutex::new(Vec::new()));
    let matcher = wallet();
    let query = json!({"credentials":[{"id":"id","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["given_name"]}]}]}).to_string();
    let search = matcher.match_dcql(query.clone(), live()).unwrap();
    assert_eq!(search.candidates[0].ids, ["pid"]);
    let engine = app_engine("given_name", false, matcher.clone(), &sent);
    let account = engine.wallet("alice".into()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let presented = runtime
        .block_on(account.present(PresentationRequest::Uri { uri: link() }))
        .unwrap();
    assert!(
        matches!(presented, PresentationOutcome::Presented {credential_ids, delivery:Delivery::Posted} if credential_ids==["pid"])
    );
    assert_eq!(posted(&sent.lock().unwrap()).len(), 1);
    assert!(matcher.remove("pid".into()));
    assert!(!matcher.match_dcql(query, live()).unwrap().satisfiable);
}

fn present(params: Value, claim: &str, declines: bool) -> Presented {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let engine = app_engine(claim, declines, wallet(), &sent);
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        json!({
            "wmp": {"version": "0.1"},
            "capabilities_offered": {"flows": {"max_concurrent": 16}},
            "security": {"mode": "tls"},
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    request(
        &engine,
        "2",
        "wmp.flow.start",
        json!({
            "wmp": {"version": "0.1", "session_id": session_id},
            "flow_id": "flow-vp-1",
            "flow_type": "oid4vp",
            "params": params,
        }),
    );
    let completions: Vec<Value> = engine
        .take_notifications()
        .into_iter()
        .map(|raw| serde_json::from_slice::<Value>(&raw).expect("JSON-RPC"))
        .filter(|message| message["method"] == "wmp.flow.complete")
        .map(|message| message["params"]["result"].clone())
        .collect();
    let [completion] = completions.as_slice() else {
        panic!("one completion, got {completions:?}")
    };
    // Completion and cancellation both release the foreign HTTP callback.
    drop(engine);
    let sent = Arc::try_unwrap(sent)
        .expect("HTTP client released")
        .into_inner()
        .expect("sent");
    Presented {
        completion: completion.clone(),
        sent,
    }
}

/// The posts to the Response URI, each as its form's members.
fn posted(sent: &[HttpRequest]) -> Vec<Vec<(String, String)>> {
    sent.iter()
        .filter(|request| request.method == "POST" && request.url == RESPONSE_URI)
        .map(|request| serde_urlencoded::from_bytes(&request.body).expect("a form"))
        .collect()
}

/// The link of the test Verifier's request by reference.
fn link() -> String {
    format!(
        "openid4vp://?client_id={}&request_uri={}",
        SAN.replace(':', "%3A"),
        REQUEST_URI.replace(':', "%3A").replace('/', "%2F")
    )
}

/// Catches an app's `Content-Type` lost at the SDK's boundary: the core path then reads no
/// Request Object (RFC 9101 §5.2.3) and the presentation by reference never reaches the Verifier.
/// Each start an app sends presents: the link, and its query members as an object, the form the
/// SDKs' `startPresentation` sends.
#[test]
fn a_request_by_reference_presents_on_the_core_path_through_the_sdk() {
    let starts = [
        ("the link", json!(link())),
        (
            "the link's members",
            json!({"client_id": SAN, "request_uri": REQUEST_URI}),
        ),
    ];
    for (start, params) in starts {
        let presented = present(params, "given_name", false);
        assert_eq!(
            presented.completion["presented"],
            json!(true),
            "{start}: the core path presents: {}",
            presented.completion
        );
        let posts = posted(&presented.sent);
        let [form] = posts.as_slice() else {
            panic!("{start}: §8.2: one POST to the Response URI, got {posts:?}")
        };
        let mut names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["state", "vp_token"],
            "{start}: §8.2: vp_token and state"
        );
        assert!(
            form.contains(&("state".to_owned(), STATE.to_owned())),
            "{start}: §5.2: state as received"
        );
    }
}

/// OpenID4VP §15.9.2. Dismissing a held refusal through the native callback discloses
/// nothing about the missing claim to the verifier.
#[test]
fn dismissing_a_held_error_keeps_it_in_the_wallet() {
    let presented = present(json!(link()), "family_name", false);
    assert_eq!(presented.completion["dismissed"], true);
    assert!(posted(&presented.sent).is_empty());
}

/// Catches an app's decline lost on the way to the Verifier: the End-User's decline at the
/// consent is `access_denied`, posted once to the Response URI (OpenID4VP 1.0 §8.5, §8.2), and
/// the flow completes as declined.
#[test]
fn a_declined_consent_answers_the_verifier_access_denied() {
    let presented = present(json!(link()), "given_name", true);
    assert_eq!(
        presented.completion["declined"],
        json!(true),
        "{}",
        presented.completion
    );
    let posts = posted(&presented.sent);
    let [form] = posts.as_slice() else {
        panic!("§8.2: one POST to the Response URI, got {posts:?}")
    };
    let mut form = form.clone();
    form.sort_unstable();
    assert_eq!(
        form,
        [
            ("error".to_owned(), "access_denied".to_owned()),
            ("state".to_owned(), STATE.to_owned()),
        ],
        "§8.5: access_denied with the request's state"
    );
}
