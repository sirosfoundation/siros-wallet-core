//! The in-process engine, end to end through the SDK's own surface (the
//! gap-F2 proof): `create_engine` over scripted callback
//! implementations — the same interfaces a Kotlin or Swift app
//! implements — then the WMP session create, an OID4VCI
//! pre-authorized issuance flow, the engine's asks answered through
//! the `Host` bridge, the fetches through the `HttpClient` bridge, the
//! trust through the `Pdp` bridge, and the completion read from the
//! notification channel the transport polls.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_adapter_sdk::engine::{create_engine, EngineConfig, WmpEngine};
use engine_adapter_sdk::receipt::{
    AuxiliaryEntry, AuxiliaryLocation, AuxiliaryStep, AuxiliaryValue, IssuanceReceipt,
    IssuanceSubject, KeyAttestationRequest,
};
use engine_adapter_sdk::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, CredentialSelectionParams,
    CredentialSelectionResult, EntitlementDecision, EntitlementRequest, EvaluationRequest,
    EvaluationResponse, Host, HttpClient, IssuanceHost, MatchParams, MatchResult, Pdp,
    ResolveRequest, ResolveResponse, SdkError, SignParams, SignResult, SigningKeyParams,
    SigningKeyResult, VpParams, VpResult,
};
use std::sync::{Arc, Mutex};

/// The issuer's one credential configuration.
const DEGREE: &str = r#"{"format": "dc+sd-jwt", "vct": "https://vc.example/degree"}"#;

// ─── The scripted callbacks (what a Kotlin/Swift app implements) ─────────

/// The app's HTTP: the issuer's four endpoints, its configuration `configuration`, and the
/// Credential Requests it received.
struct ScriptedHttp {
    served: Mutex<Vec<String>>,
    configuration: &'static str,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ScriptedHttp {
    /// The issuer of [`DEGREE`].
    fn degree() -> Self {
        Self {
            served: Mutex::new(Vec::new()),
            configuration: DEGREE,
            requests: Arc::default(),
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for ScriptedHttp {
    async fn send(
        &self,
        request: engine_adapter_sdk::HttpRequest,
    ) -> Result<engine_adapter_sdk::HttpResponse, SdkError> {
        self.served.lock().expect("lock").push(request.url.clone());
        let metadata;
        let body = match request.url.as_str() {
            "https://issuer.example/.well-known/openid-credential-issuer" => {
                metadata = format!(
                    r#"{{
                "credential_issuer": "https://issuer.example",
                "credential_endpoint": "https://issuer.example/credential",
                "notification_endpoint": "https://issuer.example/notification",
                "authorization_servers": ["https://as.example"],
                "credential_configurations_supported": {{"UniversityDegree": {}}}
            }}"#,
                    self.configuration
                );
                metadata.as_str()
            }
            "https://as.example/.well-known/oauth-authorization-server" => {
                r#"{
                "issuer": "https://as.example",
                "token_endpoint": "https://as.example/token",
                "dpop_signing_alg_values_supported": ["ES384"],
                "client_attestation_pop_signing_alg_values_supported": ["ES256"]
            }"#
            }
            "https://as.example/token" => {
                r#"{
                "access_token": "at-issuance", "token_type": "Bearer", "expires_in": 3600,
                "c_nonce": "nonce-1"
            }"#
            }
            "https://issuer.example/credential" => {
                self.requests
                    .lock()
                    .expect("lock")
                    .push(request.body.clone());
                r#"{
                "credential": "credential-jwt-1",
                "notification_id": "nid-1"
            }"#
            }
            other => {
                return Err(SdkError::Transport(format!("no fixture for {other}")));
            }
        };
        Ok(engine_adapter_sdk::HttpResponse {
            status: 200,
            body: body.as_bytes().to_vec(),
            headers: Vec::new(),
        })
    }
}

/// The app's wallet: every ask answered as the fixture flow needs. The signing-key ask answers
/// `key`.
struct ScriptedHost {
    progress: Mutex<Vec<(String, String)>>,
    key: Result<SigningKeyResult, SdkError>,
}

impl ScriptedHost {
    /// The app that refuses the signing-key ask with `SdkException.Cannot`.
    fn new() -> Self {
        Self {
            progress: Mutex::new(Vec::new()),
            key: Err(SdkError::Cannot("no named key".to_owned())),
        }
    }
}

#[async_trait::async_trait]
impl Host for ScriptedHost {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, SdkError> {
        // The OID4VCI proof's signature: the scripted issuer accepts
        // whatever the wallet signs.
        Ok(SignResult {
            signature: vec![1, 2, 3, 4],
        })
    }

    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, SdkError> {
        Ok(MatchResult {
            selections: Vec::new(),
        })
    }

    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, SdkError> {
        Err(SdkError::Cannot(
            "no presentation in the issuance test".to_owned(),
        ))
    }

    async fn request_dpop_proof(
        &self,
        params: engine_adapter_sdk::DpopProofParams,
    ) -> Result<engine_adapter_sdk::DpopProofResult, SdkError> {
        assert_eq!(params.algorithms, ["ES384"]);
        // No client-held key: the engine's own DPoP key signs (the
        // fallback).
        Err(SdkError::Cannot("the app holds no DPoP key".to_owned()))
    }

    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, SdkError> {
        Ok(ConsentResult { consented: true })
    }

    async fn request_tx_code(&self, _flow_id: String) -> Result<String, SdkError> {
        Ok("1234".to_owned())
    }

    async fn open_authorization(&self, _flow_id: String, _url: String) -> Result<(), SdkError> {
        Ok(())
    }

    async fn request_signing_key(
        &self,
        _params: SigningKeyParams,
    ) -> Result<SigningKeyResult, SdkError> {
        self.key.clone()
    }

    async fn request_attestation(
        &self,
        params: AttestationParams,
    ) -> Result<AttestationResult, SdkError> {
        assert_eq!(params.algorithms, ["ES256"]);
        Ok(AttestationResult::default())
    }

    async fn request_credential_selection(
        &self,
        _params: CredentialSelectionParams,
    ) -> Result<CredentialSelectionResult, SdkError> {
        // The single-configuration offer auto-selects; the ask never
        // arrives.
        Err(SdkError::Cannot("no selection UI".to_owned()))
    }

    fn progress(&self, flow_id: String, step: String, _detail: Option<String>) {
        self.progress.lock().expect("lock").push((flow_id, step));
    }
}

/// The app's trust stack: the dev PDP that trusts everything and
/// evaluates no entitlement.
struct TrustingPdp;

#[async_trait::async_trait]
impl Pdp for TrustingPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, SdkError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: Some("the dev PDP trusts everything".to_owned()),
            context: None,
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, SdkError> {
        Err(SdkError::Cannot("no DID resolution".to_owned()))
    }

    async fn evaluate_entitlement(
        &self,
        _request: EntitlementRequest,
    ) -> Result<EntitlementDecision, SdkError> {
        // Not implemented: the engine treats the issuer's entitlement
        // as not evaluated and proceeds (the ARF's grace).
        Err(SdkError::NotImplemented)
    }
}

// ─── The drive ────────────────────────────────────────────────────────────

/// One JSON-RPC request over the transport, answered as a JSON value.
fn request(
    engine: &WmpEngine,
    id: &str,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let answer = engine
        .send(serde_json::to_vec(&message).expect("the message serializes"))
        .expect("the engine answers")
        .expect("a request answers a reply");
    let answer: serde_json::Value =
        serde_json::from_slice(&answer).expect("the answer is JSON-RPC");
    if let Some(error) = answer.get("error") {
        panic!("the engine refused {method}: {error}");
    }
    answer["result"].clone()
}

/// The full loop: the session, the issuance flow, the asks through the
/// bridges, the completion through the notification channel — the
/// local engine serving a wallet the way the SDKs drive it. Each row's app
/// offers no signing key, as `main`'s SDK contract lets it, and the proof
/// names no key:
/// - `main`'s fixture throws `SdkException.Cannot`;
/// - the released Kotlin SDK 0.31.0 and Swift SDK 0.23.0 answer an empty `jwk`.
#[test]
fn the_in_process_engine_serves_an_issuance_flow() {
    let rows = [
        (
            "SdkException.Cannot",
            Err(SdkError::Cannot("no named key".to_owned())),
        ),
        (
            "the released SDKs' empty jwk",
            Ok(SigningKeyResult { jwk: String::new() }),
        ),
    ];
    for (row, key) in rows {
        let requests = issue(ScriptedHost {
            key,
            ..ScriptedHost::new()
        });
        let requests = requests.lock().expect("lock");
        let [body] = requests.as_slice() else {
            panic!("{row}: one Credential Request, got {}", requests.len())
        };
        let body: serde_json::Value = serde_json::from_slice(body).expect("JSON");
        let proof = body["proofs"]["jwt"][0].as_str().expect("a jwt key proof");
        let header = proof.split('.').next().expect("a JWS header");
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("base64url"))
                .expect("JSON");
        assert!(
            header.get("kid").is_none() && header.get("jwk").is_none_or(serde_json::Value::is_null),
            "{row}: the proof names no key: {header}"
        );
    }
}

/// The issuance of the scripted issuer's one configuration to `host`'s app: the Credential
/// Requests the issuer received.
fn issue(host: ScriptedHost) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let http = ScriptedHttp::degree();
    let requests = Arc::clone(&http.requests);
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(http),
        Box::new(host),
        Some(Box::new(TrustingPdp)),
        None,
    )
    .expect("the engine");

    // The session: the app offers the capabilities the engine's
    // families gate on.
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        serde_json::json!({
            "wmp": { "version": "0.1" },
            "capabilities_offered": {
                "flows": { "max_concurrent": 16 },
                "credential_notification": {
                    "events": ["credential_accepted", "credential_failure"],
                    "context_ttl_seconds": 300,
                },
            },
            "security": { "mode": "tls" },
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    assert!(!session_id.is_empty());
    assert!(
        created["capabilities"].get("flows").is_some(),
        "the flows capability negotiated: {}",
        created["capabilities"]
    );

    // The issuance flow: the pre-authorized offer, by value.
    let started = request(
        &engine,
        "2",
        "wmp.flow.start",
        serde_json::json!({
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": "flow-issuance-1",
            "flow_type": "oid4vci",
            "params": {
                "credential_issuer": "https://issuer.example",
                "credential_configuration_ids": ["UniversityDegree"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "code-1"
                    }
                },
                "redirect_uri": "https://wallet.example/cb",
                "client_id": "client-1"
            },
        }),
    );
    assert_eq!(started["flow_id"], "flow-issuance-1");

    // The completion arrived on the notification channel: the
    // credential, and the notification members the issuer's
    // notification_id registered (#527).
    let mut completion = None;
    let drained = engine.take_notifications();
    assert!(
        !drained.is_empty(),
        "the flow's notifications arrive on the channel the transport polls"
    );
    for raw in drained {
        let message: serde_json::Value =
            serde_json::from_slice(&raw).expect("the notification is JSON-RPC");
        if message.get("method").and_then(|m| m.as_str()) == Some("wmp.flow.complete") {
            completion = Some(message["params"]["result"].clone());
        }
    }
    let completion = completion.expect("the issuance completed");
    assert_eq!(completion["credential"], "credential-jwt-1");
    assert_eq!(completion["notification_id"], "nid-1");
    assert_eq!(
        completion["notification_endpoint"],
        "https://issuer.example/notification"
    );
    requests
}

/// Catches an app's internal failure that the SDK reads as a refusal of the signing-key ask. The
/// refusal would send the proof without a key, and the failure must end the flow instead.
#[test]
fn an_internal_failure_of_the_signing_key_ask_fails_the_issuance() {
    let requests: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(ScriptedHttp {
            requests: Arc::clone(&requests),
            ..ScriptedHttp::degree()
        }),
        Box::new(ScriptedHost {
            key: Err(SdkError::Internal),
            ..ScriptedHost::new()
        }),
        Some(Box::new(TrustingPdp)),
        None,
    )
    .expect("the engine");
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        serde_json::json!({
            "wmp": { "version": "0.1" },
            "capabilities_offered": { "flows": { "max_concurrent": 16 } },
            "security": { "mode": "tls" },
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the session id");
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "2",
        "method": "wmp.flow.start",
        "params": {
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": "flow-key-failure",
            "flow_type": "oid4vci",
            "params": {
                "credential_issuer": "https://issuer.example",
                "credential_configuration_ids": ["UniversityDegree"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "code-1"
                    }
                },
                "redirect_uri": "https://wallet.example/cb",
                "client_id": "client-1"
            },
        },
    });
    let answer = engine
        .send(serde_json::to_vec(&message).expect("serializes"))
        .expect("the engine answers")
        .expect("a request answers a reply");
    let answer: serde_json::Value = serde_json::from_slice(&answer).expect("JSON-RPC");
    let reason = answer["error"]["data"]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        answer["error"]["code"] == -31006 && reason.contains("signing key"),
        "the signing-key ask ends the flow: {answer}"
    );
    assert!(
        requests.lock().expect("lock").is_empty(),
        "no Credential Request leaves"
    );
}

/// A PDP that trusts with a context that is no JSON.
struct MalformedContextPdp;

#[async_trait::async_trait]
impl Pdp for MalformedContextPdp {
    async fn evaluate(&self, _request: EvaluationRequest) -> Result<EvaluationResponse, SdkError> {
        Ok(EvaluationResponse {
            trusted: true,
            decision: None,
            context: Some("{\"verifier_ids\": [".to_owned()),
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, SdkError> {
        Err(SdkError::Cannot("no DID resolution".to_owned()))
    }

    async fn evaluate_entitlement(
        &self,
        _request: EntitlementRequest,
    ) -> Result<EntitlementDecision, SdkError> {
        Err(SdkError::Cannot("no entitlement evaluation".to_owned()))
    }
}

/// An engine without a PDP fails closed: the flow refuses at the trust
/// step, exactly as the server does — the in-process engine is not a
/// permissive mode. A PDP whose answer's context is no JSON fails the
/// evaluation the same way: its `verifier_ids` would otherwise read as
/// absent.
#[test]
fn an_engine_without_a_pdp_fails_closed() {
    let pdps: [(&str, Option<Box<dyn Pdp>>); 2] = [
        ("no PDP", None),
        (
            "a context that is no JSON",
            Some(Box::new(MalformedContextPdp)),
        ),
    ];
    for (name, pdp) in pdps {
        refuses_at_the_trust_step(name, pdp);
    }
}

/// An app's record whose JSON member does not parse fails its conversion to the engine's record,
/// where `main`'s `From` read the member as `null` or as absent.
#[test]
fn an_apps_record_whose_json_member_does_not_parse_does_not_convert() {
    const UNPARSED: &str = "{\"kty\": ";
    let configuration = engine_adapter_sdk::AvailableCredential {
        id: "Pid".to_owned(),
        display: Some(UNPARSED.to_owned()),
        format: "dc+sd-jwt".to_owned(),
        vct: String::new(),
        doc_type: None,
    };
    let failures = [
        engine_ports::SigningKeyResult::try_from(engine_adapter_sdk::SigningKeyResult {
            jwk: UNPARSED.to_owned(),
        })
        .err(),
        engine_ports::AvailableCredential::try_from(configuration.clone()).err(),
        engine_ports::CredentialSelectionParams::try_from(
            engine_adapter_sdk::CredentialSelectionParams {
                flow_id: "flow-1".to_owned(),
                credential_issuer: "https://issuer.example".into(),
                tx_code: None,
                available: vec![configuration],
            },
        )
        .err(),
        engine_ports::EvaluationResponse::try_from(EvaluationResponse {
            trusted: true,
            decision: None,
            context: Some(UNPARSED.to_owned()),
        })
        .err(),
    ];
    for (row, failure) in failures.iter().enumerate() {
        assert!(
            failure.as_ref().is_some_and(serde_json::Error::is_eof),
            "row {row}: {failure:?}"
        );
    }
}

/// The issuance on an engine over `pdp` refuses at the trust step.
fn refuses_at_the_trust_step(name: &str, pdp: Option<Box<dyn Pdp>>) {
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(ScriptedHttp::degree()),
        Box::new(ScriptedHost::new()),
        pdp,
        None,
    )
    .expect("the engine");
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        serde_json::json!({
            "wmp": { "version": "0.1" },
            "capabilities_offered": { "flows": { "max_concurrent": 16 } },
            "security": { "mode": "tls" },
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the id")
        .to_owned();

    // The refusal: the trust evaluation fails closed with no PDP.
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "2",
        "method": "wmp.flow.start",
        "params": {
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": "flow-issuance-2",
            "flow_type": "oid4vci",
            "params": {
                "credential_issuer": "https://issuer.example",
                "credential_configuration_ids": ["UniversityDegree"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "code-1"
                    }
                },
                "redirect_uri": "https://wallet.example/cb",
                "client_id": "client-1"
            },
        },
    });
    let answer = engine
        .send(serde_json::to_vec(&message).expect("serializes"))
        .expect("the engine answers")
        .expect("a request answers a reply");
    let answer: serde_json::Value = serde_json::from_slice(&answer).expect("JSON-RPC");
    let error = answer
        .get("error")
        .unwrap_or_else(|| panic!("{name}: the flow refuses, got {answer}"));
    assert_eq!(
        error["code"], -31006,
        "{name}: the trust step fails closed: {error}"
    );
}

/// The Go engine refuses an unknown `presentation.dcql_consent_check` at startup. A misspelt mode
/// fails the construction, so no engine runs a check its app did not name.
#[test]
fn a_misspelt_consent_check_fails_the_construction() {
    let engine = create_engine(
        EngineConfig {
            consent_check: "enforced".to_owned(),
            ..EngineConfig::default()
        },
        Box::new(ScriptedHttp::degree()),
        Box::new(ScriptedHost::new()),
        None,
        None,
    );
    assert!(
        matches!(&engine, Err(SdkError::Cannot(reason)) if reason.contains("enforced")),
        "{:?}",
        engine.err()
    );
}

/// The app's issuance host: the `psc` it derived, 32 bytes.
struct Commitments(Arc<Mutex<Vec<IssuanceReceipt>>>);

/// The `psc` [`Commitments`] answers.
const PSC: [u8; 32] = [0x5c; 32];

#[async_trait::async_trait]
impl IssuanceHost for Commitments {
    async fn receive_issuance(&self, receipt: IssuanceReceipt) -> Result<(), SdkError> {
        self.0.lock().unwrap().push(receipt);
        Ok(())
    }

    async fn request_key_attestation(
        &self,
        ask: KeyAttestationRequest,
    ) -> Result<String, SdkError> {
        assert_eq!(ask.nonce.as_deref(), Some("nonce-1"));
        assert_eq!(ask.algorithm, "ES256");
        assert_eq!(ask.count, 1);
        assert_eq!(ask.requirements.unwrap().key_storage, ["iso_18045_high"]);
        assert_eq!(
            ask.auxiliary_data[0].commitment.as_deref(),
            Some(&[7; 32][..])
        );
        let payload = serde_json::json!({
            "iat": 1700000000, "nonce": ask.nonce,
            "attested_keys": [{
                "kty":"EC", "crv":"P-256",
                "x":"PrFW9c4Y65Xu5lpKLRCpWs09L-0Ncls6CzjsbLphBeE",
                "y":"pwtQj6DVTT2vH87uqzLmRBhGlVVeK7Pk9iu5liBzttw"
            }],
            "auxiliary_data": [{"type":"commitment","alg":"sha-256","path":["binding"],
                                "commitment":URL_SAFE_NO_PAD.encode([7; 32])}]
        });
        Ok(format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"key-attestation+jwt"}"#),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        ))
    }

    async fn request_holder_commitment(
        &self,
        subject: IssuanceSubject,
    ) -> Result<Vec<u8>, SdkError> {
        assert_eq!(subject.credential_issuer, "https://issuer.example");
        assert_eq!(subject.credential_configuration_id, "UniversityDegree");
        assert_eq!(subject.credential_type, "https://vc.example/degree");
        Ok(PSC.to_vec())
    }

    async fn request_auxiliary_data(
        &self,
        subject: IssuanceSubject,
        entries: Vec<AuxiliaryEntry>,
    ) -> Result<Vec<Option<AuxiliaryValue>>, SdkError> {
        assert_eq!(subject.flow_id, "flow-psc");
        let commitment = &entries[0];
        assert_eq!(commitment.algorithm.as_deref(), Some("sha-256"));
        assert!(commitment.required);
        assert!(
            matches!(&commitment.location, Some(AuxiliaryLocation::Path(steps))
            if matches!(steps.as_slice(), [AuxiliaryStep::Field(name)] if name == "binding"))
        );
        let mut answers = vec![Some(AuxiliaryValue::Commitment(vec![7; 32]))];
        if let [_, optional, claim] = entries.as_slice() {
            assert_eq!(optional.parameters[0].name, "label");
            assert_eq!(claim.kind, "claim_value");
            answers.extend([None, Some(AuxiliaryValue::Text("degree".into()))]);
        }
        Ok(answers)
    }
}

fn issue_with_contributions(configuration: &'static str) -> serde_json::Value {
    let receipts = Arc::default();
    let requests: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let http = ScriptedHttp {
        served: Mutex::new(Vec::new()),
        configuration,
        requests: Arc::clone(&requests),
    };
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(http),
        Box::new(ScriptedHost::new()),
        Some(Box::new(TrustingPdp)),
        Some(Box::new(Commitments(Arc::clone(&receipts)))),
    )
    .expect("the engine");
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        serde_json::json!({
            "wmp": { "version": "0.1" },
            "capabilities_offered": { "flows": { "max_concurrent": 16 } },
            "security": { "mode": "tls" },
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the session id");
    request(
        &engine,
        "2",
        "wmp.flow.start",
        serde_json::json!({
            "wmp": { "version": "0.1", "session_id": session_id },
            "flow_id": "flow-psc",
            "flow_type": "oid4vci",
            "params": {
                "credential_issuer": "https://issuer.example",
                "proof_types": ["attestation", "jwt"],
                "credential_configuration_ids": ["UniversityDegree"],
                "grants": {
                    "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                        "pre-authorized_code": "code-1"
                    }
                },
                "redirect_uri": "https://wallet.example/cb",
                "client_id": "client-1"
            },
        }),
    );
    let received = receipts.lock().unwrap();
    let [receipt] = received.as_slice() else {
        panic!("one staged issuance");
    };
    assert_eq!(receipt.flow_id, "flow-psc");
    let [batch] = receipt.batches.as_slice() else {
        panic!("one delivered configuration");
    };
    assert_eq!(batch.credential_configuration_id, "UniversityDegree");
    assert_eq!(batch.credentials[0].data, "credential-jwt-1");
    assert!(!batch.protected.encrypted);
    let requests = requests.lock().expect("lock");
    let [body] = requests.as_slice() else {
        panic!("one Credential Request, got {}", requests.len())
    };
    serde_json::from_slice(body).expect("JSON")
}

#[test]
fn the_provider_attests_the_requested_key_and_completed_commitment() {
    let body = issue_with_contributions(
        r#"{"format": "dc+sd-jwt", "vct": "https://vc.example/degree",
        "proof_types_supported": {"attestation": {"proof_signing_alg_values_supported": ["ES256"],
            "key_attestations_required": {"key_storage": ["iso_18045_high"]}}},
        "auxiliary_data_supported": {"to_issuer": [
            {"type":"commitment","alg":"sha-256","path":["binding"],"required":true}
        ]}}"#,
    );
    assert!(body["proofs"]["attestation"][0].is_string());
}

/// The SDK binds answers to the advertised slots and encodes the commitments in the key proof.
#[test]
fn the_issuance_host_contributes_to_the_key_proof() {
    let body = issue_with_contributions(
        r#"{"format": "dc+sd-jwt", "vct": "https://vc.example/degree",
            "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
            "auxiliary_data_supported": {"to_issuer": [
                {"type":"commitment","alg":"sha-256","path":["binding"],"required":true},
                {"type":"custom","label":"custom"},
                {"type":"claim_value","path":["degree","name"]}
            ]},
            "credential_metadata": {"org.siros.holder_commitments": {"commitments": ["psc"]}}}"#,
    );
    let proof = body["proofs"]["jwt"][0]
        .as_str()
        .or_else(|| body["proof"]["jwt"].as_str())
        .expect("a jwt key proof");
    let payload = proof.split('.').nth(1).expect("a JWS payload");
    let payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON");
    assert_eq!(
        payload["org.siros.psc"],
        serde_json::json!(URL_SAFE_NO_PAD.encode(PSC)),
        "{payload}"
    );
    assert_eq!(
        payload["auxiliary_data"],
        serde_json::json!([
            {"type":"commitment","alg":"sha-256","path":["binding"],
             "commitment":URL_SAFE_NO_PAD.encode([7; 32])},
            {"type":"claim_value","path":["degree","name"],"value":"degree"}
        ])
    );
}

// ─── The session gate of a flow start ────────────────────────────────────

/// An engine over the scripted issuer, and a session of it that lives `ttl` seconds.
fn session_for(ttl: u64) -> (Arc<WmpEngine>, String) {
    let engine = create_engine(
        EngineConfig::default(),
        Box::new(ScriptedHttp::degree()),
        Box::new(ScriptedHost::new()),
        Some(Box::new(TrustingPdp)),
        None,
    )
    .expect("the engine");
    let created = request(
        &engine,
        "1",
        "wmp.session.create",
        serde_json::json!({
            "wmp": { "version": "0.1" },
            "capabilities_offered": { "flows": { "max_concurrent": 16 } },
            "security": { "mode": "tls" },
            "ttl": ttl,
        }),
    );
    let session_id = created["wmp"]["session_id"]
        .as_str()
        .expect("the session id")
        .to_owned();
    (engine, session_id)
}

/// The JSON-RPC error of a `wmp.flow.start` that names `session`.
fn refused_start(engine: &WmpEngine, session: &str) -> serde_json::Value {
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "2",
        "method": "wmp.flow.start",
        "params": {
            "wmp": { "version": "0.1", "session_id": session },
            "flow_id": "flow-gate-1",
            "flow_type": "oid4vci",
            "params": {},
        },
    });
    let answer = engine
        .send(serde_json::to_vec(&message).expect("the message serializes"))
        .expect("the engine answers")
        .expect("a request answers a reply");
    let answer: serde_json::Value =
        serde_json::from_slice(&answer).expect("the answer is JSON-RPC");
    answer["error"].clone()
}

/// Catches an in-process start that skips the peer's session gate (wmp-core's
/// `Peer::dispatch_flow_start`; core §10.3, #48). A start that names a session the engine lacks
/// answers `-31000`, the answer each SDK's session recovery keys on.
#[test]
fn a_start_that_names_a_missing_session_answers_31000() {
    let (engine, _) = session_for(3600);
    let error = refused_start(&engine, "no-such-session");
    assert_eq!(error["code"], -31000, "{error}");
}

/// Catches an in-process start that runs on an expired session (core §10.3, #48): it answers
/// `-31001`. The session's one second passes on the device's clock, so the test waits two.
#[test]
#[ignore = "waits two seconds for a one-second session to expire"]
fn a_start_on_an_expired_session_answers_31001() {
    let (engine, session) = session_for(1);
    std::thread::sleep(std::time::Duration::from_millis(2_100));
    let error = refused_start(&engine, &session);
    assert_eq!(error["code"], -31001, "{error}");
}
