//! What the flow tests share: scripted ports that record every call in one ordered log, a wallet
//! host that answers only the core's presentation asks, a trust service over siros-testkit's,
//! and the test Verifier's requests.

#![allow(dead_code, reason = "each test binary uses a part")]

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_core::runtime::FlowContext;
use engine_core::Ports;
use engine_oid4vp::{Oid4vpFlow, TrustAnswer, TrustService};
use engine_ports::{
    Act, ActParams, ActResult, AuthenticationFactor, AuthenticationParams, AuthenticationResult,
    ConsentParams, ConsentResult, CoreConsentParams, CoreConsentResult, EvaluationRequest,
    EvaluationResponse, Host, HostError, HttpClient, HttpError, HttpRequest, HttpResponse,
    KeyHolder, KnowledgeMethod, MatchParams, MatchResult, Pdp, PdpError, ProofParams, ProofResult,
    RegisteredCredential, RegisteredDocument, ResolveRequest, ResolveResponse, Rng, SeedParams,
    SeedResult, SignParams, SignResult, VpParams, VpResult, WalletParams, WalletResult, Wording,
};
use serde_json::{json, Value};
use siros_openid4vp::effects::{Decision, Evaluation};
use siros_testkit::fixtures::Held;
use siros_testkit::jose::{compact_jws, VERIFIER_SECRET};
use siros_testkit::render::Language;
use siros_testkit::x509::{certificate, header, point, x5c, Leaf};
use siros_testkit::TestTrust;
use wmp_core::methods::FlowStartParams;
use wmp_core::transport::{Transport, TransportError};

pub mod zkp;

/// The test Verifier's DNS name, its Client Identifier (B.3.6), its endpoints and `state`.
pub const DNS: &str = "client.example.org";
pub const SAN: &str = "x509_san_dns:client.example.org";
pub const REQUEST_URI: &str = "https://client.example.org/request/1";
pub const RESPONSE_URI: &str = "https://client.example.org/post";
pub const STATE: &str = "eyJhb-6-sVA";
pub const NONCE: &str = "n-0S6_WzA2Mj";
/// The clock: seconds since the Unix epoch.
pub const NOW: i64 = 1_785_000_000;

/// One ordered log of every port call: what the Verifier, the trust service and the End-User
/// see of the flow.
#[derive(Default)]
pub struct Log(Mutex<Vec<String>>);

impl Log {
    pub fn push(&self, line: String) {
        self.0.lock().expect("the log").push(line);
    }

    pub fn lines(&self) -> Vec<String> {
        self.0.lock().expect("the log").clone()
    }

    /// The POSTs to the Response URI so far: the Verifier-bound replies.
    pub fn posts(&self) -> usize {
        self.lines()
            .iter()
            .filter(|line| line.starts_with(&format!("http POST {RESPONSE_URI}")))
            .count()
    }
}

/// HTTP answered by URL; each request logged, with its body.
pub struct Http {
    pub log: Arc<Log>,
    answers: Mutex<Vec<(String, HttpResponse)>>,
    pub requests: Mutex<Vec<HttpRequest>>,
}

impl Http {
    pub fn new(log: Arc<Log>, answers: Vec<(String, HttpResponse)>) -> Self {
        Self {
            log,
            answers: Mutex::new(answers),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// The POSTs' bodies, as forms.
    pub fn posted(&self) -> Vec<Vec<(String, String)>> {
        self.requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|request| request.method == "POST" && request.url == RESPONSE_URI)
            .map(|request| serde_urlencoded::from_bytes(&request.body).expect("a form"))
            .collect()
    }
}

#[async_trait::async_trait]
impl HttpClient for Http {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.log
            .push(format!("http {} {}", request.method, request.url));
        self.requests
            .lock()
            .expect("requests")
            .push(request.clone());
        let answers = self.answers.lock().expect("answers");
        Ok(answers
            .iter()
            .find(|(url, _)| *url == request.url)
            .map(|(_, response)| response.clone())
            .unwrap_or(HttpResponse {
                status: 404,
                headers: Vec::new(),
                body: Vec::new(),
            }))
    }
}

/// A 200 with a media type.
pub fn ok(media: &str, body: impl Into<Vec<u8>>) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("Content-Type".to_owned(), media.to_owned())],
        body: body.into(),
    }
}

/// How the host's End-User acts on a held reply.
#[derive(Clone, Copy, Debug)]
pub enum Acts {
    Return,
    Dismiss,
    Unsupported,
    /// The End-User declines the act ask.
    Declined,
    /// The host cannot ask.
    Cannot,
}

/// How the host fails an ask it names.
#[derive(Clone, Copy, Debug)]
pub enum Fails {
    Declined,
    Unsupported,
}

impl Fails {
    fn error(self) -> HostError {
        match self {
            Self::Declined => HostError::Declined,
            Self::Unsupported => HostError::Unsupported,
        }
    }
}

/// A prover: a job on siros-zkp-catalogues' wire in, its answer on the wire out.
pub type Prove = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// What a host that proves `zkp_req` presentations holds: each credential's seed and device key's
/// P-256 scalar, and its prover.
pub struct Proofs {
    pub seeds: Vec<(String, [u8; 16])>,
    pub devices: Vec<(String, [u8; 32])>,
    pub prove: Prove,
}

/// The wallet host: its wallet, its End-User's answers, each ask logged with the Verifier-bound
/// POSTs counted when the ask arrives.
pub struct WalletHost {
    pub log: Arc<Log>,
    pub wallet: Option<WalletResult>,
    pub prospective: Option<WalletResult>,
    pub status_ids: Mutex<Vec<Vec<String>>>,
    pub after_status: Option<WalletResult>,
    /// What a subsequent read after the prompt sees, for a changing wallet.
    pub refreshed: Option<WalletResult>,
    pub after_sign: Option<WalletResult>,
    pub acts: Acts,
    /// The POSTs to the Response URI when each End-User ask arrived.
    pub posts_at_ask: Mutex<Vec<(String, usize)>>,
    pub opened: Mutex<Vec<String>>,
    pub receipts: Option<Mutex<Vec<engine_ports::IssuanceReceipt>>>,
    /// The consent screens of each core consent ask.
    pub consents: Mutex<Vec<Value>>,
    /// The seeds, device keys and prover of a host that proves.
    pub proofs: Option<Proofs>,
    pub proof_systems: Option<Vec<String>>,
    /// The ask the host fails, by its log name (`consent`, `authentication`), and how.
    pub fails: Option<(&'static str, Fails)>,
    /// Whether the host's keystore signs another input than the ask's.
    pub forges: bool,
    /// The keystore's signer, when a test made the holder key: the signature of an input.
    pub signs: Option<Signer>,
    /// The sign asks, in the order they arrived.
    pub signed: Mutex<Vec<SignParams>>,
}

/// A keystore's signature of an input.
pub type Signer = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

impl WalletHost {
    pub fn new(log: Arc<Log>, wallet: Option<WalletResult>, acts: Acts) -> Self {
        Self {
            log,
            wallet,
            prospective: None,
            status_ids: Mutex::default(),
            after_status: None,
            refreshed: None,
            after_sign: None,
            acts,
            posts_at_ask: Mutex::new(Vec::new()),
            opened: Mutex::new(Vec::new()),
            receipts: None,
            consents: Mutex::new(Vec::new()),
            proofs: None,
            proof_systems: None,
            fails: None,
            forges: false,
            signs: None,
            signed: Mutex::new(Vec::new()),
        }
    }

    /// The host whose keystore signs with `signs`, the key a test made.
    pub fn signing(self, signs: Signer) -> Self {
        Self {
            signs: Some(signs),
            ..self
        }
    }

    /// The host whose keystore signs another input than each ask's.
    pub fn forging(self) -> Self {
        Self {
            forges: true,
            ..self
        }
    }

    /// The host that fails the ask `kind` as `fails` says.
    pub fn failing(self, kind: &'static str, fails: Fails) -> Self {
        Self {
            fails: Some((kind, fails)),
            ..self
        }
    }

    /// How the host fails the ask `kind`, logged as the ask.
    fn failed(&self, kind: &str) -> Option<HostError> {
        self.fails
            .filter(|(failing, _)| *failing == kind)
            .map(|(_, fails)| fails.error())
    }

    /// The host that proves with `proofs`.
    pub fn proving(self, proofs: Proofs) -> Self {
        Self {
            proofs: Some(proofs),
            ..self
        }
    }

    fn ask(&self, kind: &str) {
        let posts = self.log.posts();
        self.log.push(format!("ask {kind}"));
        self.posts_at_ask
            .lock()
            .expect("asks")
            .push((kind.to_owned(), posts));
    }
}

#[async_trait::async_trait]
impl Host for WalletHost {
    fn receives_issuance(&self) -> bool {
        self.receipts.is_some()
    }

    async fn request_credential_selection(
        &self,
        params: engine_ports::CredentialSelectionParams,
    ) -> Result<engine_ports::CredentialSelectionResult, HostError> {
        self.ask("issuance");
        if let Some(error) = self.failed("issuance") {
            return Err(error);
        }
        Ok(engine_ports::CredentialSelectionResult {
            credential_configuration_id: None,
            credential_configuration_ids: params
                .available
                .into_iter()
                .map(|item| item.id)
                .collect(),
        })
    }

    async fn receive_issuance(
        &self,
        receipt: engine_ports::IssuanceReceipt,
    ) -> Result<(), HostError> {
        self.receipts
            .as_ref()
            .ok_or(HostError::Unsupported)?
            .lock()
            .expect("receipts")
            .push(receipt);
        Ok(())
    }

    /// A device key the host holds signs ES256, `r ‖ s` (RFC 7518 §3.4); every other key gives
    /// 64 bytes of 0x5a.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        self.signed
            .lock()
            .expect("the sign asks")
            .push(params.clone());
        let key_id = params.key_id.unwrap_or_default();
        self.log
            .push(format!("ask sign {key_id} {}", params.algorithm));
        if let Some(error) = self.failed("sign") {
            return Err(error);
        }
        let to_sign = if self.forges {
            b"another input than the ask's".to_vec()
        } else {
            params.to_sign
        };
        let device = self.proofs.as_ref().and_then(|proofs| {
            proofs
                .devices
                .iter()
                .find(|(id, _)| *id == key_id)
                .map(|(_, key)| key)
        });
        let signature = match (device, &self.signs) {
            (_, Some(signs)) => signs(&to_sign),
            (Some(scalar), None) => {
                use p256::ecdsa::signature::Signer as _;
                let key = p256::ecdsa::SigningKey::from_slice(scalar)
                    .map_err(|e| HostError::Cannot(e.to_string()))?;
                let signature: p256::ecdsa::Signature = key.sign(&to_sign);
                signature.to_bytes().to_vec()
            }
            // The test wallet's keystore: the stand-in issuers bind each credential to the test
            // holder key of its algorithm.
            (None, None) => siros_testkit::holder::sign(&params.algorithm, &to_sign)
                .map_err(|e| HostError::Cannot(e.to_string()))?,
        };
        Ok(SignResult { signature })
    }

    // The core must make every presentation decision, including for an incomplete host.
    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        panic!("presentation delegated to host matching")
    }

    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        panic!("presentation delegated to host consent")
    }

    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, HostError> {
        panic!("presentation delegated to a host-generated token")
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no tx code".to_owned()))
    }

    async fn open_authorization(&self, _flow_id: &str, url: &str) -> Result<(), HostError> {
        self.log.push(format!("open {url}"));
        self.opened.lock().expect("opened").push(url.to_owned());
        Ok(())
    }

    async fn status_candidates(
        &self,
        _params: WalletParams,
    ) -> Result<Option<WalletResult>, HostError> {
        if self.prospective.is_some() {
            self.log.push("status candidates".to_owned());
        }
        Ok(self.prospective.clone())
    }

    async fn refresh_status(&self, credential_ids: Vec<String>) -> Result<(), HostError> {
        self.status_ids.lock().expect("status").push(credential_ids);
        self.failed("status").map_or(Ok(()), Err)
    }

    async fn request_wallet(&self, _params: WalletParams) -> Result<WalletResult, HostError> {
        self.log.push("ask wallet".to_owned());
        if let Some(wallet) = &self.after_sign {
            if !self.signed.lock().expect("signed").is_empty() {
                return Ok(wallet.clone());
            }
        }
        if !self.consents.lock().expect("consents").is_empty() {
            if let Some(wallet) = &self.refreshed {
                return Ok(wallet.clone());
            }
        }
        if let Some(wallet) = &self.after_status {
            if !self.status_ids.lock().expect("status").is_empty() {
                return Ok(wallet.clone());
            }
        }
        self.wallet.clone().ok_or(HostError::Unsupported)
    }

    /// The default plan's preselected ids (each slot's `selected` options).
    async fn request_core_consent(
        &self,
        params: CoreConsentParams,
    ) -> Result<CoreConsentResult, HostError> {
        self.ask("consent");
        if let Some(error) = self.failed("consent") {
            return Err(error);
        }
        self.consents
            .lock()
            .expect("consents")
            .push(params.consents.clone());
        let plan = &params.consents["plans"][0];
        let ids = plan["slots"]
            .as_array()
            .expect("slots")
            .iter()
            .flat_map(|slot| {
                slot["selected"]
                    .as_array()
                    .expect("selected")
                    .iter()
                    .map(|index| {
                        let index =
                            usize::try_from(index.as_u64().expect("an index")).expect("an index");
                        slot["options"][index]["id"]
                            .as_str()
                            .expect("an id")
                            .to_owned()
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(CoreConsentResult { ids })
    }

    /// A PIN and a key in the device's WSCD, five seconds ago.
    async fn request_authentication(
        &self,
        params: AuthenticationParams,
    ) -> Result<AuthenticationResult, HostError> {
        self.ask(&format!("authentication {:?}", params.need));
        if let Some(error) = self.failed("authentication") {
            return Err(error);
        }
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

    async fn request_act(&self, params: ActParams) -> Result<ActResult, HostError> {
        self.ask(&format!("act {}", params.error));
        match self.acts {
            Acts::Return => Ok(ActResult { act: Act::Return }),
            Acts::Dismiss => Ok(ActResult { act: Act::Dismiss }),
            Acts::Unsupported => Err(HostError::Unsupported),
            Acts::Declined => Err(HostError::Declined),
            Acts::Cannot => Err(HostError::Cannot("the host cannot ask".to_owned())),
        }
    }

    fn proves(&self) -> bool {
        self.proofs.is_some()
    }

    fn proof_systems(&self) -> Option<&[String]> {
        self.proof_systems.as_deref()
    }

    async fn request_seed(&self, params: SeedParams) -> Result<SeedResult, HostError> {
        self.ask(&format!("seed {}", params.credential_id));
        let (_, seed) = self
            .proofs
            .as_ref()
            .and_then(|proofs| {
                proofs
                    .seeds
                    .iter()
                    .find(|(id, _)| *id == params.credential_id)
            })
            .ok_or(HostError::Unsupported)?;
        Ok(SeedResult {
            secret_seed: URL_SAFE_NO_PAD.encode(seed),
        })
    }

    async fn request_proof(&self, params: ProofParams) -> Result<ProofResult, HostError> {
        self.ask(&format!("proof {}", params.credential_id));
        let proofs = self.proofs.as_ref().ok_or(HostError::Unsupported)?;
        let job = URL_SAFE_NO_PAD
            .decode(&params.job)
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        Ok(ProofResult {
            answer: URL_SAFE_NO_PAD.encode((proofs.prove)(&job)),
        })
    }

    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// A trust service over siros-testkit's: each decision as `decide` gives it, each question
/// logged by its kind and subject.
pub struct Trust {
    pub log: Arc<Log>,
    pub decide: Box<dyn Fn(&Evaluation) -> TrustAnswer + Send + Sync>,
}

impl Trust {
    /// Every question permitted as siros-testkit's default trust service decides.
    pub fn permitting(log: Arc<Log>) -> Self {
        Self {
            log,
            decide: Box::new(|evaluation| TrustAnswer {
                decision: TestTrust::default().decide(evaluation),
                refused: false,
            }),
        }
    }

    /// Every question decided by `decide`.
    pub fn deciding(
        log: Arc<Log>,
        decide: impl Fn(&Evaluation) -> Decision + Send + Sync + 'static,
    ) -> Self {
        Self {
            log,
            decide: Box::new(move |evaluation| TrustAnswer {
                decision: decide(evaluation),
                refused: false,
            }),
        }
    }
}

#[async_trait::async_trait]
impl TrustService for Trust {
    async fn decide(&self, _ports: &Ports, evaluation: &Evaluation) -> TrustAnswer {
        let kind = match evaluation {
            Evaluation::Resolve { .. } => "resolve",
            Evaluation::Decide { .. } => "decide",
        };
        self.log
            .push(format!("trust {kind} {}", evaluation.subject().id.as_str()));
        (self.decide)(evaluation)
    }
}

/// The peer's transport: every message it writes, kept.
#[derive(Default)]
pub struct Sink(Mutex<Vec<Value>>);

impl Transport for Sink {
    fn read_message(&self) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Closed)
    }

    fn write_message(&self, data: &[u8]) -> Result<(), TransportError> {
        let message: Value =
            serde_json::from_slice(data).map_err(|e| TransportError::Other(e.to_string()))?;
        assert_ne!(
            message["params"]["step"], "legacy_path",
            "a flow must stay in the core"
        );
        self.0.lock().expect("messages").push(message);
        Ok(())
    }

    fn close(&self) -> Result<(), TransportError> {
        Ok(())
    }
}

impl Sink {
    /// The flow's progress notes of `step`, each its payload.
    pub fn progress(&self, step: &str) -> Vec<Value> {
        self.0
            .lock()
            .expect("messages")
            .iter()
            .filter(|message| message["params"]["step"] == step)
            .map(|message| message["params"].clone())
            .collect()
    }

    /// The flow's completion: the result of its `wmp.flow.complete`.
    pub fn completion(&self) -> Option<Value> {
        self.0
            .lock()
            .expect("messages")
            .iter()
            .rev()
            .find(|message| message["method"] == "wmp.flow.complete")
            .map(|message| message["params"]["result"].clone())
    }
}

struct Clock(i64);

#[async_trait::async_trait]
impl engine_ports::Clock for Clock {
    fn now_unix(&self) -> i64 {
        self.0
    }
    async fn sleep(&self, _duration_ms: u64) {}
}

struct Counter;

impl Rng for Counter {
    fn fill(&self, buf: &mut [u8]) -> bool {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i % 256).expect("a byte");
        }
        true
    }
}

/// `main`'s PDP: it trusts every subject and resolves nothing. The core path asks the trust
/// service.
pub struct Permitting;

#[async_trait::async_trait]
impl Pdp for Permitting {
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

/// A PDP port that trusts every subject, with no context, and records each evaluation it is
/// asked.
#[derive(Default)]
pub struct Recording {
    pub asked: Mutex<Vec<EvaluationRequest>>,
}

#[async_trait::async_trait]
impl Pdp for Recording {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        self.asked.lock().expect("asked").push(request);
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

struct NoKv;

#[async_trait::async_trait]
impl engine_ports::KeyValue for NoKv {
    async fn get(
        &self,
        _key: &str,
    ) -> Result<Option<engine_ports::KeyValueEntry>, engine_ports::KeyValueError> {
        Ok(None)
    }
    async fn put(
        &self,
        _key: &str,
        _entry: engine_ports::KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        Ok(())
    }
    async fn delete(&self, _key: &str) -> Result<(), engine_ports::KeyValueError> {
        Ok(())
    }
}

struct NoTelemetry;

impl engine_ports::Telemetry for NoTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

/// The flow's context over the ports, its peer writing to `sink`.
pub fn context(host: Arc<WalletHost>, http: Arc<Http>, sink: Arc<Sink>) -> FlowContext {
    context_with(
        host,
        http,
        sink,
        Arc::new(Permitting),
        engine_ports::RegistrationPolicyMode::Notify,
    )
}

/// The flow's context over the PDP port `pdp`, under the deployment's registration policy
/// `policy`.
pub fn context_with(
    host: Arc<WalletHost>,
    http: Arc<Http>,
    sink: Arc<Sink>,
    pdp: Arc<dyn Pdp>,
    policy: engine_ports::RegistrationPolicyMode,
) -> FlowContext {
    context_at(host, http, sink, pdp, policy, NOW)
}

/// The flow's context of [`context_with`], its clock reading `now`.
pub fn context_at(
    host: Arc<dyn Host>,
    http: Arc<Http>,
    sink: Arc<Sink>,
    pdp: Arc<dyn Pdp>,
    policy: engine_ports::RegistrationPolicyMode,
    now: i64,
) -> FlowContext {
    let store = Arc::new(wmp_core::session::MemorySessionStore::new());
    let handler = Arc::new(wmp_core::sessionservice::SessionHandler::new(
        Arc::new(
            wmp_core::sessionservice::SessionService::new(
                wmp_core::sessionservice::SessionServiceConfig {
                    store: Some(store.clone()),
                    entropy: Some(Arc::new(|bytes: &mut [u8]| {
                        bytes.fill(7);
                        true
                    })),
                    ..wmp_core::sessionservice::SessionServiceConfig::default()
                },
            )
            .expect("the session service"),
        ),
        Arc::new(|| 0),
    ));
    let peer = wmp_core::peer::PeerBuilder::new(handler)
        .session_store(store)
        .transport(sink)
        .build();
    FlowContext {
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http,
            clock: Arc::new(Clock(now)),
            rng: Arc::new(Counter),
            host,
            pdp,
            kv: Arc::new(NoKv),
            telemetry: Arc::new(NoTelemetry),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: policy,
            require_authorization_response_issuer: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::default(),
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        }),
        events: peer,
        request_context: wmp_core::context::RequestContext::default(),
    }
}

/// A flow's start over `params`.
pub fn start(params: Value) -> FlowStartParams {
    FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-vp-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: serde_json::value::RawValue::from_string(params.to_string()).ok(),
        timeout: None,
    }
}

/// The wallet's PID, an SD-JWT VC bound to an ES256 key, its `birthdate` `birthdate`.
pub fn pid(birthdate: &str) -> Held {
    Held::new(
        "pid",
        "dc+sd-jwt",
        format!(
            r#"{{"type": "urn:eudi:pid:1", "metadata": {{}}, "values": {{"given_name": "Erika", "birthdate": "{birthdate}"}}, "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}}"#
        ),
    )
    .with_issued()
    .expect("the issued SD-JWT")
}

/// The host's wallet: the credentials as registered, the test app's English wording.
pub fn wallet(held: &[Held]) -> WalletResult {
    wallet_of(
        held.iter()
            .map(|held| RegisteredCredential {
                id: held.id.clone(),
                format: held.format.clone(),
                view: held.view.clone(),
                documents: held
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
            })
            .collect(),
    )
}

/// The host's wallet of these registrations, with the test app's English wording.
pub fn wallet_of(credentials: Vec<RegisteredCredential>) -> WalletResult {
    WalletResult {
        credentials,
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
    }
}

/// The test Verifier's leaf, naming its DNS name.
pub fn leaf() -> Vec<u8> {
    certificate(&Leaf {
        subject: DNS,
        point: point(VERIFIER_SECRET.octets()).expect("a point"),
        dns: &[DNS],
        uris: &[],
    })
    .expect("the root signs")
}

/// A Request Object payload by URI: `client_metadata.jwks` holding `key`, the DCQL query, then
/// `extra` members.
pub fn payload(client_id: &str, mode: &str, key: &Value, dcql: &Value, extra: &str) -> String {
    format!(
        r#"{{"client_id":"{client_id}","response_type":"vp_token","response_mode":"{mode}","nonce":"{NONCE}","response_uri":"{RESPONSE_URI}","state":"{STATE}","client_metadata":{{"jwks":{{"keys":[{key}]}}}},"dcql_query":{dcql}{extra}}}"#
    )
}

/// The Verifier's answer key: one siros-testkit's decryption double drew, with `kid` and `alg`
/// (§8.3), which the double decrypts under.
pub fn verifier_key() -> Value {
    use siros_openid4vp::host::RequestDecryption;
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
    key
}

/// One SD-JWT VC query of the PID's given name.
pub fn pid_query() -> Value {
    json!({"credentials": [{"id": "pid", "format": "dc+sd-jwt",
        "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": ["given_name"]}]}]})
}

/// The Request Object of the payload, signed by the test Verifier with its leaf in `x5c`.
pub fn signed_object(payload: &str) -> String {
    compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf()).expect("the chain")),
        payload,
    )
    .expect("signs")
}

/// The link to the test Verifier's request by URI.
pub fn link(client_id: &str) -> String {
    format!(
        "openid4vp://?client_id={}&request_uri={}",
        client_id.replace(':', "%3A"),
        REQUEST_URI.replace(':', "%3A").replace('/', "%2F")
    )
}

/// The presentation handler with the test's trust service.
pub fn flow(trust: Arc<dyn TrustService>) -> Oid4vpFlow {
    Oid4vpFlow::new(Some(trust))
}
