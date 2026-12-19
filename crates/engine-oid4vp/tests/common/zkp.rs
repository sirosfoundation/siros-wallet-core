//! The `zkp_req` flow of the engine tests, which proving's real-proof tests run too: the test
//! Verifier's request for a nym_auth 0.7 vector's `docType` and system, the vector's credential as
//! the wallet registers it, a host that proves it, the flow, and the presentation the Verifier
//! reads.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_core::runtime::FlowHandler;
use serde_json::{json, Value};
use siros_mdoc::{Handover, HandoverUri, SessionTranscript};
use siros_openid4vp::host::RequestDecryption;
use siros_openid4vp::ids::{ClientId, Nonce};
use siros_openid4vp::jose::CompactJwe;
use siros_testkit::fixtures::Held;
use siros_testkit::TestRequestDecryption;
use siros_zkp_catalogues::plugin::{Registered, DOCUMENT};
use siros_zkp_catalogues::presenter::Session;
use siros_zkp_catalogues::request_object::jwk_thumbprint;
use siros_zkp_catalogues::testing::v07::Vector;
use siros_zkp_catalogues::verifier_id::{Intermediary, VerifierId};

use super::{
    context_at, flow, link, ok, signed_object, start, verifier_key, wallet, Acts, Http, Log,
    Permitting, Proofs, Prove, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, SAN,
    STATE,
};

/// The credential's id in the wallet.
pub const NYM: &str = "nym";

/// The range the query's `age_check` asks.
pub const RANGE: &str = "13-17";

/// The query for the vector's `docType`, `pseudonym` returned as `nym` and `age_check` over
/// [`RANGE`].
pub fn zkp_query(vector: &Vector) -> Value {
    vector.query(Some(RANGE))
}

/// `client_metadata` listing the vector's system, its `jwks` the Verifier's answer key.
pub fn zkp_metadata(vector: &Vector) -> Value {
    let mut metadata = vector.client_metadata();
    metadata["jwks"] = json!({"keys": [verifier_key()]});
    metadata
}

/// The test Verifier's request by URI for the vector: `direct_post.jwt` to its Response URI,
/// sealed to its key.
pub fn zkp_request(vector: &Vector) -> String {
    zkp_request_in(vector, "direct_post.jwt")
}

/// The test Verifier's request by URI for the vector in the Response Mode `mode`, sealed to its
/// key.
pub fn zkp_request_in(vector: &Vector, mode: &str) -> String {
    request_of(&zkp_metadata(vector), &json!([zkp_query(vector)]), mode)
}

/// The test Verifier's request by URI of `queries` under `client_metadata`, in the Response Mode
/// `mode` to its Response URI.
pub fn request_of(client_metadata: &Value, queries: &Value, mode: &str) -> String {
    let payload = json!({
        "client_id": SAN,
        "response_type": "vp_token",
        "response_mode": mode,
        "nonce": NONCE,
        "response_uri": RESPONSE_URI,
        "state": STATE,
        "client_metadata": client_metadata,
        "dcql_query": {"credentials": queries},
    });
    signed_object(&payload.to_string())
}

/// The vector's credential under `zkp_req`, as the plug-in's registration holds it.
pub fn nym_held(vector: &Vector) -> Held {
    let registered = Registered::of(&vector.data()).expect("the plug-in registers the credential");
    let mut held = Held::new(
        NYM,
        "zkp_req",
        String::from_utf8(registered.view().as_bytes().to_vec()).expect("a JSON view"),
    );
    held.documents.push((
        DOCUMENT.to_owned(),
        registered.document().as_bytes().to_vec(),
    ));
    held
}

/// The host that holds the vector's credential, and proves with `prove` when given one.
pub fn nym_host(log: &Arc<Log>, vector: &Vector, prove: Option<Prove>) -> WalletHost {
    let host = WalletHost::new(
        Arc::clone(log),
        Some(wallet(&[nym_held(vector)])),
        Acts::Return,
    );
    match prove {
        Some(prove) => host.proving(Proofs {
            seeds: vec![(NYM.to_owned(), vector.secret_seed())],
            devices: vec![(NYM.to_owned(), vector.device_key().to_bytes().into())],
            prove,
        }),
        None => host,
    }
}

/// What a flow did: the Verifier's view of it and the host's.
pub struct Run {
    pub log: Arc<Log>,
    pub http: Arc<Http>,
    pub sink: Arc<Sink>,
    pub host: Arc<WalletHost>,
}

impl Run {
    /// The asks the host saw, in order, its wallet's left out.
    pub fn asks(&self) -> Vec<String> {
        self.log
            .lines()
            .into_iter()
            .filter(|line| line.starts_with("ask ") && line != "ask wallet")
            .collect()
    }

    /// The presentation of the `nym` query in the one POST to the Response URI: the JWE's
    /// plaintext, opened with the Verifier's key, its `vp_token` read (zkp_req §6.1).
    pub fn presentation(&self) -> Vec<u8> {
        self.presentation_of(NYM)
    }

    /// The presentation of the query `query` in the one POST to the Response URI, its
    /// `vp_token` read (OpenID4VP 1.0 §8.1).
    pub fn presentation_of(&self, query: &str) -> Vec<u8> {
        let response = self.response();
        URL_SAFE_NO_PAD
            .decode(
                response["vp_token"][query][0]
                    .as_str()
                    .expect("zkp_req §6.1: the presentation in base64url"),
            )
            .expect("base64url")
    }

    /// The Authorization Response of the one POST to the Response URI: the JWE's plaintext,
    /// opened with the Verifier's key (OpenID4VP 1.0 §8.3.1).
    pub fn response(&self) -> Value {
        let posted = self.http.posted();
        let [form] = posted.as_slice() else {
            panic!("§8.3.1: one POST to the Response URI, got {posted:?}")
        };
        let [(_, jwe)] = form.as_slice() else {
            panic!("§8.3.1: response alone, got {form:?}")
        };
        let jwe =
            CompactJwe::parse(jwe.as_str(), &TestRequestDecryption.decrypts()).expect("a JWE");
        let key = TestRequestDecryption
            .ephemeral_key()
            .expect("the Verifier's key");
        let plaintext = TestRequestDecryption
            .decrypt(key, &jwe)
            .expect("nym_auth: sealed to the Verifier alone");
        serde_json::from_slice(&plaintext).expect("JSON")
    }
}

/// The flow of the test Verifier's request over `host`, its clock at the vector's proof time.
pub async fn run(log: Arc<Log>, host: WalletHost, vector: &Vector) -> Run {
    run_in(log, host, vector, "direct_post.jwt").await
}

/// The flow of the test Verifier's request in the Response Mode `mode` over `host`.
pub async fn run_in(log: Arc<Log>, host: WalletHost, vector: &Vector, mode: &str) -> Run {
    run_request(log, host, vector, zkp_request_in(vector, mode)).await
}

/// The flow of the test Verifier's `request` over `host`, its clock at the vector's proof time.
pub async fn run_request(log: Arc<Log>, host: WalletHost, vector: &Vector, request: String) -> Run {
    let (run, result) = try_request(log, host, vector, request).await;
    result.unwrap_or_else(|e| panic!("{}: {e:?}", vector.name));
    run
}

/// The same request, exposing an unsupported host's local error before a reply.
pub async fn try_request(
    log: Arc<Log>,
    host: WalletHost,
    vector: &Vector,
    request: String,
) -> (
    Run,
    Result<wmp_core::methods::FlowStartResult, wmp_core::handler::HandlerError>,
) {
    try_with_catalogues(log, host, vector, request, None).await
}

/// Run the host's configured proof catalogues, or the default published profile.
pub async fn try_with_catalogues(
    log: Arc<Log>,
    host: WalletHost,
    vector: &Vector,
    request: String,
    zkp: Option<siros_zkp_catalogues::plugin::ZkpReq<engine_oid4vp::EngineHost>>,
) -> (
    Run,
    Result<wmp_core::methods::FlowStartResult, wmp_core::handler::HandlerError>,
) {
    let sink = Arc::new(Sink::default());
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", request),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = Arc::new(host);
    let ctx = context_at(
        Arc::clone(&host) as Arc<dyn engine_ports::Host>,
        Arc::clone(&http),
        Arc::clone(&sink),
        Arc::new(Permitting),
        engine_ports::RegistrationPolicyMode::Notify,
        vector.proof_time().unix(),
    );
    let handler = flow(Arc::new(Trust::permitting(Arc::clone(&log))));
    let handler = match zkp {
        Some(zkp) => handler.with_zkp(zkp),
        None => handler,
    };
    let result = handler.start_flow(&ctx, &start(json!(link(SAN)))).await;
    (
        Run {
            log,
            http,
            sink,
            host,
        },
        result,
    )
}

/// The session the Verifier rebuilds from its own request (OpenID4VP 1.0, B.2.6.1).
pub fn verifier_session() -> Session {
    let client_id = ClientId::parse(SAN).expect("a Client Identifier");
    let nonce = Nonce::parse(NONCE).expect("a nonce");
    let transcript = SessionTranscript::of(&Handover::Redirect {
        client_id: &client_id,
        nonce: &nonce,
        thumbprint: Some(jwk_thumbprint(&verifier_key()).expect("the key's thumbprint")),
        response_uri: HandoverUri::new(RESPONSE_URI),
    })
    .expect("the transcript");
    Session {
        transcript,
        verifier_id: VerifierId::x509_san_dns(&client_id, Intermediary::Absent)
            .expect("the verifier_id"),
    }
}
