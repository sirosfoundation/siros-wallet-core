//! The `zkp_req` format on the engine (design §10.4, decision D2). A host that proves answers the
//! seed and proof asks: nym_auth 0.7's decoy-digest vectors present on the core path, the proof
//! asked after the device key's signature, and the Verifier's checks (`verify::verify`) accept
//! each presentation against the statement the Verifier rebuilds from its own request. A host that
//! does not prove keeps `main`'s path for the same request, before any End-User ask.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context_at, flow, link, ok, signed_object, start, verifier_key, wallet, Acts, Http, Legacy,
    Log, Permitting, Proofs, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, SAN, STATE,
};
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
use siros_zkp_catalogues::request_object::ec_jwk_thumbprint;
use siros_zkp_catalogues::testing::v07::{client_metadata07, query07, vectors, Vector};
use siros_zkp_catalogues::testing::{TestProver, TestVerifier};
use siros_zkp_catalogues::verifier_id::{Intermediary, VerifierId};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;

/// The credential's id in the wallet.
const NYM: &str = "nym";

/// The test Verifier's request by URI for 0.7's system: `direct_post.jwt` to its Response URI,
/// sealed to its key, the nym_auth query with the range `13-17`.
fn request() -> String {
    let mut metadata = client_metadata07();
    metadata["jwks"] = json!({"keys": [verifier_key()]});
    let payload = json!({
        "client_id": SAN,
        "response_type": "vp_token",
        "response_mode": "direct_post.jwt",
        "nonce": NONCE,
        "response_uri": RESPONSE_URI,
        "state": STATE,
        "client_metadata": metadata,
        "dcql_query": {"credentials": [query07(Some("13-17"))]},
    });
    signed_object(&payload.to_string())
}

/// The vector's credential under `zkp_req`, as the plug-in's registration holds it.
fn held(vector: &Vector) -> Held {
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

/// The scripted Verifier: the request at its URI, and an empty answer at its Response URI.
fn http(log: &Arc<Log>) -> Arc<Http> {
    Arc::new(Http::new(
        Arc::clone(log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", request()),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ))
}

/// The session the Verifier rebuilds from its own request (OpenID4VP 1.0, B.2.6.1).
fn verifier_session() -> Session {
    let client_id = ClientId::parse(SAN).expect("a Client Identifier");
    let nonce = Nonce::parse(NONCE).expect("a nonce");
    let transcript = SessionTranscript::of(&Handover::Redirect {
        client_id: &client_id,
        nonce: &nonce,
        thumbprint: ec_jwk_thumbprint(&verifier_key()),
        response_uri: HandoverUri::new(RESPONSE_URI),
    })
    .expect("the transcript");
    Session {
        transcript,
        verifier_id: VerifierId::x509_san_dns(&client_id, Intermediary::Absent)
            .expect("the verifier_id"),
    }
}

/// The asks the host saw, in order.
fn asks(log: &Log) -> Vec<String> {
    log.lines()
        .into_iter()
        .filter(|line| line.starts_with("ask ") && line != "ask wallet")
        .collect()
}

#[tokio::test]
async fn a_host_that_proves_presents_nym_auth_0_7_on_the_core_path() {
    for vector in vectors() {
        let name = vector.name;
        let log = Arc::new(Log::default());
        let http = http(&log);
        let host = Arc::new(
            WalletHost::new(
                Arc::clone(&log),
                Some(wallet(&[held(&vector)])),
                Acts::Return,
            )
            .proving(Proofs {
                seeds: vec![(NYM.to_owned(), vector.secret_seed())],
                devices: vec![(NYM.to_owned(), vector.device_key().to_bytes().into())],
                prove: Box::new(|job| {
                    ProofAnswer::of(job, &TestProver { fail: None })
                        .encode()
                        .expect("the answer encodes")
                }),
            }),
        );
        let legacy = Arc::new(Legacy::default());
        let sink = Arc::new(Sink::default());
        let ctx = context_at(
            Arc::clone(&host),
            Arc::clone(&http),
            Arc::clone(&sink),
            Arc::new(Permitting),
            engine_ports::RegistrationPolicyMode::Notify,
            vector.proof_time().unix(),
        );
        flow(
            Arc::new(Trust::permitting(Arc::clone(&log))),
            Arc::clone(&legacy),
        )
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            *legacy.starts.lock().expect("starts"),
            0,
            "{name}: the core path"
        );
        assert_eq!(
            asks(&log),
            [
                "ask consent",
                "ask authentication Presence",
                "ask seed nym",
                "ask sign nym ES256",
                "ask proof nym",
            ],
            "{name}: D2: the proof is asked once the device key signed"
        );

        let posted = http.posted();
        let [form] = posted.as_slice() else {
            panic!("{name}: §8.3.1: one POST to the Response URI, got {posted:?}")
        };
        let [(_, jwe)] = form.as_slice() else {
            panic!("{name}: §8.3.1: response alone, got {form:?}")
        };
        let jwe =
            CompactJwe::parse(jwe.as_str(), &TestRequestDecryption.decrypts()).expect("a JWE");
        let key = TestRequestDecryption
            .ephemeral_key()
            .expect("the Verifier's key");
        let plaintext = TestRequestDecryption
            .decrypt(key, &jwe)
            .expect("nym_auth: sealed to the Verifier alone");
        let response: Value = serde_json::from_slice(&plaintext).expect("JSON");
        let presentation = URL_SAFE_NO_PAD
            .decode(
                response["vp_token"]["nym"][0]
                    .as_str()
                    .expect("zkp_req §6.1: the presentation in base64url"),
            )
            .expect("base64url");
        let query = query07(Some("13-17"));
        let mut metadata = client_metadata07();
        metadata["jwks"] = json!({"keys": [verifier_key()]});
        verify(
            &VerifyInput {
                query: &query,
                client_metadata: &metadata,
                session: &verifier_session(),
                presentation: &presentation,
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &TestVerifier,
        )
        .unwrap_or_else(|rejection| panic!("{name}: the Verifier's checks refuse: {rejection}"));
    }
}

#[tokio::test]
async fn a_host_that_does_not_prove_keeps_mains_path_for_a_zkp_req_query() {
    let vector = &vectors()[0];
    let log = Arc::new(Log::default());
    let http = http(&log);
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[held(vector)])),
        Acts::Return,
    ));
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context_at(
        Arc::clone(&host),
        Arc::clone(&http),
        Arc::clone(&sink),
        Arc::new(Permitting),
        engine_ports::RegistrationPolicyMode::Notify,
        vector.proof_time().unix(),
    );
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await
    .expect("the flow restarts");
    assert_eq!(*legacy.starts.lock().expect("starts"), 1, "main's path");
    assert!(
        asks(&log).is_empty(),
        "the restart comes before any End-User ask: {:?}",
        asks(&log)
    );
    assert_eq!(http.posted().len(), 0, "no reply left the core path");
}
