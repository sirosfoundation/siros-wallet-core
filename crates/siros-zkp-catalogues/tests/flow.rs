//! G1, the honest path, and G5, the tamper cases.
//!
//! The host is a test host: its prover binds every public value and the pseudonym into its
//! `zk_proof`, and its verifier refuses any other value. A real proof is outside this crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use ciborium::value::Value as Ciborium;
use serde_json::{json, Value};
use siros_openid4vp::cbor::Value as Cbor;
use siros_trust::Certificate;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::Layout;
use siros_zkp_catalogues::prover::ProofFailure;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::verify::{verify, Rejection, Tolerance, VerifyInput};
use siros_zkp_req::{ProofEnvelope, ReqSetIndex, ZkpPresentation};
use support::*;

fn tolerance() -> Tolerance {
    Tolerance::seconds(60, 600)
}

/// Two options: the pseudonym with an age check, or the pseudonym alone.
fn two_option_query() -> Value {
    let mut q = query(Some("18+"), true);
    q["_req_sets"] = json!([[0, 1], [0]]);
    q
}

/// The presentation of `query` by the default credential of `ds`, with `system`, in the session
/// of [`NONCE`].
fn present_with(system: NymAuthSystem, query: &Value, ds: &Issuer) -> ZkpPresentation {
    let request = signed_request(query, NONCE);
    let data = issue(ds, &Spec::default());
    let prepared = request
        .authenticated(|request| prepared(system, query, &data, &SEED, request))
        .unwrap();
    present(
        &prepared,
        Spec::default().device,
        &TestProver { fail: None },
    )
    .unwrap()
}

fn verify_with(
    query: &Value,
    nonce: &str,
    bytes: &[u8],
    trust_anchors: &[Certificate],
) -> Result<siros_zkp_catalogues::verify::Verified<NymAuthSystem>, Rejection> {
    verify(
        &VerifyInput {
            query,
            client_metadata: &client_metadata(),
            session: &session(query, nonce),
            presentation: bytes,
            now: DateTime::from_unix(NOW + 5).unwrap(),
            tolerance: tolerance(),
            trust_anchors,
        },
        &TestVerifier,
    )
}

fn map_get<'a>(map: &'a [(Ciborium, Ciborium)], key: &str) -> &'a Ciborium {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("{key} is missing"))
}

/// The presentation against the draft's CDDL (`zkp_req`, Section 4; the backends' `Proof`;
/// system rulebooks, Section 3), read with ciborium, a decoder independent of this crate.
fn assert_draft_shape(bytes: &[u8], system: NymAuthSystem, ds_der: &[u8]) -> [u8; 32] {
    let top: Ciborium = ciborium::from_reader(bytes).unwrap();
    let top = top.as_map().unwrap();
    let mut keys: Vec<&str> = top.iter().map(|(k, _)| k.as_text().unwrap()).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["proof", "proof_backend", "req_set", "results", "system_id"]
    );
    assert_eq!(
        map_get(top, "system_id").as_text(),
        Some(system.id().as_str())
    );
    assert_eq!(
        map_get(top, "proof_backend").as_text(),
        Some(system.backends()[0].as_str())
    );
    assert_eq!(map_get(top, "req_set").as_integer(), Some(0.into()));
    let proof: Ciborium =
        ciborium::from_reader(map_get(top, "proof").as_bytes().unwrap().as_slice()).unwrap();
    let proof = proof.as_map().unwrap();
    assert_eq!(proof.len(), 2);
    let inputs = map_get(proof, "inputs").as_map().unwrap();
    assert_eq!(inputs.len(), 2);
    let key_set = map_get(inputs, "issuer_key_set").as_array().unwrap();
    assert_eq!(key_set.len(), 1);
    assert_eq!(key_set[0].as_bytes().unwrap().as_slice(), ds_der);
    let Ciborium::Tag(0, time) = map_get(inputs, "proof_time") else {
        panic!("proof_time is not a tdate");
    };
    assert_eq!(time.as_text(), Some("2026-10-09T12:00:00Z"));
    let zk_proof = map_get(proof, "zk_proof").as_bytes().unwrap();
    if let Some(len) = system.zk_proof_len() {
        assert_eq!(zk_proof.len(), len);
    }
    let results = map_get(top, "results").as_map().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(map_get(results, "adult"), &Ciborium::Bool(true));
    map_get(results, "nym")
        .as_bytes()
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap()
}

/// G1: the signed request, the tested and admitted credential, the answer, the host's signature
/// and prover, the presentation, the Verifier's checks, for each system. The pseudonym is the one the catalogue defines, written out here.
#[test]
fn honest_path_per_system() {
    let query = two_option_query();
    let ds = Issuer::root(0x11, "Test Document Signer");
    let trust_anchors = vec![Certificate::parse(&ds.der).unwrap()];
    for &system in Layout::V1Items.systems() {
        let presented = present_with(system, &query, &ds);
        assert_eq!(presented.req_set, Some(ReqSetIndex::new(0)));
        assert_eq!(presented.system_id, system.id());
        let bytes = presented.encode().unwrap();
        let nym = assert_draft_shape(&bytes, system, &ds.der);
        assert_eq!(nym, expected_pseudonym(&SEED, CLIENT_ID));
        let verified = verify_with(&query, NONCE, &bytes, &trust_anchors).unwrap();
        assert_eq!(verified.statement().system(), system);
        assert_eq!(verified.req_set(), Some(ReqSetIndex::new(0)));
        assert_eq!(verified.statement().issuer().certificate().der(), ds.der);
    }
}

/// Re-encodes a presentation after `edit`.
fn edited(bytes: &[u8], edit: impl FnOnce(&mut ZkpPresentation)) -> Vec<u8> {
    let mut p = ZkpPresentation::decode(bytes).unwrap();
    edit(&mut p);
    p.encode().unwrap()
}

/// The `proof` with `proof_time` one second later: still within the tolerance.
fn later_proof_time(p: &mut ZkpPresentation) {
    let mut envelope = ProofEnvelope::decode(&p.proof).unwrap();
    for (name, value) in &mut envelope.inputs {
        if name == "proof_time" {
            *value = Cbor::Tag(0, Box::new(Cbor::Text("2026-10-09T12:00:01Z".into())));
        }
    }
    p.proof = envelope.encode().unwrap();
}

fn flipped_pseudonym(p: &mut ZkpPresentation) {
    for (handle, value) in &mut p.results {
        if let (true, Cbor::Bytes(nym)) = (handle == "nym", value) {
            nym[0] ^= 1;
        }
    }
}

/// G5: a changed public input, a changed result and a presentation for another request are
/// each refused by the proof check, after every earlier check passed: the Verifier built its
/// statement from the changed value.
#[test]
fn a_federation_verifiers_transcript_binds_the_key_its_trust_decision_states() {
    use std::borrow::Cow;

    use siros_federation::OpenidFederation;
    use siros_openid4vp::authenticate::{OriginPolicy, TrustConfig};
    use siros_openid4vp::effects::{Decision, Evaluation, Verdict};
    use siros_openid4vp::envelope::Envelope;
    use siros_openid4vp::host::Seconds;
    use siros_openid4vp::jose::Skew;
    use siros_openid4vp::json::{Node, Object};
    use siros_openid4vp::plugins::Registry;
    use siros_openid4vp::uri::{Fetch, FetchAnswer};
    use siros_testkit::jose::{compact_jws, key_jwk, P256Scalar};
    use siros_testkit::render::Language;
    use siros_testkit::{TestFormat, TestHost, TestTrust};
    use siros_zkp_catalogues::request::NymAuthRequest;
    use siros_zkp_catalogues::request_object::{check_request, jwk_thumbprint, Channel, Signing};
    use siros_zkp_catalogues::verifier_id::VerifierIdForm;

    // OpenID4VP 1.0 §5.9.3: under openid_federation the request's client_metadata "MUST be
    // ignored". The request carries none. The trust decision states the Verifier's metadata,
    // its signing key and the encryption key the core routes to.
    let client_id = "openid_federation:https://verifier.example";
    let signer = P256Scalar::new([5; 32]).unwrap();
    let mut signing =
        serde_json::from_str::<Value>(&key_jwk(&signer).unwrap().json_compact().to_string())
            .unwrap();
    signing["kid"] = json!("sig-1");
    signing["use"] = json!("sig");
    let mut object = request_object(&query(None, false), NONCE);
    object.as_object_mut().unwrap().remove("client_metadata");
    object["client_id"] = json!(client_id);
    object["jti"] = json!("request-1");
    object["exp"] = json!(1_785_003_600);
    let jws = compact_jws(
        &signer,
        r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"sig-1"}"#,
        &object.to_string(),
    )
    .unwrap();
    let trust_metadata = json!({"metadata": {"openid_credential_verifier": {
        "jwks": {"keys": [signing, encryption_jwk()]}
    }}});
    let stated = Node::parse(&trust_metadata.to_string())
        .map(Node::into_owned)
        .unwrap();
    let decide = |evaluation: &Evaluation| match evaluation {
        Evaluation::Resolve { .. } => Decision {
            verdict: Verdict::Permit,
            context: None,
        },
        Evaluation::Decide { .. } => {
            let mut decision = TestTrust {
                facts: Some(Object::single(
                    Cow::Borrowed("semantics_identifier"),
                    Node::String(Cow::Borrowed("VATBE-0876866142")),
                )),
                ..TestTrust::default()
            }
            .decide(evaluation);
            decision
                .context
                .get_or_insert_default()
                .set(Cow::Borrowed("trust_metadata"), stated.clone());
            decision
        }
    };
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().unwrap());
    builder.client_prefix(OpenidFederation);
    let registry = builder.build().unwrap();
    let host = TestHost::default();
    let config = TrustConfig {
        skew: Skew::new(Seconds(60)).unwrap(),
        origins: OriginPolicy::Accept,
    };
    let uri = format!(
        "openid4vp://?client_id={}&request_uri=https%3A%2F%2Fverifier.example%2Frequest",
        client_id.replace(':', "%3A").replace('/', "%2F")
    );
    let received = Fetch::of(&uri, &registry, &host)
        .unwrap()
        .resume(FetchAnswer::Body(&jws), &registry, &host)
        .unwrap();
    let envelope = Envelope::parse(&received, &registry).unwrap();
    let context: &siros_i18n::Context<'_> = Language::English.shared().unwrap();
    let authenticated = envelope
        .questions(&registry, &config, &host)
        .unwrap()
        .authenticate(decide, &config, context, &host)
        .unwrap();
    let request = NymAuthRequest::new(&authenticated, VerifierIdForm::Semantic, &registry).unwrap();
    // The expected transcript binds the stated key's RFC 7638 thumbprint, and check_request
    // takes the same key from the host.
    let expected = check_request(
        &object,
        Signing::Signed,
        Channel::Redirect,
        &[encryption_jwk()],
        &registry,
    )
    .unwrap()
    .transcript(jwk_thumbprint(&encryption_jwk()).unwrap())
    .unwrap();
    assert_eq!(request.session().transcript, expected);
}

#[test]
fn tampering_is_refused_by_the_proof() {
    let query = two_option_query();
    let ds = Issuer::root(0x11, "Test Document Signer");
    let trust_anchors = vec![Certificate::parse(&ds.der).unwrap()];
    for &system in Layout::V1Items.systems() {
        let honest = present_with(system, &query, &ds).encode().unwrap();
        let cases = [
            ("proof_time", edited(&honest, later_proof_time), NONCE),
            ("result", edited(&honest, flipped_pseudonym), NONCE),
            ("other request", honest.clone(), "aNotherNonce-0123456789"),
        ];
        for (name, bytes, nonce) in cases {
            let rejection = verify_with(&query, nonce, &bytes, &trust_anchors).unwrap_err();
            assert_eq!(
                rejection,
                Rejection::Proof(ProofFailure::Invalid),
                "{system:?} {name}"
            );
        }
        verify_with(&query, NONCE, &honest, &trust_anchors).unwrap();
    }
}
