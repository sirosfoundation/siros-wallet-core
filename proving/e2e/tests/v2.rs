//! Real wallet jobs, compressed circuit archives and issuer trust on each v2 relation.
#![cfg(feature = "v2")]
#![allow(clippy::unwrap_used, clippy::panic)]
#[path = "../../../crates/engine-oid4vp/tests/common/mod.rs"]
mod common;

use common::zkp::{nym_host, run, verifier_session, zkp_metadata, zkp_query};
use common::Log;
use siros_zkp_backend_longfellow::v2::V2;
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::testing::v07::{item_vectors, vectors, Vector};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;
use std::path::Path;
use std::sync::Arc;

#[tokio::test]
async fn wallet_prover_and_verifier_agree() {
    let compact = || vectors().into_iter().next().unwrap();
    let pid = || item_vectors().into_iter().last().unwrap();
    for vector in [
        compact().v2(),
        pid().v2(),
        compact().age_only(),
        pid().without_psc().age_only(),
    ] {
        let system = vector.system();
        let pin = &system.circuit_artifact().compressed;
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../artifacts/longfellow-v2")
            .join(pin.name);
        let archive = Pinned::check(pin, std::fs::read(path).unwrap()).unwrap();
        let backend = Arc::new(V2::load(system, archive).unwrap());
        let encoded = match std::env::var("SIROS_V2_BROWSER") {
            Ok(browser) => browser_presentation(&vector, &browser),
            Err(std::env::VarError::NotPresent) => {
                native_presentation(&vector, Arc::clone(&backend)).await
            }
            Err(error) => panic!("invalid browser setting: {error}"),
        };
        let mut input = VerifyInput {
            query: &zkp_query(&vector),
            client_metadata: &zkp_metadata(&vector),
            session: &verifier_session(),
            presentation: &encoded,
            now: vector.proof_time(),
            tolerance: Tolerance::seconds(0, 0),
            trust_anchors: &[vector.trust_anchor()],
        };
        let verified = verify(&input, backend.as_ref()).unwrap();
        assert_eq!(verified.results().is_empty(), system.age_only());
        assert_eq!(verified.statement().system(), system);
        let mut presentation = siros_zkp_req::ZkpPresentation::decode(&encoded).unwrap();
        let mut envelope =
            siros_zkp_req::presentation::ProofEnvelope::decode(&presentation.proof).unwrap();
        let mut bytes = envelope.zk_proof.as_bytes().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        envelope.zk_proof = siros_zkp_req::ZkProof::new(bytes);
        presentation.proof = envelope.encode().unwrap();
        let changed = presentation.encode().unwrap();
        input.presentation = &changed;
        assert!(verify(&input, backend.as_ref()).is_err());
    }
}

async fn native_presentation(vector: &Vector, backend: Arc<V2>) -> Vec<u8> {
    let log = Arc::new(Log::default());
    let prove: common::Prove =
        Box::new(move |job| ProofAnswer::of(job, backend.as_ref()).encode().unwrap());
    let mut host = nym_host(&log, vector, Some(prove));
    host.proof_systems = Some(vec![vector.system().id().as_str().to_owned()]);
    let run = run(log, host, vector).await;
    assert_eq!(
        run.asks(),
        [
            "ask consent",
            "ask authentication Presence",
            "ask seed nym",
            "ask sign nym ES256",
            "ask proof nym"
        ]
    );
    run.presentation()
}

// Both browser modules run on the public vector. Only the encrypted response
// comes back to the verifier, which uses its own handover and issuer trust.
fn browser_presentation(vector: &Vector, browser: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::{json, Value};
    use siros_openid4vp::{host::RequestDecryption, jose::CompactJwe};
    use siros_testkit::TestRequestDecryption;
    use siros_zkp_catalogues::system::NymAuthSystem::{LongfellowV2Item, LongfellowV2ItemAge};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    assert!(matches!(browser, "chromium" | "firefox"));
    let mut entry = match vector.system() {
        LongfellowV2Item | LongfellowV2ItemAge => json!({"path":["eu.nym_auth.v1", "bsc"]}),
        _ => json!({"value_digest":{"namespace":"eu.nym_auth.v1", "digest_id":0}}),
    };
    entry["type"] = json!("commitment");
    entry["alg"] = json!("aes-128");
    entry["opening"] = json!(URL_SAFE_NO_PAD.encode(vector.secret_seed()));
    let fixture = json!({
        "credential": vector.data(), "auxiliary": [entry],
        "key": URL_SAFE_NO_PAD.encode(vector.device_key().to_bytes()),
        "clock": vector.proof_time().unix(), "request": common::zkp::zkp_request(vector),
        "link": common::link(common::SAN), "requestUri":common::REQUEST_URI,
        "responseUri":common::RESPONSE_URI,
    });
    let mut child = Command::new("node")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["browser.mjs", browser])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(fixture.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let jwe = CompactJwe::parse(
        std::str::from_utf8(&output.stdout).unwrap(),
        &TestRequestDecryption.decrypts(),
    )
    .unwrap();
    let key = TestRequestDecryption.ephemeral_key().unwrap();
    let response: Value =
        serde_json::from_slice(&TestRequestDecryption.decrypt(key, &jwe).unwrap()).unwrap();
    assert_eq!(response["state"], common::STATE);
    URL_SAFE_NO_PAD
        .decode(response["vp_token"]["nym"][0].as_str().unwrap())
        .unwrap()
}
