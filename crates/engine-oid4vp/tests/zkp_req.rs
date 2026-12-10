//! The `zkp_req` format on the engine (design §10.4, decision D2). A host that proves answers the
//! seed and proof asks: nym_auth 0.7's decoy-digest vectors and the item-layout PID present on the
//! core path, the proof asked after the device key's signature, and the Verifier's checks
//! (`verify::verify`) accept each presentation against the statement the Verifier rebuilds from
//! its own request. A host that does not prove keeps `main`'s path for the same request, before
//! any End-User ask.
//!
//! The test prover answers here; proving's `engine_v07` runs the same flow with the 0.7 provers.

mod common;

use std::sync::Arc;

use common::zkp::{nym_host, run, run_in, verifier_session, zkp_metadata, zkp_query, NYM};
use common::{Log, RESPONSE_URI};
use siros_openid4vp::cbor::{decode, encode, Value};
use siros_zkp_catalogues::testing::v07::{item_vectors, vectors};
use siros_zkp_catalogues::testing::{TestProver, TestVerifier};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;

#[tokio::test]
async fn a_host_that_proves_presents_nym_auth_0_7_on_the_core_path() {
    let [_, _, pid] = item_vectors();
    for vector in vectors().into_iter().chain([pid]) {
        let name = vector.name;
        let log = Arc::new(Log::default());
        let prove: common::Prove = Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        });
        let host = nym_host(&log, &vector, Some(prove));
        let run = run(log, host, &vector).await;
        assert_eq!(
            *run.legacy.starts.lock().expect("starts"),
            0,
            "{name}: the core path"
        );
        assert_eq!(
            run.asks(),
            [
                "ask consent",
                "ask authentication Presence",
                "ask seed nym",
                "ask sign nym ES256",
                "ask proof nym",
            ],
            "{name}: D2: the proof is asked once the device key signed"
        );
        verify(
            &VerifyInput {
                query: &zkp_query(&vector),
                client_metadata: &zkp_metadata(&vector),
                session: &verifier_session(),
                presentation: &run.presentation(),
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
    let host = nym_host(&log, vector, None);
    let run = run(log, host, vector).await;
    assert_eq!(*run.legacy.starts.lock().expect("starts"), 1, "main's path");
    assert!(
        run.asks().is_empty(),
        "the restart comes before any End-User ask: {:?}",
        run.asks()
    );
    assert_eq!(run.http.posted().len(), 0, "no reply left the core path");
}

/// The secret of the test Verifier's answer key: the scalar siros-testkit's decryption double
/// draws, SHA-256 of `siros-testkit wallet ephemeral key`.
fn verifier_secret() -> p256::SecretKey {
    use sha2::Digest;
    let scalar = sha2::Sha256::digest(b"siros-testkit wallet ephemeral key");
    p256::SecretKey::from_slice(&scalar).expect("a P-256 scalar")
}

/// A CBOR integer.
fn int(value: i64) -> Value {
    Value::Integer(value.into())
}

/// A map's member.
fn member<'v>(map: &'v Value, key: &Value) -> &'v Value {
    map.as_map()
        .expect("a map")
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("{key:?} in {map:?}"))
}

/// A `COSE_Encrypt` to `secret` by ECDH-ES + HKDF-256 direct key agreement, opened with code
/// written here from RFC 9052 §5.1, §5.3 and RFC 9053 §4.1, §5.1, §5.2, §6.3: the content
/// encryption's COSE algorithm, the recipient's `kid`, and the plaintext.
fn open(body: &[u8], secret: &p256::SecretKey) -> (i64, Vec<u8>, Value) {
    use aes_gcm::aead::consts::U12;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use hmac::{Hmac, Mac};
    let Value::Tag(96, message) = decode(body).expect("CBOR") else {
        panic!("COSE_Encrypt is tag 96")
    };
    let [Value::Bytes(protected), unprotected, Value::Bytes(ciphertext), Value::Array(recipients)] =
        message.as_array().expect("an array").as_slice()
    else {
        panic!("COSE_Encrypt: {message:?}")
    };
    let alg = i64::try_from(
        member(&decode(protected).expect("CBOR"), &int(1))
            .as_integer()
            .expect("alg"),
    )
    .expect("an alg");
    let (length, bits) = match alg {
        1 => (16, 128),
        2 => (24, 192),
        3 => (32, 256),
        other => panic!("alg {other}"),
    };
    let iv = member(unprotected, &int(5))
        .as_bytes()
        .expect("an IV")
        .clone();
    let [Value::Array(recipient)] = recipients.as_slice() else {
        panic!("one recipient")
    };
    let [Value::Bytes(recipient_protected), recipient_unprotected, Value::Bytes(empty)] =
        recipient.as_slice()
    else {
        panic!("recipient: {recipient:?}")
    };
    assert!(
        empty.is_empty(),
        "direct key agreement: no recipient ciphertext"
    );
    assert_eq!(
        member(&decode(recipient_protected).expect("CBOR"), &int(1)),
        &int(-25),
        "ECDH-ES + HKDF-256"
    );
    let epk = member(recipient_unprotected, &int(-1));
    assert_eq!(member(epk, &int(1)), &int(2), "EC2");
    assert_eq!(member(epk, &int(-1)), &int(1), "P-256");
    let mut point = vec![0x04];
    point.extend(member(epk, &int(-2)).as_bytes().expect("x"));
    point.extend(member(epk, &int(-3)).as_bytes().expect("y"));
    let epk = p256::PublicKey::from_sec1_bytes(&point).expect("a point");
    let kid = member(recipient_unprotected, &int(4))
        .as_bytes()
        .expect("a kid")
        .clone();
    let nil = || Value::Array(vec![Value::Null, Value::Null, Value::Null]);
    let context = encode(&Value::Array(vec![
        int(alg),
        nil(),
        nil(),
        Value::Array(vec![int(bits), Value::Bytes(recipient_protected.clone())]),
    ]))
    .expect("the context");
    // RFC 5869: HKDF-Extract without salt, then one block of HKDF-Expand.
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), epk.as_affine());
    let mut extract = Hmac::<sha2::Sha256>::new_from_slice(&[0; 32]).expect("a key");
    extract.update(shared.raw_secret_bytes());
    let prk = extract.finalize().into_bytes();
    let mut expand = Hmac::<sha2::Sha256>::new_from_slice(&prk).expect("a key");
    expand.update(&context);
    expand.update(&[1]);
    let okm = expand.finalize().into_bytes();
    let cek = &okm[..length];
    let aad = encode(&Value::Array(vec![
        Value::Text("Encrypt".to_owned()),
        Value::Bytes(protected.clone()),
        Value::Bytes(Vec::new()),
    ]))
    .expect("the Enc_structure");
    let iv: [u8; 12] = iv.try_into().expect("a 12-byte IV");
    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };
    let plaintext = match alg {
        1 => aes_gcm::Aes128Gcm::new_from_slice(cek)
            .expect("a key")
            .decrypt(&iv.into(), payload),
        2 => aes_gcm::AesGcm::<aes_gcm::aes::Aes192, U12>::new_from_slice(cek)
            .expect("a key")
            .decrypt(&iv.into(), payload),
        _ => aes_gcm::Aes256Gcm::new_from_slice(cek)
            .expect("a key")
            .decrypt(&iv.into(), payload),
    }
    .expect("the tag verifies");
    (alg, kid, decode(&plaintext).expect("CBOR"))
}

/// The one POST to the Response URI of a run: its headers and body.
fn posted(run: &common::zkp::Run) -> (Vec<(String, String)>, Vec<u8>) {
    let requests = run.http.requests.lock().expect("requests").clone();
    let posts: Vec<_> = requests
        .into_iter()
        .filter(|request| request.method == "POST" && request.url == RESPONSE_URI)
        .collect();
    let [post] = posts.as_slice() else {
        panic!("one POST to the Response URI: {:?}", run.log.lines())
    };
    (post.headers.clone(), post.body.clone())
}

/// Catches the loss of `main`'s `direct_post.cwt` (zkp_req §6.2): the presentation goes as an
/// `application/cwt` `COSE_Encrypt` of §6.1's CBOR Authorization Response, its `ZkpPresentation`
/// the map itself, and an error as "the layer-2 error map, encrypted the same way". The oracle
/// opens each with COSE code written from the RFCs, and the Verifier's checks accept the
/// presentation under the transcript of the key it was encrypted to.
#[tokio::test]
async fn a_zkp_req_presentation_answers_over_direct_post_cwt() {
    let vector = &vectors()[0];
    let prove = || -> common::Prove {
        Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        })
    };
    let state = (
        Value::Text("state".to_owned()),
        Value::Text(common::STATE.to_owned()),
    );
    for declines in [false, true] {
        let log = Arc::new(Log::default());
        let host = nym_host(&log, vector, Some(prove()));
        let host = if declines {
            host.failing("authentication", common::Fails::Declined)
        } else {
            host
        };
        let run = run_in(log, host, vector, "direct_post.cwt").await;
        assert_eq!(
            *run.legacy.starts.lock().expect("starts"),
            0,
            "the core path: {:?}",
            run.log.lines()
        );
        let (headers, body) = posted(&run);
        assert_eq!(
            headers,
            [("Content-Type".to_owned(), "application/cwt".to_owned())]
        );
        let (alg, kid, response) = open(&body, &verifier_secret());
        assert_eq!(alg, 1, "§6.2: A128GCM by default");
        assert_eq!(kid, b"1", "§6.2: the key's kid under label 4");
        if declines {
            assert_eq!(
                response,
                Value::Map(vec![
                    (
                        Value::Text("error".to_owned()),
                        Value::Text("access_denied".to_owned())
                    ),
                    state.clone(),
                ]),
                "§6.1's error map"
            );
            continue;
        }
        assert_eq!(member(&response, &state.0), &state.1);
        let vp_token = member(&response, &Value::Text("vp_token".to_owned()));
        let Value::Array(presentations) = member(vp_token, &Value::Text(NYM.to_owned())) else {
            panic!("the nym query's presentations: {vp_token:?}")
        };
        let [presentation @ Value::Map(_)] = presentations.as_slice() else {
            panic!("§6.1: one ZkpPresentation, the map itself: {presentations:?}")
        };
        verify(
            &VerifyInput {
                query: &zkp_query(vector),
                client_metadata: &zkp_metadata(vector),
                session: &verifier_session(),
                presentation: &encode(presentation).expect("the presentation"),
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &TestVerifier,
        )
        .unwrap_or_else(|rejection| panic!("the Verifier's checks refuse: {rejection}"));
    }
}
