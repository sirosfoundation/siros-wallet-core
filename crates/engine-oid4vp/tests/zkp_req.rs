#![cfg(feature = "present")]

//! The `zkp_req` format on the engine (design §10.4, decision D2). A host that proves answers the
//! seed and proof asks: nym_auth 0.7's decoy-digest vectors and the item-layout PID present on the
//! core path, the proof asked after the device key's signature, and the Verifier's checks
//! (`verify::verify`) accept each presentation against the statement the Verifier rebuilds from
//! its own request. A missing prover ends the flow locally before consent.
//!
//! The test prover answers here; proving's `engine_v07` runs the same flow with the 0.7 provers.

#[cfg(feature = "wmp")]
#[path = "common/approval.rs"]
mod approval;
mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use common::zkp::{
    nym_host, request_of, run, run_in, run_request, verifier_session, zkp_metadata, zkp_query, NYM,
};
use common::{verifier_key, wallet_of, Acts, Log, Proofs, WalletHost, RESPONSE_URI};
use engine_host_match::{Documents, Inventory};
use engine_oid4vp::matcher::{Exhausted, Settings, Snapshot};
use engine_ports::RegisteredCredential;
use serde_json::{json, Value as Json};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::cbor::{decode, encode, Value};
use siros_zkp_catalogues::testing::v07::Vector;
use siros_zkp_catalogues::testing::v07::{item_vectors, vectors};
use siros_zkp_catalogues::testing::{TestProver, TestVerifier};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;

#[tokio::test]
async fn a_host_that_proves_presents_nym_auth_0_7_on_the_core_path() {
    let [_, _, pid] = item_vectors();
    for vector in vectors()
        .into_iter()
        .chain([pid])
        .chain(vectors().map(|v| v.v2()))
        .chain(item_vectors().map(|v| v.without_psc().age_only()))
    {
        let name = vector.name;
        let log = Arc::new(Log::default());
        let prove: common::Prove = Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        });
        let mut host = nym_host(&log, &vector, Some(prove));
        if vector.system().experimental() {
            host.proof_systems = Some(vec![vector.system().id().as_str().to_owned()]);
        }
        let run = run(log, host, &vector).await;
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
async fn a_prover_for_another_circuit_never_receives_the_seed_or_job() {
    let v = vectors().into_iter().next().unwrap().age_only();
    let other = item_vectors().into_iter().next().unwrap().age_only();
    for configured in [
        None,
        Some(Vec::new()),
        Some(vec![other.system().id().as_str().to_owned()]),
    ] {
        let log = Arc::new(Log::default());
        let mut host = nym_host(&log, &v, Some(Box::new(|_| panic!("unexpected proof job"))));
        host.proof_systems = configured;
        let request = common::zkp::zkp_request_in(&v, "direct_post.jwt");
        let (run, result) = common::zkp::try_request(log, host, &v, request).await;
        assert!(run.asks().iter().all(|ask| !ask.starts_with("ask seed")
            && !ask.starts_with("ask sign")
            && !ask.starts_with("ask proof")));
        if result.is_err() {
            assert!(run.http.posted().is_empty());
        } else {
            let response = run.response();
            assert!(response["error"].is_string());
            assert!(response.get("vp_token").is_none());
        }
    }
}

#[tokio::test]
async fn a_missing_prover_fails_locally_before_consent() {
    let vector = &vectors()[0];
    let log = Arc::new(Log::default());
    let host = nym_host(&log, vector, None);
    let request = common::zkp::zkp_request_in(vector, "direct_post.jwt");
    let (run, result) = common::zkp::try_request(log, host, vector, request).await;
    let err = result.expect_err("the host lacks the prover port");
    assert!(format!("{err:?}").contains("request_proof"), "{err:?}");
    assert!(run.asks().is_empty(), "{:?}", run.asks());
    assert!(run.http.posted().is_empty());
    assert!(run.sink.completion().is_none());
}

/// nym_auth requires a response sealed to the verifier. That rule must hold before
/// the engine asks whether the host can prove the statement.
#[tokio::test]
async fn an_unsealed_nym_auth_request_is_invalid_with_or_without_a_prover() {
    let vector = &vectors()[0];
    for available in [true, false] {
        let log = Arc::new(Log::default());
        let prove = available.then(|| {
            Box::new(|_: &[u8]| -> Vec<u8> { panic!("an unsealed response cannot carry a proof") })
                as common::Prove
        });
        let host = nym_host(&log, vector, prove);
        let run = run_in(log, host, vector, "direct_post").await;
        assert_eq!(run.asks(), ["ask act invalid_request"]);
        let forms = run.http.posted();
        let [form] = forms.as_slice() else {
            panic!("one refusal: {forms:?}")
        };
        assert!(form.contains(&("error".to_owned(), "invalid_request".to_owned())));
        assert!(form.iter().all(|(name, _)| name != "vp_token"));
    }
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

/// Catches a `direct_post.cwt` key or content encryption that zkp_req §6.2 does not pick. "The
/// Wallet picks the Verifier's key as OpenID4VP 1.0, Section 8.3 says": the first `EC` key of
/// HAIP §5's 32-octet coordinates. A key the rule passes over would fault after the consent and
/// the proof. The content encryption is one the Verifier lists, under its COSE value "A128GCM 1,
/// A192GCM 2, A256GCM 3". The oracle opens each body with the COSE code written from the RFCs,
/// under the valid key's secret, and the Verifier's checks accept the presentation under that
/// key's transcript.
#[tokio::test]
async fn direct_post_cwt_seals_to_section_8_3s_key() {
    let vector = &vectors()[0];
    let mut short = verifier_key();
    let x = URL_SAFE_NO_PAD
        .decode(short["x"].as_str().expect("x"))
        .expect("base64url");
    short["x"] = json!(URL_SAFE_NO_PAD.encode(&x[1..]));
    short["kid"] = json!("a");
    // The row, the Verifier's `jwks`, the content encryption it lists, and its COSE value.
    let rows: [(&str, Vec<Json>, Option<&str>, i64); 3] = [
        (
            "a key of a 31-octet x before the valid key",
            vec![short, verifier_key()],
            None,
            1,
        ),
        (
            "A192GCM listed alone",
            vec![verifier_key()],
            Some("A192GCM"),
            2,
        ),
        (
            "A256GCM listed alone",
            vec![verifier_key()],
            Some("A256GCM"),
            3,
        ),
    ];
    for (row, keys, listed, cose) in rows {
        let mut metadata = zkp_metadata(vector);
        metadata["jwks"] = json!({ "keys": keys });
        if let Some(enc) = listed {
            metadata["encrypted_response_enc_values_supported"] = json!([enc]);
        }
        let log = Arc::new(Log::default());
        let prove: common::Prove = Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        });
        let host = nym_host(&log, vector, Some(prove));
        let request = request_of(&metadata, &json!([zkp_query(vector)]), "direct_post.cwt");
        let run = run_request(log, host, vector, request).await;
        let (_, body) = posted(&run);
        let (alg, kid, response) = open(&body, &verifier_secret());
        assert_eq!(alg, cose, "{row}: the content encryption");
        assert_eq!(kid, b"1", "{row}: sealed to the valid key");
        let vp_token = member(&response, &Value::Text("vp_token".to_owned()));
        let Value::Array(presentations) = member(vp_token, &Value::Text(NYM.to_owned())) else {
            panic!("{row}: the nym query's presentations: {vp_token:?}")
        };
        let [presentation] = presentations.as_slice() else {
            panic!("{row}: one ZkpPresentation: {presentations:?}")
        };
        verify(
            &VerifyInput {
                query: &zkp_query(vector),
                client_metadata: &metadata,
                session: &verifier_session(),
                presentation: &encode(presentation).expect("the presentation"),
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &TestVerifier,
        )
        .unwrap_or_else(|rejection| panic!("{row}: the Verifier's checks refuse: {rejection}"));
    }
}

/// The vector's credential as engine-host-match registers it under the store's id [`NYM`], each
/// form the formats it registers under.
fn registered(vector: &Vector) -> Vec<RegisteredCredential> {
    available(vector, Settings::default())
}

fn available(vector: &Vector, policy: Settings) -> Vec<RegisteredCredential> {
    let stored = serde_json::from_value(json!({
        "id": NYM, "format": "mso_mdoc", "data": vector.data(), "key_id": NYM
    }))
    .unwrap();
    let mut inventory = Inventory::default();
    inventory.replace(&[stored], &Documents::default()).unwrap();
    let settings = Settings {
        proofs: true,
        ..policy
    };
    Snapshot::read(&inventory, vector.proof_time().unix(), settings, |_, _| {
        Ok(())
    })
    .unwrap()
    .into_wallet()
    .credentials
}

/// The nym_auth rulebook, "Non-disclosure": a credential of the nym_auth `docType` registers
/// under `zkp_req` alone ("MUST NOT present ... other than in zkp_req"), and an item-layout PID
/// under its own format too ("MAY present the other data elements ... in that credential's own
/// format").
#[test]
fn an_item_layout_credential_registers_in_its_own_format_unless_it_is_nym_auths() {
    let [iso, reordered, pid] = item_vectors();
    for (vector, formats) in [
        (&vectors()[0], &["zkp_req"][..]),
        (&iso, &["zkp_req"]),
        (&reordered, &["zkp_req"]),
        (&pid, &["mso_mdoc", "zkp_req"]),
    ] {
        let registered = registered(vector);
        let named: Vec<&str> = registered.iter().map(|form| form.format.as_str()).collect();
        assert_eq!(named, formats, "{}", vector.name);
        assert!(
            registered.iter().all(|form| form.id == NYM),
            "{}: one stored credential",
            vector.name
        );
    }
    let used = || [NYM.to_owned()].into_iter().collect();
    let policy = |limit| Settings {
        exhausted: Some(limit),
        ..Settings::default()
    };
    let forms = available(&pid, policy(Exhausted::Disclosures(used())));
    assert_eq!(
        forms.iter().map(|f| f.format.as_str()).collect::<Vec<_>>(),
        ["zkp_req"]
    );
    assert!(available(&pid, policy(Exhausted::All(used()))).is_empty());
    let without_seed = available(
        &pid,
        Settings {
            proof_credentials: Some(Default::default()),
            ..Settings::default()
        },
    );
    assert_eq!(
        without_seed
            .iter()
            .map(|f| f.format.as_str())
            .collect::<Vec<_>>(),
        ["mso_mdoc"]
    );
}

/// The host of the item-layout PID as engine-host-match registers it, which proves.
fn pid_host(log: &Arc<Log>, pid: &Vector) -> WalletHost {
    WalletHost::new(
        Arc::clone(log),
        Some(wallet_of(registered(pid))),
        Acts::Return,
    )
    .proving(Proofs {
        seeds: vec![(NYM.to_owned(), pid.secret_seed())],
        devices: vec![(NYM.to_owned(), pid.device_key().to_bytes().into())],
        prove: Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        }),
    })
}

/// A plain `mso_mdoc` query of the PID's `docType` for `claim`, its id `pid`.
fn mdoc_query(pid: &Vector, claim: Json) -> Json {
    json!({"id": "pid", "format": "mso_mdoc",
        "meta": {"doctype_value": pid.doc_type()}, "claims": [{"path": claim}]})
}

/// The nym_auth rulebook, "Non-disclosure": a PID that carries `bsc` and `psc` presents its other
/// data elements in its own format, and answers a `zkp_req` query. `main` presented `given_name`
/// from such a PID. The `mso_mdoc` presentation asks no seed, and discloses `given_name` alone.
#[tokio::test]
async fn an_item_layout_pid_answers_an_mdoc_query_and_a_zkp_req_query() {
    let [_, _, pid] = item_vectors();
    let metadata = json!({"jwks": {"keys": [verifier_key()]}});

    let log = Arc::new(Log::default());
    let request = request_of(
        &metadata,
        &json!([mdoc_query(&pid, json!([pid.doc_type(), "given_name"]))]),
        "direct_post.jwt",
    );
    let run = run_request(Arc::clone(&log), pid_host(&log, &pid), &pid, request).await;
    assert_eq!(
        run.asks(),
        [
            "ask consent",
            "ask authentication Presence",
            "ask sign nym ES256"
        ],
        "an mso_mdoc presentation asks no seed"
    );
    let presented = run.presentation_of("pid");
    let document =
        StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(&presented)).expect("a DeviceResponse");
    let disclosed: Vec<(String, String)> = document
        .name_spaces()
        .iter()
        .flat_map(|space| {
            space
                .items()
                .iter()
                .map(|item| (space.name().to_string(), item.identifier().to_string()))
        })
        .collect();
    assert_eq!(
        disclosed,
        [(pid.doc_type().to_owned(), "given_name".to_owned())],
        "the asked element alone"
    );

    let log = Arc::new(Log::default());
    let request = request_of(
        &zkp_metadata(&pid),
        &json!([zkp_query(&pid)]),
        "direct_post.jwt",
    );
    let run = run_request(Arc::clone(&log), pid_host(&log, &pid), &pid, request).await;
    verify(
        &VerifyInput {
            query: &zkp_query(&pid),
            client_metadata: &zkp_metadata(&pid),
            session: &verifier_session(),
            presentation: &run.presentation(),
            now: pid.proof_time(),
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &[pid.trust_anchor()],
        },
        &TestVerifier,
    )
    .unwrap_or_else(|rejection| panic!("the Verifier's checks refuse: {rejection}"));
}

/// The nym_auth rulebook, "Non-disclosure": "A Wallet Unit MUST NOT disclose bsc or psc in a
/// presentation. A query that asks for either is invalid." The PID's `mso_mdoc` form discloses
/// neither.
#[tokio::test]
async fn an_mdoc_query_for_bsc_is_refused() {
    let [_, _, pid] = item_vectors();
    let metadata = json!({"jwks": {"keys": [verifier_key()]}});
    let log = Arc::new(Log::default());
    let request = request_of(
        &metadata,
        &json!([mdoc_query(&pid, json!(["eu.nym_auth.v1", "bsc"]))]),
        "direct_post.jwt",
    );
    let run = run_request(Arc::clone(&log), pid_host(&log, &pid), &pid, request).await;
    assert!(
        !run.asks().iter().any(|ask| ask.starts_with("ask sign")),
        "nothing signs: {:?}",
        run.asks()
    );
    let response = run.response();
    assert_eq!(response["error"], json!("invalid_request"), "{response}");
    assert!(response.get("vp_token").is_none(), "{response}");
}

/// WMP OpenID4x §§7.1–7.5. The wallet receives the authenticated request's
/// circuit choices and session, before any proof, secret or credential is asked.
#[cfg(feature = "wmp")]
#[tokio::test]
async fn relay_passes_the_verified_nym_request_to_its_wallet_once() {
    use common::{context, link, ok, start, Http, Sink, REQUEST_URI, SAN};
    use engine_oid4vp::{orchestrate, RemoteAnswer, RemoteRequest, RemoteWallet};

    struct Inspect;
    #[async_trait::async_trait]
    impl RemoteWallet for Inspect {
        async fn present<'a>(
            &self,
            _: &engine_core::runtime::FlowContext,
            request: RemoteRequest<'a>,
        ) -> Result<RemoteAnswer<'a>, wmp_core::handler::HandlerError> {
            let matched = request.match_params()["verified_request"].clone();
            let approval = approval::approve(request, "nym");
            let sign = approval.sign_params();
            assert_eq!(sign["verified_request"], matched);
            assert_eq!(sign["verified_request"]["signed"], true);
            assert_eq!(sign["verified_request"]["client_id"], SAN);
            assert_eq!(sign["verifier_session_id"], "test/session");
            assert!(sign["client_metadata"]["vp_formats_supported"]["zkp_req"].is_object());
            assert!(sign["verifier_jwk_thumbprint"].is_string());
            assert!(sign.get("selections").is_none());
            Ok(RemoteAnswer::Unmet)
        }
    }
    let log = Arc::new(Log::default());
    let request = common::zkp::zkp_request(&vectors()[0]);
    let http = Arc::new(Http::new(
        log.clone(),
        vec![(
            REQUEST_URI.to_owned(),
            ok("application/oauth-authz-req+jwt", request),
        )],
    ));
    let host = Arc::new(WalletHost::new(log, None, Acts::Dismiss));
    let ctx = context(host, http.clone(), Arc::new(Sink::default()));
    let uri = format!("{}&sessionId=test%2Fsession", link(SAN));
    orchestrate(&ctx, &start(json!({"request_uri":uri})), &Inspect)
        .await
        .expect("authenticated WMP request");
    let calls = http.requests.lock().expect("requests");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "GET");
}
