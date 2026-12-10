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

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use common::zkp::{
    nym_host, request_of, run, run_request, verifier_session, zkp_metadata, zkp_query, NYM,
};
use common::{registered_wallet, verifier_key, Acts, Log, Proofs, WalletHost};
use engine_host_match::{register, Provisioned, Registration, Resolved, StoreCredential};
use engine_ports::RegisteredCredential;
use serde_json::{json, Value};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::host::Timestamp;
use siros_trust::TrustStore;
use siros_zkp_catalogues::testing::v07::Vector;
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

/// The vector's credential as engine-host-match registers it under the store's id [`NYM`], each
/// form the formats it registers under.
fn registered(vector: &Vector) -> Vec<RegisteredCredential> {
    let trust = TrustStore::parse("[]").expect("the empty store");
    let now = u64::try_from(vector.proof_time().unix()).expect("after the epoch");
    let stored = StoreCredential {
        store_id: NYM.to_owned(),
        format: "mso_mdoc".to_owned(),
        data: vector.data(),
        binding_kid: Some(NYM.to_owned()),
    };
    match register(
        &stored,
        &Resolved::default(),
        Provisioned {
            trust: &trust,
            now: Timestamp(now),
        },
    ) {
        Some(Registration::Registered(forms)) => forms.into_iter().collect(),
        other => panic!("{}: the vector registers, got {other:?}", vector.name),
    }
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
}

/// The host of the item-layout PID as engine-host-match registers it, which proves.
fn pid_host(log: &Arc<Log>, pid: &Vector) -> WalletHost {
    WalletHost::new(
        Arc::clone(log),
        Some(registered_wallet(registered(pid))),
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
fn mdoc_query(pid: &Vector, claim: Value) -> Value {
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
    );
    let run = run_request(Arc::clone(&log), pid_host(&log, &pid), &pid, request).await;
    assert_eq!(
        *run.legacy.starts.lock().expect("starts"),
        0,
        "the core path"
    );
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
    let request = request_of(&zkp_metadata(&pid), &json!([zkp_query(&pid)]));
    let run = run_request(Arc::clone(&log), pid_host(&log, &pid), &pid, request).await;
    assert_eq!(
        *run.legacy.starts.lock().expect("starts"),
        0,
        "the core path"
    );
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
