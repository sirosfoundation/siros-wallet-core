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

use common::zkp::{nym_host, run, verifier_session, zkp_metadata, zkp_query};
use common::Log;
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
