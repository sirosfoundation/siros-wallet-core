//! An engine host that proves presents nym_auth 0.7 on the engine's core path (design §10.4,
//! decision D2), with the 0.7 provers: the decoy-digest vectors, and the item-layout PID. The flow
//! is engine-oid4vp's: its scripted ports, the test Verifier's request by URI in
//! `direct_post.jwt`, and a host that answers the seed and proof asks. The host's prover proves
//! the job on siros-zkp-catalogues' wire. The Verifier's checks with the system's Verifier accept
//! the sealed presentation against the statement the Verifier rebuilds from its own request: the
//! circuits prove the pseudonym under the Verifier's own `verifier_id`.
//!
//! Slow, so ignored. `proving/scripts/fetch-artifacts.sh`, then
//! `cargo test --release --manifest-path proving/Cargo.toml -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../crates/engine-oid4vp/tests/common/mod.rs"]
mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::zkp::{nym_host, run, verifier_session, zkp_metadata, zkp_query};
use common::Log;
use siros_zkp_backend_longfellow::v07::{V07ItemProver, V07ItemVerifier, V07Prover, V07Verifier};
use siros_zkp_catalogues::artifact::{CircuitArtifact, Pinned};
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARTIFACT, V07_ITEM_ARTIFACT};
use siros_zkp_catalogues::testing::v07::{item_vectors, vectors};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;

fn artifact(directory: &str, artifact: &'static CircuitArtifact) -> Pinned {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts")
        .join(directory)
        .join(artifact.compressed.name);
    let bytes = std::fs::read(&file).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            file.display()
        )
    });
    Pinned::check(&artifact.compressed, bytes).unwrap()
}

#[tokio::test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
async fn an_engine_host_that_proves_presents_nym_auth_0_7_on_the_core_path() {
    let archive = artifact("longfellow-v07", &V07_ARTIFACT);
    let prover = Arc::new(V07Prover::load(&archive).unwrap());
    let verifier = V07Verifier::load(&archive).unwrap();
    for vector in vectors() {
        let name = vector.name;
        let log = Arc::new(Log::default());
        let proving = Arc::clone(&prover);
        let prove: common::Prove = Box::new(move |job| {
            ProofAnswer::of(job, proving.as_ref())
                .encode()
                .expect("the answer encodes")
        });
        let run = run(
            Arc::clone(&log),
            nym_host(&log, &vector, Some(prove)),
            &vector,
        )
        .await;
        assert!(run.sink.progress("legacy_path").is_empty(), "{name}");
        assert_eq!(
            run.asks().last().map(String::as_str),
            Some("ask proof nym"),
            "{name}"
        );
        let presentation = run.presentation();
        println!("{name}: presentation {} bytes", presentation.len());
        let verified = verify(
            &VerifyInput {
                query: &zkp_query(&vector),
                client_metadata: &zkp_metadata(&vector),
                session: &verifier_session(),
                presentation: &presentation,
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &verifier,
        )
        .unwrap_or_else(|rejection| panic!("{name}: the Verifier's checks refuse: {rejection}"));
        assert_eq!(
            verified.statement().system(),
            NymAuthSystem::LongfellowV07,
            "{name}"
        );
    }
}

/// The item-layout PID (`systems/longfellow-nym_auth-0.7-item.md`): a query for the PID's
/// `docType` and the item system, the asks in the order of decision D2, and the item Verifier's
/// checks.
#[tokio::test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
async fn an_engine_host_that_proves_presents_an_item_layout_pid_on_the_core_path() {
    let archive = artifact("longfellow-v07-item", &V07_ITEM_ARTIFACT);
    let prover = Arc::new(V07ItemProver::load(&archive).unwrap());
    let verifier = V07ItemVerifier::load(&archive).unwrap();
    let [_, _, pid] = item_vectors();
    assert_eq!(pid.doc_type(), "eu.europa.ec.eudi.pid.1");
    let log = Arc::new(Log::default());
    let proving = Arc::clone(&prover);
    let prove: common::Prove = Box::new(move |job| {
        ProofAnswer::of(job, proving.as_ref())
            .encode()
            .expect("the answer encodes")
    });
    let run = run(Arc::clone(&log), nym_host(&log, &pid, Some(prove)), &pid).await;
    assert!(run.sink.progress("legacy_path").is_empty());
    assert_eq!(
        run.asks(),
        [
            "ask consent",
            "ask authentication Presence",
            "ask seed nym",
            "ask sign nym ES256",
            "ask proof nym",
        ],
        "D2: the proof is asked once the device key signed"
    );
    let presentation = run.presentation();
    println!("pid: presentation {} bytes", presentation.len());
    for line in log.lines() {
        println!("pid log: {line}");
    }
    let verified = verify(
        &VerifyInput {
            query: &zkp_query(&pid),
            client_metadata: &zkp_metadata(&pid),
            session: &verifier_session(),
            presentation: &presentation,
            now: pid.proof_time(),
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &[pid.trust_anchor()],
        },
        &verifier,
    )
    .unwrap_or_else(|rejection| panic!("the Verifier's checks refuse: {rejection}"));
    assert_eq!(
        verified.statement().system(),
        NymAuthSystem::LongfellowV07Item
    );
}
