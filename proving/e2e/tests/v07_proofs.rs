//! nym_auth 0.7's decoy-digest vectors proved and verified (`systems/longfellow-nym_auth-0.7.md`;
//! the public rulebook's `test-vectors/nym_auth_v0.7/`): each vector in each session, through the
//! wallet's chain, the job and the answer on siros-zkp-catalogues' wire, the 0.7 prover and the
//! Verifier. The pseudonym is the vector's
//! `expected.pseudonyms_aes128`, and another session's statement refuses the proof.
//!
//! Slow, so ignored. `proving/scripts/fetch-artifacts.sh`, then
//! `cargo test --release --manifest-path proving/Cargo.toml -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_backend_longfellow::v07::{V07Prover, V07Verifier};
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::prover::{ProofFailure, ProofVerifier};
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARTIFACT};
use siros_zkp_catalogues::testing::v07::{
    client_metadata07, prepared07, query07, vectors, Channel07,
};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;

fn artifact() -> Pinned {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts/longfellow-v07/nym_auth_mdoc_v07.lfa2.zst");
    let bytes = std::fs::read(&file).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            file.display()
        )
    });
    Pinned::check(&V07_ARTIFACT.compressed, bytes).unwrap()
}

#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn the_vectors_prove_and_verify() {
    let archive = artifact();
    let prover = V07Prover::load(&archive).unwrap();
    let verifier = V07Verifier::load(&archive).unwrap();
    let range = "13-17";
    let query = query07(Some(range));
    let metadata = client_metadata07();
    for vector in vectors() {
        for channel in [Channel07::Redirect, Channel07::DcApi] {
            let label = format!("{} {channel:?}", vector.name);
            let prepared = prepared07(&vector, &query, channel).unwrap();
            let job = prepared.job(&vector.device_signature(channel)).unwrap();
            // A host's prover reads the job on the wire, and answers on the wire (design §10.4).
            let answer = ProofAnswer::of(&job.encode().unwrap(), &prover)
                .encode()
                .unwrap();
            let ProofAnswer::Proved(output) = ProofAnswer::decode(&answer).unwrap() else {
                panic!("{label}: the prover refused the job on the wire")
            };
            assert_eq!(
                output.pseudonym.as_ref().unwrap().as_bytes().as_slice(),
                vector.pseudonym(),
                "{label}"
            );
            println!(
                "{label}: zk_proof {} bytes",
                output.zk_proof.as_bytes().len()
            );
            let presentation = prepared.assemble(&output).unwrap().encode().unwrap();

            let session = vector.session(channel);
            let anchors = [vector.trust_anchor()];
            let input = VerifyInput {
                query: &query,
                client_metadata: &metadata,
                session: &session,
                presentation: &presentation,
                now: DateTime::from_unix(vector.proof_time().unix() + 5).unwrap(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &anchors,
            };
            let verified = verify(&input, &verifier).unwrap();
            assert_eq!(
                verified.statement().system(),
                NymAuthSystem::LongfellowV07,
                "{label}"
            );
            assert!(
                verified
                    .results()
                    .iter()
                    .any(|(handle, value)| *handle == "nym"
                        && *value == Cbor::Bytes(vector.pseudonym())),
                "{label}"
            );

            // Another session's statement: e2 seeds the transcript and fills the signature
            // circuit's slots, so a circuit's proof fails.
            let other = match channel {
                Channel07::Redirect => Channel07::DcApi,
                Channel07::DcApi => Channel07::Redirect,
            };
            let elsewhere = prepared07(&vector, &query, other).unwrap();
            assert_ne!(
                elsewhere.statement().challenge_digest(),
                job.statement().challenge_digest()
            );
            assert_eq!(
                verifier.verify(
                    elsewhere.statement(),
                    output.pseudonym.as_ref().unwrap(),
                    &output.zk_proof
                ),
                Err(ProofFailure::Invalid),
                "{label}"
            );
        }
    }
}
