//! nym_auth 0.7's decoy-digest vectors proved and verified (`systems/longfellow-nym_auth-0.7.md`;
//! the public rulebook's `test-vectors/nym_auth_v0.7/`): each vector in each session, through the
//! wallet's chain, the 0.7 prover and the Verifier. The public reference's own Verifier accepts
//! each proof too, and the pseudonym is the vector's `expected.pseudonyms_aes128`.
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
use siros_zkp_catalogues::prover::{ProofFailure, ProofVerifier, Prover};
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARTIFACT};
use siros_zkp_catalogues::testing::v07::{
    client_metadata07, prepared07, query07, unhex, vectors, Channel07, Vector,
};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};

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

/// The reference's request for the vector's statement in `channel`: its session's inputs, the
/// range, `proof_time` and the Document Signer's key.
fn reference_request(vector: &Vector, channel: Channel07, range: &str) -> nym_auth_zk_v07::Request {
    let json = &vector.json;
    let text = |pointer: &str| json.pointer(pointer).unwrap().as_str().unwrap().to_owned();
    let key = |coordinate: &str| -> [u8; 32] {
        unhex(&text(&format!("/keys/document_signer/{coordinate}")))
            .try_into()
            .unwrap()
    };
    let thumbprint = |at: &str| -> Option<[u8; 32]> { unhex(&text(at)).try_into().ok() };
    let session = match channel {
        Channel07::Redirect => nym_auth_zk_v07::Session::Redirect {
            client_id: text("/sessions/redirect/inputs/client_id"),
            nonce: text("/sessions/redirect/inputs/nonce"),
            jwk_thumbprint: thumbprint("/sessions/redirect/inputs/jwk_thumbprint"),
            response_uri: text("/sessions/redirect/inputs/response_uri"),
        },
        Channel07::DcApi => nym_auth_zk_v07::Session::DcApi {
            origin: text("/sessions/dcapi/inputs/origin"),
            nonce: text("/sessions/dcapi/inputs/nonce"),
            jwk_thumbprint: thumbprint("/sessions/dcapi/inputs/jwk_thumbprint"),
        },
    };
    nym_auth_zk_v07::Request {
        issuer_key: (key("x"), key("y")),
        proof_time: text("/expected/age_check/proof_time"),
        age_range: Some(nym_auth_zk_v07::AgeRange::parse(range).unwrap()),
        verifier_id: text("/expected/pseudonym_inputs/verifier_id"),
        session,
    }
}

#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn the_vectors_prove_and_verify() {
    let archive = artifact();
    let prover = V07Prover::load(&archive).unwrap();
    let verifier = V07Verifier::load(&archive).unwrap();
    let reference = nym_auth_zk_v07::Verifier::load().unwrap();
    let range = "13-17";
    let query = query07(Some(range));
    let metadata = client_metadata07();
    for vector in vectors() {
        for channel in [Channel07::Redirect, Channel07::DcApi] {
            let label = format!("{} {channel:?}", vector.name);
            let prepared = prepared07(&vector, &query, channel).unwrap();
            let job = prepared.job(&vector.device_signature(channel)).unwrap();
            let output = prover.prove(&job).unwrap();
            assert_eq!(
                output.pseudonym.as_bytes().as_slice(),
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
            assert_eq!(verified.system, NymAuthSystem::LongfellowV07, "{label}");
            assert!(
                verified
                    .results
                    .iter()
                    .any(|(handle, value)| *handle == "nym"
                        && *value == Cbor::Bytes(vector.pseudonym())),
                "{label}"
            );

            reference
                .verify(
                    &reference_request(&vector, channel, range),
                    &nym_auth_zk_v07::Presentation {
                        pseudonym: *output.pseudonym.as_bytes(),
                        proof: output.zk_proof.as_bytes().to_vec(),
                    },
                )
                .unwrap_or_else(|e| panic!("{label}: the reference refuses: {e}"));

            // Another session's statement: e2 seeds the transcript and fills the signature
            // circuit's slots, so a circuit's proof fails.
            let other = match channel {
                Channel07::Redirect => Channel07::DcApi,
                Channel07::DcApi => Channel07::Redirect,
            };
            let mut elsewhere = job.statement().clone();
            elsewhere.challenge_digest = prepared07(&vector, &query, other)
                .unwrap()
                .statement()
                .challenge_digest
                .clone();
            assert_eq!(
                verifier.verify(&elsewhere, &output.pseudonym, &output.zk_proof),
                Err(ProofFailure::Invalid),
                "{label}"
            );
        }
    }
}
