//! nym_auth 0.7's decoy-digest vectors (`test-vectors/nym_auth_v0.7/`: default, `_zero_psc`,
//! `_odd_y`) through the wallet's chain, up to the prover. The oracle is each vector's own
//! values: its `Sig_structure` over `DeviceAuthenticationBytes`, its device signature, E and C,
//! and `expected.pseudonyms_aes128`. `proving/e2e/tests/v07_proofs.rs` proves and verifies them.
//!
//! A credential outside the compact profile is refused with `credential_form`, and a seed that
//! opens no `bsc` with `seed_mismatch` (`systems/longfellow-nym_auth-0.7.md`, Section 9).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_catalogues::attestation::{TestedAttestation, Unreadable, Unusable};
use siros_zkp_catalogues::date::Date;
use siros_zkp_catalogues::layout::{DecoyFault, Layout};
use siros_zkp_catalogues::outcome::{ItemCode, ZkpError};
use siros_zkp_catalogues::presenter::Unanswerable;
use siros_zkp_catalogues::testing::v07::{answer07, prepared07, query07, vectors, Channel07};
use siros_zkp_catalogues::testing::{nym_query, Presenting};

#[test]
fn each_vector_reaches_the_prover_with_its_values() {
    for vector in vectors() {
        let name = vector.name;
        let mdoc = StoredMdoc::parse(&vector.data()).unwrap();
        assert_eq!(Layout::of(&mdoc), Some(Layout::DecoyDigest), "{name}");
        for channel in [Channel07::Redirect, Channel07::DcApi] {
            let prepared = prepared07(&vector, &query07(Some("13-17")), channel).unwrap();
            assert_eq!(
                prepared.data_to_sign().as_bytes(),
                vector.device_sig_structure(channel),
                "{name} {channel:?}"
            );
            assert_eq!(
                prepared.pseudonym().unwrap().as_bytes().as_slice(),
                vector.pseudonym(),
                "{name} {channel:?}"
            );
            let statement = prepared.statement();
            assert_eq!(statement.earliest, Date::parse("2008-10-28"), "{name}");
            assert_eq!(statement.cutoff, Date::parse("2013-10-27"), "{name}");
            prepared.job(&vector.device_signature(channel)).unwrap();
        }
    }
}

/// A `psc` under digestID 2 is outside the compact profile: the 0.7 reader refuses it before
/// it checks the signature.
#[test]
fn a_credential_outside_the_profile_is_credential_form() {
    let vector = &vectors()[0];
    let mut issuer_signed = URL_SAFE_NO_PAD.decode(vector.data()).unwrap();
    let psc = vector.json["commitments"]["psc"].as_str().unwrap();
    let mut needle = vec![0x01, 0x58, 0x20];
    needle.extend(siros_zkp_catalogues::testing::v07::unhex(psc));
    let at = issuer_signed
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    issuer_signed[at] = 0x02;
    let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(&issuer_signed)).unwrap();
    let refused = TestedAttestation::of(&mdoc, vector.proof_time()).unwrap_err();
    assert!(
        matches!(
            refused,
            Unusable::Unreadable(Unreadable::Decoy(DecoyFault::Byte(165)))
        ),
        "{refused:?}"
    );
    assert_eq!(refused.codes()[0].code(), "credential_form");
}

/// A seed with one flipped bit opens no `bsc`: the `pseudonym` item is refused with
/// `seed_mismatch`.
#[test]
fn a_tampered_opening_is_seed_mismatch() {
    let vector = &vectors()[0];
    let query = query07(Some("13-17"));
    let nym = nym_query(&query);
    let mut seed = vector.secret_seed();
    seed[0] ^= 0x01;
    let refused = answer07(vector, &query, &nym, &seed).unwrap_err();
    let Presenting::Unanswerable(Unanswerable::Failed(errors)) = refused else {
        panic!("{refused:?}");
    };
    assert!(
        matches!(
            errors.as_slice(),
            [ZkpError::Item {
                code: ItemCode::SeedMismatch,
                ..
            }]
        ),
        "{errors:?}"
    );
}

/// The age-only profile has no return handle, verifier input or pseudonym.
/// These fixtures were born on 2010-05-17 and use 2026-10-27 as the proof date.
#[test]
fn an_age_only_job_and_answer_omit_the_pseudonym_even_for_a_pid_without_psc() {
    use serde_json::json;
    use siros_zkp_catalogues::presenter::ProveError;
    use siros_zkp_catalogues::testing::{v07::item_vectors, TestProver, TestVerifier};
    use siros_zkp_catalogues::verifier_id::PseudonymValue;
    use siros_zkp_catalogues::verify::{
        verify, verify_for_issuer, Rejection, Tolerance, VerifyInput,
    };
    use siros_zkp_catalogues::wire::ProofAnswer;

    let [fixed, ..] = vectors();
    let [item, _, pid] = item_vectors();
    for vector in [fixed, item, pid.without_psc()] {
        let vector = vector.age_only();
        let channel = Channel07::Redirect;
        let query = vector.query(Some("16+"));
        let metadata = vector.client_metadata();
        let prepared = prepared07(&vector, &query, channel).unwrap();
        assert!(prepared.pseudonym().is_none());
        assert!(prepared.statement().verifier_input.is_none());
        let job = prepared
            .job(&vector.device_signature(channel))
            .unwrap()
            .encode()
            .unwrap();
        let answer = ProofAnswer::of(&job, &TestProver { fail: None })
            .encode()
            .unwrap();
        let ProofAnswer::Proved(mut output) = ProofAnswer::decode(&answer).unwrap() else {
            panic!("valid age assertion refused")
        };
        assert_eq!(output.pseudonym, None);
        let presentation = prepared.assemble(&output).unwrap().encode().unwrap();
        output.pseudonym = Some(PseudonymValue::new([1; 32]));
        assert_eq!(
            prepared.assemble(&output).unwrap_err(),
            ProveError::PseudonymMismatch
        );

        let input = VerifyInput {
            query: &query,
            client_metadata: &metadata,
            session: &vector.session(channel),
            presentation: &presentation,
            now: vector.proof_time(),
            tolerance: Tolerance::seconds(0, 0),
            trust_anchors: &[vector.trust_anchor()],
        };
        let verified = verify(&input, &TestVerifier).unwrap();
        assert!(verified.results.is_empty());
        assert_eq!(verified.system, vector.system());
        let approved = verified.issuer.certificate().der();
        let external = VerifyInput {
            trust_anchors: &[],
            ..input
        };
        assert_eq!(
            verify_for_issuer(&external, &TestVerifier, approved).unwrap(),
            verified
        );
        let mut wrong = approved.to_vec();
        *wrong.last_mut().unwrap() ^= 1;
        assert!(matches!(
            verify_for_issuer(&external, &TestVerifier, &wrong),
            Err(Rejection::IssuerKeySet(_))
        ));
        for changed in [
            VerifyInput {
                query: &vector.query(Some("17+")),
                ..input
            },
            VerifyInput {
                session: &vector.session(Channel07::DcApi),
                ..input
            },
        ] {
            assert!(matches!(
                verify(&changed, &TestVerifier),
                Err(Rejection::Proof(_))
            ));
        }
        assert!(prepared07(&vector, &vector.query(Some("17+")), channel).is_err());
        let mut with_return = query;
        with_return["_req"][0]["return"] = json!("adult");
        assert!(prepared07(&vector, &with_return, channel).is_err());
    }
}
