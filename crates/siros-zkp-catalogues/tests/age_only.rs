//! An SSC age assertion carries no value. A different circuit, request, signer,
//! session, or age bound must not validate it. The proving workspace exercises
//! the native cryptography; here the fixture prover binds all public inputs.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use serde_json::json;
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_catalogues::presenter::ProveError;
use siros_zkp_catalogues::registry::{Presentation, Shape};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::v07::{item_vectors, prepared07, vectors, Channel07};
use siros_zkp_catalogues::testing::{read_query, TestProver, TestVerifier};
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_catalogues::verify::{
    check_presentation, verify, verify_for_issuer, IssuerKeySetError, Rejection, Tolerance,
    VerifyInput,
};
use siros_zkp_catalogues::wire::ProofAnswer;
use siros_zkp_req::{ResultKey, ZkpFormats, ZkpReqQuery};

#[test]
fn age_only_produces_no_identifier_and_binds_the_original_offer() {
    for vector in vectors()
        .into_iter()
        .chain(item_vectors())
        .chain(item_vectors().map(|v| v.without_psc()))
        .map(|v| v.age_only())
    {
        let query = vector.query(Some("16+"));
        let metadata = vector.client_metadata();
        let now = vector.proof_time();
        let channel = Channel07::Redirect;
        let prepared = prepared07(&vector, &query, channel).unwrap();
        assert!(prepared.pseudonym().is_none());
        assert!(prepared.statement().verifier_input().is_none());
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
        let mut presentation = prepared.assemble(&output).unwrap();
        output.pseudonym = Some(PseudonymValue::new([1; 32]));
        assert_eq!(
            prepared.assemble(&output).unwrap_err(),
            ProveError::PseudonymMismatch
        );

        let cbor = presentation.encode().unwrap();
        let input = VerifyInput {
            query: &query,
            client_metadata: &metadata,
            session: &vector.session(channel),
            presentation: &cbor,
            now,
            tolerance: Tolerance::seconds(0, 0),
            trust_anchors: &[vector.trust_anchor()],
        };
        let verified = verify(&input, &TestVerifier).unwrap();
        assert!(verified.results().is_empty());
        assert_eq!(verified.statement().system(), vector.system());
        let checked = check_presentation(&query, &metadata, &cbor).unwrap();
        assert!(checked.asserts_age());
        assert_eq!(checked.proof_time(), now);
        assert_eq!(checked.system(), vector.system());
        let approved = verified.statement().issuer().certificate().der();
        assert_eq!(checked.issuer_der(), approved);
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
            Err(Rejection::IssuerKeySet(IssuerKeySetError::Unapproved))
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
                verify_for_issuer(&changed, &TestVerifier, approved),
                Err(Rejection::Proof(_))
            ));
        }
        let older = vector.query(Some("17+"));
        assert!(prepared07(&vector, &older, channel).is_err());
        let mut with_return = query.clone();
        with_return["_req"][0]["return"] = json!("adult");
        assert!(prepared07(&vector, &with_return, channel).is_err());

        presentation
            .results
            .push((ResultKey::new("nym"), Cbor::Bytes(vec![0; 32])));
        assert!(matches!(
            check_presentation(&query, &metadata, &presentation.encode().unwrap()),
            Err(Rejection::Structure(_))
        ));
    }
}

#[test]
fn holder_choice_selects_the_circuit_even_when_the_verifier_offers_both() {
    for (vector, age) in [
        (
            vectors().into_iter().next().unwrap(),
            NymAuthSystem::LongfellowV2CompactAge,
        ),
        (
            item_vectors().into_iter().last().unwrap(),
            NymAuthSystem::LongfellowV2ItemAge,
        ),
    ] {
        let vector = vector.v2();
        let mut query = vector.query(Some("16+"));
        query["_req_sets"] = json!([[0, 1], [1]]);
        for systems in [[vector.system(), age], [age, vector.system()]] {
            let mut metadata = vector.client_metadata();
            metadata["vp_formats_supported"]["zkp_req"]["system_id_values"] =
                json!(systems.map(|system| system.id().as_str().to_owned()));
            let formats = ZkpFormats::from_client_metadata(&metadata).unwrap();
            let query = read_query(&query, |q| ZkpReqQuery::parse(q).unwrap()).unwrap();
            let mdoc = StoredMdoc::parse(&vector.data()).unwrap();
            let presentation = Presentation::read(Shape::DEFAULT, &mdoc, query).unwrap();
            assert_eq!(
                presentation.select(&formats, Some(0)).unwrap(),
                vector.system()
            );
            assert_eq!(presentation.select(&formats, Some(1)).unwrap(), age);
            assert!(presentation.select(&formats, Some(2)).is_err());
        }
    }
}

#[test]
fn an_assertion_never_adds_a_return_handle_on_either_v2_profile() {
    let channel = Channel07::Redirect;
    for vector in vectors().into_iter().chain(item_vectors()) {
        let vector = vector.v2();
        let mut query = vector.query(Some("16+"));
        let metadata = vector.client_metadata();
        let prepared = prepared07(&vector, &query, channel).unwrap();
        let mut presentation = prepared
            .prove(
                &vector.device_signature(channel),
                &TestProver { fail: None },
            )
            .unwrap();
        assert_eq!(presentation.results.len(), 1);
        assert!(
            check_presentation(&query, &metadata, &presentation.encode().unwrap())
                .unwrap()
                .asserts_age()
        );
        query["_req"][1]["return"] = json!("adult");
        assert!(prepared07(&vector, &query, channel).is_err());
        presentation
            .results
            .push((ResultKey::new("adult"), Cbor::Bool(true)));
        assert!(matches!(
            check_presentation(&query, &metadata, &presentation.encode().unwrap()),
            Err(Rejection::Unsupported(
                siros_zkp_catalogues::system::Unsupported::AgeReturn
            ))
        ));
    }
}
