//! Exercise the standalone boundary with the public v0.7 transcript vectors
//! and the test verifier that binds every statement input.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::json;
use siros_mdoc::Thumbprint;
use siros_trust::TrustStore;
use siros_zkp_catalogues::{
    attestation::SecretSeed,
    date::DateTime,
    standalone::{session, Channel, Credential, Request},
    system::NymAuthSystem,
    testing::{
        v07::{unhex, vectors, Channel07},
        TestProver, TestVerifier,
    },
    verifier_id::VerifierIdForm,
    verify::Tolerance,
};
use zeroize::Zeroizing;

#[test]
fn the_actual_channel_and_response_key_reproduce_both_handovers() {
    let [vector, ..] = vectors();
    let sessions = &vector.json["sessions"];
    let redirect = &sessions["redirect"]["inputs"];
    let raw = unhex(redirect["jwk_thumbprint"].as_str().unwrap());
    let key = Thumbprint::parse(&URL_SAFE_NO_PAD.encode(&raw)).unwrap();
    assert!(Thumbprint::parse(&URL_SAFE_NO_PAD.encode(&raw[1..])).is_err());
    let uri = redirect["response_uri"].as_str().unwrap();
    let origin = sessions["dcapi"]["inputs"]["origin"].as_str().unwrap();
    for (channel, expected) in [
        (Channel::Redirect(uri), Channel07::Redirect),
        (Channel::DcApi(origin), Channel07::DcApi),
    ] {
        let bound = session(
            redirect["client_id"].as_str().unwrap(),
            redirect["nonce"].as_str().unwrap(),
            channel,
            key,
            VerifierIdForm::X509SanDns,
            None,
            None,
        )
        .unwrap();
        assert_eq!(bound, vector.session(expected));
    }
}

#[test]
fn local_prove_and_verify_bind_the_session_clock_and_issuer() {
    let [vector, ..] = vectors();
    let mut request = Request {
        query: vector.query(None),
        client_metadata: vector.client_metadata(),
        session: vector.session(Channel07::DcApi),
        option: None,
    };
    let now = vector.proof_time();
    let presentation = request
        .prove(
            Credential {
                issuer_signed: &vector.data(),
                seed: &SecretSeed::new(Zeroizing::new(vector.secret_seed())),
                issuer_trust_store: &TrustStore::parse("[]").unwrap(),
            },
            &[vector.system()],
            now,
            |bytes| {
                assert_eq!(bytes, vector.device_sig_structure(Channel07::DcApi));
                Ok(vector.device_signature(Channel07::DcApi))
            },
            &TestProver { fail: None },
        )
        .unwrap();
    let verify = |original: &Request, clock, anchors| {
        original.verify(
            &presentation,
            clock,
            Tolerance::seconds(0, 60),
            anchors,
            &TestVerifier,
        )
    };
    let anchors = &[vector.trust_anchor()];
    let verified = verify(&request, now, anchors).unwrap();
    assert_eq!(verified.results.len(), 1);
    assert_eq!(verified.system, vector.system());
    assert_eq!(verify(&request, now, &[]).err(), Some("issuer_key_set"));
    let late = DateTime::from_unix(now.unix() + 61).unwrap();
    assert_eq!(verify(&request, late, anchors).err(), Some("proof_time"));
    request.session = vector.session(Channel07::Redirect);
    assert_eq!(verify(&request, now, anchors).err(), Some("proof_invalid"));
}

#[test]
fn can_prove_explains_the_failed_check_only_to_the_holder() {
    let [vector, ..] = vectors();
    let mut request = Request {
        query: vector.query(Some("99+")),
        client_metadata: vector.client_metadata(),
        session: vector.session(Channel07::Redirect),
        option: None,
    };
    let now = vector.proof_time();
    let enabled = &[vector.system()];
    let store = TrustStore::parse("[]").unwrap();
    let data = vector.data();
    let seed = SecretSeed::new(Zeroizing::new(vector.secret_seed()));
    let credential = || Credential {
        issuer_signed: &data,
        seed: &seed,
        issuer_trust_store: &store,
    };
    assert_eq!(
        request.can_prove(credential(), enabled, now),
        Err("age_out_of_range")
    );
    assert_eq!(
        request.prepare(credential(), enabled, now).err(),
        Some("credential")
    );
    assert_eq!(
        request.prove(
            credential(),
            enabled,
            now,
            |_| Err("unexpected_signing"),
            &TestProver { fail: None },
        ),
        Err("credential")
    );

    request.query = vector.query(Some("16+"));
    assert_eq!(
        request.can_prove(credential(), enabled, now),
        Ok(vector.system())
    );
    let wrong = Credential {
        seed: &SecretSeed::new(Zeroizing::new([0x5a; 16])),
        ..credential()
    };
    assert_eq!(request.can_prove(wrong, enabled, now), Err("seed_mismatch"));
    let expired = DateTime::from_unix(now.unix() + 50 * 365 * 86400).unwrap();
    assert_eq!(
        request.can_prove(credential(), enabled, expired),
        Err("validity")
    );
}

#[test]
fn the_selected_option_cannot_gain_a_pseudonym_or_switch_systems() {
    let [vector, ..] = vectors();
    let mut query = vector.query(Some("16+"));
    query["_req_sets"] = json!([[0], [1]]);
    let mut metadata = vector.client_metadata();
    let formats = &mut metadata["vp_formats_supported"]["zkp_req"];
    let age = NymAuthSystem::LongfellowV2Age;
    formats["system_id_values"] = json!([vector.system().id().as_str(), age.id().as_str()]);
    formats["proof_backend_values"] = json!([
        vector.system().backends()[0].as_str(),
        age.backends()[0].as_str()
    ]);
    let mut request = Request {
        query,
        client_metadata: metadata,
        session: vector.session(Channel07::Redirect),
        option: None,
    };
    let store = TrustStore::parse("[]").unwrap();
    let data = vector.data();
    let seed = SecretSeed::new(Zeroizing::new(vector.secret_seed()));
    let credential = || Credential {
        issuer_signed: &data,
        seed: &seed,
        issuer_trust_store: &store,
    };
    let now = vector.proof_time();

    assert_eq!(
        request.can_prove(credential(), &NymAuthSystem::ALL, now),
        Err("option_required")
    );
    assert_eq!(
        request
            .prepare(credential(), &NymAuthSystem::ALL, now)
            .err(),
        Some("option_required")
    );
    request.option = Some(1);
    assert_eq!(
        request.can_prove(credential(), &NymAuthSystem::STABLE, now),
        Err("no_usable_pair")
    );
    assert_eq!(
        request.can_prove(credential(), &NymAuthSystem::ALL, now),
        Ok(age)
    );
    let prepared = request
        .prepare(credential(), &NymAuthSystem::ALL, now)
        .unwrap();
    assert_eq!(prepared.statement().system, age);
    assert!(prepared.statement().verifier_input.is_none());
    assert!(prepared.pseudonym().is_none());
    let signed = vector.device_signature(Channel07::Redirect);
    let presentation = prepared
        .prove(&signed, &TestProver { fail: None })
        .unwrap()
        .encode()
        .unwrap();
    let checked = request.check(&presentation).unwrap();
    let verified = checked
        .verify(
            &request.session,
            now,
            Tolerance::seconds(0, 0),
            &[vector.trust_anchor()],
            &TestVerifier,
        )
        .unwrap();
    assert!(verified.results.is_empty());
    assert_eq!(verified.req_set.unwrap().value(), 1);
    request.option = Some(0);
    assert_eq!(request.check(&presentation).err(), Some("option_mismatch"));

    request.query["_req"][1]["params"]["range"] = json!("99+");
    assert_eq!(
        request.can_prove(credential(), &NymAuthSystem::ALL, now),
        Ok(vector.system())
    );
    request.option = Some(1);
    assert_eq!(
        request.can_prove(credential(), &NymAuthSystem::ALL, now),
        Err("age_out_of_range")
    );
}
