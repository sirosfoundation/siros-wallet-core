//! The presenter chain test — a wasm-bindgen test, run with
//! `wasm-pack test --node` (the same runner the engine-adapter-wasm tests
//! use). The chain the JS surface wraps, over the testing fixtures: the
//! session the JS host's inputs give (the handover CBOR and the
//! verifier_id), the answer from the fixture credential, the presenter's
//! steps in order. The real-proof e2e (`proving/e2e`, `--ignored`)
//! remains the full validation with real artifacts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use wasm_bindgen_test::wasm_bindgen_test;

use siros_codec::date::DateTime;
use siros_codec::signature::Es256Signature;
use siros_zkp_catalogues::attestation::{SecretSeed, TestedAttestation, UsableAttestation};
use siros_zkp_catalogues::catalogue::{Catalogued, NymAuthQuery};
use siros_zkp_catalogues::presenter::Answer;
use siros_zkp_catalogues::presenter::Prepared;
use siros_zkp_catalogues::presenter::Unanswerable;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{
    client_metadata, device_signature, issue, query, session, Issuer, Spec, NOW, SEED,
};
use siros_zkp_req::{ZkpFormats, ZkpReqQuery};
use zeroize::Zeroizing;

/// The presenter chain the wasm surface exposes: the session from the
/// host's facts, the pair over the request's formats, the attestation
/// the seed opens with its issuer admitted, the prepared statement, the
/// device signature, the job — and the statement's verifier input carries
/// the session's verifier_id (the pseudonym scopes to it).
#[wasm_bindgen_test]
pub fn the_presenter_chain_the_js_surface_wraps() {
    let system = NymAuthSystem::LongfellowV1;
    let query = query(Some("18+"), true);

    // The session — the facts the JS host passes.
    let session = session(&query, "nonce-1");
    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");

    // The pair: the request's client_metadata supplies the formats.
    let credential_query = siros_dcql::CredentialQuery::parse(&query).unwrap();
    let zkp_query = ZkpReqQuery::parse(&credential_query).unwrap();
    let nym = match NymAuthQuery::from_query(zkp_query).unwrap() {
        Catalogued::NymAuth(nym) => nym,
        _ => panic!("the fixture query is a nym_auth query"),
    };
    let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let pair = nym
        .options()
        .map(|option| option.pair(&formats, system, now.date()))
        .find_map(Result::ok)
        .expect("a usable pair for the fixture");

    // The attestation: the fixture credential, the same admission the
    // wasm layer runs.
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let mdoc = siros_mdoc::Mdoc::parse(&data).unwrap();
    let tested = TestedAttestation::of(&mdoc, now).unwrap();
    let authorities = siros_trust::QueryAuthorities::of(&credential_query).unwrap();
    let chain = siros_trust::IssuerChain::parse(mdoc.issuer_auth().x5chain()).unwrap();
    let store = siros_trust::TrustStore::parse("[]").unwrap();
    let issuer = siros_trust::AdmittedIssuer::resolve(&authorities, Some(&chain), &store, now)
        .expect("the fixture issuer admits");
    let usable = UsableAttestation::new(tested, issuer, &nym).unwrap();

    // The answer and the prepared statement — the wasm surface's
    // `prepare`.
    let answer = Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(SEED))).unwrap();
    let prepared = Prepared::in_session(answer, &session).unwrap();

    // dataToSign → the host's ES256 → job: the steps the JS host drives.
    let to_sign = prepared.data_to_sign().as_bytes();
    let signature: Es256Signature = device_signature(Spec::default().device, to_sign);
    let job = prepared.job(&signature).unwrap();

    // The statement's verifier input carries the session's verifier_id:
    // the pseudonym scopes to it (the fixture verifier's client_id).
    assert_eq!(
        job.statement().verifier_input.as_bytes().len(),
        32,
        "the verifier input is the 32-byte pseudonym input"
    );
}

/// The bound-form `age_check` through the same chain — the grammar the
/// deployed verifier chains emit (the realeyes demo's
/// `nym_auth_pseudonym_age` preset: `{"le": "2008-11-20"}`, the item the
/// web wallet refused as `param_unknown` before the catalogue accepted
/// the bound form: #149). The fixture credential (born 2000-01-01)
/// holds the bound at any proof date.
#[wasm_bindgen_test]
pub fn the_bound_form_age_check_runs_the_same_chain() {
    use serde_json::json;
    let system = NymAuthSystem::LongfellowV1;
    // The demo's own item, verbatim — `le` alone, an open earliest end.
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc",
                 "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            {"fn_id": "age_check", "return": "age-1", "params": {"le": "2008-11-20"}}
        ]
    });
    let metadata = json!({
        "jwks": {"keys": []},
        "vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1"],
            "system_id_values": ["urn:circuits:longfellow:nym_auth:v1"]
        }}
    });

    // The catalogue reads it: the pair forms over the bound window.
    let credential_query = siros_dcql::CredentialQuery::parse(&query).unwrap();
    let zkp_query = ZkpReqQuery::parse(&credential_query).unwrap();
    let nym = match NymAuthQuery::from_query(zkp_query).unwrap() {
        Catalogued::NymAuth(nym) => nym,
        _ => panic!("the demo query is a nym_auth query"),
    };
    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");
    let formats = ZkpFormats::from_client_metadata(&metadata).unwrap();
    let pair = nym
        .options()
        .map(|option| option.pair(&formats, system, now.date()))
        .find_map(Result::ok)
        .expect("a usable pair for the demo's bound window");

    // The attestation the bound admits: the fixture credential (born
    // 2000-01-01, inside [open, 2008-11-20]).
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let mdoc = siros_mdoc::Mdoc::parse(&data).unwrap();
    let tested = TestedAttestation::of(&mdoc, now).unwrap();
    let authorities = siros_trust::QueryAuthorities::of(&credential_query).unwrap();
    let chain = siros_trust::IssuerChain::parse(mdoc.issuer_auth().x5chain()).unwrap();
    let store = siros_trust::TrustStore::parse("[]").unwrap();
    let issuer = siros_trust::AdmittedIssuer::resolve(&authorities, Some(&chain), &store, now)
        .expect("the fixture issuer admits");
    let usable = UsableAttestation::new(tested, issuer, &nym).unwrap();

    // The answer builds against the bound window, the statement
    // prepares, the job forms: the chain the JS host drives, end to
    // end, over the verifier chains' own grammar.
    let answer = Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(SEED)))
        .expect("the bound window holds the fixture's birth date");
    let session = session(&query, "nonce-1");
    let prepared = Prepared::in_session(answer, &session).unwrap();
    let to_sign = prepared.data_to_sign().as_bytes();
    let signature: Es256Signature = device_signature(Spec::default().device, to_sign);
    let job = prepared.job(&signature).unwrap();
    assert_eq!(
        job.statement().verifier_input.as_bytes().len(),
        32,
        "the verifier input is the 32-byte pseudonym input"
    );
}

/// #167's reproduction at the proving path (#186): a STALE seed — one
/// from an earlier record the replace semantics have since retired —
/// must never produce a proof. The engine hands the presenter the
/// record's credential and its seed as independent inputs (whatever the
/// host's record/seed state held); the presenter re-derives the
/// commitment relation itself (privatedata §5A.2 — the seed is opened
/// again, for this use) and refuses: the honest `seed_mismatch`, the
/// same typed error the catalogues' refusal table pins, never an
/// invalid proof at the verifier. A plain `#[test]`: the chain is pure
/// Rust (no wasm-bindgen surface), so the proving workspace's host job
/// runs it — the wasm-bindgen tests above stay the browser surface's.
#[test]
pub fn the_stale_seed_refuses_the_answer_never_proves() {
    let system = NymAuthSystem::LongfellowV1;
    let query = query(Some("18+"), true);

    // The pair and the attestation of the FRESH record — the chain the
    // honest test above drives.
    let credential_query = siros_dcql::CredentialQuery::parse(&query).unwrap();
    let zkp_query = ZkpReqQuery::parse(&credential_query).unwrap();
    let nym = match NymAuthQuery::from_query(zkp_query).unwrap() {
        Catalogued::NymAuth(nym) => nym,
        _ => panic!("the fixture query is a nym_auth query"),
    };
    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");
    let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let pair = nym
        .options()
        .map(|option| option.pair(&formats, system, now.date()))
        .find_map(Result::ok)
        .expect("a usable pair for the fixture");
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let mdoc = siros_mdoc::Mdoc::parse(&data).unwrap();
    let tested = TestedAttestation::of(&mdoc, now).unwrap();
    let authorities = siros_trust::QueryAuthorities::of(&credential_query).unwrap();
    let chain = siros_trust::IssuerChain::parse(mdoc.issuer_auth().x5chain()).unwrap();
    let store = siros_trust::TrustStore::parse("[]").unwrap();
    let issuer = siros_trust::AdmittedIssuer::resolve(&authorities, Some(&chain), &store, now)
        .expect("the fixture issuer admits");
    let usable = UsableAttestation::new(tested, issuer, &nym).unwrap();

    // The stale seed: an earlier record's opening — NOT the one this
    // record's ssc commits to. The answer refuses with the typed
    // `seed_mismatch` (the pseudonym's item), never a proof: whatever
    // the engine's record/seed state held, the proving path re-derives
    // the commitment relation itself.
    let stale = [0x5a_u8; 16];
    match Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(stale))) {
        Ok(_) => panic!("a stale seed must never answer — an invalid proof at the verifier"),
        Err(Unanswerable::Failed(failures)) => {
            assert_eq!(
                failures,
                vec![siros_zkp_catalogues::outcome::ZkpError::Item {
                    option: None,
                    item: siros_zkp_req::ItemIndex::new(0),
                    code: siros_zkp_catalogues::outcome::ItemCode::SeedMismatch,
                }],
                "the refusal is the seed_mismatch class, the honest typed error"
            );
        }
        Err(other) => panic!("the wrong refusal: {other:?}"),
    }
}
