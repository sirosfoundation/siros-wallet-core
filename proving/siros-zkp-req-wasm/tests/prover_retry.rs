//! The pin-retry contract (#146) and the match's usability filter (#161)
//! — wasm-bindgen tests, run with `wasm-pack test --node` (the same
//! runner presenter_chain.rs uses). The fixtures: the pinned circuits
//! artifact (`proving/artifacts/longfellow/circuits.zst`, fetched by
//! `proving/scripts/fetch-artifacts.sh` — embedded at compile time; wasm
//! has no std::fs), the testing module's mdoc fixtures, and garbage for
//! the failure arms.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_catalogues::system::NymAuthSystem;

/// The circuits artifact the Longfellow prover pins: the pinned bytes
/// (`proving/artifacts/longfellow/circuits.zst`, fetched by
/// `proving/scripts/fetch-artifacts.sh` — the same bytes the realeyes
/// page serves as `mdoc-circuits.zst`). Embedded at COMPILE time: wasm
/// has no std::fs, and the artifact is fetched, not committed — run
/// the script before the build.
fn circuits_zst() -> Vec<u8> {
    include_bytes!("../../artifacts/longfellow/circuits.zst").to_vec()
}

/// The loaded systems the JS surface reports (`ZkpProvers::systems`).
fn systems_of(provers: &siros_zkp_req_wasm::ZkpProvers) -> Vec<String> {
    provers.systems()
}

#[wasm_bindgen_test]
pub fn a_failed_load_poisons_nothing_the_table_stays_loadable() {
    // The failed arm: garbage bytes refuse the pin (the artifact_pin
    // host code), the table stays empty, and — the contract — a later
    // load with the real artifact succeeds on the SAME instance.
    let mut provers = siros_zkp_req_wasm::ZkpProvers::new().unwrap();
    assert_eq!(systems_of(&provers), Vec::<String>::new());

    let refused = provers.load_longfellow(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(refused.is_err(), "the garbage artifact refuses the pin");
    assert_eq!(
        systems_of(&provers),
        Vec::<String>::new(),
        "a failed load poisons nothing: no system is half-loaded"
    );

    // The retry on the same instance: the real artifact loads cleanly
    // after the failure — the wasm side holds no poison state.
    provers
        .load_longfellow(&circuits_zst())
        .expect("the real artifact loads after a failed one");
    assert!(
        systems_of(&provers).contains(&NymAuthSystem::LongfellowV1.id().to_string()),
        "the system is loaded after the retry: {:?}",
        systems_of(&provers)
    );
}

#[wasm_bindgen_test]
pub fn the_load_is_repeatedly_retriable() {
    // Failure and recovery alternate on one instance: fail, load,
    // fail again (a second garbage load over the loaded table), load
    // again — every sequence lands in the state the last call asked
    // for, never a stuck one.
    let mut provers = siros_zkp_req_wasm::ZkpProvers::new().unwrap();
    assert!(provers.load_longfellow(&[0x00]).is_err());
    provers.load_longfellow(&circuits_zst()).expect("load 1");
    assert!(provers.load_longfellow(&[0x00]).is_err());
    assert!(
        systems_of(&provers).contains(&NymAuthSystem::LongfellowV1.id().to_string()),
        "the failed reload leaves the loaded system intact"
    );
    provers.load_longfellow(&circuits_zst()).expect("load 2");
    assert_eq!(
        systems_of(&provers),
        vec![NymAuthSystem::LongfellowV1.id().to_string()],
        "one system: the reload replaces, never stacks"
    );
}

// ── credentialUsable (#161): the match's filter ─────────────────────────────
// The same credential half `prepare` tests (form, signature, validity), at
// the wasm's own clock — the SDK's #451 parity. The fixture's Default spec
// is valid 2026-01-01..2027-01-01; the expired variant narrows valid_until.

#[wasm_bindgen_test]
pub fn credential_usable_answers_usable_for_a_valid_mdoc() {
    let credential = siros_zkp_catalogues::testing::issue(
        &siros_zkp_catalogues::testing::Issuer::root(0x11, "Test Document Signer"),
        &siros_zkp_catalogues::testing::Spec::default(),
    );
    let answer = siros_zkp_req_wasm::presenter::credential_usable(&credential);
    let text: serde_json::Value =
        serde_wasm_bindgen::from_value(answer).expect("the answer serializes");
    assert_eq!(
        text["usable"],
        serde_json::json!(true),
        "the valid fixture is usable: {text}"
    );
}

#[wasm_bindgen_test]
pub fn credential_usable_refuses_an_expired_mdoc_with_the_validity_code() {
    // The fixture valid 2019..2020: expired at the wasm's own clock.
    let expired = siros_zkp_catalogues::testing::Spec {
        valid_from: "2019-01-01T00:00:00Z",
        valid_until: "2020-01-01T00:00:00Z",
        ..Default::default()
    };
    let credential = siros_zkp_catalogues::testing::issue(
        &siros_zkp_catalogues::testing::Issuer::root(0x11, "Test Document Signer"),
        &expired,
    );
    let answer = siros_zkp_req_wasm::presenter::credential_usable(&credential);
    let text: serde_json::Value =
        serde_wasm_bindgen::from_value(answer).expect("the answer serializes");
    assert_eq!(text["usable"], serde_json::json!(false));
    assert_eq!(
        text["code"],
        serde_json::json!("validity"),
        "the refusal names the validity test: {text}"
    );
}

#[wasm_bindgen_test]
pub fn credential_usable_refuses_garbage_with_the_form_code() {
    let answer = siros_zkp_req_wasm::presenter::credential_usable("not-an-mdoc");
    let text: serde_json::Value =
        serde_wasm_bindgen::from_value(answer).expect("the answer serializes");
    assert_eq!(text["usable"], serde_json::json!(false));
    assert_eq!(text["code"], serde_json::json!("credential_form"));
}
