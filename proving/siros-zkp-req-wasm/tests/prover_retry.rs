//! The pin-retry contract (#146): a failed circuit-artifact load
//! poisons NOTHING in the wasm surface — the prover table stays
//! loadable, a later `load_longfellow` with good bytes succeeds, and
//! the presenter's stateless `prepare` never held the failure. The
//! *seam* (the mini-wallet's `ready()`, defeated by the JS module
//! map) is the poison vector found live; this suite pins the wasm
//! side's half of the contract so the seam fix has a stable engine
//! to land against.
//!
//! Run with `wasm-pack test --node` (the same runner
//! presenter_chain.rs uses). The fixture: the pinned artifact itself
//! (`proving/artifacts/longfellow/circuits.zst`, fetched by
//! `proving/scripts/fetch-artifacts.sh` — the same bytes the
//! realeyes page serves as `mdoc-circuits.zst`), embedded at compile
//! time (wasm has no std::fs), and a garbage artifact for the
//! failure arm.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_catalogues::system::NymAuthSystem;

/// The circuits artifact the Longfellow prover pins: the pinned bytes
/// (`proving/artifacts/longfellow/circuits.zst`, the same pin
/// `ZkpProvers::load_longfellow` enforces in production).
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
    let mut provers = siros_zkp_req_wasm::ZkpProvers::new();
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
    let mut provers = siros_zkp_req_wasm::ZkpProvers::new();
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
