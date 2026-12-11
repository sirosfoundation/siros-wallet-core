//! `jobSystem`, run with `wasm-pack test --node`. The oracle is each system's identifier, which
//! names the SHA-256 of its circuit artifact (`systems/longfellow-nym_auth-0.7.md` and
//! `systems/longfellow-nym_auth-0.7-item.md`, Section 8). The jobs come from nym_auth 0.7's
//! vectors, prepared as the wallet's chain prepares them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use js_sys::Reflect;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_catalogues::testing::v07::{item_vectors, prepared07, vectors, Channel07};
use siros_zkp_req_wasm::job_system;

/// A member of a thrown refusal, as text.
fn member(thrown: &JsValue, name: &str) -> Option<String> {
    Reflect::get(thrown, &JsValue::from_str(name))
        .unwrap()
        .as_string()
}

/// Each layout's job names its system, and bytes that hold no job throw the refusal that `answer`
/// gives them.
#[wasm_bindgen_test]
fn a_job_names_its_system() {
    let [decoy, ..] = vectors();
    let [item, ..] = item_vectors();
    let cases = [
        (
            decoy,
            "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd",
        ),
        (
            item,
            "urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173",
        ),
    ];
    for (vector, system) in cases {
        let channel = Channel07::Redirect;
        let job = prepared07(&vector, &vector.query(Some("13-17")), channel)
            .expect("the vector prepares")
            .job(&vector.device_signature(channel))
            .expect("the job")
            .encode()
            .expect("the job encodes");
        assert_eq!(
            job_system(&job).map_err(|thrown| format!("{thrown:?}")),
            Ok(system.to_owned()),
            "{}",
            vector.name
        );
    }

    // An empty CBOR map: the job has no `system_id`.
    let Err(thrown) = job_system(&[0xa0]) else {
        panic!("an empty map is no job");
    };
    assert_eq!(member(&thrown, "kind").as_deref(), Some("prover"));
    assert_eq!(member(&thrown, "code").as_deref(), Some("prover_failed"));
    assert!(member(&thrown, "detail").is_some_and(|detail| detail.contains("system_id")));
}
