//! The browser's circuit sources — a wasm-bindgen test, run with `wasm-pack test --node`. An app
//! checks an artifact's size and SHA-256 against the pin before use, and refuses one that does
//! not match (`systems/longfellow-nym_auth-0.7.md`, Section 8). The oracle is Section 8's
//! table: `nym_auth_mdoc_v07.lfa2.zst` has 152,142 bytes and SHA-256 `218a72de…34bd`.
//!
//! Node has `fetch` and `Response` but no Cache Storage. The test installs a `caches` and a
//! `fetch` that hold their files in maps, and reads the maps after each call.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use js_sys::{Function, Map, Reflect, Uint8Array};
use sha2::{Digest, Sha256};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

const SYSTEM: &str =
    "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd";
const NAME: &str = "nym_auth_mdoc_v07.lfa2.zst";
const BYTES: usize = 152_142;
const SHA256: &str = "218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd";
const MIRROR: &str = "https://mirror.example/circuits/";

/// The file `proving/scripts/fetch-artifacts.sh` fetched, embedded at compile time.
fn fetched() -> Vec<u8> {
    include_bytes!("../../artifacts/longfellow-v07/nym_auth_mdoc_v07.lfa2.zst").to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Installs the Cache Storage and the mirror: `caches.open(name)` gives a `Cache` over a map,
/// and `fetch(url)` answers the bytes `files` holds under `url`, or a 404.
fn install() -> (Map, Map) {
    let source = r#"
        class Cache {
            constructor() { this.files = new Map(); }
            async match(key) {
                const bytes = this.files.get(key);
                return bytes === undefined ? undefined : new Response(bytes);
            }
            async put(key, response) {
                this.files.set(key, new Uint8Array(await response.arrayBuffer()));
            }
            async delete(key) { return this.files.delete(key); }
        }
        class CacheStorage {
            constructor() { this.cache = new Cache(); }
            async open(name) { return this.cache; }
        }
        globalThis.Cache = Cache;
        globalThis.CacheStorage = CacheStorage;
        globalThis.caches = new CacheStorage();
        const files = new Map();
        globalThis.fetch = async (url) => {
            const bytes = files.get(url);
            return bytes === undefined ? new Response(null, { status: 404 }) : new Response(bytes);
        };
        return [globalThis.caches.cache.files, files];
    "#;
    let maps: js_sys::Array = Function::new_no_args(source)
        .call0(&JsValue::UNDEFINED)
        .unwrap()
        .unchecked_into();
    (maps.get(0).unchecked_into(), maps.get(1).unchecked_into())
}

fn held(map: &Map, key: &str) -> Option<Vec<u8>> {
    let value = map.get(&JsValue::from_str(key));
    (!value.is_undefined()).then(|| value.unchecked_into::<Uint8Array>().to_vec())
}

/// The `obtainProver` input for the 0.7 system: the cache `circuits` when `cache`, then
/// `mirrors`.
fn input(cache: bool, mirrors: &[&str]) -> JsValue {
    let mut input = serde_json::json!({ "system": SYSTEM, "mirrors": mirrors });
    if cache {
        input["cache"] = "circuits".into();
    }
    js_sys::JSON::parse(&input.to_string()).unwrap()
}

fn code(thrown: &JsValue) -> String {
    Reflect::get(thrown, &"code".into())
        .unwrap()
        .as_string()
        .unwrap()
}

#[wasm_bindgen_test]
async fn a_flipped_cached_copy_is_evicted_and_the_mirrors_kept() {
    let file = fetched();
    let mut flipped = file.clone();
    flipped[BYTES / 2] ^= 0x01;
    let (cached, mirrored) = install();
    let key = format!("{SHA256}-{NAME}");

    cached.set(&key.as_str().into(), &Uint8Array::from(flipped.as_slice()));
    let refused = siros_zkp_req_wasm::obtain_prover(input(true, &[]))
        .await
        .err()
        .expect("a flipped copy alone is refused");
    assert_eq!(code(&refused), "artifact_pin");
    assert!(held(&cached, &key).is_none(), "the flipped copy is evicted");

    cached.set(&key.as_str().into(), &Uint8Array::from(flipped.as_slice()));
    mirrored.set(
        &format!("{MIRROR}{NAME}").into(),
        &Uint8Array::from(file.as_slice()),
    );
    let prover = siros_zkp_req_wasm::obtain_prover(input(true, &[MIRROR]))
        .await
        .map_err(|e| code(&e))
        .unwrap();
    assert_eq!(prover.system(), SYSTEM);
    let kept = held(&cached, &key).expect("the mirror's copy is kept");
    assert_eq!(kept.len(), BYTES);
    assert_eq!(hex(&Sha256::digest(&kept)), SHA256);

    let mut provers = siros_zkp_req_wasm::ZkpProvers::new().unwrap();
    provers.add(prover).unwrap();
    assert_eq!(provers.systems(), vec![SYSTEM.to_owned()]);
}

#[wasm_bindgen_test]
async fn the_input_names_a_system_and_mirror_bases() {
    install();
    let unknown = input(false, &[MIRROR]);
    Reflect::set(&unknown, &"system".into(), &"urn:circuits:sha256:00".into()).unwrap();
    let thrown = siros_zkp_req_wasm::obtain_prover(unknown)
        .await
        .err()
        .unwrap();
    assert_eq!(code(&thrown), "unknown_system");
    let thrown = siros_zkp_req_wasm::obtain_prover(input(false, &["https://mirror.example/x"]))
        .await
        .err()
        .unwrap();
    assert_eq!(code(&thrown), "mirror_base");
}
