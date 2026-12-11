//! The WMP repository's transaction data hash vectors (`vectors/openid4x/transaction-data-hashes.json`).
//! Python's hashlib computed each case's hashes over the entry as received (B.3.3.1), so the
//! file is an oracle independent of this crate.

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value as Json;
use siros_openid4vp::hash::{self, HashesAlgRule, HashesError};
use siros_openid4vp::plugins::{JsonText, Member, MemberValue};

use crate::common::{parameters, request_of, test_queries, unsigned};

/// The vector file: under `WMP_VECTORS_DIR`, else under the sibling checkout `../../../wmp/vectors`.
fn vectors_file() -> PathBuf {
    let dir = match std::env::var_os("WMP_VECTORS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../wmp/vectors"),
    };
    dir.join("openid4x/transaction-data-hashes.json")
}

/// The file's cases.
#[derive(Deserialize)]
struct Cases {
    vectors: Vec<Case>,
}

/// One case: the entry as a request carries it, the JSON it decodes to, and its hash by each
/// algorithm the case names.
#[derive(Deserialize)]
struct Case {
    name: String,
    raw: String,
    json: String,
    hashes: serde_json::Map<String, Json>,
}

/// Each case's entry, read from a request that carries it. Each hash the case lists matches the
/// digest of the registry's algorithm of that name. The core's B.3.3.1 members for the entry
/// pass the Verifier's check: the hash by the algorithm the response names, else by sha-256.
#[test]
fn each_wmp_transaction_data_case_hashes_as_received() {
    let path = vectors_file();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "{}: {err}: checkout the wmp repository as a sibling, or set WMP_VECTORS_DIR",
            path.display()
        )
    });
    let cases: Cases =
        serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    assert!(!cases.vectors.is_empty(), "{}: no case", path.display());
    for case in &cases.vectors {
        let name = &case.name;
        let text = parameters(
            &test_queries(&["pay"]),
            &format!(r#""transaction_data":["{}"]"#, case.raw),
        );
        let received = unsigned(&text).unwrap_or_else(|err| panic!("{name}: {err}"));
        let request = request_of(&received).unwrap_or_else(|err| panic!("{name}: {err}"));
        let [entry] = request.entries() else {
            panic!(
                "{name}: the request holds {} entries",
                request.entries().len()
            );
        };
        let hashes = request.envelope().hashes();
        for (alg, want) in &case.hashes {
            let want = want
                .as_str()
                .unwrap_or_else(|| panic!("{name}: the {alg} hash is {want}, no string"));
            let algorithm = hashes
                .named(alg)
                .unwrap_or_else(|| panic!("{name}: the registry holds no {alg}"));
            assert_eq!(
                URL_SAFE_NO_PAD.encode(algorithm.digest(entry.raw().as_bytes())),
                want,
                "{name} {alg}"
            );
        }

        // B.3.3.1: `transaction_data_hashes_alg` is an array of Hash Name Strings, and sha-256
        // governs an entry without it.
        let decoded: Json =
            serde_json::from_str(&case.json).unwrap_or_else(|err| panic!("{name}: json: {err}"));
        let listed: Option<Vec<&str>> = match decoded.get("transaction_data_hashes_alg") {
            None => None,
            Some(Json::Array(names)) => Some(
                names
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .unwrap_or_else(|| panic!("{name}: {item} is no Hash Name String"))
                    })
                    .collect(),
            ),
            // A bare string breaks B.3.3.1's array. The core refuses the entry, and the engine
            // runs such a TS12 request on `main`'s path (engine-oid4vp `ts12`).
            Some(Json::String(_)) => {
                assert_eq!(
                    hash::members(&[entry], hashes),
                    Err(HashesError::Listed(HashesAlgRule::NotArray)),
                    "{name}"
                );
                continue;
            }
            Some(other) => panic!("{name}: transaction_data_hashes_alg is {other}"),
        };
        let members = hash::members(&[entry], hashes).unwrap_or_else(|err| panic!("{name}: {err}"));
        let written = members.iter().find_map(|(member, value)| match value {
            MemberValue::Text(text) if *member == Member::claim("transaction_data_hashes_alg") => {
                Some(text.as_str())
            }
            _ => None,
        });
        let used = match &listed {
            None => {
                assert_eq!(written, None, "{name}: the entry lists no algorithm");
                "sha-256"
            }
            Some(names) => {
                let used = written.unwrap_or_else(|| panic!("{name}: the response names none"));
                assert!(names.contains(&used), "{name}: {used} is not listed");
                used
            }
        };
        let hash = case
            .hashes
            .get(used)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{name}: the case holds no {used} hash"));
        let mut want = vec![(
            Member::claim("transaction_data_hashes"),
            MemberValue::Json(JsonText::parse(&format!(r#"["{hash}"]"#)).expect("JSON")),
        )];
        if listed.is_some() {
            want.push((
                Member::claim("transaction_data_hashes_alg"),
                MemberValue::Text(used.to_owned()),
            ));
        }
        assert_eq!(members.iter().cloned().collect::<Vec<_>>(), want, "{name}");
    }
}
