// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! OAuth Token Status List §§4.2, 5.1 and 8.3 through the wallet's registration API.

#![cfg(feature = "status-list")]

use engine_host_match::status::{CredentialStatus::*, IssuerKeys, StatusQuery};
use engine_host_match::{Documents, Inventory};
use serde_json::{json, Value};
use siros_testkit::jose::{compact_jws, scalar_jwk, P256Scalar};

const ISSUER: &str = "https://issuer.example";
const LIST: &str = "https://status.example/list";
const OTHER: &str = "https://other.example";
const NOW: u64 = 100;

fn key(octet: u8, kid: &str) -> Value {
    let mut jwk: Value =
        serde_json::from_str(&scalar_jwk(octet).unwrap().written_compact()).unwrap();
    jwk["kid"] = json!(kid);
    jwk
}

fn keys(entries: Value) -> Option<IssuerKeys> {
    IssuerKeys::parse(&json!({"keys":entries}).to_string())
}

fn sign(octet: u8, kid: &str, typ: &str, claims: &Value) -> String {
    let header = json!({"alg":"ES256","typ":typ,"kid":kid});
    compact_jws(
        &P256Scalar::new([octet; 32]).unwrap(),
        &header.to_string(),
        &claims.to_string(),
    )
    .unwrap()
}

fn query(issuer: &str, uri: &str, idx: u64, exp: u64) -> StatusQuery {
    let claims = json!({"iss":issuer,"vct":"urn:example:pid","exp":exp,
        "status":{"status_list":{"uri":uri,"idx":idx}}});
    let token = sign(7, "a", "dc+sd-jwt", &claims);
    let credential =
        serde_json::from_value(json!({"id":"pid","format":"dc+sd-jwt","data":format!("{token}~")}))
            .unwrap();
    let mut inventory = Inventory::default();
    inventory
        .update(&credential, &Documents::default())
        .unwrap();
    let record = inventory.get("pid").unwrap();
    record.status_query(issuer, NOW).unwrap()
}

fn claims(bits: u8, data: &str) -> Value {
    json!({"iss":ISSUER,"sub":LIST,"iat":90,"exp":120,"status_list":{"bits":bits,"lst":data}})
}

#[test]
fn one_list_serves_only_its_live_authenticated_references() {
    let keys = keys(json!([key(7, "a")])).unwrap();
    let first = query(ISSUER, LIST, 0, 110);
    let auth = first.authenticate(&keys).unwrap();
    let (valid, revoked, suspended) = (Some(Valid), Some(Revoked), Some(Suspended));
    // §4.2 gives the first two vectors. The last two encode [0x21,0] and [0,1,2].
    for (bits, data, expected) in [
        (1, "eNrbuRgAAhcBXQ", [revoked, valid, valid, revoked]),
        (2, "eNo76fITAAPfAgc", [revoked, suspended, valid, None]),
        (4, "eJxTZAAAAEQAIg", [revoked, suspended, valid, valid]),
        (8, "eJxjYGQCAAAHAAQ", [valid, revoked, suspended, None]),
    ] {
        let token = sign(7, "a", "statuslist+jwt", &claims(bits, data));
        let list = auth.verify(&token, NOW).unwrap();
        let lookup = |issuer, uri, index, exp, now| {
            let query = query(issuer, uri, index, exp);
            list.lookup(&query.authenticate(&keys).unwrap(), now)
        };
        for (index, status) in expected.into_iter().enumerate() {
            assert_eq!(lookup(ISSUER, LIST, index as u64, 110, NOW), status);
        }
        assert_eq!(lookup(ISSUER, LIST, u64::MAX, 110, NOW), None);
        assert_eq!(lookup(OTHER, LIST, 0, 110, NOW), None);
        assert_eq!(lookup(ISSUER, OTHER, 0, 110, NOW), None);
        assert_eq!(list.lookup(&auth, 110), None);
        assert_eq!(lookup(ISSUER, LIST, 0, 130, 120), None);
    }
}

#[test]
fn ambiguous_signers_and_invalid_lists_leave_status_unknown() {
    let q = query(ISSUER, LIST, 1, 110);
    let ambiguous = keys(json!([key(7, "a"), key(9, "a")]));
    assert!(ambiguous
        .as_ref()
        .and_then(|set| q.authenticate(set))
        .is_none());
    assert!(q
        .authenticate(&keys(json!([key(9, "a")])).unwrap())
        .is_none());
    let keys = keys(json!([key(7, "a"), key(9, "b")])).unwrap();
    let auth = q.authenticate(&keys).unwrap();
    let valid = claims(2, "eNo76fITAAPfAgc");
    for (octet, kid, typ) in [
        (9, "a", "statuslist+jwt"),
        (9, "b", "statuslist+jwt"),
        (7, "b", "statuslist+jwt"),
        (7, "a", "dc+sd-jwt"),
    ] {
        assert!(auth.verify(&sign(octet, kid, typ, &valid), NOW).is_none());
    }
    let verify = |payload: &Value| auth.verify(&sign(7, "a", "statuslist+jwt", payload), NOW);
    let mut refresh = valid.clone();
    refresh["ttl"] = json!(5);
    let list = verify(&refresh).unwrap();
    assert_eq!(list.expires_at(), Some(NOW + 5));
    assert!(list.lookup(&auth, NOW + 4).is_some());
    assert_eq!(list.lookup(&auth, NOW + 5), None);
    refresh["ttl"] = json!(600);
    assert_eq!(verify(&refresh).unwrap().expires_at(), Some(120));
    for (field, bad) in [
        ("sub", json!(OTHER)),
        ("iss", json!(OTHER)),
        ("iat", json!(101)),
        ("exp", json!(100)),
        ("nbf", json!(101)),
        ("ttl", json!(0)),
        ("aud", json!(OTHER)),
    ] {
        let mut payload = valid.clone();
        payload[field] = bad;
        assert!(verify(&payload).is_none(), "{field}");
    }
    // Invalid width, truncated checksum, changed checksum and trailing byte.
    for (bits, data) in [
        (3, "eNo76fITAAPfAgc"),
        (2, "eNo76fITAAPfAg"),
        (2, "eNo76fITAAPfAgg"),
        (2, "eNo76fITAAPfAgcA"),
    ] {
        assert!(
            verify(&claims(bits, data)).is_none(),
            "width {bits}, data {data}"
        );
    }
}
