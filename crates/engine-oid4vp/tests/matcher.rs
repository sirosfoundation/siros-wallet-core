//! OpenID4VP §6.2 and §6.4.2. Query candidates survive an unsatisfied required set.
//! Live credential withdrawal must change search results without re-registration.

use engine_host_match::{Documents, Inventory, Unavailable};
use engine_oid4vp::matcher::{Exclusion, Exhausted, Settings, Snapshot};
use engine_ports::StoredCredential;
use serde_json::json;
use siros_openid4vp::json::Node;

#[test]
fn candidates_are_independent_of_combinations_and_follow_live_status() {
    let view = Node::parse(r#"{"type":"https://example.org/id","metadata":{},"values":{"given_name":"Jane"},"alg":"ES256","key_alg":"ES256"}"#).unwrap();
    let data = siros_testkit::sd_jwt_issuer::issue(&view).unwrap();
    let records = ["one", "two"].map(|id| {
        serde_json::from_value::<StoredCredential>(json!({
            "id": id, "format": "dc+sd-jwt", "data": data, "key_id":"key"
        }))
        .unwrap()
    });
    let mut held = Inventory::default();
    held.replace(&records, &Documents::default()).unwrap();
    let snapshot = |withdrawn: &str| {
        Snapshot::read(&held, 1_796_860_800, Settings::default(), |id, _| {
            if id == withdrawn {
                Err(Unavailable::Revoked)
            } else {
                Ok(())
            }
        })
        .unwrap()
    };
    let query = |id: &str, vct: &str| json!({"id":id,"format":"dc+sd-jwt","meta":{"vct_values":[vct]},"claims":[{"path":["given_name"]}]});
    let pid = query("identity", "https://example.org/id");
    let other = query("school", "https://example.org/student");
    let partial = snapshot("")
        .dcql(&json!({"credentials":[pid, other]}).to_string())
        .unwrap();
    assert!(!partial.satisfiable);
    assert_eq!(partial.candidates[0].ids, ["one", "two"]);
    assert!(partial.candidates[1].ids.is_empty());

    let limits = Settings {
        exhausted: Some(Exhausted::Disclosures(
            ["one".to_owned()].into_iter().collect(),
        )),
        ..Settings::default()
    };
    let next = Snapshot::read(&held, 1_796_860_800, limits, |_, _| Ok(()))
        .unwrap()
        .dcql(&json!({"credentials":[pid]}).to_string())
        .unwrap();
    assert_eq!(next.candidates[0].ids, ["two"]);
    assert_eq!(next.omitted[0].reason, Exclusion::Consumed);

    let request = json!({"response_type":"vp_token","response_mode":"dc_api","nonce":"xyz",
        "dcql_query":{"credentials":[pid,other],"credential_sets":[{"options":[["identity"],["school"]]}]}});
    let matched = snapshot("one")
        .dc_api(
            "openid4vp-v1-unsigned",
            &request.to_string(),
            "https://verifier.example",
        )
        .unwrap();
    assert!(matched.satisfiable);
    assert_eq!(matched.candidates[0].ids, ["two"]);
    assert_eq!(matched.omitted[0].reason, Exclusion::Revoked);
}
