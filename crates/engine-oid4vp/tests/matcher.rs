//! OpenID4VP §6.2 and §6.4.2. Query candidates survive an unsatisfied required set.
//! Live credential withdrawal must change search results without re-registration.

use engine_host_match::{Documents, Inventory, Unavailable};
use engine_oid4vp::matcher::{DocumentType, Exclusion, Exhausted, Settings, Snapshot};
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
    let advertised = snapshot("").document_types(false).unwrap();
    assert_eq!(
        advertised,
        [DocumentType::VerifiableCredential(
            "https://example.org/id".into()
        )]
    );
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

#[test]
fn discovery_can_advertise_payment_types_without_authorizing_bare_queries() {
    const BANK: &str = "https://bank.example/sca/account/1.0";
    let view = Node::parse(r#"{"type":"https://bank.example/sca/account/1.0","metadata":{},"values":{"iban":"NL91ABNA0417164300"},"alg":"ES256","key_alg":"ES256"}"#).unwrap();
    let record: StoredCredential = serde_json::from_value(json!({
        "id":"a", "format":"dc+sd-jwt", "key_id":"key", "data":siros_testkit::sd_jwt_issuer::issue(&view).unwrap()
    })).unwrap();
    let supported = json!({"urn:eudi:sca:account_access:1": {
        "claims":[{"path":["payload","description"],"display":[{"lang":"en","label":"Access"}]}],
        "ui_labels":{"affirmative_action_label":[{"lang":"en","value":"Allow"}]}
    }});
    let mut held = Inventory::default();
    for (definitions, valid) in [(supported, true), (json!({}), false), (json!(null), false)] {
        let metadata = json!({"vct":BANK, "category":"urn:eu:europa:ec:eudi:sua:sca", "transaction_data_types":definitions});
        let docs =
            Documents::from_bytes([(BANK.into(), metadata.to_string().into_bytes())], []).unwrap();
        held.replace(std::slice::from_ref(&record), &docs).unwrap();
        let snapshot = |status| {
            Snapshot::read(&held, 1_796_860_800, Settings::default(), |_, _| status).unwrap()
        };
        let advertised = snapshot(Ok(())).document_types(true).unwrap();
        assert_eq!(
            advertised.contains(&DocumentType::VerifiableCredential(BANK.into())),
            valid
        );
        assert!(snapshot(Ok(())).document_types(false).unwrap().is_empty());
        assert!(snapshot(Err(Unavailable::Revoked))
            .document_types(true)
            .unwrap()
            .is_empty());
        let query = json!({"credentials":[{"id":"bank","format":"dc+sd-jwt","meta":{"vct_values":[BANK]}}]});
        assert!(
            !snapshot(Ok(()))
                .dcql(&query.to_string())
                .unwrap()
                .satisfiable
        );
    }
}
