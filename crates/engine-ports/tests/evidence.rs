//! A host asks one trust question per key set (OpenID4VCI 1.0 §12.2.3,
//! wallet design §10.4). Only the wire needs the two legacy callback fields.

use engine_ports::{EvaluationEvidence, EvaluationRequest};
use serde_json::json;

#[test]
fn the_host_receives_one_evidence_source_per_request() {
    let subject = "https://issuer.example";
    let key = br#"{"keys":[{"kty":"EC"}]}"#.to_vec();
    let wire = json!({
        "subject": subject, "key_material": key, "mdoc_iacas": ["MIIBanchor"],
        "resource_type": "credential-issuer", "context": {}
    });
    assert!(serde_json::from_value::<EvaluationRequest>(wire.clone()).is_err());

    let mut anchors = wire;
    anchors["key_material"] = json!([]);
    let request: EvaluationRequest = serde_json::from_value(anchors.clone()).unwrap();
    assert!(matches!(request.evidence, EvaluationEvidence::MdocIacas(_)));
    assert_eq!(serde_json::to_value(request).unwrap(), anchors);

    // Hosts predating the IACA slot still provide ordinary key material.
    let old = json!({"subject": subject, "key_material": key});
    let request: EvaluationRequest = serde_json::from_value(old).unwrap();
    assert!(matches!(request.evidence, EvaluationEvidence::Jwk(_)));
    let encoded = serde_json::to_value(request).unwrap();
    assert_eq!(encoded["key_material"], json!(key));
    assert_eq!(encoded["mdoc_iacas"], json!([]));
}

#[test]
fn malformed_evidence_never_becomes_a_subject_only_question() {
    for material in [b"not JSON".as_slice(), b"34", b"[]", br#"[""]"#] {
        let wire = json!({"subject": "issuer", "key_material": material});
        assert!(serde_json::from_value::<EvaluationRequest>(wire).is_err());
    }
}
