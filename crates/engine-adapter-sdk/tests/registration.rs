//! `register_credential`, the registration an app's `request_wallet` answer carries. The oracles:
//! - each format's own registration: siros-sdjwt's, siros-mdoc's and siros-zkp-catalogues'
//!   `Registered::of`, as the wasm mini host and the engine's tests register;
//! - engine-host-match's `store_wallet` on the same store, byte for byte: the authorities,
//!   binding and validity of the wallet a host projects from its store.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use engine_adapter_sdk::registration::{register_credential, Registration, StoredCredential};
use engine_host_match::{register, store_wallet, Provisioned, Resolved, StoreCredential};
use serde_json::{json, Value};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::json::Node;
use siros_testkit::x509::{ca_root, certificate, point, Leaf};
use siros_trust::TrustStore;
use siros_zkp_catalogues::testing::v07::vectors;

/// 2026-12-10T00:00:00Z, inside the test certificates' and credentials' validity.
const NOW: i64 = 1_796_860_800;

/// The test issuer's chain: its certificate, which the test root issued, then the root.
fn chain() -> Vec<Vec<u8>> {
    let leaf = Leaf {
        subject: "SIROS test issuer",
        point: point(&[7; 32]).expect("a P-256 scalar"),
        dns: &[],
        uris: &[],
    };
    vec![
        certificate(&leaf).expect("the leaf"),
        ca_root().expect("the root"),
    ]
}

/// The app's trust store: a Trusted List whose entry is the test root (OpenID4VP 1.0 §6.1.1).
fn trust_store() -> String {
    json!([{
        "type": "etsi_tl",
        "value": "https://tl.example",
        "certificates": [STANDARD.encode(ca_root().expect("the root"))],
    }])
    .to_string()
}

/// A view the test issuers issue: an identity credential's, or an mDL's.
fn view(mdoc: bool) -> Node<'static> {
    let text = if mdoc {
        r#"{"type": "org.iso.18013.5.1.mDL", "metadata": {}, "values": {"org.iso.18013.5.1": {"given_name": "Jane"}}, "issuer_alg": -7, "device_alg": -7, "device_curve": "P-256"}"#
    } else {
        r#"{"type": "https://credentials.example.com/identity_credential", "metadata": {}, "values": {"given_name": "Jane"}, "alg": "ES256", "key_alg": "ES256"}"#
    };
    Node::parse(text).expect("a view").into_owned()
}

/// The SD-JWT VC's Type Metadata, a label in English (SD-JWT VC §8).
const TYPE_METADATA: &str = r#"{"vct": "https://credentials.example.com/identity_credential", "display": [{"locale": "en", "name": "Identity"}]}"#;

/// The stored credential of a row, as the app and as a host's store hold it.
struct Row {
    name: &'static str,
    format: &'static str,
    data: String,
    type_metadata: Option<&'static str>,
    /// The format's own registration: the format, the view and the document key and bytes.
    own: (&'static str, Vec<u8>, &'static str, Vec<u8>),
}

fn rows() -> Vec<Row> {
    let sd_jwt =
        siros_testkit::sd_jwt_issuer::issue_chained(&view(false), &chain()).expect("an SD-JWT");
    let mdl = URL_SAFE_NO_PAD
        .encode(siros_testkit::issuer::issue_chained(&view(true), &chain()).expect("an mdoc"));
    let nym = vectors()[0].data();
    let sd_jwt_own = |metadata: Option<&str>| {
        let node = metadata.map(|text| Node::parse(text).expect("JSON"));
        let resolved = siros_sdjwt::Resolved {
            metadata: node.as_ref().and_then(Node::as_object).cloned(),
            ..siros_sdjwt::Resolved::default()
        };
        let registered = siros_sdjwt::Registered::of(&sd_jwt, &resolved).expect("registers");
        (
            "dc+sd-jwt",
            registered.view().as_bytes().to_vec(),
            siros_sdjwt::DOCUMENT,
            registered.document().as_bytes().to_vec(),
        )
    };
    let mdl_own = {
        let registered = siros_mdoc::registration::Registered::of(
            &mdl,
            &siros_mdoc::registration::Resolved {
                issuer_curve: Some(siros_mdoc::stored::Curve::P256),
                ..Default::default()
            },
        )
        .expect("registers");
        (
            "mso_mdoc",
            registered.view().as_bytes().to_vec(),
            siros_mdoc::issuer_signed::DOCUMENT,
            registered.document().as_bytes().to_vec(),
        )
    };
    let nym_own = {
        let registered = siros_zkp_catalogues::plugin::Registered::of(&nym).expect("registers");
        (
            "zkp_req",
            registered.view().as_bytes().to_vec(),
            siros_zkp_catalogues::plugin::DOCUMENT,
            registered.document().as_bytes().to_vec(),
        )
    };
    vec![
        Row {
            name: "SD-JWT VC",
            format: "dc+sd-jwt",
            data: sd_jwt.clone(),
            type_metadata: None,
            own: sd_jwt_own(None),
        },
        Row {
            name: "SD-JWT VC with its Type Metadata",
            format: "dc+sd-jwt",
            data: sd_jwt.clone(),
            type_metadata: Some(TYPE_METADATA),
            own: sd_jwt_own(Some(TYPE_METADATA)),
        },
        Row {
            name: "mdoc",
            format: "mso_mdoc",
            data: mdl,
            type_metadata: None,
            own: mdl_own,
        },
        Row {
            name: "nym_auth 0.7",
            format: "mso_mdoc",
            data: nym,
            type_metadata: None,
            own: nym_own,
        },
    ]
}

/// Catches an export that registers otherwise than the core's own path: another view or
/// document than the format's registration, or other authorities, binding or validity than a
/// host's store projection.
#[test]
fn the_export_registers_as_the_formats_and_the_store_projection_do() {
    let record = trust_store();
    let trust = TrustStore::parse(&record).expect("the store");
    let provisioned = Provisioned {
        trust: &trust,
        now: Timestamp(u64::try_from(NOW).expect("after the epoch")),
    };
    for row in rows() {
        let exported = register_credential(
            StoredCredential {
                id: "held".to_owned(),
                format: row.format.to_owned(),
                data: row.data.clone(),
                key_id: Some("key-1".to_owned()),
                type_metadata: row.type_metadata.map(str::to_owned),
                extends: Vec::new(),
                issuer_display: None,
                configuration: None,
                response: None,
            },
            Some(record.clone()),
            NOW,
        )
        .unwrap_or_else(|e| panic!("{}: {e}", row.name));
        let Some(Registration::Registered {
            credentials: exported,
            refused,
        }) = exported
        else {
            panic!("{}: the format registers, got {exported:?}", row.name)
        };
        assert!(
            refused.is_empty(),
            "{}: no form left out: {refused:?}",
            row.name
        );

        let stored = StoreCredential {
            store_id: "held".to_owned(),
            format: row.format.to_owned(),
            data: row.data.clone(),
            binding_kid: Some("key-1".to_owned()),
        };
        let internal: Vec<_> = match row.type_metadata {
            None => {
                let projection = store_wallet(std::slice::from_ref(&stored), provisioned);
                assert!(projection.unusable.is_empty(), "{}: the store", row.name);
                projection.credentials
            }
            Some(text) => match register(
                &stored,
                &Resolved {
                    type_metadata: Some(text),
                    ..Resolved::default()
                },
                provisioned,
            ) {
                Some(engine_host_match::Registration::Registered(forms)) => {
                    forms.into_iter().collect()
                }
                other => panic!("{}: the host registers, got {other:?}", row.name),
            },
        };
        let internal: Vec<String> = internal
            .iter()
            .map(|form| serde_json::to_string(form).expect("JSON"))
            .collect();
        assert_eq!(
            exported, internal,
            "{}: the host's projection, byte for byte",
            row.name
        );

        let [exported] = exported.as_slice() else {
            panic!("{}: one format, got {exported:?}", row.name)
        };
        let exported: Value = serde_json::from_str(exported).expect("JSON");
        let (format, view, key, document) = &row.own;
        assert_eq!(exported["format"], json!(format), "{}", row.name);
        assert_eq!(
            exported["view"].as_str().map(str::as_bytes),
            Some(view.as_slice()),
            "{}: the format's view",
            row.name
        );
        let documents = exported["documents"].as_array().expect("documents");
        let [only] = documents.as_slice() else {
            panic!("{}: one document, got {documents:?}", row.name)
        };
        assert_eq!(only["key"], json!(key), "{}", row.name);
        let content = URL_SAFE_NO_PAD
            .decode(only["content"].as_str().expect("base64url"))
            .expect("base64url");
        assert_eq!(&content, document, "{}: the format's document", row.name);
    }
}

/// Catches a format registered under another plug-in's rules: a format the core path reads
/// none of gives no registration, which the app leaves out of its wallet.
#[test]
fn a_format_without_a_plug_in_gives_no_registration() {
    let registered = register_credential(
        StoredCredential {
            id: "held".to_owned(),
            format: "jwt_vc_json".to_owned(),
            data: "eyJ.e30.sig".to_owned(),
            key_id: None,
            type_metadata: None,
            extends: Vec::new(),
            issuer_display: None,
            configuration: None,
            response: None,
        },
        None,
        NOW,
    );
    assert_eq!(registered, Ok(None));
}

#[test]
fn the_batch_uses_one_trust_store_and_preserves_partial_success() {
    use engine_adapter_sdk::registration::{register_credentials, RegistrationError};
    let good = StoredCredential {
        id: "valid".to_owned(),
        format: "dc+sd-jwt".to_owned(),
        data: siros_testkit::sd_jwt_issuer::issue_chained(&view(false), &chain()).unwrap(),
        key_id: Some("key".to_owned()),
        type_metadata: Some(TYPE_METADATA.to_owned()),
        extends: Vec::new(),
        issuer_display: None,
        configuration: None,
        response: None,
    };
    let other = StoredCredential {
        id: "unknown".to_owned(),
        format: "example".to_owned(),
        ..good.clone()
    };
    let bad = StoredCredential {
        id: "bad".to_owned(),
        data: "invalid".to_owned(),
        ..good.clone()
    };
    let batch = register_credentials(vec![other, bad, good], Some(trust_store()), NOW).unwrap();
    let [None, Some(Registration::Unusable { .. }), Some(Registration::Registered {
        credentials,
        refused,
    })] = batch.as_slice()
    else {
        panic!("one outcome per input")
    };
    assert!(refused.is_empty());
    let form: Value = serde_json::from_str(&credentials[0]).unwrap();
    assert_eq!(form["id"], "valid");
    assert_eq!(form["usable"], true);
    assert_eq!(form["bound"], true);
    assert!(form["view"].as_str().unwrap().contains("Identity"));
    assert!(form["authorities"]
        .to_string()
        .contains("https://tl.example"));
    assert!(matches!(
        register_credentials(vec![], Some("invalid".to_owned()), NOW),
        Err(RegistrationError::TrustStore(_))
    ));
    assert_eq!(
        register_credentials(vec![], None, -1),
        Err(RegistrationError::BeforeEpoch(-1))
    );
}

#[cfg(feature = "picker")]
#[test]
fn the_picker_preserves_request_bytes_and_slot_order_without_accepting_consent() {
    use engine_adapter_sdk::local::{PickerSelection, PresentationRequest, WalletError};
    use engine_adapter_sdk::picker::{picker_request, ResolvedEntry};
    let route = |entries| {
        picker_request(
            r#"{"requests":[{},{"protocol":"openid4vp-v1-unsigned","data":{ "nonce": "abc" }}]}"#
                .into(),
            "https://verifier.example".into(),
            "3".into(),
            entries,
        )
    };
    let entry = |request, slot, query, id: &str, wallet_only| ResolvedEntry {
        credential_id: id.into(),
        metadata: serde_json::json!({
            "display_skipped": false, "host_level": 7,
            "data": {"set": 3, "request": request, "slot": slot, "query": query,
                     "wallet_only": wallet_only, "wallet_ui_required": false}
        })
        .to_string(),
    };
    let first = || entry(1, 0, 2, "a", false);
    let PresentationRequest::DcApi {
        data,
        selection: PickerSelection::Entries { slots },
        ..
    } = route(vec![first(), entry(1, 1, 0, "b", false)]).unwrap()
    else {
        panic!("expected a preselection")
    };
    assert_eq!(data, r#"{ "nonce": "abc" }"#);
    assert_eq!(
        slots
            .into_iter()
            .map(|s| (s.query_index, s.credential_id))
            .collect::<Vec<_>>(),
        [(2, "a".to_owned()), (0, "b".to_owned())]
    );
    for entries in [
        vec![],
        vec![first(), entry(0, 1, 0, "b", false)],
        vec![first(), first()],
        vec![ResolvedEntry {
            metadata: r#"{"set":3,"request":1,"slot":0,"query":2}"#.into(),
            ..first()
        }],
        vec![entry(1, 1, 0, "b", false)],
    ] {
        assert!(matches!(route(entries), Err(WalletError::InvalidSelection)));
    }
    assert!(matches!(
        route(vec![entry(1, 0, 0, "a", true)]),
        Ok(PresentationRequest::DcApi {
            selection: PickerSelection::Wallet,
            ..
        })
    ));
}
