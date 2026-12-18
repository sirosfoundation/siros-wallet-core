// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The custodian asks policy about the same mandatory choices it returns
//! to the core. Only those choices can authorize key use.

use std::sync::Arc;

use axum::{routing::post, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use engine_adapter_headless::host::{Approvals, HeadlessHost};
use engine_adapter_headless::policy::ConsentPolicy;
use engine_adapter_headless::store::{SealedStore, StoredRecord};
use engine_adapter_headless::wscd::Wscd;
use engine_adapter_headless::JweSeal;
use engine_ports::{
    Act, ActParams, AuthenticationParams, AuthenticationStrength, CoreConsentParams,
    DisclosureContext, DisclosurePolicy, Host, HostError, Recipient, SignParams, SignPurpose,
    WalletParams,
};
use serde_json::{json, Value};
use siros_openid4vp::json::Node;
use siros_wscd_manager::Algorithm;

fn choice(id: &str, credential: &str) -> Value {
    json!({
        "id": id, "credential_id": credential, "format":"dc+sd-jwt",
        "type":"urn:example:company",
        "items":[{"id":["office"],"items":[{"id":["office",0,"town"],"raw":"private"}]}]
    })
}

fn context() -> DisclosureContext<'static> {
    DisclosureContext {
        client_id: "x509_san_dns:example.org",
        client_id_scheme: "x509_san_dns",
        purpose: "office verification",
        transaction_data: vec![],
        trust_context: None,
    }
}

fn consent() -> CoreConsentParams {
    let required = json!({
        "required": true, "multiple": false, "selected":[1],
        "options":[choice("alternate","other"),choice("approved","record")]
    });
    let optional = json!({
        "required":false, "multiple":false, "selected":[0],
        "options":[choice("optional","extra")]
    });
    CoreConsentParams {
        flow_id: "business".into(),
        consents: json!({
            "verifier":{"type":"x509_san_dns","id":"x509_san_dns:example.org"},
            "plans":[{"slots":[required,optional]}, {"slots":[{"required":true,"selected":[0],"options":[choice("other-plan","other")]}]}]
        }),
    }
}

fn wallet() -> (tempfile::TempDir, SealedStore, Wscd) {
    let dir = tempfile::tempdir().expect("directory");
    let store = SealedStore::open(
        &dir.path().join("store"),
        Arc::new(JweSeal::open(&dir.path().join("seal")).expect("seal")),
    )
    .expect("store");
    let wscd = Wscd::softkey(dir.path().join("keys")).expect("WSCD");
    (dir, store, wscd)
}

fn flow() -> WalletParams {
    WalletParams {
        flow_id: "business".into(),
    }
}

async fn add(store: &SealedStore, wscd: &Wscd, id: &str) -> StoredRecord {
    let (binding_kid, jwk) = wscd.generate_key(Algorithm::ES256).await.expect("key");
    let view = Node::parse(r#"{"type":"urn:example:company","values":{"office":[{"town":"Paris"}]},"alg":"ES256","key_alg":"ES256","metadata":{},"validity":{"not_before":1577836800,"not_after":4102444800}}"#).expect("view");
    let credential = siros_testkit::sd_jwt_issuer::issue_bound(
        &view,
        &Node::parse(&jwk.to_string()).expect("jwk"),
    )
    .expect("jwt");
    store
        .put(StoredRecord {
            id: id.into(),
            format: "dc+sd-jwt".into(),
            credential_type: "urn:example:company".into(),
            display_name: None,
            binding_kid,
            stored_at: 0,
            metadata: Default::default(),
            credential,
        })
        .expect("store")
}

#[tokio::test]
async fn the_default_excludes_optional_slots_and_rejects_bad_choices() {
    let (_dir, store, wscd) = wallet();
    add(&store, &wscd, "record").await;
    let mut offer = consent();
    let approvals = Approvals::default();
    approvals
        .snapshot(flow(), &store, &wscd, None, Default::default())
        .await
        .expect("wallet");
    let proposal = approvals.propose(&offer).expect("selection");
    assert_eq!(proposal.selection().ids, ["approved"]);
    approvals.clear().expect("cancelled");
    assert!(matches!(proposal.approve(), Err(HostError::Declined)));
    let review = || approvals.propose(&offer)?.approve().map(|_| ());
    review().expect("review");
    let late = approvals
        .authenticate_after(&store, &wscd, presence(), async {
            review()?; // Another consent round while the key-use prompt is pending.
            Ok(())
        })
        .await;
    assert!(matches!(late, Err(HostError::Declined)));
    assert!(matches!(
        approvals.sign(&store, &wscd, binding("record")).await,
        Err(HostError::Declined)
    ));
    let mut wrong_form = unique();
    wrong_form.consents["plans"][0]["slots"][0]["options"][0]["format"] = json!("mso_mdoc");
    assert!(matches!(
        approvals.propose(&wrong_form),
        Err(HostError::Declined)
    ));
    for bad in [json!([]), json!([42]), json!([0, 1])] {
        offer.consents["plans"][0]["slots"][0]["selected"] = bad;
        assert!(approvals.propose(&offer).is_err());
    }
}

fn unique() -> CoreConsentParams {
    let mut offer = consent();
    offer.consents["plans"]
        .as_array_mut()
        .expect("plans")
        .truncate(1);
    let slot = &mut offer.consents["plans"][0]["slots"][0];
    slot["selected"] = json!([0]);
    slot["options"] = json!([choice("approved", "record")]);
    offer
}

/// The local policy context is mandatory and must name the same peer as the
/// reviewed consent. Neither a screen alone nor another peer can grant approval.
#[tokio::test]
async fn the_policy_refuses_a_missing_or_mismatched_verifier_binding() {
    let (_dir, host) = host(json!({"decision":"Permit"})).await;
    assert!(matches!(
        host.request_core_consent(unique()).await,
        Err(HostError::Unsupported)
    ));
    for mismatched in [
        DisclosureContext {
            client_id: "x509_san_dns:other.example",
            ..context()
        },
        DisclosureContext {
            client_id_scheme: "x509_hash",
            ..context()
        },
    ] {
        let session = host.for_session("test").expect("flow-local approvals");
        session.request_wallet(flow()).await.expect("snapshot");
        let policy = session.disclosure_policy().expect("unattended");
        assert!(matches!(
            policy.review_disclosure(unique(), mismatched).await,
            Err(HostError::Cannot(_))
        ));
    }
}

#[tokio::test]
async fn unattended_policy_cannot_choose_between_credentials_or_plans() {
    let (_dir, host) = host(json!({"decision":"Permit"})).await;
    let mut alternatives = unique();
    alternatives.consents["plans"][0]["slots"][0]["options"] =
        json!([choice("approved", "record"), choice("other", "second")]);
    let mut plans = unique();
    plans.consents["plans"]
        .as_array_mut()
        .expect("plans")
        .push(consent().consents["plans"][1].clone());
    for offer in [alternatives, plans] {
        assert!(matches!(
            host.review_disclosure(offer, context()).await,
            Err(HostError::Declined)
        ));
    }
}

#[tokio::test]
async fn a_retry_cannot_silently_change_the_approved_credential() {
    let (_dir, host) = host(json!({"decision":"Permit"})).await;
    host.review_disclosure(unique(), context())
        .await
        .expect("permit");
    host.request_wallet(flow()).await.expect("refresh");
    let mut retry = unique();
    retry.consents["plans"][0]["slots"][0]["options"][0]["credential_id"] = json!("other");
    assert!(matches!(
        host.review_disclosure(retry, context()).await,
        Err(HostError::Declined)
    ));
}

fn presence() -> AuthenticationParams {
    AuthenticationParams {
        flow_id: flow().flow_id,
        need: AuthenticationStrength::Presence,
    }
}

fn binding(id: &str) -> SignParams {
    SignParams {
        flow_id: flow().flow_id,
        key_id: Some(id.into()),
        purpose: SignPurpose::SdJwtKeyBinding,
        algorithm: "ES256".into(),
        credential_configuration_id: None,
        to_sign: format!(
            "{}.{}",
            B64.encode(br#"{"alg":"ES256","typ":"kb+jwt"}"#),
            B64.encode(br#"{"nonce":"challenge"}"#)
        )
        .into_bytes(),
    }
}

#[tokio::test]
async fn each_signature_consumes_the_next_reviewed_slot_in_order() {
    let (_dir, store, wscd) = wallet();
    add(&store, &wscd, "record").await;
    add(&store, &wscd, "other").await;
    let approvals = Approvals::default();
    approvals
        .snapshot(flow(), &store, &wscd, None, Default::default())
        .await
        .expect("wallet");
    let mut offer = unique();
    offer.consents["plans"][0]["slots"][1] =
        json!({"required":true,"selected":[0],"options":[choice("second","other")]});
    let review = || async {
        let selection = approvals
            .propose(&offer)
            .expect("proposal")
            .approve()
            .expect("approval");
        assert_eq!(selection.ids, ["approved", "second"]);
        approvals
            .authenticate(&store, &wscd, presence())
            .await
            .expect("keys");
    };
    review().await;
    assert!(matches!(
        approvals.sign(&store, &wscd, binding("other")).await,
        Err(HostError::Declined)
    ));
    review().await;
    for id in ["record", "other"] {
        approvals
            .sign(&store, &wscd, binding(id))
            .await
            .expect("next signature");
    }
}

#[tokio::test]
async fn changing_the_key_or_metadata_under_the_same_id_invalidates_review() {
    let (dir, store, wscd) = wallet();
    let mut record = add(&store, &wscd, "record").await;
    let approvals = Approvals::default();
    let review = || async {
        approvals
            .snapshot(flow(), &store, &wscd, None, Default::default())
            .await
            .expect("wallet");
        approvals
            .propose(&unique())
            .expect("proposal")
            .approve()
            .expect("approval");
    };
    let replace = |updated| {
        std::fs::remove_file(dir.path().join("store")).expect("withdraw");
        store.put(updated).expect("replace");
    };
    review().await;
    let original = record.clone();
    record.binding_kid = wscd
        .generate_key(Algorithm::ES256)
        .await
        .expect("replacement")
        .0;
    replace(record);
    assert!(matches!(
        approvals.authenticate(&store, &wscd, presence()).await,
        Err(HostError::Declined)
    ));
    replace(original.clone());
    review().await;
    approvals
        .authenticate(&store, &wscd, presence())
        .await
        .expect("authentication");
    let mut updated = original;
    updated.metadata.response = Some(r#"{"display":[{"name":"Revised"}]}"#.into());
    replace(updated);
    assert!(matches!(
        approvals.sign(&store, &wscd, binding("record")).await,
        Err(HostError::Declined)
    ));
}

async fn host(reply: Value) -> (tempfile::TempDir, HeadlessHost) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("policy");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let app = Router::new().route(
        "/v1/evaluate",
        post(move |Json(request): Json<Value>| async move {
            let resource = &request["resource"];
            assert_eq!(
                resource["claims"],
                json!([r#"["office"]"#, r#"["office",0,"town"]"#])
            );
            assert_eq!(resource["verifier"]["id"], "x509_san_dns:example.org");
            assert_eq!(resource["purpose"], "office verification");
            assert_eq!(
                resource["disclosures"].as_array().expect("choices").len(),
                1
            );
            assert!(!request.to_string().contains("private"));
            Json(reply)
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    let (dir, store, wscd) = wallet();
    add(&store, &wscd, "record").await;
    add(&store, &wscd, "other").await;
    let host = HeadlessHost::new(
        Arc::new(store),
        Arc::new(wscd),
        Arc::new(ConsentPolicy::new(&url, "")),
        engine_ports::Wording::default(),
    );
    assert_eq!(
        host.request_wallet(flow())
            .await
            .expect("snapshot")
            .credentials
            .len(),
        2
    );
    (dir, host)
}

#[tokio::test]
async fn policy_approval_alone_cannot_authorize_a_signature() {
    let (dir, host) = host(json!({"decision":"Permit"})).await;
    let answer = host
        .review_disclosure(unique(), context())
        .await
        .expect("permit");
    assert_eq!(answer.ids, ["approved"]);
    let result = host.request_sign(binding("record")).await;
    assert!(matches!(result, Err(HostError::Declined)));
    std::fs::remove_file(dir.path().join("store")).expect("withdraw");
    for id in ["different", "business"] {
        let result = host
            .request_authentication(AuthenticationParams {
                flow_id: id.into(),
                need: AuthenticationStrength::Presence,
            })
            .await;
        assert!(matches!(result, Err(HostError::Declined)));
    }
}

#[tokio::test]
async fn stale_authentication_and_unverified_returns_are_refused() {
    let (_dir, host) = host(json!({
        "decision":true, "authentication":{"completed_at":1,"factors":[{"category":"possession","holder":"software"}]}
    })).await;
    assert!(matches!(
        host.review_disclosure(unique(), context()).await,
        Err(HostError::Declined)
    ));
    let reply = host
        .request_act(ActParams {
            flow_id: "business".into(),
            error: "access_denied".into(),
            recipient: Recipient::Unverified {
                host: "example.org".into(),
            },
        })
        .await
        .expect("dismiss");
    assert_eq!(reply.act, Act::Dismiss);
}

/// RFC 9052 §4.4 and ISO/IEC 18013-5 §9.1.3.6. An mdoc key may sign only
/// a Sig_structure over DeviceAuthentication with the matching algorithm.
#[tokio::test]
async fn device_authentication_checks_the_purpose_and_uses_the_stored_key() {
    use siros_openid4vp::cbor::{embedded, encode, Value as Cbor};

    let (_dir, store, wscd) = wallet();
    let (binding_kid, jwk) = wscd.generate_key(Algorithm::ES256).await.expect("key");
    let device = Cbor::Map(vec![
        (Cbor::from(1), Cbor::from(2)),
        (Cbor::from(3), Cbor::from(-7)),
        (Cbor::from(-1), Cbor::from(1)),
        (
            Cbor::from(-2),
            Cbor::Bytes(B64.decode(jwk["x"].as_str().expect("x")).expect("base64")),
        ),
        (
            Cbor::from(-3),
            Cbor::Bytes(B64.decode(jwk["y"].as_str().expect("y")).expect("base64")),
        ),
    ]);
    let view = Node::parse(r#"{"type":"org.iso.18013.5.1.mDL","values":{"org.iso.18013.5.1":{"family_name":"Doe"}},"metadata":{},"issuer_alg":-7,"device_alg":-7,"device_curve":"P-256","validity":{"not_before":1577836800,"not_after":4102444800}}"#).expect("view");
    let issued = siros_testkit::issuer::issue_bound_chained(
        &view,
        &device,
        &[siros_testkit::x509::ca_root().expect("root")],
    )
    .expect("mdoc");
    let record = store
        .put(StoredRecord {
            id: "stored".into(),
            format: "mso_mdoc".into(),
            credential: B64.encode(issued),
            credential_type: "org.iso.18013.5.1.mDL".into(),
            display_name: None,
            metadata: Default::default(),
            binding_kid,
            stored_at: 0,
        })
        .expect("store key");
    let input = |purpose: &str| {
        let auth = Cbor::Array(vec![
            Cbor::from(purpose),
            Cbor::Array(vec![Cbor::Null, Cbor::Null, Cbor::Null]),
            Cbor::from(record.credential_type.clone()),
            embedded(vec![0xa0]),
        ]);
        let payload = embedded(encode(&auth).expect("authentication"));
        SignParams {
            flow_id: "business".into(),
            key_id: Some(record.id.clone()),
            purpose: SignPurpose::MdocDeviceAuthentication,
            algorithm: "ES256".into(),
            credential_configuration_id: None,
            to_sign: encode(&Cbor::Array(vec![
                Cbor::from("Signature1"),
                Cbor::Bytes(vec![0xa1, 0x01, 0x26]),
                Cbor::Bytes(Vec::new()),
                Cbor::Bytes(encode(&payload).expect("tag")),
            ]))
            .expect("signature input"),
        }
    };
    let mut offer = consent();
    let option = &mut offer.consents["plans"][0]["slots"][0]["options"][1];
    option["credential_id"] = json!(record.id);
    option["format"] = json!(record.format);
    option["type"] = json!(record.credential_type);
    let approvals = Approvals::default();
    approvals
        .snapshot(flow(), &store, &wscd, None, Default::default())
        .await
        .expect("wallet");
    let authenticate = || async {
        approvals
            .propose(&offer)
            .expect("propose")
            .approve()
            .expect("approve");
        approvals
            .authenticate(&store, &wscd, presence())
            .await
            .expect("key custody")
    };
    authenticate().await;
    assert!(approvals
        .sign(&store, &wscd, input("ReaderAuthentication"))
        .await
        .is_err());
    let mut wrong = input("DeviceAuthentication");
    wrong.algorithm = "ES384".into();
    authenticate().await;
    assert!(approvals.sign(&store, &wscd, wrong).await.is_err());
    authenticate().await;
    let valid = input("DeviceAuthentication");
    let result = approvals
        .sign(&store, &wscd, valid.clone())
        .await
        .expect("device signature");
    assert_eq!(result.signature.len(), 64);
    assert!(matches!(
        approvals.sign(&store, &wscd, valid).await,
        Err(HostError::Declined)
    ));
}
