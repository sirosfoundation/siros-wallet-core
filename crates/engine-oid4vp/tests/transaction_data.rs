//! F4: the three transaction data types `main` passed to the host present on the core path, to an
//! app whose credential registers as engine-host-match's `register` registers it. Each request
//! runs twice: on the core path, and on `main`'s path for a host that gives no wallet.
//!
//! The oracles:
//! - OpenID4VP 1.0 B.3.3.1: `transaction_data_hashes` holds the SHA-256 of each entry as received,
//!   base64url, and `transaction_data_hashes_alg` the name the entry lists; the test computes it
//!   with sha2 alone.
//! - `main`'s path: the engine hands the host each entry as received, and the host binds it.
//! - TS12 §3.6: a TS12 entry's Key Binding JWT holds `jti`, `response_mode` and `amr`.
//! - The issuer's metadata: each payload field it labels shows as an item, its value as written.
//!   `owf_payment_initiation` shows none (the owner's decision O8).

mod common;

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context, flow, link, ok, payload, signed_object, start, verifier_key, wallet_of, Acts, Http,
    Legacy, Log, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_host_match::{Provisioned, Registration, Resolved, StoreCredential};
use engine_ports::{
    ConsentParams, ConsentResult, Host, HostError, MatchParams, MatchResult, RegisteredCredential,
    SignParams, SignResult, VpParams, VpResult, VpSelection,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::json::Node;
use siros_trust::TrustStore;

/// The SCA attestation's type.
const VCT: &str = "https://bank.example/sca/account/1.0";

/// Its type metadata (TS12 §3.3, §4.1): each field the requests' payloads hold, labelled.
const METADATA: &str = r#"{
  "vct": "https://bank.example/sca/account/1.0",
  "category": "urn:eu:europa:ec:eudi:sua:sca",
  "transaction_data_types": {
    "urn:eudi:sca:account_access:1": {
      "claims": [
        {"path": ["payload", "transaction_id"], "display": [{"lang": "en", "label": "Reference"}]},
        {"path": ["payload", "aisp"], "display": [{"lang": "en", "label": "Provider"}]},
        {"path": ["payload", "aisp", "legal_name"], "display": [{"lang": "en", "label": "Legal name"}]},
        {"path": ["payload", "aisp", "brand_name"], "display": [{"lang": "en", "label": "Brand"}]},
        {"path": ["payload", "aisp", "domain_name"], "display": [{"lang": "en", "label": "Domain"}]},
        {"path": ["payload", "description"], "display": [{"lang": "en", "label": "Access"}]}
      ],
      "ui_labels": {"affirmative_action_label": [{"lang": "en", "value": "Allow"}]}
    },
    "urn:eudi:sca:emandate:1": {
      "claims": [
        {"path": ["payload", "transaction_id"], "display": [{"lang": "en", "label": "Reference"}]},
        {"path": ["payload", "start_date"], "display": [{"lang": "en", "label": "Valid from"}]},
        {"path": ["payload", "creditor_id"], "display": [{"lang": "en", "label": "Creditor"}]},
        {"path": ["payload", "purpose"], "display": [{"lang": "en", "label": "Mandate"}]}
      ],
      "ui_labels": {"affirmative_action_label": [{"lang": "en", "value": "Sign"}]}
    }
  }
}"#;

/// The three requests' entries, as the Verifier writes them.
const ACCOUNT_ACCESS: &str = r#"{"type":"urn:eudi:sca:account_access:1","credential_ids":["sca"],"transaction_data_hashes_alg":["sha-256"],"payload":{"transaction_id":"a-0001","aisp":{"legal_name":"Example AISP Ltd","brand_name":"ExampleView","domain_name":"aisp.example.com"},"description":"Read balances"}}"#;
const EMANDATE: &str = r#"{"type":"urn:eudi:sca:emandate:1","credential_ids":["sca"],"transaction_data_hashes_alg":["sha-256"],"payload":{"transaction_id":"m-0001","start_date":"2026-12-01","creditor_id":"DE98ZZZ09999999999","purpose":"Monthly membership"}}"#;
/// `main`'s fixture of the type (`engine-oid4vp-legacy/tests/ts12/verifier.rs`).
const OWF: &str = r#"{"type":"owf_payment_initiation","credential_ids":["sca"],"payload":{"transaction_id":"tx-0002","payee":{"name":"Example Shop AB","id":"SE1234567890"},"currency":"EUR","amount":49.99}}"#;

/// The SCA attestation, an SD-JWT VC of [`VCT`], as an app registers it with its Type Metadata
/// when `sca` holds. Without the metadata, the credential answers an `owf_payment_initiation`
/// entry: TS12's `Reserves` keeps an SCA attestation for TS12's entries (CS-12 §7.3 item 7), and
/// `main`'s fixtures name a payment account that is none.
fn attestation(sca: bool) -> RegisteredCredential {
    let view = Node::parse(&format!(
        r#"{{"type": "{VCT}", "metadata": {{}}, "values": {{"iban": "NL91ABNA0417164300"}}, "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}}"#
    ))
    .expect("a view")
    .into_owned();
    let stored = StoreCredential {
        store_id: "sca".to_owned(),
        format: "dc+sd-jwt".to_owned(),
        data: siros_testkit::sd_jwt_issuer::issue(&view).expect("the issued SD-JWT"),
        binding_kid: Some("key-sca".to_owned()),
    };
    let resolved = Resolved {
        type_metadata: sca.then_some(METADATA),
        ..Resolved::default()
    };
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: Timestamp(u64::try_from(common::NOW).expect("seconds")),
    };
    match engine_host_match::register(&stored, &resolved, provisioned) {
        Some(Registration::Registered(engine_host_match::Forms {
            credential,
            zkp_req: None,
            refused,
        })) if refused.is_empty() => credential,
        other => panic!("the attestation registers in its one format: {other:?}"),
    }
}

/// The query for the attestation.
fn query() -> Value {
    json!({"credentials": [{"id": "sca", "format": "dc+sd-jwt", "meta": {"vct_values": [VCT]}}]})
}

/// The entry as the Verifier sends it: base64url without padding (§5.1).
fn encoded(entry: &str) -> String {
    URL_SAFE_NO_PAD.encode(entry)
}

/// B.3.3.1's hash of the entry as received.
fn hash(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

/// The request by URI in plain `direct_post`, signed under the Verifier's leaf, carrying the
/// entries.
fn object(raws: &[String]) -> String {
    let entries: Vec<String> = raws.iter().map(|raw| format!(r#""{raw}""#)).collect();
    signed_object(&payload(
        SAN,
        "direct_post",
        &verifier_key(),
        &query(),
        &format!(r#","transaction_data":[{}]"#, entries.join(",")),
    ))
}

/// The Key Binding JWT's claims of the attestation's presentation in a posted `vp_token`.
fn kb_claims(form: &[(String, String)]) -> Value {
    let vp_token = &form
        .iter()
        .find(|(name, _)| name == "vp_token")
        .expect("§8.2: vp_token")
        .1;
    let vp_token: Value = serde_json::from_str(vp_token).expect("§8.1: JSON");
    let presentation = vp_token["sca"][0]
        .as_str()
        .expect("the query's presentation");
    let kb = presentation.rsplit('~').next().expect("the KB-JWT last");
    let claims = kb.split('.').nth(1).expect("the payload part");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64url")).expect("JSON")
}

/// What the core path left: the consent's transaction block, and the Key Binding JWT.
struct Core {
    block: Value,
    kb: Value,
}

/// The request on the core path, to a wallet holding the attestation of [`attestation`].
async fn core(raws: &[String], sca: bool) -> Core {
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object(raws)),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet_of(vec![attestation(sca)])),
        Acts::Return,
    ));
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context(Arc::clone(&host), Arc::clone(&http), Arc::clone(&sink));
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await
    .expect("the flow completes");
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "the core path");
    assert_eq!(
        sink.completion().expect("the completion")["presented"],
        json!(true),
        "{:?}",
        log.lines()
    );
    let consents = host.consents.lock().expect("consents");
    let [consent] = consents.as_slice() else {
        panic!("one consent, got {consents:?}");
    };
    let block = consent["plans"][0]["slots"][0]["transaction"].clone();
    let posted = http.posted();
    let [form] = posted.as_slice() else {
        panic!("§8.2: one POST, got {posted:?}");
    };
    Core {
        block,
        kb: kb_claims(form),
    }
}

/// `main`'s host: it gives no wallet, finds the attestation, consents, and binds each entry the
/// engine hands it as B.3.3.1 states, the claims TS12 §3.6 adds beside a TS12 entry's.
#[derive(Default)]
struct MainHost {
    consents: Mutex<Vec<Vec<String>>>,
    presentations: Mutex<Vec<Vec<String>>>,
}

#[async_trait::async_trait]
impl Host for MainHost {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Err(HostError::Cannot(
            "main's host signs in request_vp".to_owned(),
        ))
    }

    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Ok(MatchResult {
            selections: vec![VpSelection {
                credential_query_id: "sca".to_owned(),
                credential_id: "sca".to_owned(),
                disclosed_claims: Vec::new(),
            }],
        })
    }

    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        self.consents
            .lock()
            .expect("consents")
            .push(params.transaction_data);
        Ok(ConsentResult { consented: true })
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no tx code".to_owned()))
    }

    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }

    async fn request_vp(&self, params: VpParams) -> Result<VpResult, HostError> {
        let entries = params.transaction_data;
        self.presentations
            .lock()
            .expect("presentations")
            .push(entries.clone());
        let mut claims = json!({
            "aud": params.audience,
            "nonce": params.nonce,
            "transaction_data_hashes": entries.iter().map(|raw| hash(raw)).collect::<Vec<_>>(),
        });
        let decoded: Vec<Value> = entries
            .iter()
            .map(|raw| {
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(raw).expect("base64url"))
                    .expect("JSON")
            })
            .collect();
        if let [entry] = decoded.as_slice() {
            if let Some(alg) = entry["transaction_data_hashes_alg"][0].as_str() {
                claims["transaction_data_hashes_alg"] = json!(alg);
            }
            if entry["type"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("urn:eudi:sca:"))
            {
                claims["jti"] = json!("main-host-jti");
                claims["response_mode"] = json!("direct_post");
                claims["amr"] = json!([{"knowledge": "pin_6_or_more_digits"}]);
            }
        }
        let kb = format!(
            "eyJhbGciOiJFUzI1NiIsInR5cCI6ImtiK2p3dCJ9.{}.c2ln",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        Ok(VpResult {
            vp_token: format!("eyJhbGciOiJFUzI1NiJ9.e30.c2ln~{kb}"),
            refusal: None,
        })
    }

    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// What `main`'s path left: the entries its consent and presentation asks carried, and the Key
/// Binding JWT posted.
struct Main {
    consented: Vec<String>,
    presented: Vec<String>,
    kb: Value,
}

/// The request on `main`'s path.
async fn main_path(raws: &[String]) -> Main {
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object(raws)),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = Arc::new(MainHost::default());
    let sink = Arc::new(Sink::default());
    let ctx = common::context_ports(
        Arc::clone(&host) as Arc<dyn Host>,
        Arc::clone(&http),
        Arc::clone(&sink),
    );
    engine_oid4vp::Oid4vpFlow::new(Some(Arc::new(Trust::permitting(Arc::clone(&log)))))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow completes");
    let posted = http.posted();
    let [form] = posted.as_slice() else {
        panic!("§8.2: one POST, got {posted:?}");
    };
    let consents = host.consents.lock().expect("consents");
    let presentations = host.presentations.lock().expect("presentations");
    let ([consented], [presented]) = (consents.as_slice(), presentations.as_slice()) else {
        panic!("one consent and one presentation ask");
    };
    Main {
        consented: consented.clone(),
        presented: presented.clone(),
        kb: kb_claims(form),
    }
}

/// Every item of a block, a group's after its own: its path, and its value's text without the
/// isolation MessageFormat 2 gives an inserted value (U+2068 to U+2069).
fn items(block: &Value) -> Vec<(Value, Option<String>)> {
    fn walk(items: &Value, out: &mut Vec<(Value, Option<String>)>) {
        for item in items.as_array().into_iter().flatten() {
            let value = item["value"].as_str().map(|text| {
                text.strip_prefix('\u{2068}')
                    .and_then(|text| text.strip_suffix('\u{2069}'))
                    .expect("an isolated value")
                    .to_owned()
            });
            out.push((item["id"].clone(), value));
            walk(&item["items"], out);
        }
    }
    let mut out = Vec::new();
    walk(&block["items"], &mut out);
    out
}

/// Each leaf of a payload: its path, and its value as written, in no set order.
fn leaves(payload: &Value) -> Vec<(Value, String)> {
    fn walk(value: &Value, at: &mut Vec<Value>, out: &mut Vec<(Value, String)>) {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    at.push(json!(name));
                    walk(member, at, out);
                    drop(at.pop());
                }
            }
            Value::String(text) => out.push((Value::Array(at.clone()), text.clone())),
            other => out.push((Value::Array(at.clone()), other.to_string())),
        }
    }
    let mut out = Vec::new();
    walk(payload, &mut Vec::new(), &mut out);
    out
}

/// One honest presentation per type on the core path, and the differential against `main`'s path
/// on the same request: the entry reaches the host as received on `main`'s path; the core's
/// consent shows each leaf of the payload the issuer's metadata labels, its value as written,
/// and none of an `owf_payment_initiation` payload; both paths bind the same hashes.
#[tokio::test]
async fn each_type_main_passed_to_the_host_presents_on_the_core_path_and_binds_mains_hashes() {
    for (entry, ts12, shown) in [
        (ACCOUNT_ACCESS, true, true),
        (EMANDATE, true, true),
        (OWF, false, false),
    ] {
        let raw = encoded(entry);
        let core = core(std::slice::from_ref(&raw), ts12).await;
        let main = main_path(std::slice::from_ref(&raw)).await;
        let kind = serde_json::from_str::<Value>(entry).expect("JSON")["type"].clone();

        // `main`'s path: the engine hands the host the entry as received.
        assert_eq!(main.consented, std::slice::from_ref(&raw), "{kind}");
        assert_eq!(main.presented, std::slice::from_ref(&raw), "{kind}");

        // Phase 1: the core's consent shows the type and the payload's leaves.
        assert_eq!(core.block["type"], kind);
        let payload = &serde_json::from_str::<Value>(entry).expect("JSON")["payload"];
        let mut leaves = leaves(payload);
        leaves.sort_by_key(|(id, _)| id.to_string());
        let mut shown_leaves: Vec<(Value, String)> = items(&core.block)
            .into_iter()
            .filter_map(|(id, value)| value.map(|value| (id, value)))
            .collect();
        shown_leaves.sort_by_key(|(id, _)| id.to_string());
        if shown {
            assert_eq!(shown_leaves, leaves, "{kind}: every leaf, as written");
        } else {
            assert_eq!(shown_leaves, [], "{kind}: decision O8, no claim displayed");
        }

        // Phase 2: B.3.3.1's hashes, on both paths.
        let hashes = json!([hash(&raw)]);
        assert_eq!(core.kb["transaction_data_hashes"], hashes, "{kind}: core");
        assert_eq!(main.kb["transaction_data_hashes"], hashes, "{kind}: main");
        assert_eq!(
            core.kb.get("transaction_data_hashes_alg"),
            main.kb.get("transaction_data_hashes_alg"),
            "{kind}: the alg the entry lists, or none"
        );
        assert_eq!(core.kb["nonce"], json!(NONCE), "{kind}: B.3.6");
        // TS12 §3.6's claims beside a TS12 entry's hashes; none beside another's.
        for claim in ["jti", "response_mode", "amr"] {
            assert_eq!(core.kb.get(claim).is_some(), ts12, "{kind}: {claim}");
            assert_eq!(
                main.kb.get(claim).is_some(),
                ts12,
                "{kind}: {claim} on main's path"
            );
        }
        if ts12 {
            assert_eq!(core.kb["response_mode"], json!("direct_post"), "{kind}");
        }
    }
}

/// OpenID4VP 1.0 §8.4: "The Wallet that received the transaction_data parameter in the request
/// MUST include a representation or reference to the data in the respective Credential
/// presentation." Two `owf_payment_initiation` entries name one credential, and its Key Binding
/// JWT on the core path holds B.3.3.1's hash of each. The type is no PaSO-targeted entry (PaSO
/// Core §5.2), so §7.4.2's first match does not apply.
#[tokio::test]
async fn every_entry_naming_a_credential_binds_its_hash() {
    let raws = [encoded(OWF), encoded(&OWF.replace("tx-0002", "tx-0003"))];
    let core = core(&raws, false).await;
    let hashes = json!([hash(&raws[0]), hash(&raws[1])]);
    assert_eq!(core.kb["transaction_data_hashes"], hashes, "the core path");
}

/// rb-sca-iban §9: an SCA attestation "is exclusively used in presentation scenarios where
/// transaction data is present in the presentation request". TS12 §3's `category` makes the
/// credential one, whether or not its TS12 types compose. An attestation whose `claims_uri` the
/// app left unresolved registers reserved, so a request for its type without transaction data
/// presents nothing. The same attestation registered without Type Metadata is no SCA attestation,
/// and presents.
#[tokio::test]
async fn an_sca_attestation_whose_types_do_not_compose_stays_reserved() {
    let unresolved = format!(
        r#"{{"vct": "{VCT}", "category": "urn:eu:europa:ec:eudi:sua:sca",
            "transaction_data_types": {{"urn:eudi:sca:account_access:1": {{
              "claims_uri": "https://bank.example/sca/claims.json",
              "ui_labels": {{"affirmative_action_label": [{{"lang": "en", "value": "Allow"}}]}}}}}}}}"#
    );
    let view = Node::parse(&format!(
        r#"{{"type": "{VCT}", "metadata": {{}}, "values": {{"iban": "NL91ABNA0417164300"}}, "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}}"#
    ))
    .expect("a view")
    .into_owned();
    let stored = StoreCredential {
        store_id: "sca".to_owned(),
        format: "dc+sd-jwt".to_owned(),
        data: siros_testkit::sd_jwt_issuer::issue(&view).expect("the issued SD-JWT"),
        binding_kid: Some("key-sca".to_owned()),
    };
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: Timestamp(u64::try_from(common::NOW).expect("seconds")),
    };
    let resolved = Resolved {
        type_metadata: Some(&unresolved),
        ..Resolved::default()
    };
    let reserved = match engine_host_match::register(&stored, &resolved, provisioned) {
        Some(Registration::Registered(engine_host_match::Forms {
            credential,
            zkp_req: None,
            refused,
        })) if matches!(
            refused.as_slice(),
            [engine_host_match::RefusedForm::Ts12 { .. }]
        ) =>
        {
            credential
        }
        other => panic!("the attestation registers, its types refused: {other:?}"),
    };
    // The request for the attestation's type, without transaction data.
    let plain = signed_object(&payload(SAN, "direct_post", &verifier_key(), &query(), ""));
    for (row, credential, presents) in [
        (
            "an SCA attestation whose types do not compose",
            reserved,
            false,
        ),
        (
            "the attestation without Type Metadata",
            attestation(false),
            true,
        ),
    ] {
        let log = Arc::new(Log::default());
        let http = Arc::new(Http::new(
            Arc::clone(&log),
            vec![
                (
                    REQUEST_URI.to_owned(),
                    ok("application/oauth-authz-req+jwt", plain.clone()),
                ),
                (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
            ],
        ));
        let host = Arc::new(WalletHost::new(
            Arc::clone(&log),
            Some(wallet_of(vec![credential])),
            Acts::Return,
        ));
        let legacy = Arc::new(Legacy::default());
        let sink = Arc::new(Sink::default());
        let ctx = context(Arc::clone(&host), Arc::clone(&http), Arc::clone(&sink));
        flow(
            Arc::new(Trust::permitting(Arc::clone(&log))),
            Arc::clone(&legacy),
        )
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow completes");
        assert_eq!(
            *legacy.starts.lock().expect("starts"),
            0,
            "{row}: the core path"
        );
        let posted = http.posted();
        let presented = posted
            .iter()
            .any(|form| form.iter().any(|(name, _)| name == "vp_token"));
        assert_eq!(presented, presents, "{row}: {posted:?} {:?}", log.lines());
    }
}
