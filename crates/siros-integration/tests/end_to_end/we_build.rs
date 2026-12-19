//! I19: the WE BUILD build (section 4.10.4) over F11 and F12: a POST of `wallet_metadata`, a JWE
//! Request Object encrypted with the first values of its `authorization_encryption_*` lists
//! (reading 21), `verifier_info` to the trust service, CS-12 §8.1's `sca-iban` login, the Key
//! Binding JWT's TS12 claims (TS12 §3.6) and the Verifier's error read by `Cs02ErrorAnswer` (CS-02
//! §8.3). The HAIP build's path is `flows`' F5. Beside them, CS-12 §7.3 item 7's one SCA attestation
//! per request, a payment's Credential Manager entry and phase 2's https logo (PaSO View §3).

use std::num::NonZeroU32;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use siros_credman::{Emitted, Shown, display, emit};
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::authenticate::Unauthenticated;
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::{
    AttackDetection, Authentication, AuthenticationNeed, Factor, FalseAcceptRate, Inherence,
    Isolation, Knowledge, Modality, Possession, Sensor, Timestamp,
};
use siros_openid4vp::ids::Origin;
use siros_openid4vp::jose::{PublicJwk, VerificationKey};
use siros_openid4vp::json::Node;
use siros_openid4vp::matching::{
    Accepted, Consent, ConsentPlans, ExcludedBy, Match, ReservedCredential, Views,
};
use siros_openid4vp::media::MediaType;
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::Failure;
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{Delivery, Finding, Outcome};
use siros_openid4vp::rows::{Choice, HttpsUrl};
use siros_openid4vp::uri::{Fetch, FetchAnswer, RequestObjectFetch, ResponseUriAnswer};
use siros_openid4vp::wallet::Wallet;
use siros_paso::PasoFinding;
use siros_paso::image::ImageFailure;
use siros_syntax::{AllOf, Keyed};
use siros_testkit::fixtures::{B26_KEY, Held};
use siros_testkit::jose::{VERIFIER_SECRET, Zip, compact_jws, encrypt_to};
use siros_testkit::prefix::Registration;
use siros_testkit::sd_jwt_reading::{self, Read};
use siros_testkit::x509::{header, x5c, x509_hash};
use siros_testkit::{Published, PublishedResource, TestPlatform, TestTrust};
use siros_webuild::VerifierError;

use crate::common::{WE_BUILD_TYPES, WeBuildHost, own_modules, sri, we_build_registry};

use super::flows::{
    NONCE, ORIGIN, RESPONSE_URI, STATE, authentic, by_uri, config, dc_api_data, leaf, link,
    sealed_form, with_signing,
};
use super::{AMOUNTS, NOW, english};

/// CS-12 §8.1's DCQL query for an `sca-iban` presentation.
const DCQL: &str = r#"{"credentials":[{"id":"sca_iban","format":"dc+sd-jwt","meta":{"vct_values":["https://webuildconsortium.eu/sca/sca-iban/1.0"]}}]}"#;

/// CS-12 §8.1's login under an `sca-iban` attestation; `transaction_data_hashes_alg` as
/// B.3.3.1's array (reading 27).
const LOGIN: &str = r#"{"type":"urn:eudi:sca:login_risk_transaction:1","credential_ids":["sca_iban"],"transaction_data_hashes_alg":["sha-256"],"payload":{"transaction_id":"5e9d4b82-1a7c-4f6e-9b3a-8c2d1e0f6a7b","service":"Example Bank Online Banking","action":"Change daily transaction limit from 1,000 EUR to 10,000 EUR"}}"#;

/// CS-12 §8.1's payment, its `amount` a JSON number (TS12 §4.3.1).
const PAYMENT: &str = r#"{"type":"urn:eudi:sca:payment:1","credential_ids":["sca_iban"],"transaction_data_hashes_alg":["sha-256"],"payload":{"transaction_id":"9c3b1e2a-6f21-4e2a-9a71-2b7e6a5d1234","payee":{"name":"Example Merchant B.V.","id":"NL-KVK-12345678"},"currency":"EUR","amount":129.95}}"#;

/// CS-13 §7.2's `verifier_info`, which section 4.10.4's trust service requires.
const VERIFIER_INFO: &str = r#","verifier_info":[{"format":"registration_cert","data":"eyJ0eXAiOiJyYy13cnArand0In0.e30.c2ln"}]"#;

/// The host at `NOW`, the End-User's authentication factors of three categories.
fn host() -> WeBuildHost {
    let mut host = WeBuildHost {
        platform: TestPlatform::at(Timestamp(NOW)),
        paso: siros_paso::TestPaso::at(Timestamp(NOW)),
        ..WeBuildHost::default()
    };
    host.platform.authentication = Some(Authentication::new(
        Timestamp(NOW - 5),
        AllOf::one(Factor::Knowledge(Knowledge::Pin(NonZeroU32::new(6))))
            .and(AllOf::one(Factor::Possession(Possession::LocalNativeWscd)))
            .and(AllOf::one(Factor::Inherence(Inherence {
                modality: Modality::Face,
                sensor: Sensor::Device,
                isolation: Isolation::Hardware,
                false_accepts: NonZeroU32::new(50_000).map(FalseAcceptRate::one_in),
                attack_detection: AttackDetection::Present,
            }))),
    ));
    host
}

/// CS-12 §7.2's metadata of the wallet's attestation.
const METADATA: &str = include_str!("../../../siros-ts12/tests/data/cs12-sca-iban.json");

const SUBJECT: &str = "urn:uuid:123e4567-e89b-12d3-a456-426614174000";

fn held_under(metadata: &str) -> Held {
    registered(metadata, &json!({"iban": "NL91ABNA0417164300"})).0
}

/// A bank's SD-JWT extending a CS-12 §7.2 base type. SCA User carries a permanent
/// subject and has no selectively disclosable claims (§7.4).
fn registered(metadata: &str, values: &Value) -> (Held, String) {
    let own = Node::parse(metadata).unwrap();
    let vct = own.get("vct").and_then(Node::as_str).unwrap();
    let base = own.get("extends").and_then(Node::as_str).unwrap();
    let configured = AllOf::new(WE_BUILD_TYPES.to_vec()).unwrap();
    let document = siros_ts12::compose(
        &own,
        &[vct, base],
        siros_ts12::Served::Types(&configured),
        &Keyed::empty(),
    )
    .unwrap()
    .expect("SCA registration");
    let view = json!({
        "type": vct, "values": values, "alg": "ES256", "key_alg": "ES256",
        "issuer": "https://issuer.bank.example"
    })
    .to_string();
    let issued = siros_testkit::sd_jwt_issuer::issue(&Node::parse(&view).unwrap()).unwrap();
    let (_, disclosures) = issued.split_once('~').unwrap();
    let raw = sd_jwt_reading::read(&issued).unwrap().payload;
    let mut issuer: Value = serde_json::from_str(&raw.json_compact().to_string()).unwrap();
    if disclosures.is_empty() {
        issuer.as_object_mut().unwrap().remove("_sd");
        issuer["sub"] = json!(SUBJECT);
    }
    let key = siros_testkit::jose::P256Scalar::new([7; 32]).unwrap();
    let signed = compact_jws(
        &key,
        r#"{"alg":"ES256","typ":"dc+sd-jwt"}"#,
        &issuer.to_string(),
    )
    .unwrap();
    let resolved = siros_sdjwt::Resolved {
        metadata: Some(own.as_object().unwrap().clone()),
        extends: vec![siros_openid4vp::ids::CredentialType::parse(base).unwrap()],
        ..Default::default()
    };
    let registered =
        siros_sdjwt::Registered::of(&format!("{signed}~{disclosures}"), &resolved).unwrap();
    let mut card = Held::new(
        "card",
        "dc+sd-jwt",
        std::str::from_utf8(registered.view().as_bytes()).unwrap(),
    );
    card.documents.push((
        siros_sdjwt::DOCUMENT.to_owned(),
        registered.document().as_bytes().to_vec(),
    ));
    card.documents.push((
        siros_ts12::DOCUMENT.to_owned(),
        document.content().as_bytes().to_vec(),
    ));
    (card, signed)
}

fn held() -> Held {
    held_under(METADATA)
}

fn payload_over(payment: &str, client_id: &str, mode: &str, extra: &str) -> String {
    let entry = siros_testkit::verifier::encode(payment).expect("the entry");
    format!(
        r#"{{"client_id":"{client_id}","response_type":"vp_token","response_mode":"{mode}","nonce":"{NONCE}","client_metadata":{{"jwks":{{"keys":[{B26_KEY}]}}}},"dcql_query":{DCQL},"transaction_data":["{entry}"],"exp":{exp},"aud":"https://self-issued.me/v2"{extra}}}"#,
        exp = NOW + 300,
    )
}

/// F11's Request Object: `verifier_info` for the trust service and the Response URI.
fn uri_payload(transaction: &str, client_id: &str) -> String {
    payload_over(
        transaction,
        client_id,
        "direct_post.jwt",
        &format!(r#","response_uri":"{RESPONSE_URI}","state":"{STATE}"{VERIFIER_INFO}"#),
    )
}

/// A signed DC API Request Object's payload: `verifier_info` and the Origin.
fn dc_api_payload(payment: &str, client_id: &str) -> String {
    payload_over(
        payment,
        client_id,
        "dc_api.jwt",
        &format!(r#","expected_origins":["{ORIGIN}"]{VERIFIER_INFO}"#),
    )
}

/// The trust service section 4.10.4 requires: it refuses a request without `verifier_info`.
fn requiring_registration() -> TestTrust {
    TestTrust {
        registration: Registration::Required,
        ..TestTrust::default()
    }
}

fn signed(payload: &str) -> String {
    compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf()).expect("the chain")),
        payload,
    )
    .expect("signs")
}

/// Answers a POST with the Request Object as a JWE under the first values of the wallet's lists.
fn encrypted_with_first_values(fetch: RequestObjectFetch<'_>, payload: &str) -> String {
    let RequestObjectFetch::Post { body, .. } = fetch else {
        panic!("U8: a POST for request_uri_method post")
    };
    let form: Vec<(String, String)> =
        serde_urlencoded::from_str(body.as_str()).expect("the POST's form");
    let metadata: Value = serde_json::from_str(&form[0].1).expect("wallet_metadata");
    assert_eq!(
        metadata["authorization_encryption_alg_values_supported"][0],
        json!("ECDH-ES"),
        "reading 21: the first alg of the posted list"
    );
    let enc = metadata["authorization_encryption_enc_values_supported"][0]
        .as_str()
        .expect("an enc the wallet lists");
    let jwk = Node::parse(&metadata["jwks"]["keys"][0].to_string())
        .expect("the posted key")
        .into_owned();
    encrypt_to(&jwk, enc, Zip::None, signed(payload).as_bytes()).expect("encrypts")
}

/// What phase 2 answers for the attestation.
fn responded(
    authenticated: &siros_openid4vp::authenticate::Authenticated<'_>,
    registry: &Registry<WeBuildHost>,
    host: &WeBuildHost,
) -> Result<Delivery, Outcome> {
    answered_from(
        authenticated,
        &held(),
        &Published::default(),
        registry,
        host,
    )
}

/// What phase 2 answers for an attestation, its fetches answered from `published`.
fn answered_from(
    authenticated: &siros_openid4vp::authenticate::Authenticated<'_>,
    card: &Held,
    published: &Published,
    registry: &Registry<WeBuildHost>,
    host: &WeBuildHost,
) -> Result<Delivery, Outcome> {
    with_signing(
        authenticated,
        std::slice::from_ref(card),
        registry,
        published,
        host,
        own_modules(&english(), AMOUNTS),
        |signing| {
            signing
                .sign(
                    |ask| {
                        let bytes =
                            siros_testkit::holder::sign(ask.algorithm().as_str(), ask.input())
                                .unwrap();
                        Ok(siros_openid4vp::host::Signature::new(bytes))
                    },
                    host,
                )
                .map(|built| built.delivery().clone())
        },
    )
}

/// Phase 1 over a signed request of the attestation: `read` takes what the matcher found.
fn matched_by<T>(
    payload: &str,
    card: &Held,
    registry: &Registry<WeBuildHost>,
    host: &WeBuildHost,
    read: impl FnOnce(&Match<'_>, &Request<'_>) -> T,
) -> T {
    let data = format!(r#"{{"request":"{}"}}"#, signed(payload));
    let received = dc_api_received(&data);
    let envelope = Envelope::parse(&received, registry).expect("an envelope");
    let authenticated = authentic(&envelope, registry, &requiring_registration(), host);
    let credential = card.credential().expect("a credential");
    let wallet = Wallet::new(vec![credential]).expect("a wallet");
    let env = english();
    let request = Request::authenticated(&authenticated).expect("the request");
    let context = own_modules(&env, AMOUNTS);
    let accepted = Accepted::new(&request, registry).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("phase 1");
    read(&matched, &request)
}

/// The signed DC API request as the build's protocols receive it.
fn dc_api_received(data: &str) -> Received<'_> {
    Received::dc_api(
        "openid4vp-v1-signed",
        data,
        Origin::parse(ORIGIN).expect("the Origin"),
        &DcApiProtocols::SIGNED,
    )
    .expect("the signed protocol arrives")
}

/// TS12 §3.6's claims: `jti` a version 4 UUID (RFC 9562 §5.4), `response_mode` as the request names
/// it, `amr` one object per factor in the order applied, the entry's SHA-256 as received (B.3.3.1).
fn assert_ts12_claims(vp_token: &Value, mode: &str, aud: &str, transaction: &str) -> Read {
    assert_eq!(vp_token.as_object().unwrap().len(), 1);
    let [vp] = vp_token["sca_iban"].as_array().unwrap().as_slice() else {
        panic!("one SCA attestation")
    };
    let read = sd_jwt_reading::read(vp.as_str().unwrap()).expect("disclosures and sd_hash");
    let binding = read.key_binding.as_ref().expect("KB-JWT");
    let jwk = read.payload.get("cnf").unwrap().get("jwk").unwrap();
    let key = VerificationKey::of(PublicJwk::parse(jwk.clone()).unwrap());
    assert!(siros_testkit::jose::verifies(
        &key,
        binding.signing_input.as_bytes(),
        &binding.signature
    ));
    let payload: Value = serde_json::from_str(&binding.payload.json_compact().to_string()).unwrap();
    let entry = siros_testkit::verifier::encode(transaction).expect("the entry");
    assert_eq!(payload["aud"], json!(aud));
    assert_eq!(payload["nonce"], json!(NONCE));
    assert_eq!(payload["response_mode"], json!(mode));
    assert_eq!(
        payload["amr"],
        json!([
            {"knowledge": "pin_6_or_more_digits"},
            {"possession": "key_in_local_native_wscd"},
            {"inherence": "face_device"}
        ])
    );
    assert_eq!(
        payload["transaction_data_hashes"],
        json!([URL_SAFE_NO_PAD.encode(Sha256::digest(entry.as_bytes()))])
    );
    assert_eq!(payload["transaction_data_hashes_alg"], json!("sha-256"));
    let jti = payload["jti"].as_str().expect("a jti");
    assert_eq!(
        (jti.len(), jti.as_bytes()[14], jti.as_bytes()[8]),
        (36, b'4', b'-'),
        "{jti}"
    );
    read
}

#[test]
fn f11_a_ts12_login_answers_by_uri_under_the_we_build_build() {
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let client_id = x509_hash(&leaf());
    let payload = uri_payload(LOGIN, &client_id);
    let uri = link(&client_id, "&request_uri_method=post");
    let mut body = String::new();
    let received = by_uri(
        &uri,
        &registry,
        &host,
        |fetch| encrypted_with_first_values(fetch, &payload),
        &mut body,
    );
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &requiring_registration(), &host);
    let delivery = responded(&authenticated, &registry, &host).expect("phase 2");
    let response = sealed_form(&delivery);
    assert_eq!(response["state"], json!(STATE));
    assert_ts12_claims(&response["vp_token"], "direct_post.jwt", &client_id, LOGIN);

    // CS-02 §8.3: the Verifier's error answer.
    let Delivery::Post { redirects, .. } = &delivery else {
        panic!("§8.2: a POST, got {delivery:?}")
    };
    let answer = ResponseUriAnswer::parse(
        r#"{"error":"invalid_request","error_description":"the presentation is expired"}"#,
        &registry,
        redirects,
    )
    .expect("the error answer");
    let [outcome] = answer.outcomes() else {
        panic!("one outcome: the Verifier's error")
    };
    let error = (outcome.as_ref() as &dyn std::error::Error)
        .downcast_ref::<VerifierError>()
        .expect("the Verifier's error");
    assert_eq!(
        (
            error.code().as_str(),
            error.description().map(|description| description.as_str())
        ),
        ("invalid_request", Some("the presentation is expired"))
    );

    // TS12 §3.6: `amr` holds two categories; one factor is too weak.
    let mut weak = host.clone();
    weak.platform.authentication = Some(Authentication::new(
        Timestamp(NOW - 5),
        AllOf::one(Factor::Knowledge(Knowledge::Pin(NonZeroU32::new(6)))),
    ));
    match responded(&authenticated, &registry, &weak) {
        Err(Outcome::AuthenticationTooWeak { need, .. }) => {
            assert_eq!(need, AuthenticationNeed::Strong);
        }
        other => panic!("a PIN alone: {other:?}"),
    }
}

/// WE BUILD PA2, CS-12 §§7–8. The verifier requests the base VCT while the
/// wallet holds a bank-specific subtype. The query ID is opaque across types.
#[test]
fn f11_f12_pa2_presents_the_selected_claims_and_binds_the_original_transaction() {
    let registry = we_build_registry().unwrap();
    let host = host();
    let client = x509_hash(&leaf());
    let uri = link(&client, "&request_uri_method=post");
    let iban = json!({"iban": "NL91ABNA0417164300", "currency":"EUR"});
    for (kind, transaction, values, fields) in [
        ("iban", LOGIN, &iban, &["iban"][..]),
        ("iban", PAYMENT, &iban, &["iban"][..]),
        ("user", LOGIN, &json!({}), &[][..]),
        ("user", PAYMENT, &json!({}), &[][..]),
        (
            "card-dpc",
            PAYMENT,
            &json!({"card_id":"token", "credential_id":"instance", "network":"visa"}),
            &["card_id", "credential_id", "network"][..],
        ),
    ] {
        let vct = format!("https://issuer.bank.example/credentials/sca/{kind}/1.0");
        let base = format!("https://webuildconsortium.eu/sca/sca-{kind}/1.0");
        let template = if kind == "user" && transaction == LOGIN {
            include_str!("../../../siros-ts12/tests/data/cs12-sca-user.json")
        } else {
            METADATA
        };
        let mut metadata: Value = serde_json::from_str(template).unwrap();
        metadata["vct"] = json!(vct);
        metadata["extends"] = json!(base);
        let (card, issuer_jwt) = registered(&metadata.to_string(), values);
        // CS-12 §8.1's scalar spelling must survive TS12 translation byte for byte.
        let scalar = transaction.replace(r#"["sha-256"]"#, r#"  "sha-256" "#);
        assert_ne!(scalar, transaction);
        for field in std::iter::once(None).chain(fields.iter().copied().map(Some)) {
            let mut query: Value = serde_json::from_str(DCQL).unwrap();
            query["credentials"][0]["meta"]["vct_values"] = json!([base]);
            if let Some(name) = field {
                query["credentials"][0]["claims"] =
                    json!([{"path":[name],"values":[values[name]]}]);
                let mut wrong = query.clone();
                wrong["credentials"][0]["claims"][0]["values"] = json!(["no-match"]);
                let payload =
                    dc_api_payload(transaction, &client).replace(DCQL, &wrong.to_string());
                matched_by(&payload, &card, &registry, &host, |matched, request| {
                    let (idx, _) = request.indexed_queries().next().unwrap();
                    assert!(matched.candidates(idx).is_empty(), "{kind} {name}");
                });
            }
            for tx in [transaction, &scalar] {
                let check = |response: &Value, mode, aud: &str| {
                    let read = assert_ts12_claims(&response["vp_token"], mode, aud, tx);
                    assert_eq!(read.issuer_jwt, issuer_jwt);
                    if kind == "user" {
                        assert!(read.disclosures.is_empty());
                        assert_eq!(
                            read.payload.get("sub").and_then(Node::as_str),
                            Some(SUBJECT)
                        );
                    }
                    if let Some(name) = field {
                        let [disclosed] = read.disclosures.as_slice() else {
                            panic!("only {name}")
                        };
                        assert_eq!(disclosed.name.as_deref(), Some(name));
                        assert_eq!(disclosed.value.as_str(), values[name].as_str());
                    }
                };
                let answer = |received| {
                    let envelope = Envelope::parse(&received, &registry).unwrap();
                    let authenticated =
                        authentic(&envelope, &registry, &requiring_registration(), &host);
                    answered_from(
                        &authenticated,
                        &card,
                        &Published::default(),
                        &registry,
                        &host,
                    )
                    .unwrap()
                };
                let payload = uri_payload(tx, &client).replace(DCQL, &query.to_string());
                let mut body = String::new();
                let delivery = answer(by_uri(
                    &uri,
                    &registry,
                    &host,
                    |fetch| encrypted_with_first_values(fetch, &payload),
                    &mut body,
                ));
                check(&sealed_form(&delivery), "direct_post.jwt", &client);
                let payload = dc_api_payload(tx, &client).replace(DCQL, &query.to_string());
                let data = format!(r#"{{"request":"{}"}}"#, signed(&payload));
                let sealed = dc_api_data(&answer(dc_api_received(&data)));
                let (_, response) = super::flows::opened(sealed["response"].as_str().unwrap());
                check(&response, "dc_api.jwt", &format!("origin:{ORIGIN}"));
            }
        }
    }
}

/// `Prepared::need`, which a host whose prompt runs before phase 2 reads first (design §10.4):
/// `Strong` for a TS12 entry (TS12 §3.6), `Strong` for a PaSO type whose risk signals require
/// `amr` (Risk Signal Registry §2.8), `Presence` for a request without transaction data.
#[test]
fn a_prepared_selection_states_the_authentication_its_profiles_need() {
    use super::flows::{SAN, dc_api, need_of, parameters, pid, signed_object};
    let context = own_modules(&english(), AMOUNTS);
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let data = format!(
        r#"{{"request":"{}"}}"#,
        signed(&dc_api_payload(LOGIN, &x509_hash(&leaf())))
    );
    let received = dc_api_received(&data);
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &requiring_registration(), &host);
    assert_eq!(
        need_of(&authenticated, &[held()], &registry, &host, context),
        AuthenticationNeed::Strong,
        "TS12 §3.6"
    );

    let registry = crate::common::registry().expect("the real registry");
    let host = super::authenticated_as_a2();
    let core = super::annex("paso-core.md", "A.1");
    let entry = siros_testkit::verifier::encode(&core[1]).expect("Core A.1's entry");
    let payload = format!(
        r#"{{"response_type":"vp_token","response_mode":"dc_api.jwt","nonce":"{NONCE}","client_metadata":{{"jwks":{{"keys":[{B26_KEY}]}}}},"dcql_query":{},"transaction_data":["{entry}"],"client_id":"{SAN}","expected_origins":["{ORIGIN}"]}}"#,
        super::member(&core[0], "dcql_query")
    );
    let data = format!(r#"{{"request":"{}"}}"#, signed_object(&payload));
    let received = dc_api("openid4vp-v1-signed", &data);
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &TestTrust::default(), &host);
    let document = siros_testkit::verifier::paso_document(
        "https://bank.example/sca/card",
        "dc+sd-jwt",
        &super::payment_metadata(),
        None,
        siros_testkit::verifier::ISSUER,
    )
    .expect("the card's PaSO document");
    let mut card = Held::new(
        "card",
        "dc+sd-jwt",
        r#"{"type": "https://bank.example/sca/card", "metadata": {}, "values": {"pan_last_four": "1234", "scheme": "visa"},
            "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}"#,
    )
    .with_issued()
    .expect("the issued SD-JWT");
    card.documents
        .push(("paso".to_owned(), document.into_bytes()));
    assert_eq!(
        need_of(&authenticated, &[card], &registry, &host, context),
        AuthenticationNeed::Strong,
        "Risk Signal Registry §2.8: amr required"
    );

    let data = parameters("dc_api", "");
    let received = dc_api("openid4vp-v1-unsigned", &data);
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &TestTrust::default(), &host);
    assert_eq!(
        need_of(&authenticated, &[pid()], &registry, &host, context),
        AuthenticationNeed::Presence,
        "no transaction data"
    );
}

/// CS-12 §7.3 item 7; rb-sca-iban §9: an SCA attestation answers only the query a TS12 entry names.
#[test]
fn an_sca_attestation_answers_only_the_query_its_transaction_names() {
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let client_id = x509_hash(&leaf());
    let two_queries = r#"{"credentials":[{"id":"sca_iban","format":"dc+sd-jwt","meta":{"vct_values":["https://webuildconsortium.eu/sca/sca-iban/1.0"]}},{"id":"other","format":"dc+sd-jwt","meta":{"vct_values":["https://webuildconsortium.eu/sca/sca-iban/1.0"]}}]}"#;
    let payload = dc_api_payload(LOGIN, &client_id).replace(DCQL, two_queries);
    matched_by(&payload, &held(), &registry, &host, |matched, request| {
        let of = |id: &str| {
            let query = request
                .indexed_queries()
                .find(|(_, query)| query.id().as_str() == id)
                .expect("the query")
                .0;
            matched
                .candidates(query)
                .iter()
                .map(|candidate| candidate.credential.id.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(of("sca_iban"), ["card"]);
        assert!(of("other").is_empty());
        let [excluded] = matched.excluded() else {
            panic!("one exclusion: {:?}", matched.excluded())
        };
        assert_eq!(excluded.by, ExcludedBy::Profile);
        assert!(
            (excluded.exclude.rule() as &dyn std::error::Error)
                .downcast_ref::<ReservedCredential>()
                .is_some()
        );
    });
}

/// TS12 §4.3.1 under PaSO's Payment rulebook: Credential Manager shows CS-12 §8.1's payment as a
/// Payment entry, its payee and its amount, a JSON number with its currency, in the header (PSD2
/// dynamic linking).
#[test]
fn a_ts12_payment_emits_a_payment_entry() {
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let payload = dc_api_payload(PAYMENT, &x509_hash(&leaf()));
    matched_by(&payload, &held(), &registry, &host, |matched, _| {
        let env = english();
        let context = own_modules(&env, AMOUNTS);
        let consent = Consent::of(matched).expect("the wallet meets the request");
        let views = Views::of(matched, &env, context).expect("the views");
        let plans = ConsentPlans::of(matched, &views, &consent, &env).expect("the plans");
        let display = display(&plans, Choice::First, &[]).expect("display");
        let emission = emit(&display, context).expect("every choice emits");
        let shown: Vec<&Shown> = emission
            .sets()
            .iter()
            .flatten()
            .flatten()
            .filter_map(|emitted| match emitted {
                Emitted::Entry { shown, .. } => Some(shown),
                _ => None,
            })
            .collect();
        let [Shown::Payment(payment)] = shown.as_slice() else {
            panic!("one Payment entry: {shown:?}");
        };
        assert_eq!(
            (payment.merchant.as_str(), payment.amount.as_str()),
            ("Example Merchant B.V.", "129.95 EUR")
        );
    });
}

/// CS-12 §8.1 on the Android matcher ABI. A level 2 host cannot show the payment's
/// security hint. A9 requires the wallet's UI for the transaction at every level.
#[test]
fn the_android_picker_reports_an_omitted_payment_hint() {
    use siros_credman::Presentable;
    use siros_credman::android::Picker;
    use siros_credman::android::abi::{DelegationType, EntryKind, EntrySet, SetSink};
    use siros_openid4vp::ids::CredentialId;

    struct PaymentHost(u32, usize);
    impl SetSink for PaymentHost {
        fn add_entry_set<K: EntryKind>(&mut self, set: &EntrySet<'_, K>) {
            for entry in set.slots().flat_map(|slot| slot.alternatives()) {
                let metadata: Value =
                    serde_json::from_str(entry.metadata(self.0).as_str()).expect("metadata");
                assert_eq!(metadata["host_level"], self.0);
                assert_eq!(metadata["display_skipped"], self.0 < 3);
                assert_eq!(metadata["data"]["display_complete"], self.0 >= 3);
                assert_eq!(metadata["data"]["wallet_ui_required"], true);
                assert_eq!(entry.delegation(), Some(DelegationType::NoDelegation));
                self.1 += 1;
            }
        }
    }

    let registry = we_build_registry().expect("the WE BUILD build");
    let payload = dc_api_payload(PAYMENT, &x509_hash(&leaf()));
    let mut metadata: Value = serde_json::from_str(METADATA).expect("metadata");
    metadata["transaction_data_types"]["urn:eudi:sca:payment:1"]["ui_labels"]["security_hint"] =
        json!([{"lang": "en", "value": "Check the amount before paying."}]);
    let card = held_under(&metadata.to_string());
    matched_by(&payload, &card, &registry, &host(), |matched, request| {
        let env = english();
        let context = own_modules(&env, AMOUNTS);
        let consent = Consent::of(matched).expect("consent");
        let views = Views::of(matched, &env, context).expect("views");
        let plans = ConsentPlans::of(matched, &views, &consent, &env).expect("plans");
        let display = display(&plans, Choice::First, &[]).expect("display");
        let keys = [CredentialId::parse("card").expect("id")];
        let picker = Picker {
            display: &display,
            context,
            request,
            presentable: Presentable(&keys),
        };
        for level in [2, 3, 7] {
            let mut host = PaymentHost(level, 0);
            picker
                .send_to(&mut host, level, |_| Some(&[1]))
                .expect("offer");
            assert_eq!(host.1, 1);
        }
    });
}

/// PaSO View §3 through TS12's `payee.logo`: phase 2 fetches a displayed https logo, whose content
/// must meet its `payee.logo#integrity`; a logo failing it falls back, and the profile informed of
/// it offers the credential no more. A 1x1 PNG (ISO/IEC 15948), in [`PAYMENT`].
#[test]
fn a_displayed_https_logo_meets_its_integrity_in_phase_2() {
    const URL: &str = "https://payee.example/logo.png";
    let logo = STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
        .expect("base64");
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let client_id = x509_hash(&leaf());
    let payment = PAYMENT.replace(
        r#""id":"NL-KVK-12345678""#,
        &format!(
            r#""id":"NL-KVK-12345678","logo":"{URL}","logo#integrity":"{}""#,
            sri(&logo)
        ),
    );
    let metadata = METADATA.replacen(
        r#""claims": ["#,
        r#""claims": [{"path": ["payload", "payee", "logo"], "visualisation": 4, "display": [{"lang": "en", "label": "Logo"}]},"#,
        1,
    );
    let card = held_under(&metadata);
    let payload = dc_api_payload(&payment, &client_id);
    let data = format!(r#"{{"request":"{}"}}"#, signed(&payload));
    let received = dc_api_received(&data);
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &requiring_registration(), &host);
    let serving = |content: Vec<u8>| {
        Published::new(vec![PublishedResource {
            url: HttpsUrl::parse(URL).expect("the URL"),
            content,
            media: MediaType::parse("image/png").expect("the media type"),
        }])
    };
    assert!(
        answered_from(
            &authenticated,
            &card,
            &serving(logo.clone()),
            &registry,
            &host
        )
        .is_ok()
    );
    let mut other = logo;
    other.push(0);
    let answer = answered_from(&authenticated, &card, &serving(other), &registry, &host);
    let Err(Outcome::Fallback(findings)) = answer else {
        panic!("phase 2 falls back: {answer:?}")
    };
    let [Finding::Revalidation { finding, .. }] = findings.items() else {
        panic!("{findings:?}")
    };
    let finding_data = finding
        .data::<PasoFinding>()
        .expect("the profile's finding");
    let [failed] = finding_data.failed() else {
        panic!("one image: {finding_data:?}")
    };
    assert_eq!(
        (failed.url.as_str(), &failed.failure),
        (URL, &ImageFailure::IntegrityMismatch)
    );
    let informed = registry.informed(&[finding]).expect("informed");
    matched_by(&payload, &card, &informed, &host, |matched, request| {
        let (query, _) = request.indexed_queries().next().expect("the query");
        assert!(matched.candidates(query).is_empty());
    });
}

/// View §3 and design §4.10.2: a logo without display metadata stays internal even when
/// `visualisation` is 1. Its host supplies no image.
#[test]
fn a_hidden_https_logo_is_not_fetched() {
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let client_id = x509_hash(&leaf());
    let payment = PAYMENT.replace(
        r#""id":"NL-KVK-12345678""#,
        r#""id":"NL-KVK-12345678","logo":"https://payee.example/logo.png","logo#integrity":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=""#,
    );
    let card = held_under(&METADATA.replacen(
        r#""claims": ["#,
        r#""claims": [{"path": ["payload", "payee", "logo"], "visualisation": 1},"#,
        1,
    ));
    let payload = dc_api_payload(&payment, &client_id);
    let data = format!(r#"{{"request":"{}"}}"#, signed(&payload));
    let received = dc_api_received(&data);
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let authenticated = authentic(&envelope, &registry, &requiring_registration(), &host);
    let answer = answered_from(
        &authenticated,
        &card,
        &Published::default(),
        &registry,
        &host,
    );
    assert!(answer.is_ok(), "{answer:?}");
}

/// Section 8.2's tamper: a TS12 entry altered after the Request Object was signed fails A8.
#[test]
fn a_ts12_entry_altered_after_signing_fails_the_signature() {
    let registry = we_build_registry().expect("the WE BUILD build");
    let host = host();
    let client_id = x509_hash(&leaf());
    let payload = uri_payload(LOGIN, &client_id);
    let jws = signed(&payload);
    let parts: Vec<&str> = jws.split('.').collect();
    let [protected, _, signature] = parts.as_slice() else {
        panic!("a compact JWS")
    };
    let entry = siros_testkit::verifier::encode(LOGIN).expect("the entry");
    let altered = siros_testkit::verifier::encode(&LOGIN.replace("10,000", "100,000"))
        .expect("the altered entry");
    let tampered = format!(
        "{protected}.{}.{signature}",
        URL_SAFE_NO_PAD.encode(payload.replace(&entry, &altered))
    );
    let uri = link(&client_id, "");
    let fetch = Fetch::of(&uri, &registry, &host).expect("a fetch");
    let received = fetch
        .resume(FetchAnswer::Body(&tampered), &registry, &host)
        .unwrap_or_else(|rejected| panic!("the Request Object reads: {:?}", rejected.failure()));
    let envelope = Envelope::parse(&received, &registry).expect("an envelope");
    let refused = envelope
        .questions(&registry, &config(), &host)
        .and_then(|pending| {
            pending.authenticate(
                |evaluation| TestTrust::default().decide(evaluation),
                &config(),
                own_modules(&english(), AMOUNTS),
                &host,
            )
        })
        .err()
        .expect("the altered entry is refused");
    assert!(
        matches!(
            refused.failure(),
            Failure::Unauthenticated(Unauthenticated::Signature)
        ),
        "A8: {:?}",
        refused.failure()
    );
}
