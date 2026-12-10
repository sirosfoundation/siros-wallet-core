//! T2: the legacy flow's fixes, one row per refusal rule. Each row quotes
//! the specification sentence that is its oracle. A row asserts the
//! refusal and the variant that names its rule.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use engine_core::runtime::{FlowContext, FlowHandler};
use engine_core::Ports;
use engine_oid4vp_legacy::attestation::AttestationRefusal;
use engine_oid4vp_legacy::request::parse_request;
use engine_oid4vp_legacy::trust::{
    build_verifier_info, evaluate_verifier_trust, DidRefusal, TrustError,
};
use engine_oid4vp_legacy::types::RequestError;
use engine_oid4vp_legacy::Oid4vpFlow;
use engine_ports::{
    ConsentParams, ConsentResult, EvaluationRequest, EvaluationResponse, Host, HostError,
    HttpClient, HttpError, HttpRequest, HttpResponse, MatchParams, MatchResult, Pdp, PdpError,
    ResolveRequest, ResolveResponse, SignParams, SignResult, VpParams, VpResult, VpSelection,
};
use serde_json::{json, Map, Value};
use wmp_core::methods::FlowStartParams;

/// The time the trust evaluation checks validity at: seconds since the
/// epoch (RFC 7519 §2).
const NOW: i64 = 1_700_000_000;

/// A row's check: `Ok` when the flow answers as the oracle demands, else
/// what it answered.
type Check = fn() -> Pin<Box<dyn Future<Output = Result<(), String>>>>;

/// One rule of one fix.
struct Row {
    /// The fix and its rule.
    rule: &'static str,
    /// The specification sentence the row enforces.
    oracle: &'static str,
    check: Check,
}

fn rows() -> Vec<Row> {
    vec![
        Row {
            rule: "L2 (#332): a DID request the PDP resolves no document for",
            oracle: "OpenID4VP 1.0 §5.9.3, decentralized_identifier: \"The request MUST be \
                     signed with a private key associated with the DID.\"",
            check: || Box::pin(did_resolution_not_implemented()),
        },
        Row {
            rule: "L2 (#332): a signed request whose prefix yields no key (did:mls without x5c)",
            oracle: "RFC 9101 §6.2: \"The authorization server MUST validate the signature of \
                     the JWS-signed Request Object.\"",
            check: || Box::pin(signed_request_without_key()),
        },
        Row {
            rule: "L3 (#333): a signed request whose bare https client_id the flow reads as \
                   redirect_uri",
            oracle: "OpenID4VP 1.0 §5.9.3, redirect_uri: \"Requests using the redirect_uri \
                     Client Identifier Prefix cannot be signed\"",
            check: || Box::pin(signed_redirect_uri()),
        },
        Row {
            rule: "L3 (#333): a declared redirect_uri request answered at another endpoint",
            oracle: "OpenID4VP 1.0 §5.9.3, redirect_uri: the Client Identifier \"is the \
                     Verifier's Redirect URI (or Response URI when Response Mode direct_post is \
                     used)\"",
            check: || Box::pin(redirect_uri_elsewhere()),
        },
        Row {
            rule: "L4 (#334): an attestation whose typ is not verifier-attestation+jwt",
            oracle: "OpenID4VP 1.0 §12: \"A Verifier Attestation JWT MUST set the typ JOSE \
                     header to verifier-attestation+jwt.\"",
            check: || Box::pin(attestation_typ()),
        },
        Row {
            rule: "L4 (#334): an attestation without exp",
            oracle: "OpenID4VP 1.0 §12: \"exp: REQUIRED.\"",
            check: || Box::pin(attestation_without_exp()),
        },
        Row {
            rule: "L4 (#334): an attestation whose iat is no number",
            oracle: "OpenID4VP 1.0 §12: \"iat: OPTIONAL. A number representing the time at \
                     which the Verifier Attestation JWT was issued\"",
            check: || Box::pin(attestation_iat_not_a_number()),
        },
        Row {
            rule: "L4 (#334): an attestation whose redirect_uris omit the request's endpoint",
            oracle: "OpenID4VP 1.0 §5.9.3, verifier_attestation: \"the Wallet MUST ensure the \
                     redirect_uri request parameter value exactly matches one of the \
                     redirect_uris claim entries.\"",
            check: || Box::pin(attestation_endpoint_unlisted()),
        },
        Row {
            rule: "L4 (#334): an expired attestation",
            oracle: "OpenID4VP 1.0 §12: \"The Wallet MUST reject any Verifier Attestation JWT \
                     with an expiration time that has passed\"",
            check: || Box::pin(attestation_expired()),
        },
        Row {
            rule: "L4 (#334): an attestation before its nbf",
            oracle: "OpenID4VP 1.0 §12: \"nbf: OPTIONAL. A number representing the time \
                     before which the token MUST NOT be accepted for processing.\"",
            check: || Box::pin(attestation_not_yet_valid()),
        },
        Row {
            rule: "L4 (#334): an attestation whose issuer the PDP denies",
            oracle: "OpenID4VP 1.0 §5.9.3, verifier_attestation: \"The iss claim value of the \
                     Verifier Attestation JWT MUST identify a party the Wallet trusts for \
                     issuing Verifier Attestation JWTs. If the Wallet cannot establish trust, it \
                     MUST refuse the request.\"",
            check: || Box::pin(attestation_issuer_denied()),
        },
        Row {
            rule: "L4 (#334): an attestation that does not verify under its x5c leaf",
            oracle: "OpenID4VP 1.0 §5.9.3, verifier_attestation: \"The Wallet MUST validate the \
                     signature on the Verifier attestation JWT.\"",
            check: || Box::pin(attestation_not_under_leaf()),
        },
        Row {
            rule: "L4 (#334): an attestation that does not verify under the issuer key a \
                   Permit states",
            oracle: "OpenID4VP 1.0 §5.9.3, verifier_attestation: \"The Wallet MUST validate the \
                     signature on the Verifier attestation JWT.\"",
            check: || Box::pin(attestation_not_under_permit_key()),
        },
        Row {
            rule: "L4 (#334): an attestation without x5c whose issuer's Permit states no key",
            oracle: "OpenID4VP 1.0 §5.9.3, verifier_attestation: \"The Wallet MUST validate the \
                     signature on the Verifier attestation JWT.\"",
            check: || Box::pin(attestation_issuer_key_absent()),
        },
        Row {
            rule: "L5 (#335): a DID request whose header holds no kid",
            oracle: "OpenID4VP 1.0 §5.9.3, decentralized_identifier: \"a particular public key \
                     used to sign the request in question MUST be identified by the kid in the \
                     JOSE Header.\"",
            check: || Box::pin(did_without_kid()),
        },
        Row {
            rule: "L5 (#335): a DID request whose kid names no verification method",
            oracle: "OpenID4VP 1.0 §5.9.3, decentralized_identifier: \"A public key to verify \
                     the signature MUST be obtained from the verificationMethod property of a \
                     DID Document.\"",
            check: || Box::pin(did_kid_names_no_method()),
        },
        Row {
            rule: "L5 (#335): a DID request signed by a key other than the one its kid names",
            oracle: "OpenID4VP 1.0 §5.9.3, decentralized_identifier: \"a particular public key \
                     used to sign the request in question MUST be identified by the kid in the \
                     JOSE Header.\"",
            check: || Box::pin(did_signed_by_another_key()),
        },
        Row {
            rule: "L5 (#335): a DID request whose kid names a keyAgreement key",
            oracle: "W3C DID Core 1.0 §5.3: \"Verification methods that are not associated \
                     with a particular verification relationship cannot be used for that \
                     verification relationship.\"",
            check: || Box::pin(did_key_agreement()),
        },
        Row {
            rule: "L6 (#239): the completion's response_code is the member named exactly \
                   response_code (xresponse_code=AAA&response_code=BBB gives BBB)",
            oracle: "OpenID4VP 1.0 §13.3, step 7: \"The Verifier receives the Request and \
                     extracts the response_code parameter.\"",
            check: || Box::pin(response_code_named_exactly()),
        },
        Row {
            rule: "L6 (#239): an encoded & inside another member's value names no \
                   response_code (next=/a%26response_code=CCC gives none)",
            oracle: "RFC 3986 §2.2: \"If data for a URI component would conflict with a \
                     reserved character's purpose as a delimiter, then the conflicting data \
                     must be percent-encoded before the URI is formed.\"",
            check: || Box::pin(response_code_inside_another_value()),
        },
    ]
}

#[tokio::test]
async fn each_fix_answers_as_its_specification_demands() {
    let mut failures = Vec::new();

    for row in rows() {
        if let Err(answer) = (row.check)().await {
            failures.push(format!(
                "{}\n    answered: {answer}\n    oracle: {}",
                row.rule, row.oracle
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} rows failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ─── L2 ──────────────────────────────────────────────────────────────────

async fn did_resolution_not_implemented() -> Result<(), String> {
    let key = Key::generate();
    let request = key.sign(
        &json!({
            "typ": "oauth-authz-req+jwt",
            "alg": "ES256",
            "kid": "did:web:verifier.example#key-1",
        }),
        &json!({
            "client_id": "decentralized_identifier:did:web:verifier.example",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::DidResolutionUnavailable { .. })
        )
    })
}

async fn signed_request_without_key() -> Result<(), String> {
    let key = Key::generate();
    let request = key.sign(
        &json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256" }),
        &json!({
            "client_id": "decentralized_identifier:did:mls:xPzzJwTm4g28zLkmC9ek-A",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::SignedRequestWithoutKey { .. })
        )
    })
}

// ─── L3 ──────────────────────────────────────────────────────────────────

async fn signed_redirect_uri() -> Result<(), String> {
    // The certificate's key signs, so the signature verifies under the
    // x5c leaf: only the prefix's rule refuses.
    let (key, certificate) = Key::certified();
    let request = key.sign(
        &json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256", "x5c": [certificate] }),
        &json!({
            "client_id": "https://verifier.example/response",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, json!({ "request": request })).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(refusal, Refusal::Request(RequestError::SignedRedirectUri))
    })
}

async fn redirect_uri_elsewhere() -> Result<(), String> {
    let params = json!({
        "client_id": "https://verifier.example/response",
        "client_id_scheme": "redirect_uri",
        "nonce": "nonce-1",
        "response_uri": "https://attacker.example/response",
        "response_mode": "direct_post",
    });
    let pdp = ScriptedPdp::new(Resolution::NotImplemented);
    let outcome = authenticate(&pdp, params).await;
    refused_unevaluated(outcome, &pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::RedirectUriEndpoint { .. })
        )
    })
}

// ─── L4 ──────────────────────────────────────────────────────────────────

/// The claims of an attestation that every rule of §12 admits, for the
/// request [`attested`] signs under `holder`.
fn attestation_claims(holder: &Key) -> Map<String, Value> {
    let claims = json!({
        "iss": "https://attester.example",
        "sub": "verifier.example",
        "iat": NOW - 60,
        "exp": NOW + 3_600,
        "cnf": { "jwk": holder.public() },
        "redirect_uris": ["https://verifier.example/response"],
    });
    match claims {
        Value::Object(claims) => claims,
        _ => Map::new(),
    }
}

/// The header of an attestation that verifies under the leaf of `x5c`.
fn chained(certificate: &str) -> Value {
    json!({ "typ": "verifier-attestation+jwt", "alg": "ES256", "x5c": [certificate] })
}

/// The params of a request of the verifier_attestation prefix (§5.9.3):
/// the attestation of `claims` under `header`, which `issuer` signs, in
/// the request's `jwt` header; the request signed by `holder`, the
/// attestation's `cnf` key.
fn attested(issuer: &Key, header: &Value, claims: Map<String, Value>, holder: &Key) -> Value {
    let attestation = issuer.sign(header, &Value::Object(claims));
    let request = holder.sign(
        &json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256", "jwt": attestation }),
        &json!({
            "client_id": "verifier_attestation:verifier.example",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    json!({ "request": request })
}

/// `Ok` when the request of `params` is refused under `rule` with no
/// evaluation of the verifier.
async fn refused(
    params: Value,
    pdp: ScriptedPdp,
    rule: fn(&Refusal) -> bool,
) -> Result<(), String> {
    let outcome = authenticate(&pdp, params).await;
    refused_unevaluated(outcome, &pdp, rule)
}

async fn attestation_typ() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let header = json!({ "typ": "jwt", "alg": "ES256", "x5c": [certificate] });
    let params = attested(&issuer, &header, attestation_claims(&holder), &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::Attestation(AttestationRefusal::Typ { .. }))
        )
    })
    .await
}

async fn attestation_without_exp() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let mut claims = attestation_claims(&holder);
    claims.remove("exp");
    let params = attested(&issuer, &chained(&certificate), claims, &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::Attestation(AttestationRefusal::Exp))
        )
    })
    .await
}

async fn attestation_iat_not_a_number() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let mut claims = attestation_claims(&holder);
    claims.insert("iat".to_owned(), json!("yesterday"));
    let params = attested(&issuer, &chained(&certificate), claims, &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::Attestation(
                AttestationRefusal::NotNumericDate { claim: "iat" }
            ))
        )
    })
    .await
}

async fn attestation_endpoint_unlisted() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let mut claims = attestation_claims(&holder);
    claims.insert(
        "redirect_uris".to_owned(),
        json!(["https://verifier.example/elsewhere"]),
    );
    let params = attested(&issuer, &chained(&certificate), claims, &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Request(RequestError::Attestation(
                AttestationRefusal::Endpoint { .. }
            ))
        )
    })
    .await
}

async fn attestation_expired() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let mut claims = attestation_claims(&holder);
    claims.insert("iat".to_owned(), json!(NOW - 7_200));
    claims.insert("exp".to_owned(), json!(NOW - 3_600));
    let params = attested(&issuer, &chained(&certificate), claims, &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(AttestationRefusal::Expired))
        )
    })
    .await
}

async fn attestation_not_yet_valid() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let mut claims = attestation_claims(&holder);
    claims.insert("nbf".to_owned(), json!(NOW + 3_600));
    let params = attested(&issuer, &chained(&certificate), claims, &holder);
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(AttestationRefusal::NotYetValid))
        )
    })
    .await
}

async fn attestation_issuer_denied() -> Result<(), String> {
    let (issuer, certificate) = Key::certified();
    let holder = Key::generate();
    let params = attested(
        &issuer,
        &chained(&certificate),
        attestation_claims(&holder),
        &holder,
    );
    let pdp = ScriptedPdp::default().with_issuer(Issuer::Denied);
    refused(params, pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(
                AttestationRefusal::IssuerUntrusted { .. }
            ))
        )
    })
    .await
}

async fn attestation_not_under_leaf() -> Result<(), String> {
    // The chain names one certificate; another key signs.
    let (_, certificate) = Key::certified();
    let forger = Key::generate();
    let holder = Key::generate();
    let params = attested(
        &forger,
        &chained(&certificate),
        attestation_claims(&holder),
        &holder,
    );
    refused(params, ScriptedPdp::default(), |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(AttestationRefusal::Signature))
        )
    })
    .await
}

async fn attestation_not_under_permit_key() -> Result<(), String> {
    // The Permit states the issuer's key; another key signs.
    let issuer = Key::generate();
    let forger = Key::generate();
    let holder = Key::generate();
    let header = json!({ "typ": "verifier-attestation+jwt", "alg": "ES256", "kid": "attester-1" });
    let params = attested(&forger, &header, attestation_claims(&holder), &holder);
    let pdp = ScriptedPdp::default().with_issuer(Issuer::Trusted(Some(issuer.public())));
    refused(params, pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(AttestationRefusal::Signature))
        )
    })
    .await
}

async fn attestation_issuer_key_absent() -> Result<(), String> {
    let issuer = Key::generate();
    let holder = Key::generate();
    let header = json!({ "typ": "verifier-attestation+jwt", "alg": "ES256", "kid": "attester-1" });
    let params = attested(&issuer, &header, attestation_claims(&holder), &holder);
    let pdp = ScriptedPdp::default().with_issuer(Issuer::Trusted(None));
    refused(params, pdp, |refusal| {
        matches!(
            refusal,
            Refusal::Trust(TrustError::Attestation(
                AttestationRefusal::IssuerKeyAbsent { .. }
            ))
        )
    })
    .await
}

// ─── L5 ──────────────────────────────────────────────────────────────────

/// The params of a request of `did:web:verifier.example`, signed by `key`
/// under the header's `kid` when there is one.
fn did_request(key: &Key, kid: Option<&str>) -> Value {
    let mut header = json!({ "typ": "oauth-authz-req+jwt", "alg": "ES256" });
    if let (Some(kid), Some(header)) = (kid, header.as_object_mut()) {
        header.insert("kid".to_owned(), json!(kid));
    }
    let request = key.sign(
        &header,
        &json!({
            "client_id": "decentralized_identifier:did:web:verifier.example",
            "nonce": "nonce-1",
            "response_uri": "https://verifier.example/response",
            "response_mode": "direct_post",
        }),
    );
    json!({ "request": request })
}

/// The DID document of `did:web:verifier.example` with `methods`, each a
/// fragment and its key, and the relationships `property` references by
/// fragment.
fn did_document(methods: &[(&str, &Key)], property: &str, referenced: &[&str]) -> Resolution {
    let did = "did:web:verifier.example";
    let methods: Vec<Value> = methods
        .iter()
        .map(|(fragment, key)| {
            json!({
                "id": format!("{did}#{fragment}"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": key.public(),
            })
        })
        .collect();
    let referenced: Vec<String> = referenced
        .iter()
        .map(|fragment| format!("{did}#{fragment}"))
        .collect();
    Resolution::Document(
        json!({ "id": did, "verificationMethod": methods, property: referenced })
            .to_string()
            .into_bytes(),
    )
}

async fn did_without_kid() -> Result<(), String> {
    let key = Key::generate();
    let resolution = did_document(&[("key-1", &key)], "authentication", &["key-1"]);
    refused(
        did_request(&key, None),
        ScriptedPdp::new(resolution),
        |refusal| {
            matches!(
                refusal,
                Refusal::Trust(TrustError::Did(DidRefusal::Kid { .. }))
            )
        },
    )
    .await
}

async fn did_kid_names_no_method() -> Result<(), String> {
    let key = Key::generate();
    let resolution = did_document(&[("key-1", &key)], "authentication", &["key-1"]);
    refused(
        did_request(&key, Some("did:web:verifier.example#key-9")),
        ScriptedPdp::new(resolution),
        |refusal| {
            matches!(
                refusal,
                Refusal::Trust(TrustError::Did(DidRefusal::Method { .. }))
            )
        },
    )
    .await
}

async fn did_signed_by_another_key() -> Result<(), String> {
    let named = Key::generate();
    let signer = Key::generate();
    let resolution = did_document(
        &[("key-1", &named), ("key-2", &signer)],
        "authentication",
        &["key-1", "key-2"],
    );
    refused(
        did_request(&signer, Some("did:web:verifier.example#key-1")),
        ScriptedPdp::new(resolution),
        |refusal| {
            matches!(
                refusal,
                Refusal::Trust(TrustError::Did(DidRefusal::Signature { .. }))
            )
        },
    )
    .await
}

async fn did_key_agreement() -> Result<(), String> {
    let key = Key::generate();
    let resolution = did_document(&[("key-1", &key)], "keyAgreement", &["key-1"]);
    refused(
        did_request(&key, Some("did:web:verifier.example#key-1")),
        ScriptedPdp::new(resolution),
        |refusal| {
            matches!(
                refusal,
                Refusal::Trust(TrustError::Did(DidRefusal::Unauthorized { .. }))
            )
        },
    )
    .await
}

// ─── L6 ──────────────────────────────────────────────────────────────────

async fn response_code_named_exactly() -> Result<(), String> {
    let answer = "https://rp.example/done?xresponse_code=AAA&response_code=BBB";
    match completion_response_code(answer).await? {
        code if code == json!("BBB") => Ok(()),
        code => Err(format!("response_code {code}")),
    }
}

async fn response_code_inside_another_value() -> Result<(), String> {
    let answer = "https://rp.example/done?next=/a%26response_code=CCC";
    match completion_response_code(answer).await? {
        Value::Null => Ok(()),
        code => Err(format!("response_code {code}")),
    }
}

/// The `response_code` of the flow's completion when the Response URI
/// answers the presentation with `redirect_uri` (§8.2).
async fn completion_response_code(redirect_uri: &str) -> Result<Value, String> {
    let outgoing = Arc::new(Mutex::new(Vec::new()));
    let peer = wmp_core::peer::PeerBuilder::new(Arc::new(NoHandler))
        .transport(Arc::new(Wire(outgoing.clone())))
        .build();
    let answer = json!({ "redirect_uri": redirect_uri }).to_string();
    let ctx = FlowContext {
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        session: None,
        ports: Arc::new(Ports {
            http: Arc::new(ResponseUri(answer.into_bytes())),
            clock: Arc::new(Fixed),
            rng: Arc::new(Fixed),
            host: Arc::new(Wallet),
            pdp: Arc::new(ScriptedPdp::default()),
            kv: Arc::new(Fixed),
            telemetry: Arc::new(Fixed),
            consent_check: engine_ports::ConsentCheckMode::Warn,
            registration_policy: engine_ports::RegistrationPolicyMode::Notify,
            require_authorization_response_issuer: false,
            metadata_type: engine_core::oid4vci::types::MetadataType::default(),
            request_encryption: engine_core::oid4vci::encryption::RequestEncryptionPolicy::default(
            ),
            issuance_selection: engine_core::oid4vci::selection::SelectionPolicy::default(),
            notifications: Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        }),
        peer,
        request_context: wmp_core::context::RequestContext::default(),
    };
    let request = json!({
        "client_id": "https://verifier.example/response",
        "nonce": "nonce-1",
        "response_uri": "https://verifier.example/response",
        "response_mode": "direct_post",
        "state": "state-1",
        "dcql_query": {
            "credentials": [{ "id": "pid", "meta": { "vct_values": ["urn:pid"] } }]
        },
    });
    let params = FlowStartParams {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: "flow-1".to_owned(),
        flow_type: "oid4vp".to_owned(),
        params: serde_json::value::RawValue::from_string(request.to_string()).ok(),
        timeout: None,
    };
    Oid4vpFlow
        .start_flow(&ctx, &params)
        .await
        .map_err(|error| format!("the flow failed: {error:?}"))?;
    let wire = outgoing.lock().expect("lock");
    wire.iter()
        .rfind(|message| message["method"] == "wmp.flow.complete")
        .map(|completion| completion["params"]["result"]["response_code"].clone())
        .ok_or_else(|| "no completion crossed the wire".to_owned())
}

/// The Response URI: it answers the presentation's POST with `answer`.
struct ResponseUri(Vec<u8>);

#[async_trait::async_trait]
impl HttpClient for ResponseUri {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        if request.method != "POST" || request.url != "https://verifier.example/response" {
            return Err(HttpError::Transport(format!(
                "unexpected {} {}",
                request.method, request.url
            )));
        }
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: self.0.clone(),
        })
    }
}

/// The wallet host: one PID matches, the End-User consents, and the
/// presentation is one token.
struct Wallet;

#[async_trait::async_trait]
impl Host for Wallet {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Err(HostError::Cannot(
            "no plain sign in a presentation".to_owned(),
        ))
    }

    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Ok(MatchResult {
            selections: vec![VpSelection {
                credential_query_id: "pid".to_owned(),
                credential_id: "credential-1".to_owned(),
                disclosed_claims: Vec::new(),
            }],
            handle: None,
        })
    }

    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Ok(ConsentResult { consented: true })
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no transaction code".to_owned()))
    }

    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }

    async fn request_vp(&self, _params: VpParams) -> Result<VpResult, HostError> {
        Ok(VpResult {
            vp_token: "token-pid".to_owned(),
            refusal: None,
        })
    }

    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// The peer's outgoing wire: every message the flow sends the wallet.
struct Wire(Arc<Mutex<Vec<Value>>>);

impl wmp_core::transport::Transport for Wire {
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        Ok(Vec::new())
    }

    fn write_message(&self, data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        let message = serde_json::from_slice(data).expect("the flow writes JSON");
        self.0.lock().expect("lock").push(message);
        Ok(())
    }

    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}

/// The peer's handler: the flow asks nothing of it.
struct NoHandler;

impl wmp_core::handler::Handler for NoHandler {}

/// The clock, the randomness, the store and the telemetry, fixed.
struct Fixed;

#[async_trait::async_trait]
impl engine_ports::Clock for Fixed {
    fn now_unix(&self) -> i64 {
        NOW
    }

    async fn sleep(&self, _duration_ms: u64) {}
}

impl engine_ports::Rng for Fixed {
    fn fill(&self, buffer: &mut [u8]) -> bool {
        buffer.fill(7);
        true
    }
}

#[async_trait::async_trait]
impl engine_ports::KeyValue for Fixed {
    async fn get(
        &self,
        _key: &str,
    ) -> Result<Option<engine_ports::KeyValueEntry>, engine_ports::KeyValueError> {
        Ok(None)
    }

    async fn put(
        &self,
        _key: &str,
        _entry: engine_ports::KeyValueEntry,
    ) -> Result<(), engine_ports::KeyValueError> {
        Ok(())
    }

    async fn delete(&self, _key: &str) -> Result<(), engine_ports::KeyValueError> {
        Ok(())
    }
}

impl engine_ports::Telemetry for Fixed {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}

// ─── The doubles ─────────────────────────────────────────────────────────

/// Why the flow refused before the End-User was asked.
enum Refusal {
    Request(RequestError),
    Trust(TrustError),
}

/// `Ok` when the authentication refused under `rule` and the PDP evaluated
/// no verifier; else what it answered.
fn refused_unevaluated(
    outcome: Result<(), Refusal>,
    pdp: &ScriptedPdp,
    rule: fn(&Refusal) -> bool,
) -> Result<(), String> {
    match &outcome {
        Err(refusal) if rule(refusal) && pdp.verifiers_evaluated() == 0 => Ok(()),
        _ => Err(format!(
            "{}; {} verifier evaluations",
            answered(&outcome),
            pdp.verifiers_evaluated()
        )),
    }
}

/// What an authentication answered, for a failing row's report.
fn answered(outcome: &Result<(), Refusal>) -> String {
    match outcome {
        Ok(()) => "accepted".to_owned(),
        Err(Refusal::Request(error)) => format!("RequestError::{error:?}"),
        Err(Refusal::Trust(error)) => format!("TrustError::{error:?}"),
    }
}

/// The flow's authentication of a request: its parse, then the verifier's
/// trust evaluation.
async fn authenticate(pdp: &ScriptedPdp, params: Value) -> Result<(), Refusal> {
    let request = parse_request(&NoHttp, &params)
        .await
        .map_err(Refusal::Request)?;
    let mut verifier = build_verifier_info(&request, None);
    evaluate_verifier_trust(pdp, &request, None, &mut verifier, NOW)
        .await
        .map_err(Refusal::Trust)
}

/// The transport of requests by value: nothing is fetched.
struct NoHttp;

#[async_trait::async_trait]
impl HttpClient for NoHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        Err(HttpError::Transport(format!(
            "no fetch expected: {}",
            request.url
        )))
    }
}

/// What the PDP answers to a DID resolution.
#[derive(Default)]
enum Resolution {
    #[default]
    NotImplemented,
    /// The resolved document, as the port returns it.
    Document(Vec<u8>),
}

/// What the PDP answers to the trust question on an attestation's issuer.
enum Issuer {
    /// A Permit, with the issuer's `jwk` in its context when it states one.
    Trusted(Option<Value>),
    /// A Deny.
    Denied,
}

/// The PDP that trusts every verifier, answers the attestation issuer's
/// question and the DID resolution as scripted, and records each
/// evaluation.
struct ScriptedPdp {
    resolution: Resolution,
    issuer: Issuer,
    evaluations: Mutex<Vec<EvaluationRequest>>,
}

impl Default for ScriptedPdp {
    fn default() -> Self {
        Self::new(Resolution::default())
    }
}

impl ScriptedPdp {
    fn new(resolution: Resolution) -> Self {
        Self {
            resolution,
            issuer: Issuer::Trusted(None),
            evaluations: Mutex::new(Vec::new()),
        }
    }

    fn with_issuer(self, issuer: Issuer) -> Self {
        Self { issuer, ..self }
    }

    /// The evaluations of the verifier: the action `credential-verifier`.
    fn verifiers_evaluated(&self) -> usize {
        self.evaluations
            .lock()
            .expect("lock")
            .iter()
            .filter(|request| request.resource_type.as_deref() == Some("credential-verifier"))
            .count()
    }
}

#[async_trait::async_trait]
impl Pdp for ScriptedPdp {
    async fn evaluate(&self, request: EvaluationRequest) -> Result<EvaluationResponse, PdpError> {
        let issuer = request.resource_type.as_deref() == Some("verifier-attestation");
        self.evaluations.lock().expect("lock").push(request);
        Ok(match (&self.issuer, issuer) {
            (Issuer::Denied, true) => EvaluationResponse {
                trusted: false,
                decision: Some("not an attester".to_owned()),
                context: None,
            },
            (Issuer::Trusted(jwk), true) => EvaluationResponse {
                trusted: true,
                decision: Some("an attester".to_owned()),
                context: jwk.as_ref().map(|jwk| json!({ "jwk": jwk })),
            },
            (_, false) => EvaluationResponse {
                trusted: true,
                decision: Some("in the registry".to_owned()),
                context: None,
            },
        })
    }

    async fn resolve(&self, _request: ResolveRequest) -> Result<ResolveResponse, PdpError> {
        match &self.resolution {
            Resolution::NotImplemented => Err(PdpError::NotImplemented),
            Resolution::Document(document) => Ok(ResolveResponse {
                metadata: document.clone(),
                trust_info: None,
            }),
        }
    }
}

/// A P-256 signing key that signs any protected header.
struct Key {
    private: jose_rs::jwk::Jwk,
}

impl Key {
    fn generate() -> Self {
        Self {
            private: jose_rs::jwk::generate::generate_ec("P-256").expect("a P-256 key"),
        }
    }

    /// A key and the standard base64 of its self-signed certificate's DER,
    /// the form of an `x5c` entry (RFC 7515 §4.1.6).
    fn certified() -> (Self, String) {
        let pair = rcgen::KeyPair::generate().expect("a P-256 key");
        let certificate = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("the parameters")
            .self_signed(&pair)
            .expect("the certificate");
        let private =
            jose_rs::jwk::pem::jwk_from_pem(&pair.serialize_pem()).expect("the key imports");
        let der = base64::engine::general_purpose::STANDARD.encode(certificate.der());
        (Self { private }, der)
    }

    /// The public JWK (RFC 7517).
    fn public(&self) -> Value {
        let text = self
            .private
            .to_public_jwk()
            .to_json()
            .expect("the public JWK serializes");
        serde_json::from_str(&text).expect("the public JWK is JSON")
    }

    /// The compact JWS of `payload` under `header` (RFC 7515 §7.1), ES256.
    fn sign(&self, header: &Value, payload: &Value) -> String {
        let software = jose_rs::jwk::jwk_to_software_key(&self.private).expect("the key converts");
        let signer = kryptering::SoftwareSigner::new(
            kryptering::SignatureAlgorithm::Ecdsa(
                kryptering::EcCurve::P256,
                kryptering::HashAlgorithm::Sha256,
            ),
            software,
        )
        .expect("the signer builds");
        let input = format!(
            "{}.{}",
            wmp_core::token::base64url_unpadded(header.to_string().as_bytes()).as_str(),
            wmp_core::token::base64url_unpadded(payload.to_string().as_bytes()).as_str(),
        );
        let signature = kryptering::Signer::sign(&signer, input.as_bytes()).expect("it signs");
        format!(
            "{input}.{}",
            wmp_core::token::base64url_unpadded(&signature).as_str()
        )
    }
}
