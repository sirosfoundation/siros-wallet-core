//! The errors on an authenticated request's route (section 8.2's error recourse): A.4's error
//! over the DC API, which the core writes for every DC API route (KA15), or a cancelled flow; by
//! URI the error mode's body to the bound `response_uri`, sealed by the core to the key the
//! answering mode bound, else in the clear; `Unroutable` for a URI mode no error mode carries.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::ids::Origin;
use siros_openid4vp::matching::{Accepted, UnmetCode};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::{DcApiErrors, Reply};
use siros_openid4vp::refusal::{ErrorCode, Refusal, Refused, RequestRule};
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{Delivery, Outcome, PostBody, Route};
use siros_testkit::jose::VERIFIER_SECRET;
use siros_testkit::{FederatedPrefix, TestHost, TestPrefix, TestTrust, fixtures};

use super::{
    KEY, RESPONSE_URI, authenticated, config, envelope, fetched, link, registry, registry_of,
    registry_with, request_object, uri_payload,
};

/// The pairs of a form body, in order.
fn pairs(body: &PostBody) -> Vec<(String, String)> {
    assert!(body.media_type().is_form(), "{}", body.media_type());
    serde_urlencoded::from_bytes(body.bytes()).expect("a form")
}

/// The JSON of a DC API delivery.
fn dc_api(reply: Reply) -> Value {
    let Reply::Deliver(Delivery::DcApi(data)) = reply else {
        panic!("A.4's error, got {reply:?}")
    };
    serde_json::from_str(data.as_str()).expect("JSON")
}

/// The form of a POST to the test Verifier's Response URI.
fn posted(delivery: Delivery) -> Vec<(String, String)> {
    let Delivery::Post { endpoint, body, .. } = delivery else {
        panic!("a POST, got {delivery:?}")
    };
    assert_eq!(endpoint.as_str(), RESPONSE_URI);
    pairs(&body)
}

/// The header and plaintext of the test `Haip`'s stand-in JWE.
fn stand_in(jwe: &str) -> (Value, Value) {
    let parts: Vec<&str> = jwe.split('.').collect();
    let [header, "", "", plaintext, ""] = parts.as_slice() else {
        panic!("five parts: {jwe}")
    };
    let read = |part: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
    };
    (read(header), read(plaintext))
}

/// The refusals of a request: its parse's, else its acceptance's under the test registry.
fn refused(request: Result<Request<'_>, Refused>) -> Refused {
    match request {
        Err(refused) => refused,
        Ok(request) => match Accepted::new(&request, &registry()) {
            Err(refused) => refused,
            Ok(_) => panic!("a refused request"),
        },
    }
}

/// Runs `check` on the route of a URI request whose Request Object's payload is `payload`, and
/// on the request's refusals when it breaks a rule.
fn by_uri<R>(
    payload: &str,
    check: impl FnOnce(Result<&Route<'_, TestHost>, &Outcome>, Option<Refused>) -> R,
) -> R {
    let uri = link("test%3Averifier", "");
    let object = request_object(payload);
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = envelope(&received);
    let registry = registry();
    let authenticated =
        authenticated(&envelope, &registry, &TestTrust::default(), &config()).expect("authentic");
    let refusals = match Request::authenticated(&authenticated) {
        Err(refused) => Some(refused),
        Ok(request) => Accepted::new(&request, &registry).err(),
    };
    let host = TestHost::default();
    let route = Route::new(&authenticated, &registry, &host);
    check(route.as_ref(), refusals)
}

/// A payload with a member replaced, as [`uri_payload`] writes it.
fn with(from: &str, to: &str) -> String {
    let payload = uri_payload("");
    assert!(payload.contains(from), "{from}");
    payload.replacen(from, to, 1)
}

#[test]
fn a_dc_api_route_answers_errors_as_a_4_or_cancels() {
    let host = TestHost::default();
    let registry = registry();
    let cases = [
        // KA15: an invalid_request refusal over dc_api (A.4's example error).
        r#"{"response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj"}"#,
        // A request naming no registered DC API mode: C5, A.4's error from the core.
        r#"{"response_type":"vp_token","response_mode":"fragment","nonce":"n-0S6_WzA2Mj","dcql_query":{"credentials":[{"id":"q","format":"test"}]}}"#,
    ];
    for parameters in cases {
        let received = fixtures::unsigned(parameters).expect("received");
        let envelope = envelope(&received);
        let authenticated = authenticated(&envelope, &registry, &TestTrust::default(), &config())
            .expect("authentic");
        let refusals = refused(Request::authenticated(&authenticated));
        let route = Route::new(&authenticated, &registry, &host).expect("a DC API route");
        assert!(route.answering().is_none() || parameters.contains("\"dc_api\""));
        assert_eq!(
            dc_api(
                route
                    .refusal(&refusals, DcApiErrors::Respond, &host)
                    .expect("a reply")
            ),
            json!({"error": "invalid_request"}),
            "{parameters}"
        );
        assert!(matches!(
            route.refusal(&refusals, DcApiErrors::Cancel, &host),
            Ok(Reply::Cancel)
        ));
        assert_eq!(
            dc_api(
                route
                    .unmet(
                        UnmetCode::VpFormatsNotSupported,
                        DcApiErrors::Respond,
                        &host
                    )
                    .expect("a reply")
            ),
            json!({"error": "vp_formats_not_supported"})
        );
        assert!(matches!(
            route.unmet(UnmetCode::AccessDenied, DcApiErrors::Cancel, &host),
            Ok(Reply::Cancel)
        ));
    }
}

#[test]
fn a_uri_route_seals_its_errors_to_the_bound_key_else_sends_them_plain() {
    let host = TestHost::default();
    // A route whose mode bound B.2.6's key: the error sealed by the core with A128GCM (the
    // Verifier lists no enc, §5.1), wrapped as response=<JWE>.
    by_uri(&uri_payload(""), |route, _| {
        let route = route.expect("a route");
        assert!(route.answering().is_some());
        let unmet = route
            .unmet(UnmetCode::AccessDenied, DcApiErrors::Cancel, &host)
            .expect("a reply");
        let Reply::Deliver(delivery) = unmet else {
            panic!("an error by URI is delivered")
        };
        let form = posted(delivery);
        let [(name, jwe)] = form.as_slice() else {
            panic!("response alone: {form:?}")
        };
        assert_eq!(name, "response");
        let (header, plaintext) = stand_in(jwe);
        assert_eq!(
            (&header["kid"], &header["enc"]),
            (&json!("1"), &json!("A128GCM"))
        );
        assert_eq!(
            plaintext,
            json!({"error": "access_denied", "state": "eyJhb-6-sVA"})
        );
        let (_, plaintext) = stand_in(&posted(route.unavailable(&host).expect("a delivery"))[0].1);
        assert_eq!(plaintext["error"], "wallet_unavailable");
    });
    // C7: no key the rule accepts; the request's error goes plain (§8.3.1).
    let keyless = with(
        KEY,
        &KEY.replace(r#","alg":"ECDH-ES""#, r#","alg":"RSA-OAEP""#),
    );
    by_uri(&keyless, |route, refusals| {
        let route = route.expect("a route");
        assert!(route.answering().is_none(), "C7 leaves no answering route");
        let refusals = refusals.expect("C7");
        let Ok(Reply::Deliver(delivery)) = route.refusal(&refusals, DcApiErrors::Cancel, &host)
        else {
            panic!("an error by URI is delivered")
        };
        let form = posted(delivery);
        let names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["error", "error_description", "state"]);
        assert_eq!(form[0].1, "invalid_request");
        assert_eq!(form[2].1, "eyJhb-6-sVA");
    });
    // C5 for direct_post, which carries errors alone: its error plain to the response_uri
    // (reading 24).
    let errors_alone = with(
        r#""response_mode":"direct_post.jwt""#,
        r#""response_mode":"direct_post""#,
    );
    by_uri(&errors_alone, |route, refusals| {
        let route = route.expect("a route");
        assert!(route.answering().is_none());
        let refusals = refusals.expect("C5");
        let Ok(Reply::Deliver(delivery)) = route.refusal(&refusals, DcApiErrors::Respond, &host)
        else {
            panic!("an error by URI is delivered")
        };
        let form = posted(delivery);
        assert_eq!(form[0], ("error".to_owned(), "invalid_request".to_owned()));
        assert_eq!(form[1].0, "error_description");
    });
    // C5 by URI for a mode no error mode carries: Unroutable, the End-User alone.
    let unsupported = with(
        r#""response_mode":"direct_post.jwt""#,
        r#""response_mode":"fragment""#,
    );
    by_uri(&unsupported, |route, _| {
        assert!(matches!(route, Err(Outcome::Unroutable(_))));
    });
}

/// The metadata a `Framework` prefix binds replaces the request's `client_metadata` (§5.9.3
/// `openid_federation`): the rules run under it, the route seals to its keys, and the session
/// lists them. A request whose own key C7 refuses is accepted under the framework's key; a
/// framework without a key the rule accepts leaves no answering route.
#[test]
fn the_metadata_a_prefix_binds_replaces_the_requests() {
    let framework_key = KEY.replace(r#""kid":"1""#, r#""kid":"framework""#);
    let refused_key = KEY.replace(r#","alg":"ECDH-ES""#, r#","alg":"RSA-OAEP""#);
    let stated = |key: &str| {
        let text = format!(r#"{{"jwks":{{"keys":[{key}]}}}}"#);
        match siros_openid4vp::json::Node::parse(&text).map(|node| node.into_owned()) {
            Ok(siros_openid4vp::json::Node::Object(object)) => object,
            other => panic!("an object: {other:?}"),
        }
    };
    let host = TestHost::default();
    let registry = registry_with(FederatedPrefix(TestPrefix::Request));
    let run = |payload: &str, framework: &str| {
        let uri = link("test%3Averifier", "");
        let object = request_object(payload);
        let received = fetched(&uri, &object).expect("fetched");
        let envelope = envelope(&received);
        let trust = TestTrust {
            metadata: Some(stated(framework)),
            ..TestTrust::default()
        };
        let authenticated =
            authenticated(&envelope, &registry, &trust, &config()).expect("authentic");
        let request = Request::authenticated(&authenticated).expect("a request");
        let accepted = Accepted::new(&request, &registry).is_ok();
        let route = Route::new(&authenticated, &registry, &host).expect("a route");
        let sealed_to = route.answering().map(|answering| {
            let session = answering.session();
            let listed: Vec<String> = session
                .keys()
                .iter()
                .map(|key| key.key().kid().as_str().to_owned())
                .collect();
            let bound = session
                .encrypted_to()
                .map(|key| key.key().kid().as_str().to_owned());
            (bound, listed)
        });
        let unmet = route
            .unmet(UnmetCode::AccessDenied, DcApiErrors::Cancel, &host)
            .expect("a reply");
        let Reply::Deliver(delivery) = unmet else {
            panic!("an error by URI is delivered")
        };
        let form = posted(delivery);
        let error_kid = match form.as_slice() {
            [(name, jwe)] if name == "response" => Some(stand_in(jwe).0["kid"].clone()),
            _ => None,
        };
        (accepted, sealed_to, error_kid)
    };
    // The request's key "1" stands beside the framework's: the framework's alone counts.
    assert_eq!(
        run(&uri_payload(""), &framework_key),
        (
            true,
            Some((Some("framework".to_owned()), vec!["framework".to_owned()])),
            Some(json!("framework"))
        )
    );
    // C7 refuses the request's key; the framework's key cures it.
    assert_eq!(
        run(&with(KEY, &refused_key), &framework_key),
        (
            true,
            Some((Some("framework".to_owned()), vec!["framework".to_owned()])),
            Some(json!("framework"))
        )
    );
    // The framework's key C7 refuses: no answering route, the error plain, beside the request's
    // key the rule accepts.
    assert_eq!(run(&uri_payload(""), &refused_key), (false, None, None));
}

/// Phase 1 reads no `client_metadata` under a prefix that declares its trust framework the
/// metadata's source (§5.9.3 `openid_federation`: "MUST be ignored"). The request's metadata
/// breaks C6. Under a `Request` prefix, phase 1 refuses it. Under a `Framework` prefix, C6 waits
/// for phase 2, registered with its claim or declared alone as a matcher does. One such signature
/// of a multisigned request counts for the request.
#[test]
fn phase_1_reads_no_client_metadata_under_a_framework_prefix() {
    let federated = || FederatedPrefix(TestPrefix::Request);
    let held = format!(r#""client_metadata":{{"jwks":{{"keys":[{KEY}]}}}}"#);
    let broken = r#""client_metadata":{"vp_formats_supported":1}"#;
    let object = request_object(&uri_payload("").replace(&held, broken));
    let uri = link("test%3Averifier", "");
    let by_uri = fetched(&uri, &object).expect("fetched");
    let parameters = fixtures::parameters(
        &super::test_queries(&["q"]),
        &format!(r#""expected_origins":["https://verifier.example"],{broken}"#),
    );
    let payload = super::b64(&parameters);
    let signature = |client_id: &str| {
        let protected = super::b64(&format!(
            r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","client_id":"{client_id}"}}"#
        ));
        let signed = siros_testkit::jose::sign(&VERIFIER_SECRET, &format!("{protected}.{payload}"))
            .expect("signs");
        format!(r#"{{"protected":"{protected}","signature":"{signed}"}}"#)
    };
    let data = format!(
        r#"{{"payload":"{payload}","signatures":[{},{}]}}"#,
        signature("x509_hash:abc"),
        signature("test:verifier")
    );
    let multisigned = Received::dc_api(
        "openid4vp-v1-multisigned",
        &data,
        Origin::parse("https://verifier.example").expect("an Origin"),
        &DcApiProtocols::ALL,
    )
    .expect("received");
    let phase_1 = |received: &Received<'_>, registry: &Registry<TestHost>| {
        let envelope = Envelope::parse(received, registry).expect("an envelope");
        let request = Request::parse(&envelope).expect("a request");
        match Accepted::new(&request, registry) {
            Ok(accepted) => Ok(accepted.metadata().is_none()),
            Err(refused) => Err(refused
                .refusals()
                .iter()
                .map(|refusal| refusal.rule().id())
                .collect::<Vec<_>>()),
        }
    };
    let c6 = Err(vec!["err.openid4vp.rules.c6"]);
    let request = registry_with(TestPrefix::Request);
    let registered = registry_with(federated());
    let declared = registry_of(|builder| builder.declared_prefix(federated()));
    assert_eq!(phase_1(&by_uri, &request), c6);
    assert_eq!(phase_1(&by_uri, &registered), Ok(true));
    assert_eq!(phase_1(&by_uri, &declared), Ok(true));
    assert_eq!(phase_1(&multisigned, &request), c6);
    assert_eq!(phase_1(&multisigned, &declared), Ok(true));
}

/// §8.2's example error: `invalid_request`, `unsupported client_id_prefix`, `state`
/// `eyJhb...6-sVA`.
#[derive(Debug, thiserror::Error, siros_explain::Explain)]
#[explain(id = "ka8")]
#[error("unsupported client_id_prefix")]
struct Section82;

impl RequestRule for Section82 {
    fn code(&self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

/// KA8: §8.2's example error body, in this order, as RFC 6749 Appendix B encodes it (a space is
/// `+`), from `direct_post` and from `direct_post.jwt` on a route without a key (§8.3.1).
#[test]
fn section_8_2s_error_body_is_each_uri_error_modes_plain_form() {
    const SECTION_8_2: &str = "error=invalid_request\
        &error_description=unsupported+client_id_prefix\
        &state=eyJhb...6-sVA";
    let host = TestHost::default();
    let state = |payload: String| {
        payload.replacen(r#""state":"eyJhb-6-sVA""#, r#""state":"eyJhb...6-sVA""#, 1)
    };
    let direct_post = with(
        r#""response_mode":"direct_post.jwt""#,
        r#""response_mode":"direct_post""#,
    );
    // C7 leaves direct_post.jwt's route without a key.
    let keyless = with(
        KEY,
        &KEY.replace(r#","alg":"ECDH-ES""#, r#","alg":"RSA-OAEP""#),
    );
    for payload in [direct_post, keyless].map(state) {
        by_uri(&payload, |route, _| {
            let route = route.expect("a route");
            assert!(route.answering().is_none(), "{payload}");
            let refused = Refused::one(Refusal::new(Section82));
            let Ok(Reply::Deliver(Delivery::Post { endpoint, body, .. })) =
                route.refusal(&refused, DcApiErrors::Respond, &host)
            else {
                panic!("an error by URI is delivered")
            };
            assert_eq!(endpoint.as_str(), RESPONSE_URI);
            assert!(body.media_type().is_form(), "{payload}");
            assert_eq!(
                std::str::from_utf8(body.bytes()),
                Ok(SECTION_8_2),
                "{payload}"
            );
        });
    }
}
