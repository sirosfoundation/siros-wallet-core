//! Verifier authentication: the classification (A1, A2), the signed request's Client Identifier
//! (A3), the decision (A6), the signature, validity and audience (A8 to A10), multisigned requests
//! (A11), the endpoint (A12, A13), each refusal's route; the registry's and the configuration's
//! rules; and the tamper cases, each failing for its rule with no `Authenticated` built.

use std::borrow::Cow;

use siros_explain::Explain;
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::authenticate::{
    BoundEndpoint, EndpointBasis, OriginPolicy, PrefixFault, PrefixName, TrustConfig,
    Unauthenticated, VerifierId,
};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::Seconds;
use siros_openid4vp::ids::{DnsName, Origin};
use siros_openid4vp::jose::{Skew, SkewTooLarge, TimeError};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::matching::Accepted;
use siros_openid4vp::plugins::{Registry, RegistryError};
use siros_openid4vp::recourse::{ErrorTarget, Failure, Rejected};
use siros_openid4vp::refusal::ErrorCode;
use siros_openid4vp::request::Request;
use siros_testkit::fixtures;
use siros_testkit::fixtures::REQUEST_OBJECT_HEADER;
use siros_testkit::jose::{P256Scalar, VERIFIER_SECRET, compact_jws};
use siros_testkit::{FaultyPrefix, FederatedPrefix, TestFormat, TestHost, TestPrefix, TestTrust};

use super::{
    RESPONSE_URI, authenticated, config, english, envelope, fetched, link, registry, registry_with,
    request_object, uri_payload,
};

/// The refusal of a URI request whose payload is given, under the prefix and the trust service.
fn refused(
    payload: &str,
    prefix: TestPrefix,
    trust: &TestTrust,
    config: &TrustConfig,
) -> Box<Rejected<'static>> {
    let uri: &'static str = Box::leak(link("test%3Averifier", "").into_boxed_str());
    let object: &'static str = Box::leak(request_object(payload).into_boxed_str());
    let received: &'static Received<'static> =
        Box::leak(Box::new(fetched(uri, object).expect("fetched")));
    let envelope: &'static Envelope<'static> = Box::leak(Box::new(envelope(received)));
    let registry: &'static Registry<TestHost> = Box::leak(Box::new(registry_with(prefix)));
    match authenticated(envelope, registry, trust, config) {
        Ok(_) => panic!("authenticated: {payload}"),
        Err(rejected) => rejected,
    }
}

fn cause<'a>(rejected: &'a Rejected<'_>) -> &'a Unauthenticated {
    match rejected.failure() {
        Failure::Unauthenticated(cause) => cause,
        Failure::Unreadable(other) => panic!("an unreadable request: {other:?}"),
        Failure::Fault(fault) => panic!("a fault: {fault}"),
    }
}

fn target(rejected: &Rejected<'_>) -> Option<ErrorTarget> {
    rejected.route().map(|route| route.target().clone())
}

fn unverified() -> Option<ErrorTarget> {
    Some(ErrorTarget::Unverified(
        siros_openid4vp::uri::ResponseUri::parse(RESPONSE_URI.to_owned()).expect("an https URI"),
    ))
}

#[test]
fn a_uri_request_authenticates_under_its_prefix() {
    let uri = link("test%3Averifier", "");
    let object = request_object(&uri_payload(""));
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = envelope(&received);
    let registry = registry();
    let trust = TestTrust {
        name: Some("Example Verifier".to_owned()),
        ..TestTrust::default()
    };
    let pending = envelope
        .questions(&registry, &config(), &TestHost::default())
        .expect("questions");
    assert_eq!(pending.questions().count(), 1);
    let authenticated = pending
        .authenticate(
            |evaluation| trust.decide(evaluation),
            &config(),
            english(),
            &TestHost::default(),
        )
        .expect("authenticated");
    let verifier = authenticated.verifier();
    assert!(
        matches!(verifier.id(), VerifierId::Client { client_id: id, .. } if id.as_str() == "test:verifier")
    );
    assert_eq!(
        verifier.name().map(ToString::to_string).as_deref(),
        Some("Example Verifier")
    );
    assert!(matches!(
        verifier.endpoint(),
        BoundEndpoint::ResponseUri { uri, basis: EndpointBasis::Request } if uri.as_str() == RESPONSE_URI
    ));
    // The request's client_metadata, its one key in its jwks.
    assert!(
        verifier
            .metadata()
            .is_ok_and(|metadata| metadata.agreeable_keys().len() == 1)
    );
}

/// A Verifier name the wallet's context words none of ends the authentication with the wallet's
/// fault, the `ResolveError` its cause: the End-User alone hears of it, by no route and no code.
#[test]
fn a_name_the_context_words_none_of_ends_the_authentication_as_a_fault() {
    let uri = link("test%3Averifier", "");
    let object = request_object(&uri_payload(""));
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = envelope(&received);
    let registry = registry();
    let trust = TestTrust {
        name: Some("Example Verifier".to_owned()),
        ..TestTrust::default()
    };
    let rejected = envelope
        .questions(&registry, &config(), &TestHost::default())
        .and_then(|pending| {
            pending.authenticate(
                |evaluation| trust.decide(evaluation),
                &config(),
                &siros_i18n::Context::new(),
                &TestHost::default(),
            )
        })
        .map(drop)
        .expect_err("a name of no text");
    let Failure::Fault(fault) = rejected.failure() else {
        panic!("{:?}", rejected.failure())
    };
    assert!(
        matches!(
            super::common::unworded(fault),
            Some(siros_i18n::ResolveError::Unknown { .. })
        ),
        "{fault:?}"
    );
    assert_eq!(rejected.failure().code(), None);
    assert!(rejected.route().is_none());
}

/// The refusal of the test request by URI whose Request Object is `object`, under the faulty
/// prefix and the trust service.
fn under(
    prefix: FaultyPrefix,
    object: &str,
    decide: impl FnMut(&Evaluation) -> Decision,
) -> Box<Rejected<'static>> {
    let mut builder = Registry::<TestHost>::builder();
    fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(prefix);
    let registry: &'static Registry<TestHost> =
        Box::leak(Box::new(builder.build().expect("registry")));
    let uri: &'static str = Box::leak(link("test%3Averifier", "").into_boxed_str());
    let object: &'static str = Box::leak(object.to_owned().into_boxed_str());
    let received: &'static Received<'static> =
        Box::leak(Box::new(fetched(uri, object).expect("fetched")));
    let envelope: &'static Envelope<'static> = Box::leak(Box::new(envelope(received)));
    envelope
        .questions(registry, &config(), &TestHost::default())
        .and_then(|pending| {
            pending.authenticate(decide, &config(), english(), &TestHost::default())
        })
        .map(drop)
        .expect_err("the faulty prefix authenticates nothing")
}

/// Each decision a `Permit` that states the test Verifier's key as `jwk`.
fn stating(_: &Evaluation) -> Decision {
    let key = siros_testkit::jose::verifier_key().expect("the test Verifier's key");
    Decision {
        verdict: Verdict::Permit,
        context: Some(Object::single(
            Cow::Borrowed("jwk"),
            Node::Object(key.jwk().object().clone()),
        )),
    }
}

/// The wallet's fault that ends the authentication of the test request under the faulty prefix,
/// each decision [`stating`] the test Verifier's key.
fn faulty(prefix: FaultyPrefix) -> PrefixFault {
    let rejected = under(prefix, &request_object(&uri_payload("")), stating);
    let Failure::Fault(fault) = rejected.failure() else {
        panic!("{:?}", rejected.failure())
    };
    super::common::among::<PrefixFault>(fault)
        .cloned()
        .unwrap_or_else(|| panic!("a PrefixFault: {fault:?}"))
}

/// A claim that asks a resolution alone ends the authentication with the wallet's fault. A
/// resolution's `Permit` states that the subject resolved and grants nothing (AuthZEN Trust
/// Registry Profile), so no key binds from it.
#[test]
fn a_claim_without_an_access_evaluation_is_the_wallets_fault() {
    assert_eq!(
        faulty(FaultyPrefix::ResolutionAlone),
        PrefixFault::Undecided
    );
}

/// A prefix that binds a key outside the access evaluations' decisions ends the authentication
/// with the wallet's fault, though the key is the one a decision states. The core takes a key
/// from the access evaluations' own decisions alone: a resolution's `Permit` grants nothing
/// (AuthZEN Trust Registry Profile), so the `jwk` its context states binds nothing either.
#[test]
fn a_key_outside_the_access_evaluations_decisions_is_the_wallets_fault() {
    for prefix in [FaultyPrefix::KeyOutside, FaultyPrefix::ResolutionKey] {
        assert_eq!(faulty(prefix), PrefixFault::Unstated, "{prefix:?}");
    }
}

/// The core reads the key an `x5c` resource names: its first certificate's (RFC 7515 §4.1.6),
/// the key the trust service evaluates. A plug-in that offers the attacker's header `jwk` beside
/// the Verifier's chain binds the chain's key, and the attacker's signature fails A8.
#[test]
fn an_x5c_resource_binds_its_first_certificates_key_alone() {
    use siros_testkit::x509::{Leaf, certificate, point, x5c};

    let leaf = certificate(&Leaf {
        subject: "verifier.example",
        point: point(VERIFIER_SECRET.octets()).expect("a point"),
        dns: &[],
        uris: &[],
    })
    .expect("the root signs");
    let items: Vec<String> = x5c(&leaf)
        .expect("the chain")
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect();
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");
    let jwk = siros_testkit::jose::key_jwk(&attacker)
        .expect("the attacker's JWK")
        .json_compact()
        .to_string();
    let header = format!(
        r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","x5c":[{}],"jwk":{jwk}}}"#,
        items.join(",")
    );
    let object = compact_jws(&attacker, &header, &uri_payload("")).expect("signs");
    let trust = TestTrust::default();
    let rejected = under(FaultyPrefix::HeaderJwk, &object, |evaluation| {
        trust.decide(evaluation)
    });
    assert!(
        matches!(cause(&rejected), Unauthenticated::Signature),
        "{rejected:?}"
    );
}

/// A binding whose metadata breaks the prefix's declaration ends the authentication with the
/// wallet's fault. A `Request` prefix binds no metadata, so a framework's metadata never replaces
/// `client_metadata` under `x509_hash` or `decentralized_identifier` (§5.9.3). A `Framework`
/// prefix binds metadata, so `client_metadata` never stands in for it under
/// `openid_federation` ("MUST be ignored").
#[test]
fn a_binding_that_breaks_the_prefixs_metadata_declaration_is_the_wallets_fault() {
    let uri = link("test%3Averifier", "");
    let object = request_object(&uri_payload(""));
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = envelope(&received);
    let fault = |registry: &Registry<TestHost>, trust: &TestTrust| {
        let rejected = authenticated(&envelope, registry, trust, &config())
            .map(drop)
            .expect_err("the binding breaks the declaration");
        let Failure::Fault(fault) = rejected.failure() else {
            panic!("{:?}", rejected.failure())
        };
        super::common::among::<PrefixFault>(fault).cloned()
    };
    let stating = TestTrust {
        metadata: Some(Object::default()),
        ..TestTrust::default()
    };
    assert_eq!(fault(&registry(), &stating), Some(PrefixFault::Unsolicited));
    assert_eq!(
        fault(
            &registry_with(FederatedPrefix(TestPrefix::Request)),
            &TestTrust::default()
        ),
        Some(PrefixFault::Unresolved)
    );
}

#[test]
fn a_registered_object_rule_refuses_the_claims_it_reads_as_a14() {
    // A14: after A10, each registered rule reads the payload's claims; its refusal carries its
    // own code, and no Authenticated is built.
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(siros_testkit::TestPrefix::Request);
    builder.object_rule(siros_testkit::rules::TestObjectRule("jti"));
    let registry = builder.build().expect("registry");
    let uri = link("test%3Averifier", "");
    let trust = TestTrust::default();
    let without = request_object(&uri_payload(""));
    let received = fetched(&uri, &without).expect("fetched");
    let refused = envelope(&received);
    let rejected = authenticated(&refused, &registry, &trust, &config())
        .map(drop)
        .expect_err("A14");
    assert!(matches!(
        rejected.failure(),
        Failure::Unauthenticated(Unauthenticated::Object(_))
    ));
    assert_eq!(
        rejected.failure().code(),
        Some(ErrorCode::INVALID_REQUEST_OBJECT)
    );
    let with = request_object(&uri_payload(r#","jti":"j""#));
    let received = fetched(&uri, &with).expect("fetched");
    let accepted = envelope(&received);
    assert!(authenticated(&accepted, &registry, &trust, &config()).is_ok());
}

#[test]
fn each_a_rule_refuses_with_its_code_and_route() {
    let trust = TestTrust::default();
    let checked = config();
    // A1, A2 (an unregistered prefix; none, a pre-registered client).
    let client = |id: &str| uri_payload("").replace("test:verifier", id);
    let classify = |id: &str| {
        let uri: &'static str = Box::leak(link(&id.replace(':', "%3A"), "").into_boxed_str());
        let object: &'static str = Box::leak(request_object(&client(id)).into_boxed_str());
        let received: &'static Received<'static> =
            Box::leak(Box::new(fetched(uri, object).expect("fetched")));
        let envelope: &'static Envelope<'static> = Box::leak(Box::new(envelope(received)));
        let registry: &'static Registry<TestHost> = Box::leak(Box::new(registry()));
        envelope
            .questions(registry, &checked, &TestHost::default())
            .map(drop)
            .expect_err(id)
    };
    for (id, want) in [
        ("origin:https://verifier.example", "A1"),
        ("x509_hash:abc", "A2"),
        ("verifier", "A2"),
    ] {
        let rejected = classify(id);
        let holds = match cause(&rejected) {
            Unauthenticated::Origin => want == "A1",
            Unauthenticated::UnknownPrefix { client_id: named } => want == "A2" && named == id,
            _ => false,
        };
        assert!(holds, "{id}: {rejected:?}");
        assert_eq!(target(&rejected), unverified(), "{id}: unverified");
        assert_eq!(rejected.failure().code(), Some(ErrorCode::INVALID_REQUEST));
    }
    // A7: an alg the verifying module does not state (RFC 8725 §3.1), refused before the
    // trust service is asked.
    let header = REQUEST_OBJECT_HEADER.replace("ES256", "ES384");
    let uri: &'static str = Box::leak(link("test%3Averifier", "").into_boxed_str());
    let object: &'static str = Box::leak(
        compact_jws(&VERIFIER_SECRET, &header, &uri_payload(""))
            .expect("signs")
            .into_boxed_str(),
    );
    let received: &'static Received<'static> =
        Box::leak(Box::new(fetched(uri, object).expect("fetched")));
    let read: &'static Envelope<'static> = Box::leak(Box::new(envelope(received)));
    let prefixes: &'static Registry<TestHost> = Box::leak(Box::new(registry()));
    let rejected = read
        .questions(prefixes, &checked, &TestHost::default())
        .map(drop)
        .expect_err("A7");
    assert!(matches!(cause(&rejected), Unauthenticated::Algorithm { alg } if alg == "ES384"));
    assert_eq!(target(&rejected), unverified());
    assert_eq!(
        rejected.failure().code(),
        Some(ErrorCode::INVALID_REQUEST_OBJECT)
    );
    // A6: the trust service denies.
    let denied = TestTrust {
        verdict: Verdict::Deny,
        ..TestTrust::default()
    };
    let rejected = refused(&uri_payload(""), TestPrefix::Request, &denied, &checked);
    assert!(
        matches!(cause(&rejected), Unauthenticated::Untrusted { client_id: id } if id == "test:verifier")
    );
    assert_eq!(target(&rejected), unverified());
    // A6: a Deny on a resolution, though the access evaluation permits (AuthZEN 1.0 §5.5). The
    // core refuses before the prefix reads the decisions, so the key the Deny states binds
    // nothing and faults nothing.
    let rejected = under(
        FaultyPrefix::ResolutionKey,
        &request_object(&uri_payload("")),
        |evaluation| match evaluation {
            Evaluation::Resolve { .. } => Decision {
                verdict: Verdict::Deny,
                ..stating(evaluation)
            },
            Evaluation::Decide { .. } => stating(evaluation),
        },
    );
    assert!(
        matches!(
            cause(&rejected),
            Unauthenticated::Untrusted { client_id: id } if id == "test:verifier"
        ),
        "{rejected:?}"
    );
    // A9: expired, not yet valid.
    let now = 1_785_000_000_i64;
    for (extra, why) in [
        (format!(r#","exp":{}"#, now - 61), "expired"),
        (format!(r#","nbf":{}"#, now + 61), "not yet valid"),
    ] {
        let rejected = refused(&uri_payload(&extra), TestPrefix::Request, &trust, &checked);
        let holds = matches!(
            (cause(&rejected), why),
            (Unauthenticated::Validity(TimeError::Expired), "expired")
                | (
                    Unauthenticated::Validity(TimeError::NotYetValid),
                    "not yet valid"
                )
        );
        assert!(holds, "{why}: {rejected:?}");
        assert_eq!(
            rejected.failure().code(),
            Some(ErrorCode::INVALID_REQUEST_OBJECT)
        );
    }
    // Within the skew both stand.
    let within = format!(r#","exp":{},"nbf":{}"#, now - 59, now + 59);
    let uri = link("test%3Averifier", "");
    let object = request_object(&uri_payload(&within));
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = envelope(&received);
    let registry = registry();
    assert!(authenticated(&envelope, &registry, &trust, &checked).is_ok());
    // A10: another recipient (tamper).
    let rejected = refused(
        &uri_payload(r#","aud":"https://wallet.example""#),
        TestPrefix::Request,
        &trust,
        &checked,
    );
    assert!(
        matches!(cause(&rejected), Unauthenticated::Audience { aud } if aud == "https://wallet.example")
    );
    let uri = link("test%3Averifier", "");
    let object = request_object(&uri_payload(r#","aud":"https://self-issued.me/v2""#));
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = super::envelope(&received);
    assert!(authenticated(&envelope, &registry, &trust, &checked).is_ok());
    // A12: no response_uri; tamper: one outside the decision's endpoints; and off the host the
    // identifier names, without endpoints.
    let without = uri_payload("").replace(&format!(r#""response_uri":"{RESPONSE_URI}","#), "");
    let rejected = refused(&without, TestPrefix::Request, &trust, &checked);
    assert!(matches!(
        cause(&rejected),
        Unauthenticated::Endpoint { response_uri: None }
    ));
    assert!(target(&rejected).is_none(), "no response_uri, no route");
    let listing = TestTrust {
        endpoints: Some(vec!["https://verifier.example/other".to_owned()]),
        ..TestTrust::default()
    };
    let rejected = refused(&uri_payload(""), TestPrefix::Request, &listing, &checked);
    assert!(
        matches!(cause(&rejected), Unauthenticated::Endpoint { response_uri: Some(at) } if at == RESPONSE_URI)
    );
    assert_eq!(target(&rejected), unverified());
    let rejected = refused(
        &uri_payload(""),
        TestPrefix::Framework(DnsName::parse("elsewhere.example").expect("a DNS name")),
        &trust,
        &checked,
    );
    assert!(matches!(
        cause(&rejected),
        Unauthenticated::Endpoint {
            response_uri: Some(_)
        }
    ));
    // A13 tamper: a response_uri by http, refused when the questions are asked, without a route.
    let http = uri_payload("").replace(RESPONSE_URI, "http://verifier.example/post");
    let uri = link("test%3Averifier", "");
    let object = request_object(&http);
    let received = fetched(&uri, &object).expect("fetched");
    let envelope = super::envelope(&received);
    let rejected = envelope
        .questions(&registry, &checked, &TestHost::default())
        .map(drop)
        .expect_err("A13");
    assert!(matches!(
        cause(&rejected),
        Unauthenticated::EndpointScheme(_)
    ));
    assert!(target(&rejected).is_none());
}

#[test]
fn a_signature_over_altered_parameters_fails_by_a8_on_its_route() {
    let trust = TestTrust::default();
    let checked = config();
    // Tamper: the payload altered after the Verifier signed it.
    let object = request_object(&uri_payload(""));
    let parts: Vec<&str> = object.split('.').collect();
    let altered = format!(
        "{}.{}.{}",
        parts[0],
        super::b64(&uri_payload("").replace("n-0S6_WzA2Mj", "n-tampered")),
        parts[2]
    );
    let uri = link("test%3Averifier", "");
    let received = fetched(&uri, &altered).expect("fetched");
    let envelope = super::envelope(&received);
    let registry = registry();
    let rejected = authenticated(&envelope, &registry, &trust, &checked)
        .map(drop)
        .expect_err("A8");
    assert!(matches!(cause(&rejected), Unauthenticated::Signature));
    assert_eq!(
        rejected.failure().code(),
        Some(ErrorCode::INVALID_REQUEST_OBJECT)
    );
    // Under a Request binding the route is unverified; under a Framework one it is listed.
    assert_eq!(target(&rejected), unverified());
    let listing = TestTrust {
        endpoints: Some(vec![RESPONSE_URI.to_owned()]),
        ..TestTrust::default()
    };
    let rejected = authenticated(&envelope, &registry, &listing, &checked)
        .map(drop)
        .expect_err("A8");
    assert!(matches!(cause(&rejected), Unauthenticated::Signature));
    assert!(
        matches!(target(&rejected), Some(ErrorTarget::Listed(at)) if at.as_str() == RESPONSE_URI)
    );
    assert_eq!(
        rejected
            .route()
            .and_then(|route| route.echo())
            .map(|echo| echo.as_str()),
        Some("eyJhb-6-sVA")
    );
}

#[test]
fn a_signed_dc_api_request_names_its_client_and_an_origin_it_expects() {
    let trust = TestTrust::default();
    let checked = config();
    let registry = registry();
    // A3: a signed DC API request without client_id.
    let parameters = fixtures::parameters(
        &super::test_queries(&["q"]),
        r#""expected_origins":["https://verifier.example"]"#,
    );
    let jws = compact_jws(
        &VERIFIER_SECRET,
        fixtures::REQUEST_OBJECT_HEADER,
        &parameters,
    )
    .expect("signs");
    let data = format!(r#"{{"request":"{jws}"}}"#);
    let received = fixtures::signed(&data).expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let rejected = envelope
        .questions(&registry, &checked, &TestHost::default())
        .map(drop)
        .expect_err("A3");
    assert!(matches!(cause(&rejected), Unauthenticated::ClientIdAbsent));
    assert_eq!(target(&rejected), Some(ErrorTarget::DcApi));
    // Signed by the test Verifier: authenticated, endpoint the platform's.
    let data = fixtures::signed_data(&parameters).expect("signs");
    let received = fixtures::signed(&data).expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let done = authenticated(&envelope, &registry, &trust, &checked).expect("authenticated");
    assert_eq!(done.verifier().endpoint(), &BoundEndpoint::DcApi);
    // Tamper: verified expected_origins that lack the Origin is C8.
    let elsewhere = fixtures::parameters(
        &super::test_queries(&["q"]),
        r#""expected_origins":["https://elsewhere.example"]"#,
    );
    let data = fixtures::signed_data(&elsewhere).expect("signs");
    let received = fixtures::signed(&data).expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    assert!(authenticated(&envelope, &registry, &trust, &checked).is_ok());
    let request = Request::parse(&envelope).expect("a request");
    let refused = Accepted::new(&request, &registry)
        .map(drop)
        .expect_err("C8");
    assert_eq!(
        refused
            .refusals()
            .iter()
            .map(|refusal| refusal.id())
            .collect::<Vec<_>>(),
        ["err.openid4vp.rules.c8"]
    );
    // An unsigned request under OriginPolicy::Evaluate: the Origin's evaluation, A6 on a Deny.
    let parameters = fixtures::parameters(&super::test_queries(&["q"]), "");
    let received = fixtures::unsigned(&parameters).expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let evaluate = TrustConfig {
        origins: OriginPolicy::Evaluate,
        ..checked
    };
    let denied = TestTrust {
        verdict: Verdict::Deny,
        ..TestTrust::default()
    };
    let rejected = authenticated(&envelope, &registry, &denied, &evaluate)
        .map(drop)
        .expect_err("A6");
    assert!(
        matches!(cause(&rejected), Unauthenticated::Untrusted { client_id: origin } if origin == "https://verifier.example")
    );
    let accepted =
        authenticated(&envelope, &registry, &denied, &checked).expect("OriginPolicy::Accept");
    assert!(matches!(accepted.verifier().id(), VerifierId::Origin(_)));
}

#[test]
fn a_multisigned_request_authenticates_by_its_first_good_signature_or_lists_each_reason() {
    let checked = config();
    let registry = registry();
    let parameters = fixtures::parameters(
        &super::test_queries(&["q"]),
        r#""expected_origins":["https://verifier.example"]"#,
    );
    let payload = super::b64(&parameters);
    let signature = |client_id: &str, key: &P256Scalar| {
        let protected = super::b64(&format!(
            r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","client_id":"{client_id}"}}"#
        ));
        let signed =
            siros_testkit::jose::sign(key, &format!("{protected}.{payload}")).expect("signs");
        format!(r#"{{"protected":"{protected}","signature":"{signed}"}}"#)
    };
    let other = P256Scalar::new([7; 32]).expect("a scalar");
    let jws = |signatures: &[String]| {
        format!(
            r#"{{"payload":"{payload}","signatures":[{}]}}"#,
            signatures.join(",")
        )
    };
    let origin = || Origin::parse("https://verifier.example").expect("origin");
    // The second signature, by the test Verifier, authenticates.
    let data = jws(&[
        signature("x509_hash:abc", &VERIFIER_SECRET),
        signature("test:verifier", &VERIFIER_SECRET),
    ]);
    let received = Received::dc_api(
        "openid4vp-v1-multisigned",
        &data,
        origin(),
        &DcApiProtocols::ALL,
    )
    .expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let done = authenticated(&envelope, &registry, &TestTrust::default(), &checked)
        .expect("authenticated");
    assert!(
        matches!(done.verifier().id(), VerifierId::Client { client_id: id, .. } if id.as_str() == "test:verifier")
    );
    // A11: none does; each reason listed.
    let data = jws(&[
        signature("x509_hash:abc", &VERIFIER_SECRET),
        signature("test:verifier", &other),
    ]);
    let received = Received::dc_api(
        "openid4vp-v1-multisigned",
        &data,
        origin(),
        &DcApiProtocols::ALL,
    )
    .expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let rejected = authenticated(&envelope, &registry, &TestTrust::default(), &checked)
        .map(drop)
        .expect_err("A11");
    let Unauthenticated::NoSignature(reasons) = cause(&rejected) else {
        panic!("A11: {rejected:?}")
    };
    assert!(matches!(
        reasons.items(),
        [
            Unauthenticated::UnknownPrefix { .. },
            Unauthenticated::Signature
        ]
    ));
    assert_eq!(target(&rejected), Some(ErrorTarget::DcApi));
    assert_eq!(
        rejected.failure().code(),
        Some(ErrorCode::INVALID_REQUEST_OBJECT)
    );
}

#[test]
fn the_registry_and_the_configuration_refuse_what_their_rule_excludes() {
    // A prefix registered twice; `origin` is no prefix name.
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.client_prefix(TestPrefix::Request);
    builder.client_prefix(TestPrefix::Framework(
        DnsName::parse("verifier.example").expect("a DNS name"),
    ));
    assert!(
        matches!(builder.build(), Err(RegistryError::PrefixTwice { prefix: name }) if name == "test")
    );
    assert_eq!(PrefixName::new("origin"), None);
    assert_eq!(
        PrefixName::new("x509_hash").map(|name| name.as_str()),
        Some("x509_hash")
    );
    // A skew past 300 s.
    assert_eq!(Skew::new(Seconds(301)), Err(SkewTooLarge { seconds: 301 }));
    assert!(Skew::new(Seconds(300)).is_ok());
}
