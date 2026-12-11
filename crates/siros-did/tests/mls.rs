//! `did:mls` (wmp-mls §9; origin/main 41868c6c, 9af0455f, efd6410e): the 1.0 form
//! `decentralized_identifier:did:mls:` and WMP's form `did:mls:` authenticate under the `x5c`
//! leaf, and the trust service evaluates the leaf's `x509_hash`.

use siros_did::{DecentralizedIdentifierMls, DidMls};
use siros_i18n::Context;
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::authenticate::{
    Authenticated, OriginPolicy, TrustConfig, Unauthenticated, VerifierId,
};
use siros_openid4vp::effects::{Decision, Evaluation};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::Seconds;
use siros_openid4vp::ids::Origin;
use siros_openid4vp::jose::Skew;
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::{Failure, Rejected};
use siros_testkit::jose::{P256Scalar, VERIFIER_SECRET, compact_jws};
use siros_testkit::render::Language;
use siros_testkit::x509::{Leaf, certificate, header, point, x5c, x509_hash};
use siros_testkit::{TestFormat, TestHost, TestTrust};
use siros_x509::X509Refusal;

const ORIGIN: &str = "https://verifier.example";
/// An RFC 9420 GroupId in base64url (wmp-mls §9.1).
const GROUP: &str = "did:mls:Zm9vLWdyb3VwLTAx";

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(DecentralizedIdentifierMls);
    builder.client_prefix(DidMls);
    builder.build().expect("registry")
}

fn english() -> &'static Context<'static> {
    Language::English.shared().expect("the English context")
}

fn config() -> TrustConfig {
    TrustConfig {
        skew: Skew::new(Seconds(60)).expect("skew"),
        origins: OriginPolicy::Accept,
    }
}

/// The test Verifier's leaf.
fn leaf() -> Vec<u8> {
    certificate(&Leaf {
        subject: "rp.example.com",
        point: point(VERIFIER_SECRET.octets()).expect("a point"),
        dns: &[],
        uris: &[],
    })
    .expect("the root signs")
}

/// The `data` of a signed DC API request under `client_id`, signed by `key` under `header`.
fn data(key: &P256Scalar, header: &str, client_id: &str) -> String {
    let payload = format!(
        r#"{{"expected_origins":["{ORIGIN}"],"client_id":"{client_id}","response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
    );
    let jws = compact_jws(key, header, &payload).expect("signs");
    format!(r#"{{"request":"{jws}"}}"#)
}

/// The request as the DC API hands it over.
fn received(data: &str) -> Received<'_> {
    let origin = Origin::parse(ORIGIN).expect("origin");
    Received::dc_api("openid4vp-v1-signed", data, origin, &DcApiProtocols::ALL).expect("received")
}

/// The outcome under `decide`, which answers every question it is asked; the questions asked.
fn outcome<'e>(
    envelope: &'e Envelope<'e>,
    registry: &'e Registry<TestHost>,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> (
    Vec<Evaluation>,
    Result<Authenticated<'e>, Box<Rejected<'e>>>,
) {
    match envelope.questions(registry, &config(), &TestHost::default()) {
        Ok(pending) => {
            let asked = pending.questions().cloned().collect();
            let done = pending.authenticate(decide, &config(), english(), &TestHost::default());
            (asked, done)
        }
        Err(rejected) => (Vec::new(), Err(rejected)),
    }
}

/// The A rule of a refused request, its X.509 rule for A5, and its code.
type Refused = (String, Option<X509Refusal>, Option<&'static str>);

/// A request to refuse: its signing key, its protected header, its Client Identifier, the trust
/// service, and the refusal.
type Case<'a> = (
    &'a P256Scalar,
    &'a str,
    &'a str,
    &'a dyn Fn(&Evaluation) -> Decision,
    Refused,
);

/// The A rule of a refused request, its X.509 rule for A5, and its code.
fn refused(rejected: &Rejected<'_>) -> Refused {
    let code = rejected.failure().code().map(|code| code.as_str());
    let Failure::Unauthenticated(cause) = rejected.failure() else {
        panic!("an A rule: {rejected:?}")
    };
    let rule = match cause {
        Unauthenticated::Prefix(refusal) => {
            assert_eq!(refusal.prefix().as_str(), "decentralized_identifier");
            let error: &dyn std::error::Error = refusal.rule();
            error.downcast_ref::<X509Refusal>().cloned()
        }
        _ => None,
    };
    let name = match cause {
        Unauthenticated::Prefix(_) => "A5",
        Unauthenticated::Untrusted { .. } => "A6",
        Unauthenticated::Signature => "A8",
        other => panic!("another A rule: {other}"),
    };
    (name.to_owned(), rule, code)
}

/// The envelope of a signed DC API request.
fn envelope<'r>(received: &'r Received<'r>) -> Envelope<'r> {
    Envelope::parse(
        received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope")
}

#[test]
fn a_did_mls_request_authenticates_under_its_x5c_leaf_and_is_evaluated_by_its_x509_hash() {
    let registry = registry();
    let leaf = leaf();
    let trust = TestTrust::default();
    // OpenID4VP 1.0's form, and WMP's: the drafts' `did` prefix, the whole Client Identifier the
    // DID (wmp-mls §9.2; draft 22 §5.10.4).
    for client_id in [
        format!("decentralized_identifier:{GROUP}"),
        GROUP.to_owned(),
    ] {
        let data = data(
            &VERIFIER_SECRET,
            &header(&x5c(&leaf).expect("x5c")),
            &client_id,
        );
        let received = received(&data);
        let envelope = envelope(&received);
        let (asked, done) = outcome(&envelope, &registry, &|evaluation| trust.decide(evaluation));
        // One question: no resolution, since the document derives from the DID (wmp-mls §9.3).
        // Its subject is the leaf's x509_hash Client Identifier (§5.9.3; issue #210).
        let [
            Evaluation::Decide {
                subject, resource, ..
            },
        ] = asked.as_slice()
        else {
            panic!(
                "{client_id}: one access evaluation: {asked:?}, {:?}",
                done.map(drop)
            )
        };
        assert_eq!(
            (subject.kind.as_str(), subject.id.as_str()),
            ("client_id", x509_hash(&leaf).as_str()),
            "{client_id}"
        );
        assert_eq!(resource.kind.as_str(), "x5c", "{client_id}");
        let done = done.expect("authenticated");
        assert!(
            matches!(done.verifier().id(), VerifierId::Client { client_id: id, .. } if id.as_str() == client_id),
            "{client_id}: the Verifier keeps the group's Client Identifier as written, the audience"
        );
    }
    // Another method still resolves through the trust service, in both forms: its resolution is
    // asked first.
    let did_jwk = siros_testkit::jose::key_jwk(&VERIFIER_SECRET)
        .expect("the Verifier's JWK")
        .json_compact()
        .to_string();
    let header = r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"did:example:123#key-1"}"#;
    let document = format!(
        r##"{{"id":"did:example:123","verificationMethod":[{{"id":"did:example:123#key-1","publicKeyJwk":{did_jwk}}}],"authentication":["#key-1"]}}"##
    );
    // The trust decision states the document: a resolution's Permit grants nothing.
    let decide = |evaluation: &Evaluation| {
        let mut decision = trust.decide(evaluation);
        if let Evaluation::Decide { .. } = evaluation {
            decision.context.get_or_insert_default().set(
                std::borrow::Cow::Borrowed("trust_metadata"),
                siros_openid4vp::json::Node::parse(&document)
                    .map(siros_openid4vp::json::Node::into_owned)
                    .expect("a document"),
            );
        }
        decision
    };
    for client_id in [
        "decentralized_identifier:did:example:123",
        "did:example:123",
    ] {
        let data = self::data(&VERIFIER_SECRET, header, client_id);
        let received = self::received(&data);
        let envelope = envelope(&received);
        let (asked, done) = outcome(&envelope, &registry, &decide);
        assert_eq!(
            asked
                .iter()
                .map(|question| question.subject().kind.as_str())
                .collect::<Vec<_>>(),
            ["key", "client_id"],
            "{client_id}"
        );
        assert!(done.is_ok(), "{client_id}: {:?}", done.map(drop));
    }
}

#[test]
fn each_did_mls_rule_refuses_its_request() {
    let registry = registry();
    let leaf = leaf();
    let chain = header(&x5c(&leaf).expect("x5c"));
    let one_point_zero = format!("decentralized_identifier:{GROUP}");
    let trust = TestTrust::default();
    let permit = |evaluation: &Evaluation| trust.decide(evaluation);
    let other = P256Scalar::new([7; 32]).expect("a scalar");
    let cases: [Case<'_>; 2] = [
        // The 1.0 form without x5c: no key names the Verifier.
        (
            &VERIFIER_SECRET,
            r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"did:mls:Zm9vLWdyb3VwLTAx#k"}"#,
            &one_point_zero,
            &permit,
            (
                "A5".to_owned(),
                Some(X509Refusal::X5cAbsent),
                Some("invalid_request"),
            ),
        ),
        // A Request Object under another key than the leaf's.
        (
            &other,
            &chain,
            &one_point_zero,
            &permit,
            ("A8".to_owned(), None, Some("invalid_request_object")),
        ),
    ];
    for (key, header, client_id, decide, expected) in cases {
        let data = data(key, header, client_id);
        let received = received(&data);
        let envelope = envelope(&received);
        let (_, done) = outcome(&envelope, &registry, decide);
        let rejected = done.map(drop).expect_err(client_id);
        assert_eq!(refused(&rejected), expected, "{client_id} under {header}");
    }
}
