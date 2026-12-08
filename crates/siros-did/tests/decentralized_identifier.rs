//! `decentralized_identifier` (§5.9.3): the honest request over the DC API and by URI, a Request
//! Object under another key (A8), and one fixture per rule, each asserting its `DidRefusal`.

use std::borrow::Cow;

use siros_did::{DecentralizedIdentifier, DidRefusal};
use siros_i18n::Context;
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::authenticate::{
    Authenticated, BoundEndpoint, EndpointBasis, OriginPolicy, TrustConfig, Unauthenticated,
    VerifierId,
};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::Seconds;
use siros_openid4vp::ids::Origin;
use siros_openid4vp::jose::{NotPublicJwk, Skew};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::{Failure, Rejected};
use siros_openid4vp::uri::{Fetch, FetchAnswer};
use siros_testkit::jose::{P256Scalar, VERIFIER_SECRET, compact_jws, key_jwk};
use siros_testkit::render::Language;
use siros_testkit::{TestFormat, TestHost, TestTrust};

const ORIGIN: &str = "https://verifier.example";
const RESPONSE_URI: &str = "https://rp.example.com/post";
const DID: &str = "did:example:123";
const CLIENT_ID: &str = "decentralized_identifier:did:example:123";
const KID: &str = "did:example:123#key-1";

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(DecentralizedIdentifier);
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

/// The protected header naming `kid`.
fn header(kid: &str) -> String {
    format!(r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"{kid}"}}"#)
}

/// A signed DC API request's parameters under the Client Identifier.
fn payload(client_id: &str) -> String {
    format!(
        r#"{{"expected_origins":["{ORIGIN}"],"client_id":"{client_id}","response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
    )
}

/// The test Verifier's public JWK as JSON.
fn verifier_jwk() -> String {
    key_jwk(&VERIFIER_SECRET)
        .expect("the Verifier's JWK")
        .json_compact()
        .to_string()
}

/// The DID document whose one verification method, under `method_id`, holds the Verifier's key,
/// and whose `relationship` references `reference`.
fn related(method_id: &str, relationship: &str, reference: &str) -> String {
    format!(
        r#"{{"id":"{DID}","verificationMethod":[{{"id":"{method_id}","type":"JsonWebKey2020","controller":"{DID}","publicKeyJwk":{}}}],"{relationship}":["{reference}"]}}"#,
        verifier_jwk()
    )
}

/// The DID document whose one verification method, under `method_id`, holds the Verifier's key
/// for authentication.
fn document(method_id: &str) -> String {
    related(method_id, "authentication", method_id)
}

/// The trust service: the DID's resolution permits; the trust evaluation answers as `trust`
/// decides, with the DID document `document` under `trust_metadata`.
fn service(document: Option<String>, trust: TestTrust) -> impl Fn(&Evaluation) -> Decision {
    move |evaluation| match evaluation {
        Evaluation::Resolve { .. } => Decision {
            verdict: Verdict::Permit,
            context: None,
        },
        Evaluation::Decide { .. } => {
            let mut decision = trust.decide(evaluation);
            if let Some(document) = &document {
                decision.context.get_or_insert_default().set(
                    Cow::Borrowed("trust_metadata"),
                    Node::parse(document)
                        .map(Node::into_owned)
                        .expect("a document"),
                );
            }
            decision
        }
    }
}

/// The honest service: the document holds the Verifier's key under the `kid`.
fn honest() -> impl Fn(&Evaluation) -> Decision {
    service(Some(document(KID)), TestTrust::default())
}

/// The `data` of a signed DC API request, its Request Object signed by `key`.
fn data(key: &P256Scalar, header: &str, client_id: &str) -> String {
    let jws = compact_jws(key, header, &payload(client_id)).expect("signs");
    format!(r#"{{"request":"{jws}"}}"#)
}

/// The outcome of authenticating a request under the trust service.
fn outcome<'e>(
    envelope: &'e Envelope<'e>,
    registry: &'e Registry<TestHost>,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> Result<Authenticated<'e>, Box<Rejected<'e>>> {
    envelope
        .questions(registry, &config(), &TestHost::default())?
        .authenticate(decide, &config(), english(), &TestHost::default())
}

/// An A rule as a test reads it: the prefix's rule with A5 or A6, or the rule alone.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// A5 or A6 with the prefix's rule.
    Rule(&'static str, DidRefusal),
    /// A6: the core refuses the key a decision states.
    Key(NotPublicJwk),
    /// A6 without a rule: a `Deny`.
    Untrusted(String),
    /// A8.
    Signature,
    /// A12.
    Endpoint,
}

/// The A rule and its code.
fn refused(rejected: &Rejected<'_>) -> (Refused, Option<&'static str>) {
    let code = rejected.failure().code().map(|code| code.as_str());
    let Failure::Unauthenticated(cause) = rejected.failure() else {
        panic!("an A rule: {rejected:?}")
    };
    let ruled = |rule, refusal: &siros_openid4vp::authenticate::PrefixRefusal| {
        assert_eq!(refusal.prefix().as_str(), "decentralized_identifier");
        let error: &dyn std::error::Error = refusal.rule();
        if let Some(key) = error.downcast_ref::<NotPublicJwk>() {
            assert_eq!(rule, "A6");
            return Refused::Key(key.clone());
        }
        let did = error
            .downcast_ref::<DidRefusal>()
            .cloned()
            .unwrap_or_else(|| panic!("a DidRefusal: {error}"));
        Refused::Rule(rule, did)
    };
    let refused = match cause {
        Unauthenticated::Prefix(refusal) => ruled("A5", refusal),
        Unauthenticated::Binding(refusal) => ruled("A6", refusal),
        Unauthenticated::Untrusted { client_id } => Refused::Untrusted(client_id.clone()),
        Unauthenticated::Signature => Refused::Signature,
        Unauthenticated::Endpoint { .. } => Refused::Endpoint,
        other => panic!("another A rule: {other}"),
    };
    (refused, code)
}

/// The refusal of a DC API request signed by `key` under `header` and `client_id`.
fn failure(
    key: &P256Scalar,
    header: &str,
    client_id: &str,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> (Refused, Option<&'static str>) {
    let text = data(key, header, client_id);
    let origin = Origin::parse(ORIGIN).expect("origin");
    let received = Received::dc_api("openid4vp-v1-signed", &text, origin, &DcApiProtocols::ALL)
        .expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let registry = registry();
    let rejected = outcome(&envelope, &registry, decide)
        .map(drop)
        .expect_err(client_id);
    refused(&rejected)
}

/// The prefix's rule a request signed by the Verifier breaks, under `invalid_request`.
fn refusal(header: &str, client_id: &str, decide: &dyn Fn(&Evaluation) -> Decision) -> Refused {
    let (refused, code) = failure(&VERIFIER_SECRET, header, client_id, decide);
    assert_eq!(code, Some("invalid_request"), "{refused:?}");
    refused
}

#[test]
fn a_did_request_authenticates_under_its_verification_method() {
    let registry = registry();
    // The method's id written in full and relative to the DID (DID Core §3.2.2); the method
    // referenced for authentication or for assertion (DID Core §5.3).
    for document in [
        document(KID),
        document("#key-1"),
        related(KID, "assertionMethod", "#key-1"),
    ] {
        let text = data(&VERIFIER_SECRET, &header(KID), CLIENT_ID);
        let origin = Origin::parse(ORIGIN).expect("origin");
        let received = Received::dc_api("openid4vp-v1-signed", &text, origin, &DcApiProtocols::ALL)
            .expect("received");
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let pending = envelope
            .questions(&registry, &config(), &TestHost::default())
            .expect("questions");
        // The resolution in the Trust Registry Profile's shape: a subject of type key, the DID,
        // nothing else (origin/main 55275730); then the Client Identifier's trust with the kid.
        let questions: Vec<_> = pending.questions().collect();
        let [
            Evaluation::Resolve {
                subject: resolved,
                context: None,
            },
            Evaluation::Decide {
                subject,
                action,
                resource,
                ..
            },
        ] = questions.as_slice()
        else {
            panic!("a resolution, then a decision: {questions:?}")
        };
        assert_eq!((resolved.kind.as_str(), resolved.id.as_str()), ("key", DID));
        assert!(resolved.properties.is_none());
        assert_eq!(
            (subject.kind.as_str(), subject.id.as_str()),
            ("client_id", CLIENT_ID)
        );
        assert_eq!(action.name.as_str(), "credential-verifier");
        assert_eq!((resource.kind.as_str(), resource.id.as_str()), ("kid", KID));
        let decide = service(Some(document), TestTrust::default());
        let done = pending
            .authenticate(&decide, &config(), english(), &TestHost::default())
            .expect("authenticated");
        assert!(
            matches!(done.verifier().id(), VerifierId::Client { client_id: id, .. } if id.as_str() == CLIENT_ID)
        );
        assert_eq!(done.verifier().endpoint(), &BoundEndpoint::DcApi);
    }
}

#[test]
fn a_did_request_by_uri_binds_its_endpoint_as_the_trust_decision_lists_it() {
    let registry = registry();
    let host = TestHost::default();
    let run = |trust: TestTrust| -> Result<EndpointBasis, Refused> {
        let payload = format!(
            r#"{{"client_id":"{CLIENT_ID}","response_type":"vp_token","response_mode":"direct_post.jwt","response_uri":"{RESPONSE_URI}","nonce":"n-0S6_WzA2Mj","state":"s","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
        );
        let object = compact_jws(&VERIFIER_SECRET, &header(KID), &payload).expect("signs");
        let uri = format!(
            "openid4vp://?client_id={}&request_uri=https%3A%2F%2Frp.example.com%2Fr",
            CLIENT_ID.replace(':', "%3A")
        );
        let fetch = Fetch::of(&uri, &registry, &host).expect("a fetch");
        let received = fetch
            .resume(FetchAnswer::Body(&object), &registry, &host)
            .expect("received");
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let decide = service(Some(document(KID)), trust);
        match outcome(&envelope, &registry, &decide) {
            Ok(done) => match done.verifier().endpoint() {
                BoundEndpoint::ResponseUri { basis, .. } => Ok(*basis),
                BoundEndpoint::DcApi => panic!("a URI request bound to the DC API"),
            },
            Err(rejected) => Err(refused(&rejected).0),
        }
    };
    assert_eq!(run(TestTrust::default()), Ok(EndpointBasis::Request));
    let listing = |uri: &str| TestTrust {
        endpoints: Some(vec![uri.to_owned()]),
        ..TestTrust::default()
    };
    assert_eq!(run(listing(RESPONSE_URI)), Ok(EndpointBasis::Framework));
    assert_eq!(
        run(listing("https://other.example.com/post")),
        Err(Refused::Endpoint)
    );
}

#[test]
fn a_request_object_under_another_key_is_refused_as_a8() {
    // The document holds the Verifier's key. The attacker signs the Request Object and puts its
    // own public key in the protected header's `jwk` (RFC 7515 §4.1.3), where a faulty prefix
    // would read it.
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");
    let jwk = key_jwk(&attacker)
        .expect("the attacker's JWK")
        .json_compact()
        .to_string();
    let header =
        format!(r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"{KID}","jwk":{jwk}}}"#);
    let honest = honest();
    assert_eq!(
        failure(&attacker, &header, CLIENT_ID, &honest),
        (Refused::Signature, Some("invalid_request_object"))
    );
}

#[test]
fn each_did_rule_refuses_its_claim() {
    let honest = honest();
    // A5: the claim.
    assert_eq!(
        refusal(
            &header(KID),
            "decentralized_identifier:did:Example:123",
            &honest
        ),
        Refused::Rule(
            "A5",
            DidRefusal::Syntax {
                original: "did:Example:123".to_owned()
            }
        )
    );
    assert_eq!(
        refusal(
            &header(KID),
            "decentralized_identifier:did:example:",
            &honest
        ),
        Refused::Rule(
            "A5",
            DidRefusal::Syntax {
                original: "did:example:".to_owned()
            }
        )
    );
    assert_eq!(
        refusal(
            r#"{"alg":"ES256","typ":"oauth-authz-req+jwt"}"#,
            CLIENT_ID,
            &honest
        ),
        Refused::Rule("A5", DidRefusal::KidAbsent)
    );
    // The kid is no DID URL of the client: another DID's, the DID itself, an empty fragment.
    for kid in ["did:example:456#key-1", DID, "did:example:123#", "#key-1"] {
        assert_eq!(
            refusal(&header(kid), CLIENT_ID, &honest),
            Refused::Rule(
                "A5",
                DidRefusal::Kid {
                    kid: kid.to_owned(),
                    did: DID.to_owned()
                }
            )
        );
    }
    // A6: the decisions.
    let resolved = |document: Option<String>| service(document, TestTrust::default());
    let jwk = verifier_jwk();
    let cases = [
        (
            None,
            DidRefusal::DocumentAbsent {
                did: DID.to_owned(),
            },
        ),
        (
            Some(document(KID).replace(r#""id":"did:example:123","#, r#""id":"did:example:456","#)),
            DidRefusal::DocumentId {
                id: Some("did:example:456".to_owned()),
                did: DID.to_owned(),
            },
        ),
        (
            Some(format!(r#"{{"id":"{DID}","verificationMethod":{{}}}}"#)),
            DidRefusal::Methods,
        ),
        (
            Some(format!(
                r#"{{"id":"{DID}","verificationMethod":[{{"publicKeyJwk":{jwk}}}]}}"#
            )),
            DidRefusal::Methods,
        ),
        (
            Some(document("#key-2")),
            DidRefusal::MethodAbsent {
                kid: KID.to_owned(),
            },
        ),
        (
            Some(format!(
                r##"{{"id":"{DID}","verificationMethod":[{{"id":"#key-1","publicKeyJwk":{jwk}}},{{"id":"{KID}","publicKeyJwk":{jwk}}}]}}"##
            )),
            DidRefusal::MethodTwice {
                kid: KID.to_owned(),
            },
        ),
        // DID Core §5.3: a method that no relationship this prefix reads references, or that
        // only a method embedded under its id names.
        (
            Some(related(KID, "keyAgreement", KID)),
            DidRefusal::Unauthorized {
                kid: KID.to_owned(),
            },
        ),
        (
            Some(format!(
                r#"{{"id":"{DID}","verificationMethod":[{{"id":"{KID}","publicKeyJwk":{jwk}}}],"authentication":[{{"id":"{KID}","publicKeyJwk":{jwk}}}]}}"#
            )),
            DidRefusal::Unauthorized {
                kid: KID.to_owned(),
            },
        ),
        (
            Some(document(KID).replace(
                r#""authentication":["did:example:123#key-1"]"#,
                r#""authentication":"did:example:123#key-1""#,
            )),
            DidRefusal::Relationship {
                property: "authentication".to_owned(),
            },
        ),
        (
            Some(format!(
                r#"{{"id":"{DID}","verificationMethod":[{{"id":"{KID}","publicKeyMultibase":"z6Mk"}}],"authentication":["{KID}"]}}"#
            )),
            DidRefusal::JwkAbsent {
                kid: KID.to_owned(),
            },
        ),
    ];
    for (document, expected) in cases {
        assert_eq!(
            refusal(&header(KID), CLIENT_ID, &resolved(document)),
            Refused::Rule("A6", expected)
        );
    }
    // DID Core §5.2.1: "The map MUST NOT contain "d", or any other members of the private
    // information class". The core refuses the key the document states.
    assert_eq!(
        refusal(
            &header(KID),
            CLIENT_ID,
            &resolved(Some(
                document(KID).replace(r#""kty":"EC","#, r#""kty":"EC","d":"AA","#)
            ))
        ),
        Refused::Key(NotPublicJwk::Private {
            member: "d".to_owned()
        })
    );
    // A Deny on the trust evaluation after the resolution's Permit binds nothing (A6).
    let denied_trust = service(
        Some(document(KID)),
        TestTrust {
            verdict: Verdict::Deny,
            ..TestTrust::default()
        },
    );
    assert_eq!(
        refusal(&header(KID), CLIENT_ID, &denied_trust),
        Refused::Untrusted(CLIENT_ID.to_owned())
    );
}
