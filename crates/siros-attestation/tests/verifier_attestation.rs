//! `verifier_attestation` (§5.9.3, §12): the honest request under an attestation the issuer signs
//! with its `x5c` leaf or with the key the trust service resolves; two Verifiers one issuer
//! attests, each named by its own decision; a Request Object under another key than `cnf` (A8);
//! one fixture per rule, each asserting its `AttestationRefusal`.

use std::borrow::Cow;

use siros_attestation::{AttestationRefusal, VerifierAttestation};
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
use siros_openid4vp::jose::{NotPublicJwk, Skew, TimeError};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::{Failure, Rejected};
use siros_openid4vp::uri::{Fetch, FetchAnswer};
use siros_testkit::jose::{P256Scalar, VERIFIER_SECRET, compact_jws, key_jwk};
use siros_testkit::render::Language;
use siros_testkit::x509::{Leaf, certificate, point, x5c};
use siros_testkit::{TestFormat, TestHost, TestTrust};
use siros_x509::X509Refusal;

const ORIGIN: &str = "https://verifier.example";
const RESPONSE_URI: &str = "https://rp.example.com/post";
const CLIENT_ID: &str = "verifier_attestation:verifier.example";
const SUB: &str = "verifier.example";
const ISS: &str = "https://attestation-issuer.example";
/// The test host's clock is 1 785 000 000; the attestation is valid an hour around it.
const VALID: &str = r#""nbf":1784996400,"exp":1785003600"#;

fn issuer() -> P256Scalar {
    P256Scalar::new([9; 32]).expect("a scalar")
}

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(VerifierAttestation);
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

/// A key's public JWK as JSON.
fn jwk(key: &P256Scalar) -> String {
    key_jwk(key).expect("a JWK").json_compact().to_string()
}

/// The attestation's protected header under the issuer's chain.
fn chained() -> String {
    let leaf = certificate(&Leaf {
        subject: "attestation-issuer.example",
        point: point(issuer().octets()).expect("a point"),
        dns: &[],
        uris: &[],
    })
    .expect("the root signs");
    let items: Vec<String> = x5c(&leaf)
        .expect("the chain")
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect();
    format!(
        r#"{{"alg":"ES256","typ":"verifier-attestation+jwt","x5c":[{}]}}"#,
        items.join(",")
    )
}

/// The attestation's protected header naming the issuer's key by `kid`.
const KEYED: &str = r#"{"alg":"ES256","typ":"verifier-attestation+jwt","kid":"issuer-key-1"}"#;
/// The attestation's protected header naming neither a chain nor a key.
const BARE: &str = r#"{"alg":"ES256","typ":"verifier-attestation+jwt"}"#;

/// The attestation's claims: `iss`, `sub`, `cnf` the Verifier's key, and `rest`.
fn claims(sub: &str, rest: &str) -> String {
    format!(
        r#"{{"iss":"{ISS}","sub":"{sub}","cnf":{{"jwk":{}}},{rest}}}"#,
        jwk(&VERIFIER_SECRET)
    )
}

/// The attestation the issuer signs.
fn attestation(header: &str, claims: &str) -> String {
    compact_jws(&issuer(), header, claims).expect("signs")
}

/// The Request Object's protected header carrying the attestation.
fn header(attestation: &str) -> String {
    format!(r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","jwt":"{attestation}"}}"#)
}

/// Whether an evaluation asks whether the issuer attests Verifiers.
fn attests(evaluation: &Evaluation) -> bool {
    matches!(
        evaluation,
        Evaluation::Decide { action, .. } if action.name.as_str() == "verifier-attestation"
    )
}

/// The trust service: `trust`'s decision. The decision on the issuer states the issuer's `jwk`
/// when given.
fn service(trust: TestTrust, issuer_jwk: Option<String>) -> impl Fn(&Evaluation) -> Decision {
    move |evaluation| {
        let mut decision = trust.decide(evaluation);
        if let Some(jwk) = issuer_jwk.as_ref().filter(|_| attests(evaluation)) {
            decision.context.get_or_insert_default().set(
                Cow::Borrowed("jwk"),
                Node::parse(jwk).map(Node::into_owned).expect("a JWK"),
            );
        }
        decision
    }
}

/// The `data` of a signed DC API request under `header`, signed by `key`.
fn data(key: &P256Scalar, header: &str) -> String {
    data_of(key, header, CLIENT_ID)
}

/// The `data` of a signed DC API request of `client_id` under `header`, signed by `key`.
fn data_of(key: &P256Scalar, header: &str, client_id: &str) -> String {
    let payload = format!(
        r#"{{"expected_origins":["{ORIGIN}"],"client_id":"{client_id}","response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
    );
    let jws = compact_jws(key, header, &payload).expect("signs");
    format!(r#"{{"request":"{jws}"}}"#)
}

fn received(data: &str) -> Received<'_> {
    let origin = Origin::parse(ORIGIN).expect("origin");
    Received::dc_api("openid4vp-v1-signed", data, origin, &DcApiProtocols::ALL).expect("received")
}

/// The questions asked, and the outcome under `decide`.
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

/// A trust service.
type Decide<'a> = &'a dyn Fn(&Evaluation) -> Decision;

/// An A rule as a test reads it.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// A5 or A6 with the prefix's rule.
    Rule(&'static str, AttestationRefusal),
    /// A6: the core refuses the key a decision states.
    Key(NotPublicJwk),
    /// A6: a `Deny`.
    Untrusted,
    /// A8.
    Signature,
    /// A12.
    Endpoint,
}

fn refused(rejected: &Rejected<'_>) -> (Refused, Option<&'static str>) {
    let code = rejected.failure().code().map(|code| code.as_str());
    let Failure::Unauthenticated(cause) = rejected.failure() else {
        panic!("an A rule: {rejected:?}")
    };
    let ruled = |rule, refusal: &siros_openid4vp::authenticate::PrefixRefusal| {
        assert_eq!(refusal.prefix().as_str(), "verifier_attestation");
        let error: &dyn std::error::Error = refusal.rule();
        if let Some(key) = error.downcast_ref::<NotPublicJwk>() {
            assert_eq!(rule, "A6");
            return Refused::Key(key.clone());
        }
        let attestation = error
            .downcast_ref::<AttestationRefusal>()
            .cloned()
            .unwrap_or_else(|| panic!("an AttestationRefusal: {error}"));
        Refused::Rule(rule, attestation)
    };
    let refused = match cause {
        Unauthenticated::Prefix(refusal) => ruled("A5", refusal),
        Unauthenticated::Binding(refusal) => ruled("A6", refusal),
        Unauthenticated::Untrusted { client_id } => {
            assert_eq!(client_id, CLIENT_ID);
            Refused::Untrusted
        }
        Unauthenticated::Signature => Refused::Signature,
        Unauthenticated::Endpoint { .. } => Refused::Endpoint,
        other => panic!("another A rule: {other}"),
    };
    (refused, code)
}

/// The refusal of a DC API request signed by `key` under `header`.
fn failure(
    key: &P256Scalar,
    header: &str,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> (Refused, Option<&'static str>) {
    let data = data(key, header);
    let received = received(&data);
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let registry = registry();
    let (_, done) = outcome(&envelope, &registry, decide);
    refused(&done.map(drop).expect_err(header))
}

#[test]
fn an_attested_request_authenticates_under_cnf_with_the_issuers_x5c_or_resolved_key() {
    let registry = registry();
    let chained_jwt = attestation(&chained(), &claims(SUB, VALID));
    let keyed_jwt = attestation(KEYED, &claims(SUB, VALID));
    let bare_jwt = attestation(BARE, &claims(SUB, VALID));
    // The chain: one access evaluation on it. Else the issuer's resolution, with the `kid` in its
    // context when the attestation names one, then the access evaluation on the `kid`, or on the
    // issuer's JWK Set.
    let cases = [
        (chained_jwt, None, None, ("x5c", None)),
        (
            keyed_jwt,
            Some(jwk(&issuer())),
            Some(Some("issuer-key-1")),
            ("kid", Some("issuer-key-1")),
        ),
        (
            bare_jwt,
            Some(jwk(&issuer())),
            Some(None),
            ("jwks", Some(ISS)),
        ),
    ];
    for (jwt, issuer_jwk, resolution, (resource, id)) in cases {
        let data = data(&VERIFIER_SECRET, &header(&jwt));
        let received = received(&data);
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let decide = service(TestTrust::default(), issuer_jwk);
        let (asked, done) = outcome(&envelope, &registry, &decide);
        let (question, verifier) = match (resolution, asked.as_slice()) {
            (None, [question, verifier]) => (question, verifier),
            (
                Some(kid),
                [
                    Evaluation::Resolve {
                        subject,
                        context: named,
                    },
                    question,
                    verifier,
                ],
            ) => {
                assert_eq!(
                    (subject.kind.as_str(), subject.id.as_str()),
                    ("attestation_issuer", ISS)
                );
                assert_eq!(
                    named
                        .as_ref()
                        .and_then(|named| named.get("kid"))
                        .and_then(Node::as_str),
                    kid
                );
                (question, verifier)
            }
            _ => panic!("{resource}: {asked:?}"),
        };
        // The Verifier's trust: the Client Identifier as a credential Verifier under the
        // attestation's `cnf` key.
        let Evaluation::Decide {
            subject,
            action,
            resource: cnf,
            ..
        } = verifier
        else {
            panic!("an access evaluation: {verifier:?}")
        };
        assert_eq!(
            (subject.kind.as_str(), subject.id.as_str()),
            ("client_id", CLIENT_ID)
        );
        assert_eq!(action.name.as_str(), "credential-verifier");
        assert_eq!(cnf.kind.as_str(), "jwk");
        assert_eq!(
            cnf.properties
                .as_ref()
                .and_then(|properties| properties.get("jwk"))
                .map(|jwk| jwk.json_compact().to_string()),
            Some(jwk(&VERIFIER_SECRET))
        );
        // The issuer's trust for Verifier Attestations (§5.9.3), with the attestation and its
        // subject in the context.
        let Evaluation::Decide {
            subject,
            action,
            resource: named,
            context,
        } = question
        else {
            panic!("an access evaluation: {question:?}")
        };
        assert_eq!(
            (subject.kind.as_str(), subject.id.as_str()),
            ("attestation_issuer", ISS)
        );
        assert_eq!(action.name.as_str(), "verifier-attestation");
        assert_eq!(named.kind.as_str(), resource);
        if let Some(id) = id {
            assert_eq!(named.id.as_str(), id);
        }
        let context = context.as_ref().expect("a context");
        assert_eq!(
            context.get("attestation_jwt").and_then(Node::as_str),
            Some(jwt.as_str())
        );
        assert_eq!(
            context.get("attestation_subject").and_then(Node::as_str),
            Some(SUB)
        );
        let done = done.expect("authenticated");
        assert!(
            matches!(done.verifier().id(), VerifierId::Client { client_id: id, .. } if id.as_str() == CLIENT_ID)
        );
        assert_eq!(done.verifier().endpoint(), &BoundEndpoint::DcApi);
    }
}

#[test]
fn two_verifiers_one_issuer_attests_are_each_named_by_their_own_decision() {
    // The issuer attests Verifiers A and B. The trust service states each Verifier's own
    // `semantics_identifier`, and another for the issuer, keyed by the subject. A Verifier's
    // `facts` come from the decision on it, so A and B stay apart (nym_auth's `verifier_id`
    // derives from them).
    let registry = registry();
    let facts = |identifier: &str| {
        Object::single(
            Cow::Borrowed("semantics_identifier"),
            Node::String(Cow::Owned(identifier.to_owned())),
        )
    };
    let decide = |evaluation: &Evaluation| {
        let Evaluation::Decide { subject, .. } = evaluation else {
            panic!("an access evaluation: {evaluation:?}")
        };
        TestTrust {
            facts: Some(facts(subject.id.as_str())),
            ..TestTrust::default()
        }
        .decide(evaluation)
    };
    for sub in ["a.example", "b.example"] {
        let client_id = format!("verifier_attestation:{sub}");
        let jwt = attestation(&chained(), &claims(sub, VALID));
        let data = data_of(&VERIFIER_SECRET, &header(&jwt), &client_id);
        let received = received(&data);
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let done = outcome(&envelope, &registry, &decide)
            .1
            .expect("authenticated");
        assert_eq!(done.verifier().facts(), Some(&facts(&client_id)), "{sub}");
    }
}

#[test]
fn the_attestations_redirect_uris_constrain_the_response_uri() {
    let registry = registry();
    let host = TestHost::default();
    let run = |redirect_uris: &str| -> Result<EndpointBasis, Refused> {
        let jwt = attestation(&chained(), &claims(SUB, &format!("{VALID}{redirect_uris}")));
        let payload = format!(
            r#"{{"client_id":"{CLIENT_ID}","response_type":"vp_token","response_mode":"direct_post.jwt","response_uri":"{RESPONSE_URI}","nonce":"n-0S6_WzA2Mj","state":"s","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
        );
        let object = compact_jws(&VERIFIER_SECRET, &header(&jwt), &payload).expect("signs");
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
        let decide = service(TestTrust::default(), None);
        match outcome(&envelope, &registry, &decide).1 {
            Ok(done) => match done.verifier().endpoint() {
                BoundEndpoint::ResponseUri { basis, .. } => Ok(*basis),
                BoundEndpoint::DcApi => panic!("a URI request bound to the DC API"),
            },
            Err(rejected) => Err(refused(&rejected).0),
        }
    };
    // §5.9.3: "the Wallet MUST ensure the redirect_uri request parameter value exactly matches
    // one of the redirect_uris claim entries".
    assert_eq!(
        run(&format!(r#","redirect_uris":["{RESPONSE_URI}"]"#)),
        Ok(EndpointBasis::Framework)
    );
    assert_eq!(
        run(r#","redirect_uris":["https://rp.example.com/other"]"#),
        Err(Refused::Endpoint)
    );
    assert_eq!(run(""), Ok(EndpointBasis::Request));
}

#[test]
fn a_request_object_under_another_key_than_cnf_is_refused_as_a8() {
    let jwt = attestation(&chained(), &claims(SUB, VALID));
    let other = P256Scalar::new([7; 32]).expect("a scalar");
    let decide = service(TestTrust::default(), None);
    assert_eq!(
        failure(&other, &header(&jwt), &decide),
        (Refused::Signature, Some("invalid_request_object"))
    );
}

#[test]
fn each_attestation_rule_refuses_its_request() {
    let permit = service(TestTrust::default(), None);
    let chained = chained();
    let private = jwk(&VERIFIER_SECRET).replace(r#""kty":"EC","#, r#""kty":"EC","d":"AA","#);
    let a5 = |rule| (Refused::Rule("A5", rule), Some("invalid_request"));
    let a6 = |rule| (Refused::Rule("A6", rule), Some("invalid_request"));
    // A5: the attestation as received.
    let refused_headers = [
        (
            r#"{"alg":"ES256","typ":"oauth-authz-req+jwt"}"#.to_owned(),
            AttestationRefusal::Jwt,
        ),
        (
            header("abc"),
            AttestationRefusal::Jws(
                siros_openid4vp::jose::CompactJws::parse("abc")
                    .map(drop)
                    .expect_err("no JWS"),
            ),
        ),
        (
            header(&attestation(
                &chained.replace("verifier-attestation+jwt", "JWT"),
                &claims(SUB, VALID),
            )),
            AttestationRefusal::Typ {
                typ: Some("JWT".to_owned()),
            },
        ),
        (
            header(&attestation(&chained, "x")),
            AttestationRefusal::Json(Node::parse("x").map(drop).expect_err("no JSON")),
        ),
        (
            header(&attestation(&chained, "[]")),
            AttestationRefusal::Claims,
        ),
        (
            header(&attestation(
                &chained,
                &format!(r#"{{"sub":"{SUB}",{VALID}}}"#),
            )),
            AttestationRefusal::Iss,
        ),
        (
            header(&attestation(
                &chained,
                &format!(r#"{{"iss":"{ISS}",{VALID}}}"#),
            )),
            AttestationRefusal::Sub,
        ),
        (
            header(&attestation(&chained, &claims("other.example", VALID))),
            AttestationRefusal::Subject {
                sub: "other.example".to_owned(),
                original: SUB.to_owned(),
            },
        ),
        (
            header(&attestation(&chained, &claims(SUB, r#""nbf":1784996400"#))),
            AttestationRefusal::Exp,
        ),
        (
            header(&attestation(&chained, &claims(SUB, r#""exp":"soon""#))),
            AttestationRefusal::Validity(TimeError::NotNumericDate { claim: "exp" }),
        ),
        (
            header(&attestation(
                &chained,
                &format!(r#"{{"iss":"{ISS}","sub":"{SUB}",{VALID}}}"#),
            )),
            AttestationRefusal::Cnf,
        ),
        (
            header(&attestation(
                &chained,
                &format!(r#"{{"iss":"{ISS}","sub":"{SUB}","cnf":{{"jwk":{private}}},{VALID}}}"#),
            )),
            AttestationRefusal::CnfKey(NotPublicJwk::Private {
                member: "d".to_owned(),
            }),
        ),
        (
            header(&attestation(
                &chained,
                &claims(SUB, &format!(r#"{VALID},"redirect_uris":"{RESPONSE_URI}""#)),
            )),
            AttestationRefusal::RedirectUris,
        ),
        (
            header(&attestation(
                r#"{"alg":"ES256","typ":"verifier-attestation+jwt","x5c":[]}"#,
                &claims(SUB, VALID),
            )),
            AttestationRefusal::Chain(X509Refusal::X5cEmpty),
        ),
        (
            header(&attestation(
                r#"{"alg":"ES256","typ":"verifier-attestation+jwt","kid":""}"#,
                &claims(SUB, VALID),
            )),
            AttestationRefusal::Kid,
        ),
    ];
    for (header, rule) in refused_headers {
        assert_eq!(failure(&VERIFIER_SECRET, &header, &permit), a5(rule));
    }
    // A6: the attestation against the decision and the clock.
    let with_jwk = service(TestTrust::default(), Some(jwk(&issuer())));
    let private_issuer = service(
        TestTrust::default(),
        Some(jwk(&issuer()).replace(r#""kty":"EC","#, r#""kty":"EC","d":"AA","#)),
    );
    let refused_decisions: [(String, Decide<'_>, AttestationRefusal); 5] = [
        (
            header(&attestation(&chained, &claims(SUB, r#""exp":1784990000"#))),
            &permit,
            AttestationRefusal::Validity(TimeError::Expired),
        ),
        (
            header(&attestation(
                &chained,
                &claims(SUB, r#""nbf":1785001000,"exp":1785003600"#),
            )),
            &permit,
            AttestationRefusal::Validity(TimeError::NotYetValid),
        ),
        (
            header(&attestation(&chained, &claims(SUB, VALID))),
            &with_jwk,
            AttestationRefusal::IssuerKeyTwice {
                iss: ISS.to_owned(),
            },
        ),
        (
            header(&attestation(KEYED, &claims(SUB, VALID))),
            &permit,
            AttestationRefusal::IssuerKeyAbsent {
                iss: ISS.to_owned(),
            },
        ),
        (
            header(
                &compact_jws(
                    &issuer(),
                    r#"{"alg":"ES384","typ":"verifier-attestation+jwt","kid":"issuer-key-1"}"#,
                    &claims(SUB, VALID),
                )
                .expect("signs"),
            ),
            &with_jwk,
            AttestationRefusal::Algorithm {
                alg: "ES384".to_owned(),
            },
        ),
    ];
    for (header, decide, rule) in refused_decisions {
        assert_eq!(failure(&VERIFIER_SECRET, &header, decide), a6(rule));
    }
    // The core refuses a resolved issuer key that is no public JWK (A6).
    assert_eq!(
        failure(
            &VERIFIER_SECRET,
            &header(&attestation(KEYED, &claims(SUB, VALID))),
            &private_issuer
        ),
        (
            Refused::Key(NotPublicJwk::Private {
                member: "d".to_owned()
            }),
            Some("invalid_request")
        )
    );
    // AuthZEN 1.0 §5.5: the resolution's Permit grants nothing; the access evaluation's Deny
    // refuses (A6; §5.9.3: "If the Wallet cannot establish trust, it MUST refuse the request").
    let untrusted = service(
        TestTrust {
            verdict: Verdict::Deny,
            ..TestTrust::default()
        },
        Some(jwk(&issuer())),
    );
    let resolved_then_denied = |evaluation: &Evaluation| match evaluation {
        Evaluation::Resolve { .. } => TestTrust::default().decide(evaluation),
        Evaluation::Decide { .. } => untrusted(evaluation),
    };
    assert_eq!(
        failure(
            &VERIFIER_SECRET,
            &header(&attestation(KEYED, &claims(SUB, VALID))),
            &resolved_then_denied
        ),
        (Refused::Untrusted, Some("invalid_request"))
    );
}

#[test]
fn an_unverified_attestations_cnf_binds_nothing() {
    // The attacker signs an attestation of its own key as `cnf`, and the Request Object under
    // that key. The attestation does not verify under the issuer's key, so its `cnf` binds
    // nothing (A6; §5.9.3: "The Wallet MUST validate the signature on the Verifier attestation
    // JWT").
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");
    let claims = format!(
        r#"{{"iss":"{ISS}","sub":"{SUB}","cnf":{{"jwk":{}}},{VALID}}}"#,
        jwk(&attacker)
    );
    let chained_by_attacker = compact_jws(&attacker, &chained(), &claims).expect("signs");
    let keyed_by_attacker = compact_jws(&attacker, KEYED, &claims).expect("signs");
    let permit = service(TestTrust::default(), None);
    let resolving = service(TestTrust::default(), Some(jwk(&issuer())));
    for (jwt, decide) in [
        (chained_by_attacker, &permit as Decide<'_>),
        (keyed_by_attacker, &resolving),
    ] {
        assert_eq!(
            failure(&attacker, &header(&jwt), decide),
            (
                Refused::Rule("A6", AttestationRefusal::Signature),
                Some("invalid_request")
            )
        );
    }
}
