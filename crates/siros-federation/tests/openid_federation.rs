//! `openid_federation` (§5.9.3; OpenID Federation 1.0): the honest request, whose metadata the
//! trust decision states and which replaces `client_metadata`; a Request Object under the key
//! that `client_metadata` names, and one under the key a forged Trust Chain names (A8); the
//! resolved `redirect_uris` on the Response URI's answer; one fixture per rule, each asserting
//! its refusal.

use std::borrow::Cow;

use siros_federation::{FederationRefusal, OpenidFederation};
use siros_i18n::Context;
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::authenticate::{
    Authenticated, BoundEndpoint, EndpointBasis, KeySource, OriginPolicy, TrustConfig,
    Unauthenticated, VerifierId,
};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::Seconds;
use siros_openid4vp::ids::Origin;
use siros_openid4vp::jose::{NotPublicJwk, Skew};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::recourse::{DcApiErrors, ErrorTarget, Failure, Rejected, Reply};
use siros_openid4vp::request::MetadataError;
use siros_openid4vp::resolve::{Delivery, Route};
use siros_openid4vp::uri::{AnswerError, Fetch, FetchAnswer, ResponseUriAnswer};
use siros_testkit::jose::{P256Scalar, VERIFIER_SECRET, compact_jws, key_jwk};
use siros_testkit::render::Language;
use siros_testkit::{TestFormat, TestHost, TestTrust};

const ORIGIN: &str = "https://verifier.example";
const ENTITY: &str = "https://federation-verifier.example.com";
const CLIENT_ID: &str = "openid_federation:https://federation-verifier.example.com";
const REQUEST_URI: &str = "https://rp.example.com/r";
const RESPONSE_URI: &str = "https://rp.example.com/post";
/// Two Entity Statements as a Trust Chain carries them (OpenID Federation §4.3).
const CHAIN: &str = r#"["eyJhbGciOiJFUzI1NiJ9.e30.c2ln","eyJhbGciOiJFUzI1NiJ9.e30.YW5jaG9y"]"#;
/// The claims OpenID Federation 1.0 §12.1.1.1 requires of a Request Object: `jti`, and `exp`
/// an hour past the test host's clock of 1 785 000 000.
const FEDERATED: &str = r#","jti":"request-1","exp":1785003600"#;

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("format"));
    builder.client_prefix(OpenidFederation);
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

/// A key's public JWK as JSON, with its `kid` and `use`.
fn jwk(key: &P256Scalar, kid: &str, use_: &str) -> String {
    let compact = key_jwk(key).expect("a JWK").json_compact().to_string();
    compact.replacen('{', &format!(r#"{{"kid":"{kid}","use":"{use_}","#), 1)
}

/// The Verifier's final metadata with these `jwks` keys and further members.
fn metadata(keys: &[String], rest: &str) -> String {
    format!(r#"{{"jwks":{{"keys":[{}]}}{rest}}}"#, keys.join(","))
}

/// The honest metadata: the Verifier's signing key `sig-1`, an encryption key `enc-1`.
fn honest_metadata(rest: &str) -> String {
    metadata(
        &[
            jwk(&VERIFIER_SECRET, "sig-1", "sig"),
            jwk(&P256Scalar::new([5; 32]).expect("a scalar"), "enc-1", "enc"),
        ],
        rest,
    )
}

/// `trust_metadata` stating `metadata` as the Verifier's final `openid_credential_verifier`
/// metadata, beside the Entity's `federation_entity` metadata.
fn resolved(metadata: &str) -> String {
    format!(
        r#"{{"metadata":{{"federation_entity":{{"organization_name":"RP"}},"openid_credential_verifier":{metadata}}}}}"#
    )
}

/// A context holding `trust_metadata`.
fn stating(trust_metadata: &str) -> Object<'static> {
    let mut context = Object::default();
    context.set(
        Cow::Borrowed("trust_metadata"),
        Node::parse(trust_metadata)
            .map(Node::into_owned)
            .expect("trust_metadata"),
    );
    context
}

/// The trust service: the Entity's resolution permits and states nothing; the trust evaluation
/// answers as `trust` decides, with `trust_metadata` in its context when given.
fn service(trust_metadata: Option<String>, trust: TestTrust) -> impl Fn(&Evaluation) -> Decision {
    move |evaluation| match evaluation {
        Evaluation::Resolve { .. } => Decision {
            verdict: Verdict::Permit,
            context: None,
        },
        Evaluation::Decide { .. } => {
            let mut decision = trust.decide(evaluation);
            if let Some(trust_metadata) = &trust_metadata {
                let context = decision.context.get_or_insert_default();
                for member in stating(trust_metadata).members() {
                    context.set(member.name.clone(), member.value.clone());
                }
            }
            decision
        }
    }
}

/// The trust service that states `metadata` and permits the Verifier.
fn permitting(metadata: &str) -> impl Fn(&Evaluation) -> Decision + use<> {
    service(Some(resolved(metadata)), TestTrust::default())
}

/// A protected header naming `kid` and carrying `trust_chain` when given.
fn header(kid: Option<&str>, trust_chain: Option<&str>) -> String {
    let kid = kid
        .map(|kid| format!(r#","kid":"{kid}""#))
        .unwrap_or_default();
    let chain = trust_chain
        .map(|chain| format!(r#","trust_chain":{chain}"#))
        .unwrap_or_default();
    format!(r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt"{kid}{chain}}}"#)
}

/// The payload of a DC API request under `client_id`, with `client_metadata` naming
/// `request_keys`, `claims` and `rest`.
fn payload(client_id: &str, request_keys: &str, claims: &str, rest: &str) -> String {
    format!(
        r#"{{"expected_origins":["{ORIGIN}"],"client_id":"{client_id}","client_metadata":{{"jwks":{{"keys":[{request_keys}]}}}},"response_type":"vp_token","response_mode":"dc_api","nonce":"n-0S6_WzA2Mj","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}{claims}{rest}}}"#
    )
}

/// The `data` of a DC API request whose Request Object `key` signs.
fn signed_data(key: &P256Scalar, header: &str, payload: &str) -> String {
    let jws = compact_jws(key, header, payload).expect("signs");
    format!(r#"{{"request":"{jws}"}}"#)
}

/// The `data` of a DC API request signed by `key` under `client_id`, with `client_metadata`
/// naming `request_keys`, the claims [`FEDERATED`] names, and `rest`.
fn data(key: &P256Scalar, header: &str, client_id: &str, request_keys: &str, rest: &str) -> String {
    signed_data(
        key,
        header,
        &payload(client_id, request_keys, FEDERATED, rest),
    )
}

/// The request's own encryption key, which §5.9.3 has the wallet ignore.
fn request_encryption() -> String {
    jwk(
        &P256Scalar::new([6; 32]).expect("a scalar"),
        "request-enc",
        "enc",
    )
}

fn received(data: &str) -> Received<'_> {
    let origin = Origin::parse(ORIGIN).expect("origin");
    Received::dc_api("openid4vp-v1-signed", data, origin, &DcApiProtocols::ALL).expect("received")
}

/// The questions asked, and the outcome under the trust service.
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

/// An A rule as a test reads it.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// A5 or A6 with the prefix's rule.
    Rule(&'static str, FederationRefusal),
    /// A6: the core refuses the key a decision states.
    Key(NotPublicJwk),
    /// A6: the core refuses the metadata a decision states (C6).
    Metadata(MetadataError),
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
        assert_eq!(refusal.prefix().as_str(), "openid_federation");
        let error: &dyn std::error::Error = refusal.rule();
        if let Some(key) = error.downcast_ref::<NotPublicJwk>() {
            assert_eq!(rule, "A6");
            return Refused::Key(key.clone());
        }
        if let Some(breach) = error.downcast_ref::<MetadataError>() {
            assert_eq!(rule, "A6");
            return Refused::Metadata(breach.clone());
        }
        let federation = error
            .downcast_ref::<FederationRefusal>()
            .cloned()
            .unwrap_or_else(|| panic!("a FederationRefusal: {error}"));
        Refused::Rule(rule, federation)
    };
    let refused = match cause {
        Unauthenticated::Prefix(refusal) => ruled("A5", refusal),
        Unauthenticated::Binding(refusal) => ruled("A6", refusal),
        Unauthenticated::Untrusted { .. } => Refused::Untrusted,
        Unauthenticated::Signature => Refused::Signature,
        Unauthenticated::Endpoint { .. } => Refused::Endpoint,
        other => panic!("another A rule: {other}"),
    };
    (refused, code)
}

/// The refusal of a DC API request signed by `key` under `header`, `client_id` and `rest`.
fn failure(
    key: &P256Scalar,
    header: &str,
    client_id: &str,
    rest: &str,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> (Refused, Option<&'static str>) {
    let data = data(key, header, client_id, &request_encryption(), rest);
    refusal_of(&data, decide)
}

/// The refusal of the DC API request `data`.
fn refusal_of(
    data: &str,
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> (Refused, Option<&'static str>) {
    let received = received(data);
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let registry = registry();
    let (_, done) = outcome(&envelope, &registry, decide);
    refused(&done.map(drop).expect_err(data))
}

/// The Request Object of a request by URI, `rest` in its payload, signed by the Verifier.
fn uri_object(rest: &str) -> String {
    let payload = format!(
        r#"{{"client_id":"{CLIENT_ID}","response_type":"vp_token","response_mode":"direct_post.jwt","response_uri":"{RESPONSE_URI}","nonce":"n-0S6_WzA2Mj","state":"s","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}{rest}}}"#
    );
    compact_jws(&VERIFIER_SECRET, &header(Some("sig-1"), None), &payload).expect("signs")
}

/// The Authorization Request URI that refers to [`REQUEST_URI`].
fn request_link() -> String {
    format!(
        "openid4vp://?client_id={}&request_uri={}",
        CLIENT_ID.replace(':', "%3A").replace('/', "%2F"),
        REQUEST_URI.replace(':', "%3A").replace('/', "%2F")
    )
}

/// The binding of a request by URI under the trust service: its endpoint's basis, or its
/// refusal.
fn by_uri(
    decide: &dyn Fn(&Evaluation) -> Decision,
) -> Result<EndpointBasis, (Refused, Option<&'static str>)> {
    let registry = registry();
    let host = TestHost::default();
    let object = uri_object(FEDERATED);
    let uri = request_link();
    let fetch = Fetch::of(&uri, &registry, &host).expect("a fetch");
    let received = fetch
        .resume(FetchAnswer::Body(&object), &registry, &host)
        .expect("received");
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    match outcome(&envelope, &registry, decide).1 {
        Ok(done) => match done.verifier().endpoint() {
            BoundEndpoint::ResponseUri { basis, .. } => Ok(*basis),
            BoundEndpoint::DcApi => panic!("a URI request bound to the DC API"),
        },
        Err(rejected) => Err(refused(&rejected)),
    }
}

#[test]
fn a_federation_request_authenticates_under_the_resolved_metadatas_key() {
    let registry = registry();
    let chain = Node::parse(CHAIN).map(Node::into_owned).expect("a chain");
    let in_parameter = format!(r#","trust_chain":{CHAIN}"#);
    // The trust chain in the protected header (OpenID Federation §4.3), as the request's
    // parameter (§5.9.3: "MAY also contain a trust_chain parameter"), or in both, equal. Without
    // a `kid`, the metadata's one signing key; the resource is then the Entity's `jwks`.
    let cases = [
        (Some("sig-1"), Some(CHAIN), "", ("kid", "sig-1")),
        (Some("sig-1"), None, in_parameter.as_str(), ("kid", "sig-1")),
        (
            Some("sig-1"),
            Some(CHAIN),
            in_parameter.as_str(),
            ("kid", "sig-1"),
        ),
        (None, Some(CHAIN), "", ("jwks", ENTITY)),
    ];
    let decide = permitting(&honest_metadata(""));
    for (kid, header_chain, rest, named) in cases {
        let data = data(
            &VERIFIER_SECRET,
            &header(kid, header_chain),
            CLIENT_ID,
            &request_encryption(),
            rest,
        );
        let received = received(&data);
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let (asked, done) = outcome(&envelope, &registry, &decide);
        // The Entity's resolution in the Trust Registry Profile's shape, then the Verifier's
        // trust (AuthZEN 1.0 §6.1: a subject, an action and a resource).
        let [
            Evaluation::Resolve {
                subject: entity,
                context: resolution_context,
            },
            Evaluation::Decide {
                subject,
                action,
                resource,
                context,
            },
        ] = asked.as_slice()
        else {
            panic!("a resolution, then a decision: {asked:?}")
        };
        assert_eq!((entity.kind.as_str(), entity.id.as_str()), ("key", ENTITY));
        assert_eq!(
            (subject.kind.as_str(), subject.id.as_str()),
            ("client_id", CLIENT_ID)
        );
        assert_eq!(action.name.as_str(), "credential-verifier");
        assert_eq!((resource.kind.as_str(), resource.id.as_str()), named);
        for context in [resolution_context, context] {
            assert_eq!(
                context
                    .as_ref()
                    .and_then(|context| context.get("trust_chain")),
                Some(&chain)
            );
        }
        let done = done.expect("authenticated");
        assert!(
            matches!(done.verifier().id(), VerifierId::Client { client_id: id, .. } if id.as_str() == CLIENT_ID)
        );
        // The trust decision states the key: a resolution's Permit grants nothing.
        assert_eq!(
            done.verifier().key(),
            Some(&KeySource::Stated { evaluation: 1 })
        );
        // §5.9.3: "The client_metadata parameter ... MUST be ignored": the resolved metadata's
        // encryption key stands, the request's does not.
        let kids: Vec<String> = done
            .verifier()
            .metadata()
            .expect("the resolved metadata")
            .agreeable_keys()
            .iter()
            .map(|key| key.kid().as_str().to_owned())
            .collect();
        assert_eq!(kids, ["enc-1"]);
    }
}

#[test]
fn the_resolved_metadata_lists_the_request_uri_and_the_response_uri() {
    // OpenID Federation for Wallet Architectures §7.1.1: "Any request_uri, response_uri, or
    // redirect_uri appearing in an Authorization Request that is not contained in the
    // corresponding list MUST cause the Wallet to reject the request".
    let listed = |rest: &str| permitting(&honest_metadata(rest));
    assert_eq!(by_uri(&listed("")), Ok(EndpointBasis::Request));
    assert_eq!(
        by_uri(&listed(&format!(
            r#","request_uris":["{REQUEST_URI}"],"response_uris":["{RESPONSE_URI}"]"#
        ))),
        Ok(EndpointBasis::Framework)
    );
    assert_eq!(
        by_uri(&listed(
            r#","response_uris":["https://rp.example.com/other"]"#
        )),
        Err((Refused::Endpoint, Some("invalid_request")))
    );
    let a6 = |rule| Err((Refused::Rule("A6", rule), Some("invalid_request")));
    assert_eq!(
        by_uri(&listed(
            r#","request_uris":["https://rp.example.com/other"]"#
        )),
        a6(FederationRefusal::RequestUri {
            request_uri: REQUEST_URI.to_owned()
        })
    );
    for member in ["request_uris", "response_uris", "redirect_uris"] {
        assert_eq!(
            by_uri(&listed(&format!(r#","{member}":"{REQUEST_URI}""#))),
            a6(FederationRefusal::Uris { member })
        );
    }
}

#[test]
fn a_request_object_under_the_key_client_metadata_names_is_refused_as_a8() {
    // The resolved metadata holds the Verifier's key `sig-1`. The attacker signs the Request
    // Object and names its own key `sig-1` in `client_metadata.jwks`, where a faulty prefix would
    // read it. OpenID Federation for Wallet Architectures §6.4.1: Wallets "MUST ignore any jwks
    // value conveyed in client_metadata".
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");
    let data = data(
        &attacker,
        &header(Some("sig-1"), None),
        CLIENT_ID,
        &jwk(&attacker, "sig-1", "sig"),
        "",
    );
    let received = received(&data);
    let envelope = Envelope::parse(
        &received,
        siros_testkit::fixtures::routing().expect("the routing registry"),
    )
    .expect("an envelope");
    let registry = registry();
    let (_, done) = outcome(&envelope, &registry, &permitting(&honest_metadata("")));
    assert_eq!(
        refused(&done.map(drop).expect_err("the attacker's request")),
        (Refused::Signature, Some("invalid_request_object"))
    );
}

#[test]
fn a_forged_trust_chain_the_resolution_states_binds_no_key() {
    // The attacker signs a request under the victim's Entity Identifier, its `kid` `sig-1`. Its
    // forged Trust Chain lists the attacker's key as `sig-1`. The trust service resolves that
    // chain without validating it, which a resolution's Permit allows: it grants nothing. The
    // trust decision permits `sig-1` and states the victim's metadata. The wallet binds the key
    // the trust decision states, and the attacker's signature fails A8.
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");
    let forged = resolved(&metadata(&[jwk(&attacker, "sig-1", "sig")], ""));
    let victims = permitting(&honest_metadata(""));
    let double = move |evaluation: &Evaluation| match evaluation {
        Evaluation::Resolve { .. } => Decision {
            verdict: Verdict::Permit,
            context: Some(stating(&forged)),
        },
        Evaluation::Decide { .. } => victims(evaluation),
    };
    assert_eq!(
        failure(
            &attacker,
            &header(Some("sig-1"), Some(CHAIN)),
            CLIENT_ID,
            "",
            &double
        ),
        (Refused::Signature, Some("invalid_request_object"))
    );
}

#[test]
fn the_answers_redirect_uri_is_one_the_resolved_metadata_lists() {
    // OpenID Federation for Wallet Architectures draft 06 §6.4.1: Wallets "MUST treat these
    // values as the set of trusted Redirect URIs". §7.1.1: a redirect_uri "that is not
    // contained in the corresponding list MUST cause the Wallet to reject the request".
    let registry = registry();
    let host = TestHost::default();
    let listed = "https://rp.example.com/cb";
    let decide = permitting(&honest_metadata(&format!(
        r#","response_uris":["{RESPONSE_URI}"],"redirect_uris":["{listed}"]"#
    )));
    let uri = request_link();
    // The authenticated route's error, and the Listed error of an expired Request Object (A9).
    for exp in ["1785003600", "1784990000"] {
        let object = uri_object(&format!(r#","jti":"request-1","exp":{exp}"#));
        let fetch = Fetch::of(&uri, &registry, &host).expect("a fetch");
        let received = fetch
            .resume(FetchAnswer::Body(&object), &registry, &host)
            .expect("received");
        let envelope = Envelope::parse(
            &received,
            siros_testkit::fixtures::routing().expect("the routing registry"),
        )
        .expect("an envelope");
        let delivery = match outcome(&envelope, &registry, &decide).1 {
            Ok(done) => Route::new(&done, &registry, &host)
                .map_err(drop)
                .expect("a route")
                .unavailable(&host)
                .expect("the error's delivery"),
            Err(rejected) => {
                assert!(
                    matches!(
                        (
                            rejected.failure(),
                            rejected.route().map(|route| route.target())
                        ),
                        (
                            Failure::Unauthenticated(Unauthenticated::Validity(_)),
                            Some(ErrorTarget::Listed(_))
                        )
                    ),
                    "{rejected:?}"
                );
                let Ok(Reply::Deliver(delivery)) = rejected.reply(DcApiErrors::Cancel) else {
                    panic!("the Listed error's delivery")
                };
                delivery
            }
        };
        let Delivery::Post { redirects, .. } = delivery else {
            panic!("a POST: {delivery:?}")
        };
        let answer = |redirect_uri: &str| {
            ResponseUriAnswer::parse(
                &format!(r#"{{"redirect_uri":"{redirect_uri}"}}"#),
                &registry,
                &redirects,
            )
            .map(|answer| answer.redirect().map(|target| target.as_str().to_owned()))
        };
        assert!(
            matches!(answer(listed), Ok(Some(uri)) if uri == listed),
            "exp {exp}"
        );
        assert!(
            matches!(
                answer("https://elsewhere.example/"),
                Err(AnswerError::Unlisted { redirect_uri })
                    if redirect_uri == "https://elsewhere.example/"
            ),
            "exp {exp}"
        );
    }
}

#[test]
fn each_federation_rule_refuses_its_request() {
    let honest = permitting(&honest_metadata(""));
    let signed = header(Some("sig-1"), None);
    let a5 = |rule| (Refused::Rule("A5", rule), Some("invalid_request"));
    // A5: the original identifier is no Entity Identifier (OpenID Federation §1.2).
    for entity in [
        "http://federation-verifier.example.com",
        "https://federation-verifier.example.com?q=1",
        "https://federation-verifier.example.com#f",
        "https:///path",
        "https://rp@federation-verifier.example.com",
    ] {
        assert_eq!(
            failure(
                &VERIFIER_SECRET,
                &signed,
                &format!("openid_federation:{entity}"),
                "",
                &honest
            ),
            a5(FederationRefusal::EntityIdentifier {
                original: entity.to_owned()
            })
        );
    }
    // A5: trust_chain is no non-empty array of strings (OpenID Federation §4.3), in the header or
    // as the parameter.
    for chain in [r#""eyJ""#, "[]", "[1]"] {
        assert_eq!(
            failure(
                &VERIFIER_SECRET,
                &header(Some("sig-1"), Some(chain)),
                CLIENT_ID,
                "",
                &honest
            ),
            a5(FederationRefusal::TrustChain)
        );
        assert_eq!(
            failure(
                &VERIFIER_SECRET,
                &signed,
                CLIENT_ID,
                &format!(r#","trust_chain":{chain}"#),
                &honest
            ),
            a5(FederationRefusal::TrustChain)
        );
    }
    // A5: the header's trust_chain and the parameter differ.
    assert_eq!(
        failure(
            &VERIFIER_SECRET,
            &header(Some("sig-1"), Some(CHAIN)),
            CLIENT_ID,
            r#","trust_chain":["eyJhbGciOiJFUzI1NiJ9.e30.b3RoZXI"]"#,
            &honest
        ),
        a5(FederationRefusal::TrustChainDiffers)
    );
    // A5: an empty kid names no key.
    assert_eq!(
        failure(
            &VERIFIER_SECRET,
            &header(Some(""), None),
            CLIENT_ID,
            "",
            &honest
        ),
        a5(FederationRefusal::Kid)
    );
    // A5: OpenID Federation 1.0 §12.1.1.1's claims: no `sub`, a `jti` string, an `exp`.
    let without = |claim: &str| {
        let claims = FEDERATED.replace(claim, "");
        signed_data(
            &VERIFIER_SECRET,
            &signed,
            &payload(CLIENT_ID, &request_encryption(), &claims, ""),
        )
    };
    for (data, rule) in [
        (
            data(
                &VERIFIER_SECRET,
                &signed,
                CLIENT_ID,
                &request_encryption(),
                r#","sub":"https://federation-verifier.example.com""#,
            ),
            FederationRefusal::Sub,
        ),
        (without(r#","jti":"request-1""#), FederationRefusal::Jti),
        (without(r#","exp":1785003600"#), FederationRefusal::Exp),
    ] {
        assert_eq!(refusal_of(&data, &honest), a5(rule));
    }
    // A6: the metadata the trust decision states. The Verifier signs each request. The KeyUse
    // request is signed by the encryption key it names.
    let enc = P256Scalar::new([5; 32]).expect("a scalar");
    let private = jwk(&VERIFIER_SECRET, "sig-1", "sig").replacen('{', r#"{"d":"AA","#, 1);
    let absent = || FederationRefusal::MetadataAbsent {
        entity: ENTITY.to_owned(),
        entity_type: "openid_credential_verifier".to_owned(),
    };
    let resolving = |trust_metadata: Option<String>| service(trust_metadata, TestTrust::default());
    let rule = |rule| Refused::Rule("A6", rule);
    let cases = [
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(None),
            rule(absent()),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(format!(
                r#"{{"metadata":{{"openid_relying_party":{}}}}}"#,
                honest_metadata("")
            ))),
            rule(absent()),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved(r#""none""#))),
            Refused::Metadata(MetadataError::NotObject),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved(&honest_metadata(
                r#","vp_formats_supported":[]"#,
            )))),
            Refused::Metadata(MetadataError::VpFormats),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved(r#"{"jwks":[]}"#))),
            Refused::Metadata(MetadataError::Jwks),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved("{}"))),
            rule(FederationRefusal::JwksAbsent {
                entity: ENTITY.to_owned(),
            }),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved(
                r#"{"jwks_uri":"https://federation-verifier.example.com/jwks"}"#,
            ))),
            rule(FederationRefusal::JwksUri),
        ),
        (
            &VERIFIER_SECRET,
            signed.clone(),
            resolving(Some(resolved(
                r#"{"signed_jwks_uri":"https://federation-verifier.example.com/jwks.jwt"}"#,
            ))),
            rule(FederationRefusal::SignedJwksUri),
        ),
        (
            &VERIFIER_SECRET,
            header(Some("sig-2"), None),
            resolving(Some(resolved(&honest_metadata("")))),
            rule(FederationRefusal::Key {
                kid: Some("sig-2".to_owned()),
            }),
        ),
        (
            &VERIFIER_SECRET,
            header(None, None),
            resolving(Some(resolved(&metadata(
                &[
                    jwk(&VERIFIER_SECRET, "sig-1", "sig"),
                    jwk(&enc, "sig-2", "sig"),
                ],
                "",
            )))),
            rule(FederationRefusal::Key { kid: None }),
        ),
        (
            &enc,
            header(Some("enc-1"), None),
            resolving(Some(resolved(&honest_metadata("")))),
            rule(FederationRefusal::KeyUse {
                kid: "enc-1".to_owned(),
            }),
        ),
    ];
    for (key, header, decide, refused) in cases {
        assert_eq!(
            failure(key, &header, CLIENT_ID, "", &decide),
            (refused, Some("invalid_request"))
        );
    }
    // A6: the core refuses a stated key that is no public JWK.
    assert_eq!(
        failure(
            &VERIFIER_SECRET,
            &signed,
            CLIENT_ID,
            "",
            &permitting(&metadata(&[private], ""))
        ),
        (
            Refused::Key(NotPublicJwk::Private {
                member: "d".to_owned()
            }),
            Some("invalid_request")
        )
    );
    // A6: a Deny on the trust evaluation after the resolution's Permit. A resolution's Permit
    // grants nothing (AuthZEN Trust Registry Profile), so the Verifier's trust decides.
    let denied_trust = service(
        Some(resolved(&honest_metadata(""))),
        TestTrust {
            verdict: Verdict::Deny,
            ..TestTrust::default()
        },
    );
    assert_eq!(
        failure(&VERIFIER_SECRET, &signed, CLIENT_ID, "", &denied_trust),
        (Refused::Untrusted, Some("invalid_request"))
    );
}
