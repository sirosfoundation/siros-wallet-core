//! One honest path of plain `direct_post` by URI (OpenID4VP 1.0 §8.2): the form POSTed to the
//! bound `response_uri` holds `vp_token` and `state` alone. The presentation binds the full Client
//! Identifier and the request's `nonce` (§14.1, B.3.6). A build that registers the core's
//! `direct_post`, which carries errors alone, refuses the same request with C5 (reading 24).

use serde_json::{Value, json};
use siros_direct_post::DirectPost;
use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::authenticate::Authenticated;
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::matching::Accepted;
use siros_openid4vp::plugins::{Registry, RegistryBuilder};
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::routing::VpToken;
use siros_openid4vp::uri::{Fetch, FetchAnswer};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures::{self, Held, REQUEST_OBJECT_HEADER};
use siros_testkit::jose::{VERIFIER_SECRET, compact_jws};
use siros_testkit::render::Language;
use siros_testkit::{Published, TestFormat, TestHost, TestPrefix};

const CLIENT_ID: &str = "test:verifier";
const LINK: &str = "openid4vp://?client_id=test%3Averifier&request_uri=https%3A%2F%2Fverifier.example%2Frequest%2F1";
const RESPONSE_URI: &str = "https://verifier.example/post";
/// §5.2's examples.
const NONCE: &str = "n-0S6_WzA2Mj";
const STATE: &str = "eyJhb-6-sVA";

/// The Request Object: the test Verifier's, `direct_post` to its Response URI, one `test` query.
fn request_object() -> String {
    let payload = format!(
        r#"{{"client_id":"{CLIENT_ID}","response_type":"vp_token","response_mode":"direct_post","response_uri":"{RESPONSE_URI}","nonce":"{NONCE}","state":"{STATE}","dcql_query":{{"credentials":[{{"id":"q","format":"test"}}]}}}}"#
    );
    compact_jws(&VERIFIER_SECRET, REQUEST_OBJECT_HEADER, &payload).expect("signs")
}

/// `vp_token`, the test format and the test Verifier's prefix, with the `direct_post` that
/// `modes` registers.
fn registry(modes: impl FnOnce(&mut RegistryBuilder<TestHost>)) -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    builder.response_type(VpToken);
    modes(&mut builder);
    builder.format(TestFormat::new().expect("the test format"));
    builder.client_prefix(TestPrefix::Request);
    builder.build().expect("a registry")
}

fn english() -> &'static Context<'static> {
    Language::English.shared().expect("the test app")
}

/// The request fetched from `LINK`, its envelope authenticated by the trust service double, and
/// what `read` takes of it.
fn authenticated<T>(
    registry: &Registry<TestHost>,
    read: impl FnOnce(&Authenticated<'_>) -> T,
) -> T {
    let host = TestHost::default();
    let object = request_object();
    let received = Fetch::of(LINK, registry, &host)
        .expect("a fetch")
        .resume(FetchAnswer::Body(&object), registry, &host)
        .expect("the Request Object reads");
    let envelope = Envelope::parse(&received, registry).expect("an envelope");
    let authenticated =
        fixtures::authenticate(&envelope, registry, english(), &host).expect("authenticated");
    read(&authenticated)
}

#[test]
fn a_request_by_uri_posts_its_answer_in_the_clear() {
    let registry = registry(|builder| {
        builder.mode(DirectPost);
        builder.error_mode(DirectPost);
    });
    let host = TestHost::default();
    let held = Held::answering("c", &["q"], &[]);
    let wallet = Wallet::new(vec![held.credential().expect("a credential")]).expect("a wallet");
    let env = fixtures::env(&["en"], Vec::new()).expect("the wallet's configuration");
    let delivery = authenticated(&registry, |authenticated| {
        let request = Request::authenticated(authenticated).expect("the request");
        let ids = fixtures::first_selection(&request, &wallet, &registry, &env, english())
            .expect("a selection");
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        Prepared::prepare(
            authenticated,
            &ids,
            &wallet,
            &registry,
            &env,
            english(),
            &host,
        )
        .and_then(|prepared| {
            prepared.respond(|resource| Published::default().answer(resource), &host)
        })
        .and_then(|signing| signing.sign(|ask| siros_testkit::TestHaip.sign(ask), &host))
        .map(|built| built.delivery().clone())
        .unwrap_or_else(|outcome| panic!("phase 2: {outcome}"))
    });
    // §8.2: an HTTP POST of the form to the response_uri.
    let Delivery::Post { endpoint, body, .. } = delivery else {
        panic!("§8.2: a POST, got {delivery:?}")
    };
    assert_eq!(endpoint.as_str(), RESPONSE_URI);
    assert!(body.media_type().is_form(), "{}", body.media_type());
    let form: Vec<(String, String)> = serde_urlencoded::from_bytes(body.bytes()).expect("a form");
    let names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["vp_token", "state"]);
    let [(_, vp_token), (_, state)] = form.as_slice() else {
        panic!("two members: {form:?}")
    };
    assert_eq!(state, STATE, "§8.2: state as the request sent it");
    let vp_token: Value = serde_json::from_str(vp_token).expect("§8.1: a JSON-encoded object");
    let proof = &vp_token["q"][0]["proof"];
    assert_eq!(
        proof["aud"],
        json!(CLIENT_ID),
        "B.3.6: the full Client Identifier"
    );
    assert_eq!(proof["nonce"], json!(NONCE), "§14.1: the request's nonce");
}

#[test]
fn the_cores_direct_post_refuses_the_same_request_with_c5() {
    let registry = registry(|builder| builder.error_mode(siros_openid4vp::modes::DirectPost));
    let rules = authenticated(&registry, |authenticated| {
        let refused = match Request::authenticated(authenticated) {
            Err(refused) => refused,
            Ok(request) => match Accepted::new(&request, &registry) {
                Err(refused) => refused,
                Ok(_) => panic!("C5 refuses a mode that carries errors alone"),
            },
        };
        refused
            .into_refusals()
            .into_iter()
            .map(|refusal| refusal.id())
            .collect::<Vec<_>>()
    });
    assert_eq!(rules, ["err.openid4vp.routing.c5_uri"]);
}
