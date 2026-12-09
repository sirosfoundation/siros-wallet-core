//! T1: the core path's authentication table through the engine. Each row is a request a forger
//! or a misconfigured Verifier sends, its oracle a specification sentence. Each row asserts the
//! rule that refused it, and that the core path sent the Verifier nothing, asked no consent and
//! built no answer while the End-User dismissed the held error. One row asserts `main`'s answer
//! to a Verifier its registration policy refuses: `access_denied`.

mod common;

use std::borrow::Cow;
use std::sync::Arc;

use common::{
    context, flow, leaf, link, ok, payload, pid, pid_query, start, wallet, Acts, Http, Legacy, Log,
    Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_oid4vp::TrustAnswer;
use serde_json::{json, Value};
use siros_openid4vp::effects::{Decision, Evaluation, Verdict};
use siros_openid4vp::json::Node;
use siros_testkit::jose::{compact_jws, key_jwk, P256Scalar, VERIFIER_SECRET};
use siros_testkit::x509::{header, x5c};
use siros_testkit::TestTrust;

const DID: &str = "did:example:123";
const DID_CLIENT: &str = "decentralized_identifier:did:example:123";
const KID: &str = "did:example:123#key-1";

/// The Verifier's key the request names for its answers (§5.1).
fn answer_key() -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": "1", "alg": "ECDH-ES", "use": "enc",
        "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
}

/// A DID document whose one method, `KID`, holds the Verifier's key, referenced by
/// `relationship` (DID Core §5.3).
fn document(relationship: &str) -> Node<'static> {
    let jwk = key_jwk(&VERIFIER_SECRET)
        .expect("the Verifier's JWK")
        .json_compact()
        .to_string();
    Node::parse(&format!(
        r#"{{"id":"{DID}","verificationMethod":[{{"id":"{KID}","type":"JsonWebKey2020","controller":"{DID}","publicKeyJwk":{jwk}}}],"{relationship}":["{KID}"]}}"#
    ))
    .expect("a document")
    .into_owned()
}

/// The DID's trust service: its resolution as `resolution` answers, its evaluation a permit
/// stating `document` under `trust_metadata`.
fn did_service(resolution: Verdict, document: Node<'static>) -> impl Fn(&Evaluation) -> Decision {
    move |evaluation| match evaluation {
        Evaluation::Resolve { .. } => Decision {
            verdict: resolution,
            context: None,
        },
        Evaluation::Decide { .. } => {
            let mut decision = TestTrust::default().decide(evaluation);
            decision
                .context
                .get_or_insert_default()
                .set(Cow::Borrowed("trust_metadata"), document.clone());
            decision
        }
    }
}

/// What a row's flow left: the completion, the log, the legacy starts.
struct Ran {
    completion: Value,
    log: Vec<String>,
    legacy: usize,
}

/// The flow of a request by URI under `client_id`, its Request Object `object`, the trust service
/// `trust`; the End-User dismisses a held error when `acts` says so.
async fn run(client_id: &str, object: String, trust: Trust, acts: Acts) -> Ran {
    let log = Arc::clone(&trust.log);
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid("1990-01-01")])),
        acts,
    ));
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    flow(Arc::new(trust), Arc::clone(&legacy))
        .start_flow(&ctx, &start(json!(link(client_id))))
        .await
        .expect("the flow ends");
    let legacy = *legacy.starts.lock().expect("starts");
    Ran {
        completion: sink.completion().unwrap_or(Value::Null),
        log: log.lines(),
        legacy,
    }
}

/// The Request Object of an x509_san_dns request, signed by `key` with the Verifier's leaf in
/// `x5c`.
fn x509_object(key: &P256Scalar) -> String {
    let payload = payload(SAN, "direct_post.jwt", &answer_key(), &pid_query(), "");
    compact_jws(key, &header(&x5c(&leaf()).expect("the chain")), &payload).expect("signs")
}

/// The Request Object of a DID request, signed by `key` under `KID`.
fn did_object(key: &P256Scalar) -> String {
    let payload = payload(
        DID_CLIENT,
        "direct_post.jwt",
        &answer_key(),
        &pid_query(),
        "",
    );
    let header = format!(r#"{{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"{KID}"}}"#);
    compact_jws(key, &header, &payload).expect("signs")
}

/// A row's flow refused by `rule`: the End-User dismissed its held error, and no answer, no
/// consent and no signature were asked or sent.
fn assert_refused(ran: &Ran, rule: &str, row: &str) {
    assert_eq!(
        ran.completion["refused"],
        json!(true),
        "{row}: {:?}",
        ran.completion
    );
    assert_eq!(ran.completion["rule"], json!(rule), "{row}");
    assert_eq!(ran.completion["dismissed"], json!(true), "{row}");
    assert!(
        ran.completion["dc_api_response"].is_null(),
        "{row}: no Delivery"
    );
    let sent: Vec<&String> = ran
        .log
        .iter()
        .filter(|line| {
            line.starts_with(&format!("http POST {RESPONSE_URI}"))
                || line.starts_with("ask consent")
                || line.starts_with("ask sign")
        })
        .collect();
    assert!(sent.is_empty(), "{row}: {sent:?}");
    assert_eq!(
        ran.legacy, 0,
        "{row}: no security refusal reaches main's path"
    );
}

#[tokio::test]
async fn the_core_path_authenticates_no_forged_or_misbound_request() {
    let attacker = P256Scalar::new([7; 32]).expect("a scalar");

    // A8 (RFC 9101 §6.2: "MUST validate the signature"): the Verifier's leaf in x5c, the
    // signature by another key.
    let log = Arc::new(Log::default());
    let ran = run(
        SAN,
        x509_object(&attacker),
        Trust::permitting(log),
        Acts::Dismiss,
    )
    .await;
    assert_refused(&ran, "err.openid4vp.authenticate.a8", "A8");

    // #332 (§5.9.3: "MUST be signed with a private key associated with the DID"): the DID's
    // document holds the Verifier's key, and the attacker signs.
    let log = Arc::new(Log::default());
    let trust = Trust::deciding(
        log,
        did_service(Verdict::Permit, document("authentication")),
    );
    let ran = run(DID_CLIENT, did_object(&attacker), trust, Acts::Dismiss).await;
    assert_refused(
        &ran,
        "err.openid4vp.authenticate.a8",
        "#332, the attacker's signature",
    );

    // #332: the DID's resolution fails, and no key binds.
    let log = Arc::new(Log::default());
    let trust = Trust::deciding(log, did_service(Verdict::Deny, document("authentication")));
    let ran = run(
        DID_CLIENT,
        did_object(&VERIFIER_SECRET),
        trust,
        Acts::Dismiss,
    )
    .await;
    assert_refused(
        &ran,
        "err.openid4vp.authenticate.a6",
        "#332, the resolution failing",
    );

    // #335 (DID Core §5.3): the method `kid` names sits under keyAgreement alone.
    let log = Arc::new(Log::default());
    let trust = Trust::deciding(log, did_service(Verdict::Permit, document("keyAgreement")));
    let ran = run(
        DID_CLIENT,
        did_object(&VERIFIER_SECRET),
        trust,
        Acts::Dismiss,
    )
    .await;
    assert_refused(
        &ran,
        "err.openid4vp.authenticate.a6_rule",
        "#335, a keyAgreement key",
    );

    // #334: the core path registers no verifier_attestation prefix (A2). The request restarts on
    // main's path, which judges it, before the core sends or asks anything.
    let log = Arc::new(Log::default());
    let client_id = "verifier_attestation:client.example.org";
    let object = compact_jws(
        &attacker,
        r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","jwt":"e30.e30.e30"}"#,
        &payload(
            client_id,
            "direct_post.jwt",
            &answer_key(),
            &pid_query(),
            "",
        ),
    )
    .expect("signs");
    let ran = run(client_id, object, Trust::permitting(log), Acts::Dismiss).await;
    assert_eq!(ran.legacy, 1, "#334: A2 restarts on main's path");
    assert!(
        !ran.log.iter().any(|line| line.starts_with("http POST")
            || (line.starts_with("ask") && line != "ask wallet")),
        "#334: {:?}",
        ran.log
    );
}

#[tokio::test]
async fn a_verifier_the_registration_policy_refuses_is_answered_access_denied() {
    // `main`'s engine (issue #194): under `enforce` the Verifier hears `access_denied`, as from a
    // decline (§15.4.1), after the End-User acts.
    let log = Arc::new(Log::default());
    let trust = Trust {
        log: Arc::clone(&log),
        decide: Box::new(|_| TrustAnswer {
            decision: Decision {
                verdict: Verdict::Deny,
                context: None,
            },
            refused: true,
        }),
    };
    let ran = run(SAN, x509_object(&VERIFIER_SECRET), trust, Acts::Return).await;
    assert_eq!(
        ran.completion["reason"],
        json!("access_denied"),
        "{:?}",
        ran.completion
    );
    assert_eq!(
        ran.completion["rule"],
        json!("err.openid4vp.authenticate.a6")
    );
    let posts: Vec<&String> = ran
        .log
        .iter()
        .filter(|line| line.starts_with("http POST"))
        .collect();
    assert_eq!(posts.len(), 1, "one error, after the act: {:?}", ran.log);
    let act = ran
        .log
        .iter()
        .position(|line| line.starts_with("ask act"))
        .expect("the act");
    let post = ran
        .log
        .iter()
        .position(|line| line.starts_with("http POST"))
        .expect("the POST");
    assert!(act < post, "§15.9.2: the error leaves after the act");
    assert!(!ran.log.iter().any(|line| line.starts_with("ask consent")));
}
