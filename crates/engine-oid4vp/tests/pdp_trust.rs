//! X2: `PdpTrust` puts the core path's trust questions to the engine's `Pdp` port, under the
//! deployment's registration policy. The oracle is `main`'s engine on the same input:
//! - the Verifier's evaluation reaches the port as `main` asks it: the Client Identifier as
//!   `subject`, `credential-verifier` as the role (`main`
//!   `crates/engine-core/src/oid4vp/trust.rs:582-659`);
//! - a request without a registration certificate gives the finding `unregistered` (issue #194);
//! - under `notify` the flow proceeds and the finding reaches the End-User's consent;
//! - under `enforce` the Verifier hears `access_denied`, after the End-User acts (§15.4.1).

mod common;

use std::sync::Arc;

use common::{
    context_with, flow, leaf, link, ok, payload, pid, pid_query, start, verifier_key, wallet, Acts,
    Http, Legacy, Log, Recording, Sink, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_oid4vp::PdpTrust;
use engine_ports::RegistrationPolicyMode;
use serde_json::{json, Value};
use siros_testkit::jose::{compact_jws, VERIFIER_SECRET};
use siros_testkit::x509::{header, x5c};

/// What a flow left: the completion, the log, `main`'s starts, the consent screens and the port's
/// evaluations.
struct Ran {
    completion: Value,
    log: Vec<String>,
    legacy: usize,
    consents: Vec<Value>,
    subjects: Vec<(String, Option<String>)>,
}

/// F5's request by URI under `policy`, signed with the Verifier's leaf in `x5c` and carrying no
/// registration certificate.
async fn run(policy: RegistrationPolicyMode, acts: Acts) -> Ran {
    let log = Arc::new(Log::default());
    let object = compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf()).expect("the chain")),
        &payload(SAN, "direct_post.jwt", &verifier_key(), &pid_query(), ""),
    )
    .expect("signs");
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
    let pdp = Arc::new(Recording::default());
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context_with(
        Arc::clone(&host),
        http,
        Arc::clone(&sink),
        Arc::clone(&pdp) as Arc<dyn engine_ports::Pdp>,
        policy,
    );
    flow(Arc::new(PdpTrust), Arc::clone(&legacy))
        .start_flow(&ctx, &start(json!(link(SAN))))
        .await
        .expect("the flow ends");
    let subjects = pdp
        .asked
        .lock()
        .expect("asked")
        .iter()
        .map(|request| (request.subject.clone(), request.resource_type.clone()))
        .collect();
    let consents = host.consents.lock().expect("consents").clone();
    let legacy = *legacy.starts.lock().expect("starts");
    Ran {
        completion: sink.completion().unwrap_or(Value::Null),
        log: log.lines(),
        legacy,
        consents,
        subjects,
    }
}

#[tokio::test]
async fn the_pdp_port_decides_the_core_paths_verifier_under_the_registration_policy() {
    let notify = run(RegistrationPolicyMode::Notify, Acts::Return).await;
    assert_eq!(notify.legacy, 0, "the core path: {:?}", notify.log);
    assert_eq!(
        notify.subjects,
        [(SAN.to_owned(), Some("credential-verifier".to_owned()))],
        "main's evaluation of the Verifier"
    );
    assert_eq!(
        notify.completion["presented"],
        json!(true),
        "notify proceeds"
    );
    let [consent] = notify.consents.as_slice() else {
        panic!("one consent ask, got {:?}", notify.consents)
    };
    assert!(
        consent.to_string().contains("unregistered"),
        "notify: the finding reaches the consent: {consent}"
    );

    let enforce = run(RegistrationPolicyMode::Enforce, Acts::Return).await;
    assert_eq!(enforce.legacy, 0, "the core path: {:?}", enforce.log);
    assert_eq!(
        enforce.completion["reason"],
        json!("access_denied"),
        "enforce: {:?}",
        enforce.completion
    );
    assert!(
        enforce.consents.is_empty(),
        "enforce refuses before consent"
    );
    let act = enforce
        .log
        .iter()
        .position(|line| line.starts_with("ask act"))
        .expect("the act");
    let posts: Vec<usize> = enforce
        .log
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("http POST"))
        .map(|(at, _)| at)
        .collect();
    assert_eq!(posts.len(), 1, "one error: {:?}", enforce.log);
    assert!(act < posts[0], "§15.9.2: the error leaves after the act");
}

/// Catches #332's defect class on `main`'s path: a key that no signature proves reaching the PDP.
/// RFC 9101 §6.2 binds a Request Object to its Verifier by its signature alone, so an unsigned
/// request's `client_metadata.jwks` is anyone's. The PDP judges the identifier alone.
#[tokio::test]
async fn mains_path_sends_the_pdp_no_key_of_an_unsigned_request() {
    let log = Arc::new(Log::default());
    let http = Arc::new(Http::new(Arc::clone(&log), Vec::new()));
    let host = Arc::new(WalletHost::legacy(
        Arc::clone(&log),
        "1985-05-05",
        Acts::Dismiss,
    ));
    let pdp = Arc::new(Recording::default());
    let ctx = context_with(
        host,
        http,
        Arc::new(Sink::default()),
        Arc::clone(&pdp) as Arc<dyn engine_ports::Pdp>,
        RegistrationPolicyMode::Notify,
    );
    let params = json!({
        "client_id": "https://verifier.example",
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "response_uri": "https://verifier.example/response",
        "nonce": "n-1",
        "client_metadata": {"jwks": {"keys": [verifier_key()]}},
        "dcql_query": pid_query(),
    });
    engine_oid4vp::Oid4vpFlow::new(None)
        .start_flow(&ctx, &start(params))
        .await
        .expect("the flow ends");
    let asked = pdp.asked.lock().expect("asked").clone();
    let [evaluation] = asked.as_slice() else {
        panic!("one evaluation: {asked:?}")
    };
    assert_eq!(evaluation.subject, "https://verifier.example");
    assert!(
        evaluation.key_material.is_empty(),
        "{}",
        String::from_utf8_lossy(&evaluation.key_material)
    );
}
