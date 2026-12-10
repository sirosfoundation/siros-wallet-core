//! nym_auth's non-disclosure rule on `main`'s path. The oracle is the nym_auth rulebook,
//! "Non-disclosure": "A query that asks for either is invalid", and "A Credential Query of
//! another format, with or without claims, matches no such credential". A host on `main`'s path
//! matches the query itself, so the engine applies the rule around its asks.

mod common;

use std::sync::Arc;

use common::{
    context, link, ok, payload, signed_object, start, verifier_key, Acts, Http, Log, Sink, Trust,
    WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_oid4vp::Oid4vpFlow;
use serde_json::{json, Value};

#[tokio::test]
async fn mains_path_discloses_no_bsc_or_psc_and_matches_no_nym_auth_attestation() {
    let pid = json!({"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]},
        "claims": [{"path": ["birthdate"], "values": ["1990-01-01"]}]});
    let psc = json!({"id": "mdoc", "format": "mso_mdoc",
        "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
        "claims": [{"path": ["eu.nym_auth.v1", "psc"]}]});
    let attestation = json!({"id": "nym", "format": "mso_mdoc",
        "meta": {"doctype_value": "eu.europa.ec.eudi.nym_auth.1"}});
    // (row, the queries, the error the Verifier hears, the asks)
    let rows: [(&str, Vec<Value>, &str, &[&str]); 2] = [
        (
            "a query for psc is invalid",
            vec![pid.clone(), psc],
            "invalid_request",
            &["ask act invalid_request"],
        ),
        (
            "a query for the attestation's docType matches nothing",
            vec![pid, attestation],
            "access_denied",
            &["match", "ask act access_denied"],
        ),
    ];
    for (row, queries, error, asks) in rows {
        let log = Arc::new(Log::default());
        let object = signed_object(&payload(
            SAN,
            "direct_post",
            &verifier_key(),
            &json!({"credentials": queries}),
            "",
        ));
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
        let host = Arc::new(WalletHost::legacy(
            Arc::clone(&log),
            "1990-01-01",
            Acts::Return,
        ));
        let ctx = context(host, Arc::clone(&http), Arc::new(Sink::default()));
        Oid4vpFlow::new(Some(Arc::new(Trust::permitting(Arc::clone(&log)))))
            .start_flow(&ctx, &start(json!(link(SAN))))
            .await
            .unwrap_or_else(|e| panic!("{row}: {e:?}"));
        let seen: Vec<String> = log
            .lines()
            .into_iter()
            .filter(|line| (line.starts_with("ask ") && line != "ask wallet") || line == "match")
            .collect();
        assert_eq!(seen, asks, "{row}");
        let posted = http.posted();
        let [form] = posted.as_slice() else {
            panic!("{row}: one reply, got {posted:?}")
        };
        assert!(
            form.contains(&("error".to_owned(), error.to_owned())),
            "{row}: {form:?}"
        );
    }
}
