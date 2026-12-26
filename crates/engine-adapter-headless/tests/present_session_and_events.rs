// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The admin API's present path, wired the way the acceptance round drives
//! it: the internal engine session carries the negotiated `flows` (WMP
//! core §10.3 — a start naming no session has nothing negotiated and fails
//! closed with `-31005`), and the flow's events land in the engine's
//! outbox under that session, retrievable per flow through the events route
//! (the retrieval leg OpenID4VP §14.2's `response_code` rides — the
//! payload's construction is engine-core's tested guarantee, the outbox's
//! replay the server's; this file guards the holder's wiring between
//! them).

mod support;

use engine_ports::{
    FetchPurpose, HttpClient, HttpError, HttpRequest, HttpResponse, RedirectPolicy,
};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::mpsc;

struct RefusingClient(mpsc::UnboundedSender<HttpRequest>);

#[async_trait::async_trait]
impl HttpClient for RefusingClient {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.0.send(request).expect("record the request");
        Err(HttpError::Refused)
    }
}

#[tokio::test]
async fn the_present_passes_the_capability_gate_and_its_events_replay() {
    let (tx, mut calls) = mpsc::unbounded_channel();
    let config = support::holder_config("", "").with_http(Arc::new(RefusingClient(tx)));
    let base = support::serve_configured(config).await;
    let client = reqwest::Client::new();

    // RFC 9101 §5.2. The same request arrives as a link or its decoded
    // parameters. The configured HTTP client refuses the request after
    // the start has passed WMP Core §10.3's capability gate.
    for request in [
        serde_json::json!({
            "client_id": "x509_san_dns:client.example.org",
            "request_uri": "https://client.example.org/request"
        }),
        serde_json::json!({
            "request_uri": "openid4vp://?client_id=x509_san_dns%3Aclient.example.org&request_uri=https%3A%2F%2Fclient.example.org%2Frequest"
        }),
    ] {
        let started: Value = client
            .post(format!("{base}/present"))
            .bearer_auth(support::admin_token("present"))
            .json(&request)
            .send()
            .await
            .expect("the present answers")
            .error_for_status()
            .expect("the flow starts")
            .json()
            .await
            .expect("the start");
        let fetch = calls
            .try_recv()
            .expect("request reached the configured client");
        assert_eq!(fetch.purpose, FetchPurpose::RequestObject);
        assert_eq!(fetch.url, "https://client.example.org/request");
        assert_eq!(fetch.redirects, RedirectPolicy::None);
        assert!(calls.is_empty());
        let flow_id = started["flow_id"].as_str().expect("flow id");
        assert!(flow_id.starts_with("headless-"));
        // The internal session exists (the store answered the create) and
        // /status surfaces it.
        let status: Value = client
            .get(format!("{base}/status"))
            .bearer_auth(support::admin_token("read"))
            .send()
            .await
            .expect("the status answers")
            .json()
            .await
            .expect("the status is JSON");
        let session_id = status["session_id"].as_str().unwrap_or_default().to_owned();
        assert!(
            !session_id.is_empty(),
            "the present created the internal engine session: {status}"
        );

        // The flow's events replay through the events route: the fetch
        // refusal came AFTER the `parsing_request` progress, so the outbox
        // holds at least that step for this flow under this session.
        let events: Value = client
            .get(format!("{base}/flows/{flow_id}/events"))
            .bearer_auth(support::admin_token("read"))
            .send()
            .await
            .expect("the events route answers")
            .json()
            .await
            .expect("the events are JSON");
        assert_eq!(
            events["session_id"].as_str().unwrap_or_default(),
            session_id,
            "the events replay under the internal session: {events}"
        );
        let list = events["events"].as_array().cloned().unwrap_or_default();
        assert!(
            list.iter()
                .any(|event| { event["params"]["step"] == "parsing_request" }),
            "the flow's parsing_request progress is retrievable: {events}"
        );
        assert!(
            list.iter()
                .any(|e| e["method"] == "wmp.flow.complete"
                    && e["params"]["result"]["refused"] == true),
            "local refusal in the outbox: {events}"
        );
    }
}
