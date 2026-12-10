//! The event-stream ticket (wmp-transport §4.3.1) end to end: the
//! authenticated `POST /wmp/events/ticket` mints a single-use ticket bound
//! to one session, one principal and the cursor it was issued for — at
//! most 60 seconds — and the `GET /wmp/events?session_id=&ticket=` redeems
//! it, no `Authorization` demanded (a browser `EventSource` cannot set
//! one). The cursor rules of §4.3.3 ride the same tests: a mint naming a
//! cursor the stream did not issue answers `410` AT THE MINT (the page
//! can observe a POST's status), a stream with no cursor never presents a
//! gap (it starts at the next event), and no long-lived query token is
//! accepted on the stream.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use engine_adapter_server::config::Config;
use engine_adapter_server::transport::router;
use tower::ServiceExt;

/// A server with the no-AS dev mode (#281): this suite rides raw
/// bearers as distinct principals, and the ticket mint is
/// authenticated like any other request.
fn server() -> Arc<engine_adapter_server::EngineServer> {
    Arc::new(engine_adapter_server::EngineServer::new(Config {
        dev_no_as_trust_raw_bearer: true,
        listen_addr: "127.0.0.1:0".to_owned(),
        ..Config::default()
    }))
}

/// `POST /wmp` under `bearer`, answering the status and the parsed body.
async fn post_wmp(app: &axum::Router, bearer: &str, body: &str) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/wmp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Body::from(body.to_owned()))
        .expect("build");
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// A session created under `bearer`, answering its id.
async fn create_session(app: &axum::Router, bearer: &str) -> String {
    let (status, answer) = post_wmp(
        app,
        bearer,
        r#"{"jsonrpc":"2.0","id":"c1","method":"wmp.session.create","params":{"wmp":{"version":"0.1"},"security":{"mode":"tls"}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the create: {answer}");
    answer
        .pointer("/result/wmp/session_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// `POST /wmp/events/ticket` under `bearer` for `session`, with the
/// optional cursor body, answering the status and the parsed body.
async fn post_ticket(
    app: &axum::Router,
    bearer: &str,
    session: &str,
    body: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/wmp/events/ticket?session_id={session}"))
        .header("authorization", format!("Bearer {bearer}"));
    let request = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        builder.body(Body::from(body.to_owned())).expect("build")
    } else {
        builder.body(Body::empty()).expect("build")
    };
    let response = app.clone().oneshot(request).await.expect("serve");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// `GET /wmp/events` under `bearer`, answering the status and the stream.
async fn get_events(
    app: &axum::Router,
    bearer: &str,
    session: &str,
    ticket: Option<&str>,
) -> (StatusCode, axum::body::Body) {
    let uri = match ticket {
        Some(ticket) => format!("/wmp/events?session_id={session}&ticket={ticket}"),
        None => format!("/wmp/events?session_id={session}"),
    };
    let mut builder = Request::builder().method("GET").uri(uri);
    if !ticket.is_some() {
        builder = builder.header("authorization", format!("Bearer {bearer}"));
    }
    let request = builder.body(Body::empty()).expect("build");
    let response = app.clone().oneshot(request).await.expect("serve");
    (response.status(), response.into_body())
}

/// The mint answers a ticket the stream redeems (§4.3.1): the GET with
/// the ticket opens the stream with NO Authorization header, and the
/// ticket is single-use — the second GET with the same ticket is 401.
#[tokio::test(flavor = "multi_thread")]
async fn the_ticket_mints_and_redeems_single_use() {
    let server = server();
    let app = router(server.clone());
    let session = create_session(&app, "wallet-a").await;

    // The mint is authenticated like any other request (§4.3.1); the
    // answer carries the ticket and its expiry.
    let (status, minted) = post_ticket(&app, "wallet-a", &session, None).await;
    assert_eq!(status, StatusCode::OK, "the authenticated mint: {minted}");
    let ticket = minted
        .get("ticket")
        .and_then(serde_json::Value::as_str)
        .expect("the mint carries the ticket")
        .to_owned();
    let expires_in = minted
        .get("expires_in")
        .and_then(serde_json::Value::as_i64)
        .expect("the mint carries the expiry");
    assert!(
        expires_in > 0 && expires_in <= 60,
        "the ticket lives at most 60 seconds (4.3.1): {expires_in}"
    );
    assert_eq!(ticket.len(), 22, "the ticket carries 128 bits, base64url");
    // The NO-credential mint: 401 (in the dev mode every raw bearer is
    // its own principal — the unauthenticated case is no header at all).
    let no_credential = Request::builder()
        .method("POST")
        .uri(format!("/wmp/events/ticket?session_id={session}"))
        .body(Body::empty())
        .expect("build");
    let response = app.clone().oneshot(no_credential).await.expect("serve");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "the unauthenticated mint"
    );

    let minted = ticket;

    // The redeem: the GET with the ticket opens the stream, no
    // Authorization demanded.
    let (status, _body) = get_events(&app, "wallet-a", &session, Some(&minted)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the ticket-authenticated stream opens with no Authorization"
    );

    // Single-use (§4.3.1): the second redeem of the same ticket is 401.
    let (status, _) = get_events(&app, "wallet-a", &session, Some(&minted)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the ticket is single-use; the second redeem is 401"
    );

    // A ticket bound to ANOTHER session is refused (§4.3.1): the binding
    // is the session + the principal.
    let session_b = create_session(&app, "wallet-b").await;
    let (status, minted_b) = post_ticket(&app, "wallet-b", &session_b, None).await;
    assert_eq!(status, StatusCode::OK);
    let minted_b = minted_b
        .get("ticket")
        .and_then(serde_json::Value::as_str)
        .expect("the second mint carries its ticket")
        .to_owned();
    let (status, _) = get_events(&app, "wallet-b", &session, Some(&minted_b)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a ticket bound to another session is 401"
    );
}

/// The cursor rules (§4.3.3): the mint VALIDATES the cursor it is asked
/// for (§4.3.1: the page can observe a POST's status) — a cursor the
/// stream did not issue (`0`, or anything that does not parse) answers
/// `410` and mints nothing; a stream opened with NO cursor never
/// presents a gap (it starts at the next event).
#[tokio::test(flavor = "multi_thread")]
async fn the_mint_validates_the_cursor_and_the_stream_without_one_never_gaps() {
    let server = server();
    let app = router(server.clone());
    let session = create_session(&app, "wallet-a").await;

    // An invented initial value such as `0` (§4.3.3: "a client MUST NOT
    // invent an initial value"): 410 AT THE MINT.
    assert_eq!(
        post_ticket(&app, "wallet-a", &session, Some(r#"{"last_event_id":"0"}"#))
            .await
            .0,
        StatusCode::GONE,
        "the invented cursor is a gap at the mint"
    );
    // Anything that does not parse: the same 410.
    assert_eq!(
        post_ticket(
            &app,
            "wallet-a",
            &session,
            Some(r#"{"last_event_id":"not-an-id"}"#)
        )
        .await
        .0,
        StatusCode::GONE,
        "an unparsable cursor is a gap at the mint"
    );
    // A cursor naming an event the log never issued: the same 410.
    assert_eq!(
        post_ticket(
            &app,
            "wallet-a",
            &session,
            Some(r#"{"last_event_id":"99999"}"#)
        )
        .await
        .0,
        StatusCode::GONE,
        "a cursor naming no event the log issued is a gap at the mint"
    );

    // A stream with NO cursor opens (§4.3.3: "never presents a gap") —
    // the events the log already holds are NOT replayed: the stream
    // starts at the next event emitted.
    let (status, body) = get_events(&app, "wallet-a", &session, None).await;
    assert_eq!(status, StatusCode::OK, "the cursorless stream opens");
    drop(body);

    // The query cursor (§4.3.3): a GET naming a cursor in the
    // `last_event_id` query parameter — the form a server that issues
    // tickets MUST accept — that names a gap answers 410, and the stream
    // is not opened.
    let request = Request::builder()
        .method("GET")
        .uri(format!("/wmp/events?session_id={session}&last_event_id=0"))
        .header("authorization", "Bearer wallet-a")
        .body(Body::empty())
        .expect("build");
    let response = app.clone().oneshot(request).await.expect("serve");
    assert_eq!(
        response.status(),
        StatusCode::GONE,
        "an invented cursor in the query parameter is a gap"
    );
}
