//! The outbound event log: the id sequence, the redaction, the replay and its
//! gap (wmp-transport.md §4.3), the replayer's count, and the live broadcast.

use std::sync::Arc;

use engine_adapter_server::outbox::{Outbox, OutboxReplayer, OutboxTransport, ReplayError, RETAIN};
use tokio::sync::broadcast::error::TryRecvError;
use wmp_core::sessionservice::MessageReplayer;
use wmp_core::transport::{Transport, TransportError};

fn message(method: &str, session: &str, result: serde_json::Value) -> Vec<u8> {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "wmp": { "session_id": session, "version": "0.1" },
            "result": result,
        }
    })
    .to_string()
    .into_bytes()
}

#[test]
fn write_assigns_per_session_ids_from_one() {
    let outbox = Outbox::new();
    let first = outbox
        .write(&message(
            "wmp.flow.progress",
            "ses-1",
            serde_json::json!({}),
        ))
        .expect("the log writes");
    let second = outbox
        .write(&message(
            "wmp.flow.progress",
            "ses-1",
            serde_json::json!({}),
        ))
        .expect("the log writes");
    let other = outbox
        .write(&message(
            "wmp.flow.progress",
            "ses-2",
            serde_json::json!({}),
        ))
        .expect("the log writes");
    assert_eq!(first.id, 1);
    assert_eq!(second.id, 2);
    assert_eq!(other.id, 1, "each session has its own sequence");
}

#[test]
fn flow_complete_results_lose_the_renewal_relay() {
    let outbox = Outbox::new();
    let event = outbox
        .write(&message(
            "wmp.flow.complete",
            "ses-1",
            serde_json::json!({
                "credential": "jwt",
                "refresh_token": "rt-secret",
                "dpop_jwk": "{\"kty\":\"EC\"}",
                "dpop_key_id": "key-1",
            }),
        ))
        .expect("the log writes");
    let logged: serde_json::Value = serde_json::from_slice(&event.data).expect("the event is JSON");
    let result = logged
        .pointer("/params/result")
        .cloned()
        .unwrap_or_default();
    assert!(result.get("credential").is_some(), "the credential stays");
    for withheld in ["refresh_token", "dpop_jwk", "dpop_key_id"] {
        assert!(result.get(withheld).is_none(), "{withheld} is withheld");
    }
}

#[test]
fn every_event_recursively_loses_oauth_and_pkce_secrets() {
    for method in [
        "wmp.flow.progress",
        "wmp.flow.complete",
        "wmp.flow.action",
        "wmp.flow.error",
    ] {
        let outbox = Outbox::new();
        let event = outbox
            .write(&message(
                method,
                "ses-1",
                serde_json::json!({
                    "grants": {
                        "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                            "pre-authorized_code": "preauth-secret",
                            "tx_code": "transaction-secret"
                        }
                    },
                    "nested": [{"code_verifier": "pkce-secret"}],
                    "authorization_response": {"code": "response-secret", "state": "state"},
                    "refresh_token": "refresh-secret",
                    "dpop_jwk": {"kty": "EC", "d": "private"},
                    "dpop_key_id": "key-id",
                    "error": {"code": -32603, "message": "non-secret code stays"},
                    "credential_configuration_ids": ["pid"]
                }),
            ))
            .expect("the log writes");
        let logged: serde_json::Value =
            serde_json::from_slice(&event.data).expect("the event is JSON");
        let text = serde_json::to_string(&logged).expect("logged JSON serializes");
        for secret in [
            "preauth-secret",
            "transaction-secret",
            "pkce-secret",
            "response-secret",
            "refresh-secret",
            "private",
            "key-id",
        ] {
            assert!(!text.contains(secret), "{method} retained {secret}: {text}");
        }
        assert_eq!(
            logged.pointer("/params/result/error/code"),
            Some(&serde_json::json!(-32603)),
            "redaction does not remove non-OAuth error codes"
        );
        assert_eq!(
            logged.pointer("/params/result/credential_configuration_ids"),
            Some(&serde_json::json!(["pid"])),
            "non-secret progress remains useful"
        );
    }
}

/// Only the verifier's encrypted-response state is needed by the wallet
/// (WMP OpenID4x §7.7). A nested OAuth response keeps its replay protection.
#[test]
fn only_the_encrypted_presentation_ask_retains_its_state() {
    for (action, mode, retained) in [
        ("sign_presentation", "direct_post.jwt", true),
        ("sign_presentation", "direct_post", false),
        ("sign_client_auth", "direct_post.jwt", false),
    ] {
        let start = serde_json::json!({
            "jsonrpc": "2.0", "method": "wmp.flow.start",
            "params": {
                "wmp": { "session_id": "ses-1", "version": "0.1" },
                "flow_type": "sign", "params": {
                    "action": action, "response_mode": mode, "response_encryption": {},
                    "state": "verifier-state", "access_token": "access-secret",
                    "authorization_response": {"state": "oauth-secret", "code": "code-secret"}
                }
            }
        });
        let event = Outbox::new()
            .write(&serde_json::to_vec(&start).unwrap())
            .unwrap();
        let logged: serde_json::Value = serde_json::from_slice(&event.data).unwrap();
        assert_eq!(
            logged
                .pointer("/params/params/state")
                .and_then(serde_json::Value::as_str),
            retained.then_some("verifier-state"),
        );
        assert!(!logged.to_string().contains("-secret"));
    }
}

#[test]
fn replay_returns_the_events_after_the_last_id() {
    let outbox = Outbox::new();
    for _ in 0..3 {
        outbox
            .write(&message(
                "wmp.flow.progress",
                "ses-1",
                serde_json::json!({}),
            ))
            .expect("the log writes");
    }
    let replayed = outbox.replay("ses-1", 1).expect("the gap fills");
    assert_eq!(
        replayed.iter().map(|event| event.id).collect::<Vec<_>>(),
        [2, 3]
    );
    // A client at the newest id has no gap.
    assert!(outbox.replay("ses-1", 3).expect("at the newest").is_empty());
    // A client ahead of every event has none.
    assert!(outbox.replay("ses-1", 9).expect("ahead").is_empty());
    // A fresh session (no log) replays nothing.
    assert!(outbox
        .replay("another-session", 0)
        .expect("a fresh session replays nothing")
        .is_empty());
    // A fresh connect at 0 — the black-holed first stream of issue #72 —
    // replays the WHOLE retained window (the stream that never delivered a
    // byte carries no lastEventId to name what it missed): oldest first,
    // every event the log holds.
    let fresh = outbox
        .replay("ses-1", 0)
        .expect("a fresh connect replays the window");
    assert_eq!(
        fresh.iter().map(|event| event.id).collect::<Vec<_>>(),
        [1, 2, 3],
        "the fresh connect's replay is the whole log, oldest first"
    );
}

#[test]
fn replay_behind_the_retention_window_answers_the_gap() {
    let outbox = Outbox::new();
    // Past the retention window by two: the first two events drop.
    for _ in 0..(RETAIN + 2) {
        outbox
            .write(&message(
                "wmp.flow.progress",
                "ses-1",
                serde_json::json!({}),
            ))
            .expect("the log writes");
    }
    // The window holds events 3..=(RETAIN+2). A client at 1 is behind it.
    assert!(matches!(outbox.replay("ses-1", 1), Err(ReplayError::Gap)));
    // A fresh connect at 0 behind the window answers the SAME gap (issue
    // #72): the whole window cannot be reconstructed — events 1-2 are
    // gone — so the client must resume the session, not be answered live.
    assert!(matches!(outbox.replay("ses-1", 0), Err(ReplayError::Gap)));
    // A client at 2 replays from the window's oldest (3) on.
    let inside = outbox
        .replay("ses-1", 2)
        .expect("the client inside the window replays");
    assert_eq!(inside.len(), RETAIN);
    assert_eq!(
        inside.first().map(|event| event.id),
        Some(3),
        "the replay starts after the last id"
    );
    // No log: a client past 0 is behind a log that never existed.
    assert!(matches!(
        outbox.replay("never-created", 5),
        Err(ReplayError::Gap)
    ));
}

#[test]
fn the_replayer_counts_the_missed_events() {
    let outbox = Outbox::new();
    for _ in 0..4 {
        outbox
            .write(&message(
                "wmp.flow.progress",
                "ses-1",
                serde_json::json!({}),
            ))
            .expect("the log writes");
    }
    let replayer = OutboxReplayer {
        outbox: Arc::new(outbox),
    };
    assert_eq!(MessageReplayer::missed_since(&replayer, "ses-1", "2"), 2);
    assert_eq!(MessageReplayer::missed_since(&replayer, "ses-1", "4"), 0);
    // An unparsable id counts as none missed.
    assert_eq!(MessageReplayer::missed_since(&replayer, "ses-1", "junk"), 0);
}

#[test]
fn the_transport_writes_and_never_reads() {
    let outbox = Arc::new(Outbox::new());
    let transport = OutboxTransport::new(outbox.clone());
    // A message outside any session logs under the empty key.
    let mut receiver = outbox.subscribe("").expect("the log subscribes");
    assert!(transport.write_message(b"{\"x\":1}").is_ok());
    let event = receiver.try_recv().expect("the write logs one event");
    assert_eq!(event.id, 1);
    assert_eq!(
        receiver.try_recv().map(|event| event.id),
        Err(TryRecvError::Empty)
    );
    // The POST route is the inbound path.
    assert_eq!(transport.read_message(), Err(TransportError::Closed));
}

#[tokio::test]
async fn the_live_broadcast_carries_the_write() {
    let outbox = Outbox::new();
    let mut receiver = outbox.subscribe("ses-1").expect("the log subscribes");
    outbox
        .write(&message(
            "wmp.flow.progress",
            "ses-1",
            serde_json::json!({}),
        ))
        .expect("the log writes");
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
        .await
        .expect("the event arrives in time")
        .expect("the channel is live");
    assert_eq!(event.id, 1);
}
