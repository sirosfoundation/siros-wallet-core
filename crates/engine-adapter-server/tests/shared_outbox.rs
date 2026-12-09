//! The shared-outbox contract (issue #65): the invariants the memory log's
//! own tests pin, run through the [`SharedOutbox`] trait. The memory backend
//! runs by default. The Valkey backend runs in one ignored test against the
//! store that `VALKEY_URL` names.
//!
//! The trait's `write` takes the session and the **already-redacted**
//! bytes (the redaction stays the transport's job; a shared store never
//! sees the withheld members), so these tests feed it plain messages.
//!
//! Each property takes a run prefix, so a store that outlives the test
//! starts every session afresh.

use engine_adapter_server::outbox::Outbox;
use engine_adapter_server::shared_outbox::{ReplayFailure, SharedOutbox};

fn write(backend: &dyn SharedOutbox, session: &str, method: &str) -> u64 {
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "wmp": { "session_id": session, "version": "0.1" },
            "result": {},
        }
    });
    backend
        .write(session, message.to_string().as_bytes())
        .expect("the store takes the write")
        .id
}

fn ids_are_per_session_and_start_at_one(outbox: &dyn SharedOutbox, run: &str) {
    let first = format!("{run}-ids-1");
    let second = format!("{run}-ids-2");
    assert_eq!(write(outbox, &first, "wmp.flow.progress"), 1);
    assert_eq!(write(outbox, &first, "wmp.flow.progress"), 2);
    assert_eq!(
        write(outbox, &second, "wmp.flow.progress"),
        1,
        "each session has its own sequence"
    );
}

fn a_fresh_stream_replays_the_whole_window(outbox: &dyn SharedOutbox, run: &str) {
    let session = format!("{run}-fresh");
    write(outbox, &session, "wmp.flow.progress");
    write(outbox, &session, "wmp.flow.progress");
    // No Last-Event-ID (last_id 0): the whole retained window replays
    // (issue #72's rule — the black-holed first stream).
    let replayed = outbox.replay(&session, 0).expect("a fresh stream replays");
    let ids: Vec<u64> = replayed.iter().map(|event| event.id).collect();
    assert_eq!(ids, [1, 2], "the whole window, oldest first");
}

fn a_reconnect_replays_only_its_gap(outbox: &dyn SharedOutbox, run: &str) {
    let session = format!("{run}-gap");
    for _ in 0..3 {
        write(outbox, &session, "wmp.flow.progress");
    }
    let replayed = outbox.replay(&session, 2).expect("the gap replays");
    let ids: Vec<u64> = replayed.iter().map(|event| event.id).collect();
    assert_eq!(ids, [3], "only the event after last_id");
}

fn a_missing_log_answers_the_gap_for_a_past_client_and_empty_for_a_fresh_one(
    outbox: &dyn SharedOutbox,
    run: &str,
) {
    let session = format!("{run}-never-written");
    assert!(
        outbox
            .replay(&session, 0)
            .is_ok_and(|events| events.is_empty()),
        "a fresh client on an unwritten session misses nothing"
    );
    assert!(
        matches!(outbox.replay(&session, 4), Err(ReplayFailure::Gap)),
        "a past client on an unwritten session is behind a log that never existed"
    );
}

fn the_missed_count_counts_the_gap(outbox: &dyn SharedOutbox, run: &str) {
    let session = format!("{run}-count");
    write(outbox, &session, "wmp.flow.progress");
    write(outbox, &session, "wmp.flow.progress");
    let missed = |last_id: &str| {
        outbox
            .missed_since(&session, last_id)
            .expect("the store answers the count")
    };
    assert_eq!(missed("1"), 1, "one missed");
    assert_eq!(missed("2"), 0, "none missed");
    // An unparseable id counts nothing (the parse refuses, the answer 0).
    assert_eq!(missed("0-beyond"), 0, "an unparseable id counts nothing");
}

/// A subscriber receives the session's next write. The Valkey listener
/// subscribes on its own connection, so the property writes until an event
/// arrives, for up to five seconds.
fn a_subscriber_receives_the_live_tail(outbox: &dyn SharedOutbox, run: &str) {
    let session = format!("{run}-live");
    let mut subscriber = outbox.subscribe(&session);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let id = write(outbox, &session, "wmp.flow.progress");
        let wait = std::time::Instant::now() + std::time::Duration::from_millis(250);
        while std::time::Instant::now() < wait {
            match subscriber.try_recv() {
                Ok(event) => {
                    assert!(event.id <= id, "the subscriber receives a written event");
                    return;
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("the live tail broke: {err}"),
            }
        }
    }
    panic!("no written event reached the subscriber");
}

/// Writers that race on one session leave its log in id order, so a replay
/// from any cursor holds every later event. Eight threads write 25 events
/// each.
fn racing_writers_log_their_ids_in_order(outbox: &dyn SharedOutbox, run: &str) {
    let session = format!("{run}-race");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..25 {
                    write(outbox, &session, "wmp.flow.progress");
                }
            });
        }
    });
    let ids: Vec<u64> = outbox
        .replay(&session, 0)
        .expect("the log replays")
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(ids, (1..=200).collect::<Vec<u64>>(), "the log in id order");
}

#[test]
fn the_ids_are_per_session_and_start_at_one() {
    ids_are_per_session_and_start_at_one(&Outbox::new(), "memory");
}

#[test]
fn a_fresh_stream_replays_the_whole_retained_window() {
    a_fresh_stream_replays_the_whole_window(&Outbox::new(), "memory");
}

#[test]
fn a_reconnect_replays_only_the_missed_events() {
    a_reconnect_replays_only_its_gap(&Outbox::new(), "memory");
}

#[test]
fn a_missing_log_answers_by_the_cursor() {
    a_missing_log_answers_the_gap_for_a_past_client_and_empty_for_a_fresh_one(
        &Outbox::new(),
        "memory",
    );
}

#[test]
fn the_missed_count_counts_the_missed_events() {
    the_missed_count_counts_the_gap(&Outbox::new(), "memory");
}

#[test]
fn a_memory_subscriber_receives_the_live_tail() {
    a_subscriber_receives_the_live_tail(&Outbox::new(), "memory");
}

#[test]
fn racing_writers_leave_the_log_in_order() {
    racing_writers_log_their_ids_in_order(&Outbox::new(), "memory");
}

/// The Valkey backend under every property. Its sessions carry this run's
/// process id and start time, so a store that outlives the test stays out
/// of the way.
#[cfg(feature = "valkey")]
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn the_valkey_outbox_keeps_the_contract() {
    let url = std::env::var("VALKEY_URL").expect("VALKEY_URL names the store this test needs");
    let outbox = engine_adapter_server::valkey_outbox::ValkeyOutbox::new(&url)
        .unwrap_or_else(|err| panic!("the store at VALKEY_URL answers: {err}"));
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_nanos();
    let run = format!("valkey-{}-{started}", std::process::id());
    ids_are_per_session_and_start_at_one(&outbox, &run);
    a_fresh_stream_replays_the_whole_window(&outbox, &run);
    a_reconnect_replays_only_its_gap(&outbox, &run);
    a_missing_log_answers_the_gap_for_a_past_client_and_empty_for_a_fresh_one(&outbox, &run);
    the_missed_count_counts_the_gap(&outbox, &run);
    a_subscriber_receives_the_live_tail(&outbox, &run);
    racing_writers_log_their_ids_in_order(&outbox, &run);
}

/// Drops every client connection of the store at `url` but its own, as a
/// store restart does: `CLIENT KILL TYPE normal`, then `TYPE pubsub`. Each
/// must close at least one connection: the writer's, then the listener's.
#[cfg(feature = "valkey")]
fn drop_every_connection(url: &str) {
    use std::io::{BufRead as _, Write as _};
    let authority = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split('/')
        .next()
        .expect("the url names a host");
    let address = authority.rsplit('@').next().expect("the url names a host");
    let mut stream = std::net::TcpStream::connect(address).expect("the store accepts a connection");
    stream
        .write_all(b"CLIENT KILL TYPE normal\r\nCLIENT KILL TYPE pubsub\r\n")
        .expect("the store reads the commands");
    let mut replies = std::io::BufReader::new(stream).lines();
    for kind in ["normal", "pubsub"] {
        let reply = replies
            .next()
            .expect("the store answers")
            .expect("the answer reads");
        let killed: u64 = reply
            .strip_prefix(':')
            .and_then(|count| count.parse().ok())
            .unwrap_or_else(|| panic!("CLIENT KILL TYPE {kind} answered {reply:?}"));
        assert!(killed >= 1, "CLIENT KILL TYPE {kind} closed no connection");
    }
}

/// The outbox serves again after the store drops its connections. Each
/// write after the drop answers within 10 s, and a write that fails is
/// not replayed, so the ids run on without a gap. The listener subscribes
/// again, so the live tail resumes.
#[cfg(feature = "valkey")]
#[test]
#[ignore = "needs the Valkey store that VALKEY_URL names"]
fn the_valkey_outbox_serves_again_after_a_dropped_connection() {
    let url = std::env::var("VALKEY_URL").expect("VALKEY_URL names the store this test needs");
    let outbox = std::sync::Arc::new(
        engine_adapter_server::valkey_outbox::ValkeyOutbox::new(&url)
            .unwrap_or_else(|err| panic!("the store at VALKEY_URL answers: {err}")),
    );
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_nanos();
    let run = format!("valkey-drop-{}-{started}", std::process::id());
    a_subscriber_receives_the_live_tail(&*outbox, &format!("{run}-before"));
    let session = format!("{run}-ids");
    assert_eq!(write(&*outbox, &session, "wmp.flow.progress"), 1);

    drop_every_connection(&url);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let written = loop {
        let (sender, receiver) = std::sync::mpsc::channel();
        let attempt = outbox.clone();
        let attempted = session.clone();
        std::thread::spawn(move || {
            let answer = attempt.write(&attempted, b"{}").map(|event| event.id);
            sender.send(answer).expect("the test waits for the answer");
        });
        match receiver.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Ok(id)) => break id,
            Ok(Err(_)) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(Err(err)) => panic!("no write succeeded after the drop: {err}"),
            Err(_) => panic!("a write after the drop did not answer within 10 s"),
        }
    };
    assert_eq!(written, 2, "a failed write takes no id");
    let replayed: Vec<u64> = outbox
        .replay(&session, 0)
        .expect("the replay answers")
        .iter()
        .map(|event| event.id)
        .collect();
    assert_eq!(replayed, [1, 2], "each write logged once");
    a_subscriber_receives_the_live_tail(&*outbox, &format!("{run}-after"));
}
