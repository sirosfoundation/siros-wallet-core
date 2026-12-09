//! The shared-outbox contract (issue #65): the same invariants the memory
//! log's own tests pin, run THROUGH the [`SharedOutbox`] trait against
//! every backend the deployment can pick — the in-memory default always,
//! the Valkey backend when `VALKEY_URL` names a live store.
//!
//! The trait's `write` takes the session and the **already-redacted**
//! bytes (the redaction stays the transport's job; a shared store never
//! sees the withheld members), so these tests feed it plain messages.

use engine_adapter_server::shared_outbox::SharedOutbox;

/// The backends under test: the memory log always; Valkey when its URL is
/// set (the conformance pattern of external-store suites on demand).
fn backends() -> Vec<(&'static str, std::sync::Arc<dyn SharedOutbox>)> {
    let memory: std::sync::Arc<dyn SharedOutbox> =
        std::sync::Arc::new(engine_adapter_server::outbox::Outbox::new());
    let mut out = vec![("memory", memory)];
    // Valkey when its URL is set AND the feature is on (the gate: a build
    // without `valkey` skips the store — the conformance pattern of
    // external-store suites on demand).
    #[cfg(feature = "valkey")]
    if let Ok(url) = std::env::var("VALKEY_URL") {
        match engine_adapter_server::valkey_outbox::ValkeyOutbox::new(&url) {
            Ok(outbox) => {
                let shared: std::sync::Arc<dyn SharedOutbox> = std::sync::Arc::new(outbox);
                out.push(("valkey", shared));
            }
            Err(err) => panic!("VALKEY_URL is set but the store answers: {err}"),
        }
    }
    out
}

fn write(backend: &dyn SharedOutbox, session: &str, method: &str) -> u64 {
    let message = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "wmp": { "session_id": session, "version": "0.1" },
            "result": {},
        }
    });
    // A backend that cannot log fails the test (#227, issue #237:
    // never a fabricated id) — the contract under test is the write.
    backend
        .write(session, message.to_string().as_bytes())
        .expect("the backend logs the event")
        .id
}

#[test]
fn the_ids_are_per_session_and_start_at_one() {
    for (name, outbox) in backends() {
        assert_eq!(write(outbox.as_ref(), "ses-1", "wmp.flow.progress"), 1);
        assert_eq!(write(outbox.as_ref(), "ses-1", "wmp.flow.progress"), 2);
        assert_eq!(
            write(outbox.as_ref(), "ses-2", "wmp.flow.progress"),
            1,
            "{name}: each session has its own sequence"
        );
    }
}

#[test]
fn a_fresh_stream_replays_the_whole_window() {
    for (name, outbox) in backends() {
        write(outbox.as_ref(), "ses-fresh", "wmp.flow.progress");
        write(outbox.as_ref(), "ses-fresh", "wmp.flow.progress");
        // No Last-Event-ID (last_id 0): the whole retained window replays
        // (issue #72's rule — the black-holed first stream).
        let replayed = outbox
            .replay("ses-fresh", 0)
            .unwrap_or_else(|_| panic!("{name}: a fresh stream replays"));
        assert_eq!(replayed.len(), 2, "{name}: the whole window");
        // Oldest first.
        assert!(replayed[0].id < replayed[1].id, "{name}: oldest first");
    }
}

#[test]
fn a_reconnect_replays_only_its_gap() {
    for (name, outbox) in backends() {
        write(outbox.as_ref(), "ses-gap", "wmp.flow.progress"); // 1
        write(outbox.as_ref(), "ses-gap", "wmp.flow.progress"); // 2
        write(outbox.as_ref(), "ses-gap", "wmp.flow.progress"); // 3
        let replayed = outbox
            .replay("ses-gap", 2)
            .unwrap_or_else(|_| panic!("{name}: the gap replays"));
        assert_eq!(replayed.len(), 1, "{name}: only the missed event");
        assert_eq!(replayed[0].id, 3, "{name}: the event after last_id");
    }
}

#[test]
fn a_missing_log_answers_the_gap_for_a_past_client_and_empty_for_a_fresh_one() {
    for (name, outbox) in backends() {
        assert!(
            outbox.replay("never-written", 0).is_ok(),
            "{name}: a fresh client on an unwritten session misses nothing"
        );
        assert!(
            outbox.replay("never-written", 4).is_err(),
            "{name}: a past client on an unwritten session is behind a log that never existed"
        );
    }
}

#[test]
fn the_missed_count_counts_the_gap() {
    for (name, outbox) in backends() {
        write(outbox.as_ref(), "ses-count", "wmp.flow.progress");
        write(outbox.as_ref(), "ses-count", "wmp.flow.progress");
        assert_eq!(
            outbox.missed_since("ses-count", "1"),
            1,
            "{name}: one missed"
        );
        assert_eq!(
            outbox.missed_since("ses-count", "2"),
            0,
            "{name}: none missed"
        );
        // An unparseable id counts nothing (the parse refuses, the answer 0).
        assert_eq!(
            outbox.missed_since("ses-count", "0-beyond"),
            0,
            "{name}: an unparseable id counts nothing"
        );
    }
}

/// A `Last-Event-ID` at u64::MAX is a cursor past the newest event —
/// wmp-transport §4.3.3: past the newest, nothing is replayed — never an
/// addition that overflows on a client-chosen id (#230).
#[test]
fn a_cursor_past_the_newest_event_replays_nothing() {
    for (name, outbox) in backends() {
        write(outbox.as_ref(), "ses-max", "wmp.flow.progress");
        let replayed = outbox
            .replay("ses-max", u64::MAX)
            .unwrap_or_else(|_| panic!("{name}: past-the-newest is not a gap"));
        assert!(replayed.is_empty(), "{name}: nothing is replayed");
    }
}

/// A backend that cannot answer is never an answer: a failed write
/// reports itself (never a fabricated event id the caller would stream),
/// a failed read answers [`ReplayError::Store`] — never an empty log the
/// client would read as "nothing missed" — and both count as missed
/// messages: the resume answer says the client is behind, never that it
/// is caught up (#227, wmp-transport §4.3.3's "each exactly once").
struct DeadOutbox;

impl SharedOutbox for DeadOutbox {
    fn write(
        &self,
        _session: &str,
        _data: &[u8],
    ) -> Result<
        engine_adapter_server::outbox::LoggedEvent,
        engine_adapter_server::shared_outbox::LogError,
    > {
        Err(engine_adapter_server::shared_outbox::LogError::Store(
            "the store is down".to_owned(),
        ))
    }

    fn replay(
        &self,
        _session: &str,
        _last_id: u64,
    ) -> Result<
        Vec<engine_adapter_server::outbox::LoggedEvent>,
        engine_adapter_server::outbox::ReplayError,
    > {
        Err(engine_adapter_server::outbox::ReplayError::Store(
            wmp_core::session::StoreError::Backend("the store is down".to_owned()),
        ))
    }

    fn subscribe(
        &self,
        _session: &str,
    ) -> Result<
        tokio::sync::broadcast::Receiver<engine_adapter_server::outbox::LoggedEvent>,
        engine_adapter_server::shared_outbox::LogError,
    > {
        Err(engine_adapter_server::shared_outbox::LogError::Store(
            "the store is down".to_owned(),
        ))
    }

    fn subscriber_count(
        &self,
        _session: &str,
    ) -> Result<usize, engine_adapter_server::shared_outbox::LogError> {
        Err(engine_adapter_server::shared_outbox::LogError::Store(
            "the store is down".to_owned(),
        ))
    }
}

/// The failure model through the trait: a store failure is never a
/// fabricated write, never an empty replay, and never a caught-up count
/// (#227).
#[test]
fn a_backend_failure_is_never_an_answer() {
    let outbox: std::sync::Arc<dyn SharedOutbox> = std::sync::Arc::new(DeadOutbox);

    // The write reports the failure — no fabricated event id 1.
    assert!(outbox.write("ses-dead", b"{}").is_err());

    // The read answers the store's failure, distinct from the gap the
    // route turns into 410.
    assert!(matches!(
        outbox.replay("ses-dead", 1),
        Err(engine_adapter_server::outbox::ReplayError::Store(_))
    ));

    // The missed count never says "caught up" over an outage.
    assert_eq!(outbox.missed_since("ses-dead", "1"), i64::MAX);
}

/// The pub/sub listener survives a lag of fred's bounded message channel
/// (its capacity is 32 by default): a burst the listener cannot drain
/// re-syncs from its cursor instead of stopping the loop — a stopped
/// listener silently ends live delivery until the process restarts
/// (#294, wmp-transport §4.3.3's "each exactly once").
///
/// Run when `VALKEY_URL` names a live store. The burst is driven from
/// many writer threads at once so the store's replies arrive in batches
/// the listener cannot drain between — the shape that lags it. THE pin
/// is the post-burst event: it arrives, so the loop lived through
/// whatever the burst did. Run against a store the operator starts;
/// skipped without one (the conformance pattern of external-store
/// suites on demand).
#[cfg(feature = "valkey")]
#[test]
fn the_listener_survives_a_lagged_channel() {
    let Ok(url) = std::env::var("VALKEY_URL") else {
        return;
    };
    // The outbox is a sync-constructed object (its methods drive their
    // runtime through `block_on`), so the test body stays out of tokio
    // and drives only its own receiver through a local runtime.
    let outbox = engine_adapter_server::valkey_outbox::ValkeyOutbox::new(&url)
        .expect("VALKEY_URL is set but the store answers");
    let shared: std::sync::Arc<dyn SharedOutbox> = std::sync::Arc::new(outbox);
    // A per-run session: the store keeps its id sequence across runs.
    let session = format!(
        "ses-lag-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock")
            .as_nanos()
    );
    let mut rx = shared
        .subscribe(&session)
        .expect("VALKEY_URL is set but the store subscribes");
    let recv_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test's recv runtime");

    // Event 1: the listener is alive, its cursor names 1.
    write(shared.as_ref(), &session, "wmp.flow.progress");
    let first = recv_runtime
        .block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await
        })
        .expect("the first event arrives")
        .expect("the live channel");
    assert_eq!(first.id, 1, "the listener delivered event 1");

    // The burst: 3_200 events from 32 concurrent writers — far past
    // fred's broadcast capacity, pipelined through the one writer
    // connection so the listener's channel has more to drain than its
    // capacity between wakes.
    const BURST: u64 = 3_200;
    const WRITERS: u64 = 32;
    let mut writers = Vec::new();
    for _ in 0..WRITERS {
        let shared = std::sync::Arc::clone(&shared);
        let session = session.clone();
        writers.push(std::thread::spawn(move || {
            for _ in 0..(BURST / WRITERS) {
                write(shared.as_ref(), &session, "wmp.flow.progress");
            }
        }));
    }
    for writer in writers {
        writer.join().expect("the burst finishes");
    }

    // THE pin: the next event still arrives live. A listener that
    // stopped on the lag never delivers it (#294's defect).
    write(shared.as_ref(), &session, "wmp.flow.progress");
    let expected = BURST + 2;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut arrived = false;
    while !arrived && std::time::Instant::now() < deadline {
        match recv_runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await
        }) {
            // The timeout is only the poll cadence.
            Err(_) => {}
            // This receiver's own lag draining the burst (its capacity is
            // the retention window's): keep reading.
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
            // The listener (re)delivers — live, or re-synced from the
            // log; the id names which.
            Ok(Ok(event)) if event.id == expected => arrived = true,
            Ok(Ok(_)) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
        }
    }
    assert!(
        arrived,
        "the listener survived the burst and delivered event {expected}"
    );
}
