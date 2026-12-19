//! Both native and browser adapters use the same in-memory TTLs.
use engine_core::memory::InMemoryKv;
use engine_ports::{Clock, KeyValue, KeyValueEntry};
use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};

#[derive(Default)]
struct Time(AtomicI64);

#[async_trait::async_trait]
impl Clock for Time {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    async fn sleep(&self, _: u64) {
        panic!("no sleeps")
    }
}

fn entry(ttl_secs: Option<u64>) -> KeyValueEntry {
    KeyValueEntry {
        value: vec![42],
        ttl_secs,
    }
}

#[tokio::test]
async fn expiry_is_inclusive_and_never_resurrects_a_removed_value() {
    let time = Arc::new(Time::default());
    let kv = InMemoryKv::new(time.clone());
    kv.put("a", entry(Some(2))).await.unwrap();
    time.0.store(1, Ordering::SeqCst);
    assert_eq!(kv.get("a").await.unwrap().unwrap().ttl_secs, Some(1));
    time.0.store(2, Ordering::SeqCst);
    assert!(kv.get("a").await.unwrap().is_none());
    time.0.store(0, Ordering::SeqCst);
    assert!(kv.get("a").await.unwrap().is_none());
}

#[tokio::test]
async fn replacement_resets_the_deadline_and_zero_ttl_removes_the_key() {
    let time = Arc::new(Time::default());
    let kv = InMemoryKv::new(time.clone());
    kv.put("a", entry(Some(1))).await.unwrap();
    kv.put("a", entry(None)).await.unwrap();
    time.0.store(i64::MAX, Ordering::SeqCst);
    assert_eq!(kv.get("a").await.unwrap().unwrap().value, [42]);
    kv.put("a", entry(Some(u64::MAX))).await.unwrap();
    assert_eq!(kv.get("a").await.unwrap().unwrap().ttl_secs, Some(u64::MAX));
    kv.put("a", entry(Some(0))).await.unwrap();
    assert!(kv.get("a").await.unwrap().is_none());
}
