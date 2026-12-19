//! Volatile storage for adapters without durable persistence. Time comes from the
//! adapter's clock, including when a browser supplies its own clock.

use std::sync::Arc;

use engine_ports::{Clock, KeyValue, KeyValueEntry, KeyValueError};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// A process-local key-value store. Reads remove expired values under the same
/// lock as writes, so deleting an expired value cannot undo a replacement.
pub struct InMemoryKv<C: ?Sized> {
    clock: Arc<C>,
    entries: Mutex<FxHashMap<String, Stored>>,
}

struct Stored {
    value: Vec<u8>,
    // The full sum of a signed Unix second and an unsigned TTL fits in i128.
    expires: Option<i128>,
}

impl<C: Clock + ?Sized> InMemoryKv<C> {
    /// An empty store using the adapter's clock.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Self {
        Self {
            clock,
            entries: Mutex::default(),
        }
    }
}

impl<C: Clock + Default> Default for InMemoryKv<C> {
    fn default() -> Self {
        Self::new(Arc::default())
    }
}

#[async_trait::async_trait]
impl<C: Clock + ?Sized> KeyValue for InMemoryKv<C> {
    async fn get(&self, key: &str) -> Result<Option<KeyValueEntry>, KeyValueError> {
        let mut entries = self.entries.lock();
        let Some(stored) = entries.get(key) else {
            return Ok(None);
        };
        let ttl_secs = if let Some(expires) = stored.expires {
            let remaining = expires - i128::from(self.clock.now_unix());
            if remaining <= 0 {
                entries.remove(key);
                return Ok(None);
            }
            Some(u64::try_from(remaining).unwrap_or(u64::MAX))
        } else {
            None
        };
        Ok(Some(KeyValueEntry {
            value: stored.value.clone(),
            ttl_secs,
        }))
    }

    async fn put(&self, key: &str, entry: KeyValueEntry) -> Result<(), KeyValueError> {
        let mut entries = self.entries.lock();
        if entry.ttl_secs == Some(0) {
            entries.remove(key);
        } else {
            let expires = entry
                .ttl_secs
                .map(|ttl| i128::from(self.clock.now_unix()) + i128::from(ttl));
            entries.insert(
                key.to_owned(),
                Stored {
                    value: entry.value,
                    expires,
                },
            );
        }
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), KeyValueError> {
        self.entries.lock().remove(key);
        Ok(())
    }
}
