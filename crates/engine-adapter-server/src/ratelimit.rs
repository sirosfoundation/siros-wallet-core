//! The per-principal invitation mint limit (#283): a bounded fixed-window
//! counter over `POST /wmp/invitation`'s authenticated callers.
//!
//! The mint is unauthenticated work — every call signs and stores a
//! nonce (§2's unguessable `inv-` value) that lives until its TTL — so a
//! principal minting without bound grows the store without bound.
//! wmp-core §8.6: "Implementations SHOULD enforce rate limits per
//! participant per session. The `-31007` error code is used to signal
//! rate limiting." The refusal answers HTTP `429` with the JSON-RPC
//! error object carrying `-31007` (§3.8's code set).
//!
//! The counter is bounded twice: each principal's window count is capped
//! ([`MintLimiter::new`]), and the tracked-principal table itself is
//! capped ([`MAX_TRACKED_PRINCIPALS`]) — a flood of distinct principals
//! cannot grow the table without end. At the table bound the oldest
//! window evicts (stale ones prune first), which resets at most one
//! window per flooded mint: the flood's own keys stay capped, and the
//! memory stays flat.

use std::sync::Mutex;

use rustc_hash::FxHashMap;

/// How many principals the limiter tracks at once: the memory bound. At
/// the bound the oldest window evicts; stale (window-passed) entries
/// prune first.
pub const MAX_TRACKED_PRINCIPALS: usize = 4096;

/// The window `now` falls in — its start, unix seconds. The sixty of the
/// sixty-second window is a literal here (the panic-site discipline
/// clears only a literal divisor); every window computation goes
/// through these two functions, so the period lives in exactly the two
/// adjacent expressions.
const fn window_of(now: i64) -> i64 {
    now.div_euclid(60) * 60
}

/// When the window that started at `window` ends, unix seconds.
const fn window_end(window: i64) -> i64 {
    window + 60
}

/// One principal's fixed window: the window's start (unix seconds) and
/// the mints it counts.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// The window's start, unix seconds (aligned to
    /// [`MINT_WINDOW_SECS`]).
    window: i64,
    /// The mints counted in the window so far.
    used: usize,
    /// The insertion order — the eviction's tie-break between windows of
    /// the same age.
    seq: u64,
}

/// The tracked windows: the principals' buckets, and the sequence
/// counter that orders them.
#[derive(Default)]
struct Tracked {
    next_seq: u64,
    buckets: FxHashMap<String, Bucket>,
}

/// The per-principal invitation mint limiter (#283).
pub struct MintLimiter {
    /// The per-window cap; zero refuses every mint.
    cap: usize,
    tracked: Mutex<Tracked>,
}

impl MintLimiter {
    /// A limiter allowing `cap` mints per principal per
    /// [`MINT_WINDOW_SECS`] window. A zero cap refuses every mint — the
    /// honest shape, so no constructor call can silently mean unlimited.
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            tracked: Mutex::new(Tracked::default()),
        }
    }

    /// The limiter's per-window cap.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Whether `principal` may mint one more at `now` (unix seconds),
    /// counting the mint when it answers `true` (§8.6's per-participant
    /// rate limit; the refusal is `-31007`, §3.8). The principal is the
    /// deployment's ownership key
    /// ([`Principal::key`](wmp_core::principal::Principal::key)) — the
    /// subject in user mode, the tenant in tenant mode
    /// (engine-parity.md §8): the identity the engine's own session
    /// ownership keys on.
    pub fn allow(&self, now: i64, principal: &str) -> bool {
        if principal.is_empty() || self.cap == 0 {
            return false;
        }
        // The window key: `now` floored to the window's start.
        let window = window_of(now);
        let Ok(mut tracked) = self.tracked.lock() else {
            // A poisoned lock is a stuck process; refusing the mint is
            // the safe answer, not a bypass.
            return false;
        };
        match tracked.buckets.get_mut(principal) {
            Some(bucket) if bucket.window == window => {
                if bucket.used < self.cap {
                    bucket.used += 1;
                    true
                } else {
                    false
                }
            }
            Some(bucket) => {
                // The window rotated: the counter resets.
                bucket.window = window;
                bucket.used = 1;
                true
            }
            None => {
                prune_stale(&mut tracked, now);
                if tracked.buckets.len() >= MAX_TRACKED_PRINCIPALS {
                    evict_oldest(&mut tracked);
                }
                tracked.next_seq += 1;
                let seq = tracked.next_seq;
                tracked.buckets.insert(
                    principal.to_owned(),
                    Bucket {
                        window,
                        used: 1,
                        seq,
                    },
                );
                true
            }
        }
    }

    /// Seconds until `principal`'s current window resets — the
    /// `Retry-After` answer for a refused mint. At least 1: a retry
    /// before the window ends is another refusal.
    pub fn retry_after(&self, now: i64, principal: &str) -> i64 {
        let window = window_of(now);
        let Ok(tracked) = self.tracked.lock() else {
            return window_end(window) - now;
        };
        match tracked.buckets.get(principal) {
            Some(bucket) if bucket.window == window => (window_end(bucket.window) - now).max(1),
            // No bucket in the current window: the next mint is allowed
            // now; the honest floor is the 1 a refused retry would wait.
            _ => 1,
        }
    }
}

/// Drops the entries whose window has fully passed at `now` — the
/// bound's first defence.
fn prune_stale(tracked: &mut Tracked, now: i64) {
    tracked
        .buckets
        .retain(|_, bucket| window_end(bucket.window) > now);
}

/// Evicts the oldest window — the smallest `(window, seq)`: the
/// least-recently-rotated bucket, and the earliest-inserted among ties.
fn evict_oldest(tracked: &mut Tracked) {
    let evict = tracked
        .buckets
        .iter()
        .min_by_key(|(_, bucket)| (bucket.window, bucket.seq))
        .map(|(principal, _)| principal.clone());
    if let Some(principal) = evict {
        tracked.buckets.remove(&principal);
    }
}
