//! Injectable server clock abstraction enabling deterministic dead-man's-switch testing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Source of authoritative Unix timestamps (seconds) for `vigil-server`.
pub trait ServerClock: Send + Sync {
    /// Return the current authoritative Unix timestamp in seconds.
    fn now_unix_ts(&self) -> u64;
}

/// Real wall-clock implementation backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemServerClock;

impl ServerClock for SystemServerClock {
    fn now_unix_ts(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// Deterministic, manually-controlled clock for integration tests and dead-man's-switch simulation.
#[derive(Debug)]
pub struct ManualServerClock {
    now: AtomicU64,
}

impl ManualServerClock {
    /// Create a manual clock initialized to `initial_unix_ts`.
    #[must_use]
    pub const fn new(initial_unix_ts: u64) -> Self {
        Self {
            now: AtomicU64::new(initial_unix_ts),
        }
    }

    /// Set the clock to an exact Unix timestamp.
    pub fn set(&self, unix_ts: u64) {
        self.now.store(unix_ts, Ordering::SeqCst);
    }

    /// Advance the clock forward by `delta_secs` seconds and return the new timestamp.
    pub fn advance(&self, delta_secs: u64) -> u64 {
        self.now.fetch_add(delta_secs, Ordering::SeqCst) + delta_secs
    }
}

impl ServerClock for ManualServerClock {
    fn now_unix_ts(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}
