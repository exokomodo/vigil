//! In-memory fixed-window rate limiting.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Mutex;

/// Number of counters above which those of past windows are dropped.
const PRUNE_ABOVE: usize = 1_024;

/// Number of counters in a [`SharedCounters`], which take 256 KiB.
const SLOTS: usize = 65_536;

/// Request budget for one fixed window.
#[derive(Debug, Clone, Copy)]
pub struct RateLimit {
    /// Requests permitted per window.
    pub max_requests: u32,
    /// Window length in seconds.
    pub window_secs: u64,
}

impl RateLimit {
    /// End of the window that contains `now_ts`.
    const fn window_end(self, now_ts: u64) -> u64 {
        (now_ts / self.window_secs + 1) * self.window_secs
    }
}

#[derive(Debug)]
struct Window {
    ends_at: u64,
    count: u32,
}

#[derive(Debug, Default)]
struct Windows {
    counters: HashMap<(&'static str, String), Window>,
    prune_above: usize,
}

/// Fixed-window request counter keyed by action and subject. It keeps one counter for each subject, so
/// use it only where the subjects are records in the database. For anything a caller can make up, use
/// [`SharedCounters`].
#[derive(Debug, Default)]
pub struct RateLimiter {
    windows: Mutex<Windows>,
}

impl RateLimiter {
    /// Count a request at `now_ts` and report whether it fits within `limit`.
    #[allow(clippy::missing_panics_doc)]
    pub fn allow(
        &self,
        action: &'static str,
        subject: &str,
        limit: RateLimit,
        now_ts: u64,
    ) -> bool {
        let ends_at = limit.window_end(now_ts);
        let mut windows = self.windows.lock().expect("rate limiter lock");
        if windows.counters.len() > windows.prune_above.max(PRUNE_ABOVE) {
            windows.counters.retain(|_, window| window.ends_at > now_ts);
            // Doubling keeps the cost of pruning small when most counters are current.
            windows.prune_above = windows.counters.len() * 2;
        }
        let window = windows
            .counters
            .entry((action, subject.to_owned()))
            .or_insert(Window { ends_at, count: 0 });
        if window.ends_at != ends_at {
            *window = Window { ends_at, count: 0 };
        }
        if window.count >= limit.max_requests {
            return false;
        }
        window.count += 1;
        true
    }
}

/// Fixed-window request counter for subjects that anyone can make up, such as an email address in a
/// sign-in attempt.
///
/// The number of counters never changes. A random hash assigns each subject to one of them, so subjects
/// can share a counter but no subject can push out the count of another. A shared counter only makes the
/// limit stricter. Filling enough counters to affect others takes about as many requests as there are
/// counters, times the limit.
#[derive(Debug)]
pub struct SharedCounters {
    limit: RateLimit,
    hasher: RandomState,
    window: Mutex<SharedWindow>,
}

#[derive(Debug)]
struct SharedWindow {
    ends_at: u64,
    counts: Vec<u32>,
}

impl SharedCounters {
    /// Counters that allow each subject `limit`.
    #[must_use]
    pub fn new(limit: RateLimit) -> Self {
        Self {
            limit,
            hasher: RandomState::new(),
            window: Mutex::new(SharedWindow {
                ends_at: 0,
                counts: vec![0; SLOTS],
            }),
        }
    }

    fn slot(&self, subject: impl Hash) -> usize {
        usize::try_from(self.hasher.hash_one(subject) % SLOTS as u64).expect("a small number")
    }

    /// Count a request at `now_ts` and report whether it fits within the limit.
    #[allow(clippy::missing_panics_doc)]
    pub fn allow(&self, subject: impl Hash, now_ts: u64) -> bool {
        let slot = self.slot(subject);
        let ends_at = self.limit.window_end(now_ts);
        let mut window = self.window.lock().expect("shared counters lock");
        if window.ends_at != ends_at {
            window.ends_at = ends_at;
            window.counts.fill(0);
        }
        let count = &mut window.counts[slot];
        if *count >= self.limit.max_requests {
            return false;
        }
        *count += 1;
        true
    }

    /// Give back one request that [`SharedCounters::allow`] counted at `counted_at`.
    #[allow(clippy::missing_panics_doc)]
    pub fn refund(&self, subject: impl Hash, counted_at: u64) {
        let slot = self.slot(subject);
        let mut window = self.window.lock().expect("shared counters lock");
        if window.ends_at == self.limit.window_end(counted_at) {
            window.counts[slot] = window.counts[slot].saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: RateLimit = RateLimit {
        max_requests: 2,
        window_secs: 60,
    };

    #[test]
    fn budget_is_per_subject_and_window() {
        let limiter = RateLimiter::default();
        assert!(limiter.allow("a", "x", LIMIT, 60));
        assert!(limiter.allow("a", "x", LIMIT, 119));
        assert!(!limiter.allow("a", "x", LIMIT, 119));
        assert!(limiter.allow("a", "y", LIMIT, 119));
        assert!(limiter.allow("a", "x", LIMIT, 120));
    }

    #[test]
    fn a_refund_restores_one_shared_request_in_the_same_window_only() {
        let counters = SharedCounters::new(LIMIT);
        assert!(counters.allow("x", 60));
        assert!(counters.allow("x", 119));
        assert!(!counters.allow("x", 119));
        counters.refund("x", 60);
        assert!(counters.allow("x", 119));
        assert!(!counters.allow("x", 119));

        assert!(counters.allow("x", 120));
        assert!(counters.allow("x", 120));
        counters.refund("x", 119);
        assert!(!counters.allow("x", 120));
    }

    #[test]
    fn any_number_of_subjects_uses_the_same_memory_and_displaces_no_count() {
        let counters = SharedCounters::new(LIMIT);
        let size = counters.window.lock().expect("lock").counts.capacity();
        assert!(counters.allow("account", 60));
        assert!(counters.allow("account", 60));
        for subject in 0..2 * SLOTS {
            counters.allow(subject, 60);
        }
        assert!(!counters.allow("account", 60));
        assert_eq!(
            counters.window.lock().expect("lock").counts.capacity(),
            size
        );
        assert!(counters.allow("account", 120));
    }

    #[test]
    fn counters_of_past_windows_are_dropped_and_current_ones_kept() {
        let limiter = RateLimiter::default();
        for subject in 0..=PRUNE_ABOVE {
            limiter.allow("a", &subject.to_string(), LIMIT, 0);
        }
        limiter.allow("a", "next", LIMIT, 60);
        assert_eq!(limiter.windows.lock().expect("lock").counters.len(), 1);

        for subject in 0..=PRUNE_ABOVE {
            limiter.allow("a", &subject.to_string(), LIMIT, 60);
        }
        limiter.allow("a", "next", LIMIT, 60);
        assert!(!limiter.allow("a", "next", LIMIT, 60));
    }
}
