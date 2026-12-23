//! In-memory fixed-window rate limiting.

use std::collections::HashMap;
use std::sync::Mutex;

/// Number of counters above which those of past windows are dropped.
const PRUNE_ABOVE: usize = 1_024;

/// Request budget for one fixed window.
#[derive(Debug, Clone, Copy)]
pub struct RateLimit {
    /// Requests permitted per window.
    pub max_requests: u32,
    /// Window length in seconds.
    pub window_secs: u64,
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

/// Fixed-window request counter keyed by action and subject.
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
        let ends_at = (now_ts / limit.window_secs + 1) * limit.window_secs;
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

    /// Give back one request that [`RateLimiter::allow`] counted.
    #[allow(clippy::missing_panics_doc)]
    pub fn refund(&self, action: &'static str, subject: &str) {
        let mut windows = self.windows.lock().expect("rate limiter lock");
        if let Some(window) = windows.counters.get_mut(&(action, subject.to_owned())) {
            window.count = window.count.saturating_sub(1);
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
    fn budget_is_per_window_and_a_refund_restores_one_request() {
        let limiter = RateLimiter::default();
        assert!(limiter.allow("a", "x", LIMIT, 60));
        assert!(limiter.allow("a", "x", LIMIT, 119));
        assert!(!limiter.allow("a", "x", LIMIT, 119));
        assert!(limiter.allow("a", "y", LIMIT, 119));
        limiter.refund("a", "x");
        assert!(limiter.allow("a", "x", LIMIT, 119));
        assert!(!limiter.allow("a", "x", LIMIT, 119));
        assert!(limiter.allow("a", "x", LIMIT, 120));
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
