//! In-memory fixed-window rate limiting for authenticated user routes.

use std::collections::HashMap;
use std::sync::Mutex;

/// Request budget for one fixed window.
#[derive(Debug, Clone, Copy)]
pub struct RateLimit {
    /// Requests permitted per window.
    pub max_requests: u32,
    /// Window length in seconds.
    pub window_secs: u64,
}

#[derive(Debug, Default)]
struct Window {
    index: u64,
    count: u32,
}

/// Fixed-window request counter keyed by action and subject.
#[derive(Debug, Default)]
pub struct RateLimiter {
    windows: Mutex<HashMap<(&'static str, String), Window>>,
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
        let index = now_ts / limit.window_secs;
        let mut windows = self.windows.lock().expect("rate limiter lock");
        let window = windows.entry((action, subject.to_owned())).or_default();
        if window.index != index {
            *window = Window { index, count: 0 };
        }
        if window.count >= limit.max_requests {
            return false;
        }
        window.count += 1;
        true
    }
}
