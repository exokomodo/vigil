//! Bounded records of refused requests that a caller can repeat without signing in.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::db::{Database, DbError};

/// Refusals of one kind that are recorded individually in each window.
pub const RECORDED_PER_WINDOW: u64 = 5;

/// Window length in seconds. It starts with the first refusal.
pub const WINDOW_SECS: u64 = 3_600;

/// A kind of refusal, counted separately from the others. Holds nothing that the caller chose, so the
/// number of counters is limited by the number of devices.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Registering the first moderator without the bootstrap token. Goes to the server log.
    BootstrapToken,
    /// An MDM request without a known enrollment secret. Goes to the server log.
    MdmCredentials,
    /// An MDM request whose secret is known but not valid for it. Goes to the audit log.
    MdmRequest {
        /// Device that the secret belongs to.
        device_id: String,
        /// Why the request was refused.
        reason: &'static str,
    },
}

#[derive(Debug)]
struct Window {
    ends_at: u64,
    refused: u64,
}

impl Window {
    const fn unrecorded(&self) -> u64 {
        self.refused.saturating_sub(RECORDED_PER_WINDOW)
    }
}

/// Records the first [`RECORDED_PER_WINDOW`] refusals of each kind, and the number of the others once
/// the window has ended. The counts are in memory.
#[derive(Debug, Default)]
pub struct RefusalLog {
    windows: Mutex<HashMap<Refusal, Window>>,
}

impl RefusalLog {
    /// Record or count a refusal at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if the audit log cannot be written.
    #[allow(clippy::missing_panics_doc)]
    pub fn record(&self, db: &Database, refusal: &Refusal, now: u64) -> Result<(), DbError> {
        let (earlier, recorded) = {
            let mut windows = self.windows.lock().expect("refusal log lock");
            let earlier = windows
                .get(refusal)
                .filter(|window| window.ends_at <= now)
                .map(Window::unrecorded);
            if earlier.is_some() {
                windows.remove(refusal);
            }
            let window = windows.entry(refusal.clone()).or_insert(Window {
                ends_at: now.saturating_add(WINDOW_SECS),
                refused: 0,
            });
            window.refused += 1;
            (earlier.unwrap_or(0), window.unrecorded() == 0)
        };
        if earlier > 0 {
            write_count(db, refusal, earlier, now)?;
        }
        if recorded {
            write_refusal(db, refusal, now)?;
        }
        Ok(())
    }

    /// Record the number of refusals that were only counted in windows that have ended.
    #[allow(clippy::missing_panics_doc)]
    pub fn summarize(&self, db: &Database, now: u64) {
        let ended: Vec<_> = self
            .windows
            .lock()
            .expect("refusal log lock")
            .extract_if(|_, window| window.ends_at <= now)
            .collect();
        for (refusal, window) in ended {
            let count = window.unrecorded();
            if count == 0 {
                continue;
            }
            if let Err(err) = write_count(db, &refusal, count, now) {
                tracing::error!(?refusal, count, error = %err, "failed to record a number of refusals");
            }
        }
    }
}

fn write_refusal(db: &Database, refusal: &Refusal, now: u64) -> Result<(), DbError> {
    match refusal {
        Refusal::BootstrapToken => {
            tracing::warn!(
                "refused to register a first moderator: missing or invalid bootstrap token"
            );
        }
        Refusal::MdmCredentials => {
            tracing::warn!("refused an MDM request without a valid enrollment secret");
        }
        Refusal::MdmRequest { device_id, reason } => {
            let details = serde_json::json!({ "reason": reason });
            audit_mdm(db, device_id, &details, now)?;
        }
    }
    Ok(())
}

fn write_count(db: &Database, refusal: &Refusal, count: u64, now: u64) -> Result<(), DbError> {
    match refusal {
        Refusal::BootstrapToken => {
            tracing::warn!(
                count,
                "refused further attempts to register a first moderator"
            );
        }
        Refusal::MdmCredentials => {
            tracing::warn!(
                count,
                "refused further MDM requests without a valid enrollment secret"
            );
        }
        Refusal::MdmRequest { device_id, reason } => {
            let details = serde_json::json!({ "reason": reason, "further_refusals": count });
            audit_mdm(db, device_id, &details, now)?;
        }
    }
    Ok(())
}

fn audit_mdm(
    db: &Database,
    device_id: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    db.append_audit_log(
        "device",
        device_id,
        "MDM_REQUEST_REFUSED",
        Some(device_id),
        details,
        now,
    )
}
