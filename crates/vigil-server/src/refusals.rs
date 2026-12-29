//! Bounded records of refused requests that a caller can repeat without signing in.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::db::{Database, DbError};

/// Refusals of one kind that are recorded individually in each window, for most kinds.
pub const RECORDED_PER_WINDOW: u64 = 5;

/// Window length in seconds. It starts with the first refusal.
pub const WINDOW_SECS: u64 = 3_600;

/// A kind of refusal, counted separately from the others. Holds nothing that the caller chose, so the
/// number of counters is limited by the number of devices and users.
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
    /// A heartbeat or events from a device that was released. Goes to the audit log.
    ReleasedDevice {
        /// The released device.
        device_id: String,
    },
    /// A DNS query above the limit for its source address. Goes to the server log.
    DnsQueryLimit,
    /// A signed request above the limit for its device. Goes to the audit log.
    DeviceRequestLimit {
        /// The device that sent too many.
        device_id: String,
    },
    /// An enrollment attempt above the limit for its source address. Goes to the server log.
    EnrollmentLimit,
    /// An enrollment that could not have finished, because of the user's rules. Goes to the audit log.
    EnrollmentRules {
        /// The user whom the token is for.
        user_id: String,
        /// What is wrong with the rules.
        reason: &'static str,
    },
    /// A request for the metrics without the metrics token. Goes to the server log.
    MetricsToken,
    /// An invitation that does not work. Goes to the server log.
    Invitation,
}

impl Refusal {
    /// How many are recorded individually in each window. A released client that still runs, or one that
    /// asks for too many names, repeats itself, so the first says it all.
    const fn recorded_per_window(&self) -> u64 {
        match self {
            Self::BootstrapToken
            | Self::MdmCredentials
            | Self::MdmRequest { .. }
            | Self::MetricsToken
            | Self::Invitation => RECORDED_PER_WINDOW,
            Self::ReleasedDevice { .. }
            | Self::DnsQueryLimit
            | Self::DeviceRequestLimit { .. }
            | Self::EnrollmentLimit
            | Self::EnrollmentRules { .. } => 1,
        }
    }

    const fn unrecorded(&self, window: &Window) -> u64 {
        window.refused.saturating_sub(self.recorded_per_window())
    }
}

#[derive(Debug)]
struct Window {
    ends_at: u64,
    refused: u64,
}

/// Records the first few refusals of each kind, and the number of the others once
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
                .map(|window| refusal.unrecorded(window));
            if earlier.is_some() {
                windows.remove(refusal);
            }
            let window = windows.entry(refusal.clone()).or_insert(Window {
                ends_at: now.saturating_add(WINDOW_SECS),
                refused: 0,
            });
            window.refused += 1;
            (earlier.unwrap_or(0), refusal.unrecorded(window) == 0)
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
            let count = refusal.unrecorded(&window);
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
            audit(db, device_id, "MDM_REQUEST_REFUSED", &details, now)?;
        }
        Refusal::ReleasedDevice { device_id } => {
            let details = serde_json::json!({});
            audit(db, device_id, "RELEASED_DEVICE_REFUSED", &details, now)?;
        }
        Refusal::DnsQueryLimit => {
            tracing::warn!("refused a DNS query: too many from one source address");
        }
        Refusal::DeviceRequestLimit { device_id } => {
            let details = serde_json::json!({});
            audit(db, device_id, "DEVICE_REQUEST_LIMITED", &details, now)?;
        }
        Refusal::EnrollmentLimit => {
            tracing::warn!("refused an enrollment: too many from one source address");
        }
        Refusal::EnrollmentRules { user_id, reason } => {
            let details = serde_json::json!({ "reason": reason });
            audit_enrollment(db, user_id, &details, now)?;
        }
        Refusal::MetricsToken => {
            tracing::warn!("refused a request for the metrics: missing or invalid metrics token");
        }
        Refusal::Invitation => {
            tracing::warn!("refused an invitation that is unknown, used, taken back or expired");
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
            audit(db, device_id, "MDM_REQUEST_REFUSED", &details, now)?;
        }
        Refusal::ReleasedDevice { device_id } => {
            let details = serde_json::json!({ "further_refusals": count });
            audit(db, device_id, "RELEASED_DEVICE_REFUSED", &details, now)?;
        }
        Refusal::DnsQueryLimit => {
            tracing::warn!(
                count,
                "refused further DNS queries: too many from one source address"
            );
        }
        Refusal::DeviceRequestLimit { device_id } => {
            let details = serde_json::json!({ "further_refusals": count });
            audit(db, device_id, "DEVICE_REQUEST_LIMITED", &details, now)?;
        }
        Refusal::EnrollmentLimit => {
            tracing::warn!(
                count,
                "refused further enrollments: too many from one source address"
            );
        }
        Refusal::EnrollmentRules { user_id, reason } => {
            let details = serde_json::json!({ "reason": reason, "further_refusals": count });
            audit_enrollment(db, user_id, &details, now)?;
        }
        Refusal::MetricsToken => {
            tracing::warn!(
                count,
                "refused further requests for the metrics without a valid metrics token"
            );
        }
        Refusal::Invitation => {
            tracing::warn!(count, "refused further invitations that do not work");
        }
    }
    Ok(())
}

fn audit(
    db: &Database,
    device_id: &str,
    action: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    db.append_audit_log("device", device_id, action, Some(device_id), details, now)
}

/// Nobody is signed in and there is no device yet, so the entry is the server's own, about the user.
fn audit_enrollment(
    db: &Database,
    user_id: &str,
    details: &serde_json::Value,
    now: u64,
) -> Result<(), DbError> {
    db.append_audit_log(
        "system",
        "enrollment",
        "ENROLLMENT_REFUSED",
        Some(user_id),
        details,
        now,
    )
}
