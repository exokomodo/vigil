//! Readiness checks and operational metrics for whoever runs the server.
//!
//! Both hold states, counts and times only: never a user, a device's name, a domain, a note or anything
//! else a user said or did. The operator may see operational metadata, not user data (#21, #38).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::Serialize;

use crate::AppState;
use crate::backups::LastBackup;
use crate::bootstrap::{BootstrapToken, BootstrapTokenError, MIN_BOOTSTRAP_TOKEN_LEN};
use crate::db::{DbError, ServerKeyStatus};
use crate::deadman::sweep_overdue_after_secs;

/// Environment variable an operator can supply the metrics token in.
pub const METRICS_TOKEN_ENV: &str = "VIGIL_METRICS_TOKEN";

/// Every dead-man's-switch state the server stores, and `setup_closed` for a device whose unfinished setup a
/// moderator closed. Each is reported, with 0 when no device is in it, so
/// that a state nobody is in is not mistaken for one that was not counted.
const DEADMAN_STATES: [&str; 8] = [
    "healthy",
    "degraded",
    "unknown",
    "travel",
    "missing",
    "tamper_suspected",
    "unenrolled",
    "setup_closed",
];

/// Why a metrics token supplied by the operator was not accepted. Messages never contain the token.
#[derive(Debug, thiserror::Error)]
pub enum MetricsTokenError {
    /// Both the environment variable and the file were given.
    #[error("set {METRICS_TOKEN_ENV} or --metrics-token-file, not both")]
    TwoSources,

    /// The token file could not be read as text.
    #[error("cannot read the metrics token file {path}: {source}")]
    File {
        /// File that was given.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },

    /// The token is short, or could not be sent in an HTTP header.
    #[error(
        "the metrics token must be at least {MIN_BOOTSTRAP_TOKEN_LEN} printable ASCII characters without spaces; create one with `openssl rand -hex 32`"
    )]
    Unusable,
}

impl From<BootstrapTokenError> for MetricsTokenError {
    fn from(err: BootstrapTokenError) -> Self {
        match err {
            BootstrapTokenError::TwoSources => Self::TwoSources,
            BootstrapTokenError::File { path, source } => Self::File { path, source },
            BootstrapTokenError::Unusable => Self::Unusable,
        }
    }
}

/// The token that `GET /api/v1/metrics` requires, held only as a hash. Without one, the route is off.
pub struct MetricsToken(BootstrapToken);

impl MetricsToken {
    /// Accept a token chosen by the operator, ignoring surrounding whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsTokenError::Unusable`] if it is too short or not printable ASCII.
    pub fn parse(token: &str) -> Result<Self, MetricsTokenError> {
        Ok(Self(BootstrapToken::parse(token)?))
    }

    /// Read the operator's token from the value of [`METRICS_TOKEN_ENV`] or from a file. Returns `None`
    /// if neither was given.
    ///
    /// # Errors
    ///
    /// Returns [`MetricsTokenError`] if both were given, or the token cannot be read or used.
    pub fn from_operator(
        env: Option<OsString>,
        file: Option<&Path>,
    ) -> Result<Option<Self>, MetricsTokenError> {
        Ok(BootstrapToken::from_operator(env, file)?.map(Self))
    }

    /// Whether `candidate` is this token. Compares hashes in constant time.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        self.0.matches(candidate)
    }
}

/// Counters kept in memory since the server started.
#[derive(Debug)]
pub struct ServerMetrics {
    started_at: u64,
    /// Seconds between sweeps, or 0 while no scheduler runs.
    sweep_interval_secs: AtomicU64,
    sweeps: AtomicU64,
    sweep_failures: AtomicU64,
    /// When the last sweep ended, or 0 before the first.
    last_sweep_at: AtomicU64,
    last_sweep_ok: AtomicBool,
    last_sweep_micros: AtomicU64,
    /// Whether the last deletion on schedule was tried, and whether all of it worked.
    deletions_tried: AtomicBool,
    deletions_ok: AtomicBool,
    heartbeats_accepted: AtomicU64,
    dns_rate_limited: AtomicU64,
}

impl ServerMetrics {
    /// Start counting at `started_at`.
    #[must_use]
    pub const fn new(started_at: u64) -> Self {
        Self {
            started_at,
            sweep_interval_secs: AtomicU64::new(0),
            sweeps: AtomicU64::new(0),
            sweep_failures: AtomicU64::new(0),
            last_sweep_at: AtomicU64::new(0),
            last_sweep_ok: AtomicBool::new(false),
            last_sweep_micros: AtomicU64::new(0),
            deletions_tried: AtomicBool::new(false),
            deletions_ok: AtomicBool::new(false),
            heartbeats_accepted: AtomicU64::new(0),
            dns_rate_limited: AtomicU64::new(0),
        }
    }

    /// When the server started.
    pub(crate) const fn started_at(&self) -> u64 {
        self.started_at
    }

    /// When the last sweep ended, or `None` before the first.
    pub(crate) fn last_sweep_at(&self) -> Option<u64> {
        Some(self.last_sweep_at.load(Ordering::Relaxed)).filter(|at| *at != 0)
    }

    /// Record that the dead-man's-switch scheduler runs, sweeping every `interval`.
    pub fn scheduler_started(&self, interval: Duration) {
        self.sweep_interval_secs
            .store(interval.as_secs().max(1), Ordering::Relaxed);
    }

    /// Record a dead-man's-switch sweep that ended at `at`, took `took`, and did or did not succeed.
    pub fn record_sweep(&self, at: u64, took: Duration, ok: bool) {
        self.sweeps.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.sweep_failures.fetch_add(1, Ordering::Relaxed);
        }
        self.last_sweep_micros.store(
            u64::try_from(took.as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        self.last_sweep_ok.store(ok, Ordering::Relaxed);
        self.last_sweep_at.store(at, Ordering::Relaxed);
    }

    /// Record whether everything whose end date has come could be deleted, or kept because of a hold.
    pub fn record_deletions(&self, ok: bool) {
        self.deletions_ok.store(ok, Ordering::Relaxed);
        self.deletions_tried.store(true, Ordering::Relaxed);
    }

    /// Whether deleting on schedule works. If not, nothing was deleted that a hold might keep.
    pub(crate) fn deletions(&self) -> CheckState {
        if !self.deletions_tried.load(Ordering::Relaxed) {
            CheckState::Unknown
        } else if self.deletions_ok.load(Ordering::Relaxed) {
            CheckState::Ok
        } else {
            CheckState::Failing
        }
    }

    /// Record an accepted heartbeat.
    pub fn record_heartbeat(&self) {
        self.heartbeats_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a DNS query refused for its source address's limit.
    pub fn record_dns_rate_limited(&self) {
        self.dns_rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    fn sweep_check(&self, now: u64) -> CheckState {
        let interval = self.sweep_interval_secs.load(Ordering::Relaxed);
        if interval == 0 {
            return CheckState::Unknown;
        }
        let overdue_after = sweep_overdue_after_secs(Duration::from_secs(interval));
        match self.last_sweep_at.load(Ordering::Relaxed) {
            0 if now.saturating_sub(self.started_at) <= overdue_after => CheckState::Unknown,
            0 => CheckState::Failing,
            last if now.saturating_sub(last) > overdue_after => CheckState::Failing,
            _ if self.last_sweep_ok.load(Ordering::Relaxed) => CheckState::Ok,
            _ => CheckState::Failing,
        }
    }
}

/// The result of one readiness check. `unknown` is never counted as `ok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// It works.
    Ok,
    /// It does not work.
    Failing,
    /// It could not be told, for example before the first sweep.
    Unknown,
}

/// What the server needs in order to do its job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Readiness {
    /// The database answers.
    pub database: CheckState,
    /// The database belongs to the keys the server loaded.
    pub server_keys: CheckState,
    /// The dead-man's switch swept recently, and the sweep succeeded.
    pub deadman_sweep: CheckState,
    /// Alerts can be delivered: the dispatcher was not stopped.
    pub alert_delivery: CheckState,
}

impl Readiness {
    /// Whether every check is `ok`.
    #[must_use]
    pub fn is_ready(self) -> bool {
        self.checks()
            .iter()
            .all(|(_, check)| *check == CheckState::Ok)
    }

    const fn checks(self) -> [(&'static str, CheckState); 4] {
        [
            ("database", self.database),
            ("server_keys", self.server_keys),
            ("deadman_sweep", self.deadman_sweep),
            ("alert_delivery", self.alert_delivery),
        ]
    }
}

/// Run every readiness check at the server clock's current time.
#[must_use]
pub fn readiness(state: &AppState) -> Readiness {
    let now = state.clock.now_unix_ts();
    let database = match state.db.count_moderators() {
        Ok(_) => CheckState::Ok,
        Err(err) => {
            tracing::error!(error = %err, "readiness: the database did not answer");
            CheckState::Failing
        }
    };
    let signing_pk = state.server_keypair.public_key().to_base64url();
    let server_keys = match state.db.server_key_status(&signing_pk) {
        // A database nothing has used yet gets these keys when it is first used.
        Ok(ServerKeyStatus::Match | ServerKeyStatus::Unused) => CheckState::Ok,
        Ok(ServerKeyStatus::Mismatch | ServerKeyStatus::Unrecorded) => CheckState::Failing,
        Err(_) => CheckState::Unknown,
    };
    let alert_delivery = if state.dispatcher.delivery_stats().stopped {
        CheckState::Failing
    } else {
        CheckState::Ok
    };
    Readiness {
        database,
        server_keys,
        deadman_sweep: state.metrics.sweep_check(now),
        alert_delivery,
    }
}

/// The metrics in the Prometheus text format, at the server clock's current time, with `last_backup`.
///
/// # Errors
///
/// Returns [`DbError`] if the devices cannot be counted.
pub fn render_metrics(state: &AppState, last_backup: LastBackup) -> Result<String, DbError> {
    let now = state.clock.now_unix_ts();
    let metrics = &state.metrics;
    let counted = state.db.count_devices_by_deadman_state()?;
    let deliveries = state.dispatcher.delivery_stats();
    let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);

    let mut out = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, samples: &[(String, u64)]| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for (labels, value) in samples {
            let _ = writeln!(out, "{name}{labels} {value}");
        }
    };
    let one = |value: u64| [(String::new(), value)];

    metric(
        "vigil_uptime_seconds",
        "gauge",
        "Seconds since the server started.",
        &one(now.saturating_sub(metrics.started_at)),
    );
    metric(
        "vigil_check_ok",
        "gauge",
        "1 if the readiness check passes, 0 if it fails or cannot be told.",
        &check_samples(readiness(state)),
    );
    metric(
        "vigil_devices",
        "gauge",
        "Enrolled devices in each dead-man's-switch state.",
        &device_samples(&counted),
    );
    metric(
        "vigil_heartbeats_accepted_total",
        "counter",
        "Heartbeats accepted since the server started.",
        &one(load(&metrics.heartbeats_accepted)),
    );
    metric(
        "vigil_deadman_sweeps_total",
        "counter",
        "Dead-man's-switch sweeps since the server started.",
        &one(load(&metrics.sweeps)),
    );
    metric(
        "vigil_deadman_sweep_failures_total",
        "counter",
        "Dead-man's-switch sweeps that failed since the server started.",
        &one(load(&metrics.sweep_failures)),
    );
    // Before the first sweep there is no time to report, and 0 would look like one.
    let last_sweep_at = load(&metrics.last_sweep_at);
    let swept = |value: u64| -> Vec<(String, u64)> {
        (last_sweep_at != 0)
            .then(|| (String::new(), value))
            .into_iter()
            .collect()
    };
    metric(
        "vigil_deadman_last_sweep_age_seconds",
        "gauge",
        "Seconds since the last dead-man's-switch sweep ended. Absent before the first.",
        &swept(now.saturating_sub(last_sweep_at)),
    );
    metric(
        "vigil_deadman_last_sweep_duration_microseconds",
        "gauge",
        "How long the last dead-man's-switch sweep took. Absent before the first.",
        &swept(load(&metrics.last_sweep_micros)),
    );
    metric(
        "vigil_alert_deliveries_total",
        "counter",
        "Alert deliveries since the server started: delivered, failed, or dropped because too many were waiting.",
        &[
            ("{result=\"delivered\"}".to_owned(), deliveries.delivered),
            ("{result=\"failed\"}".to_owned(), deliveries.failed),
            ("{result=\"dropped\"}".to_owned(), deliveries.dropped),
        ],
    );
    metric(
        "vigil_alert_deliveries_waiting",
        "gauge",
        "Alerts waiting for a channel or being delivered now.",
        &one(u64::try_from(deliveries.waiting).unwrap_or(u64::MAX)),
    );
    metric(
        "vigil_dns_queries_rate_limited_total",
        "counter",
        "DNS queries refused since the server started because their source address sent too many.",
        &one(load(&metrics.dns_rate_limited)),
    );
    metric(
        "vigil_last_backup_timestamp_seconds",
        "gauge",
        "Unix time of the newest finished copy of the database. Absent if none is known.",
        &backup_samples(last_backup),
    );
    Ok(out)
}

/// The time of the last backup, or no sample if none is known: 0 would look like a time.
fn backup_samples(last_backup: LastBackup) -> Vec<(String, u64)> {
    match last_backup {
        LastBackup::MadeAt(at) => vec![(String::new(), at)],
        LastBackup::NotSetUp | LastBackup::Unreadable | LastBackup::NoneFound => Vec::new(),
    }
}

/// One sample for each readiness check: 1 if it is `ok`, else 0.
fn check_samples(readiness: Readiness) -> Vec<(String, u64)> {
    readiness
        .checks()
        .iter()
        .map(|(check, state)| {
            (
                format!("{{check=\"{check}\"}}"),
                u64::from(*state == CheckState::Ok),
            )
        })
        .collect()
}

/// One sample for each dead-man's-switch state, 0 for a state without a device.
fn device_samples(counted: &[(String, u64)]) -> Vec<(String, u64)> {
    let label = |state: &str| format!("{{deadman_state=\"{state}\"}}");
    DEADMAN_STATES
        .iter()
        .map(|state| {
            let count = counted
                .iter()
                .find(|(counted, _)| counted == state)
                .map_or(0, |(_, count)| *count);
            (label(state), count)
        })
        // A state the server wrote but this list lacks is still reported. The server chose its name.
        .chain(
            counted
                .iter()
                .filter(|(state, _)| !DEADMAN_STATES.contains(&state.as_str()))
                .map(|(state, count)| (label(state), *count)),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_797_600_000;

    #[test]
    fn without_a_scheduler_the_sweep_is_unknown() {
        let metrics = ServerMetrics::new(T0);
        assert_eq!(metrics.sweep_check(T0 + 10_000), CheckState::Unknown);
    }

    #[test]
    fn the_first_sweep_is_awaited_for_a_while_then_missed() {
        let metrics = ServerMetrics::new(T0);
        metrics.scheduler_started(Duration::from_mins(1));
        assert_eq!(metrics.sweep_check(T0 + 120), CheckState::Unknown);
        assert_eq!(metrics.sweep_check(T0 + 121), CheckState::Failing);
    }

    #[test]
    fn a_recent_successful_sweep_is_ok_and_a_late_or_failed_one_is_not() {
        let metrics = ServerMetrics::new(T0);
        metrics.scheduler_started(Duration::from_mins(1));
        metrics.record_sweep(T0 + 1, Duration::from_millis(3), true);
        assert_eq!(metrics.sweep_check(T0 + 121), CheckState::Ok);
        assert_eq!(metrics.sweep_check(T0 + 122), CheckState::Failing);
        metrics.record_sweep(T0 + 200, Duration::from_millis(3), false);
        assert_eq!(metrics.sweep_check(T0 + 201), CheckState::Failing);
        assert_eq!(metrics.sweeps.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.sweep_failures.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn ready_only_when_every_check_is_ok() {
        let ok = Readiness {
            database: CheckState::Ok,
            server_keys: CheckState::Ok,
            deadman_sweep: CheckState::Ok,
            alert_delivery: CheckState::Ok,
        };
        assert!(ok.is_ready());
        for state in [CheckState::Failing, CheckState::Unknown] {
            assert!(
                !Readiness {
                    deadman_sweep: state,
                    ..ok
                }
                .is_ready()
            );
        }
    }

    #[test]
    fn a_metrics_token_error_never_names_the_bootstrap_token() {
        let err = MetricsToken::parse("short").err().expect("refused");
        assert!(err.to_string().contains("metrics token"));
        assert!(!err.to_string().contains("bootstrap"));
    }
}
