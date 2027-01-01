//! Stateful Vigil Linux daemon agent orchestrating enrollment, signed policy sync,
//! monotonic heartbeats, clock-tamper checks, firewall drift reconciliation,
//! signed `UnlockGrant` verification, offline break-glass unlocks, and clean unenrollment.

mod ask_ally;
mod ask_site;
mod connections;
mod find_server;
mod findings;
mod list_delivery;
mod offline;
mod release;
mod solo_exit;
mod system_dns;

use self::connections::Connections;
use self::list_delivery::ListDelivery;
use self::system_dns::SystemDns;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;
use vigil_core::usage::{MAX_USAGE_AGE_DAYS, local_day};
use vigil_core::usage_collect::{categorize_app, identify_app};
use vigil_core::{
    Anchored, AnswerRecord, AnswerTaken, AppCategory, AppId, AppLimit, AppNames, AppTimeLeft,
    AppsConfig, BrowserProblem, CategoryReport, Challenge, ClockHealth, CloseOrder, CloserAnswer,
    CryptoError, DENIED_APPS_RULE, Decision, DecisionReason, DeviceClock, DeviceKeypair,
    EnrollmentAnswer, EnrollmentError, EnrollmentRequest, GrantRefusal, GrantScope, GrantUse,
    GrantUses, HealthFlags, HeartbeatPayload, HeartbeatResponse, JournalRecord, LimitKind,
    LimitProblemReason, ModeratorPublicKey, OfflineAction, OfflineError, OfflineSecret,
    OfflineVerifier, PolicyBundle, PolicyEvaluator, PolicyTarget, PolicyVersionGuard,
    ReleaseKeyHolders, ServerPublicKey, SignedEnvelope, SoloExitError, TamperEventKind,
    TelemetryCounters, TelemetryEvent, TelemetrySeverity, UnlockGrant, UsageAggregator,
    UsageReport, UseReports, VerifiedHeartbeatAnswer, VerifiedPolicy, check_device_grant,
    check_release_holders, closes_denied_app, denied_name_to_close, device_short_id,
    heartbeat_may_be_recorded, heartbeat_may_be_unreadable, name_in_rules, records_use,
    sign_device_request, sign_heartbeat, verify_heartbeat_answer, verify_policy,
    verify_policy_with_unlisted_sites,
};

use crate::ally_requests::AllyRequests;
use crate::app_closing::{AppClosing, CloseJob, Denied, Look, Outcome, Verdict, is_about_opening};
use crate::app_limits::{AppLimitTracker, Moment, stays_open, unnamed_browser};
use crate::app_sessions;
use crate::browser_findings::{AnalysisWatch, RecentFindings};
use crate::browser_link::{BrowserGrant, BrowserState};
use crate::browsers::{
    BrowserSurvey, add_missing_extensions, browser_report, hold_back_versions,
    wait_for_second_failure,
};
use crate::category_list::{ListFiles, digests_of};
use crate::denied_apps::DeniedApps;
use crate::dns_proxy::{DnsProxy, UpstreamResolver};
use crate::extension_watch::{ExtensionFindings, ExtensionLook, ExtensionWatch};
use crate::firewall::{FirewallBackend, FirewallError, FirewallWatchdog, NftablesConfig};
use crate::grant_ledger::GrantLedger;
use crate::health::{both_looks, people_lack_root, protection_tier};
use crate::held_process::FrontProcess;
use crate::journal::{Journal, MAX_JOURNAL_BYTES};
use crate::learning_week::Gap;
use crate::limit_watch::{ForegroundRead, LimitWatch, has_strict_rules, limit_that_denied};
use crate::mac_dns::DnsSettingsError;
use crate::notices::{NoticeFor, console_address};
use crate::outbox::{Batch, Outbox};
use crate::site_requests::SiteRequests;
use crate::solo_exit::{RunningClock, SoloExits};
use crate::state::{DaemonState, PauseState, StateError, StateStore};
use crate::usage::{ForegroundSample, USAGE_SAMPLE_INTERVAL};
use crate::usage_today::{BudgetToday, MAX_UNSAVED_SECS, UsageDay, UsageToday};
use crate::warnings::{Ending, Warned, Warnings};

/// How long looks at the foreground that found nothing to save may go without a save.
const QUIET_SAVE_SECS: u64 = 5 * 60;

/// Longest wait for a connection to the server.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest wait for the whole answer to a request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether this daemon applies a policy with `unlisted_sites`. It may only where the lookups of the whole system go
/// through its DNS proxy.
const ENFORCES_UNLISTED_SITES: bool = cfg!(target_os = "linux");

/// How often the report of a release is sent before enforcement ends without the server's answer.
const FINAL_REPORT_ATTEMPTS: u32 = 4;

/// Part of the server's answer to a device that it has recorded as released. Another 403, such as one from
/// a proxy, does not have it.
const RELEASED_DEVICE_ANSWER: &str = "device is unenrolled";

/// Wait before the second attempt to send a report. It doubles with each further failure.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Longest wait between attempts to send a heartbeat. The shortest grace window of the starter profiles
/// is 30 minutes.
const MAX_RETRY_DELAY: Duration = Duration::from_mins(5);

/// How long to wait before the next heartbeat after `failures` in a row, for a device that normally
/// sends one every `interval`.
#[must_use]
pub fn retry_delay(failures: u32, interval: Duration) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    FIRST_RETRY_DELAY
        .saturating_mul(1 << doublings)
        .min(MAX_RETRY_DELAY)
        .min(interval)
}

/// How often to send a heartbeat: as often as the active policy asks, or every `longest` if that is more
/// often. The server counts a longer wait than the policy's as silence.
#[must_use]
pub fn heartbeat_interval(policy: Option<&PolicyBundle>, longest: Duration) -> Duration {
    policy.map_or(longest, |p| {
        Duration::from_secs(p.enforcement.heartbeat_interval_sec.max(1)).min(longest)
    })
}

/// Errors produced by [`DaemonAgent`].
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Cryptographic signature, key, or anti-rollback verification error.
    #[error("crypto verification error: {0}")]
    Crypto(#[from] CryptoError),

    /// Offline break-glass verification error.
    #[error("offline unlock error: {0}")]
    Offline(#[from] OfflineError),

    /// Firewall enforcement error.
    #[error("firewall error: {0}")]
    Firewall(#[from] FirewallError),

    /// The DNS settings of the system could not be restored.
    #[error("DNS settings: {0}")]
    SystemDns(#[from] DnsSettingsError),

    /// Control-plane HTTP communication error. [`http_error`] makes one with its cause.
    #[error("control-plane HTTP error: {0}")]
    Http(String),

    /// The server did not take the device. Holds what the server says has to be done.
    #[error("the server refused to set up this device ({status}): {reason}")]
    EnrollmentRefused {
        /// HTTP status of the answer.
        status: StatusCode,
        /// The server's reason.
        reason: String,
    },

    /// The server took the device and used up the token, and the device could not go on.
    #[error("the setup of this device did not finish: {cause}. {next_step}")]
    SetupUnfinished {
        /// What went wrong on the device.
        cause: Box<DaemonError>,
        /// What to do about it.
        next_step: &'static str,
    },

    /// The state directory cannot be used.
    #[error("state error: {0}")]
    State(#[from] StateError),

    /// The exit of a person who leaves alone does not allow this. Protection goes on.
    #[error("leaving alone: {0}")]
    SoloExit(#[from] SoloExitError),

    /// JSON serialization/deserialization error.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Daemon is not yet enrolled or already unenrolled.
    #[error("invalid daemon state: {0}")]
    InvalidState(String),
}

impl From<EnrollmentError> for DaemonError {
    fn from(error: EnrollmentError) -> Self {
        match error {
            EnrollmentError::Crypto(err) => Self::Crypto(err),
            EnrollmentError::Offline(err) => Self::Offline(err),
            EnrollmentError::ModeratorNotAHolder => Self::InvalidState(error.to_string()),
        }
    }
}

const NEEDS_NEW_TOKEN: &str = "The enrollment token is used up. Solve this, ask the moderator for a new token and set \
     this device up again. The first attempt stays in the console";
const COMPARE_KEY: &str = "The enrollment token is used up. Compare the moderator key in the settings of this device \
     with the moderator's own copy, then ask for a new token and set this device up again. The first attempt stays in \
     the console";
const NEEDS_NEW_RULES: &str = "The moderator has to publish rules that this device can use now. This device is in the \
     console already and needs no new token: start Vigil on it again";
const START_AGAIN: &str = "Solve this, then start Vigil on this device again. It is in the console already and needs \
     no new token";

/// An error of an HTTP request with everything that led to it. `reqwest` itself only names the address, so a wrong
/// certificate, a wrong name and a server that is off would read the same.
fn http_error(error: &reqwest::Error) -> DaemonError {
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(error);
    while let Some(inner) = cause {
        let inner_text = inner.to_string();
        if !text.contains(&inner_text) {
            text = format!("{text}: {inner_text}");
        }
        cause = inner.source();
    }
    DaemonError::Http(text)
}

fn setup_unfinished(cause: DaemonError, next_step: &'static str) -> DaemonError {
    DaemonError::SetupUnfinished {
        cause: Box::new(cause),
        next_step,
    }
}

/// Parameters for enrolling a Linux device with `vigil-server`.
#[derive(Debug, Clone)]
pub struct EnrollOptions {
    /// Control-plane base URL (e.g., `http://127.0.0.1:8080`).
    pub server_url: String,
    /// Single-use enrollment token issued by Moderator.
    pub enrollment_token: String,
    /// Human-readable device name.
    pub device_name: String,
    /// OS platform string (defaults to `"linux"`).
    pub platform: String,
    /// OS version string.
    pub os_version: String,
    /// The directory of the account files and `sudo` rules, `/etc`, from which the protection tier follows.
    pub etc: PathBuf,
    /// Pinned Moderator Ed25519 public key (out-of-band from QR/token).
    pub pinned_moderator_pk: ModeratorPublicKey,
    /// The keys that can release the device, and how many it takes. The pinned moderator is one of them.
    pub release_holders: ReleaseKeyHolders,
    /// `nftables` generator configuration.
    pub nft_config: NftablesConfig,
    /// Compiled `lists.blk` for the categories that the policy denies. It need not exist unless the
    /// policy names a list.
    pub category_list: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
struct EventsApiResponse {
    /// Whether the report of a release in the request counted. Earlier servers do not say.
    release_counted: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ActiveGrantsApiResponse {
    /// Read one by one, so that an entry this version does not understand spoils no other.
    grants: Vec<serde_json::Value>,
    #[allow(dead_code)]
    server_unix_ts: u64,
}

/// Result summary returned after a [`DaemonAgent::send_heartbeat`] cycle.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct HeartbeatTickReport {
    /// Monotonic heartbeat sequence number transmitted.
    pub seq: u64,
    /// Verified authoritative server timestamp.
    pub server_unix_ts: u64,
    /// Latest policy version reported by server.
    pub latest_policy_version: u64,
    /// Whether a newer policy was pulled and applied.
    pub policy_updated: bool,
    /// Number of verified active grants synchronized.
    pub active_grants_count: usize,
    /// Whether a firewall tamper event was detected and remediated.
    pub firewall_tamper_remediated: bool,
    /// Whether clock tampering was detected during this cycle.
    pub clock_tamper_detected: bool,
    /// Whether a release signed by enough key holders ended enforcement.
    pub unenrolled: bool,
    /// Whether the answer is from after the heartbeat was sent, by the server's signed time. Otherwise
    /// everything that the heartbeat carried is kept and sent again.
    pub acknowledged: bool,
    /// Whether the next heartbeat should follow at once: the queue holds more events than one heartbeat can
    /// carry (after a refused answer, only those that never went out count), or the clock was reported as
    /// unverified and the answer has just verified it.
    pub more_to_report: bool,
    /// When the server would like the next heartbeat. [`vigil_core::next_heartbeat_wait`] limits it.
    pub next_heartbeat_sec: Option<u64>,
}

/// A heartbeat that was not acknowledged.
struct SendFailure {
    error: DaemonError,
    /// Whether the server may have recorded the heartbeat all the same, because only its answer is
    /// missing. Sending that sequence number again would look like a replay.
    maybe_recorded: bool,
    /// Whether the server may be too old to read the heartbeat.
    maybe_unreadable: bool,
}

impl From<DaemonError> for SendFailure {
    fn from(error: DaemonError) -> Self {
        Self {
            error,
            maybe_recorded: true,
            maybe_unreadable: false,
        }
    }
}

/// What makes an agent one particular device.
struct Identity {
    device_id: String,
    user_id: Option<String>,
    device_keypair: DeviceKeypair,
    offline_secret: OfflineSecret,
    server_pk: ServerPublicKey,
}

impl Identity {
    fn offline_verifier(&self) -> OfflineVerifier {
        let short_id = device_short_id(&self.device_id);
        OfflineVerifier::new(
            self.device_id.clone(),
            short_id,
            self.offline_secret.clone(),
        )
    }
}

fn http_client() -> Client {
    http_client_builder().build().expect("HTTP client")
}

fn http_client_builder() -> reqwest::ClientBuilder {
    // Without a limit, a server that accepts a connection and never answers would end reporting.
    Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        // Requests are minutes apart. A connection kept from the last one has often been closed since, and
        // a request that fails on it may or may not have arrived.
        .pool_max_idle_per_host(0)
}

/// Core runtime daemon enforcing signed policies, firewall rules, DNS proxy, heartbeats,
/// clock tamper checks, and offline unlocks.
#[allow(clippy::struct_excessive_bools)]
pub struct DaemonAgent {
    server_url: String,
    http: Client,
    device_id: String,
    /// The user this device belongs to. A state file from before it was recorded does not name one, and
    /// the first policy that is applied does.
    user_id: Option<String>,
    platform: String,
    os_version: String,
    etc: PathBuf,
    /// What `vigil-rights-check` said last, and until when that counts.
    rights_check: Option<(bool, Instant)>,
    device_keypair: DeviceKeypair,
    pinned_moderator_pk: ModeratorPublicKey,
    release_holders: ReleaseKeyHolders,
    server_pk: ServerPublicKey,
    offline_secret: OfflineSecret,
    offline_verifier: OfflineVerifier,
    policy_guard: PolicyVersionGuard,
    clock: DeviceClock,
    /// What the clock has to remember about the answers of the server.
    answer_record: AnswerRecord,
    nft_config: NftablesConfig,
    firewall: FirewallWatchdog,
    system_dns: SystemDns,
    dns_proxy: Arc<DnsProxy>,
    lists: ListFiles,
    list_delivery: ListDelivery,
    active_policy: Option<PolicyBundle>,
    active_policy_sha256: String,
    policy_envelope: Option<SignedEnvelope>,
    active_grants: Vec<UnlockGrant>,
    /// What the browser extension gets to see.
    browser_state: watch::Sender<BrowserState>,
    /// Hashes of the grants last seen that were reported as unreadable.
    unreadable_grants: BTreeSet<String>,
    /// Hashes of the releases and key holder changes last seen that were refused.
    refused_releases: BTreeSet<String>,
    /// Hash of the policy last refused, so that it is reported once.
    refused_policy: Option<String>,
    /// Highest sequence number the server may have seen.
    heartbeat_seq: u64,
    offline_counter: u32,
    pending_offline_challenge: Option<Challenge>,
    pending_events: Outbox,
    store: Option<Arc<StateStore>>,
    /// The person who leaves alone.
    solo_exits: Box<SoloExits>,
    running_clock: RunningClock,
    released: bool,
    /// The server answered that the report of the release does not count.
    release_not_counted: bool,
    unenrolled: bool,
    /// Whether this run of the daemon left the first proof of a release or an exit, so that root has not seen it.
    proof_is_new: bool,
    firewall_unreadable: bool,
    /// When the server last acknowledged a heartbeat, by the device's wall clock.
    last_heartbeat_ack_at: Option<u64>,
    /// As it was last saved.
    pause: PauseState,
    /// Whether the server has said since the start which grants there are. The grants from before are not saved.
    grants_known: bool,
    /// Whether the firewall rules were in force at the last heartbeat. `None` if nobody could tell.
    last_firewall_check: Option<bool>,
    /// Today's app sessions, and the limit events the server has not stored.
    app_limits: AppLimitTracker,
    /// Foreground time not yet acknowledged.
    usage: UsageAggregator,
    /// The time of today by category, for the user's own desktop.
    usage_day: UsageDay,
    /// Whether a sample of the foreground worked since usage was last acknowledged. Without one, no report
    /// is sent, because an empty one would say that nothing happened.
    usage_measured: bool,
    /// Whether a sample failed since that was last acknowledged.
    usage_unread: bool,
    /// Whether something about usage that has to be saved at once is not saved yet.
    usage_unsaved: bool,
    /// Reading of the monotonic clock when the state was last saved for a look or a heartbeat.
    saved_at: u64,
    /// Seconds from the last save of a daemon that ended suddenly, while the foreground could not be read, to the start.
    unread_before_start: Option<u64>,
    /// Reading of the monotonic clock at the last sample of the foreground.
    usage_sampled_at: u64,
    /// Whether [`Self::note_start`] was called.
    start_noted: bool,
    /// When each kind of finding of the browsers was last kept.
    recent_findings: RecentFindings,
    /// Whether the browsers report what they recognise.
    analysis_watch: AnalysisWatch,
    /// What the people here asked of their ally, and whether the server reads that.
    ally_requests: AllyRequests,
    /// The sites that the people here asked for, and the account that may.
    site_requests: SiteRequests,
    site_asking: ask_site::SiteAsking,
    /// The version of the usage report that the server reads, by its last answer, or 0 if it reads none.
    server_usage_version: u32,
    /// The grants for one use that the server still hears about.
    use_reports: UseReports,
    /// Whether the server's last answer said that it reads whether such grants were used.
    server_reads_grant_uses: bool,
    /// Whether usage changed since it was last written to the journal.
    usage_unjournaled: bool,
    /// The browsers that were last reported as not covered. `None` before the first report.
    browsers_reported: Option<BTreeMap<String, BrowserProblem>>,
    /// The browsers that could not be checked the last time.
    browsers_failed: BTreeSet<&'static str>,
    /// What that report said about the extension. `None` if the daemon did not look for it.
    extension_reported: ExtensionFindings,
    extension_watch: ExtensionWatch,
    /// Whether the server's last answer said that it reads what such a report says about the extension.
    server_reads_extension: bool,
    /// Whether the server's last answer said that it reads versions in such a report. `None` before the first one.
    server_reads_versions: Option<bool>,
    /// Whether the server's last answer said that it reads reports about browsers.
    server_reads_browsers: bool,
    /// What was last reported about the denied categories. `None` before the first report.
    categories_reported: Option<CategoryReport>,
    /// Whether the server's last answer said that it reads reports about categories.
    server_reads_categories: bool,
    /// Whether strict limits can be enforced, and what was reported about it.
    limit_watch: LimitWatch,
    /// Which process may be closed. Only the notices are saved: after a restart, whatever runs already counts as one that
    /// ran before.
    closing: AppClosing,
    /// Whether a way to show notices was set up.
    gives_notice: bool,
    /// What the user hears before the last minute of an app, and after it was closed.
    warnings: Warnings,
    /// The look at the screen that the next sample belongs to.
    look: Option<Look>,
    /// Whether the server's last answer said that it reads reports about that.
    server_reads_limits: bool,
    /// What became of the denied apps that were open.
    denied_apps: DeniedApps,
    /// Whether the server's last answer said that it reads reports about them.
    server_reads_denied_apps: bool,
    /// Connections that no allowed DNS answer explains.
    connections: Connections,
    /// What happened that the server has not acknowledged, signed and chained. `None` without a state
    /// directory, or if the journal there could not be opened.
    journal: Option<Journal>,
}

impl DaemonAgent {
    /// Enroll a fresh Linux device against `vigil-server`, verify the pinned Moderator public key,
    /// verify the initial signed policy (if already published) and server timestamp anchor,
    /// and activate `nftables` + local DNS enforcement.
    ///
    /// Nothing is saved, so a restart forgets the device. [`Self::start`] keeps it.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if enrollment, cryptographic verification, or firewall setup fails.
    pub async fn enroll(
        opts: EnrollOptions,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
        firewall_backend: Arc<dyn FirewallBackend>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
    ) -> Result<Self, DaemonError> {
        Self::enroll_with_store(
            opts,
            monotonic_now_secs,
            wall_now_unix_ts,
            firewall_backend,
            upstream_resolver,
            None,
        )
        .await
    }

    /// Continue as the device saved in `store`, or [enroll](Self::enroll) and save the new device if
    /// there is none.
    ///
    /// Continuing needs no server. The saved policy is enforced at once, the sequence number goes on
    /// from the last one, and a `DAEMON_KILLED_RESTARTED` event is queued. The enrollment token is
    /// ignored, and so are a moderator key and key holders other than the ones pinned.
    ///
    /// If [`Self::is_released`] is true afterwards, the device was released before the restart. Nothing
    /// is enforced, and only [`Self::finish_release`] is left to do.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the saved state cannot be used, or if enrollment fails.
    pub async fn start(
        store: StateStore,
        opts: EnrollOptions,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
        firewall_backend: Arc<dyn FirewallBackend>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
    ) -> Result<Self, DaemonError> {
        let Some(state) = store.load()? else {
            if opts.enrollment_token.is_empty() {
                return Err(DaemonError::InvalidState(
                    "no device is enrolled yet, so an enrollment token is needed".to_owned(),
                ));
            }
            return Self::enroll_with_store(
                opts,
                monotonic_now_secs,
                wall_now_unix_ts,
                firewall_backend,
                upstream_resolver,
                Some(store),
            )
            .await;
        };

        let clock = state.resume_clock(wall_now_unix_ts, monotonic_now_secs);
        let DaemonState {
            last_seq,
            offline_counter,
            policy,
            released,
            stopped_cleanly,
            saved_at,
            ..
        } = state;
        let pinned_moderator_pk = ModeratorPublicKey::from_base64url(&state.moderator_pk_b64)?;
        if pinned_moderator_pk != opts.pinned_moderator_pk {
            tracing::error!(
                pinned = pinned_moderator_pk.key_id(),
                configured = opts.pinned_moderator_pk.key_id(),
                "the configured moderator key is not the one pinned at enrollment and is ignored"
            );
        }
        let release_holders = state
            .release_holders
            .unwrap_or_else(|| ReleaseKeyHolders::from_single_key(pinned_moderator_pk.clone()));
        if release_holders.has_only_one_holder() && !released {
            warn_about_single_holder();
        }
        let mut agent = Self::assemble(
            EnrollOptions {
                pinned_moderator_pk,
                release_holders,
                ..opts
            },
            Identity {
                device_id: state.device_id,
                user_id: state.user_id,
                device_keypair: DeviceKeypair::from_secret_base64url(&state.device_key_b64)?,
                offline_secret: OfflineSecret::parse_encoded(&state.offline_secret_b64)?,
                server_pk: ServerPublicKey::from_base64url(&state.server_pk_b64)?,
            },
            clock,
            monotonic_now_secs,
            firewall_backend,
            upstream_resolver,
        );
        agent.use_store(Some(store), state.grant_uses);
        agent.heartbeat_seq = last_seq;
        let (offline_tries, saved_offline_pause) = (state.offline_tries, state.offline_pause);
        agent.pending_events = state.outbox;
        agent.answer_record = state.answer_record;
        agent.unreadable_grants = state.unreadable_grants;
        agent.refused_releases = state.refused_releases;
        agent.refused_policy = state.refused_policy;
        agent.use_reports = state.grant_reports.unwrap_or_default();
        agent.last_heartbeat_ack_at = state.last_heartbeat_ack_at;
        agent.app_limits = state.app_limits;
        agent.usage = state.usage;
        agent.resume_usage_day(state.usage_day, wall_now_unix_ts);
        agent.browsers_reported = state.browsers_reported;
        agent.extension_reported.extension = state.extension_reported;
        agent.extension_reported.pictures = state.unknown_sites_reported;
        agent.categories_reported = state.categories_reported;
        agent.limit_watch = state.limit_watch;
        agent.denied_apps = state.denied_apps;
        agent.resume_connections(state.connection_count, saved_at, wall_now_unix_ts);
        agent.limit_watch.start(agent.usage_sampled_at);
        agent.closing = AppClosing::with_notices(state.notices);
        agent.resume_requests(state.ally_requests, state.site_requests);
        agent.warnings = Warnings::new(state.warned);
        agent.resume_exits(state.solo_exits, released)?;
        agent.release_not_counted = state.release_not_counted;
        if released {
            return Ok(agent);
        }

        if let Some(envelope) = policy {
            agent.restore_policy(envelope, wall_now_unix_ts)?;
        }
        agent.tell_browsers_about_ally_requests();
        let health = agent.clock.check(monotonic_now_secs, wall_now_unix_ts);
        agent.dns_proxy.set_clock_health(health);
        agent.resume_offline(offline_counter, offline_tries, saved_offline_pause, health);
        agent.follow_pause(monotonic_now_secs, wall_now_unix_ts);
        agent.report_restart(health.trusted_now(), stopped_cleanly, saved_at);
        agent.save(false);
        Ok(agent)
    }

    /// Goes on with the `day` that was saved, at `now`.
    fn resume_usage_day(&mut self, day: UsageDay, now: u64) {
        // If the clock was set back meanwhile, nobody knows how long it was.
        self.unread_before_start = day
            .unread_until()
            .map(|until| now.checked_sub(until).unwrap_or(u64::MAX));
        self.usage_day = day;
    }

    /// Report that the daemon started again at `now`, after it last saved its state at `saved_at`.
    fn report_restart(&mut self, now: u64, stopped_cleanly: bool, saved_at: u64) {
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::DaemonKilledRestarted,
            metadata: serde_json::json!({
                "stopped_cleanly": stopped_cleanly,
                "last_saved_at": saved_at,
            }),
        });
    }

    /// Put the saved policy in force after a restart.
    fn restore_policy(
        &mut self,
        envelope: SignedEnvelope,
        wall_now_unix_ts: u64,
    ) -> Result<(), DaemonError> {
        // Verified again, because the file is only as trustworthy as the disk. A policy whose
        // validity ended stays in force until the next one, as it does without a restart.
        let verified = match self.check_policy(&envelope, None) {
            Err(err @ CryptoError::PolicyForAnotherTarget { .. }) => {
                self.report_refused_policy(&envelope, &err, wall_now_unix_ts);
                // Any policy is better than none until the right one arrives. The guard does not
                // count this one, so that its version does not keep the right one out.
                verify_saved_policy(&envelope, &self.pinned_moderator_pk)?
            }
            result => result?,
        };
        if let Some(store) = &self.store {
            let now = self.clock.high_water_unix_ts();
            self.dns_proxy
                .learning()
                .resume(store, &verified.policy, now);
        }
        if let Err(err) = self.adopt_policy(envelope, verified) {
            // The watchdog reports this with the first heartbeat, and keeps trying.
            tracing::error!(error = %err, "could not load the firewall rules");
        }
        Ok(())
    }

    async fn enroll_with_store(
        opts: EnrollOptions,
        monotonic_now_secs: u64,
        wall_now_unix_ts: u64,
        firewall_backend: Arc<dyn FirewallBackend>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
        store: Option<StateStore>,
    ) -> Result<Self, DaemonError> {
        let began = Instant::now();
        check_release_holders(&opts.release_holders, &opts.pinned_moderator_pk)?;
        if opts.release_holders.has_only_one_holder() {
            warn_about_single_holder();
        }
        let device_keypair = DeviceKeypair::generate();
        let url = format!("{}/api/v1/enroll", opts.server_url.trim_end_matches('/'));

        let body = EnrollmentRequest::new(
            opts.enrollment_token.clone(),
            opts.device_name.clone(),
            opts.platform.clone(),
            device_keypair.public_key(),
            protection_tier(people_lack_root(&opts.etc)),
        );
        let body = if ENFORCES_UNLISTED_SITES {
            body.enforcing_unlisted_sites()
        } else {
            body
        };

        let setup_client =
            find_server::client_for_setup(&opts.server_url, upstream_resolver.as_ref()).await;
        let resp = setup_client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| http_error(&e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let reason = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|answer| answer["error"].as_str().map(str::to_owned))
                .unwrap_or(text);
            return Err(DaemonError::EnrollmentRefused { status, reason });
        }

        // From here on the token is used up.
        let answer: EnrollmentAnswer = resp
            .json()
            .await
            .map_err(|e| setup_unfinished(http_error(&e), NEEDS_NEW_TOKEN))?;
        let answered_after = began.elapsed();

        let enrolled = answer
            .verify(&opts.pinned_moderator_pk)
            .map_err(|e| setup_unfinished(e.into(), COMPARE_KEY))?;
        let clock = DeviceClock::at_enrollment(enrolled.server_unix_ts, monotonic_now_secs);
        let mut agent = Self::assemble(
            opts,
            Identity {
                device_id: enrolled.device_id,
                user_id: Some(enrolled.user_id),
                device_keypair,
                offline_secret: enrolled.offline_secret,
                server_pk: enrolled.server_key,
            },
            clock,
            monotonic_now_secs,
            firewall_backend,
            upstream_resolver,
        );
        let own_clock = agent
            .clock
            .clone()
            .check(monotonic_now_secs, wall_now_unix_ts);
        let anchored = agent.clock.anchor(
            enrolled.server_unix_ts,
            monotonic_now_secs,
            answered_after.as_secs(),
            wall_now_unix_ts,
        );
        agent.follow_clock(anchored, false, own_clock);
        if enrolled.server_unix_ts >= anchored.health.trusted_now() {
            agent.note_server_time(enrolled.server_unix_ts);
        }
        // The device has to be saved before anything else can fail.
        agent.use_store(store, GrantUses::default());
        if let Some(store) = &agent.store {
            store
                .remove_release_proof()
                .map_err(|e| setup_unfinished(e.into(), NEEDS_NEW_TOKEN))?;
        }
        agent
            .try_save(false)
            .map_err(|e| setup_unfinished(e.into(), NEEDS_NEW_TOKEN))?;

        if let Some(env) = enrolled.initial_policy {
            let now = agent.clock.high_water_unix_ts();
            let verified = agent.check_policy(&env, Some(now)).map_err(|err| {
                agent.report_refused_policy(&env, &err, now);
                setup_unfinished(err.into(), NEEDS_NEW_RULES)
            })?;
            // The daemon answers no lookups before this is over.
            let usual_client = std::mem::replace(&mut agent.http, setup_client);
            agent.fetch_first_lists(&verified.policy).await;
            agent.http = usual_client;
            agent
                .adopt_policy(env, verified)
                .map_err(|e| setup_unfinished(e, START_AGAIN))?;
        }
        Ok(agent)
    }

    /// An agent for a known device, without a policy and before its first heartbeat.
    fn assemble(
        opts: EnrollOptions,
        identity: Identity,
        clock: DeviceClock,
        monotonic_now_secs: u64,
        firewall_backend: Arc<dyn FirewallBackend>,
        upstream_resolver: Arc<dyn UpstreamResolver>,
    ) -> Self {
        let trusted_now = clock.high_water_unix_ts();
        let mut limit_watch = LimitWatch::default();
        limit_watch.start(monotonic_now_secs);
        let dns_proxy = DnsProxy::new(
            default_placeholder_policy(&identity.device_id),
            ClockHealth::Verified { trusted_now },
            upstream_resolver,
        );
        let daemon_user = &opts.nft_config.daemon_user;
        let connections = Connections::new(&*firewall_backend, daemon_user, &opts.server_url);
        let offline_verifier = identity.offline_verifier();
        Self {
            server_url: opts.server_url.trim_end_matches('/').to_owned(),
            http: http_client(),
            platform: opts.platform,
            os_version: opts.os_version,
            etc: opts.etc,
            rights_check: None,
            device_keypair: identity.device_keypair,
            pinned_moderator_pk: opts.pinned_moderator_pk,
            release_holders: opts.release_holders,
            server_pk: identity.server_pk,
            offline_verifier,
            offline_secret: identity.offline_secret,
            policy_guard: PolicyVersionGuard::default(),
            clock,
            nft_config: opts.nft_config,
            firewall: FirewallWatchdog::new(firewall_backend),
            system_dns: SystemDns::default(),
            dns_proxy: Arc::new(with_host_of_server(dns_proxy, &opts.server_url)),
            lists: ListFiles::new(opts.category_list),
            list_delivery: ListDelivery::default(),
            device_id: identity.device_id,
            user_id: identity.user_id,
            active_policy: None,
            active_policy_sha256: String::new(),
            policy_envelope: None,
            active_grants: Vec::new(),
            browser_state: watch::Sender::default(),
            unreadable_grants: BTreeSet::new(),
            refused_releases: BTreeSet::new(),
            refused_policy: None,
            heartbeat_seq: 0,
            offline_counter: 0,
            pending_offline_challenge: None,
            pending_events: Outbox::default(),
            store: None,
            solo_exits: Box::default(),
            running_clock: RunningClock::default(),
            released: false,
            release_not_counted: false,
            unenrolled: false,
            proof_is_new: false,
            firewall_unreadable: false,
            last_heartbeat_ack_at: None,
            pause: PauseState::Unknown,
            grants_known: false,
            last_firewall_check: None,
            app_limits: AppLimitTracker::default(),
            usage: UsageAggregator::default(),
            usage_day: UsageDay::default(),
            usage_measured: false,
            usage_unread: false,
            usage_unsaved: false,
            saved_at: monotonic_now_secs,
            unread_before_start: None,
            usage_sampled_at: monotonic_now_secs,
            start_noted: false,
            recent_findings: RecentFindings::default(),
            analysis_watch: AnalysisWatch::default(),
            ally_requests: AllyRequests::default(),
            site_requests: SiteRequests::default(),
            site_asking: ask_site::SiteAsking::default(),
            server_usage_version: 0,
            use_reports: UseReports::default(),
            server_reads_grant_uses: false,
            usage_unjournaled: false,
            browsers_reported: None,
            extension_reported: ExtensionFindings::default(),
            extension_watch: ExtensionWatch::default(),
            server_reads_extension: false,
            server_reads_versions: None,
            browsers_failed: BTreeSet::new(),
            server_reads_browsers: false,
            categories_reported: None,
            server_reads_categories: false,
            limit_watch,
            closing: AppClosing::default(),
            gives_notice: false,
            warnings: Warnings::default(),
            look: None,
            server_reads_limits: false,
            denied_apps: DeniedApps::default(),
            server_reads_denied_apps: false,
            connections,
            journal: None,
            answer_record: AnswerRecord::default(),
        }
    }

    /// Verify a policy and check that this device may apply it.
    fn check_policy(
        &mut self,
        envelope: &SignedEnvelope,
        trusted_now: Option<u64>,
    ) -> Result<VerifiedPolicy, CryptoError> {
        let target = PolicyTarget {
            user_id: self.user_id.as_deref(),
            device_id: Some(&self.device_id),
        };
        let verify = if ENFORCES_UNLISTED_SITES {
            PolicyVersionGuard::verify_and_apply_with_unlisted_sites
        } else {
            PolicyVersionGuard::verify_and_apply
        };
        let verified = verify(
            &mut self.policy_guard,
            envelope,
            &self.pinned_moderator_pk,
            target,
            trusted_now,
        )?;
        self.user_id
            .get_or_insert_with(|| verified.policy.user_id.clone());
        Ok(verified)
    }

    /// Enforce `verified` and remember `envelope`, which it was read from.
    fn adopt_policy(
        &mut self,
        envelope: SignedEnvelope,
        verified: VerifiedPolicy,
    ) -> Result<(), DaemonError> {
        // The guard already counts this version as applied, so it is not fetched again. If its firewall
        // rules cannot be loaded, the watchdog reports that and keeps trying.
        let firewall = self
            .firewall
            .apply_policy(&verified.policy, &self.nft_config);
        let now = self.clock.high_water_unix_ts();
        let (lists, events) = self
            .lists
            .load(&verified.policy, self.store.as_deref(), now);
        self.remove_unused_lists(&verified.policy);
        self.pending_events.extend(events);
        self.dns_proxy
            .learning()
            .follow_policy(&verified.policy, now);
        self.save_learning_week(now, false);
        self.dns_proxy
            .update_policy(verified.policy.clone(), self.active_grants.clone(), lists);
        self.active_policy_sha256 = verified.payload_sha256_hex;
        let user_id = verified.policy.user_id.clone();
        self.active_policy = Some(verified.policy);
        // A restart may bring back one for another user. The extension would keep that and refuse the right one.
        if self.user_id.as_deref() == Some(user_id.as_str()) {
            self.browser_state
                .send_modify(|state| state.set_policy(&envelope));
        }
        self.policy_envelope = Some(envelope);
        self.save(false);
        Ok(firewall?)
    }

    /// Bring the notes of the learning week up to date on the disk, or remove them there. Whatever fails is tried again.
    fn save_learning_week(&self, now: u64, is_last: bool) {
        let learning = self.dns_proxy.learning();
        if let Err(err) = learning.save(self.store.as_deref(), now, is_last) {
            tracing::warn!(error = %err, "could not save the notes of the learning week");
        }
    }

    /// End the learning week if it is time, look for reasons why its notes can lack something, and save them. Called with
    /// each [`Self::checkpoint`], and not with the heartbeat, which can come a quarter of an hour later.
    /// `computer_up_secs` is how long the computer has been on, if that is known. `look` is `None` if the daemon has no
    /// socket for the browser extension.
    pub fn follow_learning_week(
        &mut self,
        computer_up_secs: Option<u64>,
        look: Option<&ExtensionLook>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        // The next heartbeat finds and reports whatever is wrong with the clock.
        let health = self.clock.peek(monotonic_secs, wall_unix_ts);
        let now = health.trusted_now();
        let section = self
            .active_policy
            .as_ref()
            .and_then(|policy| policy.unlisted_sites.as_ref());
        if section.is_some_and(|section| section.starts_at.is_some()) {
            self.dns_proxy.set_clock_health(health);
        }
        // What a grant for one use opens is noted as ever.
        let is_paused = self.paused_until(now).is_some();
        let learning = self.dns_proxy.learning();
        if is_paused {
            learning.miss(Gap::Paused, now);
        }
        let lacks_extension = look.is_none_or(ExtensionLook::lacks_extension);
        learning.follow(computer_up_secs, lacks_extension, now);
        self.save_learning_week(now, false);
    }

    /// When the last of the pauses that run at `now` ends.
    pub(super) fn paused_until(&self, now: u64) -> Option<u64> {
        let pauses = self.active_grants.iter().filter(|grant| {
            matches!(
                grant.scope,
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass
            ) && grant.is_active_at(Some(&self.device_id), now)
        });
        pauses.map(|grant| grant.expires_at).max()
    }

    /// Look whether a pause runs, and save it if that changed.
    pub fn follow_pause(&mut self, monotonic_secs: u64, wall_unix_ts: u64) {
        if self.released || self.unenrolled {
            return;
        }
        let health = self.clock.peek(monotonic_secs, wall_unix_ts);
        let pruned = self.prune_expired_offline_pauses(health.trusted_now());
        let pause = if health.is_tampered() {
            // Then it depends on the policy whether grants count.
            PauseState::Unknown
        } else {
            match self.paused_until(health.trusted_now()) {
                Some(until) => PauseState::Until(until),
                None if self.grants_known => PauseState::None,
                None => PauseState::Unknown,
            }
        };
        if self.pause != pause || pruned {
            self.pause = pause;
            self.save(false);
        }
    }

    /// Whether a pause ran when [`Self::follow_pause`] last looked.
    #[must_use]
    pub const fn pause(&self) -> PauseState {
        self.pause
    }

    /// Remove the delivered lists that `policy` does not use, once all of its own are here.
    fn remove_unused_lists(&self, policy: &PolicyBundle) {
        if let Some(store) = &self.store
            && self.lists.is_ready_for(policy, Some(store))
            && let Err(err) = store.remove_category_lists_except(&digests_of(policy))
        {
            tracing::warn!(error = %err, "could not remove old lists");
        }
    }

    /// Take over the time in `answer`, which came `answered_after` the clocks were read, which was at `asked_at`.
    /// Report what is wrong with it.
    fn take_answer(
        &mut self,
        answer: &VerifiedHeartbeatAnswer,
        asked_at: u64,
        answered_after: Duration,
        wall_unix_ts: u64,
    ) -> AnswerTaken {
        let was_confirmed = self.clock.is_confirmed();
        let own_clock = self.clock.clone().check(asked_at, wall_unix_ts);
        let taken = self.clock.take_answer(
            answer,
            &mut self.answer_record,
            asked_at,
            answered_after.as_secs(),
            wall_unix_ts,
        );
        self.follow_clock(taken.anchored, was_confirmed, own_clock);
        for finding in &taken.findings {
            let (kind, severity, metadata) = finding.event();
            tracing::warn!(%metadata, "the server's answer has to be reported");
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: taken.anchored.health.trusted_now(),
                severity,
                kind,
                metadata,
            });
        }
        if taken.acknowledged {
            self.note_server_time(answer.answer.server_unix_ts);
        }
        taken
    }

    /// Have everything go by trusted time as the server's answer left it. Before, the clock said `own_clock`, and
    /// `was_confirmed` whether the server had confirmed that.
    fn follow_clock(&mut self, anchored: Anchored, was_confirmed: bool, own_clock: ClockHealth) {
        // First, so that nothing begins by the old time any more.
        self.dns_proxy.set_clock_health(anchored.health);
        if anchored.set_back_secs > 0 {
            self.shorten_what_runs(anchored.set_back_secs, anchored.health.trusted_now());
        }
        if !was_confirmed && self.clock.is_confirmed() {
            self.app_limits
                .confirm_time(anchored.health.trusted_now(), own_clock.trusted_now());
        }
    }

    /// Trusted time was set back by `secs` to `now`, or waits there for as long. Whatever was begun by it ends that
    /// much sooner, so that it does not last longer than it would have.
    fn shorten_what_runs(&mut self, secs: u64, now: u64) {
        self.dns_proxy.grant_ledger().set_back(secs);
        self.app_limits.set_back(secs, now);
        for grant in &mut self.active_grants {
            grant.set_back_offline(secs);
        }
        self.dns_proxy.update_grants(self.active_grants.clone());
    }

    fn use_store(&mut self, store: Option<StateStore>, uses: GrantUses) {
        self.journal = store.as_ref().and_then(|store| {
            let public_key = self.device_keypair.public_key();
            store
                .journal(&self.device_id, public_key, MAX_JOURNAL_BYTES)
                .inspect_err(|err| {
                    tracing::error!(
                        error = %err,
                        "could not open the journal; gaps from now on cannot be explained"
                    );
                })
                .ok()
        });
        self.store = store.map(Arc::new);
        self.dns_proxy
            .grant_ledger()
            .resume(uses, self.store.as_ref());
    }

    /// Save the state, or return why that failed.
    fn try_save(&self, stopped_cleanly: bool) -> Result<(), StateError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        if self.unenrolled
            && self.pending_events.is_empty()
            && !self.release_not_counted
            && !self.has_unreported_exit()
        {
            // Nothing is left to remember. `forget_reported_release` removes the file.
            return Ok(());
        }
        let mut state = DaemonState::new(
            self.device_id.clone(),
            self.device_keypair.secret_base64url(),
            self.offline_secret.to_base64url(),
            self.pinned_moderator_pk.to_base64url(),
            self.server_pk.to_base64url(),
            self.release_holders.clone(),
        );
        state.user_id.clone_from(&self.user_id);
        state.last_seq = self.heartbeat_seq;
        state.offline_counter = self.offline_counter;
        state
            .offline_tries
            .clone_from(self.offline_verifier.tries());
        state.offline_pause = self.active_offline_pause();
        state.clock_high_water = self.clock.high_water_unix_ts();
        state.clock_confirmed = Some(self.clock.confirmed_unix_ts());
        state.answer_record.clone_from(&self.answer_record);
        state.policy.clone_from(&self.policy_envelope);
        state.outbox = self.pending_events.clone();
        state.unreadable_grants.clone_from(&self.unreadable_grants);
        state.refused_releases.clone_from(&self.refused_releases);
        state.refused_policy.clone_from(&self.refused_policy);
        state.grant_reports = Some(self.use_reports.clone());
        state.last_heartbeat_ack_at = self.last_heartbeat_ack_at;
        state.pause = self.pause;
        state.app_limits.clone_from(&self.app_limits);
        state.usage.clone_from(&self.usage);
        state.usage_day.clone_from(&self.usage_day);
        state.browsers_reported.clone_from(&self.browsers_reported);
        state
            .extension_reported
            .clone_from(&self.extension_reported.extension);
        state
            .unknown_sites_reported
            .clone_from(&self.extension_reported.pictures);
        state
            .categories_reported
            .clone_from(&self.categories_reported);
        state.limit_watch.clone_from(&self.limit_watch);
        state.denied_apps.clone_from(&self.denied_apps);
        state.connection_count.clone_from(&self.connections.count);
        state.notices.clone_from(self.closing.notices());
        state.ally_requests.clone_from(&self.ally_requests);
        state.site_requests.clone_from(&self.site_requests);
        state.warned.clone_from(self.warnings.given());
        state.solo_exits.clone_from(&self.solo_exits);
        state.released = self.released;
        state.release_not_counted = self.release_not_counted;
        state.stopped_cleanly = stopped_cleanly;
        state.saved_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.dns_proxy.grant_ledger().save(store, state)
    }

    /// Save the state. A failure is logged and does not stop the daemon: reporting goes on from memory. Returns whether
    /// it worked.
    fn save(&self, stopped_cleanly: bool) -> bool {
        self.try_save(stopped_cleanly)
            .inspect_err(|err| tracing::error!(error = %err, "could not save the daemon's state"))
            .is_ok()
    }

    /// As [`Self::save`], and remember that this was at `monotonic_secs`.
    fn save_at(&mut self, monotonic_secs: u64) -> bool {
        let is_saved = self.save(false);
        if is_saved {
            self.saved_at = monotonic_secs;
        }
        is_saved
    }

    /// Move what the DNS proxy recorded into the queue. Returns whether there was anything.
    fn collect_telemetry(&mut self) -> bool {
        let (counters, events) = self.dns_proxy.drain_telemetry();
        let any = counters != TelemetryCounters::default() || !events.is_empty();
        self.pending_events.add_counters(&counters);
        self.pending_events.extend(events);
        any
    }

    /// Look again for the lists that the policy names and that are not loaded. Returns whether that queued an
    /// event.
    fn recheck_lists(&mut self) -> bool {
        let Some(policy) = &self.active_policy else {
            return false;
        };
        let now = self.clock.high_water_unix_ts();
        let (lists, events) = self.lists.load(policy, self.store.as_deref(), now);
        self.dns_proxy.set_lists(lists);
        let queued = !events.is_empty();
        self.pending_events.extend(events);
        queued
    }

    /// Queue a report about the denied categories, once for each policy and state of the list. Returns
    /// whether that queued an event.
    ///
    /// The first report waits until the server says that it reads these reports.
    fn report_categories(&mut self) -> bool {
        let Some(policy) = &self.active_policy else {
            return false;
        };
        if self.released || self.unenrolled {
            return false;
        }
        let report = self.lists.check_categories(policy);
        if !report.is_due(
            self.categories_reported.as_ref(),
            self.server_reads_categories,
        ) {
            return false;
        }
        if report.has_problem() {
            tracing::warn!(
                not_blocked = ?report.not_blocked,
                incomplete = ?report.incomplete,
                "the list blocks nothing, or not all that it should, for denied categories"
            );
        }
        let kind = report.kind();
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: self.clock.high_water_unix_ts(),
            severity: kind.report_rule().min_severity,
            kind,
            metadata: serde_json::json!(report),
        });
        self.categories_reported = Some(report);
        true
    }

    /// The strict rules of the policy in force are what the reports about limits are about. Returns whether there are
    /// any.
    fn follow_limits(&mut self) -> bool {
        let policy = self.active_policy.as_ref();
        let Some(policy) = policy.filter(|_| !self.released && !self.unenrolled) else {
            return false;
        };
        self.limit_watch.follow_policy(policy, self.gives_notice);
        has_strict_rules(policy)
    }

    /// Whether it is time to ask the helper that ends programs whether it works. [`Self::note_closer_test`] takes the
    /// answer.
    pub fn is_closer_test_due(&mut self) -> bool {
        self.follow_limits() && self.limit_watch.is_test_due()
    }

    /// Note what the helper answered.
    pub fn note_closer_test(&mut self, result: Result<(), LimitProblemReason>) {
        self.limit_watch.note_test(result);
    }

    /// Say when the next sample was taken, and which process it found in front. Without this nothing is closed.
    pub fn begin_look(&mut self, look: Look) {
        self.look = Some(look);
    }

    /// An administrator set up a way to show notices. From here on an app that runs is closed too, after its notice.
    pub fn give_notices(&mut self) {
        self.gives_notice = true;
        self.limit_watch.forget_rules();
    }

    /// The notices for the user of the session in front.
    #[must_use]
    pub fn notices(&mut self, monotonic_secs: u64, wall_unix_ts: u64) -> Vec<NoticeFor> {
        if self.released || self.unenrolled {
            return Vec::new();
        }
        let notices = self.closing.notices();
        let mut all = notices.to_show();
        all.extend(self.warnings.to_show(notices.account_in_front()));
        self.name_as_in_rules(&mut all);
        self.offer_to_ask_ally(&mut all, monotonic_secs, wall_unix_ts);
        all
    }

    /// The address of the console on the server of this device.
    #[must_use]
    pub fn console_address(&self) -> Option<String> {
        console_address(&self.server_url)
    }

    /// Give the apps in `notices` the names that the ally wrote, and say which of them the rules always close.
    fn name_as_in_rules(&self, notices: &mut [NoticeFor]) {
        let Some(policy) = &self.active_policy else {
            return;
        };
        for notice in notices {
            notice.always = closes_denied_app(&policy.apps, notice.app.as_str());
            let name = name_in_rules(&policy.apps, notice.app.as_str());
            // One that no app ID can hold is told as the device knows the app.
            if let Some(Ok(name)) = name.map(|name| AppId::try_from(name.to_owned())) {
                notice.app = name;
            }
        }
    }

    /// How long after `uptime`, on the clock of [`Look`], the next notice will be over.
    #[must_use]
    pub fn next_notice_ends_in(&self, uptime: u64) -> Option<Duration> {
        self.closing.notices().next_end(uptime)
    }

    /// The process that the last sample found to close, if any. Whoever takes it has to give the order, and pass the
    /// answer to [`Self::note_close`].
    pub fn take_close_job(&mut self) -> Option<CloseJob> {
        let job = self.closing.take_job();
        job.filter(|_| !self.released && !self.unenrolled)
    }

    /// The window of `job` was asked to close, and its time for that is over. Returns the job if the order has to follow.
    /// It does not if the app may run by now, or if its process also serves others.
    pub fn close_after_asking(
        &mut self,
        mut job: CloseJob,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Option<CloseJob> {
        if self.released || self.unenrolled {
            return None;
        }
        let at = self.moment_of_look(utc_offset_min, monotonic_secs, wall_unix_ts);
        let (evaluator, single_use) = self.app_evaluators();
        let denied = if job.had_notice {
            self.denied_while_running(&evaluator, &single_use, &job.app, at)
        } else {
            self.denied_when_opened(&evaluator, &single_use, &job.app, at)
        };
        let Some((_, limit_id)) = denied else {
            if !job.had_notice {
                self.closing.let_go(&job.app);
            }
            return None;
        };
        job.limit_id = limit_id;
        if job.only_window {
            self.closing.note_window_asked(job);
            return None;
        }
        Some(job)
    }

    /// Note at `uptime`, on the clock of [`Look`], what the helper answered to the order of `job`. Returns whether to
    /// look at the screen again soon.
    pub fn note_close(
        &mut self,
        job: &CloseJob,
        answer: Result<CloserAnswer, LimitProblemReason>,
        uptime: u64,
    ) -> bool {
        // No name: the log is no place for what somebody uses.
        tracing::info!(
            pid = job.order.pid,
            limit_id = job.limit_id,
            ?answer,
            "an app is denied"
        );
        match self.closing.finish(job, answer, uptime) {
            Outcome::Closed { is_enforced } => {
                self.app_limits.closed(&job.app);
                self.usage_unsaved = true;
                self.tell_closed(job, uptime);
                self.count_closed(&job.app);
                // Another denied app may still be open.
                if is_enforced
                    && (job.limit_id != DENIED_APPS_RULE || self.denied_apps.none_is_open())
                {
                    self.limit_watch.note_enforced(&job.limit_id);
                }
                true
            }
            Outcome::Changed => true,
            Outcome::Failed(problem) => {
                self.limit_watch.note_failed(&job.limit_id, problem);
                self.count_not_closed(&job.app, Some(&job.order), problem);
                false
            }
        }
    }

    /// Whether the policy says to close `app` because it denies it by name.
    fn closes_by_name(&self, app: &AppId) -> bool {
        let policy = self.active_policy.as_ref();
        policy.is_some_and(|policy| closes_denied_app(&policy.apps, app.as_str()))
    }

    /// `app` as the ally named it, if the policy says to close it for that.
    fn denied_as(&self, app: &AppId) -> Option<AppId> {
        let apps = &self.active_policy.as_ref()?.apps;
        let name = denied_name_to_close(apps, app.as_str())?;
        // A name that no app ID can hold is reported as the device knows the app.
        Some(AppId::try_from(name.to_owned()).unwrap_or_else(|_| app.clone()))
    }

    /// Count that `app` was closed, if the policy denies it by name. It does not matter which rule closed it.
    fn count_closed(&mut self, app: &AppId) {
        if let Some(app) = self.denied_as(app) {
            self.denied_apps.note_closed(&app);
            self.usage_unsaved = true;
        }
    }

    /// Count that the process of `order`, which is `app`, was not closed, if the policy denies it by name.
    fn count_not_closed(
        &mut self,
        app: &AppId,
        order: Option<&CloseOrder>,
        problem: LimitProblemReason,
    ) {
        if let Some(app) = self.denied_as(app) {
            self.denied_apps.note_not_closed(&app, order, problem);
            self.usage_unsaved = true;
        }
    }

    /// Queue what the ally has to know about denied apps that were open. Returns whether that queued an event.
    ///
    /// The reports wait until the server says that it reads them.
    fn report_denied_apps(&mut self) -> bool {
        if !self.server_reads_denied_apps || self.released || self.unenrolled {
            return false;
        }
        let reports = self.denied_apps.take_reports();
        for (severity, report) in &reports {
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: self.clock.high_water_unix_ts(),
                severity: *severity,
                kind: report.kind(),
                metadata: serde_json::json!(report),
            });
        }
        !reports.is_empty()
    }

    /// Tell whoever used the app of `job` that it was closed at `uptime`, on the clock of [`Look`].
    fn tell_closed(&mut self, job: &CloseJob, uptime: u64) {
        if let Some(account) = job.account().filter(|_| self.gives_notice) {
            self.warnings.note_closed(&job.app, account, uptime);
        }
    }

    /// Queue a report about each problem that keeps a strict limit from being enforced, once for each policy, or that
    /// limits are enforced. Returns whether that queued an event.
    ///
    /// The first report waits until the server says that it reads these reports.
    fn report_limits(&mut self) -> bool {
        let too_early = !self.limit_watch.has_reported() && !self.server_reads_limits;
        if !self.follow_limits() || too_early {
            return false;
        }
        let reports = self.limit_watch.take_reports();
        for report in &reports {
            if report.problem.is_some() {
                tracing::warn!(
                    limit_id = report.limit_id.as_deref(),
                    problem = ?report.problem,
                    "a strict limit is not enforced"
                );
            } else {
                tracing::info!("strict limits are enforced");
            }
            let kind = report.kind();
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: self.clock.high_water_unix_ts(),
                severity: kind.report_rule().min_severity,
                kind,
                metadata: serde_json::json!(report),
            });
        }
        !reports.is_empty()
    }

    /// Save what happened since the last heartbeat, so that a sudden end loses little of it. A list that was
    /// missing is looked for again.
    pub fn checkpoint(&mut self) {
        if let Err(err) = self.continue_list_delivery() {
            tracing::error!(error = %err, "could not apply the policy that waited for its lists");
        }
        let list_reported = self.recheck_lists();
        let reported = self.report_categories()
            | self.report_limits()
            | self.report_denied_apps()
            | self.look_at_connections_if_due(self.usage_sampled_at)
            | self.look_at_system_dns(false);
        if self.collect_telemetry() || self.usage_unsaved || list_reported || reported {
            self.usage_unsaved = !self.save_at(self.usage_sampled_at);
        }
    }

    /// Count the time since the last sample, by the monotonic clock at `monotonic_secs`, for what
    /// `sample` found, or nothing if the foreground could not be read. More than twice
    /// [`USAGE_SAMPLE_INTERVAL`] is not counted for it, because after a longer wait nobody knows. A report says
    /// that this time could not be read.
    pub fn record_usage(
        &mut self,
        sample: Option<&ForegroundSample>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        let utc_offset_min = sample.map(|sample| sample.utc_offset_min);
        self.record_usage_beside(sample, None, utc_offset_min, monotonic_secs, wall_unix_ts);
    }

    /// As [`Self::record_usage`]. `browsing` is what the page is for that the user looks at, if a browser says that
    /// they look at it. Time that `sample` finds in a browser counts for that category. Where there is no `sample`,
    /// the time counts for that category in a browser without a name. `utc_offset_min` is how many minutes local
    /// time is ahead of UTC, if that is known.
    pub fn record_usage_beside(
        &mut self,
        sample: Option<&ForegroundSample>,
        browsing: Option<AppCategory>,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        let before = (
            self.usage.clone(),
            self.app_limits.clone(),
            self.usage_day.is_unread(),
        );
        self.count_look(
            sample,
            browsing,
            utc_offset_min,
            monotonic_secs,
            wall_unix_ts,
        );
        let is_unread = self.usage_day.is_unread();
        // Unread time alone is no reason: `note_unread_before_start` finds it again after a sudden end. Without use, the
        // usage changes only when an hour begins.
        self.usage_unsaved |= (!is_unread && self.usage != before.0)
            || self.app_limits != before.1
            || is_unread != before.2
            || monotonic_secs.saturating_sub(self.saved_at) >= QUIET_SAVE_SECS;
    }

    /// Count the time since the last sample, see [`Self::record_usage_beside`].
    fn count_look(
        &mut self,
        sample: Option<&ForegroundSample>,
        browsing: Option<AppCategory>,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        let passed = monotonic_secs.saturating_sub(self.usage_sampled_at);
        let elapsed = passed.min(2 * USAGE_SAMPLE_INTERVAL.as_secs());
        self.usage_sampled_at = monotonic_secs;
        let look = self.look.take();
        let read = foreground_read(sample, look.as_ref());
        self.limit_watch.note_foreground(read, monotonic_secs);
        if let Some(look) = &look {
            self.closing
                .begin_look(look.uptime, read != ForegroundRead::No);
        } else {
            self.closing.forget_denials();
        }
        if passed > elapsed {
            // The clock stands still while the computer sleeps, so the daemon was held up.
            let held_up = u32::try_from(passed - elapsed).unwrap_or(u32::MAX);
            let until = wall_unix_ts.saturating_sub(elapsed);
            self.usage.record_unread(until, utc_offset_min, held_up);
            self.usage_day
                .note_unknown(passed - elapsed, until, utc_offset_min);
            self.usage_unread = true;
            self.usage_unsaved = true;
        }
        let Some(sample) = sample else {
            self.count_without_sample(browsing, utc_offset_min, elapsed, wall_unix_ts);
            self.warnings.take_back();
            if utc_offset_min.is_some() {
                let (evaluator, single_use) = self.app_evaluators();
                let at = self.moment_of_look(utc_offset_min, monotonic_secs, wall_unix_ts);
                self.note_denials(&evaluator, &single_use, at);
                self.follow_notices(&evaluator, &single_use, None, false, at);
            } else {
                // Without the local time nobody knows whether an app was allowed meanwhile.
                self.closing.forget_denials();
            }
            match utc_offset_min.filter(|_| browsing.is_some()) {
                Some(offset) => self.usage_day.note(browsing, elapsed, wall_unix_ts, offset),
                None => self
                    .usage_day
                    .note_unknown(elapsed, wall_unix_ts, utc_offset_min),
            }
            self.follow_websites(
                None,
                browsing,
                utc_offset_min,
                elapsed,
                monotonic_secs,
                wall_unix_ts,
            );
            return;
        };
        let nothing_named = AppsConfig::default();
        let named = self
            .active_policy
            .as_ref()
            .map_or(&nothing_named, |policy| &policy.apps);
        let own_names = [sample.app.clone(), sample.package.clone()];
        let sample = &ForegroundSample {
            app: sample.app.as_ref().map(|process| {
                let (package, class) = (sample.package.as_ref(), sample.window_class.as_ref());
                identify_app(process, package, class, named)
            }),
            ..sample.clone()
        };
        let app = sample.app.as_ref().filter(|_| !sample.idle);
        let by_name = app.is_some_and(|app| {
            let mut own_names = own_names.iter().flatten();
            own_names.any(|name| app.as_str().eq_ignore_ascii_case(name.as_str()))
        });
        let front = look.as_ref().and_then(|look| look.front.as_ref());
        let front = front.map(|front| (front, by_name));
        let own_category = app.map(|app| categorize_app(app).0);
        let browsing = browsing.filter(|_| own_category == Some(AppCategory::Browsers));
        let elapsed_secs = u32::try_from(elapsed).unwrap_or(u32::MAX);
        let offset = sample.utc_offset_min;
        if let (Some(app), Some(category)) = (app, browsing) {
            self.usage
                .record_browsing(wall_unix_ts, offset, elapsed_secs, app, category);
        } else {
            self.usage
                .record(wall_unix_ts, offset, elapsed_secs, app, sample.idle);
        }
        self.usage_measured = true;
        self.usage_unsaved |= app.is_some();
        self.usage_unjournaled = true;
        self.usage_day
            .note(browsing.or(own_category), elapsed, wall_unix_ts, offset);
        self.usage_day.note_read();
        self.follow_foreground(sample, front, elapsed, monotonic_secs, wall_unix_ts);
        self.follow_websites(
            app,
            browsing,
            Some(offset),
            elapsed,
            monotonic_secs,
            wall_unix_ts,
        );
    }

    /// Count `elapsed_secs` in which the foreground could not be read for `browsing`, if a browser says that the user
    /// looks at it, and otherwise as unread.
    ///
    /// A server from before [`UsageReport::hours`] could not show that the rest of the day is unknown, and the day
    /// would look fully measured. For such a server, and until one has answered, all of it is unread.
    fn count_without_sample(
        &mut self,
        browsing: Option<AppCategory>,
        utc_offset_min: Option<i32>,
        elapsed_secs: u64,
        wall_unix_ts: u64,
    ) {
        let secs = u32::try_from(elapsed_secs).unwrap_or(u32::MAX);
        let told = browsing.zip(utc_offset_min);
        self.usage_unsaved |= told.is_some();
        if let Some((category, offset)) =
            told.filter(|_| elapsed_secs > 0 && self.server_usage_version >= 2)
        {
            self.usage
                .record_browsing(wall_unix_ts, offset, secs, &unnamed_browser(), category);
            self.usage_measured = true;
            self.usage_unjournaled = true;
        } else {
            self.usage.record_unread(wall_unix_ts, utc_offset_min, secs);
            self.usage_unread |= elapsed_secs > 0;
        }
    }

    /// Say once after the start, before the first sample, how long the computer has been on, if that is known. If the
    /// last daemon ended suddenly while the foreground could not be read, it had not saved all of that time. Everything
    /// since the last save then counts as time that could not be read, but not the time that the computer was off.
    pub fn note_unread_before_start(
        &mut self,
        computer_up_secs: Option<u64>,
        utc_offset_min: Option<i32>,
        wall_unix_ts: u64,
    ) {
        let Some(since_saved) = self.unread_before_start.take() else {
            return;
        };
        let secs = since_saved
            .min(computer_up_secs.map_or(u64::MAX, |up| up.saturating_add(MAX_UNSAVED_SECS)))
            .min(u64::from(MAX_USAGE_AGE_DAYS) * 86_400);
        let secs = u32::try_from(secs).unwrap_or(u32::MAX);
        self.usage.record_unread(wall_unix_ts, utc_offset_min, secs);
        self.usage_unread = true;
        self.usage_unsaved = true;
    }

    /// Say once after the start, before the first sample, how long the computer has been on, if that is known. The time
    /// in which it was on and this did not run was not measured. It counts only for what the user sees of today.
    pub fn note_start(
        &mut self,
        computer_up_secs: Option<u64>,
        utc_offset_min: i32,
        wall_unix_ts: u64,
    ) {
        if !std::mem::replace(&mut self.start_noted, true) {
            self.usage_day
                .note_start(wall_unix_ts, utc_offset_min, computer_up_secs);
        }
    }

    /// What the user may see about today at their own desktop, or `None` if the local day is unknown.
    pub fn usage_today(
        &mut self,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Option<UsageToday> {
        let offset = utc_offset_min?;
        self.usage_day.start(wall_unix_ts, offset);
        let at = Moment {
            clock: self.clock.peek(monotonic_secs, wall_unix_ts),
            utc_offset_min,
            confirmed: self.clock.is_confirmed(),
        };
        // The limits go by the trusted time, which stands still while the computer sleeps. Until it is corrected
        // they may still be at yesterday.
        let same_day = local_day(at.clock.trusted_now(), offset) == local_day(wall_unix_ts, offset);
        let limits = self.active_policy.iter().flat_map(|p| &p.apps.limits);
        let budgets = limits.filter_map(|limit| self.budget_today(limit, same_day, at));
        Some(UsageToday {
            budgets: budgets.collect(),
            firewall_enforced: self.last_firewall_check(),
            last_heartbeat_ack_at: self.last_heartbeat_ack_at,
            pause: self.pause,
            ..self.usage_day.totals(wall_unix_ts, offset)
        })
    }

    /// What is known of the daily budget of `limit`, if it has one. `same_day` is whether the limits are at the day that
    /// the usage is counted for.
    fn budget_today(&self, limit: &AppLimit, same_day: bool, at: Moment) -> Option<BudgetToday> {
        let budget_secs = u64::from(limit.daily_budget_minutes?) * 60;
        let counted = self.app_limits.used_on_day(limit, at);
        Some(BudgetToday::new(
            limit.id.clone(),
            budget_secs,
            counted.filter(|_| same_day),
            self.usage_day.not_measured_secs() + self.app_limits.uncounted_browser_secs(limit),
            self.usage_day.foreground_read(),
        ))
    }

    /// Tell the app limits what `sample` found after `elapsed_secs`, and find out whether that has to be closed. `front`
    /// is the process, if it is known, and whether it has the name of the app.
    fn follow_foreground(
        &mut self,
        sample: &ForegroundSample,
        front: Option<(&FrontProcess, bool)>,
        elapsed_secs: u64,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        if self.released || self.unenrolled {
            return;
        }
        let at = self.moment_of_look(Some(sample.utc_offset_min), monotonic_secs, wall_unix_ts);
        let (evaluator, single_use) = self.app_evaluators();
        self.denied_apps.follow(
            local_day(at.clock.trusted_now(), sample.utc_offset_min),
            evaluator.policy().policy_version,
            self.server_reads_denied_apps,
            at.clock.trusted_now(),
        );
        let in_front = sample.app.as_ref().filter(|_| !sample.idle).zip(front);
        let is_certain = in_front.is_some() || (sample.app.is_none() && !sample.idle);
        if is_certain
            && let Some(job) = self
                .closing
                .take_closed_window(in_front.map(|(app, (front, _))| (front, app)))
        {
            self.app_limits.closed(&job.app);
            self.count_closed(&job.app);
            if let Some(uptime) = self.closing.looked_at() {
                self.tell_closed(&job, uptime);
            }
        }
        self.app_limits
            .set_with_notice(self.closing.apps_with_notice());
        let ledger = self.dns_proxy.grant_ledger();
        let denied = app_sessions::follow(
            &mut self.app_limits,
            &evaluator,
            |app| first_permitted(&single_use, ledger, app, at),
            Some(sample),
            elapsed_secs,
            at,
        );
        self.follow_limits();
        self.note_denials(&evaluator, &single_use, at);

        let mut ran_on = Vec::new();
        let mut denied_ran_on = None;
        for denied in &denied {
            let of_app = in_front.filter(|(app, _)| **app == denied.app);
            let (app, decision) = (&denied.app, &denied.decision);
            let Some(mut limit_id) = rule_that_denied(&evaluator, app, decision) else {
                continue;
            };
            let mut verdict = Verdict::RanBefore;
            if let Some((_, front)) = of_app {
                verdict = self.verdict(front, app, decision, &limit_id);
                // It was there when the user came back to it. The opens and the cool-down do not close it, but something
                // else may.
                if matches!(verdict, Verdict::RanBefore | Verdict::FirstInFront)
                    && is_about_opening(decision)
                    && let Some((decision, id)) =
                        self.denied_while_running(&evaluator, &single_use, app, at)
                {
                    verdict = self.verdict(front, app, &decision, &id);
                    limit_id = id;
                }
                self.note_verdict(verdict, (front.0, app), &limit_id, at);
            }
            let stays = matches!(verdict, Verdict::RanBefore | Verdict::FirstInFront);
            if stays && !denied.has_opened {
                ran_on.push(limit_id);
                if let Some(app) = self.denied_as(app) {
                    let order = of_app.and_then(|(_, (front, _))| front.order.as_ref());
                    denied_ran_on = Some((app, order));
                }
            }
        }
        self.usage_unsaved |= self
            .denied_apps
            .note_ran_on(denied_ran_on.as_ref().map(|(app, order)| (app, *order)));
        self.limit_watch
            .note_denied(ran_on.iter().map(String::as_str));
        self.follow_notices(&evaluator, &single_use, in_front, !sample.idle, at);
        self.follow_warnings(
            in_front.filter(|_| is_certain),
            is_certain,
            at,
            wall_unix_ts,
        );

        let Some((app, front)) = in_front else {
            return;
        };
        let is_denied = denied.iter().any(|denied| {
            denied.app == *app && !stays_open(&evaluator, app.as_str(), &denied.decision)
        });
        if is_denied {
            // Judged above.
        } else if self.closing.opened_denied(front.0) {
            self.judge_open_again(&evaluator, &single_use, app, front, at);
        } else {
            self.closing.forget_asked(app);
        }
        self.closing.note_front(front.0, app, categorize_app(app).0);
    }

    /// Go on with the notices for the apps that ran before they were denied. `is_in_use` is whether the user is there.
    fn follow_notices(
        &mut self,
        evaluator: &PolicyEvaluator,
        single_use: &PolicyEvaluator,
        in_front: Option<(&AppId, (&FrontProcess, bool))>,
        is_in_use: bool,
        at: Moment,
    ) {
        if !self.gives_notice || self.released || self.unenrolled {
            return;
        }
        if let Some((app, (front, by_name))) = in_front {
            let category = categorize_app(app).0.as_str();
            let is_covered = self.closes_by_name(app)
                || evaluator
                    .strict_rule_for(app.as_str(), &[category])
                    .is_some();
            self.closing.remember(front, app, by_name, is_covered);
        }
        let apps = self.closing.notices().apps();
        let denied: Vec<(AppId, String)> = apps
            .into_iter()
            .filter_map(|app| {
                let (_, limit_id) = self.denied_while_running(evaluator, single_use, &app, at)?;
                Some((app, limit_id))
            })
            .collect();
        let denied_by = |app: &AppId| {
            let denied = denied.iter().find(|(denied, _)| denied == app);
            denied.map(|(_, limit_id)| limit_id.clone())
        };
        let front = in_front.map(|(app, (front, _))| (front, app));
        let can_close = self.limit_watch.helper_works();
        self.closing
            .follow_notices(front, can_close, is_in_use, denied_by);
        // A notice that was given has to outlive the daemon.
        self.usage_unsaved |= self.closing.take_unsaved();
    }

    /// Warn about the apps that run and will be closed in some minutes. `is_certain` is whether the user is there and
    /// this look could tell what is in front. If anything else that the time depends on is not certain, this says nothing.
    fn follow_warnings(
        &mut self,
        in_front: Option<(&AppId, (&FrontProcess, bool))>,
        is_certain: bool,
        at: Moment,
        wall_unix_ts: u64,
    ) {
        let is_certain = is_certain
            && self.gives_notice
            && self.limit_watch.helper_works()
            && at.confirmed
            && matches!(at.clock, ClockHealth::Verified { .. });
        let account = self.closing.notices().account_in_front();
        let (Some(now), Some(offset), Some(account), Some(policy), true) = (
            self.closing.looked_at(),
            at.offset(),
            account,
            self.active_policy.as_ref(),
            is_certain,
        ) else {
            self.warnings.take_back();
            return;
        };
        let trusted_now = at.clock.trusted_now();
        let today = local_day(trusted_now, offset);
        let same_day = today == local_day(wall_unix_ts, offset);
        let mut policy = policy.clone();
        // A name for which nothing closes the app ends no time.
        let apps = policy.apps.clone();
        policy
            .apps
            .deny
            .retain(|name| closes_denied_app(&apps, name));
        let evaluator = PolicyEvaluator::new(policy)
            .with_app_names(AppNames::LinuxProcesses)
            .with_grants(self.active_grants.clone());
        let uses = self.dns_proxy.grant_ledger().uses().borrow().clone();

        let front = in_front.map(|(_, (front, _))| front);
        let behind = self.closing.notices().running_behind(front);
        let in_front = in_front.map(|(app, _)| app);
        let can_be_closed = front.is_some_and(|front| {
            !front.is_above_reader
                && !vigil_core::is_never_closed(&front.name)
                && !self.closing.opened_denied(front)
        });
        let behind = behind.iter().filter(|app| Some(*app) != in_front);
        let apps = in_front.filter(|_| can_be_closed).into_iter().chain(behind);
        let endings = apps.filter_map(|app| {
            let categories = [categorize_app(app).0.as_str()];
            let usage = |limit: &AppLimit| self.app_limits.usage_while_running(limit, at);
            let left = evaluator.app_time_left(
                app.as_str(),
                &categories,
                at.clock,
                Some(offset),
                &uses,
                usage,
            );
            let AppTimeLeft::Until {
                ends_at,
                reason,
                grant_id,
            } = left
            else {
                return None;
            };
            if let DecisionReason::LimitReached { limit_id, kind } = &reason
                && *kind == LimitKind::DailyBudget
            {
                let mut limits = evaluator.policy().apps.limits.iter();
                let limit = limits.find(|limit| limit.id == *limit_id)?;
                let budget = self.budget_today(limit, same_day, at)?;
                let is_used_up = budget.used_secs? >= budget.budget_secs;
                // Only the app in front uses it up.
                if !is_used_up && Some(app) != in_front {
                    return None;
                }
            }
            let rule = match (grant_id, reason) {
                (Some(grant_id), _) => format!("{grant_id}:grant"),
                (None, DecisionReason::LimitReached { limit_id, .. }) => limit_id,
                (
                    None,
                    DecisionReason::ScheduleCurfew { schedule_id }
                    | DecisionReason::CurfewTimeUnknown { schedule_id },
                ) => {
                    format!("{schedule_id}:curfew")
                }
                _ => return None,
            };
            Some(Ending {
                warned: Warned {
                    day: local_day(ends_at, offset),
                    app: app.clone(),
                    rule,
                },
                account,
                secs_left: ends_at.saturating_sub(trusted_now),
            })
        });
        let endings: Vec<Ending> = endings.collect();
        // A warning that was given has to outlive the daemon.
        self.usage_unsaved |= self.warnings.follow(endings, today, now);
    }

    /// Why `app` may not go on, if it runs already, and the limit or curfew that says so. A grant whose use has not begun
    /// yet lets it run, and this does not begin it.
    fn denied_while_running(
        &self,
        evaluator: &PolicyEvaluator,
        single_use: &PolicyEvaluator,
        app: &AppId,
        at: Moment,
    ) -> Option<(Decision, String)> {
        let categories = [categorize_app(app).0.as_str()];
        let decision = self
            .app_limits
            .recheck_running(evaluator, app.as_str(), &categories, at);
        if has_grant_to_use(single_use, self.dns_proxy.grant_ledger(), app.as_str(), at) {
            return None;
        }
        let limit_id = rule_that_denied(evaluator, app, &decision)?;
        Some((decision, limit_id))
    }

    /// The process in front opened although `app` might not, and still runs. Close it unless it may have opened by now.
    fn judge_open_again(
        &mut self,
        evaluator: &PolicyEvaluator,
        single_use: &PolicyEvaluator,
        app: &AppId,
        front: (&FrontProcess, bool),
        at: Moment,
    ) {
        match self.denied_when_opened(evaluator, single_use, app, at) {
            Some((decision, limit_id)) => {
                let verdict = self.verdict(front, app, &decision, &limit_id);
                self.note_verdict(verdict, (front.0, app), &limit_id, at);
            }
            None => self.closing.let_go(app),
        }
    }

    /// Why `app` might still not open, and the limit or curfew that says so.
    fn denied_when_opened(
        &self,
        evaluator: &PolicyEvaluator,
        single_use: &PolicyEvaluator,
        app: &AppId,
        at: Moment,
    ) -> Option<(Decision, String)> {
        let ledger = self.dns_proxy.grant_ledger();
        let grant = || first_permitted(single_use, ledger, app, at);
        let categories = [categorize_app(app).0.as_str()];
        let decision = self
            .app_limits
            .recheck_open(evaluator, grant, app, &categories, at);
        let limit_id = rule_that_denied(evaluator, app, &decision)?;
        Some((decision, limit_id))
    }

    /// Whether the process in front has to be closed because `decision` denies `app`.
    fn verdict(
        &mut self,
        (front, by_name): (&FrontProcess, bool),
        app: &AppId,
        decision: &Decision,
        limit_id: &str,
    ) -> Verdict {
        let Some(policy) = &self.active_policy else {
            return Verdict::RanBefore;
        };
        let denied = Denied {
            app,
            category: categorize_app(app).0,
            by_name,
            decision,
            limit_id,
            apps: &policy.apps,
            can_close: self.limit_watch.helper_works(),
            gives_notice: self.gives_notice,
        };
        self.closing.judge(front, &denied)
    }

    /// Note what already speaks against closing `app`, or against that it helps.
    fn note_verdict(
        &mut self,
        verdict: Verdict,
        (front, app): (&FrontProcess, &AppId),
        limit_id: &str,
        at: Moment,
    ) {
        let problem = match verdict {
            Verdict::Refused => LimitProblemReason::Refused,
            Verdict::FirstInFront | Verdict::CloseAgain => LimitProblemReason::StillRunning,
            Verdict::RanBefore | Verdict::HasNotice | Verdict::Close | Verdict::Wait => return,
        };
        self.limit_watch.note_failed(limit_id, problem);
        if verdict != Verdict::CloseAgain {
            self.count_not_closed(app, front.order.as_ref(), problem);
        } else if limit_id != DENIED_APPS_RULE {
            self.app_limits
                .went_past(app, &[categorize_app(app).0.as_str()], at);
        }
    }

    /// Note which apps and categories are denied now, in front or not. A grant whose use has not begun yet lets its app
    /// run, and looking does not begin it.
    fn note_denials(
        &mut self,
        evaluator: &PolicyEvaluator,
        single_use: &PolicyEvaluator,
        at: Moment,
    ) {
        let Some(policy) = &self.active_policy else {
            return;
        };
        let ledger = self.dns_proxy.grant_ledger();
        let granted = self.active_grants.iter().filter_map(|g| match &g.scope {
            GrantScope::AllowApp(app) => Some(app.as_str()),
            _ => None,
        });
        let tracker = &self.app_limits;
        self.closing
            .note_denials(&policy.apps, granted, |app, category| {
                let own = AppId::try_from(app.to_owned()).map(|app| categorize_app(&app).0);
                let category = category.or_else(|| own.ok().map(AppCategory::as_str));
                let categories: Vec<&str> = category.into_iter().collect();
                tracker.may_run(evaluator, app, &categories, at)
                    || has_grant_to_use(single_use, ledger, app, at)
            });
    }

    /// Tell the app limits about `elapsed_secs` on websites for `browsing` in `browser`, as [`Self::follow_foreground`]
    /// does for apps.
    fn follow_websites(
        &mut self,
        browser: Option<&AppId>,
        browsing: Option<AppCategory>,
        utc_offset_min: Option<i32>,
        elapsed_secs: u64,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        if self.released || self.unenrolled {
            return;
        }
        let at = Moment {
            clock: self.clock.peek(monotonic_secs, wall_unix_ts),
            utc_offset_min,
            confirmed: self.clock.is_confirmed(),
        };
        let (evaluator, _) = self.app_evaluators();
        self.app_limits
            .follow_websites(&evaluator, browser, browsing, elapsed_secs, at);
    }

    /// Queue a report if the browsers that are not covered, or what is known about the extension in them, differ
    /// from what was last reported. `look` is `None` if nobody asked for the extension to be looked for.
    ///
    /// The first report waits until the server says that it reads these reports, and so does the first word about
    /// the extension.
    pub fn report_browsers(&mut self, mut survey: BrowserSurvey, look: Option<&ExtensionLook>) {
        let too_early = self.browsers_reported.is_none() && !self.server_reads_browsers;
        if self.released || self.unenrolled || too_early {
            return;
        }
        if let Some(reported) = &self.browsers_reported {
            wait_for_second_failure(&mut survey, reported, &mut self.browsers_failed);
        }
        let browsers = self.browsers_reported.clone().unwrap_or_default();
        hold_back_versions(&mut survey, &browsers, self.server_reads_versions);
        let said = &self.extension_reported;
        let look = look.filter(|_| self.server_reads_extension || said.extension.is_some());
        let extension = look.map(|look| {
            let before = said.extension.clone().unwrap_or_default();
            let installed = survey.keys().copied();
            self.extension_watch.update(look, installed, &before)
        });
        let hides_pictures = self
            .active_policy
            .as_ref()
            .is_some_and(|policy| policy.safesearch.hide_unknown_site_images);
        let pictures =
            look.filter(|_| hides_pictures)
                .zip(extension.as_ref())
                .map(|(look, states)| {
                    let before = said.pictures.clone().unwrap_or_default();
                    self.extension_watch.update_pictures(look, states, &before)
                });
        if let Some(extension) = &extension {
            add_missing_extensions(&mut survey, extension);
        }
        let browsers = self.browsers_reported.as_ref();
        let findings = ExtensionFindings {
            extension,
            pictures,
        };
        let Some((kind, report)) = browser_report(browsers, said, &survey, findings) else {
            return;
        };
        let metadata = match serde_json::to_value(&report) {
            Ok(metadata) => metadata,
            Err(err) => {
                tracing::error!(error = %err, "could not write the report about browsers");
                return;
            }
        };
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: self.clock.high_water_unix_ts(),
            severity: kind.report_rule().min_severity,
            kind,
            metadata,
        });
        self.browsers_reported = Some(report.not_covered);
        self.extension_reported = ExtensionFindings {
            extension: report.extension,
            pictures: report.unknown_sites,
        };
        self.save(false);
    }

    /// Save everything because the daemon was asked to stop.
    pub fn stop(&mut self) {
        self.collect_telemetry();
        if self.unread_before_start.is_none() {
            self.usage_day.note_stop();
        }
        self.look_at_exit(self.clock.high_water_unix_ts());
        self.save(true);
        self.save_learning_week(self.clock.high_water_unix_ts(), true);
    }

    /// Whether a verified release ended enforcement, now or before a restart.
    #[must_use]
    pub const fn is_released(&self) -> bool {
        self.released
    }

    /// Whether the server has yet to be told something.
    #[must_use]
    pub fn has_unsent_events(&self) -> bool {
        !self.pending_events.is_empty()
            || (self.server_usage_version > 0 && !self.app_limits.pending_events().is_empty())
    }

    /// Whether something waits that no heartbeat has carried.
    fn has_never_sent_events(&self) -> bool {
        self.pending_events.has_never_sent()
            || (self.server_usage_version > 0 && self.app_limits.has_never_sent())
    }

    /// Enrolled device identifier (`dev_...`).
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Access the enforcing [`DnsProxy`] handle.
    #[must_use]
    pub fn dns_proxy(&self) -> Arc<DnsProxy> {
        Arc::clone(&self.dns_proxy)
    }

    /// Borrow the active verified [`PolicyBundle`], if loaded.
    #[must_use]
    pub const fn active_policy(&self) -> Option<&PolicyBundle> {
        self.active_policy.as_ref()
    }

    /// Borrow currently active Moderator-signed [`UnlockGrant`]s.
    #[must_use]
    pub fn active_grants(&self) -> &[UnlockGrant] {
        &self.active_grants
    }

    /// What the browser extension gets to see, now and whenever it changes.
    #[must_use]
    pub fn browser_state(&self) -> watch::Receiver<BrowserState> {
        self.browser_state.subscribe()
    }

    /// Returns `true` if clean unenrollment has completed.
    #[must_use]
    pub const fn is_unenrolled(&self) -> bool {
        self.unenrolled
    }

    /// When the server last acknowledged a heartbeat, by the device's wall clock. Kept across restarts.
    #[must_use]
    pub const fn last_heartbeat_ack_at(&self) -> Option<u64> {
        self.last_heartbeat_ack_at
    }

    /// Whether the firewall rules were in force at the last heartbeat. `None` before the first check,
    /// without a policy, or when the rules could not be read.
    #[must_use]
    pub const fn last_firewall_check(&self) -> Option<bool> {
        self.last_firewall_check
    }

    /// Check the firewall rules now and remember the answer for [`Self::last_firewall_check`].
    fn firewall_enforced(&mut self) -> bool {
        self.last_firewall_check = self.firewall.enforcement();
        self.last_firewall_check == Some(true)
    }

    /// Current persisted high-water policy version.
    #[must_use]
    pub const fn active_policy_version(&self) -> u64 {
        self.policy_guard.last_applied_version()
    }

    /// Decide whether `app`, in `categories`, may open now under the signed policy and the moderator's
    /// grants, and start its session if it may. A `soft` limit that is reached allows, with
    /// [`DecisionReason::LimitReached`] so that the caller can warn; the limit and the override are
    /// reported with the next heartbeat. `utc_offset_min` is how far local time is ahead of UTC, or
    /// `None` if unknown, which leaves any limit on the app reached and any curfew in force.
    pub fn open_app(
        &mut self,
        app: &AppId,
        categories: &[&str],
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Decision {
        if self.released || self.unenrolled {
            return Decision::Allow(DecisionReason::DefaultAllow);
        }
        let at = self.moment(utc_offset_min, monotonic_secs, wall_unix_ts);
        let (evaluator, single_use) = self.app_evaluators();
        let ledger = self.dns_proxy.grant_ledger();
        let decision = self.app_limits.launch(
            &evaluator,
            || first_permitted(&single_use, ledger, app, at),
            app,
            categories,
            at,
        );
        self.save(false);
        decision
    }

    /// End the session of `app`, which counts its time against its limits.
    pub fn close_app(
        &mut self,
        app: &AppId,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) {
        let at = self.moment(utc_offset_min, monotonic_secs, wall_unix_ts);
        self.app_limits.close(app, at);
        self.save(false);
    }

    /// Decide again for every open app session. Returns the apps that a limit, a schedule or a grant
    /// running out now denies, for the caller to stop. Their sessions count until [`Self::close_app`].
    pub fn recheck_apps(
        &mut self,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Vec<(AppId, Decision)> {
        if self.released || self.unenrolled {
            return Vec::new();
        }
        let at = self.moment(utc_offset_min, monotonic_secs, wall_unix_ts);
        let (evaluator, single_use) = self.app_evaluators();
        let ledger = self.dns_proxy.grant_ledger();
        let stopped = self.app_limits.recheck(
            &evaluator,
            |app| first_permitted(&single_use, ledger, app, at),
            at,
        );
        self.save(false);
        stopped
    }

    /// The time of a look at the screen. Unlike [`Self::moment`] this queues no event about the clock.
    fn moment_of_look(
        &mut self,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Moment {
        Moment {
            clock: self.clock.peek(monotonic_secs, wall_unix_ts),
            utc_offset_min,
            confirmed: self.clock.is_confirmed(),
        }
    }

    fn moment(
        &mut self,
        utc_offset_min: Option<i32>,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Moment {
        Moment {
            clock: self.check_clock(monotonic_secs, wall_unix_ts),
            utc_offset_min,
            confirmed: self.clock.is_confirmed(),
        }
    }

    /// The policy with every grant except the single-use ones, and with only those.
    fn app_evaluators(&self) -> (PolicyEvaluator, PolicyEvaluator) {
        let policy = self
            .active_policy
            .clone()
            .unwrap_or_else(|| default_placeholder_policy(&self.device_id));
        let (single_use, others): (Vec<_>, Vec<_>) =
            self.active_grants.iter().cloned().partition(records_use);
        let rules = |policy| PolicyEvaluator::new(policy).with_app_names(AppNames::LinuxProcesses);
        (
            rules(policy.clone()).with_grants(others),
            rules(policy).with_grants(single_use),
        )
    }

    /// Sample [`DeviceClock`], update [`DnsProxy`], and enqueue `CLOCK_TAMPER` if tampered.
    pub fn check_clock(&mut self, monotonic_secs: u64, wall_unix_ts: u64) -> ClockHealth {
        let health = self.clock.check(monotonic_secs, wall_unix_ts);
        self.dns_proxy.set_clock_health(health);
        if let Some(metadata) = health.tamper_metadata() {
            self.pending_events.push(TelemetryEvent {
                event_id: format!("evt_{}", Uuid::new_v4().simple()),
                ts: health.trusted_now(),
                severity: TelemetrySeverity::HighTamper,
                kind: TamperEventKind::ClockTamper,
                metadata,
            });
        }
        health
    }

    /// Inspect `nftables` for out-of-band flush/drift, atomically re-apply if tampered,
    /// and enqueue `FIREWALL_RULE_TAMPER`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Firewall`] if the rules cannot be checked.
    pub fn reconcile_firewall(&mut self, now_ts: u64) -> Result<bool, DaemonError> {
        if let Some(evt) = self.firewall.verify_and_reconcile(now_ts)? {
            self.pending_events.push(evt);
            return Ok(true);
        }
        Ok(false)
    }

    /// Record that nobody can tell whether the firewall rules are in force, once until they can be read
    /// again.
    fn report_unreadable_firewall(&mut self, err: &DaemonError, now_ts: u64) {
        tracing::error!(error = %err, "could not check the firewall rules");
        if std::mem::replace(&mut self.firewall_unreadable, true) {
            return;
        }
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::FirewallRuleTamper,
            metadata: serde_json::json!({
                "target": self.firewall.name(),
                "reason": "The firewall rules could not be checked",
                "error": err.to_string(),
            }),
        });
    }

    /// Fetch the latest Moderator-signed policy from `vigil-server`, verify Ed25519 signature and
    /// monotonic anti-rollback, and apply to both `DnsProxy` and `FirewallWatchdog`.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] on network error, invalid signature, or rollback attempt.
    pub async fn poll_and_apply_latest_policy(
        &mut self,
        wall_unix_ts: u64,
    ) -> Result<bool, DaemonError> {
        let path = "/api/v1/policy/latest";
        let resp = self.signed_get(path, wall_unix_ts).await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "GET {path} failed ({status}): {text}"
            )));
        }

        let envelope: SignedEnvelope = resp.json().await.map_err(|e| http_error(&e))?;

        let trusted_now = self.clock.high_water_unix_ts().max(wall_unix_ts);
        // The guard counts a policy that waits for its list only when it is applied.
        let applied = self.policy_guard.clone();
        self.policy_guard = self.guard_for_new_policy();
        let checked = self.check_policy(&envelope, Some(trusted_now));
        let waits = checked
            .as_ref()
            .is_ok_and(|verified| self.wait_for_lists(&envelope, &verified.policy));
        if waits || checked.is_err() {
            self.policy_guard = applied;
        }
        if waits {
            return Ok(false);
        }
        let verified = match checked {
            Ok(v) => v,
            Err(CryptoError::PolicyRollback(rb)) => {
                self.pending_events.push(TelemetryEvent {
                    event_id: format!("evt_{}", Uuid::new_v4().simple()),
                    ts: trusted_now,
                    severity: TelemetrySeverity::HighTamper,
                    kind: TamperEventKind::PolicyRollbackAttempt,
                    metadata: serde_json::json!({
                        "incoming_version": rb.incoming_version,
                        "last_applied_version": rb.last_applied_version,
                    }),
                });
                return Err(DaemonError::Crypto(CryptoError::PolicyRollback(rb)));
            }
            Err(err) => {
                self.report_refused_policy(&envelope, &err, trusted_now);
                return Err(DaemonError::Crypto(err));
            }
        };

        self.adopt_policy(envelope, verified)?;
        Ok(true)
    }

    /// The server may have been replaced by one that refuses what the last one took.
    const fn forget_what_the_server_reads(&mut self) {
        self.server_usage_version = 0;
        self.server_reads_grant_uses = false;
    }

    /// The heartbeat with the number `seq` got no answer that counts.
    fn note_send_failure(&mut self, failure: &SendFailure, seq: u64) {
        self.forget_what_the_server_reads();
        if failure.maybe_unreadable {
            // After any other failure, it is still what the last answer said. Otherwise every outage would look to the
            // allies as if the device kept a running exit from them.
            self.solo_exits.note_server_reads(false);
        }
        if !failure.maybe_recorded {
            self.heartbeat_seq = seq - 1;
            self.save(false);
        }
    }

    /// Execute one full signed heartbeat cycle:
    /// 1. Check monotonic clock integrity & reconcile `nftables` drift.
    /// 2. Queue DNS telemetry behind the events that wait already, and save.
    /// 3. Measure the health flags. Increment monotonic `seq`, sign heartbeat with device Ed25519 key, POST
    ///    `/api/v1/heartbeat`.
    /// 4. Verify server-signed timestamp anchor & resync `ClockGuard`. Only if the clock accepts that time
    ///    are the events, counters and usage that were sent forgotten, and the journal sent.
    /// 5. Pull newer signed policies and active signed `UnlockGrant`s.
    /// 6. Ask for a release or a change of the release key holders.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] on HTTP, signature, or enforcement errors. Nothing is lost: the caller sends
    /// the next heartbeat after [`retry_delay`], and it carries whatever was not acknowledged.
    pub async fn send_heartbeat(
        &mut self,
        monotonic_secs: u64,
        wall_unix_ts: u64,
    ) -> Result<HeartbeatTickReport, DaemonError> {
        if self.unenrolled || self.released {
            return Err(DaemonError::InvalidState(
                "device is already released".to_owned(),
            ));
        }

        // From the moment that `monotonic_secs` was read. What comes before the request can take long too, for
        // example on a busy disk, and would otherwise put trusted time ahead of the server.
        let began = Instant::now();
        let clock_health = self.check_clock(monotonic_secs, wall_unix_ts);
        let trusted_now = clock_health.trusted_now();
        let firewall_tamper_remediated = self.check_firewall(trusted_now, monotonic_secs);
        self.look_at_system_dns(true);
        let health_flags = self.measure_health().await;
        let clock_was_unknown = !self.clock.is_confirmed();
        self.follow_exit(wall_unix_ts).await;

        self.collect_telemetry();
        let batch = self.pending_events.next_batch();
        let seq = self.heartbeat_seq.saturating_add(1);
        // Saved before it is used, so that a restart never uses it a second time.
        self.heartbeat_seq = seq;
        self.write_journal(monotonic_secs, wall_unix_ts);
        let one_use_grants = self.grant_uses_to_send();
        self.save_at(monotonic_secs);
        let records_sent = self.has_measurements();
        let usage = self.usage_to_send(wall_unix_ts);

        let payload = HeartbeatPayload {
            device_id: self.device_id.clone(),
            seq,
            device_unix_ts: wall_unix_ts,
            monotonic_uptime_sec: monotonic_secs,
            active_policy_version: self.policy_guard.last_applied_version(),
            active_policy_sha256: self.active_policy_sha256.clone(),
            platform: self.platform.clone(),
            os_version: self.os_version.clone(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            protection_tier: protection_tier(health_flags.device_owner_or_mdm_active),
            health_flags,
            counters_since_last: self.pending_events.counters_to_send(),
            events: batch.events.clone(),
            usage: usage.clone(),
            one_use_grants: one_use_grants.clone(),
            solo_exit: self.solo_exits.report(),
        };

        let answer = match self.post_heartbeat(payload, wall_unix_ts).await {
            Ok(response) => response,
            Err(failure) => {
                self.note_send_failure(&failure, seq);
                return Err(failure.error);
            }
        };
        // First, because only an answer to this heartbeat acknowledges what it carried.
        let taken = self.take_answer(&answer, monotonic_secs, began.elapsed(), wall_unix_ts);
        let acknowledged = taken.acknowledged;
        self.count_exit(&answer, wall_unix_ts);
        let hb_resp = answer.answer;
        if acknowledged {
            self.acknowledge_events(&batch, wall_unix_ts);
            if taken.is_server_time {
                self.browser_state
                    .send_modify(|state| state.set_time(&hb_resp));
            }
            self.acknowledge_usage(&hb_resp, usage.as_ref(), records_sent, wall_unix_ts);
            self.acknowledge_grant_uses(&hb_resp, one_use_grants.as_ref(), trusted_now);
        } else {
            self.keep_after_refusal(usage.is_some());
        }
        self.save(false);
        if acknowledged {
            self.send_what_waits(&hb_resp, wall_unix_ts).await;
        }

        // These carry signatures of their own, and a clock that is wrong must not hold back a release. Trusted time is
        // the server's, or later if that was not accepted, so that nothing that has expired is taken.
        let now = self.clock.high_water_unix_ts();

        // A policy that cannot be applied must not hold back the grants, so its error waits.
        let policy_updated =
            if hb_resp.latest_policy_version > self.policy_guard.last_applied_version() {
                self.poll_and_apply_latest_policy(now).await
            } else {
                Ok(false)
            };

        let unenrolled = self
            .sync_grants_and_release(!hb_resp.pending_grant_ids.is_empty(), now)
            .await?;
        self.follow_pause(monotonic_secs, wall_unix_ts);

        Ok(HeartbeatTickReport {
            seq,
            server_unix_ts: hb_resp.server_unix_ts,
            latest_policy_version: hb_resp.latest_policy_version,
            policy_updated: match policy_updated {
                // After a release, no policy matters any more.
                Err(_) if unenrolled => false,
                result => result?,
            },
            active_grants_count: self.active_grants.len(),
            firewall_tamper_remediated,
            clock_tamper_detected: clock_health.is_tampered(),
            unenrolled,
            acknowledged,
            more_to_report: if acknowledged {
                self.has_unsent_events() || (clock_was_unknown && self.clock.is_confirmed())
            } else {
                self.has_never_sent_events()
            },
            next_heartbeat_sec: hb_resp.next_heartbeat_sec.filter(|_| acknowledged),
        })
    }

    /// Send what has a route of its own, now that the server answers.
    async fn send_what_waits(&mut self, answer: &HeartbeatResponse, wall_unix_ts: u64) {
        let now = self.clock.high_water_unix_ts();
        // The answer may have begun the last day.
        self.try_to_send_exit_notices(wall_unix_ts).await;
        self.follow_ally_requests(answer.reads_ally_requests, now)
            .await;
        self.send_site_requests(now).await;
        if let Err(err) = self.upload_journal(wall_unix_ts).await {
            tracing::warn!(error = %err, "could not send the journal; it stays on disk");
        }
    }

    /// Forget the events in `sent` and the counters, which the server acknowledged, and note when that was.
    fn acknowledge_events(&mut self, sent: &Batch, now: u64) {
        self.pending_events.acknowledge(sent);
        self.pending_events.acknowledge_counters();
        self.last_heartbeat_ack_at = Some(now);
    }

    /// The clock refused the time of the answer. What the heartbeat carried stays, and the next one begins with what
    /// never went out. `usage_sent` says whether it carried usage.
    fn keep_after_refusal(&mut self, usage_sent: bool) {
        self.pending_events.keep_after_refusal();
        if usage_sent {
            self.app_limits.keep_after_refusal();
        }
    }

    /// Repair the firewall rules if they were changed, and return whether they were. Rules that cannot be read
    /// are reported. Then count the connections that they let through until `uptime`.
    fn check_firewall(&mut self, now: u64, uptime: u64) -> bool {
        let remediated = match self.reconcile_firewall(now) {
            Ok(remediated) => {
                self.firewall_unreadable = false;
                remediated
            }
            Err(err) => {
                self.report_unreadable_firewall(&err, now);
                false
            }
        };
        self.count_connections(uptime);
        remediated
    }

    /// Note what the server reads, and forget the usage in `sent` if `answer` confirms that it stored it.
    /// `records_sent` says whether `sent` carried the foreground time.
    fn acknowledge_usage(
        &mut self,
        answer: &HeartbeatResponse,
        sent: Option<&UsageReport>,
        records_sent: bool,
        now: u64,
    ) {
        self.server_reads_browsers = answer.reads_browser_reports;
        self.server_reads_extension = answer.reads_extension_reports;
        self.server_reads_versions = Some(answer.reads_browser_versions);
        self.server_reads_categories = answer.reads_category_reports;
        self.server_reads_limits = answer.reads_limit_reports;
        self.server_reads_denied_apps = answer.reads_denied_app_reports;
        self.connections.server_reads = answer.reads_unnamed_connections;
        // The version in the answer also confirms that the usage in the heartbeat was stored. Without
        // it, the usage is sent again.
        self.server_usage_version = answer.usage_schema_version.unwrap_or(0);
        if let (Some(sent), true) = (sent, self.server_usage_version > 0) {
            if records_sent {
                let read = sent.clone().readable_by(self.server_usage_version);
                self.usage.acknowledge(&read, now);
                self.usage_measured = false;
                self.usage_unread &= self.server_usage_version < 2;
            }
            self.app_limits.acknowledge(&sent.events);
        }
    }

    /// The grants for one use, and when the use of each ends, if the server reads that.
    fn grant_uses_to_send(&mut self) -> Option<BTreeMap<String, Option<u64>>> {
        let ledger = self.dns_proxy.grant_ledger();
        self.use_reports.doubt(&ledger.not_saved());
        let uses = ledger.uses();
        let report = self.use_reports.to_send(&uses.borrow());
        report.filter(|_| self.server_reads_grant_uses)
    }

    /// Note whether the server reads the uses of grants, and forget those in `sent` that need no further report. `now`
    /// is the trusted time at which `sent` was made.
    fn acknowledge_grant_uses(
        &mut self,
        answer: &HeartbeatResponse,
        sent: Option<&BTreeMap<String, Option<u64>>>,
        now: u64,
    ) {
        self.server_reads_grant_uses = answer.reads_grant_uses;
        if let (Some(sent), true) = (sent, answer.reads_grant_uses) {
            self.use_reports
                .acknowledge(sent, now.min(answer.server_unix_ts));
        }
    }

    /// Whether there were samples since the last report that the server can read about. Failed ones count only
    /// if it reads [`UsageReport::hours`]. To an older one such a report would say that nothing was used.
    fn has_measurements(&self) -> bool {
        self.usage_measured || (self.usage_unread && self.server_usage_version >= 2)
    }

    /// The usage for the next heartbeat, if the server reads it: what was measured since the last report, and
    /// the limit events waiting. Nothing when neither is there, because an empty report would say that the
    /// device measured usage and nothing was used.
    fn usage_to_send(&self, now: u64) -> Option<UsageReport> {
        let events = self.app_limits.events_to_send();
        if self.server_usage_version == 0 || (!self.has_measurements() && events.is_empty()) {
            return None;
        }
        let report = if self.has_measurements() {
            self.usage.report(now)
        } else {
            UsageReport::default()
        };
        Some(UsageReport {
            events,
            ..report.readable_by(self.server_usage_version)
        })
    }

    /// Append the events queued since the last heartbeat, the usage if it changed, and a heartbeat tick to
    /// the journal, synced to disk. A failure is logged and the events wait for the next heartbeat.
    fn write_journal(&mut self, monotonic_secs: u64, wall_unix_ts: u64) {
        let events = self.pending_events.unjournaled().len();
        let Some(journal) = &mut self.journal else {
            self.pending_events.mark_journaled(events);
            return;
        };
        let mut records: Vec<JournalRecord> = self
            .pending_events
            .unjournaled()
            .iter()
            .map(|event| JournalRecord::TamperEvent {
                event: event.clone(),
            })
            .collect();
        if self.usage_unjournaled {
            let usage = self.usage.report(wall_unix_ts);
            records.push(JournalRecord::UsageSample { usage });
        }
        records.push(JournalRecord::HeartbeatTick {
            monotonic_uptime_sec: monotonic_secs,
        });
        match journal.append(records, wall_unix_ts, &self.device_keypair) {
            Ok(()) => {
                self.pending_events.mark_journaled(events);
                self.usage_unjournaled = false;
            }
            Err(err) => tracing::error!(error = %err, "could not write the journal"),
        }
    }

    /// Send the journal entries the server has not acknowledged, oldest first, to `POST /api/v1/journal`.
    /// The server forgets nothing it acknowledged, so each acknowledged entry is removed from the disk.
    /// Returns how many entries were acknowledged.
    ///
    /// A server without the route kept none of the journal, so it starts again from its first entry, unless the
    /// server acknowledged entries before.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the server cannot be reached or refuses the entries, or the file cannot
    /// be written. Entries that were not acknowledged stay on disk.
    pub async fn upload_journal(&mut self, wall_unix_ts: u64) -> Result<usize, DaemonError> {
        let mut acknowledged = 0;
        loop {
            let Some(journal) = &mut self.journal else {
                return Ok(acknowledged);
            };
            let batch = journal.next_upload();
            let Some(last_seq) = batch.last().map(|entry| entry.body.seq) else {
                return Ok(acknowledged);
            };
            let body = serde_json::to_vec(&serde_json::json!({ "entries": batch }))?;
            journal.mark_sent(last_seq)?;
            let resp = self
                .signed_post("/api/v1/journal", wall_unix_ts, body)
                .await
                .map_err(|e| http_error(&e))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                if let Some(journal) = &mut self.journal {
                    if journal.start_over()? {
                        tracing::warn!("the server keeps no journal; starting it again");
                    } else {
                        tracing::warn!("the server does not find its journal; keeping this one");
                    }
                }
                return Ok(acknowledged);
            }
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                return Err(DaemonError::Http(format!(
                    "POST /api/v1/journal failed ({status}): {text}"
                )));
            }
            let answer: serde_json::Value = resp.json().await.map_err(|e| http_error(&e))?;
            let stored = answer
                .get("last_seq")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| {
                    DaemonError::Http("the journal answer has no `last_seq`".to_owned())
                })?;
            if let Some(journal) = &mut self.journal {
                let before = journal.entries().len();
                journal.acknowledge(stored)?;
                acknowledged += before - journal.entries().len();
            }
            if stored < last_seq {
                return Err(DaemonError::Http(format!(
                    "the server stored the journal up to entry {stored} of {last_seq}"
                )));
            }
        }
    }

    /// Take the answer of `vigil-rights-check` to whether every person is kept from becoming root. It replaces the one
    /// before, also if it is unknown, and counts for `valid_for`.
    pub fn note_rights_check(&mut self, lack_root: Option<bool>, valid_for: Duration) {
        self.rights_check = lack_root.map(|lack_root| (lack_root, Instant::now() + valid_for));
    }

    /// Probe what this device enforces at this moment.
    ///
    /// Whatever cannot be measured is false, and the server treats the device as degraded. Only
    /// `device_owner_or_mdm_active` and `local_ai_state` are left out then, which says "unknown". They do not count for
    /// that, and the ally is told which of the two it is.
    async fn measure_health(&mut self) -> HealthFlags {
        let now = Instant::now();
        let fresh = self.rights_check.filter(|(_, until)| now < *until);
        let rights_check = fresh.map(|(lack_root, _)| lack_root);
        let analysis = self.analysis_watch.state(self.wants_findings());
        HealthFlags {
            dns_proxy_active: Some(
                self.dns_proxy.answers_queries().await && self.system_dns.is_enforced(),
            ),
            network_filter_active: Some(self.firewall_enforced()),
            device_owner_or_mdm_active: both_looks(people_lack_root(&self.etc), rights_check),
            // After a restart, the time is only what the wall clock says until the server confirms it.
            clock_verified: Some(self.clock.is_verified()),
            local_ai_state: analysis.map(Into::into),
        }
    }

    /// Send a heartbeat and check that the answer comes from the server this device enrolled with.
    async fn post_heartbeat(
        &self,
        payload: HeartbeatPayload,
        wall_unix_ts: u64,
    ) -> Result<VerifiedHeartbeatAnswer, SendFailure> {
        let not_sent = |error| SendFailure {
            error,
            maybe_recorded: false,
            maybe_unreadable: false,
        };
        let signed_hb =
            sign_heartbeat(payload, &self.device_keypair).map_err(|e| not_sent(e.into()))?;
        let body_bytes = serde_json::to_vec(&signed_hb).map_err(|e| not_sent(e.into()))?;
        let resp = self
            .signed_post("/api/v1/heartbeat", wall_unix_ts, body_bytes.clone())
            .await
            .map_err(|e| SendFailure {
                maybe_recorded: !e.is_connect(),
                maybe_unreadable: false,
                error: http_error(&e),
            })?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SendFailure {
                error: DaemonError::Http(format!(
                    "POST /api/v1/heartbeat failed ({status}): {text}"
                )),
                maybe_recorded: heartbeat_may_be_recorded(status.as_u16()),
                maybe_unreadable: heartbeat_may_be_unreadable(status.as_u16()),
            });
        }

        let answer = resp.bytes().await.map_err(|e| http_error(&e))?;
        let answer =
            verify_heartbeat_answer(&self.server_pk, &self.device_id, &body_bytes, &answer)
                .map_err(DaemonError::from)?;
        Ok(answer)
    }

    /// Send the queued events now, to `POST /api/v1/events`. Counters wait for the next heartbeat.
    /// Returns how many events were sent.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Http`] on failure. Events that were not acknowledged stay queued.
    pub async fn flush_events(&mut self, wall_unix_ts: u64) -> Result<usize, DaemonError> {
        self.collect_telemetry();
        let mut count = 0;
        while !self.pending_events.is_empty() {
            let batch = self.pending_events.next_batch();
            let body = serde_json::to_vec(&serde_json::json!({ "events": batch.events }))?;
            let resp = self
                .signed_post("/api/v1/events", wall_unix_ts, body)
                .await
                .map_err(|e| http_error(&e))?;
            if resp.status().is_success() {
                let answer = resp.bytes().await.map_err(|e| http_error(&e))?;
                // An earlier server says nothing about it. What its answer meant then is what it means now.
                let answer: EventsApiResponse = serde_json::from_slice(&answer).unwrap_or_default();
                self.release_not_counted |= self.released && answer.release_counted == Some(false);
            } else {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                // The server stored the release with everything before it, and only its answer was lost.
                // It takes nothing more from a released device.
                let already_released = self.released
                    && status == StatusCode::FORBIDDEN
                    && text.contains(RELEASED_DEVICE_ANSWER);
                if !already_released {
                    return Err(DaemonError::Http(format!(
                        "POST /api/v1/events failed ({status}): {text}"
                    )));
                }
            }
            count += batch.events.len();
            self.pending_events.acknowledge(&batch);
            self.save(false);
        }
        Ok(count)
    }

    /// Fetch the grants if there are any, then a release. Returns whether the device was released.
    ///
    /// Grants that cannot be fetched must not hold back a release, so their error waits. After a release
    /// they do not matter any more.
    async fn sync_grants_and_release(
        &mut self,
        grants_pending: bool,
        now_ts: u64,
    ) -> Result<bool, DaemonError> {
        let grants = if grants_pending {
            self.sync_active_grants(now_ts).await
        } else {
            Ok(())
        };
        self.grants_known |= grants.is_ok();
        let unenrolled = self.sync_release(now_ts).await?;
        if !unenrolled {
            grants?;
        }
        Ok(unenrolled)
    }

    /// Pull active Moderator-signed [`UnlockGrant`] envelopes from `GET /api/v1/grants/active`,
    /// verify every signature against the pinned Moderator public key, install valid grants and report
    /// once each grant that cannot be verified or read. That includes a grant with
    /// [`GrantScope::Unenroll`]: one signature releases nothing.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the server cannot be reached.
    pub async fn sync_active_grants(&mut self, wall_unix_ts: u64) -> Result<(), DaemonError> {
        let path = "/api/v1/grants/active";
        let resp = self.signed_get(path, wall_unix_ts).await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(DaemonError::Http(format!(
                "GET {path} failed ({status}): {text}"
            )));
        }

        let payload: ActiveGrantsApiResponse = resp.json().await.map_err(|e| http_error(&e))?;

        let mut verified_grants = Vec::new();
        let mut browser_grants = Vec::new();
        let mut unreadable = BTreeSet::new();
        for entry in payload.grants {
            let checked = check_device_grant(&entry, &self.pinned_moderator_pk, &self.device_id);
            let (verified, envelope) = match checked {
                Ok(verified) => verified,
                Err(refusal) => {
                    let Some(metadata) = refusal.report(&entry) else {
                        continue;
                    };
                    let fingerprint = sha256_hex(entry.to_string().as_bytes());
                    if !self.unreadable_grants.contains(&fingerprint) {
                        self.report_unreadable_grant(&refusal, metadata, wall_unix_ts);
                    }
                    unreadable.insert(fingerprint);
                    continue;
                }
            };
            browser_grants.extend(BrowserGrant::new(&verified.grant, envelope));
            verified_grants.push(verified.grant);
        }

        let added = self.use_reports.add(&verified_grants, wall_unix_ts);
        if added || self.unreadable_grants != unreadable {
            self.unreadable_grants = unreadable;
            self.save(false);
        }

        let offline_pause = self.active_offline_pause();
        if let Some(offline) = offline_pause {
            verified_grants.push(offline);
        }
        self.active_grants.clone_from(&verified_grants);
        self.dns_proxy.update_grants(verified_grants);
        self.browser_state
            .send_modify(|state| state.set_grants(browser_grants));

        Ok(())
    }

    /// Record once that the server handed over a policy that this device does not apply.
    ///
    /// One outside its validity window is not reported, because a moderator may publish a policy early.
    fn report_refused_policy(
        &mut self,
        envelope: &SignedEnvelope,
        error: &CryptoError,
        now_ts: u64,
    ) {
        let reason = match error {
            CryptoError::PolicyExpiredOrNotYetValid { .. } => return,
            CryptoError::PolicyForAnotherTarget { .. } => "policy_for_another_device",
            _ => "policy_not_applied",
        };
        let fingerprint = sha256_hex(
            format!(
                "{}\n{}\n{}",
                envelope.moderator_key_id, envelope.signature_ed25519, envelope.payload_jcs
            )
            .as_bytes(),
        );
        if self.refused_policy.as_ref() == Some(&fingerprint) {
            return;
        }
        self.refused_policy = Some(fingerprint);
        // The other user's ID stays out of this user's record.
        tracing::warn!(reason, "refused a policy");
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::PolicyRollbackAttempt,
            metadata: serde_json::json!({ "reason": reason }),
        });
        self.save(false);
    }

    /// Record that the server handed over a grant that this device does not apply.
    fn report_unreadable_grant(
        &mut self,
        refusal: &GrantRefusal,
        metadata: serde_json::Value,
        now_ts: u64,
    ) {
        tracing::warn!(error = %refusal, grant_id = refusal.signed_grant_id(), "skipped a grant");
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: TelemetrySeverity::HighTamper,
            kind: TamperEventKind::PolicyRollbackAttempt,
            metadata,
        });
    }

    /// Issue a fresh monotonic offline break-glass challenge for Moderator entry.
    #[must_use]
    pub fn issue_offline_challenge(&mut self, nonce: [u8; 4]) -> Challenge {
        let challenge = self.offline_verifier.issue_challenge(nonce);
        self.offline_counter = challenge.counter;
        self.save(false);
        challenge
    }

    /// Verify a Moderator-provided offline response code, apply the bounded local action,
    /// and queue a mandatory `OFFLINE_UNLOCK_USED` audit event.
    ///
    /// `now_secs` is trusted time, and `monotonic_secs` is from the clock that [`Self::check_clock`] gets.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError::Offline`] on replay, rate-limit, or bad MAC, [`DaemonError::InvalidState`] if the
    /// device is released, and [`DaemonError::State`] if the state cannot be saved. Nothing is checked or opened then.
    pub fn redeem_offline_code(
        &mut self,
        challenge: &Challenge,
        response_code: &str,
        now_secs: u64,
        monotonic_secs: u64,
    ) -> Result<OfflineAction, DaemonError> {
        if self.released || self.unenrolled {
            return Err(DaemonError::InvalidState(
                "Vigil has ended on this device".to_owned(),
            ));
        }
        self.offline_verifier.begin_try(monotonic_secs)?;
        self.try_save(false)?;
        let action = self.offline_verifier.finish_try(challenge, response_code)?;
        if self
            .pending_offline_challenge
            .is_some_and(|pending| pending.counter <= self.offline_verifier.last_consumed_counter())
        {
            self.pending_offline_challenge = None;
        }

        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_secs,
            severity: TelemetrySeverity::Warn,
            kind: TamperEventKind::OfflineUnlockUsed,
            metadata: action.report_metadata(challenge.counter),
        });

        let previous_grants = self.active_grants.clone();
        self.install_offline_opening(action.opening(&self.device_id, challenge.counter, now_secs));
        if let Err(err) = self.try_save(false) {
            self.active_grants = previous_grants;
            return Err(DaemonError::State(err));
        }
        self.dns_proxy.update_grants(self.active_grants.clone());

        Ok(action)
    }

    async fn execute_clean_unenroll(
        &mut self,
        now_secs: u64,
        metadata: serde_json::Value,
    ) -> Result<(), DaemonError> {
        self.pending_events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_secs,
            severity: TelemetrySeverity::Info,
            kind: TamperEventKind::CleanUnenroll,
            metadata,
        });
        self.released = true;
        // The next run would enforce again if it did not find that here.
        self.proof_is_new &= self.save(false);
        self.report_and_end(now_secs).await
    }

    /// End enforcement after a release or an exit that is saved, and try to report it before.
    async fn report_and_end(&mut self, now_secs: u64) -> Result<(), DaemonError> {
        // They name sites, and there is nothing to ask for any more.
        self.site_requests = SiteRequests::default();
        // The report goes out first. Once enforcement has ended, a device whose release the server never
        // heard of looks like one that went silent.
        for attempt in 1..=FINAL_REPORT_ATTEMPTS {
            match self.report_end(now_secs).await {
                Ok(()) => break,
                Err(err) => tracing::warn!(error = %err, attempt, "could not report the release"),
            }
            if attempt < FINAL_REPORT_ATTEMPTS {
                tokio::time::sleep(Duration::from_secs(1 << (attempt - 1))).await;
            }
        }
        self.end_enforcement()?;
        self.restore_system_dns()?;
        self.forget_reported_release()
    }

    /// Send the notices of a finished exit, if there is one, and then the queued events. The events go out also if the
    /// notices do not.
    async fn report_end(&mut self, now_secs: u64) -> Result<(), DaemonError> {
        let exit = self.report_finished_exit(now_secs).await;
        self.flush_events(now_secs).await?;
        exit
    }

    /// End enforcement after a restart that interrupted a release or an exit, and send the reports that are still
    /// queued.
    ///
    /// # Errors
    ///
    /// Returns [`DaemonError`] if the device was not released, the firewall table cannot be removed or
    /// the server cannot be reached. The reports stay on disk then, and this can be called again.
    pub async fn finish_release(&mut self, wall_unix_ts: u64) -> Result<(), DaemonError> {
        if !self.released {
            return Err(DaemonError::InvalidState(
                "device was not released".to_owned(),
            ));
        }
        self.end_enforcement()?;
        let restored = self.restore_system_dns();
        self.report_end(wall_unix_ts).await?;
        // The proxy goes on answering until this worked, and passes every lookup on.
        restored?;
        self.forget_reported_release()
    }

    /// Remove the firewall table and let every lookup through. The proxy goes on answering, because the system
    /// may have no other resolver until its settings are restored, and the report needs one too.
    fn end_enforcement(&mut self) -> Result<(), DaemonError> {
        self.firewall.clean_teardown()?;
        self.dns_proxy.stop_filtering();
        self.dns_proxy.learning().forget();
        self.save_learning_week(self.clock.high_water_unix_ts(), true);
        self.unenrolled = true;
        self.keep_first_exit_proof();
        Ok(())
    }

    /// Delete the saved identity once the server knows about the release. If the server did not count it, the identity
    /// is only set aside, and the log says so.
    fn forget_reported_release(&mut self) -> Result<(), DaemonError> {
        let is_reported = !self.has_unsent_events() && !self.has_unreported_exit();
        let Some(store) = self.store.clone().filter(|_| is_reported) else {
            return Ok(());
        };
        self.keep_exit_proof(&store);
        if self.release_not_counted {
            let kept = store.set_aside()?;
            // Nothing may write the state again, or the directory would seem to hold a device.
            self.store = None;
            tracing::warn!(
                kept = %kept.display(),
                "Vigil has ended on this device, but the server did not count the release. Tell your ally, who sees \
                 this device as tampered with. The device's key and state are kept"
            );
        } else {
            store.clear()?;
        }
        Ok(())
    }

    async fn signed_get(
        &self,
        path: &str,
        timestamp: u64,
    ) -> Result<reqwest::Response, DaemonError> {
        let sig = sign_device_request(&self.device_keypair, "GET", path, timestamp, &[]);
        let url = format!("{}{path}", self.server_url);
        self.http
            .get(url)
            .header("X-Device-Id", &self.device_id)
            .header("X-Device-Timestamp", timestamp.to_string())
            .header("X-Device-Signature", sig)
            .send()
            .await
            .map_err(|e| http_error(&e))
    }

    async fn signed_post(
        &self,
        path: &str,
        timestamp: u64,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let sig = sign_device_request(&self.device_keypair, "POST", path, timestamp, &body);
        let url = format!("{}{path}", self.server_url);
        self.http
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &self.device_id)
            .header("X-Device-Timestamp", timestamp.to_string())
            .header("X-Device-Signature", sig)
            .body(body)
            .send()
            .await
    }
}

/// What `sample` says about the foreground, with the process that `look` found. One that nobody can close is not enough.
fn foreground_read(sample: Option<&ForegroundSample>, look: Option<&Look>) -> ForegroundRead {
    let Some(sample) = sample else {
        return ForegroundRead::No;
    };
    let front = look.and_then(|look| look.front.as_ref());
    if sample.idle || sample.app.is_none() {
        ForegroundRead::NoApp
    } else if front.is_some_and(|front| front.order.is_some()) {
        ForegroundRead::App
    } else if cfg!(target_os = "macos") {
        // It is known there, but it is no proof that an app could be closed, and `NoApp` is none either.
        ForegroundRead::NoApp
    } else {
        ForegroundRead::No
    }
}

/// The ID of the rule because of which `decision` denies `app`, if it is one that closes apps: a limit, a curfew, or
/// [`DENIED_APPS_RULE`].
fn rule_that_denied(
    evaluator: &PolicyEvaluator,
    app: &AppId,
    decision: &Decision,
) -> Option<String> {
    let by_name =
        || closes_denied_app(&evaluator.policy().apps, app.as_str()).then_some(DENIED_APPS_RULE);
    let id = match decision {
        Decision::Deny(DecisionReason::ExplicitDeny) => by_name(),
        Decision::Deny(DecisionReason::ClockTamperFailClosed) => evaluator
            .strict_rule_for(app.as_str(), &[categorize_app(app).0.as_str()])
            .or_else(by_name),
        _ => limit_that_denied(decision),
    };
    id.map(str::to_owned)
}

/// Whether there is a single-use grant for `app` whose use goes on or has not begun. This does not begin it.
fn has_grant_to_use(
    single_use: &PolicyEvaluator,
    ledger: &GrantLedger,
    app: &str,
    at: Moment,
) -> bool {
    let uses = ledger.uses();
    let uses = uses.borrow();
    let now = at.clock.trusted_now();
    let mut grants = single_use.active_app_grants(app, at.clock);
    grants.any(|grant| uses.of(grant, now) != GrantUse::Spent)
}

/// The first single-use grant for `app` whose use begins or runs, recorded in `ledger`.
fn first_permitted(
    single_use: &PolicyEvaluator,
    ledger: &GrantLedger,
    app: &AppId,
    at: Moment,
) -> Option<String> {
    single_use
        .active_app_grants(app.as_str(), at.clock)
        .find(|grant| ledger.permits(grant, at.clock.trusted_now()))
        .map(|grant| grant.grant_id.clone())
}

/// Check a policy that was saved, whoever it is for and whenever its validity ended.
pub(crate) fn verify_saved_policy(
    envelope: &SignedEnvelope,
    moderator: &ModeratorPublicKey,
) -> Result<VerifiedPolicy, CryptoError> {
    let verify = if ENFORCES_UNLISTED_SITES {
        verify_policy_with_unlisted_sites
    } else {
        verify_policy
    };
    verify(envelope, moderator)
}

fn warn_about_single_holder() {
    tracing::warn!(
        "only one key holder is pinned, so this device cannot be released until a second one is added"
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"))
}

/// The way to the server at `server_url` always stays open.
fn with_host_of_server(dns_proxy: DnsProxy, server_url: &str) -> DnsProxy {
    let url = reqwest::Url::parse(server_url).ok();
    match url.as_ref().and_then(reqwest::Url::host_str) {
        Some(host) => dns_proxy.with_server_host(host),
        None => dns_proxy,
    }
}

fn default_placeholder_policy(device_id: &str) -> PolicyBundle {
    PolicyBundle {
        schema_version: 1,
        policy_id: "pol_bootstrap".to_owned(),
        policy_version: 0,
        user_id: "bootstrap".to_owned(),
        device_id: Some(device_id.to_owned()),
        issued_at: 0,
        not_before: 0,
        expires_at: u64::MAX,
        enforcement: vigil_core::EnforcementConfig::default(),
        anti_bypass: vigil_core::AntiBypassConfig::default(),
        safesearch: vigil_core::SafeSearchConfig::default(),
        categories: vigil_core::CategoriesConfig::default(),
        domains: vigil_core::DomainsConfig::default(),
        apps: vigil_core::AppsConfig::default(),
        keywords: vigil_core::KeywordsConfig::default(),
        local_ai: vigil_core::LocalAiConfig::default(),
        unlisted_sites: None,
        interrupts: None,
        exit_wait_days: None,
        solo_exit_enabled: None,
        solo_exit_without_server: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_can_shorten_the_heartbeat_interval_but_not_lengthen_it() {
        let longest = Duration::from_mins(15);
        let mut policy = vigil_core::build_starter_policy(
            vigil_core::StarterProfileKind::Standard,
            "pol_1",
            "usr_1",
            None,
            0,
            30,
        );
        for (asked, expected) in [(300, 300), (900, 900), (3_600, 900), (0, 1)] {
            policy.enforcement.heartbeat_interval_sec = asked;
            assert_eq!(
                heartbeat_interval(Some(&policy), longest),
                Duration::from_secs(expected)
            );
        }
        assert_eq!(heartbeat_interval(None, longest), longest);
    }

    #[test]
    fn retries_back_off_but_never_wait_longer_than_a_heartbeat() {
        let interval = Duration::from_mins(15);
        let delays: Vec<u64> = [1, 2, 3, 4, 7, 100, u32::MAX]
            .into_iter()
            .map(|failures| retry_delay(failures, interval).as_secs())
            .collect();
        assert_eq!(delays, [5, 10, 20, 40, 300, 300, 300]);
        assert_eq!(
            retry_delay(9, Duration::from_secs(10)),
            Duration::from_secs(10)
        );
    }
}
