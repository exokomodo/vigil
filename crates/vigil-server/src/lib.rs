//! Single-binary self-hosted Vigil control plane (`vigil-server`).
//!
//! Provides `SQLite` WAL persistence, Moderator & Device REST APIs,
//! dead-man's-switch scheduling, pluggable alert dispatchers (Webhook, `ntfy`, SMTP, Memory),
//! and an embedded Moderator + Transparent User web portal.

pub mod access_requests;
pub mod alert_groups;
pub mod alert_retries;
pub mod ally_deletion;
pub mod ally_deletion_alerts;
pub mod ally_deletion_routes;
mod ally_invitations;
pub mod api;
pub mod apns;
pub mod backups;
pub mod block_suggestions;
pub mod bootstrap;
pub mod category_lists;
pub mod clock;
pub mod closed_setups;
pub mod content_reports;
pub mod cross_check;
pub mod db;
pub mod deadman;
pub mod destination;
pub mod device_names;
pub mod dns_gateway;
pub mod email_alerts;
mod end_date_alerts;
pub mod end_dates;
mod excluded_sites;
pub mod gaps;
pub mod gateway_profiles;
pub mod grant_limits;
pub mod held_passcodes;
pub mod holds;
pub mod journal;
pub mod key_checks;
pub mod keys;
pub mod list_fetch;
mod list_page;
pub mod login;
pub mod mdm;
pub mod mdm_signature;
pub mod metrics;
mod moderator_accounts;
mod moderator_invitations;
pub mod moderator_password;
pub mod notify;
pub mod operators;
mod organizations;
pub mod pauses;
mod policy_alert;
mod policy_compare;
mod policy_history;
pub mod public_address;
pub mod rate_limit;
mod readiness;
pub mod record_copy;
pub mod record_deletion;
pub mod record_deletion_alerts;
pub mod record_deletion_routes;
pub mod refusals;
pub mod release;
mod renewals;
pub mod reported;
mod request_page;
pub mod set_up_again;
pub mod sign_in_switch_alerts;
pub mod solo_exit;
pub mod solo_exit_alerts;
mod solo_exit_view;
mod tier_falls;
pub mod time_use;
pub mod trends;
pub mod usage;
mod user_moderators;
pub mod web;
pub mod weekly_reviews;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use rand_core::{OsRng, RngCore};
use tokio::net::TcpListener;
use vigil_core::{CrossCheckRules, ServerKeypair};

use crate::apns::ApplePush;
use crate::backups::{BackupDir, LastBackup};
use crate::bootstrap::BootstrapToken;
use crate::clock::{ServerClock, SystemServerClock};
use crate::db::Database;
use crate::dns_gateway::{DEFAULT_QUERIES_PER_MINUTE, DnsGateway, query_limiter};
use crate::email_alerts::EmailCodes;
use crate::end_dates::{
    DEFAULT_ENTRY_RETENTION_DAYS, DEFAULT_HEARTBEAT_RETENTION_DAYS, MIN_ENTRY_RETENTION_DAYS,
    MIN_HEARTBEAT_RETENTION_DAYS,
};
use crate::list_fetch::ListFetcher;
use crate::login::PasswordChecker;
use crate::metrics::{MetricsToken, ServerMetrics};
use crate::moderator_password::RecoveryDesk;
use crate::notify::AlertDispatcher;
use crate::public_address::PublicAddress;
use crate::rate_limit::{RateLimiter, SharedCounters};
use crate::record_deletion::DeletionLists;
use crate::refusals::RefusalLog;
use crate::usage::DEFAULT_USAGE_RETENTION_DAYS;

/// Shared application state injected into Axum handlers and background schedulers.
pub struct AppState {
    /// `SQLite` WAL database handle.
    pub db: Database,
    /// Server Ed25519 keypair used to sign authoritative timestamp anchors.
    pub server_keypair: ServerKeypair,
    /// Injectable clock (system wall clock in production, manual clock in tests).
    pub clock: Arc<dyn ServerClock>,
    /// Pluggable alert fan-out dispatcher.
    pub dispatcher: AlertDispatcher,
    /// Optional self-hosted `DoH`/`DoT` enforcing DNS gateway.
    pub gateway: Arc<DnsGateway>,
    /// Request counters for user routes, and for audit entries about refused sign-ins.
    pub rate_limiter: RateLimiter,
    /// Counters for DNS queries from each source address.
    pub dns_limiter: SharedCounters,
    /// Counters for enrollment attempts from each source address.
    pub enroll_limiter: SharedCounters,
    /// Counters for attempts to use each invitation.
    pub invitation_limiter: SharedCounters,
    /// Counters for downloads of the original lists of sites from each source address.
    pub list_text_limiter: SharedCounters,
    /// Email addresses that wait for the code that was sent there.
    pub email_codes: EmailCodes,
    /// Bounded records of refused requests from callers who are not signed in.
    pub refusals: RefusalLog,
    /// Limits and checks moderator sign-ins.
    pub password_checker: PasswordChecker,
    /// Makes and recognizes the challenges for moderators who forgot their password.
    pub recovery: RecoveryDesk,
    /// Token that creates the first operator of a new server. Without one, only the command on the machine does.
    pub bootstrap_token: Option<BootstrapToken>,
    /// Days that reported usage is kept.
    pub usage_retention_days: u32,
    /// Days that heartbeats are kept.
    pub heartbeat_retention_days: u32,
    /// Days that events, check-ins, answered requests and log entries are kept. Of this and the two before, only what
    /// [`AppState::days_kept`] says applies.
    pub entry_retention_days: u32,
    /// Rules that compare the signals of a device.
    pub cross_check_rules: Arc<CrossCheckRules>,
    /// Operational counters since the server started.
    pub metrics: ServerMetrics,
    /// Token that `GET /api/v1/metrics` requires. Without one, the route is off.
    pub metrics_token: Option<MetricsToken>,
    /// Where people reach this server. Without it, alerts have no link.
    pub public_address: Option<PublicAddress>,
    /// Where the copies of the database are. Without it, no backup is known.
    pub backup_dir: Option<BackupDir>,
    /// The files with the list of deleted records.
    pub deletion_lists: Option<DeletionLists>,
    /// Fetches lists of sites. Without it, the server fetches none.
    pub list_fetcher: Option<ListFetcher>,
    /// Wakes managed Apple devices when a command waits. Without it, they get commands at their next check-in.
    pub apple_push: Option<Arc<ApplePush>>,
}

impl AppState {
    /// Construct a new [`AppState`] using the system clock and fresh server keypair.
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self::with_components(
            db,
            ServerKeypair::generate(),
            Arc::new(SystemServerClock),
            AlertDispatcher::new(),
        )
    }

    /// Construct a new [`AppState`] with custom clock, keypair, and alert dispatcher.
    #[must_use]
    pub fn with_components(
        db: Database,
        server_keypair: ServerKeypair,
        clock: Arc<dyn ServerClock>,
        dispatcher: AlertDispatcher,
    ) -> Self {
        let metrics = ServerMetrics::new(clock.now_unix_ts());
        Self {
            db,
            server_keypair,
            clock,
            dispatcher,
            gateway: Arc::new(DnsGateway::default_gateway()),
            rate_limiter: RateLimiter::default(),
            dns_limiter: query_limiter(DEFAULT_QUERIES_PER_MINUTE),
            enroll_limiter: SharedCounters::new(api::ENROLL_SOURCE_LIMIT),
            invitation_limiter: SharedCounters::new(login::SIGN_IN_LIMIT),
            list_text_limiter: SharedCounters::new(list_page::LIST_TEXT_LIMIT),
            email_codes: EmailCodes::default(),
            refusals: RefusalLog::default(),
            password_checker: PasswordChecker::default(),
            recovery: RecoveryDesk::default(),
            bootstrap_token: None,
            usage_retention_days: DEFAULT_USAGE_RETENTION_DAYS,
            heartbeat_retention_days: DEFAULT_HEARTBEAT_RETENTION_DAYS,
            entry_retention_days: DEFAULT_ENTRY_RETENTION_DAYS,
            cross_check_rules: Arc::new(CrossCheckRules::bundled()),
            metrics,
            metrics_token: None,
            public_address: None,
            backup_dir: None,
            deletion_lists: None,
            list_fetcher: None,
            apple_push: None,
        }
    }

    /// Replace the mounted [`DnsGateway`] on this [`AppState`].
    #[must_use]
    pub fn with_gateway(mut self, gateway: Arc<DnsGateway>) -> Self {
        self.gateway = gateway;
        self
    }

    /// Answer at most `per_minute` DNS queries a minute from one source address.
    #[must_use]
    pub fn with_dns_queries_per_minute(mut self, per_minute: u32) -> Self {
        self.dns_limiter = query_limiter(per_minute);
        self
    }

    /// Sign with `server_keypair` instead of the one [`AppState::new`] generated.
    #[must_use]
    pub fn with_server_keypair(mut self, server_keypair: ServerKeypair) -> Self {
        self.server_keypair = server_keypair;
        self
    }

    /// Keep reported usage for `days`.
    #[must_use]
    pub fn with_usage_retention_days(mut self, days: u32) -> Self {
        self.usage_retention_days = days;
        self
    }

    /// Keep heartbeats for `days`, and never for fewer than [`MIN_HEARTBEAT_RETENTION_DAYS`].
    #[must_use]
    pub fn with_heartbeat_retention_days(mut self, days: u32) -> Self {
        self.heartbeat_retention_days = days.max(MIN_HEARTBEAT_RETENTION_DAYS);
        self
    }

    /// Keep events, check-ins, answered requests and log entries for `days`, and never for fewer than
    /// [`MIN_ENTRY_RETENTION_DAYS`].
    #[must_use]
    pub fn with_entry_retention_days(mut self, days: u32) -> Self {
        self.entry_retention_days = days.max(MIN_ENTRY_RETENTION_DAYS);
        self
    }

    /// Compare the signals of devices by `rules` instead of the bundled ones.
    #[must_use]
    pub fn with_cross_check_rules(mut self, rules: CrossCheckRules) -> Self {
        self.cross_check_rules = Arc::new(rules);
        self
    }

    /// Serve `GET /api/v1/metrics` to callers that send `token`.
    #[must_use]
    pub fn with_metrics_token(mut self, token: MetricsToken) -> Self {
        self.metrics_token = Some(token);
        self
    }

    /// Put links to `address` in alerts.
    #[must_use]
    pub fn with_public_address(mut self, address: PublicAddress) -> Self {
        self.public_address = Some(address);
        self
    }

    /// Say when the newest copy of the database in `dir` was made.
    #[must_use]
    pub fn with_backup_dir(mut self, dir: BackupDir) -> Self {
        self.backup_dir = Some(dir);
        self
    }

    /// Keep the list of deleted records in `lists`.
    #[must_use]
    pub fn with_deletion_lists(mut self, lists: DeletionLists) -> Self {
        self.deletion_lists = Some(lists);
        self
    }

    /// Fetch lists of sites with `fetcher`. [`list_fetch::spawn_list_fetcher`] starts it.
    #[must_use]
    pub fn with_list_fetcher(mut self, fetcher: ListFetcher) -> Self {
        self.list_fetcher = Some(fetcher);
        self
    }

    /// Wake managed Apple devices with `push` when a command waits for them.
    #[must_use]
    pub fn with_apple_push(mut self, push: ApplePush) -> Self {
        self.apple_push = Some(Arc::new(push));
        self
    }

    /// When the last backup was made, at the server clock's current time.
    pub async fn last_backup(&self) -> LastBackup {
        match &self.backup_dir {
            Some(dir) => dir.last_backup(self.clock.now_unix_ts()).await,
            None => LastBackup::NotSetUp,
        }
    }

    /// Allow the first operator to create their account with `token`.
    #[must_use]
    pub fn with_bootstrap_token(mut self, token: BootstrapToken) -> Self {
        self.bootstrap_token = Some(token);
        self
    }
}

/// Generate a fresh 32-byte random master key for encrypting secrets at rest.
#[must_use]
pub fn generate_master_key() -> [u8; 32] {
    random_bytes()
}

/// Random bytes from the operating system. There is no buffer to fill first, so none can be used unfilled.
pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    std::array::from_fn(|_| OsRng.next_u32().to_le_bytes()[0])
}

/// Build the Axum [`Router`] backed by `state`.
///
/// Serve it with the address of each client, as [`spawn_http_server`] does. Without that, all clients
/// share one DNS query limit.
pub fn build_app(state: Arc<AppState>) -> Router {
    api::build_router(state)
}

/// Bind an HTTP listener on `addr` and spawn `vigil-server` in the background,
/// returning its actual bound [`SocketAddr`] (handy for ephemeral `127.0.0.1:0` tests).
///
/// # Errors
///
/// Returns [`std::io::Error`] if binding the TCP listener fails.
pub async fn spawn_http_server(
    state: Arc<AppState>,
    addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let app = build_app(state).into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(error = %err, "vigil-server HTTP serve error");
        }
    });
    Ok((bound, handle))
}
