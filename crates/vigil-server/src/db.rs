//! `SQLite` WAL persistence layer implementing Design 0001 Section 4.4 schema.

mod alert_groups;
mod alert_retries;
mod apps_to_ask_for;
mod assigned_request;
mod audit_details;
mod backup_watch;
mod block_suggestions;
mod category_lists;
mod check_in_asks;
mod closed_setups;
mod cross_check;
mod device_enrollers;
mod end_dates;
mod fetched_lists;
mod gaps;
mod gateway_profiles;
mod grant_pickups;
mod grant_uses;
mod release;
mod set_up_again;
mod solo_exits;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vigil_core::{
    AppBlockReport, AppLimitReport, BrowserProblem, BrowserReport, BrowserResolution,
    CategoryReport, ExtensionState, GrantScope, LogChainError, MAX_HEARTBEAT_GRACE_SECS,
    OfflineSecret, PictureRule, SignedEnvelope, SignedLogCheckpoint, TamperEventKind,
    TelemetrySeverity, UnnamedConnectionsReport,
};

use crate::gaps::{GapPage, SilenceSummary};
use crate::grant_limits::MAX_TRAVEL_WINDOW_SECS;
use crate::notify::{AlertMessage, constant_time_str_eq};
use crate::pauses::PauseSummary;

mod held_passcodes;
mod holds;
mod journal;
mod kept_times;
mod key_checks;
mod log_chain;
mod mdm_pushes;
mod moderator_accounts;
mod moderator_invitations;
mod moderator_password;
mod old_entries;
mod operators;
mod organizations;

pub use alert_groups::{
    GROUP_WINDOW_SECS, HeldAlerts, HeldFindings, SUMMARY_ATTEMPTS, SUMMARY_RETRY_SECS,
};
pub use alert_retries::{ALERT_ATTEMPTS, DueAlert, LONGEST_RETRY_WAIT_SECS};
pub use apps_to_ask_for::{DeviceApps, RestrictedApp};
pub use assigned_request::{ApprovedRequest, AssignedRequest, OwnRequest, StoredApproval};
pub use block_suggestions::BlockSuggestionRecord;
pub use closed_setups::SetupClosure;
pub use device_enrollers::{DeviceEnroller, Enroller};
pub use end_dates::DeletedHeartbeats;
pub use fetched_lists::{FetchedList, StoredSource, StoredText};
pub use gateway_profiles::GatewayProfileRecord;
pub use grant_pickups::RefusedGrant;
pub use grant_uses::ReportedUse;
pub use held_passcodes::{HeldPasscodeRecord, OverduePasscode};
pub(crate) use kept_times::TimeChange;
pub use kept_times::{Deleted, EntriesDeleted, EntryKind, KeptData, KeptTime, NextTime};
pub use key_checks::{AssignedKey, OpenKeyCheck};
pub use log_chain::CHECKPOINT_INTERVAL_SECS;
use log_chain::NewAuditEntry;
pub use mdm_pushes::{DueMdmPush, MdmPushResult, MdmPushState};
pub use moderator_accounts::ModeratorAccount;
pub use moderator_invitations::{
    AllyInvitation, InvitationTerms, InvitedRole, Inviter, MAX_UNAPPROVED, ModeratorInvitation,
};
pub use moderator_password::{
    EndedAccess, ModeratorSignInChange, RecoveryCodeState, SignInChange, UnannouncedChange,
};
pub use operators::OperatorAccount;
pub use organizations::{DEFAULT_ORGANIZATION, OrganizationRecord};
pub use release::{
    CollectedSignatures, KEY_HOLDERS_ACTION, KeyRequest, KeyRequestState, RELEASE_ACTION,
    ReportedKeyHolders, cosigned_kind, is_complete,
};
pub use set_up_again::SetUpAgain;
pub(crate) mod deletion_notices;
mod pauses;
pub(crate) mod policy_history;
mod readiness;
pub(crate) mod record_copy;
mod record_deletion;
mod record_views;

mod ally_approvals;
pub(crate) mod ally_deletion;

pub use ally_deletion::{
    AllyAddresses, AllyDeletion, AllyObstacle, AllySettled, FORMER_ALLY, InTheWay, LeavingAlly,
};
pub use deletion_notices::PersonAddress;
pub use record_copy::{CopyPage, LeftOut, PrivateNotes};
pub use record_deletion::{ListedDeletion, ListedKind, Obstacle, RecordDeletion, Settled};
pub use record_views::{AllyOfUser, ModeratorViews, RecordKind, VIEW_WINDOW_DAYS};

mod trends;
mod unlisted_sites;
mod unused_codes;
mod usage;
mod user_sign_in;
mod weekly_reviews;

pub use unlisted_sites::{
    HiddenPicturesRules, UnlistedSitesRules, UnlistedSitesStatus, version_enforces_unlisted_sites,
};

pub use solo_exits::LeftAlone;
pub(crate) use solo_exits::{
    ExitRecord, PolicyForWait, RefusedNotice, ReportRecord, ReportedPolicy, SeenBy, StoredNotice,
    ToldOnce,
};
pub use usage::{
    DueWeeklyDigest, MAX_UNCATEGORIZED_APPS, TimeUseDay, UncategorizedApp, UsageDevice, UsageQuery,
    UsageSummary, WEEKLY_DIGEST_GIVE_UP_SECS, WEEKLY_DIGEST_RETRY_SECS, WeeklyTimeUse,
};
pub use weekly_reviews::{
    ModeratorReview, OwnReview, ReviewState, WEEKS_OF_REVIEWS, WeeklyReview, WeeklyReviews,
};

type HmacSha256 = Hmac<Sha256>;

/// Closed gaps that a digest lists.
const DIGEST_GAPS: usize = 10;

/// Database and persistence errors.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// Underlying `SQLite` error.
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Requested record does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// Business rule or uniqueness conflict.
    #[error("conflict: {0}")]
    Conflict(String),

    /// The change would break a rule about who holds which role for a user.
    #[error("{0}")]
    AssignmentRefused(#[from] AssignmentRefusal),

    /// The moderator who issues or issued a credential has no role that may act for the user.
    #[error("the moderator does not have a role that may act for this user")]
    IssuerMayNotAct,

    /// The dates of a usage query are not a period.
    #[error("from and to must be dates as YYYY-MM-DD, with from not after to")]
    InvalidUsagePeriod,

    /// Password hashing or verification failure.
    #[error("password hash error: {0}")]
    PasswordHash(String),

    /// Secret envelope encryption/decryption failure.
    #[error("secret decryption failed")]
    SecretDecryptionFailed,

    /// JSON serialization error. The text leaves out what `serde_json` says, because that can quote the
    /// value it could not read.
    #[error("json error: {:?} at line {}, column {}", .0.classify(), .0.line(), .0.column())]
    Json(#[from] serde_json::Error),

    /// The log chain could not be extended or signed.
    #[error("log chain error: {0}")]
    LogChain(#[from] LogChainError),

    /// The rows are chained, but the record of the chain is gone.
    #[error(
        "the audit log is chained but its log_chain row is missing; the database was changed outside vigil-server"
    )]
    LogChainLost,

    /// A newer vigil-server upgraded the database to a schema that this version does not know.
    #[error(
        "the database has schema version {found}, but this vigil-server reads up to version {supported}; it was upgraded by a newer vigil-server, so run that version or later. Nothing was changed"
    )]
    NewerSchema {
        /// The version recorded in the database.
        found: u32,
        /// The newest version this build knows.
        supported: u32,
    },
}

/// The error for a row that could not be inserted. `taken` names the unique columns that a caller can
/// choose the value of, as `SQLite` names them, each with what to say when the value is in use.
fn insert_error(err: rusqlite::Error, taken: &[(&str, &str)]) -> DbError {
    if let rusqlite::Error::SqliteFailure(code, Some(text)) = &err
        && matches!(
            code.extended_code.get(),
            rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
        )
        && let Some((_, message)) = taken.iter().find(|(column, _)| text.contains(column))
    {
        return DbError::Conflict((*message).to_owned());
    }
    err.into()
}

/// The schema version this build writes, kept in `PRAGMA user_version`. Raise it with each new entry in
/// [`UPGRADES`].
pub const SCHEMA_VERSION: u32 = 17;

/// One step that moves the schema from version `i` to `i + 1`, where `i` is its index. Each step must
/// also be safe on a new database, which starts at version 0 with the current tables.
type Upgrade = fn(&Transaction<'_>) -> Result<(), DbError>;

/// The upgrade steps, in order. Version 0 is every database from before the schema version existed.
const UPGRADES: [Upgrade; SCHEMA_VERSION as usize] = [
    log_chain::upgrade,
    cross_check::upgrade,
    usage::upgrade,
    user_sign_in::upgrade,
    organizations::upgrade,
    end_dates::upgrade,
    holds::upgrade,
    record_deletion::upgrade,
    alert_groups::upgrade,
    ally_deletion::upgrade,
    kept_times::upgrade,
    record_deletion::allow_schedule,
    moderator_accounts::upgrade,
    moderator_invitations::upgrade,
    moderator_invitations::upgrade_for_allies,
    moderator_invitations::upgrade_for_people,
    operators::upgrade_setup_tokens,
];

/// Why a change to a user's moderator assignments was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentRefusal {
    /// Someone other than the primary tried to change the primary's role.
    #[error("only a primary moderator may give up their own role")]
    PrimaryRole,

    /// Someone other than a primary tried to appoint a primary while the user has one.
    #[error("only a primary moderator may make another moderator primary")]
    GrantPrimary,

    /// Someone other than a primary tried to approve an ally whom the user invited themselves.
    #[error("only a primary moderator may decide about somebody whom the user invited themselves")]
    ApproveAlly,

    /// Nobody would be left who may act for the user.
    #[error("the user would have no moderator who may act for them")]
    LastActing,
}

/// Whether an assignment role may act for the user. Any other role, such as `viewer`, only reads.
#[must_use]
pub fn is_acting_role(role: &str) -> bool {
    matches!(role, "primary" | "backup" | "quorum_cosigner")
}

/// Stored moderator account record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeratorRecord {
    /// Unique moderator ID (`mod_...`).
    pub id: String,
    /// Unique moderator email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Argon2id PHC password hash.
    #[serde(skip_serializing)]
    pub password_hash: String,
    /// Base64url Ed25519 public key pinned on user devices.
    pub signing_pk_b64: String,
    /// Deterministic key identifier (`modkey_...`).
    pub signing_key_id: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// The organization that the moderator belongs to.
    #[serde(skip_serializing)]
    pub organization_id: String,
}

/// Stored protected user record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    /// Unique user ID (`usr_...`).
    pub id: String,
    /// Display name.
    pub display_name: String,
    /// Optional email.
    pub email: Option<String>,
    /// Account status (`active | paused | archived`).
    pub status: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
}

/// Protected user record paired with a moderator's assignment role.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssignedUserRecord {
    /// Unique user ID (`usr_...`).
    pub id: String,
    /// Display name.
    pub display_name: String,
    /// Optional email.
    pub email: Option<String>,
    /// Account status (`active | paused | archived`).
    pub status: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// Moderator's assignment role for this user (`primary | backup | quorum_cosigner | viewer`).
    pub role: String,
    /// Whether the user invited this moderator themselves and no primary has approved them yet.
    pub awaits_approval: bool,
    /// How many other moderators of the user wait for that.
    pub others_await_approval: u64,
}

/// Stored moderator-to-user assignment row (`moderator_assignments`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeratorAssignment {
    /// Moderator identifier.
    pub moderator_id: String,
    /// Protected user identifier.
    pub user_id: String,
    /// Role (`primary | backup | quorum_cosigner | viewer`).
    pub role: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
}

/// Stored single-use enrollment token metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentTokenRecord {
    /// Lowercase hex SHA-256 hash of raw token.
    pub token_hash: String,
    /// Target protected user ID.
    pub user_id: String,
    /// Issuing moderator ID.
    pub moderator_id: String,
    /// Expected OS protection tier string.
    pub expected_tier: String,
    /// Expiration Unix timestamp.
    pub expires_at: u64,
    /// Consumption timestamp (`None` if unused).
    pub consumed_at: Option<u64>,
}

/// Stored enrolled device record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Unique device ID (`dev_...`).
    pub id: String,
    /// Owning protected user ID.
    pub user_id: String,
    /// Human-friendly device name.
    pub name: String,
    /// Platform (`linux | macos | windows | ios | android`).
    pub platform: String,
    /// Base64url Ed25519 device identity public key.
    pub device_pk_b64: String,
    /// Encrypted `K_offline` bytes (`nonce || ciphertext || hmac`).
    #[serde(skip_serializing)]
    pub offline_secret_enc: Vec<u8>,
    /// Verified/reported protection tier (`TIER_2_HARDENED`, etc.).
    pub protection_tier: String,
    /// Last received heartbeat Unix timestamp.
    pub last_heartbeat_at: Option<u64>,
    /// Highest verified monotonic heartbeat sequence number.
    pub last_heartbeat_seq: u64,
    /// Dead-man's-switch grace window in seconds.
    pub heartbeat_grace_sec: u64,
    /// Dead-man's-switch state (`healthy | degraded | unknown | travel | missing | tamper_suspected | unenrolled`).
    pub deadman_state: String,
    /// Highest policy version reported by the device.
    pub active_policy_version: u64,
    /// Enrollment Unix timestamp.
    pub enrolled_at: u64,
    /// Clean unenrollment Unix timestamp, if unenrolled.
    pub unenrolled_at: Option<u64>,
    /// Whether the server has nothing from the device since it was enrolled: no heartbeat, no event and no MDM
    /// check-in. It explains [`Self::deadman_state`] and changes nothing about it.
    #[serde(default)]
    pub setup_unfinished: bool,
    /// Whether a moderator can close the entry: the setup did not finish, nothing else arrived from the device
    /// either, and the entry was not closed or released before.
    #[serde(default)]
    pub setup_closable: bool,
    /// Who closed the entry of the unfinished setup, if anyone did.
    #[serde(default)]
    pub setup_closed: Option<SetupClosure>,
    /// Under which entry the device was set up again, if a moderator said so. It changes nothing about
    /// [`Self::deadman_state`].
    #[serde(default)]
    pub set_up_again: Option<SetUpAgain>,
    /// Which of its heartbeats were deleted on schedule. `None` if the server does not know.
    #[serde(default)]
    pub heartbeats_deleted: Option<DeletedHeartbeats>,
    /// How the person left alone, or that the device said so and the server did not accept it. `None` for a device that
    /// key holders released, and for one where nobody ever finished leaving.
    #[serde(default)]
    pub left_alone: Option<LeftAlone>,
}

impl DeviceRecord {
    /// Whether a moderator closed the entry and nothing arrived from the device since.
    #[must_use]
    pub fn is_setup_closed(&self) -> bool {
        self.setup_closed
            .as_ref()
            .is_some_and(|closure| closure.reopened_at.is_none())
    }

    /// The mark that the device was set up again, while it stands.
    #[must_use]
    pub fn standing_mark(&self) -> Option<&SetUpAgain> {
        self.set_up_again
            .as_ref()
            .filter(|mark| mark.ended_at.is_none())
    }
}

/// Stored signed policy bundle record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRecord {
    /// Unique policy ID.
    pub id: String,
    /// Target protected user ID.
    pub user_id: String,
    /// Optional target device ID (`None` = applies to all user devices).
    pub device_id: Option<String>,
    /// Monotonic policy version number.
    pub version: u64,
    /// Canonical JCS JSON payload string.
    pub payload_jcs: String,
    /// Lowercase hex SHA-256 digest of `payload_jcs`.
    pub payload_sha256: String,
    /// Moderator signing key ID.
    pub moderator_key_id: String,
    /// Base64url Ed25519 signature.
    pub signature_b64: String,
    /// Creation timestamp.
    pub created_at: u64,
}

impl PolicyRecord {
    /// Convert back into a wire [`SignedEnvelope`].
    #[must_use]
    pub fn to_envelope(&self) -> SignedEnvelope {
        SignedEnvelope {
            payload_jcs: self.payload_jcs.clone(),
            moderator_key_id: self.moderator_key_id.clone(),
            signature_ed25519: self.signature_b64.clone(),
        }
    }
}

/// Stored Moderator-signed [`vigil_core::UnlockGrant`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockGrantRecord {
    /// Grant identifier (`grt_...`).
    pub id: String,
    /// Target device identifier.
    pub device_id: String,
    /// Issuing moderator identifier.
    pub moderator_id: String,
    /// Serialized `GrantScope` JSON.
    pub scope_json: String,
    /// Human-readable audit reason.
    pub reason: String,
    /// Start of validity window (Unix seconds).
    pub not_before: u64,
    /// End of validity window (Unix seconds).
    pub expires_at: u64,
    /// Canonical JCS JSON payload of the grant.
    pub payload_jcs: String,
    /// Moderator key ID.
    pub moderator_key_id: String,
    /// Base64url Ed25519 signature.
    pub signature_b64: String,
    /// Revocation timestamp, if revoked.
    pub revoked_at: Option<u64>,
    /// Creation timestamp.
    pub created_at: u64,
}

impl UnlockGrantRecord {
    /// Convert into a wire [`SignedEnvelope`].
    #[must_use]
    pub fn to_envelope(&self) -> SignedEnvelope {
        SignedEnvelope {
            payload_jcs: self.payload_jcs.clone(),
            moderator_key_id: self.moderator_key_id.clone(),
            signature_ed25519: self.signature_b64.clone(),
        }
    }
}

/// Stored user exception / access request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequestRecord {
    /// Unique request ID (`req_...`).
    pub id: String,
    /// Requesting device ID.
    pub device_id: String,
    /// Requesting user ID.
    pub user_id: String,
    /// Requested scope description or JSON.
    pub requested_scope: String,
    /// Requested TTL in seconds.
    pub requested_ttl_s: u64,
    /// User-provided reason.
    pub user_reason: String,
    /// Resolution status (`pending | approved | denied | expired`).
    pub status: String,
    /// Resolving moderator ID, if resolved.
    pub resolved_by: Option<String>,
    /// Linked unlock grant ID, if approved.
    pub grant_id: Option<String>,
    /// Creation timestamp.
    pub created_at: u64,
    /// Resolution timestamp.
    pub resolved_at: Option<u64>,
}

/// What [`WriteTransaction::record_device_event`] did with an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEventOutcome {
    /// The event is new and was stored.
    Stored,
    /// The device sent the same event before. Nothing was stored.
    Repeated,
    /// The device used the ID before for a different event. Nothing was stored, so the caller has to
    /// record this event under an ID of its own.
    Conflict,
}

/// What a device last reported about the browsers on it.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserCoverage {
    /// The device.
    pub device_id: String,
    /// When the server received the report.
    pub reported_at: u64,
    /// The browsers not confirmed to have Vigil's settings. `None` if the report could not be read.
    pub not_covered: Option<BTreeMap<String, BrowserProblem>>,
    /// The browsers that this report says are no longer a problem.
    pub resolved: BTreeMap<String, BrowserResolution>,
    /// The Vigil extension in each browser that it can be set up in. `None` if the device does not look for it.
    pub extension: Option<BTreeMap<String, ExtensionState>>,
    /// Whether each of them hides pictures on unknown sites. `None` if the policy in force hides none, or if the device
    /// did not say.
    pub unknown_sites: Option<BTreeMap<String, PictureRule>>,
}

/// What a device last reported about the categories that its policy denies.
#[derive(Debug, Clone, Serialize)]
pub struct CategoryCoverage {
    /// The device.
    pub device_id: String,
    /// When the server received the report.
    pub reported_at: u64,
    /// What it said. `None` if the report could not be read.
    pub report: Option<CategoryReport>,
    /// When the list that the policy in the report names was uploaded. `None` if this server does not
    /// have that list.
    pub list_uploaded_at: Option<u64>,
}

/// What a device last reported about whether it enforces strict app limits.
#[derive(Debug, Clone, Serialize)]
pub struct LimitEnforcement {
    /// The device.
    pub device_id: String,
    /// When the server received the report.
    pub reported_at: u64,
    /// What it said. `None` if the report could not be read.
    pub report: Option<AppLimitReport>,
}

/// What a device last reported about connections to addresses that no DNS answer named.
#[derive(Debug, Clone, Serialize)]
pub struct UnnamedConnectionsStatus {
    /// The device.
    pub device_id: String,
    /// When the server received the report.
    pub reported_at: u64,
    /// The numbers. `None` if the device could not count, or if the report could not be read. That does not mean none.
    pub report: Option<UnnamedConnectionsReport>,
}

/// What a device last reported about the apps that its policy blocks.
#[derive(Debug, Clone, Serialize)]
pub struct AppBlockStatus {
    /// The device.
    pub device_id: String,
    /// When the server received the report.
    pub reported_at: u64,
    /// What it said. `None` if the report could not be read.
    pub report: Option<AppBlockReport>,
}

/// The latest event of some kinds from one device.
struct LatestReport {
    device_id: String,
    received_at: u64,
    kind: String,
    metadata_json: String,
}

/// Stored tamper / telemetry event row (`tamper_events`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperEventRecord {
    /// Unique event ID. For an event that a device reported, the device ID, a colon and the ID the
    /// device chose. Rows from earlier versions hold the chosen ID alone.
    pub id: String,
    /// Source device ID.
    pub device_id: String,
    /// Associated heartbeat sequence number.
    pub seq: u64,
    /// Event timestamp reported by device/system.
    pub event_ts: u64,
    /// Authoritative server receipt timestamp.
    pub received_at: u64,
    /// Severity string (`INFO | WARN | HIGH_TAMPER | CRITICAL_DEADMAN`).
    pub severity: String,
    /// Event kind string.
    pub kind: String,
    /// Structured metadata JSON string.
    pub metadata_json: String,
}

fn insert_check_in(conn: &Connection, record: &CheckInRecord) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO check_ins (id, user_id, author_role, author_id, mood, note, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            record.id,
            record.user_id,
            record.author_role,
            record.author_id,
            record.mood,
            record.note,
            to_i64(record.created_at),
        ],
    )?;
    Ok(())
}

/// Mutual check-in / conversation note row (`check_ins`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckInRecord {
    /// Unique check-in ID (`chk_...`).
    pub id: String,
    /// Protected user ID.
    pub user_id: String,
    /// Author role (`user | moderator`).
    pub author_role: String,
    /// Author identifier (`usr_...` or `mod_...`).
    pub author_id: String,
    /// Mood or event tag (`strong | tempted | struggled | note`).
    pub mood: String,
    /// Plain-text check-in reflection or encouragement note.
    pub note: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// When the user pressed the button on a device that asks an ally to get in touch, if the check-in came from that.
    /// It can have arrived much later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_at: Option<u64>,
}

/// Plain-English triage item summarizing a device or compliance condition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TriageItem {
    /// Target device ID.
    pub device_id: String,
    /// Device display name.
    pub device_name: String,
    /// Device platform (`macos | linux | windows | ios | android`).
    pub platform: String,
    /// Category (`deadman | tamper | tier | unenrolled | left_alone`).
    pub category: String,
    /// Severity level (`info | warn | high | critical`).
    pub severity: String,
    /// Concise plain-English headline.
    pub headline: String,
    /// Actionable next step for user or ally.
    pub next_step: String,
}

/// Aggregated activity counters over a trailing lookback window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowSummary {
    /// Window length in days.
    pub days: u64,
    /// Total registered devices (including cleanly unenrolled).
    pub device_count: usize,
    /// Active devices currently in `healthy` dead-man's-switch state.
    pub healthy_device_count: usize,
    /// Total tamper/telemetry events inside the lookback window.
    pub tamper_event_count: usize,
    /// `HIGH_TAMPER` or `CRITICAL_DEADMAN` events inside the lookback window.
    pub high_tamper_count: usize,
    /// Check-in and ally notes posted inside the lookback window.
    pub check_in_count: usize,
    /// Temporary access requests submitted inside the lookback window.
    pub request_count: usize,
}

/// Full daily accountability digest computed for a protected user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountabilityDigest {
    /// Protected user ID.
    pub user_id: String,
    /// Protected user display name.
    pub display_name: String,
    /// Generation timestamp (Unix seconds).
    pub generated_at: u64,
    /// Whole days elapsed since the latest severe event (or earliest active enrollment), or `None` if no
    /// active device has ever sent a heartbeat.
    pub clean_streak_days: Option<u64>,
    /// Overall protection posture score from `0` to `100`, or `None` if no active device has ever sent a
    /// heartbeat.
    pub protection_score: Option<u8>,
    /// Trailing lookback window metrics.
    pub window: WindowSummary,
    /// Silent periods within the window.
    pub silence: SilenceSummary,
    /// Time under a pause or a travel window, within the window.
    pub pauses: PauseSummary,
    /// The latest entries of the gap ledger, from before the window as well.
    pub gaps: GapPage,
    /// Prioritized plain-English diagnostics for any degraded or unhardened device.
    pub triage: Vec<TriageItem>,
    /// Most recent mutual check-in notes.
    pub recent_check_ins: Vec<CheckInRecord>,
    /// Latest signed checkpoint of the server's log, or `None` if none was signed yet.
    pub log_checkpoint: Option<SignedLogCheckpoint>,
}

/// Stored alert channel configuration row (`alert_channels`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertChannelRecord {
    /// Channel identifier.
    pub id: String,
    /// Owning moderator ID.
    pub moderator_id: String,
    /// Channel kind (`email | webhook | ntfy | matrix | signal`).
    pub kind: String,
    /// Decrypted JSON config string, or `None` if the stored settings cannot be decrypted.
    pub config_json: Option<String>,
    /// Minimum severity threshold.
    pub min_severity: String,
    /// Whether this channel is enabled.
    pub enabled: bool,
}

impl AlertChannelRecord {
    /// Whether this channel gets alerts of `severity`.
    pub(crate) fn takes(&self, severity: TelemetrySeverity) -> bool {
        channel_takes(self.enabled, &self.min_severity, severity)
    }

    /// Whether this channel gets `alert`. Some kinds go to every channel that is switched on.
    pub(crate) fn takes_alert(&self, alert: &AlertMessage) -> bool {
        self.takes(alert.severity) || (self.enabled && alert.kind.goes_to_every_channel())
    }
}

/// Whether a channel with these settings gets alerts of `severity`.
fn channel_takes(enabled: bool, min_severity: &str, severity: TelemetrySeverity) -> bool {
    enabled && severity >= TelemetrySeverity::parse(min_severity).unwrap_or(TelemetrySeverity::Warn)
}

/// Stored immutable audit log entry (`audit_log`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    /// Auto-incrementing log ID.
    pub id: i64,
    /// Actor type (`moderator | user | device | system`).
    pub actor_type: String,
    /// Actor identifier.
    pub actor_id: String,
    /// Action name.
    pub action: String,
    /// Optional target entity ID.
    pub target_id: Option<String>,
    /// JSON details payload.
    pub details_json: String,
    /// Authoritative timestamp.
    pub created_at: u64,
}

/// Stored Apple MDM device enrollment (`mdm_enrollments`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdmEnrollmentRecord {
    /// Apple hardware device UDID.
    pub udid: String,
    /// Optional linked Vigil enrolled `devices.id`.
    pub device_id: Option<String>,
    /// APNs MDM push certificate topic.
    pub topic: String,
    /// APNs `PushMagic` string received during `TokenUpdate`.
    pub push_magic: Option<String>,
    /// Base64 APNs device push token received during `TokenUpdate`.
    pub push_token_b64: Option<String>,
    /// Base64 MDM `UnlockToken` (redacted from public JSON serialization).
    #[serde(skip_serializing)]
    pub unlock_token_b64: Option<String>,
    /// Enrollment lifecycle state (`authenticated | enrolled | checked_out`).
    pub status: String,
    /// First `Authenticate` Unix timestamp.
    pub enrolled_at: u64,
    /// Most recent `CheckIn` or `Connect` Unix timestamp.
    pub last_checkin_at: u64,
    /// Timestamp when `CheckOut` (profile removal) was received, if any.
    pub checked_out_at: Option<u64>,
}

/// Stored Apple MDM enrollment secret (`mdm_enrollment_secrets`). Holds the hash, never the secret.
#[derive(Debug, Clone)]
pub struct MdmEnrollmentSecretRecord {
    /// SHA-256 hash of the secret, in hexadecimal.
    pub secret_hash: String,
    /// The `devices.id` the moderator generated the profile for.
    pub device_id: String,
    /// Apple UDID that authenticated first with this secret, if any has.
    pub udid: Option<String>,
    /// When the secret stopped being accepted, if it has.
    pub revoked_at: Option<u64>,
}

/// Stored queued/delivered Apple MDM command (`mdm_commands`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdmCommandRecord {
    /// Unique Apple MDM `CommandUUID`.
    pub command_uuid: String,
    /// Target Apple device UDID.
    pub udid: String,
    /// Apple MDM `RequestType` (e.g., `InstallProfile`, `Restrictions`, `RemoveProfile`).
    pub request_type: String,
    /// Full XML plist delivered to the device on `PUT /api/v1/mdm/connect`.
    pub payload_plist: String,
    /// Lifecycle status (`pending | sent | acknowledged | error | not_now | cancelled`).
    pub status: String,
    /// Raw XML plist response returned by the device, if received.
    pub response_plist: Option<String>,
    /// Moderator ID who queued this command, if any.
    pub queued_by: Option<String>,
    /// Creation timestamp.
    pub created_at: u64,
    /// Timestamp when delivered to the device.
    pub sent_at: Option<u64>,
    /// Timestamp when `Acknowledged` or `Error` was received.
    pub completed_at: Option<u64>,
}

/// Stored DNS gateway witness enrollment & last query timestamp (`gateway_witness`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayWitnessRecord {
    /// Enrolled device ID monitored by the self-hosted DNS gateway.
    pub device_id: String,
    /// Whether the device is home-enrolled for DNS gateway witness checks.
    pub home_enrolled: bool,
    /// Allowed silence window (seconds) on the DNS gateway while actively heartbeating.
    pub grace_sec: u64,
    /// Most recent Unix timestamp when a DNS query from this device hit the gateway.
    pub last_dns_query_at: Option<u64>,
    /// Timestamp when a `GATEWAY_WITNESS_MISSING` alert was last emitted (cleared on new query).
    pub last_alerted_at: Option<u64>,
}

/// Stored multi-moderator unenroll quorum request (`quorum_requests`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuorumRequestRecord {
    /// Unique quorum request ID (`qrm_...`).
    pub id: String,
    /// Target enrolled device ID.
    pub device_id: String,
    /// Protected user ID owning `device_id`.
    pub user_id: String,
    /// Requested action (e.g., `"unenroll"`).
    pub action: String,
    /// Human-readable audit reason.
    pub reason: String,
    /// Initiating moderator ID.
    pub requested_by: String,
    /// Required number of distinct assigned moderator approvals (default `2`).
    pub required_approvals: u32,
    /// Quorum status (`pending | approved | expired | cancelled`).
    pub status: String,
    /// Issued `unlock_grants.id` once quorum is satisfied.
    pub grant_id: Option<String>,
    /// Creation Unix timestamp.
    pub created_at: u64,
    /// Expiration Unix timestamp.
    pub expires_at: u64,
    /// Resolution Unix timestamp, if finalized.
    pub resolved_at: Option<u64>,
}

/// Individual distinct moderator approval row (`quorum_approvals`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuorumApprovalRecord {
    /// Parent quorum request ID.
    pub quorum_id: String,
    /// Approving assigned moderator ID.
    pub moderator_id: String,
    /// Approving moderator's Ed25519 key ID.
    pub moderator_key_id: String,
    /// Optional canonical JCS payload of a Moderator-signed `UnenrollGrant`.
    pub grant_payload_jcs: Option<String>,
    /// Optional Base64url Ed25519 signature of `grant_payload_jcs`.
    pub signature_b64: Option<String>,
    /// Approval Unix timestamp.
    pub approved_at: u64,
}

/// Combined quorum request view including all recorded moderator approvals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuorumRequestWithApprovals {
    /// Quorum request metadata.
    pub request: QuorumRequestRecord,
    /// Distinct moderator approvals recorded so far.
    pub approvals: Vec<QuorumApprovalRecord>,
}

/// The one moderator key a device was given to pin at enrollment (`device_moderator_pins`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePinRecord {
    /// Moderator who issued the enrollment token.
    pub moderator_id: String,
    /// ID of the key returned to the device.
    pub moderator_key_id: String,
}

/// Input parameters for registering a new enrolled device.
pub struct NewDevice<'a> {
    /// Device ID.
    pub id: &'a str,
    /// User ID.
    pub user_id: &'a str,
    /// Human-readable name.
    pub name: &'a str,
    /// Platform identifier.
    pub platform: &'a str,
    /// Base64url Ed25519 device public key.
    pub device_pk_b64: &'a str,
    /// Derived 256-bit `K_offline` secret (encrypted before storage).
    pub offline_secret: &'a OfflineSecret,
    /// Reported protection tier.
    pub protection_tier: &'a str,
    /// Initial dead-man's-switch grace window in seconds.
    pub heartbeat_grace_sec: u64,
    /// Enrollment Unix timestamp.
    pub enrolled_at: u64,
}

/// Input parameters for recording a heartbeat row.
pub struct NewHeartbeat<'a> {
    /// Device ID.
    pub device_id: &'a str,
    /// Monotonic sequence counter.
    pub seq: u64,
    /// Device-reported wall timestamp.
    pub device_unix_ts: u64,
    /// Authoritative server receipt timestamp.
    pub received_at: u64,
    /// Monotonic uptime seconds.
    pub monotonic_uptime_sec: u64,
    /// Active policy version on device.
    pub active_policy_version: u64,
    /// Reported protection tier.
    pub protection_tier: &'a str,
    /// Serialized health flags JSON.
    pub health_flags_json: &'a str,
    /// Serialized telemetry counters JSON.
    pub counters_json: &'a str,
    /// Resulting dead-man's-switch state (`healthy | degraded | unknown | travel`).
    pub deadman_state: &'a str,
    /// Updated heartbeat grace window from active policy, if any.
    pub heartbeat_grace_sec: Option<u64>,
}

/// Whether a database belongs to the server keys it was opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyStatus {
    /// It belongs to these keys.
    Match,
    /// It belongs to other keys.
    Mismatch,
    /// It is in use, but no keys were recorded.
    Unrecorded,
    /// It is not in use, and no keys were recorded.
    Unused,
}

/// What stopped working when a database was moved to other server keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyReplacement {
    /// Alert channels that get no alerts until their settings are saved again.
    pub unusable_alert_channels: usize,
    /// Devices, not yet released, that have to be enrolled again unless they were enrolled with these keys.
    pub stranded_devices: usize,
}

/// How many events a moderator may see, whatever a list shows of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventTotals {
    /// Events of any severity.
    pub all: u64,
    /// Events at `HIGH_TAMPER` or above.
    pub severe: u64,
}

/// What the digest needs to know about a user's events.
struct EventAssessment {
    window_count: u64,
    window_severe_count: u64,
    latest_severe_at: Option<u64>,
}

/// Thread-safe `SQLite` WAL control-plane store. Clones share one connection.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    master_key: [u8; 32],
}

/// Writes that are stored together or not at all. See [`Database::in_transaction`].
pub struct WriteTransaction<'a>(Transaction<'a>);

impl WriteTransaction<'_> {
    /// Give a device another name. Returns whether it had a different one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn rename_device(&self, device_id: &str, name: &str) -> Result<bool, DbError> {
        let renamed = self.0.execute(
            "UPDATE devices SET name = ?2 WHERE id = ?1 AND name <> ?2",
            params![device_id, name],
        )?;
        Ok(renamed == 1)
    }

    /// The protection tier that a device reported last.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn protection_tier(&self, device_id: &str) -> Result<String, DbError> {
        Ok(self.0.query_row(
            "SELECT protection_tier FROM devices WHERE id = ?1",
            [device_id],
            |r| r.get(0),
        )?)
    }

    /// Record a verified heartbeat and update the device's live state, unless its sequence number does
    /// not exceed the last accepted one or the device was released. Returns whether it was recorded.
    ///
    /// It ends the hand-over of a release: a device that accepted one sends no heartbeat any more.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_heartbeat(&self, hb: &NewHeartbeat<'_>) -> Result<bool, DbError> {
        let updated = self.0.execute(
            "UPDATE devices
             SET last_heartbeat_at = ?1,
                 last_heartbeat_seq = ?2,
                 active_policy_version = ?3,
                 protection_tier = ?4,
                 deadman_state = ?5,
                 heartbeat_grace_sec = COALESCE(?6, heartbeat_grace_sec)
             WHERE id = ?7 AND last_heartbeat_seq < ?2 AND unenrolled_at IS NULL",
            params![
                to_i64(hb.received_at),
                to_i64(hb.seq),
                to_i64(hb.active_policy_version),
                hb.protection_tier,
                hb.deadman_state,
                hb.heartbeat_grace_sec.map(to_i64),
                hb.device_id,
            ],
        )?;
        if updated == 0 {
            return Ok(false);
        }
        self.record_release_handover(hb.device_id, None, hb.received_at)?;
        self.0.execute(
            "INSERT INTO heartbeats (
                device_id, seq, device_unix_ts, received_at, monotonic_uptime_sec,
                active_policy_version, protection_tier, health_flags_json, counters_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                hb.device_id,
                to_i64(hb.seq),
                to_i64(hb.device_unix_ts),
                to_i64(hb.received_at),
                to_i64(hb.monotonic_uptime_sec),
                to_i64(hb.active_policy_version),
                hb.protection_tier,
                hb.health_flags_json,
                hb.counters_json,
            ],
        )?;
        Ok(true)
    }

    /// Record an event that a device reported, where `evt.id` is the ID the device chose.
    ///
    /// The stored ID includes the device ID, so devices cannot use up each other's IDs. The caller
    /// must handle [`DeviceEventOutcome::Conflict`], or the event is lost.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn record_device_event(
        &self,
        evt: &TamperEventRecord,
    ) -> Result<DeviceEventOutcome, DbError> {
        let stored_id = device_event_id(evt);
        if let Some(outcome) = find_device_event(&self.0, &stored_id, evt)? {
            return Ok(outcome);
        }
        log_chain::append_event(&self.0, &stored_id, evt)?;
        Ok(DeviceEventOutcome::Stored)
    }

    /// Whether the device was released. A device that is not known was not.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn is_device_released(&self, device_id: &str) -> Result<bool, DbError> {
        let released = self.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE id = ?1 AND unenrolled_at IS NOT NULL)",
            params![device_id],
            |r| r.get(0),
        )?;
        Ok(released)
    }

    /// End a moderator's session with `raw_token`, or all of their sessions without one. Returns how
    /// many were ended.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_moderator_sessions(
        &self,
        moderator_id: &str,
        raw_token: Option<&str>,
    ) -> Result<usize, DbError> {
        let ended = self.0.execute(
            "DELETE FROM moderator_sessions
             WHERE moderator_id = ?1 AND (?2 IS NULL OR token_hash = ?2)",
            params![moderator_id, raw_token.map(|t| sha256_hex(t.as_bytes()))],
        )?;
        Ok(ended)
    }

    /// End a user's session with `raw_token`, or all of their sessions without one. Returns how many
    /// were ended.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn end_user_sessions(
        &self,
        user_id: &str,
        raw_token: Option<&str>,
    ) -> Result<usize, DbError> {
        let ended = self.0.execute(
            "DELETE FROM user_sessions
             WHERE user_id = ?1 AND (?2 IS NULL OR token_hash = ?2)",
            params![user_id, raw_token.map(|t| sha256_hex(t.as_bytes()))],
        )?;
        Ok(ended)
    }

    /// Record an Apple MDM `CheckOut` check-in (MDM profile removed by device/user) and revoke the
    /// enrollment secrets bound to `udid`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_mdm_checkout(&self, udid: &str, now_ts: u64) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE mdm_enrollments
             SET status = 'checked_out', last_checkin_at = ?2, checked_out_at = ?2
             WHERE udid = ?1",
            params![udid, to_i64(now_ts)],
        )?;
        self.0.execute(
            "UPDATE mdm_enrollment_secrets SET revoked_at = ?2
             WHERE udid = ?1 AND revoked_at IS NULL",
            params![udid, to_i64(now_ts)],
        )?;
        self.end_mdm_pushes(udid)
    }

    /// Mark that a `GATEWAY_WITNESS_MISSING` alert was emitted for `device_id` at `alerted_at`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn mark_gateway_witness_alerted(
        &self,
        device_id: &str,
        alerted_at: u64,
    ) -> Result<(), DbError> {
        self.0.execute(
            "UPDATE gateway_witness SET last_alerted_at = ?2 WHERE device_id = ?1",
            params![device_id, to_i64(alerted_at)],
        )?;
        Ok(())
    }

    /// See [`Database::set_device_deadman_state`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn set_device_deadman_state(
        &self,
        device_id: &str,
        state: &str,
        unenrolled_at: Option<u64>,
    ) -> Result<bool, DbError> {
        set_deadman_state(&self.0, device_id, state, unenrolled_at)
    }

    /// See [`Database::list_active_grants`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn list_active_grants(
        &self,
        device_id: &str,
        now_ts: u64,
    ) -> Result<Vec<UnlockGrantRecord>, DbError> {
        active_grants(&self.0, device_id, now_ts)
    }

    /// See [`Database::insert_tamper_event`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the ID is already in use.
    pub fn insert_tamper_event(&self, evt: &TamperEventRecord) -> Result<(), DbError> {
        log_chain::append_event(&self.0, &evt.id, evt)
    }

    /// Whether `moderator_id` holds a role for `user_id` that may act, as [`is_acting_role`] defines it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn moderator_may_act(&self, moderator_id: &str, user_id: &str) -> Result<bool, DbError> {
        let role: Option<String> = self
            .0
            .query_row(
                "SELECT role FROM moderator_assignments WHERE moderator_id = ?1 AND user_id = ?2",
                params![moderator_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(role.is_some_and(|role| is_acting_role(&role)))
    }

    /// See [`Database::insert_unlock_grant`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the grant ID is already stored, or [`DbError::Sqlite`] on
    /// failure.
    pub fn insert_unlock_grant(&self, grant: &UnlockGrantRecord) -> Result<(), DbError> {
        insert_grant(&self.0, grant)
    }

    /// Mark a pending access request as `denied` by `moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the request is not pending or does not exist.
    pub fn deny_access_request(
        &self,
        request_id: &str,
        moderator_id: &str,
        resolved_at: u64,
    ) -> Result<(), DbError> {
        resolve_request(
            &self.0,
            request_id,
            "denied",
            moderator_id,
            None,
            resolved_at,
        )
    }

    /// Store `grant` and mark a pending access request as approved with it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the request is not pending or the grant is already stored, or
    /// [`DbError::Sqlite`] on failure. The caller's transaction must then be dropped, not committed.
    pub fn approve_access_request(
        &self,
        request_id: &str,
        grant: &UnlockGrantRecord,
        resolved_at: u64,
    ) -> Result<(), DbError> {
        let is_stored: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM unlock_grants WHERE id = ?1)",
            [&grant.id],
            |r| r.get(0),
        )?;
        if is_stored {
            return Err(DbError::Conflict(format!(
                "grant {} was already submitted",
                grant.id
            )));
        }
        insert_grant(&self.0, grant)?;
        resolve_request(
            &self.0,
            request_id,
            "approved",
            &grant.moderator_id,
            Some(&grant.id),
            resolved_at,
        )
    }

    /// See [`Database::append_audit_log`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn append_audit_log(
        &self,
        actor_type: &str,
        actor_id: &str,
        action: &str,
        target_id: Option<&str>,
        details: &serde_json::Value,
        created_at: u64,
    ) -> Result<(), DbError> {
        insert_audit(
            &self.0, actor_type, actor_id, action, target_id, details, created_at,
        )
    }
}

impl Database {
    /// Open (or create) a `SQLite` WAL database at `path` and run idempotent schema migrations.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] if opening or migrating fails.
    pub fn open(path: &Path, master_key: [u8; 32]) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        Self::init_connection(conn, master_key)
    }

    /// Open an ephemeral in-memory `SQLite` database (useful for unit tests).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] if initialization fails.
    pub fn open_in_memory(master_key: [u8; 32]) -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn, master_key)
    }

    #[allow(clippy::too_many_lines)]
    fn init_connection(mut conn: Connection, master_key: [u8; 32]) -> Result<Self, DbError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = OFF;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;",
        )?;
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        // One transaction, so that a step that fails leaves the database as it was.
        let tx = conn.transaction()?;
        let found: u32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if found > SCHEMA_VERSION {
            return Err(DbError::NewerSchema {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        tx.execute_batch(gaps::SCHEMA)?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS moderators (
                id              TEXT PRIMARY KEY,
                email           TEXT UNIQUE NOT NULL,
                display_name    TEXT NOT NULL,
                password_hash   TEXT NOT NULL,
                signing_pk_b64  TEXT NOT NULL,
                signing_key_id  TEXT UNIQUE NOT NULL,
                created_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS moderator_sessions (
                token_hash      TEXT PRIMARY KEY,
                moderator_id    TEXT NOT NULL REFERENCES moderators(id),
                created_at      INTEGER NOT NULL,
                expires_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id              TEXT PRIMARY KEY,
                display_name    TEXT NOT NULL,
                email           TEXT UNIQUE,
                status          TEXT NOT NULL DEFAULT 'active',
                created_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_login_codes (
                code_hash       TEXT PRIMARY KEY,
                user_id         TEXT NOT NULL REFERENCES users(id),
                moderator_id    TEXT NOT NULL REFERENCES moderators(id),
                created_at      INTEGER NOT NULL,
                expires_at      INTEGER NOT NULL,
                consumed_at     INTEGER
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                token_hash      TEXT PRIMARY KEY,
                user_id         TEXT NOT NULL REFERENCES users(id),
                created_at      INTEGER NOT NULL,
                expires_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS moderator_assignments (
                moderator_id    TEXT NOT NULL REFERENCES moderators(id),
                user_id         TEXT NOT NULL REFERENCES users(id),
                role            TEXT NOT NULL DEFAULT 'primary',
                created_at      INTEGER NOT NULL,
                PRIMARY KEY (moderator_id, user_id)
            );

            CREATE TABLE IF NOT EXISTS enrollment_tokens (
                token_hash      TEXT PRIMARY KEY,
                user_id         TEXT NOT NULL REFERENCES users(id),
                moderator_id    TEXT NOT NULL REFERENCES moderators(id),
                expected_tier   TEXT NOT NULL,
                expires_at      INTEGER NOT NULL,
                consumed_at     INTEGER
            );

            CREATE TABLE IF NOT EXISTS devices (
                id                      TEXT PRIMARY KEY,
                user_id                 TEXT NOT NULL REFERENCES users(id),
                name                    TEXT NOT NULL,
                platform                TEXT NOT NULL,
                device_pk_b64           TEXT NOT NULL,
                offline_secret_enc      BLOB NOT NULL,
                protection_tier         TEXT NOT NULL,
                last_heartbeat_at       INTEGER,
                last_heartbeat_seq      INTEGER NOT NULL DEFAULT 0,
                heartbeat_grace_sec     INTEGER NOT NULL DEFAULT 14400,
                deadman_state           TEXT NOT NULL DEFAULT 'unknown',
                active_policy_version   INTEGER NOT NULL DEFAULT 0,
                enrolled_at             INTEGER NOT NULL,
                unenrolled_at           INTEGER
            );

            CREATE TABLE IF NOT EXISTS device_moderator_pins (
                device_id        TEXT PRIMARY KEY REFERENCES devices(id),
                moderator_id     TEXT NOT NULL REFERENCES moderators(id),
                moderator_key_id TEXT NOT NULL,
                pinned_at        INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policies (
                id               TEXT PRIMARY KEY,
                user_id          TEXT NOT NULL REFERENCES users(id),
                device_id        TEXT REFERENCES devices(id),
                version          INTEGER NOT NULL,
                payload_jcs      TEXT NOT NULL,
                payload_sha256   TEXT NOT NULL,
                moderator_key_id TEXT NOT NULL,
                signature_b64    TEXT NOT NULL,
                created_at       INTEGER NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_policies_unique_version
                ON policies (user_id, COALESCE(device_id, ''), version);

            CREATE TABLE IF NOT EXISTS unlock_grants (
                id               TEXT PRIMARY KEY,
                device_id        TEXT NOT NULL REFERENCES devices(id),
                moderator_id     TEXT NOT NULL REFERENCES moderators(id),
                scope_json       TEXT NOT NULL,
                reason           TEXT NOT NULL,
                not_before       INTEGER NOT NULL,
                expires_at       INTEGER NOT NULL,
                payload_jcs      TEXT NOT NULL,
                moderator_key_id TEXT NOT NULL,
                signature_b64    TEXT NOT NULL,
                revoked_at       INTEGER,
                created_at       INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS access_requests (
                id              TEXT PRIMARY KEY,
                device_id       TEXT NOT NULL REFERENCES devices(id),
                user_id         TEXT NOT NULL REFERENCES users(id),
                requested_scope TEXT NOT NULL,
                requested_ttl_s INTEGER NOT NULL,
                user_reason     TEXT NOT NULL,
                status          TEXT NOT NULL DEFAULT 'pending',
                resolved_by     TEXT REFERENCES moderators(id),
                grant_id        TEXT REFERENCES unlock_grants(id),
                created_at      INTEGER NOT NULL,
                resolved_at     INTEGER
            );

            CREATE TRIGGER IF NOT EXISTS access_requests_resolved_once
            BEFORE UPDATE ON access_requests
            WHEN OLD.status <> 'pending'
            BEGIN SELECT RAISE(ABORT, 'access request is already resolved'); END;

            CREATE TABLE IF NOT EXISTS heartbeats (
                id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id             TEXT NOT NULL REFERENCES devices(id),
                seq                   INTEGER NOT NULL,
                device_unix_ts        INTEGER NOT NULL,
                received_at           INTEGER NOT NULL,
                monotonic_uptime_sec  INTEGER NOT NULL,
                active_policy_version INTEGER NOT NULL,
                protection_tier       TEXT NOT NULL,
                health_flags_json     TEXT NOT NULL,
                counters_json         TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_heartbeats_device_seq ON heartbeats (device_id, seq);

            CREATE TABLE IF NOT EXISTS tamper_events (
                id              TEXT PRIMARY KEY,
                device_id       TEXT NOT NULL REFERENCES devices(id),
                seq             INTEGER NOT NULL,
                event_ts        INTEGER NOT NULL,
                received_at     INTEGER NOT NULL,
                severity        TEXT NOT NULL,
                kind            TEXT NOT NULL,
                metadata_json   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alert_channels (
                id              TEXT PRIMARY KEY,
                moderator_id    TEXT NOT NULL REFERENCES moderators(id),
                kind            TEXT NOT NULL,
                config_enc      BLOB NOT NULL,
                min_severity    TEXT NOT NULL DEFAULT 'WARN',
                enabled         INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_type      TEXT NOT NULL,
                actor_id        TEXT NOT NULL,
                action          TEXT NOT NULL,
                target_id       TEXT,
                details_json    TEXT NOT NULL,
                created_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mdm_enrollments (
                udid              TEXT PRIMARY KEY,
                device_id         TEXT REFERENCES devices(id),
                topic             TEXT NOT NULL,
                push_magic        TEXT,
                push_token_b64    TEXT,
                unlock_token_b64  TEXT,
                status            TEXT NOT NULL DEFAULT 'authenticated',
                enrolled_at       INTEGER NOT NULL,
                last_checkin_at   INTEGER NOT NULL,
                checked_out_at    INTEGER
            );

            CREATE TABLE IF NOT EXISTS mdm_enrollment_secrets (
                secret_hash   TEXT PRIMARY KEY,
                device_id     TEXT NOT NULL REFERENCES devices(id),
                moderator_id  TEXT NOT NULL REFERENCES moderators(id),
                udid          TEXT,
                created_at    INTEGER NOT NULL,
                bound_at      INTEGER,
                revoked_at    INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_mdm_enrollment_secrets_device
                ON mdm_enrollment_secrets (device_id);

            CREATE TABLE IF NOT EXISTS mdm_signing_certificates (
                secret_hash         TEXT PRIMARY KEY REFERENCES mdm_enrollment_secrets(secret_hash),
                certificate_sha256  TEXT NOT NULL,
                pinned_at           INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mdm_commands (
                command_uuid      TEXT PRIMARY KEY,
                udid              TEXT NOT NULL REFERENCES mdm_enrollments(udid),
                request_type      TEXT NOT NULL,
                payload_plist     TEXT NOT NULL,
                status            TEXT NOT NULL DEFAULT 'pending',
                response_plist    TEXT,
                queued_by         TEXT REFERENCES moderators(id),
                created_at        INTEGER NOT NULL,
                sent_at           INTEGER,
                completed_at      INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_mdm_commands_udid_status
                ON mdm_commands (udid, status, created_at);

            CREATE TABLE IF NOT EXISTS gateway_witness (
                device_id          TEXT PRIMARY KEY REFERENCES devices(id),
                home_enrolled      INTEGER NOT NULL DEFAULT 1,
                grace_sec          INTEGER NOT NULL DEFAULT 3600,
                last_dns_query_at  INTEGER,
                last_alerted_at    INTEGER
            );

            CREATE TABLE IF NOT EXISTS quorum_requests (
                id                  TEXT PRIMARY KEY,
                device_id           TEXT NOT NULL REFERENCES devices(id),
                user_id             TEXT NOT NULL REFERENCES users(id),
                action              TEXT NOT NULL DEFAULT 'unenroll',
                reason              TEXT NOT NULL,
                requested_by        TEXT NOT NULL REFERENCES moderators(id),
                required_approvals  INTEGER NOT NULL DEFAULT 2,
                status              TEXT NOT NULL DEFAULT 'pending',
                grant_id            TEXT REFERENCES unlock_grants(id),
                created_at          INTEGER NOT NULL,
                expires_at          INTEGER NOT NULL,
                resolved_at         INTEGER
            );

            CREATE TABLE IF NOT EXISTS quorum_approvals (
                quorum_id           TEXT NOT NULL REFERENCES quorum_requests(id),
                moderator_id        TEXT NOT NULL REFERENCES moderators(id),
                moderator_key_id    TEXT NOT NULL,
                grant_payload_jcs   TEXT,
                signature_b64       TEXT,
                approved_at         INTEGER NOT NULL,
                PRIMARY KEY (quorum_id, moderator_id)
            );

            -- A request is answered once, and takes approvals only while it is pending.
            CREATE TRIGGER IF NOT EXISTS quorum_approvals_only_while_pending
            BEFORE INSERT ON quorum_approvals
            WHEN (SELECT status FROM quorum_requests WHERE id = NEW.quorum_id) IS NOT 'pending'
            BEGIN SELECT RAISE(ABORT, 'quorum request is not pending'); END;

            CREATE TRIGGER IF NOT EXISTS quorum_requests_resolved_once
            BEFORE UPDATE ON quorum_requests
            WHEN OLD.status <> 'pending'
            BEGIN SELECT RAISE(ABORT, 'quorum request is already resolved'); END;

            CREATE TABLE IF NOT EXISTS check_ins (
                id          TEXT PRIMARY KEY,
                user_id     TEXT NOT NULL REFERENCES users(id),
                author_role TEXT NOT NULL CHECK (author_role IN ('user', 'moderator')),
                author_id   TEXT NOT NULL,
                mood        TEXT NOT NULL CHECK (mood IN ('strong', 'tempted', 'struggled', 'note')),
                note        TEXT NOT NULL,
                created_at  INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_check_ins_user_created
                ON check_ins(user_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS server_key_identity (
                id                INTEGER PRIMARY KEY CHECK (id = 1),
                master_key_check  TEXT NOT NULL,
                signing_pk_b64    TEXT NOT NULL,
                recorded_at       INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_release_holders (
                device_id    TEXT PRIMARY KEY REFERENCES devices(id),
                holders_json TEXT NOT NULL,
                reported_at  INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_release_handovers (
                device_id      TEXT PRIMARY KEY REFERENCES devices(id),
                release_id     TEXT NOT NULL,
                handed_over_at INTEGER NOT NULL
            );

            -- Earlier versions let a heartbeat change the state of a released device.
            UPDATE devices SET deadman_state = 'unenrolled'
             WHERE unenrolled_at IS NOT NULL AND deadman_state <> 'unenrolled';

            -- Earlier versions called a device healthy before its first heartbeat.
            UPDATE devices SET deadman_state = 'unknown'
             WHERE last_heartbeat_at IS NULL AND deadman_state = 'healthy';
            ",
        )?;
        tx.execute_batch(usage::SCHEMA)?;
        tx.execute_batch(trends::SCHEMA)?;
        tx.execute_batch(cross_check::SCHEMA)?;
        tx.execute_batch(journal::SCHEMA)?;
        tx.execute_batch(held_passcodes::SCHEMA)?;
        tx.execute_batch(key_checks::SCHEMA)?;
        tx.execute_batch(operators::SCHEMA)?;
        tx.execute_batch(category_lists::SCHEMA)?;
        tx.execute_batch(fetched_lists::SCHEMA)?;
        tx.execute_batch(closed_setups::SCHEMA)?;
        tx.execute_batch(gateway_profiles::SCHEMA)?;
        tx.execute_batch(mdm_pushes::SCHEMA)?;
        tx.execute_batch(set_up_again::SCHEMA)?;
        tx.execute_batch(record_views::SCHEMA)?;
        tx.execute_batch(block_suggestions::SCHEMA)?;
        tx.execute_batch(grant_pickups::SCHEMA)?;
        tx.execute_batch(check_in_asks::SCHEMA)?;
        tx.execute_batch(grant_uses::SCHEMA)?;
        tx.execute_batch(alert_groups::SCHEMA)?;
        tx.execute_batch(alert_retries::SCHEMA)?;
        tx.execute_batch(backup_watch::SCHEMA)?;
        tx.execute_batch(weekly_reviews::SCHEMA)?;
        tx.execute_batch(unlisted_sites::SCHEMA)?;
        tx.execute_batch(end_dates::SCHEMA)?;
        tx.execute_batch(moderator_password::SCHEMA)?;
        tx.execute_batch(solo_exits::SCHEMA)?;
        tx.execute_batch(log_chain::SCHEMA)?;
        tx.execute_batch(record_deletion::SCHEMA)?;
        tx.execute_batch(deletion_notices::SCHEMA)?;
        tx.execute_batch(ally_deletion::SCHEMA)?;
        backfill_device_pins(&tx)?;
        for step in &UPGRADES[found as usize..] {
            step(&tx)?;
        }
        log_chain::check(&tx)?;
        // The version is a constant of this build, so formatting it into the statement is safe.
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        tx.commit()?;
        // Off until here, because an upgrade step may replace a table that others refer to. The setting
        // cannot change inside a transaction.
        conn.pragma_update(None, "foreign_keys", true)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key,
        })
    }

    /// Run `work` in one transaction, and commit only if it succeeds.
    ///
    /// `work` must use the transaction it is given. Calling a method of this [`Database`] would wait
    /// for the connection forever.
    ///
    /// # Errors
    ///
    /// Returns the error of `work`, or [`DbError::Sqlite`] if the transaction fails. Nothing is stored
    /// in either case.
    #[allow(clippy::missing_panics_doc)]
    pub fn in_transaction<T, E: From<DbError>>(
        &self,
        work: impl FnOnce(&WriteTransaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = WriteTransaction(conn.transaction().map_err(DbError::from)?);
        let done = work(&tx)?;
        tx.0.commit().map_err(DbError::from)?;
        Ok(done)
    }

    /// Compare the master key and `signing_pk_b64` with the keys this database belongs to.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn server_key_status(&self, signing_pk_b64: &str) -> Result<ServerKeyStatus, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let recorded = conn
            .query_row(
                "SELECT master_key_check, signing_pk_b64 FROM server_key_identity WHERE id = 1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((check, pk)) = recorded {
            let matches = check == master_key_check(&self.master_key) && pk == signing_pk_b64;
            return Ok(if matches {
                ServerKeyStatus::Match
            } else {
                ServerKeyStatus::Mismatch
            });
        }
        let in_use: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM moderators)
                 OR EXISTS (SELECT 1 FROM users)
                 OR EXISTS (SELECT 1 FROM devices)",
            [],
            |r| r.get(0),
        )?;
        Ok(if in_use {
            ServerKeyStatus::Unrecorded
        } else {
            ServerKeyStatus::Unused
        })
    }

    /// Record that this database belongs to its master key and `signing_pk_b64`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] if keys are already recorded, or on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn record_server_keys(&self, signing_pk_b64: &str, now: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO server_key_identity (id, master_key_check, signing_pk_b64, recorded_at)
             VALUES (1, ?1, ?2, ?3)",
            params![
                master_key_check(&self.master_key),
                signing_pk_b64,
                to_i64(now)
            ],
        )?;
        Ok(())
    }

    /// Move this database to its master key and `signing_pk_b64`, and write to the audit log what
    /// stops working. Nothing is deleted: a channel that cannot be decrypted is listed as unusable,
    /// and the dead-man's switch stays armed for every device.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure, in which case nothing has changed.
    #[allow(clippy::missing_panics_doc)]
    pub fn replace_server_keys(
        &self,
        signing_pk_b64: &str,
        now: u64,
    ) -> Result<KeyReplacement, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO server_key_identity (id, master_key_check, signing_pk_b64, recorded_at)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
               master_key_check = excluded.master_key_check,
               signing_pk_b64 = excluded.signing_pk_b64,
               recorded_at = excluded.recorded_at",
            params![
                master_key_check(&self.master_key),
                signing_pk_b64,
                to_i64(now)
            ],
        )?;
        let mut done = KeyReplacement {
            unusable_alert_channels: 0,
            stranded_devices: 0,
        };
        // The entry has IDs of channels and devices, so each organization gets one with its own.
        for organization_id in organizations::list(&tx)? {
            let channels = undecryptable_alert_channels(&tx, &self.master_key, &organization_id)?;
            let devices = tx
                .prepare(
                    "SELECT id FROM devices WHERE unenrolled_at IS NULL AND organization_id = ?1",
                )?
                .query_map([&organization_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            done.unusable_alert_channels += channels.len();
            done.stranded_devices += devices.len();
            let details_json = serde_json::to_string(&serde_json::json!({
                "signing_pk_b64": signing_pk_b64,
                "unusable_alert_channel_ids": channels,
                "stranded_device_ids": devices,
            }))?;
            log_chain::append_audit(
                &tx,
                &NewAuditEntry {
                    organization_id: Some(&organization_id),
                    actor_type: "operator",
                    actor_id: "vigil-server",
                    action: "SERVER_KEYS_REPLACED",
                    target_id: None,
                    details_json: &details_json,
                    created_at: to_i64(now),
                },
            )?;
        }
        tx.commit()?;
        Ok(done)
    }

    /// Count registered moderators. An account that was deleted does not count.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn count_moderators(&self) -> Result<u64, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM moderators
              WHERE id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)",
            [],
            |r| r.get(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// How many devices are in each dead-man's-switch state, sorted by state. States without a device
    /// are left out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn count_devices_by_deadman_state(&self) -> Result<Vec<(String, u64)>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT CASE WHEN d.unenrolled_at IS NULL AND c.device_id IS NOT NULL
                         THEN 'setup_closed' ELSE d.deadman_state END AS state, COUNT(*)
             FROM devices d
             LEFT JOIN closed_setups c ON c.device_id = d.id AND c.reopened_at IS NULL
             GROUP BY state ORDER BY state",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            ))
        })?;
        rows.collect::<Result<_, _>>().map_err(DbError::from)
    }

    /// Insert a new moderator account in the [default organization](DEFAULT_ORGANIZATION). See
    /// [`Self::create_moderator_in`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on duplicate email/key ID or `SQLite` error.
    #[allow(clippy::missing_panics_doc, clippy::too_many_arguments)]
    pub fn create_moderator(
        &self,
        id: &str,
        email: &str,
        display_name: &str,
        password: &str,
        signing_pk_b64: &str,
        signing_key_id: &str,
        created_at: u64,
    ) -> Result<ModeratorRecord, DbError> {
        self.create_moderator_in(
            DEFAULT_ORGANIZATION,
            id,
            email,
            display_name,
            password,
            signing_pk_b64,
            signing_key_id,
            created_at,
        )
    }

    /// Insert a new moderator account in `organization_id`, with an Argon2id password hash.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on duplicate email/key ID, which are unique on the server and not only in the
    /// organization, or `SQLite` error.
    #[allow(clippy::too_many_arguments)]
    pub fn create_moderator_in(
        &self,
        organization_id: &str,
        id: &str,
        email: &str,
        display_name: &str,
        password: &str,
        signing_pk_b64: &str,
        signing_key_id: &str,
        created_at: u64,
    ) -> Result<ModeratorRecord, DbError> {
        self.insert_moderator(
            organization_id,
            id,
            email,
            display_name,
            password,
            signing_pk_b64,
            signing_key_id,
            created_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_moderator(
        &self,
        organization_id: &str,
        id: &str,
        email: &str,
        display_name: &str,
        password: &str,
        signing_pk_b64: &str,
        signing_key_id: &str,
        created_at: u64,
    ) -> Result<ModeratorRecord, DbError> {
        let moderator = ModeratorRecord {
            id: id.to_owned(),
            email: email.trim().to_ascii_lowercase(),
            display_name: display_name.to_owned(),
            password_hash: hash_password(password)?,
            signing_pk_b64: signing_pk_b64.to_owned(),
            signing_key_id: signing_key_id.to_owned(),
            created_at,
            organization_id: organization_id.to_owned(),
        };
        let conn = self.conn.lock().expect("db lock");
        insert_moderator(&conn, &moderator)?;
        Ok(moderator)
    }

    /// Fetch a moderator by email. An account that was deleted is not found.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_moderator_by_email(&self, email: &str) -> Result<Option<ModeratorRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, email, display_name, password_hash, signing_pk_b64, signing_key_id, created_at,
                    organization_id
             FROM moderators
             WHERE email = ?1 AND id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)",
            params![email.trim().to_ascii_lowercase()],
            map_moderator,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Fetch a moderator by ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_moderator_by_id(&self, id: &str) -> Result<Option<ModeratorRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, email, display_name, password_hash, signing_pk_b64, signing_key_id, created_at,
                    organization_id
             FROM moderators WHERE id = ?1",
            params![id],
            map_moderator,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Store a moderator session token hash.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_moderator_session(
        &self,
        raw_token: &str,
        moderator_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        moderator_accounts::insert_session(&conn, raw_token, moderator_id, created_at, expires_at)
    }

    /// Validate a moderator session token at `now_ts`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn authenticate_session(
        &self,
        raw_token: &str,
        now_ts: u64,
    ) -> Result<Option<ModeratorRecord>, DbError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT m.id, m.email, m.display_name, m.password_hash, m.signing_pk_b64, m.signing_key_id, m.created_at,
                    m.organization_id
             FROM moderator_sessions s
             JOIN moderators m ON m.id = s.moderator_id
             WHERE s.token_hash = ?1 AND s.expires_at >= ?2",
            params![token_hash, to_i64(now_ts)],
            map_moderator,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Create a protected user record in the [default organization](DEFAULT_ORGANIZATION), without a moderator.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the email address is in use, or [`DbError::Sqlite`] on
    /// failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_user(
        &self,
        id: &str,
        display_name: &str,
        email: Option<&str>,
        created_at: u64,
    ) -> Result<UserRecord, DbError> {
        let conn = self.conn.lock().expect("db lock");
        insert_user(
            &conn,
            DEFAULT_ORGANIZATION,
            id,
            display_name,
            email,
            created_at,
        )
    }

    /// Create a protected user together with their primary moderator, or neither. The user joins the
    /// moderator's organization.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the email address is in use, or [`DbError::Sqlite`] on
    /// failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_user_with_primary(
        &self,
        id: &str,
        display_name: &str,
        email: Option<&str>,
        moderator_id: &str,
        created_at: u64,
    ) -> Result<UserRecord, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let organization_id: String = tx.query_row(
            "SELECT organization_id FROM moderators WHERE id = ?1",
            [moderator_id],
            |r| r.get(0),
        )?;
        let user = insert_user(&tx, &organization_id, id, display_name, email, created_at)?;
        upsert_assignment(&tx, moderator_id, id, "primary", created_at)?;
        tx.commit()?;
        Ok(user)
    }

    /// Fetch a protected user by ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_user(&self, user_id: &str) -> Result<Option<UserRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, display_name, email, status, created_at FROM users WHERE id = ?1",
            params![user_id],
            |r| {
                Ok(UserRecord {
                    id: r.get(0)?,
                    display_name: r.get(1)?,
                    email: r.get(2)?,
                    status: r.get(3)?,
                    created_at: from_i64(r.get(4)?),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Store a hashed single-use portal sign-in code for a protected user.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::IssuerMayNotAct`] unless the moderator has an acting role for the user, or
    /// [`DbError::Sqlite`] on failure.
    pub fn create_user_login_code(
        &self,
        raw_code: &str,
        user_id: &str,
        moderator_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            tx.insert_user_login_code(raw_code, user_id, moderator_id, created_at, expires_at)
        })
    }

    /// Store a hashed protected-user session token, without saying whose sign-in code opened it.
    /// [`WriteTransaction::redeem_user_login_code`] does say.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_user_session(
        &self,
        raw_token: &str,
        user_id: &str,
        created_at: u64,
        expires_at: u64,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO user_sessions (token_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                sha256_hex(raw_token.as_bytes()),
                user_id,
                to_i64(created_at),
                to_i64(expires_at)
            ],
        )?;
        Ok(())
    }

    /// Resolve an unexpired protected-user session token to its user ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn authenticate_user_session(
        &self,
        raw_token: &str,
        now_ts: u64,
    ) -> Result<Option<String>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT user_id FROM user_sessions WHERE token_hash = ?1 AND expires_at >= ?2",
            params![sha256_hex(raw_token.as_bytes()), to_i64(now_ts)],
            |r| r.get(0),
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List all protected users.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_users(&self) -> Result<Vec<UserRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, display_name, email, status, created_at FROM users ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(UserRecord {
                id: r.get(0)?,
                display_name: r.get(1)?,
                email: r.get(2)?,
                status: r.get(3)?,
                created_at: from_i64(r.get(4)?),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Assign a moderator to a protected user (`moderator_assignments`) without checking who asks
    /// or who is left. A change requested by a moderator goes through [`Self::change_assignment`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn assign_moderator(
        &self,
        moderator_id: &str,
        user_id: &str,
        role: &str,
        created_at: u64,
    ) -> Result<ModeratorAssignment, DbError> {
        let conn = self.conn.lock().expect("db lock");
        upsert_assignment(&conn, moderator_id, user_id, role, created_at)
    }

    /// Give `moderator_id` a role for `user_id` at the request of `caller_id`, who must already
    /// hold an acting role. The rules are checked in the transaction that makes the change, so
    /// concurrent requests cannot break them together.
    ///
    /// A role that may not act also ends the user's sessions that codes from `moderator_id` opened, and
    /// cancels their unused codes. A role other than primary ends their invitations for the user.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::AssignmentRefused`] if a rule forbids the change, [`DbError::NotFound`] if
    /// there is no such moderator in the user's organization, or [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn change_assignment(
        &self,
        caller_id: &str,
        moderator_id: &str,
        user_id: &str,
        role: &str,
        now: u64,
    ) -> Result<ModeratorAssignment, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let current = list_assignments(&tx, user_id)?;
        let signed_off = moderator_accounts::signed_off(&tx)?;
        check_assignment_change(&current, &signed_off, caller_id, moderator_id, role)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM moderators m JOIN users u ON u.organization_id = m.organization_id
                 WHERE m.id = ?1 AND u.id = ?2
                   AND m.id NOT IN (SELECT moderator_id FROM deleted_ally_accounts)
             )",
            [moderator_id, user_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(DbError::NotFound(
                "no moderator has the ID in moderator_id".to_owned(),
            ));
        }
        if ally_approvals::is_unapproved_for(&tx, moderator_id, user_id)?
            && !current
                .iter()
                .any(|a| a.moderator_id == caller_id && a.role == "primary")
        {
            return Err(AssignmentRefusal::ApproveAlly.into());
        }
        let was_waiting = ally_approvals::settle(&tx, moderator_id, user_id)?;
        if was_waiting {
            ally_approvals::log_approval(&tx, caller_id, moderator_id, user_id, now)?;
        }
        let assignment = upsert_assignment(&tx, moderator_id, user_id, role, now)?;
        // Whoever waited until now never could make a code.
        if !is_acting_role(role)
            && !was_waiting
            && current.iter().any(|a| a.moderator_id == moderator_id)
        {
            user_sign_in::end_access_from_codes(&tx, caller_id, moderator_id, user_id, now)?;
        }
        if role != "primary" {
            moderator_invitations::end_invitations_for(&tx, caller_id, moderator_id, user_id, now)?;
        }
        tx.commit()?;
        Ok(assignment)
    }

    /// Give a primary moderator to a user whom no moderator may act for.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if the user or moderator does not exist,
    /// [`DbError::Conflict`] if a moderator may already act for the user or the two belong to different
    /// organizations, or
    /// [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn assign_missing_primary(
        &self,
        moderator_id: &str,
        user_id: &str,
        now: u64,
    ) -> Result<ModeratorAssignment, DbError> {
        if self.get_user(user_id)?.is_none() {
            return Err(DbError::NotFound(format!("user {user_id}")));
        }
        let Some(moderator) = self.get_moderator_by_id(moderator_id)? else {
            return Err(DbError::NotFound(format!("moderator {moderator_id}")));
        };
        if !self.is_user_in_organization(&moderator.organization_id, user_id)? {
            return Err(DbError::Conflict(format!(
                "moderator {moderator_id} and user {user_id} belong to different organizations"
            )));
        }
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        if ally_deletion::is_closed(&tx, moderator_id)? {
            return Err(DbError::NotFound(format!("moderator {moderator_id}")));
        }
        if list_assignments(&tx, user_id)?
            .iter()
            .any(|a| is_acting_role(&a.role))
        {
            return Err(DbError::Conflict(format!(
                "user {user_id} already has a moderator who may act for them"
            )));
        }
        ally_approvals::settle(&tx, moderator_id, user_id)?;
        let assignment = upsert_assignment(&tx, moderator_id, user_id, "primary", now)?;
        tx.commit()?;
        Ok(assignment)
    }

    /// Check whether `moderator_id` is assigned to `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn is_moderator_assigned(
        &self,
        moderator_id: &str,
        user_id: &str,
    ) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM moderator_assignments WHERE moderator_id = ?1 AND user_id = ?2",
                params![moderator_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Fetch the [`ModeratorAssignment`] for `(moderator_id, user_id)`, if assigned.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_moderator_assignment(
        &self,
        moderator_id: &str,
        user_id: &str,
    ) -> Result<Option<ModeratorAssignment>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT moderator_id, user_id, role, created_at
             FROM moderator_assignments
             WHERE moderator_id = ?1 AND user_id = ?2",
            params![moderator_id, user_id],
            |r| {
                Ok(ModeratorAssignment {
                    moderator_id: r.get(0)?,
                    user_id: r.get(1)?,
                    role: r.get(2)?,
                    created_at: from_i64(r.get(3)?),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List all moderators assigned to `user_id` (`primary`, `backup`, `quorum_cosigner`, `viewer`).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_assigned_moderators(
        &self,
        user_id: &str,
    ) -> Result<Vec<ModeratorAssignment>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        list_assignments(&conn, user_id)
    }

    /// Store a single-use enrollment token (storing only its SHA-256 hash).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn create_enrollment_token(
        &self,
        raw_token: &str,
        user_id: &str,
        moderator_id: &str,
        expected_tier: &str,
        expires_at: u64,
    ) -> Result<EnrollmentTokenRecord, DbError> {
        self.in_transaction(|tx| {
            tx.insert_enrollment_token(raw_token, user_id, moderator_id, expected_tier, expires_at)
        })
    }

    /// Read an enrollment token that could be used at `now_ts`, without using it up.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::consume_enrollment_token`].
    #[allow(clippy::missing_panics_doc)]
    pub fn usable_enrollment_token(
        &self,
        raw_token: &str,
        now_ts: u64,
    ) -> Result<EnrollmentTokenRecord, DbError> {
        read_usable_token(&self.conn.lock().expect("db lock"), raw_token, now_ts)
    }

    /// Atomically validate and consume a single-use enrollment token at `now_ts`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if the token does not exist, or [`DbError::Conflict`] if it is
    /// already consumed or expired, or if the moderator who created it no longer has an acting role
    /// for the user.
    #[allow(clippy::missing_panics_doc)]
    pub fn consume_enrollment_token(
        &self,
        raw_token: &str,
        now_ts: u64,
    ) -> Result<EnrollmentTokenRecord, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut rec = read_usable_token(&conn, raw_token, now_ts)?;
        let updated = conn.execute(
            "UPDATE enrollment_tokens SET consumed_at = ?1 WHERE token_hash = ?2 AND consumed_at IS NULL",
            params![to_i64(now_ts), rec.token_hash],
        )?;
        if updated != 1 {
            return Err(DbError::Conflict(TOKEN_USED.to_owned()));
        }
        rec.consumed_at = Some(now_ts);
        Ok(rec)
    }

    /// Persist a newly enrolled device, encrypting `K_offline` under the server master key.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_device(&self, dev: &NewDevice<'_>) -> Result<DeviceRecord, DbError> {
        let offline_secret_enc = encrypt_secret(&self.master_key, dev.offline_secret.as_bytes());
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO devices (
                id, user_id, name, platform, device_pk_b64, offline_secret_enc,
                protection_tier, last_heartbeat_at, last_heartbeat_seq,
                heartbeat_grace_sec, deadman_state, active_policy_version,
                enrolled_at, unenrolled_at, organization_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0, ?8, 'unknown', 0, ?9, NULL,
                       (SELECT organization_id FROM users WHERE id = ?2))",
            params![
                dev.id,
                dev.user_id,
                dev.name,
                dev.platform,
                dev.device_pk_b64,
                offline_secret_enc,
                dev.protection_tier,
                to_i64(dev.heartbeat_grace_sec),
                to_i64(dev.enrolled_at),
            ],
        )?;
        tx.execute(
            "INSERT INTO heartbeat_deletions (device_id, deleted_before) VALUES (?1, NULL)",
            params![dev.id],
        )?;
        tx.commit()?;

        Ok(DeviceRecord {
            id: dev.id.to_owned(),
            user_id: dev.user_id.to_owned(),
            name: dev.name.to_owned(),
            platform: dev.platform.to_owned(),
            device_pk_b64: dev.device_pk_b64.to_owned(),
            offline_secret_enc,
            protection_tier: dev.protection_tier.to_owned(),
            last_heartbeat_at: None,
            last_heartbeat_seq: 0,
            heartbeat_grace_sec: dev.heartbeat_grace_sec,
            deadman_state: "unknown".to_owned(),
            active_policy_version: 0,
            enrolled_at: dev.enrolled_at,
            unenrolled_at: None,
            setup_unfinished: true,
            setup_closable: true,
            setup_closed: None,
            set_up_again: None,
            heartbeats_deleted: Some(DeletedHeartbeats { before: None }),
            left_alone: None,
        })
    }

    /// Record which moderator's key `device_id` was given to pin at enrollment.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the device already has a pin.
    #[allow(clippy::missing_panics_doc)]
    pub fn record_device_pin(
        &self,
        device_id: &str,
        moderator: &ModeratorRecord,
        pinned_at: u64,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO device_moderator_pins (device_id, moderator_id, moderator_key_id, pinned_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                device_id,
                moderator.id,
                moderator.signing_key_id,
                to_i64(pinned_at)
            ],
        )?;
        Ok(())
    }

    /// Fetch the moderator key `device_id` pinned, or `None` if the server has no record of it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_device_pin(&self, device_id: &str) -> Result<Option<DevicePinRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT moderator_id, moderator_key_id FROM device_moderator_pins WHERE device_id = ?1",
            params![device_id],
            |r| {
                Ok(DevicePinRecord {
                    moderator_id: r.get(0)?,
                    moderator_key_id: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Decrypt a device's stored `K_offline` secret.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::SecretDecryptionFailed`] if MAC verification or length fails.
    pub fn decrypt_device_offline_secret(
        &self,
        device: &DeviceRecord,
    ) -> Result<OfflineSecret, DbError> {
        let plain = decrypt_secret(&self.master_key, &device.offline_secret_enc)?;
        let bytes: [u8; 32] = plain
            .try_into()
            .map_err(|_| DbError::SecretDecryptionFailed)?;
        Ok(OfflineSecret::from_bytes(bytes))
    }

    /// Fetch a device by ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, DbError> {
        let setup = setup_columns();
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            &format!(
                "SELECT id, user_id, name, platform, device_pk_b64, offline_secret_enc,
                    protection_tier, last_heartbeat_at, last_heartbeat_seq,
                    heartbeat_grace_sec, deadman_state, active_policy_version,
                    enrolled_at, unenrolled_at,
                    {setup}
             FROM devices d WHERE id = ?1"
            ),
            params![device_id],
            map_device,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List devices assigned to `moderator_id` (or all devices if `moderator_id` is `None`).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_devices(&self, moderator_id: Option<&str>) -> Result<Vec<DeviceRecord>, DbError> {
        let setup = setup_columns();
        let conn = self.conn.lock().expect("db lock");
        if let Some(mod_id) = moderator_id {
            let mut stmt = conn.prepare(&format!(
                "SELECT d.id, d.user_id, d.name, d.platform, d.device_pk_b64, d.offline_secret_enc,
                        d.protection_tier, d.last_heartbeat_at, d.last_heartbeat_seq,
                        d.heartbeat_grace_sec, d.deadman_state, d.active_policy_version,
                        d.enrolled_at, d.unenrolled_at,
                        {setup}
                 FROM devices d
                 JOIN moderator_assignments ma ON ma.user_id = d.user_id
                 WHERE ma.moderator_id = ?1
                 ORDER BY d.enrolled_at DESC"
            ))?;
            let rows = stmt.query_map(params![mod_id], map_device)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        } else {
            let mut stmt = conn.prepare(&format!(
                "SELECT id, user_id, name, platform, device_pk_b64, offline_secret_enc,
                        protection_tier, last_heartbeat_at, last_heartbeat_seq,
                        heartbeat_grace_sec, deadman_state, active_policy_version,
                        enrolled_at, unenrolled_at,
                        {setup}
                 FROM devices d
                 ORDER BY enrolled_at DESC"
            ))?;
            let rows = stmt.query_map([], map_device)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        }
    }

    /// List all devices belonging to `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_devices_for_user(&self, user_id: &str) -> Result<Vec<DeviceRecord>, DbError> {
        let setup = setup_columns();
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(&format!(
            "SELECT id, user_id, name, platform, device_pk_b64, offline_secret_enc,
                    protection_tier, last_heartbeat_at, last_heartbeat_seq,
                    heartbeat_grace_sec, deadman_state, active_policy_version,
                    enrolled_at, unenrolled_at,
                    {setup}
             FROM devices d WHERE user_id = ?1 ORDER BY enrolled_at DESC"
        ))?;
        let rows = stmt.query_map(params![user_id], map_device)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Update a device's dead-man's-switch state (`healthy | degraded | unknown | travel | missing | tamper_suspected | unenrolled`).
    /// Nothing changes the state of a device that was released. Returns whether the state was set.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_device_deadman_state(
        &self,
        device_id: &str,
        state: &str,
        unenrolled_at: Option<u64>,
    ) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        set_deadman_state(&conn, device_id, state, unenrolled_at)
    }

    /// Change a device's dead-man's-switch state only if it is still `from`.
    /// Nothing changes the state of a device that was released. Returns whether the state changed.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn replace_device_deadman_state(
        &self,
        device_id: &str,
        from: &str,
        to: &str,
    ) -> Result<bool, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let changed = conn.execute(
            "UPDATE devices SET deadman_state = ?1
             WHERE id = ?2 AND deadman_state = ?3 AND unenrolled_at IS NULL",
            params![to, device_id, from],
        )?;
        Ok(changed == 1)
    }

    /// The highest version of the policies that `moderator_key_id` signed for `user_id` or for one of the
    /// user's devices. `None` if there is none.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn highest_policy_version(
        &self,
        user_id: &str,
        moderator_key_id: &str,
    ) -> Result<Option<u64>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let highest: Option<i64> = conn.query_row(
            "SELECT MAX(version) FROM policies WHERE user_id = ?1 AND moderator_key_id = ?2",
            params![user_id, moderator_key_id],
            |r| r.get(0),
        )?;
        Ok(highest.map(from_i64))
    }

    /// Publish a verified, Moderator-signed policy version (enforcing strictly monotonic version).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if `version <= latest_version` for the same scope and signing key, or
    /// if another key already used `version`.
    #[allow(clippy::missing_panics_doc)]
    pub fn insert_policy(&self, policy: &PolicyRecord) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        let max_ver: Option<i64> = if let Some(ref dev_id) = policy.device_id {
            conn.query_row(
                "SELECT MAX(version) FROM policies WHERE user_id = ?1 AND device_id = ?2
                     AND (moderator_key_id = ?3 OR version = ?4)",
                params![
                    policy.user_id,
                    dev_id,
                    policy.moderator_key_id,
                    to_i64(policy.version)
                ],
                |r| r.get(0),
            )?
        } else {
            conn.query_row(
                "SELECT MAX(version) FROM policies WHERE user_id = ?1 AND device_id IS NULL
                     AND (moderator_key_id = ?2 OR version = ?3)",
                params![
                    policy.user_id,
                    policy.moderator_key_id,
                    to_i64(policy.version)
                ],
                |r| r.get(0),
            )?
        };

        if let Some(prev) = max_ver {
            let prev_u64 = from_i64(prev);
            if policy.version <= prev_u64 {
                return Err(DbError::Conflict(format!(
                    "policy version {} must be strictly greater than existing version {prev_u64}",
                    policy.version
                )));
            }
        }

        conn.execute(
            "INSERT INTO policies (
                id, user_id, device_id, version, payload_jcs, payload_sha256,
                moderator_key_id, signature_b64, created_at, organization_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                       (SELECT organization_id FROM users WHERE id = ?2))",
            params![
                policy.id,
                policy.user_id,
                policy.device_id,
                to_i64(policy.version),
                policy.payload_jcs,
                policy.payload_sha256,
                policy.moderator_key_id,
                policy.signature_b64,
                to_i64(policy.created_at),
            ],
        )
        .map_err(|err| {
            insert_error(
                err,
                &[
                    ("policies.id", "a policy with this ID was already published"),
                    (
                        "idx_policies_unique_version",
                        "a policy with this version was already published",
                    ),
                ],
            )
        })?;
        Ok(())
    }

    /// Retrieve the latest signed policy applicable to `(user_id, device_id)`.
    ///
    /// Selects the highest `version` among device-specific policies and user-wide policies, without those
    /// that no such device can verify, which an earlier version may have stored.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_latest_policy(
        &self,
        user_id: &str,
        device_id: Option<&str>,
    ) -> Result<Option<PolicyRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let Some(device_id) = device_id else {
            let mut stmt = conn.prepare(
                "SELECT id, user_id, device_id, version, payload_jcs, payload_sha256,
                        moderator_key_id, signature_b64, created_at
                 FROM policies
                 WHERE user_id = ?1 AND device_id IS NULL
                 ORDER BY version DESC",
            )?;
            let mut policies = stmt.query_map(params![user_id], map_policy)?;
            for policy in &mut policies {
                let policy = policy?;
                if key_serves_user(&conn, user_id, &policy.moderator_key_id)? {
                    return Ok(Some(policy));
                }
            }
            return Ok(None);
        };
        conn.query_row(
            "SELECT id, user_id, device_id, version, payload_jcs, payload_sha256,
                    moderator_key_id, signature_b64, created_at
             FROM policies
             WHERE user_id = ?1 AND (device_id = ?2 OR device_id IS NULL)
               AND NOT EXISTS (
                   SELECT 1 FROM device_moderator_pins p
                   WHERE p.device_id = ?2 AND p.moderator_key_id <> policies.moderator_key_id
               )
             ORDER BY version DESC, (device_id IS NOT NULL) DESC
             LIMIT 1",
            params![user_id, device_id],
            map_policy,
        )
        .optional()
        .map_err(Into::into)
    }

    /// The latest policy for all of a user's devices that was signed with `moderator_key_id`: the one for
    /// a device that is about to pin that key.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_latest_policy_signed_by(
        &self,
        user_id: &str,
        moderator_key_id: &str,
    ) -> Result<Option<PolicyRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, user_id, device_id, version, payload_jcs, payload_sha256,
                    moderator_key_id, signature_b64, created_at
             FROM policies
             WHERE user_id = ?1 AND device_id IS NULL AND moderator_key_id = ?2
             ORDER BY version DESC
             LIMIT 1",
            params![user_id, moderator_key_id],
            map_policy,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Whether a device of the user can verify a policy signed with `moderator_key_id`: `device_id`, or
    /// any device without it. A device whose pinned key is unknown counts. So does a user without
    /// devices, whose policy waits for the first one.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn accepts_policy_from(
        &self,
        user_id: &str,
        device_id: Option<&str>,
        moderator_key_id: &str,
    ) -> Result<bool, DbError> {
        let Some(device_id) = device_id else {
            let conn = self.conn.lock().expect("db lock");
            return Ok(key_serves_user(&conn, user_id, moderator_key_id)?);
        };
        let pin = self.get_device_pin(device_id)?;
        Ok(pin.is_none_or(|pin| pin.moderator_key_id == moderator_key_id))
    }

    /// Persist a Moderator-signed [`UnlockGrantRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if the grant ID is already stored, or [`DbError::Sqlite`] on
    /// failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn insert_unlock_grant(&self, grant: &UnlockGrantRecord) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        insert_grant(&conn, grant)
    }

    /// List all non-revoked active unlock grants for `device_id` at `now_ts`.
    ///
    /// A grant counts only while the moderator who issued it has an acting role for the device's
    /// user. This decides what the server relays and accepts. It does not reach a device that
    /// already holds the grant.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_active_grants(
        &self,
        device_id: &str,
        now_ts: u64,
    ) -> Result<Vec<UnlockGrantRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        active_grants(&conn, device_id, now_ts)
    }

    /// Check whether `device_id` has an active non-revoked `travel_window` grant at `now_ts`.
    ///
    /// A grant counts only when its stored scope parses as [`GrantScope::TravelWindow`]. A scope
    /// that does not parse does not count, and is logged as a warning. A window stored before the server
    /// limited them stops counting once it has run for [`MAX_TRAVEL_WINDOW_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    pub fn has_active_travel_window(&self, device_id: &str, now_ts: u64) -> Result<bool, DbError> {
        let grants = self.list_active_grants(device_id, now_ts)?;
        let mut active = false;
        for grant in &grants {
            if let Ok(scope) = serde_json::from_str::<GrantScope>(&grant.scope_json) {
                active |= scope == GrantScope::TravelWindow
                    && now_ts <= grant.not_before.saturating_add(MAX_TRAVEL_WINDOW_SECS);
            } else {
                // A parse error can quote the stored scope, so only identifiers are logged.
                tracing::warn!(
                    device_id,
                    grant_id = %grant.id,
                    "unparseable grant scope; not counted as a travel window"
                );
            }
        }
        Ok(active)
    }

    /// Create a user access/exception request.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_access_request(&self, req: &AccessRequestRecord) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO access_requests (
                id, device_id, user_id, requested_scope, requested_ttl_s,
                user_reason, status, resolved_by, grant_id, created_at, resolved_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8, NULL)",
            params![
                req.id,
                req.device_id,
                req.user_id,
                req.requested_scope,
                to_i64(req.requested_ttl_s),
                req.user_reason,
                req.status,
                to_i64(req.created_at),
            ],
        )?;
        Ok(())
    }

    /// Fetch an access request by ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_access_request(
        &self,
        request_id: &str,
    ) -> Result<Option<AccessRequestRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, device_id, user_id, requested_scope, requested_ttl_s,
                    user_reason, status, resolved_by, grant_id, created_at, resolved_at
             FROM access_requests WHERE id = ?1",
            params![request_id],
            map_access_request,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List pending access requests assigned to `moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_pending_requests(
        &self,
        moderator_id: &str,
    ) -> Result<Vec<AccessRequestRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT ar.id, ar.device_id, ar.user_id, ar.requested_scope, ar.requested_ttl_s,
                    ar.user_reason, ar.status, ar.resolved_by, ar.grant_id, ar.created_at, ar.resolved_at
             FROM access_requests ar
             JOIN moderator_assignments ma ON ma.user_id = ar.user_id
             WHERE ma.moderator_id = ?1 AND ar.status = 'pending'
             ORDER BY ar.created_at DESC",
        )?;
        let rows = stmt.query_map(params![moderator_id], map_access_request)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// List recent access requests submitted by `user_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_requests_for_user(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<AccessRequestRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, device_id, user_id, requested_scope, requested_ttl_s,
                    user_reason, status, resolved_by, grant_id, created_at, resolved_at
             FROM access_requests WHERE user_id = ?1
             ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![user_id, to_i64(limit as u64)], map_access_request)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Record a tamper or telemetry event under an ID that the server generated.
    ///
    /// An event whose ID a device chose goes through [`WriteTransaction::record_device_event`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the ID is already in use.
    #[allow(clippy::missing_panics_doc)]
    pub fn insert_tamper_event(&self, evt: &TamperEventRecord) -> Result<(), DbError> {
        self.in_transaction(|tx| tx.insert_tamper_event(evt))
    }

    /// List tamper events visible to `moderator_id`, newest first: the latest `limit` of any severity,
    /// and the latest `limit` at `HIGH_TAMPER` or above. Many events of a low severity therefore never
    /// push a severe one out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_tamper_events(
        &self,
        moderator_id: &str,
        limit: usize,
    ) -> Result<Vec<TamperEventRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "WITH visible AS (
                 SELECT te.*, te.severity IN ('HIGH_TAMPER', 'CRITICAL_DEADMAN') AS severe
                 FROM tamper_events te
                 JOIN devices d ON d.id = te.device_id
                 JOIN moderator_assignments ma ON ma.user_id = d.user_id
                 WHERE ma.moderator_id = ?1
             ), ranked AS (
                 SELECT *,
                        ROW_NUMBER() OVER (ORDER BY received_at DESC, event_ts DESC) AS place,
                        ROW_NUMBER() OVER (
                            PARTITION BY severe ORDER BY received_at DESC, event_ts DESC
                        ) AS place_in_class
                 FROM visible
             )
             SELECT id, device_id, seq, event_ts, received_at, severity, kind, metadata_json
             FROM ranked
             WHERE place <= ?2 OR (severe AND place_in_class <= ?2)
             ORDER BY place",
        )?;
        let rows = stmt.query_map(params![moderator_id, to_i64(limit as u64)], |r| {
            Ok(TamperEventRecord {
                id: r.get(0)?,
                device_id: r.get(1)?,
                seq: from_i64(r.get(2)?),
                event_ts: from_i64(r.get(3)?),
                received_at: from_i64(r.get(4)?),
                severity: r.get(5)?,
                kind: r.get(6)?,
                metadata_json: r.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Count every tamper event visible to `moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn count_tamper_events(&self, moderator_id: &str) -> Result<EventTotals, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT COUNT(*),
                    COUNT(*) FILTER (WHERE te.severity IN ('HIGH_TAMPER', 'CRITICAL_DEADMAN'))
             FROM tamper_events te
             JOIN devices d ON d.id = te.device_id
             JOIN moderator_assignments ma ON ma.user_id = d.user_id
             WHERE ma.moderator_id = ?1",
            params![moderator_id],
            |r| {
                Ok(EventTotals {
                    all: from_i64(r.get(0)?),
                    severe: from_i64(r.get(1)?),
                })
            },
        )
        .map_err(DbError::from)
    }

    /// Assess every event of `user_id`. There is no limit, so no number of events hides another.
    fn assess_events(&self, user_id: &str, window_start: u64) -> Result<EventAssessment, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT COUNT(*) FILTER (WHERE received_at >= ?2),
                    COUNT(*) FILTER (WHERE received_at >= ?2 AND severe),
                    MAX(received_at) FILTER (WHERE severe)
             FROM (
                 SELECT te.received_at,
                        te.severity IN ('HIGH_TAMPER', 'CRITICAL_DEADMAN') AS severe
                 FROM tamper_events te
                 JOIN devices d ON d.id = te.device_id
                 WHERE d.user_id = ?1
             )",
            params![user_id, to_i64(window_start)],
            |r| {
                Ok(EventAssessment {
                    window_count: from_i64(r.get(0)?),
                    window_severe_count: from_i64(r.get(1)?),
                    latest_severe_at: r.get::<_, Option<i64>>(2)?.map(from_i64),
                })
            },
        )
        .map_err(DbError::from)
    }

    /// Store a new alert channel configuration (encrypted at rest).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure, including when the ID is already in use, or
    /// [`DbError::Conflict`] if the channel has no settings.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_alert_channel(&self, channel: &AlertChannelRecord) -> Result<(), DbError> {
        let config_enc = self.encrypt_channel_config(channel)?;
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO alert_channels
                (id, moderator_id, kind, config_enc, min_severity, enabled, organization_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, (SELECT organization_id FROM moderators WHERE id = ?2))",
            params![
                channel.id,
                channel.moderator_id,
                channel.kind,
                config_enc,
                channel.min_severity,
                i64::from(channel.enabled),
            ],
        )?;
        Ok(())
    }

    /// Replace the settings of the alert channel that has `channel.id` and belongs to
    /// `channel.moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if that moderator has no channel with this ID, whether or not
    /// another moderator does, [`DbError::Conflict`] if the channel has no settings, or
    /// [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_alert_channel(&self, channel: &AlertChannelRecord) -> Result<(), DbError> {
        let config_enc = self.encrypt_channel_config(channel)?;
        let conn = self.conn.lock().expect("db lock");
        let updated = conn.execute(
            "UPDATE alert_channels
             SET kind = ?3, config_enc = ?4, min_severity = ?5, enabled = ?6
             WHERE id = ?1 AND moderator_id = ?2",
            params![
                channel.id,
                channel.moderator_id,
                channel.kind,
                config_enc,
                channel.min_severity,
                i64::from(channel.enabled),
            ],
        )?;
        if updated == 0 {
            return Err(DbError::NotFound(format!(
                "alert channel {} not found",
                channel.id
            )));
        }
        Ok(())
    }

    /// Change when the alert channel `id` of `moderator_id` gets alerts, and leave its settings alone.
    /// `None` keeps a value.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if this moderator has no such channel, or [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn change_alert_channel(
        &self,
        moderator_id: &str,
        id: &str,
        min_severity: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        let changed = conn.execute(
            "UPDATE alert_channels
             SET min_severity = COALESCE(?3, min_severity), enabled = COALESCE(?4, enabled)
             WHERE id = ?1 AND moderator_id = ?2",
            params![id, moderator_id, min_severity, enabled],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound(format!("alert channel {id} not found")));
        }
        Ok(())
    }

    /// Encrypt the settings of `channel`. A record read without its settings cannot be written back.
    fn encrypt_channel_config(&self, channel: &AlertChannelRecord) -> Result<Vec<u8>, DbError> {
        let config = channel.config_json.as_ref().ok_or_else(|| {
            DbError::Conflict(format!("alert channel {} has no settings", channel.id))
        })?;
        Ok(encrypt_secret(&self.master_key, config.as_bytes()))
    }

    /// List configured alert channels for `moderator_id`.
    ///
    /// A channel whose settings cannot be decrypted is listed without them, so it does not hide the
    /// others.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_alert_channels(
        &self,
        moderator_id: &str,
    ) -> Result<Vec<AlertChannelRecord>, DbError> {
        self.read_alert_channels(Some(moderator_id))
    }

    /// The alert channels of all moderators, for a message about the server itself.
    pub(crate) fn every_alert_channel(&self) -> Result<Vec<AlertChannelRecord>, DbError> {
        self.read_alert_channels(None)
    }

    fn read_alert_channels(
        &self,
        moderator_id: Option<&str>,
    ) -> Result<Vec<AlertChannelRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, moderator_id, kind, config_enc, min_severity, enabled
             FROM alert_channels WHERE ?1 IS NULL OR moderator_id = ?1",
        )?;
        let raw_rows = stmt.query_map(params![moderator_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? != 0,
            ))
        })?;

        let mut out = Vec::new();
        for row in raw_rows {
            let (id, mod_id, kind, enc, min_severity, enabled) = row?;
            let config_json = decrypt_secret(&self.master_key, &enc)
                .ok()
                .and_then(|plain| String::from_utf8(plain).ok());
            out.push(AlertChannelRecord {
                id,
                moderator_id: mod_id,
                kind,
                config_json,
                min_severity,
                enabled,
            });
        }
        Ok(out)
    }

    /// Append an immutable record to `audit_log`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn append_audit_log(
        &self,
        actor_type: &str,
        actor_id: &str,
        action: &str,
        target_id: Option<&str>,
        details: &serde_json::Value,
        created_at: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            tx.append_audit_log(actor_type, actor_id, action, target_id, details, created_at)
        })
    }

    /// List recent entries from `audit_log`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_audit_log(&self, limit: usize) -> Result<Vec<AuditLogRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, actor_type, actor_id, action, target_id, details_json, created_at
             FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![to_i64(limit as u64)], read_audit_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// List the latest audit entries that concern `moderator_id`: what they did themselves, what
    /// happened to their account or alert channels, and everything about a user assigned to them, with
    /// that user's devices, requests, policies, grants and MDM commands. A change of the sign-in of a
    /// moderator, or of the deletion of an account, concerns everybody who shares a user with them. An entry about the server
    /// itself names nobody and is visible to every moderator, unless it is for one organization. One about an
    /// organization, such as its name, is visible to all its moderators. Nothing of another organization is listed.
    ///
    /// An action that begins with `HIDDEN_` is about a [hold](crate::holds) or a [goal](crate::trends) that allies may
    /// not know of, and is never listed here. Nothing in the answer says so. The entry is in the log and its chain like every other.
    ///
    /// A moderator's client chooses the IDs of policies, grants and MDM commands, so an ID is looked up
    /// only in the table that the action refers to. Otherwise a chosen ID could equal one of another kind.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_audit_log_for_moderator(
        &self,
        moderator_id: &str,
        limit: usize,
    ) -> Result<Vec<AuditLogRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "WITH my_users AS (
                 SELECT user_id AS id FROM moderator_assignments WHERE moderator_id = ?1
             ), my_devices AS (
                 SELECT id FROM devices WHERE user_id IN my_users
             ), my_targets AS (
                 SELECT ?1 AS id
                 UNION SELECT id FROM my_users
                 UNION SELECT id FROM my_devices
                 UNION SELECT id FROM access_requests WHERE user_id IN my_users
                 UNION SELECT id FROM quorum_requests WHERE user_id IN my_users
                 UNION SELECT id FROM alert_channels WHERE moderator_id = ?1
                 UNION SELECT organization_id FROM moderators WHERE id = ?1
             ), colleagues AS (
                 SELECT ?1 AS id
                 UNION SELECT moderator_id FROM moderator_assignments WHERE user_id IN my_users
                 UNION SELECT moderator_id FROM ally_deletion_people WHERE user_id IN my_users
             )
             SELECT id, actor_type, actor_id, action, target_id, details_json, created_at
             FROM audit_log
             WHERE action NOT GLOB 'HIDDEN_*'
               AND (organization_id IS NULL OR organization_id = (
                       SELECT organization_id FROM moderators WHERE id = ?1
                   ))
               AND (CASE actor_type
                       WHEN 'moderator' THEN actor_id = ?1
                       WHEN 'device' THEN actor_id IN my_devices
                       WHEN 'user' THEN actor_id IN my_users
                       ELSE target_id IS NULL
                   END
                OR CASE action
                       WHEN 'POLICY_PUBLISHED' THEN target_id IN (
                           SELECT id FROM policies WHERE user_id IN my_users
                       )
                       WHEN 'GRANT_ISSUED' THEN target_id IN (
                           SELECT id FROM unlock_grants WHERE device_id IN my_devices
                       )
                       WHEN 'MDM_COMMAND_QUEUED' THEN target_id IN (
                           SELECT c.command_uuid
                           FROM mdm_commands c JOIN mdm_enrollments e ON e.udid = c.udid
                           WHERE e.device_id IN my_devices
                       )
                       WHEN 'ALLY_DELETION_ASKED' THEN target_id IN colleagues
                       WHEN 'ALLY_DELETION_CALLED_OFF' THEN target_id IN colleagues
                       WHEN 'ALLY_ACCOUNT_DELETED' THEN target_id IN colleagues
                       WHEN 'MODERATOR_PASSWORD_CHANGED' THEN target_id IN colleagues
                       WHEN 'MODERATOR_RECOVERED' THEN target_id IN colleagues
                       WHEN 'MODERATOR_RECOVERY_CODE_CREATED' THEN target_id IN colleagues
                       WHEN 'MODERATOR_SIGN_IN_TURNED_OFF' THEN target_id IN colleagues
                       WHEN 'MODERATOR_SIGN_IN_TURNED_ON' THEN target_id IN colleagues
                       ELSE target_id IN my_targets
                   END)
             ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![moderator_id, to_i64(limit as u64)], read_audit_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // -----------------------------------------------------------------------
    // Apple MDM Enrollments & Command Queue
    // -----------------------------------------------------------------------

    /// Store the hash of a new MDM enrollment secret for `device_id`.
    ///
    /// Earlier secrets for the device that no Apple device has used yet stop working. A secret already in
    /// use keeps working, so generating a profile never silences an enrolled device.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on persistence failure.
    pub fn create_mdm_enrollment_secret(
        &self,
        raw_secret: &str,
        device_id: &str,
        moderator_id: &str,
        now_ts: u64,
    ) -> Result<(), DbError> {
        self.in_transaction(|tx| {
            tx.insert_mdm_enrollment_secret(raw_secret, device_id, moderator_id, now_ts)
        })
    }

    /// Find the MDM enrollment secret issued for `device_id` that matches `raw_secret`.
    ///
    /// Revoked secrets are returned as well, so that the caller can record their use.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn find_mdm_enrollment_secret(
        &self,
        raw_secret: &str,
        device_id: &str,
    ) -> Result<Option<MdmEnrollmentSecretRecord>, DbError> {
        let presented_hash = sha256_hex(raw_secret.as_bytes());
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT secret_hash, device_id, udid, revoked_at
             FROM mdm_enrollment_secrets WHERE device_id = ?1",
        )?;
        let rows = stmt.query_map(params![device_id], |r| {
            Ok(MdmEnrollmentSecretRecord {
                secret_hash: r.get(0)?,
                device_id: r.get(1)?,
                udid: r.get(2)?,
                revoked_at: r.get::<_, Option<i64>>(3)?.map(from_i64),
            })
        })?;
        let mut found = None;
        for row in rows {
            let record = row?;
            if constant_time_str_eq(&record.secret_hash, &presented_hash) {
                found = Some(record);
            }
        }
        Ok(found)
    }

    /// Pin `certificate_sha256` to the MDM enrollment secret `secret_hash` if it has no certificate yet, and
    /// return the certificate pinned to it.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::IssuerMayNotAct`], pinning nothing, if the secret is not bound yet and the moderator who
    /// issued it has no acting role for the device's user. Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn pin_mdm_signing_certificate(
        &self,
        secret_hash: &str,
        certificate_sha256: &str,
        now_ts: u64,
    ) -> Result<String, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        ensure_mdm_secret_usable(&tx, secret_hash)?;
        tx.execute(
            "INSERT INTO mdm_signing_certificates (secret_hash, certificate_sha256, pinned_at)
             VALUES (?1, ?2, ?3) ON CONFLICT(secret_hash) DO NOTHING",
            params![secret_hash, certificate_sha256, to_i64(now_ts)],
        )?;
        let pinned = tx.query_row(
            "SELECT certificate_sha256 FROM mdm_signing_certificates WHERE secret_hash = ?1",
            params![secret_hash],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(pinned)
    }

    /// Record an Apple MDM `Authenticate` check-in: bind `secret` to `udid` and insert or refresh the
    /// `mdm_enrollments` row for the secret's device.
    ///
    /// Older secrets bound to the same UDID stop working.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`], changing nothing, if the secret is revoked or bound to another UDID, or
    /// if the UDID is enrolled for another device. Returns [`DbError::IssuerMayNotAct`], changing nothing, if the
    /// secret is not bound yet and the moderator who issued it has no acting role for the device's user. Returns [`DbError::Sqlite`] on persistence failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn authenticate_mdm_enrollment(
        &self,
        secret: &MdmEnrollmentSecretRecord,
        udid: &str,
        topic: &str,
        now_ts: u64,
    ) -> Result<MdmEnrollmentRecord, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        ensure_mdm_secret_usable(&tx, &secret.secret_hash)?;
        let bound = tx.execute(
            "UPDATE mdm_enrollment_secrets SET udid = ?2, bound_at = COALESCE(bound_at, ?3)
             WHERE secret_hash = ?1 AND revoked_at IS NULL AND (udid IS NULL OR udid = ?2)",
            params![secret.secret_hash, udid, to_i64(now_ts)],
        )?;
        if bound == 0 {
            return Err(DbError::Conflict(
                "MDM enrollment secret is revoked or bound to another UDID".to_owned(),
            ));
        }

        let current_device = tx
            .query_row(
                "SELECT device_id FROM mdm_enrollments WHERE udid = ?1",
                params![udid],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?;
        match current_device {
            Some(Some(device_id)) if device_id != secret.device_id => {
                return Err(DbError::Conflict(
                    "UDID is enrolled for another device".to_owned(),
                ));
            }
            // A row without a device predates enrollment secrets. Nothing tied it to this enrollment, so
            // its tokens and undelivered commands do not carry over.
            Some(None) => {
                tx.execute(
                    "UPDATE mdm_enrollments
                     SET push_magic = NULL, push_token_b64 = NULL, unlock_token_b64 = NULL
                     WHERE udid = ?1",
                    params![udid],
                )?;
                tx.execute(
                    "UPDATE mdm_commands SET status = 'cancelled', completed_at = ?2
                     WHERE udid = ?1 AND status IN ('pending', 'not_now')",
                    params![udid, to_i64(now_ts)],
                )?;
            }
            _ => {}
        }

        tx.execute(
            "UPDATE mdm_enrollment_secrets SET revoked_at = ?3
             WHERE udid = ?1 AND secret_hash != ?2 AND revoked_at IS NULL",
            params![udid, secret.secret_hash, to_i64(now_ts)],
        )?;
        tx.execute(
            "INSERT INTO mdm_enrollments (udid, device_id, topic, status, enrolled_at, last_checkin_at, checked_out_at)
             VALUES (?1, ?2, ?3, 'authenticated', ?4, ?4, NULL)
             ON CONFLICT(udid) DO UPDATE SET
                 device_id = excluded.device_id,
                 topic = excluded.topic,
                 status = 'authenticated',
                 last_checkin_at = excluded.last_checkin_at,
                 checked_out_at = NULL",
            params![udid, secret.device_id, topic, to_i64(now_ts)],
        )?;
        let enrollment = tx.query_row(
            "SELECT udid, device_id, topic, push_magic, push_token_b64, unlock_token_b64,
                    status, enrolled_at, last_checkin_at, checked_out_at
             FROM mdm_enrollments WHERE udid = ?1",
            params![udid],
            map_mdm_enrollment,
        )?;
        tx.commit()?;
        Ok(enrollment)
    }

    /// Record an Apple MDM `TokenUpdate` check-in (`PushMagic`, `Token`, optional `UnlockToken`) for a device
    /// that has authenticated and not checked out.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::NotFound`] if there is no such enrollment, or [`DbError::Sqlite`] on persistence
    /// failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_mdm_token(
        &self,
        udid: &str,
        topic: &str,
        push_magic: &str,
        push_token_b64: &str,
        unlock_token_b64: Option<&str>,
        now_ts: u64,
    ) -> Result<MdmEnrollmentRecord, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let updated = conn.execute(
            "UPDATE mdm_enrollments SET
                 topic = ?2,
                 push_magic = ?3,
                 push_token_b64 = ?4,
                 unlock_token_b64 = COALESCE(?5, unlock_token_b64),
                 status = 'enrolled',
                 last_checkin_at = ?6
             WHERE udid = ?1 AND checked_out_at IS NULL",
            params![
                udid,
                topic,
                push_magic,
                push_token_b64,
                unlock_token_b64,
                to_i64(now_ts),
            ],
        )?;
        if updated == 0 {
            return Err(DbError::NotFound(format!(
                "active MDM enrollment for UDID '{udid}'"
            )));
        }
        conn.query_row(
            "SELECT udid, device_id, topic, push_magic, push_token_b64, unlock_token_b64,
                    status, enrolled_at, last_checkin_at, checked_out_at
             FROM mdm_enrollments WHERE udid = ?1",
            params![udid],
            map_mdm_enrollment,
        )
        .map_err(DbError::from)
    }

    /// Fetch an Apple MDM enrollment record by `udid`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_mdm_enrollment(&self, udid: &str) -> Result<Option<MdmEnrollmentRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT udid, device_id, topic, push_magic, push_token_b64, unlock_token_b64,
                    status, enrolled_at, last_checkin_at, checked_out_at
             FROM mdm_enrollments WHERE udid = ?1",
            params![udid],
            map_mdm_enrollment,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Update `last_checkin_at` for an MDM enrollment when the device connects.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn touch_mdm_checkin(&self, udid: &str, now_ts: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE mdm_enrollments SET last_checkin_at = ?2 WHERE udid = ?1",
            params![udid, to_i64(now_ts)],
        )?;
        Ok(())
    }

    /// Enqueue a new Apple MDM command for `udid`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if `command_uuid` was already queued, or [`DbError::Sqlite`] on
    /// failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn enqueue_mdm_command(
        &self,
        command_uuid: &str,
        udid: &str,
        request_type: &str,
        payload_plist: &str,
        queued_by: Option<&str>,
        created_at: u64,
    ) -> Result<MdmCommandRecord, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO mdm_commands
                (command_uuid, udid, request_type, payload_plist, status, response_plist, queued_by, created_at, sent_at, completed_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', NULL, ?5, ?6, NULL, NULL)",
            params![
                command_uuid,
                udid,
                request_type,
                payload_plist,
                queued_by,
                to_i64(created_at),
            ],
        )
        .map_err(|err| {
            insert_error(
                err,
                &[(
                    "mdm_commands.command_uuid",
                    "a command with this command_uuid was already queued",
                )],
            )
        })?;
        Ok(MdmCommandRecord {
            command_uuid: command_uuid.to_owned(),
            udid: udid.to_owned(),
            request_type: request_type.to_owned(),
            payload_plist: payload_plist.to_owned(),
            status: "pending".to_owned(),
            response_plist: None,
            queued_by: queued_by.map(ToOwned::to_owned),
            created_at,
            sent_at: None,
            completed_at: None,
        })
    }

    /// Dequeue the oldest deliverable (`pending` or `not_now`) MDM command for `udid`,
    /// atomically marking it `sent` with `sent_at = now_ts`.
    ///
    /// A command is deliverable only while the moderator who queued it has an acting role for the
    /// device's user. A `RemoveProfile` command also needs an approved release for the device. Others are
    /// marked `cancelled`, each with an `MDM_COMMAND_NOT_DELIVERED` audit
    /// entry.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn next_pending_mdm_command(
        &self,
        udid: &str,
        now_ts: u64,
    ) -> Result<Option<MdmCommandRecord>, DbError> {
        let mut conn = self.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let device: Option<(String, String)> = tx
            .query_row(
                "SELECT d.id, d.user_id FROM mdm_enrollments e JOIN devices d ON d.id = e.device_id
                 WHERE e.udid = ?1",
                params![udid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let released = match &device {
            Some((device_id, _)) => {
                release::approved_release(&tx, device_id, None, now_ts)?.is_some()
            }
            None => false,
        };
        let mut deliverable = None;
        while let Some(mut cmd) = oldest_undelivered_mdm_command(&tx, udid)? {
            let issuer_may_act = match (&cmd.queued_by, &device) {
                (None, _) => true,
                (Some(moderator_id), Some((_, user_id))) => {
                    holds_acting_role(&tx, moderator_id, user_id)?
                }
                (Some(_), None) => false,
            };
            let refusal = if !issuer_may_act {
                Some("issuer_has_no_acting_role")
            } else if cmd.request_type == "RemoveProfile" && !released {
                Some("no_release_signed_by_enough_key_holders")
            } else {
                None
            };
            let Some(reason) = refusal else {
                tx.execute(
                    "UPDATE mdm_commands SET status = 'sent', sent_at = ?2 WHERE command_uuid = ?1",
                    params![&cmd.command_uuid, to_i64(now_ts)],
                )?;
                "sent".clone_into(&mut cmd.status);
                cmd.sent_at = Some(now_ts);
                deliverable = Some(cmd);
                break;
            };
            tx.execute(
                "UPDATE mdm_commands SET status = 'cancelled', completed_at = ?2
                 WHERE command_uuid = ?1",
                params![&cmd.command_uuid, to_i64(now_ts)],
            )?;
            insert_audit(
                &tx,
                "system",
                "mdm",
                "MDM_COMMAND_NOT_DELIVERED",
                // Not the UUID, which a client chose, so it could name something of another organization.
                Some(
                    device
                        .as_ref()
                        .map_or("unlinked", |(device_id, _)| device_id),
                ),
                &serde_json::json!({
                    "command_uuid": cmd.command_uuid,
                    "udid": cmd.udid,
                    "request_type": cmd.request_type,
                    "queued_by": cmd.queued_by,
                    "reason": reason,
                }),
                now_ts,
            )?;
        }
        tx.commit()?;
        Ok(deliverable)
    }

    /// Update an Apple MDM command status upon receiving `Acknowledged`, `Error`, or `NotNow`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_mdm_command_result(
        &self,
        command_uuid: &str,
        udid: &str,
        status: &str,
        response_plist: &str,
        now_ts: u64,
    ) -> Result<Option<MdmCommandRecord>, DbError> {
        let completed_at = if matches!(status, "acknowledged" | "error") {
            Some(to_i64(now_ts))
        } else {
            None
        };
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE mdm_commands
             SET status = ?3, response_plist = ?4, completed_at = COALESCE(?5, completed_at)
             WHERE command_uuid = ?1 AND udid = ?2",
            params![command_uuid, udid, status, response_plist, completed_at],
        )?;
        conn.query_row(
            "SELECT command_uuid, udid, request_type, payload_plist, status, response_plist,
                    queued_by, created_at, sent_at, completed_at
             FROM mdm_commands WHERE command_uuid = ?1 AND udid = ?2",
            params![command_uuid, udid],
            map_mdm_command,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List recent MDM commands for `udid` ordered newest first.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_mdm_commands(
        &self,
        udid: &str,
        limit: usize,
    ) -> Result<Vec<MdmCommandRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT command_uuid, udid, request_type, payload_plist, status, response_plist,
                    queued_by, created_at, sent_at, completed_at
             FROM mdm_commands
             WHERE udid = ?1
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![udid, to_i64(limit as u64)], map_mdm_command)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // -----------------------------------------------------------------------
    // DNS Gateway Witness Persistence
    // -----------------------------------------------------------------------

    /// Enroll or update a home-network device for DNS gateway witness monitoring.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on persistence failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn upsert_gateway_witness(
        &self,
        device_id: &str,
        home_enrolled: bool,
        grace_sec: u64,
        last_dns_query_at: Option<u64>,
    ) -> Result<GatewayWitnessRecord, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO gateway_witness (device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at)
             VALUES (?1, ?2, ?3, ?4, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
                 home_enrolled = excluded.home_enrolled,
                 grace_sec = excluded.grace_sec,
                 last_dns_query_at = COALESCE(excluded.last_dns_query_at, gateway_witness.last_dns_query_at)",
            params![
                device_id,
                i64::from(home_enrolled),
                to_i64(grace_sec),
                last_dns_query_at.map(to_i64),
            ],
        )?;
        conn.query_row(
            "SELECT device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at
             FROM gateway_witness WHERE device_id = ?1",
            params![device_id],
            map_gateway_witness,
        )
        .map_err(DbError::from)
    }

    /// Record a live DNS gateway query timestamp for `device_id` (clearing prior alert state).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on persistence failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn record_gateway_dns_query(&self, device_id: &str, query_ts: u64) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.execute(
            "UPDATE gateway_witness
             SET last_dns_query_at = CASE
                     WHEN last_dns_query_at IS NULL OR last_dns_query_at < ?2 THEN ?2
                     ELSE last_dns_query_at
                 END,
                 last_alerted_at = NULL
             WHERE device_id = ?1",
            params![device_id, to_i64(query_ts)],
        )?;
        Ok(())
    }

    /// Fetch a single DNS gateway witness row for `device_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_gateway_witness(
        &self,
        device_id: &str,
    ) -> Result<Option<GatewayWitnessRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at
             FROM gateway_witness WHERE device_id = ?1",
            params![device_id],
            map_gateway_witness,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// List all home-enrolled DNS gateway witness records.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_home_gateway_witnesses(&self) -> Result<Vec<GatewayWitnessRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT device_id, home_enrolled, grace_sec, last_dns_query_at, last_alerted_at
             FROM gateway_witness
             WHERE home_enrolled = 1
             ORDER BY device_id ASC",
        )?;
        let rows = stmt.query_map([], map_gateway_witness)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // -----------------------------------------------------------------------
    // Multi-Moderator 2-of-2 Unenroll Quorum Tables
    // -----------------------------------------------------------------------

    /// Insert a new multi-moderator quorum request (`quorum_requests`).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on persistence failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn create_quorum_request(&self, req: &QuorumRequestRecord) -> Result<(), DbError> {
        self.in_transaction(|tx| tx.create_quorum_request(req))
    }

    /// Fetch a quorum request by ID.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn get_quorum_request(
        &self,
        quorum_id: &str,
    ) -> Result<Option<QuorumRequestRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, device_id, user_id, action, reason, requested_by,
                    required_approvals, status, grant_id, created_at, expires_at, resolved_at
             FROM quorum_requests WHERE id = ?1",
            params![quorum_id],
            map_quorum_request,
        )
        .optional()
        .map_err(DbError::from)
    }

    /// Record a distinct moderator's approval for `quorum_id`.
    ///
    /// Rejects duplicate approval by the same moderator with [`DbError::Conflict`].
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if `(quorum_id, moderator_id)` already approved, or
    /// [`DbError::Sqlite`] on database errors.
    #[allow(clippy::missing_panics_doc)]
    pub fn add_quorum_approval(
        &self,
        approval: &QuorumApprovalRecord,
    ) -> Result<Vec<QuorumApprovalRecord>, DbError> {
        self.in_transaction(|tx| tx.add_quorum_approval(approval))
    }

    /// List all recorded approvals for `quorum_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_quorum_approvals(
        &self,
        quorum_id: &str,
    ) -> Result<Vec<QuorumApprovalRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT quorum_id, moderator_id, moderator_key_id, grant_payload_jcs, signature_b64, approved_at
             FROM quorum_approvals
             WHERE quorum_id = ?1
             ORDER BY approved_at ASC, moderator_id ASC",
        )?;
        let rows = stmt.query_map(params![quorum_id], map_quorum_approval)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Finalize a pending quorum request (e.g., `approved` with issued `grant_id`).
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Conflict`] if already finalized, or [`DbError::Sqlite`] on DB error.
    #[allow(clippy::missing_panics_doc)]
    pub fn resolve_quorum_request(
        &self,
        quorum_id: &str,
        status: &str,
        grant_id: Option<&str>,
        resolved_at: u64,
    ) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        resolve_quorum(&conn, quorum_id, status, grant_id, resolved_at)
    }

    /// List all quorum requests (with their approvals) visible to `moderator_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError::Sqlite`] on query failure.
    #[allow(clippy::missing_panics_doc)]
    pub fn list_quorum_requests_for_moderator(
        &self,
        moderator_id: &str,
    ) -> Result<Vec<QuorumRequestWithApprovals>, DbError> {
        let requests = {
            let conn = self.conn.lock().expect("db lock");
            let mut stmt = conn.prepare(
                "SELECT qr.id, qr.device_id, qr.user_id, qr.action, qr.reason, qr.requested_by,
                        qr.required_approvals, qr.status, qr.grant_id, qr.created_at,
                        qr.expires_at, qr.resolved_at
                 FROM quorum_requests qr
                 JOIN moderator_assignments ma ON ma.user_id = qr.user_id
                 WHERE ma.moderator_id = ?1
                 ORDER BY qr.created_at DESC",
            )?;
            let rows = stmt.query_map(params![moderator_id], map_quorum_request)?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut out = Vec::with_capacity(requests.len());
        for request in requests {
            let approvals = self.list_quorum_approvals(&request.id)?;
            out.push(QuorumRequestWithApprovals { request, approvals });
        }
        Ok(out)
    }

    /// List protected users assigned to a moderator with that moderator's role, ordered by creation time.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn list_users_for_moderator(
        &self,
        moderator_id: &str,
    ) -> Result<Vec<AssignedUserRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT u.id, u.display_name, u.email, u.status, u.created_at, ma.role,
                    EXISTS (SELECT 1 FROM unapproved_allies n WHERE n.user_id = u.id AND n.moderator_id = ?1),
                    (SELECT COUNT(*) FROM unapproved_allies n WHERE n.user_id = u.id AND n.moderator_id <> ?1)
             FROM users u
             JOIN moderator_assignments ma ON ma.user_id = u.id
             WHERE ma.moderator_id = ?1
             ORDER BY u.created_at ASC",
        )?;
        let rows = stmt.query_map(params![moderator_id], |r| {
            Ok(AssignedUserRecord {
                id: r.get(0)?,
                display_name: r.get(1)?,
                email: r.get(2)?,
                status: r.get(3)?,
                created_at: from_i64(r.get(4)?),
                role: r.get(5)?,
                awaits_approval: r.get(6)?,
                others_await_approval: from_i64(r.get(7)?),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// Insert a new mutual accountability check-in or encouragement note.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the insert fails (e.g. foreign key or constraint error).
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn insert_check_in(&self, record: &CheckInRecord) -> Result<(), DbError> {
        let conn = self.conn.lock().expect("db lock");
        insert_check_in(&conn, record)
    }

    /// List recent check-ins for a protected user in reverse chronological order.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn list_check_ins_for_user(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<CheckInRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT c.id, c.user_id, c.author_role, c.author_id, c.mood, c.note, c.created_at, a.asked_at
             FROM check_ins c
             LEFT JOIN check_in_asks a ON a.check_in_id = c.id
             WHERE c.user_id = ?1
             ORDER BY c.created_at DESC, c.rowid DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![user_id, i64::try_from(limit).unwrap_or(100)], |r| {
            Ok(CheckInRecord {
                id: r.get(0)?,
                user_id: r.get(1)?,
                author_role: r.get(2)?,
                author_id: r.get(3)?,
                mood: r.get(4)?,
                note: r.get(5)?,
                created_at: from_i64(r.get(6)?),
                asked_at: r.get::<_, Option<i64>>(7)?.map(from_i64),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// List telemetry and tamper events across all devices belonging to a protected user.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn list_tamper_events_for_user(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<TamperEventRecord>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT te.id, te.device_id, te.seq, te.event_ts, te.received_at,
                    te.severity, te.kind, te.metadata_json
             FROM tamper_events te
             JOIN devices d ON d.id = te.device_id
             WHERE d.user_id = ?1
             ORDER BY te.received_at DESC, te.rowid DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![user_id, i64::try_from(limit).unwrap_or(100)], |r| {
            Ok(TamperEventRecord {
                id: r.get(0)?,
                device_id: r.get(1)?,
                seq: from_i64(r.get(2)?),
                event_ts: from_i64(r.get(3)?),
                received_at: from_i64(r.get(4)?),
                severity: r.get(5)?,
                kind: r.get(6)?,
                metadata_json: r.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    /// The latest event of either of `kinds` from each of `devices`. A device without one is left out.
    fn latest_reports(
        &self,
        devices: &[DeviceRecord],
        kinds: [TamperEventKind; 2],
    ) -> Result<Vec<LatestReport>, DbError> {
        let conn = self.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT device_id, received_at, kind, metadata_json
             FROM tamper_events
             WHERE device_id = ?1 AND kind IN (?2, ?3)
             ORDER BY rowid DESC
             LIMIT 1",
        )?;
        let [first, second] = kinds.map(TamperEventKind::as_str);
        let mut reports = Vec::new();
        for device in devices {
            let latest = stmt
                .query_row(params![device.id, first, second], |r| {
                    Ok(LatestReport {
                        device_id: r.get(0)?,
                        received_at: from_i64(r.get(1)?),
                        kind: r.get(2)?,
                        metadata_json: r.get(3)?,
                    })
                })
                .optional()?;
            reports.extend(latest);
        }
        Ok(reports)
    }

    /// The latest report about browsers from each of `devices`. A device that never sent one is left out.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn browser_coverage(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<BrowserCoverage>, DbError> {
        let reports = self
            .latest_reports(devices, old_entries::STATE_REPORTS[0])?
            .into_iter();
        Ok(reports
            .map(|latest| {
                let report: Option<BrowserReport> =
                    serde_json::from_str(&latest.metadata_json).ok();
                let is_readable = report.is_some();
                let BrowserReport {
                    not_covered,
                    resolved,
                    extension,
                    unknown_sites,
                } = report.unwrap_or_default();
                BrowserCoverage {
                    device_id: latest.device_id,
                    reported_at: latest.received_at,
                    not_covered: is_readable.then_some(not_covered),
                    resolved,
                    extension,
                    unknown_sites,
                }
            })
            .collect())
    }

    /// The latest report about denied categories from each of `devices`. A device that never sent one is
    /// left out.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn category_coverage(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<CategoryCoverage>, DbError> {
        let reports = self
            .latest_reports(devices, old_entries::STATE_REPORTS[1])?
            .into_iter();
        reports
            .map(|latest| {
                let report: Option<CategoryReport> =
                    serde_json::from_str(&latest.metadata_json).ok();
                let list_uploaded_at = match &report {
                    Some(report) => {
                        self.category_list_uploaded_at(&latest.device_id, report.policy_version)?
                    }
                    None => None,
                };
                Ok(CategoryCoverage {
                    device_id: latest.device_id,
                    reported_at: latest.received_at,
                    report,
                    list_uploaded_at,
                })
            })
            .collect()
    }

    /// The latest report about enforcing app limits from each of `devices`. A device that never sent one is left
    /// out.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn limit_enforcement(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<LimitEnforcement>, DbError> {
        let reports = self
            .latest_reports(devices, old_entries::STATE_REPORTS[2])?
            .into_iter();
        Ok(reports
            .map(|latest| LimitEnforcement {
                report: AppLimitReport::from_metadata(&latest.kind, &latest.metadata_json),
                device_id: latest.device_id,
                reported_at: latest.received_at,
            })
            .collect())
    }

    /// The latest report about connections that no DNS answer explains, from each of `devices`. A device that never sent
    /// one is left out.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn unnamed_connections(
        &self,
        devices: &[DeviceRecord],
    ) -> Result<Vec<UnnamedConnectionsStatus>, DbError> {
        let reports = self
            .latest_reports(devices, old_entries::STATE_REPORTS[3])?
            .into_iter();
        Ok(reports
            .map(|latest| UnnamedConnectionsStatus {
                report: serde_json::from_str(&latest.metadata_json).ok(),
                device_id: latest.device_id,
                reported_at: latest.received_at,
            })
            .collect())
    }

    /// The latest report about blocked apps from each of `devices`. A device that never sent one is left out.
    ///
    /// # Errors
    /// Returns [`DbError::Sqlite`] if the query fails.
    ///
    /// # Panics
    /// Panics if the internal `SQLite` mutex is poisoned.
    pub fn app_blocks(&self, devices: &[DeviceRecord]) -> Result<Vec<AppBlockStatus>, DbError> {
        let reports = self
            .latest_reports(devices, old_entries::STATE_REPORTS[4])?
            .into_iter();
        Ok(reports
            .map(|latest| AppBlockStatus {
                report: AppBlockReport::from_metadata(&latest.kind, &latest.metadata_json),
                device_id: latest.device_id,
                reported_at: latest.received_at,
            })
            .collect())
    }

    /// Compute a protected user's accountability digest (streak, posture score, triage, check-ins).
    ///
    /// Returns `Ok(None)` if `user_id` does not exist.
    ///
    /// # Errors
    /// Returns [`DbError`] if any underlying database query fails.
    pub fn compute_user_accountability_digest(
        &self,
        user_id: &str,
        now_ts: u64,
        window_days: u64,
    ) -> Result<Option<AccountabilityDigest>, DbError> {
        let Some(user) = self.get_user(user_id)? else {
            return Ok(None);
        };
        let days = window_days.clamp(1, 90);
        let window_start = now_ts.saturating_sub(days.saturating_mul(86_400));

        let devices = self.list_devices_for_user(user_id)?;
        let events = self.assess_events(user_id, window_start)?;
        let check_ins = self.list_check_ins_for_user(user_id, 200)?;
        let requests = self.list_requests_for_user(user_id, 200)?;

        let active_devices: Vec<&DeviceRecord> = devices
            .iter()
            .filter(|d| d.unenrolled_at.is_none() && !d.is_setup_closed())
            .collect();
        let healthy_device_count = active_devices
            .iter()
            .filter(|d| d.deadman_state == "healthy")
            .count();

        let tamper_event_count = usize::try_from(events.window_count).unwrap_or(usize::MAX);
        let high_tamper_count = usize::try_from(events.window_severe_count).unwrap_or(usize::MAX);
        let check_in_count = check_ins
            .iter()
            .filter(|ci| ci.created_at >= window_start)
            .count();
        let request_count = requests
            .iter()
            .filter(|req| req.created_at >= window_start)
            .count();

        let first_enrolled_at = active_devices
            .iter()
            .filter(|d| d.last_heartbeat_at.is_some())
            .map(|d| d.enrolled_at)
            .min();
        // Nobody knows what was among the events that ended, so the days before are not counted as clean.
        let events_deleted = self.entries_deleted(user_id)?.events;
        let clean_streak_days = first_enrolled_at
            .zip(events_deleted)
            .map(|(start, deleted)| {
                let since = [events.latest_severe_at, deleted.before];
                let streak_since = since.into_iter().flatten().fold(start, u64::max);
                now_ts.saturating_sub(streak_since) / 86_400
            });
        let protection_score =
            first_enrolled_at.map(|_| compute_protection_score(&active_devices, high_tamper_count));
        let mut root_rights = BTreeMap::new();
        for device in active_devices.iter().filter(|d| d.platform == "linux") {
            let health = self.last_health_flags(&device.id)?;
            let people_lack_root = health.and_then(|health| health.device_owner_or_mdm_active);
            root_rights.insert(device.id.as_str(), people_lack_root);
        }
        let triage = build_triage_items(&devices, &root_rights);
        let recent_check_ins = check_ins.into_iter().take(25).collect();

        Ok(Some(AccountabilityDigest {
            user_id: user.id,
            display_name: user.display_name,
            generated_at: now_ts,
            clean_streak_days,
            protection_score,
            window: WindowSummary {
                days,
                device_count: devices.len(),
                healthy_device_count,
                tamper_event_count,
                high_tamper_count,
                check_in_count,
                request_count,
            },
            silence: self.summarize_gaps(user_id, window_start, now_ts)?,
            pauses: self.summarize_pauses(user_id, window_start, now_ts)?,
            gaps: self.list_gaps_for_user(user_id, None, DIGEST_GAPS, now_ts)?,
            triage,
            recent_check_ins,
            log_checkpoint: self.latest_log_checkpoint()?,
        }))
    }
}

fn compute_protection_score(active_devices: &[&DeviceRecord], high_tamper_count: usize) -> u8 {
    let mut score: i32 = 100;
    let mut tier_penalty: i32 = 0;
    for dev in active_devices {
        if dev.protection_tier != "TIER_2_HARDENED" {
            tier_penalty = (tier_penalty + 15).min(30);
        }
        match dev.deadman_state.as_str() {
            "missing" | "tamper_suspected" => score -= 35,
            "degraded" | "unknown" => score -= 15,
            _ => {}
        }
    }
    score -= tier_penalty;
    let tamper_penalty = i32::try_from(high_tamper_count)
        .unwrap_or(i32::MAX)
        .saturating_mul(10)
        .min(40);
    score -= tamper_penalty;
    u8::try_from(score.clamp(0, 100)).unwrap_or(0)
}

fn unfinished_setup_item(dev: &DeviceRecord) -> TriageItem {
    TriageItem {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        platform: dev.platform.clone(),
        category: "deadman".to_owned(),
        severity: if dev.deadman_state == "missing" { "critical" } else { "warn" }.to_owned(),
        headline: format!("The setup of {} did not finish", dev.name),
        next_step: "It never sent a report, so it is not protected. Read what Vigil says on the device, and start Vigil there again. If it has to be set up again, create a new enrollment token. An acting ally can then close this entry, which stays in the record."
            .to_owned(),
    }
}

fn closed_setup_item(dev: &DeviceRecord, closure: &SetupClosure) -> TriageItem {
    TriageItem {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        platform: dev.platform.clone(),
        category: "setup_closed".to_owned(),
        severity: "info".to_owned(),
        headline: format!(
            "The setup of {} did not finish, and {} closed it",
            dev.name, closure.closed_by_name
        ),
        next_step: "Nothing ever arrived from this device, so it is not protected. If it reports after all, this entry opens again and every ally is told."
            .to_owned(),
    }
}

/// What is missing for the highest protection tier. `people_lack_root` is what a Linux device said about that, and
/// `None` for others. Only Android and Linux work their tier out. The others have the lower one because nobody
/// looked, so what is said about them must not sound known.
fn tier_item(dev: &DeviceRecord, people_lack_root: Option<&Option<bool>>) -> TriageItem {
    let name = &dev.name;
    let (headline, next_step) = match people_lack_root {
        Some(Some(false)) => (
            format!("Somebody who uses {name} has administrator rights, or may have them"),
            "With these rights, Vigil can be switched off. Let somebody else keep the administrator password, and give the person an account without administrator rights.",
        ),
        Some(None) => (
            format!("Vigil could not check who has administrator rights on {name}"),
            "With these rights, Vigil can be switched off. Ask who knows the administrator password. If the computer has rules for sudo that Vigil cannot read or does not understand, this message can stay although all is well.",
        ),
        Some(Some(true)) | None
            if dev.platform == "android" || dev.protection_tier == "TIER_0_NETWORK_ONLY" =>
        {
            (
                format!("Vigil can be removed too easily from {name}"),
                "Follow the hardening guide for this kind of device. On a computer, the person should not have administrator rights.",
            )
        }
        Some(Some(true)) | None => (
            format!("It is not known how easily Vigil can be removed from {name}"),
            "Vigil cannot tell this on this device yet, so this message stays. Follow the hardening guide for it. On a computer, the person should not have administrator rights.",
        ),
    };
    TriageItem {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        platform: dev.platform.clone(),
        category: "tier".to_owned(),
        severity: "warn".to_owned(),
        headline,
        next_step: next_step.to_owned(),
    }
}

/// What to do about a device that says that a part does not work. Only two systems have a command that lists the parts.
fn degraded_step(platform: &str) -> &'static str {
    match platform {
        "linux" => {
            "Some of the protection is off, or the clock of the device cannot be trusted. On the device, `vigil-daemon status` lists what does not work."
        }
        "macos" => {
            "Some of the protection is off, or the clock of the device cannot be trusted. On the device, `vigil-daemon status` or the Vigil menu lists what does not work."
        }
        _ => {
            "Some of the protection is off, or the clock of the device cannot be trusted. Check on the device that every part of Vigil is on."
        }
    }
}

/// A person who left alone was not released by the key holders. `is_released` is whether the device confirmed that its
/// protection ended.
fn left_alone_item(dev: &DeviceRecord, way: &str, is_released: bool) -> TriageItem {
    let (severity, headline) = match way {
        "after_the_wait" => (
            "warn",
            format!("Somebody left Vigil alone on {}, after the wait", dev.name),
        ),
        "without_server" => (
            "high",
            format!("Somebody left Vigil on {} without the server", dev.name),
        ),
        _ => (
            "high",
            format!(
                "Somebody left Vigil alone on {}, and it is not known how",
                dev.name
            ),
        ),
    };
    let next_step = if is_released {
        "Protection there has ended. No key holder released it. Talk to the person. To protect the device again, set it up with a new enrollment token."
    } else {
        "Protection there may have ended already. The device has not confirmed it, so it still counts as enrolled. Talk to the person."
    };
    TriageItem {
        device_id: dev.id.clone(),
        device_name: dev.name.clone(),
        platform: dev.platform.clone(),
        category: "left_alone".to_owned(),
        severity: severity.to_owned(),
        headline,
        next_step: next_step.to_owned(),
    }
}

fn build_triage_items(
    devices: &[DeviceRecord],
    root_rights: &BTreeMap<&str, Option<bool>>,
) -> Vec<TriageItem> {
    let mut items = Vec::new();
    for dev in devices {
        let is_released = dev.unenrolled_at.is_some() || dev.deadman_state == "unenrolled";
        if let Some(way) = dev.left_alone.as_ref().and_then(|left| left.way.as_deref()) {
            items.push(left_alone_item(dev, way, is_released));
            if is_released {
                continue;
            }
        }
        if is_released {
            items.push(TriageItem {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                platform: dev.platform.clone(),
                category: "unenrolled".to_owned(),
                severity: "info".to_owned(),
                headline: format!("{} ({}) cleanly unenrolled", dev.name, dev.platform),
                next_step:
                    "Set the device up again, with a new enrollment token, when protection should resume."
                        .to_owned(),
            });
            continue;
        }
        if let Some(closure) = dev.setup_closed.as_ref().filter(|_| dev.is_setup_closed()) {
            items.push(closed_setup_item(dev, closure));
            continue;
        }
        match dev.deadman_state.as_str() {
            // As urgent as the state is without the explanation.
            "missing" | "unknown" if dev.setup_unfinished => items.push(unfinished_setup_item(dev)),
            "missing" => items.push(TriageItem {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                platform: dev.platform.clone(),
                category: "deadman".to_owned(),
                severity: "critical".to_owned(),
                headline: format!("{} missed its check-in window", dev.name),
                next_step: "Find out whether the device is switched off or offline. If it is on and online, check that Vigil is running on it."
                    .to_owned(),
            }),
            "tamper_suspected" => items.push(TriageItem {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                platform: dev.platform.clone(),
                category: "tamper".to_owned(),
                severity: "critical".to_owned(),
                headline: format!("{} reported possible bypass or rule tamper", dev.name),
                next_step: "Look at the recent events together. Then check on the device that every part of Vigil is still on."
                    .to_owned(),
            }),
            "degraded" => items.push(TriageItem {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                platform: dev.platform.clone(),
                category: "deadman".to_owned(),
                severity: "warn".to_owned(),
                headline: format!("{} enforcement health is degraded", dev.name),
                next_step: degraded_step(&dev.platform).to_owned(),
            }),
            "unknown" => {
                let (headline, next_step) = if dev.last_heartbeat_at.is_none() {
                    (
                        format!("{} has not reported since it was enrolled", dev.name),
                        "Check that Vigil is running on the device and can reach the server.",
                    )
                } else {
                    (
                        format!("{} did not report whether all of its protection works", dev.name),
                        "Update Vigil on the device. Until it reports every part, do not count on its protection.",
                    )
                };
                items.push(TriageItem {
                    device_id: dev.id.clone(),
                    device_name: dev.name.clone(),
                    platform: dev.platform.clone(),
                    category: "deadman".to_owned(),
                    severity: "warn".to_owned(),
                    headline,
                    next_step: next_step.to_owned(),
                });
            }
            _ => {}
        }
        if dev.protection_tier != "TIER_2_HARDENED" {
            items.push(tier_item(dev, root_rights.get(dev.id.as_str())));
        }
    }
    items
}

/// Hash a password with Argon2id and a CSPRNG salt.
///
/// # Errors
///
/// Returns [`DbError::PasswordHash`] if Argon2id hashing fails.
pub fn hash_password(password: &str) -> Result<String, DbError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| DbError::PasswordHash(e.to_string()))
}

/// Verify a plaintext password against a stored Argon2id PHC hash.
#[must_use]
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Lowercase hex SHA-256 helper.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn master_key_check(master_key: &[u8; 32]) -> String {
    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    mac.update(b"exokomodo-vigil:master-key-check-v1");
    sha256_hex(&mac.finalize().into_bytes())
}

/// Store a moderator, whose email address is in lowercase already.
fn insert_moderator(conn: &Connection, moderator: &ModeratorRecord) -> Result<(), DbError> {
    conn
        .execute(
            "INSERT INTO moderators (id, email, display_name, password_hash, signing_pk_b64, signing_key_id, created_at, organization_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                moderator.id,
                moderator.email,
                moderator.display_name,
                moderator.password_hash,
                moderator.signing_pk_b64,
                moderator.signing_key_id,
                to_i64(moderator.created_at),
                moderator.organization_id
            ],
        )
        .map_err(|err| {
            insert_error(
                err,
                &[
                    (
                        "moderators.email",
                        "a moderator with this email address is already registered",
                    ),
                    (
                        "moderators.signing_key_id",
                        "a moderator with this signing key is already registered; each moderator needs a key of their own",
                    ),
                ],
            )
        })?;
    Ok(())
}

fn undecryptable_alert_channels(
    conn: &Connection,
    master_key: &[u8; 32],
    organization_id: &str,
) -> Result<Vec<String>, DbError> {
    let mut stmt =
        conn.prepare("SELECT id, config_enc FROM alert_channels WHERE organization_id = ?1")?;
    let rows = stmt.query_map([organization_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut ids = Vec::new();
    for row in rows {
        let (id, blob) = row?;
        if decrypt_secret(master_key, &blob).is_err() {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Encrypt secret bytes using SHA-256 CTR keystream + HMAC-SHA256 encrypt-then-MAC (`nonce[16] || ct || tag[32]`).
#[allow(clippy::missing_panics_doc)]
fn encrypt_secret(master_key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let nonce: [u8; 16] = crate::random_bytes();
    let ciphertext = xor_keystream(master_key, &nonce, plaintext);

    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    mac.update(b"exokomodo-vigil:enc-v1:");
    mac.update(&nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(16 + ciphertext.len() + 32);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// Verify HMAC-SHA256 tag and decrypt secret bytes.
#[allow(clippy::missing_panics_doc)]
fn decrypt_secret(master_key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, DbError> {
    if blob.len() < 48 {
        return Err(DbError::SecretDecryptionFailed);
    }
    let nonce = &blob[0..16];
    let tag_start = blob.len() - 32;
    let ciphertext = &blob[16..tag_start];
    let provided_tag = &blob[tag_start..];

    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    mac.update(b"exokomodo-vigil:enc-v1:");
    mac.update(nonce);
    mac.update(ciphertext);
    let expected_tag = mac.finalize().into_bytes();

    let mut diff = 0u8;
    for (a, b) in expected_tag.iter().zip(provided_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(DbError::SecretDecryptionFailed);
    }

    Ok(xor_keystream(master_key, nonce, ciphertext))
}

fn xor_keystream(master_key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in data.chunks(32).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(b"exokomodo-vigil:stream-v1:");
        hasher.update(master_key);
        hasher.update(nonce);
        hasher.update((block_idx as u64).to_be_bytes());
        let pad = hasher.finalize();
        for (b, k) in chunk.iter().zip(pad.iter()) {
            out.push(b ^ k);
        }
    }
    out
}

fn map_moderator(r: &rusqlite::Row<'_>) -> rusqlite::Result<ModeratorRecord> {
    Ok(ModeratorRecord {
        id: r.get(0)?,
        email: r.get(1)?,
        display_name: r.get(2)?,
        password_hash: r.get(3)?,
        signing_pk_b64: r.get(4)?,
        signing_key_id: r.get(5)?,
        created_at: from_i64(r.get(6)?),
        organization_id: r.get(7)?,
    })
}

fn map_device(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRecord> {
    Ok(DeviceRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        platform: r.get(3)?,
        device_pk_b64: r.get(4)?,
        offline_secret_enc: r.get(5)?,
        protection_tier: r.get(6)?,
        last_heartbeat_at: r.get::<_, Option<i64>>(7)?.map(from_i64),
        last_heartbeat_seq: from_i64(r.get(8)?),
        // An earlier version may have stored a longer one.
        heartbeat_grace_sec: from_i64(r.get(9)?).min(MAX_HEARTBEAT_GRACE_SECS),
        deadman_state: r.get(10)?,
        active_policy_version: from_i64(r.get(11)?),
        enrolled_at: from_i64(r.get(12)?),
        unenrolled_at: r.get::<_, Option<i64>>(13)?.map(from_i64),
        setup_unfinished: r.get(14)?,
        setup_closable: r.get(15)?,
        setup_closed: r
            .get::<_, Option<String>>(16)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(16, Type::Text, Box::new(e)))?,
        set_up_again: r
            .get::<_, Option<String>>(17)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(17, Type::Text, Box::new(e)))?,
        heartbeats_deleted: r
            .get::<_, Option<String>>(18)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(18, Type::Text, Box::new(e)))?,
        left_alone: r
            .get::<_, Option<String>>(19)?
            .map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(19, Type::Text, Box::new(e)))?,
    })
}

/// The last columns that [`map_device`] reads, for the device `d`.
fn setup_columns() -> String {
    format!(
        "{SETUP_UNFINISHED},
         {},
         (SELECT json_object('closed_at', c.closed_at, 'closed_by', c.closed_by,
                             'closed_by_name', m.display_name, 'reopened_at', c.reopened_at)
          FROM closed_setups c JOIN moderators m ON m.id = c.closed_by WHERE c.device_id = d.id),
         {},
         {},
         {}",
        setup_closable(),
        set_up_again::LATEST_MARK,
        end_dates::DELETED_HEARTBEATS,
        solo_exits::LEFT_ALONE
    )
}

/// Whether nothing at all ever arrived from the device `d`, and its entry was not closed or released.
/// `device_contacts` holds every device heard from since the table exists. The other tables tell of the time before.
fn setup_closable() -> String {
    format!(
        "(d.unenrolled_at IS NULL
          AND {SETUP_UNFINISHED}
          AND NOT EXISTS (SELECT 1 FROM device_contacts c WHERE c.device_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM device_release_holders h WHERE h.device_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM journal_entries j WHERE j.device_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM gateway_witness w
                          WHERE w.device_id = d.id AND w.last_dns_query_at IS NOT NULL)
          AND NOT EXISTS (SELECT 1 FROM closed_setups c WHERE c.device_id = d.id))"
    )
}

/// Whether the server has no report from the device `d`. An event of any kind but the server's own report of the
/// silence came from the device.
const SETUP_UNFINISHED: &str = "d.last_heartbeat_at IS NULL
    AND NOT EXISTS (
        SELECT 1 FROM tamper_events e WHERE e.device_id = d.id AND e.kind <> 'CRITICAL_DEADMAN'
    )
    AND NOT EXISTS (SELECT 1 FROM mdm_enrollments m WHERE m.device_id = d.id)";

const TOKEN_USED: &str = "this enrollment token was already used; ask the moderator for a new one";

fn read_usable_token(
    conn: &Connection,
    raw_token: &str,
    now_ts: u64,
) -> Result<EnrollmentTokenRecord, DbError> {
    let rec = conn
        .query_row(
            "SELECT token_hash, user_id, moderator_id, expected_tier, expires_at, consumed_at
             FROM enrollment_tokens WHERE token_hash = ?1",
            params![sha256_hex(raw_token.as_bytes())],
            |r| {
                Ok(EnrollmentTokenRecord {
                    token_hash: r.get(0)?,
                    user_id: r.get(1)?,
                    moderator_id: r.get(2)?,
                    expected_tier: r.get(3)?,
                    expires_at: from_i64(r.get(4)?),
                    consumed_at: r.get::<_, Option<i64>>(5)?.map(from_i64),
                })
            },
        )
        .optional()?
        .ok_or_else(|| {
            DbError::NotFound(
                "this server does not know the enrollment token, or it ended because the sign-in of the moderator \
                 changed; check that all of it was copied, or ask the moderator for a new one"
                    .to_owned(),
            )
        })?;
    if rec.consumed_at.is_some() {
        return Err(DbError::Conflict(TOKEN_USED.to_owned()));
    }
    if now_ts > rec.expires_at {
        return Err(DbError::Conflict(
            "this enrollment token has expired; ask the moderator for a new one".to_owned(),
        ));
    }
    if !holds_acting_role(conn, &rec.moderator_id, &rec.user_id)? {
        return Err(DbError::Conflict(
            "the moderator who created this enrollment token may no longer act for the user; ask a \
             moderator who may for a new one"
                .to_owned(),
        ));
    }
    Ok(rec)
}

/// Whether a policy for all devices of a user, signed with `moderator_key_id`, applies to any of them.
fn key_serves_user(
    conn: &Connection,
    user_id: &str,
    moderator_key_id: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) = 0 OR COALESCE(MAX(p.moderator_key_id IS NULL OR p.moderator_key_id = ?2), 0)
         FROM devices d LEFT JOIN device_moderator_pins p ON p.device_id = d.id
         WHERE d.user_id = ?1 AND d.unenrolled_at IS NULL",
        params![user_id, moderator_key_id],
        |r| r.get(0),
    )
}

fn map_policy(r: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyRecord> {
    Ok(PolicyRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        device_id: r.get(2)?,
        version: from_i64(r.get(3)?),
        payload_jcs: r.get(4)?,
        payload_sha256: r.get(5)?,
        moderator_key_id: r.get(6)?,
        signature_b64: r.get(7)?,
        created_at: from_i64(r.get(8)?),
    })
}

fn map_grant(r: &rusqlite::Row<'_>) -> rusqlite::Result<UnlockGrantRecord> {
    Ok(UnlockGrantRecord {
        id: r.get(0)?,
        device_id: r.get(1)?,
        moderator_id: r.get(2)?,
        scope_json: r.get(3)?,
        reason: r.get(4)?,
        not_before: from_i64(r.get(5)?),
        expires_at: from_i64(r.get(6)?),
        payload_jcs: r.get(7)?,
        moderator_key_id: r.get(8)?,
        signature_b64: r.get(9)?,
        revoked_at: r.get::<_, Option<i64>>(10)?.map(from_i64),
        created_at: from_i64(r.get(11)?),
    })
}

fn map_access_request(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccessRequestRecord> {
    Ok(AccessRequestRecord {
        id: r.get(0)?,
        device_id: r.get(1)?,
        user_id: r.get(2)?,
        requested_scope: r.get(3)?,
        requested_ttl_s: from_i64(r.get(4)?),
        user_reason: r.get(5)?,
        status: r.get(6)?,
        resolved_by: r.get(7)?,
        grant_id: r.get(8)?,
        created_at: from_i64(r.get(9)?),
        resolved_at: r.get::<_, Option<i64>>(10)?.map(from_i64),
    })
}

fn map_mdm_enrollment(r: &rusqlite::Row<'_>) -> rusqlite::Result<MdmEnrollmentRecord> {
    Ok(MdmEnrollmentRecord {
        udid: r.get(0)?,
        device_id: r.get(1)?,
        topic: r.get(2)?,
        push_magic: r.get(3)?,
        push_token_b64: r.get(4)?,
        unlock_token_b64: r.get(5)?,
        status: r.get(6)?,
        enrolled_at: from_i64(r.get(7)?),
        last_checkin_at: from_i64(r.get(8)?),
        checked_out_at: r.get::<_, Option<i64>>(9)?.map(from_i64),
    })
}

fn map_mdm_command(r: &rusqlite::Row<'_>) -> rusqlite::Result<MdmCommandRecord> {
    Ok(MdmCommandRecord {
        command_uuid: r.get(0)?,
        udid: r.get(1)?,
        request_type: r.get(2)?,
        payload_plist: r.get(3)?,
        status: r.get(4)?,
        response_plist: r.get(5)?,
        queued_by: r.get(6)?,
        created_at: from_i64(r.get(7)?),
        sent_at: r.get::<_, Option<i64>>(8)?.map(from_i64),
        completed_at: r.get::<_, Option<i64>>(9)?.map(from_i64),
    })
}

fn map_gateway_witness(r: &rusqlite::Row<'_>) -> rusqlite::Result<GatewayWitnessRecord> {
    Ok(GatewayWitnessRecord {
        device_id: r.get(0)?,
        home_enrolled: r.get::<_, i64>(1)? != 0,
        grace_sec: from_i64(r.get(2)?),
        last_dns_query_at: r.get::<_, Option<i64>>(3)?.map(from_i64),
        last_alerted_at: r.get::<_, Option<i64>>(4)?.map(from_i64),
    })
}

fn insert_user(
    conn: &Connection,
    organization_id: &str,
    id: &str,
    display_name: &str,
    email: Option<&str>,
    created_at: u64,
) -> Result<UserRecord, DbError> {
    let norm_email = email.map(|e| e.trim().to_ascii_lowercase());
    conn.execute(
        "INSERT INTO users (id, display_name, email, status, created_at, organization_id)
         VALUES (?1, ?2, ?3, 'active', ?4, ?5)",
        params![
            id,
            display_name,
            norm_email,
            to_i64(created_at),
            organization_id
        ],
    )
    .map_err(|err| {
        insert_error(
            err,
            &[(
                "users.email",
                "a user with this email address already exists",
            )],
        )
    })?;
    Ok(UserRecord {
        id: id.to_owned(),
        display_name: display_name.to_owned(),
        email: norm_email,
        status: "active".to_owned(),
        created_at,
    })
}

fn upsert_assignment(
    conn: &Connection,
    moderator_id: &str,
    user_id: &str,
    role: &str,
    created_at: u64,
) -> Result<ModeratorAssignment, DbError> {
    conn.execute(
        "INSERT INTO moderator_assignments (moderator_id, user_id, role, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(moderator_id, user_id) DO UPDATE SET role = excluded.role",
        params![moderator_id, user_id, role, to_i64(created_at)],
    )?;
    Ok(ModeratorAssignment {
        moderator_id: moderator_id.to_owned(),
        user_id: user_id.to_owned(),
        role: role.to_owned(),
        created_at,
    })
}

/// Whether `moderator_id` may act for `user_id` now. Whatever a moderator issued for a user is
/// checked with this when it is used, not only when it is created.
fn holds_acting_role(
    conn: &Connection,
    moderator_id: &str,
    user_id: &str,
) -> Result<bool, DbError> {
    Ok(list_assignments(conn, user_id)?
        .iter()
        .any(|a| a.moderator_id == moderator_id && is_acting_role(&a.role)))
}

/// Require that the moderator who issued an MDM enrollment secret may still act for the device's user, unless
/// the secret is bound. A device that is enrolled keeps its management when that moderator's role changes.
fn ensure_mdm_secret_usable(conn: &Connection, secret_hash: &str) -> Result<(), DbError> {
    let unbound: Option<(String, String)> = conn
        .query_row(
            "SELECT s.moderator_id, d.user_id
             FROM mdm_enrollment_secrets s JOIN devices d ON d.id = s.device_id
             WHERE s.secret_hash = ?1 AND s.udid IS NULL",
            [secret_hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match unbound {
        Some((moderator_id, user_id)) if !holds_acting_role(conn, &moderator_id, &user_id)? => {
            Err(DbError::IssuerMayNotAct)
        }
        _ => Ok(()),
    }
}

fn set_deadman_state(
    conn: &Connection,
    device_id: &str,
    state: &str,
    unenrolled_at: Option<u64>,
) -> Result<bool, DbError> {
    let updated = conn.execute(
        "UPDATE devices SET deadman_state = ?1, unenrolled_at = ?2
         WHERE id = ?3 AND unenrolled_at IS NULL",
        params![state, unenrolled_at.map(to_i64), device_id],
    )?;
    Ok(updated > 0)
}

fn active_grants(
    conn: &Connection,
    device_id: &str,
    now_ts: u64,
) -> Result<Vec<UnlockGrantRecord>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT g.id, g.device_id, g.moderator_id, g.scope_json, g.reason, g.not_before,
                g.expires_at, g.payload_jcs, g.moderator_key_id, g.signature_b64, g.revoked_at,
                g.created_at, ma.role
         FROM unlock_grants g
         JOIN devices d ON d.id = g.device_id
         JOIN moderator_assignments ma
           ON ma.moderator_id = g.moderator_id AND ma.user_id = d.user_id
         WHERE g.device_id = ?1
           AND g.revoked_at IS NULL
           AND g.not_before <= ?2
           AND g.expires_at >= ?2
         ORDER BY g.created_at ASC",
    )?;
    let rows = stmt.query_map(params![device_id, to_i64(now_ts)], |r| {
        Ok((map_grant(r)?, r.get::<_, String>(12)?))
    })?;
    let mut grants = Vec::new();
    for row in rows {
        let (grant, issuer_role) = row?;
        if is_acting_role(&issuer_role) {
            grants.push(grant);
        }
    }
    Ok(grants)
}

fn read_audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogRecord> {
    Ok(AuditLogRecord {
        id: r.get(0)?,
        actor_type: r.get(1)?,
        actor_id: r.get(2)?,
        action: r.get(3)?,
        target_id: r.get(4)?,
        details_json: r.get(5)?,
        created_at: from_i64(r.get(6)?),
    })
}

fn insert_audit(
    tx: &Transaction<'_>,
    actor_type: &str,
    actor_id: &str,
    action: &str,
    target_id: Option<&str>,
    details: &serde_json::Value,
    created_at: u64,
) -> Result<(), DbError> {
    let organization_id = organizations::of_audit_entry(tx, actor_type, actor_id, target_id)?;
    let details_json = serde_json::to_string(details)?;
    log_chain::append_audit(
        tx,
        &NewAuditEntry {
            organization_id: organization_id.as_deref(),
            actor_type,
            actor_id,
            action,
            target_id,
            details_json: &details_json,
            created_at: to_i64(created_at),
        },
    )
}

fn oldest_undelivered_mdm_command(
    conn: &Connection,
    udid: &str,
) -> Result<Option<MdmCommandRecord>, DbError> {
    conn.query_row(
        "SELECT command_uuid, udid, request_type, payload_plist, status, response_plist,
                queued_by, created_at, sent_at, completed_at
         FROM mdm_commands
         WHERE udid = ?1 AND status IN ('pending', 'not_now')
         ORDER BY created_at ASC, rowid ASC
         LIMIT 1",
        params![udid],
        map_mdm_command,
    )
    .optional()
    .map_err(DbError::from)
}

/// The stored ID of an event whose ID a device chose.
fn device_event_id(evt: &TamperEventRecord) -> String {
    format!("{}:{}", evt.device_id, evt.id)
}

/// Compare `evt` with what is stored under its ID, or return `None` if nothing is. Rows from earlier
/// versions hold the ID as the device sent it, so those of the same device are compared too.
fn find_device_event(
    conn: &Connection,
    stored_id: &str,
    evt: &TamperEventRecord,
) -> Result<Option<DeviceEventOutcome>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT device_id = ?3 AND event_ts = ?4 AND severity = ?5 AND kind = ?6
                AND metadata_json = ?7
         FROM tamper_events
         WHERE id = ?1 OR (id = ?2 AND device_id = ?3)",
    )?;
    let rows = stmt.query_map(
        params![
            stored_id,
            evt.id,
            evt.device_id,
            to_i64(evt.event_ts),
            evt.severity,
            evt.kind,
            evt.metadata_json,
        ],
        |r| r.get::<_, bool>(0),
    )?;
    let same = rows.collect::<Result<Vec<_>, _>>()?;
    Ok(if same.is_empty() {
        None
    } else if same.contains(&true) {
        Some(DeviceEventOutcome::Repeated)
    } else {
        Some(DeviceEventOutcome::Conflict)
    })
}

fn list_assignments(conn: &Connection, user_id: &str) -> Result<Vec<ModeratorAssignment>, DbError> {
    let mut stmt = conn.prepare(
        "SELECT moderator_id, user_id, role, created_at
         FROM moderator_assignments
         WHERE user_id = ?1
         ORDER BY created_at ASC, moderator_id ASC",
    )?;
    let rows = stmt.query_map(params![user_id], |r| {
        Ok(ModeratorAssignment {
            moderator_id: r.get(0)?,
            user_id: r.get(1)?,
            role: r.get(2)?,
            created_at: from_i64(r.get(3)?),
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

/// The rules for changing the role of `target` when `current` is everyone assigned to the user. Those in `signed_off`
/// cannot sign in, so they do not count as somebody who can act once `target` gives up their role.
fn check_assignment_change(
    current: &[ModeratorAssignment],
    signed_off: &[String],
    caller: &str,
    target: &str,
    new_role: &str,
) -> Result<(), AssignmentRefusal> {
    let is_primary = |id: &str| {
        current
            .iter()
            .any(|a| a.moderator_id == id && a.role == "primary")
    };
    if new_role == "primary" {
        // A user without a primary can get one from any moderator who may act for them.
        let has_primary = current.iter().any(|a| a.role == "primary");
        if has_primary && !is_primary(caller) {
            return Err(AssignmentRefusal::GrantPrimary);
        }
    } else if is_primary(target) && caller != target {
        return Err(AssignmentRefusal::PrimaryRole);
    }
    let someone_can_act = is_acting_role(new_role)
        || current.iter().any(|a| {
            a.moderator_id != target
                && is_acting_role(&a.role)
                && !signed_off.contains(&a.moderator_id)
        });
    if !someone_can_act {
        return Err(AssignmentRefusal::LastActing);
    }
    Ok(())
}

/// Fill in pins for devices enrolled before `device_moderator_pins` existed.
///
/// Enrollment stamps the consumed token and the device with the same time, so the token that enrolled a
/// device is always among the user's tokens consumed at `enrolled_at`. If those tokens came from more than
/// one moderator the pin stays unknown.
fn backfill_device_pins(conn: &Connection) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO device_moderator_pins (device_id, moderator_id, moderator_key_id, pinned_at)
         SELECT d.id, m.id, m.signing_key_id, d.enrolled_at
         FROM devices d
         JOIN enrollment_tokens t ON t.user_id = d.user_id AND t.consumed_at = d.enrolled_at
         JOIN moderators m ON m.id = t.moderator_id
         WHERE NOT EXISTS (SELECT 1 FROM device_moderator_pins p WHERE p.device_id = d.id)
         GROUP BY d.id
         HAVING COUNT(DISTINCT m.id) = 1",
        [],
    )?;
    Ok(())
}

fn resolve_request(
    conn: &Connection,
    request_id: &str,
    status: &str,
    moderator_id: &str,
    grant_id: Option<&str>,
    resolved_at: u64,
) -> Result<(), DbError> {
    let updated = conn.execute(
        "UPDATE access_requests
         SET status = ?1, resolved_by = ?2, grant_id = ?3, resolved_at = ?4
         WHERE id = ?5 AND status = 'pending'",
        params![
            status,
            moderator_id,
            grant_id,
            to_i64(resolved_at),
            request_id
        ],
    )?;
    if updated != 1 {
        return Err(DbError::Conflict(format!(
            "access request {request_id} is not pending or does not exist"
        )));
    }
    Ok(())
}

fn insert_grant(conn: &Connection, grant: &UnlockGrantRecord) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO unlock_grants (
            id, device_id, moderator_id, scope_json, reason, not_before, expires_at,
            payload_jcs, moderator_key_id, signature_b64, revoked_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
        params![
            grant.id,
            grant.device_id,
            grant.moderator_id,
            grant.scope_json,
            grant.reason,
            to_i64(grant.not_before),
            to_i64(grant.expires_at),
            grant.payload_jcs,
            grant.moderator_key_id,
            grant.signature_b64,
            to_i64(grant.created_at),
        ],
    )
    .map_err(|err| {
        insert_error(
            err,
            &[(
                "unlock_grants.id",
                "a grant with this ID was already submitted",
            )],
        )
    })?;
    Ok(())
}

fn insert_quorum_request(conn: &Connection, req: &QuorumRequestRecord) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO quorum_requests (
            id, device_id, user_id, action, reason, requested_by,
            required_approvals, status, grant_id, created_at, expires_at, resolved_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            req.id,
            req.device_id,
            req.user_id,
            req.action,
            req.reason,
            req.requested_by,
            i64::from(req.required_approvals),
            req.status,
            req.grant_id,
            to_i64(req.created_at),
            to_i64(req.expires_at),
            req.resolved_at.map(to_i64),
        ],
    )?;
    Ok(())
}

fn insert_quorum_approval(
    conn: &Connection,
    approval: &QuorumApprovalRecord,
) -> Result<Vec<QuorumApprovalRecord>, DbError> {
    let status: Option<String> = conn
        .query_row(
            "SELECT status FROM quorum_requests WHERE id = ?1",
            params![approval.quorum_id],
            |r| r.get(0),
        )
        .optional()?;
    if status.as_deref() != Some("pending") {
        return Err(DbError::Conflict(format!(
            "quorum request {} is not pending or does not exist",
            approval.quorum_id
        )));
    }
    let existing: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM quorum_approvals WHERE quorum_id = ?1 AND moderator_id = ?2",
            params![approval.quorum_id, approval.moderator_id],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_some() {
        return Err(DbError::Conflict(format!(
            "moderator {} has already approved quorum request {}",
            approval.moderator_id, approval.quorum_id
        )));
    }

    conn.execute(
        "INSERT INTO quorum_approvals (
            quorum_id, moderator_id, moderator_key_id, grant_payload_jcs, signature_b64, approved_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            approval.quorum_id,
            approval.moderator_id,
            approval.moderator_key_id,
            approval.grant_payload_jcs,
            approval.signature_b64,
            to_i64(approval.approved_at),
        ],
    )?;

    let mut stmt = conn.prepare(
        "SELECT quorum_id, moderator_id, moderator_key_id, grant_payload_jcs, signature_b64, approved_at
         FROM quorum_approvals
         WHERE quorum_id = ?1
         ORDER BY approved_at ASC, moderator_id ASC",
    )?;
    let rows = stmt.query_map(params![approval.quorum_id], map_quorum_approval)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
}

fn resolve_quorum(
    conn: &Connection,
    quorum_id: &str,
    status: &str,
    grant_id: Option<&str>,
    resolved_at: u64,
) -> Result<(), DbError> {
    let updated = conn.execute(
        "UPDATE quorum_requests
         SET status = ?1, grant_id = ?2, resolved_at = ?3
         WHERE id = ?4 AND status = 'pending'",
        params![status, grant_id, to_i64(resolved_at), quorum_id],
    )?;
    if updated != 1 {
        return Err(DbError::Conflict(format!(
            "quorum request {quorum_id} is not pending or does not exist"
        )));
    }
    Ok(())
}

fn map_quorum_request(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuorumRequestRecord> {
    let req_approvals_i64: i64 = r.get(6)?;
    Ok(QuorumRequestRecord {
        id: r.get(0)?,
        device_id: r.get(1)?,
        user_id: r.get(2)?,
        action: r.get(3)?,
        reason: r.get(4)?,
        requested_by: r.get(5)?,
        required_approvals: u32::try_from(req_approvals_i64).unwrap_or(2),
        status: r.get(7)?,
        grant_id: r.get(8)?,
        created_at: from_i64(r.get(9)?),
        expires_at: from_i64(r.get(10)?),
        resolved_at: r.get::<_, Option<i64>>(11)?.map(from_i64),
    })
}

fn map_quorum_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuorumApprovalRecord> {
    Ok(QuorumApprovalRecord {
        quorum_id: r.get(0)?,
        moderator_id: r.get(1)?,
        moderator_key_id: r.get(2)?,
        grant_payload_jcs: r.get(3)?,
        signature_b64: r.get(4)?,
        approved_at: from_i64(r.get(5)?),
    })
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn from_i64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known-answer vectors. Existing databases hold values made this way: if a vector changes,
    // stored tokens and secrets stop working. Do not update the expected value.

    #[test]
    fn known_answer_token_hash() {
        assert_eq!(
            sha256_hex(b"enrollment-token"),
            "5e75b957b47698f3c4a70bc5112890ee8a5b7f555c01e9833661fe3100282bd4"
        );
    }

    // `nonce[16] || ciphertext[40] || tag[32]`. The plaintext is longer than one keystream block.
    // The key and the stored blob live in `testdata/stored_secret_kat.json`, read at test time.

    struct StoredSecretVector {
        key: [u8; 32],
        other_key: [u8; 32],
        blob: Vec<u8>,
        plaintext: String,
    }

    fn unhex(value: &serde_json::Value) -> Vec<u8> {
        let text = value.as_str().expect("hex string");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn stored_secret_vector() -> StoredSecretVector {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/stored_secret_kat.json"
        );
        let raw = std::fs::read_to_string(path).expect("read stored secret vector");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse stored secret vector");
        StoredSecretVector {
            key: unhex(&v["key_hex"]).try_into().expect("32 bytes"),
            other_key: unhex(&v["other_key_hex"]).try_into().expect("32 bytes"),
            blob: unhex(&v["blob_hex"]),
            plaintext: v["plaintext"].as_str().expect("plaintext").to_owned(),
        }
    }

    #[test]
    fn a_password_hash_stored_by_an_earlier_version_still_verifies() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/password_hash_0_5.json"
        );
        let raw = std::fs::read_to_string(path).expect("read password vector");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse password vector");
        let input = v["input"].as_str().expect("input");
        let stored = v["stored"].as_str().expect("stored");
        assert!(verify_password(input, stored));
        let other: String = input.chars().rev().collect();
        assert!(!verify_password(&other, stored));
    }

    #[test]
    fn a_new_password_hash_verifies_and_keeps_the_stored_format() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/password_hash_0_5.json"
        );
        let raw = std::fs::read_to_string(path).expect("read password vector");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse password vector");
        let input = v["input"].as_str().expect("input");
        let stored = v["stored"].as_str().expect("stored");
        let fresh = hash_password(input).expect("hash");
        assert!(verify_password(input, &fresh));
        assert_ne!(fresh, stored);
        let prefix = |h: &str| h.rsplitn(3, '$').nth(2).map(str::to_owned);
        assert_eq!(prefix(&fresh), prefix(stored));
    }

    #[test]
    fn known_answer_stored_secret_decrypts() {
        let v = stored_secret_vector();
        assert_eq!(v.blob.len(), 88);
        assert_eq!(
            decrypt_secret(&v.key, &v.blob).expect("decrypt stored secret"),
            v.plaintext.as_bytes()
        );
    }

    #[test]
    fn known_answer_stored_secret_is_refused_when_altered_or_under_another_key() {
        let v = stored_secret_vector();
        for index in [0, 16, 87] {
            let mut altered = v.blob.clone();
            altered[index] ^= 1;
            assert!(matches!(
                decrypt_secret(&v.key, &altered),
                Err(DbError::SecretDecryptionFailed)
            ));
        }
        assert!(matches!(
            decrypt_secret(&v.other_key, &v.blob),
            Err(DbError::SecretDecryptionFailed)
        ));
    }

    #[test]
    fn encrypt_secret_round_trips() {
        let key = crate::generate_master_key();
        let blob = encrypt_secret(&key, b"secret");
        assert_eq!(decrypt_secret(&key, &blob).expect("decrypt"), b"secret");
    }

    #[test]
    fn encrypt_secret_draws_a_new_nonce_each_time() {
        let key = crate::generate_master_key();
        let [first, second] = [(); 2].map(|()| encrypt_secret(&key, b"secret"));
        assert_ne!(first[..16], second[..16]);
        assert_ne!(first[16..22], second[16..22]);
    }
}
