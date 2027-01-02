//! Pluggable accountability & tamper alert dispatchers:
//! - Signed HMAC-SHA256 Webhook (`X-Vigil-Signature: sha256=<hex>`)
//! - `ntfy` HTTP push notifier with severity-to-priority mapping
//! - SMTP email adapter (`lettre` with rustls TLS)
//! - Matrix Client-Server API adapter (`PUT /_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}`)
//! - Signal adapter (`POST /v2/send` targeting `signal-cli-rest-api`)
//! - In-memory notifier for deterministic integration tests

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{ContentCategory, TamperEventKind, TelemetrySeverity};

use crate::alert_retries::{Attempt, is_retried};
use crate::ally_deletion_alerts::{ALLY_KINDS, AllyAlert};
use crate::apns::TokenRejection;
use crate::db::{AlertChannelRecord, Database, SignInChange};
use crate::destination::{
    CONNECT_TIMEOUT, Destination, DestinationError, DestinationPolicy, HttpEndpoint,
};
use crate::email_alerts::{MailAccount, SERVER_EMAIL, read_config};
use crate::end_date_alerts::END_DATE_KINDS;
use crate::record_deletion_alerts::{DELETION_KINDS, DeletionAlert};
use crate::sign_in_switch_alerts::{SWITCH_KINDS, SwitchAlert};
use crate::solo_exit_alerts::{EXIT_KINDS, ExitAlert};

type HmacSha256 = Hmac<Sha256>;

/// Longest time that one delivery may take, from the host lookup to the answer.
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Deliveries that one [`Lane`] makes at the same time.
const LANE_CONCURRENCY: usize = 4;

/// Alerts that one [`Lane`] holds, counting those being delivered.
const LANE_CAPACITY: usize = 256;

/// What an alert is about: an event the server recorded, or a notice the server raises itself.
///
/// This type belongs to the server. Notices are not tamper events, so they are not part of the
/// [`TamperEventKind`] wire format that devices exchange. Both serialize as a plain string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AlertKind {
    /// A tamper or accountability event.
    Event(TamperEventKind),
    /// Something waiting in the console that is not a tamper event.
    Notice(NoticeKind),
}

/// Stands for the device and the user in an alert that is about neither.
pub(crate) const ABOUT_NOTHING: &str = "none";

/// Notices the server raises without a [`TamperEventKind`] behind them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NoticeKind {
    /// A device asked a moderator for an exception.
    AccessRequestSubmitted,
    /// A user posted a check-in that asks for attention.
    UserCheckInCreated,
    /// A user pressed the button on a device that asks their allies to get in touch.
    AskedToGetInTouch,
    /// A device reported an event of a kind this server does not know. The alert does not name the kind,
    /// because the device chose the text.
    UnknownEventKind,
    /// Nobody confirmed for a long time that a passcode is still held.
    HeldPasscodeCheckDue,
    /// A moderator asked to release a device, and others have to sign that.
    ReleaseRequested,
    /// Enough key holders signed the release of a device.
    ReleaseSigned,
    /// A moderator asked for a change of the key holders of a device.
    KeyHolderChangeRequested,
    /// A device pinned other key holders, as enough of the previous ones had signed.
    ReleaseKeysChanged,
    /// A moderator closed the entry of a device whose setup never finished.
    UnfinishedSetupClosed,
    /// A moderator says that a silent device was set up again under a new entry.
    DeviceMarkedSetUpAgain,
    /// Something arrived from a device after [`Self::DeviceMarkedSetUpAgain`].
    MarkedDeviceReported,
    /// The secret DNS profile of a device was used while the device sent no heartbeats.
    GatewayUsedWhileSilent,
    /// A managed Apple device did not connect after several pushes that Apple's push service took.
    MdmPushUnanswered,
    /// Apple's push service rejected the token of a managed Apple device, so the server cannot wake it.
    MdmPushTokenRejected,
    /// A moderator who enrolled devices of the user has no role any more that may act.
    EnrolledDevicesToCheck,
    /// A device was enrolled for the user.
    DeviceEnrolled,
    /// A new version of the rules loosens something for at least one device.
    RulesLoosened,
    /// The server cannot tell whether a new version of the rules loosens something.
    RulesMayBeLoosened,
    /// The weekly summary of a user's time use, gaps and pauses.
    WeeklyTimeUseDigest,
    /// Alerts that were not sent one by one, because too many of them were waiting.
    MoreAlerts,
    /// A moderator's password was changed or recovered, or a recovery code was created.
    ModeratorSignInChanged,
    /// A moderator tests one of their own channels.
    ChannelTest,
    /// A moderator has not proven their signing key for a while. Only they get it.
    KeyCheckDue,
    /// A moderator did not review a week in time. Only they get it.
    WeeklyReviewMissed,
    /// The server has seen no new copy of its database for days.
    BackupsStopped,
    /// The server saw a new copy after [`Self::BackupsStopped`].
    BackupsRunAgain,
    /// A hold that everybody concerned may know of was set.
    HoldSet,
    /// Such a hold was renewed.
    HoldRenewed,
    /// Such a hold ends soon.
    HoldEndsSoon,
    /// Such a hold ended.
    HoldEnded,
    /// A person started to leave alone.
    SoloExitStarted,
    /// The same once more, because no ally said that they have seen it.
    SoloExitStillRunning,
    /// Half of the wait is over.
    SoloExitHalfTime,
    /// The last day of the wait runs.
    SoloExitLastDay,
    /// The last day should have begun, and the device did not say so.
    SoloExitNotReported,
    /// The person cancelled on the device.
    SoloExitCancelled,
    /// Nobody confirmed in time.
    SoloExitLapsed,
    /// The person left after the wait.
    SoloExitFinished,
    /// The person left without the server.
    SoloExitWithoutServer,
    /// A device reported a finished exit that the server does not accept.
    SoloExitRefused,
    /// Somebody asked for the deletion of a person's record.
    RecordDeletionStarted,
    /// A deletion was cancelled or stopped. It never says which.
    RecordDeletionCalledOff,
    /// A record is gone.
    RecordDeleted,
    /// Somebody whom a person invited themselves came, and waits for the approval of a primary ally.
    AllyAwaitsApproval,
    /// Somebody asked for the deletion of the account of an ally. For the other allies.
    AllyDeletionStarted,
    /// The same, for the ally whose account it is.
    OwnDeletionStarted,
    /// The deletion of an account was cancelled or stopped.
    AllyDeletionCalledOff,
    /// The account of an ally is gone.
    AllyAccountDeleted,
    /// Whoever runs the server turned off the sign-in of an ally. For the other allies.
    AllySignInTurnedOff,
    /// The same, for the ally whose sign-in it is.
    OwnSignInTurnedOff,
    /// The sign-in of an ally was turned on again. For the other allies.
    AllySignInTurnedOn,
    /// The same, for the ally whose sign-in it is.
    OwnSignInTurnedOn,
    /// Data will be kept for a shorter time.
    EndDatesShorter,
    /// A shorter time that was announced does not come.
    EndDatesStay,
}

impl NoticeKind {
    /// The title of its alert, in plain words.
    const fn headline(self) -> &'static str {
        match self {
            Self::AccessRequestSubmitted => "Access request waiting",
            Self::UserCheckInCreated => "Check-in needs attention",
            Self::AskedToGetInTouch => "Somebody asks you to get in touch",
            Self::UnknownEventKind => {
                "Device reported something this server is too old to understand"
            }
            Self::HeldPasscodeCheckDue => "Held passcode is due for a check",
            Self::ReleaseRequested => "Somebody asked to release a device. Others have to sign it",
            Self::ReleaseSigned => "Enough people signed the release of a device",
            Self::KeyHolderChangeRequested => {
                "Somebody asked to change the keys that can release a device"
            }
            Self::ReleaseKeysChanged => "The keys that can release a device changed",
            Self::UnfinishedSetupClosed => "An ally closed a setup that never finished",
            Self::DeviceMarkedSetUpAgain => "An ally says that a silent device was set up again",
            Self::MarkedDeviceReported => {
                "A device is reporting, though an ally said that it was set up again"
            }
            Self::GatewayUsedWhileSilent => {
                "A silent device still looks up names through its DNS profile"
            }
            Self::MdmPushUnanswered => {
                "A managed Apple device does not answer when the server wakes it"
            }
            Self::MdmPushTokenRejected => "Apple no longer delivers wake-ups to a managed device",
            Self::EnrolledDevicesToCheck => "The role of a moderator who enrolled devices changed",
            Self::DeviceEnrolled => "A device was set up",
            Self::RulesLoosened => "New rules loosen something",
            Self::RulesMayBeLoosened => {
                "New rules, and it is unknown whether they loosen something"
            }
            Self::WeeklyTimeUseDigest => "Weekly time-use digest",
            Self::MoreAlerts => "More alerts than were sent one by one",
            Self::ModeratorSignInChanged => "The sign-in of a moderator changed",
            Self::ChannelTest => "Test: Vigil alerts reach you here",
            Self::KeyCheckDue => "Reminder: check that you still have your signing key",
            Self::WeeklyReviewMissed => "Reminder: a weekly review was missed",
            Self::BackupsStopped => "Backups of the Vigil server have stopped",
            Self::BackupsRunAgain => "Backups of the Vigil server run again",
            Self::HoldSet => "A hold was set on a record",
            Self::HoldRenewed => "A hold on a record was renewed",
            Self::HoldEndsSoon => "A hold on a record ends soon",
            Self::HoldEnded => "A hold on a record ended",
            Self::SoloExitStarted => "Somebody started to leave Vigil on a device",
            Self::SoloExitStillRunning => {
                "Somebody is leaving Vigil on a device, and no ally has seen it"
            }
            Self::SoloExitHalfTime => {
                "Somebody is leaving Vigil on a device. Half of the wait is over"
            }
            Self::SoloExitLastDay => {
                "Somebody is leaving Vigil on a device. The last day has begun"
            }
            Self::SoloExitNotReported => {
                "Somebody is leaving Vigil on a device, and it did not report the last day"
            }
            Self::SoloExitCancelled => "Somebody cancelled leaving Vigil on a device",
            Self::SoloExitLapsed => {
                "Somebody did not use the wait to leave Vigil. Protection goes on"
            }
            Self::SoloExitFinished => "Somebody left Vigil on a device. Its protection has ended",
            Self::SoloExitWithoutServer => {
                "Somebody left Vigil on a device without the server. Its protection has ended"
            }
            Self::SoloExitRefused => {
                "A device says that somebody left Vigil, but the server does not accept it"
            }
            Self::RecordDeletionStarted => "Somebody asked to delete a record",
            Self::RecordDeletionCalledOff => "The deletion of a record was called off",
            Self::RecordDeleted => "A record was deleted",
            Self::AllyAwaitsApproval => {
                "Somebody new can see a record, and waits for a primary ally to approve them"
            }
            Self::AllyDeletionStarted => "Somebody asked to delete the account of an ally",
            Self::OwnDeletionStarted => "Somebody asked to delete your account",
            Self::AllyDeletionCalledOff => "The deletion of the account of an ally was called off",
            Self::AllyAccountDeleted => "The account of an ally was deleted",
            Self::AllySignInTurnedOff => "The sign-in of an ally was turned off",
            Self::OwnSignInTurnedOff => "Your sign-in was turned off",
            Self::AllySignInTurnedOn => "The sign-in of an ally was turned on again",
            Self::OwnSignInTurnedOn => "Your sign-in was turned on again",
            Self::EndDatesShorter => "Older data will be deleted on the Vigil server",
            Self::EndDatesStay => "Older data is not deleted earlier after all",
        }
    }
}

impl AlertKind {
    /// Whether every channel that is switched on gets it, also one that is set to serious alerts only: what is about
    /// leaving alone, the deletion of a record or of the account of an ally, a sign-in that was turned off
    /// or on, how long data is kept, and an ally whom the person brought themselves.
    pub(crate) fn goes_to_every_channel(self) -> bool {
        EXIT_KINDS.contains(&self)
            || DELETION_KINDS.contains(&self)
            || ALLY_KINDS.contains(&self)
            || SWITCH_KINDS.contains(&self)
            || END_DATE_KINDS.contains(&self)
            || matches!(self, Self::Notice(NoticeKind::AllyAwaitsApproval))
    }

    /// Canonical uppercase identifier, the same as the serialized form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event(kind) => kind.as_str(),
            Self::Notice(NoticeKind::AccessRequestSubmitted) => "ACCESS_REQUEST_SUBMITTED",
            Self::Notice(NoticeKind::UserCheckInCreated) => "USER_CHECK_IN_CREATED",
            Self::Notice(NoticeKind::AskedToGetInTouch) => "ASKED_TO_GET_IN_TOUCH",
            Self::Notice(NoticeKind::UnknownEventKind) => "UNKNOWN_EVENT_KIND",
            Self::Notice(NoticeKind::HeldPasscodeCheckDue) => "HELD_PASSCODE_CHECK_DUE",
            Self::Notice(NoticeKind::ReleaseRequested) => "RELEASE_REQUESTED",
            Self::Notice(NoticeKind::ReleaseSigned) => "RELEASE_SIGNED",
            Self::Notice(NoticeKind::KeyHolderChangeRequested) => "KEY_HOLDER_CHANGE_REQUESTED",
            Self::Notice(NoticeKind::ReleaseKeysChanged) => "RELEASE_KEYS_CHANGED",
            Self::Notice(NoticeKind::UnfinishedSetupClosed) => "UNFINISHED_SETUP_CLOSED",
            Self::Notice(NoticeKind::DeviceMarkedSetUpAgain) => "DEVICE_MARKED_SET_UP_AGAIN",
            Self::Notice(NoticeKind::MarkedDeviceReported) => "MARKED_DEVICE_REPORTED",
            Self::Notice(NoticeKind::GatewayUsedWhileSilent) => "GATEWAY_USED_WHILE_SILENT",
            Self::Notice(NoticeKind::MdmPushUnanswered) => "MDM_PUSH_UNANSWERED",
            Self::Notice(NoticeKind::MdmPushTokenRejected) => "MDM_PUSH_TOKEN_REJECTED",
            Self::Notice(NoticeKind::EnrolledDevicesToCheck) => "ENROLLED_DEVICES_TO_CHECK",
            Self::Notice(NoticeKind::DeviceEnrolled) => "DEVICE_ENROLLED",
            Self::Notice(NoticeKind::RulesLoosened) => "RULES_LOOSENED",
            Self::Notice(NoticeKind::RulesMayBeLoosened) => "RULES_MAY_BE_LOOSENED",
            Self::Notice(NoticeKind::WeeklyTimeUseDigest) => "WEEKLY_TIME_USE_DIGEST",
            Self::Notice(NoticeKind::MoreAlerts) => "MORE_ALERTS",
            Self::Notice(NoticeKind::ChannelTest) => "CHANNEL_TEST",
            Self::Notice(NoticeKind::KeyCheckDue) => "KEY_CHECK_DUE",
            Self::Notice(NoticeKind::WeeklyReviewMissed) => "WEEKLY_REVIEW_MISSED",
            Self::Notice(NoticeKind::BackupsStopped) => "BACKUPS_STOPPED",
            Self::Notice(NoticeKind::BackupsRunAgain) => "BACKUPS_RUN_AGAIN",
            Self::Notice(NoticeKind::HoldSet) => "HOLD_SET",
            Self::Notice(NoticeKind::HoldRenewed) => "HOLD_RENEWED",
            Self::Notice(NoticeKind::HoldEndsSoon) => "HOLD_ENDS_SOON",
            Self::Notice(NoticeKind::HoldEnded) => "HOLD_ENDED",
            Self::Notice(NoticeKind::SoloExitStarted) => "SOLO_EXIT_STARTED",
            Self::Notice(NoticeKind::SoloExitStillRunning) => "SOLO_EXIT_STILL_RUNNING",
            Self::Notice(NoticeKind::SoloExitHalfTime) => "SOLO_EXIT_HALF_TIME",
            Self::Notice(NoticeKind::SoloExitLastDay) => "SOLO_EXIT_LAST_DAY",
            Self::Notice(NoticeKind::SoloExitNotReported) => "SOLO_EXIT_NOT_REPORTED",
            Self::Notice(NoticeKind::SoloExitCancelled) => "SOLO_EXIT_CANCELLED",
            Self::Notice(NoticeKind::SoloExitLapsed) => "SOLO_EXIT_LAPSED",
            Self::Notice(NoticeKind::SoloExitFinished) => "SOLO_EXIT_FINISHED",
            Self::Notice(NoticeKind::SoloExitWithoutServer) => "SOLO_EXIT_WITHOUT_SERVER",
            Self::Notice(NoticeKind::SoloExitRefused) => "SOLO_EXIT_REFUSED",
            Self::Notice(NoticeKind::AllyAwaitsApproval) => "ALLY_AWAITS_APPROVAL",
            Self::Notice(NoticeKind::AllyDeletionStarted) => "ALLY_DELETION_STARTED",
            Self::Notice(NoticeKind::OwnDeletionStarted) => "OWN_DELETION_STARTED",
            Self::Notice(NoticeKind::AllyDeletionCalledOff) => "ALLY_DELETION_CALLED_OFF",
            Self::Notice(NoticeKind::AllyAccountDeleted) => "ALLY_ACCOUNT_DELETED",
            Self::Notice(NoticeKind::AllySignInTurnedOff) => "ALLY_SIGN_IN_TURNED_OFF",
            Self::Notice(NoticeKind::OwnSignInTurnedOff) => "OWN_SIGN_IN_TURNED_OFF",
            Self::Notice(NoticeKind::AllySignInTurnedOn) => "ALLY_SIGN_IN_TURNED_ON",
            Self::Notice(NoticeKind::OwnSignInTurnedOn) => "OWN_SIGN_IN_TURNED_ON",
            Self::Notice(NoticeKind::RecordDeletionStarted) => "RECORD_DELETION_STARTED",
            Self::Notice(NoticeKind::RecordDeletionCalledOff) => "RECORD_DELETION_CALLED_OFF",
            Self::Notice(NoticeKind::RecordDeleted) => "RECORD_DELETED",
            Self::Notice(NoticeKind::EndDatesShorter) => "END_DATES_SHORTER",
            Self::Notice(NoticeKind::EndDatesStay) => "END_DATES_STAY",
            Self::Notice(NoticeKind::ModeratorSignInChanged) => "MODERATOR_SIGN_IN_CHANGED",
        }
    }

    const fn headline(self) -> &'static str {
        match self {
            Self::Event(kind) => event_headline(kind),
            Self::Notice(kind) => kind.headline(),
        }
    }
}

const fn event_headline(kind: TamperEventKind) -> &'static str {
    use TamperEventKind as Kind;
    match kind {
        Kind::CriticalDeadman => "Device missed its heartbeat deadline",
        Kind::GatewayWitnessMissing => "Home device silent on the DNS gateway",
        Kind::MdmProfileRemoved => "MDM profile removed",
        Kind::BrowserNotCovered => "A browser is not confirmed to be covered by Vigil",
        Kind::CategoryNotBlocked => {
            "A category that the policy denies is not blocked, or not completely"
        }
        Kind::AppLimitNotEnforced => "A strict app limit was not enforced",
        Kind::DeniedAppOpened => {
            "A denied app was open. The console says which, and what the device did"
        }
        Kind::DeniedAppNotClosed => "A denied app was open and could not be closed",
        Kind::AppNotBlocked => "An app that the policy blocks can, or may, still be opened",
        Kind::UsageNotMeasured => "Time in apps is not being measured",
        Kind::OtherProfileFound => {
            "A phone has, or may have, another user or profile that Vigil does not cover"
        }
        Kind::ProtectionTierLowered => {
            "The protection of a device can, or may, be removed more easily than before"
        }
        Kind::ExitNoticeMismatch => {
            "A device and the server do not agree about somebody leaving Vigil"
        }
        Kind::ClosedSetupReported => "A device whose setup was closed is reporting after all",
        Kind::UninstallAttempt => "An attempt to remove Vigil, or a release that was refused",
        Kind::VpnLockdownRevoked => "The VPN lockdown was turned off",
        Kind::AccessibilityRevoked => "The accessibility guard was turned off",
        Kind::FirewallRuleTamper => "The firewall rules or the list of sites have a problem",
        Kind::DaemonKilledRestarted => "Vigil was stopped and restarted",
        Kind::SafeModeBoot => "A device started in safe mode",
        Kind::ClockTamper => "The clock of a device was changed",
        Kind::PolicyRollbackAttempt => {
            "A device reported an older or conflicting set of rules or keys"
        }
        Kind::BypassDohAttempt => "A lookup past the filter was blocked",
        Kind::BypassVpnAttempt => "A VPN or Tor connection that is not allowed was blocked",
        Kind::BypassQuicAttempt => "A QUIC connection past the filter was blocked",
        Kind::BypassDnsAttempt => "A direct lookup past the filter was blocked",
        Kind::UnauthorizedBrowserLaunched => "A browser that is not allowed was opened",
        Kind::BrowsersCovered => "Browsers are covered again, or fewer have a problem",
        Kind::CategoriesChecked => "The denied categories were checked",
        Kind::AppsBlocked => "The apps that the policy blocks were checked",
        Kind::AppLimitsEnforced => "Strict app limits can be enforced",
        Kind::UnnamedConnections => "Connections to addresses without a site name were counted",
        Kind::OfflineUnlockUsed => "An offline code was used",
        Kind::CleanUnenroll => "A device was released. Vigil no longer protects it",
        Kind::LocalAiFlagged => "A device reported a content finding",
        Kind::JournalChainBroken => "The offline journal of a device did not verify",
    }
}

impl From<TamperEventKind> for AlertKind {
    fn from(kind: TamperEventKind) -> Self {
        Self::Event(kind)
    }
}

impl From<NoticeKind> for AlertKind {
    fn from(kind: NoticeKind) -> Self {
        Self::Notice(kind)
    }
}

impl PartialEq<TamperEventKind> for AlertKind {
    fn eq(&self, other: &TamperEventKind) -> bool {
        *self == Self::Event(*other)
    }
}

/// Everything an alert may say beyond its kind, severity, time, device and user.
///
/// Alerts pass through third-party services. Only numbers the server holds and identifiers the
/// server generated belong here: never text a person typed, and never metadata a device sent. The one exception
/// is the time of a content finding, and the category of [counted ones](RepeatedFindings). Neither can hold text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDetails {
    /// Nothing more. The detail is read in the console.
    None,
    /// The dead-man's switch found a device overdue.
    MissedHeartbeat {
        /// Seconds since the last heartbeat, or since enrollment.
        elapsed_sec: u64,
        /// The grace window that was exceeded.
        heartbeat_grace_sec: u64,
        /// When the last heartbeat arrived, if one ever did.
        last_heartbeat_at: Option<u64>,
        /// Sequence number of the last heartbeat.
        last_heartbeat_seq: u64,
        /// What a moderator said about it, if one did.
        set_up_again: Option<SetUpAgainNote>,
    },
    /// Several devices of one user are still silent, and moderators marked each as set up again.
    StillMissing(Vec<StillMissing>),
    /// A moderator marked a silent device as set up again.
    MarkedSetUpAgain {
        /// Moderator who did.
        moderator_id: String,
        /// The entry under which it was set up again.
        new_device_id: String,
    },
    /// A heartbeat sequence number did not increase.
    StaleSequence {
        /// Sequence number that was refused.
        incoming_seq: u64,
        /// Last accepted sequence number.
        last_heartbeat_seq: u64,
    },
    /// A device was released and reported it late. When the device says it accepted the release is in the console only.
    LateRelease {
        /// When the server handed the release to the device.
        handed_over_at: u64,
        /// When the report arrived.
        received_at: u64,
    },
    /// A home device heartbeats but sends no DNS queries to the gateway.
    GatewaySilent {
        /// When the last heartbeat arrived.
        last_heartbeat_at: u64,
        /// When the gateway last saw a query, if it ever did.
        last_dns_query_at: Option<u64>,
        /// Seconds without a query.
        silent_secs: u64,
        /// The gateway grace window that was exceeded.
        gateway_grace_sec: u64,
    },
    /// The secret DNS profile of a device answered a query after a heartbeat of the device was overdue.
    GatewayUsedWhileSilent {
        /// When the last heartbeat arrived, if one ever did.
        last_heartbeat_at: Option<u64>,
        /// When the gateway last saw a query of the device.
        last_dns_query_at: u64,
        /// How long the device may be silent.
        heartbeat_grace_sec: u64,
    },
    /// A managed Apple device did not connect after pushes that Apple took.
    MdmPushUnanswered {
        /// Pushes that Apple took since the first waiting command was queued.
        pushes_sent: u32,
        /// When that command was queued.
        waiting_since: u64,
        /// When the device last checked in or connected.
        last_checkin_at: u64,
    },
    /// Apple rejected the push token of a managed Apple device.
    MdmPushTokenRejected {
        /// The HTTP status of Apple's answer.
        apns_status: u16,
        /// Why.
        reason: TokenRejection,
        /// When the device last checked in or connected.
        last_checkin_at: u64,
    },
    /// An access request is waiting.
    AccessRequest {
        /// Server-generated request ID.
        request_id: String,
        /// The page of the request, if the operator set the server's public address.
        link: Option<String>,
    },
    /// A check-in was posted.
    CheckIn {
        /// Server-generated check-in ID.
        check_in_id: String,
    },
    /// A user asked their allies to get in touch.
    AskedToGetInTouch {
        /// The check-in that says so.
        check_in_id: String,
        /// When the button was pressed.
        asked_at: u64,
        /// When the server got it.
        received_at: u64,
    },
    /// A held passcode was not confirmed for a long time.
    HeldPasscode {
        /// The moderator who holds it.
        holder_id: String,
        /// When they last confirmed it.
        confirmed_at: u64,
    },
    /// The role of the moderator who enrolled devices no longer lets them act.
    EnrolledBy {
        /// The moderator.
        moderator_id: String,
        /// The devices that they enrolled and that were not released.
        device_ids: Vec<String>,
    },
    /// A device was enrolled.
    Enrolled {
        /// One of the platforms that the server knows, or `other`. Never the text that the device sent.
        platform: &'static str,
        /// The moderator who created the enrollment token.
        moderator_id: String,
        /// Whether the user never had another device on this server.
        is_first: bool,
    },
    /// New rules were published. This never says which settings changed.
    NewRules {
        /// The moderator who published them.
        moderator_id: String,
        /// Version of the rules.
        version: u64,
        /// How many changes loosen something.
        loosened: usize,
        /// Devices for which something was loosened.
        loosened_device_ids: Vec<String>,
        /// Devices for which the server cannot tell everything. If both lists are empty, it could not compare at all.
        unknown_device_ids: Vec<String>,
    },
    /// Further alerts of the same kind about the same device, which were counted and not sent.
    Repeated {
        /// How many there were.
        count: u64,
        /// When the first alert was sent, which is not part of the count.
        from: u64,
        /// When the last one was counted.
        to: u64,
    },
    /// Further content findings of one category, which were counted and not sent.
    RepeatedFindings(RepeatedFindings),
    /// A content finding that arrived long after it was made. Build it with [`Self::finding`].
    LateFinding {
        /// When the device made it, by its own clock.
        found_at: u64,
        /// When it arrived.
        received_at: u64,
    },
    /// An alert that is sent again, because the channel did not take it when it was raised.
    Late {
        /// For a silent device, whether it sent a heartbeat since then.
        heard_since: Option<bool>,
    },
    /// As [`Self::Late`], for [`Self::StillMissing`]. It has the IDs of the devices that were silent then.
    LateMissing(Vec<String>),
    /// Alerts that were not sent one by one, because too many were waiting for the channel.
    NotSentOneByOne {
        /// How many there were.
        count: u64,
    },
    /// A test of a channel. There is nothing to read in the console.
    Test,
    /// The moderator who gets this is asked to prove their signing key.
    KeyCheckDue,
    /// The moderator who gets this missed a weekly review.
    WeeklyReviewMissed,
    /// Backups of the server have stopped.
    BackupsStopped,
    /// Backups of the server run again.
    BackupsRunAgain,
    /// A hold was set or renewed.
    HoldOn {
        /// Days until it ends, or `None` if it has no end date.
        days_left: Option<u64>,
    },
    /// A hold ends soon.
    HoldEndsSoon {
        /// Days until then.
        days_left: u64,
    },
    /// A hold ended.
    HoldEnded,
    /// Something about a person who leaves alone.
    SoloExit(ExitAlert),
    /// Something about the deletion of a record.
    RecordDeletion(DeletionAlert),
    /// Something about the deletion of the account of an ally.
    AllyDeletion(AllyAlert),
    /// Whoever runs the server turned the sign-in of an ally off or on.
    SignInSwitch(SwitchAlert),
    /// Somebody whom the person invited themselves came.
    AllyAwaitsApproval,
    /// Something about how long data is kept, in the whole text of [`crate::end_date_alerts`].
    EndDates(String),
    /// The weekly time-use digest. It is the one alert with more text than the sign-in line.
    WeeklyTimeUse {
        /// First day of the week, `YYYY-MM-DD`.
        from: String,
        /// Last day of the week.
        to: String,
        /// What `time_use::digest_text` wrote: categories, durations, weekdays and counts, never an
        /// app, a website or anything a person or device wrote.
        summary: String,
    },
    /// The way a moderator signs in changed.
    ModeratorSignIn {
        /// The moderator whose sign-in it is.
        moderator_id: String,
        /// What happened.
        change: SignInChange,
        /// When it happened.
        changed_at: u64,
    },
    /// As [`Self::ModeratorSignIn`], sent again to a channel that did not take it. Which moderator it was is in the
    /// console.
    LateModeratorSignIn,
}

/// What the alert about a silent device says about a mark that it was set up again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetUpAgainNote {
    /// Moderator who marked it.
    pub moderator_id: String,
    /// The entry under which it was set up again.
    pub new_device_id: String,
    /// When it was marked.
    pub marked_at: u64,
    /// When the alert is raised.
    pub now: u64,
}

/// One device in [`AlertDetails::StillMissing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StillMissing {
    /// The silent device.
    pub device_id: String,
    /// Seconds since the last heartbeat, or since enrollment.
    pub elapsed_sec: u64,
    /// What a moderator said about it.
    pub note: SetUpAgainNote,
}

impl StillMissing {
    fn text(&self) -> String {
        let note = &self.note;
        format!(
            "- {}, silent for {}. {} marked it as set up again as {}, {} ago.",
            self.device_id,
            time_between(0, self.elapsed_sec),
            note.moderator_id,
            note.new_device_id,
            time_between(note.marked_at, note.now)
        )
    }

    fn metadata(devices: &[Self]) -> serde_json::Value {
        let each = devices.iter().map(|device| {
            let about = serde_json::json!({
                "device_id": device.device_id,
                "elapsed_sec": device.elapsed_sec,
            });
            with_note(about, Some(&device.note))
        });
        serde_json::json!({ "devices": each.collect::<Vec<_>>() })
    }
}

/// Stands for the device in an alert about more than one.
pub(crate) const SEVERAL_DEVICES: &str = "several-devices";

impl SetUpAgainNote {
    fn text(&self) -> String {
        format!(
            "{} marked this device as set up again as {}, {} ago. Vigil cannot check that, and this device is still \
             silent.",
            self.moderator_id,
            self.new_device_id,
            time_between(self.marked_at, self.now)
        )
    }
}

/// Add what a moderator said about a silent device to the metadata of its alert.
fn with_note(mut metadata: serde_json::Value, note: Option<&SetUpAgainNote>) -> serde_json::Value {
    if let Some(note) = note {
        metadata["set_up_again"] = serde_json::json!({
            "moderator_id": note.moderator_id,
            "new_device_id": note.new_device_id,
            "marked_at": note.marked_at,
        });
    }
    metadata
}

/// From when on an alert about a request to get in touch, or about a content finding, says that it is late.
const LATE_REPORT_SECS: u64 = 5 * 60;

/// Content findings of one category that were counted and not sent. The site and what the device did are not part
/// of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatedFindings {
    /// What they are about.
    pub category: ContentCategory,
    /// How many there were.
    pub count: u64,
    /// When the first alert was sent, which is not part of the count.
    pub from: u64,
    /// When the last one arrived.
    pub to: u64,
    /// When the first of them was made, by the clock of the device.
    pub found_from: u64,
    /// When the last of them was made.
    pub found_to: u64,
}

impl RepeatedFindings {
    fn metadata(&self) -> serde_json::Value {
        serde_json::json!({
            "repeated": self.count,
            "from": self.from,
            "to": self.to,
            "category": self.category,
            "found_from": self.found_from,
            "found_to": self.found_to,
        })
    }

    fn text(&self) -> String {
        let reports = if self.count == 1 { "report" } else { "reports" };
        let what = match self.category {
            ContentCategory::Adult => "adult content",
            ContentCategory::ProxyBypass => "looking for ways around the filter",
        };
        let arrived = format!(
            "{} more {reports} of {what} arrived within {} of the first alert.",
            self.count,
            minutes_between(self.from, self.to)
        );
        let is_late = |found_at: u64| self.from.saturating_sub(found_at) >= LATE_REPORT_SECS;
        if !is_late(self.found_from) {
            return arrived;
        }
        let first = time_between(self.found_from, self.from);
        let last = time_between(self.found_to, self.from);
        let late = if !is_late(self.found_to) {
            format!("some of them late: by its clock, the earliest was found {first}")
        } else if self.count == 1 {
            format!("it late: by its clock, it was found {first}")
        } else if first == last {
            format!("them late: by its clock, they were found {first}")
        } else {
            format!("them late: by its clock, they were found between {first} and {last}")
        };
        format!("{arrived} The device sent {late} before that alert.")
    }
}

/// The time from `from` to `to` in minutes, rounded up.
fn minutes_between(from: u64, to: u64) -> String {
    match to.saturating_sub(from).div_ceil(60).max(1) {
        1 => "1 minute".to_owned(),
        minutes => format!("{minutes} minutes"),
    }
}

/// The time from `from` to `to` in words.
fn time_between(from: u64, to: u64) -> String {
    let hours = to.saturating_sub(from) / 3_600;
    match hours {
        0 => "less than an hour".to_owned(),
        1 => "1 hour".to_owned(),
        2..48 => format!("{hours} hours"),
        _ => format!("{} days", hours / 24),
    }
}

impl AlertDetails {
    /// What the alert about a single content finding says: nothing more, unless it arrived late.
    #[must_use]
    pub const fn finding(found_at: u64, received_at: u64) -> Self {
        if received_at.saturating_sub(found_at) >= LATE_REPORT_SECS {
            Self::LateFinding {
                found_at,
                received_at,
            }
        } else {
            Self::None
        }
    }

    // One arm for each kind, so that no field is sent without being named here.
    #[allow(clippy::too_many_lines)]
    fn metadata(&self) -> serde_json::Value {
        match self {
            Self::None
            | Self::Test
            | Self::KeyCheckDue
            | Self::WeeklyReviewMissed
            | Self::BackupsStopped
            | Self::BackupsRunAgain
            | Self::EndDates(_)
            | Self::HoldEnded => serde_json::json!({}),
            Self::HoldOn { days_left } => serde_json::json!({ "days_left": days_left }),
            Self::HoldEndsSoon { days_left } => serde_json::json!({ "days_left": days_left }),
            Self::MissedHeartbeat {
                elapsed_sec,
                heartbeat_grace_sec,
                last_heartbeat_at,
                last_heartbeat_seq,
                set_up_again,
            } => with_note(
                serde_json::json!({
                    "elapsed_sec": elapsed_sec,
                    "heartbeat_grace_sec": heartbeat_grace_sec,
                    "last_heartbeat_at": last_heartbeat_at,
                    "last_heartbeat_seq": last_heartbeat_seq,
                }),
                set_up_again.as_ref(),
            ),
            Self::StillMissing(devices) => StillMissing::metadata(devices),
            Self::MarkedSetUpAgain {
                moderator_id,
                new_device_id,
            } => serde_json::json!({
                "moderator_id": moderator_id,
                "new_device_id": new_device_id,
            }),
            Self::StaleSequence {
                incoming_seq,
                last_heartbeat_seq,
            } => serde_json::json!({
                "incoming_seq": incoming_seq,
                "last_heartbeat_seq": last_heartbeat_seq,
            }),
            Self::LateRelease { handed_over_at, .. } => {
                serde_json::json!({ "reported_late": true, "handed_over_at": handed_over_at })
            }
            Self::GatewaySilent {
                last_heartbeat_at,
                last_dns_query_at,
                silent_secs,
                gateway_grace_sec,
            } => serde_json::json!({
                "last_heartbeat_at": last_heartbeat_at,
                "last_dns_query_at": last_dns_query_at,
                "silent_secs": silent_secs,
                "gateway_grace_sec": gateway_grace_sec,
            }),
            Self::GatewayUsedWhileSilent {
                last_heartbeat_at,
                last_dns_query_at,
                heartbeat_grace_sec,
            } => serde_json::json!({
                "last_heartbeat_at": last_heartbeat_at,
                "last_dns_query_at": last_dns_query_at,
                "heartbeat_grace_sec": heartbeat_grace_sec,
            }),
            Self::MdmPushUnanswered {
                pushes_sent,
                waiting_since,
                last_checkin_at,
            } => serde_json::json!({
                "pushes_sent": pushes_sent,
                "waiting_since": waiting_since,
                "last_checkin_at": last_checkin_at,
            }),
            Self::MdmPushTokenRejected {
                apns_status,
                reason,
                last_checkin_at,
            } => serde_json::json!({
                "apns_status": apns_status,
                "reason": reason.as_str(),
                "last_checkin_at": last_checkin_at,
            }),
            Self::AccessRequest { request_id, .. } => {
                serde_json::json!({ "request_id": request_id })
            }
            Self::CheckIn { check_in_id } => serde_json::json!({ "check_in_id": check_in_id }),
            Self::AskedToGetInTouch {
                check_in_id,
                asked_at,
                ..
            } => serde_json::json!({ "check_in_id": check_in_id, "asked_at": asked_at }),
            Self::HeldPasscode {
                holder_id,
                confirmed_at,
            } => serde_json::json!({ "holder_id": holder_id, "confirmed_at": confirmed_at }),
            Self::NewRules {
                moderator_id,
                version,
                loosened,
                loosened_device_ids,
                unknown_device_ids,
            } => serde_json::json!({
                "moderator_id": moderator_id,
                "version": version,
                "loosened": loosened,
                "loosened_device_ids": loosened_device_ids,
                "unknown_device_ids": unknown_device_ids,
            }),
            Self::EnrolledBy {
                moderator_id,
                device_ids,
            } => serde_json::json!({ "moderator_id": moderator_id, "device_ids": device_ids }),
            Self::Enrolled {
                platform,
                moderator_id,
                is_first,
            } => serde_json::json!({
                "platform": platform,
                "moderator_id": moderator_id,
                "first_device": is_first,
            }),
            Self::Repeated { count, from, to } => {
                serde_json::json!({ "repeated": count, "from": from, "to": to })
            }
            Self::RepeatedFindings(findings) => findings.metadata(),
            Self::LateFinding { found_at, .. } => {
                serde_json::json!({ "reported_late": true, "found_at": found_at })
            }
            Self::SoloExit(exit) => exit.metadata(),
            Self::RecordDeletion(alert) => alert.metadata(),
            Self::AllyDeletion(alert) => alert.metadata(),
            Self::SignInSwitch(alert) => alert.metadata(),
            Self::Late { .. }
            | Self::LateMissing(_)
            | Self::AllyAwaitsApproval
            | Self::ModeratorSignIn { .. }
            | Self::LateModeratorSignIn => self.more_metadata(),
            Self::NotSentOneByOne { count } => serde_json::json!({ "alert_count": count }),
            Self::WeeklyTimeUse { from, to, .. } => serde_json::json!({ "from": from, "to": to }),
        }
    }

    /// The metadata of alerts about a sign-in, and of those sent again.
    fn more_metadata(&self) -> serde_json::Value {
        match self {
            Self::Late { heard_since } => {
                serde_json::json!({ "sent_again": true, "heard_since": heard_since })
            }
            Self::LateMissing(ids) => serde_json::json!({ "sent_again": true, "device_ids": ids }),
            Self::LateModeratorSignIn => serde_json::json!({ "sent_again": true }),
            Self::ModeratorSignIn {
                moderator_id,
                change,
                changed_at,
            } => serde_json::json!({
                "moderator_id": moderator_id,
                "change": change,
                "changed_at": changed_at,
            }),
            _ => serde_json::json!({}),
        }
    }

    fn body(&self) -> String {
        const SIGN_IN: &str = "Sign in to the Vigil console to read the details.";
        match self {
            Self::WeeklyTimeUse { summary, .. } => format!("{summary}\n\n{SIGN_IN}"),
            Self::AccessRequest {
                link: Some(link), ..
            } => format!("{SIGN_IN}\n{link}"),
            Self::NewRules {
                moderator_id,
                version,
                loosened,
                loosened_device_ids,
                unknown_device_ids,
            } => {
                let mut text = format!("{moderator_id} published version {version} of the rules.");
                if !loosened_device_ids.is_empty() {
                    let settings = if *loosened == 1 {
                        "setting"
                    } else {
                        "settings"
                    };
                    let devices = short_list(loosened_device_ids);
                    let _ = write!(text, " It loosens {loosened} {settings} on {devices}.");
                }
                if !unknown_device_ids.is_empty() {
                    let devices = short_list(unknown_device_ids);
                    let more = if loosened_device_ids.is_empty() {
                        "something"
                    } else {
                        "more"
                    };
                    let _ = write!(
                        text,
                        " It is unknown whether it loosens {more} on {devices}."
                    );
                } else if loosened_device_ids.is_empty() {
                    text.push_str(" The server could not compare it with the rules before.");
                }
                format!("{text}\n{SIGN_IN}")
            }
            Self::EnrolledBy {
                moderator_id,
                device_ids,
            } => format!(
                "{moderator_id} enrolled {} and can no longer act for this person. Check that each device is \
                 still in use. This change does nothing to the devices.\n{SIGN_IN}",
                short_list(device_ids)
            ),
            Self::Enrolled {
                platform,
                moderator_id,
                is_first,
            } => format!(
                "{} {SIGN_IN}",
                enrolled_text(platform, moderator_id, *is_first)
            ),
            Self::AskedToGetInTouch {
                asked_at,
                received_at,
                ..
            } if received_at.saturating_sub(*asked_at) >= LATE_REPORT_SECS => format!(
                "This was asked {} before it arrived here, because the device could not send it earlier. {SIGN_IN}",
                time_between(*asked_at, *received_at)
            ),
            Self::LateRelease {
                handed_over_at,
                received_at,
            } => {
                let since = time_between(*handed_over_at, *received_at);
                format!(
                    "The device reported this late: the server gave it the release {since} before the report arrived. {SIGN_IN}"
                )
            }
            Self::Repeated { count, from, to } => {
                let reports = if *count == 1 { "report" } else { "reports" };
                let time = minutes_between(*from, *to);
                format!(
                    "{count} more {reports} of this kind within {time} of the first alert. {SIGN_IN}"
                )
            }
            Self::Late { heard_since } => {
                let since = match heard_since {
                    Some(true) => " The device has reported again since then.",
                    Some(false) => " The device has not reported since then.",
                    None => "",
                };
                format!("This alert could not be delivered when it was raised.{since} {SIGN_IN}")
            }
            Self::NotSentOneByOne { count } => {
                format!("Alerts that were not sent one by one: {count}. {SIGN_IN}")
            }
            Self::HoldOn { .. } | Self::HoldEndsSoon { .. } | Self::HoldEnded => {
                format!("{} {SIGN_IN}", self.hold_text())
            }
            // A former ally finds nothing more in the console.
            Self::RecordDeletion(alert @ DeletionAlert::Deleted { .. }) => alert.text(),
            _ => match self.text_before_sign_in() {
                Some(text) => format!("{text}\n{SIGN_IN}"),
                None => self.general_body().unwrap_or(SIGN_IN).to_owned(),
            },
        }
    }

    /// What an alert says about a hold. It is the same whether or not there is another hold, and never says that
    /// something will be deleted.
    fn hold_text(&self) -> String {
        const LAW: &str = "A law can stop a deletion too, and we may not be allowed to tell you.";
        let days = |count: u64| match count {
            1 => "1 day".to_owned(),
            count => format!("{count} days"),
        };
        let text = match self {
            Self::HoldOn { days_left } => {
                let end = days_left.map_or_else(
                    || "It has no end date.".to_owned(),
                    |left| format!("It ends in {}.", days(left)),
                );
                format!("While it is on, nothing of this person's record is deleted, also not on schedule. {end}")
            }
            Self::HoldEndsSoon { days_left } => format!(
                "It ends in {}. If there is a court case or an investigation, tell whoever runs the server before \
                 then. Nothing is deleted for 30 days after the end.",
                days(*days_left)
            ),
            _ => "Nothing is deleted for 30 days after the end. If there is a court case or an investigation, tell \
                  whoever runs the server now."
                .to_owned(),
        };
        format!("{text} {LAW}")
    }

    /// What an alert about devices set up again, several silent devices, a changed sign-in, leaving alone or
    /// content findings says before the line about the console.
    fn text_before_sign_in(&self) -> Option<String> {
        match self {
            Self::MissedHeartbeat { set_up_again, .. } => {
                set_up_again.as_ref().map(SetUpAgainNote::text)
            }
            Self::LateMissing(ids) => Some(format!(
                "This alert could not be delivered when it was raised. These devices were silent then:\n{}",
                ids.join("\n")
            )),
            Self::StillMissing(devices) => {
                let lines: Vec<String> = devices.iter().map(StillMissing::text).collect();
                Some(format!(
                    "{} devices of this person are still silent:\n{}\nVigil cannot check whether they were set up \
                     again.",
                    devices.len(),
                    lines.join("\n")
                ))
            }
            Self::MarkedSetUpAgain {
                moderator_id,
                new_device_id,
            } => Some(format!(
                "{moderator_id} marked it as set up again as {new_device_id}. Vigil cannot check that. The alerts \
                 about the silence go on. If you think that this is wrong, talk to them."
            )),
            Self::ModeratorSignIn {
                moderator_id,
                change,
                ..
            } => Some(sign_in_text(moderator_id, *change)),
            Self::SoloExit(exit) => Some(exit.text()),
            Self::RepeatedFindings(findings) => Some(findings.text()),
            Self::LateFinding {
                found_at,
                received_at,
            } => Some(format!(
                "The device reported this late: by its clock, this was found {} before the report arrived.",
                time_between(*found_at, *received_at)
            )),
            Self::RecordDeletion(alert) => Some(alert.text()),
            Self::AllyDeletion(alert) => Some(alert.text()),
            Self::SignInSwitch(alert) => Some(alert.text()),
            Self::GatewayUsedWhileSilent { .. } => Some(
                "The device has sent no heartbeat for longer than it may, but the DNS gateway still answers \
                 lookups through the secret profile of this device. It is probably on and in use while Vigil on it \
                 does not report."
                    .to_owned(),
            ),
            Self::MdmPushUnanswered { pushes_sent, .. } => Some(format!(
                "A command waits for this Apple device. Apple's push service took {pushes_sent} wake-ups for it, \
                 and the device has not connected to fetch the command. It may be switched off or without a \
                 network, or its management may have been changed. The server keeps trying."
            )),
            Self::MdmPushTokenRejected { reason, .. } => Some(format!(
                "Apple's push service will no longer deliver wake-ups to this device ({}). That happens when its \
                 management profile was removed or the device was erased. Commands wait until it checks in again \
                 by itself.",
                reason.as_str()
            )),
            Self::AllyAwaitsApproval => Some(NEW_ALLY_TEXT.to_owned()),
            Self::EndDates(text) => Some(text.clone()),
            _ => None,
        }
    }

    /// The whole text of a message that is about no user and no device.
    const fn general_body(&self) -> Option<&'static str> {
        Some(match self {
            Self::Test => "Someone pressed the test button. Nothing happened on a device.",
            // This and the next four can arrive days late, so they must stay true.
            Self::KeyCheckDue => {
                "This is a routine reminder about your own signing key, not about a person or a device. Your key \
                 still works. A key that nobody used for months may be gone when it is needed, so please show that you \
                 still have it. It takes a few minutes: sign in to the Vigil console, go to Signing Key, press Start a \
                 Check-Up and follow the steps on the computer that has your key. If you cannot find the key, tell the \
                 people you support and their other allies soon. Only you get this reminder, three times at most."
            }
            Self::WeeklyReviewMissed => {
                "This is a friendly reminder, not an alarm. A week of somebody you support went by without your \
                 review. That can happen, and nothing on a device changed. The week after it is over too and can \
                 still be reviewed: sign in to the Vigil console, choose the person under Daily Ally Check-In, look at \
                 the week under Weekly Review and press I Reviewed This Week. If you support several people, look at \
                 each of them. They see which weeks were reviewed, so a few words from you may help. Only you get this \
                 reminder, once for a missed week."
            }
            Self::BackupsStopped => {
                "This is about the server, not about a person or a device. The server found no new backup of its \
                 database for more than four days. If the server breaks, everything since the last backup is lost. \
                 Please tell the person who runs the server. You get one more message when backups run again."
            }
            Self::BackupsRunAgain => {
                "This is about the server, not about a person or a device. Backups of its database had stopped, and \
                 the server found a new one. You need not do anything."
            }
            Self::LateModeratorSignIn => {
                "This alert could not be delivered when it was raised. A moderator's password was changed or recovered, \
                 or a recovery code was created for them. It is about you or a moderator you share a person with. Sign \
                 in to the Vigil console to see who it was. If you did not expect this, ask them in person or by phone."
            }
            _ => return None,
        })
    }

    fn link(&self) -> Option<String> {
        match self {
            Self::AccessRequest { link, .. } => link.clone(),
            _ => None,
        }
    }
}

/// What the alert about a changed sign-in says.
fn sign_in_text(moderator_id: &str, change: SignInChange) -> String {
    let what = match change {
        SignInChange::PasswordChanged => "changed their password",
        SignInChange::RecoveredWithKey => {
            "set a new password after proving that they have their signing key"
        }
        SignInChange::RecoveryCodeCreated => {
            "can get a new password with a recovery code that whoever runs the server created. It works from 24 \
             hours after this alert at the earliest, and they can cancel it by changing their password"
        }
        SignInChange::RecoveredWithCode => {
            "got a new password with a recovery code from whoever runs the server"
        }
        SignInChange::TurnedOff => {
            "cannot sign in any more, because whoever runs the server turned that off"
        }
        SignInChange::TurnedOn => {
            "can sign in again, because whoever runs the server turned that on"
        }
    };
    let codes = if change.ends_unused_codes() {
        " Invitations, sign-in codes for a person and codes to set up a device that they made and nobody used no longer work."
    } else {
        ""
    };
    format!(
        "Moderator {moderator_id} {what}.{codes} If you did not expect this, ask them in person or by phone."
    )
}

/// What the alert about an ally whom the person brought themselves says. It names nobody.
const NEW_ALLY_TEXT: &str = "A person whom you help invited somebody themselves, who has an account now. They can see this person's record and get \
     alerts, and can change and release nothing until a primary ally approves them in the console. Nobody can tell from here \
     who they are, or that they are not the person under another email address. So talk to both before you approve anyone.";

/// What the alert about a new device says.
fn enrolled_text(platform: &str, moderator_id: &str, is_first: bool) -> String {
    let device = device_in_words(platform);
    let next = if is_first {
        "It is the first one for this person, so this is a normal part of setting up Vigil."
    } else {
        "This person had other devices here before. Nothing changed on those. If you did not expect a new one, ask the \
         person and the moderator about it."
    };
    format!("{device} was set up, with a code that {moderator_id} made. {next}")
}

/// What to call a device of one of the platforms in `known_platform`.
fn device_in_words(platform: &str) -> &'static str {
    match platform {
        "linux" => "A Linux computer",
        "macos" => "A Mac",
        "windows" => "A Windows computer",
        "ios" => "An iPhone or iPad",
        "android" => "An Android device",
        _ => "A device of an unknown kind",
    }
}

/// The first few of `ids`, and how many more there are.
fn short_list(ids: &[String]) -> String {
    const SHOWN: usize = 5;
    let shown = ids[..ids.len().min(SHOWN)].join(", ");
    match ids.len().saturating_sub(SHOWN) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// Structured alert message dispatched to Moderator notification channels.
///
/// Build it with [`AlertMessage::new`], which writes the text itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertMessage {
    /// Alert severity (`INFO`, `WARN`, `HIGH_TAMPER`, `CRITICAL_DEADMAN`).
    pub severity: TelemetrySeverity,
    /// What happened (e.g., `CRITICAL_DEADMAN`, `ACCESS_REQUEST_SUBMITTED`).
    pub kind: AlertKind,
    /// Target device identifier.
    pub device_id: String,
    /// Protected user identifier.
    pub user_id: String,
    /// Short notification headline.
    pub title: String,
    /// Where to read the detail.
    pub body: String,
    /// Authoritative Unix timestamp (seconds) when alert was emitted.
    pub timestamp: u64,
    /// The fields of [`AlertDetails`] as JSON.
    pub metadata: serde_json::Value,
    /// The page that a tap on the alert opens. It is in the body too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl AlertMessage {
    /// Build an alert whose title, body and metadata hold nothing a person or device wrote.
    #[must_use]
    pub fn new(
        severity: TelemetrySeverity,
        kind: impl Into<AlertKind>,
        device_id: impl Into<String>,
        user_id: impl Into<String>,
        timestamp: u64,
        details: &AlertDetails,
    ) -> Self {
        let kind = kind.into();
        Self {
            severity,
            kind,
            device_id: device_id.into(),
            user_id: user_id.into(),
            title: kind.headline().to_owned(),
            body: details.body(),
            timestamp,
            metadata: details.metadata(),
            link: details.link(),
        }
    }

    fn summary_line(&self) -> String {
        format!(
            "Device: {} | User: {} | Kind: {} | Time: {}",
            self.device_id,
            self.user_id,
            self.kind.as_str(),
            self.timestamp
        )
    }
}

/// The text of an `ntfy` push.
#[must_use]
pub fn ntfy_body(alert: &AlertMessage) -> String {
    format!("{}\n{}", alert.body, alert.summary_line())
}

/// The subject of an alert email.
#[must_use]
pub fn smtp_subject(alert: &AlertMessage) -> String {
    format!("[Vigil {}] {}", alert.severity.as_str(), alert.title)
}

/// The plain-text body of an alert email.
#[must_use]
pub fn smtp_body(alert: &AlertMessage) -> String {
    format!(
        "Vigil Alert\nSeverity: {}\nKind: {}\nDevice: {}\nUser: {}\nTimestamp: {}\n\n{}\n\nMetadata: {}\n",
        alert.severity.as_str(),
        alert.kind.as_str(),
        alert.device_id,
        alert.user_id,
        alert.timestamp,
        alert.body,
        alert.metadata
    )
}

/// The text of a Signal message.
#[must_use]
pub fn signal_message(alert: &AlertMessage) -> String {
    format!(
        "{}\n{}\n{}",
        smtp_subject(alert),
        alert.body,
        alert.summary_line()
    )
}

/// The content of a Matrix `m.room.message` event.
#[must_use]
pub fn matrix_payload(alert: &AlertMessage) -> serde_json::Value {
    let html_body = format!(
        "<b>[Vigil {}]</b> {}<br/>{}<br/><code>device={} user={} kind={} time={}</code>",
        html_escape(alert.severity.as_str()),
        html_escape(&alert.title),
        html_escape(&alert.body),
        html_escape(&alert.device_id),
        html_escape(&alert.user_id),
        html_escape(alert.kind.as_str()),
        alert.timestamp,
    );
    serde_json::json!({
        "msgtype": "m.text",
        "body": signal_message(alert),
        "format": "org.matrix.custom.html",
        "formatted_body": html_body,
    })
}

/// Errors emitted while delivering alerts.
///
/// They end up in logs, so a message never contains the path, query or credentials of a destination,
/// or anything the other server wrote.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// Failed to serialize alert payload.
    #[error("alert serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    /// HTTP delivery error (`Webhook` or `ntfy`).
    #[error("HTTP notification failed: {0}")]
    Http(String),

    /// The destination answered with something other than success.
    #[error("HTTP notification failed: endpoint returned HTTP {status}")]
    Refused {
        /// The status of the answer.
        status: reqwest::StatusCode,
        /// The seconds in its `Retry-After`. The form with a date is not read.
        retry_after: Option<u64>,
    },

    /// SMTP email delivery error.
    #[error("SMTP notification failed: {0}")]
    Smtp(String),

    /// The server may not contact the destination.
    #[error("alert not sent: {0}")]
    Destination(#[from] DestinationError),

    /// The delivery took longer than [`DELIVERY_TIMEOUT`].
    #[error("the destination did not answer in time")]
    TimedOut,

    /// The server stopped before the delivery began.
    #[error("the server stopped before the alert was sent")]
    Stopped,
}

impl From<reqwest::Error> for NotifyError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err.without_url().to_string())
    }
}

impl From<lettre::transport::smtp::Error> for NotifyError {
    fn from(err: lettre::transport::smtp::Error) -> Self {
        // The full text can quote the reply, and replies often repeat the recipient's address.
        Self::Smtp(match err.status() {
            Some(code) => format!("mail server replied {code}"),
            None if err.is_timeout() => "mail server timed out".to_owned(),
            None if err.is_tls() => "TLS with the mail server failed".to_owned(),
            None => "connection to the mail server failed".to_owned(),
        })
    }
}

/// Async notification adapter interface.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Human-readable adapter name.
    fn name(&self) -> &'static str;

    /// Where alerts go, for an adapter that connects to another server.
    fn destination(&self) -> Option<&Destination> {
        None
    }

    /// Deliver a single [`AlertMessage`].
    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError>;
}

/// Compute `X-Vigil-Signature` header value (`sha256=<lowercase-hex-hmac>`).
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn compute_webhook_signature(secret: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key length");
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256=");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Verify an incoming `X-Vigil-Signature: sha256=<hex>` header in constant time.
#[must_use]
pub fn verify_webhook_signature(secret: &[u8], payload: &[u8], header_value: &str) -> bool {
    let expected = compute_webhook_signature(secret, payload);
    constant_time_str_eq(&expected, header_value.trim())
}

/// Map Vigil [`TelemetrySeverity`] to `ntfy` priority (`1..=5`, with `CRITICAL_DEADMAN -> 5`).
#[must_use]
pub const fn ntfy_priority(severity: TelemetrySeverity) -> &'static str {
    match severity {
        TelemetrySeverity::Info => "2",
        TelemetrySeverity::Warn => "3",
        TelemetrySeverity::HighTamper => "4",
        TelemetrySeverity::CriticalDeadman => "5",
    }
}

/// Send an alert request, and treat any answer other than success as a failure. That includes a
/// redirect, which is never followed.
async fn deliver(request: RequestBuilder) -> Result<(), NotifyError> {
    let response = request.send().await?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        let retry_after = response.headers().get(reqwest::header::RETRY_AFTER);
        Err(NotifyError::Refused {
            status,
            retry_after: retry_after
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse().ok()),
        })
    }
}

/// Signed HMAC-SHA256 HTTP webhook notifier (`X-Vigil-Signature: sha256=<hmac>`).
#[derive(Clone)]
pub struct WebhookNotifier {
    endpoint: HttpEndpoint,
    secret: Vec<u8>,
}

impl WebhookNotifier {
    /// Create a new signed webhook notifier.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::Invalid`] if `url` is not a web address.
    pub fn new(
        url: &str,
        secret: impl Into<Vec<u8>>,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        Ok(Self {
            endpoint: HttpEndpoint::parse(url, policy)?,
            secret: secret.into(),
        })
    }
}

#[async_trait]
impl Notifier for WebhookNotifier {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn destination(&self) -> Option<&Destination> {
        Some(&self.endpoint.destination)
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let body = serde_json::to_vec(alert)?;
        let sig = compute_webhook_signature(&self.secret, &body);
        let client = self.endpoint.client().await?;
        deliver(
            client
                .post(self.endpoint.url.clone())
                .header("Content-Type", "application/json")
                .header("X-Vigil-Signature", sig)
                .body(body),
        )
        .await
    }
}

/// `ntfy` HTTP push notifier supporting self-hosted servers and `ntfy.sh`.
#[derive(Clone)]
pub struct NtfyNotifier {
    endpoint: HttpEndpoint,
    bearer_token: Option<String>,
}

impl NtfyNotifier {
    /// Create a new `ntfy` notifier targeting `{base_url}/{topic}`, with the topic percent-encoded.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::Invalid`] if `base_url` is not a web address without a query.
    pub fn new(
        base_url: &str,
        topic: &str,
        bearer_token: Option<String>,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        Ok(Self {
            endpoint: HttpEndpoint::under(base_url, &[topic], policy)?,
            bearer_token,
        })
    }
}

#[async_trait]
impl Notifier for NtfyNotifier {
    fn name(&self) -> &'static str {
        "ntfy"
    }

    fn destination(&self) -> Option<&Destination> {
        Some(&self.endpoint.destination)
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let tags = match alert.severity {
            TelemetrySeverity::CriticalDeadman => "rotating_light,vigil",
            TelemetrySeverity::HighTamper => "warning,shield,vigil",
            TelemetrySeverity::Warn => "bell,vigil",
            TelemetrySeverity::Info => "information_source,vigil",
        };

        let client = self.endpoint.client().await?;
        let mut req = client
            .post(self.endpoint.url.clone())
            .header("Title", &alert.title)
            .header("Priority", ntfy_priority(alert.severity))
            .header("Tags", tags)
            .body(ntfy_body(alert));

        if let Some(ref link) = alert.link {
            req = req.header("Click", link);
        }
        if let Some(ref token) = self.bearer_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        deliver(req).await
    }
}

/// Configuration for [`SmtpNotifier`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    /// SMTP server hostname (e.g., `smtp.example.org`).
    pub host: String,
    /// SMTP port (e.g., `587` for STARTTLS). Port `465` always uses implicit TLS.
    pub port: u16,
    /// Optional SMTP authentication username.
    pub username: Option<String>,
    /// Optional SMTP authentication password.
    pub password: Option<String>,
    /// Sender email address (`From`).
    pub from: String,
    /// Recipient Moderator email address (`To`).
    pub to: String,
    /// Require STARTTLS when `true`. Otherwise nothing is encrypted, except on port `465`, and the
    /// operator has to allow the destination.
    #[serde(default = "default_true")]
    pub starttls: bool,
}

const fn default_true() -> bool {
    true
}

/// Port on which a mail server expects TLS from the first byte.
const SMTP_IMPLICIT_TLS_PORT: u16 = 465;

/// SMTP email notifier using `lettre` (`tokio1-rustls-tls`, zero OpenSSL dependency).
#[derive(Clone)]
pub struct SmtpNotifier {
    config: SmtpConfig,
    destination: Destination,
    policy: Arc<DestinationPolicy>,
}

impl SmtpNotifier {
    /// Create a new SMTP email notifier.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::Invalid`] if the configured host is not a host name or address.
    pub fn new(
        config: SmtpConfig,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        let encrypted = config.starttls || config.port == SMTP_IMPLICIT_TLS_PORT;
        Ok(Self {
            destination: Destination::smtp(&config.host, config.port, encrypted)?,
            config,
            policy,
        })
    }

    /// The mail server that this sends through.
    pub(crate) const fn mail_server(&self) -> &Destination {
        &self.destination
    }

    /// TLS settings that check the certificate against the configured host, not the address used.
    fn tls(&self) -> Result<Tls, NotifyError> {
        let parameters = || TlsParameters::new(self.destination.host().to_owned());
        Ok(if self.config.port == SMTP_IMPLICIT_TLS_PORT {
            Tls::Wrapper(parameters()?)
        } else if self.config.starttls {
            Tls::Required(parameters()?)
        } else {
            Tls::None
        })
    }

    /// Send one plain-text email.
    pub(crate) async fn send_text(&self, subject: String, body: String) -> Result<(), NotifyError> {
        let email = Message::builder()
            .from(
                self.config
                    .from
                    .parse()
                    .map_err(|_| NotifyError::Smtp("invalid from address".to_owned()))?,
            )
            .to(self
                .config
                .to
                .parse()
                .map_err(|_| NotifyError::Smtp("invalid to address".to_owned()))?)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|_| NotifyError::Smtp("failed to build email".to_owned()))?;
        let tls = self.tls()?;

        let mut result = Err(DestinationError::Unresolved.into());
        for address in self.policy.check(&self.destination).await? {
            // Given an address instead of a name, `lettre` has nothing left to look up.
            let mut builder =
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(address.ip().to_string())
                    .port(address.port())
                    .timeout(Some(CONNECT_TIMEOUT))
                    .tls(tls.clone());
            if let (Some(user), Some(pass)) = (&self.config.username, &self.config.password) {
                builder = builder.credentials(Credentials::new(user.clone(), pass.clone()));
            }
            match builder.build().send(email.clone()).await {
                Ok(_) => return Ok(()),
                // The mail server refused, so its other addresses would too.
                Err(err) if err.status().is_some() => return Err(err.into()),
                Err(err) => result = Err(err.into()),
            }
        }
        result
    }
}

#[async_trait]
impl Notifier for SmtpNotifier {
    fn name(&self) -> &'static str {
        "smtp"
    }

    fn destination(&self) -> Option<&Destination> {
        Some(&self.destination)
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        self.send_text(smtp_subject(alert), smtp_body(alert)).await
    }
}

/// Configuration for [`MatrixNotifier`] targeting the Matrix Client-Server API v3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixConfig {
    /// Matrix homeserver base URL (e.g., `https://matrix.example.org`).
    pub homeserver_url: String,
    /// Target private Moderator room ID (e.g., `!abc123:matrix.example.org`).
    pub room_id: String,
    /// Matrix bot/moderator access token sent as `Authorization: Bearer <token>`.
    pub access_token: String,
}

/// Matrix Client-Server API notifier (`PUT /_matrix/client/v3/rooms/{room_id}/send/m.room.message/{txn_id}`).
#[derive(Clone)]
pub struct MatrixNotifier {
    endpoint: HttpEndpoint,
    access_token: String,
}

impl MatrixNotifier {
    /// Create a new Matrix room notifier.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::Invalid`] if the homeserver URL is not a web address without a
    /// query.
    pub fn new(
        config: MatrixConfig,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        let path = [
            "_matrix",
            "client",
            "v3",
            "rooms",
            &config.room_id,
            "send",
            "m.room.message",
        ];
        Ok(Self {
            endpoint: HttpEndpoint::under(&config.homeserver_url, &path, policy)?,
            access_token: config.access_token,
        })
    }
}

#[async_trait]
impl Notifier for MatrixNotifier {
    fn name(&self) -> &'static str {
        "matrix"
    }

    fn destination(&self) -> Option<&Destination> {
        Some(&self.endpoint.destination)
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let txn_id = format!("vigil_{}", Uuid::new_v4().simple());
        let mut url = self.endpoint.url.clone();
        url.path_segments_mut()
            .map_err(|()| DestinationError::Invalid)?
            .push(&txn_id);
        let client = self.endpoint.client().await?;
        deliver(
            client
                .put(url)
                .bearer_auth(&self.access_token)
                .json(&matrix_payload(alert)),
        )
        .await
    }
}

/// Configuration for [`SignalNotifier`] targeting self-hosted `signal-cli-rest-api`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalConfig {
    /// Base URL of `signal-cli-rest-api` (e.g., `https://signal.example.org`).
    pub api_url: String,
    /// Registered sender phone number in E.164 format (e.g., `+15550001111`).
    pub sender_number: String,
    /// Recipient Moderator phone numbers or group IDs.
    pub recipients: Vec<String>,
    /// Optional Bearer authentication token if fronted by a reverse proxy.
    #[serde(default)]
    pub bearer_token: Option<String>,
}

/// Signal notifier dispatching via `POST /v2/send` on self-hosted `signal-cli-rest-api`.
#[derive(Clone)]
pub struct SignalNotifier {
    config: SignalConfig,
    endpoint: HttpEndpoint,
}

impl SignalNotifier {
    /// Create a new Signal notifier.
    ///
    /// # Errors
    ///
    /// Returns [`DestinationError::Invalid`] if the API URL is not a web address without a query.
    pub fn new(
        config: SignalConfig,
        policy: Arc<DestinationPolicy>,
    ) -> Result<Self, DestinationError> {
        Ok(Self {
            endpoint: HttpEndpoint::under(&config.api_url, &["v2", "send"], policy)?,
            config,
        })
    }
}

#[async_trait]
impl Notifier for SignalNotifier {
    fn name(&self) -> &'static str {
        "signal"
    }

    fn destination(&self) -> Option<&Destination> {
        Some(&self.endpoint.destination)
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        let payload = serde_json::json!({
            "message": signal_message(alert),
            "number": self.config.sender_number,
            "recipients": self.config.recipients,
        });
        let client = self.endpoint.client().await?;
        let mut req = client.post(self.endpoint.url.clone()).json(&payload);
        if let Some(ref token) = self.config.bearer_token {
            req = req.bearer_auth(token);
        }
        deliver(req).await
    }
}

/// Build a concrete [`Notifier`] from a persisted [`AlertChannelRecord`].
///
/// Supports `"webhook"`, `"ntfy"`, `"email"`/`"smtp"`, `"matrix"`, and `"signal"`.
///
/// # Errors
///
/// Returns an explanatory error string if the channel kind is unsupported or its JSON
/// configuration is missing required fields or names no valid destination. The string can quote the
/// configuration, so return it to the moderator who sent it and do not log it.
pub fn build_notifier_from_channel(
    record: &AlertChannelRecord,
    policy: &Arc<DestinationPolicy>,
) -> Result<Arc<dyn Notifier>, String> {
    let policy = Arc::clone(policy);
    let invalid = |err: DestinationError| err.to_string();
    let config_json = record
        .config_json
        .as_deref()
        .ok_or_else(|| "the stored settings cannot be decrypted".to_owned())?;
    let cfg: serde_json::Value = serde_json::from_str(config_json).map_err(|e| e.to_string())?;
    match record.kind.as_str() {
        "webhook" => {
            let url = cfg
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "webhook channel requires 'url'".to_owned())?;
            let secret = cfg
                .get("secret")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "webhook channel requires 'secret'".to_owned())?;
            let notifier = WebhookNotifier::new(url, secret.as_bytes(), policy).map_err(invalid)?;
            Ok(Arc::new(notifier))
        }
        "ntfy" => {
            let base_url = cfg
                .get("base_url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("https://ntfy.sh");
            let topic = cfg
                .get("topic")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "ntfy channel requires 'topic'".to_owned())?;
            if !is_ntfy_topic(topic) {
                return Err("ntfy topic must be 1 to 64 letters, digits, '-' or '_'".to_owned());
            }
            let token = cfg
                .get("bearer_token")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            check_token(token.as_deref())?;
            let notifier = NtfyNotifier::new(base_url, topic, token, policy).map_err(invalid)?;
            Ok(Arc::new(notifier))
        }
        "email" | "smtp" => {
            let smtp_cfg: SmtpConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid SMTP config: {e}"))?;
            check_mailboxes(&smtp_cfg)?;
            Ok(Arc::new(
                SmtpNotifier::new(smtp_cfg, policy).map_err(invalid)?,
            ))
        }
        "matrix" => {
            let matrix_cfg: MatrixConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid Matrix config: {e}"))?;
            if matrix_cfg.homeserver_url.trim().is_empty()
                || matrix_cfg.room_id.trim().is_empty()
                || matrix_cfg.access_token.trim().is_empty()
            {
                return Err(
                    "matrix channel requires non-empty homeserver_url, room_id, and access_token"
                        .to_owned(),
                );
            }
            if !matrix_cfg.room_id.starts_with('!') {
                return Err("matrix room_id must start with '!'".to_owned());
            }
            check_token(Some(&matrix_cfg.access_token))?;
            Ok(Arc::new(
                MatrixNotifier::new(matrix_cfg, policy).map_err(invalid)?,
            ))
        }
        "signal" => {
            let signal_cfg: SignalConfig =
                serde_json::from_value(cfg).map_err(|e| format!("invalid Signal config: {e}"))?;
            if signal_cfg.api_url.trim().is_empty()
                || signal_cfg.sender_number.trim().is_empty()
                || signal_cfg.recipients.is_empty()
            {
                return Err(
                    "signal channel requires non-empty api_url, sender_number, and recipients"
                        .to_owned(),
                );
            }
            if !is_e164(&signal_cfg.sender_number) {
                return Err(
                    "signal sender_number must be in E.164 format, such as +15550001111".to_owned(),
                );
            }
            if !signal_cfg.recipients.iter().all(|r| is_token(r)) {
                return Err(
                    "signal recipients must be numbers or group IDs without spaces".to_owned(),
                );
            }
            check_token(signal_cfg.bearer_token.as_deref())?;
            Ok(Arc::new(
                SignalNotifier::new(signal_cfg, policy).map_err(invalid)?,
            ))
        }
        other => Err(format!("unsupported alert channel kind '{other}'")),
    }
}

/// Whether `topic` is a name that `ntfy` accepts.
fn is_ntfy_topic(topic: &str) -> bool {
    (1..=64).contains(&topic.len())
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether `number` is a phone number in E.164 format.
fn is_e164(number: &str) -> bool {
    number.strip_prefix('+').is_some_and(|digits| {
        (2..=15).contains(&digits.len())
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Whether `text` is printable ASCII without spaces, as a credential or identifier sent in a header
/// must be.
fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic())
}

/// Refuse sender and recipient addresses that do not parse, before anything is sent.
fn check_mailboxes(config: &SmtpConfig) -> Result<(), String> {
    for (name, address) in [("from", &config.from), ("to", &config.to)] {
        if address.parse::<Mailbox>().is_err() {
            return Err(format!("invalid {name} address"));
        }
    }
    Ok(())
}

fn check_token(token: Option<&str>) -> Result<(), String> {
    match token {
        Some(token) if !is_token(token) => {
            Err("the token must be printable ASCII without spaces".to_owned())
        }
        _ => Ok(()),
    }
}

/// Thread-safe in-memory notifier recording every dispatched [`AlertMessage`] for tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryNotifier {
    alerts: Arc<Mutex<Vec<AlertMessage>>>,
}

impl MemoryNotifier {
    /// Create a fresh empty [`MemoryNotifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded alerts.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn snapshot(&self) -> Vec<AlertMessage> {
        self.alerts.lock().expect("memory notifier lock").clone()
    }

    /// Clear all recorded alerts.
    #[allow(clippy::missing_panics_doc)]
    pub fn clear(&self) {
        self.alerts.lock().expect("memory notifier lock").clear();
    }
}

#[async_trait]
impl Notifier for MemoryNotifier {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn send(&self, alert: &AlertMessage) -> Result<(), NotifyError> {
        self.alerts
            .lock()
            .expect("memory notifier lock")
            .push(alert.clone());
        Ok(())
    }
}

type NotifierSink = (TelemetrySeverity, Arc<dyn Notifier>);

/// Deliver `alert`, giving up after [`DELIVERY_TIMEOUT`].
async fn send_in_time(notifier: &dyn Notifier, alert: &AlertMessage) -> Result<(), NotifyError> {
    tokio::time::timeout(DELIVERY_TIMEOUT, notifier.send(alert))
        .await
        .unwrap_or(Err(NotifyError::TimedOut))
}

/// The alerts waiting for one channel that share a [`LaneKey`]. Alerts in one lane neither delay those in
/// another nor take their place.
struct Lane {
    slots: Semaphore,
    load: Mutex<LaneLoad>,
}

#[derive(Default)]
struct LaneLoad {
    held: usize,
    /// Alerts refused because the lane was full, until they are written to the audit log.
    refused: u64,
    /// Refused alerts that the channel was not told about.
    untold: Option<Untold>,
    /// Whether a message about the untold alerts is waiting.
    telling: bool,
}

/// Refused alerts of one lane.
#[derive(Clone, Copy)]
struct Untold {
    count: u64,
    /// The highest severity among them.
    severity: TelemetrySeverity,
    /// When the last one was raised.
    at: u64,
}

impl Untold {
    fn and(self, earlier: Option<Self>) -> Self {
        earlier.map_or(self, |e| Self {
            count: self.count + e.count,
            severity: self.severity.max(e.severity),
            at: self.at.max(e.at),
        })
    }
}

/// Who raised an alert.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// A device reported an event.
    Device,
    /// The server found something itself, or a person did something on it.
    Server,
}

/// Which lane an alert waits in. Each device has its own for the events that it reports, and each kind of
/// alert that the server raises has its own for each device. Severe alerts are apart from the others.
#[derive(Clone, PartialEq, Eq, Hash)]
struct LaneKey {
    channel_id: String,
    user_id: String,
    device_id: String,
    /// The kind, if the server raised it.
    kind: Option<&'static str>,
    severe: bool,
}

impl LaneKey {
    fn new(channel_id: &str, alert: &AlertMessage, origin: Origin) -> Self {
        // The server accepts the report of a release only if it holds the signatures for it.
        let release = alert.kind == AlertKind::Event(TamperEventKind::CleanUnenroll);
        Self {
            channel_id: channel_id.to_owned(),
            user_id: alert.user_id.clone(),
            device_id: alert.device_id.clone(),
            kind: (origin == Origin::Server || release).then(|| alert.kind.as_str()),
            severe: alert.severity >= TelemetrySeverity::HighTamper,
        }
    }
}

#[derive(Default)]
struct Lanes {
    open: HashMap<LaneKey, Arc<Lane>>,
    stopped: bool,
}

/// Deliveries to the channels of moderators. They run in tasks of their own, so that nothing waits for
/// a destination.
#[derive(Default)]
struct DeliveryQueue {
    lanes: Mutex<Lanes>,
    /// How many alerts are held in all lanes together.
    held: watch::Sender<usize>,
    /// Alerts that reached a destination, since the server started.
    delivered: AtomicU64,
    /// Alerts that a destination did not take, or that could not be sent, since the server started.
    failed: AtomicU64,
    /// Alerts refused because their lane was full, since the server started.
    dropped: AtomicU64,
}

/// Counts of alert deliveries since the server started, and the state of the queue now. Holds no alert
/// and no destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryStats {
    /// Alerts that reached a destination.
    pub delivered: u64,
    /// Alerts that a destination did not take, or that could not be sent.
    pub failed: u64,
    /// Alerts refused because too many were waiting for their channel.
    pub dropped: u64,
    /// Alerts waiting for a channel or being delivered now.
    pub waiting: usize,
    /// Whether the dispatcher was stopped and begins no more deliveries.
    pub stopped: bool,
}

/// An alert's place in its lane, given up on drop.
struct Place {
    queue: Arc<DeliveryQueue>,
    lane: Arc<Lane>,
    key: LaneKey,
}

impl DeliveryQueue {
    /// Take a place for `alert`, or count it as refused if the lane is full.
    fn enter(self: &Arc<Self>, key: LaneKey, alert: &AlertMessage) -> Option<Place> {
        let mut lanes = self.lanes.lock().expect("lanes lock");
        let stopped = lanes.stopped;
        let lane = Arc::clone(lanes.open.entry(key.clone()).or_insert_with(|| {
            let slots = Semaphore::new(LANE_CONCURRENCY);
            if stopped {
                slots.close();
            }
            Arc::new(Lane {
                slots,
                load: Mutex::default(),
            })
        }));
        {
            let mut load = lane.load.lock().expect("lane lock");
            if load.held >= LANE_CAPACITY {
                load.refused += 1;
                let refused = Untold {
                    count: 1,
                    severity: alert.severity,
                    at: alert.timestamp,
                };
                load.untold = Some(refused.and(load.untold));
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            load.held += 1;
        }
        self.held.send_modify(|held| *held += 1);
        Some(Place {
            queue: Arc::clone(self),
            lane,
            key,
        })
    }
}

impl DeliveryQueue {
    /// Count the outcome of one delivery.
    fn count<T, E>(&self, result: &Result<T, E>) {
        let counter = if result.is_ok() {
            &self.delivered
        } else {
            &self.failed
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

impl Place {
    /// Wait for a slot, then deliver.
    async fn deliver(
        &self,
        notifier: &dyn Notifier,
        alert: &AlertMessage,
    ) -> Result<(), NotifyError> {
        let result = match self.lane.slots.acquire().await {
            Ok(_slot) => send_in_time(notifier, alert).await,
            Err(_) => Err(NotifyError::Stopped),
        };
        self.queue.count(&result);
        result
    }

    /// Alerts refused since the last call. Whoever holds a place has to record them.
    fn take_refused(&self) -> u64 {
        std::mem::take(&mut self.lane.load.lock().expect("lane lock").refused)
    }

    /// A place at the end of the lane for the message about refused alerts, if there are any and no such
    /// message is waiting. There is always room for this one.
    fn follow_up(&self) -> Option<Self> {
        {
            let mut load = self.lane.load.lock().expect("lane lock");
            if load.untold.is_none() || load.telling {
                return None;
            }
            load.telling = true;
            load.held += 1;
        }
        self.queue.held.send_modify(|held| *held += 1);
        Some(Self {
            queue: Arc::clone(&self.queue),
            lane: Arc::clone(&self.lane),
            key: self.key.clone(),
        })
    }

    /// Wait for a slot, then say how many alerts were refused until now. If that fails, they count for the
    /// next message.
    async fn deliver_follow_up(
        self,
        db: &Database,
        channel: &AlertChannelRecord,
        to: &dyn Notifier,
    ) {
        let slot = self.lane.slots.acquire().await;
        let untold = {
            let mut load = self.lane.load.lock().expect("lane lock");
            load.telling = false;
            load.untold.take()
        };
        let Some(untold) = untold else { return };
        let alert = AlertMessage::new(
            untold.severity,
            NoticeKind::MoreAlerts,
            self.key.device_id.clone(),
            self.key.user_id.clone(),
            untold.at,
            &AlertDetails::NotSentOneByOne {
                count: untold.count,
            },
        );
        let result = match slot {
            Ok(_slot) => send_in_time(to, &alert).await,
            Err(_) => Err(NotifyError::Stopped),
        };
        self.queue.count(&result);
        if let Err(err) = &result {
            record_failed_delivery(db, channel, to, err, &alert);
            let mut load = self.lane.load.lock().expect("lane lock");
            load.untold = Some(untold.and(load.untold));
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        {
            let mut lanes = self.queue.lanes.lock().expect("lanes lock");
            let mut load = self.lane.load.lock().expect("lane lock");
            load.held -= 1;
            if load.held == 0 {
                lanes.open.remove(&self.key);
            }
        }
        self.queue.held.send_modify(|held| *held -= 1);
    }
}

/// The deliveries of one alert. They go on without this value, which only serves to wait for them.
#[derive(Default)]
pub struct Deliveries {
    errors: Vec<(String, String)>,
    running: Vec<(String, JoinHandle<Result<(), NotifyError>>)>,
}

impl Deliveries {
    /// Wait until every delivery succeeded or failed, and return the failures with the moderator and
    /// kind of channel.
    pub async fn finished(self) -> Vec<(String, String)> {
        let mut errors = self.errors;
        for (label, delivery) in self.running {
            match delivery.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => errors.push((label, err.to_string())),
                Err(err) => errors.push((label, err.to_string())),
            }
        }
        errors
    }
}

/// Fan-out alert dispatcher honoring per-channel minimum severity filters.
#[derive(Default, Clone)]
pub struct AlertDispatcher {
    sinks: Arc<Mutex<Vec<NotifierSink>>>,
    destinations: Arc<DestinationPolicy>,
    mail: Option<Arc<MailAccount>>,
    queue: Arc<DeliveryQueue>,
}

impl AlertDispatcher {
    /// Create an empty dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply `policy` to the channels that moderators create.
    #[must_use]
    pub fn with_destinations(mut self, policy: DestinationPolicy) -> Self {
        self.destinations = Arc::new(policy);
        self
    }

    /// Where the channels that moderators create may send alerts.
    #[must_use]
    pub const fn destinations(&self) -> &Arc<DestinationPolicy> {
        &self.destinations
    }

    /// Let moderators get alerts from the operator's mail account.
    #[must_use]
    pub fn with_mail_account(mut self, mail: Option<MailAccount>) -> Self {
        self.mail = mail.map(Arc::new);
        self
    }

    /// The operator's mail account, if they gave one.
    pub(crate) fn mail_account(&self) -> Option<&MailAccount> {
        self.mail.as_deref()
    }

    /// Build the [`Notifier`] of a stored channel, which may use the operator's mail account.
    ///
    /// # Errors
    ///
    /// As [`build_notifier_from_channel`], and if the channel needs a mail account and the server has none.
    pub(crate) fn notifier(
        &self,
        channel: &AlertChannelRecord,
    ) -> Result<Arc<dyn Notifier>, String> {
        if channel.kind != SERVER_EMAIL {
            return build_notifier_from_channel(channel, &self.destinations);
        }
        let mail = self
            .mail_account()
            .ok_or("this server has no mail account")?;
        let config = read_config(channel).ok_or("the stored settings cannot be read")?;
        let notifier = mail.notifier(config.to).map_err(|err| err.to_string())?;
        Ok(Arc::new(notifier))
    }

    /// Register a notifier with a minimum [`TelemetrySeverity`] threshold.
    ///
    /// The caller of [`Self::dispatch`] or [`Self::dispatch_for_user`] waits for registered notifiers,
    /// for [`DELIVERY_TIMEOUT`] at most. The `vigil-server` binary registers none.
    #[allow(clippy::missing_panics_doc)]
    pub fn add_notifier(&self, min_severity: TelemetrySeverity, notifier: Arc<dyn Notifier>) {
        self.sinks
            .lock()
            .expect("dispatcher lock")
            .push((min_severity, notifier));
    }

    /// Dispatch `alert` to every registered notifier whose `min_severity <= alert.severity`, all at the
    /// same time. Some [kinds](AlertKind::goes_to_every_channel) go to every one. Delivery errors are logged and returned.
    #[allow(clippy::missing_panics_doc)]
    pub async fn dispatch(&self, alert: &AlertMessage) -> Vec<(String, String)> {
        let targets: Vec<Arc<dyn Notifier>> = {
            let guard = self.sinks.lock().expect("dispatcher lock");
            guard
                .iter()
                .filter(|(min_sev, _)| {
                    alert.severity >= *min_sev || alert.kind.goes_to_every_channel()
                })
                .map(|(_, n)| Arc::clone(n))
                .collect()
        };

        let mut deliveries = Deliveries::default();
        for notifier in targets {
            let alert = alert.clone();
            let queue = Arc::clone(&self.queue);
            deliveries.running.push((
                notifier.name().to_owned(),
                tokio::spawn(async move {
                    let result = send_in_time(notifier.as_ref(), &alert).await;
                    queue.count(&result);
                    if let Err(err) = &result {
                        tracing::warn!(
                            notifier = notifier.name(),
                            error = %err,
                            "alert delivery failed"
                        );
                    }
                    result
                }),
            ));
        }
        deliveries.finished().await
    }

    /// Dispatch `alert` to every enabled alert channel of every moderator assigned to `user_id`
    /// (`primary`, `backup`, `quorum_cosigner`, `viewer`), and to the registered notifiers.
    ///
    /// This does not wait for the channels. Each delivery runs in a task of its own, takes
    /// [`DELIVERY_TIMEOUT`] at most, and is written to the audit log if it fails. A channel that cannot
    /// be used is recorded in the same way and does not affect the others.
    pub async fn dispatch_for_user(
        &self,
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
    ) -> Deliveries {
        self.dispatch_from(Origin::Server, db, user_id, alert).await
    }

    /// As [`Self::dispatch_for_user`], for an alert about an event that a device reported. Such alerts have
    /// their own share of the queue for each device.
    pub async fn dispatch_reported(
        &self,
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
    ) -> Deliveries {
        self.dispatch_from(Origin::Device, db, user_id, alert).await
    }

    async fn dispatch_from(
        &self,
        origin: Origin,
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
    ) -> Deliveries {
        let found = Self::user_channels(db, user_id, alert);
        self.dispatch_to(origin, db, found, alert).await
    }

    /// Dispatch `alert` as [`Self::dispatch_for_user`] does, to the channels of `moderator_ids`.
    pub async fn dispatch_for_moderators(
        &self,
        db: &Database,
        moderator_ids: &[String],
        alert: &AlertMessage,
    ) -> Deliveries {
        let found = Self::moderator_channels(db, moderator_ids, alert);
        self.dispatch_to(Origin::Server, db, found, alert).await
    }

    async fn dispatch_to(
        &self,
        origin: Origin,
        db: &Database,
        found: (Vec<AlertChannelRecord>, Vec<(String, String)>),
        alert: &AlertMessage,
    ) -> Deliveries {
        let mut deliveries = self.start_channel_deliveries(origin, db, found, alert);
        deliveries.errors.extend(self.dispatch(alert).await);
        deliveries
    }

    /// Deliver `alert` to the channels of `user_id`'s moderators and to the registered notifiers, as
    /// [`Self::dispatch_for_user`] does, except those named in `skip`, and wait for every delivery.
    /// Returns the channels, by ID, and notifiers, as `notifier:<name>`, that got it, and the number of
    /// deliveries that failed or could not start. Failures are recorded as they are for other alerts.
    #[allow(clippy::missing_panics_doc)]
    pub async fn deliver_to_user_except(
        &self,
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
        skip: &[String],
    ) -> (Vec<String>, usize) {
        let (channels, errors) = Self::user_channels(db, user_id, alert);
        let mut failed = errors.len();
        let mut running = Vec::new();
        for channel in channels.into_iter().filter(|c| !skip.contains(&c.id)) {
            let id = channel.id.clone();
            match self.start_channel_delivery(Origin::Server, db, channel, alert) {
                Ok(delivery) => running.push((id, delivery)),
                Err(_) => failed += 1,
            }
        }
        let sinks: Vec<Arc<dyn Notifier>> = {
            let guard = self.sinks.lock().expect("dispatcher lock");
            guard
                .iter()
                .filter(|(min_sev, n)| {
                    alert.severity >= *min_sev && !skip.contains(&format!("notifier:{}", n.name()))
                })
                .map(|(_, n)| Arc::clone(n))
                .collect()
        };
        for notifier in sinks {
            let alert = alert.clone();
            running.push((
                format!("notifier:{}", notifier.name()),
                tokio::spawn(async move { send_in_time(notifier.as_ref(), &alert).await }),
            ));
        }
        let mut delivered = Vec::new();
        for (id, delivery) in running {
            if matches!(delivery.await, Ok(Ok(()))) {
                delivered.push(id);
            } else {
                failed += 1;
            }
        }
        (delivered, failed)
    }

    /// The enabled channels of `user_id`'s moderators that `alert` meets the severity of, and for each
    /// list that could not be read, the user or moderator and the error.
    pub(crate) fn user_channels(
        db: &Database,
        user_id: &str,
        alert: &AlertMessage,
    ) -> (Vec<AlertChannelRecord>, Vec<(String, String)>) {
        let assignments = match db.list_assigned_moderators(user_id) {
            Ok(list) => list,
            Err(err) => {
                tracing::error!(user_id, error = %err, "failed to load assigned moderators for alert fanout");
                return (Vec::new(), vec![(user_id.to_owned(), err.to_string())]);
            }
        };
        let moderator_ids: Vec<String> = assignments.into_iter().map(|a| a.moderator_id).collect();
        Self::moderator_channels(db, &moderator_ids, alert)
    }

    /// The enabled channels of `moderator_ids` that `alert` meets the severity of, and for each list that
    /// could not be read, the moderator and the error.
    fn moderator_channels(
        db: &Database,
        moderator_ids: &[String],
        alert: &AlertMessage,
    ) -> (Vec<AlertChannelRecord>, Vec<(String, String)>) {
        let mut errors = Vec::new();
        let mut found = Vec::new();
        for moderator_id in moderator_ids {
            match db.list_alert_channels(moderator_id) {
                Ok(channels) => {
                    found.extend(channels.into_iter().filter(|c| c.takes_alert(alert)));
                }
                Err(err) => {
                    tracing::error!(
                        moderator_id,
                        error = %err,
                        "failed to load moderator alert channels"
                    );
                    errors.push((moderator_id.clone(), err.to_string()));
                }
            }
        }
        (found, errors)
    }

    /// Send a test to `channel`, whatever its severity setting is, and wait until it arrived or failed.
    /// A failure is recorded as it is for other alerts.
    pub async fn test_channel(&self, db: &Database, channel: AlertChannelRecord, now: u64) -> bool {
        // Phones show an alert at `INFO` without a sound, which would look like a failed test.
        let alert = AlertMessage::new(
            TelemetrySeverity::Warn,
            NoticeKind::ChannelTest,
            ABOUT_NOTHING,
            ABOUT_NOTHING,
            now,
            &AlertDetails::Test,
        );
        match self.start_channel_delivery(Origin::Server, db, channel, &alert) {
            Ok(delivery) => matches!(delivery.await, Ok(Ok(()))),
            Err(_) => false,
        }
    }

    fn start_channel_deliveries(
        &self,
        origin: Origin,
        db: &Database,
        (channels, errors): (Vec<AlertChannelRecord>, Vec<(String, String)>),
        alert: &AlertMessage,
    ) -> Deliveries {
        let mut deliveries = Deliveries {
            errors,
            running: Vec::new(),
        };
        for channel in channels {
            let label = format!("{}:{}", channel.moderator_id, channel.kind);
            match self.start_channel_delivery(origin, db, channel, alert) {
                Ok(delivery) => deliveries.running.push((label, delivery)),
                Err(reason) => deliveries.errors.push((label, reason.to_owned())),
            }
        }
        deliveries
    }

    /// Start delivering `alert` to `channel`, or record why that is not possible and return the reason.
    fn start_channel_delivery(
        &self,
        origin: Origin,
        db: &Database,
        channel: AlertChannelRecord,
        alert: &AlertMessage,
    ) -> Result<JoinHandle<Result<(), NotifyError>>, &'static str> {
        let key = LaneKey::new(&channel.id, alert, origin);
        // A kind in the key means that the server raised the alert itself.
        let attempt = (key.kind.is_some() && is_retried(alert.kind))
            .then(|| Attempt::first(db, &channel.id, alert))
            .flatten();
        self.start_attempt(key, db, channel, alert, attempt)
    }

    /// Start another attempt to deliver an alert that the server raised.
    pub(crate) fn start_later_delivery(
        &self,
        db: &Database,
        channel: AlertChannelRecord,
        alert: &AlertMessage,
        attempt: Attempt,
    ) -> Result<JoinHandle<Result<(), NotifyError>>, &'static str> {
        let key = LaneKey::new(&channel.id, alert, Origin::Server);
        self.start_attempt(key, db, channel, alert, Some(attempt))
    }

    /// Failures of a later attempt are not recorded again.
    fn start_attempt(
        &self,
        key: LaneKey,
        db: &Database,
        channel: AlertChannelRecord,
        alert: &AlertMessage,
        attempt: Option<Attempt>,
    ) -> Result<JoinHandle<Result<(), NotifyError>>, &'static str> {
        let record_failure = attempt.is_none_or(Attempt::is_first);
        let Ok(notifier) = self.notifier(&channel) else {
            // The reason can quote the configuration, which holds secrets.
            tracing::warn!(
                moderator_id = channel.moderator_id,
                channel_id = channel.id,
                kind = channel.kind,
                "alert not sent: the channel's settings are unusable"
            );
            let reason = "the channel's settings are unusable";
            self.queue.failed.fetch_add(1, Ordering::Relaxed);
            if record_failure {
                let details = undelivered_details(&channel, alert, reason);
                record_undelivered(db, &channel, "ALERT_CHANNEL_UNUSABLE", &details, alert);
            }
            return Err(reason);
        };
        let Some(place) = self.queue.enter(key, alert) else {
            // A delivery that is under way records how many alerts were refused, and sends their number.
            return Err(LANE_FULL);
        };
        let (db, alert) = (db.clone(), alert.clone());
        Ok(tokio::spawn(async move {
            let result = place.deliver(notifier.as_ref(), &alert).await;
            if let Err(err) = &result {
                if record_failure {
                    record_failed_delivery(&db, &channel, notifier.as_ref(), err, &alert);
                } else {
                    tracing::warn!(channel_id = channel.id, error = %err, "alert not delivered again");
                }
            }
            if let Some(attempt) = attempt {
                attempt.ended(&db, &channel.id, &alert, &result);
            }
            let refused = place.take_refused();
            if refused > 0 {
                tracing::warn!(channel_id = channel.id, refused, "{LANE_FULL}");
                let details = serde_json::json!({
                    "kind": channel.kind,
                    "reason": LANE_FULL,
                    "alert_count": refused,
                    "device_id": alert.device_id,
                });
                record_undelivered(&db, &channel, "ALERT_DELIVERY_FAILED", &details, &alert);
            }
            if let Some(follow_up) = place.follow_up() {
                tokio::spawn(async move {
                    follow_up
                        .deliver_follow_up(&db, &channel, notifier.as_ref())
                        .await;
                });
            }
            result
        }))
    }

    /// Counts of deliveries since the server started, and the state of the queue now.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn delivery_stats(&self) -> DeliveryStats {
        DeliveryStats {
            delivered: self.queue.delivered.load(Ordering::Relaxed),
            failed: self.queue.failed.load(Ordering::Relaxed),
            dropped: self.queue.dropped.load(Ordering::Relaxed),
            waiting: *self.queue.held.borrow(),
            stopped: self.queue.lanes.lock().expect("lanes lock").stopped,
        }
    }

    /// Wait until no delivery to a moderator's channel is waiting or under way.
    pub async fn idle(&self) {
        let mut held = self.queue.held.subscribe();
        // An error means that the queue is gone, and the deliveries with it.
        let _ = held.wait_for(|held| *held == 0).await;
    }

    /// Begin no more deliveries, and wait until those under way end, which takes
    /// [`DELIVERY_TIMEOUT`] at most. Every alert that was still waiting, or that arrives later, is
    /// recorded as a failed delivery.
    #[allow(clippy::missing_panics_doc)]
    pub async fn stop(&self) {
        {
            let mut lanes = self.queue.lanes.lock().expect("lanes lock");
            lanes.stopped = true;
            for lane in lanes.open.values() {
                lane.slots.close();
            }
        }
        self.idle().await;
    }
}

const LANE_FULL: &str = "too many alerts were waiting for the channel";

/// Record that `channel` did not get `alert`.
fn record_failed_delivery(
    db: &Database,
    channel: &AlertChannelRecord,
    notifier: &dyn Notifier,
    err: &NotifyError,
    alert: &AlertMessage,
) {
    tracing::warn!(
        moderator_id = channel.moderator_id,
        channel_id = channel.id,
        notifier = notifier.name(),
        destination = notifier.destination().map(tracing::field::display),
        error = %err,
        "per-moderator alert delivery failed"
    );
    if let (NotifyError::Destination(_), AlertKind::Notice(NoticeKind::ChannelTest)) =
        (err, alert.kind)
    {
        // One answer for every reason, as when a channel is saved.
        let details = undelivered_details(channel, alert, "the destination cannot be used");
        record_undelivered(db, channel, "ALERT_DELIVERY_FAILED", &details, alert);
    } else if let NotifyError::Destination(
        refusal @ (DestinationError::NotPublic | DestinationError::Unencrypted),
    ) = err
    {
        let details = serde_json::json!({ "kind": channel.kind, "reason": refusal.to_string() });
        record_undelivered(db, channel, "ALERT_DESTINATION_REFUSED", &details, alert);
    } else {
        let details = undelivered_details(channel, alert, &err.to_string());
        record_undelivered(db, channel, "ALERT_DELIVERY_FAILED", &details, alert);
    }
}

/// Which alert did not reach which kind of channel, and why. Every moderator can read the audit log, so
/// this must not hold the destination or its credentials.
fn undelivered_details(
    channel: &AlertChannelRecord,
    alert: &AlertMessage,
    reason: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": channel.kind,
        "reason": reason,
        "alert": alert.kind,
        "severity": alert.severity,
        "device_id": alert.device_id,
    })
}

fn record_undelivered(
    db: &Database,
    channel: &AlertChannelRecord,
    action: &str,
    details: &serde_json::Value,
    alert: &AlertMessage,
) {
    let recorded = db.append_audit_log(
        "system",
        "alert-dispatcher",
        action,
        Some(&channel.id),
        details,
        alert.timestamp,
    );
    if let Err(err) = recorded {
        tracing::error!(channel_id = channel.id, error = %err, "failed to record an undelivered alert");
    }
}

pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_signature_signs_and_verifies() {
        let [secret, wrong_secret] = [(); 2].map(|()| Uuid::new_v4().into_bytes());
        let payload = br#"{"kind":"CRITICAL_DEADMAN"}"#;
        let sig = compute_webhook_signature(&secret, payload);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert!(verify_webhook_signature(&secret, payload, &sig));
        assert!(!verify_webhook_signature(&wrong_secret, payload, &sig));
        assert!(!verify_webhook_signature(&secret, b"{}", &sig));
    }

    #[test]
    fn the_title_of_an_alert_is_no_raw_name() {
        for kind in [
            TamperEventKind::DaemonKilledRestarted,
            TamperEventKind::BypassDohAttempt,
            TamperEventKind::CleanUnenroll,
            TamperEventKind::ClockTamper,
        ] {
            let headline = AlertKind::Event(kind).headline();
            assert_ne!(headline, kind.as_str());
            assert!(!headline.contains('_'), "{headline}");
        }
    }

    #[test]
    fn ntfy_priority_maps_critical_deadman_to_5() {
        assert_eq!(ntfy_priority(TelemetrySeverity::CriticalDeadman), "5");
        assert_eq!(ntfy_priority(TelemetrySeverity::HighTamper), "4");
        assert_eq!(ntfy_priority(TelemetrySeverity::Warn), "3");
        assert_eq!(ntfy_priority(TelemetrySeverity::Info), "2");
    }

    struct Refusing;

    #[async_trait]
    impl Notifier for Refusing {
        fn name(&self) -> &'static str {
            "refusing"
        }

        async fn send(&self, _alert: &AlertMessage) -> Result<(), NotifyError> {
            Err(NotifyError::TimedOut)
        }
    }

    #[tokio::test]
    async fn delivery_outcomes_are_counted() {
        let dispatcher = AlertDispatcher::new();
        dispatcher.add_notifier(TelemetrySeverity::Info, Arc::new(MemoryNotifier::new()));
        dispatcher.add_notifier(TelemetrySeverity::Info, Arc::new(Refusing));
        let alert = AlertMessage::new(
            TelemetrySeverity::Warn,
            TamperEventKind::CleanUnenroll,
            "dev_1",
            "usr_1",
            100,
            &AlertDetails::None,
        );
        dispatcher.dispatch(&alert).await;
        dispatcher.dispatch(&alert).await;
        let stats = dispatcher.delivery_stats();
        assert_eq!((stats.delivered, stats.failed, stats.dropped), (2, 2, 0));
        assert_eq!(stats.waiting, 0);
        assert!(!stats.stopped);
        dispatcher.stop().await;
        assert!(dispatcher.delivery_stats().stopped);
    }

    #[tokio::test]
    async fn dispatcher_respects_min_severity_and_delivers_to_memory_sink() {
        let dispatcher = AlertDispatcher::new();
        let high_only = Arc::new(MemoryNotifier::new());
        let all_events = Arc::new(MemoryNotifier::new());

        dispatcher.add_notifier(TelemetrySeverity::HighTamper, high_only.clone());
        dispatcher.add_notifier(TelemetrySeverity::Info, all_events.clone());

        let info_alert = AlertMessage::new(
            TelemetrySeverity::Info,
            TamperEventKind::CleanUnenroll,
            "dev_1",
            "usr_1",
            100,
            &AlertDetails::None,
        );
        dispatcher.dispatch(&info_alert).await;
        assert_eq!(high_only.snapshot(), []);
        assert_eq!(all_events.snapshot().len(), 1);

        let crit_alert = AlertMessage {
            severity: TelemetrySeverity::CriticalDeadman,
            kind: TamperEventKind::CriticalDeadman.into(),
            ..info_alert
        };
        dispatcher.dispatch(&crit_alert).await;
        assert_eq!(high_only.snapshot().len(), 1);
        assert_eq!(all_events.snapshot().len(), 2);
    }

    #[test]
    fn alert_kind_serializes_as_its_name() {
        for kind in [
            AlertKind::Event(TamperEventKind::OfflineUnlockUsed),
            AlertKind::Notice(NoticeKind::AccessRequestSubmitted),
            AlertKind::Notice(NoticeKind::UserCheckInCreated),
            AlertKind::Notice(NoticeKind::AskedToGetInTouch),
            AlertKind::Notice(NoticeKind::ReleaseRequested),
            AlertKind::Notice(NoticeKind::ReleaseSigned),
            AlertKind::Notice(NoticeKind::KeyHolderChangeRequested),
            AlertKind::Notice(NoticeKind::ReleaseKeysChanged),
            AlertKind::Notice(NoticeKind::UnfinishedSetupClosed),
            AlertKind::Notice(NoticeKind::DeviceEnrolled),
            AlertKind::Notice(NoticeKind::AllyAwaitsApproval),
            AlertKind::Notice(NoticeKind::DeviceMarkedSetUpAgain),
            AlertKind::Notice(NoticeKind::MarkedDeviceReported),
            AlertKind::Notice(NoticeKind::GatewayUsedWhileSilent),
            AlertKind::Notice(NoticeKind::MdmPushUnanswered),
            AlertKind::Notice(NoticeKind::MdmPushTokenRejected),
            AlertKind::Notice(NoticeKind::ChannelTest),
        ] {
            let json = serde_json::to_value(kind).expect("serialize");
            assert_eq!(json, kind.as_str());
            let back: AlertKind = serde_json::from_value(json).expect("parse");
            assert_eq!(back, kind);
        }
    }

    // Webhook receivers check this header with their own code.
    #[test]
    fn known_answer_webhook_signature() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/webhook_kat.json");
        let raw = std::fs::read_to_string(path).expect("read webhook vector");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("parse webhook vector");
        let field = |name: &str| v[name].as_str().expect("string").to_owned();
        assert_eq!(
            compute_webhook_signature(field("secret").as_bytes(), field("payload").as_bytes()),
            field("signature")
        );
    }
}
