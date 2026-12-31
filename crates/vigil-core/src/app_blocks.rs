//! Which apps on a phone the signed policy blocks now, and which of them Vigil may suspend.
//!
//! The phone never hands over a list of its apps. [`AppBlocks::to_ask_about`] says which names it has to look at, and
//! [`AppBlocks::check`] what to do with them. A report says which kind of rule applied, and never names an app.
//!
//! Denying the site category `gambling` is about websites and blocks no app. An ally blocks apps with `apps.deny`, or
//! with a curfew, or with a strict limit. Soft limits and every category but gambling block nothing here. If a strict rule has
//! such a category, or counts websites, the phone reports that it does not enforce all of the rule.
//!
//! Budgets, opens and the wait between uses are held against what [`AndroidUsage`] counted. If nobody knows that, a strict limit
//! counts as reached. As on Linux, the opens and the wait decide only when an app opens. An app that is open goes on, unless
//! it was opened when it should not have been. Android closes no app by itself at that moment, so the next check does.
//!
//! The hours are judged like on Linux, by trusted time and the time zone of the device. If the phone does not know what
//! hour it is, an app that could be blocked now is never opened for that reason.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::android_usage::AndroidUsage;
use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::app_time::local_midnight;
use crate::app_uses::{AppUses, DeniedUse, Opening};
use crate::clock::ClockHealth;
use crate::device_clock::ANCHOR_MARGIN_SECS;
use crate::grant_use::GrantUses;
use crate::known_browsers::is_closed_in_strict;
use crate::limit_reports::{AppLimitReport, LimitProblemReason};
use crate::offline_opening::RunningOpening;
use crate::policy::{
    AppLimit, AppSchedule, LimitKind, LimitMode, LimitSchedule, LocalTimeContext, PolicyBundle,
    PolicyEvaluator, UnlockGrant, WEEK, any_window_is_active, blocked_minutes,
};
use crate::process_names::AppNames;
use crate::sensitive_apps::{
    BASELINE_HEALTHCARE_APPS, BASELINE_LOCK_SCREEN_APPS, BASELINE_PASSWORD_MANAGERS,
    is_protected_banking_app, matches_any_pattern,
};
use crate::usage::{AppCategory, AppId};

const GAMBLING_APPS: &str = include_str!("../../../data/gambling-apps.txt");

/// Vigil itself.
const OWN_PACKAGE: &str = "com.exokomodo.vigil";

/// Core Android OS framework, UI and system-service packages that must never be suspended.
///
/// Matched by exact lowercase package name so preinstalled consumer apps (`com.android.chrome`,
/// `com.android.vending`, `com.google.android.youtube`, `com.sec.android.app.sbrowser`, etc.) are
/// not spared.
const ANDROID_CORE_PACKAGES: &[&str] = &[
    "android",
    "com.android.bluetooth",
    "com.android.captiveportallogin",
    "com.android.certinstaller",
    "com.android.documentsui",
    "com.android.ext.services",
    "com.android.inputdevices",
    "com.android.keychain",
    "com.android.location.fused",
    "com.android.managedprovisioning",
    "com.android.networkstack",
    "com.android.nfc",
    "com.android.providers.contacts",
    "com.android.providers.media",
    "com.android.providers.media.module",
    "com.android.providers.settings",
    "com.android.providers.telephony",
    "com.android.se",
    "com.android.settings",
    "com.android.systemui",
    "com.android.vpndialogs",
    "com.android.webview",
    "com.google.android.captiveportallogin",
    "com.google.android.documentsui",
    "com.google.android.ext.services",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.networkstack",
    "com.google.android.providers.media.module",
    "com.google.android.webview",
];

/// Emergency calling, personal safety and core telephony stack packages that must never be
/// suspended, in addition to the active default dialer in [`PhoneRoles::phone`].
const ANDROID_EMERGENCY_AND_TELEPHONY: &[&str] = &[
    "com.android.cellbroadcastreceiver",
    "com.android.cellbroadcastservice",
    "com.android.emergency",
    "com.android.incallui",
    "com.android.mms.service",
    "com.android.phone",
    "com.android.server.telecom",
    "com.google.android.apps.safetyhub",
    "com.google.android.cellbroadcastreceiver",
    "com.google.android.cellbroadcastservice",
    "com.samsung.android.incallui",
];

/// Package installers and permission controllers needed for OS security and app management.
const ANDROID_PACKAGE_AND_PERMISSIONS: &[&str] = &[
    "com.android.packageinstaller",
    "com.android.permissioncontroller",
    "com.google.android.packageinstaller",
    "com.google.android.permissioncontroller",
    "com.samsung.android.packageinstaller",
];

/// From this many failed checks in a row on, the state counts as unknown. One can be a short failure.
const FAILED_CHECKS: u32 = 2;

/// The phone checks again at least this often while the policy has blocked hours. Every change to or from summer time
/// falls on a half hour of UTC, so none is missed.
const HALF_HOUR_SECS: u64 = 1_800;

/// When to check again after the first check at which nobody knew what hour it is.
const UNKNOWN_HOUR_SECS: u64 = 60;

/// How long before a daily budget is used up the user is told, as on Linux.
const WARN_BEFORE_SECS: u64 = 300;

/// While an app with a budget is on the screen, its time is counted at least this often, so that little is lost if the phone
/// goes off without storing what happened.
const COUNT_AGAIN_SECS: u64 = 60;

/// While none is on the screen, the phone does not look more often than this. One that is opened then can go on past its
/// budget for as long.
const LEAST_WAIT_SECS: u64 = 30;

const SECS_PER_DAY: u64 = 86_400;

/// The package names in `data/gambling-apps.txt`.
fn gambling_apps() -> impl Iterator<Item = &'static str> {
    GAMBLING_APPS
        .lines()
        .filter_map(|line| line.split('#').next())
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

/// The kind of rule that blocks an app. This is all that leaves the phone about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRule {
    /// The policy blocks gambling apps, and the app is on Vigil's list of them.
    Gambling,
    /// The policy names the app.
    Named,
}

/// The metadata of `APPS_BLOCKED` and `APP_NOT_BLOCKED`. It has no field for an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppBlockReport {
    /// Version of the policy that the report is about.
    pub policy_version: u64,
    /// The rules for which an installed app is blocked. Left out if the phone could not find out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<BTreeSet<AppRule>>,
    /// The rules for which an installed app can still be opened. Left out if the phone could not find out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_blocked: Option<BTreeSet<AppRule>>,
}

impl AppBlockReport {
    /// The kind of event that carries this report.
    #[must_use]
    pub fn kind(&self) -> TamperEventKind {
        let is_fine =
            self.blocked.is_some() && self.not_blocked.as_ref().is_some_and(BTreeSet::is_empty);
        if is_fine {
            TamperEventKind::AppsBlocked
        } else {
            TamperEventKind::AppNotBlocked
        }
    }

    /// How severe it is.
    #[must_use]
    pub fn severity(&self) -> TelemetrySeverity {
        self.kind().report_rule().min_severity
    }

    /// Read the metadata of an event of `kind`. `None` if it cannot be read or does not fit the kind, because then
    /// nobody knows whether the apps are blocked.
    #[must_use]
    pub fn from_metadata(kind: &str, metadata_json: &str) -> Option<Self> {
        serde_json::from_str(metadata_json)
            .ok()
            .filter(|report: &Self| report.kind().as_str() == kind)
    }
}

/// What the ally sees about the blocked apps, for the person who uses the phone. It names no app either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppBlockStatus {
    /// The policy blocks no app that a phone can block.
    NoRules,
    /// No app that is to be blocked now can be opened.
    InPlace,
    /// At least one can.
    NotBlocked,
    /// The phone could not find out, or has not reported about this policy yet.
    Unknown,
}

/// What Android says about one app that [`AppBlocks::to_ask_about`] named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppState {
    /// It is not installed.
    Absent,
    /// It can be opened.
    Open,
    /// Something suspended it, not necessarily Vigil.
    Suspended,
    /// Android gave no answer.
    Unknown,
}

/// An app that the phone looked at.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PhoneApp {
    /// Its package name.
    pub name: String,
    /// Whether it is there and can be opened.
    pub state: AppState,
    /// Whether it came with the phone (`FLAG_SYSTEM`). Left out if Android does not say.
    ///
    /// Kept for older Android shims; preinstalled consumer apps are no longer exempt as a group.
    #[serde(default)]
    pub system: Option<bool>,
    /// Whether Android runs it as a persistent core OS process (`FLAG_SYSTEM` and
    /// `FLAG_PERSISTENT`). Left out by older shims or if Android does not say.
    #[serde(default)]
    pub persistent: Option<bool>,
}

/// The apps that the phone cannot do without. A list is left out if Android does not say, which is not the same as
/// an empty one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PhoneRoles {
    /// The app for calls.
    #[serde(default)]
    pub phone: Option<Vec<String>>,
    /// The app for text messages.
    #[serde(default)]
    pub messages: Option<Vec<String>>,
    /// The home screen.
    #[serde(default)]
    pub launcher: Option<Vec<String>>,
    /// Every keyboard that is switched on.
    #[serde(default)]
    pub keyboards: Option<Vec<String>>,
    /// The settings of the phone.
    #[serde(default)]
    pub settings: Option<Vec<String>>,
    /// Every accessibility service that is switched on.
    #[serde(default)]
    pub accessibility: Option<Vec<String>>,
}

/// Whether Vigil may suspend an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaySuspend {
    Yes,
    /// Whatever the policy says.
    Never,
    /// Android did not say enough. What is suspended stays so, and nothing new is.
    Unknown,
}

impl PhoneRoles {
    fn may_suspend(&self, app: &PhoneApp) -> MaySuspend {
        let name = app.name.to_ascii_lowercase();
        let is_sensitive = is_protected_banking_app(&name)
            || [
                BASELINE_HEALTHCARE_APPS,
                BASELINE_PASSWORD_MANAGERS,
                BASELINE_LOCK_SCREEN_APPS,
            ]
            .iter()
            .any(|patterns| matches_any_pattern(&name, patterns));
        let is_critical_os = [
            ANDROID_CORE_PACKAGES,
            ANDROID_EMERGENCY_AND_TELEPHONY,
            ANDROID_PACKAGE_AND_PERMISSIONS,
        ]
        .into_iter()
        .flatten()
        .any(|&pkg| pkg == name);
        let roles = [
            &self.phone,
            &self.messages,
            &self.launcher,
            &self.keyboards,
            &self.settings,
            &self.accessibility,
        ];
        let has_role = roles
            .iter()
            .copied()
            .flatten()
            .flatten()
            .any(|n| *n == app.name);
        if is_sensitive
            || is_critical_os
            || has_role
            || name == OWN_PACKAGE
            || app.persistent == Some(true)
        {
            MaySuspend::Never
        } else if roles.iter().any(|role| role.is_none()) {
            MaySuspend::Unknown
        } else {
            MaySuspend::Yes
        }
    }
}

/// The grants of a device and the time they are judged by.
#[derive(Debug, Clone, Copy)]
pub struct GrantsNow<'a> {
    /// Grants that the device has verified.
    pub grants: &'a [UnlockGrant],
    /// The uses of single-use grants that the device has saved.
    pub uses: &'a GrantUses,
    /// Trusted time.
    pub clock: ClockHealth,
    /// What an offline code opened, if it runs now. It opens every app, whatever the clock says.
    pub opening: Option<&'a RunningOpening>,
}

/// The grants, and what the phone knows about its local time.
#[derive(Debug, Clone, Copy)]
pub struct PhoneNow<'a> {
    /// The grants, and trusted time.
    pub grants: GrantsNow<'a>,
    /// Whether the server has said what time it is since the app started. Until then, trusted time comes from the clock
    /// of the phone.
    pub clock_confirmed: bool,
    /// By how many minutes local time is ahead of UTC at that time. `None` if Android does not say.
    pub utc_offset_min: Option<i32>,
    /// The time in apps, counted up to now. `None` if it could not be read. Only [`needs_usage`] says whether it matters.
    pub usage: Option<&'a AndroidUsage>,
    /// Whether the server reads reports about limits. Without that, there is none.
    pub reads_limit_reports: bool,
}

/// What a [`BudgetNotice`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetNoticeKind {
    /// The budget is used up in a few minutes.
    EndsSoon,
    /// It is used up.
    UsedUp,
    /// The app was opened for the last time that the limit allows today.
    LastOpen,
    /// The app was opened more often than the limit allows.
    TooManyOpens,
    /// The app was opened before the wait since the last use was over.
    TooSoon,
}

/// What the user has to be told about the limit of an app on the screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetNotice {
    /// What it says.
    pub kind: BudgetNoticeKind,
    /// The minutes that are left of the budget, or of the wait for [`BudgetNoticeKind::TooSoon`], rounded up. 0 for the
    /// opens.
    pub minutes_left: u64,
    /// Whether the phone closes the app because of the limit. Otherwise it only tells.
    pub closes: bool,
}

/// What the phone has to do now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AppBlockSteps {
    /// The apps to suspend.
    pub suspend: Vec<String>,
    /// The apps to open again. Vigil suspended them, or nobody knows who did.
    pub open: Vec<String>,
    /// A single-use grant that would open an app that is installed. Its use has to begin first.
    pub grant_to_begin: Option<String>,
    /// When the first grant that opens a blocked app ends, or blocked hours can begin or end. The phone has to check
    /// again then.
    pub check_again_in_secs: Option<u64>,
    /// What to report now, if anything.
    pub report: Option<AppBlockReport>,
    /// What to report now about curfews and strict limits, if anything.
    pub limit_report: Option<AppLimitReport>,
    /// What to tell the user now.
    pub notices: Vec<BudgetNotice>,
    /// When to check again because of a limit on use. Only time in which the phone is awake counts, because nobody uses an
    /// app otherwise.
    pub check_budgets_in_secs: Option<u64>,
}

/// What the user was told about one budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Told {
    day: i64,
    used_up: bool,
}

/// For which use the user was told something about opens or the wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ToldOpen {
    day: i64,
    began: u64,
}

/// What Vigil suspended on this phone and reported about it. The phone keeps it across restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppBlocks {
    /// The apps that Vigil suspended or was about to.
    #[serde(default)]
    ours: BTreeSet<String>,
    /// The last report.
    #[serde(default)]
    reported: Option<AppBlockReport>,
    /// How many checks in a row got no full answer, up to [`FAILED_CHECKS`].
    #[serde(default)]
    failed: u32,
    /// The last report about curfews and strict limits.
    #[serde(default)]
    limits_reported: Option<AppLimitReport>,
    /// What the user was told, by the ID and the minutes of the limit.
    #[serde(default)]
    told: BTreeMap<String, Told>,
    /// The use that the user was last told about, by the ID of the limit and what was said about its opens or its wait.
    #[serde(default)]
    told_opens: BTreeMap<String, ToldOpen>,
    /// The uses of today that began although a strict limit did not allow it.
    #[serde(default)]
    denied_uses: Vec<DeniedUse>,
}

/// Whether `policy` has a limit on use, so that a check needs the time in apps.
#[must_use]
pub fn needs_usage(policy: &PolicyBundle) -> bool {
    limits_on_use(policy).next().is_some()
}

/// Each limit of `policy` with a daily budget, a number of opens or a cool-down.
fn limits_on_use(policy: &PolicyBundle) -> impl Iterator<Item = &AppLimit> {
    policy
        .apps
        .limits
        .iter()
        .filter(|limit| limit.needs_usage())
}

/// `limit` without its blocked hours, which [`HourRule`] looks at.
fn only_use(limit: &AppLimit) -> AppLimit {
    AppLimit {
        blocked_schedules: Vec::new(),
        ..limit.clone()
    }
}

/// `limit` with nothing but its number of opens and its cool-down. `None` if it has neither.
fn only_opens(limit: &AppLimit) -> Option<AppLimit> {
    (limit.max_opens_per_day.is_some() || limit.cool_down_minutes.is_some()).then(|| AppLimit {
        daily_budget_minutes: None,
        ..only_use(limit)
    })
}

/// The first curfew or strict limit of `policy` of which a phone cannot carry out all.
fn beyond_a_phone(policy: &PolicyBundle) -> Option<&str> {
    let is_other_category = |target: &String| {
        target_category(target.trim())
            .is_some_and(|name| !name.eq_ignore_ascii_case(AppCategory::Gambling.as_str()))
    };
    let mut curfews = policy.apps.schedules.iter();
    let curfew = curfews
        .find(|curfew| curfew.apps.iter().any(is_other_category))
        .map(|curfew| curfew.id.as_str());
    let mut limits = policy.apps.limits.iter();
    curfew.or_else(|| {
        let limit = limits.find(|limit| {
            let has_category = |target: &String| target_category(target.trim()).is_some();
            let counts_websites = limit.include_websites
                && limit.daily_budget_minutes.is_some()
                && limit.apps.iter().any(has_category);
            limit.mode == LimitMode::Strict
                && (counts_websites || limit.apps.iter().any(is_other_category))
        })?;
        Some(limit.id.as_str())
    })
}

/// The names and `category:` tags of each curfew and each strict limit of `policy`, with the hours that it blocks.
fn blocked_hours(policy: &PolicyBundle) -> impl Iterator<Item = (&[String], Vec<LimitSchedule>)> {
    let apps = &policy.apps;
    let curfews = apps
        .schedules
        .iter()
        .map(|curfew| (&curfew.apps[..], vec![LimitSchedule::from(curfew)]));
    let limits = apps
        .limits
        .iter()
        .filter(|limit| limit.mode == LimitMode::Strict)
        .map(|limit| (&limit.apps[..], limit.blocked_schedules.clone()));
    curfews.chain(limits)
}

/// The names and `category:` tags that a curfew or a strict limit of `policy` covers at every hour.
fn all_week_targets(policy: &PolicyBundle) -> impl Iterator<Item = &str> {
    blocked_hours(policy)
        .filter(|(_, windows)| !blocked_minutes(windows).contains(&false))
        .flat_map(|(targets, _)| targets)
        .map(|target| target.trim())
}

/// The category that a target such as `category:gambling` names.
fn target_category(target: &str) -> Option<&str> {
    target.strip_prefix("category:").map(str::trim)
}

/// Whether `policy` blocks the apps of `category` at every hour.
#[must_use]
pub fn blocks_app_category(policy: &PolicyBundle, category: AppCategory) -> bool {
    all_week_targets(policy)
        .filter_map(target_category)
        .any(|name| name.eq_ignore_ascii_case(category.as_str()))
}

/// Block the apps of `category` at every hour with a curfew, unless `policy` does so already.
///
/// A phone carries this out for [`AppCategory::Gambling`] only.
pub fn block_app_category(policy: &mut PolicyBundle, category: AppCategory) {
    if blocks_app_category(policy, category) {
        return;
    }
    let schedules = &mut policy.apps.schedules;
    let mut id = format!("no-{}-apps", category.as_str());
    while schedules.iter().any(|curfew| curfew.id == id) {
        id.push_str("-all-day");
    }
    schedules.push(AppSchedule {
        id,
        apps: vec![format!("category:{}", category.as_str())],
        days: WEEK.to_vec(),
        // The same start and end mean the whole day, so the time zone makes no difference.
        block_start_local: "00:00".to_owned(),
        block_end_local: "00:00".to_owned(),
        timezone: "UTC".to_owned(),
    });
}

/// Why a name cannot go into `apps.deny`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppNameError {
    /// It has characters that no name of an app has.
    #[error(
        "'{0}' is not the name of an app. For an Android app it looks like com.example.bets, and is the part after id= \
         in the address of its page in Google Play"
    )]
    NotAName(String),
    /// `apps.deny` takes no categories.
    #[error("'{0}' is a category, and a list of app names cannot block one")]
    Category(String),
}

/// Block the app called `name` with `apps.deny`, unless `policy` does so already.
///
/// # Errors
///
/// Returns [`AppNameError`] if `name` cannot be the name of an app, because the rule would then block nothing.
pub fn block_app(policy: &mut PolicyBundle, name: &str) -> Result<(), AppNameError> {
    let name = name.trim();
    if name.starts_with("category:") {
        return Err(AppNameError::Category(name.to_owned()));
    }
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if name.is_empty() || !name.chars().all(is_allowed) {
        return Err(AppNameError::NotAName(name.escape_debug().to_string()));
    }
    if !policy.apps.deny.iter().any(|denied| denied.trim() == name) {
        policy.apps.deny.push(name.to_owned());
    }
    Ok(())
}

/// What a check knows about the hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hour {
    /// The clock was tampered with, and the policy says to block then.
    FailClosed,
    /// Nobody can say.
    Unknown,
    /// This is the best that the phone knows, and `is_sure` says whether that is enough to open an app.
    At {
        now: u64,
        utc_offset_min: i32,
        is_sure: bool,
    },
}

impl Hour {
    fn new(policy: &PolicyBundle, now: PhoneNow<'_>) -> Self {
        let clock = now.grants.clock;
        // As in `PolicyEvaluator`.
        if clock.is_tampered() && policy.enforcement.fail_closed_on_clock_tamper {
            return Self::FailClosed;
        }
        let known = now
            .utc_offset_min
            .filter(|offset| (-720..=840).contains(offset));
        known.map_or(Self::Unknown, |utc_offset_min| Self::At {
            now: clock.trusted_now(),
            utc_offset_min,
            is_sure: now.clock_confirmed,
        })
    }
}

/// The apps that a policy blocks at some hour. Grants are not looked at.
#[derive(Debug, Default, PartialEq, Eq)]
struct Blocked {
    /// Those that are blocked now, with the rules that do.
    now: BTreeMap<String, BTreeSet<AppRule>>,
    /// Those of which nobody knows whether they are.
    unknown: BTreeSet<String>,
    /// Those that are not blocked now.
    later: BTreeSet<String>,
}

impl Blocked {
    fn add(&mut self, name: &str, rule: AppRule, is_blocked: Option<bool>) {
        let name = name.to_owned();
        match is_blocked {
            Some(true) => {
                self.now.entry(name).or_default().insert(rule);
            }
            None => {
                self.unknown.insert(name);
            }
            Some(false) => {
                self.later.insert(name);
            }
        }
    }

    /// Whether the policy blocks no app at any hour.
    fn is_empty(&self) -> bool {
        self.now.is_empty() && self.unknown.is_empty() && self.later.is_empty()
    }

    fn into_names(self) -> impl Iterator<Item = String> {
        let now = self.now.into_keys();
        now.chain(self.unknown).chain(self.later)
    }
}

/// One curfew or strict limit that blocks an app on a phone at some hour.
#[derive(Debug)]
struct HourRule<'a> {
    apps: Vec<(&'a str, AppRule)>,
    /// `None` if it blocks at every hour.
    windows: Option<Vec<LimitSchedule>>,
}

impl HourRule<'_> {
    /// Whether it blocks at `hour`. `None` if that is not known.
    fn is_blocked(&self, hour: Hour) -> Option<bool> {
        let Some(windows) = &self.windows else {
            return Some(true);
        };
        match hour {
            Hour::FailClosed => Some(true),
            Hour::Unknown => None,
            Hour::At {
                now,
                utc_offset_min,
                is_sure,
            } => {
                let local = LocalTimeContext::from_unix(now, utc_offset_min);
                let is_active = any_window_is_active(windows, local);
                (is_active || is_sure).then_some(is_active)
            }
        }
    }
}

/// One strict limit that blocks an app on a phone by how it was used.
#[derive(Debug)]
struct UseRule<'a> {
    apps: Vec<(&'a str, AppRule)>,
    /// Without its blocked hours.
    limit: AppLimit,
}

impl UseRule<'_> {
    /// Whether it blocks `app` now. `None` if the time in apps could not be read this time.
    fn is_blocked(
        &self,
        app: &str,
        hour: Hour,
        usage: Option<&AndroidUsage>,
        denied: &[DeniedUse],
    ) -> Option<bool> {
        if hour == Hour::FailClosed {
            return Some(true);
        }
        let used = usage?.usage_for(&self.limit, app, denied);
        let at = used.map_or(0, |(_, opening)| opening.at);
        let used = used.map(|(used, _)| used);
        // The hour does not matter without blocked hours.
        Some(self.limit.reached(used, at, None).is_some())
    }
}

/// What `limit`, as [`only_opens`] gives it, says about the use of `app` that goes on, and when that began.
fn denied_when_opened(
    limit: &AppLimit,
    app: &str,
    usage: &AndroidUsage,
    denied: &[DeniedUse],
) -> Option<(LimitKind, Opening)> {
    let (used, opening) = usage.usage_for(limit, app, denied)?;
    opening.running_since?;
    let kind = limit.reached(Some(used), opening.at, None)?;
    Some((kind, opening))
}

/// The apps that a phone looks at for `targets`.
fn apps_of(targets: &[String]) -> Vec<(&str, AppRule)> {
    let mut apps = Vec::new();
    for target in targets.iter().map(|target| target.trim()) {
        match target_category(target) {
            Some(category) if category.eq_ignore_ascii_case(AppCategory::Gambling.as_str()) => {
                apps.extend(gambling_apps().map(|name| (name, AppRule::Gambling)));
            }
            Some(_) => {}
            None if target.is_empty() => {}
            None => apps.push((target, AppRule::Named)),
        }
    }
    apps
}

/// All that a policy says about blocked apps and that a phone carries out.
#[derive(Debug)]
struct AppRules<'a> {
    denied: Vec<&'a str>,
    by_hour: Vec<HourRule<'a>>,
    by_use: Vec<UseRule<'a>>,
}

impl<'a> AppRules<'a> {
    fn new(policy: &'a PolicyBundle) -> Self {
        // `apps.deny` takes names only. A category there blocks nothing anywhere. No phone has the browsers for Linux that
        // the `strict` profile names, so a phone that cannot block apps has nothing to report about them.
        let denied = policy.apps.deny.iter().map(|name| name.trim());
        let denied = denied.filter(|name| !is_closed_in_strict(name));
        let by_hour = blocked_hours(policy).filter_map(|(targets, windows)| {
            let apps = apps_of(targets);
            let minutes = blocked_minutes(&windows);
            let windows = minutes.contains(&false).then_some(windows);
            (!apps.is_empty() && minutes.contains(&true)).then_some(HourRule { apps, windows })
        });
        let by_use = limits_on_use(policy)
            .filter(|limit| limit.mode == LimitMode::Strict)
            .map(|limit| UseRule {
                apps: apps_of(&limit.apps),
                limit: only_use(limit),
            });
        Self {
            by_use: by_use.filter(|rule| !rule.apps.is_empty()).collect(),
            denied: denied
                .filter(|name| !name.is_empty() && !name.contains(':'))
                .collect(),
            by_hour: by_hour.collect(),
        }
    }

    fn blocked(&self, hour: Hour, usage: Option<&AndroidUsage>, denied: &[DeniedUse]) -> Blocked {
        let mut found = Blocked::default();
        for name in &self.denied {
            found.add(name, AppRule::Named, Some(true));
        }
        for rule in &self.by_hour {
            let is_blocked = rule.is_blocked(hour);
            for (name, kind) in &rule.apps {
                found.add(name, *kind, is_blocked);
            }
        }
        for rule in &self.by_use {
            for (name, kind) in &rule.apps {
                let is_blocked = rule.is_blocked(name, hour, usage, denied);
                found.add(name, *kind, is_blocked);
            }
        }
        found
    }

    /// Whether an app with this name is one that `limit` closes by how it was used.
    fn closes_for(&self, limit: &AppLimit, app: &str) -> bool {
        let mut rules = self.by_use.iter();
        rules
            .any(|rule| rule.limit.id == limit.id && rule.apps.iter().any(|(name, _)| *name == app))
    }

    /// The seconds until a new day begins, which opens what was used too long or too often.
    fn next_day(&self, hour: Hour) -> Option<u64> {
        let Hour::At {
            now,
            utc_offset_min,
            ..
        } = hour
        else {
            return None;
        };
        let midnight = local_midnight(now, utc_offset_min) + SECS_PER_DAY;
        (!self.by_use.is_empty()).then(|| midnight - now + ANCHOR_MARGIN_SECS)
    }

    /// The seconds until blocked hours can begin or end. `None` if there are none, or the hour is not known.
    ///
    /// It looks no further than the next half hour, because the time zone can change then.
    fn next_change(&self, hour: Hour) -> Option<u64> {
        let Hour::At {
            now,
            utc_offset_min,
            ..
        } = hour
        else {
            return None;
        };
        let windows: Vec<_> = self
            .by_hour
            .iter()
            .filter_map(|rule| rule.windows.as_deref())
            .collect();
        if windows.is_empty() {
            return None;
        }
        let active_at = |at| -> Vec<bool> {
            let local = LocalTimeContext::from_unix(at, utc_offset_min);
            let active = windows.iter().map(|w| any_window_is_active(w, local));
            active.collect()
        };
        let before = active_at(now);
        let mut at = now - now % 60 + 60;
        while !at.is_multiple_of(HALF_HOUR_SECS) && active_at(at) == before {
            at += 60;
        }
        // Trusted time may stand still for a moment first.
        Some(at - now + ANCHOR_MARGIN_SECS)
    }
}

impl AppBlocks {
    /// The names that the phone has to look at for [`Self::check`].
    ///
    /// Without a saved state, the phone also has to look at each app that is suspended, because Vigil may have
    /// done that.
    #[must_use]
    pub fn to_ask_about(&self, policy: &PolicyBundle) -> BTreeSet<String> {
        let blocked = AppRules::new(policy).blocked(Hour::Unknown, None, &[]);
        let mut names: BTreeSet<String> = blocked.into_names().collect();
        names.extend(self.ours.iter().cloned());
        names
    }

    /// How the apps stand by the last report. Like the console, it goes by a report about this version of the policy only.
    #[must_use]
    pub fn status(&self, policy: &PolicyBundle) -> AppBlockStatus {
        if AppRules::new(policy)
            .blocked(Hour::Unknown, None, &[])
            .is_empty()
        {
            return AppBlockStatus::NoRules;
        }
        let report = self.reported.as_ref();
        match report.filter(|report| report.policy_version == policy.policy_version) {
            Some(AppBlockReport {
                blocked: Some(_),
                not_blocked: Some(open),
                ..
            }) if open.is_empty() => AppBlockStatus::InPlace,
            Some(AppBlockReport {
                not_blocked: Some(_),
                blocked: Some(_),
                ..
            }) => AppBlockStatus::NotBlocked,
            _ => AppBlockStatus::Unknown,
        }
    }

    /// Say what to do about `apps`, and take it over into the state.
    ///
    /// The phone saves the state before it does [`AppBlockSteps::suspend`] and [`AppBlockSteps::open`]. If there was
    /// something to do, it then looks at the apps again and calls this with `acted`, which gives the report about the
    /// result and nothing more to do.
    ///
    /// If nobody knows what hour it is, what is suspended stays so, and an app that could be blocked now is suspended from
    /// the second such check in a row on. The first one is often only a phone that has just started, and lasts seconds.
    ///
    /// `is_first` says that no saved state could be read. Every suspended app that the policy does not block is then to
    /// be opened. Android lifts only the suspensions of the app that asks, so those of others stay.
    pub fn check(
        &mut self,
        policy: &PolicyBundle,
        now: PhoneNow<'_>,
        apps: &[PhoneApp],
        roles: &PhoneRoles,
        is_first: bool,
        acted: bool,
    ) -> AppBlockSteps {
        let hour = Hour::new(policy, now);
        let app_rules = AppRules::new(policy);
        let blocked = app_rules.blocked(hour, now.usage, &self.denied_uses);
        let grants = Lifts::new(policy, now.grants);
        let grant_ends = grants.next_end(blocked.now.keys().chain(&blocked.unknown));
        let mut steps = AppBlockSteps {
            check_again_in_secs: grant_ends
                .into_iter()
                .chain(app_rules.next_change(hour))
                .chain(app_rules.next_day(hour))
                .min(),
            ..AppBlockSteps::default()
        };
        let mut found = Found::default();
        for app in apps {
            let was_ours = self.ours.contains(&app.name);
            let is_lifted = grants.lift(&app.name);
            let rule = blocked.now.get(&app.name).filter(|_| !is_lifted);
            let hour_matters = rule.is_none() && !is_lifted && blocked.unknown.contains(&app.name);
            match app.state {
                AppState::Absent => {
                    self.ours.remove(&app.name);
                    continue;
                }
                AppState::Unknown => {
                    found.is_unknown |= rule.is_some() || hour_matters;
                    found.is_silent |= rule.is_some() || hour_matters;
                    continue;
                }
                AppState::Open | AppState::Suspended => {}
            }
            let is_open = app.state == AppState::Open;
            let may = roles.may_suspend(app);
            if hour_matters && may != MaySuspend::Never {
                found.is_unknown = true;
                if steps.grant_to_begin.is_none() {
                    steps.grant_to_begin = grants.to_begin(&app.name);
                }
                if is_open && !was_ours && self.failed + 1 < FAILED_CHECKS {
                    let again = steps.check_again_in_secs.unwrap_or(UNKNOWN_HOUR_SECS);
                    steps.check_again_in_secs = Some(again.min(UNKNOWN_HOUR_SECS));
                } else if acted && is_open {
                    // As below: suspending it failed.
                    self.ours.remove(&app.name);
                } else if may == MaySuspend::Yes && !acted && (is_open || !was_ours) {
                    self.ours.insert(app.name.clone());
                    steps.suspend.push(app.name.clone());
                }
                continue;
            }
            let Some(rule) = rule.filter(|_| may != MaySuspend::Never) else {
                if let Some(rule) = rule {
                    found.not_blocked.extend(rule);
                }
                if is_open {
                    self.ours.remove(&app.name);
                } else if !acted && (was_ours || is_first) {
                    self.ours.insert(app.name.clone());
                    steps.open.push(app.name.clone());
                }
                continue;
            };
            if steps.grant_to_begin.is_none() {
                steps.grant_to_begin = grants.to_begin(&app.name);
            }
            if is_open {
                found.not_blocked.extend(rule);
                found.was_undone |= was_ours && !acted;
                // Suspending it failed. The next check tries again, and must not take that for a change by others.
                if acted {
                    self.ours.remove(&app.name);
                }
            } else {
                found.blocked.extend(rule);
            }
            if may == MaySuspend::Yes && !acted && (is_open || !was_ours) {
                self.ours.insert(app.name.clone());
                steps.suspend.push(app.name.clone());
            }
        }
        self.note_denied_uses(&app_rules, now.usage, apps, |app| grants.lift(app));
        let is_done = steps.suspend.is_empty() && steps.open.is_empty();
        // Before that, only what somebody else undid is news.
        if !blocked.is_empty() && (is_done || (found.was_undone && !found.is_unknown)) {
            steps.report = self.report(policy.policy_version, &found);
        }
        if is_done && now.reads_limit_reports {
            steps.limit_report = self.limit_report(policy, now.usage, &found);
        }
        if !acted {
            self.follow_budgets(
                policy,
                now,
                &mut steps,
                |limit, app| {
                    let mut apps = apps.iter().filter(|known| known.name == app);
                    app_rules.closes_for(limit, app)
                        && apps.any(|app| roles.may_suspend(app) == MaySuspend::Yes)
                },
                |app| grants.lift(app),
            );
        }
        steps
    }

    /// Remember which uses began although a strict limit did not allow it. One that was closed for that was only an attempt, as on
    /// Linux. It counts as no open and begins no new wait.
    fn note_denied_uses(
        &mut self,
        rules: &AppRules<'_>,
        usage: Option<&AndroidUsage>,
        apps: &[PhoneApp],
        is_lifted: impl Fn(&str) -> bool,
    ) {
        let Some(usage) = usage else {
            return;
        };
        usage.tidy(&mut self.denied_uses);
        for rule in &rules.by_use {
            let Some(limit) = only_opens(&rule.limit) else {
                continue;
            };
            for app in apps {
                if !rule.apps.iter().any(|(name, _)| *name == app.name) {
                    continue;
                }
                let found = denied_when_opened(&limit, &app.name, usage, &self.denied_uses);
                let Some((_, opening)) = found else {
                    continue;
                };
                let was_closed = app.state == AppState::Suspended && !opening.has_left;
                let is_lifted = is_lifted(&app.name);
                if is_lifted || was_closed {
                    AppUses::note_denied(&mut self.denied_uses, &app.name, opening.at, is_lifted);
                }
            }
        }
    }

    /// Say what the user has to know about the opens and the wait of `limit`, as [`only_opens`] gives it. `visible` are its apps on
    /// the screen that no grant opens. Returns when to look again.
    fn follow_opens(
        &mut self,
        limit: &AppLimit,
        usage: &AndroidUsage,
        today: i64,
        visible: &[AppId],
        notices: &mut Vec<BudgetNotice>,
        closes: impl Fn(&AppLimit, &str) -> bool,
    ) -> u64 {
        for app in visible.iter().map(AppId::as_str) {
            let Some((used, opening)) = usage.usage_for(limit, app, &self.denied_uses) else {
                continue;
            };
            let Some(began) = opening.running_since else {
                continue;
            };
            let kind = match limit.reached(Some(used), opening.at, None) {
                Some(LimitKind::MaxOpens) => BudgetNoticeKind::TooManyOpens,
                Some(LimitKind::CoolDown) => BudgetNoticeKind::TooSoon,
                _ if limit.max_opens_per_day == Some(opening.opens_before + 1) => {
                    BudgetNoticeKind::LastOpen
                }
                _ => continue,
            };
            let told = ToldOpen { day: today, began };
            let before = self
                .told_opens
                .insert(format!("{}:{kind:?}", limit.id), told);
            // Each time for the wait, and once a day for the rest.
            let is_new = match kind {
                BudgetNoticeKind::TooSoon => before != Some(told),
                _ => before.is_none_or(|before| before.day != today),
            };
            if !is_new {
                continue;
            }
            let wait_secs = u64::from(limit.cool_down_minutes.unwrap_or_default()) * 60;
            let opens_at = opening.last_ended_at.map_or(0, |ended| ended + wait_secs);
            notices.push(BudgetNotice {
                kind,
                minutes_left: if kind == BudgetNoticeKind::TooSoon {
                    opens_at.saturating_sub(usage.steady_now()).div_ceil(60)
                } else {
                    0
                },
                closes: closes(limit, app),
            });
        }
        // Somebody can open an app at any time, so there is no longer wait than this.
        let ends = usage.next_end(limit).map(|secs| secs.max(1));
        ends.unwrap_or(COUNT_AGAIN_SECS).min(COUNT_AGAIN_SECS)
    }

    /// Say what the user has to know about the limits on use of the apps on the screen, and when to look at them again.
    ///
    /// `closes` is whether a used up budget closes an app, and `is_lifted` whether a grant opens it.
    fn follow_budgets(
        &mut self,
        policy: &PolicyBundle,
        now: PhoneNow<'_>,
        steps: &mut AppBlockSteps,
        closes: impl Fn(&AppLimit, &str) -> bool,
        is_lifted: impl Fn(&str) -> bool,
    ) {
        if !needs_usage(policy) {
            self.told.clear();
            self.told_opens.clear();
            return;
        }
        let Some((usage, today)) = now.usage.and_then(|u| Some((u, u.budget_day()?))) else {
            steps.check_budgets_in_secs = Some(COUNT_AGAIN_SECS);
            return;
        };
        self.told.retain(|_, told| told.day == today);
        self.told_opens.retain(|_, told| told.day == today);
        let mut again = usage.is_waiting().then_some(COUNT_AGAIN_SECS);
        for limit in limits_on_use(policy).map(only_use) {
            let Some(used) = usage.used_today(&limit) else {
                // So that the app opens soon after the user gave access again.
                again = Some(again.map_or(COUNT_AGAIN_SECS, |again| again.min(COUNT_AGAIN_SECS)));
                continue;
            };
            let mut visible = usage.visible_apps(&limit);
            if let Some(opens) = only_opens(&limit) {
                let unlifted = visible.iter().filter(|app| !is_lifted(app.as_str()));
                let unlifted: Vec<AppId> = unlifted.cloned().collect();
                let notices = &mut steps.notices;
                let wait = self.follow_opens(&opens, usage, today, &unlifted, notices, &closes);
                again = Some(again.map_or(wait, |again| again.min(wait)));
            }
            let Some(minutes) = limit.daily_budget_minutes else {
                continue;
            };
            let budget_secs = u64::from(minutes) * 60;
            let left = budget_secs.saturating_sub(used.foreground_secs_today);
            let is_used_up = limit.reached(Some(used), 0, None) == Some(LimitKind::DailyBudget);
            if !is_used_up {
                let next = left
                    .checked_sub(WARN_BEFORE_SECS)
                    .filter(|secs| *secs > 0)
                    .unwrap_or(left);
                let wait = if visible.is_empty() {
                    next.max(LEAST_WAIT_SECS)
                } else {
                    next.clamp(1, COUNT_AGAIN_SECS)
                };
                again = Some(again.map_or(wait, |again| again.min(wait)));
            }
            visible.retain(|app| !is_lifted(app.as_str()));
            if visible.is_empty() || left > WARN_BEFORE_SECS {
                continue;
            }
            let id = format!("{}:{}", limit.id, budget_secs / 60);
            let told = self.told.get(&id).map(|told| told.used_up);
            if told == Some(true) || told == Some(is_used_up) {
                continue;
            }
            let told = Told {
                day: today,
                used_up: is_used_up,
            };
            self.told.insert(id, told);
            steps.notices.push(BudgetNotice {
                kind: if is_used_up {
                    BudgetNoticeKind::UsedUp
                } else {
                    BudgetNoticeKind::EndsSoon
                },
                minutes_left: left.div_ceil(60),
                closes: visible.iter().any(|app| closes(&limit, app.as_str())),
            });
        }
        steps.check_budgets_in_secs = again;
    }

    /// Whether the phone enforces the curfews and strict limits of `policy`, if that is news.
    fn limit_report(
        &mut self,
        policy: &PolicyBundle,
        usage: Option<&AndroidUsage>,
        found: &Found,
    ) -> Option<AppLimitReport> {
        blocked_hours(policy).next()?;
        let mut strict = limits_on_use(policy).filter(|limit| limit.mode == LimitMode::Strict);
        let is_lasting = self.failed >= FAILED_CHECKS;
        let unmeasured = strict.find(|limit| match usage {
            Some(usage) => usage.used_today(limit).is_none(),
            None => is_lasting,
        });
        let named = |id: &str| Some(id.to_owned());
        let (limit_id, problem) = if let Some(limit) = unmeasured {
            (
                named(&limit.id),
                Some(LimitProblemReason::ForegroundUnknown),
            )
        } else if found.is_silent {
            if !is_lasting {
                return None;
            }
            (None, Some(LimitProblemReason::NoAnswer))
        } else if !found.not_blocked.is_empty() {
            (None, Some(LimitProblemReason::Refused))
        } else if let Some(id) = beyond_a_phone(policy) {
            (named(id), Some(LimitProblemReason::StillRunning))
        } else {
            (None, None)
        };
        let report = AppLimitReport {
            policy_version: policy.policy_version,
            limit_id,
            problem,
        };
        if self.limits_reported.as_ref() == Some(&report) {
            return None;
        }
        self.limits_reported = Some(report.clone());
        Some(report)
    }

    /// What of `found` to report, if it is news.
    fn report(&mut self, policy_version: u64, found: &Found) -> Option<AppBlockReport> {
        let report = if found.is_unknown {
            self.failed = self.failed.saturating_add(1).min(FAILED_CHECKS);
            if self.failed < FAILED_CHECKS {
                return None;
            }
            AppBlockReport {
                policy_version,
                blocked: None,
                not_blocked: None,
            }
        } else {
            self.failed = 0;
            AppBlockReport {
                policy_version,
                blocked: Some(found.blocked.clone()),
                not_blocked: Some(found.not_blocked.clone()),
            }
        };
        if self.reported.as_ref() == Some(&report) {
            return None;
        }
        self.reported = Some(report.clone());
        Some(report)
    }
}

/// What a check found about the apps that are blocked and that no grant opens.
#[derive(Debug, Default)]
struct Found {
    blocked: BTreeSet<AppRule>,
    not_blocked: BTreeSet<AppRule>,
    is_unknown: bool,
    /// Whether Android did not answer about one of them.
    is_silent: bool,
    /// Whether an app that Vigil suspended can be opened again.
    was_undone: bool,
}

/// The grants that open apps now, and those that would.
struct Lifts<'a> {
    running: PolicyEvaluator,
    unused: Vec<UnlockGrant>,
    uses: &'a GrantUses,
    device_id: Option<String>,
    now: u64,
    opening_ends_in: Option<u64>,
}

impl<'a> Lifts<'a> {
    fn new(policy: &PolicyBundle, now: GrantsNow<'a>) -> Self {
        let trusted_now = now.clock.trusted_now();
        // As for a launch in `PolicyEvaluator`: with a clock that nobody can trust, no grant applies.
        let fail_closed = now.clock.is_tampered() && policy.enforcement.fail_closed_on_clock_tamper;
        let grants = if fail_closed { &[] } else { now.grants };
        let (running, unused) = now.uses.split(grants.to_vec(), trusted_now);
        Self {
            running: PolicyEvaluator::new(policy.clone()).with_grants(running),
            unused,
            uses: now.uses,
            device_id: policy.device_id.clone(),
            now: trusted_now,
            opening_ends_in: now.opening.map(|opening| opening.left_secs),
        }
    }

    fn lift(&self, app: &str) -> bool {
        self.opening_ends_in.is_some() || self.running.app_grants_at(app, self.now).next().is_some()
    }

    fn to_begin(&self, app: &str) -> Option<String> {
        let mut unused = self.unused.iter();
        unused
            .find(|grant| {
                grant.opens_app_at(app, self.device_id.as_deref(), self.now, AppNames::Whole)
            })
            .map(|grant| grant.grant_id.clone())
    }

    /// The seconds until the first of `apps` that is open now is blocked again.
    fn next_end<'b>(&self, apps: impl Iterator<Item = &'b String>) -> Option<u64> {
        let ends = apps.filter_map(|app| {
            let grants = self.running.app_grants_at(app, self.now);
            // A grant still applies in its last second, and trusted time may stand still for a moment first.
            let ends_in =
                |grant| self.end_of(grant).saturating_sub(self.now) + 1 + ANCHOR_MARGIN_SECS;
            grants.map(ends_in).max().max(self.opening_ends_in)
        });
        ends.min()
    }

    fn end_of(&self, grant: &UnlockGrant) -> u64 {
        let recorded = Some(grant).filter(|grant| crate::grant_use::records_use(grant));
        recorded
            .and_then(|grant| self.uses.ends_at(&grant.grant_id))
            .map_or(grant.expires_at, |end| end.min(grant.expires_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockTamperReason;
    use crate::grant_use::SINGLE_USE_SECS;
    use crate::policy::{AppLimit, AppsConfig, GrantScope};
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::usage::AppId;
    use serde_json::json;

    const NOW: u64 = 1_797_532_800;
    const BET: &str = "com.draftkings.sportsbook";
    const GAME: &str = "org.example.game";

    fn curfew(apps: &[&str], start: &str, end: &str) -> AppSchedule {
        AppSchedule {
            id: "never".to_owned(),
            apps: apps.iter().map(|&app| app.to_owned()).collect(),
            days: WEEK.to_vec(),
            block_start_local: start.to_owned(),
            block_end_local: end.to_owned(),
            timezone: "Europe/Oslo".to_owned(),
        }
    }

    /// Without knowing what hour it is.
    fn blocked_by(policy: &PolicyBundle) -> Blocked {
        AppRules::new(policy).blocked(Hour::Unknown, None, &[])
    }

    fn starter(kind: StarterProfileKind) -> PolicyBundle {
        build_starter_policy(kind, "pol_a", "usr_a", Some("dev_a".to_owned()), NOW, 90)
    }

    fn policy_with(apps: AppsConfig) -> PolicyBundle {
        let mut policy = starter(StarterProfileKind::Standard);
        policy.apps = apps;
        policy
    }

    /// Blocks gambling apps and the game.
    fn policy() -> PolicyBundle {
        policy_with(AppsConfig {
            deny: vec![GAME.to_owned()],
            close_denied: false,
            schedules: vec![curfew(&["category:gambling"], "00:00", "00:00")],
            limits: Vec::new(),
        })
    }

    fn grant(id: &str, scope: GrantScope, secs: u64, single_use: bool) -> UnlockGrant {
        UnlockGrant {
            grant_id: id.to_owned(),
            device_id: "dev_a".to_owned(),
            issued_by_moderator_id: "mod_a".to_owned(),
            scope,
            reason: String::new(),
            not_before: NOW,
            expires_at: NOW + secs,
            single_use,
        }
    }

    fn known_roles() -> PhoneRoles {
        let one = |name: &str| Some(vec![name.to_owned()]);
        PhoneRoles {
            phone: one("com.example.dialer"),
            messages: one("com.example.sms"),
            launcher: one("com.example.home"),
            keyboards: one("com.example.keys"),
            settings: one("com.example.settings"),
            accessibility: one("com.example.reader"),
        }
    }

    /// A phone that does what it is told, unless something is in its way.
    struct Phone {
        policy: PolicyBundle,
        /// Each installed app, and who suspended it.
        apps: BTreeMap<String, Vec<&'static str>>,
        system: Vec<String>,
        persistent: Vec<String>,
        /// Apps that Android does not suspend.
        refuses: Vec<String>,
        silent_about: Vec<String>,
        roles: PhoneRoles,
        grants: Vec<UnlockGrant>,
        uses: GrantUses,
        clock: ClockHealth,
        clock_confirmed: bool,
        utc_offset_min: Option<i32>,
        opening: Option<RunningOpening>,
        usage: Option<AndroidUsage>,
        saved: Option<String>,
        last: AppBlockSteps,
    }

    impl Phone {
        fn new(policy: PolicyBundle, apps: &[&str]) -> Self {
            let apps = apps.iter().map(|&app| (app.to_owned(), Vec::new()));
            Self {
                policy,
                apps: apps.collect(),
                system: Vec::new(),
                persistent: Vec::new(),
                refuses: Vec::new(),
                silent_about: Vec::new(),
                roles: known_roles(),
                grants: Vec::new(),
                uses: GrantUses::default(),
                clock: ClockHealth::Verified { trusted_now: NOW },
                clock_confirmed: true,
                utc_offset_min: Some(0),
                opening: None,
                usage: None,
                saved: None,
                last: AppBlockSteps::default(),
            }
        }

        fn look(&self, state: &AppBlocks) -> Vec<PhoneApp> {
            let mut names = state.to_ask_about(&self.policy);
            if self.saved.is_none() {
                let suspended = self.apps.iter().filter(|(_, by)| !by.is_empty());
                names.extend(suspended.map(|(name, _)| name.clone()));
            }
            let look_at = |name: String| {
                let state = if self.silent_about.contains(&name) {
                    AppState::Unknown
                } else {
                    match self.apps.get(&name) {
                        None => AppState::Absent,
                        Some(by) if by.is_empty() => AppState::Open,
                        Some(_) => AppState::Suspended,
                    }
                };
                let system = Some(self.system.contains(&name));
                let persistent = Some(self.persistent.contains(&name));
                PhoneApp {
                    name,
                    state,
                    system,
                    persistent,
                }
            };
            names.into_iter().map(look_at).collect()
        }

        fn ask(&mut self, acted: bool) -> AppBlockSteps {
            let mut state: AppBlocks = self
                .saved
                .as_deref()
                .map_or_else(AppBlocks::default, |json| {
                    serde_json::from_str(json).expect("state")
                });
            let apps = self.look(&state);
            let now = PhoneNow {
                grants: GrantsNow {
                    grants: &self.grants,
                    uses: &self.uses,
                    clock: self.clock,
                    opening: self.opening.as_ref(),
                },
                clock_confirmed: self.clock_confirmed,
                utc_offset_min: self.utc_offset_min,
                usage: self.usage.as_ref(),
                reads_limit_reports: true,
            };
            let is_first = self.saved.is_none();
            let steps = state.check(&self.policy, now, &apps, &self.roles, is_first, acted);
            self.saved = Some(serde_json::to_string(&state).expect("json"));
            steps
        }

        /// One whole check. Returns the reports as text.
        fn check(&mut self) -> String {
            let first = self.ask(false);
            let mut reports = vec![first.report.clone()];
            for name in &first.suspend {
                if !self.refuses.contains(name) {
                    self.apps.get_mut(name).expect("installed").push("vigil");
                }
            }
            for name in &first.open {
                let by = self.apps.get_mut(name).expect("installed");
                by.retain(|by| *by != "vigil");
            }
            if !first.suspend.is_empty() || !first.open.is_empty() {
                let second = self.ask(true);
                assert_eq!((second.suspend.len(), second.open.len()), (0, 0));
                reports.push(second.report);
            }
            self.last = first;
            let text = |report: AppBlockReport| {
                assert_eq!(report.policy_version, self.policy.policy_version);
                let rules = |rules: Option<BTreeSet<AppRule>>| {
                    rules.map_or("?".to_owned(), |rules| json!(rules).to_string())
                };
                let kind = report.kind().as_str();
                format!(
                    "{kind} {} {}",
                    rules(report.blocked),
                    rules(report.not_blocked)
                )
            };
            let texts: Vec<String> = reports.into_iter().flatten().map(text).collect();
            texts.join(", ")
        }

        fn is_open(&self, app: &str) -> bool {
            self.apps[app].is_empty()
        }

        fn status(&self) -> AppBlockStatus {
            let saved = self.saved.as_deref().unwrap_or("{}");
            let state: AppBlocks = serde_json::from_str(saved).expect("state");
            state.status(&self.policy)
        }
    }

    #[test]
    fn the_status_is_what_the_last_report_about_this_policy_says() {
        let mut phone = Phone::new(policy(), &[BET, GAME]);
        assert_eq!(phone.status(), AppBlockStatus::Unknown);
        phone.check();
        assert_eq!(phone.status(), AppBlockStatus::InPlace);

        phone.policy.policy_version += 1;
        assert_eq!(phone.status(), AppBlockStatus::Unknown);
        phone.refuses.push(GAME.to_owned());
        phone.apps.get_mut(GAME).expect("installed").clear();
        phone.check();
        assert_eq!(phone.status(), AppBlockStatus::NotBlocked);

        phone.silent_about.push(GAME.to_owned());
        phone.check();
        phone.check();
        assert_eq!(phone.status(), AppBlockStatus::Unknown);

        phone.policy.apps = AppsConfig::default();
        assert_eq!(phone.status(), AppBlockStatus::NoRules);
    }

    #[test]
    fn each_name_in_the_list_is_a_package_with_a_source_and_may_be_suspended() {
        let mut names = BTreeSet::new();
        for line in GAMBLING_APPS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let (name, note) = line.split_once(" # ").expect("a note");
            assert!(names.insert(name), "{name} is there twice");
            assert!(
                name.contains('.') && AppId::try_from(name.to_owned()).is_ok(),
                "{name}"
            );
            let page = format!("https://play.google.com/store/apps/details?id={name}&gl=");
            assert!(note.contains(&page) && note.contains("(read 20"), "{line}");
            let app = PhoneApp {
                name: name.to_owned(),
                state: AppState::Open,
                system: Some(false),
                persistent: Some(false),
            };
            assert_eq!(known_roles().may_suspend(&app), MaySuspend::Yes, "{name}");
        }
        assert_eq!(names, gambling_apps().collect());
        assert!(names.contains(BET));
    }

    #[test]
    fn denying_the_websites_blocks_no_app() {
        let mut policy = policy_with(AppsConfig::default());
        policy.categories.deny = vec!["gambling".to_owned()];
        assert!(blocked_by(&policy).is_empty());
        for kind in [
            StarterProfileKind::Standard,
            StarterProfileKind::Strict,
            StarterProfileKind::Focus,
        ] {
            let policy = starter(kind);
            assert!(blocked_by(&policy).is_empty(), "{kind}");
        }
    }

    #[test]
    fn only_a_rule_that_leaves_no_minute_open_blocks() {
        let blocks = |apps: AppsConfig| blocked_by(&policy_with(apps)).now.contains_key(BET);
        let schedule = |start, end| AppsConfig {
            schedules: vec![curfew(&["category:Gambling"], start, end)],
            ..AppsConfig::default()
        };
        assert!(blocks(schedule("00:00", "00:00")));
        assert!(!blocks(schedule("00:00", "23:59")));
        let mut six_days = schedule("00:00", "00:00");
        six_days.schedules[0].days.pop();
        assert!(!blocks(six_days));
        let mut other = schedule("00:00", "00:00");
        other.schedules[0].apps = vec!["category:finance".to_owned()];
        assert!(!blocks(other));

        let halves = [("00:00", "12:00"), ("12:00", "00:00")].map(|(start, end)| LimitSchedule {
            days: WEEK.to_vec(),
            block_start_local: start.to_owned(),
            block_end_local: end.to_owned(),
        });
        let limit = |mode, blocked_schedules: &[LimitSchedule]| AppsConfig {
            limits: vec![AppLimit {
                id: "never".to_owned(),
                apps: vec!["category:gambling".to_owned()],
                daily_budget_minutes: Some(1),
                blocked_schedules: blocked_schedules.to_vec(),
                max_opens_per_day: None,
                cool_down_minutes: None,
                include_websites: false,
                mode,
            }],
            ..AppsConfig::default()
        };
        assert!(blocks(limit(LimitMode::Strict, &halves)));
        assert!(!blocks(limit(LimitMode::Strict, &halves[..1])));
        assert!(!blocks(limit(LimitMode::Strict, &[])), "a budget");
        assert!(!blocks(limit(LimitMode::Soft, &halves)));
    }

    #[test]
    fn an_added_rule_blocks_the_apps_and_is_added_once() {
        let mut policy = policy_with(AppsConfig {
            // It has the ID of the new rule and leaves the day open.
            schedules: vec![AppSchedule {
                id: "no-gambling-apps".to_owned(),
                ..curfew(&["category:gambling"], "22:00", "07:00")
            }],
            ..AppsConfig::default()
        });
        assert!(!blocks_app_category(&policy, AppCategory::Gambling));
        block_app_category(&mut policy, AppCategory::Gambling);
        assert!(blocks_app_category(&policy, AppCategory::Gambling));
        assert!(!blocks_app_category(&policy, AppCategory::Social));
        assert!(blocked_by(&policy).now[BET].contains(&AppRule::Gambling));
        let schedules = &policy.apps.schedules;
        assert_eq!(schedules.len(), 2);
        assert_ne!(schedules[0].id, schedules[1].id);

        let once = policy.clone();
        block_app_category(&mut policy, AppCategory::Gambling);
        assert_eq!(policy, once);
    }

    #[test]
    fn an_app_is_added_by_name_once_and_what_blocks_nothing_is_refused() {
        let mut policy = policy_with(AppsConfig::default());
        for name in [GAME, " org.example.game "] {
            assert_eq!(block_app(&mut policy, name), Ok(()));
        }
        assert_eq!(policy.apps.deny, [GAME]);
        assert!(blocked_by(&policy).now[GAME].contains(&AppRule::Named));

        let category = block_app(&mut policy, "category:gambling");
        assert!(matches!(category, Err(AppNameError::Category(_))));
        for name in [
            "",
            " ",
            "two words",
            "com.example.*",
            "https://play.google.com/store/apps/details?id=com.example.bets",
        ] {
            let refused = block_app(&mut policy, name);
            assert!(matches!(refused, Err(AppNameError::NotAName(_))), "{name}");
        }
        assert_eq!(policy.apps.deny, [GAME]);
    }

    #[test]
    fn apps_are_suspended_once_and_an_app_that_nobody_named_is_left_alone() {
        let mut phone = Phone::new(policy(), &[BET, GAME, "org.example.other"]);
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["gambling","named"] []"#);
        assert_eq!(phone.last.suspend, [BET, GAME]);
        assert!(phone.is_open("org.example.other"));
        assert_eq!(phone.check(), "");
        assert_eq!(phone.last, AppBlockSteps::default());
    }

    #[test]
    fn none_installed_is_a_report_and_a_policy_without_such_rules_gives_none() {
        let mut phone = Phone::new(policy(), &[]);
        assert_eq!(phone.check(), "APPS_BLOCKED [] []");
        phone.apps.insert(BET.to_owned(), Vec::new());
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["gambling"] []"#);
        phone.apps.clear();
        assert_eq!(phone.check(), "APPS_BLOCKED [] []");
        phone.policy.policy_version += 1;
        assert_eq!(phone.check(), "APPS_BLOCKED [] []", "for the new version");
        let mut phone = Phone::new(policy_with(AppsConfig::default()), &[BET]);
        assert_eq!(phone.check(), "");
    }

    #[test]
    fn a_new_policy_opens_what_it_no_longer_blocks() {
        let mut phone = Phone::new(policy(), &[BET, GAME]);
        phone.check();
        phone.policy.apps.deny.clear();
        phone.policy.policy_version += 1;
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["gambling"] []"#);
        assert!(phone.is_open(GAME) && !phone.is_open(BET));
        phone.policy.apps = AppsConfig::default();
        assert_eq!(phone.check(), "");
        assert!(phone.is_open(BET));
    }

    #[test]
    fn an_app_whose_name_begins_like_another_one_is_another_app() {
        // The first 15 bytes are the same, which is all that Linux would keep of the name of a process.
        let (short, long) = ("com.example.bet", "com.example.bets");
        let apps = |deny: &str| AppsConfig {
            deny: vec![deny.to_owned()],
            ..AppsConfig::default()
        };
        let mut phone = Phone::new(policy_with(apps(long)), &[short, long]);
        phone.check();
        assert!(phone.is_open(short) && !phone.is_open(long));
        let mut phone = Phone::new(policy_with(apps(short)), &[short, long]);
        phone.grants = vec![grant(
            "grt_1",
            GrantScope::AllowApp(long.to_owned()),
            600,
            false,
        )];
        phone.check();
        assert!(!phone.is_open(short) && phone.is_open(long));
    }

    #[test]
    fn grants_and_pauses_open_apps_until_they_end() {
        for (scope, opens_game) in [
            (GrantScope::AllowApp(BET.to_owned()), false),
            (GrantScope::PauseFiltering, true),
        ] {
            let mut phone = Phone::new(policy(), &[BET, GAME]);
            phone.check();
            phone.grants = vec![grant("grt_1", scope, 600, false)];
            phone.check();
            assert_eq!(
                (phone.is_open(BET), phone.is_open(GAME)),
                (true, opens_game)
            );
            assert_eq!(phone.last.check_again_in_secs, Some(603));
            let clock = |secs| ClockHealth::Verified {
                trusted_now: NOW + secs,
            };
            phone.clock = clock(600);
            phone.check();
            assert!(phone.is_open(BET));
            phone.clock = clock(601);
            assert!(
                phone
                    .check()
                    .ends_with(r#"APPS_BLOCKED ["gambling","named"] []"#)
            );
            assert!(!phone.is_open(BET) && !phone.is_open(GAME));
            assert_eq!(phone.last.check_again_in_secs, None);
        }
    }

    #[test]
    fn the_wrong_grant_opens_nothing_and_a_changed_clock_ends_them() {
        let mut elsewhere = grant("grt_1", GrantScope::PauseFiltering, 600, false);
        elsewhere.device_id = "dev_b".to_owned();
        let other_app = GrantScope::AllowApp("org.example.other".to_owned());
        let site = GrantScope::AllowDomain("example.org".to_owned());
        let mut phone = Phone::new(policy(), &[BET]);
        phone.grants = vec![
            elsewhere,
            grant("grt_2", other_app, 600, false),
            grant("grt_3", site, 600, false),
            grant("grt_4", GrantScope::TravelWindow, 600, false),
        ];
        phone.check();
        assert!(!phone.is_open(BET));

        phone.grants = vec![grant("grt_5", GrantScope::PauseFiltering, 600, false)];
        phone.check();
        assert!(phone.is_open(BET));
        phone.policy.enforcement.fail_closed_on_clock_tamper = true;
        phone.clock = ClockHealth::Tampered {
            reason: ClockTamperReason::WallDriftExceeded { drift_secs: 3_600 },
            trusted_now: NOW,
            detected_wall_ts: NOW + 3_600,
        };
        phone.check();
        assert!(!phone.is_open(BET));
    }

    #[test]
    fn an_offline_code_opens_all_apps_until_it_ends_whatever_the_clock_says() {
        let mut phone = Phone::new(policy(), &[BET, GAME]);
        phone.policy.enforcement.fail_closed_on_clock_tamper = true;
        phone.clock = ClockHealth::Tampered {
            reason: ClockTamperReason::WallDriftExceeded { drift_secs: 3_600 },
            trusted_now: NOW,
            detected_wall_ts: NOW + 3_600,
        };
        phone.check();
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
        phone.opening = Some(RunningOpening {
            grant_id: "grt_offline_1".to_owned(),
            left_secs: 900,
        });
        phone.check();
        assert!(phone.is_open(BET) && phone.is_open(GAME));
        assert_eq!(phone.last.check_again_in_secs, Some(900));
        phone.opening = None;
        phone.check();
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
    }

    #[test]
    fn a_single_use_grant_opens_the_app_only_once_its_use_has_begun() {
        let once = grant("grt_1", GrantScope::AllowApp(BET.to_owned()), 86_400, true);
        let mut phone = Phone::new(policy(), &[GAME]);
        phone.grants = vec![once.clone()];
        phone.check();
        assert_eq!(phone.last.grant_to_begin, None, "the app is not there");
        phone.apps.insert(BET.to_owned(), Vec::new());
        phone.check();
        assert_eq!(phone.last.grant_to_begin.as_deref(), Some("grt_1"));
        assert!(!phone.is_open(BET));
        phone.uses.begin(&once, NOW);
        phone.check();
        assert!(phone.is_open(BET));
        assert_eq!(phone.last.check_again_in_secs, Some(SINGLE_USE_SECS + 3));
        phone.clock = ClockHealth::Verified {
            trusted_now: NOW + SINGLE_USE_SECS + 1,
        };
        phone.check();
        assert!(!phone.is_open(BET));
        assert_eq!(phone.last.grant_to_begin, None);
    }

    #[test]
    fn what_somebody_else_opened_is_reported_and_suspended_again() {
        let mut phone = Phone::new(policy(), &[BET]);
        phone.check();
        phone.apps.insert(BET.to_owned(), Vec::new());
        assert_eq!(
            phone.check(),
            r#"APP_NOT_BLOCKED [] ["gambling"], APPS_BLOCKED ["gambling"] []"#
        );
        assert!(!phone.is_open(BET));
        assert_eq!(phone.check(), "");
    }

    #[test]
    fn a_suspension_that_fails_is_reported_once_and_tried_each_time() {
        let mut phone = Phone::new(policy(), &[BET, GAME]);
        phone.refuses = vec![BET.to_owned()];
        assert_eq!(phone.check(), r#"APP_NOT_BLOCKED ["named"] ["gambling"]"#);
        assert_eq!(phone.check(), "");
        assert_eq!(phone.last.suspend, [BET]);
        phone.refuses.clear();
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["gambling","named"] []"#);
    }

    #[test]
    fn what_a_phone_cannot_do_without_is_never_suspended_and_that_is_reported() {
        for name in [
            "com.example.dialer",
            "com.example.sms",
            "com.example.home",
            "com.example.keys",
            "com.example.settings",
            "com.example.reader",
            "com.chase.sig.android",
            "com.infonow.bofa",
            "com.wf.wellsfargomobile",
            "com.paypal.android.p2pmobile",
            "epic.mychart.android",
            "com.x8bit.bitwarden",
            "com.android.systemui.keyguard",
            "android",
            "com.android.systemui",
            "com.android.phone",
            "com.android.server.telecom",
            "com.android.emergency",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.settings",
            "com.android.vpndialogs",
            OWN_PACKAGE,
            GAME,
        ] {
            let mut policy = policy();
            policy.apps.deny = vec![name.to_owned()];
            let mut phone = Phone::new(policy, &[name]);
            if name == GAME {
                phone.system = vec![GAME.to_owned()];
                phone.persistent = vec![GAME.to_owned()];
            }
            assert_eq!(phone.check(), r#"APP_NOT_BLOCKED [] ["named"]"#, "{name}");
            assert!(
                phone.last.suspend.is_empty() && phone.is_open(name),
                "{name}"
            );
        }
    }

    #[test]
    fn preinstalled_system_consumer_apps_may_be_suspended() {
        let preinstalled = [
            "com.android.chrome",
            "com.sec.android.app.sbrowser",
            "com.google.android.youtube",
            "com.android.vending",
            "com.facebook.katana",
            "com.instagram.android",
            "com.zhiliaoapp.musically",
        ];
        let roles = known_roles();
        for name in preinstalled {
            for persistent in [Some(false), None] {
                let app = PhoneApp {
                    name: name.to_owned(),
                    state: AppState::Open,
                    system: Some(true),
                    persistent,
                };
                assert_eq!(roles.may_suspend(&app), MaySuspend::Yes, "{name}");
            }
            // Missing role info still fails closed to Unknown.
            let mut missing_role = known_roles();
            missing_role.launcher = None;
            let app = PhoneApp {
                name: name.to_owned(),
                state: AppState::Open,
                system: Some(true),
                persistent: Some(false),
            };
            assert_eq!(
                missing_role.may_suspend(&app),
                MaySuspend::Unknown,
                "{name}"
            );
        }

        let mut policy = policy_with(AppsConfig {
            deny: preinstalled.iter().map(|&n| n.to_owned()).collect(),
            ..AppsConfig::default()
        });
        let mut phone = Phone::new(policy.clone(), &preinstalled);
        phone.system = preinstalled.iter().map(|&n| n.to_owned()).collect();
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        for name in preinstalled {
            assert!(!phone.is_open(name), "{name} should be suspended");
        }

        // Also works under a curfew and a strict daily budget.
        let yt = "com.google.android.youtube";
        policy.apps = AppsConfig {
            schedules: vec![curfew(&[yt], "22:00", "07:00")],
            ..AppsConfig::default()
        };
        let mut night_phone = Phone::new(policy, &[yt]);
        night_phone.system = vec![yt.to_owned()];
        night_phone.clock = at(MIDNIGHT + 23 * HOUR);
        assert_eq!(night_phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert!(!night_phone.is_open(yt));

        let mut budget_phone = phone_with(vec![budget(&[yt], 10, LimitMode::Strict)]);
        budget_phone.apps.insert(yt.to_owned(), Vec::new());
        budget_phone.system = vec![yt.to_owned()];
        spend(&mut budget_phone, 600, Some(yt));
        assert_eq!(budget_phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert!(!budget_phone.is_open(yt));
    }

    #[test]
    fn trading_and_crypto_apps_may_be_suspended_while_excluded_from_screen_capture() {
        let trading = [
            "com.coinbase.android",
            "com.coinbase.pro",
            "com.coinbase.wallet",
            "com.robinhood.android",
        ];
        let roles = known_roles();
        for name in trading {
            assert!(
                matches_any_pattern(name, crate::sensitive_apps::BASELINE_BANKING_APPS),
                "{name} must stay excluded from AI screen capture"
            );
            let app = PhoneApp {
                name: name.to_owned(),
                state: AppState::Open,
                system: Some(false),
                persistent: Some(false),
            };
            assert_eq!(roles.may_suspend(&app), MaySuspend::Yes, "{name}");
        }

        let policy = policy_with(AppsConfig {
            deny: trading.iter().map(|&n| n.to_owned()).collect(),
            ..AppsConfig::default()
        });
        let mut phone = Phone::new(policy, &trading);
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        for name in trading {
            assert!(!phone.is_open(name), "{name} should be suspended");
        }
    }

    #[test]
    fn critical_android_package_lists_are_sorted_lowercase_and_spare_no_consumer_apps() {
        for list in [
            ANDROID_CORE_PACKAGES,
            ANDROID_EMERGENCY_AND_TELEPHONY,
            ANDROID_PACKAGE_AND_PERMISSIONS,
        ] {
            assert!(list.is_sorted(), "{list:?}");
            assert!(list.iter().all(|name| *name == name.to_ascii_lowercase()));
            for consumer in [
                "com.android.chrome",
                "com.android.vending",
                "com.google.android.youtube",
                "com.sec.android.app.sbrowser",
                "com.coinbase.android",
                "com.robinhood.android",
            ] {
                assert!(!list.contains(&consumer), "{consumer}");
            }
        }
    }

    #[test]
    fn an_app_that_the_phone_needs_now_is_opened_again() {
        let mut phone = Phone::new(policy(), &[GAME]);
        phone.check();
        phone.roles.launcher = Some(vec![GAME.to_owned()]);
        assert_eq!(phone.check(), r#"APP_NOT_BLOCKED [] ["named"]"#);
        assert!(phone.is_open(GAME));
    }

    #[test]
    fn with_a_role_unknown_nothing_new_is_suspended_and_nothing_is_opened() {
        type Forget = fn(&mut PhoneRoles);
        let forget: [Forget; 6] = [
            |roles| roles.phone = None,
            |roles| roles.messages = None,
            |roles| roles.launcher = None,
            |roles| roles.keyboards = None,
            |roles| roles.settings = None,
            |roles| roles.accessibility = None,
        ];
        for forget in forget {
            let mut phone = Phone::new(policy(), &[GAME]);
            phone.check();
            forget(&mut phone.roles);
            phone.apps.insert(BET.to_owned(), Vec::new());
            assert_eq!(phone.check(), r#"APP_NOT_BLOCKED ["named"] ["gambling"]"#);
            assert!(phone.is_open(BET) && !phone.is_open(GAME));
        }
    }

    #[test]
    fn one_missing_answer_is_let_pass_and_more_are_unknown_and_never_none() {
        let mut phone = Phone::new(policy(), &[BET]);
        phone.check();
        phone.silent_about = vec![BET.to_owned()];
        assert_eq!(phone.check(), "");
        assert_eq!(phone.check(), "APP_NOT_BLOCKED ? ?");
        assert_eq!(phone.check(), "");
        phone.silent_about.clear();
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["gambling"] []"#);
        assert!(!phone.is_open(BET));
    }

    #[test]
    fn without_a_saved_state_its_own_suspensions_are_found_and_those_of_others_stay() {
        let mut phone = Phone::new(policy(), &[BET, GAME, "org.example.focus"]);
        let focus = phone.apps.get_mut("org.example.focus").expect("app");
        focus.push("somebody else");
        phone.check();
        phone.saved = None;
        phone.policy.apps.deny.clear();
        phone.check();
        assert!(phone.is_open(GAME) && !phone.is_open(BET));
        assert_eq!(phone.apps["org.example.focus"], ["somebody else"]);
    }

    #[test]
    fn a_state_that_is_saved_keeps_what_it_was_about_to_suspend() {
        let mut phone = Phone::new(policy(), &[GAME]);
        // The app ends after Android suspended the game, before it looked again.
        phone.ask(false);
        phone.apps.insert(GAME.to_owned(), vec!["vigil"]);
        phone.policy.apps.deny.clear();
        phone.check();
        assert!(phone.is_open(GAME));
    }

    #[test]
    fn a_report_has_no_app_and_fits_its_kind() {
        let mut phone = Phone::new(policy(), &[BET, GAME]);
        phone.ask(false);
        phone.apps.insert(GAME.to_owned(), vec!["vigil"]);
        phone.apps.insert(BET.to_owned(), vec!["vigil"]);
        let report = phone.ask(true).report.expect("report");
        let version = phone.policy.policy_version;
        let json = json!({
            "policy_version": version, "blocked": ["gambling", "named"], "not_blocked": [],
        });
        assert_eq!(json!(report), json);
        let read = |kind: &str, json: serde_json::Value| {
            AppBlockReport::from_metadata(kind, &json.to_string())
        };
        assert_eq!(read("APPS_BLOCKED", json.clone()), Some(report));
        assert_eq!(read("APP_NOT_BLOCKED", json), None);
        assert_eq!(read("APPS_BLOCKED", json!({ "policy_version": 1 })), None);
        assert!(read("APP_NOT_BLOCKED", json!({ "policy_version": 1 })).is_some());
        let half = json!({ "policy_version": 1, "not_blocked": [] });
        assert_eq!(
            read("APPS_BLOCKED", half),
            None,
            "nobody knows what is blocked"
        );
        let named = json!({ "policy_version": 1, "blocked": [BET], "not_blocked": [] });
        assert_eq!(
            read("APPS_BLOCKED", named),
            None,
            "no name of an app is read"
        );
    }

    /// Thursday 2026-12-17 00:00 UTC.
    const MIDNIGHT: u64 = NOW - NOW % 86_400;
    const HOUR: u64 = 3_600;

    fn at(ts: u64) -> ClockHealth {
        ClockHealth::Verified { trusted_now: ts }
    }

    fn changed_clock(trusted_now: u64) -> ClockHealth {
        ClockHealth::Tampered {
            reason: ClockTamperReason::WallDriftExceeded { drift_secs: 3_600 },
            trusted_now,
            detected_wall_ts: trusted_now + 3_600,
        }
    }

    fn limit(apps: &[&str], mode: LimitMode, start: &str, end: &str) -> AppLimit {
        AppLimit {
            id: "hours".to_owned(),
            apps: apps.iter().map(|&app| app.to_owned()).collect(),
            daily_budget_minutes: None,
            blocked_schedules: vec![LimitSchedule::from(&curfew(&[], start, end))],
            max_opens_per_day: None,
            cool_down_minutes: None,
            include_websites: false,
            mode,
        }
    }

    /// Blocks gambling apps and the game from 22:00 to 07:00, the game with a limit.
    fn night() -> PolicyBundle {
        policy_with(AppsConfig {
            schedules: vec![curfew(&["category:gambling"], "22:00", "07:00")],
            limits: vec![limit(&[GAME], LimitMode::Strict, "22:00", "07:00")],
            ..AppsConfig::default()
        })
    }

    /// A phone with the policy of [`night`], at `ts`.
    fn phone_at(ts: u64) -> Phone {
        let mut phone = Phone::new(night(), &[BET, GAME, "org.example.other"]);
        phone.clock = at(ts);
        phone
    }

    const BOTH: &str = r#"APPS_BLOCKED ["gambling","named"] []"#;
    const NONE: &str = "APPS_BLOCKED [] []";

    #[test]
    fn apps_close_when_their_hours_begin_and_open_when_they_end_over_midnight() {
        let ten = MIDNIGHT + 22 * HOUR;
        let mut phone = phone_at(ten - 1);
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(BET) && phone.is_open(GAME));
        assert_eq!(phone.last.check_again_in_secs, Some(3));

        phone.clock = at(ten);
        assert_eq!(phone.check(), BOTH);
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
        assert!(phone.is_open("org.example.other"));
        for later in [2 * HOUR - 1, 2 * HOUR, 9 * HOUR - 1] {
            phone.clock = at(ten + later);
            assert_eq!(phone.check(), "", "{later}");
            assert!(!phone.is_open(BET) && !phone.is_open(GAME), "{later}");
        }

        phone.clock = at(ten + 9 * HOUR);
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(BET) && phone.is_open(GAME));
    }

    #[test]
    fn a_night_that_begins_on_a_listed_day_goes_on_into_the_next_day() {
        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        phone.policy.apps.schedules[0].days = vec![crate::policy::Weekday::Thu];
        for (hours, is_open) in [(23, false), (30, false), (31, true), (47, true), (-1, true)] {
            phone.clock = at(MIDNIGHT.saturating_add_signed(hours * 3_600));
            phone.check();
            assert_eq!(phone.is_open(BET), is_open, "{hours}");
        }
    }

    #[test]
    fn the_phone_blocks_at_each_minute_what_the_evaluator_of_linux_denies() {
        let two = |mode| {
            let mut limit = limit(&[GAME], mode, "09:15", "12:00");
            limit.blocked_schedules.push(LimitSchedule {
                days: vec![crate::policy::Weekday::Sat],
                block_start_local: "23:59".to_owned(),
                block_end_local: "23:58".to_owned(),
            });
            limit
        };
        let policy = policy_with(AppsConfig {
            schedules: vec![curfew(&["category:Gambling", GAME], "22:30", "06:30")],
            limits: vec![
                two(LimitMode::Strict),
                limit(&[BET], LimitMode::Soft, "08:00", "20:00"),
            ],
            ..AppsConfig::default()
        });
        let evaluator = PolicyEvaluator::new(policy.clone());
        let rules = AppRules::new(&policy);
        for utc_offset_min in [-720, -210, 0, 345, 840] {
            for minute in 0..7 * 1_440 {
                let now = MIDNIGHT + minute * 60 + 59;
                let hour = Hour::At {
                    now,
                    utc_offset_min,
                    is_sure: true,
                };
                let blocked = rules.blocked(hour, None, &[]);
                assert!(blocked.unknown.is_empty());
                let local = Some(LocalTimeContext::from_unix(now, utc_offset_min));
                for (app, categories) in [(GAME, &[][..]), (BET, &["gambling"][..])] {
                    let decision = evaluator.evaluate_app(app, categories, at(now), local);
                    let is_denied = matches!(decision, crate::Decision::Deny(_));
                    assert_eq!(blocked.now.contains_key(app), is_denied, "{app} {minute}");
                }
            }
        }
    }

    #[test]
    fn the_next_check_comes_at_each_change_and_each_half_hour() {
        let next = |ts, offset| {
            let hour = Hour::At {
                now: ts,
                utc_offset_min: offset,
                is_sure: true,
            };
            AppRules::new(&night())
                .next_change(hour)
                .map(|secs| ts + secs - ANCHOR_MARGIN_SECS)
        };
        let ten = MIDNIGHT + 22 * HOUR;
        assert_eq!(next(ten - 600, 0), Some(ten));
        assert_eq!(next(ten, 0), Some(ten + 1_800));
        assert_eq!(
            next(MIDNIGHT + 12 * HOUR + 61, 0),
            Some(MIDNIGHT + 12 * HOUR + 1_800)
        );
        // 07:00 in Kathmandu is no half hour of UTC.
        let seven = MIDNIGHT + 7 * HOUR - 345 * 60;
        assert_eq!(next(seven - 1, 345), Some(seven));
        assert_eq!(next(seven - 899, 345), Some(seven));

        let hour = Hour::At {
            now: NOW,
            utc_offset_min: 0,
            is_sure: true,
        };
        assert_eq!(
            AppRules::new(&policy()).next_change(hour),
            None,
            "blocked at every hour"
        );
        assert_eq!(
            AppRules::new(&policy_with(AppsConfig::default())).next_change(hour),
            None
        );
    }

    #[test]
    fn a_change_to_or_from_summer_time_and_a_new_time_zone_count_at_once() {
        // Berlin goes from +1 to +2 at 01:00 UTC, so 02:00 is skipped, and later back.
        for (before, after, start, closed_before) in [
            (60, 120, "03:00", false),
            (120, 60, "03:00", false),
            (120, 60, "02:00", true),
        ] {
            let change = MIDNIGHT + HOUR;
            let mut phone = phone_at(change - 1_200);
            phone.policy.apps.schedules = vec![curfew(&[BET], start, "03:30")];
            phone.utc_offset_min = Some(before);
            phone.check();
            assert_eq!(!phone.is_open(BET), closed_before, "{start}");
            assert_eq!(
                phone.last.check_again_in_secs,
                Some(1_200 + ANCHOR_MARGIN_SECS)
            );
            phone.clock = at(change);
            phone.utc_offset_min = Some(after);
            phone.check();
            let closes = after == 120 || start == "02:00";
            assert_eq!(!phone.is_open(BET), closes, "{start}");
        }

        // Noon in UTC is night in Auckland.
        let mut phone = phone_at(MIDNIGHT + 12 * HOUR);
        phone.check();
        assert!(phone.is_open(BET));
        phone.utc_offset_min = Some(780);
        phone.check();
        assert!(!phone.is_open(BET));
    }

    #[test]
    fn soft_limits_and_other_kinds_block_no_app_on_a_phone() {
        let mut uses = limit(&[GAME], LimitMode::Soft, "22:00", "07:00");
        uses.blocked_schedules.clear();
        uses.max_opens_per_day = Some(1);
        uses.cool_down_minutes = Some(1);
        let mut phone = Phone::new(
            policy_with(AppsConfig {
                schedules: vec![curfew(&["category:games"], "00:00", "23:59")],
                limits: vec![uses, limit(&[GAME], LimitMode::Soft, "00:00", "23:59")],
                ..AppsConfig::default()
            }),
            &[BET, GAME],
        );
        for (clock, offset) in [
            (at(NOW), Some(0)),
            (at(NOW), None),
            (changed_clock(NOW), Some(0)),
        ] {
            phone.clock = clock;
            phone.utc_offset_min = offset;
            assert_eq!(phone.check(), "");
            assert_eq!((phone.last.suspend.len(), phone.is_open(GAME)), (0, true));
            assert_eq!(phone.last.check_budgets_in_secs, Some(60));
        }
    }

    /// Reads what Android recorded, as the phone does. `in_front` came to the front at the last call and is there now.
    fn spend(phone: &mut Phone, secs: u64, in_front: Option<&str>) {
        measure(phone, secs, in_front, true, true);
    }

    fn measure(phone: &mut Phone, secs: u64, in_front: Option<&str>, access: bool, readable: bool) {
        // 15 and 16 are the screen going on and off.
        let events = match in_front {
            Some(app) => vec![(15, "android"), (1, app)],
            None => vec![(16, "android")],
        };
        record(phone, secs, &events, access, readable);
    }

    /// `events` happened at the last call, in this order.
    fn record(phone: &mut Phone, secs: u64, events: &[(i32, &str)], access: bool, readable: bool) {
        use crate::android_usage::{AndroidEvent, AndroidReading};
        let before = phone.clock.trusted_now();
        let now = before + secs;
        phone.clock = at(now);
        let events = events.iter().map(|(event_type, package)| AndroidEvent {
            event_type: *event_type,
            time_ms: before * 1_000,
            package: (*package).to_owned(),
            class: "Main".to_owned(),
            category: None,
        });
        let events: Vec<_> = events.collect();
        let reading = AndroidReading {
            wall_ms: now * 1_000,
            monotonic_ms: now * 1_000,
            boot_count: 1,
            utc_offset_min: 0,
            trusted_now: now,
            clock_confirmed: phone.clock_confirmed,
        };
        let usage = phone.usage.get_or_insert_default();
        usage.collect(reading, Some(access), readable.then_some(&events[..]));
    }

    fn budget(apps: &[&str], minutes: u32, mode: LimitMode) -> AppLimit {
        AppLimit {
            daily_budget_minutes: Some(minutes),
            blocked_schedules: Vec::new(),
            ..limit(apps, mode, "00:00", "00:00")
        }
    }

    /// At noon, with nothing used.
    fn phone_with(limits: Vec<AppLimit>) -> Phone {
        let policy = policy_with(AppsConfig {
            limits,
            ..AppsConfig::default()
        });
        let mut phone = Phone::new(policy, &[BET, GAME, "org.example.other"]);
        phone.clock = at(MIDNIGHT + 12 * HOUR);
        spend(&mut phone, 0, None);
        phone
    }

    fn told(phone: &Phone) -> Vec<(BudgetNoticeKind, u64, bool)> {
        let notices = phone.last.notices.iter();
        notices
            .map(|n| (n.kind, n.minutes_left, n.closes))
            .collect()
    }

    fn limits_of(phone: &mut Phone) -> Option<(Option<String>, Option<LimitProblemReason>)> {
        let report = phone.ask(false).limit_report?;
        Some((report.limit_id, report.problem))
    }

    #[test]
    fn a_strict_budget_closes_the_app_until_the_new_day_and_warns_before() {
        use BudgetNoticeKind::{EndsSoon, UsedUp};
        let mut phone = phone_with(vec![budget(&[GAME], 30, LimitMode::Strict)]);
        assert_eq!(phone.check(), NONE);
        assert_eq!(phone.last.check_budgets_in_secs, Some(25 * 60));
        spend(&mut phone, 20 * 60, Some(GAME));
        assert_eq!(phone.check(), "");
        assert_eq!(phone.last.check_budgets_in_secs, Some(60));
        assert_eq!(told(&phone), []);
        spend(&mut phone, 5 * 60, Some(GAME));
        phone.check();
        assert_eq!(told(&phone), [(EndsSoon, 5, true)]);
        spend(&mut phone, 4 * 60 + 50, Some(GAME));
        phone.check();
        assert_eq!(told(&phone), []);
        assert_eq!(phone.last.check_budgets_in_secs, Some(10));
        assert!(phone.is_open(GAME));
        spend(&mut phone, 10, Some(GAME));
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert_eq!(told(&phone), [(UsedUp, 0, true)]);
        assert_eq!(phone.last.check_budgets_in_secs, None);
        assert!(!phone.is_open(GAME) && phone.is_open(BET));
        let to_midnight = 11 * HOUR + 30 * 60 + ANCHOR_MARGIN_SECS;
        assert_eq!(phone.last.check_again_in_secs, Some(to_midnight));

        spend(&mut phone, to_midnight - 60, None);
        assert_eq!(phone.check(), "");
        assert!(!phone.is_open(GAME));
        // Midnight by a clock that the server has not confirmed is none.
        phone.clock_confirmed = false;
        spend(&mut phone, 120, None);
        assert_eq!(phone.check(), "");
        assert!(!phone.is_open(GAME));
        phone.clock_confirmed = true;
        spend(&mut phone, 1, None);
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(GAME));
    }

    #[test]
    fn an_app_beside_the_one_opened_last_is_warned_about_and_closed_too() {
        use BudgetNoticeKind::{EndsSoon, UsedUp};
        let other = "org.example.other";
        let mut phone = phone_with(vec![budget(&[GAME], 30, LimitMode::Strict)]);
        spend(&mut phone, 20 * 60, Some(GAME));
        phone.check();
        spend(&mut phone, 5 * 60 + 10, Some(other));
        phone.check();
        assert_eq!(told(&phone), [(EndsSoon, 5, true)]);
        assert_eq!(phone.last.check_budgets_in_secs, Some(60));
        spend(&mut phone, 4 * 60, Some(other));
        phone.check();
        assert_eq!(phone.last.check_budgets_in_secs, Some(50));
        assert!(phone.is_open(GAME));
        spend(&mut phone, 50, Some(other));
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert_eq!(told(&phone), [(UsedUp, 0, true)]);
        assert!(!phone.is_open(GAME) && phone.is_open(other));
    }

    const OTHER: &str = "org.example.other";
    const HOME: &str = "org.example.launcher";

    fn opens(apps: &[&str], most: u32, mode: LimitMode) -> AppLimit {
        AppLimit {
            daily_budget_minutes: None,
            max_opens_per_day: Some(most),
            ..budget(apps, 1, mode)
        }
    }

    fn wait(apps: &[&str], minutes: u32, mode: LimitMode) -> AppLimit {
        AppLimit {
            daily_budget_minutes: None,
            cool_down_minutes: Some(minutes),
            ..budget(apps, 1, mode)
        }
    }

    /// `app` takes the place of `before`, and is on the screen for `secs`.
    fn switch(phone: &mut Phone, before: &str, app: &str, secs: u64) {
        let events = [(2, before), (1, app), (23, before)];
        record(phone, secs, &events, true, true);
    }

    #[test]
    fn after_the_last_open_the_app_closes_once_it_was_left_and_opens_on_the_next_day() {
        use BudgetNoticeKind::LastOpen;
        let mut phone = phone_with(vec![opens(&[GAME], 2, LimitMode::Strict)]);
        assert_eq!(phone.check(), NONE);
        spend(&mut phone, 0, Some(HOME));
        switch(&mut phone, HOME, GAME, 60);
        phone.check();
        assert_eq!(told(&phone), []);
        switch(&mut phone, GAME, HOME, 120);
        switch(&mut phone, HOME, GAME, 60);
        phone.check();
        assert_eq!(told(&phone), [(LastOpen, 0, true)]);
        // As on Linux, an app that is open goes on.
        spend(&mut phone, 3 * HOUR, Some(GAME));
        assert_eq!(phone.check(), "");
        assert!(phone.is_open(GAME));
        assert_eq!(told(&phone), []);
        switch(&mut phone, GAME, HOME, 50);
        phone.check();
        assert!(phone.is_open(GAME), "it can still come back");
        assert_eq!(phone.last.check_budgets_in_secs, Some(10));
        spend(&mut phone, 10, Some(HOME));
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert!(!phone.is_open(GAME) && phone.is_open(OTHER));

        phone.clock_confirmed = false;
        spend(&mut phone, 12 * HOUR, Some(HOME));
        phone.check();
        assert!(!phone.is_open(GAME), "nobody confirmed the new day");
        phone.clock_confirmed = true;
        spend(&mut phone, 1, Some(HOME));
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(GAME));
    }

    #[test]
    fn the_wait_begins_when_the_app_was_last_seen_and_an_attempt_does_not_prolong_it() {
        let mut phone = phone_with(vec![wait(&[GAME], 10, LimitMode::Strict)]);
        spend(&mut phone, 0, Some(HOME));
        switch(&mut phone, HOME, GAME, 300);
        phone.check();
        assert_eq!(told(&phone), []);
        switch(&mut phone, GAME, HOME, 65);
        // It was opened again before the phone looked.
        switch(&mut phone, HOME, GAME, 5);
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert!(!phone.is_open(GAME));
        assert_eq!(told(&phone), [(BudgetNoticeKind::TooSoon, 9, true)]);
        switch(&mut phone, GAME, HOME, 529);
        phone.check();
        assert!(!phone.is_open(GAME));
        spend(&mut phone, 1, Some(HOME));
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(GAME));
        switch(&mut phone, HOME, GAME, 60);
        phone.check();
        assert!(phone.is_open(GAME));
        assert_eq!(told(&phone), []);
    }

    #[test]
    fn an_attempt_uses_no_open_but_one_that_a_grant_allowed_does() {
        let mut rule = wait(&[GAME], 10, LimitMode::Strict);
        rule.max_opens_per_day = Some(3);
        for is_granted in [false, true] {
            let mut phone = phone_with(vec![rule.clone()]);
            spend(&mut phone, 0, Some(HOME));
            switch(&mut phone, HOME, GAME, 60);
            switch(&mut phone, GAME, HOME, 60);
            switch(&mut phone, HOME, GAME, 5);
            if is_granted {
                let now = phone.clock.trusted_now();
                let mut more = grant("grt_m", GrantScope::AllowApp(GAME.to_owned()), 0, false);
                (more.not_before, more.expires_at) = (now, now + 60);
                phone.grants = vec![more];
            }
            phone.check();
            assert_eq!(phone.is_open(GAME), is_granted);
            // The app closes when the grant ends, as with a budget.
            spend(&mut phone, 65, Some(GAME));
            phone.check();
            assert!(!phone.is_open(GAME));
            switch(&mut phone, GAME, HOME, 600);
            phone.check();
            assert!(phone.is_open(GAME));
            switch(&mut phone, HOME, GAME, 10);
            phone.check();
            let last = [(BudgetNoticeKind::LastOpen, 0, true)];
            assert_eq!(told(&phone), if is_granted { &last[..] } else { &[] });
        }
    }

    #[test]
    fn the_apps_of_one_limit_share_their_opens_and_their_wait() {
        let mut phone = phone_with(vec![opens(&[GAME, OTHER], 1, LimitMode::Strict)]);
        spend(&mut phone, 0, Some(HOME));
        switch(&mut phone, HOME, GAME, 60);
        phone.check();
        assert!(phone.is_open(GAME) && !phone.is_open(OTHER));

        let mut phone = phone_with(vec![wait(&[GAME, OTHER], 10, LimitMode::Strict)]);
        spend(&mut phone, 0, Some(HOME));
        switch(&mut phone, HOME, GAME, 60);
        phone.check();
        assert!(phone.is_open(GAME) && phone.is_open(OTHER));
        // From one to the other, as on Linux.
        switch(&mut phone, GAME, OTHER, 5);
        phone.check();
        assert!(phone.is_open(GAME), "it can still come back");
        assert!(!phone.is_open(OTHER));

        // Side by side, the first one goes on.
        let mut phone = phone_with(vec![wait(&[GAME, OTHER], 10, LimitMode::Strict)]);
        spend(&mut phone, 60, Some(GAME));
        spend(&mut phone, 60, Some(OTHER));
        phone.check();
        assert!(phone.is_open(GAME) && phone.is_open(OTHER));
        record(&mut phone, 60, &[(2, GAME), (23, GAME)], true, true);
        phone.check();
        assert!(!phone.is_open(GAME) && phone.is_open(OTHER));
    }

    #[test]
    fn a_soft_limit_on_opens_and_a_soft_wait_only_tell() {
        use BudgetNoticeKind::{LastOpen, TooManyOpens, TooSoon};
        let mut phone = phone_with(vec![opens(&[GAME], 1, LimitMode::Soft)]);
        spend(&mut phone, 0, Some(HOME));
        for expected in [
            &[(LastOpen, 0, false)][..],
            &[(TooManyOpens, 0, false)],
            &[],
        ] {
            switch(&mut phone, HOME, GAME, 60);
            phone.check();
            assert_eq!(told(&phone), expected);
            assert!(phone.is_open(GAME));
            switch(&mut phone, GAME, HOME, 60);
        }
        let mut phone = phone_with(vec![wait(&[GAME], 10, LimitMode::Soft)]);
        spend(&mut phone, 0, Some(HOME));
        for expected in [&[][..], &[(TooSoon, 9, false)], &[(TooSoon, 9, false)]] {
            switch(&mut phone, HOME, GAME, 5);
            phone.check();
            assert_eq!(told(&phone), expected);
            phone.check();
            assert_eq!(told(&phone), []);
            assert!(phone.is_open(GAME));
            switch(&mut phone, GAME, HOME, 60);
        }
    }

    #[test]
    fn opens_that_nobody_counted_close_the_app_and_count_as_one() {
        let limit = opens(&[GAME], 1, LimitMode::Strict);
        let mut phone = phone_with(vec![limit.clone()]);
        record(&mut phone, 60, &[(1, HOME)], false, true);
        phone.check();
        assert!(!phone.is_open(GAME));
        spend(&mut phone, 60, Some(HOME));
        phone.check();
        assert!(!phone.is_open(GAME), "it may have been opened meanwhile");

        let mut phone = phone_with(vec![limit]);
        phone.check();
        record(&mut phone, 5, &[], true, false);
        phone.check();
        assert!(phone.is_open(GAME));
        record(&mut phone, 60, &[], true, false);
        phone.check();
        assert!(!phone.is_open(GAME));
        phone.usage = None;
        phone.check();
        phone.check();
        assert!(!phone.is_open(GAME));
        phone.clock = changed_clock(phone.clock.trusted_now());
        spend(&mut phone, 5, Some(HOME));
        phone.check();
        assert!(phone.is_open(GAME), "a new count");
        phone.clock = changed_clock(phone.clock.trusted_now());
        phone.check();
        assert!(!phone.is_open(GAME));
    }

    #[test]
    fn the_status_counts_a_strict_budget_as_a_rule_before_it_is_used_up() {
        let mut phone = phone_with(vec![budget(&[GAME], 10, LimitMode::Strict)]);
        assert_eq!(phone.status(), AppBlockStatus::Unknown);
        spend(&mut phone, 5, Some(GAME));
        phone.check();
        assert!(phone.is_open(GAME));
        assert_eq!(phone.status(), AppBlockStatus::InPlace);
        spend(&mut phone, 600, Some(GAME));
        phone.check();
        assert!(!phone.is_open(GAME));
        assert_eq!(phone.status(), AppBlockStatus::InPlace);

        let soft = phone_with(vec![budget(&[GAME], 10, LimitMode::Soft)]);
        assert_eq!(soft.status(), AppBlockStatus::NoRules);
    }

    #[test]
    fn a_soft_budget_only_tells_once_a_day() {
        let mut phone = phone_with(vec![budget(&[GAME], 10, LimitMode::Soft)]);
        spend(&mut phone, 20 * 60, Some(GAME));
        assert_eq!(phone.check(), "");
        assert_eq!(told(&phone), [(BudgetNoticeKind::UsedUp, 0, false)]);
        assert!(phone.is_open(GAME));
        spend(&mut phone, 60, Some(GAME));
        phone.check();
        assert_eq!(told(&phone), []);
        assert_eq!(limits_of(&mut phone), None);
        spend(&mut phone, 12 * HOUR, None);
        spend(&mut phone, 9 * 60, Some(GAME));
        phone.check();
        assert_eq!(told(&phone), [(BudgetNoticeKind::EndsSoon, 1, false)]);
    }

    #[test]
    fn time_goes_on_counting_during_a_pause_and_a_grant_opens_a_used_up_app() {
        let mut phone = phone_with(vec![budget(&[GAME], 10, LimitMode::Strict)]);
        let mut pause = grant("grt_p", GrantScope::PauseFiltering, 0, false);
        pause.not_before = 0;
        pause.expires_at = phone.clock.trusted_now() + 1_200;
        phone.grants = vec![pause];
        spend(&mut phone, 1_200, Some(GAME));
        phone.check();
        assert!(phone.is_open(GAME));
        assert_eq!(told(&phone), []);
        spend(&mut phone, 5, Some(GAME));
        phone.check();
        assert!(!phone.is_open(GAME));

        let now = phone.clock.trusted_now();
        let mut more = grant("grt_m", GrantScope::AllowApp(GAME.to_owned()), 0, false);
        (more.not_before, more.expires_at) = (now, now + 600);
        phone.grants = vec![more];
        phone.check();
        assert!(phone.is_open(GAME));
    }

    #[test]
    fn time_that_nobody_measures_closes_the_app_and_a_short_failure_does_not() {
        let mut phone = phone_with(vec![budget(&[GAME], 10, LimitMode::Strict)]);
        assert_eq!(limits_of(&mut phone), Some((None, None)));
        phone.check();
        measure(&mut phone, 5, Some(GAME), true, false);
        phone.check();
        assert!(phone.is_open(GAME));
        assert_eq!(phone.last.check_budgets_in_secs, Some(60));
        measure(&mut phone, 60, Some(GAME), true, false);
        phone.check();
        assert!(!phone.is_open(GAME));
        spend(&mut phone, 5, None);
        phone.check();
        assert!(phone.is_open(GAME));

        // The user took the access away. What was used since the last look is unknown, so it counts.
        measure(&mut phone, 120, None, false, true);
        assert_eq!(phone.check(), r#"APPS_BLOCKED ["named"] []"#);
        assert!(!phone.is_open(GAME));
        assert_eq!(phone.last.check_budgets_in_secs, Some(60));
        let limit = budget(&[GAME], 10, LimitMode::Strict);
        spend(&mut phone, 5, None);
        let used = phone.usage.as_ref().and_then(|u| u.used_today(&limit));
        assert_eq!(used.map(|used| used.foreground_secs_today), Some(120));
        phone.check();
        assert!(phone.is_open(GAME));

        // Nothing could be read at all, twice in a row.
        phone.usage = None;
        assert_eq!(phone.check(), "");
        assert!(phone.is_open(GAME));
        assert_eq!(phone.check(), "APP_NOT_BLOCKED ? ?");
        assert!(!phone.is_open(GAME));
    }

    #[test]
    fn missing_access_is_reported_as_not_enforced_with_the_limit() {
        let mut phone = phone_with(vec![budget(&[GAME], 10, LimitMode::Strict)]);
        measure(&mut phone, 5, None, false, true);
        phone.check();
        phone.saved = None;
        phone.check();
        let mut state: AppBlocks =
            serde_json::from_str(phone.saved.as_deref().expect("state")).expect("state");
        assert_eq!(
            state
                .limits_reported
                .take()
                .map(|r| (r.limit_id, r.problem)),
            Some((
                Some("hours".to_owned()),
                Some(LimitProblemReason::ForegroundUnknown)
            ))
        );
    }

    #[test]
    fn what_a_phone_cannot_enforce_is_reported_with_the_limit_and_never_as_fine() {
        let still_running = Some(LimitProblemReason::StillRunning);
        let named = || budget(&[GAME], 10, LimitMode::Strict);
        let websites = AppLimit {
            include_websites: true,
            ..budget(&[GAME, "category:gambling"], 10, LimitMode::Strict)
        };
        let kinds = budget(&[GAME, "category:video"], 10, LimitMode::Strict);
        for limit in [websites, kinds] {
            let mut phone = phone_with(vec![limit]);
            let expected = (Some("hours".to_owned()), still_running);
            assert_eq!(limits_of(&mut phone), Some(expected));
            assert_eq!(limits_of(&mut phone), None);
            // What the phone can measure and close it does.
            spend(&mut phone, 600, Some(GAME));
            phone.check();
            assert!(!phone.is_open(GAME));
        }
        for limit in [
            named(),
            budget(&["category:gambling"], 10, LimitMode::Strict),
            opens(&[GAME], 3, LimitMode::Strict),
            wait(&[GAME], 3, LimitMode::Strict),
        ] {
            assert_eq!(limits_of(&mut phone_with(vec![limit])), Some((None, None)));
        }
        let mut phone = phone_with(vec![named()]);
        phone.persistent.push(GAME.to_owned());
        spend(&mut phone, 600, Some(GAME));
        let refused = Some((None, Some(LimitProblemReason::Refused)));
        assert_eq!(limits_of(&mut phone), refused);
    }

    #[test]
    fn a_budget_blocks_what_the_evaluator_of_linux_denies() {
        let mut both = budget(&[GAME, BET], 10, LimitMode::Strict);
        both.apps.push("category:video".to_owned());
        let mut phone = phone_with(vec![both.clone()]);
        let evaluator = PolicyEvaluator::new(phone.policy.clone());
        for (app, secs) in [
            (GAME, 200),
            (BET, 200),
            ("org.videolan.vlc", 199),
            (GAME, 1),
        ] {
            spend(&mut phone, secs, Some(app));
            phone.check();
            let usage = phone
                .usage
                .as_ref()
                .and_then(|usage| usage.used_today(&both));
            for app in [GAME, BET] {
                let decision =
                    evaluator.evaluate_app_with_usage(app, &[], phone.clock, None, |_| usage);
                assert_eq!(phone.is_open(app), decision.is_allowed());
            }
        }
        assert!(!phone.is_open(GAME));
        phone.clock = changed_clock(phone.clock.trusted_now() + HOUR * 24);
        phone.usage = None;
        phone.check();
        assert!(!phone.is_open(GAME));
    }

    #[test]
    fn a_policy_that_comes_within_its_hours_blocks_at_once_and_one_that_expired_goes_on() {
        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        let night = std::mem::replace(&mut phone.policy, policy_with(AppsConfig::default()));
        assert_eq!(phone.check(), "");
        phone.policy = night;
        assert_eq!(phone.check(), BOTH);
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));

        phone.policy.expires_at = NOW;
        phone.clock = at(MIDNIGHT + (24 * 365 + 23) * HOUR);
        assert_eq!(phone.check(), "");
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
        phone.clock = at(MIDNIGHT + (24 * 365 + 12) * HOUR);
        phone.check();
        assert!(phone.is_open(BET) && phone.is_open(GAME));
    }

    #[test]
    fn after_a_restart_nothing_opens_until_the_server_says_what_time_it_is() {
        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        phone.check();
        // The clock of the phone says noon, and nobody confirms that.
        phone.clock = at(MIDNIGHT + 36 * HOUR);
        phone.clock_confirmed = false;
        assert_eq!(phone.check(), "", "it has just started");
        assert_eq!(phone.check(), "APP_NOT_BLOCKED ? ?");
        assert_eq!(phone.check(), "");
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
        phone.clock_confirmed = true;
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(BET) && phone.is_open(GAME));
    }

    #[test]
    fn an_open_app_closes_if_the_time_stays_unknown_and_at_once_in_its_hours() {
        type Forget = fn(&mut Phone);
        let forget: [Forget; 3] = [
            |phone| phone.clock_confirmed = false,
            |phone| phone.utc_offset_min = None,
            |phone| phone.utc_offset_min = Some(100_000),
        ];
        for forget in forget {
            let mut phone = phone_at(MIDNIGHT + 12 * HOUR);
            phone.check();
            forget(&mut phone);
            assert_eq!(phone.check(), "");
            assert!(
                phone.is_open(BET),
                "for the seconds until the server answers"
            );
            assert_eq!(phone.last.check_again_in_secs, Some(UNKNOWN_HOUR_SECS));
            assert_eq!(phone.check(), "APP_NOT_BLOCKED ? ?");
            assert!(!phone.is_open(BET) && !phone.is_open(GAME));
            assert!(phone.is_open("org.example.other"));
        }

        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        phone.clock_confirmed = false;
        assert_eq!(phone.check(), BOTH);
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
    }

    #[test]
    fn with_the_hour_unknown_the_state_can_be_lost_and_what_the_phone_needs_stays_open() {
        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        phone.check();
        phone.saved = None;
        phone.clock_confirmed = false;
        phone.clock = at(MIDNIGHT + 36 * HOUR);
        phone.check();
        assert!(!phone.is_open(BET), "it is taken over and not opened");
        phone.clock_confirmed = true;
        phone.check();
        assert!(phone.is_open(BET));

        phone.clock_confirmed = false;
        phone.roles.launcher = Some(vec![GAME.to_owned()]);
        phone.check();
        phone.check();
        assert!(phone.is_open(GAME) && !phone.is_open(BET));

        // A suspension that fails is tried again, and does not look like one that somebody undid.
        let mut phone = phone_at(MIDNIGHT + 12 * HOUR);
        phone.utc_offset_min = None;
        phone.refuses = vec![BET.to_owned()];
        for _ in 0..3 {
            phone.check();
        }
        assert_eq!(phone.last.suspend, [BET]);
        phone.utc_offset_min = Some(0);
        assert_eq!(phone.check(), NONE);
        assert!(phone.is_open(BET) && phone.is_open(GAME));
    }

    #[test]
    fn a_changed_clock_closes_apps_at_once_if_the_policy_says_so() {
        let mut phone = phone_at(MIDNIGHT + 12 * HOUR);
        phone.clock = changed_clock(MIDNIGHT + 12 * HOUR);
        phone.policy.enforcement.fail_closed_on_clock_tamper = false;
        phone.check();
        assert!(phone.is_open(BET), "by the time that the server confirmed");
        phone.policy.enforcement.fail_closed_on_clock_tamper = true;
        assert_eq!(phone.check(), BOTH);
        assert!(!phone.is_open(BET) && !phone.is_open(GAME));
    }

    #[test]
    fn a_grant_opens_an_app_within_its_hours_and_only_there_a_single_use_begins() {
        let ten = MIDNIGHT + 22 * HOUR;
        let scope = GrantScope::AllowApp(BET.to_owned());
        let mut once = grant("grt_1", scope, 86_400, true);
        let mut phone = phone_at(ten - HOUR);
        phone.grants = vec![once.clone()];
        phone.check();
        assert_eq!(phone.last.grant_to_begin, None, "it is open anyway");
        phone.clock = at(ten);
        phone.check();
        assert_eq!(phone.last.grant_to_begin.as_deref(), Some("grt_1"));

        once.single_use = false;
        once.expires_at = ten + 600;
        phone.grants = vec![once];
        phone.check();
        assert!(phone.is_open(BET) && !phone.is_open(GAME));
        assert_eq!(phone.last.check_again_in_secs, Some(603));
        // It also counts if Android does not say what the local time is.
        phone.utc_offset_min = None;
        for _ in 0..2 {
            phone.check();
        }
        assert!(phone.is_open(BET) && !phone.is_open(GAME));
        phone.utc_offset_min = Some(0);
        phone.clock = at(ten + 601);
        phone.check();
        assert!(!phone.is_open(BET));
    }

    #[test]
    fn a_failure_within_the_hours_is_reported_and_outside_of_them_there_is_none() {
        let mut phone = phone_at(MIDNIGHT + 23 * HOUR);
        phone.refuses = vec![BET.to_owned()];
        assert_eq!(phone.check(), r#"APP_NOT_BLOCKED ["named"] ["gambling"]"#);
        phone.clock = at(MIDNIGHT + 36 * HOUR);
        assert_eq!(phone.check(), NONE);
        phone.silent_about = vec![BET.to_owned()];
        for _ in 0..2 {
            assert_eq!(phone.check(), "");
        }
    }
}
