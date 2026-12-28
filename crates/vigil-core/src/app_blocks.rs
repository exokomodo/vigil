//! Which apps on a phone the signed policy blocks at every hour, and which of them Vigil may suspend.
//!
//! The phone never hands over a list of its apps. [`AppBlocks::to_ask_about`] says which names it has to look at, and
//! [`AppBlocks::check`] what to do with them. A report says which kind of rule applied, and never names an app.
//!
//! Denying the site category `gambling` is about websites and blocks no app. An ally blocks apps with `apps.deny`, or
//! with a curfew or the blocked hours of a strict limit that leave no minute of the week open.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::clock::ClockHealth;
use crate::device_clock::ANCHOR_MARGIN_SECS;
use crate::grant_use::GrantUses;
use crate::offline_opening::RunningOpening;
use crate::policy::{
    AppSchedule, LimitMode, LimitSchedule, PolicyBundle, PolicyEvaluator, UnlockGrant, WEEK,
    blocked_minutes,
};
use crate::process_names::AppNames;
use crate::sensitive_apps::{
    BASELINE_BANKING_APPS, BASELINE_HEALTHCARE_APPS, BASELINE_LOCK_SCREEN_APPS,
    BASELINE_PASSWORD_MANAGERS, matches_any_pattern,
};
use crate::usage::AppCategory;

const GAMBLING_APPS: &str = include_str!("../../../data/gambling-apps.txt");

/// Vigil itself.
const OWN_PACKAGE: &str = "com.exokomodo.vigil";

/// From this many failed checks in a row on, the state counts as unknown. One can be a short failure.
const FAILED_CHECKS: u32 = 2;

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
    /// Whether it came with the phone. Left out if Android does not say.
    #[serde(default)]
    pub system: Option<bool>,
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
        let is_sensitive = [
            BASELINE_BANKING_APPS,
            BASELINE_HEALTHCARE_APPS,
            BASELINE_PASSWORD_MANAGERS,
            BASELINE_LOCK_SCREEN_APPS,
        ]
        .iter()
        .any(|patterns| matches_any_pattern(&name, patterns));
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
        if is_sensitive || has_role || name == OWN_PACKAGE || app.system == Some(true) {
            MaySuspend::Never
        } else if app.system.is_none() || roles.iter().any(|role| role.is_none()) {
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

/// What the phone has to do now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AppBlockSteps {
    /// The apps to suspend.
    pub suspend: Vec<String>,
    /// The apps to open again. Vigil suspended them, or nobody knows who did.
    pub open: Vec<String>,
    /// A single-use grant that would open an app that is installed. Its use has to begin first.
    pub grant_to_begin: Option<String>,
    /// When the first grant that opens a blocked app ends. The phone has to check again then.
    pub check_again_in_secs: Option<u64>,
    /// What to report now, if anything.
    pub report: Option<AppBlockReport>,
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
}

/// The names and `category:` tags that a curfew or a strict limit of `policy` covers at every hour.
fn all_week_targets(policy: &PolicyBundle) -> impl Iterator<Item = &str> {
    let apps = &policy.apps;
    let curfews = apps.schedules.iter().map(|curfew| {
        let window = LimitSchedule::from(curfew);
        (&curfew.apps, vec![window])
    });
    let limits = apps
        .limits
        .iter()
        .filter(|limit| limit.mode == LimitMode::Strict)
        .map(|limit| (&limit.apps, limit.blocked_schedules.clone()));
    curfews
        .chain(limits)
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

/// The apps that `policy` blocks at every hour, with the rules that do. Grants are not looked at.
fn blocked_apps(policy: &PolicyBundle) -> BTreeMap<String, BTreeSet<AppRule>> {
    let mut found: BTreeMap<String, BTreeSet<AppRule>> = BTreeMap::new();
    let mut add = |name: &str, rule| {
        found.entry(name.to_owned()).or_default().insert(rule);
    };
    for name in &policy.apps.deny {
        // `apps.deny` takes names only. A category there blocks nothing anywhere.
        if !name.trim().is_empty() && !name.contains(':') {
            add(name.trim(), AppRule::Named);
        }
    }
    for target in all_week_targets(policy) {
        match target_category(target) {
            Some(category) if category.eq_ignore_ascii_case(AppCategory::Gambling.as_str()) => {
                for name in gambling_apps() {
                    add(name, AppRule::Gambling);
                }
            }
            Some(_) => {}
            None if target.is_empty() => {}
            None => add(target, AppRule::Named),
        }
    }
    found
}

impl AppBlocks {
    /// The names that the phone has to look at for [`Self::check`].
    ///
    /// Without a saved state, the phone also has to look at each app that is suspended, because Vigil may have
    /// done that.
    #[must_use]
    pub fn to_ask_about(&self, policy: &PolicyBundle) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = blocked_apps(policy).into_keys().collect();
        names.extend(self.ours.iter().cloned());
        names
    }

    /// Say what to do about `apps`, and take it over into the state.
    ///
    /// The phone saves the state before it does [`AppBlockSteps::suspend`] and [`AppBlockSteps::open`]. If there was
    /// something to do, it then looks at the apps again and calls this with `acted`, which gives the report about the
    /// result and nothing more to do.
    ///
    /// `is_first` says that no saved state could be read. Every suspended app that the policy does not block is then to
    /// be opened. Android lifts only the suspensions of the app that asks, so those of others stay.
    pub fn check(
        &mut self,
        policy: &PolicyBundle,
        now: GrantsNow<'_>,
        apps: &[PhoneApp],
        roles: &PhoneRoles,
        is_first: bool,
        acted: bool,
    ) -> AppBlockSteps {
        let blocked = blocked_apps(policy);
        let grants = Lifts::new(policy, now);
        let mut steps = AppBlockSteps {
            check_again_in_secs: grants.next_end(blocked.keys()),
            ..AppBlockSteps::default()
        };
        let mut found = Found::default();
        for app in apps {
            let was_ours = self.ours.contains(&app.name);
            let rule = blocked.get(&app.name).filter(|_| !grants.lift(&app.name));
            match app.state {
                AppState::Absent => {
                    self.ours.remove(&app.name);
                    continue;
                }
                AppState::Unknown => {
                    found.is_unknown |= rule.is_some();
                    continue;
                }
                AppState::Open | AppState::Suspended => {}
            }
            let is_open = app.state == AppState::Open;
            let may = roles.may_suspend(app);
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
        let is_done = steps.suspend.is_empty() && steps.open.is_empty();
        // Before that, only what somebody else undid is news.
        if !blocked.is_empty() && (is_done || (found.was_undone && !found.is_unknown)) {
            steps.report = self.report(policy.policy_version, found);
        }
        steps
    }

    /// What of `found` to report, if it is news.
    fn report(&mut self, policy_version: u64, found: Found) -> Option<AppBlockReport> {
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
                blocked: Some(found.blocked),
                not_blocked: Some(found.not_blocked),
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
        /// Apps that Android does not suspend.
        refuses: Vec<String>,
        silent_about: Vec<String>,
        roles: PhoneRoles,
        grants: Vec<UnlockGrant>,
        uses: GrantUses,
        clock: ClockHealth,
        opening: Option<RunningOpening>,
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
                refuses: Vec::new(),
                silent_about: Vec::new(),
                roles: known_roles(),
                grants: Vec::new(),
                uses: GrantUses::default(),
                clock: ClockHealth::Verified { trusted_now: NOW },
                opening: None,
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
                PhoneApp {
                    name,
                    state,
                    system,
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
            let now = GrantsNow {
                grants: &self.grants,
                uses: &self.uses,
                clock: self.clock,
                opening: self.opening.as_ref(),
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
        assert!(blocked_apps(&policy).is_empty());
        for kind in [
            StarterProfileKind::Standard,
            StarterProfileKind::Strict,
            StarterProfileKind::Focus,
        ] {
            let policy = starter(kind);
            assert!(blocked_apps(&policy).is_empty(), "{kind}");
        }
    }

    #[test]
    fn only_a_rule_that_leaves_no_minute_open_blocks() {
        let blocks = |apps: AppsConfig| blocked_apps(&policy_with(apps)).contains_key(BET);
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
        assert!(blocked_apps(&policy)[BET].contains(&AppRule::Gambling));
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
        assert!(blocked_apps(&policy)[GAME].contains(&AppRule::Named));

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
            "epic.mychart.android",
            "com.x8bit.bitwarden",
            OWN_PACKAGE,
            GAME,
        ] {
            let mut policy = policy();
            policy.apps.deny = vec![name.to_owned()];
            let mut phone = Phone::new(policy, &[name]);
            if name == GAME {
                phone.system = vec![GAME.to_owned()];
            }
            assert_eq!(phone.check(), r#"APP_NOT_BLOCKED [] ["named"]"#, "{name}");
            assert!(
                phone.last.suspend.is_empty() && phone.is_open(name),
                "{name}"
            );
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
}
