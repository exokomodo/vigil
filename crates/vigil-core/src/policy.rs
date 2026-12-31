//! Policy AST, layered inheritance compiler, and precedence evaluator.
//!
//! Precedence rules (highest to lowest):
//! 1. Active signed `UnlockGrant` (ignored if clock is tampered and `fail_closed_on_clock_tamper` is enabled).
//! 2. Explicit `deny` (overrides explicit `allow` within the compiled policy).
//! 3. Explicit `allow` (exempts a domain from broad category blocks, never from explicit `deny`).
//! 4. Category `deny` and active app curfew schedules.
//! 5. With `unlisted_sites`, every other domain is blocked unless a list, the policy or the starter set names it.
//! 6. Default allow.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::blocklist::{Blocklist, BlocklistError, BlocklistRef};
use crate::clock::ClockHealth;
use crate::dns::SafeSearchMap;
use crate::input_check::validate_sha256_hex;
use crate::interrupts::Interrupts;
use crate::list_sources::is_help_site;
use crate::offline_opening::RunningOpening;
use crate::process_names::AppNames;
use crate::unlisted_sites::{
    PageHost, UnlistedSites, decide_unopened, helper_page, is_learning, section_that_is_there,
    why_open,
};
use crate::usage::AppCategory;

/// Verified OS enforcement tier reported by enrolled devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum ProtectionTier {
    /// Network-only DNS gateway protection without an enrolled OS agent.
    #[serde(rename = "TIER_0_NETWORK_ONLY")]
    Tier0NetworkOnly,
    /// Standard OS enforcement without Supervised MDM / Device Owner / non-admin separation.
    #[serde(rename = "TIER_1_STANDARD")]
    Tier1Standard,
    /// Hardened OS enforcement (Supervised MDM, Android Device Owner, or non-admin desktop separation).
    #[default]
    #[serde(rename = "TIER_2_HARDENED")]
    Tier2Hardened,
}

/// `SafeSearch` / Restricted Mode enforcement level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SafeSearchLevel {
    /// Disabled.
    #[default]
    Off,
    /// Moderate restriction (e.g., `restrictmoderate.youtube.com`).
    Moderate,
    /// Strict restriction (e.g., `forcesafesearch.google.com`, `restrict.youtube.com`).
    Strict,
}

/// Day of week for curfew schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Weekday {
    /// Returns the previous calendar weekday (used for overnight schedule wraparound).
    #[must_use]
    pub const fn previous(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }
}

/// Enforcement and tamper-posture settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct EnforcementConfig {
    /// Minimum expected OS protection tier for this device.
    pub min_protection_tier: ProtectionTier,
    /// Target heartbeat interval in seconds.
    pub heartbeat_interval_sec: u64,
    /// Grace window in seconds before dead-man's-switch alerts fire.
    pub heartbeat_grace_sec: u64,
    /// Fail closed on active `UnlockGrant`s and curfews when clock tampering is detected.
    pub fail_closed_on_clock_tamper: bool,
    /// Block QUIC (UDP/443) for monitored browsers so connections fall back to inspectable TLS SNI.
    pub block_quic_for_monitored: bool,
    /// Strip ECH parameters from DNS `HTTPS`/`SVCB` responses.
    pub strip_ech_records: bool,
}

impl Default for EnforcementConfig {
    fn default() -> Self {
        Self {
            min_protection_tier: ProtectionTier::Tier2Hardened,
            heartbeat_interval_sec: 900,
            heartbeat_grace_sec: 14_400,
            fail_closed_on_clock_tamper: true,
            block_quic_for_monitored: true,
            strip_ech_records: true,
        }
    }
}

/// Layer 4 anti-bypass configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AntiBypassConfig {
    /// Block direct outbound DNS (UDP/TCP 53), `DoT` (TCP 853) and DNS over QUIC (UDP 853).
    pub block_third_party_dns: bool,
    /// Block known third-party `DoH` resolver endpoints.
    pub block_doh_endpoints: bool,
    /// Block iCloud Private Relay canary domains.
    pub block_icloud_private_relay: bool,
    /// Block unauthorized VPN protocols/endpoints.
    pub block_unauthorized_vpn: bool,
    /// Moderator-allowlisted VPN endpoints (e.g., `vpn.company.example:51820`).
    pub allowed_vpn_endpoints: Vec<String>,
}

impl Default for AntiBypassConfig {
    fn default() -> Self {
        Self {
            block_third_party_dns: true,
            block_doh_endpoints: true,
            block_icloud_private_relay: true,
            block_unauthorized_vpn: true,
            allowed_vpn_endpoints: Vec::new(),
        }
    }
}

/// `SafeSearch` / Restricted Mode enforcement settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SafeSearchConfig {
    /// Google `SafeSearch` mode.
    pub google: SafeSearchLevel,
    /// `YouTube` Restricted mode.
    pub youtube: SafeSearchLevel,
    /// Bing `SafeSearch` mode.
    pub bing: SafeSearchLevel,
    /// `DuckDuckGo` `SafeSearch` mode.
    pub duckduckgo: SafeSearchLevel,
    /// Whether to block image search, and to hide pictures among other results. Only the browser extension
    /// does. Left out when off, so that a policy without it keeps the bytes it had before this existed.
    #[serde(skip_serializing_if = "is_false")]
    pub block_image_search: bool,
    /// Whether to block video search, in the same way.
    #[serde(skip_serializing_if = "is_false")]
    pub block_video_search: bool,
    /// Whether to hide pictures on sites that are neither known nor approved, and to keep text and links. Left out when
    /// off, in the same way. Only the browser extension does it, connected to the Linux daemon.
    #[serde(skip_serializing_if = "is_false")]
    pub hide_unknown_site_images: bool,
    /// SHA-256 digest of the list of known sites for `hide_unknown_site_images`, if the policy has no `unlisted_sites`,
    /// whose list counts otherwise. Without any list, only approved sites and the built-in starter set keep their pictures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_sites_sha256: Option<String>,
}

// Serde passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            google: SafeSearchLevel::Strict,
            youtube: SafeSearchLevel::Moderate,
            bing: SafeSearchLevel::Strict,
            duckduckgo: SafeSearchLevel::Strict,
            block_image_search: false,
            block_video_search: false,
            hide_unknown_site_images: false,
            known_sites_sha256: None,
        }
    }
}

/// Category blocklist configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CategoriesConfig {
    /// Denied category identifiers (e.g., `adult`, `explicit-video`, `proxy-bypass`).
    pub deny: Vec<String>,
    /// Optional SHA-256 hex digest of the compiled binary list artifact (`lists.blk`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_bundle_sha256: Option<String>,
}

impl CategoriesConfig {
    /// Digest of the compiled blocklist without which the denied categories cannot be checked. `None`
    /// if no category is denied or the policy names no list.
    #[must_use]
    pub fn required_list(&self) -> Option<&str> {
        self.list_bundle_sha256
            .as_deref()
            .filter(|_| !self.deny.is_empty())
    }

    /// The digest of [`Self::required_list`] in lowercase, for the address and the name of a file. `None` also if it
    /// is not a digest, because no list can ever have it.
    #[must_use]
    pub fn list_to_fetch(&self) -> Option<String> {
        let digest = self.required_list()?.trim();
        validate_sha256_hex(digest).ok()?;
        Some(digest.to_ascii_lowercase())
    }
}

/// Explicit domain allow and deny lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DomainsConfig {
    /// Explicitly allowed domains (exempt from category blocks, but overridden by explicit `deny`).
    pub allow: Vec<String>,
    /// Explicitly denied domains (exact or wildcard `*.example.test`; overrides `allow`).
    pub deny: Vec<String>,
}

/// Time-of-day curfew schedule for applications or app categories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSchedule {
    /// Unique identifier for this schedule rule (e.g., `night-curfew`).
    pub id: String,
    /// App identifiers or `category:<name>` tags covered by this schedule.
    pub apps: Vec<String>,
    /// Days of the week on which the curfew starts.
    pub days: Vec<Weekday>,
    /// Local curfew start time in `HH:MM` 24-hour format.
    pub block_start_local: String,
    /// Local curfew end time in `HH:MM` 24-hour format (may wrap past midnight).
    pub block_end_local: String,
    /// IANA timezone identifier (e.g., `America/Los_Angeles`).
    pub timezone: String,
}

/// Application filtering and curfew schedule settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppsConfig {
    /// Explicitly denied application IDs.
    pub deny: Vec<String>,
    /// Whether a computer closes the apps in `deny`. Left out when off, so a policy without it serializes as it did
    /// before the field existed. The Linux daemon follows it. [`crate::check_close_denied`] says for which names an ally
    /// may turn it on.
    #[serde(skip_serializing_if = "is_false")]
    pub close_denied: bool,
    /// Time-bounded curfew schedules.
    pub schedules: Vec<AppSchedule>,
    /// Time budgets, blocked hours, open limits and cool-downs. Left out when empty, so a policy
    /// without limits serializes as it did before the field existed. Older clients ignore it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limits: Vec<AppLimit>,
}

impl AppsConfig {
    /// Every app and category that a limit, a curfew or `deny` names, in that order.
    pub(crate) fn targets(&self) -> impl Iterator<Item = &str> {
        let limited = self.limits.iter().flat_map(|limit| &limit.apps);
        let scheduled = self.schedules.iter().flat_map(|curfew| &curfew.apps);
        let all = limited.chain(scheduled).chain(&self.deny);
        all.map(|target| target.trim())
    }
}

/// What happens when an [`AppLimit`] is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LimitMode {
    /// The app is blocked until the limit resets or a moderator grants an exception.
    #[default]
    Strict,
    /// The device warns and lets the user carry on. Reporting is the same as for `strict`.
    Soft,
}

/// Local hours during which the apps under an [`AppLimit`] are blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitSchedule {
    /// Days of the week on which the window starts.
    pub days: Vec<Weekday>,
    /// Local start time in `HH:MM` 24-hour format.
    pub block_start_local: String,
    /// Local end time in `HH:MM` 24-hour format (may wrap past midnight; equal to the start means
    /// the whole day).
    pub block_end_local: String,
}

impl AppSchedule {
    /// Whether it blocks any minute of the week. One without days or with times that nobody can read blocks none.
    pub(crate) fn blocks_at_some_time(&self) -> bool {
        blocked_minutes(&[self.into()]).contains(&true)
    }
}

impl From<&AppSchedule> for LimitSchedule {
    fn from(curfew: &AppSchedule) -> Self {
        Self {
            days: curfew.days.clone(),
            block_start_local: curfew.block_start_local.clone(),
            block_end_local: curfew.block_end_local.clone(),
        }
    }
}

/// Limits on how much the listed apps or app categories may be used. Every rule that is set
/// applies; [`crate::check_policy_limits`] says which values are accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLimit {
    /// Unique identifier for this limit (e.g., `social-budget`).
    pub id: String,
    /// App identifiers or `category:<name>` tags covered by this limit. Usage of all of them counts
    /// together.
    pub apps: Vec<String>,
    /// Foreground minutes allowed per local day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_budget_minutes: Option<u32>,
    /// Local hours during which the apps are blocked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_schedules: Vec<LimitSchedule>,
    /// Sessions that may be opened per local day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_opens_per_day: Option<u32>,
    /// Minutes that must pass after a session ends before the apps open again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cool_down_minutes: Option<u32>,
    /// Whether time on websites of the listed categories counts toward `daily_budget_minutes` too. The other rules
    /// are about apps only. Left out when off, so that a limit from before this existed keeps its bytes and its
    /// meaning.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_websites: bool,
    /// Whether reaching the limit blocks or only warns.
    #[serde(default)]
    pub mode: LimitMode,
}

impl AppLimit {
    /// Whether checking this limit needs the usage that [`LimitUsage`] carries.
    #[must_use]
    pub const fn needs_usage(&self) -> bool {
        self.daily_budget_minutes.is_some()
            || self.max_opens_per_day.is_some()
            || self.cool_down_minutes.is_some()
    }

    /// Whether this limit covers `app_id` or one of `app_categories`, on a device that knows its apps by `names`.
    #[must_use]
    pub fn applies_to(&self, app_id: &str, app_categories: &[&str], names: AppNames) -> bool {
        targets_app(&self.apps, app_id, app_categories, names)
    }

    /// Whether time on websites of `category` counts toward the daily budget, seen in the browser `browser_id`. It
    /// does not when the limit covers that browser itself, because all of its time counts then, once. A browser that
    /// the device cannot tell has the ID [`UNNAMED_BROWSER_APP_ID`](crate::UNNAMED_BROWSER_APP_ID), so
    /// `category:browsers` covers it and the ID of one browser does not.
    #[must_use]
    pub fn counts_websites(
        &self,
        browser_id: &str,
        category: AppCategory,
        names: AppNames,
    ) -> bool {
        self.include_websites
            && self.daily_budget_minutes.is_some()
            && targets_app(&self.apps, "", &[category.as_str()], names)
            && !self.applies_to(browser_id, &[AppCategory::Browsers.as_str()], names)
    }

    fn budget_is_used_up(&self, usage: LimitUsage) -> bool {
        self.daily_budget_minutes
            .is_some_and(|minutes| usage.foreground_secs_today >= u64::from(minutes) * 60)
    }

    /// The rule of this limit that is reached, if any. `usage` is `None` when the device could not
    /// count usage, and `local_time` is `None` when it does not know the local time: a rule that
    /// needs either is then reported as [`LimitKind::Unknown`], never as not reached.
    #[must_use]
    pub fn reached(
        &self,
        usage: Option<LimitUsage>,
        trusted_now: u64,
        local_time: Option<LocalTimeContext>,
    ) -> Option<LimitKind> {
        if !self.blocked_schedules.is_empty() {
            match local_time {
                None => return Some(LimitKind::Unknown),
                Some(local) => {
                    if any_window_is_active(&self.blocked_schedules, local) {
                        return Some(LimitKind::BlockedSchedule);
                    }
                }
            }
        }
        if !self.needs_usage() {
            return None;
        }
        let Some(usage) = usage else {
            return Some(LimitKind::Unknown);
        };
        if self.budget_is_used_up(usage) {
            return Some(LimitKind::DailyBudget);
        }
        if let Some(max) = self.max_opens_per_day
            && usage.opens_today >= max
        {
            return Some(LimitKind::MaxOpens);
        }
        if let Some(minutes) = self.cool_down_minutes
            && let Some(ended) = usage.last_session_ended_at
            && trusted_now < ended.saturating_add(u64::from(minutes) * 60)
        {
            return Some(LimitKind::CoolDown);
        }
        None
    }
}

/// What a device counted today, in local time, for all the apps that one [`AppLimit`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LimitUsage {
    /// Foreground seconds since local midnight.
    pub foreground_secs_today: u64,
    /// Sessions opened since local midnight.
    pub opens_today: u32,
    /// Unix timestamp (seconds) at which the last session ended, if one did today.
    pub last_session_ended_at: Option<u64>,
}

/// Which rule of an [`AppLimit`] was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    /// `daily_budget_minutes` is used up.
    DailyBudget,
    /// A `blocked_schedules` window is active.
    BlockedSchedule,
    /// `max_opens_per_day` sessions were opened.
    MaxOpens,
    /// The `cool_down_minutes` after the last session have not passed.
    CoolDown,
    /// The usage or local time the limit depends on is unknown, so it cannot be shown to be unmet.
    Unknown,
}

impl LimitKind {
    /// Lowercase label used across the FFI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DailyBudget => "daily_budget",
            Self::BlockedSchedule => "blocked_schedule",
            Self::MaxOpens => "max_opens",
            Self::CoolDown => "cool_down",
            Self::Unknown => "unknown",
        }
    }
}

/// URL-path and search-query keyword filtering rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct KeywordsConfig {
    /// Denied URL path prefixes or substrings.
    pub url_path_deny: Vec<String>,
    /// Named keyword deny-list identifiers.
    pub search_query_deny_lists: Vec<String>,
}

/// Optional on-device local AI screening configuration (metadata-only, off by default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalAiConfig {
    /// Whether on-device AI screening is enabled (requires explicit opt-in).
    pub enabled: bool,
    /// Alert payload mode (permanently `"metadata_only"`).
    pub mode: String,
    /// Minimum classification confidence score required to count a frame.
    pub confidence_threshold: f64,
    /// Number of consecutive high-confidence samples required before alerting.
    pub consecutive_frames: u32,
    /// Adaptive sampling interval in milliseconds.
    pub sample_interval_ms: u64,
    /// Foreground app categories eligible for sampling.
    pub monitored_app_categories: Vec<String>,
    /// Additional sensitive app IDs excluded from screen capture.
    pub extra_excluded_apps: Vec<String>,
    /// Sites that content analysis never looks at, each with every name below it, beside those that Vigil always leaves
    /// out. Left out when it is empty, so that a policy without it keeps its bytes.
    /// [`check_excluded_sites`](crate::check_excluded_sites) says which names are accepted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excluded_sites: Vec<String>,
}

impl Default for LocalAiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "metadata_only".to_owned(),
            confidence_threshold: 0.88,
            consecutive_frames: 2,
            sample_interval_ms: 5_000,
            monitored_app_categories: vec!["browsers".to_owned(), "social".to_owned()],
            extra_excluded_apps: Vec::new(),
            excluded_sites: Vec::new(),
        }
    }
}

/// Canonical Moderator-signed policy bundle (Design 0001 Section 4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundle {
    /// Policy schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Unique identifier for this policy bundle.
    pub policy_id: String,
    /// Strictly monotonic policy version number used for anti-rollback verification.
    pub policy_version: u64,
    /// Protected user identifier.
    pub user_id: String,
    /// Optional target device identifier (`None` applies to all user devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Unix timestamp (seconds) when the policy was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) when the policy becomes valid.
    pub not_before: u64,
    /// Unix timestamp (seconds) when the policy expires.
    pub expires_at: u64,
    /// Enforcement and tamper-posture settings.
    #[serde(default)]
    pub enforcement: EnforcementConfig,
    /// Anti-bypass settings.
    #[serde(default)]
    pub anti_bypass: AntiBypassConfig,
    /// `SafeSearch` / Restricted Mode settings.
    #[serde(default)]
    pub safesearch: SafeSearchConfig,
    /// Denied category configuration.
    #[serde(default)]
    pub categories: CategoriesConfig,
    /// Explicit domain allow/deny rules.
    #[serde(default)]
    pub domains: DomainsConfig,
    /// Application deny and curfew schedules.
    #[serde(default)]
    pub apps: AppsConfig,
    /// URL-path and search-query keyword rules.
    #[serde(default)]
    pub keywords: KeywordsConfig,
    /// Optional on-device local AI settings.
    #[serde(default)]
    pub local_ai: LocalAiConfig,
    /// What happens to a site that no other rule decides. Left out when it is not set, so that a policy without it
    /// keeps its bytes. A policy that has it is signed under another prefix, and nothing enforces it yet.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "section_that_is_there"
    )]
    pub unlisted_sites: Option<UnlistedSites>,
    /// Which prompts a blocked page goes through. Left out when it is not set, so that a policy without it keeps its
    /// bytes, and then [`Interrupts::default`] applies. Only the browser extension follows
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupts: Option<Interrupts>,
    /// Days that a person waits before they can leave Vigil alone. Left out when it is not set, so that a policy without
    /// it keeps its bytes. A device reads it only through [`exit_wait_secs`](crate::exit_wait_secs), which never gives
    /// less than 14 days. Nobody can leave alone yet, so nothing follows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_wait_days: Option<u64>,
    /// Whether a person can leave Vigil alone at all. `None` (default) or `Some(true)` allows leaving alone after the
    /// wait; `Some(false)` disables leaving alone so that only a co-signed release can end protection. Left out when
    /// `None`, so that a policy without it keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo_exit_enabled: Option<bool>,
    /// Whether a person can leave Vigil alone without server receipts after [`WITHOUT_SERVER_SECS`](crate::WITHOUT_SERVER_SECS)
    /// of running time. Opt-in: `None` (default) or `Some(false)` disables offline exit; `Some(true)` enables it when
    /// leaving alone is enabled. Ignored when `solo_exit_enabled` is `Some(false)`. Left out when `None`, so that a
    /// policy without it keeps its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo_exit_without_server: Option<bool>,
}

const fn default_schema_version() -> u32 {
    1
}

/// Partial policy overlay used for hierarchical policy inheritance
/// (`defaults -> profile -> user -> device`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyLayer {
    /// Additional domains to allow at this layer.
    pub allow_domains: Vec<String>,
    /// Additional domains to deny at this layer.
    pub deny_domains: Vec<String>,
    /// Domains explicitly removed from inherited `deny` by a higher-precedence Moderator layer.
    pub remove_deny_domains: Vec<String>,
    /// Additional categories to deny at this layer.
    pub deny_categories: Vec<String>,
    /// Categories explicitly removed from inherited `deny` by a higher-precedence Moderator layer.
    pub remove_deny_categories: Vec<String>,
    /// Additional apps to deny at this layer.
    pub deny_apps: Vec<String>,
    /// Apps explicitly removed from inherited `deny` by a higher-precedence Moderator layer.
    pub remove_deny_apps: Vec<String>,
    /// Additional curfew schedules appended by this layer.
    pub add_schedules: Vec<AppSchedule>,
    /// Additional allowlisted VPN endpoints appended by this layer.
    pub allow_vpn_endpoints: Vec<String>,
}

/// Compile a base [`PolicyBundle`] with an ordered stack of [`PolicyLayer`] overlays
/// (`defaults -> profile -> user -> device`), returning a deterministic merged bundle.
#[must_use]
pub fn merge_policy_layers(mut base: PolicyBundle, layers: &[PolicyLayer]) -> PolicyBundle {
    let mut allow_domains: BTreeSet<String> = base
        .domains
        .allow
        .iter()
        .map(|d| normalize_rule_pattern(d))
        .collect();
    let mut deny_domains: BTreeSet<String> = base
        .domains
        .deny
        .iter()
        .map(|d| normalize_rule_pattern(d))
        .collect();
    let mut deny_categories: BTreeSet<String> = base
        .categories
        .deny
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect();
    let mut deny_apps: BTreeSet<String> =
        base.apps.deny.iter().map(|a| a.trim().to_owned()).collect();
    let mut allowed_vpns: BTreeSet<String> = base
        .anti_bypass
        .allowed_vpn_endpoints
        .iter()
        .map(|v| v.trim().to_owned())
        .collect();
    let mut schedules = base.apps.schedules.clone();

    for layer in layers {
        for removed in &layer.remove_deny_domains {
            deny_domains.remove(&normalize_rule_pattern(removed));
        }
        for allowed in &layer.allow_domains {
            allow_domains.insert(normalize_rule_pattern(allowed));
        }
        for denied in &layer.deny_domains {
            deny_domains.insert(normalize_rule_pattern(denied));
        }

        for removed in &layer.remove_deny_categories {
            deny_categories.remove(&removed.trim().to_ascii_lowercase());
        }
        for denied in &layer.deny_categories {
            deny_categories.insert(denied.trim().to_ascii_lowercase());
        }

        for removed in &layer.remove_deny_apps {
            deny_apps.remove(removed.trim());
        }
        for denied in &layer.deny_apps {
            deny_apps.insert(denied.trim().to_owned());
        }

        for vpn in &layer.allow_vpn_endpoints {
            allowed_vpns.insert(vpn.trim().to_owned());
        }

        for sched in &layer.add_schedules {
            schedules.retain(|existing| existing.id != sched.id);
            schedules.push(sched.clone());
        }
    }

    base.domains.allow = allow_domains.into_iter().collect();
    base.domains.deny = deny_domains.into_iter().collect();
    base.categories.deny = deny_categories.into_iter().collect();
    base.apps.deny = deny_apps.into_iter().collect();
    base.anti_bypass.allowed_vpn_endpoints = allowed_vpns.into_iter().collect();
    base.apps.schedules = schedules;
    base
}

/// Capability scope carried by a Moderator-signed [`UnlockGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum GrantScope {
    /// Temporarily allow a specific domain (overrides explicit and category deny).
    AllowDomain(String),
    /// Temporarily allow a specific application (overrides app deny and curfew schedules).
    AllowApp(String),
    /// Temporarily bypass captive-portal restrictions.
    CaptivePortalBypass,
    /// Temporarily pause filtering on this device.
    PauseFiltering,
    /// Approved travel / offline grace window for dead-man's-switch tracking.
    TravelWindow,
    /// Releases nothing any more. Earlier versions released a device for a grant with this scope and one
    /// signature. See [`crate::release`].
    Unenroll,
}

/// Moderator-signed temporary unlock or exception capability (Design 0001 Section 4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Target device identifier bound to this grant.
    pub device_id: String,
    /// Moderator identifier who issued the grant.
    pub issued_by_moderator_id: String,
    /// Scoped capability granted to the device.
    pub scope: GrantScope,
    /// Human-readable audit reason.
    pub reason: String,
    /// Unix timestamp (seconds) when the grant becomes valid.
    pub not_before: u64,
    /// Unix timestamp (seconds) when the grant expires (inclusive).
    pub expires_at: u64,
    /// Whether this grant may only be used once. [`crate::grant_use`] defines a use.
    #[serde(default)]
    pub single_use: bool,
}

impl UnlockGrant {
    /// Returns `true` if this grant is active for `device_id` at `trusted_now`.
    #[must_use]
    pub fn is_active_at(&self, device_id: Option<&str>, trusted_now: u64) -> bool {
        if let Some(target_device) = device_id
            && self.device_id != target_device
        {
            return false;
        }
        trusted_now >= self.not_before && trusted_now <= self.expires_at
    }

    /// Whether this grant lifts the rules about `app_id` at `trusted_now`. A pause does.
    pub(crate) fn opens_app_at(
        &self,
        app_id: &str,
        device_id: Option<&str>,
        trusted_now: u64,
        names: AppNames,
    ) -> bool {
        self.is_active_at(device_id, trusted_now)
            && match &self.scope {
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => true,
                GrantScope::AllowApp(allowed_app) => names.means(allowed_app, app_id),
                GrantScope::AllowDomain(_) | GrantScope::TravelWindow | GrantScope::Unenroll => {
                    false
                }
            }
    }
}

pub(crate) const WEEK: [Weekday; 7] = [
    Weekday::Mon,
    Weekday::Tue,
    Weekday::Wed,
    Weekday::Thu,
    Weekday::Fri,
    Weekday::Sat,
    Weekday::Sun,
];

/// Local calendar day and clock minute (`0..1440`) used to evaluate curfew schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTimeContext {
    /// Local day of week.
    pub weekday: Weekday,
    /// Local hour (`0..=23`).
    pub hour: u8,
    /// Local minute (`0..=59`).
    pub minute: u8,
}

impl LocalTimeContext {
    /// Returns minutes since local midnight (`0..1440`).
    #[must_use]
    pub fn minutes_since_midnight(self) -> u16 {
        u16::from(self.hour) * 60 + u16::from(self.minute)
    }

    /// The local weekday, hour and minute at Unix time `ts` where local time is `utc_offset_min`
    /// minutes ahead of UTC.
    #[must_use]
    pub fn from_unix(ts: u64, utc_offset_min: i32) -> Self {
        const WEEK: [Weekday; 7] = [
            Weekday::Thu,
            Weekday::Fri,
            Weekday::Sat,
            Weekday::Sun,
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
        ];
        let local = i64::try_from(ts)
            .unwrap_or(i64::MAX)
            .saturating_add(i64::from(utc_offset_min) * 60);
        let day = local.div_euclid(86_400);
        let minute = local.rem_euclid(86_400) / 60;
        // `rem_euclid` keeps all three in range, so none of the conversions can fail.
        Self {
            weekday: WEEK[usize::try_from(day.rem_euclid(7)).unwrap_or(0)],
            hour: u8::try_from(minute / 60).unwrap_or(0),
            minute: u8::try_from(minute % 60).unwrap_or(0),
        }
    }
}

/// Reason explaining why a policy evaluation returned [`Decision::Allow`] or [`Decision::Deny`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionReason {
    /// Permitted by an active Moderator-signed [`UnlockGrant`].
    ActiveGrant {
        /// Identifier of the matching grant.
        grant_id: String,
    },
    /// Blocked by an explicit `deny` rule (takes precedence over `allow`).
    ExplicitDeny,
    /// Permitted by an explicit `allow` rule (exempting from category blocks).
    ExplicitAllow,
    /// Blocked because the domain belongs to a denied category.
    CategoryDeny {
        /// First matching denied category.
        category: String,
    },
    /// Blocked by an active application curfew schedule.
    ScheduleCurfew {
        /// Identifier of the active curfew schedule.
        schedule_id: String,
    },
    /// Blocked by an application curfew that counts as in force because the local time is unknown.
    CurfewTimeUnknown {
        /// Identifier of the curfew schedule.
        schedule_id: String,
    },
    /// A limit in `apps.limits` was reached. A `strict` limit denies, a `soft` one allows with this
    /// reason so the device can warn.
    LimitReached {
        /// Identifier of the limit.
        limit_id: String,
        /// The rule that was reached.
        kind: LimitKind,
    },
    /// Blocked because clock tampering triggered fail-closed enforcement.
    ClockTamperFailClosed,
    /// The policy names a compiled blocklist and none can be used, so the domain could not be checked
    /// against the denied categories. It is blocked, or allowed if it is a place to get help. The reason
    /// does not say which, because it is reported.
    BlocklistMissing,
    /// Permitted because it is in the built-in starter set ([`crate::is_starter_site`]).
    StarterSite,
    /// Permitted because the list of known sites has it as an ordinary site, in the mode that opens those.
    KnownSite,
    /// Permitted for pages of other sites or for programs, and not to be opened as a page of its own: a host of the
    /// categories `page-part`, `page-step` or `system` in the list of known sites, one that the policy names in
    /// `unlisted_sites.part_hosts` or `step_hosts`, or the name that `SafeSearch` answers with for an open site.
    HelperHost,
    /// Permitted only because `unlisted_sites.starts_at` has not come yet. The name will be blocked then.
    LearningWeek,
    /// The list of known sites that the policy names cannot be used, so nobody can tell whether the name is on it. It is
    /// blocked, or allowed if `unlisted_sites.starts_at` has not come yet. The reason does not say which, because it is
    /// reported.
    KnownSitesMissing,
    /// Blocked because nobody listed or approved it, and the policy blocks such sites.
    NotListed,
    /// Allowed by default because no deny rule matched.
    DefaultAllow,
}

impl DecisionReason {
    /// The event a client must report along with this decision, if the reason itself means that
    /// protection is not working.
    #[must_use]
    pub const fn tamper_signal(&self) -> Option<(TamperEventKind, TelemetrySeverity)> {
        match self {
            // The nearest existing kind: the filter's rules are not in place.
            Self::BlocklistMissing | Self::KnownSitesMissing => Some((
                TamperEventKind::FirewallRuleTamper,
                TelemetrySeverity::HighTamper,
            )),
            Self::ActiveGrant { .. }
            | Self::ExplicitDeny
            | Self::ExplicitAllow
            | Self::CategoryDeny { .. }
            | Self::ScheduleCurfew { .. }
            | Self::CurfewTimeUnknown { .. }
            | Self::LimitReached { .. }
            | Self::ClockTamperFailClosed
            | Self::StarterSite
            | Self::KnownSite
            | Self::HelperHost
            | Self::LearningWeek
            | Self::NotListed
            | Self::DefaultAllow => None,
        }
    }
}

/// Final allow/deny outcome produced by [`PolicyEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Request is allowed.
    Allow(DecisionReason),
    /// Request is blocked.
    Deny(DecisionReason),
}

impl Decision {
    /// Returns `true` if the decision is [`Decision::Allow`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow(_))
    }

    /// Returns `true` if the decision is [`Decision::Deny`].
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Deny(_))
    }
}

static SAFESEARCH: LazyLock<SafeSearchMap> = LazyLock::new(SafeSearchMap::bundled);

/// Runtime evaluator for a compiled [`PolicyBundle`] plus active [`UnlockGrant`]s.
#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    policy: PolicyBundle,
    grants: Vec<UnlockGrant>,
    opening: Option<RunningOpening>,
    allow_domains: Vec<String>,
    deny_domains: Vec<String>,
    deny_categories: BTreeSet<String>,
    app_names: AppNames,
    /// The list that [`PolicyBundle::known_sites_list`] names. `None` while there is none that matches.
    known_sites: Option<Arc<Blocklist>>,
}

impl PolicyEvaluator {
    /// Construct a new evaluator for a verified [`PolicyBundle`].
    #[must_use]
    pub fn new(policy: PolicyBundle) -> Self {
        let allow_domains = policy
            .domains
            .allow
            .iter()
            .map(|d| normalize_rule_pattern(d))
            .collect();
        let deny_domains = policy
            .domains
            .deny
            .iter()
            .map(|d| normalize_rule_pattern(d))
            .collect();
        let deny_categories = policy
            .categories
            .deny
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();

        Self {
            policy,
            grants: Vec::new(),
            opening: None,
            allow_domains,
            deny_domains,
            deny_categories,
            app_names: AppNames::default(),
            known_sites: None,
        }
    }

    /// Use `list` as the list of known sites, or none.
    ///
    /// Until this is called with the list that [`PolicyBundle::known_sites_list`] names, a policy with `unlisted_sites`
    /// blocks every name that depends on the list, and one that hides pictures hides them there.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError::BundleDigestMismatch`] if the policy names another list. The evaluator then has none.
    pub fn set_known_sites(&mut self, list: Option<Arc<Blocklist>>) -> Result<(), BlocklistError> {
        self.known_sites = None;
        if let (Some(digest), Some(list)) = (self.policy.known_sites_list(), list) {
            list.view().verify_expected_sha256(digest)?;
            self.known_sites = Some(list);
        }
        Ok(())
    }

    pub(crate) fn known_sites(&self) -> Option<&Blocklist> {
        self.known_sites.as_deref()
    }

    /// Compare the apps with the rules as `names` says. Without this, only whole names count.
    #[must_use]
    pub const fn with_app_names(mut self, names: AppNames) -> Self {
        self.app_names = names;
        self
    }

    /// How this evaluator compares apps with the rules.
    pub(crate) const fn app_names(&self) -> AppNames {
        self.app_names
    }

    /// Whether `apps.deny` names `app_id`.
    pub(crate) fn denies_app(&self, app_id: &str) -> bool {
        let mut denied = self.policy.apps.deny.iter();
        denied.any(|name| self.app_names.means(name, app_id))
    }

    /// Attach active Moderator-signed [`UnlockGrant`]s to this evaluator.
    #[must_use]
    pub fn with_grants(mut self, grants: Vec<UnlockGrant>) -> Self {
        self.grants = grants;
        self
    }

    /// Let what an offline code opened apply, which opens everything. The caller asked for it just now, so it applies
    /// whatever the clock says: it has a clock of its own.
    #[must_use]
    pub fn with_opening(mut self, opening: Option<RunningOpening>) -> Self {
        self.opening = opening;
        self
    }

    /// Why `opening` allows something, if it runs.
    fn opened(&self) -> Option<Decision> {
        let grant_id = self.opening.as_ref()?.grant_id.clone();
        Some(Decision::Allow(DecisionReason::ActiveGrant { grant_id }))
    }

    /// Add a single verified [`UnlockGrant`] to this evaluator.
    pub fn add_grant(&mut self, grant: UnlockGrant) {
        self.grants.push(grant);
    }

    /// Access the underlying [`PolicyBundle`].
    #[must_use]
    pub const fn policy(&self) -> &PolicyBundle {
        &self.policy
    }

    /// Evaluate a domain query against active grants, explicit deny/allow lists, and denied categories.
    ///
    /// Precedence:
    /// 1. Active [`UnlockGrant`] (ignored when `clock` is tampered and `fail_closed_on_clock_tamper` is set).
    /// 2. Explicit `domains.deny` (overrides `domains.allow`).
    /// 3. Explicit `domains.allow` (overrides `categories.deny`).
    /// 4. Denied categories matching `domain_categories`.
    /// 5. `unlisted_sites`, as [`Self::evaluate_domain_with_blocklist`] says.
    /// 6. Default allow.
    #[must_use]
    pub fn evaluate_domain(
        &self,
        domain: &str,
        domain_categories: &[&str],
        clock: ClockHealth,
    ) -> Decision {
        self.evaluate_domain_with_blocklist(domain, domain_categories, None, clock)
    }

    /// Evaluate a domain query against active grants, explicit deny/allow lists, supplied
    /// `domain_categories`, and an optional zero-allocation compiled [`BlocklistRef`] (`lists.blk`).
    ///
    /// Precedence:
    /// 1. Active [`UnlockGrant`] (ignored when `clock` is tampered and `fail_closed_on_clock_tamper` is set).
    /// 2. Explicit `domains.deny` (overrides `domains.allow`).
    /// 3. Explicit `domains.allow` (overrides `categories.deny` and compiled `lists.blk` entries).
    /// 4. Denied categories matching `domain_categories` or `blocklist`.
    /// 5. If the policy has `unlisted_sites`: a blocklist that it needs and that is missing blocks, as in
    ///    [`Self::evaluate_domain_requiring_blocklist`]. Then the starter set, the list of known sites, the helper
    ///    hosts of the policy and the `SafeSearch` answers for open sites allow. Everything else is blocked from
    ///    `starts_at` on, or if the clock is tampered.
    /// 6. Default allow.
    #[must_use]
    pub fn evaluate_domain_with_blocklist(
        &self,
        domain: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Decision {
        self.decide(domain, domain, domain_categories, blocklist, false, clock)
    }

    /// Decide `domain`, which is what the name `asked` leads to, or that name itself. `needs_list` says that a
    /// missing blocklist that the policy relies on blocks, which it always does with `unlisted_sites`.
    fn decide(
        &self,
        asked: &str,
        domain: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        needs_list: bool,
        clock: ClockHealth,
    ) -> Decision {
        if let Some(decision) = self.decide_by_rules(domain, domain_categories, blocklist, clock) {
            return decision;
        }

        let needs_list = needs_list || self.policy.unlisted_sites.is_some();
        if needs_list && blocklist.is_none() && self.policy.categories.required_list().is_some() {
            return if self.stays_open_without_blocklist(asked) {
                Decision::Allow(DecisionReason::BlocklistMissing)
            } else {
                Decision::Deny(DecisionReason::BlocklistMissing)
            };
        }

        // Many ordinary sites are an alias of a delivery network that is on no list.
        let name = normalize_domain(domain);
        let is_alias = !asked.is_empty() && normalize_domain(asked) != name;
        let Some(section) = self.policy.unlisted_sites.as_ref().filter(|_| !is_alias) else {
            return Decision::Allow(DecisionReason::DefaultAllow);
        };
        let known_sites = self.known_sites.as_deref();
        let open = if SAFESEARCH.is_answer(&name) {
            self.is_answer_for_an_open_site(section, &name, blocklist, clock)
                .then_some(DecisionReason::HelperHost)
        } else {
            why_open(section, &name, known_sites)
        };
        open.map_or_else(
            || {
                decide_unopened(
                    section,
                    self.policy.not_before,
                    known_sites.is_none(),
                    clock,
                )
            },
            Decision::Allow,
        )
    }

    /// Whether `SafeSearch` answers with `name` for a domain that is itself open under this policy.
    ///
    /// `SafeSearch` answers with an alias and no address, and an alias is never blocked for being unlisted. A resolver
    /// that follows aliases itself, such as `systemd-resolved`, asks for `name` on its own though, and would find it
    /// blocked. What the lists say about `name` does not count, so that a denial of the search engine closes it too.
    ///
    /// Only the domains that get the answer are looked at, and never an answer, so this cannot call itself.
    fn is_answer_for_an_open_site(
        &self,
        section: &UnlistedSites,
        name: &str,
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> bool {
        SAFESEARCH
            .domains_answered_with(name, &self.policy.safesearch)
            .any(
                |site| match self.decide_by_rules(site, &[], blocklist, clock) {
                    Some(decision) => decision.is_allowed(),
                    None => matches!(
                        why_open(section, site, self.known_sites.as_deref()),
                        Some(DecisionReason::KnownSite | DecisionReason::HelperHost)
                    ),
                },
            )
    }

    /// What the grants, the rules for names and the denied categories say about `domain`, or `None` if none of them
    /// decides it.
    pub(crate) fn decide_by_rules(
        &self,
        domain: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Option<Decision> {
        if let Some(opened) = self.opened() {
            return Some(opened);
        }
        if let Some(grant) = self.active_domain_grants(domain, clock).next() {
            return Some(Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: grant.grant_id.clone(),
            }));
        }
        let normalized = normalize_domain(domain);

        if self
            .deny_domains
            .iter()
            .any(|pattern| domain_matches_pattern(&normalized, pattern))
        {
            return Some(Decision::Deny(DecisionReason::ExplicitDeny));
        }

        if self
            .allow_domains
            .iter()
            .any(|pattern| domain_matches_pattern(&normalized, pattern))
        {
            return Some(Decision::Allow(DecisionReason::ExplicitAllow));
        }

        for cat in domain_categories {
            let norm_cat = cat.trim().to_ascii_lowercase();
            if self.deny_categories.contains(&norm_cat) {
                return Some(Decision::Deny(DecisionReason::CategoryDeny {
                    category: norm_cat,
                }));
            }
        }

        if let Some(bl) = blocklist {
            let denied_mask =
                bl.mask_for_categories(self.deny_categories.iter().map(String::as_str));
            if let Some(matched_cat) = bl.first_matching_category(&normalized, denied_mask) {
                return Some(Decision::Deny(DecisionReason::CategoryDeny {
                    category: matched_cat.to_owned(),
                }));
            }
        }

        None
    }

    /// Evaluate a domain like [`Self::evaluate_domain_with_blocklist`], and block it when the answer
    /// depends on a blocklist that is missing.
    ///
    /// A policy that denies categories and sets `categories.list_bundle_sha256` relies on that list.
    /// Without it nobody can tell which domains the categories cover, so every domain that no other
    /// rule decides is denied with [`DecisionReason::BlocklistMissing`]. Grants, explicit `deny` and
    /// explicit `allow` apply as usual. A place to get help ([`is_help_site`]) is allowed with the same
    /// reason, so the missing list is reported all the same.
    #[must_use]
    pub fn evaluate_domain_requiring_blocklist(
        &self,
        domain: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Decision {
        self.evaluate_alias_requiring_blocklist(domain, domain, domain_categories, blocklist, clock)
    }

    /// Evaluate `domain` like [`Self::evaluate_domain_requiring_blocklist`] when it is what the name
    /// `asked` leads to, for example through a CNAME record.
    ///
    /// Many places to get help are an alias for a name of their hosting company. Without this they would
    /// not resolve while the blocklist is missing.
    ///
    /// For the same reason `unlisted_sites` never blocks an alias. The caller has to evaluate `asked` itself first, and
    /// must not follow it if it is blocked.
    #[must_use]
    pub fn evaluate_alias_requiring_blocklist(
        &self,
        asked: &str,
        domain: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Decision {
        self.decide(asked, domain, domain_categories, blocklist, true, clock)
    }

    /// What a browser may do with `host` as the address of a page, or `None` without `unlisted_sites`, where every host
    /// that is not blocked opens.
    ///
    /// A host is judged as in [`Self::evaluate_domain_requiring_blocklist`]. A helper host is allowed there and opens
    /// as a page only until `starts_at`, or as a step.
    #[must_use]
    pub fn page_host(
        &self,
        host: &str,
        domain_categories: &[&str],
        blocklist: Option<&BlocklistRef<'_>>,
        clock: ClockHealth,
    ) -> Option<PageHost> {
        let section = self.policy.unlisted_sites.as_ref()?;
        let decision =
            self.evaluate_domain_requiring_blocklist(host, domain_categories, blocklist, clock);
        Some(match decision {
            Decision::Allow(DecisionReason::HelperHost)
                if !is_learning(section, self.policy.not_before, clock) =>
            {
                helper_page(
                    Some(section),
                    &normalize_domain(host),
                    self.known_sites.as_deref(),
                )
            }
            Decision::Allow(_) => PageHost::Site,
            Decision::Deny(DecisionReason::NotListed) => PageHost::NotListed,
            Decision::Deny(
                DecisionReason::KnownSitesMissing | DecisionReason::BlocklistMissing,
            ) => PageHost::ListMissing,
            Decision::Deny(_) => PageHost::Denied,
        })
    }

    /// Whether a client that cannot use the blocklist that the policy names still has to evaluate `asked`,
    /// without that list, because it is a place to get help. For any other name a damaged list is an error.
    #[must_use]
    pub fn stays_open_without_blocklist(&self, asked: &str) -> bool {
        self.policy.categories.required_list().is_some() && is_help_site(asked)
    }

    /// Parse an optional raw `lists.blk` byte slice, verify it against
    /// `policy.categories.list_bundle_sha256` when configured, and evaluate `domain`, which is what the
    /// name `asked` leads to, or that name itself.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError`] if `blocklist_bytes` fails magic, checksum, or policy digest validation,
    /// unless `asked` [stays open without the list](Self::stays_open_without_blocklist).
    pub fn evaluate_domain_with_blocklist_bytes(
        &self,
        asked: &str,
        domain: &str,
        domain_categories: &[&str],
        blocklist_bytes: Option<&[u8]>,
        clock: ClockHealth,
    ) -> Result<Decision, BlocklistError> {
        let parse = |bytes| {
            let bl = BlocklistRef::parse(bytes)?;
            if let Some(ref expected) = self.policy.categories.list_bundle_sha256 {
                bl.verify_expected_sha256(expected)?;
            }
            Ok(bl)
        };
        match blocklist_bytes.map(parse).transpose() {
            Ok(list) => Ok(self.decide(
                asked,
                domain,
                domain_categories,
                list.as_ref(),
                false,
                clock,
            )),
            Err(_) if self.stays_open_without_blocklist(asked) => Ok(self
                .evaluate_alias_requiring_blocklist(asked, domain, domain_categories, None, clock)),
            Err(e) => Err(e),
        }
    }

    /// Evaluate an application launch against active grants, `apps.deny`, curfew schedules and
    /// `apps.limits`, without usage. A limit that needs usage is treated as
    /// [`LimitKind::Unknown`]; use [`Self::evaluate_app_with_usage`] to pass it.
    #[must_use]
    pub fn evaluate_app(
        &self,
        app_id: &str,
        app_categories: &[&str],
        clock: ClockHealth,
        local_time: Option<LocalTimeContext>,
    ) -> Decision {
        self.evaluate_app_with_usage(app_id, app_categories, clock, local_time, |_| None)
    }

    /// Evaluate an application launch against active grants, `apps.deny`, curfew schedules and
    /// `apps.limits`. `usage` returns what the device counted today for the apps of one limit, or
    /// `None` when it could not count them.
    ///
    /// Precedence: grant, curfew, `strict` limits, explicit deny, then `soft` limits. An app that is denied both by
    /// a curfew or limit and by `apps.deny` gets the reason that a device may enforce apart from the list. A reached
    /// `strict` limit denies; a reached `soft` one allows with [`DecisionReason::LimitReached`] unless something else
    /// denies. Without `local_time` a curfew that blocks the app at some time denies too, with
    /// [`DecisionReason::CurfewTimeUnknown`]. Any limit covering the app denies when the clock is tampered with and
    /// `fail_closed_on_clock_tamper` is set.
    #[must_use]
    pub fn evaluate_app_with_usage(
        &self,
        app_id: &str,
        app_categories: &[&str],
        clock: ClockHealth,
        local_time: Option<LocalTimeContext>,
        usage: impl Fn(&AppLimit) -> Option<LimitUsage>,
    ) -> Decision {
        if let Some(opened) = self.opened() {
            return opened;
        }
        let trimmed_app = app_id.trim();
        let trusted_now = clock.trusted_now();
        let fail_closed =
            clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper;

        if !fail_closed && let Some(grant_id) = self.find_app_grant(trimmed_app, trusted_now) {
            return Decision::Allow(DecisionReason::ActiveGrant { grant_id });
        }

        for schedule in &self.policy.apps.schedules {
            if !targets_app(&schedule.apps, trimmed_app, app_categories, self.app_names) {
                continue;
            }
            if fail_closed {
                return Decision::Deny(DecisionReason::ClockTamperFailClosed);
            }
            let schedule_id = || schedule.id.clone();
            match local_time {
                Some(local) if is_schedule_active(schedule, local) => {
                    let schedule_id = schedule_id();
                    return Decision::Deny(DecisionReason::ScheduleCurfew { schedule_id });
                }
                None if schedule.blocks_at_some_time() => {
                    let schedule_id = schedule_id();
                    return Decision::Deny(DecisionReason::CurfewTimeUnknown { schedule_id });
                }
                _ => {}
            }
        }

        let mut soft = None;
        for limit in &self.policy.apps.limits {
            if !limit.applies_to(trimmed_app, app_categories, self.app_names) {
                continue;
            }
            if fail_closed {
                return Decision::Deny(DecisionReason::ClockTamperFailClosed);
            }
            let Some(kind) = limit.reached(usage(limit), trusted_now, local_time) else {
                continue;
            };
            let reason = DecisionReason::LimitReached {
                limit_id: limit.id.clone(),
                kind,
            };
            match limit.mode {
                LimitMode::Strict => return Decision::Deny(reason),
                LimitMode::Soft => {
                    soft.get_or_insert(reason);
                }
            }
        }

        if self.denies_app(trimmed_app) {
            return Decision::Deny(DecisionReason::ExplicitDeny);
        }
        Decision::Allow(soft.unwrap_or(DecisionReason::DefaultAllow))
    }

    /// Decide about time on websites of `category` in the browser `browser_id`, against the limits that
    /// [count it](AppLimit::counts_websites). `usage` is as for [`Self::evaluate_app_with_usage`]. Of the grants, only
    /// one that pauses filtering lifts these limits, because the device does not know the website.
    #[must_use]
    pub fn evaluate_websites_with_usage(
        &self,
        browser_id: &str,
        category: AppCategory,
        clock: ClockHealth,
        usage: impl Fn(&AppLimit) -> Option<LimitUsage>,
    ) -> Decision {
        let limits = || {
            let limits = self.policy.apps.limits.iter();
            limits.filter(|limit| limit.counts_websites(browser_id, category, self.app_names))
        };
        if clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper {
            return if limits().next().is_some() {
                Decision::Deny(DecisionReason::ClockTamperFailClosed)
            } else {
                Decision::Allow(DecisionReason::DefaultAllow)
            };
        }
        if let Some(grant_id) = self.find_app_grant("", clock.trusted_now()) {
            return Decision::Allow(DecisionReason::ActiveGrant { grant_id });
        }
        let mut soft = None;
        for limit in limits() {
            let kind = match usage(limit) {
                None => LimitKind::Unknown,
                Some(usage) if limit.budget_is_used_up(usage) => LimitKind::DailyBudget,
                Some(_) => continue,
            };
            let reason = DecisionReason::LimitReached {
                limit_id: limit.id.clone(),
                kind,
            };
            match limit.mode {
                LimitMode::Strict => return Decision::Deny(reason),
                LimitMode::Soft => {
                    soft.get_or_insert(reason);
                }
            }
        }
        Decision::Allow(soft.unwrap_or(DecisionReason::DefaultAllow))
    }

    /// The attached `allow_domain` grant with this ID, if it is active at the time of `clock`. There is none when
    /// `clock` is tampered and `fail_closed_on_clock_tamper` is set.
    #[must_use]
    pub fn active_domain_grant(&self, grant_id: &str, clock: ClockHealth) -> Option<&UnlockGrant> {
        let permitted =
            !(clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper);
        self.grants.iter().find(|grant| {
            permitted
                && grant.grant_id == grant_id
                && matches!(grant.scope, GrantScope::AllowDomain(_))
                && grant.is_active_at(self.policy.device_id.as_deref(), clock.trusted_now())
        })
    }

    /// The attached grants that allow `domain` at the time of `clock`. There are none when `clock` is
    /// tampered and `fail_closed_on_clock_tamper` is set.
    pub fn active_domain_grants(
        &self,
        domain: &str,
        clock: ClockHealth,
    ) -> impl Iterator<Item = &UnlockGrant> {
        let normalized = normalize_domain(domain);
        let permitted =
            !(clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper);
        self.grants.iter().filter(move |grant| {
            permitted
                && grant.is_active_at(self.policy.device_id.as_deref(), clock.trusted_now())
                && match &grant.scope {
                    GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => true,
                    GrantScope::AllowDomain(pattern) => {
                        domain_matches_pattern(&normalized, &normalize_rule_pattern(pattern))
                    }
                    GrantScope::AllowApp(_) | GrantScope::TravelWindow | GrantScope::Unenroll => {
                        false
                    }
                }
        })
    }

    /// The ID of the first curfew or strict limit that covers the app, whether it is reached or not. For a denial that
    /// names none, such as [`DecisionReason::ClockTamperFailClosed`].
    #[must_use]
    pub fn strict_rule_for(&self, app_id: &str, app_categories: &[&str]) -> Option<&str> {
        let apps = &self.policy.apps;
        let mut curfews = apps.schedules.iter();
        let curfew = curfews
            .find(|curfew| targets_app(&curfew.apps, app_id, app_categories, self.app_names));
        let mut limits = apps.limits.iter();
        curfew.map(|curfew| curfew.id.as_str()).or_else(|| {
            let limit = limits.find(|limit| {
                limit.mode == LimitMode::Strict
                    && limit.applies_to(app_id, app_categories, self.app_names)
            });
            limit.map(|limit| limit.id.as_str())
        })
    }

    /// The attached `allow_app` grants for `app_id` that are active at the time of `clock`. There are
    /// none when `clock` is tampered and `fail_closed_on_clock_tamper` is set.
    pub fn active_app_grants(
        &self,
        app_id: &str,
        clock: ClockHealth,
    ) -> impl Iterator<Item = &UnlockGrant> {
        let app_id = app_id.trim().to_owned();
        let permitted =
            !(clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper);
        self.grants.iter().filter(move |grant| {
            permitted
                && grant.is_active_at(self.policy.device_id.as_deref(), clock.trusted_now())
                && matches!(&grant.scope, GrantScope::AllowApp(app) if self.app_names.means(app, &app_id))
        })
    }

    fn find_app_grant(&self, app_id: &str, trusted_now: u64) -> Option<String> {
        self.app_grants_at(app_id, trusted_now)
            .next()
            .map(|grant| grant.grant_id.clone())
    }

    /// The attached grants that lift the rules about `app_id` at `trusted_now`, pauses included.
    pub(crate) fn app_grants_at(
        &self,
        app_id: &str,
        trusted_now: u64,
    ) -> impl Iterator<Item = &UnlockGrant> {
        self.grants.iter().filter(move |grant| {
            grant.opens_app_at(
                app_id,
                self.policy.device_id.as_deref(),
                trusted_now,
                self.app_names,
            )
        })
    }
}

/// Normalize a domain name by trimming whitespace, lowercasing ASCII, and stripping trailing dots.
#[must_use]
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn normalize_rule_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix("*.") {
        format!("*.{}", rest.trim_start_matches('.'))
    } else {
        trimmed
    }
}

/// Match a normalized domain against a normalized rule pattern (`example.test` or `*.example.test`).
pub(crate) fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        domain == suffix
            || (domain.len() > suffix.len()
                && domain.ends_with(suffix)
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
    } else {
        domain == pattern
    }
}

pub(crate) fn targets_app(
    targets: &[String],
    app_id: &str,
    app_categories: &[&str],
    names: AppNames,
) -> bool {
    for target in targets {
        let trimmed = target.trim();
        if let Some(cat) = trimmed.strip_prefix("category:") {
            let norm_cat = cat.trim().to_ascii_lowercase();
            if app_categories
                .iter()
                .any(|c| c.trim().eq_ignore_ascii_case(&norm_cat))
            {
                return true;
            }
        } else if names.means(trimmed, app_id) {
            return true;
        }
    }
    false
}

fn is_schedule_active(schedule: &AppSchedule, local: LocalTimeContext) -> bool {
    window_is_active(
        &schedule.days,
        &schedule.block_start_local,
        &schedule.block_end_local,
        local,
    )
}

pub(crate) fn window_is_active(
    days: &[Weekday],
    start: &str,
    end: &str,
    local: LocalTimeContext,
) -> bool {
    let Some(start) = parse_hh_mm(start) else {
        return false;
    };
    let Some(end) = parse_hh_mm(end) else {
        return false;
    };
    let now = local.minutes_since_midnight();

    if start == end {
        return days.contains(&local.weekday);
    }

    if start < end {
        days.contains(&local.weekday) && now >= start && now < end
    } else {
        // Overnight window (e.g., 22:30 -> 06:30): active after `start` on listed days,
        // or before `end` when the previous day is listed.
        (days.contains(&local.weekday) && now >= start)
            || (days.contains(&local.weekday.previous()) && now < end)
    }
}

/// For each minute of a week, whether one of `schedules` blocks it.
pub(crate) fn blocked_minutes(schedules: &[LimitSchedule]) -> Vec<bool> {
    let minutes = WEEK.iter().flat_map(|day| {
        (0..24).flat_map(move |hour| (0..60).map(move |minute| (*day, hour, minute)))
    });
    minutes
        .map(|(weekday, hour, minute)| {
            let local = LocalTimeContext {
                weekday,
                hour,
                minute,
            };
            any_window_is_active(schedules, local)
        })
        .collect()
}

/// Whether one of `schedules` blocks at `local`.
pub(crate) fn any_window_is_active(schedules: &[LimitSchedule], local: LocalTimeContext) -> bool {
    schedules
        .iter()
        .any(|s| window_is_active(&s.days, &s.block_start_local, &s.block_end_local, local))
}

pub(crate) fn parse_hh_mm(input: &str) -> Option<u16> {
    let (h_str, m_str) = input.trim().split_once(':')?;
    let h: u16 = h_str.parse().ok()?;
    let m: u16 = m_str.parse().ok()?;
    if h < 24 && m < 60 {
        Some(h * 60 + m)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_linux_cut_is_meant_only_where_the_caller_says_so() {
        const FULL: &str = "gnome-calculator";
        const CUT: &str = "gnome-calculato";
        let limit = || {
            let limit = serde_json::json!({
                "id": "sums", "apps": [FULL], "blocked_schedules": [{
                    "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                    "block_start_local": "00:00", "block_end_local": "23:59",
                }],
            });
            serde_json::from_value::<AppLimit>(limit).expect("limit")
        };
        let curfew = || {
            let curfew = serde_json::json!({
                "id": "night", "apps": [FULL], "timezone": "UTC",
                "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                "block_start_local": "00:00", "block_end_local": "23:59",
            });
            serde_json::from_value::<AppSchedule>(curfew).expect("curfew")
        };
        let mut rules = [sample_policy(), sample_policy(), sample_policy()];
        for policy in &mut rules {
            policy.apps = AppsConfig::default();
        }
        rules[0].apps.deny = vec![FULL.to_owned()];
        rules[1].apps.limits = vec![limit()];
        rules[2].apps.schedules = vec![curfew()];
        let clock = ClockHealth::Verified {
            trusted_now: sample_policy().not_before + 60,
        };
        let noon = Some(LocalTimeContext {
            weekday: Weekday::Tue,
            hour: 12,
            minute: 0,
        });
        let grant = |app: &str| UnlockGrant {
            grant_id: "grt".to_owned(),
            device_id: sample_policy().device_id.unwrap_or_default(),
            scope: GrantScope::AllowApp(app.to_owned()),
            reason: String::new(),
            issued_by_moderator_id: "mod".to_owned(),
            not_before: 0,
            expires_at: u64::MAX,
            single_use: false,
        };
        for policy in rules {
            let whole = PolicyEvaluator::new(policy.clone());
            let linux = whole.clone().with_app_names(AppNames::LinuxProcesses);
            assert!(whole.evaluate_app(FULL, &[], clock, noon).is_denied());
            assert!(!whole.evaluate_app(CUT, &[], clock, noon).is_denied());
            assert!(linux.evaluate_app(CUT, &[], clock, noon).is_denied());
            for (name, opens) in [(FULL, true), (CUT, true), ("gnome-calendar-x", false)] {
                let granted = linux.clone().with_grants(vec![grant(name)]);
                let decision = granted.evaluate_app(CUT, &[], clock, noon);
                assert_eq!(decision.is_allowed(), opens, "{name}");
                assert_eq!(
                    granted.active_app_grants(CUT, clock).count(),
                    usize::from(opens)
                );
            }
            // On a phone the two are different apps.
            let other = whole.with_grants(vec![grant(FULL)]);
            assert_eq!(other.active_app_grants(CUT, clock).count(), 0);
        }
    }

    #[test]
    fn only_a_digest_that_is_needed_is_fetched() {
        let wanted = |digest: &str, deny: &[&str]| {
            CategoriesConfig {
                deny: deny.iter().map(|&name| name.to_owned()).collect(),
                list_bundle_sha256: Some(digest.to_owned()),
            }
            .list_to_fetch()
        };
        let digest = "AB".repeat(32);
        assert_eq!(wanted(&digest, &["adult"]), Some("ab".repeat(32)));
        assert_eq!(wanted(&digest, &[]), None);
        assert_eq!(wanted("../../state", &["adult"]), None);
        assert_eq!(wanted(&"ab".repeat(31), &["adult"]), None);
    }

    fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_01TEST".to_owned(),
            policy_version: 1,
            user_id: "usr_01TEST".to_owned(),
            device_id: Some("dev_01TEST".to_owned()),
            issued_at: 1_797_532_800,
            not_before: 1_797_532_800,
            expires_at: 1_800_124_800,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig {
                deny: vec!["adult".to_owned(), "proxy-bypass".to_owned()],
                list_bundle_sha256: None,
            },
            domains: DomainsConfig {
                allow: vec![
                    "github.com".to_owned(),
                    "overlap.example.test".to_owned(),
                    "safe-false-positive.test".to_owned(),
                ],
                deny: vec![
                    "overlap.example.test".to_owned(),
                    "*.explicit-mirror.test".to_owned(),
                ],
            },
            apps: AppsConfig {
                deny: vec!["com.example.torbrowser".to_owned()],
                close_denied: false,
                schedules: vec![AppSchedule {
                    id: "night-curfew".to_owned(),
                    apps: vec!["category:browsers".to_owned()],
                    days: vec![Weekday::Mon, Weekday::Tue, Weekday::Wed],
                    block_start_local: "22:30".to_owned(),
                    block_end_local: "06:30".to_owned(),
                    timezone: "America/Los_Angeles".to_owned(),
                }],
                limits: Vec::new(),
            },
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
        }
    }

    #[test]
    fn deny_overrides_allow_except_active_unlock_grant() {
        let grant = UnlockGrant {
            grant_id: "grt_01TEMP".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowDomain("overlap.example.test".to_owned()),
            reason: "Temporary debugging exception".to_owned(),
            not_before: 1_797_533_000,
            expires_at: 1_797_536_600,
            single_use: false,
        };
        let evaluator = PolicyEvaluator::new(sample_policy()).with_grants(vec![grant]);

        // Before grant starts: explicit deny overrides explicit allow.
        let before = ClockHealth::Verified {
            trusted_now: 1_797_532_999,
        };
        assert_eq!(
            evaluator.evaluate_domain("overlap.example.test", &[], before),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );

        // During grant window: active UnlockGrant overrides explicit deny.
        let during = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };
        assert_eq!(
            evaluator.evaluate_domain("OVERLAP.EXAMPLE.TEST.", &[], during),
            Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: "grt_01TEMP".to_owned()
            })
        );

        // Immediately after grant expires: explicit deny takes over again.
        let after = ClockHealth::Verified {
            trusted_now: 1_797_536_601,
        };
        assert_eq!(
            evaluator.evaluate_domain("overlap.example.test", &[], after),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );
    }

    #[test]
    fn explicit_allow_exempts_category_deny_and_wildcards_match() {
        let evaluator = PolicyEvaluator::new(sample_policy());
        let clock = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };

        // Category deny blocks an un-allowlisted domain.
        assert_eq!(
            evaluator.evaluate_domain("unlisted-bad.test", &["adult"], clock),
            Decision::Deny(DecisionReason::CategoryDeny {
                category: "adult".to_owned()
            })
        );

        // Explicit allow exempts a domain from category deny.
        assert_eq!(
            evaluator.evaluate_domain("safe-false-positive.test", &["adult"], clock),
            Decision::Allow(DecisionReason::ExplicitAllow)
        );

        // Wildcard explicit deny matches both apex and subdomains, not lookalikes.
        assert_eq!(
            evaluator.evaluate_domain("cdn.explicit-mirror.test", &[], clock),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );
        assert_eq!(
            evaluator.evaluate_domain("explicit-mirror.test", &[], clock),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );
        assert_eq!(
            evaluator.evaluate_domain("not-explicit-mirror.test", &[], clock),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
    }

    #[test]
    fn missing_named_blocklist_denies_what_no_other_rule_decides() {
        let clock = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };
        let evaluate = |policy: &PolicyBundle, domain: &str, list: Option<&BlocklistRef<'_>>| {
            PolicyEvaluator::new(policy.clone()).evaluate_domain_requiring_blocklist(
                domain,
                &[],
                list,
                clock,
            )
        };
        let mut builder = crate::blocklist::BlocklistBuilder::new();
        builder.add_rule("listed.test", "adult").expect("rule");
        let bytes = builder.build().expect("build");
        let list = BlocklistRef::parse(&bytes).expect("parse");

        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(list.payload_sha256_hex());

        let missing = evaluate(&policy, "undecided.test", None);
        assert_eq!(missing, Decision::Deny(DecisionReason::BlocklistMissing));
        assert_eq!(
            DecisionReason::BlocklistMissing.tamper_signal(),
            Some((
                TamperEventKind::FirewallRuleTamper,
                TelemetrySeverity::HighTamper
            ))
        );

        // Rules that do not need the list still decide.
        assert_eq!(
            evaluate(&policy, "github.com", None),
            Decision::Allow(DecisionReason::ExplicitAllow)
        );
        assert_eq!(
            evaluate(&policy, "overlap.example.test", None),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );

        // With the list, only what it covers is denied.
        assert_eq!(
            evaluate(&policy, "undecided.test", Some(&list)),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        assert_eq!(
            evaluate(&policy, "listed.test", Some(&list)),
            Decision::Deny(DecisionReason::CategoryDeny {
                category: "adult".to_owned()
            })
        );

        // A list that no denied category uses is not needed, and neither is one the policy does not name.
        let mut no_categories = policy.clone();
        no_categories.categories.deny.clear();
        assert_eq!(
            evaluate(&no_categories, "undecided.test", None),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        assert_eq!(
            evaluate(&sample_policy(), "undecided.test", None),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
    }

    #[test]
    fn places_to_get_help_stay_open_without_the_blocklist_unless_denied_by_name() {
        let clock = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };
        let open = Decision::Allow(DecisionReason::BlocklistMissing);
        let blocked = Decision::Deny(DecisionReason::BlocklistMissing);
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some("0".repeat(64));
        policy.domains.deny.push("aa.org".to_owned());
        let evaluator = PolicyEvaluator::new(policy.clone());
        for (domain, expected) in [
            ("988lifeline.org", &open),
            ("chat.988Lifeline.org.", &open),
            ("not988lifeline.org", &blocked),
            ("988lifeline.org.lookalike.test", &blocked),
            ("dns.gamcare.org.uk", &blocked),
            // Non-emergency health, sex-ed, editorial, and forum sites fail closed without a blocklist.
            ("nofap.com", &blocked),
            ("scarleteen.com", &blocked),
            ("sexetc.org", &blocked),
            ("plannedparenthood.org", &blocked),
            ("nhs.uk", &blocked),
            ("harmreduction.org", &blocked),
            ("aa.org", &Decision::Deny(DecisionReason::ExplicitDeny)),
        ] {
            let missing = evaluator.evaluate_domain_requiring_blocklist(domain, &[], None, clock);
            assert_eq!(missing, *expected, "{domain}");
            let damaged = evaluator
                .evaluate_domain_with_blocklist_bytes(domain, domain, &[], Some(b"x"), clock)
                .ok();
            assert_eq!(damaged, is_help_site(domain).then_some(missing), "{domain}");
        }
        // A category that the client already knows still counts.
        assert!(
            evaluator
                .evaluate_domain_requiring_blocklist("rainn.org", &["adult"], None, clock)
                .is_denied()
        );

        // What a place to get help leads to is open for it, and for nothing else.
        for (asked, target, expected) in [
            ("rainn.org", "edge.hosting.test", &open),
            ("undecided.test", "edge.hosting.test", &blocked),
            ("undecided.test", "rainn.org", &blocked),
            (
                "rainn.org",
                "aa.org",
                &Decision::Deny(DecisionReason::ExplicitDeny),
            ),
        ] {
            let decision =
                evaluator.evaluate_alias_requiring_blocklist(asked, target, &[], None, clock);
            assert_eq!(decision, *expected, "{asked} to {target}");
        }

        // An ally can still allow a non-helpline site explicitly via `domains.allow`.
        let mut with_allow = policy.clone();
        with_allow.domains.allow.push("nhs.uk".to_owned());
        assert_eq!(
            PolicyEvaluator::new(with_allow).evaluate_domain_requiring_blocklist(
                "nhs.uk",
                &[],
                None,
                clock
            ),
            Decision::Allow(DecisionReason::ExplicitAllow)
        );

        // With its list, a policy decides as it says.
        let mut builder = crate::blocklist::BlocklistBuilder::new();
        builder.add_rule("rainn.org", "adult").expect("rule");
        let bytes = builder.build().expect("build");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert!(
            evaluator
                .evaluate_domain_requiring_blocklist("rainn.org", &[], Some(&list), clock)
                .is_denied()
        );

        // Nothing is missing if the policy names no list.
        policy.categories.list_bundle_sha256 = None;
        assert_eq!(
            PolicyEvaluator::new(policy).evaluate_domain_requiring_blocklist(
                "rainn.org",
                &[],
                None,
                clock
            ),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
    }

    #[test]
    fn denials_by_name_that_block_a_place_to_get_help_are_found() {
        let mut policy = sample_policy();
        policy.domains.deny = [
            "*.AA.org",
            "chat.988lifeline.org",
            "*.org.uk",
            "notaa.org",
            "bets.test",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            crate::denied_help_sites(&policy),
            ["*.AA.org", "chat.988lifeline.org", "*.org.uk"]
        );
    }

    #[test]
    fn a_grant_for_a_whole_site_opens_that_site_and_no_other() {
        let mut policy = sample_policy();
        policy.domains.deny = ["*.example.com", "*.notexample.com", "*.com.test"]
            .map(str::to_owned)
            .to_vec();
        let opened_by = |pattern: String, host: &str| {
            let grant = UnlockGrant {
                grant_id: "grt_01SITE".to_owned(),
                device_id: "dev_01TEST".to_owned(),
                issued_by_moderator_id: "mod_01TEST".to_owned(),
                scope: GrantScope::AllowDomain(pattern),
                reason: "Parts list".to_owned(),
                not_before: 1_797_533_000,
                expires_at: 1_797_536_600,
                single_use: false,
            };
            let clock = ClockHealth::Verified {
                trusted_now: 1_797_533_500,
            };
            let evaluator = PolicyEvaluator::new(policy.clone()).with_grants(vec![grant]);
            matches!(
                evaluator.evaluate_domain(host, &[], clock),
                Decision::Allow(DecisionReason::ActiveGrant { .. })
            )
        };
        let site = crate::whole_site("www.example.com").expect("site");
        let name = crate::exact_site("example.com").expect("name");
        for (host, by_site, by_name) in [
            ("example.com", true, true),
            ("www.example.com", true, false),
            ("img.cdn.example.com", true, false),
            ("notexample.com", false, false),
            ("example.com.test", false, false),
        ] {
            assert_eq!(opened_by(site.clone(), host), by_site, "{host}");
            assert_eq!(opened_by(name.clone(), host), by_name, "{host}");
        }
    }

    #[test]
    fn clock_tamper_fails_closed_on_grants_and_curfews() {
        let grant = UnlockGrant {
            grant_id: "grt_01ACTIVE".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowDomain("overlap.example.test".to_owned()),
            reason: "Work exception".to_owned(),
            not_before: 1_797_533_000,
            expires_at: 1_797_536_600,
            single_use: false,
        };
        let evaluator = PolicyEvaluator::new(sample_policy()).with_grants(vec![grant]);

        let tampered = ClockHealth::Tampered {
            reason: crate::clock::ClockTamperReason::WallClockMovedBackwards,
            trusted_now: 1_797_533_500,
            detected_wall_ts: 1_797_500_000,
        };

        // Grant is ignored when clock is tampered -> fails closed to ExplicitDeny.
        assert_eq!(
            evaluator.evaluate_domain("overlap.example.test", &[], tampered),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );

        // App covered by curfew schedule fails closed even during daytime local time.
        let daytime = Some(LocalTimeContext {
            weekday: Weekday::Fri,
            hour: 12,
            minute: 0,
        });
        assert_eq!(
            evaluator.evaluate_app("org.mozilla.firefox", &["browsers"], tampered, daytime),
            Decision::Deny(DecisionReason::ClockTamperFailClosed)
        );
    }

    #[test]
    fn local_time_comes_from_unix_time_and_the_utc_offset() {
        let at = |ts, offset| LocalTimeContext::from_unix(ts, offset);
        let thursday_midnight = LocalTimeContext {
            weekday: Weekday::Thu,
            hour: 0,
            minute: 0,
        };
        assert_eq!(at(0, 0), thursday_midnight);
        assert_eq!(
            at(86_399, 0),
            LocalTimeContext {
                weekday: Weekday::Thu,
                hour: 23,
                minute: 59,
            }
        );
        assert_eq!(at(86_400, 0).weekday, Weekday::Fri);
        // 2026-12-25 12:34:56 UTC is a Friday.
        let noon = 1_798_202_096;
        assert_eq!(
            at(noon, 0),
            LocalTimeContext {
                weekday: Weekday::Fri,
                hour: 12,
                minute: 34,
            }
        );
        assert_eq!(
            at(noon, -720),
            LocalTimeContext {
                weekday: Weekday::Fri,
                hour: 0,
                minute: 34,
            }
        );
        assert_eq!(
            at(noon, 840),
            LocalTimeContext {
                weekday: Weekday::Sat,
                hour: 2,
                minute: 34,
            }
        );
        assert_eq!(at(0, -60).weekday, Weekday::Wed);
    }

    #[test]
    fn active_app_grants_name_the_app_and_fail_closed() {
        let grant = |id: &str, scope| UnlockGrant {
            grant_id: id.to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope,
            reason: "test".to_owned(),
            not_before: 100,
            expires_at: 200,
            single_use: true,
        };
        let mut policy = sample_policy();
        policy.enforcement.fail_closed_on_clock_tamper = true;
        let evaluator = PolicyEvaluator::new(policy).with_grants(vec![
            grant("app", GrantScope::AllowApp("org.example.game".to_owned())),
            grant("other", GrantScope::AllowApp("org.example.chat".to_owned())),
            grant("pause", GrantScope::PauseFiltering),
        ]);
        let ids = |clock| {
            evaluator
                .active_app_grants(" org.example.game ", clock)
                .map(|g| g.grant_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(ClockHealth::Verified { trusted_now: 150 }), ["app"]);
        let none: [&str; 0] = [];
        assert_eq!(ids(ClockHealth::Verified { trusted_now: 201 }), none);
        assert_eq!(
            ids(ClockHealth::Tampered {
                reason: crate::ClockTamperReason::WallClockMovedBackwards,
                trusted_now: 150,
                detected_wall_ts: 0,
            }),
            none
        );
    }

    #[test]
    fn an_active_domain_grant_is_found_by_its_id_and_fails_closed() {
        let grant = |id: &str, scope| UnlockGrant {
            grant_id: id.to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope,
            reason: "test".to_owned(),
            not_before: 100,
            expires_at: 200,
            single_use: true,
        };
        let mut policy = sample_policy();
        policy.enforcement.fail_closed_on_clock_tamper = true;
        let evaluator = PolicyEvaluator::new(policy).with_grants(vec![
            grant("site", GrantScope::AllowDomain("a.example".to_owned())),
            grant("app", GrantScope::AllowApp("org.example".to_owned())),
        ]);
        let at = |trusted_now| ClockHealth::Verified { trusted_now };
        let is_found = |id, clock| evaluator.active_domain_grant(id, clock).is_some();
        assert!(is_found("site", at(150)));
        assert!(!is_found("site", at(99)));
        assert!(!is_found("site", at(201)));
        assert!(!is_found("app", at(150)));
        assert!(!is_found("other", at(150)));
        let tampered = ClockHealth::Tampered {
            reason: crate::ClockTamperReason::WallClockMovedBackwards,
            trusted_now: 150,
            detected_wall_ts: 0,
        };
        assert!(!is_found("site", tampered));
    }

    #[test]
    fn overnight_curfew_schedule_wraps_past_midnight() {
        let evaluator = PolicyEvaluator::new(sample_policy());
        let ok_clock = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };

        // Monday 23:00 -> blocked.
        let mon_night = Some(LocalTimeContext {
            weekday: Weekday::Mon,
            hour: 23,
            minute: 0,
        });
        assert_eq!(
            evaluator.evaluate_app("org.mozilla.firefox", &["browsers"], ok_clock, mon_night),
            Decision::Deny(DecisionReason::ScheduleCurfew {
                schedule_id: "night-curfew".to_owned()
            })
        );

        // Thursday 02:00 (previous day Wed is in schedule) -> blocked.
        let thu_early = Some(LocalTimeContext {
            weekday: Weekday::Thu,
            hour: 2,
            minute: 0,
        });
        assert_eq!(
            evaluator.evaluate_app("org.mozilla.firefox", &["browsers"], ok_clock, thu_early),
            Decision::Deny(DecisionReason::ScheduleCurfew {
                schedule_id: "night-curfew".to_owned()
            })
        );

        // Thursday 06:30 (end is exclusive) -> allowed.
        let thu_morning = Some(LocalTimeContext {
            weekday: Weekday::Thu,
            hour: 6,
            minute: 30,
        });
        assert_eq!(
            evaluator.evaluate_app("org.mozilla.firefox", &["browsers"], ok_clock, thu_morning),
            Decision::Allow(DecisionReason::DefaultAllow)
        );

        // Explicit app deny is blocked regardless of schedule.
        assert_eq!(
            evaluator.evaluate_app(
                "com.example.torbrowser",
                &["browsers"],
                ok_clock,
                thu_morning
            ),
            Decision::Deny(DecisionReason::ExplicitDeny)
        );
    }

    #[test]
    fn layered_policy_inheritance_merges_deterministically() {
        let base = sample_policy();
        let profile = PolicyLayer {
            deny_categories: vec!["gambling".to_owned()],
            deny_domains: vec!["casino.example.test".to_owned()],
            ..PolicyLayer::default()
        };
        let device_override = PolicyLayer {
            allow_domains: vec!["localhost".to_owned()],
            remove_deny_domains: vec!["overlap.example.test".to_owned()],
            allow_vpn_endpoints: vec!["vpn.company.example:51820".to_owned()],
            ..PolicyLayer::default()
        };

        let merged = merge_policy_layers(base, &[profile, device_override]);
        assert!(merged.categories.deny.contains(&"gambling".to_owned()));
        assert!(
            merged
                .domains
                .deny
                .contains(&"casino.example.test".to_owned())
        );
        assert!(
            !merged
                .domains
                .deny
                .contains(&"overlap.example.test".to_owned())
        );
        assert!(merged.domains.allow.contains(&"localhost".to_owned()));
        assert!(
            merged
                .anti_bypass
                .allowed_vpn_endpoints
                .contains(&"vpn.company.example:51820".to_owned())
        );
    }

    fn limited_policy(mode: LimitMode) -> PolicyBundle {
        let mut policy = sample_policy();
        policy.apps.schedules.clear();
        policy.apps.limits = vec![AppLimit {
            id: "social-budget".to_owned(),
            apps: vec!["category:social".to_owned(), "com.example.chat".to_owned()],
            daily_budget_minutes: Some(60),
            blocked_schedules: vec![LimitSchedule {
                days: vec![Weekday::Mon],
                block_start_local: "09:00".to_owned(),
                block_end_local: "12:00".to_owned(),
            }],
            max_opens_per_day: Some(5),
            cool_down_minutes: Some(15),
            include_websites: false,
            mode,
        }];
        policy
    }

    #[test]
    fn a_limit_from_before_websites_counted_keeps_its_bytes_and_its_meaning() {
        let old =
            r#"{"id":"video","apps":["category:video"],"daily_budget_minutes":60,"mode":"soft"}"#;
        let limit: AppLimit = serde_json::from_str(old).expect("limit");
        assert!(!limit.counts_websites("firefox", AppCategory::Video, AppNames::Whole));
        assert_eq!(serde_json::to_string(&limit).expect("json"), old);

        let new = AppLimit {
            include_websites: true,
            ..limit
        };
        assert!(new.counts_websites("firefox", AppCategory::Video, AppNames::Whole));
        let written = serde_json::to_string(&new).expect("json");
        assert!(written.contains(r#""include_websites":true"#), "{written}");
    }

    #[test]
    fn websites_in_a_browser_that_nobody_can_name_count_unless_the_limit_covers_all_browsers() {
        for (apps, on_top) in [
            (&["category:video"][..], true),
            (&["category:video", "firefox"][..], true),
            (&["category:video", "category:browsers"][..], false),
            (&["category:browsers"][..], false),
        ] {
            let limit = AppLimit {
                apps: apps.iter().map(|&app| app.to_owned()).collect(),
                include_websites: true,
                ..limited_policy(LimitMode::Strict).apps.limits.remove(0)
            };
            let unnamed = crate::UNNAMED_BROWSER_APP_ID;
            assert_eq!(
                limit.counts_websites(unnamed, AppCategory::Video, AppNames::Whole),
                on_top,
                "{apps:?}"
            );
        }
    }

    #[test]
    fn websites_are_denied_when_the_clock_is_wrong_only_if_a_limit_counts_them() {
        let mut policy = limited_policy(LimitMode::Strict);
        let tampered = ClockHealth::Tampered {
            trusted_now: NOW,
            reason: crate::clock::ClockTamperReason::WallClockMovedBackwards,
            detected_wall_ts: NOW - 1,
        };
        let decide = |policy: &PolicyBundle, clock| {
            let evaluator = PolicyEvaluator::new(policy.clone());
            evaluator.evaluate_websites_with_usage("firefox", AppCategory::Social, clock, |_| None)
        };
        assert!(decide(&policy, tampered).is_allowed());
        policy.apps.limits[0].include_websites = true;
        assert_eq!(
            decide(&policy, tampered),
            Decision::Deny(DecisionReason::ClockTamperFailClosed)
        );
        assert_eq!(
            decide(&policy, VERIFIED),
            Decision::Deny(reached("social-budget", LimitKind::Unknown)),
            "unknown use is never within the budget"
        );
    }

    const NOW: u64 = 1_797_600_000;
    const VERIFIED: ClockHealth = ClockHealth::Verified { trusted_now: NOW };
    const TUESDAY_NOON: Option<LocalTimeContext> = Some(LocalTimeContext {
        weekday: Weekday::Tue,
        hour: 12,
        minute: 0,
    });

    fn reached(limit_id: &str, kind: LimitKind) -> DecisionReason {
        DecisionReason::LimitReached {
            limit_id: limit_id.to_owned(),
            kind,
        }
    }

    fn evaluate(policy: PolicyBundle, app: &str, cats: &[&str], usage: LimitUsage) -> Decision {
        PolicyEvaluator::new(policy).evaluate_app_with_usage(
            app,
            cats,
            VERIFIED,
            TUESDAY_NOON,
            |_| Some(usage),
        )
    }

    #[test]
    fn a_strict_limit_blocks_when_any_rule_is_reached() {
        let policy = limited_policy(LimitMode::Strict);
        let fresh = LimitUsage::default();
        assert_eq!(
            evaluate(policy.clone(), "com.example.chat", &[], fresh),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        assert_eq!(
            evaluate(policy.clone(), "com.example.other", &["social"], fresh),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        let cases = [
            (
                LimitUsage {
                    foreground_secs_today: 3_599,
                    ..fresh
                },
                None,
            ),
            (
                LimitUsage {
                    foreground_secs_today: 3_600,
                    ..fresh
                },
                Some(LimitKind::DailyBudget),
            ),
            (
                LimitUsage {
                    opens_today: 4,
                    ..fresh
                },
                None,
            ),
            (
                LimitUsage {
                    opens_today: 5,
                    ..fresh
                },
                Some(LimitKind::MaxOpens),
            ),
            (
                LimitUsage {
                    last_session_ended_at: Some(NOW - 899),
                    ..fresh
                },
                Some(LimitKind::CoolDown),
            ),
            (
                LimitUsage {
                    last_session_ended_at: Some(NOW - 900),
                    ..fresh
                },
                None,
            ),
        ];
        for (usage, want) in cases {
            let decision = evaluate(policy.clone(), "com.example.chat", &[], usage);
            let expected = want.map_or(Decision::Allow(DecisionReason::DefaultAllow), |kind| {
                Decision::Deny(reached("social-budget", kind))
            });
            assert_eq!(decision, expected, "{usage:?}");
        }
        // Another app is not counted against the limit.
        assert_eq!(
            evaluate(
                policy,
                "com.example.editor",
                &["productivity"],
                LimitUsage {
                    foreground_secs_today: 86_400,
                    ..fresh
                }
            ),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
    }

    #[test]
    fn a_blocked_schedule_blocks_during_its_hours() {
        let evaluator = PolicyEvaluator::new(limited_policy(LimitMode::Strict));
        let at = |weekday, hour| {
            evaluator.evaluate_app_with_usage(
                "com.example.chat",
                &[],
                VERIFIED,
                Some(LocalTimeContext {
                    weekday,
                    hour,
                    minute: 0,
                }),
                |_| Some(LimitUsage::default()),
            )
        };
        assert_eq!(
            at(Weekday::Mon, 9),
            Decision::Deny(reached("social-budget", LimitKind::BlockedSchedule))
        );
        assert!(at(Weekday::Mon, 12).is_allowed());
        assert!(at(Weekday::Tue, 9).is_allowed());
    }

    #[test]
    fn a_soft_limit_warns_and_a_strict_one_still_blocks() {
        let usage = LimitUsage {
            foreground_secs_today: 7_200,
            ..LimitUsage::default()
        };
        assert_eq!(
            evaluate(
                limited_policy(LimitMode::Soft),
                "com.example.chat",
                &[],
                usage
            ),
            Decision::Allow(reached("social-budget", LimitKind::DailyBudget))
        );

        let mut both = limited_policy(LimitMode::Soft);
        let mut strict = both.apps.limits[0].clone();
        strict.id = "chat-opens".to_owned();
        strict.daily_budget_minutes = None;
        strict.mode = LimitMode::Strict;
        both.apps.limits.push(strict);
        let usage = LimitUsage {
            opens_today: 5,
            ..usage
        };
        assert_eq!(
            evaluate(both, "com.example.chat", &[], usage),
            Decision::Deny(reached("chat-opens", LimitKind::MaxOpens))
        );
    }

    #[test]
    fn unknown_usage_or_local_time_is_never_treated_as_under_the_limit() {
        let evaluator = PolicyEvaluator::new(limited_policy(LimitMode::Strict));
        assert_eq!(
            evaluator.evaluate_app("com.example.chat", &[], VERIFIED, TUESDAY_NOON),
            Decision::Deny(reached("social-budget", LimitKind::Unknown))
        );
        assert_eq!(
            evaluator.evaluate_app_with_usage("com.example.chat", &[], VERIFIED, None, |_| Some(
                LimitUsage::default()
            )),
            Decision::Deny(reached("social-budget", LimitKind::Unknown))
        );
        assert_eq!(
            PolicyEvaluator::new(limited_policy(LimitMode::Soft)).evaluate_app(
                "com.example.chat",
                &[],
                VERIFIED,
                TUESDAY_NOON
            ),
            Decision::Allow(reached("social-budget", LimitKind::Unknown))
        );
    }

    #[test]
    fn a_curfew_is_in_force_when_the_local_time_is_unknown() {
        let browser = ("org.mozilla.firefox", ["browsers"]);
        let decide = |policy: &PolicyBundle, app: &str, categories: &[&str], grants| {
            PolicyEvaluator::new(policy.clone())
                .with_grants(grants)
                .evaluate_app(app, categories, VERIFIED, None)
        };
        let policy = sample_policy();
        assert_eq!(
            decide(&policy, browser.0, &browser.1, Vec::new()),
            Decision::Deny(DecisionReason::CurfewTimeUnknown {
                schedule_id: "night-curfew".to_owned()
            })
        );
        assert!(decide(&policy, "org.example.other", &["games"], Vec::new()).is_allowed());

        let grant = UnlockGrant {
            grant_id: "grt_browser".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowApp(browser.0.to_owned()),
            reason: "Family call".to_owned(),
            not_before: NOW - 60,
            expires_at: NOW + 60,
            single_use: false,
        };
        assert_eq!(
            decide(&policy, browser.0, &browser.1, vec![grant]),
            Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: "grt_browser".to_owned()
            })
        );

        // A curfew that blocks no minute of the week is in force at no time.
        for (days, start, end) in [
            (Vec::new(), "22:30", "06:30"),
            (vec![Weekday::Mon], "late", "06:30"),
            (vec![Weekday::Mon], "22:30", "24:00"),
        ] {
            let mut never = policy.clone();
            let curfew = &mut never.apps.schedules[0];
            curfew.days = days;
            start.clone_into(&mut curfew.block_start_local);
            end.clone_into(&mut curfew.block_end_local);
            assert!(decide(&never, browser.0, &browser.1, Vec::new()).is_allowed());
        }
    }

    #[test]
    fn grants_and_clock_tamper_take_precedence_over_limits() {
        let grant = UnlockGrant {
            grant_id: "grt_chat".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowApp("com.example.chat".to_owned()),
            reason: "Family call".to_owned(),
            not_before: NOW - 60,
            expires_at: NOW + 60,
            single_use: false,
        };
        let exhausted = LimitUsage {
            foreground_secs_today: 86_400,
            ..LimitUsage::default()
        };
        let evaluator =
            PolicyEvaluator::new(limited_policy(LimitMode::Strict)).with_grants(vec![grant]);
        assert_eq!(
            evaluator.evaluate_app_with_usage(
                "com.example.chat",
                &[],
                VERIFIED,
                TUESDAY_NOON,
                |_| { Some(exhausted) }
            ),
            Decision::Allow(DecisionReason::ActiveGrant {
                grant_id: "grt_chat".to_owned()
            })
        );

        let tampered = ClockHealth::Tampered {
            trusted_now: NOW,
            reason: crate::clock::ClockTamperReason::WallClockMovedBackwards,
            detected_wall_ts: NOW - 86_400,
        };
        assert_eq!(
            PolicyEvaluator::new(limited_policy(LimitMode::Soft)).evaluate_app_with_usage(
                "com.example.chat",
                &[],
                tampered,
                TUESDAY_NOON,
                |_| Some(LimitUsage::default())
            ),
            Decision::Deny(DecisionReason::ClockTamperFailClosed)
        );
    }

    #[test]
    fn only_a_curfew_or_a_strict_limit_is_named_as_the_rule_that_covers_an_app() {
        let covering = |policy: PolicyBundle, app: &str, categories: &[&str]| {
            let evaluator = PolicyEvaluator::new(policy);
            evaluator
                .strict_rule_for(app, categories)
                .map(ToOwned::to_owned)
        };
        let strict = || limited_policy(LimitMode::Strict);
        let limit = Some("social-budget".to_owned());
        assert_eq!(covering(strict(), "com.example.chat", &[]), limit);
        assert_eq!(covering(strict(), "org.example.other", &["social"]), limit);
        assert_eq!(covering(strict(), "org.example.other", &[]), None);
        let soft = limited_policy(LimitMode::Soft);
        assert_eq!(covering(soft, "com.example.chat", &[]), None);

        let browser = ("org.mozilla.firefox", ["browsers"]);
        let curfew = Some("night-curfew".to_owned());
        assert_eq!(covering(sample_policy(), browser.0, &browser.1), curfew);
        let mut both = strict();
        both.apps.schedules = sample_policy().apps.schedules;
        both.apps.limits[0].apps = vec!["category:browsers".to_owned()];
        assert_eq!(covering(both, browser.0, &browser.1), curfew);
    }

    #[test]
    fn a_strict_rule_that_applies_is_named_before_the_list_of_denied_apps() {
        let app = "com.example.chat";
        let clock = ClockHealth::Verified {
            trusted_now: 1_797_532_800,
        };
        let decide = |mode, used_secs, is_denied: bool| {
            let mut policy = limited_policy(mode);
            policy.apps.limits[0].daily_budget_minutes = Some(1);
            policy.apps.limits[0].blocked_schedules.clear();
            if is_denied {
                policy.apps.deny = vec![app.to_owned()];
            }
            let local = LocalTimeContext::from_unix(clock.trusted_now(), 0);
            PolicyEvaluator::new(policy).evaluate_app_with_usage(
                app,
                &[],
                clock,
                Some(local),
                |_| {
                    Some(LimitUsage {
                        foreground_secs_today: used_secs,
                        ..LimitUsage::default()
                    })
                },
            )
        };
        let by_name = Decision::Deny(DecisionReason::ExplicitDeny);
        let reached = decide(LimitMode::Strict, 60, false);
        assert!(reached.is_denied());
        assert_eq!(decide(LimitMode::Strict, 60, true), reached);
        assert_eq!(decide(LimitMode::Strict, 0, true), by_name);
        assert_eq!(decide(LimitMode::Soft, 60, true), by_name);
        assert!(decide(LimitMode::Soft, 60, false).is_allowed());
    }

    #[test]
    fn limits_round_trip_and_an_empty_list_is_left_out() {
        let policy = limited_policy(LimitMode::Soft);
        let json = crate::jcs::to_canonical_string(&policy).expect("canonical");
        assert!(json.contains(r#""mode":"soft""#), "{json}");
        let parsed: PolicyBundle = serde_json::from_str(&json).expect("parse");
        assert_eq!(parsed, policy);
        let toml_text = toml::to_string_pretty(&policy).expect("toml");
        assert_eq!(
            toml::from_str::<PolicyBundle>(&toml_text).expect("toml"),
            policy
        );

        let value = serde_json::to_value(sample_policy()).expect("json");
        let keys: Vec<&String> = value["apps"].as_object().expect("apps").keys().collect();
        assert_eq!(keys, ["deny", "schedules"]);

        // The mode is optional and defaults to strict.
        let limit: AppLimit = serde_json::from_str(
            r#"{"id":"x","apps":["category:games"],"daily_budget_minutes":30}"#,
        )
        .expect("limit");
        assert_eq!(limit.mode, LimitMode::Strict);
    }
}
