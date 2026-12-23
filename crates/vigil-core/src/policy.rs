//! Policy AST, layered inheritance compiler, and precedence evaluator.
//!
//! Precedence rules (highest to lowest):
//! 1. Active signed `UnlockGrant` (ignored if clock is tampered and `fail_closed_on_clock_tamper` is enabled).
//! 2. Explicit `deny` (overrides explicit `allow` within the compiled policy).
//! 3. Explicit `allow` (exempts a domain from broad category blocks, never from explicit `deny`).
//! 4. Category `deny` and active app curfew schedules.
//! 5. Default allow, unless a [`CategoryGap`] says that the denied categories cannot be checked.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::antibypass::{TamperEventKind, TelemetrySeverity};
use crate::blocklist::BlocklistRef;
use crate::clock::ClockHealth;

/// Verified OS enforcement tier reported by enrolled devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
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
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            google: SafeSearchLevel::Strict,
            youtube: SafeSearchLevel::Moderate,
            bing: SafeSearchLevel::Strict,
            duckduckgo: SafeSearchLevel::Strict,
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
    /// Why these category rules have no effect for a client that holds no compiled blocklist.
    ///
    /// `None` means that no category is denied, so no list is needed.
    #[must_use]
    pub const fn gap_without_list(&self) -> Option<CategoryGap> {
        if self.deny.is_empty() {
            None
        } else if self.list_bundle_sha256.is_some() {
            Some(CategoryGap::ListMissing)
        } else {
            Some(CategoryGap::NoListNamed)
        }
    }
}

/// Why the categories that a policy denies cannot be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoryGap {
    /// The policy denies categories and names no compiled blocklist, so nothing says which domains
    /// belong to them.
    NoListNamed,
    /// The policy names a compiled blocklist and the client does not have it.
    ListMissing,
    /// The compiled blocklist is damaged, or is not the one that the policy names.
    ListInvalid,
}

impl CategoryGap {
    /// Stable label for reports, logs and the C ABI.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoListNamed => "categories_unenforced",
            Self::ListMissing => "blocklist_missing",
            Self::ListInvalid => "blocklist_invalid",
        }
    }

    /// The event that a client must report while this gap exists.
    #[must_use]
    pub const fn tamper_signal(self) -> (TamperEventKind, TelemetrySeverity) {
        // The nearest existing kind: the filter's rules are not in place. The server accepts it at no
        // lower severity (`TamperEventKind::report_rule`), so the gaps do not differ here.
        match self {
            Self::NoListNamed | Self::ListMissing | Self::ListInvalid => (
                TamperEventKind::FirewallRuleTamper,
                TelemetrySeverity::HighTamper,
            ),
        }
    }

    /// The decision for a domain that no other rule decides.
    const fn decision(self) -> Decision {
        match self {
            Self::NoListNamed => Decision::Allow(DecisionReason::CategoriesUnenforced),
            Self::ListMissing => Decision::Deny(DecisionReason::BlocklistMissing),
            Self::ListInvalid => Decision::Deny(DecisionReason::BlocklistInvalid),
        }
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
    /// Time-bounded curfew schedules.
    pub schedules: Vec<AppSchedule>,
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
    /// Clean unenrollment authorization.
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
    /// Whether this grant may only be redeemed once.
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
}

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
    /// Blocked because clock tampering triggered fail-closed enforcement.
    ClockTamperFailClosed,
    /// Blocked because the policy names a compiled blocklist and none was supplied, so the domain
    /// could not be checked against the denied categories.
    BlocklistMissing,
    /// Blocked because the compiled blocklist is damaged or is not the one that the policy names.
    BlocklistInvalid,
    /// Allowed because no rule matched, although the policy denies categories that nothing can
    /// check, because it names no compiled blocklist.
    CategoriesUnenforced,
    /// Allowed by default because no deny rule matched.
    DefaultAllow,
}

impl DecisionReason {
    /// The gap in the category rules that led to this decision, if one did.
    #[must_use]
    pub const fn category_gap(&self) -> Option<CategoryGap> {
        match self {
            Self::BlocklistMissing => Some(CategoryGap::ListMissing),
            Self::BlocklistInvalid => Some(CategoryGap::ListInvalid),
            Self::CategoriesUnenforced => Some(CategoryGap::NoListNamed),
            Self::ActiveGrant { .. }
            | Self::ExplicitDeny
            | Self::ExplicitAllow
            | Self::CategoryDeny { .. }
            | Self::ScheduleCurfew { .. }
            | Self::ClockTamperFailClosed
            | Self::DefaultAllow => None,
        }
    }

    /// The event a client must report along with this decision, whether it allows or denies, if the
    /// reason itself means that protection is not working.
    #[must_use]
    pub fn tamper_signal(&self) -> Option<(TamperEventKind, TelemetrySeverity)> {
        self.category_gap().map(CategoryGap::tamper_signal)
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

    /// Why the request is allowed or blocked.
    #[must_use]
    pub const fn reason(&self) -> &DecisionReason {
        match self {
            Self::Allow(reason) | Self::Deny(reason) => reason,
        }
    }
}

/// A compiled blocklist that [`PolicyEvaluator::category_rules`] has checked against the policy, or
/// the reason why there is none to use.
#[derive(Debug, Clone)]
pub struct CategoryRules<'a> {
    list: Option<BlocklistRef<'a>>,
    gap: Option<CategoryGap>,
}

impl CategoryRules<'_> {
    /// Why the denied categories cannot be checked, or `None` if they can or if none is denied.
    #[must_use]
    pub const fn gap(&self) -> Option<CategoryGap> {
        self.gap
    }
}

/// Runtime evaluator for a compiled [`PolicyBundle`] plus active [`UnlockGrant`]s.
#[derive(Debug, Clone)]
pub struct PolicyEvaluator {
    policy: PolicyBundle,
    grants: Vec<UnlockGrant>,
    allow_domains: Vec<String>,
    deny_domains: Vec<String>,
    deny_categories: BTreeSet<String>,
    deny_apps: BTreeSet<String>,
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
        let deny_apps = policy
            .apps
            .deny
            .iter()
            .map(|a| a.trim().to_owned())
            .collect();

        Self {
            policy,
            grants: Vec::new(),
            allow_domains,
            deny_domains,
            deny_categories,
            deny_apps,
        }
    }

    /// Attach active Moderator-signed [`UnlockGrant`]s to this evaluator.
    #[must_use]
    pub fn with_grants(mut self, grants: Vec<UnlockGrant>) -> Self {
        self.grants = grants;
        self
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

    /// Check the compiled blocklist that a client holds, if any, against this policy.
    ///
    /// Every enforcement point passes what it has and hands the result to
    /// [`Self::evaluate_domain_with_rules`], so a missing, damaged or wrong list has the same effect
    /// everywhere. Checking hashes the whole list, so do it once for all the domains of a request.
    /// A policy that denies no category needs no list, and one it is given is not looked at.
    #[must_use]
    pub fn category_rules<'a>(&self, blocklist_bytes: Option<&'a [u8]>) -> CategoryRules<'a> {
        let categories = &self.policy.categories;
        let gap = categories.gap_without_list();
        let (Some(_), Some(bytes)) = (gap, blocklist_bytes) else {
            return CategoryRules { list: None, gap };
        };
        let checked = BlocklistRef::parse(bytes).and_then(|list| {
            if let Some(ref expected) = categories.list_bundle_sha256 {
                list.verify_expected_sha256(expected)?;
            }
            Ok(list)
        });
        match checked {
            Ok(list) => CategoryRules {
                list: Some(list),
                gap: None,
            },
            Err(_) => CategoryRules {
                list: None,
                gap: Some(CategoryGap::ListInvalid),
            },
        }
    }

    /// Evaluate a domain for a client that holds no compiled blocklist.
    ///
    /// The same as [`Self::evaluate_domain_with_rules`] with the rules for no list.
    #[must_use]
    pub fn evaluate_domain(
        &self,
        domain: &str,
        domain_categories: &[&str],
        clock: ClockHealth,
    ) -> Decision {
        self.evaluate_domain_with_rules(
            domain,
            domain_categories,
            &self.category_rules(None),
            clock,
        )
    }

    /// Evaluate a domain query against active grants, explicit deny/allow lists, supplied
    /// `domain_categories`, and the compiled blocklist in `rules`.
    ///
    /// Precedence:
    /// 1. Active [`UnlockGrant`] (ignored when `clock` is tampered and `fail_closed_on_clock_tamper` is set).
    /// 2. Explicit `domains.deny` (overrides `domains.allow`).
    /// 3. Explicit `domains.allow` (overrides `categories.deny` and compiled `lists.blk` entries).
    /// 4. Denied categories matching `domain_categories` or the compiled blocklist.
    /// 5. If the denied categories cannot be checked, the [`CategoryGap`]: a list that is missing or
    ///    invalid blocks, and a policy that names no list allows. Either way
    ///    [`DecisionReason::tamper_signal`] returns the event to report.
    /// 6. Default allow.
    #[must_use]
    pub fn evaluate_domain_with_rules(
        &self,
        domain: &str,
        domain_categories: &[&str],
        rules: &CategoryRules<'_>,
        clock: ClockHealth,
    ) -> Decision {
        let normalized = normalize_domain(domain);
        let trusted_now = clock.trusted_now();
        let grants_permitted =
            !(clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper);

        if grants_permitted && let Some(grant_id) = self.find_domain_grant(&normalized, trusted_now)
        {
            return Decision::Allow(DecisionReason::ActiveGrant { grant_id });
        }

        if self
            .deny_domains
            .iter()
            .any(|pattern| domain_matches_pattern(&normalized, pattern))
        {
            return Decision::Deny(DecisionReason::ExplicitDeny);
        }

        if self
            .allow_domains
            .iter()
            .any(|pattern| domain_matches_pattern(&normalized, pattern))
        {
            return Decision::Allow(DecisionReason::ExplicitAllow);
        }

        for cat in domain_categories {
            let norm_cat = cat.trim().to_ascii_lowercase();
            if self.deny_categories.contains(&norm_cat) {
                return Decision::Deny(DecisionReason::CategoryDeny { category: norm_cat });
            }
        }

        if let Some(ref bl) = rules.list {
            let denied_mask =
                bl.mask_for_categories(self.deny_categories.iter().map(String::as_str));
            if let Some(matched_cat) = bl.first_matching_category(&normalized, denied_mask) {
                return Decision::Deny(DecisionReason::CategoryDeny {
                    category: matched_cat.to_owned(),
                });
            }
        }

        rules.gap.map_or(
            Decision::Allow(DecisionReason::DefaultAllow),
            CategoryGap::decision,
        )
    }

    /// Evaluate an application launch against active grants, `apps.deny`, and curfew schedules.
    #[must_use]
    pub fn evaluate_app(
        &self,
        app_id: &str,
        app_categories: &[&str],
        clock: ClockHealth,
        local_time: Option<LocalTimeContext>,
    ) -> Decision {
        let trimmed_app = app_id.trim();
        let trusted_now = clock.trusted_now();
        let fail_closed =
            clock.is_tampered() && self.policy.enforcement.fail_closed_on_clock_tamper;

        if !fail_closed && let Some(grant_id) = self.find_app_grant(trimmed_app, trusted_now) {
            return Decision::Allow(DecisionReason::ActiveGrant { grant_id });
        }

        if self.deny_apps.contains(trimmed_app) {
            return Decision::Deny(DecisionReason::ExplicitDeny);
        }

        for schedule in &self.policy.apps.schedules {
            if !schedule_applies_to_app(schedule, trimmed_app, app_categories) {
                continue;
            }
            if fail_closed {
                return Decision::Deny(DecisionReason::ClockTamperFailClosed);
            }
            if let Some(local) = local_time
                && is_schedule_active(schedule, local)
            {
                return Decision::Deny(DecisionReason::ScheduleCurfew {
                    schedule_id: schedule.id.clone(),
                });
            }
        }

        Decision::Allow(DecisionReason::DefaultAllow)
    }

    fn find_domain_grant(&self, normalized_domain: &str, trusted_now: u64) -> Option<String> {
        let device_id = self.policy.device_id.as_deref();
        for grant in &self.grants {
            if !grant.is_active_at(device_id, trusted_now) {
                continue;
            }
            match &grant.scope {
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => {
                    return Some(grant.grant_id.clone());
                }
                GrantScope::AllowDomain(pattern) => {
                    let norm_pattern = normalize_rule_pattern(pattern);
                    if domain_matches_pattern(normalized_domain, &norm_pattern) {
                        return Some(grant.grant_id.clone());
                    }
                }
                GrantScope::AllowApp(_) | GrantScope::TravelWindow | GrantScope::Unenroll => {}
            }
        }
        None
    }

    fn find_app_grant(&self, app_id: &str, trusted_now: u64) -> Option<String> {
        let device_id = self.policy.device_id.as_deref();
        for grant in &self.grants {
            if !grant.is_active_at(device_id, trusted_now) {
                continue;
            }
            match &grant.scope {
                GrantScope::PauseFiltering | GrantScope::CaptivePortalBypass => {
                    return Some(grant.grant_id.clone());
                }
                GrantScope::AllowApp(allowed_app) if allowed_app.trim() == app_id => {
                    return Some(grant.grant_id.clone());
                }
                GrantScope::AllowApp(_)
                | GrantScope::AllowDomain(_)
                | GrantScope::TravelWindow
                | GrantScope::Unenroll => {}
            }
        }
        None
    }
}

/// Normalize a domain name by trimming whitespace, lowercasing ASCII, and stripping trailing dots.
#[must_use]
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_rule_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix("*.") {
        format!("*.{}", rest.trim_start_matches('.'))
    } else {
        trimmed
    }
}

/// Match a normalized domain against a normalized rule pattern (`example.test` or `*.example.test`).
fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        domain == suffix
            || (domain.len() > suffix.len()
                && domain.ends_with(suffix)
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
    } else {
        domain == pattern
    }
}

fn schedule_applies_to_app(schedule: &AppSchedule, app_id: &str, app_categories: &[&str]) -> bool {
    for target in &schedule.apps {
        let trimmed = target.trim();
        if let Some(cat) = trimmed.strip_prefix("category:") {
            let norm_cat = cat.trim().to_ascii_lowercase();
            if app_categories
                .iter()
                .any(|c| c.trim().eq_ignore_ascii_case(&norm_cat))
            {
                return true;
            }
        } else if trimmed == app_id {
            return true;
        }
    }
    false
}

fn is_schedule_active(schedule: &AppSchedule, local: LocalTimeContext) -> bool {
    let Some(start) = parse_hh_mm(&schedule.block_start_local) else {
        return false;
    };
    let Some(end) = parse_hh_mm(&schedule.block_end_local) else {
        return false;
    };
    let now = local.minutes_since_midnight();

    if start == end {
        return schedule.days.contains(&local.weekday);
    }

    if start < end {
        schedule.days.contains(&local.weekday) && now >= start && now < end
    } else {
        // Overnight window (e.g., 22:30 -> 06:30): active after `start` on listed days,
        // or before `end` when the previous day is listed.
        (schedule.days.contains(&local.weekday) && now >= start)
            || (schedule.days.contains(&local.weekday.previous()) && now < end)
    }
}

fn parse_hh_mm(input: &str) -> Option<u16> {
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
                schedules: vec![AppSchedule {
                    id: "night-curfew".to_owned(),
                    apps: vec!["category:browsers".to_owned()],
                    days: vec![Weekday::Mon, Weekday::Tue, Weekday::Wed],
                    block_start_local: "22:30".to_owned(),
                    block_end_local: "06:30".to_owned(),
                    timezone: "America/Los_Angeles".to_owned(),
                }],
            },
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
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
            Decision::Allow(DecisionReason::CategoriesUnenforced)
        );
    }

    /// A list that puts `listed.test` in the `adult` category, and its digest.
    fn compiled_list() -> (Vec<u8>, String) {
        let mut builder = crate::blocklist::BlocklistBuilder::new();
        builder.add_rule("listed.test", "adult").expect("rule");
        let bytes = builder.build().expect("build");
        let digest = BlocklistRef::parse(&bytes)
            .expect("parse")
            .payload_sha256_hex();
        (bytes, digest)
    }

    fn evaluate_with_list(policy: &PolicyBundle, domain: &str, list: Option<&[u8]>) -> Decision {
        let evaluator = PolicyEvaluator::new(policy.clone());
        let clock = ClockHealth::Verified {
            trusted_now: 1_797_533_500,
        };
        evaluator.evaluate_domain_with_rules(domain, &[], &evaluator.category_rules(list), clock)
    }

    /// Explicit rules decide with or without a usable list, and report nothing.
    fn assert_explicit_rules_decide_first(policy: &PolicyBundle, list: Option<&[u8]>) {
        for (domain, expected) in [
            ("github.com", Decision::Allow(DecisionReason::ExplicitAllow)),
            (
                "overlap.example.test",
                Decision::Deny(DecisionReason::ExplicitDeny),
            ),
        ] {
            let decision = evaluate_with_list(policy, domain, list);
            assert_eq!(decision, expected);
            assert_eq!(decision.reason().tamper_signal(), None);
        }
    }

    const HIGH_TAMPER_SIGNAL: Option<(TamperEventKind, TelemetrySeverity)> = Some((
        TamperEventKind::FirewallRuleTamper,
        TelemetrySeverity::HighTamper,
    ));

    #[test]
    fn missing_named_blocklist_denies_what_no_other_rule_decides() {
        let (bytes, digest) = compiled_list();
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(digest);

        let missing = evaluate_with_list(&policy, "undecided.test", None);
        assert_eq!(missing, Decision::Deny(DecisionReason::BlocklistMissing));
        assert_eq!(missing.reason().tamper_signal(), HIGH_TAMPER_SIGNAL);
        assert_explicit_rules_decide_first(&policy, None);

        // Evaluating without mentioning a list is the same as having none.
        assert_eq!(
            PolicyEvaluator::new(policy.clone()).evaluate_domain(
                "undecided.test",
                &[],
                ClockHealth::Verified {
                    trusted_now: 1_797_533_500,
                },
            ),
            missing
        );

        // With the list, only what it covers is denied.
        assert_eq!(
            evaluate_with_list(&policy, "undecided.test", Some(&bytes)),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
        assert_eq!(
            evaluate_with_list(&policy, "listed.test", Some(&bytes)),
            Decision::Deny(DecisionReason::CategoryDeny {
                category: "adult".to_owned()
            })
        );
        assert_explicit_rules_decide_first(&policy, Some(&bytes));

        // A policy that denies no category needs no list.
        policy.categories.deny.clear();
        assert_eq!(
            evaluate_with_list(&policy, "undecided.test", None),
            Decision::Allow(DecisionReason::DefaultAllow)
        );
    }

    #[test]
    fn damaged_or_mismatched_blocklist_denies_and_reports() {
        let (bytes, digest) = compiled_list();
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(digest);

        let mut flipped = bytes.clone();
        *flipped.last_mut().expect("non-empty list") ^= 0xFF;
        let mut names_another_list = policy.clone();
        names_another_list.categories.list_bundle_sha256 = Some("0".repeat(64));
        // A damaged list is refused even when the policy names no digest to compare it with.
        let mut names_no_list = policy.clone();
        names_no_list.categories.list_bundle_sha256 = None;

        for (policy, list) in [
            (&policy, flipped.as_slice()),
            (&policy, &bytes[..bytes.len() - 1]),
            (&policy, &[]),
            (&names_another_list, bytes.as_slice()),
            (&names_no_list, flipped.as_slice()),
        ] {
            for domain in ["undecided.test", "listed.test"] {
                let decision = evaluate_with_list(policy, domain, Some(list));
                assert_eq!(decision, Decision::Deny(DecisionReason::BlocklistInvalid));
                assert_eq!(decision.reason().tamper_signal(), HIGH_TAMPER_SIGNAL);
            }
            assert_explicit_rules_decide_first(policy, Some(list));
        }
    }

    #[test]
    fn denied_categories_without_a_named_blocklist_allow_and_report() {
        let policy = sample_policy();
        assert_eq!(
            policy.categories.gap_without_list(),
            Some(CategoryGap::NoListNamed)
        );

        let decision = evaluate_with_list(&policy, "undecided.test", None);
        assert_eq!(
            decision,
            Decision::Allow(DecisionReason::CategoriesUnenforced)
        );
        assert_eq!(decision.reason().tamper_signal(), HIGH_TAMPER_SIGNAL);
        assert_explicit_rules_decide_first(&policy, None);
    }

    #[test]
    fn every_category_gap_is_an_event_that_the_server_accepts_as_sent() {
        for gap in [
            CategoryGap::NoListNamed,
            CategoryGap::ListMissing,
            CategoryGap::ListInvalid,
        ] {
            let (kind, severity) = gap.tamper_signal();
            let rule = kind.report_rule();
            assert!(rule.device_may_report);
            assert!(severity >= rule.min_severity);
        }
    }

    #[test]
    fn active_grant_applies_without_the_named_blocklist() {
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(compiled_list().1);
        let evaluator = PolicyEvaluator::new(policy).with_grants(vec![UnlockGrant {
            grant_id: "grt_01LIST".to_owned(),
            device_id: "dev_01TEST".to_owned(),
            issued_by_moderator_id: "mod_01TEST".to_owned(),
            scope: GrantScope::AllowDomain("undecided.test".to_owned()),
            reason: "Exception".to_owned(),
            not_before: 1_797_533_000,
            expires_at: 1_797_536_600,
            single_use: false,
        }]);
        for (trusted_now, allowed) in [(1_797_533_500, true), (1_797_536_601, false)] {
            let clock = ClockHealth::Verified { trusted_now };
            assert_eq!(
                evaluator
                    .evaluate_domain("undecided.test", &[], clock)
                    .is_allowed(),
                allowed
            );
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
}
