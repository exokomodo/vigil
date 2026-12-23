//! Mandatory sensitive-app exclusions and battery/thermal resource budgeting guards
//! (Design 0001 Section 3.3).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use vigil_core::{ContentAnalysisState, LocalAiConfig};

/// Minimum battery percentage required to execute on-device local AI inference.
pub const MIN_BATTERY_PERCENT: u8 = 15;

/// Hardcoded non-overridable baseline password manager bundle/package identifiers & tokens.
pub const BASELINE_PASSWORD_MANAGERS: &[&str] = &[
    "1password",
    "onepassword",
    "com.agilebits.onepassword",
    "com.1password.",
    "bitwarden",
    "com.bitwarden.",
    "com.x8bit.bitwarden",
    "keepassxc",
    "org.keepassxc.",
    "keepassdx",
    "keepass",
    "com.apple.passwords",
    "com.apple.keychainaccess",
    "com.dashlane.",
    "protonpass",
    "proton.android.pass",
    "ch.protonmail.pass",
    "io.enpass.",
    "com.strongboxsafe.",
];

/// Hardcoded non-overridable baseline banking & finance identifiers.
pub const BASELINE_BANKING_APPS: &[&str] = &[
    "com.chase.",
    "com.infonow.bofa",
    "com.wf.wellsfargomobile",
    "com.citi.",
    "com.konylabs.capitalone",
    "com.schwab.",
    "com.fidelity.",
    "com.vanguard.",
    "com.paypal.",
    "com.venmo",
    "com.squareup.cash",
    "com.robinhood.",
    "com.coinbase.",
    "com.transferwise.",
    "com.revolut.",
    "co.uk.getmondo",
    "com.ally.",
    "com.usaa.",
    "com.mercury.",
    "com.apple.passbook",
    "com.google.android.apps.walletnfcrel",
];

/// Hardcoded non-overridable baseline healthcare & medical identifiers.
pub const BASELINE_HEALTHCARE_APPS: &[&str] = &[
    "epic.mychart",
    "mychart",
    "com.apple.health",
    "com.teladoc.",
    "com.zocdoc.",
    "com.cvs.",
    "com.usablenet.mobile.walgreen",
    "org.kp.",
    "com.anthem.",
    "com.uhc.",
    "myhealth",
];

/// Hardcoded non-overridable baseline OS lock screen and credential prompt identifiers.
pub const BASELINE_LOCK_SCREEN_APPS: &[&str] = &[
    "com.apple.loginwindow",
    "com.apple.screensaver",
    "com.apple.localauthentication",
    "com.android.systemui.keyguard",
    "android.keyguard",
    "com.android.keyguard",
    "lockscreen",
    "gnome-screensaver",
    "org.gnome.screensaver",
    "swaylock",
    "hyprlock",
    "winlogon",
    "logonui",
    "credentialui",
];

const SENSITIVE_BANKING_CATEGORIES: &[&str] = &["banking", "finance", "wallet", "brokerage"];
const SENSITIVE_HEALTH_CATEGORIES: &[&str] = &["healthcare", "medical", "health"];
const SENSITIVE_AUTH_CATEGORIES: &[&str] = &["password_manager", "passwords", "lockscreen"];

/// Foreground application & window-surface metadata inspected prior to frame capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSurfaceContext {
    /// Platform app identifier (Apple bundle ID, Android package name, desktop binary/app ID).
    pub app_id: String,
    /// Optional app category (e.g., `"browsers"`, `"social"`, `"banking"`, `"healthcare"`).
    pub app_category: Option<String>,
    /// `true` when the OS flags the active surface as secure (e.g., Android `FLAG_SECURE`,
    /// macOS `NSWindowSharingNone`, iOS secure text entry, Windows `WDA_EXCLUDEFROMCAPTURE`).
    pub is_secure_surface: bool,
    /// Optional domain if known from browser/network context.
    pub domain_if_known: Option<String>,
}

/// Reason why [`SensitiveAppGuard`] blocked frame capture and inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExclusionReason {
    /// OS window surface flagged secure (`FLAG_SECURE`, `NSWindowSharingNone`, secure text entry).
    SecureWindowSurface,
    /// Baseline password manager exclusion.
    PasswordManager,
    /// Baseline banking / finance application exclusion.
    BankingOrFinance,
    /// Baseline healthcare / medical application exclusion.
    HealthcareOrMedical,
    /// Baseline OS lock screen / authentication prompt exclusion.
    OsLockScreenOrAuth,
    /// Policy-configured `local_ai.extra_excluded_apps` exclusion.
    PolicyExtraExcludedApp,
}

/// Non-overridable sensitive-app & secure-surface guard.
///
/// Policy `extra_excluded_apps` are merged additively on top of the hardcoded
/// baseline exclusions; no policy setting can ever remove baseline protections.
#[derive(Debug, Clone, Default)]
pub struct SensitiveAppGuard {
    extra_excluded_apps: BTreeSet<String>,
}

impl SensitiveAppGuard {
    /// Build a guard merging hardcoded baseline exclusions with `extra_excluded_apps`.
    #[must_use]
    pub fn new<I, S>(extra_excluded_apps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let extra = extra_excluded_apps
            .into_iter()
            .map(|s| s.as_ref().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            extra_excluded_apps: extra,
        }
    }

    /// Build a guard directly from a [`LocalAiConfig`].
    #[must_use]
    pub fn from_config(config: &LocalAiConfig) -> Self {
        Self::new(&config.extra_excluded_apps)
    }

    /// Return `Some(ExclusionReason)` if frame capture and inference MUST be skipped completely.
    #[must_use]
    pub fn check_exclusion(&self, ctx: &AppSurfaceContext) -> Option<ExclusionReason> {
        // 1. OS secure window surfaces are unconditionally excluded.
        if ctx.is_secure_surface {
            return Some(ExclusionReason::SecureWindowSurface);
        }

        let app_norm = ctx.app_id.trim().to_ascii_lowercase();
        let cat_norm = ctx
            .app_category
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase());

        // 2. Password managers (baseline).
        if matches_any_pattern(&app_norm, BASELINE_PASSWORD_MANAGERS)
            || cat_norm
                .as_deref()
                .is_some_and(|c| SENSITIVE_AUTH_CATEGORIES.contains(&c) && c != "lockscreen")
        {
            return Some(ExclusionReason::PasswordManager);
        }

        // 3. OS lock screens & credential prompts (baseline).
        if matches_any_pattern(&app_norm, BASELINE_LOCK_SCREEN_APPS)
            || cat_norm.as_deref() == Some("lockscreen")
        {
            return Some(ExclusionReason::OsLockScreenOrAuth);
        }

        // 4. Banking & finance apps (baseline).
        if matches_any_pattern(&app_norm, BASELINE_BANKING_APPS)
            || cat_norm
                .as_deref()
                .is_some_and(|c| SENSITIVE_BANKING_CATEGORIES.contains(&c))
        {
            return Some(ExclusionReason::BankingOrFinance);
        }

        // 5. Healthcare & medical apps (baseline).
        if matches_any_pattern(&app_norm, BASELINE_HEALTHCARE_APPS)
            || cat_norm
                .as_deref()
                .is_some_and(|c| SENSITIVE_HEALTH_CATEGORIES.contains(&c))
        {
            return Some(ExclusionReason::HealthcareOrMedical);
        }

        // 6. Policy extra_excluded_apps (exact match or prefix match if ending with '.').
        for extra in &self.extra_excluded_apps {
            if app_matches_pattern(&app_norm, extra) {
                return Some(ExclusionReason::PolicyExtraExcludedApp);
            }
        }

        None
    }

    /// Convenience helper returning `true` when `ctx` is excluded from capture/inference.
    #[must_use]
    pub fn is_excluded(&self, ctx: &AppSurfaceContext) -> bool {
        self.check_exclusion(ctx).is_some()
    }
}

/// Live device battery, thermal, display, and foreground category state for budgeting local AI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceResourceState {
    /// Battery charge percentage (`0..=100`).
    pub battery_percent: u8,
    /// `true` when OS reports thermal throttling / serious or critical thermal state.
    pub thermal_throttled: bool,
    /// `true` when the device screen is awake and unlocked.
    pub screen_awake: bool,
    /// Foreground application category (e.g., `"browsers"`, `"social"`, `"ide"`).
    pub foreground_app_category: Option<String>,
}

/// Whether [`ResourceBudgetGuard`] allows analysis, and why not. A heartbeat carries
/// [`Self::reported_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiResourceStatus {
    /// Local AI sampling is permitted.
    AiActive,
    /// Local AI is disabled in policy (`local_ai.enabled == false`).
    AiDisabled,
    /// Paused due to low battery (`battery_percent < 15`).
    AiPausedBattery,
    /// Paused due to OS thermal throttling.
    AiPausedThermal,
    /// Paused because the device screen is asleep.
    AiPausedScreenAsleep,
    /// Skipped because foreground app category is outside `monitored_app_categories`.
    AiPausedUnmonitoredCategory,
}

impl AiResourceStatus {
    /// The state to report in a heartbeat. A dark screen and an app that is not monitored are part of
    /// normal running.
    #[must_use]
    pub const fn reported_state(self) -> ContentAnalysisState {
        match self {
            Self::AiActive | Self::AiPausedScreenAsleep | Self::AiPausedUnmonitoredCategory => {
                ContentAnalysisState::Running
            }
            Self::AiDisabled => ContentAnalysisState::Disabled,
            Self::AiPausedBattery => ContentAnalysisState::PausedBattery,
            Self::AiPausedThermal => ContentAnalysisState::PausedThermal,
        }
    }

    /// Returns `true` when local AI inference may proceed.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::AiActive)
    }
}

/// Resource & power-budget guard enforcing `< 3%/day` mobile overhead.
#[derive(Debug, Clone)]
pub struct ResourceBudgetGuard {
    enabled: bool,
    min_battery_percent: u8,
    monitored_categories: BTreeSet<String>,
}

impl ResourceBudgetGuard {
    /// Build a [`ResourceBudgetGuard`] from a [`LocalAiConfig`].
    #[must_use]
    pub fn from_config(config: &LocalAiConfig) -> Self {
        let monitored = config
            .monitored_app_categories
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        Self {
            enabled: config.enabled,
            min_battery_percent: MIN_BATTERY_PERCENT,
            monitored_categories: monitored,
        }
    }

    /// Evaluate whether inference may run under `state`, or return the exact pause metadata status.
    #[must_use]
    pub fn evaluate(&self, state: &DeviceResourceState) -> AiResourceStatus {
        if !self.enabled {
            return AiResourceStatus::AiDisabled;
        }
        if state.battery_percent < self.min_battery_percent {
            return AiResourceStatus::AiPausedBattery;
        }
        if state.thermal_throttled {
            return AiResourceStatus::AiPausedThermal;
        }
        if !state.screen_awake {
            return AiResourceStatus::AiPausedScreenAsleep;
        }
        let category_monitored = state
            .foreground_app_category
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .is_some_and(|c| self.monitored_categories.contains(&c));
        if !category_monitored {
            return AiResourceStatus::AiPausedUnmonitoredCategory;
        }
        AiResourceStatus::AiActive
    }
}

fn matches_any_pattern(app_norm: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|pat| app_matches_pattern(app_norm, pat))
}

fn app_matches_pattern(app_norm: &str, pattern: &str) -> bool {
    if app_norm == pattern {
        return true;
    }
    if pattern.ends_with('.') {
        return app_norm.starts_with(pattern);
    }
    // Match dot-delimited prefix (e.g., `com.bitwarden` matches `com.bitwarden.desktop`)
    // or standalone token substring for desktop executable names (e.g., `1password`, `keepassxc`).
    if let Some(rest) = app_norm.strip_prefix(pattern)
        && rest.starts_with('.')
    {
        return true;
    }
    !pattern.contains('.') && app_norm.contains(pattern)
}
