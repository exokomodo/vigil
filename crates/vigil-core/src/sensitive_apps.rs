//! Apps whose use is never analyzed and is reported by category only: password managers, banking,
//! health, and lock screens. Policy can add to these lists, never remove from them.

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
    // On a Mac.
    "me.proton.pass",
    "in.sinew.enpass-desktop",
    "com.lastpass.",
    "com.markmcguill.strongbox",
    "com.hicknhacksoftware.macpass",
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

/// Brokerage and crypto trading apps that are in [`BASELINE_BANKING_APPS`] so screen capture and
/// usage reporting never inspect or name them, but that Vigil may still suspend on Android when a
/// signed policy blocks or limits them.
pub const BASELINE_TRADING_APPS: &[&str] = &["com.robinhood.", "com.coinbase."];

/// Whether a lowercase app ID is a core banking or payment app that Vigil never suspends on
/// Android.
///
/// Covers [`BASELINE_BANKING_APPS`] except brokerage and crypto trading apps in
/// [`BASELINE_TRADING_APPS`].
#[must_use]
pub fn is_protected_banking_app(app_norm: &str) -> bool {
    matches_any_pattern(app_norm, BASELINE_BANKING_APPS)
        && !matches_any_pattern(app_norm, BASELINE_TRADING_APPS)
}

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

/// Whether a lowercase app ID matches one of `patterns`, as [`app_matches_pattern`] does.
#[must_use]
pub fn matches_any_pattern(app_norm: &str, patterns: &[&str]) -> bool {
    patterns
        .iter()
        .any(|pat| app_matches_pattern(app_norm, pat))
}

/// Whether a lowercase app ID matches `pattern`: exactly, as a dotted prefix (`com.bitwarden` matches
/// `com.bitwarden.desktop`, and a pattern that ends in `.` matches any ID that starts with it), or, for a
/// pattern without a dot, anywhere in the ID (`keepassxc` matches `org.keepassxc.keepassxc`).
#[must_use]
pub fn app_matches_pattern(app_norm: &str, pattern: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trading_apps_remain_in_screen_capture_baseline_but_are_not_protected_from_suspension() {
        for pattern in BASELINE_TRADING_APPS {
            assert!(
                BASELINE_BANKING_APPS.contains(pattern),
                "{pattern} must remain in BASELINE_BANKING_APPS for screen-capture privacy"
            );
        }
        for trading in [
            "com.coinbase.android",
            "com.coinbase.pro",
            "com.coinbase.wallet",
            "com.robinhood.android",
        ] {
            assert!(
                matches_any_pattern(trading, BASELINE_BANKING_APPS),
                "{trading} must stay excluded from screen capture"
            );
            assert!(
                !is_protected_banking_app(trading),
                "{trading} must be allowed to be suspended by policy"
            );
        }
        for banking in [
            "com.chase.sig.android",
            "com.infonow.bofa",
            "com.wf.wellsfargomobile",
            "com.paypal.android.p2pmobile",
            "com.google.android.apps.walletnfcrel",
        ] {
            assert!(matches_any_pattern(banking, BASELINE_BANKING_APPS));
            assert!(is_protected_banking_app(banking), "{banking}");
        }
    }
}
