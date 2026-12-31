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
