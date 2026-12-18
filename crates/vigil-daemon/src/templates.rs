//! Bundled Linux hardening templates: systemd unit, Polkit lockdown rules, and
//! managed Chromium / Chrome / Firefox `DoH`-disable policies.

/// Hardened `systemd` service unit for `/etc/systemd/system/vigil-daemon.service`.
pub const SYSTEMD_UNIT_TEMPLATE: &str = include_str!("../templates/vigil-daemon.service");

/// Polkit rule denying non-root users from stopping `vigil-daemon` or altering DNS
/// (`/etc/polkit-1/rules.d/50-vigil-lockdown.rules`).
pub const POLKIT_RULE_TEMPLATE: &str = include_str!("../templates/50-vigil-lockdown.rules");

/// Managed Chromium/Chrome policy disabling built-in DNS and `DoH`
/// (`/etc/chromium/policies/managed/vigil.json` and `/etc/opt/chrome/policies/managed/vigil.json`).
pub const CHROMIUM_DOH_POLICY_TEMPLATE: &str =
    include_str!("../templates/chromium-doh-policy.json");

/// Managed Firefox policy locking `DoH` off (`/etc/firefox/policies/policies.json`).
pub const FIREFOX_DOH_POLICY_TEMPLATE: &str = include_str!("../templates/firefox-policies.json");
