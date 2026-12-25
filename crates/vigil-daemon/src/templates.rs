//! Bundled Linux hardening templates: systemd unit, Polkit lockdown rules, and
//! managed browser policies.

use serde_json::{Map, Value};

/// Hardened `systemd` service unit for `/etc/systemd/system/vigil-daemon.service`.
pub const SYSTEMD_UNIT_TEMPLATE: &str = include_str!("../templates/vigil-daemon.service");

/// Polkit rule denying non-root users from stopping `vigil-daemon` or altering DNS
/// (`/etc/polkit-1/rules.d/50-vigil-lockdown.rules`).
pub const POLKIT_RULE_TEMPLATE: &str = include_str!("../templates/50-vigil-lockdown.rules");

/// The managed policy that every Chromium browser starts from: built-in DNS and `DoH` off, `SafeSearch`
/// on, and no private or guest windows, where the extension does not run.
const CHROMIUM_BASE_POLICY: &str = include_str!("../templates/chromium-doh-policy.json");

/// A browser built on Chromium that reads managed policies on Linux.
#[derive(Debug)]
pub struct ChromiumBrowser {
    /// Name of the template on the command line.
    pub kind: &'static str,
    /// The file to write its policy to.
    pub path: &'static str,
    /// How its policy differs from the base, as a JSON object. `null` takes a setting out.
    differences: &'static str,
}

/// The Chromium browsers with a managed policy. To add one, find out which directory it reads and which
/// of its own features would route around filtering.
pub const CHROMIUM_BROWSERS: [ChromiumBrowser; 6] = [
    ChromiumBrowser {
        kind: "chromium",
        path: "/etc/chromium/policies/managed/vigil.json",
        differences: "{}",
    },
    ChromiumBrowser {
        kind: "chrome",
        path: "/etc/opt/chrome/policies/managed/vigil.json",
        differences: "{}",
    },
    ChromiumBrowser {
        kind: "brave",
        path: "/etc/brave/policies/managed/vigil.json",
        differences: r#"{ "TorDisabled": true, "BraveVPNDisabled": true }"#,
    },
    // Edge has its own name for private windows.
    ChromiumBrowser {
        kind: "edge",
        path: "/etc/opt/edge/policies/managed/vigil.json",
        differences: r#"{
            "IncognitoModeAvailability": null,
            "InPrivateModeAvailability": 1,
            "ForceBingSafeSearch": 2
        }"#,
    },
    ChromiumBrowser {
        kind: "vivaldi",
        path: "/etc/vivaldi/policies/managed/vigil.json",
        differences: r#"{ "VivaldiVPNEnabled": false }"#,
    },
    // Opera has no policy for its VPN.
    ChromiumBrowser {
        kind: "opera",
        path: "/etc/opt/opera/policies/managed/vigil.json",
        differences: "{}",
    },
];

impl ChromiumBrowser {
    /// The managed policy of this browser, as the JSON text of its file.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if a bundled template is not a JSON object.
    pub fn policy(&self) -> Result<String, serde_json::Error> {
        let mut policy: Map<String, Value> = serde_json::from_str(CHROMIUM_BASE_POLICY)?;
        let differences: Map<String, Value> = serde_json::from_str(self.differences)?;
        policy.extend(differences);
        policy.retain(|_, value| !value.is_null());
        serde_json::to_string_pretty(&policy)
    }
}

/// Managed Firefox policy locking `DoH` off (`/etc/firefox/policies/policies.json`).
pub const FIREFOX_DOH_POLICY_TEMPLATE: &str = include_str!("../templates/firefox-policies.json");

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_of(kind: &str) -> Value {
        let browser = CHROMIUM_BROWSERS
            .iter()
            .find(|b| b.kind == kind)
            .expect("known browser");
        serde_json::from_str(&browser.policy().expect("policy")).expect("json")
    }

    #[test]
    fn every_chromium_browser_gets_the_whole_base_policy() {
        for browser in &CHROMIUM_BROWSERS {
            let policy = policy_of(browser.kind);
            assert_eq!(policy["DnsOverHttpsMode"], "off", "{browser:?}");
            assert_eq!(policy["BuiltInDnsClientEnabled"], false, "{browser:?}");
            assert_eq!(policy["ForceGoogleSafeSearch"], true, "{browser:?}");
            assert_eq!(policy["ForceYouTubeRestrict"], 1, "{browser:?}");
            assert_eq!(policy["BrowserGuestModeEnabled"], false, "{browser:?}");
            let private_windows = match browser.kind {
                "edge" => "InPrivateModeAvailability",
                _ => "IncognitoModeAvailability",
            };
            assert_eq!(policy[private_windows], 1, "{browser:?}");
        }
    }

    #[test]
    fn features_that_route_around_filtering_are_off_where_the_browser_has_a_policy() {
        let brave = policy_of("brave");
        assert_eq!(brave["TorDisabled"], true);
        assert_eq!(brave["BraveVPNDisabled"], true);
        assert_eq!(policy_of("vivaldi")["VivaldiVPNEnabled"], false);
        let edge = policy_of("edge");
        assert_eq!(edge["ForceBingSafeSearch"], 2);
        assert_eq!(edge.get("IncognitoModeAvailability"), None);
    }

    #[test]
    fn no_two_browsers_share_a_name_or_a_file() {
        for (i, a) in CHROMIUM_BROWSERS.iter().enumerate() {
            for b in &CHROMIUM_BROWSERS[i + 1..] {
                assert_ne!(a.kind, b.kind);
                assert_ne!(a.path, b.path);
            }
        }
    }
}
