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

/// The Chromium browsers with a managed policy. Ungoogled Chromium, Helium and Thorium read the one of
/// Chromium. To add a browser, find out which directory it reads and which of its own features
/// would route around filtering.
pub const CHROMIUM_BROWSERS: [ChromiumBrowser; 7] = [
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
    ChromiumBrowser {
        kind: "whale",
        path: "/etc/opt/whale/policies/managed/vigil.json",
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

/// The managed policy of Firefox and of every browser built on it: `DoH` and the built-in VPN locked off,
/// and no private windows.
pub const FIREFOX_POLICY_TEMPLATE: &str = include_str!("../templates/firefox-policies.json");

/// Firefox, or a browser built on it that reads managed policies on Linux.
#[derive(Debug)]
pub struct FirefoxBrowser {
    /// Name of the template on the command line.
    pub kind: &'static str,
    /// The file to write [`FIREFOX_POLICY_TEMPLATE`] to. It replaces a policy file that came with the
    /// browser.
    pub path: &'static str,
}

/// The Firefox browsers with a managed policy. Tor Browser and Mullvad Browser are missing because they
/// ignore policies.
pub const FIREFOX_BROWSERS: [FirefoxBrowser; 5] = [
    FirefoxBrowser {
        kind: "firefox",
        path: "/etc/firefox/policies/policies.json",
    },
    FirefoxBrowser {
        kind: "librewolf",
        path: "/etc/librewolf/policies/policies.json",
    },
    FirefoxBrowser {
        kind: "zen",
        path: "/etc/zen/policies/policies.json",
    },
    FirefoxBrowser {
        kind: "waterfox",
        path: "/etc/waterfox/policies/policies.json",
    },
    FirefoxBrowser {
        kind: "floorp",
        path: "/etc/floorp/policies/policies.json",
    },
];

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
    fn firefox_browsers_lose_encrypted_dns_the_vpn_and_private_windows() {
        let policy: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
        let policies = &policy["policies"];
        assert_eq!(policies["DNSOverHTTPS"]["Enabled"], false);
        assert_eq!(policies["DNSOverHTTPS"]["Locked"], true);
        assert_eq!(policies["IPProtectionAvailable"], false);
        assert_eq!(policies["DisablePrivateBrowsing"], true);
    }

    #[test]
    fn no_two_browsers_share_a_name_or_a_file() {
        let chromium = CHROMIUM_BROWSERS.iter().map(|b| (b.kind, b.path));
        let firefox = FIREFOX_BROWSERS.iter().map(|b| (b.kind, b.path));
        let all: Vec<_> = chromium.chain(firefox).collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.0, b.0);
                assert_ne!(a.1, b.1);
            }
        }
    }
}
