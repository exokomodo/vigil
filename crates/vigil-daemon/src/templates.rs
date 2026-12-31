//! Bundled Linux hardening templates: systemd unit, Polkit lockdown rules, and
//! managed browser policies.

use serde_json::{Map, Value, json};

/// Hardened `systemd` service unit for `/etc/systemd/system/vigil-daemon.service`.
pub const SYSTEMD_UNIT_TEMPLATE: &str = include_str!("../templates/vigil-daemon.service");

/// Loads the saved firewall rules before the network, for `/etc/systemd/system/vigil-rules.service`.
pub const RULES_SERVICE_TEMPLATE: &str = include_str!("../templates/vigil-rules.service");

/// The socket of `vigil-closer`, for `/etc/systemd/system/vigil-closer.socket`.
pub const CLOSER_SOCKET_TEMPLATE: &str = include_str!("../templates/vigil-closer.socket");

/// The service that runs `vigil-closer` for one order, for `/etc/systemd/system/vigil-closer@.service`.
pub const CLOSER_SERVICE_TEMPLATE: &str = include_str!("../templates/vigil-closer@.service");

/// The socket of `vigil-rights-check`, for `/etc/systemd/system/vigil-rights-check.socket`.
pub const RIGHTS_CHECK_SOCKET_TEMPLATE: &str =
    include_str!("../templates/vigil-rights-check.socket");

/// The service that runs `vigil-rights-check` for one question, for
/// `/etc/systemd/system/vigil-rights-check@.service`.
pub const RIGHTS_CHECK_SERVICE_TEMPLATE: &str =
    include_str!("../templates/vigil-rights-check@.service");

/// Polkit rule denying non-root users from stopping `vigil-daemon` or altering DNS
/// (`/etc/polkit-1/rules.d/50-vigil-lockdown.rules`).
pub const POLKIT_RULE_TEMPLATE: &str = include_str!("../templates/50-vigil-lockdown.rules");

/// What [`POLKIT_RULE_TEMPLATE`] was before. Such a file is still Vigil's own.
pub const EARLIER_POLKIT_RULES: [&str; 3] = [
    include_str!("../templates/earlier/50-vigil-lockdown-1.rules"),
    include_str!("../templates/earlier/50-vigil-lockdown-2.rules"),
    include_str!("../templates/earlier/50-vigil-lockdown-3.rules"),
];

/// The managed policy that every Chromium browser starts from: built-in DNS and `DoH` off, `SafeSearch`
/// on, no proxy, and no private or guest windows, where the extension does not run.
const CHROMIUM_BASE_POLICY: &str = include_str!("../templates/chromium-doh-policy.json");

/// A search engine that the address bar of a managed browser can be set to. Vigil forces the `SafeSearch` of
/// each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SearchEngine {
    /// `DuckDuckGo`.
    #[value(name = "duckduckgo")]
    DuckDuckGo,
    /// Google.
    Google,
}

impl SearchEngine {
    /// Its name, which is also the one in Firefox.
    const fn name(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Google => "Google",
        }
    }

    const fn search_url(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "https://duckduckgo.com/?q={searchTerms}",
            Self::Google => "https://www.google.com/search?q={searchTerms}",
        }
    }
}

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
    // Edge has its own name for private windows. It has no policy for its VPN, which Microsoft does not offer
    // on a managed device.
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
    // Its VPN works with this policy and no other was found, so `browsers.rs` never calls Opera covered.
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
    /// The managed policy of this browser, as the JSON text of its file. The user cannot change
    /// `search_engine` in the browser. With `None` the policy says nothing about it.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if a bundled template is not a JSON object.
    pub fn policy(&self, search_engine: Option<SearchEngine>) -> Result<String, serde_json::Error> {
        let mut policy: Map<String, Value> = serde_json::from_str(CHROMIUM_BASE_POLICY)?;
        let differences: Map<String, Value> = serde_json::from_str(self.differences)?;
        policy.extend(differences);
        policy.retain(|_, value| !value.is_null());
        if let Some(engine) = search_engine {
            policy.insert("DefaultSearchProviderEnabled".to_owned(), true.into());
            policy.insert("DefaultSearchProviderName".to_owned(), engine.name().into());
            policy.insert(
                "DefaultSearchProviderSearchURL".to_owned(),
                engine.search_url().into(),
            );
        }
        serde_json::to_string_pretty(&policy)
    }
}

/// The managed policy of Firefox and of every browser built on it: `DoH`, proxies and the built-in VPN
/// locked off, no add-ons that can set a proxy, and no private windows. Two things that
/// a browser does by itself at its start are off too, because the ally would be told about them as a bypass: the check
/// of the connection, which looks up `cloudflare-dns.com`, and in Waterfox a download of settings for `DoH` from
/// `dooh.cloudflare-dns.com`.
pub const FIREFOX_POLICY_TEMPLATE: &str = include_str!("../templates/firefox-policies.json");

/// The first version of Firefox that knows every setting in [`FIREFOX_POLICY_TEMPLATE`]. For the browsers built on
/// it, the version of Firefox that they are built on counts.
pub const OLDEST_FIREFOX: u32 = 153;

/// What [`FIREFOX_POLICY_TEMPLATE`] was before, oldest first. Such a file is still Vigil's own. The Debian package
/// replaces it on an upgrade, by what is in the directory.
const EARLIER_FIREFOX_POLICIES: [&str; 5] = [
    include_str!("../templates/earlier/firefox-policies-1.json"),
    include_str!("../templates/earlier/firefox-policies-2.json"),
    include_str!("../templates/earlier/firefox-policies-3.json"),
    include_str!("../templates/earlier/firefox-policies-4.json"),
    include_str!("../templates/earlier/firefox-policies-5.json"),
];

/// [`FIREFOX_POLICY_TEMPLATE`], with `search_engine` as the default one if there is one. Firefox lets the user
/// choose another afterwards.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if the bundled template is not a JSON object.
pub fn firefox_policy(search_engine: Option<SearchEngine>) -> Result<String, serde_json::Error> {
    with_search_engine(FIREFOX_POLICY_TEMPLATE, search_engine)
}

/// What [`firefox_policy`] returned in earlier versions.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if a bundled template is not a JSON object.
pub fn earlier_firefox_policies(
    search_engine: Option<SearchEngine>,
) -> impl Iterator<Item = Result<String, serde_json::Error>> {
    EARLIER_FIREFOX_POLICIES
        .into_iter()
        .map(move |template| with_search_engine(template, search_engine))
}

fn with_search_engine(
    template: &str,
    search_engine: Option<SearchEngine>,
) -> Result<String, serde_json::Error> {
    let Some(engine) = search_engine else {
        return Ok(template.to_owned());
    };
    let mut policy: Value = serde_json::from_str(template)?;
    policy["policies"]["SearchEngines"] = json!({ "Default": engine.name() });
    serde_json::to_string_pretty(&policy)
}

/// Firefox, or a browser built on it that reads managed policies on Linux.
#[derive(Debug)]
pub struct FirefoxBrowser {
    /// Name of the template on the command line.
    pub kind: &'static str,
    /// The file to write [`firefox_policy`] to. It replaces a policy file that came with the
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

/// A Flatpak package that does not see `/etc` and reads its policy from Flatpak's directory for administrators.
#[derive(Debug)]
pub struct FlatpakBrowser {
    /// The ID of the package.
    pub app: &'static str,
    /// The template whose policy it gets.
    pub kind: &'static str,
    /// The file to write the policy to, by the name that Rust and Flatpak have for the architecture.
    pub paths: [(&'static str, &'static str); 2],
}

/// The Flatpak packages with a policy file of their own. Others read the one in `/etc`, or none.
pub const FLATPAK_BROWSERS: [FlatpakBrowser; 2] = [
    FlatpakBrowser {
        app: "org.chromium.Chromium",
        kind: "chromium",
        paths: [
            (
                "x86_64",
                "/var/lib/flatpak/extension/org.chromium.Chromium.Policy.vigil/x86_64/1/policies/managed/vigil.json",
            ),
            (
                "aarch64",
                "/var/lib/flatpak/extension/org.chromium.Chromium.Policy.vigil/aarch64/1/policies/managed/vigil.json",
            ),
        ],
    },
    FlatpakBrowser {
        app: "org.mozilla.firefox",
        kind: "firefox",
        paths: [
            (
                "x86_64",
                "/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/x86_64/stable/policies/policies.json",
            ),
            (
                "aarch64",
                "/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/aarch64/stable/policies/policies.json",
            ),
        ],
    },
];

impl FlatpakBrowser {
    /// The file for this computer, or `None` if the path is not known for its architecture.
    #[must_use]
    pub fn path(&self) -> Option<&'static str> {
        let mut paths = self.paths.iter();
        paths
            .find(|(arch, _)| *arch == std::env::consts::ARCH)
            .map(|(_, path)| *path)
    }
}

/// The settings that a browser has on Linux, which its templates for Windows and macOS must have too.
#[cfg(test)]
pub(crate) fn linux_settings(kind: &str) -> Map<String, Value> {
    if kind == "firefox" {
        let policy: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
        return policy["policies"].as_object().expect("object").clone();
    }
    let browser = CHROMIUM_BROWSERS.iter().find(|b| b.kind == kind);
    let policy = browser.expect("known browser").policy(None);
    serde_json::from_str(&policy.expect("policy")).expect("json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::RIGHTS_FILES;

    fn policy_of(kind: &str) -> Value {
        Value::Object(linux_settings(kind))
    }

    #[test]
    fn every_chromium_browser_gets_the_whole_base_policy() {
        let base: Map<String, Value> = serde_json::from_str(CHROMIUM_BASE_POLICY).expect("json");
        for browser in &CHROMIUM_BROWSERS {
            let policy = policy_of(browser.kind);
            for (name, value) in &base {
                let name = match (browser.kind, name.as_str()) {
                    ("edge", "IncognitoModeAvailability") => "InPrivateModeAvailability",
                    (_, name) => name,
                };
                assert_eq!(policy.get(name), Some(value), "{name} of {browser:?}");
            }
            assert_eq!(policy["DnsOverHttpsMode"], "off", "{browser:?}");
            assert_eq!(policy["BuiltInDnsClientEnabled"], false, "{browser:?}");
            assert_eq!(policy["ForceGoogleSafeSearch"], true, "{browser:?}");
            assert_eq!(policy["ForceYouTubeRestrict"], 1, "{browser:?}");
            assert_eq!(policy["BrowserGuestModeEnabled"], false, "{browser:?}");
            assert_eq!(
                policy["ProxySettings"]["ProxyMode"], "direct",
                "{browser:?}"
            );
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
    fn firefox_browsers_lose_encrypted_dns_proxies_the_vpn_and_private_windows() {
        let policy: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
        let policies = &policy["policies"];
        assert_eq!(policies["DNSOverHTTPS"]["Enabled"], false);
        assert_eq!(policies["DNSOverHTTPS"]["Locked"], true);
        assert_eq!(policies["Proxy"], json!({ "Mode": "none", "Locked": true }));
        assert_eq!(policies["IPProtectionAvailable"], false);
        assert_eq!(
            policies["ExtensionSettings"],
            json!({ "*": { "blocked_permissions": ["proxy"] } })
        );
        assert_eq!(policies["DisablePrivateBrowsing"], true);
        assert_eq!(
            policies["Preferences"],
            json!({
                "network.connectivity-service.enabled": { "Value": false, "Status": "locked" },
                "network.trr.ohttp.config_uri": { "Value": "", "Status": "locked" }
            })
        );
    }

    #[test]
    fn the_firefox_policy_is_kept_when_it_changes() {
        use sha2::{Digest as _, Sha256};
        let known = "8293cceae128d9f3c04dd37a8727dfd29c6bf235bcda2cf60810e79446f51902";
        let digest = Sha256::digest(FIREFOX_POLICY_TEMPLATE);
        let now: Vec<String> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            now.concat(),
            known,
            "copy the old firefox-policies.json to templates/earlier/ and add it to EARLIER_FIREFOX_POLICIES, \
             or upgrades leave it in place; look up since which version Firefox knows each setting that is new, and \
             raise OLDEST_FIREFOX if it is later; then change this hash"
        );
        assert_eq!(OLDEST_FIREFOX, 153, "the version that goes with this hash");
        assert!(!EARLIER_FIREFOX_POLICIES.contains(&FIREFOX_POLICY_TEMPLATE));

        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/templates/earlier");
        let files = std::fs::read_dir(dir).expect("directory");
        let mut files: Vec<String> = files
            .map(|file| file.expect("file").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .map(|path| std::fs::read_to_string(path).expect("text"))
            .collect();
        let mut listed = EARLIER_FIREFOX_POLICIES.to_vec();
        files.sort_unstable();
        listed.sort_unstable();
        assert_eq!(
            files, listed,
            "the package and the daemon know the same ones"
        );
    }

    #[test]
    fn the_polkit_rule_is_kept_when_it_changes() {
        use sha2::{Digest as _, Sha256};
        let known = "9df08d31b7bc37a85cf4d1b885f535032a6a807a25a0c14b1c42c6d7f1701ae0";
        let digest = Sha256::digest(POLKIT_RULE_TEMPLATE);
        let now: Vec<String> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            now.concat(),
            known,
            "copy the old 50-vigil-lockdown.rules to templates/earlier/ and add it to EARLIER_POLKIT_RULES, or a \
             release leaves it in place; then change this hash"
        );
        assert!(!EARLIER_POLKIT_RULES.contains(&POLKIT_RULE_TEMPLATE));
    }

    /// `make test/deb` runs the units. This keeps what that test cannot see.
    #[test]
    fn the_helper_that_ends_programs_has_one_right_and_no_option_that_breaks_it() {
        let settings = |unit: &'static str| {
            let lines = unit.lines().filter(|line| !line.starts_with('#'));
            lines.collect::<Vec<_>>()
        };
        let service = settings(CLOSER_SERVICE_TEMPLATE);
        for needed in [
            "AmbientCapabilities=CAP_KILL",
            "CapabilityBoundingSet=CAP_KILL",
            "PrivateNetwork=yes",
            "NoNewPrivileges=yes",
            "StartLimitIntervalSec=0",
        ] {
            assert!(service.contains(&needed), "{needed}");
        }
        for breaks_it in ["PrivateUsers=", "ProtectProc=", "PrivatePIDs="] {
            let found = service.iter().find(|line| line.starts_with(breaks_it));
            assert_eq!(found, None);
        }
        let socket = settings(CLOSER_SOCKET_TEMPLATE);
        for needed in ["SocketUser=_vigil", "SocketMode=0600", "Accept=yes"] {
            assert!(socket.contains(&needed), "{needed}");
        }
        // systemd deletes this directory when the daemon stops.
        assert!(!socket.iter().any(|line| line.contains("/run/vigil/")));
        assert!(!CLOSER_SOCKET_TEMPLATE.contains("[Install]"));
        assert!(!SYSTEMD_UNIT_TEMPLATE.contains("Requires=vigil-closer"));
    }

    /// A file that the unit does not show would look as if it did not exist, and the answer could be too good.
    #[test]
    fn the_rights_check_sees_every_file_that_it_judges() {
        let settings = |name: &str| {
            let lines = RIGHTS_CHECK_SERVICE_TEMPLATE.lines();
            let mut values = lines.filter_map(|line| line.strip_prefix(name)?.strip_prefix('='));
            let value = values.next();
            assert_eq!(values.next(), None, "{name}");
            value
        };
        assert_eq!(settings("TemporaryFileSystem"), Some("/etc:ro"));
        let shown = settings("BindReadOnlyPaths").expect("paths").split(' ');
        let shown: Vec<&str> = shown.map(|path| path.trim_start_matches('-')).collect();
        assert_eq!(shown, RIGHTS_FILES.map(|file| format!("/etc/{file}")));
        assert_eq!(settings("CapabilityBoundingSet"), Some(""));
        assert_eq!(settings("AmbientCapabilities"), None);
        assert_eq!(settings("PrivateUsers"), None);

        let socket: Vec<&str> = RIGHTS_CHECK_SOCKET_TEMPLATE.lines().collect();
        for needed in ["SocketUser=_vigil", "SocketMode=0600", "Accept=yes"] {
            assert!(socket.contains(&needed), "{needed}");
        }
        assert!(!RIGHTS_CHECK_SOCKET_TEMPLATE.contains("[Install]"));
        assert!(!SYSTEMD_UNIT_TEMPLATE.contains("Requires=vigil-rights-check"));
    }

    #[test]
    fn a_search_engine_is_set_only_when_asked_for_and_changes_nothing_else() {
        for engine in [SearchEngine::DuckDuckGo, SearchEngine::Google] {
            for browser in &CHROMIUM_BROWSERS {
                let text = browser.policy(Some(engine)).expect("policy");
                let mut policy: Map<String, Value> = serde_json::from_str(&text).expect("json");
                assert_eq!(policy["DefaultSearchProviderEnabled"], true);
                assert_eq!(policy["DefaultSearchProviderName"], engine.name());
                assert_eq!(
                    policy["DefaultSearchProviderSearchURL"],
                    engine.search_url()
                );
                policy.retain(|name, _| !name.starts_with("DefaultSearchProvider"));
                assert_eq!(Value::Object(policy), policy_of(browser.kind));
            }

            let text = firefox_policy(Some(engine)).expect("policy");
            let mut policy: Value = serde_json::from_str(&text).expect("json");
            let policies = policy["policies"].as_object_mut().expect("object");
            let engines = policies.remove("SearchEngines");
            assert_eq!(engines, Some(json!({ "Default": engine.name() })));
            let plain: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
            assert_eq!(policy, plain);
        }
        assert_eq!(
            firefox_policy(None).expect("policy"),
            FIREFOX_POLICY_TEMPLATE
        );
    }

    /// `data/search-engines.txt` leaves these two open because their `SafeSearch` can be forced.
    #[test]
    fn vigil_can_force_the_safesearch_of_each_engine() {
        use vigil_core::dns::SafeSearchMap;
        use vigil_core::policy::SafeSearchConfig;
        let all_on = SafeSearchConfig::default();
        let map = SafeSearchMap::bundled();
        for engine in [SearchEngine::DuckDuckGo, SearchEngine::Google] {
            let host = engine.search_url().split('/').nth(2).expect("host");
            let rewrite = map.lookup_rewrite(host, &all_on);
            assert!(rewrite.is_some(), "{host}");
        }
    }

    #[test]
    fn each_flatpak_path_names_its_package_and_architecture() {
        for browser in &FLATPAK_BROWSERS {
            for (arch, path) in browser.paths {
                assert!(path.contains(&format!("/{}.", browser.app)), "{path}");
                assert!(path.contains(&format!("/{arch}/")), "{path}");
            }
            let known = ["x86_64", "aarch64"].contains(&std::env::consts::ARCH);
            assert_eq!(browser.path().is_some(), known);
        }
    }

    #[test]
    fn no_two_browsers_share_a_name_or_a_file() {
        let chromium = CHROMIUM_BROWSERS.iter().map(|b| (b.kind, b.path));
        let firefox = FIREFOX_BROWSERS.iter().map(|b| (b.kind, b.path));
        let flatpak = FLATPAK_BROWSERS
            .iter()
            .flat_map(|b| b.paths.map(|(_, path)| (path, path)));
        let all: Vec<_> = chromium.chain(firefox).chain(flatpak).collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a.0, b.0);
                assert_ne!(a.1, b.1);
            }
        }
    }
}
