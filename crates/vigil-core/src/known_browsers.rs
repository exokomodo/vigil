//! The browsers on Linux that Vigil knows by name, and which of them it has settings for.
//!
//! The Linux daemon reports those that are not covered, and the `strict` starter profile closes those that cannot be.

/// A browser that the Linux daemon looks for.
#[derive(Debug, Clone, Copy)]
pub struct KnownBrowser {
    /// What people call it.
    pub name: &'static str,
    /// The template of the settings that cover it, or `None` if there are none.
    pub settings: Option<&'static str>,
    /// Names of its program, and of its Snap package.
    pub programs: &'static [&'static str],
    /// IDs of its Flatpak packages.
    pub flatpaks: &'static [&'static str],
    /// The name of its process or the class of its window, if it has none of the names above.
    pub runs_as: Option<&'static str>,
}

const fn browser(
    name: &'static str,
    settings: Option<&'static str>,
    programs: &'static [&'static str],
    flatpaks: &'static [&'static str],
) -> KnownBrowser {
    KnownBrowser {
        name,
        settings,
        programs,
        flatpaks,
        runs_as: None,
    }
}

impl KnownBrowser {
    const fn running_as(self, name: &'static str) -> Self {
        Self {
            runs_as: Some(name),
            ..self
        }
    }

    /// Whether the `strict` starter profile closes it, because Vigil has no settings for it.
    ///
    /// Opera stays open and reported. Its settings help, although they do not cover it.
    #[must_use]
    pub fn is_closed_in_strict(&self) -> bool {
        self.settings.is_none() && self.name != "Opera"
    }

    /// Every name that a rule can know it by.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        let names = self.programs.iter().chain(self.flatpaks).copied();
        names.chain(self.runs_as)
    }
}

/// The browsers that Vigil knows. `platforms.md` says which were tried with their settings.
///
/// One without settings is closed by the `strict` starter profile. Add its names here and nowhere else, and say so in
/// `data/profiles/strict.toml`, which a test compares.
pub const KNOWN_BROWSERS: &[KnownBrowser] = &[
    browser(
        "Brave",
        Some("brave"),
        &["brave", "brave-browser", "brave-browser-stable"],
        &["com.brave.Browser"],
    ),
    browser(
        "Chrome",
        Some("chrome"),
        &[
            "google-chrome",
            "google-chrome-stable",
            "google-chrome-beta",
            "google-chrome-unstable",
        ],
        &["com.google.Chrome", "com.google.ChromeDev"],
    ),
    browser(
        "Chromium",
        Some("chromium"),
        &["chromium", "chromium-browser"],
        &["org.chromium.Chromium"],
    ),
    browser(
        "Edge",
        Some("edge"),
        &["microsoft-edge", "microsoft-edge-stable"],
        &["com.microsoft.Edge"],
    ),
    browser(
        "Ecosia",
        None,
        &["ecosia-browser", "ecosiabrowser"],
        &["org.ecosia.Browser"],
    ),
    browser(
        "Epiphany (GNOME Web)",
        None,
        &["epiphany", "epiphany-browser"],
        &["org.gnome.Epiphany"],
    ),
    browser("Falkon", None, &["falkon"], &["org.kde.falkon"]),
    browser(
        "FireDragon",
        None,
        &["firedragon"],
        &["org.garudalinux.firedragon"],
    ),
    browser(
        "Firefox",
        Some("firefox"),
        &["firefox", "firefox-esr"],
        &["org.mozilla.firefox"],
    ),
    browser(
        "Floorp",
        Some("floorp"),
        &["floorp"],
        &["one.ablaze.floorp"],
    ),
    browser(
        "Helium",
        Some("chromium"),
        &["helium", "helium-browser"],
        &[],
    ),
    browser("Konqueror", None, &["konqueror"], &[]),
    browser(
        "LibreWolf",
        Some("librewolf"),
        &["librewolf"],
        &["io.gitlab.librewolf-community"],
    ),
    browser(
        "Mullvad Browser",
        None,
        &["mullvad-browser"],
        &["net.mullvad.MullvadBrowser"],
    )
    .running_as("mullvadbrowser.real"),
    // Its own VPN works with the settings of the template in place, and it has no setting against that.
    browser("Opera", None, &["opera"], &["com.opera.Opera"]),
    browser("Pale Moon", None, &["palemoon"], &[]),
    browser(
        "qutebrowser",
        None,
        &["qutebrowser"],
        &["org.qutebrowser.qutebrowser"],
    ),
    browser("SeaMonkey", None, &["seamonkey"], &[]),
    browser("Thorium", Some("chromium"), &["thorium-browser"], &[]),
    browser(
        "Tor Browser",
        None,
        &["tor-browser", "torbrowser-launcher"],
        &["org.torproject.torbrowser-launcher"],
    )
    // The class of its window, `Tor Browser`. Its process is `firefox.real`, which reads like Firefox to an ally.
    .running_as("Tor_Browser"),
    browser(
        "Ungoogled Chromium",
        Some("chromium"),
        &["ungoogled-chromium"],
        &["io.github.ungoogled_software.ungoogled_chromium"],
    ),
    browser(
        "Vivaldi",
        Some("vivaldi"),
        &["vivaldi", "vivaldi-stable"],
        &["com.vivaldi.Vivaldi"],
    ),
    browser(
        "Waterfox",
        Some("waterfox"),
        &["waterfox"],
        &["net.waterfox.waterfox"],
    ),
    browser(
        "Whale",
        Some("whale"),
        &["naver-whale", "naver-whale-stable"],
        &[],
    ),
    browser(
        "Yandex Browser",
        None,
        &["yandex-browser", "yandex-browser-stable"],
        &["ru.yandex.Browser"],
    )
    .running_as("yandex_browser"),
    browser(
        "Zen",
        Some("zen"),
        &["zen-browser"],
        &["app.zen_browser.zen"],
    ),
];

/// The browsers that the `strict` starter profile closes.
pub fn browsers_closed_in_strict() -> impl Iterator<Item = &'static KnownBrowser> {
    KNOWN_BROWSERS
        .iter()
        .filter(|browser| browser.is_closed_in_strict())
}

/// Whether `name` is one of [`browsers_closed_in_strict`]. They run on computers only, and no Android app has such a name.
#[must_use]
pub fn is_closed_in_strict(name: &str) -> bool {
    browsers_closed_in_strict().any(|browser| browser.names().any(|known| known == name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::close_denied::{check_close_denied, closes_denied_app};
    use crate::process_names::{app_id_text, kept_by_linux};
    use crate::profiles::{StarterProfileKind, build_starter_policy};
    use crate::usage::AppId;
    use crate::usage_collect::identify_app;

    fn starter(kind: StarterProfileKind) -> crate::policy::AppsConfig {
        build_starter_policy(kind, "pol", "usr", None, 1, 1).apps
    }

    fn app(name: &str) -> AppId {
        AppId::try_from(name.to_owned()).expect("app id")
    }

    #[test]
    fn strict_closes_every_browser_without_settings_and_no_other() {
        let strict = starter(StarterProfileKind::Strict);
        assert_eq!(check_close_denied(&strict), Ok(()));
        for browser in KNOWN_BROWSERS {
            let closes = browser.is_closed_in_strict();
            assert_eq!(
                closes,
                browser.settings.is_none() && browser.name != "Opera"
            );
            for name in browser.names() {
                assert_eq!(closes_denied_app(&strict, name), closes, "{name}");
                assert_eq!(is_closed_in_strict(name), closes, "{name}");
                if let Some(cut) = kept_by_linux(name) {
                    assert_eq!(closes_denied_app(&strict, &cut), closes, "{cut}");
                }
            }
        }
        for kind in [StarterProfileKind::Standard, StarterProfileKind::Focus] {
            assert!(starter(kind).deny.is_empty(), "{kind}");
        }
    }

    /// How packages name the process, the package and the window, looked up in December 2026.
    #[test]
    fn a_browser_that_runs_under_another_name_is_still_the_one_that_is_meant() {
        let strict = starter(StarterProfileKind::Strict);
        let named = |name: &str| app(&app_id_text(name));
        for (process, package, class, closes) in [
            ("epiphany", None, Some("org.gnome.Epiphany"), true),
            ("epiphany-browse", None, None, true),
            ("yandex_browser", None, None, true),
            ("ecosiabrowser", None, None, true),
            ("mullvadbrowser.", None, Some("Mullvad Browser"), true),
            (
                "mullvadbrowser.",
                Some("net.mullvad.MullvadBrowser"),
                None,
                true,
            ),
            ("firefox.real", None, Some("Tor_Browser"), true),
            (
                "firefox.real",
                Some("org.torproject.torbrowser-launcher"),
                None,
                true,
            ),
            ("chrome", Some("org.ecosia.Browser"), None, true),
            ("chrome", None, Some("org.ecosia.Browser"), true),
            ("chrome", None, Some("Google-chrome"), false),
            ("firefox", None, Some("firefox"), false),
            ("firefox", Some("org.mozilla.firefox"), None, false),
            ("opera", None, Some("Opera"), false),
        ] {
            let (package, class) = (package.map(app), class.map(named));
            let found = identify_app(&named(process), package.as_ref(), class.as_ref(), &strict);
            let found = found.as_str();
            assert_eq!(closes_denied_app(&strict, found), closes, "{process}");
        }
    }
}
