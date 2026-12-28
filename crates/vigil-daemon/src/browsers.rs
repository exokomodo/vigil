//! Finds the browsers on a Linux device that do not have Vigil's settings.
//!
//! Only the browsers in [`KNOWN_BROWSERS`] are looked for, each by name, and only where the system keeps
//! programs, Snap and Flatpak packages. Directories of programs are never listed, home directories are not
//! looked at, and nothing is read about how a browser is used.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use vigil_core::{
    BrowserProblem, BrowserReport, BrowserResolution, ExtensionState, PictureRule, TamperEventKind,
};

use crate::extension_setup::FIREFOX_EXTENSION_ID;
use crate::extension_watch::{ExtensionFindings, ExtensionStates, PictureStates};
use crate::templates::{
    CHROMIUM_BROWSERS, FIREFOX_BROWSERS, FIREFOX_POLICY_TEMPLATE, FLATPAK_BROWSERS, OLDEST_FIREFOX,
};

/// Where programs are, under the root of the file system.
const PROGRAM_DIRS: [&str; 2] = ["usr/bin", "usr/local/bin"];

/// Where Snap puts the programs of its packages. It depends on the distribution.
const SNAP_DIRS: [&str; 2] = ["snap/bin", "var/lib/snapd/snap/bin"];

/// Where Flatpak keeps the packages installed for everyone.
const FLATPAK_DIR: &str = "var/lib/flatpak/app";

/// Where packages put a browser built on Firefox, in a directory with the name of its program.
const INSTALL_DIRS: [&str; 5] = ["usr/lib", "usr/lib64", "usr/share", "usr/local/lib", "opt"];

/// The file beside the program of such a browser that names the version of Firefox it is built on.
const VERSION_FILE: &str = "platform.ini";

/// A script that starts a browser is not longer than this.
const SCRIPT_BYTES: u64 = 64 * 1024;

/// A browser that is looked for.
struct KnownBrowser {
    name: &'static str,
    /// The template of the settings that cover it, or `None` if there are none.
    settings: Option<&'static str>,
    /// Names of its program, and of its Snap package.
    programs: &'static [&'static str],
    /// IDs of its Flatpak packages.
    flatpaks: &'static [&'static str],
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
    }
}

/// The browsers that are looked for. `platforms.md` says which were tried with their settings.
const KNOWN_BROWSERS: &[KnownBrowser] = &[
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
    browser("Ecosia", None, &["ecosia-browser"], &["org.ecosia.Browser"]),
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
    ),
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
    ),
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
    ),
    browser(
        "Zen",
        Some("zen"),
        &["zen-browser"],
        &["app.zen_browser.zen"],
    ),
];

/// The known browsers that are installed, each with its problem, or `None` if it is covered.
pub type BrowserSurvey = BTreeMap<&'static str, Option<BrowserProblem>>;

/// Look for every known browser under `root`, which is `/` except in tests. This reads files and blocks.
#[must_use]
pub fn survey_browsers(root: &Path) -> BrowserSurvey {
    KNOWN_BROWSERS
        .iter()
        .filter_map(|browser| Some((browser.name, inspect(root, browser)?.err())))
        .collect()
}

/// `None` if the browser is not installed, and otherwise whether it is covered.
fn inspect(root: &Path, browser: &KnownBrowser) -> Option<Result<(), BrowserProblem>> {
    let find = |dirs: &[&str], names: &[&str]| -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for dir in dirs {
            for name in names {
                let path = root.join(dir).join(name);
                if exists(&path)? {
                    found.push(path);
                }
            }
        }
        Ok(found)
    };
    let (Ok(programs), Ok(snaps), Ok(flatpaks)) = (
        find(&PROGRAM_DIRS, browser.programs),
        find(&SNAP_DIRS, browser.programs),
        find(&[FLATPAK_DIR], browser.flatpaks),
    ) else {
        return Some(Err(BrowserProblem::Unknown));
    };
    let [program, snap, flatpak] = [&programs, &snaps, &flatpaks].map(|found| !found.is_empty());
    if !(program || snap || flatpak) {
        return None;
    }
    let Some(settings) = browser.settings else {
        return Some(Err(BrowserProblem::NotSupported));
    };
    let of_program = program.then(|| check_settings(root, settings)).flatten();
    let of_flatpak = flatpak
        .then(|| check_flatpak(root, browser.flatpaks))
        .flatten();
    let of_package = (snap || flatpak).then_some(BrowserProblem::UnverifiedPackage);
    let has_version = FIREFOX_BROWSERS.iter().any(|b| b.kind == settings);
    let of_version = has_version
        .then(|| check_versions(root, browser.programs, &programs))
        .flatten();
    // The program can be a script that starts a Snap package, so an unknown version comes last.
    let too_old = of_version.filter(|problem| *problem == BrowserProblem::VersionTooOld);
    let problem = of_program.or(of_flatpak).or(too_old).or(of_package);
    Some(problem.or(of_version).map_or(Ok(()), Err))
}

/// Compare the versions of Firefox that `programs` are built on with the oldest one that knows the template. An old
/// one counts even if another cannot be read.
fn check_versions(root: &Path, names: &[&str], programs: &[PathBuf]) -> Option<BrowserProblem> {
    let mut problem = None;
    for program in programs {
        match firefox_version(root, names, program) {
            Ok(Some(version)) if version < OLDEST_FIREFOX => {
                return Some(BrowserProblem::VersionTooOld);
            }
            Ok(Some(_)) => {}
            Ok(None) => problem = Some(BrowserProblem::Unknown),
            Err(err) => {
                tracing::debug!(program = %program.display(), error = %err, "could not read a version");
                problem = Some(BrowserProblem::Unknown);
            }
        }
    }
    problem
}

/// The version of Firefox that `program` is built on. It is a link to the browser, or a script that names it or
/// builds its path. The browser is not started. `None` if no version was found.
fn firefox_version(root: &Path, names: &[&str], program: &Path) -> io::Result<Option<u32>> {
    let mut target = program.to_owned();
    // As many links as Linux follows. An absolute one starts at `root`.
    for _ in 0..40 {
        let Ok(link) = fs::read_link(&target) else {
            break;
        };
        target = match link.strip_prefix("/") {
            Ok(link) => root.join(link),
            Err(_) => target.with_file_name("").join(link),
        };
    }
    if let Some(version) = version_beside(&target)? {
        return Ok(Some(version));
    }
    let mut start = Vec::new();
    fs::File::open(&target)?
        .take(SCRIPT_BYTES)
        .read_to_end(&mut start)?;
    if start.starts_with(b"#!") {
        let script = String::from_utf8_lossy(&start);
        let words = script.split(|c: char| c.is_whitespace() || "\"'`;=()".contains(c));
        let in_script = words.filter_map(|word| word.strip_prefix('/'));
        if let Some(version) = oldest_beside(in_script.map(|path| root.join(path)))? {
            return Ok(Some(version));
        }
    }
    let usual = INSTALL_DIRS.iter().flat_map(|dir| {
        let in_dir = move |name| root.join(dir).join(name).join(name);
        names.iter().map(in_dir)
    });
    oldest_beside(usual)
}

/// The oldest version beside one of `programs`, or `None` if none has a version.
fn oldest_beside(programs: impl Iterator<Item = PathBuf>) -> io::Result<Option<u32>> {
    let mut oldest: Option<u32> = None;
    for program in programs {
        if let Some(version) = version_beside(&program)? {
            oldest = Some(oldest.map_or(version, |oldest| oldest.min(version)));
        }
    }
    Ok(oldest)
}

/// The version in the [`VERSION_FILE`] beside `program`, or `None` if there is no such file.
fn version_beside(program: &Path) -> io::Result<Option<u32>> {
    let text = match fs::read_to_string(program.with_file_name(VERSION_FILE)) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(None);
        }
        text => text?,
    };
    let version = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("Milestone="))
        .and_then(|version| version.split('.').next()?.parse().ok());
    version
        .map(Some)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "it names no version"))
}

/// Compare the policies that only a Flatpak package reads with the templates. Nobody saw the whole of Vigil's
/// extension work in one, so a package without a problem here is still not covered.
fn check_flatpak(root: &Path, apps: &[&str]) -> Option<BrowserProblem> {
    let mut packages = FLATPAK_BROWSERS.iter().filter(|b| apps.contains(&b.app));
    packages.find_map(|package| check_policy(root, package.kind, package.path()?))
}

/// Whether there is something at `path`, even a link that leads nowhere.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Compare the settings that the browsers of the template `kind` read with the template.
fn check_settings(root: &Path, kind: &str) -> Option<BrowserProblem> {
    let chromium = CHROMIUM_BROWSERS.iter().map(|b| (b.kind, b.path));
    let firefox = FIREFOX_BROWSERS.iter().map(|b| (b.kind, b.path));
    match chromium.chain(firefox).find(|(name, _)| *name == kind) {
        Some((_, path)) => check_policy(root, kind, path),
        None => Some(BrowserProblem::NotSupported),
    }
}

/// Compare the settings in the file `path`, for a Chromium browser with those beside it, with the template `kind`.
fn check_policy(root: &Path, kind: &str, path: &str) -> Option<BrowserProblem> {
    let file = root.join(path.trim_start_matches('/'));
    let result = if let Some(browser) = CHROMIUM_BROWSERS.iter().find(|b| b.kind == kind) {
        browser
            .policy(None)
            .map_err(io::Error::from)
            .and_then(|policy| Ok(serde_json::from_str(&policy)?))
            .and_then(|expected| check_chromium(&file, &expected))
    } else {
        check_firefox(&file)
    };
    result.unwrap_or_else(|err| {
        tracing::debug!(kind, error = %err, "could not check the settings of a browser");
        Some(BrowserProblem::Unknown)
    })
}

/// A Chromium browser merges every file in the directory, and which one wins is its own business. A
/// setting therefore has to be right in each file that has it.
fn check_chromium(
    vigil_file: &Path,
    expected: &Map<String, Value>,
) -> io::Result<Option<BrowserProblem>> {
    let Some(dir) = vigil_file.parent() else {
        return Ok(Some(BrowserProblem::Unknown));
    };
    let mut files: Vec<Map<String, Value>> = Vec::new();
    match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        entries => {
            for entry in entries? {
                let path: PathBuf = entry?.path();
                if fs::metadata(&path)?.is_file() {
                    files.push(serde_json::from_slice(&fs::read(&path)?)?);
                }
            }
        }
    }
    let mut problem = None;
    for (key, value) in expected {
        let mut found = files.iter().filter_map(|file| file.get(key)).peekable();
        if found.peek().is_none() {
            return Ok(Some(BrowserProblem::SettingsMissing));
        }
        if !found.all(|actual| satisfies(key, value, actual)) {
            problem = Some(BrowserProblem::SettingsChanged);
        }
    }
    Ok(problem)
}

/// A Firefox browser reads one file. It may hold more than Vigil's settings.
fn check_firefox(file: &Path) -> io::Result<Option<BrowserProblem>> {
    let actual: Value = match fs::read(file) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(Some(BrowserProblem::SettingsMissing));
        }
        bytes => serde_json::from_slice(&bytes?)?,
    };
    let mut expected: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE)?;
    // These protect nothing. They only keep the browser from looking up blocked names by itself, so a file without them
    // is no sign of tampering.
    if let Some(policies) = expected["policies"].as_object_mut() {
        policies.remove("Preferences");
    }
    let is_right = satisfies("", &expected, &actual) && !has_proxy_exception(&actual);
    Ok((!is_right).then_some(BrowserProblem::SettingsChanged))
}

/// Whether an add-on has an entry of its own that lets it set a proxy. Firefox then ignores the entry for all.
fn has_proxy_exception(policy: &Value) -> bool {
    let names_proxy = |list: &Value| {
        list.as_array()
            .is_some_and(|list| list.iter().any(|name| name == "proxy"))
    };
    let Some(entries) = policy["policies"]["ExtensionSettings"].as_object() else {
        return false;
    };
    entries.iter().any(|(id, entry)| {
        let is_blocked =
            names_proxy(&entry["blocked_permissions"]) || entry["installation_mode"] == "blocked";
        names_proxy(&entry["allowed_permissions"]) || !(is_blocked || id == FIREFOX_EXTENSION_ID)
    })
}

/// Whether `actual` is `expected`, with anything added to its objects and lists.
fn satisfies(key: &str, expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => expected
            .iter()
            .all(|(key, value)| actual.get(key).is_some_and(|a| satisfies(key, value, a))),
        (Value::Array(expected), Value::Array(actual)) => {
            expected.iter().all(|value| actual.contains(value))
        }
        // 2 is the strict form of the restricted mode, and 1 the moderate one.
        _ => expected == actual || (key == "ForceYouTubeRestrict" && *actual == 2),
    }
}

/// Take a browser that could not be checked for what was last reported about it, until a second check in a
/// row fails too. A file can be read while someone is writing it. `failed_before` holds the names that
/// failed in the last survey, and then the ones in this.
pub fn wait_for_second_failure(
    survey: &mut BrowserSurvey,
    reported: &BTreeMap<String, BrowserProblem>,
    failed_before: &mut BTreeSet<&'static str>,
) {
    let failed: BTreeSet<&'static str> = survey
        .iter()
        .filter(|(_, problem)| **problem == Some(BrowserProblem::Unknown))
        .map(|(name, _)| *name)
        .collect();
    for name in failed.difference(failed_before) {
        survey.insert(name, reported.get(*name).copied());
    }
    *failed_before = failed;
}

/// Say nothing about versions that a server would not understand. `server_reads` is what its last answer said, or
/// `None` before the first one since the start. Until then, what was `reported` last stands. A server that does not
/// read versions is told that the browser is not known to be covered.
pub fn hold_back_versions(
    survey: &mut BrowserSurvey,
    reported: &BTreeMap<String, BrowserProblem>,
    server_reads: Option<bool>,
) {
    if server_reads == Some(true) {
        return;
    }
    for (name, problem) in survey {
        if *problem == Some(BrowserProblem::VersionTooOld) {
            *problem = match server_reads {
                None => reported.get(*name).copied(),
                Some(_) => Some(BrowserProblem::Unknown),
            };
        }
    }
}

/// Make a browser without the extension a problem in `survey`, unless there is another one.
pub fn add_missing_extensions(survey: &mut BrowserSurvey, extension: &ExtensionStates) {
    for (name, problem) in survey {
        if problem.is_none() && extension.get(*name) == Some(&ExtensionState::Missing) {
            *problem = Some(BrowserProblem::ExtensionMissing);
        }
    }
}

/// What to report about `survey` and `extension` if the last report said that `reported` were not covered, and
/// `said` about the extension. `None` if that is still so. The first report is made even if every browser is covered,
/// because without one nobody could tell that from a device that never looked.
#[must_use]
pub fn browser_report(
    reported: Option<&BTreeMap<String, BrowserProblem>>,
    said: &ExtensionFindings,
    survey: &BrowserSurvey,
    findings: ExtensionFindings,
) -> Option<(TamperEventKind, BrowserReport)> {
    let not_covered: BTreeMap<String, BrowserProblem> = survey
        .iter()
        .filter_map(|(name, problem)| Some(((*name).to_owned(), (*problem)?)))
        .collect();
    if reported == Some(&not_covered) && *said == findings {
        return None;
    }
    let ExtensionFindings {
        extension,
        pictures,
    } = findings;
    let before = reported.cloned().unwrap_or_default();
    let resolved = before
        .iter()
        .filter(|(name, _)| !not_covered.contains_key(*name))
        .filter_map(|(name, problem)| {
            let resolution = if survey.contains_key(name.as_str()) {
                let state = extension.as_ref().and_then(|states| states.get(name));
                match (problem, state) {
                    (BrowserProblem::ExtensionMissing, Some(ExtensionState::Connected)) => {
                        BrowserResolution::ExtensionConnected
                    }
                    (BrowserProblem::ExtensionMissing, _) => BrowserResolution::ExtensionNotChecked,
                    _ => BrowserResolution::SettingsInPlace,
                }
            } else if *problem == BrowserProblem::Unknown {
                return None;
            } else {
                BrowserResolution::Removed
            };
            Some((name.clone(), resolution))
        })
        .collect();
    let is_missing = |states: Option<&ExtensionStates>, name: &str| {
        states.and_then(|states| states.get(name)) == Some(&ExtensionState::Missing)
    };
    // Another problem of the same browser may hide this one.
    let lost_extension = survey.keys().any(|name| {
        is_missing(extension.as_ref(), name) && !is_missing(said.extension.as_ref(), name)
    });
    let ignores_pictures = |states: Option<&PictureStates>, name: &str| {
        states.and_then(|states| states.get(name)) == Some(&PictureRule::NotFollowed)
    };
    let shows_pictures = survey.keys().any(|name| {
        ignores_pictures(pictures.as_ref(), name) && !ignores_pictures(said.pictures.as_ref(), name)
    });
    let new_problem = not_covered
        .iter()
        .any(|(name, problem)| before.get(name) != Some(problem));
    let kind = if new_problem || lost_extension || shows_pictures {
        TamperEventKind::BrowserNotCovered
    } else {
        TamperEventKind::BrowsersCovered
    };
    Some((
        kind,
        BrowserReport {
            not_covered,
            resolved,
            extension,
            unknown_sites: pictures,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use BrowserProblem::{
        NotSupported, SettingsChanged, SettingsMissing, Unknown, UnverifiedPackage, VersionTooOld,
    };

    /// The report of a device whose policy hides no pictures.
    fn browser_report(
        reported: Option<&BTreeMap<String, BrowserProblem>>,
        extension_reported: Option<&ExtensionStates>,
        survey: &BrowserSurvey,
        extension: Option<ExtensionStates>,
    ) -> Option<(TamperEventKind, BrowserReport)> {
        let findings = |extension| ExtensionFindings {
            extension,
            pictures: None,
        };
        let said = findings(extension_reported.cloned());
        super::browser_report(reported, &said, survey, findings(extension))
    }

    #[test]
    fn a_browser_that_does_not_hide_pictures_is_reported_once_and_louder_than_one_that_does() {
        let survey = BrowserSurvey::from([("Brave", None)]);
        let covered = BTreeMap::new();
        let findings = |rule| ExtensionFindings {
            extension: Some(ExtensionStates::new()),
            pictures: Some(PictureStates::from([("Brave".to_owned(), rule)])),
        };
        let [unknown, followed, not_followed] = [
            PictureRule::Unknown,
            PictureRule::Followed,
            PictureRule::NotFollowed,
        ]
        .map(findings);
        let kind = |said: &ExtensionFindings, now: &ExtensionFindings| {
            super::browser_report(Some(&covered), said, &survey, now.clone()).map(|(kind, _)| kind)
        };
        let [good, bad] = [
            TamperEventKind::BrowsersCovered,
            TamperEventKind::BrowserNotCovered,
        ];
        assert_eq!(kind(&unknown, &followed), Some(good));
        assert_eq!(kind(&followed, &not_followed), Some(bad));
        assert_eq!(kind(&not_followed, &not_followed), None);
        assert_eq!(kind(&not_followed, &unknown), Some(good));
    }

    struct Device(tempfile::TempDir);

    impl Device {
        fn new() -> Self {
            Self(tempfile::tempdir().expect("tempdir"))
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.path().join(path.trim_start_matches('/'));
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, text).expect("write");
        }

        fn install(&self, program: &str) {
            self.write(&format!("usr/bin/{program}"), "");
            self.write_version(&format!("usr/lib/{program}"), &OLDEST_FIREFOX.to_string());
        }

        fn write_version(&self, dir: &str, version: &str) {
            let text = format!("[Build]\nBuildID=1\nMilestone={version}\n");
            self.write(&format!("{dir}/{VERSION_FILE}"), &text);
        }

        #[cfg(unix)]
        fn link(&self, target: &str, link: &str) {
            let link = self.0.path().join(link);
            fs::create_dir_all(link.parent().expect("parent")).expect("mkdir");
            std::os::unix::fs::symlink(target, link).expect("link");
        }

        fn cover_firefox(&self) {
            for browser in &FIREFOX_BROWSERS {
                self.write(browser.path, FIREFOX_POLICY_TEMPLATE);
            }
        }

        fn survey(&self) -> BrowserSurvey {
            survey_browsers(self.0.path())
        }

        fn problem(&self, name: &str) -> Option<BrowserProblem> {
            *self.survey().get(name).expect("installed")
        }
    }

    fn brave() -> (&'static str, Map<String, Value>) {
        let browser = CHROMIUM_BROWSERS.iter().find(|b| b.kind == "brave");
        let browser = browser.expect("brave");
        let policy = browser.policy(None).expect("policy");
        (browser.path, serde_json::from_str(&policy).expect("json"))
    }

    fn text(policy: &Map<String, Value>) -> String {
        serde_json::to_string(policy).expect("json")
    }

    #[test]
    fn only_known_browsers_are_found() {
        let device = Device::new();
        assert_eq!(device.survey(), BrowserSurvey::new());
        device.install("keepassxc");
        device.install("some-new-browser");
        assert_eq!(device.survey(), BrowserSurvey::new());
        device.install("falkon");
        assert_eq!(
            device.survey(),
            BrowserSurvey::from([("Falkon", Some(NotSupported))])
        );
    }

    #[test]
    fn the_extension_is_looked_for_in_every_browser_that_has_settings() {
        use crate::extension_watch::{ExtensionLook, ExtensionWatch};
        let mut watch = ExtensionWatch::default();
        let mut look = || {
            let known = KNOWN_BROWSERS.iter().map(|browser| browser.name);
            watch.update(&ExtensionLook::default(), known, &ExtensionStates::new())
        };
        look();
        let looked_for: Vec<String> = look().into_keys().collect();
        // Opera has settings that help, but do not cover it.
        let has_settings = |b: &&KnownBrowser| b.settings.is_some() || b.name == "Opera";
        let expected = KNOWN_BROWSERS.iter().filter(has_settings).map(|b| b.name);
        assert_eq!(looked_for, expected.collect::<Vec<_>>());
    }

    #[test]
    fn every_template_covers_the_browsers_that_read_it() {
        let device = Device::new();
        for browser in KNOWN_BROWSERS {
            device.install(browser.programs[0]);
            let expected = match browser.settings {
                Some(_) => SettingsMissing,
                None => NotSupported,
            };
            assert_eq!(device.problem(browser.name), Some(expected));
        }
        for browser in &CHROMIUM_BROWSERS {
            device.write(browser.path, &browser.policy(None).expect("policy"));
        }
        for browser in &FIREFOX_BROWSERS {
            device.write(browser.path, FIREFOX_POLICY_TEMPLATE);
        }
        for browser in KNOWN_BROWSERS {
            let expected = browser.settings.is_none().then_some(NotSupported);
            assert_eq!(device.problem(browser.name), expected, "{}", browser.name);
        }
        let used = |kind| KNOWN_BROWSERS.iter().any(|b| b.settings == Some(kind));
        // The template of Opera is installed because it helps, but does not cover it.
        let templates = CHROMIUM_BROWSERS.iter().filter(|b| b.kind != "opera");
        assert!(templates.into_iter().all(|b| used(b.kind)));
        assert!(FIREFOX_BROWSERS.iter().all(|b| used(b.kind)));
    }

    #[test]
    fn opera_is_not_called_covered_with_all_settings_in_place() {
        let device = Device::new();
        device.install("opera");
        let opera = CHROMIUM_BROWSERS.iter().find(|b| b.kind == "opera");
        let opera = opera.expect("opera");
        device.write(opera.path, &opera.policy(None).expect("policy"));
        assert_eq!(device.problem("Opera"), Some(NotSupported));
    }

    #[test]
    fn a_weaker_or_absent_chromium_setting_is_a_problem_in_any_file() {
        let device = Device::new();
        device.install("brave");
        let (path, policy) = brave();
        let other = path.replace("vigil.json", "other.json");

        let mut changed = policy.clone();
        changed.insert("DnsOverHttpsMode".to_owned(), "secure".into());
        device.write(path, &text(&changed));
        assert_eq!(device.problem("Brave"), Some(SettingsChanged));

        let mut shorter = policy.clone();
        shorter.remove("TorDisabled");
        device.write(path, &text(&shorter));
        assert_eq!(device.problem("Brave"), Some(SettingsMissing));
        device.write(&other, r#"{ "TorDisabled": true }"#);
        assert_eq!(device.problem("Brave"), None);

        device.write(path, &text(&policy));
        device.write(&other, r#"{ "TorDisabled": false }"#);
        assert_eq!(device.problem("Brave"), Some(SettingsChanged));
        device.write(&other, r#"{ "ProxySettings": { "ProxyMode": "system" } }"#);
        assert_eq!(device.problem("Brave"), Some(SettingsChanged));
        device.write(&other, r#"{ "HomepageLocation": "http://fine.test" }"#);
        assert_eq!(device.problem("Brave"), None);
        device.write(&other, "not json");
        assert_eq!(device.problem("Brave"), Some(Unknown));
    }

    #[test]
    fn a_stricter_setting_is_no_problem() {
        let device = Device::new();
        device.install("brave");
        let (path, mut policy) = brave();
        for (value, expected) in [(0, Some(SettingsChanged)), (1, None), (2, None)] {
            policy.insert("ForceYouTubeRestrict".to_owned(), value.into());
            device.write(path, &text(&policy));
            assert_eq!(device.problem("Brave"), expected, "{value}");
        }
    }

    #[test]
    fn firefox_settings_may_be_extended_but_not_weakened() {
        let device = Device::new();
        device.install("firefox-esr");
        let path = FIREFOX_BROWSERS[0].path;
        let mut policy: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
        let ours = serde_json::json!({ "installation_mode": "force_installed" });
        policy["policies"]["ExtensionSettings"][FIREFOX_EXTENSION_ID] = ours;
        device.write(path, &policy.to_string());
        assert_eq!(device.problem("Firefox"), None);
        for (entry, expected) in [
            (
                r#"{ "installation_mode": "allowed" }"#,
                Some(SettingsChanged),
            ),
            (r#"{ "blocked_permissions": [] }"#, Some(SettingsChanged)),
            (
                r#"{ "blocked_permissions": ["proxy"], "allowed_permissions": ["proxy"] }"#,
                Some(SettingsChanged),
            ),
            (r#"{ "blocked_permissions": ["proxy", "tabs"] }"#, None),
            (r#"{ "installation_mode": "blocked" }"#, None),
        ] {
            let mut other = policy.clone();
            let entry: Value = serde_json::from_str(entry).expect("json");
            other["policies"]["ExtensionSettings"]["other@example.test"] = entry.clone();
            device.write(path, &other.to_string());
            assert_eq!(device.problem("Firefox"), expected, "{entry}");
        }
        for setting in ["DNSOverHTTPS", "Proxy"] {
            let mut weaker = policy.clone();
            weaker["policies"][setting]["Locked"] = false.into();
            device.write(path, &weaker.to_string());
            assert_eq!(
                device.problem("Firefox"),
                Some(SettingsChanged),
                "{setting}"
            );
        }
        device.write(path, "{");
        assert_eq!(device.problem("Firefox"), Some(Unknown));
    }

    /// Without these settings the ally sees blocked lookups that the browser made by itself. No second report is needed.
    #[test]
    fn a_firefox_policy_without_the_settings_against_lookups_at_the_start_is_no_problem() {
        let device = Device::new();
        device.install("firefox-esr");
        let mut policy: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
        let policies = policy["policies"].as_object_mut().expect("object");
        assert!(policies.remove("Preferences").is_some());
        device.write(FIREFOX_BROWSERS[0].path, &policy.to_string());
        assert_eq!(device.problem("Firefox"), None);
    }

    /// How the packages of the distributions and of the makers start each browser, looked up in December 2026.
    #[cfg(unix)]
    #[test]
    fn the_version_is_found_in_the_usual_packages() {
        type Setup = fn(&Device) -> &'static str;
        let packages: [(&str, &str, Setup); 10] = [
            ("Firefox", "Debian", |device| {
                device.link("../lib/firefox-esr/firefox-esr", "usr/bin/firefox-esr");
                device.write("usr/bin/firefox", "#!/bin/sh\nexec firefox-esr \"$@\"\n");
                "usr/lib/firefox-esr"
            }),
            ("Firefox", "Mozilla's repository", |device| {
                device.link("../lib/firefox/firefox", "usr/bin/firefox");
                "usr/lib/firefox"
            }),
            ("Firefox", "Mozilla's archive", |device| {
                device.link("/opt/firefox/firefox", "usr/local/bin/firefox");
                "opt/firefox"
            }),
            ("Firefox", "Arch", |device| {
                let script = "#!/bin/sh\nexec /usr/lib/firefox/firefox \"$@\"\n";
                device.write("usr/bin/firefox", script);
                "usr/lib/firefox"
            }),
            ("Firefox", "Fedora", |device| {
                let script = "#!/usr/bin/bash\nMOZ_LIB_DIR=\"/usr/lib64\"\nexec $MOZ_LIB_DIR/firefox/firefox\n";
                device.write("usr/bin/firefox", script);
                "usr/lib64/firefox"
            }),
            ("Firefox", "openSUSE", |device| {
                device.link("../lib64/firefox/firefox.sh", "usr/bin/firefox");
                "usr/lib64/firefox"
            }),
            ("LibreWolf", "its repository", |device| {
                device.link("../share/librewolf/librewolf", "usr/bin/librewolf");
                "usr/share/librewolf"
            }),
            ("Zen", "AUR", |device| {
                let script = "#!/bin/bash\n\nexec /opt/zen-browser-bin/zen-bin \"$@\"\n";
                device.write("usr/bin/zen-browser", script);
                "opt/zen-browser-bin"
            }),
            ("Waterfox", "AUR", |device| {
                device.link("/opt/waterfox/waterfox", "usr/bin/waterfox");
                "opt/waterfox"
            }),
            ("Floorp", "AUR", |device| {
                let script = "#!/usr/bin/env sh\nexec /opt/floorp/floorp \"$@\"\n";
                device.write("usr/bin/floorp", script);
                "opt/floorp"
            }),
        ];
        for (name, package, setup) in packages {
            let device = Device::new();
            device.cover_firefox();
            let dir = setup(&device);
            assert_eq!(device.problem(name), Some(Unknown), "{package}");
            for (version, expected) in [
                (format!("{OLDEST_FIREFOX}.0.1"), None),
                (format!("{}.0a1", OLDEST_FIREFOX + 1), None),
                (format!("{}.9.0", OLDEST_FIREFOX - 1), Some(VersionTooOld)),
                ("new".to_owned(), Some(Unknown)),
            ] {
                device.write_version(dir, &version);
                assert_eq!(device.problem(name), expected, "{package} {version}");
            }
        }
    }

    #[test]
    fn an_old_version_counts_beside_a_new_or_unknown_one_and_after_the_settings() {
        let old = (OLDEST_FIREFOX - 1).to_string();
        let device = Device::new();
        device.install("firefox");
        device.install("firefox-esr");
        device.write_version("usr/lib/firefox-esr", &old);
        assert_eq!(device.problem("Firefox"), Some(SettingsMissing));
        device.write(FIREFOX_BROWSERS[0].path, r#"{ "policies": {} }"#);
        assert_eq!(device.problem("Firefox"), Some(SettingsChanged));
        device.cover_firefox();
        assert_eq!(device.problem("Firefox"), Some(VersionTooOld));

        // A launcher whose browser is somewhere else.
        let device = Device::new();
        device.cover_firefox();
        device.write(
            "usr/local/bin/firefox",
            "#!/bin/sh\nexec /srv/old/firefox\n",
        );
        device.write_version("srv/old", &old);
        assert_eq!(device.problem("Firefox"), Some(VersionTooOld));
        device.write("usr/bin/firefox-esr", "");
        assert_eq!(device.problem("Firefox"), Some(VersionTooOld));
        device.write_version("srv/old", &OLDEST_FIREFOX.to_string());
        assert_eq!(device.problem("Firefox"), Some(Unknown));
    }

    #[test]
    fn a_launcher_of_a_package_says_more_than_a_version_that_is_not_there() {
        let device = Device::new();
        device.cover_firefox();
        device.write("usr/bin/firefox", "#!/bin/sh\nexec /snap/bin/firefox\n");
        assert_eq!(device.problem("Firefox"), Some(Unknown));
        device.write("snap/bin/firefox", "");
        assert_eq!(device.problem("Firefox"), Some(UnverifiedPackage));
    }

    #[test]
    fn a_version_is_only_for_a_server_that_reads_it() {
        let nothing = BTreeMap::new();
        let before = BTreeMap::from([("Firefox".to_owned(), VersionTooOld)]);
        for (reported, server_reads, expected) in [
            (&nothing, Some(true), Some(VersionTooOld)),
            (&nothing, Some(false), Some(Unknown)),
            (&before, Some(false), Some(Unknown)),
            (&nothing, None, None),
            (&before, None, Some(VersionTooOld)),
        ] {
            let mut survey = BrowserSurvey::from([("Firefox", Some(VersionTooOld)), ("Zen", None)]);
            hold_back_versions(&mut survey, reported, server_reads);
            assert_eq!(survey["Firefox"], expected, "{server_reads:?}");
            assert_eq!(survey["Zen"], None);
        }
    }

    #[test]
    fn a_package_that_nobody_tried_is_not_called_covered() {
        let device = Device::new();
        let (path, policy) = brave();
        device.write(path, &text(&policy));
        for package in ["snap/bin/brave", "var/lib/flatpak/app/com.brave.Browser/x"] {
            device.write(package, "");
            assert_eq!(device.problem("Brave"), Some(UnverifiedPackage));
        }
        device.install("brave");
        assert_eq!(device.problem("Brave"), Some(UnverifiedPackage));
    }

    #[test]
    fn the_policy_of_a_flatpak_package_is_compared_but_does_not_make_it_covered() {
        for (package, name) in FLATPAK_BROWSERS.iter().zip(["Chromium", "Firefox"]) {
            // On other architectures the package stays unverified.
            let Some(path) = package.path() else {
                continue;
            };
            let device = Device::new();
            device.write(&format!("{FLATPAK_DIR}/{}/x", package.app), "");
            assert_eq!(device.problem(name), Some(SettingsMissing));

            let chromium = CHROMIUM_BROWSERS.iter().find(|b| b.kind == package.kind);
            let policy = chromium.map_or_else(
                || FIREFOX_POLICY_TEMPLATE.to_owned(),
                |b| b.policy(None).expect("policy"),
            );
            // The file in /etc is for the other packages.
            let firefox = FIREFOX_BROWSERS[0].path;
            device.write(chromium.map_or(firefox, |b| b.path), &policy);
            assert_eq!(device.problem(name), Some(SettingsMissing));

            device.write(path, &policy);
            assert_eq!(device.problem(name), Some(UnverifiedPackage));
            device.write(path, &policy.replace("false", "true"));
            assert_eq!(device.problem(name), Some(SettingsChanged));
            device.write(path, "{");
            assert_eq!(device.problem(name), Some(Unknown));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_read_is_unknown_and_not_healthy() {
        let device = Device::new();
        // A link to itself cannot be followed, whoever asks.
        std::os::unix::fs::symlink("usr", device.0.path().join("usr")).expect("link");
        let survey = device.survey();
        assert_eq!(survey.len(), KNOWN_BROWSERS.len());
        assert!(survey.values().all(|problem| *problem == Some(Unknown)));
    }

    #[test]
    fn a_report_is_made_first_and_then_only_when_something_changes() {
        use TamperEventKind::{BrowserNotCovered, BrowsersCovered};
        let covered = BrowserSurvey::from([("Firefox", None)]);
        let (kind, report) = browser_report(None, None, &covered, None).expect("first report");
        assert_eq!(
            (kind, &report),
            (BrowsersCovered, &BrowserReport::default())
        );
        assert_eq!(
            browser_report(Some(&report.not_covered), None, &covered, None),
            None
        );

        let two = BrowserSurvey::from([
            ("Firefox", None),
            ("Falkon", Some(NotSupported)),
            ("Opera", Some(SettingsMissing)),
        ]);
        let (kind, report) =
            browser_report(Some(&report.not_covered), None, &two, None).expect("report");
        assert_eq!(kind, BrowserNotCovered);
        assert_eq!(report.not_covered.len(), 2);
        assert!(report.resolved.is_empty());
        assert_eq!(
            browser_report(Some(&report.not_covered), None, &two, None),
            None
        );

        let fixed = BrowserSurvey::from([("Firefox", None), ("Opera", None)]);
        let (kind, report) =
            browser_report(Some(&report.not_covered), None, &fixed, None).expect("report");
        assert_eq!(kind, BrowsersCovered);
        assert!(report.not_covered.is_empty());
        assert_eq!(
            report.resolved,
            BTreeMap::from([
                ("Falkon".to_owned(), BrowserResolution::Removed),
                ("Opera".to_owned(), BrowserResolution::SettingsInPlace),
            ])
        );
    }

    #[test]
    fn a_browser_that_could_not_be_checked_is_not_said_to_be_removed() {
        let before = BTreeMap::from([
            ("Falkon".to_owned(), Unknown),
            ("Opera".to_owned(), Unknown),
        ]);
        let survey = BrowserSurvey::from([("Opera", None)]);
        let (kind, report) = browser_report(Some(&before), None, &survey, None).expect("report");
        assert_eq!(kind, TamperEventKind::BrowsersCovered);
        assert_eq!(
            report.resolved,
            BTreeMap::from([("Opera".to_owned(), BrowserResolution::SettingsInPlace)])
        );
    }

    #[test]
    fn only_a_second_failure_in_a_row_counts() {
        let reported = BTreeMap::from([("Opera".to_owned(), SettingsMissing)]);
        let failing = || BrowserSurvey::from([("Brave", Some(Unknown)), ("Opera", Some(Unknown))]);
        let mut failed = BTreeSet::new();
        for _ in 0..2 {
            let mut survey = failing();
            wait_for_second_failure(&mut survey, &reported, &mut failed);
            assert_eq!(survey["Brave"], None);
            assert_eq!(survey["Opera"], Some(SettingsMissing));

            let mut survey = failing();
            wait_for_second_failure(&mut survey, &reported, &mut failed);
            assert_eq!(survey, failing());

            wait_for_second_failure(&mut BrowserSurvey::new(), &reported, &mut failed);
        }
    }

    #[test]
    fn a_new_or_changed_problem_outweighs_one_that_is_fixed() {
        let before = BTreeMap::from([("Opera".to_owned(), SettingsMissing)]);
        for survey in [
            BrowserSurvey::from([("Opera", None), ("Falkon", Some(NotSupported))]),
            BrowserSurvey::from([("Opera", Some(SettingsChanged))]),
        ] {
            let (kind, _) = browser_report(Some(&before), None, &survey, None).expect("report");
            assert_eq!(kind, TamperEventKind::BrowserNotCovered);
        }
    }

    #[test]
    fn a_missing_extension_is_a_problem_until_it_connects_or_nobody_looks() {
        use ExtensionState::{Connected, Missing, NotSeen};
        let state = |state| ExtensionStates::from([("Brave".to_owned(), state)]);
        let report = |reported: Option<&BrowserReport>, extension: Option<ExtensionStates>| {
            let mut survey = BrowserSurvey::from([("Brave", None), ("Opera", Some(NotSupported))]);
            if let Some(extension) = &extension {
                add_missing_extensions(&mut survey, extension);
            }
            browser_report(
                reported.map(|r| &r.not_covered),
                reported.and_then(|r| r.extension.as_ref()),
                &survey,
                extension,
            )
        };
        let (_, before) = report(None, Some(state(NotSeen))).expect("first report");
        assert_eq!(before.extension, Some(state(NotSeen)));
        assert_eq!(report(Some(&before), Some(state(NotSeen))), None);

        let (kind, connected) = report(Some(&before), Some(state(Connected))).expect("report");
        assert_eq!(kind, TamperEventKind::BrowsersCovered, "good news only");

        let (kind, missing) = report(Some(&connected), Some(state(Missing))).expect("report");
        assert_eq!(kind, TamperEventKind::BrowserNotCovered);
        assert_eq!(
            missing.not_covered["Brave"],
            BrowserProblem::ExtensionMissing
        );

        // Opera has another problem, which stays.
        let opera = |state| Some(ExtensionStates::from([("Opera".to_owned(), state)]));
        let (_, before) = report(None, opera(Connected)).expect("report");
        let (kind, after) = report(Some(&before), opera(Missing)).expect("report");
        assert_eq!(kind, TamperEventKind::BrowserNotCovered);
        assert_eq!(after.not_covered, before.not_covered);

        for (extension, expected) in [
            (
                Some(state(Connected)),
                BrowserResolution::ExtensionConnected,
            ),
            (None, BrowserResolution::ExtensionNotChecked),
        ] {
            let (kind, report) = report(Some(&missing), extension).expect("report");
            assert_eq!(kind, TamperEventKind::BrowsersCovered);
            assert_eq!(
                report.resolved,
                BTreeMap::from([("Brave".to_owned(), expected)])
            );
        }
    }
}
