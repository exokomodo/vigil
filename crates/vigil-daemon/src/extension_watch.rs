//! Notices a browser that runs without the Vigil extension.
//!
//! Browsers start `vigil-browser-helper` for the extension, so a connection from it belongs to the browser process
//! above it. Only the names and parents of processes are read, and only the browsers in [`BROWSERS`] are looked for.
//! A connection is a sign and not proof.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vigil_core::{AppCategory, ExtensionState, PictureRule};

/// The browsers that the extension can be set up in, and the names of their processes. The names of the browsers
/// are those that `survey_browsers` uses. Two browsers can share a name. Such a process counts for both.
const BROWSERS: [(&str, &[&str]); 15] = [
    ("Brave", &["brave"]),
    ("Chrome", &["chrome"]),
    ("Chromium", &["chromium", "chromium-browse"]),
    ("Edge", &["msedge"]),
    ("Firefox", &["firefox", "firefox-bin", "firefox-esr"]),
    ("Floorp", &["floorp", "floorp-bin"]),
    ("Helium", &["helium"]),
    ("LibreWolf", &["librewolf", "librewolf-bin"]),
    ("Opera", &["opera"]),
    ("Thorium", &["thorium"]),
    // Its own archive has it as `chrome`. Packages can name it like Chromium.
    ("Ungoogled Chromium", &["chrome", "chromium"]),
    ("Vivaldi", &["vivaldi-bin"]),
    ("Waterfox", &["waterfox", "waterfox-bin"]),
    ("Whale", &["whale"]),
    ("Zen", &["zen", "zen-bin"]),
];

/// How many looks in a row a browser may run without the extension, which connects again once a minute. Looks are
/// 15 seconds apart, so this is five minutes. Looks are counted because a computer can sleep between two of them.
const LOOKS_WITHOUT_EXTENSION: u32 = 20;

/// How many looks in a row a connected extension may not say that it hides pictures, which it says as soon as it has the
/// policy.
const LOOKS_UNTIL_NOT_FOLLOWED: u32 = 4;

/// More processes above another one than there ever are.
const MAX_DEPTH: usize = 32;

/// What the last report says about the extension, by browser.
pub type ExtensionStates = BTreeMap<String, ExtensionState>;

/// Whether each browser hides pictures on unknown sites.
pub type PictureStates = BTreeMap<String, PictureRule>;

/// What a report says about the extension.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtensionFindings {
    /// Whether it is there. `None` if the daemon does not look for it.
    pub extension: Option<ExtensionStates>,
    /// Whether it hides pictures. `None` also if the policy hides none.
    pub pictures: Option<PictureStates>,
}

/// How long it counts that a browser said it is in front. The extension says so once a minute, and when it changes.
const FRONT_MAX_AGE: Duration = Duration::from_mins(3);

#[derive(Debug, Default)]
struct Connection {
    above: Vec<u32>,
    /// Whether one of them is a browser.
    is_browser: bool,
    /// When the extension said that the user looks at this browser, and what the page is for, until it says
    /// otherwise.
    front: Mutex<Option<(Instant, AppCategory)>>,
    /// Whether the extension said last that it hides pictures on unknown sites.
    hides_pictures: AtomicBool,
    /// Whether the extension said last that it reports what it recognises.
    reports_findings: AtomicBool,
}

/// The connections of `vigil-browser-helper` that are open.
#[derive(Debug, Clone, Default)]
pub struct BrowserLinks(Arc<Mutex<Vec<Arc<Connection>>>>);

/// An open connection. It counts until this is dropped.
#[derive(Debug)]
pub struct BrowserLink {
    links: BrowserLinks,
    connection: Arc<Connection>,
}

impl BrowserLinks {
    /// Count a connection of the process `pid`.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn open(&self, proc: &Path, pid: Option<u32>) -> BrowserLink {
        let above = pid.map_or_else(Vec::new, |pid| processes_above(proc, pid));
        let is_browser = above
            .iter()
            .any(|pid| process(proc, *pid).is_ok_and(|(name, _)| is_browser(&name)));
        let connection = Arc::new(Connection {
            above,
            is_browser,
            front: Mutex::default(),
            hides_pictures: AtomicBool::new(false),
            reports_findings: AtomicBool::new(false),
        });
        let mut links = self.0.lock().expect("browser links lock");
        links.push(Arc::clone(&connection));
        BrowserLink {
            links: self.clone(),
            connection,
        }
    }

    /// What the page is for that the user looks at, if a browser says at `now` that they look at it. If several do,
    /// the one that said so last counts.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn front(&self, now: Instant) -> Option<AppCategory> {
        let links = self.0.lock().expect("browser links lock");
        let browsers = links.iter().filter(|link| link.is_browser);
        browsers
            .filter_map(|link| *link.front.lock().expect("browser front lock"))
            .filter(|&(at, _)| now.saturating_duration_since(at) <= FRONT_MAX_AGE)
            .max_by_key(|&(at, _)| at)
            .map(|(_, category)| category)
    }

    /// The nearest of `browsers` above each connection that `counts`. One browser can have started another.
    fn nearest(
        &self,
        browsers: &BTreeSet<u32>,
        counts: impl Fn(&Connection) -> bool,
    ) -> BTreeSet<u32> {
        let links = self.0.lock().expect("browser links lock");
        let nearest = |connection: &Arc<Connection>| {
            let mut above = connection.above.iter().copied();
            above.find(|pid| browsers.contains(pid))
        };
        links
            .iter()
            .filter(|link| counts(link))
            .filter_map(nearest)
            .collect()
    }
}

impl BrowserLink {
    /// Note what the page is for that the user looks at in this browser, as the extension said at `now`, or that they
    /// do not look at it.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_front(&self, front: Option<AppCategory>, now: Instant) {
        *self.connection.front.lock().expect("browser front lock") =
            front.map(|category| (now, category));
    }

    /// Note whether the extension in this browser hides pictures on unknown sites.
    pub fn set_hides_pictures(&self, hides: bool) {
        self.connection
            .hides_pictures
            .store(hides, Ordering::Relaxed);
    }

    /// Note whether the extension in this browser reports what it recognises.
    pub fn set_reports_findings(&self, reports: bool) {
        self.connection
            .reports_findings
            .store(reports, Ordering::Relaxed);
    }
}

impl Drop for BrowserLink {
    fn drop(&mut self) {
        if let Ok(mut links) = self.links.0.lock() {
            links.retain(|connection| !Arc::ptr_eq(connection, &self.connection));
        }
    }
}

/// The browsers that run now, and those of their processes that have a connection.
#[derive(Debug, Clone, Default)]
pub struct ExtensionLook {
    /// The first process of each running browser, by name. `None` if the processes cannot be seen.
    running: Option<BTreeMap<&'static str, BTreeSet<u32>>>,
    linked: BTreeSet<u32>,
    /// Those with a connection that does not say that it hides pictures. A browser has one for each profile.
    shows_pictures: BTreeSet<u32>,
    /// The same for one that does not say that it reports what it recognises.
    keeps_findings: BTreeSet<u32>,
}

impl ExtensionLook {
    /// Look at the processes in `proc`, which is `/proc` except in tests. This reads files and blocks.
    #[must_use]
    pub fn take(proc: &Path, links: &BrowserLinks) -> Self {
        let running = running_browsers(proc)
            .inspect_err(|err| tracing::debug!(error = %err, "could not look for running browsers"))
            .ok();
        let first = running.iter().flat_map(BTreeMap::values).flatten();
        let first = first.copied().collect();
        Self {
            linked: links.nearest(&first, |_| true),
            shows_pictures: links
                .nearest(&first, |link| !link.hides_pictures.load(Ordering::Relaxed)),
            keeps_findings: links.nearest(&first, |link| {
                !link.reports_findings.load(Ordering::Relaxed)
            }),
            running,
        }
    }

    /// Whether a browser runs without the extension, or nobody can tell.
    #[must_use]
    pub fn lacks_extension(&self) -> bool {
        self.running.as_ref().is_none_or(|running| {
            let mut first = running.values().flatten();
            first.any(|pid| !self.linked.contains(pid))
        })
    }

    /// The first process of each running browser that does not report what it recognises, also because it has no
    /// extension. `None` if the processes cannot be seen.
    #[must_use]
    pub(crate) fn without_findings(&self) -> Option<BTreeSet<u32>> {
        let first = self.running.as_ref()?.values().flatten();
        let reports = |pid: &u32| self.linked.contains(pid) && !self.keeps_findings.contains(pid);
        Some(first.copied().filter(|pid| !reports(pid)).collect())
    }
}

/// Remembers how long each running browser has been without the extension.
#[derive(Debug, Default)]
pub struct ExtensionWatch {
    looks_without: BTreeMap<u32, u32>,
    /// The same for a connected extension that does not say that it hides pictures.
    looks_shown: BTreeMap<u32, u32>,
    failed_before: bool,
}

impl ExtensionWatch {
    /// The state of the extension in each of `installed` that it can be set up in. `before` is what the last call
    /// returned, also before a restart. A browser that does not run keeps its state.
    pub fn update(
        &mut self,
        look: &ExtensionLook,
        installed: impl IntoIterator<Item = &'static str>,
        before: &ExtensionStates,
    ) -> ExtensionStates {
        // One failure is no reason to forget what is known.
        let failed_again = look.running.is_none() && self.failed_before;
        self.failed_before = look.running.is_none();
        if look.running.is_none() && !failed_again {
            return before.clone();
        }
        let running = look.running.as_ref();
        let first = running.into_iter().flat_map(BTreeMap::values).flatten();
        let alone = first.copied().filter(|pid| !look.linked.contains(pid));
        self.looks_without = one_more(&self.looks_without, alone);
        installed
            .into_iter()
            .filter(|name| BROWSERS.iter().any(|(known, _)| known == name))
            .map(|name| {
                let state = running.map_or(ExtensionState::Unknown, |running| {
                    self.judge(running.get(name), before.get(name).copied())
                });
                (name.to_owned(), state)
            })
            .collect()
    }

    /// Whether each browser in `states` hides pictures on unknown sites, under a policy that says so. `states` is what
    /// [`Self::update`] made of the same `look`, and `before` what the last call returned. A browser that does not run
    /// keeps its state, and one without the extension follows nothing that anybody could see.
    pub fn update_pictures(
        &mut self,
        look: &ExtensionLook,
        states: &ExtensionStates,
        before: &PictureStates,
    ) -> PictureStates {
        let Some(running) = &look.running else {
            // `states` says whether that is still an accident.
            let rule = |(name, state): (&String, &ExtensionState)| {
                let known = before.get(name).copied();
                let known = known.filter(|_| *state != ExtensionState::Unknown);
                (name.clone(), known.unwrap_or(PictureRule::Unknown))
            };
            return states.iter().map(rule).collect();
        };
        self.looks_shown = one_more(&self.looks_shown, look.shows_pictures.iter().copied());
        let rule = |(name, state): (&String, &ExtensionState)| {
            let known = before.get(name).copied().unwrap_or(PictureRule::Unknown);
            if *state != ExtensionState::Connected {
                return (name.clone(), PictureRule::Unknown);
            }
            let Some(processes) = running.get(name.as_str()) else {
                return (name.clone(), known);
            };
            let looks = processes.iter().filter_map(|pid| self.looks_shown.get(pid));
            let rule = match looks.max() {
                Some(looks) if *looks >= LOOKS_UNTIL_NOT_FOLLOWED => PictureRule::NotFollowed,
                None if processes.is_subset(&look.linked) => PictureRule::Followed,
                _ => known,
            };
            (name.clone(), rule)
        };
        states.iter().map(rule).collect()
    }

    fn judge(
        &self,
        processes: Option<&BTreeSet<u32>>,
        before: Option<ExtensionState>,
    ) -> ExtensionState {
        let before = before
            .filter(|state| *state != ExtensionState::Unknown)
            .unwrap_or(ExtensionState::NotSeen);
        let Some(processes) = processes else {
            return before;
        };
        let looks = processes
            .iter()
            .filter_map(|pid| self.looks_without.get(pid));
        match looks.max() {
            None => ExtensionState::Connected,
            Some(looks) if *looks > LOOKS_WITHOUT_EXTENSION => ExtensionState::Missing,
            Some(_) => before,
        }
    }
}

/// `counts` for each of `processes` with one more look. The others are forgotten.
pub(crate) fn one_more(
    counts: &BTreeMap<u32, u32>,
    processes: impl Iterator<Item = u32>,
) -> BTreeMap<u32, u32> {
    let looks = |pid| counts.get(&pid).map_or(1, |looks| looks.saturating_add(1));
    processes.map(|pid| (pid, looks(pid))).collect()
}

/// The name of a process and the process that started it.
fn process(proc: &Path, pid: u32) -> io::Result<(String, u32)> {
    let stat = fs::read_to_string(proc.join(pid.to_string()).join("stat"))?;
    // `1234 (name) S 1 …`. The name can hold anything, also parentheses and spaces.
    let parsed = stat.split_once('(').and_then(|(_, rest)| {
        let (name, rest) = rest.rsplit_once(')')?;
        let parent = rest.split_whitespace().nth(1)?.parse().ok()?;
        Some((name.to_owned(), parent))
    });
    parsed.ok_or_else(|| io::Error::other("the state of a process has another form"))
}

/// Whether the processes of a browser have this `name`.
fn is_browser(name: &str) -> bool {
    BROWSERS.iter().any(|(_, names)| names.contains(&name))
}

/// The processes above `pid`, nearest first.
fn processes_above(proc: &Path, pid: u32) -> Vec<u32> {
    let parent = |pid: &u32| Some(process(proc, *pid).ok()?.1).filter(|parent| *parent > 1);
    std::iter::successors(parent(&pid), parent)
        .take(MAX_DEPTH)
        .collect()
}

/// The first process of each browser that runs. The others of a browser are below it and have the same name, or one
/// that is not looked for.
fn running_browsers(proc: &Path) -> io::Result<BTreeMap<&'static str, BTreeSet<u32>>> {
    // Some systems show each account only its own processes. The first one is then missing.
    process(proc, 1)?;
    let mut found: BTreeMap<u32, String> = BTreeMap::new();
    for entry in fs::read_dir(proc)? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        // It may have ended meanwhile.
        let Ok((name, _)) = process(proc, pid) else {
            continue;
        };
        if is_browser(&name) {
            found.insert(pid, name);
        }
    }
    let mut first: BTreeMap<&'static str, BTreeSet<u32>> = BTreeMap::new();
    for (pid, name) in &found {
        let above = processes_above(proc, *pid);
        let names_above: Vec<&str> = above
            .iter()
            .filter_map(|above| found.get(above).map(String::as_str))
            .collect();
        for (browser, names) in &BROWSERS {
            let is_its_own = |name: &&str| names.contains(name);
            if is_its_own(&name.as_str()) && !names_above.iter().any(is_its_own) {
                first.entry(browser).or_default().insert(*pid);
            }
        }
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExtensionState::{Connected, Missing, NotSeen, Unknown};

    const PATIENCE: usize = LOOKS_WITHOUT_EXTENSION as usize;

    struct Proc(tempfile::TempDir);

    impl Proc {
        fn new() -> Self {
            let proc = Self(tempfile::tempdir().expect("tempdir"));
            proc.start(1, "systemd", 0);
            proc
        }

        fn start(&self, pid: u32, name: &str, parent: u32) {
            let dir = self.0.path().join(pid.to_string());
            fs::create_dir_all(&dir).expect("mkdir");
            fs::write(dir.join("stat"), format!("{pid} ({name}) S {parent} 1 1 0")).expect("write");
        }

        fn stop(&self, pid: u32) {
            fs::remove_dir_all(self.0.path().join(pid.to_string())).expect("remove");
        }

        fn running(&self) -> BTreeMap<&'static str, BTreeSet<u32>> {
            running_browsers(self.0.path()).expect("look")
        }
    }

    /// A device with Chromium and Falkon, and what was last found there.
    struct Device {
        proc: Proc,
        links: BrowserLinks,
        watch: ExtensionWatch,
        states: ExtensionStates,
    }

    impl Device {
        fn new() -> Self {
            Self {
                proc: Proc::new(),
                links: BrowserLinks::default(),
                watch: ExtensionWatch::default(),
                states: ExtensionStates::new(),
            }
        }

        fn look(&mut self, times: usize) -> ExtensionState {
            for _ in 0..times {
                let look = ExtensionLook::take(self.proc.0.path(), &self.links);
                self.states = self
                    .watch
                    .update(&look, ["Chromium", "Falkon"], &self.states);
            }
            assert_eq!(self.states.len(), 1, "only where the extension can be");
            self.states["Chromium"]
        }

        fn connect(&self, helper: u32) -> BrowserLink {
            self.links.open(self.proc.0.path(), Some(helper))
        }
    }

    #[test]
    fn only_the_first_process_of_a_browser_counts() {
        let proc = Proc::new();
        proc.start(10, "bash", 1);
        proc.start(11, "chromium", 10);
        // Between two of its processes there can be one with another name.
        proc.start(12, "chrome-sandbox", 11);
        proc.start(13, "chromium", 12);
        proc.start(20, "chromium", 1);
        proc.start(30, "a) R (firefox", 1);
        proc.start(31, "firefox-bin", 11);
        let expected = BTreeMap::from([
            ("Chromium", BTreeSet::from([11, 20])),
            ("Firefox", BTreeSet::from([31])),
            ("Ungoogled Chromium", BTreeSet::from([11, 20])),
        ]);
        assert_eq!(proc.running(), expected);
    }

    #[test]
    fn a_process_that_can_be_two_browsers_counts_for_both() {
        let proc = Proc::new();
        proc.start(11, "chrome", 1);
        proc.start(12, "chrome", 11);
        let links = BrowserLinks::default();
        let mut watch = ExtensionWatch::default();
        let mut look = |links: &BrowserLinks| {
            let look = ExtensionLook::take(proc.0.path(), links);
            let mut states = ExtensionStates::new();
            for _ in 0..=PATIENCE {
                states = watch.update(&look, ["Chrome", "Ungoogled Chromium"], &states);
            }
            states.into_values().collect::<Vec<_>>()
        };
        assert_eq!(look(&links), [Missing, Missing]);
        proc.start(13, "vigil-browser-h", 11);
        let _link = links.open(proc.0.path(), Some(13));
        assert_eq!(look(&links), [Connected, Connected]);
    }

    #[test]
    fn every_name_is_one_that_the_system_can_show() {
        for (browser, names) in &BROWSERS {
            // Linux keeps 15 characters of the name of a process.
            assert!(names.iter().all(|name| name.len() <= 15), "{browser}");
        }
    }

    #[test]
    fn processes_that_are_their_own_parents_do_not_hang_it() {
        let proc = Proc::new();
        proc.start(10, "one", 11);
        proc.start(11, "two", 10);
        assert_eq!(processes_above(proc.0.path(), 10).len(), MAX_DEPTH);
    }

    #[test]
    fn a_browser_without_the_extension_is_missing_it_after_five_minutes() {
        let mut device = Device::new();
        assert_eq!(device.look(1), NotSeen);
        device.proc.start(11, "chromium", 1);
        assert_eq!(device.look(PATIENCE), NotSeen, "it may still connect");
        assert_eq!(device.look(1), Missing);

        device.proc.stop(11);
        assert_eq!(device.look(2 * PATIENCE), Missing, "it was only closed");

        device.proc.start(21, "chromium", 1);
        device.proc.start(22, "vigil-browser-h", 21);
        assert_eq!(device.look(1), Missing);
        let link = device.connect(22);
        assert_eq!(device.look(1), Connected);
        // A second one of the same browser has no extension.
        device.proc.start(31, "chromium", 1);
        assert_eq!(device.look(PATIENCE), Connected);
        assert_eq!(device.look(1), Missing);
        device.proc.stop(31);
        assert_eq!(device.look(1), Connected);

        drop(link);
        assert_eq!(device.look(PATIENCE), Connected);
        assert_eq!(device.look(1), Missing, "it was taken out");
    }

    #[test]
    fn a_browser_is_in_front_until_it_says_otherwise_or_nothing() {
        let device = Device::new();
        device.proc.start(11, "chromium", 1);
        device.proc.start(12, "vigil-browser-h", 11);
        device.proc.start(21, "firefox-bin", 1);
        device.proc.start(22, "vigil-browser-h", 21);
        device.proc.start(31, "bash", 1);
        device.proc.start(32, "vigil-browser-h", 31);
        let [chromium, firefox, shell] = [12, 22, 32].map(|helper| device.connect(helper));
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let front = |secs| device.links.front(at(secs));
        let [video, games] = [AppCategory::Video, AppCategory::Games].map(Some);
        assert_eq!(front(0), None);
        shell.set_front(video, at(0));
        assert_eq!(front(0), None, "no browser made this connection");
        chromium.set_front(video, at(10));
        firefox.set_front(games, at(0));
        assert_eq!(front(10), video, "the last word counts");
        firefox.set_front(games, at(11));
        assert_eq!(front(11), games);
        chromium.set_front(None, at(20));
        assert_eq!(front(191), games);
        assert_eq!(front(192), None, "it has not said so for too long");
        firefox.set_front(games, at(200));
        assert_eq!(front(200), games);
        drop(firefox);
        assert_eq!(front(200), None);
    }

    #[test]
    fn a_browser_follows_the_rule_about_pictures_only_if_every_connection_says_so() {
        use PictureRule::{Followed, NotFollowed};
        let mut device = Device::new();
        let mut pictures = PictureStates::new();
        let mut look = |device: &mut Device, times: usize| {
            for _ in 0..times {
                let look = ExtensionLook::take(device.proc.0.path(), &device.links);
                device.look(1);
                pictures = device
                    .watch
                    .update_pictures(&look, &device.states, &pictures);
            }
            pictures["Chromium"]
        };
        let patience = LOOKS_UNTIL_NOT_FOLLOWED as usize;
        assert_eq!(look(&mut device, 1), PictureRule::Unknown);
        device.proc.start(11, "chromium", 1);
        device.proc.start(12, "vigil-browser-h", 11);
        device.proc.start(13, "vigil-browser-h", 11);
        let one = device.connect(12);
        assert_eq!(look(&mut device, patience - 1), PictureRule::Unknown);
        assert_eq!(look(&mut device, 1), NotFollowed);
        one.set_hides_pictures(true);
        assert_eq!(look(&mut device, 1), Followed);

        // Another profile has an older extension.
        let other = device.connect(13);
        assert_eq!(
            look(&mut device, patience - 1),
            Followed,
            "it may still say so"
        );
        assert_eq!(look(&mut device, 1), NotFollowed);
        drop(other);
        assert_eq!(look(&mut device, 1), Followed);

        device.proc.stop(11);
        assert_eq!(look(&mut device, 9), Followed, "it was only closed");
        device.proc.start(11, "chromium", 1);
        drop(one);
        assert_eq!(look(&mut device, PATIENCE), Followed);
        assert_eq!(
            look(&mut device, 1),
            PictureRule::Unknown,
            "it was taken out"
        );

        let again = device.connect(12);
        again.set_hides_pictures(true);
        assert_eq!(look(&mut device, 1), Followed);
        device.proc.stop(1);
        assert_eq!(look(&mut device, 1), Followed, "once can be an accident");
        assert_eq!(look(&mut device, 1), PictureRule::Unknown);
    }

    #[test]
    fn content_analysis_runs_only_if_every_open_browser_reports_what_it_finds() {
        use crate::browser_findings::AnalysisWatch;
        use vigil_core::ContentAnalysisState::{Failed, Running};
        let device = Device::new();
        let mut analysis = AnalysisWatch::default();
        let mut look = |times: usize| {
            for _ in 0..times {
                let look = ExtensionLook::take(device.proc.0.path(), &device.links);
                analysis.update(true, Some(&look));
            }
            analysis.state(true)
        };
        assert_eq!(look(1), Some(Running), "there is nothing to look at");
        device.proc.start(11, "chromium", 1);
        device.proc.start(12, "vigil-browser-h", 11);
        device.proc.start(13, "vigil-browser-h", 11);
        assert_eq!(look(7), Some(Running), "it may still connect");
        assert_eq!(look(1), Some(Failed), "it has no extension");
        let one = device.connect(12);
        assert_eq!(look(1), Some(Failed), "it does not say so");
        one.set_reports_findings(true);
        assert_eq!(look(1), Some(Running));

        // Another profile has an older extension.
        let other = device.connect(13);
        assert_eq!(look(8), Some(Failed));
        other.set_reports_findings(true);
        assert_eq!(look(1), Some(Running));
        other.set_reports_findings(false);
        assert_eq!(look(8), Some(Failed));
        drop(other);
        assert_eq!(look(1), Some(Running));

        device.proc.start(21, "firefox", 1);
        assert_eq!(look(8), Some(Failed), "another browser");
        device.proc.stop(21);
        assert_eq!(look(1), Some(Running));
    }

    #[test]
    fn a_connection_that_no_browser_made_does_not_count() {
        let mut device = Device::new();
        device.proc.start(11, "chromium", 1);
        device.proc.start(21, "bash", 1);
        device.proc.start(22, "vigil-browser-h", 21);
        let _shell = device.connect(22);
        let _nobody = device.links.open(device.proc.0.path(), None);
        assert_eq!(device.look(PATIENCE + 1), Missing);
    }

    #[test]
    fn strict_rules_close_no_browser_that_can_have_the_extension() {
        let kind = vigil_core::StarterProfileKind::Strict;
        let strict = vigil_core::build_starter_policy(kind, "pol", "usr", None, 1, 1).apps;
        for name in BROWSERS.iter().flat_map(|(_, names)| *names) {
            assert!(!vigil_core::closes_denied_app(&strict, name), "{name}");
        }
    }

    #[test]
    fn processes_that_cannot_be_seen_make_it_unknown() {
        let mut device = Device::new();
        device.proc.start(11, "chromium", 1);
        device.proc.start(12, "vigil-browser-h", 11);
        let _link = device.connect(12);
        assert_eq!(device.look(1), Connected);
        device.proc.stop(1);
        assert_eq!(device.look(1), Connected, "once can be an accident");
        assert_eq!(device.look(1), Unknown);
        device.proc.stop(11);
        device.proc.start(1, "systemd", 0);
        assert_eq!(device.look(1), NotSeen);
    }

    #[test]
    fn a_connection_counts_for_the_nearest_browser_only() {
        let mut device = Device::new();
        device.proc.start(11, "chromium", 1);
        device.proc.start(21, "firefox", 11);
        device.proc.start(22, "vigil-browser-h", 21);
        let _link = device.connect(22);
        assert_eq!(device.look(PATIENCE + 1), Missing);
        let look = ExtensionLook::take(device.proc.0.path(), &device.links);
        assert_eq!(look.linked, BTreeSet::from([21]));
    }
}
