//! Samples of which app has the input focus, and whether anyone is using the device.
//!
//! Only the process of the focused window is read, with the Flatpak app that it belongs to, and never the title or
//! contents of the window. On Linux this works
//! for an X11 session at `seat0` whose X server lets the daemon's user connect, for example after
//! `xhost +si:localuser:_vigil`, and for a Wayland session that reports what is in front ([`SessionReports`]).
//! On a Mac, [`crate::mac_front`] does this. Anything else counts as unknown.
//! Whether an X11 session is idle is checked against the last input that the X server saw.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
#[cfg(not(target_os = "macos"))]
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use vigil_core::{AppId, UNNAMED_APP_ID, app_id_text, is_account_of_a_person};

#[cfg(target_os = "linux")]
use crate::flatpak::app_that_sees_itself_as;
use crate::held_process::{FrontProcess, may_have_started};

/// How often the foreground is sampled.
pub const USAGE_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// How often a Wayland session says what is in front.
pub const SESSION_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// How long that counts, a few reports so that a late one makes no hole.
const SESSION_REPORT_MAX_AGE: Duration = Duration::from_secs(20);

/// Far above what anybody has open.
const MAX_SESSIONS_PER_ACCOUNT: usize = 8;

/// A session counts as idle or locked only if there was no input for this long.
const MIN_IDLE: Duration = Duration::from_mins(1);

/// What one sample found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundSample {
    /// The app with the input focus, if any has it, by the name of its process.
    pub app: Option<AppId>,
    /// The ID of the Flatpak app that this process belongs to, if it belongs to one.
    pub package: Option<AppId>,
    /// The class that the focused window gives itself.
    pub window_class: Option<AppId>,
    /// Whether the session is idle or locked and gets no input, or nobody is signed in at the seat.
    pub idle: bool,
    /// Minutes that local time is ahead of UTC.
    pub utc_offset_min: i32,
}

/// What has the input focus in a Wayland session, as the session says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionFront {
    /// A window of the process `pid`, and the class that it gives itself.
    Window {
        /// The process.
        pid: u32,
        /// The class.
        class: Option<String>,
    },
    /// No window.
    Nothing,
    /// Nobody has used the session for a while.
    Idle,
    /// The session cannot tell.
    Unknown,
}

/// What a Wayland session says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReport {
    /// The ID that `loginctl` has for the session.
    pub session: String,
    /// What is in front.
    pub front: SessionFront,
}

/// What the daemon answers to a report whose window is to be asked to close. To the others it answers nothing.
pub const CLOSE_WINDOW: &str = "close";

/// Where the window in front is, so that it can be asked to close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontWindow {
    /// On an X server.
    X11 {
        /// The account whose session it is.
        account: u32,
        /// The address of the server.
        display: String,
        /// The number of the window.
        window: u32,
    },
    /// In a Wayland session.
    Session {
        /// The account that the session belongs to.
        account: u32,
        /// The ID that `loginctl` has for it.
        session: String,
        /// The class that the window gives itself.
        class: Option<String>,
    },
}

impl FrontWindow {
    /// The account whose session the window is in.
    #[must_use]
    pub const fn account(&self) -> u32 {
        match self {
            Self::X11 { account, .. } | Self::Session { account, .. } => *account,
        }
    }
}

/// The account that sent a report, and the ID of its session.
type SessionKey = (u32, String);

/// A report as it arrived.
#[derive(Debug, Clone)]
struct Arrived {
    front: SessionFront,
    /// The process of the window. It was held at once, so that a later one with its number is never taken for it.
    /// `None` if it had ended already.
    process: Option<FrontProcess>,
    at: Instant,
}

/// A window that is to be asked to close.
#[derive(Debug)]
struct Ask {
    pid: u32,
    /// Held, so that the number stands for no later process.
    process: FrontProcess,
    class: Option<String>,
    until: Instant,
}

#[derive(Debug, Default)]
struct Sessions {
    reports: HashMap<SessionKey, Arrived>,
    asks: HashMap<SessionKey, Ask>,
}

/// The latest report of each session, and what to answer to the next one.
#[derive(Debug, Clone, Default)]
pub struct SessionReports(Arc<Mutex<Sessions>>);

impl SessionReports {
    /// Keep `report`, which the process `reader` of `account` sent at `now`. Returns whether the session shall ask the
    /// window in it to close.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn note(
        &self,
        account: u32,
        reader: Option<u32>,
        report: SessionReport,
        now: Instant,
    ) -> bool {
        let process = match &report.front {
            SessionFront::Window { pid, class } => FrontProcess::open(*pid).map(|mut process| {
                process.is_above_reader =
                    reader.is_none_or(|reader| may_have_started(*pid, reader));
                process.window = Some(FrontWindow::Session {
                    account,
                    session: report.session.clone(),
                    class: class.clone(),
                });
                process
            }),
            SessionFront::Nothing | SessionFront::Idle | SessionFront::Unknown => None,
        };
        let mut sessions = self.0.lock().expect("session reports lock");
        let Sessions { reports, asks } = &mut *sessions;
        reports.retain(|_, r| now.saturating_duration_since(r.at) <= SESSION_REPORT_MAX_AGE);
        let known = reports.keys().filter(|(of, _)| *of == account).count();
        let key = (account, report.session);
        asks.retain(|_, ask| now < ask.until && !ask.process.has_ended());
        let is_asked = asks.get(&key).is_some_and(|ask| match &report.front {
            SessionFront::Window { pid, class } => *pid == ask.pid && *class == ask.class,
            _ => false,
        });
        if is_asked {
            // Once only. A second time could close the question about unsaved work.
            asks.remove(&key);
        }
        if known < MAX_SESSIONS_PER_ACCOUNT || reports.contains_key(&key) {
            let arrived = Arrived {
                front: report.front,
                process,
                at: now,
            };
            reports.insert(key, arrived);
        }
        is_asked
    }

    /// Ask the window of `process`, which has the number `pid`, to close, as if the user had closed it. On X11 that
    /// happens at once, and in a Wayland session with its next report until `until`. Returns whether anybody could be
    /// asked. This blocks.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn ask_to_close(&self, process: &FrontProcess, pid: u32, until: Instant) -> bool {
        match &process.window {
            Some(FrontWindow::X11 {
                display, window, ..
            }) => ask_x11_to_close(display, *window, pid).is_some(),
            Some(FrontWindow::Session {
                account,
                session,
                class,
            }) => {
                let ask = Ask {
                    pid,
                    process: process.clone(),
                    class: class.clone(),
                    until,
                };
                let mut sessions = self.0.lock().expect("session reports lock");
                sessions.asks.insert((*account, session.clone()), ask);
                true
            }
            None => false,
        }
    }

    /// What `session` of `account` last said, unless that was too long before `now`.
    #[must_use]
    pub fn latest(&self, account: u32, session: &str, now: Instant) -> Option<SessionFront> {
        Some(self.arrived(account, session, now)?.front)
    }

    fn arrived(&self, account: u32, session: &str, now: Instant) -> Option<Arrived> {
        let sessions = self.0.lock().expect("session reports lock");
        let report = sessions.reports.get(&(account, session.to_owned()))?;
        let recent = now.saturating_duration_since(report.at) <= SESSION_REPORT_MAX_AGE;
        recent.then(|| report.clone())
    }
}

/// Sample the foreground now, in a Wayland session from `reports`. Returns `None` when it cannot be known. This runs
/// commands and blocks.
///
/// With it comes the process of the window, held since it was found. On X11 it is there only if the X server said
/// whose the window is, because a window can name any process as its own.
#[must_use]
pub fn sample_foreground(
    reports: &SessionReports,
) -> Option<(ForegroundSample, Option<FrontProcess>)> {
    let utc_offset_min = local_utc_offset()?;
    let nobody = |idle| ForegroundSample {
        app: None,
        package: None,
        window_class: None,
        idle,
        utc_offset_min,
    };
    let session = run(
        "loginctl",
        &["show-seat", "seat0", "-p", "ActiveSession", "--value"],
    )?;
    let session = session.trim();
    if session.is_empty() {
        return Some((nobody(true), None));
    }
    let properties = parse_properties(&run(
        "loginctl",
        &[
            "show-session",
            session,
            "-p",
            "Type",
            "-p",
            "Class",
            "-p",
            "User",
            "-p",
            "Display",
            "-p",
            "Active",
            "-p",
            "IdleHint",
            "-p",
            "LockedHint",
        ],
    )?);
    let property = |key: &str| properties.get(key).map(String::as_str);
    if property("Active") == Some("no") {
        return Some((nobody(true), None));
    }
    let account = property("User")?.parse().ok()?;
    if is_sign_in_screen(property("Class"), account) {
        return Some((nobody(true), None));
    }
    match property("Type") {
        Some("x11") => {}
        Some("wayland") => {
            let report = reports.arrived(account, session, Instant::now())?;
            let sample = sample_of_session(account, &report, utc_offset_min)?;
            return Some((sample, report.process));
        }
        _ => return None,
    }
    let display = property("Display")?;
    let said_idle = property("IdleHint") == Some("yes") || property("LockedHint") == Some("yes");
    if said_idle && no_input_for_a_while(time_since_input(display))? {
        return Some((nobody(true), None));
    }
    let xprop = |args: &[&str]| {
        let mut full = vec!["-display", display];
        full.extend_from_slice(args);
        run("xprop", &full)
    };
    let window = parse_active_window(&xprop(&["-root", "_NET_ACTIVE_WINDOW"])?)?;
    if window == "0x0" {
        return Some((nobody(false), None));
    }
    let about = xprop(&["-id", &window, "_NET_WM_PID", "WM_CLASS"])?;
    let owner = window_owner(display, &window);
    let said = || about.lines().find_map(parse_window_pid);
    let window_class = about.lines().find_map(parse_window_class);
    let pid = owner.or_else(said)?;
    let is_of_account = |process: &FrontProcess| owner.is_some() || process.account == account;
    let Some(mut process) = FrontProcess::open(pid).filter(is_of_account) else {
        if owner.is_some() {
            return None;
        }
        let sample = sample_by_inner_pid(pid, account, window_class, utc_offset_min)?;
        return Some((sample, None));
    };
    let sample = ForegroundSample {
        app: Some(app_of_process_name(&process.name)),
        package: process.package.clone(),
        window_class,
        idle: false,
        utc_offset_min,
    };
    process.window = window_number(&window).map(|window| FrontWindow::X11 {
        account,
        display: display.to_owned(),
        window,
    });
    Some((sample, owner.map(|_| process)))
}

/// The sample for a window that says it belongs to `pid`, if that is no process of `account`. In a Flatpak app it can be
/// right, by the numbers that the app sees. That does not tell for sure which process it is, so nothing holds one.
fn sample_by_inner_pid(
    pid: u32,
    account: u32,
    window_class: Option<AppId>,
    utc_offset_min: i32,
) -> Option<ForegroundSample> {
    let class = window_class.as_ref();
    let (process, package) = app_that_sees_itself_as(Path::new("/proc"), pid, account, class)?;
    Some(ForegroundSample {
        app: Some(app_of_process_name(&process)),
        package: Some(package),
        window_class,
        idle: false,
        utc_offset_min,
    })
}

/// Whether a session shows the sign-in screen, where nobody is signed in. Only root can start a session of an account
/// that is not one of a person.
fn is_sign_in_screen(class: Option<&str>, account: u32) -> bool {
    class == Some("greeter") && !is_account_of_a_person(account)
}

/// What `report`, from a session of `account`, says about the foreground. `None` if the session cannot tell, or its
/// process is not one of `account`, or has ended.
fn sample_of_session(
    account: u32,
    report: &Arrived,
    utc_offset_min: i32,
) -> Option<ForegroundSample> {
    let nobody = |idle| ForegroundSample {
        app: None,
        package: None,
        window_class: None,
        idle,
        utc_offset_min,
    };
    let class = match &report.front {
        SessionFront::Window { class, .. } => class,
        SessionFront::Nothing => return Some(nobody(false)),
        SessionFront::Idle => return Some(nobody(true)),
        SessionFront::Unknown => return None,
    };
    let process = report.process.as_ref()?;
    if process.account != account || process.has_ended() {
        return None;
    }
    Some(ForegroundSample {
        app: Some(app_of_process_name(&process.name)),
        package: process.package.clone(),
        window_class: class.as_deref().and_then(app_id_from_name),
        ..nobody(false)
    })
}

/// Minutes that local time is ahead of UTC, or `None` if that cannot be known. This runs a command and blocks.
#[must_use]
pub fn local_utc_offset() -> Option<i32> {
    parse_utc_offset(&run("date", &["+%z"])?)
}

#[cfg(target_os = "linux")]
use crate::x_server::{
    ask_to_close as ask_x11_to_close, time_since_input, window_number, window_owner,
};

#[cfg(not(target_os = "linux"))]
const fn time_since_input(_display: &str) -> Option<Duration> {
    None
}

#[cfg(not(target_os = "linux"))]
const fn window_owner(_display: &str, _window: &str) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
const fn app_that_sees_itself_as(
    _proc_dir: &Path,
    _pid: u32,
    _account: u32,
    _window_class: Option<&AppId>,
) -> Option<(String, AppId)> {
    None
}

#[cfg(not(target_os = "linux"))]
const fn window_number(_window: &str) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
const fn ask_x11_to_close(_display: &str, _window: u32, _owner: u32) -> Option<()> {
    None
}

/// Whether a session that says it is idle or locked can be. `None` if the time since the last input is
/// unknown, because then nobody can tell.
fn no_input_for_a_while(since_input: Option<Duration>) -> Option<bool> {
    since_input.map(|since| since >= MIN_IDLE)
}

#[cfg(target_os = "macos")]
pub(crate) use crate::mac_front::run;

/// The standard output of a command that succeeded within a few seconds. A byte that is not text is replaced.
#[cfg(not(target_os = "macos"))]
pub(crate) fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new("timeout")
        .arg("5")
        .arg(program)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The offset that `date +%z` prints, such as `+0530`, in minutes, if a time zone can have it.
fn parse_utc_offset(text: &str) -> Option<i32> {
    let text = text.trim();
    let (sign, digits) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits[..2].parse().ok()?;
    let minutes: i32 = digits[2..].parse().ok()?;
    let offset = sign * (hours * 60 + minutes);
    (minutes < 60 && offset % 15 == 0 && (-720..=840).contains(&offset)).then_some(offset)
}

/// `Key=value` lines, as `loginctl show-session` prints them.
pub(crate) fn parse_properties(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect()
}

/// The window in `_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007`.
fn parse_active_window(text: &str) -> Option<String> {
    let id = text.trim().rsplit_once("# ")?.1.split(',').next()?.trim();
    let valid = id.strip_prefix("0x").is_some_and(|hex| {
        !hex.is_empty() && hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    });
    valid.then(|| id.to_owned())
}

/// The process in `_NET_WM_PID(CARDINAL) = 1234`.
fn parse_window_pid(text: &str) -> Option<u32> {
    text.trim()
        .strip_prefix("_NET_WM_PID")?
        .rsplit_once("= ")?
        .1
        .parse()
        .ok()
        .filter(|pid| *pid > 0)
}

/// The second name in `WM_CLASS(STRING) = "Navigator", "firefox"`, which is the class.
fn parse_window_class(text: &str) -> Option<AppId> {
    let names = text.trim().strip_prefix("WM_CLASS")?.split_once(" = ")?.1;
    let class = names.rsplit_once(", ")?.1;
    app_id_from_name(class.strip_prefix('"')?.strip_suffix('"')?)
}

/// An app ID made of a process name or a window class, see [`app_id_text`]. `None` if that leaves no letter or digit, or if
/// it is too long.
fn app_id_from_name(name: &str) -> Option<AppId> {
    AppId::try_from(app_id_text(name)).ok()
}

/// The app ID of a process called `name`, or of an app with that bundle ID on a Mac. Something is in front, whatever it is called, so there always is one.
pub(crate) fn app_of_process_name(name: &str) -> AppId {
    let unnamed = || AppId::try_from(UNNAMED_APP_ID.to_owned()).expect("a constant app ID");
    app_id_from_name(name).unwrap_or_else(unnamed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_utc_offset_is_one_that_a_time_zone_can_have() {
        for (text, offset) in [
            ("+0000\n", Some(0)),
            ("+0530", Some(330)),
            ("+0545", Some(345)),
            ("-0800", Some(-480)),
            ("+1400", Some(840)),
            ("-1200", Some(-720)),
            ("+1500", None),
            ("-1300", None),
            ("+0510", None),
            ("+0070", None),
            ("0100", None),
            ("+01:00", None),
            ("+01", None),
            ("", None),
            ("+-100", None),
        ] {
            assert_eq!(parse_utc_offset(text), offset, "{text}");
        }
    }

    #[test]
    fn a_session_is_believed_for_a_while() {
        let reports = SessionReports::default();
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let note = |account, session: &str, front: &SessionFront, secs| {
            let (session, front) = (session.to_owned(), front.clone());
            let report = SessionReport { session, front };
            let close = reports.note(account, None, report, at(secs));
            assert!(!close, "nobody asked");
        };
        let latest = |account, session, secs| reports.latest(account, session, at(secs));
        let window = SessionFront::Window {
            pid: 1,
            class: None,
        };
        assert_eq!(latest(1000, "1", 0), None);
        note(1000, "1", &window, 0);
        note(1000, "2", &SessionFront::Idle, 10);
        note(1001, "1", &SessionFront::Nothing, 10);
        assert_eq!(latest(1000, "1", 20), Some(window.clone()));
        assert_eq!(latest(1000, "1", 21), None);
        assert_eq!(latest(1000, "2", 21), Some(SessionFront::Idle));
        assert_eq!(latest(1001, "1", 21), Some(SessionFront::Nothing));
        assert_eq!(latest(1001, "2", 21), None);
        note(1000, "1", &SessionFront::Unknown, 30);
        assert_eq!(latest(1000, "1", 30), Some(SessionFront::Unknown));

        for session in 10..30 {
            note(1000, &session.to_string(), &window, 30);
        }
        note(1000, "1", &window, 31);
        assert_eq!(latest(1000, "1", 31), Some(window), "it was there before");
        assert_eq!(latest(1000, "29", 31), None, "one account fills no memory");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_process_in_front_is_the_one_that_ran_when_the_report_arrived() {
        use std::os::unix::fs::MetadataExt as _;

        let account = std::fs::metadata("/proc/self").expect("self").uid();
        let reports = SessionReports::default();
        let note = |front| {
            let session = "1".to_owned();
            let reader = Some(std::process::id());
            let _ = reports.note(
                account,
                reader,
                SessionReport { session, front },
                Instant::now(),
            );
        };
        let sample = |of| {
            let report = reports.arrived(account, "1", Instant::now());
            sample_of_session(of, &report.expect("a report"), 60)
        };
        let expected = |app: Option<&str>, class: Option<&str>, idle| {
            Some(ForegroundSample {
                app: app.and_then(app_id_from_name),
                package: None,
                window_class: class.and_then(app_id_from_name),
                idle,
                utc_offset_min: 60,
            })
        };
        let mut child = crate::held_process::start_sleep();
        let pid = child.id();
        for class in [Some("Signal"), None] {
            note(SessionFront::Window {
                pid,
                class: class.map(str::to_owned),
            });
            assert_eq!(sample(account), expected(Some("sleep"), class, false));
        }
        assert_eq!(sample(account + 1), None, "of another account");
        let is_above_reader = || {
            let report = reports.arrived(account, "1", Instant::now());
            let process = report.expect("a report").process;
            process.expect("held").is_above_reader
        };
        assert!(!is_above_reader());
        // This test sends the reports, so its own process stands for a desktop here.
        note(SessionFront::Window {
            pid: std::os::unix::process::parent_id(),
            class: None,
        });
        assert!(is_above_reader());
        note(SessionFront::Window { pid, class: None });

        // Whatever has the number from here on is not what was in front.
        child.kill().expect("our own process");
        child.wait().expect("it ends");
        assert_eq!(sample(account), None, "it has ended");
        note(SessionFront::Window { pid, class: None });
        assert_eq!(sample(account), None, "it had ended before");

        note(SessionFront::Nothing);
        assert_eq!(sample(account), expected(None, None, false));
        note(SessionFront::Idle);
        assert_eq!(sample(account), expected(None, None, true));
        note(SessionFront::Unknown);
        assert_eq!(sample(account), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_app_is_in_front_whatever_its_process_is_called() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;
        use std::process::{Command, Stdio};

        let account = std::fs::metadata("/proc/self").expect("self").uid();
        // The shell gives itself the name, says so, and waits until its input ends.
        let script = r#"IFS= read -r name; printf %s "$name" > /proc/$$/comm; echo; read -r _"#;
        for (name, app) in [
            ("mullvadbrowser.real", "mullvadbrowser_"),
            ("a..b", "a._b"),
            ("...", UNNAMED_APP_ID),
            ("калькулятор", UNNAMED_APP_ID),
        ] {
            let mut child = Command::new("sh")
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("a shell");
            let mut input = child.stdin.take().expect("input");
            writeln!(input, "{name}").expect("a name");
            let mut said = String::new();
            let output = child.stdout.take().expect("output");
            std::io::BufRead::read_line(&mut std::io::BufReader::new(output), &mut said)
                .expect("named");
            let arrived = Arrived {
                front: SessionFront::Window {
                    pid: child.id(),
                    class: Some("Some Window.".to_owned()),
                },
                process: FrontProcess::open(child.id()),
                at: Instant::now(),
            };
            let sample = sample_of_session(account, &arrived, 60);
            drop(input);
            child.wait().expect("it ends");
            let sample = sample.expect("something is in front");
            assert_eq!(sample.app.as_ref().map(AppId::as_str), Some(app), "{name}");
            let class = sample.window_class.as_ref().map(AppId::as_str);
            assert_eq!(class, Some("Some_Window_"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_session_is_told_once_to_close_the_window_that_was_meant() {
        let mut child = crate::held_process::start_sleep();
        let (pid, own) = (child.id(), std::process::id());
        let reports = SessionReports::default();
        let start = Instant::now();
        let report = |account, session: &str, front: SessionFront, secs| {
            let session = session.to_owned();
            let report = SessionReport { session, front };
            reports.note(account, None, report, start + Duration::from_secs(secs))
        };
        let window = |pid, class: &str| SessionFront::Window {
            pid,
            class: Some(class.to_owned()),
        };
        let ask = |pid| {
            let mut process = FrontProcess::open(pid).expect("it runs");
            process.window = Some(FrontWindow::Session {
                account: 1000,
                session: "1".to_owned(),
                class: Some("game".to_owned()),
            });
            assert!(reports.ask_to_close(&process, pid, start + Duration::from_secs(10)));
        };
        assert!(!report(1000, "1", window(pid, "game"), 0), "nobody asked");
        ask(pid);
        assert!(!report(1001, "1", window(pid, "game"), 1));
        assert!(!report(1000, "2", window(pid, "game"), 1));
        assert!(!report(1000, "1", window(own, "game"), 1));
        assert!(!report(1000, "1", window(pid, "editor"), 1));
        assert!(!report(1000, "1", SessionFront::Idle, 1));
        assert!(report(1000, "1", window(pid, "game"), 9));
        assert!(!report(1000, "1", window(pid, "game"), 9), "once only");
        ask(pid);
        assert!(!report(1000, "1", window(pid, "game"), 10), "too late");
        ask(pid);
        child.kill().expect("our own process");
        child.wait().expect("it ends");
        assert!(!report(1000, "1", window(pid, "game"), 1), "it has ended");

        let unknown = FrontProcess::open(own).expect("it runs");
        assert!(!reports.ask_to_close(&unknown, own, start), "no window");
    }

    #[test]
    fn nobody_is_signed_in_at_the_sign_in_screen() {
        assert!(is_sign_in_screen(Some("greeter"), 120));
        assert!(is_sign_in_screen(Some("greeter"), 60_578));
        assert!(!is_sign_in_screen(Some("greeter"), 1000), "a person");
        assert!(!is_sign_in_screen(Some("user"), 120));
        assert!(!is_sign_in_screen(None, 120));
    }

    #[test]
    fn session_properties_are_read() {
        let properties =
            parse_properties("Name=sam\nType=x11\nDisplay=:0\nIdleHint=no\nnonsense\n");
        assert_eq!(properties.get("Name").map(String::as_str), Some("sam"));
        assert_eq!(properties.get("Display").map(String::as_str), Some(":0"));
        assert_eq!(properties.len(), 4);
    }

    #[test]
    fn a_session_is_idle_only_without_input() {
        for (since_input, idle) in [
            (Some(0), Some(false)),
            (Some(59), Some(false)),
            (Some(60), Some(true)),
            (Some(3_600), Some(true)),
            (None, None),
        ] {
            let since_input = since_input.map(Duration::from_secs);
            assert_eq!(no_input_for_a_while(since_input), idle, "{since_input:?}");
        }
    }

    #[test]
    fn the_active_window_is_read_from_xprop() {
        for (text, window) in [
            (
                "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007\n",
                Some("0x3a00007"),
            ),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0", Some("0x0")),
            (
                "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1, 0x0",
                Some("0x1"),
            ),
            ("_NET_ACTIVE_WINDOW:  not found.", None),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x", None),
            ("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x1; rm -rf", None),
            ("", None),
        ] {
            assert_eq!(parse_active_window(text).as_deref(), window, "{text}");
        }
    }

    #[test]
    fn the_process_of_a_window_is_read_from_xprop() {
        assert_eq!(
            parse_window_pid("_NET_WM_PID(CARDINAL) = 1234\n"),
            Some(1234)
        );
        assert_eq!(parse_window_pid("_NET_WM_PID(CARDINAL) = 0"), None);
        assert_eq!(parse_window_pid("_NET_WM_PID:  not found."), None);
        assert_eq!(parse_window_pid("_NET_WM_PID(CARDINAL) = -1"), None);
    }

    #[test]
    fn the_class_of_a_window_is_read_from_xprop() {
        for (text, class) in [
            (
                r#"WM_CLASS(STRING) = "Navigator", "firefox""#,
                Some("firefox"),
            ),
            (r#"WM_CLASS(UTF8_STRING) = "code", "Code""#, Some("Code")),
            (r#"WM_CLASS(STRING) = "a", "My App""#, Some("My_App")),
            (r#"WM_CLASS(STRING) = "alone""#, None),
            (r#"WM_CLASS(STRING) = "", """#, None),
            (r#"WM_CLASS(STRING) = "a", "My.App.""#, Some("My.App_")),
            ("WM_CLASS:  not found.", None),
            ("_NET_WM_PID(CARDINAL) = 1234", None),
            ("", None),
        ] {
            let found = parse_window_class(text).map(|a| a.as_str().to_owned());
            assert_eq!(found.as_deref(), class, "{text}");
        }
        assert_eq!(parse_window_pid(r#"WM_CLASS(STRING) = "a", "b = 7""#), None);
    }

    #[test]
    fn a_process_name_becomes_an_app_id() {
        let id = |name: &str| app_id_from_name(name).map(|a| a.as_str().to_owned());
        assert_eq!(id("firefox\n").as_deref(), Some("firefox"));
        assert_eq!(id("Web Content").as_deref(), Some("Web_Content"));
        assert_eq!(id("kworker/0:1").as_deref(), Some("kworker_0_1"));
        assert_eq!(id("").as_deref(), None);
        assert_eq!(id("a..b").as_deref(), Some("a._b"));
        assert_eq!(id("mullvadbrowser.\n").as_deref(), Some("mullvadbrowser_"));
        assert_eq!(id(&"a".repeat(65)), None);
    }

    #[test]
    fn every_process_has_an_app_id() {
        for (name, app) in [
            ("firefox", "firefox"),
            ("mullvadbrowser.", "mullvadbrowser_"),
            (".", UNNAMED_APP_ID),
            ("...", UNNAMED_APP_ID),
            ("", UNNAMED_APP_ID),
            (" ", UNNAMED_APP_ID),
            ("微信", UNNAMED_APP_ID),
            ("калькул\u{fffd}", UNNAMED_APP_ID),
            ("игра2", "____2"),
        ] {
            assert_eq!(app_of_process_name(name).as_str(), app, "{name}");
        }
    }
}
