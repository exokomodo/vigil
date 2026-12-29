//! The socket over which a Wayland session tells the daemon which process is in front.
//!
//! The daemon has an account of its own and cannot ask the compositor. `vigil-daemon report-foreground` runs in the
//! session, asks every few seconds ([`crate::wayland`]) or is told by the desktop ([`crate::desktop_front`]), and
//! connects here once for each answer. The daemon takes it only
//! from the account and session that are active at `seat0`, and looks up the name of the process itself. Without a recent answer,
//! the foreground is unknown.
//!
//! The daemon can answer that the window which was just reported shall be asked to close. This program then does what a
//! click on the close button does. It chooses no window itself, and whatever becomes of it, the daemon goes on alone.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::browser_link::serve_each;
use crate::desktop_front::{Desktop, DesktopWatch};
use crate::usage::{
    CLOSE_WINDOW, SESSION_REPORT_INTERVAL, SessionFront, SessionReport, SessionReports,
    parse_properties, run,
};
use crate::wayland::{Compositor, IdleWatch};

/// How long the daemon waits for one message, and the session for the daemon.
const PATIENCE: Duration = Duration::from_secs(1);

/// The longest message that is read.
const MAX_REPORT_BYTES: u64 = 1024;

/// The longest class of a window that is told, in characters. A longer one is no app ID, and the report has to stay shorter
/// than [`MAX_REPORT_BYTES`].
const MAX_CLASS_CHARS: usize = 128;

/// Keep the latest report of every session in `reports`. Runs until its task is aborted.
pub async fn receive_sessions(listener: UnixListener, reports: SessionReports) {
    serve_each(listener, |mut stream, peer| {
        let reports = reports.clone();
        async move {
            let mut json = Vec::new();
            let mut message = (&mut stream).take(MAX_REPORT_BYTES);
            tokio::time::timeout(PATIENCE, message.read_to_end(&mut json)).await??;
            let report: SessionReport = serde_json::from_slice(&json)?;
            let reader = peer.pid().and_then(|pid| u32::try_from(pid).ok());
            if reports.note(peer.uid(), reader, report, Instant::now()) {
                let answer = stream.write_all(CLOSE_WINDOW.as_bytes());
                tokio::time::timeout(PATIENCE, answer).await??;
            }
            Ok(())
        }
    })
    .await;
}

/// Tell the daemon that listens at `socket` what is in front in this session, until the session ends. `variable` reads
/// the environment.
///
/// # Errors
///
/// Returns [`io::Error`] if this is no session of a compositor that can say it, or once it has ended.
pub fn report_foreground(
    socket: &Path,
    variable: impl Fn(&str) -> Option<String>,
) -> io::Result<()> {
    let compositor = Compositor::find(&variable);
    let desktop = Desktop::find(&variable);
    if compositor.is_none() && desktop.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this works in Wayland sessions of Hyprland, sway, KDE Plasma and GNOME only",
        ));
    }
    let account = std::fs::metadata("/proc/self")?.uid();
    // One account can have several sessions, and only one of them is on the screen. KDE Plasma and GNOME do not tell
    // the programs that they start which one it is.
    let session = variable("XDG_SESSION_ID").or_else(|| only_wayland_session(account));
    let session = session.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "neither XDG_SESSION_ID nor loginctl says which session this is",
        )
    })?;
    let link = DaemonLink {
        socket,
        session,
        failing: false,
    };
    match (compositor, desktop) {
        (Some(compositor), _) => ask_compositor(link, &compositor, &IdleWatch::start(&variable)?),
        (None, Some(desktop)) => {
            // GNOME has no such protocol, so its extension says when the session is idle.
            let idle = match desktop {
                Desktop::Plasma => Some(IdleWatch::start(&variable)?),
                Desktop::Gnome => None,
            };
            let watch = DesktopWatch::start(desktop, account, &variable)?;
            hear_desktop(link, watch, idle.as_ref())
        }
        (None, None) => Ok(()),
    }
}

fn ask_compositor(
    mut link: DaemonLink<'_>,
    compositor: &Compositor,
    watch: &IdleWatch,
) -> io::Result<()> {
    while let Some(idle) = watch.is_idle() {
        let (front, handle, failed) = match compositor.focused() {
            _ if idle => (SessionFront::Idle, None, Ok(())),
            Ok(None) => (SessionFront::Nothing, None, Ok(())),
            Ok(Some(window)) => {
                let (pid, class) = (window.pid, window.class);
                (SessionFront::Window { pid, class }, window.handle, Ok(()))
            }
            // Said, so that the window from before does not count any longer.
            Err(err) => (SessionFront::Unknown, None, Err(err)),
        };
        if link.tell(front, failed)
            && let Some(handle) = handle
            && let Err(err) = compositor.ask_to_close(&handle)
        {
            tracing::warn!(error = %err, "the window in front was not asked to close");
        }
        thread::sleep(SESSION_REPORT_INTERVAL);
    }
    Err(session_ended())
}

/// Pass on what the desktop says, when it says it. While it says nothing, neither does this, and the daemon soon holds
/// the foreground for unknown.
fn hear_desktop(
    mut link: DaemonLink<'_>,
    mut watch: DesktopWatch,
    idle: Option<&IdleWatch>,
) -> io::Result<()> {
    loop {
        let heard = watch.hear()?;
        let idle = match idle.map(IdleWatch::is_idle) {
            Some(None) => return Err(session_ended()),
            Some(Some(idle)) => idle,
            None => false,
        };
        if let Some((front, call)) = heard {
            let close = link.tell(unless_idle(front, idle), Ok(()));
            watch.answer(&call, close)?;
        }
    }
}

/// `front`, or that the session is idle. A desktop that cannot tell what is in front stays unknown.
fn unless_idle(front: SessionFront, idle: bool) -> SessionFront {
    if idle && front != SessionFront::Unknown {
        SessionFront::Idle
    } else {
        front
    }
}

fn session_ended() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "the session has ended")
}

/// Where the daemon listens, and what it is told about.
struct DaemonLink<'a> {
    socket: &'a Path,
    session: String,
    /// Whether the last report failed.
    failing: bool,
}

impl DaemonLink<'_> {
    /// Tell the daemon that `front` is in front. `known` is an error if that could not be read. Returns whether that
    /// window shall be asked to close.
    fn tell(&mut self, front: SessionFront, known: io::Result<()>) -> bool {
        let told = self.send(front).and_then(|close| known.map(|()| close));
        // Once, and not every few seconds.
        if let (Err(err), false) = (&told, self.failing) {
            tracing::warn!(error = %err, "the daemon does not learn what is in front");
        }
        self.failing = told.is_err();
        told.unwrap_or(false)
    }

    fn send(&self, front: SessionFront) -> io::Result<bool> {
        let session = self.session.clone();
        let front = without_long_class(front);
        let report = SessionReport { session, front };
        let mut stream = std::os::unix::net::UnixStream::connect(self.socket)?;
        stream.set_write_timeout(Some(PATIENCE))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.write_all(&serde_json::to_vec(&report)?)?;
        // The report has arrived. An older daemon hangs up now, and that is no failure.
        let mut answer = Vec::new();
        let heard = stream
            .shutdown(Shutdown::Write)
            .and_then(|()| stream.take(MAX_REPORT_BYTES).read_to_end(&mut answer));
        Ok(heard.is_ok() && answer == CLOSE_WINDOW.as_bytes())
    }
}

/// `front`, without the class of the window if that is too long to be told. The process still says which app it is.
fn without_long_class(front: SessionFront) -> SessionFront {
    match front {
        SessionFront::Window { pid, class } => SessionFront::Window {
            pid,
            class: class.filter(|class| class.chars().count() <= MAX_CLASS_CHARS),
        },
        front => front,
    }
}

/// The ID of the Wayland session of `account`, if it has just one. This runs commands and blocks.
fn only_wayland_session(account: u32) -> Option<String> {
    let account = account.to_string();
    let sessions = run(
        "loginctl",
        &["show-user", &account, "-p", "Sessions", "--value"],
    )?;
    let about = |id: &str| {
        let wanted = [
            "show-session",
            id,
            "-p",
            "Type",
            "-p",
            "Class",
            "-p",
            "State",
        ];
        Some((id.to_owned(), parse_properties(&run("loginctl", &wanted)?)))
    };
    // If one of them cannot be read, it could be the one.
    let sessions: Option<Vec<_>> = sessions.split_whitespace().map(about).collect();
    only_wayland(sessions?)
}

fn only_wayland(sessions: Vec<(String, BTreeMap<String, String>)>) -> Option<String> {
    let is = |about: &BTreeMap<String, String>, key: &str, value: &str| {
        about.get(key).is_some_and(|found| found == value)
    };
    let mut found = sessions.into_iter().filter(|(_, about)| {
        // One that is closing has programs left that its desktop did not stop.
        is(about, "Type", "wayland") && is(about, "Class", "user") && !is(about, "State", "closing")
    });
    let (id, _) = found.next()?;
    found.next().is_none().then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held_process::FrontProcess;
    use crate::usage::FrontWindow;

    #[tokio::test]
    async fn a_report_counts_for_the_account_that_sent_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("foreground.sock");
        let listener = crate::browser_link::listen(&path).expect("listen");
        let reports = SessionReports::default();
        let receiving = tokio::spawn(receive_sessions(listener, reports.clone()));
        let account = std::fs::metadata(dir.path()).expect("own file").uid();
        let send = |message: Vec<u8>| {
            let path = path.clone();
            let send = move || {
                let mut stream = std::os::unix::net::UnixStream::connect(path)?;
                stream.write_all(&message)
            };
            tokio::task::spawn_blocking(send)
        };

        // None of these is a report, and the next one is still read.
        for bad in [
            Vec::new(),
            b"{}".to_vec(),
            br#"{"session": "1", "front": "idle", "title": "My diary"}"#.to_vec(),
            vec![b' '; 64 * 1024],
        ] {
            // The daemon may hang up before it has all been sent.
            let _ = send(bad).await.expect("sent");
        }
        // Neither do connections that say nothing hold it up.
        let silent: Vec<_> = (0..10)
            .map(|_| std::os::unix::net::UnixStream::connect(&path).expect("connect"))
            .collect();
        let front = SessionFront::Window {
            pid: 42,
            class: Some("foot".to_owned()),
        };
        let report = SessionReport {
            session: "3".to_owned(),
            front: front.clone(),
        };
        let json = serde_json::to_vec(&report).expect("json");
        send(json).await.expect("sent").expect("whole");
        let arrived = async {
            while reports.latest(account, "3", Instant::now()).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let arrived = tokio::time::timeout(Duration::from_secs(20), arrived).await;
        arrived.expect("a report");
        drop(silent);
        assert_eq!(reports.latest(account, "3", Instant::now()), Some(front));
        assert_eq!(reports.latest(account + 1, "3", Instant::now()), None);
        receiving.abort();
    }

    #[tokio::test]
    async fn the_answer_to_a_report_can_be_to_close_its_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("foreground.sock");
        let listener = crate::browser_link::listen(&path).expect("listen");
        let reports = SessionReports::default();
        let receiving = tokio::spawn(receive_sessions(listener, reports.clone()));
        let account = std::fs::metadata(dir.path()).expect("own file").uid();
        let pid = std::process::id();
        let tell = || {
            let socket = path.clone();
            let tell = move || {
                let mut link = DaemonLink {
                    socket: &socket,
                    session: "3".to_owned(),
                    failing: false,
                };
                let close = link.tell(SessionFront::Window { pid, class: None }, Ok(()));
                (close, link.failing)
            };
            tokio::task::spawn_blocking(tell)
        };
        assert_eq!(tell().await.expect("told"), (false, false));
        let mut process = FrontProcess::open(pid).expect("it runs");
        process.window = Some(FrontWindow::Session {
            account,
            session: "3".to_owned(),
            class: None,
        });
        let until = Instant::now() + Duration::from_mins(1);
        assert!(reports.ask_to_close(&process, pid, until));
        assert_eq!(tell().await.expect("told"), (true, false));
        assert_eq!(tell().await.expect("told"), (false, false));
        receiving.abort();
    }

    #[test]
    fn a_daemon_that_does_not_answer_was_told_all_the_same() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("foreground.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("listen");
        let older = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a report");
            let mut json = Vec::new();
            stream.read_to_end(&mut json).expect("whole");
            json
        });
        let mut link = DaemonLink {
            socket: &path,
            session: "3".to_owned(),
            failing: false,
        };
        assert!(!link.tell(SessionFront::Nothing, Ok(())));
        assert!(!link.failing);
        let report = older.join().expect("thread");
        assert_eq!(report, br#"{"session":"3","front":"nothing"}"#);
        assert!(!link.tell(SessionFront::Nothing, Ok(())));
        assert!(link.failing, "nobody listens any more");
    }

    #[test]
    fn a_window_with_a_long_class_is_told_without_it() {
        let window = |class: Option<String>| SessionFront::Window {
            pid: u32::MAX,
            class,
        };
        // Each of these takes six bytes in the report.
        let longest = window(Some("\u{1}".repeat(MAX_CLASS_CHARS)));
        assert_eq!(without_long_class(longest.clone()), longest);
        let report = SessionReport {
            session: "c".repeat(64),
            front: longest,
        };
        let json = serde_json::to_vec(&report).expect("json");
        assert!(json.len() < usize::try_from(MAX_REPORT_BYTES).expect("a small number"));

        let too_long = window(Some("a".repeat(MAX_CLASS_CHARS + 1)));
        assert_eq!(without_long_class(too_long), window(None));
        let idle = SessionFront::Idle;
        assert_eq!(without_long_class(idle.clone()), idle);
    }

    #[test]
    fn a_session_of_another_kind_is_refused() {
        let refused = report_foreground(Path::new("/nowhere"), |_| None);
        assert_eq!(
            refused.expect_err("refused").kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn an_idle_desktop_that_cannot_tell_stays_unknown() {
        let window = SessionFront::Window {
            pid: 1,
            class: None,
        };
        assert_eq!(unless_idle(window.clone(), false), window);
        assert_eq!(unless_idle(window, true), SessionFront::Idle);
        assert_eq!(
            unless_idle(SessionFront::Unknown, true),
            SessionFront::Unknown
        );
    }

    #[test]
    fn a_session_is_named_only_if_there_is_just_one() {
        let session = |id: &str, about: &str| (id.to_owned(), parse_properties(about));
        let wayland = |id| session(id, "Type=wayland\nClass=user\nState=active\n");
        let others = || {
            vec![
                session("1", "Type=unspecified\nClass=manager\nState=active\n"),
                session("2", "Type=tty\nClass=user\nState=online\n"),
                session("3", "Type=wayland\nClass=user\nState=closing\n"),
                session("4", ""),
            ]
        };
        let with = |more: Vec<_>| only_wayland(others().into_iter().chain(more).collect());
        assert_eq!(with(vec![]), None);
        assert_eq!(with(vec![wayland("5")]).as_deref(), Some("5"));
        assert_eq!(with(vec![wayland("5"), wayland("6")]), None);
    }
}
