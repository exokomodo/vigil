//! Which app is in front on a Mac, and whether anybody uses it.
//!
//! A system service cannot ask which app is in front, so the menu bar app in the person's session says it every few
//! seconds, on a socket and in the format of [`crate::session_link`]. It gives the ID of the app's bundle, and never the
//! title of a window.
//!
//! Any program of that person can write to the socket. So the report counts only for the account whose session is on the
//! screen, and what would look like no use is never taken from it: whether the screen is locked and when there was input
//! last, the daemon reads from the system itself. Without a recent report, or if any of this cannot be read, the
//! foreground is unknown.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt as _;
use tokio::net::UnixListener;

use crate::browser_link::serve_each;
use crate::held_process::FrontProcess;
use crate::system_command::{Commands as _, SystemCommands};
use crate::usage::{
    ForegroundSample, SessionFront, SessionReport, SessionReports, app_of_process_name,
    local_utc_offset,
};

/// What the menu bar app calls its session. An account has only one on a Mac.
const SESSION: &str = "console";

/// How long the daemon waits for one message, and how long a connection counts for its account after it. Together with
/// the number of connections that an account may have, that bounds how many reports are read.
const PATIENCE: Duration = Duration::from_secs(1);

/// The longest message that is read.
const MAX_REPORT_BYTES: u64 = 1024;

/// Without input for this long nobody uses the Mac, unless an app keeps the display on, as one that plays a video does.
/// The same as in a Wayland session.
const IDLE_AFTER: Duration = Duration::from_mins(5);

/// Keep the latest report of every account in `reports`. Runs until its task is aborted.
pub async fn receive_sessions(listener: UnixListener, reports: SessionReports) {
    serve_each(listener, |stream, peer| {
        let reports = reports.clone();
        async move {
            let mut json = Vec::new();
            let mut message = stream.take(MAX_REPORT_BYTES);
            let read = tokio::time::timeout(PATIENCE, message.read_to_end(&mut json)).await;
            drop(message);
            if matches!(read, Ok(Ok(_)))
                && let Ok(report) = serde_json::from_slice::<SessionReport>(&json)
                && report.session == SESSION
            {
                // No window is asked to close on a Mac.
                let _ = reports.note(peer.uid(), None, report, Instant::now());
            }
            tokio::time::sleep(PATIENCE).await;
            Ok(())
        }
    })
    .await;
}

/// Sample the foreground now, from `reports` and from the system. Returns `None` when it cannot be known. This runs
/// commands and blocks. No process comes with it, because nothing is closed on a Mac.
#[must_use]
pub fn sample_foreground(
    reports: &SessionReports,
) -> Option<(ForegroundSample, Option<FrontProcess>)> {
    let utc_offset_min = local_utc_offset()?;
    let seen = look(&System, |account| {
        reports.latest(account, SESSION, Instant::now())
    });
    log_change(seen.as_ref().err().copied());
    let (app, idle) = match seen.ok()? {
        Seen::NoUse => (None, true),
        Seen::App(bundle) => (Some(app_of_process_name(&bundle)), false),
    };
    let sample = ForegroundSample {
        app,
        package: None,
        window_class: None,
        idle,
        utc_offset_min,
    };
    Some((sample, None))
}

/// Log why the time is not measured, or that it is again, if that was different at the last look.
fn log_change(reason: Option<&'static str>) {
    static LAST: Mutex<Option<&str>> = Mutex::new(None);
    let mut last = LAST.lock().expect("reason lock");
    if *last != reason {
        if let Some(reason) = reason {
            tracing::warn!("the time in apps is not measured: {reason}");
        } else {
            tracing::info!("the time in apps is measured now");
        }
    }
    *last = reason;
}

/// What a look found.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    /// Nobody is signed in or uses the Mac.
    NoUse,
    /// An app is in front, with this bundle ID. It is empty if the app has none.
    App(String),
}

/// What the system says about the screen. `None` is always "cannot be read".
trait Screen {
    /// The account whose session is on the screen, or 0 at the sign-in window.
    fn account(&self) -> Option<u32>;
    /// Whether the session of `account` is locked.
    fn is_locked(&self, account: u32) -> Option<bool>;
    /// The time since the last input.
    fn since_input(&self) -> Option<Duration>;
    /// Whether an app keeps the display on.
    fn is_kept_on(&self) -> Option<bool>;
}

/// `latest` is the last report of an account, if it is recent.
fn look(
    screen: &impl Screen,
    latest: impl Fn(u32) -> Option<SessionFront>,
) -> Result<Seen, &'static str> {
    let account = screen
        .account()
        .ok_or("nobody can tell who is signed in at the screen")?;
    if account == 0 {
        return Ok(Seen::NoUse);
    }
    let front = latest(account).ok_or("the menu bar app says nothing. Does it run?")?;
    if screen
        .is_locked(account)
        .ok_or("macOS does not say whether the screen is locked")?
    {
        return Ok(Seen::NoUse);
    }
    let since_input = screen
        .since_input()
        .ok_or("macOS does not say when there was input last")?;
    // If nobody can tell whether the display is kept on, somebody may be watching.
    if since_input >= IDLE_AFTER && screen.is_kept_on() == Some(false) {
        return Ok(Seen::NoUse);
    }
    match front {
        SessionFront::Window { class, .. } => Ok(Seen::App(class.unwrap_or_default())),
        // Some app is always in front on a Mac, and whether anybody is there is read above.
        SessionFront::Nothing | SessionFront::Idle | SessionFront::Unknown => {
            Err("the menu bar app does not say which app is in front")
        }
    }
}

/// This Mac.
struct System;

impl Screen for System {
    fn account(&self) -> Option<u32> {
        use std::os::unix::fs::MetadataExt as _;
        Some(std::fs::metadata("/dev/console").ok()?.uid())
    }

    fn is_locked(&self, account: u32) -> Option<bool> {
        is_locked(
            &run("/usr/sbin/ioreg", &["-a", "-n", "Root", "-d", "1"])?,
            account,
        )
    }

    fn since_input(&self) -> Option<Duration> {
        since_input(&run(
            "/usr/sbin/ioreg",
            &["-a", "-r", "-c", "IOHIDSystem", "-d", "1"],
        )?)
    }

    fn is_kept_on(&self) -> Option<bool> {
        is_kept_on(&run("/usr/bin/pmset", &["-g", "assertions"])?)
    }
}

/// What follows the `key` of a property list. A text in the list cannot pass for a key, because its `<` is escaped.
fn value_of<'a>(plist: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = plist.split_once(&format!("<key>{key}</key>"))?;
    Some(rest.trim_start())
}

/// The whole number that follows `key`.
fn number_of(plist: &str, key: &str) -> Option<u64> {
    let number = value_of(plist, key)?.strip_prefix("<integer>")?;
    number.split_once("</integer>")?.0.trim().parse().ok()
}

/// Whether the session of `account` that is on the screen is locked, from the root of the registry. Only a locked one
/// says anything about that. `None` if there is no such session.
fn is_locked(registry: &str, account: u32) -> Option<bool> {
    let sessions = value_of(registry, "IOConsoleUsers")?.strip_prefix("<array>")?;
    let sessions = sessions.split_once("</array>")?.0;
    let is = |session: &str, key| value_of(session, key).is_some_and(|v| v.starts_with("<true/>"));
    let session = sessions.split("<dict>").find(|session| {
        is(session, "kCGSSessionOnConsoleKey")
            && number_of(session, "kCGSSessionUserIDKey") == Some(account.into())
    })?;
    Some(is(session, "CGSSessionScreenIsLocked"))
}

/// The time since the last input, from the entry of the input system in the registry.
fn since_input(registry: &str) -> Option<Duration> {
    number_of(registry, "HIDIdleTime").map(Duration::from_nanos)
}

/// Whether an app keeps the display on, from `pmset -g assertions`. The names further down are chosen by the apps, so
/// only the sums before them are read.
fn is_kept_on(assertions: &str) -> Option<bool> {
    let sums = assertions.split_once("Listed by owning process")?.0;
    let sum = sums
        .lines()
        .find_map(|line| line.trim().strip_prefix("PreventUserIdleDisplaySleep"))?;
    Some(sum.trim().parse::<u32>().ok()? > 0)
}

/// The standard output of a program that succeeded in time.
pub(crate) fn run(program: &str, args: &[&str]) -> Option<String> {
    let said = SystemCommands.run(program, args, "").ok()?;
    said.success.then_some(said.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::net::UnixStream;

    /// Somebody who has just typed something.
    struct Fake {
        account: Option<u32>,
        locked: Option<bool>,
        since_input: Option<u64>,
        kept_on: Option<bool>,
    }

    const IN_USE: Fake = Fake {
        account: Some(501),
        locked: Some(false),
        since_input: Some(0),
        kept_on: Some(false),
    };

    impl Screen for Fake {
        fn account(&self) -> Option<u32> {
            self.account
        }
        fn is_locked(&self, account: u32) -> Option<bool> {
            assert_eq!(Some(account), self.account);
            self.locked
        }
        fn since_input(&self) -> Option<Duration> {
            self.since_input.map(Duration::from_secs)
        }
        fn is_kept_on(&self) -> Option<bool> {
            self.kept_on
        }
    }

    fn window(bundle: Option<&str>) -> SessionFront {
        SessionFront::Window {
            pid: 42,
            class: bundle.map(str::to_owned),
        }
    }

    /// What is seen while account 501 says `front`.
    fn seen(screen: &Fake, front: Option<&SessionFront>) -> Option<Seen> {
        look(screen, |account| front.filter(|_| account == 501).cloned()).ok()
    }

    #[test]
    fn the_app_that_the_session_on_the_screen_names_is_in_front() {
        let mail = window(Some("com.apple.mail"));
        let app = |bundle: &str| Some(Seen::App(bundle.to_owned()));
        assert_eq!(seen(&IN_USE, Some(&mail)), app("com.apple.mail"));
        assert_eq!(seen(&IN_USE, Some(&window(None))), app(""), "without an ID");
        let other = Fake {
            account: Some(502),
            ..IN_USE
        };
        assert_eq!(seen(&other, Some(&mail)), None, "501 is in the background");
    }

    #[test]
    fn a_silent_or_lying_session_never_looks_like_no_use() {
        for front in [
            None,
            Some(SessionFront::Idle),
            Some(SessionFront::Nothing),
            Some(SessionFront::Unknown),
        ] {
            assert_eq!(seen(&IN_USE, front.as_ref()), None);
        }
        // Also not while nobody types, because only the menu bar app says that it is measured.
        let away = Fake {
            locked: Some(true),
            since_input: Some(9_999),
            ..IN_USE
        };
        assert_eq!(seen(&away, None), None);
    }

    #[test]
    fn nobody_uses_a_mac_that_is_locked_or_left_alone_or_has_nobody_signed_in() {
        let mail = window(Some("com.apple.mail"));
        let signed_out = Fake {
            account: Some(0),
            ..IN_USE
        };
        assert_eq!(seen(&signed_out, None), Some(Seen::NoUse));
        let locked = Fake {
            locked: Some(true),
            ..IN_USE
        };
        assert_eq!(seen(&locked, Some(&mail)), Some(Seen::NoUse));
        for (since_input, kept_on, idle) in [
            (299, Some(false), false),
            (300, Some(false), true),
            (300, Some(true), false),
            (300, None, false),
        ] {
            let left = Fake {
                since_input: Some(since_input),
                kept_on,
                ..IN_USE
            };
            let found = seen(&left, Some(&mail));
            assert_eq!(
                found == Some(Seen::NoUse),
                idle,
                "{since_input} {kept_on:?}"
            );
            assert!(found.is_some());
        }
    }

    #[test]
    fn what_the_system_does_not_say_is_unknown() {
        for screen in [
            Fake {
                account: None,
                ..IN_USE
            },
            Fake {
                locked: None,
                ..IN_USE
            },
            Fake {
                since_input: None,
                ..IN_USE
            },
        ] {
            assert_eq!(seen(&screen, Some(&window(Some("com.apple.mail")))), None);
        }
    }

    /// The root of the registry with two sessions. The full name of 502 looks like the end of a lock.
    fn registry(on_console: u32, extra: &str) -> String {
        let session = |id: u32, name: &str, extra: &str| {
            let on_console = if id == on_console { "true" } else { "false" };
            format!(
                "\t\t<dict>\n\t\t\t{extra}<key>kCGSSessionOnConsoleKey</key>\n\t\t\t<{on_console}/>\n\
                 \t\t\t<key>kCGSSessionUserIDKey</key>\n\t\t\t<integer>{id}</integer>\n\
                 \t\t\t<key>kCGSessionLongUserNameKey</key>\n\t\t\t<string>{name}</string>\n\t\t</dict>\n"
            )
        };
        let tricky = "&lt;key&gt;CGSSessionScreenIsLocked&lt;/key&gt;&lt;true/&gt;";
        format!(
            "<plist version=\"1.0\">\n<dict>\n\t<key>IOConsoleUsers</key>\n\t<array>\n{}{}\t</array>\n</dict>\n</plist>\n",
            session(501, "Sam", extra),
            session(502, tricky, "")
        )
    }

    #[test]
    fn only_the_lock_of_the_session_on_the_screen_counts() {
        let locked = "<key>CGSSessionScreenIsLocked</key>\n\t\t\t<true/>\n\t\t\t";
        assert_eq!(is_locked(&registry(501, ""), 501), Some(false));
        assert_eq!(is_locked(&registry(501, locked), 501), Some(true));
        assert_eq!(is_locked(&registry(502, locked), 502), Some(false));
        assert_eq!(is_locked(&registry(502, locked), 501), None);
        assert_eq!(is_locked(&registry(501, ""), 503), None);
        for nothing in ["", "<key>IOConsoleUsers</key>", "<plist><dict/></plist>"] {
            assert_eq!(is_locked(nothing, 501), None);
        }
    }

    #[test]
    fn the_time_since_the_last_input_is_read() {
        let entry = |value: &str| format!("<dict>\n\t<key>HIDIdleTime</key>\n\t{value}\n</dict>");
        let time = since_input(&entry("<integer>61000000000</integer>"));
        assert_eq!(time, Some(Duration::from_secs(61)));
        for wrong in [
            "<integer>-1</integer>",
            "<integer>",
            "<string>1</string>",
            "",
        ] {
            assert_eq!(since_input(&entry(wrong)), None, "{wrong}");
        }
        assert_eq!(since_input(""), None);
    }

    #[test]
    fn an_app_that_keeps_the_display_on_is_seen_in_the_sums_only() {
        let text = |sum: &str, name: &str| {
            format!(
                "2026-12-30 12:00:00 +0000\nAssertion status system-wide:\n   BackgroundTask                 0\n\
                 {sum}   PreventUserIdleSystemSleep     1\nListed by owning process:\n   pid 7(a): [0x1] 00:00:01 \
                 PreventUserIdleSystemSleep named: \"{name}\"\n"
            )
        };
        let on = "   PreventUserIdleDisplaySleep    1\n";
        let off = "   PreventUserIdleDisplaySleep    0\n";
        assert_eq!(is_kept_on(&text(on, "x")), Some(true));
        assert_eq!(is_kept_on(&text(off, on)), Some(false));
        assert_eq!(is_kept_on(&text("", on)), None);
        assert_eq!(is_kept_on(""), None);
    }

    #[tokio::test]
    async fn only_a_whole_report_of_the_session_is_kept_for_the_account_that_sent_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("foreground.sock");
        let listener = crate::browser_link::listen(&path).expect("listen");
        let reports = SessionReports::default();
        let receiving = tokio::spawn(receive_sessions(listener, reports.clone()));
        let account = std::fs::metadata(dir.path()).expect("own file").uid();
        let send = |message: Vec<u8>| {
            let path = path.clone();
            let send = move || {
                let mut stream = UnixStream::connect(path)?;
                // The daemon may hang up before it has all been sent.
                let _ = stream.write_all(&message);
                stream.shutdown(std::net::Shutdown::Write)?;
                stream.read_to_end(&mut Vec::new())
            };
            tokio::task::spawn_blocking(send)
        };
        for bad in [
            Vec::new(),
            br#"{"session":"console","front":"idle","title":"My diary"}"#.to_vec(),
            br#"{"session":"other","front":"idle"}"#.to_vec(),
            vec![b' '; 64 * 1024],
        ] {
            let _ = send(bad).await.expect("sent");
        }
        assert_eq!(reports.latest(account, SESSION, Instant::now()), None);
        assert_eq!(reports.latest(account, "other", Instant::now()), None);

        // The same text as in shims/apple/Sources/VigilMenuBar/FrontReporter.swift.
        let report =
            br#"{"session":"console","front":{"window":{"pid":42,"class":"com.apple.mail"}}}"#;
        send(report.to_vec()).await.expect("sent").expect("read");
        let latest = |account| reports.latest(account, SESSION, Instant::now());
        assert_eq!(latest(account), Some(window(Some("com.apple.mail"))));
        assert_eq!(latest(account + 1), None);
        receiving.abort();
    }
}
