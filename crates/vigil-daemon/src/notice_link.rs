//! The socket on which the daemon offers its notices ([`crate::notices`]), and the program that shows them.
//!
//! The daemon has an account of its own and no way to the desktop of the user. `vigil-daemon show-notices` runs in the
//! session, as the user, asks every few seconds and shows what is new as a notification of the desktop. The daemon tells
//! each account only what is about its own session, and only while that is in front. What it does next never depends on
//! whether anybody asked.

use tokio::net::UnixListener;
use tokio::sync::watch;

use crate::held_process::uptime_ticks;
use crate::notices::{NoticeFor, notices_of};
use crate::usage_today::serve_accounts;

pub use shown::show_notices;

/// Tell every account that connects which of `notices` are for it. Runs until its task is aborted.
pub async fn serve_notices(listener: UnixListener, notices: watch::Receiver<Vec<NoticeFor>>) {
    let own = |account| {
        let now = uptime_ticks()?;
        Some(notices_of(&notices.borrow(), account, now))
    };
    serve_accounts(listener, |account| own(account).unwrap_or_default()).await;
}

mod shown {
    use std::collections::BTreeMap;
    use std::io::{self, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use crate::notices::{News, Notice};
    use crate::session_bus::{Argument, Method, Named, SessionBus};

    /// How often to ask the daemon.
    const INTERVAL: Duration = Duration::from_secs(3);
    const PATIENCE: Duration = Duration::from_secs(1);
    /// Far above what a few notices need.
    const MAX_ANSWER_BYTES: u64 = 64 * 1024;

    /// The name that this program has on the session bus, so that there is one of it. It has no methods.
    const NAME: Method<'static> = Method {
        service: "com.exokomodo.vigil.Notices",
        path: "/com/exokomodo/vigil/Notices",
        interface: "com.exokomodo.vigil.Notices",
        member: "",
    };

    /// Has the desktop show it even if it shows nothing else for now.
    const CRITICAL: u8 = 2;
    const NORMAL: u8 = 1;

    /// How long a message is there that asks for nothing.
    const MESSAGE_SECS: u64 = 30;

    const fn of_the_desktop(member: &str) -> Method<'_> {
        Method {
            service: "org.freedesktop.Notifications",
            path: "/org/freedesktop/Notifications",
            interface: "org.freedesktop.Notifications",
            member,
        }
    }

    /// Show the notices of the daemon that listens at `socket`, until the session ends. `variable` reads the
    /// environment.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if there is no session bus, or once it has hung up or another program like this one has
    /// taken over.
    pub fn show_notices(
        socket: &Path,
        variable: impl Fn(&str) -> Option<String>,
    ) -> io::Result<()> {
        let account = std::fs::metadata("/proc/self")?.uid();
        let mut bus = SessionBus::connect(variable, account, NAME)?;
        let mut desktop = Shown::default();
        let mut failing = false;
        loop {
            let followed = match ask(socket) {
                Ok(notices) => desktop.follow(&mut bus, &notices),
                Err(err) => Err(err),
            };
            // Once, and not every few seconds. If it is the bus that is gone, the next call says so.
            if let (Err(err), false) = (&followed, failing) {
                tracing::warn!(error = %err, "notices of the daemon cannot be shown");
            }
            failing = followed.is_err();
            bus.next_call(INTERVAL)?;
        }
    }

    fn ask(socket: &Path) -> io::Result<Vec<Notice>> {
        let stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        let mut json = Vec::new();
        stream.take(MAX_ANSWER_BYTES).read_to_end(&mut json)?;
        read_notices(&json)
    }

    /// The notices in `json`, without those of a kind that this version does not know.
    pub(super) fn read_notices(json: &[u8]) -> io::Result<Vec<Notice>> {
        let all: Vec<serde_json::Value> = serde_json::from_slice(json)?;
        let known = all.into_iter();
        Ok(known
            .filter_map(|notice| serde_json::from_value(notice).ok())
            .collect())
    }

    /// The notifications on the desktop, by the ID of the notice.
    #[derive(Debug, Default)]
    pub(super) struct Shown(BTreeMap<String, Option<u32>>);

    impl Shown {
        /// Show those of `notices` that are new, and take away the notifications of the others.
        pub(super) fn follow<S: Read + Write>(
            &mut self,
            bus: &mut SessionBus<S>,
            notices: &[Notice],
        ) -> io::Result<()> {
            let is_over = |id: &String| notices.iter().all(|notice| notice.id != *id);
            let over: Vec<String> = self.0.keys().filter(|id| is_over(id)).cloned().collect();
            for id in over {
                if let Some(Some(number)) = self.0.remove(&id) {
                    let close = of_the_desktop("CloseNotification");
                    match bus.ask_with(&close, &[Argument::Number(number)]) {
                        // The desktop has taken it away itself.
                        Err(err) if err.kind() == io::ErrorKind::Other => {}
                        closed => drop(closed?),
                    }
                }
            }
            for notice in notices {
                if !self.0.contains_key(&notice.id) {
                    let number = show(bus, &notice.news)?;
                    self.0.insert(notice.id.clone(), number);
                }
            }
            Ok(())
        }
    }

    /// Show `news` and return the number that the desktop gave the notification.
    fn show<S: Read + Write>(bus: &mut SessionBus<S>, news: &News) -> io::Result<Option<u32>> {
        let (title, text, secs, urgency) = match news {
            News::Closing { app, secs_left } => (
                format!("{} closes in {secs_left} seconds", app.as_str()),
                "One of your limits applies to it now. Save your work.",
                *secs_left,
                CRITICAL,
            ),
            News::Ending { app, secs_left } => (
                format!(
                    "About {} minutes left for {}",
                    secs_left.div_ceil(60),
                    app.as_str()
                ),
                "One of your limits applies to it after that, and it will close.",
                MESSAGE_SECS,
                CRITICAL,
            ),
            News::Closed { app } => (
                format!("{} was closed", app.as_str()),
                "One of your limits applies to it now. You can ask for more time in the Vigil console, under Ask for \
                 Time in an App.",
                MESSAGE_SECS,
                NORMAL,
            ),
        };
        let shown_ms = i32::try_from(secs * 1_000).unwrap_or(i32::MAX);
        let hints = [
            ("urgency", Named::Byte(urgency)),
            // Asks the desktop not to keep it in a list of old ones, because it names an app. Not every desktop obeys.
            ("transient", Named::Flag(true)),
        ];
        let arguments = [
            Argument::Text("Vigil"),
            // It replaces none, and has no icon.
            Argument::Number(0),
            Argument::Text(""),
            Argument::Text(&title),
            Argument::Text(text),
            Argument::Texts(&[]),
            Argument::Named(&hints),
            Argument::Signed(shown_ms),
        ];
        bus.ask_with(&of_the_desktop("Notify"), &arguments)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::thread;

    use vigil_core::AppId;

    use super::shown::{Shown, read_notices};
    use crate::notices::{News, Notice};
    use crate::session_bus::Method;
    use crate::session_bus::testing::connected;

    const NAME: Method<'static> = Method {
        service: "org.example.Test",
        path: "/org/example/Test",
        interface: "org.example.Test",
        member: "",
    };

    fn notice(id: &str) -> Notice {
        Notice {
            id: id.to_owned(),
            news: News::Closing {
                app: AppId::try_from("supertux".to_owned()).expect("app id"),
                secs_left: 47,
            },
        }
    }

    #[test]
    fn news_of_a_kind_that_this_version_does_not_know_is_skipped_and_the_rest_is_shown() {
        let json = br#"[
            {"id":"a","kind":"closing","app":"supertux","secs_left":47},
            {"id":"b","kind":"from_a_newer_daemon","app":"supertux","more":[1]},
            {"id":"c"},
            {"id":"d","kind":"ending","app":"supertux","secs_left":290},
            {"id":"e","kind":"closed","app":"supertux"}
        ]"#;
        let read = read_notices(json).expect("a list");
        let ids: Vec<&str> = read.iter().map(|notice| notice.id.as_str()).collect();
        assert_eq!(ids, ["a", "d", "e"]);
        assert_eq!(read[0], notice("a"));
        let again = serde_json::to_vec(&read).expect("json");
        assert_eq!(read_notices(&again).expect("a list"), read);
        assert!(read_notices(b"{}").is_err());

        let (mut bus, mut peer) = connected(NAME);
        let showing = thread::spawn(move || {
            Shown::default().follow(&mut bus, &read).expect("shown");
        });
        for expected in [
            "supertux closes in 47 seconds",
            "About 5 minutes left for supertux",
            "supertux was closed",
        ] {
            let (serial, _, texts) = peer.asked();
            assert_eq!(texts[2], expected);
            peer.answer_number(serial, 1);
        }
        showing.join().expect("thread");
    }

    #[test]
    fn each_notice_is_shown_once_and_taken_away_when_it_is_over() {
        let (mut bus, mut peer) = connected(NAME);
        let showing = thread::spawn(move || {
            let mut shown = Shown::default();
            for notices in [
                vec![notice("a")],
                vec![notice("a")],
                vec![notice("b")],
                Vec::new(),
            ] {
                shown.follow(&mut bus, &notices).expect("shown");
            }
            // Nothing shows notifications, and then something does.
            let nobody = shown.follow(&mut bus, &[notice("c")]);
            assert_eq!(nobody.expect_err("refused").kind(), io::ErrorKind::Other);
            shown.follow(&mut bus, &[notice("c")]).expect("shown");
        });
        let mut members = Vec::new();
        for answer in [Some(7), None, Some(8), Some(0), None, Some(9)] {
            let (serial, member, texts) = peer.asked();
            if member == "Notify" {
                assert!(texts[2].starts_with("supertux closes in 47 "), "{texts:?}");
            }
            members.push(member);
            match answer {
                Some(number) => peer.answer_number(serial, number),
                None => peer.refuse(serial),
            }
        }
        showing.join().expect("thread");
        let (show, close) = ("Notify", "CloseNotification");
        assert_eq!(members, [show, close, show, close, show, show]);
    }
}
