//! The socket on which the daemon offers its notices ([`crate::notices`]), and the program that shows them.
//!
//! The daemon has an account of its own and no way to the desktop of the user. `vigil-daemon show-notices` runs in the
//! session, as the user, asks every few seconds and shows what is new as a notification of the desktop. The daemon tells
//! each account only what is about its own session, and only while that is in front. What it closes never depends on
//! whether anybody asked.
//!
//! The message that an app was closed can have a button that asks the ally to get in touch
//! ([`ally_requests`](crate::ally_requests)). A press on it goes back over the same socket.

use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::ally_requests::{AllyCall, AllyQuestion, call};
use crate::browser_link::serve_each;
use crate::held_process::uptime_ticks;
use crate::notices::{NoticeFor, notices_of};

pub use shown::show_notices;

/// Longest wait for the other side to read or write.
const PATIENCE: Duration = Duration::from_secs(1);

/// How long to wait for a question. An earlier `show-notices` has none and does not say so.
const WAIT_FOR_QUESTION: Duration = Duration::from_millis(100);

const MAX_QUESTION_BYTES: u64 = 64;

/// What somebody who connects can write before they stop writing. Nothing asks for the notices.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    /// Whether to ask the ally to get in touch, or only what became of that.
    ally: AllyQuestion,
}

/// Tell every account that connects which of `notices` are for it, or put its question for the ally to `calls`. Runs
/// until its task is aborted.
pub async fn serve_notices(
    listener: UnixListener,
    notices: watch::Receiver<Vec<NoticeFor>>,
    calls: mpsc::Sender<AllyCall>,
) {
    serve_each(listener, |mut stream, peer| {
        let (notices, calls, account) = (notices.clone(), calls.clone(), peer.uid());
        async move {
            let answer = if let Some(Question { ally }) = read_question(&mut stream).await? {
                serde_json::to_vec(&call(&calls, account, ally).await)?
            } else {
                let own = uptime_ticks().map(|now| notices_of(&notices.borrow(), account, now));
                serde_json::to_vec(&own.unwrap_or_default())?
            };
            timeout(PATIENCE, stream.write_all(&answer)).await?
        }
    })
    .await;
}

async fn read_question(stream: &mut UnixStream) -> io::Result<Option<Question>> {
    let mut json = Vec::new();
    let Ok(read) = timeout(WAIT_FOR_QUESTION, stream.read_buf(&mut json)).await else {
        return Ok(None);
    };
    if read? == 0 {
        return Ok(None);
    }
    let mut rest = stream.take(MAX_QUESTION_BYTES);
    timeout(PATIENCE, rest.read_to_end(&mut json)).await??;
    Ok(Some(serde_json::from_slice(&json)?))
}

mod shown {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::mpsc::{Receiver, TryRecvError, channel};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{PATIENCE, Question};
    use crate::ally_requests::{AllyAnswer, AllyQuestion, AllyState, GAP_SECS};
    use crate::notices::{News, Notice};
    use crate::session_bus::{Argument, Method, Named, SessionBus, Signal};

    /// How often to ask the daemon.
    const INTERVAL: Duration = Duration::from_secs(3);
    /// How often to look whether there is an answer to a press.
    const SOON: Duration = Duration::from_millis(250);
    /// How long the daemon may take for a question for the ally. It may have to wait for the server.
    const ALLY_PATIENCE: Duration = Duration::from_secs(20);
    /// Far above what a few notices need.
    const MAX_ANSWER_BYTES: u64 = 64 * 1024;

    /// The name that this program has on the session bus, so that there is one of it. It has no methods.
    const NAME: Method<'static> = Method {
        service: "com.exokomodo.vigil.Notices",
        path: "/com/exokomodo/vigil/Notices",
        interface: "com.exokomodo.vigil.Notices",
        member: "",
    };

    /// Has the desktop show it even if it shows nothing else for now, and until somebody takes it away.
    const CRITICAL: u8 = 2;
    const NORMAL: u8 = 1;

    /// How long a message is there that asks for nothing.
    const MESSAGE_SECS: u64 = 30;

    /// How long a message is there that somebody has to have time for.
    const LONG_MESSAGE_SECS: u64 = 60;

    /// The programs that draw a button with its words on it, by the name that they give themselves. Others say that they
    /// have actions too, but show none, or take a click anywhere on the message for one.
    const WITH_BUTTONS: [&str; 4] = ["gnome-shell", "cinnamon", "Plasma", "Xfce Notify Daemon"];

    /// What the desktop calls the button, and the words on it.
    const ASK: [&str; 2] = ["ask-ally", "Ask my ally to get in touch"];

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
        let mut desktop = Shown::new(&mut bus);
        let mut failing = false;
        loop {
            let followed = match ask(socket) {
                Ok(notices) => desktop.follow(&mut bus, &notices),
                Err(err) => Err(err),
            };
            let told = desktop.tell(&mut bus);
            let followed = followed.and(told);
            // Once, and not every few seconds. If it is the bus that is gone, the next call says so.
            if let (Err(err), false) = (&followed, failing) {
                tracing::warn!(error = %err, "notices of the daemon cannot be shown");
            }
            failing = followed.is_err();
            let patience = if desktop.asking.is_some() {
                SOON
            } else {
                INTERVAL
            };
            if let Some(signal) = bus.next_signal(patience)?
                && desktop.is_press(&mut bus, &signal)?
            {
                desktop.asking = Some(ask_ally_beside(socket));
                if let Err(err) = desktop.say_asking(&mut bus, signal.number) {
                    tracing::warn!(error = %err, "the desktop does not show what a press does");
                }
            }
        }
    }

    fn ask(socket: &Path) -> io::Result<Vec<Notice>> {
        let stream = UnixStream::connect(socket)?;
        // There is no question, so the daemon need not wait for one.
        stream.shutdown(Shutdown::Write)?;
        read_notices(&read_answer(&stream, PATIENCE)?)
    }

    fn read_answer(stream: &UnixStream, patience: Duration) -> io::Result<Vec<u8>> {
        stream.set_read_timeout(Some(patience))?;
        let mut json = Vec::new();
        stream.take(MAX_ANSWER_BYTES).read_to_end(&mut json)?;
        Ok(json)
    }

    /// What became of a press, or `None` if nobody knows.
    pub(super) type Became = Option<AllyAnswer>;

    /// Ask in a thread of its own, because notices go on meanwhile.
    fn ask_ally_beside(socket: &Path) -> Receiver<Became> {
        let (sender, became) = channel();
        let socket = socket.to_owned();
        std::thread::spawn(move || {
            // Whoever waits for it may be gone.
            let _ = sender.send(ask_ally(&socket, ALLY_PATIENCE));
        });
        became
    }

    /// Have the daemon at `socket` ask the ally, and say what became of it.
    pub(super) fn ask_ally(socket: &Path, patience: Duration) -> Became {
        let Ok(stream) = put_question(socket, AllyQuestion::Ask) else {
            return Some(AllyAnswer::UNAVAILABLE);
        };
        read_ally_answer(&stream, patience).or_else(|| {
            // It may have come through all the same.
            let stream = put_question(socket, AllyQuestion::Status).ok()?;
            let answer = read_ally_answer(&stream, patience)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
            let is_recent = answer.asked_at?.abs_diff(now) < GAP_SECS;
            is_recent.then_some(answer)
        })
    }

    /// An error means that the daemon did not get the whole question, and so does nothing.
    fn put_question(socket: &Path, ally: AllyQuestion) -> io::Result<UnixStream> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_write_timeout(Some(PATIENCE))?;
        stream.write_all(&serde_json::to_vec(&Question { ally })?)?;
        stream.shutdown(Shutdown::Write)?;
        Ok(stream)
    }

    fn read_ally_answer(stream: &UnixStream, patience: Duration) -> Became {
        let json = read_answer(stream, patience).ok()?;
        serde_json::from_slice(&json).ok()
    }

    /// The title and the text about what became of a press. They claim no more than is known.
    pub(super) const fn words_for(became: Became) -> (&'static str, &'static str) {
        let Some(AllyAnswer { state, is_new, .. }) = became else {
            return (
                "Vigil doesn't know whether that worked",
                "Your ally may not have it. Please write or call.",
            );
        };
        match (state, is_new) {
            (AllyState::Sent, true) => (
                "Your request was sent",
                "It is where your ally can see it. Vigil can't tell when they will read it. If you need somebody right \
                 now, write or call too.",
            ),
            (AllyState::Sent, false) => (
                "You asked a short while ago",
                "That request was sent. It is where your ally can see it. Vigil can't tell whether they have read it.",
            ),
            (AllyState::Waiting, true) => (
                "Vigil will send this later",
                "It can't reach the server right now. Your request is saved on this computer and goes out by itself. \
                 Your ally does not know yet, so write or call if you can.",
            ),
            (AllyState::Waiting, false) => (
                "You asked before, and it is not sent yet",
                "It goes out by itself once Vigil reaches the server. Your ally does not know yet, so write or call if \
                 you can.",
            ),
            (AllyState::Refused, _) => (
                "This did not reach your ally",
                "The Vigil server did not take it. Vigil will try again, but please don't wait for that. Write or call \
                 instead.",
            ),
            (AllyState::None | AllyState::Unavailable, _) => (
                "Vigil can't ask for you right now",
                "Nothing was sent or saved. You can still write to somebody yourself.",
            ),
        }
    }

    /// The notices in `json`, without those of a kind that this version does not know.
    pub(super) fn read_notices(json: &[u8]) -> io::Result<Vec<Notice>> {
        let all: Vec<serde_json::Value> = serde_json::from_slice(json)?;
        let known = all.into_iter();
        Ok(known
            .filter_map(|notice| serde_json::from_value(notice).ok())
            .collect())
    }

    /// What is on the desktop.
    #[derive(Debug, Default)]
    pub(super) struct Shown {
        /// The notifications, by the ID of the notice.
        notices: BTreeMap<String, Option<u32>>,
        /// Whether the bus passes on a press of a button.
        hears_presses: bool,
        /// The notifications with a button that was not pressed.
        with_button: BTreeSet<u32>,
        /// Brings what became of a press.
        pub(super) asking: Option<Receiver<Became>>,
        /// What became of it, until the desktop shows it.
        became: Option<Became>,
        /// The notification about it, and when to take it away.
        about_press: Option<(u32, Instant)>,
    }

    impl Shown {
        pub(super) fn new<S: Read + Write>(bus: &mut SessionBus<S>) -> Self {
            let heard = bus.follow_signal(of_the_desktop("ActionInvoked"));
            if let Err(err) = &heard {
                tracing::warn!(error = %err, "there is no button to ask the ally");
            }
            Self {
                hears_presses: heard.is_ok(),
                ..Self::default()
            }
        }

        /// Show those of `notices` that are new, and take away the notifications of the others.
        pub(super) fn follow<S: Read + Write>(
            &mut self,
            bus: &mut SessionBus<S>,
            notices: &[Notice],
        ) -> io::Result<()> {
            let is_over = |id: &String| notices.iter().all(|notice| notice.id != *id);
            let over: Vec<String> = self
                .notices
                .keys()
                .filter(|id| is_over(id))
                .cloned()
                .collect();
            for id in over {
                if let Some(Some(number)) = self.notices.remove(&id) {
                    self.with_button.remove(&number);
                    take_away(bus, number)?;
                }
            }
            for notice in notices {
                if !self.notices.contains_key(&notice.id) {
                    let has_button = matches!(
                        notice.news,
                        News::Closed {
                            asks_ally: true,
                            ..
                        }
                    ) && self.hears_presses
                        && has_buttons(bus);
                    let number = show(bus, &message_for(&notice.news, has_button))?;
                    self.with_button.extend(number.filter(|_| has_button));
                    self.notices.insert(notice.id.clone(), number);
                }
            }
            Ok(())
        }

        /// Whether `signal` is a press on a button of ours. Each counts once, and none while an answer is awaited.
        pub(super) fn is_press<S: Read + Write>(
            &mut self,
            bus: &mut SessionBus<S>,
            signal: &Signal,
        ) -> io::Result<bool> {
            Ok(self.asking.is_none()
                && signal.text == ASK[0]
                && self.with_button.contains(&signal.number)
                // Not another program that says so.
                && bus.has_name(&signal.sender, of_the_desktop("").service)?
                && self.with_button.remove(&signal.number))
        }

        /// Say that the press on the notification `pressed` does something.
        pub(super) fn say_asking<S: Read + Write>(
            &mut self,
            bus: &mut SessionBus<S>,
            pressed: u32,
        ) -> io::Result<()> {
            // Most desktops have taken it away with the press.
            for number in self.notices.values_mut().filter(|n| **n == Some(pressed)) {
                *number = None;
            }
            let removed = take_away(bus, pressed);
            self.say(bus, "Asking\u{2026}", "Vigil is sending your request.")?;
            removed
        }

        /// Say what became of a press once that is known, and take the message away when its time is over.
        pub(super) fn tell<S: Read + Write>(&mut self, bus: &mut SessionBus<S>) -> io::Result<()> {
            if let Some(asking) = &self.asking {
                self.became = match asking.try_recv() {
                    Ok(became) => Some(became),
                    Err(TryRecvError::Disconnected) => Some(None),
                    Err(TryRecvError::Empty) => return Ok(()),
                };
                self.asking = None;
            }
            if let Some(became) = self.became {
                let (title, text) = words_for(became);
                self.say(bus, title, text)?;
                self.became = None;
            }
            if let Some((number, until)) = self.about_press
                && Instant::now() >= until
            {
                self.about_press = None;
                take_away(bus, number)?;
            }
            Ok(())
        }

        /// Show a message about a press in place of the last one.
        fn say<S: Read + Write>(
            &mut self,
            bus: &mut SessionBus<S>,
            title: &str,
            text: &str,
        ) -> io::Result<()> {
            if let Some((number, _)) = self.about_press.take() {
                take_away(bus, number)?;
            }
            let number = show(
                bus,
                &Message {
                    title: title.to_owned(),
                    text: text.to_owned(),
                    secs: LONG_MESSAGE_SECS,
                    // GNOME shows any other for four seconds.
                    urgency: CRITICAL,
                    has_button: false,
                },
            )?;
            let until = Instant::now() + Duration::from_secs(LONG_MESSAGE_SECS);
            self.about_press = number.map(|number| (number, until));
            Ok(())
        }
    }

    fn take_away<S: Read + Write>(bus: &mut SessionBus<S>, number: u32) -> io::Result<()> {
        let close = of_the_desktop("CloseNotification");
        match bus.ask_with(&close, &[Argument::Number(number)]) {
            // The desktop has taken it away itself.
            Err(err) if err.kind() == io::ErrorKind::Other => Ok(()),
            closed => closed.map(drop),
        }
    }

    /// Whether the program that shows notifications now is known to draw buttons.
    fn has_buttons<S: Read + Write>(bus: &mut SessionBus<S>) -> bool {
        let mut texts = |member| {
            let texts = bus.ask_texts(&of_the_desktop(member));
            // If it does not say, it gets no button.
            texts.unwrap_or_default()
        };
        let name = texts("GetServerInformation").into_iter().next();
        name.is_some_and(|name| WITH_BUTTONS.contains(&name.as_str()))
            && texts("GetCapabilities").iter().any(|has| has == "actions")
    }

    /// A notification.
    pub(super) struct Message {
        pub(super) title: String,
        pub(super) text: String,
        secs: u64,
        urgency: u8,
        /// Whether it has the button [`ASK`].
        has_button: bool,
    }

    pub(super) fn message_for(news: &News, has_button: bool) -> Message {
        let (title, text, secs, urgency) = match news {
            News::Closing { app, secs_left } => (
                format!("{} closes in {secs_left} seconds", app.as_str()),
                "One of your rules applies to it now. Save your work.",
                *secs_left,
                CRITICAL,
            ),
            News::Ending { app, secs_left } => (
                format!(
                    "About {} minutes left for {}",
                    secs_left.div_ceil(60),
                    app.as_str()
                ),
                "One of your rules applies to it after that, and it will close.",
                MESSAGE_SECS,
                CRITICAL,
            ),
            News::Closed { app, always, .. } => (
                format!("{} was closed", app.as_str()),
                if *always {
                    "Your rules do not allow this app. You can ask your ally for it in the Vigil console."
                } else {
                    "One of your rules applies now. You can ask for more time in the Vigil console."
                },
                if has_button {
                    LONG_MESSAGE_SECS
                } else {
                    MESSAGE_SECS
                },
                // GNOME hides the button of any other, and takes it away after four seconds.
                if has_button { CRITICAL } else { NORMAL },
            ),
        };
        let about_button = if has_button {
            // GNOME's list of notifications cuts off what comes after six lines. The end has to be what matters least.
            "\nTo talk, press the button. That does not say that an app was closed. Vigil may report that separately. \
             All your allies see that you want to talk, when you asked, and that it came from one of your devices, \
             marked \"tempted\"."
        } else {
            ""
        };
        Message {
            title,
            text: format!("{text}{about_button}"),
            secs,
            urgency,
            has_button,
        }
    }

    /// Show `message` and return the number that the desktop gave the notification.
    fn show<S: Read + Write>(
        bus: &mut SessionBus<S>,
        message: &Message,
    ) -> io::Result<Option<u32>> {
        let shown_ms = i32::try_from(message.secs * 1_000).unwrap_or(i32::MAX);
        let hints = [
            ("urgency", Named::Byte(message.urgency)),
            // Asks the desktop not to keep it in a list of old ones, because it can name an app. Not every desktop obeys.
            ("transient", Named::Flag(true)),
        ];
        let arguments = [
            Argument::Text("Vigil"),
            // It replaces none, and has no icon.
            Argument::Number(0),
            Argument::Text(""),
            Argument::Text(&message.title),
            Argument::Text(&message.text),
            Argument::Texts(if message.has_button { &ASK } else { &[] }),
            Argument::Named(&hints),
            Argument::Signed(shown_ms),
        ];
        bus.ask_with(&of_the_desktop("Notify"), &arguments)
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::Path;
    use std::sync::mpsc::channel;
    use std::thread;

    use vigil_core::AppId;

    use super::shown::{Became, Shown, ask_ally, message_for, read_notices, words_for};
    use super::*;
    use crate::ally_requests::{AllyAnswer, AllyState, ally_calls};
    use crate::notices::{News, Notice};
    use crate::session_bus::testing::{Peer, connected};
    use crate::session_bus::{Method, SessionBus};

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
            {"id":"e","kind":"closed","app":"supertux"},
            {"id":"f","kind":"closed","app":"supertux","always":true,"from_a_newer_daemon":1}
        ]"#;
        let read = read_notices(json).expect("a list");
        let ids: Vec<&str> = read.iter().map(|notice| notice.id.as_str()).collect();
        assert_eq!(ids, ["a", "d", "e", "f"]);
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

    const DESKTOP: &str = ":1.7";
    const PRESSED: Method<'static> = Method {
        service: "org.freedesktop.Notifications",
        path: "/org/freedesktop/Notifications",
        interface: "org.freedesktop.Notifications",
        member: "ActionInvoked",
    };

    fn closed(id: &str, asks_ally: bool) -> Notice {
        Notice {
            id: id.to_owned(),
            news: News::Closed {
                app: AppId::try_from("supertux".to_owned()).expect("app id"),
                asks_ally,
                always: false,
            },
        }
    }

    #[test]
    fn the_message_about_a_closed_app_fits_and_speaks_of_time_only_if_time_was_the_reason() {
        for always in [false, true] {
            let news = News::Closed {
                app: AppId::try_from("gnome-calculator".to_owned()).expect("app id"),
                asks_ally: true,
                always,
            };
            for has_button in [false, true] {
                let message = message_for(&news, has_button);
                assert_eq!(message.title, "gnome-calculator was closed");
                let text = message.text;
                assert_eq!(text.contains("more time"), !always, "{text}");
                // What GNOME's list of notifications shows of the older text, which was too long, was about 320 characters.
                assert!(text.len() <= 310, "{}: {text}", text.len());
                let promise =
                    "That does not say that an app was closed. Vigil may report that separately.";
                let end = text.find(promise).map(|at| at + promise.len());
                assert_eq!(end.is_some(), has_button);
                assert!(end.is_none_or(|end| end <= 200), "{text}");
            }
        }
    }

    fn answer(state: AllyState, is_new: bool) -> AllyAnswer {
        AllyAnswer {
            state,
            asked_at: Some(1_797_600_000),
            is_new,
        }
    }

    #[test]
    fn only_a_program_that_draws_buttons_gets_one_and_only_if_the_daemon_offers_it() {
        let all = ["body", "actions"];
        for (offered, listens, name, abilities, has_button) in [
            (true, true, Some("gnome-shell"), Some(&all[..]), true),
            (true, true, Some("cinnamon"), Some(&all), true),
            (true, true, Some("Plasma"), Some(&all), true),
            (true, true, Some("Xfce Notify Daemon"), Some(&all), true),
            (true, true, Some("Plasma"), Some(&["body"]), false),
            (true, true, Some("Plasma"), None, false),
            (true, true, Some("dunst"), None, false),
            (true, true, Some("mako"), None, false),
            (true, true, Some("quickshell"), None, false),
            (true, true, None, None, false),
            (true, false, None, None, false),
            (false, true, None, None, false),
        ] {
            let (mut bus, mut peer) = connected(NAME);
            let showing = thread::spawn(move || {
                let mut shown = Shown::new(&mut bus);
                shown
                    .follow(&mut bus, &[closed("a", offered)])
                    .expect("shown");
            });
            let (serial, member, _) = peer.asked();
            assert_eq!(member, "AddMatch");
            if listens {
                peer.answer(serial, "");
            } else {
                peer.refuse(serial);
            }
            if offered && listens {
                let (serial, member, _) = peer.asked();
                assert_eq!(member, "GetServerInformation");
                match name {
                    Some(name) => peer.answer_texts(serial, &[name, "vendor", "1", "1.2"], false),
                    None => peer.refuse(serial),
                }
                if ["gnome-shell", "cinnamon", "Plasma", "Xfce Notify Daemon"]
                    .iter()
                    .any(|known| Some(*known) == name)
                {
                    let (serial, member, _) = peer.asked();
                    assert_eq!(member, "GetCapabilities");
                    match abilities {
                        Some(abilities) => peer.answer_texts(serial, abilities, true),
                        None => peer.refuse(serial),
                    }
                }
            }
            let (serial, member, texts) = peer.asked();
            assert_eq!(member, "Notify");
            assert_eq!(texts[2], "supertux was closed");
            let button = ["ask-ally", "Ask my ally to get in touch"];
            assert_eq!(
                texts[4..],
                button[..if has_button { 2 } else { 0 }],
                "{name:?}"
            );
            assert_eq!(texts[3].contains("press the button"), has_button);
            peer.answer_number(serial, 1);
            showing.join().expect("thread");
        }
    }

    /// Show a message with a button as notification 7, and let the desktop answer that it is `:1.7`.
    fn with_button() -> (thread::JoinHandle<(SessionBus, Shown)>, Peer) {
        let (mut bus, mut peer) = connected(NAME);
        let showing = thread::spawn(move || {
            let mut shown = Shown::new(&mut bus);
            shown.follow(&mut bus, &[closed("a", true)]).expect("shown");
            (bus, shown)
        });
        let (serial, ..) = peer.asked();
        peer.answer(serial, "");
        let (serial, ..) = peer.asked();
        peer.answer_texts(serial, &["Plasma", "KDE", "6", "1.2"], false);
        let (serial, ..) = peer.asked();
        peer.answer_texts(serial, &["actions"], true);
        let (serial, ..) = peer.asked();
        peer.answer_number(serial, 7);
        (showing, peer)
    }

    #[test]
    fn only_a_press_on_our_button_that_the_desktop_reports_counts_and_only_once() {
        let (showing, mut peer) = with_button();
        let (mut bus, mut shown) = showing.join().expect("thread");
        for (sender, number, text) in [
            (DESKTOP, 8, "ask-ally"),
            (DESKTOP, 7, "default"),
            (DESKTOP, 7, ""),
            (":1.9", 7, "ask-ally"),
            (DESKTOP, 7, "ask-ally"),
            (DESKTOP, 7, "ask-ally"),
        ] {
            peer.signal_with(sender, &PRESSED, number, text);
        }
        let pressing = thread::spawn(move || {
            [(); 6].map(|()| {
                let signal = bus.next_signal(Duration::from_secs(20)).expect("bus");
                shown
                    .is_press(&mut bus, &signal.expect("a signal"))
                    .expect("bus")
            })
        });
        // The bus is asked who the desktop is for the two that could be a press.
        for _ in 0..2 {
            let (serial, member, _) = peer.asked();
            assert_eq!(member, "GetNameOwner");
            peer.answer(serial, DESKTOP);
        }
        let counted = pressing.join().expect("thread");
        assert_eq!(counted, [false, false, false, false, true, false]);
    }

    #[test]
    fn what_became_of_a_press_is_shown_once_known_also_if_the_desktop_fails_at_first() {
        let (showing, mut peer) = with_button();
        let (mut bus, mut shown) = showing.join().expect("thread");
        let telling = thread::spawn(move || {
            let (sender, became) = channel();
            shown.asking = Some(became);
            shown.say_asking(&mut bus, 7).expect("shown");
            shown.tell(&mut bus).expect("nothing to say yet");
            sender
                .send(Some(answer(AllyState::Sent, true)))
                .expect("it waits");
            assert!(shown.tell(&mut bus).is_err());
            shown.tell(&mut bus).expect("shown");
            shown.tell(&mut bus).expect("nothing new");
            // The notice is over. Its notification is gone already.
            shown.follow(&mut bus, &[]).expect("nothing to take away");
            shown.asking = Some(channel().1);
            shown.tell(&mut bus).expect("shown");
        });
        for (member, title, number) in [
            ("CloseNotification", None, Some(0)),
            ("Notify", Some("Asking\u{2026}"), Some(8)),
            ("CloseNotification", None, Some(0)),
            ("Notify", Some("Your request was sent"), None),
            ("Notify", Some("Your request was sent"), Some(9)),
            ("CloseNotification", None, Some(0)),
            (
                "Notify",
                Some("Vigil doesn't know whether that worked"),
                Some(10),
            ),
        ] {
            let (serial, asked, texts) = peer.asked();
            assert_eq!(asked, member);
            assert_eq!(texts.get(2).map(String::as_str), title);
            match number {
                Some(number) => peer.answer_number(serial, number),
                None => peer.refuse(serial),
            }
        }
        telling.join().expect("thread");
    }

    #[test]
    fn the_words_say_sent_only_if_the_server_has_it() {
        let states = [
            AllyState::None,
            AllyState::Waiting,
            AllyState::Refused,
            AllyState::Unavailable,
        ];
        let others = states.map(|state| [true, false].map(|new| Some(answer(state, new))));
        for became in others.into_iter().flatten().chain([None]) {
            let (title, text) = words_for(became);
            let words = format!("{title} {text}");
            assert!(!words.contains("was sent."), "{words}");
            assert!(!words.starts_with("Your request was sent"), "{words}");
            assert!(!words.contains("can see it"), "{words}");
        }
        let sent = words_for(Some(answer(AllyState::Sent, true)));
        assert_eq!(sent.0, "Your request was sent");
        assert!(sent.1.contains("can't tell when they will read it"));
    }

    /// The daemon's socket, and what it is asked.
    struct Daemon {
        path: std::path::PathBuf,
        calls: mpsc::Receiver<AllyCall>,
        _notices: watch::Sender<Vec<NoticeFor>>,
        _dir: tempfile::TempDir,
    }

    fn daemon() -> Daemon {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("notices.sock");
        let listener = UnixListener::bind(&path).expect("listen");
        let (sender, calls) = ally_calls();
        let (notices, shown) = watch::channel(Vec::new());
        tokio::spawn(serve_notices(listener, shown, sender));
        Daemon {
            path,
            calls,
            _notices: notices,
            _dir: dir,
        }
    }

    async fn became(path: &Path, patience: Duration) -> Became {
        let path = path.to_owned();
        let asked = tokio::task::spawn_blocking(move || ask_ally(&path, patience));
        asked.await.expect("thread")
    }

    const LONG: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn a_press_goes_to_the_daemon_and_the_answer_comes_back() {
        let mut daemon = daemon();
        let path = daemon.path.clone();
        let asking = tokio::spawn(async move { became(&path, LONG).await });
        let call = daemon.calls.recv().await.expect("a question");
        assert_eq!(call.question, AllyQuestion::Ask);
        // Others get their notices meanwhile.
        let mut other = UnixStream::connect(&daemon.path).await.expect("connect");
        let mut json = String::new();
        other.read_to_string(&mut json).await.expect("read");
        assert_eq!(json, "[]", "an earlier version writes nothing and waits");
        let sent = answer(AllyState::Sent, true);
        call.answer.send(sent).expect("it waits");
        assert_eq!(asking.await.expect("task"), Some(sent));
        assert!(daemon.calls.try_recv().is_err());
    }

    #[tokio::test]
    async fn without_an_answer_nobody_knows_and_without_a_daemon_nothing_was_sent() {
        let mut daemon = daemon();
        let now = std::time::UNIX_EPOCH.elapsed().expect("time").as_secs();
        let short = Duration::from_millis(300);
        for (asked_at, is_known) in [
            (Some(now), true),
            (Some(now - 86_400), false),
            (None, false),
        ] {
            let path = daemon.path.clone();
            let asking = tokio::spawn(async move { became(&path, short).await });
            let first = daemon.calls.recv().await.expect("a question");
            assert_eq!(first.question, AllyQuestion::Ask);
            // It is held for too long. Then the program asks what became of it.
            let second = daemon.calls.recv().await.expect("a question");
            assert_eq!(second.question, AllyQuestion::Status);
            let state = if asked_at.is_some() {
                AllyState::Waiting
            } else {
                AllyState::None
            };
            let known = AllyAnswer {
                state,
                asked_at,
                is_new: false,
            };
            second.answer.send(known).expect("it waits");
            let expected = is_known.then_some(known);
            assert_eq!(asking.await.expect("task"), expected);
        }
        let nobody = daemon.path.with_file_name("nobody.sock");
        assert_eq!(became(&nobody, short).await, Some(AllyAnswer::UNAVAILABLE));
    }

    #[tokio::test]
    async fn other_words_reach_nobody_and_get_no_answer() {
        let mut daemon = daemon();
        for wrong in [
            r#"{"ally":"example.com"}"#,
            r#"{"ally":"ask","app":"supertux"}"#,
            r#"{"ally":"ask""#,
            r#""ask""#,
            &format!(r#"{{"ally":{}"ask"}}"#, " ".repeat(500)),
        ] {
            let mut stream = UnixStream::connect(&daemon.path).await.expect("connect");
            stream.write_all(wrong.as_bytes()).await.expect("write");
            stream.shutdown().await.expect("shutdown");
            let mut answer = Vec::new();
            // If it did not read everything, the connection ends with an error.
            let _ = stream.read_to_end(&mut answer).await;
            assert_eq!(answer, b"");
            assert!(daemon.calls.try_recv().is_err());
        }
    }
}
