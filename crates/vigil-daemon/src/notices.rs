//! Notices that an app will be closed: which process got one, for which limit or curfew, and when.
//!
//! A process that ran before its app was denied gets one notice for each limit or curfew, and [`NOTICE_TIME`] from
//! there. That time runs by the kernel's clock and through a restart of the daemon, whether anybody shows the notice or
//! not. `vigil-daemon show-notices` shows it ([`crate::notice_link`]).
//!
//! Times are hundredths of a second since the computer started, as in [`crate::app_closing`].

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{AppId, CloseOrder};

use crate::held_process::FrontProcess;
use crate::usage::FrontWindow;

/// How long an app may go on after its notice.
pub const NOTICE_TIME: Duration = Duration::from_secs(60);

const SECOND: u64 = 100;
const LENGTH: u64 = NOTICE_TIME.as_secs() * SECOND;

/// After the notice an app needs this long at most to be closed, if nothing goes wrong. Until then its use does not go
/// past the limit.
const TIME_TO_END: u64 = 30 * SECOND;

/// How many processes that were in front are remembered.
const MOST_SEEN: usize = 32;

/// Where the daemon listens unless it is told otherwise.
pub const DEFAULT_NOTICE_SOCKET: &str = "/run/vigil/notices.sock";

/// Something to tell the user, as the program that shows it gets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// The same for as long as the notice is about the same thing, so that it is shown once.
    pub id: String,
    /// What to tell.
    #[serde(flatten)]
    pub news: News,
}

/// What a [`Notice`] says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum News {
    /// An app will be closed.
    Closing {
        /// The app.
        app: AppId,
        /// How many seconds are left.
        secs_left: u64,
    },
    /// A limit, a curfew or the end of a grant will apply to an app that runs.
    Ending {
        /// The app.
        app: AppId,
        /// How many seconds are left until then.
        secs_left: u64,
    },
    /// An app was closed.
    Closed {
        /// The app.
        app: AppId,
        /// Whether to offer a button that asks the ally to get in touch.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        asks_ally: bool,
        /// Whether the rules always close it, and not only when a time is over.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        always: bool,
        /// The address of the console, in which the user can ask for the app or for more time.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        console: Option<String>,
    },
}

impl News {
    /// The app that it is about.
    #[must_use]
    pub const fn app(&self) -> &AppId {
        match self {
            Self::Closing { app, .. } | Self::Ending { app, .. } | Self::Closed { app, .. } => app,
        }
    }
}

/// Which [`News`] it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    Closing,
    Ending,
    Closed,
}

/// A notice for one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeFor {
    /// The account whose session it is about.
    pub(crate) account: u32,
    pub(crate) id: String,
    pub(crate) app: AppId,
    pub(crate) what: What,
    /// When what it says happens.
    pub(crate) until: u64,
    /// Up to when the user can see it.
    pub(crate) shown_until: u64,
    /// Whether the account may ask its ally to get in touch.
    pub(crate) asks_ally: bool,
    /// Whether the rules always close the app.
    pub(crate) always: bool,
}

/// The address of the console on the server at `server_url`, as a browser can open it. `None` if that is no web address.
/// A name and a password in it are left out.
#[must_use]
pub fn console_address(server_url: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(server_url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some(url.into())
}

/// The notices in `all` that `account` gets at `now`. It hears nothing of the others, not even that there are any.
/// `console` is the address of the console, if it is known.
#[must_use]
pub fn notices_of(all: &[NoticeFor], account: u32, now: u64, console: Option<&str>) -> Vec<Notice> {
    let own = all
        .iter()
        .filter(|notice| notice.account == account && now < notice.shown_until);
    own.map(|notice| {
        let app = notice.app.clone();
        let secs_left = notice.until.saturating_sub(now).div_ceil(SECOND);
        Notice {
            id: notice.id.clone(),
            news: match notice.what {
                What::Closing => News::Closing { app, secs_left },
                What::Ending => News::Ending { app, secs_left },
                What::Closed => News::Closed {
                    app,
                    asks_ally: notice.asks_ally,
                    always: notice.always,
                    console: console.map(str::to_owned),
                },
            },
        }
    })
    .collect()
}

/// How far a notice is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The app may go on for now.
    Running,
    /// The time is over.
    Over,
}

/// A notice that was given.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Given {
    id: String,
    order: CloseOrder,
    app: AppId,
    /// The ID of the limit or curfew.
    limit_id: String,
    /// Whether only the window belongs to the app.
    only_window: bool,
    began: u64,
    /// The account whose session the window is in.
    account: Option<u32>,
    /// The process. `None` after a restart, until a look finds it.
    #[serde(skip)]
    process: Option<FrontProcess>,
    /// Whether the limit or curfew denied the app at the last look.
    #[serde(skip)]
    is_denied: bool,
    /// When the process was last to be closed while something else was in front.
    #[serde(skip)]
    tried_at: u64,
}

impl Given {
    fn is_for(&self, order: &CloseOrder, app: &AppId) -> bool {
        is_same_process(&self.order, order) && self.app == *app
    }

    const fn until(&self) -> u64 {
        self.began + LENGTH
    }

    /// Whether the process still runs. Finds it again after a restart.
    fn still_runs(&mut self) -> bool {
        if let Some(process) = &self.process {
            return !process.has_ended();
        }
        let Some(process) = FrontProcess::open(self.order.pid) else {
            return false;
        };
        let found = process.order.as_ref();
        let runs = found.is_some_and(|order| is_same_process(order, &self.order));
        if found == Some(&self.order) {
            self.process = Some(process);
        }
        runs
    }
}

/// A process, as one app, that had a notice or is to get one.
#[derive(Debug, Clone)]
pub struct Noticed {
    /// The process.
    pub process: FrontProcess,
    /// The order that would end it.
    pub order: CloseOrder,
    /// The app.
    pub app: AppId,
    account: Option<u32>,
    tried_at: u64,
}

/// A process that was in front as an app which some strict limit or curfew covers.
#[derive(Debug, Clone)]
struct Seen {
    process: FrontProcess,
    order: CloseOrder,
    app: AppId,
}

/// The notices of all processes that still run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Notices {
    given: Vec<Given>,
    /// The account whose session was last seen in front.
    #[serde(skip)]
    in_front: Option<u32>,
    /// The processes that may get a notice while they are not in front. The one seen last comes last.
    #[serde(skip)]
    seen: Vec<Seen>,
    /// Whether something changed since the last save that is saved.
    #[serde(skip)]
    is_unsaved: bool,
}

impl Notices {
    /// How far the notice for the process of `order`, as `app`, is at `now`. `None` if `limit_id` gave it none.
    #[must_use]
    pub fn standing(
        &self,
        order: &CloseOrder,
        app: &AppId,
        limit_id: &str,
        now: u64,
    ) -> Option<Standing> {
        let mut given = self.given.iter();
        let given = given.find(|g| g.is_for(order, app) && g.limit_id == limit_id)?;
        Some(if now < given.until() {
            Standing::Running
        } else {
            Standing::Over
        })
    }

    /// Give the process `front` its notice at `now`, because `limit_id` denies `app`.
    pub fn give(
        &mut self,
        front: &FrontProcess,
        order: CloseOrder,
        app: &AppId,
        limit_id: &str,
        only_window: bool,
        now: u64,
    ) {
        let account = front.window.as_ref().map(FrontWindow::account);
        self.push(front, order, app, limit_id, only_window, account, now);
    }

    /// As [`Self::give`], for a process that is not in front.
    pub fn give_behind(&mut self, noticed: &Noticed, limit_id: &str, now: u64) {
        let Noticed {
            process,
            order,
            app,
            account,
            ..
        } = noticed;
        self.push(process, order.clone(), app, limit_id, false, *account, now);
    }

    #[expect(clippy::too_many_arguments, reason = "each is one field")]
    fn push(
        &mut self,
        process: &FrontProcess,
        order: CloseOrder,
        app: &AppId,
        limit_id: &str,
        only_window: bool,
        account: Option<u32>,
        now: u64,
    ) {
        self.is_unsaved = true;
        self.given.push(Given {
            id: Uuid::new_v4().simple().to_string(),
            order,
            app: app.clone(),
            limit_id: limit_id.to_owned(),
            only_window,
            began: now,
            account,
            process: Some(process.clone()),
            is_denied: true,
            tried_at: 0,
        });
    }

    /// Note at `now` what is in front, and forget the processes that have ended.
    pub fn look(&mut self, front: Option<(&FrontProcess, &AppId)>, now: u64) {
        if let Some((front, app)) = front {
            if let Some(window) = &front.window {
                self.in_front = Some(window.account());
            }
            // Its window may be another one by now.
            for given in &mut self.given {
                let order = front.order.as_ref();
                if order.is_some_and(|order| given.is_for(order, app)) {
                    given.process = Some(front.clone());
                }
            }
        }
        let before = self.given.len();
        // One from later than now is from before the computer started.
        self.given
            .retain_mut(|given| given.began <= now && given.still_runs());
        self.is_unsaved |= self.given.len() != before;
        self.seen.retain(|seen| !seen.process.has_ended());
    }

    /// Whether the notices have to be saved. They count as saved from here on.
    pub const fn take_unsaved(&mut self) -> bool {
        std::mem::replace(&mut self.is_unsaved, false)
    }

    /// Remember the process that is in front as `app`, if it `may_get_notice` while it is not. Otherwise forget it: what
    /// it was in front as before may not be there any more.
    pub fn remember(&mut self, front: &FrontProcess, app: &AppId, may_get_notice: bool) {
        let Some(order) = &front.order else {
            return;
        };
        self.seen
            .retain(|seen| !is_same_process(&seen.order, order));
        if may_get_notice {
            self.seen.push(Seen {
                process: front.clone(),
                order: order.clone(),
                app: app.clone(),
            });
        }
        if self.seen.len() > MOST_SEEN {
            self.seen.remove(0);
        }
    }

    /// The remembered processes that are not `front` and had no notice yet, if they are in the session that was last in
    /// front.
    #[must_use]
    pub fn without_notice(&self, front: Option<&FrontProcess>) -> Vec<Noticed> {
        let front = front.and_then(|front| front.order.as_ref());
        let account = |seen: &Seen| seen.process.window.as_ref().map(FrontWindow::account);
        let seen = self.seen.iter().filter(|seen| {
            front.is_none_or(|front| !is_same_process(front, &seen.order))
                && account(seen).is_some_and(|account| self.in_front == Some(account))
                && !self.given.iter().any(|g| g.is_for(&seen.order, &seen.app))
        });
        seen.map(|seen| Noticed {
            process: seen.process.clone(),
            order: seen.order.clone(),
            app: seen.app.clone(),
            account: account(seen),
            tried_at: 0,
        })
        .collect()
    }

    /// The apps that had a notice or may get one while they are not in front.
    #[must_use]
    pub fn apps(&self) -> Vec<AppId> {
        let mut apps: Vec<AppId> = Vec::new();
        let given = self.given.iter().map(|given| &given.app);
        for app in given.chain(self.seen.iter().map(|seen| &seen.app)) {
            if !apps.contains(app) {
                apps.push(app.clone());
            }
        }
        apps
    }

    /// Note which limit or curfew denies each app now.
    pub fn note_denied(&mut self, denied_by: impl Fn(&AppId) -> Option<String>) {
        for given in &mut self.given {
            given.is_denied = denied_by(&given.app).as_ref() == Some(&given.limit_id);
        }
    }

    /// The processes that had a notice and have the name of their app, without `front`. The one that was to be closed
    /// last comes last.
    #[must_use]
    pub fn behind(&self, front: Option<(&FrontProcess, &AppId)>) -> Vec<Noticed> {
        let is_front = |given: &Given| {
            front.is_some_and(|(front, app)| {
                let order = front.order.as_ref();
                order.is_some_and(|order| given.is_for(order, app))
            })
        };
        let mut behind: Vec<Noticed> = Vec::new();
        for given in self.given.iter().filter(|g| !g.only_window && !is_front(g)) {
            let Some(process) = given.process.clone() else {
                continue;
            };
            if let Some(noticed) = behind.iter_mut().find(|n| given.is_for(&n.order, &n.app)) {
                noticed.tried_at = noticed.tried_at.max(given.tried_at);
                continue;
            }
            behind.push(Noticed {
                process,
                order: given.order.clone(),
                app: given.app.clone(),
                account: given.account,
                tried_at: given.tried_at,
            });
        }
        behind.sort_by_key(|noticed| noticed.tried_at);
        behind
    }

    /// Note that the process of `noticed` was to be closed at `now`.
    pub fn note_tried(&mut self, noticed: &Noticed, now: u64) {
        for given in &mut self.given {
            if given.is_for(&noticed.order, &noticed.app) {
                given.tried_at = now;
            }
        }
    }

    /// The apps that may still run at `now`, because their notice is not over, or was until a moment ago.
    #[must_use]
    pub fn apps_with_time(&self, now: u64) -> BTreeSet<String> {
        let with_time = self
            .given
            .iter()
            .filter(|given| now < given.until() + TIME_TO_END);
        with_time
            .map(|given| given.app.as_str().to_owned())
            .collect()
    }

    /// The account whose session was last seen in front.
    #[must_use]
    pub const fn account_in_front(&self) -> Option<u32> {
        self.in_front
    }

    /// The apps that are remembered as running in the session that was last in front, without the process `front`.
    #[must_use]
    pub fn running_behind(&self, front: Option<&FrontProcess>) -> Vec<AppId> {
        let front = front.and_then(|front| front.order.as_ref());
        let seen = self.seen.iter().filter(|seen| {
            let account = seen.process.window.as_ref().map(FrontWindow::account);
            front.is_none_or(|front| !is_same_process(front, &seen.order))
                && account.is_some()
                && account == self.in_front
        });
        let mut apps: Vec<AppId> = Vec::new();
        for seen in seen {
            if !apps.contains(&seen.app) {
                apps.push(seen.app.clone());
            }
        }
        apps
    }

    /// The notices to show, and to whom. Only the session that was last in front gets any, and none for an app that may
    /// run by now.
    #[must_use]
    pub fn to_show(&self) -> Vec<NoticeFor> {
        let given = self.given.iter().filter(|given| given.is_denied);
        given
            .filter_map(|given| {
                let account = given.account.filter(|_| given.account == self.in_front)?;
                Some(NoticeFor {
                    account,
                    id: given.id.clone(),
                    app: given.app.clone(),
                    what: What::Closing,
                    until: given.until(),
                    shown_until: given.until(),
                    asks_ally: false,
                    always: false,
                })
            })
            .collect()
    }

    /// How long after `now` the next notice of an app that is denied will be over.
    #[must_use]
    pub fn next_end(&self, now: u64) -> Option<Duration> {
        let given = self.given.iter().filter(|given| given.is_denied);
        let left = given.filter_map(|given| given.until().checked_sub(now));
        let left = left.filter(|left| *left > 0).min()?;
        Some(Duration::from_millis(left * 10))
    }
}

/// Whether two orders are for one process. It can have changed its name in between.
#[must_use]
pub fn is_same_process(one: &CloseOrder, other: &CloseOrder) -> bool {
    one.pid == other.pid && one.start_time == other.start_time
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::process::Child;

    use super::*;
    use crate::held_process::start_sleep;

    /// A process of this test, which ends with it.
    struct Program(Child);

    impl Program {
        fn start() -> Self {
            Self(start_sleep())
        }

        /// Its window, in a session of `account`.
        fn front(&self, account: u32) -> FrontProcess {
            let mut front = FrontProcess::open(self.0.id()).expect("it runs");
            front.window = Some(FrontWindow::Session {
                account,
                session: "1".to_owned(),
                class: None,
            });
            front
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn app(id: &str) -> AppId {
        AppId::try_from(id.to_owned()).expect("app id")
    }

    fn give(notices: &mut Notices, front: &FrontProcess, limit_id: &str, now: u64) {
        let order = front.order.clone().expect("an order");
        notices.give(front, order, &app("game"), limit_id, false, now);
        notices.look(Some((front, &app("game"))), now);
    }

    #[test]
    fn the_console_has_an_address_without_a_password() {
        for (server, console) in [
            (
                "https://vigil.example.org",
                Some("https://vigil.example.org/"),
            ),
            ("http://127.0.0.1:8080/", Some("http://127.0.0.1:8080/")),
            (
                "https://sam:word@example.org/v/?a=b#c",
                Some("https://example.org/v/"),
            ),
            ("file:///etc/passwd", None),
            ("--help", None),
            ("", None),
        ] {
            assert_eq!(console_address(server).as_deref(), console, "{server}");
        }
    }

    #[test]
    fn a_notice_is_for_the_session_in_front_and_for_nobody_else() {
        let mut notices = Notices::default();
        let (game, other) = (Program::start(), Program::start());
        give(&mut notices, &game.front(1_000), "games", 500);
        let all = notices.to_show();
        let own = notices_of(&all, 1_000, 1_450, None);
        let secs = own.iter().map(|notice| {
            let News::Closing { app, secs_left } = &notice.news else {
                panic!("{:?}", notice.news);
            };
            (app.as_str(), *secs_left)
        });
        assert_eq!(secs.collect::<Vec<_>>(), [("game", 51)]);
        assert_eq!(notices_of(&all, 1_001, 1_450, None), []);
        assert_eq!(notices_of(&all, 0, 1_450, None), []);
        assert_eq!(
            notices_of(&all, 1_000, 500 + LENGTH, None),
            [],
            "it is over"
        );

        // Somebody else signs in, and later the first one is back.
        let (theirs, editor) = (other.front(1_001), app("editor"));
        notices.look(Some((&theirs, &editor)), 2_000);
        assert_eq!(notices.to_show(), []);
        notices.look(Some((&game.front(1_000), &app("game"))), 3_000);
        assert_eq!(notices.to_show(), all);
        notices.note_denied(|_| None);
        assert_eq!(notices.to_show(), [], "the app may run");
    }

    #[test]
    fn a_notice_outlives_the_daemon_but_not_its_process() {
        let mut notices = Notices::default();
        let (game, mut ended) = (Program::start(), Program::start());
        give(&mut notices, &game.front(1_000), "games", 500);
        give(&mut notices, &ended.front(1_000), "games", 600);
        let saved = serde_json::to_string(&notices).expect("json");
        ended.0.kill().expect("our own process");
        ended.0.wait().expect("it ends");

        let mut notices: Notices = serde_json::from_str(&saved).expect("notices");
        assert!(notices.behind(None).is_empty(), "nobody has looked yet");
        notices.look(None, 700);
        let behind = notices.behind(None);
        assert_eq!(behind.len(), 1);
        let order = game.front(1_000).order.expect("an order");
        assert_eq!(behind[0].order, order);
        let standing = |now| notices.standing(&order, &app("game"), "games", now);
        assert_eq!(standing(499 + LENGTH), Some(Standing::Running));
        assert_eq!(standing(500 + LENGTH), Some(Standing::Over));
        assert_eq!(notices.standing(&order, &app("game"), "night", 700), None);

        // Another process has the number of one that had a notice, and a notice from before the computer started.
        for (from, to) in [
            (
                format!("\"start_time\":{}", order.start_time),
                "\"start_time\":1".to_owned(),
            ),
            ("\"began\":500".to_owned(), "\"began\":900".to_owned()),
        ] {
            assert!(saved.contains(&from));
            let mut other: Notices =
                serde_json::from_str(&saved.replace(&from, &to)).expect("notices");
            other.look(None, 700);
            assert_eq!(other.apps(), []);
        }
    }

    #[test]
    fn only_a_change_of_a_notice_has_to_be_saved() {
        let mut notices = Notices::default();
        let mut game = Program::start();
        let front = game.front(1_000);
        notices.remember(&front, &app("game"), true);
        notices.look(Some((&front, &app("game"))), 400);
        assert!(!notices.take_unsaved(), "there is no notice");
        give(&mut notices, &front, "games", 500);
        assert!(notices.take_unsaved());
        notices.look(None, 600);
        notices.note_denied(|_| None);
        assert!(!notices.take_unsaved(), "nothing changed");
        game.0.kill().expect("our own process");
        game.0.wait().expect("it ends");
        notices.look(None, 700);
        assert!(notices.take_unsaved(), "it is gone");
    }

    #[test]
    fn a_fixed_number_of_processes_is_remembered_and_the_one_seen_longest_ago_goes_first() {
        let mut notices = Notices::default();
        let programs: Vec<Program> = (0..=MOST_SEEN).map(|_| Program::start()).collect();
        let fronts: Vec<FrontProcess> = programs.iter().map(|p| p.front(1_000)).collect();
        let (game, editor) = (app("game"), app("editor"));
        for front in &fronts[..MOST_SEEN] {
            notices.remember(front, &game, true);
        }
        // The first one is back, so the second one was seen longest ago.
        notices.remember(&fronts[0], &game, true);
        notices.remember(&fronts[MOST_SEEN], &game, true);
        notices.look(Some((&fronts[MOST_SEEN], &game)), 500);
        let orders = |notices: &Notices, front| {
            let seen = notices.without_notice(front).into_iter();
            seen.map(|seen| Some(seen.order)).collect::<Vec<_>>()
        };
        let all = orders(&notices, None);
        assert_eq!(all.len(), MOST_SEEN);
        assert!(all.contains(&fronts[0].order) && !all.contains(&fronts[1].order));
        let behind = orders(&notices, Some(&fronts[0]));
        assert_eq!(behind.len(), MOST_SEEN - 1, "not the one in front");

        notices.remember(&fronts[0], &editor, false);
        assert!(
            !orders(&notices, None).contains(&fronts[0].order),
            "it is something else now"
        );
        give(&mut notices, &fronts[2], "games", 600);
        assert!(!orders(&notices, None).contains(&fronts[2].order));
        let other = Program::start();
        notices.look(Some((&other.front(1_001), &editor)), 700);
        assert!(orders(&notices, None).is_empty(), "another session");
        assert_eq!(notices.apps(), [game]);
    }

    #[test]
    fn whatever_was_to_be_closed_last_comes_last() {
        let mut notices = Notices::default();
        let programs = [Program::start(), Program::start()];
        for program in &programs {
            give(&mut notices, &program.front(1_000), "games", 500);
        }
        give(&mut notices, &programs[0].front(1_000), "night", 600);
        let behind = notices.behind(None);
        assert_eq!(behind.len(), 2, "one for each process");
        notices.note_tried(&behind[0], 700);
        assert_eq!(notices.behind(None)[0].order, behind[1].order);
        let game = app("game");
        let front = programs[1].front(1_000);
        let rest = notices.behind(Some((&front, &game)));
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].order, behind[0].order);
        assert_eq!(notices.next_end(600), Some(Duration::from_secs(59)));
        assert_eq!(notices.next_end(500 + LENGTH), Some(Duration::from_secs(1)));
        assert_eq!(notices.next_end(600 + LENGTH), None);
    }
}
