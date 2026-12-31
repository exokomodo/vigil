//! Closing an app because of a strict limit or a curfew: which process gets an order, what the attempt counts as, and
//! what the ally is told. The helper is played by the tests, and every process that ends is their own.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::cell::RefCell;
use std::io;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::Once;
use std::time::Duration;

use common::{Link, T0, UPTIME, USER, World};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::watch;
use vigil_core::{
    ALLY_REQUEST_NOTE, AppId, AppLimit, AppSchedule, AppsConfig, CloseOrder, CloserAnswer,
    CloserRefusal, GrantScope, LimitMode, LimitProblemReason, StarterProfileKind, Weekday,
    app_id_text, build_starter_policy, sign_grant,
};
use vigil_daemon::ally_requests::ally_calls;
use vigil_daemon::app_closing::{CloseJob, Look, TIME_TO_CLOSE};
use vigil_daemon::held_process::FrontProcess;
use vigil_daemon::notice_link::serve_notices;
use vigil_daemon::notices::{NOTICE_TIME, News, notices_of};
use vigil_daemon::usage::{ForegroundSample, FrontWindow};
use vigil_daemon::{DaemonAgent, browser_link};
use vigil_server::clock::ServerClock as _;
use vigil_server::db::UsageQuery;

const GAME: &str = "supertux";

/// What the user sees without a notice.
const NO_NOTICE: [u64; 0] = [];

/// What the user hears before the last minute, and after an app was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    Ending(u64),
    Closed,
}

/// The account that uses the computer.
const PERSON: u32 = 1_000;

/// The look at `T0`, in hundredths of a second since the computer started.
const START: u64 = 100_000;

/// A process of the test that stands for the program in front. It ends with the test.
struct Program {
    child: Child,
    name: &'static str,
    /// Seconds after `T0`.
    started: u64,
}

impl Program {
    fn start(name: &'static str, started: u64) -> Self {
        let child = Command::new("sleep").arg("600").spawn().expect("sleep");
        // `spawn` can return a moment before the kernel gives the process its new name.
        let comm = format!("/proc/{}/comm", child.id());
        while std::fs::read_to_string(&comm).expect("name") != "sleep\n" {
            std::thread::sleep(Duration::from_millis(1));
        }
        Self {
            child,
            name,
            started,
        }
    }

    fn front(&self) -> FrontProcess {
        let mut front = FrontProcess::open(self.child.id()).expect("it runs");
        front.order = Some(CloseOrder {
            pid: self.child.id(),
            start_time: START + self.started * 100,
            uid: PERSON,
            comm_b64: "c3VwZXJ0dXg=".to_owned(),
        });
        front.window = Some(FrontWindow::Session {
            account: PERSON,
            session: "1".to_owned(),
            class: None,
        });
        front
    }

    fn end(&mut self) {
        self.child.kill().expect("our own process");
        self.child.wait().expect("it ends");
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Device {
    world: World,
    agent: DaemonAgent,
    /// Seconds after `T0`.
    now: u64,
    state: tempfile::TempDir,
}

fn limit() -> AppLimit {
    AppLimit {
        id: "games".to_owned(),
        apps: vec![GAME.to_owned()],
        daily_budget_minutes: None,
        blocked_schedules: Vec::new(),
        max_opens_per_day: None,
        cool_down_minutes: None,
        include_websites: false,
        mode: LimitMode::Strict,
    }
}

fn budget() -> AppLimit {
    AppLimit {
        daily_budget_minutes: Some(1),
        ..limit()
    }
}

fn cool_down() -> AppLimit {
    AppLimit {
        cool_down_minutes: Some(10),
        ..limit()
    }
}

/// A curfew that applies nearly all the time.
fn curfew() -> AppSchedule {
    let days = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];
    AppSchedule {
        id: "night".to_owned(),
        apps: vec![GAME.to_owned()],
        days: days.to_vec(),
        block_start_local: "00:00".to_owned(),
        block_end_local: "23:59".to_owned(),
        timezone: "UTC".to_owned(),
    }
}

/// As [`curfew`], but it begins a minute or two after `T0` and lasts six hours.
fn curfew_that_begins() -> AppSchedule {
    curfew_after(2)
}

/// As [`curfew`], but it begins at the full minute `minutes` after that of `T0` and lasts six hours.
fn curfew_after(minutes: u64) -> AppSchedule {
    let minute = (T0 / 60 + minutes) % (24 * 60);
    AppSchedule {
        block_start_local: format!("{:02}:{:02}", minute / 60, minute % 60),
        block_end_local: format!("{:02}:{:02}", (minute / 60 + 6) % 24, minute % 60),
        ..curfew()
    }
}

impl Device {
    async fn new(limits: Vec<AppLimit>, curfews: Vec<AppSchedule>) -> Self {
        Self::with_denied_apps(limits, curfews, Vec::new()).await
    }

    /// A device whose policy names `deny` in `apps.deny` too.
    async fn with_denied_apps(
        limits: Vec<AppLimit>,
        curfews: Vec<AppSchedule>,
        deny: Vec<String>,
    ) -> Self {
        let apps = AppsConfig {
            deny,
            limits,
            schedules: curfews,
            ..AppsConfig::default()
        };
        Self::with_apps(apps).await
    }

    async fn with_apps(apps: AppsConfig) -> Self {
        log_every_test();
        let world = World::new().await;
        let state = tempfile::tempdir().expect("tempdir");
        let agent = enroll(&world, state.path(), apps).await;
        let mut device = Self {
            world,
            agent,
            now: 0,
            state,
        };
        device.agent.note_closer_test(Ok(()));
        device.beat().await;
        device
    }

    /// A device whose administrator set up a way to show notices.
    async fn with_notices(limits: Vec<AppLimit>, curfews: Vec<AppSchedule>) -> Self {
        let mut device = Self::new(limits, curfews).await;
        device.agent.give_notices();
        device
    }

    /// The daemon ends without warning and starts again.
    async fn restart(&mut self) {
        // The old one has to be gone before the new one can have its directory.
        let other = tempfile::tempdir().expect("tempdir");
        drop(std::mem::replace(
            &mut self.agent,
            self.world.enroll(other.path()).await,
        ));
        let again = self.world.restart(self.state.path(), T0 + self.now);
        self.agent = again.await.expect("restart");
        self.agent.give_notices();
        self.agent.note_closer_test(Ok(()));
    }

    /// The seconds that each notice has left which the user can see now.
    fn notices(&mut self) -> Vec<u64> {
        let all = self.agent.notices(UPTIME + self.now, T0 + self.now);
        let own = notices_of(&all, PERSON, START + self.now * 100, None);
        assert_eq!(
            notices_of(&all, PERSON + 1, START, None),
            [],
            "not for others"
        );
        let closing = own.into_iter().filter_map(|notice| match notice.news {
            News::Closing { app, secs_left } => {
                assert_eq!(app.as_str(), GAME);
                Some(secs_left)
            }
            News::Ending { .. } | News::Closed { .. } => None,
        });
        closing.collect()
    }

    /// What the user can see now besides the notices, with the seconds that a warning says are left.
    fn news(&mut self) -> Vec<Heard> {
        let all = self.agent.notices(UPTIME + self.now, T0 + self.now);
        let own = notices_of(&all, PERSON, START + self.now * 100, None);
        assert_eq!(
            notices_of(&all, PERSON + 1, START, None),
            [],
            "not for others"
        );
        let news = own.into_iter().filter_map(|notice| match notice.news {
            News::Ending { app, secs_left } => Some((app, Heard::Ending(secs_left))),
            News::Closed { app, .. } => Some((app, Heard::Closed)),
            News::Closing { .. } => None,
        });
        let news = news.map(|(app, heard)| {
            assert_eq!(app.as_str(), GAME);
            heard
        });
        news.collect()
    }

    /// The warnings that looks at `program` bring until `until`, each when it is new.
    fn warnings_until(&mut self, until: u64, program: Option<&Program>) -> Vec<u64> {
        let mut found = Vec::new();
        let mut before = self.news().len();
        while self.now < until {
            self.look(program);
            let news = self.news();
            if let (true, Some(Heard::Ending(left))) = (news.len() > before, news.last()) {
                found.push(*left);
            }
            before = news.len();
        }
        found
    }

    /// The moderator allows the game until `until`, in seconds after `T0`.
    async fn allow_game(&mut self, until: u64) {
        let scope = GrantScope::AllowApp(GAME.to_owned());
        let mut grant = World::unsigned_grant(self.agent.device_id(), "grt_game", scope);
        grant.expires_at = T0 + until;
        let envelope = sign_grant(&grant, &self.world.moderator).expect("sign");
        self.world.store_grant(grant, envelope);
        self.beat().await;
    }

    async fn beat(&mut self) {
        self.now += 1;
        let now = T0 + self.now;
        self.world.clock.set(now);
        self.agent.checkpoint();
        let sent = self.agent.send_heartbeat(UPTIME + self.now, now).await;
        sent.expect("heartbeat");
    }

    /// A look, 15 seconds after the last one, that finds `program` in front, or another app.
    fn look(&mut self, program: Option<&Program>) {
        self.look_with_class(program, None);
    }

    fn look_with_class(&mut self, program: Option<&Program>, class: Option<&str>) {
        self.look_with(program, None, class);
    }

    fn look_with(&mut self, program: Option<&Program>, package: Option<&str>, class: Option<&str>) {
        self.now += 15;
        let other = Program::start("editor", 0);
        let program = program.unwrap_or(&other);
        self.look_at_package(program.front(), program.name, package, class);
    }

    /// A look, 15 seconds after the last one, that cannot tell what is in front.
    fn look_at_nothing(&mut self) {
        self.now += 15;
        self.agent.begin_look(Look {
            uptime: START + self.now * 100,
            front: None,
        });
        let (uptime, now) = (UPTIME + self.now, T0 + self.now);
        self.agent
            .record_usage_beside(None, None, Some(0), uptime, now);
        self.agent.checkpoint();
    }

    /// A look, 15 seconds after the last one, at a session that nobody uses.
    fn look_at_idle(&mut self) {
        self.now += 15;
        self.agent.begin_look(Look {
            uptime: START + self.now * 100,
            front: None,
        });
        let sample = ForegroundSample {
            app: None,
            package: None,
            window_class: None,
            idle: true,
            utc_offset_min: 0,
        };
        self.agent
            .record_usage(Some(&sample), UPTIME + self.now, T0 + self.now);
        self.agent.checkpoint();
    }

    fn look_at(&mut self, front: FrontProcess, name: &str, class: Option<&str>) {
        self.look_at_package(front, name, None, class);
    }

    fn look_at_package(
        &mut self,
        front: FrontProcess,
        name: &str,
        package: Option<&str>,
        class: Option<&str>,
    ) {
        let id = |name: &str| AppId::try_from(app_id_text(name)).expect("app id");
        self.agent.begin_look(Look {
            uptime: START + self.now * 100,
            front: Some(front),
        });
        let sample = ForegroundSample {
            app: Some(id(name)),
            package: package.map(id),
            window_class: class.map(id),
            idle: false,
            utc_offset_min: 0,
        };
        self.agent
            .record_usage(Some(&sample), UPTIME + self.now, T0 + self.now);
        self.agent.checkpoint();
    }

    fn looks(&mut self, count: u32, program: Option<&Program>) {
        for _ in 0..count {
            self.look(program);
        }
    }

    /// Whether the last look found something to close.
    fn has_job(&mut self) -> bool {
        self.agent.take_close_job().is_some()
    }

    /// What the last look found to close, once its window was asked and had its time. `None` if no order follows.
    fn job_after_asking(&mut self) -> Option<CloseJob> {
        let job = self.agent.take_close_job().expect("something to close");
        assert!(job.asks_first);
        self.now += TIME_TO_CLOSE.as_secs();
        let (uptime, now) = (UPTIME + self.now, T0 + self.now);
        self.agent.close_after_asking(job, Some(0), uptime, now)
    }

    /// The order of the last look, which the helper follows for `program`.
    fn close(&mut self, program: &mut Program) {
        let job = self.job_after_asking().expect("an order");
        assert_eq!(job.order.pid, program.child.id());
        program.end();
        assert!(self.answer(&job, CloserAnswer::Closed), "look again soon");
    }

    fn answer(&mut self, job: &CloseJob, answer: CloserAnswer) -> bool {
        let uptime = START + self.now * 100 + 50;
        self.agent.note_close(job, Ok(answer), uptime)
    }

    /// What the console shows: the limit and the problem, or no problem if limits are enforced.
    async fn shown(&mut self) -> Option<Shown> {
        self.beat().await;
        let device = self.world.device(self.agent.device_id());
        let shown = self.world.state.db.limit_enforcement(&[device]);
        let report = shown.expect("shown").into_iter().next()?.report;
        let report = report.expect("readable");
        Some((report.limit_id, report.problem))
    }

    /// Severity, times closed, times not closed and the problem of each report about the denied game that the server has.
    async fn told(&mut self) -> Vec<(String, u64, u64, Option<String>)> {
        self.beat().await;
        let events = self
            .world
            .state
            .db
            .list_tamper_events_for_user("usr_sam", 100);
        let mut events = events.expect("events");
        events.reverse();
        let told = events
            .into_iter()
            .filter(|e| e.kind.starts_with("DENIED_APP_"));
        let told = told.map(|event| {
            let report: Value = serde_json::from_str(&event.metadata_json).expect("metadata");
            assert_eq!(report["app"], GAME, "no other app is named");
            assert_eq!(report["policy_version"], 1);
            let problem = report["problem"].as_str().map(str::to_owned);
            assert_eq!(event.kind == "DENIED_APP_NOT_CLOSED", problem.is_some());
            let times = |key: &str| report[key].as_u64().expect("a count");
            (
                event.severity,
                times("times_closed"),
                times("times_not_closed"),
                problem,
            )
        });
        told.collect()
    }

    /// The names of the usage events and the seconds in the game that the server has.
    async fn usage(&mut self) -> (Vec<String>, u64) {
        self.beat().await;
        let now = self.world.clock.now_unix_ts();
        let usage = &self.world.state.db;
        let usage = usage.read_usage("usr_sam", &UsageQuery::default(), now);
        let usage = usage.expect("usage").expect("user");
        let events = usage.events.into_iter().map(|event| event.name);
        let games = usage.apps.iter().filter(|app| app.app_id == GAME);
        (
            events.collect(),
            games.map(|app| app.foreground_seconds).sum(),
        )
    }
}

async fn enroll(world: &World, dir: &Path, apps: AppsConfig) -> DaemonAgent {
    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", "usr_sam", None, T0, 10);
    policy.policy_version = 1;
    policy.apps = apps;
    world.store_policy(&policy, &world.moderator);
    world.enroll(dir).await
}

type Shown = (Option<String>, Option<LimitProblemReason>);

fn failed(problem: LimitProblemReason) -> Shown {
    (Some("games".to_owned()), Some(problem))
}

#[tokio::test]
async fn an_app_past_its_budget_stays_open_and_closes_when_it_is_opened_again() {
    let mut device = Device::new(vec![budget()], Vec::new()).await;
    let mut first = Program::start(GAME, 5);
    for _ in 0..8 {
        device.look(Some(&first));
        assert!(!device.has_job(), "nothing could warn the user yet");
    }
    let ran_on = Some(failed(LimitProblemReason::StillRunning));
    assert_eq!(device.shown().await, ran_on);
    // Another window in between changes nothing about it.
    device.look(None);
    device.look(Some(&first));
    assert!(!device.has_job());
    first.end();
    device.look(None);

    let mut second = Program::start(GAME, device.now + 1);
    device.look(Some(&second));
    device.close(&mut second);
    device.look(None);
    assert_eq!(
        device.shown().await,
        ran_on,
        "never enforced while a running app stays open past its budget"
    );
}

/// A device on which `game` has used up its budget and got its notice at the last look.
async fn with_a_notice_for(game: &Program) -> Device {
    let mut device = Device::with_notices(vec![budget()], Vec::new()).await;
    device.looks(3, Some(game));
    assert_eq!(device.notices(), NO_NOTICE);
    device.look(Some(game));
    assert_eq!(device.notices(), [60]);
    device
}

#[tokio::test]
async fn an_app_past_its_budget_gets_one_notice_and_is_closed_after_it() {
    let mut game = Program::start(GAME, 5);
    let mut device = with_a_notice_for(&game).await;
    let enforced = Some((None, None));
    for left in [45, 30, 15] {
        device.look(Some(&game));
        assert!(!device.has_job(), "it has {left} seconds");
        assert_eq!(device.notices(), [left]);
        let ends_in = device
            .agent
            .next_notice_ends_in(START + device.now * 100)
            .expect("a notice");
        assert_eq!(ends_in.as_secs(), left);
    }
    assert_eq!(device.shown().await, enforced);
    device.look(Some(&game));
    assert_eq!(device.notices(), NO_NOTICE);
    device.close(&mut game);
    device.look(None);
    assert_eq!(
        device.shown().await,
        enforced,
        "a running app is closed too"
    );

    let mut again = Program::start(GAME, device.now + 1);
    device.look(Some(&again));
    assert_eq!(device.notices(), NO_NOTICE, "it was denied when it started");
    device.close(&mut again);
    let (events, _) = device.usage().await;
    let limit = events.iter().filter(|e| e.starts_with("vigil.limit"));
    assert_eq!(
        limit.collect::<Vec<_>>(),
        ["vigil.limit.reached"],
        "whoever goes by the notice does not go past the limit"
    );
}

#[tokio::test]
async fn an_app_is_closed_after_its_notice_wherever_it_is() {
    // Behind another window, while nobody can tell what is in front, and after a restart of the daemon.
    for case in ["behind", "unknown", "restart"] {
        let mut game = Program::start(GAME, 5);
        let mut device = with_a_notice_for(&game).await;
        device.look(None);
        assert_eq!(device.notices(), [45], "{case}");
        match case {
            "behind" => device.looks(2, None),
            "restart" => {
                device.look(Some(&game));
                device.restart().await;
                device.look(Some(&game));
                assert_eq!(device.notices(), [15], "the time went on");
            }
            _ => {
                for _ in 0..2 {
                    device.look_at_nothing();
                }
            }
        }
        assert!(!device.has_job(), "{case}");
        if case == "unknown" {
            device.look_at_nothing();
        } else {
            device.look(None);
        }
        device.close(&mut game);
        device.look(None);
        assert!(!device.has_job(), "{case}");
    }
}

#[tokio::test]
async fn a_notice_ends_when_the_app_may_run_and_there_is_no_second_one() {
    let mut game = Program::start(GAME, 5);
    let mut device = with_a_notice_for(&game).await;
    let id = device.agent.device_id().to_owned();
    let mut grant = World::unsigned_grant(&id, "grt_game", GrantScope::AllowApp(GAME.to_owned()));
    grant.expires_at = T0 + 300;
    let envelope = sign_grant(&grant, &device.world.moderator).expect("sign");
    device.world.store_grant(grant, envelope);
    device.beat().await;
    while T0 + device.now + 15 < T0 + 300 {
        device.look(Some(&game));
        assert_eq!(device.notices(), NO_NOTICE);
        assert!(!device.has_job(), "it may run");
    }
    device.looks(2, Some(&game));
    assert_eq!(
        device.notices(),
        NO_NOTICE,
        "one for each program and limit"
    );
    device.close(&mut game);
}

#[tokio::test]
async fn a_curfew_that_begins_gives_a_notice_to_an_app_behind_another_window() {
    for is_used in [true, false] {
        let mut game = Program::start(GAME, 5);
        let mut device = Device::with_notices(Vec::new(), vec![curfew_that_begins()]).await;
        device.look(Some(&game));
        device.look(None);
        assert_eq!(device.notices(), NO_NOTICE, "it may run");
        if !is_used {
            for _ in 0..12 {
                device.look_at_idle();
                assert_eq!(device.notices(), NO_NOTICE, "nobody would see it");
                assert!(!device.has_job());
            }
            device.look_at_nothing();
            assert_eq!(device.notices(), NO_NOTICE);
        }
        while device.notices().is_empty() {
            assert!(device.now < 300, "no notice");
            device.look(None);
        }
        assert_eq!(device.notices(), [60]);
        device.looks(3, None);
        assert_eq!(device.notices(), [15]);
        assert!(!device.has_job());
        device.look(None);
        device.close(&mut game);
        device.look(None);
        assert!(!device.has_job());
        assert_eq!(device.shown().await, Some((None, None)));
    }
}

#[tokio::test]
async fn each_process_of_an_app_gets_its_notice_when_the_budget_is_used_up() {
    let mut first = Program::start(GAME, 5);
    let mut second = Program::start(GAME, 6);
    let mut device = Device::with_notices(vec![budget()], Vec::new()).await;
    device.look(Some(&first));
    device.looks(2, Some(&second));
    assert_eq!(device.notices(), NO_NOTICE);
    device.look(Some(&second));
    assert_eq!(device.notices(), [60, 60]);
    device.looks(4, Some(&second));
    device.close(&mut second);
    device.look(None);
    device.close(&mut first);
    device.look(None);
    assert!(!device.has_job());
}

#[tokio::test]
async fn an_app_behind_another_window_gets_no_notice_unless_a_strict_rule_denies_that_it_runs() {
    let soft = AppLimit {
        mode: LimitMode::Soft,
        ..budget()
    };
    let for_another = AppSchedule {
        apps: vec!["org.example.other".to_owned()],
        ..curfew_that_begins()
    };
    let one_open = AppLimit {
        max_opens_per_day: Some(1),
        ..cool_down()
    };
    for (what, limit, curfews) in [
        ("another app", soft, vec![for_another]),
        ("the opens and the cool-down", one_open, Vec::new()),
    ] {
        let game = Program::start(GAME, 5);
        let mut device = Device::with_notices(vec![limit], curfews).await;
        device.looks(6, Some(&game));
        for _ in 0..12 {
            device.look(None);
            assert_eq!(device.notices(), NO_NOTICE, "{what}");
            assert!(!device.has_job(), "{what}");
        }
    }
}

#[tokio::test]
async fn an_app_behind_another_window_gets_no_notice_if_it_would_not_be_closed_in_front() {
    for case in ["window", "desktop", "helper", "something else"] {
        let game = Program::start(GAME, 5);
        let runtime = Program::start("python3", 5);
        let mut device = Device::with_notices(Vec::new(), vec![curfew_that_begins()]).await;
        match case {
            "window" => device.look_with_class(Some(&runtime), Some(GAME)),
            "desktop" => {
                device.now += 15;
                let mut front = game.front();
                front.is_above_reader = true;
                device.look_at(front, GAME, None);
            }
            "helper" => {
                device.look(Some(&game));
                let missing = Err(LimitProblemReason::HelperMissing);
                device.agent.note_closer_test(missing);
            }
            _ => {
                device.look(Some(&game));
                device.now += 15;
                device.look_at(game.front(), "org.example.other", None);
            }
        }
        for _ in 0..16 {
            device.look(None);
            assert_eq!(device.notices(), NO_NOTICE, "{case}");
            assert!(!device.has_job(), "{case}");
        }
    }
}

#[tokio::test]
async fn an_app_that_was_opened_while_denied_gets_no_notice_when_it_goes_behind() {
    let mut device = Device::with_notices(Vec::new(), vec![curfew()]).await;
    device.look(None);
    let game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    assert!(device.has_job(), "it closes at once");
    device.looks(2, None);
    assert_eq!(device.notices(), NO_NOTICE);
    device.look(Some(&game));
    assert!(device.has_job());
}

#[tokio::test]
async fn a_curfew_gives_a_notice_of_its_own() {
    let mut game = Program::start(GAME, 5);
    let mut device = Device::with_notices(Vec::new(), vec![curfew()]).await;
    device.look(Some(&game));
    assert_eq!(device.notices(), [60]);
    device.looks(
        NOTICE_TIME.as_secs().div_ceil(15).try_into().expect("few"),
        Some(&game),
    );
    device.close(&mut game);
    device.look(None);
    assert_eq!(device.shown().await, Some((None, None)));
}

#[tokio::test]
async fn whoever_comes_back_in_the_cool_down_gets_no_notice_unless_the_budget_is_used_up() {
    let rule = AppLimit {
        daily_budget_minutes: Some(1),
        ..cool_down()
    };
    let game = Program::start(GAME, 5);
    let mut device = Device::with_notices(vec![rule], Vec::new()).await;
    device.looks(2, Some(&game));
    device.look(None);
    device.look(Some(&game));
    assert_eq!(device.notices(), NO_NOTICE, "it was open all the time");
    device.look(None);
    device.look(Some(&game));
    assert_eq!(device.notices(), [60]);
}

#[tokio::test]
async fn there_is_no_notice_for_what_would_not_be_closed() {
    let game = Program::start(GAME, 5);
    let still_running = Some(LimitProblemReason::StillRunning);
    for (is_set_up, helper, expected) in [
        (false, Ok(()), still_running),
        (true, Err(LimitProblemReason::HelperMissing), still_running),
    ] {
        let mut device = Device::new(vec![budget()], Vec::new()).await;
        if is_set_up {
            device.agent.give_notices();
        }
        device.agent.note_closer_test(helper);
        device.looks(12, Some(&game));
        assert_eq!(device.notices(), NO_NOTICE);
        assert!(!device.has_job());
        assert_eq!(device.shown().await.expect("a report").1, expected);
    }

    let mut device = Device::with_notices(vec![budget()], Vec::new()).await;
    for _ in 0..12 {
        device.now += 15;
        let mut front = game.front();
        front.is_above_reader = true;
        device.look_at(front, GAME, None);
    }
    assert_eq!(device.notices(), NO_NOTICE);
    assert!(!device.has_job());
    let refused = Some(failed(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused);
}

#[tokio::test]
async fn after_the_notice_only_the_window_is_asked_if_nothing_else_belongs_to_the_app() {
    let mut device = Device::with_notices(vec![budget()], Vec::new()).await;
    let runtime = Program::start("python3", 5);
    for _ in 0..4 {
        device.look_with_class(Some(&runtime), Some(GAME));
    }
    assert_eq!(device.notices(), [60]);
    for _ in 0..5 {
        device.look_with_class(Some(&runtime), None);
        assert!(!device.has_job(), "nobody knows whether it is still there");
    }
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(device.job_after_asking().is_none(), "no order follows");
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(!device.has_job());
    let refused = Some(failed(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused);
}

#[tokio::test]
async fn a_curfew_closes_an_app_that_was_opened_in_it_and_a_soft_limit_closes_nothing() {
    let soft = AppLimit {
        mode: LimitMode::Soft,
        max_opens_per_day: Some(1),
        ..budget()
    };
    for (limits, curfews, closes) in [
        (Vec::new(), vec![curfew()], true),
        (vec![soft], Vec::new(), false),
    ] {
        let mut device = Device::new(limits, curfews).await;
        device.look(None);
        for _ in 0..3 {
            let mut game = Program::start(GAME, device.now + 1);
            device.look(Some(&game));
            if closes {
                device.close(&mut game);
            } else {
                device.looks(6, Some(&game));
                assert!(!device.has_job());
            }
            device.look(None);
        }
    }
}

#[tokio::test]
async fn coming_back_in_the_cool_down_closes_nothing_and_an_attempt_does_not_prolong_it() {
    let rule = AppLimit {
        max_opens_per_day: Some(3),
        ..cool_down()
    };
    let mut device = Device::new(vec![rule], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.looks(2, Some(&game));
    device.look(None);
    device.looks(2, Some(&game));
    assert!(!device.has_job(), "it was open all the time");
    game.end();
    device.look(None);

    // Three attempts, one of them just before the cool-down ends.
    for looks in [1, 10, 20] {
        device.looks(looks, None);
        let mut again = Program::start(GAME, device.now + 1);
        device.look(Some(&again));
        device.close(&mut again);
    }
    device.looks(7, None);
    let game = Program::start(GAME, device.now + 1);
    device.looks(4, Some(&game));
    assert!(!device.has_job(), "ten minutes after the last real use");
    let (events, seconds) = device.usage().await;
    assert_eq!(seconds, 15 * (2 + 2 + 3 + 4), "all time in front counts");
    let reached = events.iter().filter(|e| *e == "vigil.limit.reached");
    assert_eq!(reached.count(), 1, "the cool-down and not the opens");
}

#[tokio::test]
async fn limits_are_enforced_only_while_everything_works() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    assert_eq!(device.shown().await, None, "nothing was seen in front yet");
    device.look(None);
    let enforced = Some((None, None));
    assert_eq!(device.shown().await, enforced);

    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    let job = device.agent.take_close_job().expect("something to close");
    let refused = CloserAnswer::Refused(CloserRefusal::OutsideSession);
    assert!(!device.answer(&job, refused));
    let refused = Some(failed(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused);
    device.agent.note_closer_test(Ok(()));
    device.looks(3, Some(&game));
    assert_eq!(
        device.shown().await,
        refused,
        "a test proves nothing about it"
    );
    game.end();
    device.look(None);

    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
    assert_eq!(device.shown().await, enforced, "this very limit worked");

    let missing = LimitProblemReason::HelperMissing;
    device.agent.note_closer_test(Err(missing));
    assert_eq!(device.shown().await, Some((None, Some(missing))));
}

#[tokio::test]
async fn a_window_whose_process_is_not_certain_is_no_ground_for_closing_or_for_enforced() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    for _ in 0..22 {
        device.now += 15;
        device.agent.begin_look(Look {
            uptime: START + device.now * 100,
            front: None,
        });
        let sample = ForegroundSample {
            app: Some(AppId::try_from(GAME.to_owned()).expect("app id")),
            package: None,
            window_class: None,
            idle: false,
            utc_offset_min: 0,
        };
        let (uptime, now) = (UPTIME + device.now, T0 + device.now);
        device.agent.record_usage(Some(&sample), uptime, now);
        assert!(!device.has_job());
    }
    let unknown = LimitProblemReason::ForegroundUnknown;
    assert_eq!(device.shown().await, Some((None, Some(unknown))));
}

#[tokio::test]
async fn a_grant_for_the_app_keeps_it_open_and_one_for_another_app_does_not() {
    for (scope, closes) in [
        (GrantScope::AllowApp(GAME.to_owned()), false),
        (GrantScope::PauseFiltering, false),
        (GrantScope::AllowApp("chess".to_owned()), true),
    ] {
        let mut device = Device::new(vec![cool_down()], Vec::new()).await;
        device.look(None);
        let mut game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        game.end();
        device.look(None);
        device
            .world
            .grant(device.agent.device_id(), "grt_game", scope.clone());
        device.beat().await;
        let game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        assert_eq!(device.has_job(), closes, "{scope:?}");
    }
}

#[tokio::test]
async fn a_process_that_is_in_front_as_the_app_for_the_first_time_stays_and_is_reported() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device.look(None);
    let first = Program::start(GAME, device.now + 1);
    let second = Program::start(GAME, device.now + 2);
    device.look(Some(&first));
    device.look(None);
    device.look(Some(&first));
    assert!(!device.has_job());
    let enforced = Some((None, None));
    assert_eq!(device.shown().await, enforced, "it was there already");
    device.look(None);

    device.look(Some(&second));
    assert!(!device.has_job(), "it ran before the cool-down began");
    let still_running = Some(failed(LimitProblemReason::StillRunning));
    assert_eq!(device.shown().await, still_running);
}

#[tokio::test]
async fn what_opened_while_the_local_time_was_unknown_stays() {
    for (offset, closes) in [(Some(0), true), (None, false)] {
        let mut device = Device::new(vec![budget()], Vec::new()).await;
        let mut game = Program::start(GAME, 5);
        device.looks(6, Some(&game));
        game.end();
        device.look(None);
        device.now += 15;
        let (uptime, now) = (UPTIME + device.now, T0 + device.now);
        device.agent.begin_look(Look {
            uptime: START + device.now * 100,
            front: None,
        });
        device
            .agent
            .record_usage_beside(None, None, offset, uptime, now);
        let game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        assert_eq!(device.has_job(), closes);
    }
}

#[tokio::test]
async fn a_grant_for_one_use_begins_when_the_app_is_opened_and_not_when_vigil_looks() {
    let once = AppLimit {
        max_opens_per_day: Some(1),
        ..limit()
    };
    let mut device = Device::new(vec![once], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    let id = device.agent.device_id().to_owned();
    let mut grant = World::unsigned_grant(&id, "grt_once", GrantScope::AllowApp(GAME.to_owned()));
    grant.single_use = true;
    let envelope = sign_grant(&grant, &device.world.moderator).expect("sign");
    device.world.store_grant(grant, envelope);
    device.beat().await;

    let longer_than_a_use = 3_600 / 15 + 2;
    device.looks(longer_than_a_use, None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    assert!(!device.has_job(), "the use begins only now");
    game.end();
    device.looks(longer_than_a_use, None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
}

#[tokio::test]
async fn only_the_window_is_asked_if_nothing_else_belongs_to_the_app() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device.look(None);
    let mut runtime = Program::start("python3", device.now + 1);
    device.look_with_class(Some(&runtime), Some(GAME));
    runtime.end();
    device.look(None);
    let enforced = Some((None, None));
    assert_eq!(device.shown().await, enforced);

    // The window closes, and the program goes on.
    let runtime = Program::start("python3", device.now + 1);
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(device.job_after_asking().is_none(), "no order follows");
    device.look_with_class(Some(&runtime), None);
    assert!(!device.has_job());
    assert_eq!(device.shown().await, enforced);

    // It opens again and stays.
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(device.job_after_asking().is_none(), "no order follows");
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(!device.has_job(), "it may serve other windows too");
    let refused = Some(failed(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused);
}

#[tokio::test]
async fn an_attempt_with_a_window_that_closes_does_not_prolong_the_cool_down() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    let last_use = device.now;
    game.end();
    device.look(None);
    device.looks(20, None);
    let runtime = Program::start("python3", device.now + 1);
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(device.job_after_asking().is_none());
    while device.now < last_use + 11 * 60 {
        device.look_with_class(Some(&runtime), None);
    }
    let game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    assert!(!device.has_job(), "ten minutes after the last real use");
}

#[tokio::test]
async fn whatever_changes_while_the_window_has_its_time_counts() {
    for (scope, closes) in [
        (Some(GrantScope::AllowApp(GAME.to_owned())), false),
        (Some(GrantScope::AllowApp("chess".to_owned())), true),
        (None, false),
    ] {
        let mut device = Device::new(vec![cool_down()], Vec::new()).await;
        device.look(None);
        let mut game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        game.end();
        device.look(None);
        let game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        let job = device.agent.take_close_job().expect("something to close");
        let id = device.agent.device_id().to_owned();
        match &scope {
            Some(scope) => device.world.grant(&id, "grt_game", scope.clone()),
            None => device.world.release(&id),
        }
        device.beat().await;
        let (uptime, now) = (UPTIME + device.now, T0 + device.now);
        let order = device.agent.close_after_asking(job, Some(0), uptime, now);
        assert_eq!(order.is_some(), closes, "{scope:?}");
        if scope.is_some() && !closes {
            device.looks(3, Some(&game));
            assert!(!device.has_job(), "it may run");
        }
    }
}

#[tokio::test]
async fn a_curfew_goes_on_if_the_local_time_is_unknown_once_the_window_was_asked() {
    for (granted, offset) in [(false, Some(0)), (false, None), (true, None)] {
        let mut device = Device::new(Vec::new(), vec![curfew()]).await;
        device.look(None);
        let game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        let job = device.agent.take_close_job().expect("something to close");
        if granted {
            let scope = GrantScope::AllowApp(GAME.to_owned());
            let id = device.agent.device_id();
            device.world.grant(id, "grt_game", scope);
            device.beat().await;
        }
        let (uptime, now) = (UPTIME + device.now, T0 + device.now);
        let order = device.agent.close_after_asking(job, offset, uptime, now);
        assert_eq!(order.is_some(), !granted, "{offset:?}");
    }
}

#[tokio::test]
async fn a_window_that_stays_open_until_a_grant_arrives_is_used_like_any_other() {
    let rule = AppLimit {
        max_opens_per_day: Some(1),
        ..limit()
    };
    let mut device = Device::new(vec![rule], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    device.look(None);
    let runtime = Program::start("python3", device.now + 1);
    device.look_with_class(Some(&runtime), Some(GAME));
    assert!(device.job_after_asking().is_none());
    let scope = GrantScope::AllowApp(GAME.to_owned());
    let id = device.agent.device_id().to_owned();
    device.world.grant(&id, "grt_game", scope);
    device.beat().await;
    for _ in 0..3 {
        device.look_with_class(Some(&runtime), Some(GAME));
        assert!(!device.has_job(), "it may run");
    }
    device.look(None);
    assert_ne!(
        device.shown().await,
        Some(failed(LimitProblemReason::Refused)),
        "an app that may run is no problem"
    );
}

#[tokio::test]
async fn no_window_is_asked_while_the_helper_does_not_work() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device
        .agent
        .note_closer_test(Err(LimitProblemReason::HelperMissing));
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    device.look(None);
    let game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    let job = device
        .agent
        .take_close_job()
        .expect("an order all the same");
    assert!(!job.asks_first);
}

#[tokio::test]
async fn an_app_that_is_always_back_is_reported_and_its_time_counts() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    device.look(None);
    for time in 1..=6 {
        let mut game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        device.close(&mut game);
        let expected = if time <= 3 {
            Some((None, None))
        } else {
            Some(failed(LimitProblemReason::StillRunning))
        };
        assert_eq!(device.shown().await, expected, "closed {time} times");
        device.look(None);
    }
    let (events, seconds) = device.usage().await;
    assert_eq!(seconds, 15 * (1 + 6));
    let past = events.iter().filter(|e| *e == "vigil.limit.overridden");
    assert_eq!(past.count(), 1);
}

#[tokio::test]
async fn a_released_device_closes_nothing() {
    let mut device = Device::new(vec![cool_down()], Vec::new()).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    game.end();
    device.look(None);
    let game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    // The release arrives between the look and the order.
    device.world.release(device.agent.device_id());
    device.beat().await;
    assert!(device.agent.is_released());
    assert!(!device.has_job());
    device.look(Some(&game));
    assert!(!device.has_job());
}

thread_local! {
    static LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Writes each line to the log of the thread that it comes from.
struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOG.with_borrow_mut(|log| log.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Log every test of this file, each apart from the others. `tracing` remembers for the whole process whether anybody
/// reads a line. With a subscriber for one thread only, that thread loses the lines that another test reaches first.
fn log_every_test() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| ThreadLog)
            .init();
    });
}

#[tokio::test]
async fn the_log_has_the_limit_and_never_the_app() {
    let private = "keepassxc";
    let rule = AppLimit {
        apps: vec![private.to_owned()],
        ..cool_down()
    };
    let mut device = Device::new(vec![rule], Vec::new()).await;
    LOG.take();
    device.look(None);
    let mut program = Program::start(private, device.now + 1);
    device.look(Some(&program));
    program.end();
    device.look(None);
    let program = Program::start(private, device.now + 1);
    device.look(Some(&program));
    let job = device.agent.take_close_job().expect("something to close");
    device.answer(&job, CloserAnswer::Refused(CloserRefusal::OutsideSession));
    let log = String::from_utf8(LOG.take()).expect("text");
    assert!(log.contains("OutsideSession") && log.contains("games"));
    assert!(!log.contains(private));
}

/// A device whose policy names the game both in `apps.deny` and in `limits` or `curfews`.
async fn with_both_rules(
    limits: Vec<AppLimit>,
    curfews: Vec<AppSchedule>,
    gives_notice: bool,
) -> Device {
    let deny = vec![GAME.to_owned()];
    let mut device = Device::with_denied_apps(limits, curfews, deny).await;
    if gives_notice {
        device.agent.give_notices();
    }
    device
}

#[tokio::test]
async fn a_strict_rule_applies_to_an_app_that_the_policy_also_denies_by_name() {
    for (limits, curfews) in [
        (vec![budget()], Vec::new()),
        (Vec::new(), vec![curfew_that_begins()]),
    ] {
        let mut game = Program::start(GAME, 5);
        let mut device = with_both_rules(limits, curfews, true).await;
        device.looks(3, Some(&game));
        assert_eq!(device.notices(), NO_NOTICE, "the limit is not reached");
        assert!(!device.has_job());
        while device.notices().is_empty() {
            assert!(device.now < 300, "no notice");
            assert!(!device.has_job(), "it ran before");
            device.look(Some(&game));
        }
        device.looks(4, Some(&game));
        device.close(&mut game);
        device.look(None);
        assert_eq!(device.shown().await, Some((None, None)));

        let mut again = Program::start(GAME, device.now + 1);
        device.look(Some(&again));
        device.close(&mut again);
        let (events, _) = device.usage().await;
        assert_eq!(events, ["vigil.limit.reached"]);
    }
}

#[tokio::test]
async fn enforced_is_not_shown_while_an_app_with_both_rules_runs_past_its_limit() {
    let game = Program::start(GAME, 5);
    let mut device = with_both_rules(vec![budget()], Vec::new(), false).await;
    device.looks(12, Some(&game));
    assert!(!device.has_job());
    let expected = failed(LimitProblemReason::StillRunning);
    assert_eq!(device.shown().await, Some(expected));
}

#[tokio::test]
async fn the_cool_down_applies_to_an_app_that_the_policy_also_denies_by_name() {
    let mut device = with_both_rules(vec![cool_down()], Vec::new(), true).await;
    let mut first = Program::start(GAME, 5);
    device.looks(2, Some(&first));
    assert!(!device.has_job(), "nothing closes it for `apps.deny`");
    first.end();
    device.look(None);

    let mut second = Program::start(GAME, device.now + 1);
    device.look(Some(&second));
    let job = device.job_after_asking().expect("an order");
    assert!(!device.answer(&job, CloserAnswer::StillRunning));
    device.look(Some(&second));
    device.close(&mut second);
    // Neither attempt prolongs it.
    device.look(None);
    while device.now < 45 + 10 * 60 {
        device.look(None);
    }
    let third = Program::start(GAME, device.now + 1);
    device.looks(2, Some(&third));
    assert!(!device.has_job(), "the cool-down is over");
}

#[tokio::test]
async fn an_app_that_is_only_denied_by_name_is_not_closed_and_counts_for_no_limit() {
    let game = Program::start(GAME, 5);
    let other = AppLimit {
        apps: vec!["org.example.other".to_owned()],
        ..budget()
    };
    let mut device = with_both_rules(vec![other], Vec::new(), true).await;
    for _ in 0..8 {
        device.look(Some(&game));
        assert_eq!(device.notices(), NO_NOTICE);
        assert!(!device.has_job());
    }
    let (events, secs) = device.usage().await;
    assert_eq!(events, Vec::<String>::new());
    assert!(secs >= 7 * 15, "the time counts");
}

fn budget_of(minutes: u32) -> AppLimit {
    AppLimit {
        daily_budget_minutes: Some(minutes),
        ..limit()
    }
}

/// Seconds after `T0` at which [`curfew_after`] begins.
const fn begins(minutes: u64) -> u64 {
    minutes * 60 - T0 % 60
}

#[tokio::test]
async fn the_user_hears_five_minutes_before_a_budget_is_used_up_and_only_once() {
    let mut game = Program::start(GAME, 5);
    let mut device = Device::with_notices(vec![budget_of(7)], Vec::new()).await;
    assert_eq!(device.warnings_until(200, Some(&game)), [299]);
    device.restart().await;
    device.beat().await;
    assert_eq!(device.warnings_until(300, Some(&game)), [0; 0]);
    while device.notices().is_empty() {
        assert!(device.now < 600, "no notice");
        assert_eq!(device.news(), []);
        device.look(Some(&game));
    }
    device.looks(4, Some(&game));
    device.close(&mut game);
    assert_eq!(device.news(), [Heard::Closed]);
    device.looks(3, None);
    assert_eq!(device.news(), [Heard::Closed]);
    device.looks(2, None);
    assert_eq!(device.news(), [], "a minute is enough");
}

#[tokio::test]
async fn the_user_hears_before_a_curfew_begins_wherever_the_app_is() {
    for is_in_front in [true, false] {
        let game = Program::start(GAME, 5);
        let mut device = Device::with_notices(Vec::new(), vec![curfew_after(9)]).await;
        device.look(Some(&game));
        let program = is_in_front.then_some(&game);
        let warnings = device.warnings_until(begins(9) - 60, program);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!((286..=300).contains(&warnings[0]), "{warnings:?}");
    }
}

#[tokio::test]
async fn the_user_hears_before_a_grant_ends_that_lets_the_app_run() {
    let mut game = Program::start(GAME, 5);
    let mut device = with_a_notice_for(&game).await;
    device.allow_game(900).await;
    let warnings = device.warnings_until(900 - 60, Some(&game));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!((286..=301).contains(&warnings[0]), "{warnings:?}");
    // The trusted time of the device is a little behind that of the test.
    while device.now <= 905 {
        device.look(Some(&game));
    }
    device.close(&mut game);
    assert_eq!(device.news(), [Heard::Closed]);
}

#[tokio::test]
async fn a_warning_goes_away_when_the_app_may_run_on() {
    let game = Program::start(GAME, 5);
    let mut device = Device::with_notices(vec![budget_of(7)], Vec::new()).await;
    while device.news().is_empty() {
        assert!(device.now < 300, "no warning");
        device.look(Some(&game));
    }
    device.allow_game(80_000).await;
    device.look(Some(&game));
    assert_eq!(device.news(), []);
}

#[tokio::test]
async fn there_is_no_warning_if_the_time_that_is_left_is_not_certain() {
    for case in ["not measured", "behind", "idle", "unknown", "not confirmed"] {
        let game = Program::start(GAME, 5);
        let rules = if ["idle", "unknown"].contains(&case) {
            (Vec::new(), vec![curfew_after(9)])
        } else {
            (vec![budget_of(7)], Vec::new())
        };
        let mut device = Device::with_notices(rules.0, rules.1).await;
        device.look(Some(&game));
        for _ in 0..30 {
            match case {
                "not measured" if device.now < 90 => device.look_at_nothing(),
                "not measured" => device.look(Some(&game)),
                "behind" if device.now < 100 => device.look(Some(&game)),
                "behind" => device.look(None),
                "idle" => device.look_at_idle(),
                "unknown" => device.look_at_nothing(),
                _ => {
                    if device.now < 30 {
                        device.restart().await;
                    }
                    device.look(Some(&game));
                }
            }
            assert_eq!(device.news(), [], "{case}");
        }
    }
}

#[tokio::test]
async fn there_is_no_warning_for_what_would_not_be_closed() {
    let soft = AppLimit {
        mode: LimitMode::Soft,
        ..budget_of(7)
    };
    for (limit, is_set_up, helper) in [
        (soft, true, Ok(())),
        (budget_of(7), false, Ok(())),
        (budget_of(7), true, Err(LimitProblemReason::HelperMissing)),
    ] {
        let game = Program::start(GAME, 5);
        let mut device = Device::new(vec![limit], Vec::new()).await;
        if is_set_up {
            device.agent.give_notices();
        }
        device.agent.note_closer_test(helper);
        for _ in 0..24 {
            device.look(Some(&game));
            assert_eq!(device.news(), []);
        }
    }
}

#[tokio::test]
async fn the_user_hears_that_an_app_was_closed_which_was_opened_while_denied() {
    let mut device = Device::with_notices(Vec::new(), vec![curfew()]).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    assert_eq!(device.news(), []);
    device.close(&mut game);
    assert_eq!(device.news(), [Heard::Closed]);
}

/// Whether each message that an app was closed has a button to ask the ally.
fn offers(device: &mut Device) -> Vec<bool> {
    let all = device.agent.notices(UPTIME + device.now, T0 + device.now);
    let own = notices_of(&all, PERSON, START + device.now * 100, None);
    let closed = own.into_iter().filter_map(|notice| match notice.news {
        News::Closed { asks_ally, .. } => Some(asks_ally),
        _ => None,
    });
    closed.collect()
}

#[tokio::test]
async fn the_message_after_closing_can_ask_the_ally_who_does_not_learn_from_it_what_was_closed() {
    let mut device = Device::with_notices(Vec::new(), vec![curfew()]).await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
    assert_eq!(offers(&mut device), [true]);
    let check_ins = |device: &Device| {
        let list = device.world.state.db.list_check_ins_for_user(USER, 50);
        list.expect("check-ins")
    };
    device.beat().await;
    assert_eq!(check_ins(&device), [], "closing alone asks for nothing");

    let (sender, mut calls) = ally_calls();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("notices.sock");
    let listener = browser_link::listen(&path).expect("listen");
    let (_notices, shown) = watch::channel(Vec::new());
    let socket = tokio::spawn(serve_notices(listener, shown, sender, None));
    let mut stream = UnixStream::connect(&path).await.expect("connect");
    let question = br#"{"ally":"ask"}"#;
    stream.write_all(question).await.expect("write");
    stream.shutdown().await.expect("shutdown");
    // The account of the socket is that of the test. The person who sees the message has another number here.
    let call = calls.recv().await.expect("a question");
    let (uptime, now) = (UPTIME + device.now, T0 + device.now);
    device.agent.take_ally_call(call, uptime, now).await;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer: Value = serde_json::from_slice(&answer).expect("json");
    assert_eq!(answer["state"], "sent");
    assert_eq!(answer["is_new"], true);
    let got = check_ins(&device);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].note.as_str(), got[0].mood.as_str()),
        (ALLY_REQUEST_NOTE, "tempted")
    );
    socket.abort();
}

#[tokio::test]
async fn an_older_server_leaves_the_button_out() {
    let mut device = Device::with_notices(Vec::new(), vec![curfew()]).await;
    device.world.set_link(Link::HidesAllyRequests).await;
    device.beat().await;
    device.look(None);
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
    assert_eq!(offers(&mut device), [false]);
}

/// A device with notices whose policy closes the apps in `deny`, and has no other rule about apps.
async fn closing_denied(deny: &[&str]) -> Device {
    let apps = AppsConfig {
        deny: deny.iter().map(|name| (*name).to_owned()).collect(),
        close_denied: true,
        ..AppsConfig::default()
    };
    let mut device = Device::with_apps(apps).await;
    device.agent.give_notices();
    device.look(None);
    device
}

fn problem_with_denied_apps(problem: LimitProblemReason) -> Shown {
    (Some("apps.deny".to_owned()), Some(problem))
}

#[tokio::test]
async fn a_denied_app_closes_each_time_it_is_opened_and_the_ally_hears_of_it_once() {
    let mut device = closing_denied(&[GAME]).await;
    for _ in 0..3 {
        let mut game = Program::start(GAME, device.now + 1);
        device.look(Some(&game));
        assert_eq!(device.notices(), NO_NOTICE, "it was denied when it opened");
        device.close(&mut game);
        let warned = ("WARN".to_owned(), 1, 0, None);
        assert_eq!(device.told().await, [warned]);
        device.look(None);
    }
    assert_eq!(device.shown().await, Some((None, None)), "enforced");
    let (events, _) = device.usage().await;
    assert_eq!(events, [""; 0], "no limit was reached");

    // The rest is told together, later.
    while device.now < 3_700 {
        device.look(None);
    }
    let counted = ("INFO".to_owned(), 3, 0, None);
    assert_eq!(device.told().await[1..], [counted]);
}

#[tokio::test]
async fn strict_rules_close_a_browser_without_settings_and_the_ally_hears_of_it() {
    let started = |kind| build_starter_policy(kind, "pol", "usr_sam", None, T0, 10).apps;
    // The name of the process, the class of its window, what the ally reads, and whether only the window is asked.
    for (process, class, told, only_window) in [
        ("falkon", "org.kde.falkon", "falkon", false),
        ("yandex_browser", "Yandex-browser", "yandex_browser", false),
        ("ecosiabrowser", "Ecosia-browser", "ecosiabrowser", false),
        // What Linux keeps of the name.
        (
            "mullvadbrowser.",
            "Mullvad Browser",
            "mullvadbrowser.real",
            false,
        ),
        ("firefox.real", "Tor_Browser", "Tor_Browser", true),
    ] {
        for (kind, closes) in [
            (StarterProfileKind::Strict, true),
            (StarterProfileKind::Standard, false),
            (StarterProfileKind::Focus, false),
        ] {
            let mut device = Device::with_apps(started(kind)).await;
            device.agent.give_notices();
            device.look(None);
            let mut browser = Program::start(process, device.now + 1);
            device.look_with_class(Some(&browser), Some(class));
            if !closes {
                assert!(!device.has_job(), "{kind} {process}");
                assert_eq!(named_to_the_ally(&mut device).await, []);
                continue;
            }
            if only_window {
                let job = device.agent.take_close_job().expect("something to close");
                assert!(job.only_window && job.asks_first);
                assert_eq!(job.app.as_str(), told);
                continue;
            }
            device.close(&mut browser);
            let expected = [(told.to_owned(), 1, 0)];
            assert_eq!(named_to_the_ally(&mut device).await, expected);
        }
    }
}

#[tokio::test]
async fn time_counts_for_an_app_whose_name_is_cut_after_a_dot() {
    let mut device = Device::with_apps(AppsConfig::default()).await;
    let browser = Program::start("mullvadbrowser.", 0);
    device.looks(5, Some(&browser));
    device.beat().await;
    let now = device.world.clock.now_unix_ts();
    let usage = &device.world.state.db;
    let usage = usage.read_usage("usr_sam", &UsageQuery::default(), now);
    let apps = usage.expect("usage").expect("user").apps;
    let mut apps = apps.iter().filter(|app| app.app_id == "mullvadbrowser_");
    assert!(apps.next().is_some_and(|app| app.foreground_seconds >= 60));
}

#[tokio::test]
async fn strict_rules_leave_a_browser_with_settings_open() {
    let kind = StarterProfileKind::Strict;
    let strict = build_starter_policy(kind, "pol", "usr_sam", None, T0, 10).apps;
    let mut device = Device::with_apps(strict).await;
    device.agent.give_notices();
    device.look(None);
    for (process, class) in [
        ("firefox", "firefox"),
        ("chrome", "Google-chrome"),
        ("chromium", "Chromium"),
        ("brave", "Brave-browser"),
        ("msedge", "Microsoft-edge"),
        ("vivaldi-bin", "Vivaldi-stable"),
        ("opera", "Opera"),
    ] {
        let browser = Program::start(process, device.now + 1);
        for _ in 0..2 {
            device.look_with_class(Some(&browser), Some(class));
            assert!(!device.has_job(), "{process}");
        }
    }
    assert_eq!(named_to_the_ally(&mut device).await, []);
}

/// What Linux keeps of [`LONG_NAME`].
const CUT_NAME: &str = "gnome-calculato";
const LONG_NAME: &str = "gnome-calculator";

/// The apps that the reports about denied apps name, each with how often it closed and stayed open.
async fn named_to_the_ally(device: &mut Device) -> Vec<(String, u64, u64)> {
    device.beat().await;
    let db = &device.world.state.db;
    let events = db.list_tamper_events_for_user("usr_sam", 100);
    let events = events.expect("events").into_iter();
    let told = events.filter(|event| event.kind.starts_with("DENIED_APP_"));
    let told = told.map(|event| {
        let report: Value = serde_json::from_str(&event.metadata_json).expect("metadata");
        let times = |key: &str| report[key].as_u64().expect("a count");
        let app = report["app"].as_str().expect("an app").to_owned();
        (app, times("times_closed"), times("times_not_closed"))
    });
    told.collect()
}

#[tokio::test]
async fn a_denied_app_with_a_long_name_closes_by_its_whole_name_and_by_what_linux_keeps() {
    for denied in [LONG_NAME, CUT_NAME] {
        let mut device = closing_denied(&[denied]).await;
        let mut calculator = Program::start(CUT_NAME, device.now + 1);
        device.look_with_class(Some(&calculator), Some("org.gnome.Calculator"));
        device.close(&mut calculator);
        let told = named_to_the_ally(&mut device).await;
        assert_eq!(told, [(denied.to_owned(), 1, 0)]);

        let shorter = Program::start("gnome-calculat", device.now + 1);
        device.look(Some(&shorter));
        assert!(!device.has_job(), "another program");
    }
}

/// Every notice that the user can see now: its kind, the name of the app, and whether the rules always close it.
fn named_to_the_user(device: &mut Device) -> Vec<(&'static str, String, bool)> {
    let all = device.agent.notices(UPTIME + device.now, T0 + device.now);
    assert_eq!(
        notices_of(&all, PERSON + 1, START, None),
        [],
        "not for others"
    );
    let own = notices_of(&all, PERSON, START + device.now * 100, None);
    let told = own.into_iter().map(|notice| match notice.news {
        News::Closing { app, .. } => ("closing", app, false),
        News::Ending { app, .. } => ("ending", app, false),
        News::Closed { app, always, .. } => ("closed", app, always),
    });
    told.map(|(kind, app, always)| (kind, app.as_str().to_owned(), always))
        .collect()
}

#[tokio::test]
async fn all_notices_name_an_app_as_the_rules_do() {
    let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
    let budget = |apps: &[&str]| AppsConfig {
        limits: vec![AppLimit {
            apps: names(apps),
            ..budget_of(7)
        }],
        ..AppsConfig::default()
    };
    let curfew = |apps: &[&str]| AppsConfig {
        schedules: vec![AppSchedule {
            apps: names(apps),
            ..curfew_after(9)
        }],
        ..AppsConfig::default()
    };
    let denied = |apps: &[&str]| AppsConfig {
        deny: names(apps),
        close_denied: true,
        ..AppsConfig::default()
    };
    let beta = "gnome-calculator-beta";
    for (apps, name, always) in [
        (budget(&[LONG_NAME]), LONG_NAME, false),
        (curfew(&[LONG_NAME]), LONG_NAME, false),
        (denied(&[LONG_NAME]), LONG_NAME, true),
        (denied(&[CUT_NAME]), CUT_NAME, true),
        // It can be either.
        (denied(&[beta, LONG_NAME]), CUT_NAME, true),
        (budget(&[beta, LONG_NAME]), CUT_NAME, false),
    ] {
        let mut calculator = Program::start(CUT_NAME, 5);
        let mut device = Device::with_apps(apps).await;
        device.agent.give_notices();
        let mut kinds = Vec::new();
        for _ in 0..60 {
            device.look(Some(&calculator));
            for (kind, app, _) in named_to_the_user(&mut device) {
                assert_eq!(app, name, "{kind}");
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
            // The last look at a notice that is over finds something to close.
            if kinds.contains(&"closing") && named_to_the_user(&mut device).is_empty() {
                break;
            }
        }
        let expected: &[&str] = if always {
            &["closing"]
        } else {
            &["ending", "closing"]
        };
        assert_eq!(kinds, expected);
        device.close(&mut calculator);
        let closed = ("closed", name.to_owned(), always);
        assert_eq!(named_to_the_user(&mut device), [closed]);
    }
}

#[tokio::test]
async fn limits_curfews_and_grants_know_an_app_by_its_long_name() {
    let named = |name: &str| vec![name.to_owned()];
    let curfew = AppSchedule {
        apps: named(LONG_NAME),
        ..curfew()
    };
    let cool_down = AppLimit {
        apps: named(LONG_NAME),
        ..cool_down()
    };
    for (limits, curfews) in [(Vec::new(), vec![curfew]), (vec![cool_down], Vec::new())] {
        for (granted, closes) in [
            (None, true),
            (Some(LONG_NAME), false),
            (Some("chess"), true),
        ] {
            let mut device = Device::new(limits.clone(), curfews.clone()).await;
            device.look(None);
            let mut calculator = Program::start(CUT_NAME, device.now + 1);
            device.look(Some(&calculator));
            calculator.end();
            device.look(None);
            if let Some(app) = granted {
                let scope = GrantScope::AllowApp(app.to_owned());
                let id = device.agent.device_id();
                device.world.grant(id, "grt_app", scope);
                device.beat().await;
            }
            let calculator = Program::start(CUT_NAME, device.now + 1);
            device.look(Some(&calculator));
            assert_eq!(device.has_job(), closes, "{limits:?} {granted:?}");
        }
    }
}

#[tokio::test]
async fn a_program_that_must_stay_is_not_closed_for_a_name_with_the_same_beginning() {
    let mut device = closing_denied(&["xdg-desktop-portrait"]).await;
    let portal = Program::start("xdg-desktop-por", device.now + 1);
    for _ in 0..6 {
        device.now += 15;
        let mut front = portal.front();
        portal.name.clone_into(&mut front.name);
        device.look_at(front, portal.name, None);
        assert_eq!(device.notices(), NO_NOTICE);
        assert!(!device.has_job());
    }
    let refused = Some(problem_with_denied_apps(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused);
    let told = named_to_the_ally(&mut device).await;
    assert_eq!(told, [("xdg-desktop-portrait".to_owned(), 0, 1)]);
}

#[tokio::test]
async fn a_denied_app_that_runs_already_gets_one_notice() {
    let mut game = Program::start(GAME, 5);
    let mut device = closing_denied(&[GAME]).await;
    device.look(Some(&game));
    assert_eq!(device.notices(), [60]);
    assert!(!device.has_job());
    // Another window does not help it.
    device.looks(3, None);
    assert!(!device.has_job());
    device.look(None);
    device.close(&mut game);
    assert_eq!(device.told().await, [("WARN".to_owned(), 1, 0, None)]);
}

#[tokio::test]
async fn a_denied_app_that_could_not_be_closed_is_louder_and_no_other_app_hides_it() {
    let mut device = closing_denied(&[GAME, "editor2"]).await;
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    for _ in 0..2 {
        let job = device.job_after_asking().expect("an order");
        assert!(!device.answer(&job, CloserAnswer::StillRunning));
        device.look(Some(&game));
    }
    let failed = || {
        (
            "HIGH_TAMPER".to_owned(),
            0,
            1,
            Some("still_running".to_owned()),
        )
    };
    let expected = Some(problem_with_denied_apps(LimitProblemReason::StillRunning));
    assert_eq!(device.shown().await, expected);
    assert_eq!(device.told().await, [failed()], "one process counts once");

    let mut other = Program::start("editor2", device.now + 1);
    device.look(Some(&other));
    device.close(&mut other);
    assert_eq!(device.shown().await, expected, "the game is still open");

    device.look(Some(&game));
    device.close(&mut game);
    device.look(None);
    assert_eq!(device.shown().await, Some((None, None)));
}

#[tokio::test]
async fn a_denied_app_that_nothing_closes_is_reported() {
    let game = Program::start(GAME, 5);
    let apps = AppsConfig {
        deny: vec![GAME.to_owned()],
        close_denied: true,
        ..AppsConfig::default()
    };
    // Nobody set up a way to show notices.
    let mut device = Device::with_apps(apps).await;
    device.looks(3, Some(&game));
    assert!(!device.has_job());
    let failed = (
        "HIGH_TAMPER".to_owned(),
        0,
        1,
        Some("still_running".to_owned()),
    );
    assert_eq!(device.told().await, [failed]);
    let expected = problem_with_denied_apps(LimitProblemReason::StillRunning);
    assert_eq!(device.shown().await, Some(expected));
}

#[tokio::test]
async fn a_name_that_must_not_be_closed_is_not_closed_and_the_others_are() {
    let mut device = closing_denied(&[GAME, "python3", "bash"]).await;
    let refused = Some(problem_with_denied_apps(LimitProblemReason::Refused));
    assert_eq!(device.shown().await, refused, "before anybody opens one");
    for name in ["python3", "bash"] {
        let program = Program::start(name, device.now + 1);
        for _ in 0..6 {
            device.look(Some(&program));
            assert_eq!(device.notices(), NO_NOTICE);
            assert!(!device.has_job());
        }
    }
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
    device.look(None);
    assert_eq!(device.shown().await, refused, "never enforced as a whole");
    assert_eq!(device.told().await, [("WARN".to_owned(), 1, 0, None)]);
}

#[tokio::test]
async fn a_grant_opens_a_denied_app_and_it_closes_again_afterwards() {
    let mut device = closing_denied(&[GAME]).await;
    let mut game = Program::start(GAME, device.now + 1);
    let until = device.now + 120;
    device.allow_game(until).await;
    while device.now + 15 < until {
        device.look(Some(&game));
        assert_eq!(device.notices(), NO_NOTICE);
        assert!(!device.has_job());
    }
    while device.notices().is_empty() {
        assert!(device.now < until + 60, "no notice");
        device.look(Some(&game));
    }
    device.looks(4, Some(&game));
    device.close(&mut game);
    assert_eq!(device.told().await, [("WARN".to_owned(), 1, 0, None)]);
}

#[tokio::test]
async fn what_happened_to_a_denied_app_waits_for_a_newer_server_and_survives_a_restart() {
    let mut device = closing_denied(&[GAME]).await;
    device.world.set_link(Link::HidesDeniedApps).await;
    device.beat().await;
    let mut game = Program::start(GAME, device.now + 1);
    device.look(Some(&game));
    device.close(&mut game);
    device.look(None);
    assert_eq!(device.told().await, [], "an older server would not know it");
    device.restart().await;
    device.world.set_link(Link::Up).await;
    device.beat().await;
    device.look(None);
    assert_eq!(device.told().await, [("WARN".to_owned(), 1, 0, None)]);
}

#[tokio::test]
async fn a_flatpak_app_is_closed_whole_by_the_name_of_its_process_or_its_id() {
    let id = "org.supertuxproject.SuperTux";
    for named in [GAME, id] {
        let limit = AppLimit {
            apps: vec![named.to_owned()],
            ..cool_down()
        };
        let mut device = Device::new(vec![limit], Vec::new()).await;
        device.look(None);
        let mut game = Program::start(GAME, device.now + 1);
        device.look_with(Some(&game), Some(id), None);
        assert!(!device.has_job(), "{named}: the first open");
        game.end();
        device.look(None);
        let game = Program::start(GAME, device.now + 1);
        device.look_with(Some(&game), Some(id), None);
        let job = device.agent.take_close_job().expect("something to close");
        assert_eq!(job.app.as_str(), named);
        assert!(!job.only_window, "{named}: the process is the app");
    }
}
