//! A real server and a daemon whose person leaves alone, restarted at every step.
//!
//! They are not in `tests/`, because only the unit tests can set the running clock.

#[expect(dead_code, reason = "the integration tests use the rest")]
#[path = "../../../tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use vigil_core::{
    DevicePublicKey, ExitNotice, ExitReceipt, ExitStage, ExitStep, ExitWay, GrantScope,
    PolicyBundle, ServerKeypair, SignedExitMessage, SinceBoot, SoloExitError, SoloExitProof,
    StarterProfileKind, TYPE_A, build_query, build_starter_policy, sign_exit_notice,
    sign_exit_receipt, verify_exit_notice, verify_exit_receipt,
};

use self::common::{Link, T0, UPTIME, USER, World};
use crate::agent::{DaemonAgent, DaemonError};
use crate::leave::{
    EndReport, LeaveAnswer, LeaveCall, LeaveProblem, LeaveRequest, LeaveView, leave_calls,
};
use crate::solo_exit::RunningClock;
use crate::state::{StateError, uncounted_release};
#[cfg(target_os = "linux")]
use crate::system_restore::{
    CheckedEnd, EndedBy, RestoreRefused, RestoreReport, Step, SystemRestore,
};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const BLOCKED: &str = "blocked.example.test";

const STORED: &str = "SOLO_EXIT_NOTICE_STORED";
const REFUSED: &str = "SOLO_EXIT_NOTICE_REFUSED";
const MISMATCH: &str = "EXIT_NOTICE_MISMATCH";
const CLEAN: &str = "CLEAN_UNENROLL";
const ATTEMPT: &str = "UNINSTALL_ATTEMPT";

/// A device with its state directory and its clocks, and the server.
struct Laptop {
    world: World,
    dir: TempDir,
    agent: Box<DaemonAgent>,
    running: SinceBoot,
    /// Reading of the daemon's own monotonic clock.
    uptime: u64,
    wall: u64,
}

fn policy(version: u64, exit_wait_days: Option<u64>) -> PolicyBundle {
    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", USER, None, T0, 200);
    policy.policy_version = version;
    policy.exit_wait_days = exit_wait_days;
    policy.domains.deny = vec![BLOCKED.to_owned()];
    policy
}

impl Laptop {
    async fn new(exit_wait_days: Option<u64>) -> Self {
        let world = World::new().await;
        world.store_policy(&policy(1, exit_wait_days), &world.moderator);
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = Box::new(Box::pin(world.enroll(dir.path())).await);
        let mut laptop = Self {
            world,
            dir,
            agent,
            running: SinceBoot {
                boot: "boot".to_owned(),
                secs: 5_000,
            },
            uptime: UPTIME,
            wall: T0,
        };
        laptop.set_clock();
        laptop.beat().await;
        laptop
    }

    /// With an exit of which the server has the notice.
    async fn declared(exit_wait_days: Option<u64>) -> Self {
        let mut laptop = Box::pin(Self::new(exit_wait_days)).await;
        laptop.declare().await.expect("declare");
        assert_eq!(laptop.stored(), ["declared"]);
        laptop
    }

    fn set_clock(&mut self) {
        self.agent.running_clock = RunningClock::Set(self.running.clone());
    }

    /// Time passes while the device runs.
    fn pass(&mut self, secs: u64) {
        self.running.secs += secs;
        self.uptime += secs;
        self.wall += secs;
        self.world.clock.advance(secs);
        self.set_clock();
    }

    /// The daemon ends without a warning, and starts again.
    async fn restart(&mut self) {
        self.try_restart().await.expect("restart");
    }

    async fn try_restart(&mut self) -> Result<(), DaemonError> {
        // This frees the directory. What the old daemon had only in memory goes with it.
        self.agent.store = None;
        let started = Box::pin(self.world.restart(self.dir.path(), self.wall)).await;
        *self.agent = started?;
        self.uptime = 0;
        self.set_clock();
        Ok(())
    }

    /// The device is off for `secs`.
    async fn off(&mut self, secs: u64) {
        self.running.boot.push('+');
        self.running.secs = 20;
        self.wall += secs;
        self.world.clock.advance(secs);
        self.restart().await;
    }

    async fn try_beat(&mut self) -> Result<(), DaemonError> {
        let sent = self.agent.send_heartbeat(self.uptime, self.wall).await;
        sent.map(|_| ())
    }

    /// A heartbeat that the server takes.
    async fn beat(&mut self) {
        self.try_beat().await.expect("heartbeat");
    }

    async fn beat_daily(&mut self, days: u64) {
        for _ in 0..days {
            self.pass(DAY);
            self.beat().await;
        }
    }

    /// A day on which nothing reaches the server.
    async fn day_without_server(&mut self) {
        self.pass(DAY);
        self.try_beat().await.expect_err("no server");
    }

    async fn declare(&mut self) -> Result<(), DaemonError> {
        self.agent.declare_solo_exit(self.wall).await
    }

    async fn cancel(&mut self) -> Result<(), DaemonError> {
        self.agent.cancel_solo_exit(self.wall).await
    }

    async fn confirm(&mut self) -> Result<ExitWay, DaemonError> {
        self.agent.confirm_solo_exit(self.wall).await
    }

    /// Up to where the person can confirm.
    async fn ready() -> Self {
        let mut laptop = Box::pin(Self::declared(None)).await;
        laptop.beat_daily(14).await;
        assert_eq!(laptop.stored(), ["declared", "last_day"]);
        laptop
    }

    /// What was put in the audit log under `action`, oldest first.
    fn audited(&self, action: &str) -> Vec<Value> {
        let mut entries = self.world.state.db.list_audit_log(10_000).expect("audit");
        entries.sort_by_key(|entry| entry.id);
        entries.retain(|entry| entry.action == action);
        let details = entries.iter().map(|entry| entry.details_json.as_str());
        details
            .map(|details| serde_json::from_str(details).expect("details"))
            .collect()
    }

    /// The steps of the notices that the server took.
    fn stored(&self) -> Vec<String> {
        let step = |entry: &Value| entry["step"].as_str().expect("step").to_owned();
        self.audited(STORED).iter().map(step).collect()
    }

    fn count(&self, kind: &str) -> usize {
        let kinds = self.world.event_kinds();
        kinds.iter().filter(|stored| *stored == kind).count()
    }

    fn is_released_on_server(&self) -> bool {
        let device = self.world.device(self.agent.device_id());
        device.unenrolled_at.is_some()
    }

    fn last_step(&self) -> Option<ExitStep> {
        let latest = self.agent.solo_exits.latest();
        latest.map(vigil_core::SoloExit::last_step)
    }

    async fn filters(&self) -> bool {
        let query = build_query(7, BLOCKED, TYPE_A).expect("query");
        let answer = self.agent.dns_proxy().handle_query(&query, self.wall).await;
        answer.expect("answer")[3] % 16 != 0
    }

    #[track_caller]
    fn assert_state(&self, protected: bool) {
        assert_eq!(self.agent.is_released(), !protected);
        assert_eq!(self.world.firewall.active_ruleset().is_some(), protected);
        assert_eq!(self.path("state.json").exists(), protected);
    }

    /// Confirming ends nothing.
    async fn assert_too_early(&mut self) {
        let refused = self.confirm().await;
        assert!(matches!(
            refused,
            Err(DaemonError::SoloExit(SoloExitError::TooEarly))
        ));
        self.assert_state(true);
        assert!(self.filters().await);
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Nothing can be saved from now on, as on a full disk.
    fn break_disk(&self) {
        std::fs::create_dir(self.path("state.json.tmp")).expect("in the way");
    }

    fn repair_disk(&self) {
        std::fs::remove_dir(self.path("state.json.tmp")).expect("out of the way");
    }

    fn saved(&self) -> Value {
        let raw = std::fs::read(self.path("state.json")).expect("state");
        serde_json::from_slice(&raw).expect("json")
    }

    fn write_saved(&self, saved: &Value) {
        let raw = serde_json::to_vec(saved).expect("json");
        std::fs::write(self.path("state.json"), raw).expect("write");
    }
}

fn is_running(laptop: &Laptop) -> bool {
    let latest = laptop.agent.solo_exits.latest();
    latest.is_some_and(vigil_core::SoloExit::is_running)
}

#[tokio::test]
async fn an_exit_survives_a_restart_at_every_step_and_protection_lasts_until_the_end() {
    let mut laptop = Laptop::declared(None).await;
    for day in 1..=13 {
        laptop.assert_too_early().await;
        laptop.restart().await;
        laptop.pass(DAY - 1);
        laptop.beat().await;
        if day == 13 {
            assert_eq!(laptop.stored(), ["declared"], "a second is left");
        }
        laptop.restart().await;
        laptop.pass(1);
        laptop.beat().await;
        assert!(laptop.filters().await);
    }
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
    laptop.restart().await;
    laptop.pass(DAY - 1);
    laptop.beat().await;
    laptop.assert_too_early().await;
    laptop.pass(1);
    laptop.assert_too_early().await;
    laptop.beat().await;
    // The end of the wait alone ends nothing.
    laptop.restart().await;
    laptop.beat().await;
    laptop.assert_state(true);
    assert!(laptop.filters().await);
    assert_eq!(laptop.count(MISMATCH), 0);
    assert_eq!(laptop.count(CLEAN), 0);

    let way = laptop.confirm().await.expect("confirm");
    assert_eq!(way, ExitWay::AfterTheWait);
    laptop.assert_state(false);
    assert!(!laptop.filters().await);
    assert_eq!(laptop.stored(), ["declared", "last_day", "finished"]);
    let clean = laptop.world.events().pop().expect("event");
    assert_eq!(clean.0, CLEAN);
    assert_eq!(clean.1["way"], "after_the_wait");
    assert!(laptop.is_released_on_server());
    assert_eq!(laptop.count(ATTEMPT), 0);

    // What the step that restores the system will check.
    let raw = std::fs::read(laptop.path("solo-exit.json")).expect("proof");
    let proof: SoloExitProof = serde_json::from_slice(&raw).expect("proof");
    assert_eq!(proof.way, ExitWay::AfterTheWait);
    let key = DevicePublicKey::from_base64url(&proof.device_pk_b64).expect("key");
    let server = laptop.world.state.server_keypair.public_key();
    assert_eq!(proof.server_pk_b64, server.to_base64url());
    assert_eq!((proof.notices.len(), proof.receipts.len()), (3, 3));
    for (notice, receipt) in proof.notices.iter().zip(&proof.receipts) {
        let notice = verify_exit_notice(notice, &proof.device_id, &key).expect("notice");
        verify_exit_receipt(receipt, &notice, server).expect("receipt");
    }
    let secret = laptop.agent.device_keypair.secret_base64url();
    assert!(!String::from_utf8_lossy(&raw).contains(&secret));

    let refused = laptop.declare().await;
    assert!(matches!(refused, Err(DaemonError::InvalidState(_))));
}

/// Root's step, for files below a directory of its own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn root_accepts_what_the_daemon_leaves_after_either_way_out_and_nothing_before() {
    use crate::enrolled_device;
    use vigil_core::ExitEvidence;

    for way in [ExitWay::AfterTheWait, ExitWay::WithoutServer] {
        let root = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(root.path().join("etc/vigil")).expect("directory");
        let mut laptop = Laptop::declared(None).await;
        enrolled_device::note(root.path(), laptop.dir.path()).expect("noted");
        let read = |laptop: &Laptop| CheckedEnd::read(laptop.dir.path(), root.path());
        if way == ExitWay::AfterTheWait {
            laptop.beat_daily(14).await;
        } else {
            laptop.world.set_link(Link::Down).await;
            for _ in 0..30 {
                laptop.day_without_server().await;
            }
            // Root does not wait for the server.
            assert_eq!(laptop.confirm().await.expect("confirm"), way);
            let end = read(&laptop).expect("finished");
            assert!(end.report_is_pending());
            laptop.world.set_link(Link::Up).await;
        }
        if way == ExitWay::AfterTheWait {
            let refusal = read(&laptop).expect_err("a device");
            assert!(matches!(refusal, RestoreRefused::StillEnrolled(_)));
            assert_eq!(laptop.confirm().await.expect("confirm"), way);
        } else {
            let reported = laptop.agent.finish_release(laptop.wall).await;
            reported.expect("reported");
        }

        let end = read(&laptop).expect("a finished exit");
        assert!(!end.report_is_pending());
        let EndedBy::Exit {
            evidence,
            end_has_receipt,
            ..
        } = end.ended_by()
        else {
            panic!("not an exit");
        };
        let expected = match way {
            ExitWay::AfterTheWait => ExitEvidence::ServerConfirmed,
            ExitWay::WithoutServer => ExitEvidence::DeviceOnly,
        };
        assert_eq!((*evidence, *end_has_receipt), (expected, true));

        // Another device is enrolled here. The exit of this one is gone, also if its state is lost.
        laptop.agent.store = None;
        let next = World::new().await;
        drop(Box::pin(next.enroll(laptop.dir.path())).await);
        std::fs::remove_file(laptop.path("state.json")).expect("remove");
        let refusal = read(&laptop).expect_err("another device");
        assert!(matches!(refusal, RestoreRefused::NoRelease(_)));
    }
}

/// Files of a computer that root restores, below a directory of its own.
#[cfg(target_os = "linux")]
struct Computer {
    root: TempDir,
    firewall: crate::InMemoryFirewallBackend,
}

#[cfg(target_os = "linux")]
impl Computer {
    const RESOLVER: &str = "etc/resolv.conf";
    const POLICY: &str = "etc/chromium/policies/managed/vigil.json";
    const ENABLED: &str = "etc/systemd/system/multi-user.target.wants/vigil-daemon.service";

    /// As the guide sets it up.
    fn new() -> Self {
        let computer = Self {
            root: tempfile::tempdir().expect("tempdir"),
            firewall: crate::InMemoryFirewallBackend::new(),
        };
        computer.write(Self::RESOLVER, "nameserver 127.0.0.1\noptions edns0\n");
        computer.write("etc/vigil/resolv.conf.before", "nameserver 192.0.2.1\n");
        computer.write("etc/vigil/daemon.env", "");
        computer.write(Self::ENABLED, "");
        computer.write("var/log/other", "");
        computer.write_policy();
        computer
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root.path().join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        std::fs::write(path, text).expect("write");
    }

    fn write_policy(&self) {
        let policy = crate::templates::CHROMIUM_BROWSERS[0].policy(None);
        self.write(Self::POLICY, &policy.expect("policy"));
    }

    fn has(&self, path: &str) -> bool {
        self.root.path().join(path).exists()
    }

    fn read(&self, laptop: &Laptop) -> Result<CheckedEnd, RestoreRefused> {
        CheckedEnd::read(laptop.dir.path(), self.root.path())
    }

    /// What root does by hand. Returns what it wrote down.
    fn restore(&self, laptop: &Laptop) -> RestoreReport {
        let end = self.read(laptop).expect("a finished exit");
        let system = SystemRestore::new(self.root.path(), &self.firewall);
        let report = system.run(&end, laptop.wall);
        assert!(report.is_complete());
        system.record(&report).expect("record");
        assert!(system.is_recorded(&end));
        report
    }

    fn is_recorded(&self, laptop: &Laptop) -> bool {
        let end = self.read(laptop).expect("a finished exit");
        SystemRestore::new(self.root.path(), &self.firewall).is_recorded(&end)
    }

    /// Lookups and browsers work whether the daemon runs or not.
    #[track_caller]
    fn assert_restored(&self) {
        let resolver = std::fs::read_to_string(self.root.path().join(Self::RESOLVER));
        assert_eq!(resolver.expect("resolver"), "nameserver 192.0.2.1\n");
        assert!(!self.has(Self::POLICY));
    }

    #[track_caller]
    fn assert_refused(&self, laptop: &Laptop) {
        let refusal = self.read(laptop).expect_err("it was accepted");
        assert!(matches!(refusal, RestoreRefused::StillEnrolled(_)));
    }
}

#[cfg(target_os = "linux")]
impl Laptop {
    /// Up to where the person can confirm without the server.
    async fn ready_without_server() -> Self {
        let mut laptop = Box::pin(Self::new(None)).await;
        laptop.world.set_link(Link::Down).await;
        laptop.declare().await.expect("saved");
        for _ in 0..30 {
            laptop.day_without_server().await;
        }
        laptop
    }

    /// Left without the server, which has not come back.
    async fn left_without_server() -> Self {
        let mut laptop = Box::pin(Self::ready_without_server()).await;
        laptop.confirm().await.expect("30 days");
        laptop.assert_unreported();
        laptop
    }

    #[track_caller]
    fn assert_unreported(&self) {
        assert!(self.agent.is_released());
        assert!(self.path("state.json").exists(), "the report is kept");
    }

    async fn report(&mut self) -> Result<(), DaemonError> {
        self.agent.finish_release(self.wall).await
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_system_is_restored_without_the_server_and_the_report_goes_out_when_it_is_back() {
    let mut laptop = Laptop::left_without_server().await;
    let computer = Computer::new();
    assert!(laptop.agent.should_let_root_restore(), "root has to look");
    assert!(!computer.is_recorded(&laptop));
    let report = computer.restore(&laptop);
    computer.assert_restored();
    assert!(report.report_is_pending);
    let unsent = |step: &&Step| step.detail.contains("NOT SENT");
    assert_eq!(report.steps.iter().filter(unsent).count(), 1);
    // The daemon needs these, and nobody is told to delete them.
    assert!(computer.has(Computer::ENABLED) && computer.has("etc/vigil/daemon.env"));
    assert!(!report.steps.iter().any(|s| s.what.contains("daemon.env")));

    // Again, with nothing to do, and after an upgrade that brought a policy back.
    let system = SystemRestore::new(computer.root.path(), &computer.firewall);
    let run = || system.run(&computer.read(&laptop).expect("an exit"), laptop.wall);
    assert!(run().changed_nothing());
    computer.write_policy();
    assert!(!run().changed_nothing());
    computer.assert_restored();

    // The next runs go on with the report, and do not end for root again.
    for _ in 0..2 {
        laptop.restart().await;
        laptop.report().await.expect_err("no server");
        assert!(!laptop.agent.should_let_root_restore());
        laptop.assert_unreported();
        assert!(!laptop.filters().await);
    }
    laptop.world.set_link(Link::Up).await;
    laptop.restart().await;
    laptop.report().await.expect("reported");
    assert_eq!(laptop.stored(), ["declared", "finished"]);
    assert_eq!(laptop.count(CLEAN), 1);
    assert!(laptop.is_released_on_server());
    laptop.assert_state(false);

    // Now the rest can go too.
    assert!(!computer.is_recorded(&laptop));
    let report = computer.restore(&laptop);
    assert!(!report.report_is_pending);
    assert!(!computer.has(Computer::ENABLED));
    assert!(report.steps.iter().any(|s| s.what.contains("daemon.env")));
    computer.assert_restored();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn whoever_deletes_the_unsent_report_can_take_the_rest_away() {
    let laptop = Laptop::left_without_server().await;
    let computer = Computer::new();
    computer.restore(&laptop);
    std::fs::remove_file(laptop.path("state.json")).expect("remove");
    let report = computer.restore(&laptop);
    assert!(!computer.has(Computer::ENABLED));
    let EndedBy::Exit {
        end_has_receipt, ..
    } = report.ended_by
    else {
        panic!("not an exit");
    };
    assert!(
        !end_has_receipt,
        "the log says that the server never had it"
    );
}

/// Checks nothing. `make build/exit-states` runs it, because the package tests need the files of a real exit and no program
/// can finish one yet. It writes the state directory just before and just after the confirmation, and fitting settings.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "writes files for the package tests"]
async fn write_the_states_for_the_package_tests() {
    let out = std::env::var_os("VIGIL_EXIT_STATES").expect("VIGIL_EXIT_STATES names a directory");
    let out = PathBuf::from(out);
    let keep = |laptop: &Laptop, name: &str| {
        let to = out.join(name);
        std::fs::create_dir_all(&to).expect("directory");
        for entry in std::fs::read_dir(laptop.dir.path()).expect("state directory") {
            let entry = entry.expect("entry");
            std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
        }
    };
    let mut laptop = Laptop::ready_without_server().await;
    laptop.assert_state(true);
    keep(&laptop, "waiting");
    laptop.confirm().await.expect("30 days");
    laptop.assert_unreported();
    keep(&laptop, "left");
    // Nothing listens at that address, as when the server is gone for good.
    let moderator = laptop.world.moderator.public_key().to_base64url();
    let settings = format!("VIGIL_SERVER_URL=http://127.0.0.1:9\nVIGIL_MODERATOR_PK={moderator}\n");
    std::fs::write(out.join("daemon.env"), settings).expect("settings");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_server_that_is_back_before_the_restoration_gets_the_report_first() {
    let mut laptop = Laptop::left_without_server().await;
    laptop.world.set_link(Link::Up).await;
    laptop.report().await.expect("reported");
    assert!(laptop.is_released_on_server());
    laptop.assert_state(false);
    let computer = Computer::new();
    assert!(!computer.restore(&laptop).report_is_pending);
    computer.assert_restored();
    assert!(!computer.has(Computer::ENABLED));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_interruption_before_the_proof_or_before_the_restoration_loses_neither() {
    let mut laptop = Laptop::left_without_server().await;
    let computer = Computer::new();
    // It ended after the state was saved and before the proof.
    std::fs::remove_file(laptop.path("solo-exit.json")).expect("remove");
    computer.assert_refused(&laptop);
    laptop.restart().await;
    laptop.report().await.expect_err("no server");
    assert!(
        laptop.agent.should_let_root_restore(),
        "root has not seen it"
    );
    // It ended before root did anything, and once more before root wrote it down.
    laptop.restart().await;
    let end = computer.read(&laptop).expect("a finished exit");
    let system = SystemRestore::new(computer.root.path(), &computer.firewall);
    assert!(system.run(&end, laptop.wall).is_complete());
    assert!(!computer.is_recorded(&laptop));
    computer.restore(&laptop);
    computer.assert_restored();
    laptop.assert_unreported();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn nothing_is_restored_while_protection_goes_on() {
    let computer = Computer::new();
    // An exit of this very device that is good in itself.
    let mut laptop = Laptop::left_without_server().await;
    let proof = std::fs::read(laptop.path("solo-exit.json")).expect("proof");
    let ended = laptop.saved();

    // The state says something else than the proof, or cannot be used.
    let mut enrolled = ended.clone();
    enrolled["released"] = json!(false);
    enrolled["solo_exits"] = Value::Null;
    enrolled
        .as_object_mut()
        .expect("state")
        .remove("solo_exits");
    let mut not_released = ended.clone();
    not_released["released"] = json!(false);
    let mut by_release = ended.clone();
    by_release
        .as_object_mut()
        .expect("state")
        .remove("solo_exits");
    let mut without_way = ended.clone();
    without_way["solo_exits"]["way"] = Value::Null;
    let mut newer = ended.clone();
    newer["format"] = json!(1_000);
    for state in [enrolled, not_released, by_release, without_way, newer] {
        laptop.write_saved(&state);
        computer.assert_refused(&laptop);
    }
    std::fs::write(laptop.path("state.json"), "{").expect("write");
    computer.assert_refused(&laptop);
    laptop.write_saved(&ended);
    computer.read(&laptop).expect("the state as it was");

    // Damaged, or from somewhere else.
    std::fs::write(laptop.path("solo-exit.json"), "{}").expect("write");
    let refusal = computer.read(&laptop).expect_err("damaged");
    assert!(matches!(refusal, RestoreRefused::State(_)));
    let other = Laptop::left_without_server().await;
    let foreign = std::fs::read(other.path("solo-exit.json")).expect("proof");
    std::fs::write(laptop.path("solo-exit.json"), &foreign).expect("write");
    let refusal = computer.read(&laptop).expect_err("foreign");
    assert!(matches!(refusal, RestoreRefused::MixedUp));

    // Running, cancelled, and enrolled as another device, beside that good proof.
    laptop = Laptop::ready_without_server().await;
    std::fs::write(laptop.path("solo-exit.json"), &proof).expect("write");
    computer.assert_refused(&laptop);
    laptop.cancel().await.expect("cancel");
    computer.assert_refused(&laptop);

    // Lapsed.
    laptop = Laptop::ready_without_server().await;
    std::fs::write(laptop.path("solo-exit.json"), &proof).expect("write");
    for _ in 0..8 {
        laptop.day_without_server().await;
    }
    assert_eq!(laptop.last_step(), Some(ExitStep::Lapsed));
    computer.assert_refused(&laptop);
    assert!(computer.has(Computer::POLICY) && computer.has(Computer::ENABLED));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_end_that_could_not_be_saved_leaves_no_proof() {
    let mut laptop = Laptop::ready_without_server().await;
    let computer = Computer::new();
    laptop.break_disk();
    laptop.confirm().await.expect_err("it cannot be saved");
    laptop.assert_state(true);
    assert!(!laptop.path("solo-exit.json").exists());
    computer.assert_refused(&laptop);
}

#[tokio::test]
async fn the_wait_is_the_one_of_the_policy_at_the_declaration() {
    let mut laptop = Laptop::declared(Some(20)).await;
    for (version, days) in [(2, 14), (3, 30)] {
        laptop
            .world
            .store_policy(&policy(version, Some(days)), &laptop.world.moderator);
        laptop.beat_daily(9).await;
        assert_eq!(laptop.agent.active_policy_version(), version);
        assert_eq!(laptop.stored(), ["declared"]);
    }
    laptop.beat_daily(1).await;
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
    laptop.assert_too_early().await;
    laptop.beat_daily(1).await;
    laptop.confirm().await.expect("after 20 days");
    assert!(laptop.is_released_on_server());
}

#[tokio::test]
async fn nothing_counts_and_nobody_was_told_while_the_declaration_is_offline() {
    let mut laptop = Laptop::new(None).await;
    laptop.world.set_link(Link::Down).await;
    laptop.declare().await.expect("saved");
    for _ in 0..20 {
        laptop.day_without_server().await;
    }
    laptop.restart().await;
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared"]);
    // The notice came before the first heartbeat that speaks of the exit.
    assert_eq!(laptop.count(MISMATCH), 0);
    laptop.beat_daily(12).await;
    laptop.assert_too_early().await;
    assert_eq!(laptop.stored(), ["declared"]);
    laptop.beat_daily(1).await;
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
}

#[tokio::test]
async fn time_while_the_device_is_off_counts_but_the_last_day_is_still_to_come() {
    let mut laptop = Laptop::declared(None).await;
    laptop.off(60 * DAY).await;
    laptop.assert_too_early().await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
    laptop.assert_too_early().await;
    laptop.pass(DAY - 1);
    laptop.beat().await;
    laptop.assert_too_early().await;
    laptop.pass(1);
    laptop.beat().await;
    laptop.confirm().await.expect("confirm");
}

#[tokio::test]
async fn a_jump_of_the_wall_clock_and_the_server_gives_no_time() {
    let mut laptop = Laptop::declared(None).await;
    laptop.wall += 40 * DAY;
    laptop.world.clock.advance(40 * DAY);
    laptop.pass(HOUR);
    laptop.beat().await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared"]);
    laptop.assert_too_early().await;
}

#[tokio::test]
async fn an_exit_that_nobody_confirms_lapses_and_a_new_one_starts_from_zero() {
    let mut laptop = Laptop::ready().await;
    laptop.beat_daily(6).await;
    laptop.restart().await;
    laptop.pass(DAY);
    laptop.beat().await;
    let refused = laptop.confirm().await;
    assert!(matches!(
        refused,
        Err(DaemonError::SoloExit(SoloExitError::NotRunning))
    ));
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "last_day", "lapsed"]);
    laptop.assert_state(true);

    laptop.restart().await;
    laptop.declare().await.expect("declare again");
    laptop.beat_daily(12).await;
    laptop.assert_too_early().await;
    assert_eq!(laptop.stored()[3..], ["declared"]);
    assert_eq!(laptop.count(MISMATCH), 0);
}

#[tokio::test]
async fn a_cancelled_exit_is_reported_before_the_next_one() {
    let mut laptop = Laptop::declared(None).await;
    laptop.world.set_link(Link::Down).await;
    laptop.pass(HOUR);
    laptop.cancel().await.expect("offline too");
    laptop.restart().await;
    assert_eq!(laptop.last_step(), Some(ExitStep::Cancelled));
    let refused = laptop.declare().await;
    assert!(matches!(
        refused,
        Err(DaemonError::SoloExit(SoloExitError::DeclaredRecently))
    ));
    laptop.pass(DAY);
    laptop.declare().await.expect("a day later");
    laptop.restart().await;
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "cancelled", "declared"]);
    assert_eq!(laptop.audited(REFUSED), Vec::<Value>::new());
    assert_eq!(laptop.count(MISMATCH), 0);
    assert!(is_running(&laptop));
    laptop.beat_daily(12).await;
    laptop.assert_too_early().await;
    assert_eq!(laptop.stored().len(), 3);
}

#[tokio::test]
async fn an_ended_exit_that_the_server_refuses_does_not_hold_up_the_next_one() {
    let mut laptop = Laptop::declared(None).await;
    laptop.cancel().await.expect("cancel");
    assert_eq!(laptop.stored(), ["declared", "cancelled"]);
    laptop.world.set_link(Link::Down).await;
    laptop.pass(DAY);
    laptop.declare().await.expect("declare");
    laptop.cancel().await.expect("cancel");
    laptop.pass(DAY);
    // The server hears of all of it at once, and takes one declaration a day.
    laptop.declare().await.expect("declare");
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert_eq!(
        laptop.stored()[2..],
        ["declared", "cancelled"],
        "the first of the two"
    );
    assert_eq!(laptop.audited(REFUSED)[0]["reason"], "declared_recently");
    assert!(is_running(&laptop), "a refusal cancels nothing");
    laptop.beat_daily(1).await;
    assert_eq!(laptop.stored()[4..], ["declared"]);
}

#[tokio::test]
async fn without_a_server_it_takes_30_days_of_running_time() {
    let mut laptop = Laptop::new(Some(14)).await;
    laptop.world.set_link(Link::Down).await;
    laptop.declare().await.expect("saved");
    for _ in 0..29 {
        laptop.day_without_server().await;
        // Time while it is off does not count.
        laptop.off(2 * DAY).await;
        laptop.try_beat().await.expect_err("no server");
    }
    laptop.pass(DAY - 1);
    laptop.assert_too_early().await;
    laptop.pass(1);
    assert!(laptop.filters().await);
    let way = laptop.confirm().await.expect("30 days");
    assert_eq!(way, ExitWay::WithoutServer);
    assert!(laptop.agent.is_released());
    assert_eq!(laptop.world.firewall.active_ruleset(), None);
    assert!(laptop.path("state.json").exists(), "the report is kept");

    laptop.restart().await;
    assert!(laptop.agent.is_released());
    laptop
        .agent
        .finish_release(laptop.wall)
        .await
        .expect_err("still no server");
    assert!(laptop.path("state.json").exists());
    laptop.world.set_link(Link::Up).await;
    laptop.restart().await;
    laptop
        .agent
        .finish_release(laptop.wall)
        .await
        .expect("reported");
    assert_eq!(laptop.stored(), ["declared", "finished"]);
    let clean = laptop.world.events().pop().expect("event");
    assert_eq!(
        (clean.0.as_str(), &clean.1["way"]),
        (CLEAN, &json!("without_server"))
    );
    assert!(laptop.is_released_on_server());
    laptop.assert_state(false);
}

#[tokio::test]
async fn a_server_that_answers_and_gets_no_notice_hears_of_the_exit_and_cannot_close_the_way_out() {
    let mut laptop = Laptop::new(None).await;
    laptop.world.set_link(Link::LosesExitNotices).await;
    laptop.declare().await.expect("saved");
    laptop.beat().await;
    let mismatch = laptop.world.events().pop().expect("event");
    assert_eq!(mismatch.0, MISMATCH);
    assert_eq!(mismatch.1["reason"], "no_notice");
    for _ in 0..30 {
        laptop.assert_too_early().await;
        laptop.pass(DAY);
        laptop.beat().await;
    }
    assert_eq!(laptop.stored(), Vec::<String>::new());
    let way = laptop.confirm().await.expect("30 days");
    assert_eq!(way, ExitWay::WithoutServer);
}

#[tokio::test]
async fn an_outage_or_a_restart_does_not_keep_the_exit_from_the_next_heartbeat() {
    let mut laptop = Laptop::declared(None).await;
    laptop.beat().await;
    laptop.world.set_link(Link::Down).await;
    laptop.day_without_server().await;
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    laptop.restart().await;
    laptop.beat().await;
    assert_eq!(laptop.count(MISMATCH), 0);
}

#[tokio::test]
async fn a_heartbeat_speaks_of_the_exit_only_if_the_last_answer_said_that_the_server_reads_it() {
    let mut laptop = Laptop::declared(None).await;
    assert!(laptop.agent.solo_exits.report().is_some());
    laptop.world.set_link(Link::HidesSoloExits).await;
    laptop.beat().await;
    assert_eq!(laptop.agent.solo_exits.report(), None);
    assert_eq!(laptop.count(MISMATCH), 0);
    laptop.beat().await;
    let mut events = laptop.world.events();
    events.retain(|(kind, _)| kind == MISMATCH);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1["reason"], "not_reported");
    laptop.restart().await;
    assert_eq!(laptop.agent.solo_exits.report(), None);

    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert!(laptop.agent.solo_exits.report().is_some());
    // As an older server answers, to which the signature looks wrong.
    let unreadable = Fake::start("/api/v1/heartbeat", StatusCode::UNAUTHORIZED, json!({})).await;
    laptop.agent.server_url.clone_from(&unreadable.url);
    laptop.try_beat().await.expect_err("refused");
    assert_eq!(laptop.agent.solo_exits.report(), None);
    assert!(is_running(&laptop));
}

#[tokio::test]
async fn a_lost_receipt_is_asked_for_again_before_anything_else_is_sent() {
    let mut laptop = Laptop::new(None).await;
    laptop.world.set_link(Link::LosesExitReceipts).await;
    laptop.declare().await.expect("saved");
    assert_eq!(laptop.stored(), ["declared"]);
    laptop.pass(HOUR);
    laptop.beat().await;
    let mismatch = laptop.world.events().pop().expect("event");
    assert_eq!(mismatch.1["reason"], "receipt_missing");
    laptop.cancel().await.expect("cancel");
    // The server must not get this one while the device lacks the receipt for the one before.
    assert_eq!(laptop.stored(), ["declared"]);
    laptop.restart().await;
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "cancelled"]);
    assert_eq!(laptop.audited(REFUSED), Vec::<Value>::new());
}

#[tokio::test]
async fn the_report_of_the_end_goes_on_after_a_restart_until_the_server_has_it() {
    for link in [Link::Down, Link::LosesExitReceipts, Link::LosesEvents] {
        let mut laptop = Laptop::ready().await;
        laptop.world.set_link(link).await;
        laptop.confirm().await.expect("protection ends");
        assert_eq!(laptop.world.firewall.active_ruleset(), None);
        assert!(!laptop.is_released_on_server());
        assert!(laptop.path("state.json").exists());
        laptop.restart().await;
        assert!(laptop.agent.is_released());
        laptop.world.set_link(Link::Up).await;
        let finished = laptop.agent.finish_release(laptop.wall).await;
        finished.expect("reported");
        assert!(laptop.is_released_on_server());
        assert_eq!((laptop.count(CLEAN), laptop.count(ATTEMPT)), (1, 0));
        laptop.assert_state(false);
        assert!(laptop.path("solo-exit.json").exists());
    }
}

#[tokio::test]
async fn an_end_that_the_server_recorded_already_is_not_reported_for_ever() {
    let mut laptop = Laptop::ready().await;
    laptop.world.set_link(Link::LosesEventAnswers).await;
    laptop.confirm().await.expect("protection ends");
    assert!(laptop.is_released_on_server());
    // The state from before the receipt, as after a crash.
    let mut saved = laptop.saved();
    let exit = &mut saved["solo_exits"]["latest"];
    for field in ["receipts", "receipt_steps"] {
        exit[field].as_array_mut().expect("receipts").truncate(2);
    }
    laptop.write_saved(&saved);
    laptop.restart().await;
    laptop.world.set_link(Link::Up).await;
    let finished = laptop.agent.finish_release(laptop.wall).await;
    finished.expect("nothing is left to report");
    laptop.assert_state(false);
}

#[tokio::test]
async fn an_end_that_the_server_does_not_count_keeps_the_key_and_the_state() {
    let mut laptop = Laptop::new(None).await;
    laptop.world.set_link(Link::Down).await;
    laptop.declare().await.expect("saved");
    laptop.pass(30 * DAY);
    laptop.confirm().await.expect("30 days on the device");
    // By its own clock, the server heard from the device yesterday.
    laptop.world.clock.set(T0 + DAY);
    laptop.world.set_link(Link::Up).await;
    let finished = laptop.agent.finish_release(T0 + DAY).await;
    finished.expect("the server has answered");
    assert_eq!(laptop.stored(), ["declared"]);
    assert_eq!(laptop.audited(REFUSED)[0]["reason"], "too_early");
    assert_eq!((laptop.count(ATTEMPT), laptop.count(CLEAN)), (1, 0));
    assert!(!laptop.is_released_on_server());
    assert!(uncounted_release(laptop.dir.path()).is_some());
    laptop.assert_state(false);
}

#[tokio::test]
async fn an_exit_that_cannot_be_saved_does_not_begin() {
    let mut laptop = Laptop::new(None).await;
    laptop.break_disk();
    let refused = laptop.declare().await;
    assert!(matches!(refused, Err(DaemonError::State(_))));
    assert!(laptop.agent.solo_exits.is_empty());
    laptop.beat().await;
    laptop.repair_disk();
    assert_eq!(laptop.stored(), Vec::<String>::new());
    laptop.restart().await;
    assert!(laptop.agent.solo_exits.is_empty());

    // Without a state directory nothing can be saved either.
    laptop.agent.store = None;
    let refused = laptop.declare().await;
    assert!(matches!(refused, Err(DaemonError::InvalidState(_))));
}

#[tokio::test]
async fn an_end_that_cannot_be_saved_is_reported_and_ends_nothing() {
    let mut laptop = Laptop::ready().await;
    laptop.break_disk();
    for _ in 0..2 {
        let refused = laptop.confirm().await;
        assert!(matches!(refused, Err(DaemonError::State(_))));
        assert!(!laptop.agent.is_released());
        assert!(is_running(&laptop));
        assert!(laptop.world.firewall.active_ruleset().is_some());
        assert!(laptop.filters().await);
    }
    laptop.beat().await;
    assert_eq!(laptop.count(ATTEMPT), 1);
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
    laptop.repair_disk();
    laptop.off(60).await;
    laptop.assert_state(true);
    // After the device was off, the server has to say that it is not too late.
    laptop.assert_too_early().await;
    let used = laptop.try_beat().await;
    used.expect_err("the number of the heartbeat that could not be saved");
    laptop.beat().await;
    laptop.confirm().await.expect("it can be saved again");
}

#[tokio::test]
async fn a_cancellation_that_cannot_be_saved_holds_and_is_sent_once_it_is() {
    let mut laptop = Laptop::declared(None).await;
    laptop.break_disk();
    let unsaved = laptop.cancel().await;
    assert!(matches!(unsaved, Err(DaemonError::State(_))));
    assert_eq!(laptop.last_step(), Some(ExitStep::Cancelled));
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared"], "a restart could forget it");
    let mismatch = laptop.world.events().pop().expect("event");
    assert_eq!(mismatch.1["reason"], "another_step");
    laptop.repair_disk();
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "cancelled"]);
    laptop.restart().await;
    assert_eq!(laptop.last_step(), Some(ExitStep::Cancelled));
}

type Change = &'static dyn Fn(&mut Value);

#[tokio::test]
async fn a_saved_exit_that_makes_no_sense_ends_nothing() {
    let mut laptop = Laptop::ready().await;
    let good = laptop.saved();
    assert_eq!(good["format"], 3);
    let changes: [(&str, Change); 7] = [
        ("format", &|saved| saved["format"] = json!(2)),
        ("device", &|saved| saved["device_id"] = json!("dev_other")),
        ("server key", &|saved| {
            let other = ServerKeypair::generate();
            saved["server_pk_b64"] = json!(other.public_key().to_base64url());
        }),
        ("receipts", &|saved| {
            saved["solo_exits"]["latest"]["receipts"] = json!([]);
        }),
        ("way", &|saved| {
            saved["solo_exits"]["way"] = json!("after_the_wait");
        }),
        ("way of a release", &|saved| {
            saved["solo_exits"]["way"] = json!("after_the_wait");
            saved["released"] = json!(true);
        }),
        ("unknown field", &|saved| {
            saved["solo_exits"]["added_later"] = json!(1);
        }),
    ];
    for (what, change) in changes {
        let mut saved = good.clone();
        change(&mut saved);
        laptop.write_saved(&saved);
        let refused = laptop.try_restart().await;
        assert!(refused.is_err(), "{what}");
        assert_eq!(laptop.saved(), saved, "{what}");
        assert!(laptop.world.firewall.active_ruleset().is_some(), "{what}");
    }

    let mut newer = good.clone();
    newer["format"] = json!(4);
    laptop.write_saved(&newer);
    let refused = laptop.try_restart().await;
    assert!(matches!(
        refused,
        Err(DaemonError::State(StateError::NewerFormat { found: 4, .. }))
    ));
    laptop.write_saved(&good);
    laptop.restart().await;
    laptop.beat().await;
    laptop.confirm().await.expect("the good one");
}

#[tokio::test]
async fn a_file_from_before_exits_is_read_and_replaced() {
    let mut laptop = Laptop::new(None).await;
    let mut saved = laptop.saved();
    assert!(saved.get("solo_exits").is_none());
    saved["format"] = json!(2);
    laptop.write_saved(&saved);
    let device_id = laptop.agent.device_id().to_owned();
    laptop.restart().await;
    assert_eq!(laptop.agent.device_id(), device_id);
    assert_eq!(laptop.saved()["format"], 3);
    assert!(laptop.filters().await);
    laptop.beat().await;
    laptop.declare().await.expect("declare");
}

#[tokio::test]
async fn a_running_clock_that_cannot_be_read_stops_the_count_and_is_reported_once() {
    let mut laptop = Laptop::ready().await;
    let good = laptop.running.clone();
    laptop.agent.running_clock = RunningClock::Set(SinceBoot {
        boot: String::new(),
        secs: 90 * DAY,
    });
    for _ in 0..2 {
        laptop.beat().await;
    }
    assert_eq!(laptop.count("CLOCK_TAMPER"), 1);
    let refused = laptop.confirm().await;
    assert!(matches!(
        refused,
        Err(DaemonError::SoloExit(SoloExitError::ClockUnknown))
    ));
    laptop.assert_state(true);
    laptop.running = good;
    laptop.set_clock();
    laptop.confirm().await.expect("confirm");
}

#[tokio::test]
async fn a_pause_and_an_exit_do_not_change_each_other() {
    let mut laptop = Laptop::declared(None).await;
    let device_id = laptop.agent.device_id().to_owned();
    laptop
        .world
        .grant(&device_id, "grt_pause", GrantScope::PauseFiltering);
    laptop.beat().await;
    assert!(!laptop.filters().await, "paused");
    laptop.pass(DAY);
    laptop.beat().await;
    assert_eq!(
        laptop.world.device(&device_id).last_heartbeat_at,
        Some(laptop.wall)
    );
    laptop.assert_too_early_in_a_pause().await;
    laptop.beat_daily(12).await;
    assert!(laptop.filters().await, "the pause is over");
    assert_eq!(laptop.stored(), ["declared", "last_day"]);
}

impl Laptop {
    async fn assert_too_early_in_a_pause(&mut self) {
        let refused = self.confirm().await;
        assert!(matches!(
            refused,
            Err(DaemonError::SoloExit(SoloExitError::TooEarly))
        ));
        self.assert_state(true);
    }
}

#[tokio::test]
async fn the_allies_can_still_release_the_device_sooner() {
    let mut laptop = Laptop::declared(None).await;
    let device_id = laptop.agent.device_id().to_owned();
    laptop.world.release(&device_id);
    laptop.beat().await;
    laptop.assert_state(false);
    assert!(laptop.is_released_on_server());
    assert!(!laptop.path("solo-exit.json").exists());
    assert!(laptop.path("release.json").exists());
}

/// A server that gives the same answer to every request for one path.
struct Fake {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    async fn start(path: &str, status: StatusCode, answer: Value) -> Self {
        let app = Router::new().route(
            path,
            post(move || async move { (status, axum::Json(answer)) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        Self { url, task }
    }
}

fn receipt(notice: &ExitNotice, key: &ServerKeypair) -> SignedExitMessage {
    let receipt = ExitReceipt {
        exit_id: notice.exit_id.clone(),
        device_id: notice.device_id.clone(),
        step: notice.step,
        notice_sha256: notice.sha256().expect("digest"),
        received_at: T0,
        allies_told: 1,
    };
    sign_exit_receipt(&receipt, key).expect("sign")
}

#[tokio::test]
async fn a_server_that_lies_or_refuses_starts_ends_and_cancels_nothing() {
    let mut laptop = Laptop::declared(None).await;
    laptop.world.set_link(Link::LosesExitNotices).await;
    laptop.beat_daily(13).await;
    assert_eq!(laptop.last_step(), Some(ExitStep::LastDay));
    let exit = laptop.agent.solo_exits.latest().expect("exit").clone();
    let mut notices = exit.notices().cloned();
    let (declared, last_day) = (
        notices.next().expect("declared"),
        notices.next().expect("last day"),
    );
    let key = laptop.world.state.server_keypair.clone();
    let finished = ExitNotice {
        step: ExitStep::Finished,
        ..last_day.clone()
    };
    let other_device = ExitNotice {
        device_id: "dev_other".to_owned(),
        ..last_day.clone()
    };
    let other_exit = ExitNotice {
        exit_id: format!("exit_{}", "0b".repeat(16)),
        ..last_day.clone()
    };
    let as_notice = sign_exit_notice(&last_day, &laptop.agent.device_keypair).expect("sign");
    let ok = |receipt| {
        (
            StatusCode::OK,
            json!({ "receipt": receipt, "server_unix_ts": T0 }),
        )
    };
    let answers = [
        ok(receipt(&last_day, &ServerKeypair::generate())),
        // One that the device has already.
        ok(receipt(&declared, &key)),
        ok(receipt(&finished, &key)),
        ok(receipt(&other_device, &key)),
        ok(receipt(&other_exit, &key)),
        ok(as_notice),
        (StatusCode::OK, json!({})),
        (StatusCode::CONFLICT, json!({ "error": "exit_ended" })),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "device is unenrolled" }),
        ),
        (StatusCode::NOT_FOUND, json!({})),
        (StatusCode::INTERNAL_SERVER_ERROR, json!({})),
    ];
    let url = laptop.agent.server_url.clone();
    for (status, answer) in answers {
        let fake = Fake::start("/api/v1/solo-exit", status, answer).await;
        laptop.agent.server_url.clone_from(&fake.url);
        laptop.agent.try_to_send_exit_notices(laptop.wall).await;
        assert!(
            laptop.agent.solo_exits.latest() == Some(&exit),
            "the exit changed"
        );
        assert!(!laptop.agent.release_not_counted);
        assert!(!laptop.agent.solo_exits.has_unreported_end());
        laptop.assert_too_early().await;
    }
    laptop.agent.server_url = url;
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert_eq!(laptop.stored(), ["declared", "last_day"]);

    // A device on which nobody asked for an exit takes no receipt for one.
    let mut other = Laptop::new(None).await;
    let fake = ok(receipt(&declared, &other.world.state.server_keypair));
    let fake = Fake::start("/api/v1/solo-exit", fake.0, fake.1).await;
    other.agent.server_url.clone_from(&fake.url);
    other.agent.follow_exit(other.wall).await;
    assert!(other.agent.solo_exits.is_empty());
    let refused = other.confirm().await;
    assert!(matches!(
        refused,
        Err(DaemonError::SoloExit(SoloExitError::NotRunning))
    ));
    assert!(Path::new(&other.path("state.json")).exists());
}

/// What `vigil-daemon leave` gets.
impl Laptop {
    async fn ask(&mut self, request: LeaveRequest) -> LeaveAnswer {
        self.agent.answer_leave_request(request, self.wall).await
    }

    async fn look(&mut self) -> LeaveView {
        match self.ask(LeaveRequest::Look).await {
            LeaveAnswer::Done(view) => view,
            other => panic!("no view: {other:?}"),
        }
    }

    async fn stage(&mut self) -> Option<ExitStage> {
        self.look().await.progress.map(|progress| progress.stage)
    }

    #[track_caller]
    fn assert_problem(answer: LeaveAnswer, expected: LeaveProblem) -> LeaveView {
        match answer {
            LeaveAnswer::NotDone { problem, view } if problem == expected => view,
            other => panic!("not {expected:?}: {other:?}"),
        }
    }
}

const START: LeaveRequest = LeaveRequest::Start { wait_days: 14 };

#[tokio::test]
async fn the_commands_lead_from_the_start_to_the_end() {
    let mut laptop = Laptop::new(None).await;
    for request in [LeaveRequest::Cancel, LeaveRequest::Confirm] {
        let answer = laptop.ask(request).await;
        Laptop::assert_problem(answer, LeaveProblem::NotRunning);
    }
    let before = laptop.look().await;
    assert_eq!((before.wait_days, before.start_in_secs), (14, 0));
    assert!(before.progress.is_none() && before.server_takes_notices);

    let LeaveAnswer::Done(view) = laptop.ask(START).await else {
        panic!("not started");
    };
    let progress = view.progress.expect("an exit");
    assert_eq!(
        progress.stage,
        ExitStage::Waiting {
            left_secs: 14 * DAY
        }
    );
    assert_eq!(progress.ends_at, Some(laptop.wall + 14 * DAY));
    assert!(!progress.receipt_missing);
    let answer = laptop.ask(START).await;
    Laptop::assert_problem(answer, LeaveProblem::AlreadyRunning);
    let answer = laptop.ask(LeaveRequest::Confirm).await;
    Laptop::assert_problem(answer, LeaveProblem::TooEarly);

    laptop.beat_daily(13).await;
    assert_eq!(
        laptop.stage().await,
        Some(ExitStage::LastDay { left_secs: DAY })
    );
    laptop.beat_daily(1).await;
    assert!(matches!(
        laptop.stage().await,
        Some(ExitStage::Possible { .. })
    ));
    laptop.assert_state(true);
    assert!(laptop.filters().await);
    let answer = laptop.ask(LeaveRequest::Confirm).await;
    assert_eq!(answer, LeaveAnswer::Ended(EndReport::Reported));
    laptop.assert_state(false);
    assert!(laptop.is_released_on_server());
}

#[tokio::test]
async fn looking_changes_and_saves_nothing() {
    let mut laptop = Laptop::ready().await;
    let (saved, exits) = (laptop.saved(), laptop.agent.solo_exits.clone());
    // By now it has lapsed. The next heartbeat finds that, and not whoever looks.
    laptop.pass(8 * DAY);
    assert_eq!(laptop.stage().await, Some(ExitStage::Lapsed));
    assert_eq!(laptop.saved(), saved);
    assert_eq!(laptop.agent.solo_exits, exits);
    let answer = laptop.ask(LeaveRequest::Confirm).await;
    Laptop::assert_problem(answer, LeaveProblem::NotRunning);
    laptop.assert_state(true);
}

#[tokio::test]
async fn a_cancelled_exit_cannot_be_confirmed_or_started_again_within_a_day() {
    let mut laptop = Laptop::new(None).await;
    assert!(matches!(laptop.ask(START).await, LeaveAnswer::Done(_)));
    laptop.pass(HOUR);
    let LeaveAnswer::Done(view) = laptop.ask(LeaveRequest::Cancel).await else {
        panic!("not cancelled");
    };
    assert_eq!(view.start_in_secs, 23 * HOUR);
    assert_eq!(laptop.stored(), ["declared", "cancelled"]);
    for request in [LeaveRequest::Cancel, LeaveRequest::Confirm] {
        let answer = laptop.ask(request).await;
        Laptop::assert_problem(answer, LeaveProblem::NotRunning);
    }
    let answer = laptop.ask(START).await;
    Laptop::assert_problem(answer, LeaveProblem::StartedRecently);
    laptop.pass(23 * HOUR);
    assert!(matches!(laptop.ask(START).await, LeaveAnswer::Done(_)));
}

#[tokio::test]
async fn nothing_starts_with_another_wait_than_the_one_that_was_shown() {
    let mut laptop = Laptop::new(Some(20)).await;
    let answer = laptop.ask(START).await;
    let view = Laptop::assert_problem(answer, LeaveProblem::WaitChanged);
    assert_eq!(view.wait_days, 20);
    assert!(laptop.agent.solo_exits.is_empty());
    assert_eq!(laptop.stored(), Vec::<String>::new());
}

#[tokio::test]
async fn a_full_disk_and_an_unreadable_clock_are_said_for_every_step() {
    let mut laptop = Laptop::new(None).await;
    laptop.break_disk();
    let answer = laptop.ask(START).await;
    let view = Laptop::assert_problem(answer, LeaveProblem::NotSaved);
    assert!(view.progress.is_none());
    laptop.repair_disk();
    let clock = std::mem::take(&mut laptop.running.boot);
    laptop.set_clock();
    let answer = laptop.ask(START).await;
    let view = Laptop::assert_problem(answer, LeaveProblem::ClockUnreadable);
    assert!(view.clock_is_unreadable);
    laptop.running.boot = clock;
    laptop.set_clock();

    let mut laptop = Laptop::declared(None).await;
    laptop.break_disk();
    let answer = laptop.ask(LeaveRequest::Cancel).await;
    let view = Laptop::assert_problem(answer, LeaveProblem::NotSaved);
    assert!(!view.is_running(), "it holds");

    let mut laptop = Laptop::ready().await;
    laptop.break_disk();
    let answer = laptop.ask(LeaveRequest::Confirm).await;
    let view = Laptop::assert_problem(answer, LeaveProblem::NotSaved);
    assert!(view.cannot_confirm().is_none(), "it can be tried again");
    laptop.assert_state(true);
}

#[tokio::test]
async fn an_offline_start_says_that_nobody_has_it_and_waits_to_be_sent() {
    let mut laptop = Laptop::new(None).await;
    assert!(!laptop.agent.has_waiting_exit_notice());
    laptop.world.set_link(Link::Down).await;
    let LeaveAnswer::Done(view) = laptop.ask(START).await else {
        panic!("not started");
    };
    let progress = view.progress.expect("an exit");
    assert_eq!(progress.stage, ExitStage::NotCounting);
    assert!(progress.receipt_missing && progress.allies_told.is_none());
    assert!(laptop.agent.has_waiting_exit_notice());
    laptop.world.set_link(Link::Up).await;
    laptop.beat().await;
    assert!(!laptop.agent.has_waiting_exit_notice());
    assert!(matches!(
        laptop.stage().await,
        Some(ExitStage::Waiting { .. })
    ));
}

#[tokio::test]
async fn an_end_without_the_server_is_handed_over_and_says_that_nobody_was_told() {
    let mut laptop = Laptop::new(None).await;
    laptop.world.set_link(Link::Down).await;
    laptop.declare().await.expect("saved");
    for _ in 0..30 {
        laptop.day_without_server().await;
    }
    let (calls, mut asked) = leave_calls();
    let (answer, answered) = oneshot::channel();
    let (is_delivered, delivered) = oneshot::channel();
    let request = LeaveRequest::Confirm;
    let call = LeaveCall {
        request,
        answer,
        delivered,
    };
    calls.try_send(call).expect("room");
    let call = asked.recv().await.expect("a call");
    let client = async {
        let answer = answered.await.expect("an answer");
        is_delivered.send(()).expect("the agent waits for it");
        answer
    };
    let ((), answer) = tokio::join!(laptop.agent.take_leave_call(call, laptop.wall), client);
    assert_eq!(answer, LeaveAnswer::Ended(EndReport::Waiting));
    assert!(laptop.agent.is_released());
    assert!(!laptop.filters().await);

    // Whatever else was asked for meanwhile changes nothing any more.
    for request in [START, LeaveRequest::Cancel, LeaveRequest::Confirm] {
        let answer = laptop.ask(request).await;
        assert!(matches!(answer, LeaveAnswer::Ended(_)), "{request:?}");
        assert_eq!(laptop.last_step(), Some(ExitStep::Finished));
    }
}
