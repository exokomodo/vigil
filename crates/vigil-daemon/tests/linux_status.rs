//! What `vigil-daemon status` says on Linux. A program in place of `systemctl` plays the service.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use common::{cosigned, random};
use serde_json::Value;
use vigil_core::{
    CategoryListState, CategoryReport, DeviceKeypair, ExitNotice, ExitStep, ExitWay,
    ModeratorKeypair, PolicyBundle, ReleaseKeyHolders, SoloExitProof, StarterProfileKind,
    build_nxdomain_response, build_starter_policy, exit_wait_secs, sign_exit_notice, sign_policy,
};
use vigil_daemon::StateStore;
use vigil_daemon::browser_link::listen;
use vigil_daemon::state::{DaemonState, PauseState, ReleaseProof};
use vigil_daemon::usage_today::{UsageToday, account_id, serve_usage};

const VERSION: u64 = 7;

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("a clock after 1970").as_secs()
}

/// What stays of a release that two key holders signed.
fn signed_release(now: u64) -> ReleaseProof {
    let keys = [ModeratorKeypair::generate(), ModeratorKeypair::generate()];
    let keys = [&keys[0], &keys[1]];
    let device_id = format!("dev_{}", random());
    let release = cosigned::release(&device_id, (now - 10, now + 1_000));
    ReleaseProof {
        release: cosigned::sign_all(&release, &keys),
        holders: cosigned::holders(&keys, 2),
        device_id,
        accepted_at: now,
    }
}

/// A computer in a temporary directory.
struct Computer {
    dir: tempfile::TempDir,
    lookups: SocketAddr,
    /// Holds the port that nobody answers on.
    _silent: Option<UdpSocket>,
    /// What no output may have.
    secrets: Vec<String>,
}

impl Computer {
    /// `service` is what `systemctl is-active` prints.
    fn new(service: &str, answers_lookups: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let program = dir.path().join("systemctl");
        fs::write(&program, format!("#!/bin/sh\necho '{service}'\n")).expect("program");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("mode");
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let lookups = socket.local_addr().expect("address");
        let silent = if answers_lookups {
            std::thread::spawn(move || {
                let mut query = [0u8; 512];
                while let Ok((len, peer)) = socket.recv_from(&mut query) {
                    let answer = build_nxdomain_response(&query[..len]).expect("answer");
                    let _ = socket.send_to(&answer, peer);
                }
            });
            None
        } else {
            Some(socket)
        };
        let resolver = "nameserver 127.0.0.1\noptions edns0\n";
        fs::write(dir.path().join("resolv.conf"), resolver).expect("resolver");
        Self {
            dir,
            lookups,
            _silent: silent,
            secrets: Vec::new(),
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn store(&self) -> StateStore {
        StateStore::open(&self.state_dir()).expect("open")
    }

    /// Save a device with rules, whose last heartbeat was confirmed now, after `change`.
    fn enroll(&mut self, change: impl FnOnce(&mut DaemonState)) {
        let ally = ModeratorKeypair::generate();
        let (key, offline) = (random(), random());
        let mut state = DaemonState::new(
            format!("dev_{}", random()),
            key,
            offline,
            ally.public_key().to_base64url(),
            random(),
            ReleaseKeyHolders::from_single_key(ally.public_key().clone()),
        );
        let mut policy = PolicyBundle {
            policy_version: VERSION,
            ..build_starter_policy(StarterProfileKind::Standard, "pol", "usr", None, 1_000, 10)
        };
        policy.domains.deny = vec!["denied.test".to_owned()];
        state.policy = Some(sign_policy(&policy, &ally).expect("sign"));
        state.last_heartbeat_ack_at = Some(now());
        state.categories_reported = Some(CategoryReport {
            policy_version: VERSION,
            list: CategoryListState::InUse,
            not_blocked: [].into(),
            incomplete: Some([].into()),
        });
        state.pause = PauseState::None;
        change(&mut state);
        self.secrets.extend([
            state.device_id.clone(),
            state.device_key_b64.clone(),
            state.offline_secret_b64.clone(),
            state.moderator_pk_b64.clone(),
            state.server_pk_b64.clone(),
            "denied.test".to_owned(),
        ]);
        self.store().save(&state).expect("save");
    }

    fn run(&self, options: &[&str]) -> String {
        let path = std::env::var("PATH").unwrap_or_default();
        let output = Command::new(env!("CARGO_BIN_EXE_vigil-daemon"))
            .env("PATH", format!("{}:{path}", self.dir.path().display()))
            .args(["status", "--dns-addr", &self.lookups.to_string()])
            .arg("--state-dir")
            .arg(self.state_dir())
            .arg("--usage-socket")
            .arg(self.dir.path().join("usage.sock"))
            .arg("--resolv-conf")
            .arg(self.dir.path().join("resolv.conf"))
            .args(options)
            .output()
            .expect("run vigil-daemon");
        let text = String::from_utf8(output.stdout).expect("text");
        let works = text.contains("\"state\": \"working\"") || text.contains("Vigil works");
        let code = if works { 0 } else { 3 };
        assert_eq!(output.status.code(), Some(code), "the exit code");
        let errors = String::from_utf8(output.stderr).expect("text");
        let shown = |secret: &String| text.contains(secret) || errors.contains(secret);
        assert!(
            !self.secrets.iter().any(shown),
            "something private is shown"
        );
        for word in ["macOS", "System Settings", "LaunchDaemon", "mobileconfig"] {
            assert!(!text.contains(word), "it speaks of a Mac");
        }
        text
    }

    /// The report as JSON and as text.
    fn status(&self) -> (Value, String) {
        let json: Value = serde_json::from_str(&self.run(&["--json"])).expect("JSON");
        assert_eq!(json["platform"], "linux");
        (json, self.run(&[]))
    }
}

fn has(json: &Value, list: &str, text: &str) -> bool {
    let entries = json[list].as_array().expect("a list");
    entries
        .iter()
        .any(|e| e.as_str().is_some_and(|e| e.contains(text)))
}

#[test]
fn a_computer_on_which_all_is_well() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|_| {});
    let (json, text) = computer.status();
    assert_eq!(json["state"], "working");
    assert_eq!(json["policy_version"], VERSION);
    assert_eq!(json["lookups_answered"], true);
    assert_eq!(json["release"], "none");
    assert!(json["last_heartbeat_ack_age_secs"].as_u64().expect("known") < 60);
    assert_eq!(json["issues"], serde_json::json!([]));
    assert!(json["firewall_enforced"].is_null());
    assert!(text.starts_with("Vigil works on this computer"));
    for line in [
        "Service: running\n",
        "Rules: version 7, in force\n",
        "Last report that the server confirmed: less than a minute ago\n",
        "Firewall rules: unknown\n",
        "Released: no\n",
        "Pause: none\n",
    ] {
        assert!(text.contains(line), "a line is missing");
    }
    assert!(!text.contains("What is wrong"));
}

#[test]
fn a_stopped_service_and_one_that_fails() {
    for (service, line) in [
        ("inactive", "Service: stopped\n"),
        ("failed", "Service: stopped with an error\n"),
        ("activating", "Service: starting\n"),
    ] {
        let mut computer = Computer::new(service, false);
        computer.enroll(|_| {});
        let (json, text) = computer.status();
        assert_eq!(json["state"], "attention");
        assert!(text.contains(line));
        assert!(text.contains("Rules: version 7 is saved, but the service does not run\n"));
        assert!(has(&json, "issues", "The service of Vigil"));
        assert!(has(&json, "next_steps", "journalctl -u vigil-daemon"));
    }
}

#[test]
fn an_unknown_service_is_not_called_good() {
    let mut computer = Computer::new("", true);
    computer.enroll(|_| {});
    let (json, text) = computer.status();
    assert_eq!(json["state"], "unknown");
    assert!(json["service_state"].is_null());
    assert!(text.contains("Service: unknown\n"));
}

#[test]
fn lookups_without_an_answer() {
    let mut computer = Computer::new("active", false);
    computer.enroll(|_| {});
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    assert_eq!(json["lookups_answered"], false);
    assert!(has(&json, "issues", "Lookups are not answered"));
    assert!(has(&json, "next_steps", "connected to the internet"));
    assert!(text.contains(": not answered\n"));
}

#[test]
fn a_computer_that_is_not_set_up() {
    let (json, text) = Computer::new("inactive", false).status();
    assert_eq!(json["state"], "not_set_up");
    assert_eq!(json["release"], "none");
    assert!(json["policy_version"].is_null());
    assert!(json["last_heartbeat_ack_at"].is_null());
    assert!(has(&json, "next_steps", "set-up setup.vigil"));
    assert!(text.contains("Set up: no\n"));
}

#[test]
fn an_old_heartbeat_none_and_one_to_come() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|state| state.last_heartbeat_ack_at = Some(now() - 3 * 3_600));
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    assert!(has(
        &json,
        "issues",
        "has not confirmed a report for a while"
    ));
    assert!(text.contains("the server confirmed: 3 h 00 min ago\n"));

    computer.enroll(|state| state.last_heartbeat_ack_at = None);
    let (json, text) = computer.status();
    assert_eq!(json["state"], "unknown");
    assert!(text.contains("the server confirmed: unknown, because none is noted here\n"));

    computer.enroll(|state| state.last_heartbeat_ack_at = Some(now() + 3_600));
    let (json, _) = computer.status();
    assert_eq!(json["state"], "attention");
    assert!(json["last_heartbeat_ack_age_secs"].is_null());
}

#[test]
fn rules_that_are_missing_or_not_from_the_ally() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|state| state.policy = None);
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    assert!(json["policy_version"].is_null());
    assert!(text.contains("Rules: none yet\n"));

    let other = ModeratorKeypair::generate().public_key().to_base64url();
    computer.enroll(|state| state.moderator_pk_b64 = other);
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    assert!(json["policy_version"].is_null());
    assert!(text.contains("Rules: unknown, because the signature is wrong\n"));
}

#[test]
fn denied_categories_are_counted_and_not_named() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|state| {
        let report = state.categories_reported.as_mut().expect("a report");
        report.not_blocked = ["dating".to_owned()].into();
        report.incomplete = Some(["dating".to_owned(), "gambling".to_owned()].into());
    });
    computer
        .secrets
        .extend(["dating".to_owned(), "gambling".to_owned()]);
    let (json, _) = computer.status();
    assert_eq!(json["state"], "attention");
    assert_eq!(json["category_gaps"], 2);

    computer.enroll(|state| {
        state
            .categories_reported
            .as_mut()
            .expect("a report")
            .policy_version = VERSION - 1;
    });
    let (json, text) = computer.status();
    assert!(json["category_gaps"].is_null());
    assert!(text.contains("Denied kinds of websites: unknown\n"));
}

#[test]
fn a_released_computer() {
    let computer = Computer::new("inactive", false);
    let proof = signed_release(now());
    computer.store().save_release_proof(&proof).expect("save");
    let (json, text) = computer.status();
    assert_eq!(json["state"], "released");
    assert_eq!(json["release"], "reported");
    assert_eq!(json["issues"], serde_json::json!([]));
    assert!(text.contains("Released: yes, and the server was told\n"));
    assert!(!text.contains("systemctl start"));

    // Its settings were not restored.
    let failed = Computer::new("failed", false);
    failed.store().save_release_proof(&proof).expect("save");
    let (json, _) = failed.status();
    assert_eq!(json["state"], "released");
    assert!(has(&json, "next_steps", "restore-system"));
}

#[test]
fn a_release_that_does_not_pass_the_check_is_none() {
    let computer = Computer::new("inactive", false);
    let mut proof = signed_release(now());
    proof.device_id = "dev_other".to_owned();
    computer.store().save_release_proof(&proof).expect("save");
    let (json, _) = computer.status();
    assert_eq!(json["state"], "attention");
    assert_eq!(json["release"], "unknown");
}

#[test]
fn a_computer_whose_person_left_alone() {
    let computer = Computer::new("inactive", false);
    let device = DeviceKeypair::generate();
    let declared = ExitNotice {
        exit_id: format!("exit_{}", "0a".repeat(16)),
        device_id: "dev_left".to_owned(),
        step: ExitStep::Declared,
        wait_secs: exit_wait_secs(None),
        device_unix_ts: now(),
        previous_sha256: None,
    };
    let finished = ExitNotice {
        step: ExitStep::Finished,
        previous_sha256: Some(declared.sha256().expect("digest")),
        ..declared.clone()
    };
    let sign = |notice| sign_exit_notice(notice, &device).expect("sign");
    let mut proof = SoloExitProof {
        device_id: declared.device_id.clone(),
        device_pk_b64: device.public_key().to_base64url(),
        server_pk_b64: DeviceKeypair::generate().public_key().to_base64url(),
        way: ExitWay::WithoutServer,
        notices: vec![sign(&declared), sign(&finished)],
        receipts: Vec::new(),
    };
    computer.store().save_exit_proof(&proof).expect("save");
    assert_eq!(computer.status().0["state"], "released");

    // A release beside it does not hide that something is wrong with it.
    let release = signed_release(now());
    computer.store().save_release_proof(&release).expect("save");
    assert_eq!(computer.status().0["state"], "released");
    proof.notices.pop();
    computer.store().save_exit_proof(&proof).expect("save");
    let (json, _) = computer.status();
    assert_eq!(json["state"], "attention");
    assert_eq!(json["release"], "unknown");
}

#[test]
fn a_release_that_the_server_does_not_know_of_or_did_not_count() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|state| state.released = true);
    let (json, _) = computer.status();
    assert_eq!(json["state"], "released");
    assert_eq!(json["release"], "reporting");
    assert!(has(&json, "issues", "has not confirmed yet"));

    computer.enroll(|state| {
        state.released = true;
        state.release_not_counted = true;
    });
    assert_eq!(computer.status().0["release"], "not_counted");

    computer.store().set_aside().expect("set aside");
    // The proof stays too, and does not hide this.
    let proof = signed_release(now());
    computer.store().save_release_proof(&proof).expect("save");
    let (json, text) = computer.status();
    assert_eq!(json["release"], "not_counted");
    assert!(has(&json, "issues", "sees this computer as tampered with"));
    assert!(has(&json, "next_steps", "state.json.release-not-counted"));
    assert!(text.contains("Released: yes, but the server did not count it\n"));
}

#[test]
fn a_damaged_state_is_unknown_and_no_missing_device() {
    let computer = Computer::new("active", true);
    drop(computer.store());
    fs::write(computer.state_dir().join("state.json"), "{").expect("write");
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    assert_eq!(json["release"], "unknown");
    for field in ["policy_version", "last_heartbeat_ack_at", "category_gaps"] {
        assert!(json[field].is_null());
    }
    assert!(has(&json, "next_steps", "Do not delete"));
    assert!(text.contains("Set up: unknown\n"));
}

/// The numbers of the daemon come from `usage-today`, which this account may ask.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_that_may_not_read_the_state() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|_| {});
    let closed = fs::Permissions::from_mode(0o000);
    fs::set_permissions(computer.state_dir(), closed).expect("mode");
    if fs::read_dir(computer.state_dir()).is_ok() {
        return; // This runs as root, which may read everything.
    }
    let (json, text) = computer.status();
    assert_eq!(json["state"], "unknown");
    assert_eq!(json["release"], "unknown");
    assert!(json["policy_version"].is_null());
    assert!(json["last_heartbeat_ack_at"].is_null());
    assert!(has(&json, "next_steps", "sudo vigil-daemon status"));
    assert!(text.contains("Rules: unknown, because this account may not read it\n"));
    assert!(text.contains("Set up: unknown, because this account may not read it\n"));
    assert!(json["paused"].is_null());
    assert!(text.contains("Pause: unknown, because this account may not read it. The console"));

    let today = UsageToday {
        as_of_unix_ts: now(),
        firewall_enforced: Some(true),
        last_heartbeat_ack_at: Some(now()),
        pause: PauseState::Until(now() + 900),
        ..UsageToday::default()
    };
    let (_sender, receiver) = tokio::sync::watch::channel(Some(today));
    let listener = listen(&computer.dir.path().join("usage.sock")).expect("listen");
    let me = Command::new("id").arg("-un").output().expect("id").stdout;
    let me = String::from_utf8(me).expect("text");
    let account = account_id(me.trim()).await.expect("account");
    let _task = tokio::spawn(serve_usage(listener, account, receiver));
    let (json, text) = computer.status();
    assert_eq!(json["state"], "unknown");
    assert_eq!(json["firewall_enforced"], true);
    assert!(json["last_heartbeat_ack_at"].is_u64());
    assert!(text.contains("Firewall rules: in force when Vigil last looked\n"));
    assert_eq!(json["paused"], true);
    assert!(text.starts_with("An ally paused blocking on this computer"));

    let open = fs::Permissions::from_mode(0o700);
    fs::set_permissions(computer.state_dir(), open).expect("mode");
}

#[test]
fn a_pause_is_no_problem_and_the_first_line_says_it() {
    let mut computer = Computer::new("active", true);
    let until = now() + 900;
    computer.enroll(|state| state.pause = PauseState::Until(until));
    let (json, text) = computer.status();
    assert_eq!(json["state"], "working");
    assert_eq!(json["paused"], true);
    assert_eq!(json["paused_until"], until);
    assert_eq!(json["issues"], serde_json::json!([]));
    assert_eq!(json["next_steps"], serde_json::json!([]));
    let first = text.lines().next().expect("a line");
    assert!(first.starts_with("An ally paused blocking on this computer until "));
    assert!(first.ends_with("reports to the server go on."));
    assert!(text.contains("Pause: an ally paused blocking until "));

    computer.enroll(|state| {
        state.pause = PauseState::Until(until);
        state.policy = None;
    });
    let (json, text) = computer.status();
    assert_eq!(json["state"], "attention");
    let first = text.lines().next().expect("a line");
    assert!(first.contains("Something is wrong") && first.contains("an ally paused blocking"));
}

#[test]
fn a_pause_that_nobody_can_confirm_is_unknown_and_never_none() {
    for (service, pause) in [
        ("active", PauseState::Unknown),
        ("active", PauseState::Until(now() - 60)),
        ("inactive", PauseState::None),
        ("inactive", PauseState::Until(now() + 900)),
        ("", PauseState::None),
    ] {
        let mut computer = Computer::new(service, true);
        computer.enroll(|state| state.pause = pause);
        let (json, text) = computer.status();
        assert!(json["paused"].is_null());
        assert!(json["paused_until"].is_null());
        assert!(text.contains("Pause: unknown. The console shows a pause\n"));
    }
}

/// Before the setup and after a release, an account that may not read the state sees a stopped service and a resolver that
/// leads elsewhere. So does one on a computer that is set up, if somebody did both.
#[test]
fn a_computer_that_may_not_be_set_up_is_neither_broken_nor_well() {
    let mut computer = Computer::new("inactive", false);
    computer.enroll(|_| {});
    fs::set_permissions(computer.state_dir(), fs::Permissions::from_mode(0o000)).expect("mode");
    let runs_as_root = fs::read_dir(computer.state_dir()).is_ok();
    let resolver = computer.dir.path().join("resolv.conf");
    if !runs_as_root {
        // Lookups go to Vigil, which does not answer. That is a problem.
        let (json, _) = computer.status();
        assert_eq!(json["state"], "attention");
        assert!(has(&json, "issues", "websites may not open"));

        fs::write(&resolver, "nameserver 192.0.2.1\n").expect("resolver");
        let (json, text) = computer.status();
        assert_eq!(json["state"], "unknown");
        assert_eq!(json["release"], "unknown");
        assert_eq!(json["issues"], serde_json::json!([]));
        assert!(has(&json, "next_steps", "sudo vigil-daemon status"));
        assert!(has(
            &json,
            "next_steps",
            "Tell your ally if you did not expect this"
        ));
        let first = text.lines().next().expect("a line");
        for part in [
            "may not be set up",
            "may have been released",
            "An administrator can find out",
            "does not protect it now",
        ] {
            assert!(first.contains(part));
        }
        assert!(!text.contains("systemctl start"));

        fs::remove_file(&resolver).expect("remove");
        assert_eq!(computer.status().0["state"], "attention");
    }
    fs::set_permissions(computer.state_dir(), fs::Permissions::from_mode(0o700)).expect("mode");
    if !runs_as_root {
        // Whoever may read the state is told what is wrong.
        fs::write(&resolver, "nameserver 192.0.2.1\n").expect("resolver");
        assert_eq!(computer.status().0["state"], "attention");
    }
}

#[test]
fn a_service_that_failed_is_a_problem_wherever_lookups_go() {
    let computer = Computer::new("failed", false);
    drop(computer.store());
    fs::write(
        computer.dir.path().join("resolv.conf"),
        "nameserver 192.0.2.1\n",
    )
    .expect("resolver");
    fs::set_permissions(computer.state_dir(), fs::Permissions::from_mode(0o000)).expect("mode");
    if fs::read_dir(computer.state_dir()).is_err() {
        assert_eq!(computer.status().0["state"], "attention");
    }
    fs::set_permissions(computer.state_dir(), fs::Permissions::from_mode(0o700)).expect("mode");
}

#[test]
fn the_firewall_check_of_a_status_file_counts_while_it_is_recent() {
    let mut computer = Computer::new("active", true);
    computer.enroll(|_| {});
    let file = computer.dir.path().join("status.json");
    let read = |age: u64, enforced: bool| {
        let mut snapshot: Value = serde_json::from_str(&computer.run(&["--json"])).expect("JSON");
        snapshot["checked_at"] = (now() - age).into();
        snapshot["firewall_enforced"] = enforced.into();
        fs::write(&file, snapshot.to_string()).expect("write");
        let output = computer.run(&["--json", "--status-file", file.to_str().expect("path")]);
        serde_json::from_str::<Value>(&output).expect("JSON")
    };
    assert_eq!(read(10, true)["firewall_enforced"], true);
    assert!(read(24 * 3_600, true)["firewall_enforced"].is_null());
    let changed = read(10, false);
    assert_eq!(changed["state"], "attention");
    assert!(has(
        &changed,
        "issues",
        "firewall rules were missing or changed"
    ));
}
