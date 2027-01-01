//! Clean macOS unenrollment (`MacosSystemRestore`): verifies a release or finished exit before restoring `pf`,
//! macOS DNS settings, managed browser policy plists, `LaunchDaemon`, and `LaunchAgent`, and writes
//! `/var/log/vigil-releases.jsonl`.
//!
//! Runs on both Linux and macOS using a temporary root directory and an injectable `Commands` stand-in.
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::cosigned;
use common::{Link, T0, UPTIME, World};
use serde_json::{Value, json};
use vigil_core::{
    DeviceKeypair, ExitNotice, ExitReceipt, ExitStep, ExitWay, ModeratorKeypair, ServerKeypair,
    SoloExitError, SoloExitProof, StarterProfileKind, build_starter_policy, exit_wait_secs,
    sign_exit_notice, sign_exit_receipt,
};
use vigil_daemon::enrolled_device::{self, DEVICE_RECORD};
use vigil_daemon::mac_dns::MacDns;
use vigil_daemon::macos::{
    MACOS_LAUNCHAGENT_LABEL, MACOS_LAUNCHAGENT_PLIST, MACOS_LAUNCHDAEMON_LABEL,
    MACOS_LAUNCHDAEMON_PLIST, render_launchagent_plist, render_launchdaemon_plist,
    render_macos_chrome_doh_plist, render_macos_firefox_doh_plist,
    render_macos_safari_restrictions_plist,
};
use vigil_daemon::macos_restore::MacosSystemRestore;
use vigil_daemon::pf::PfBackend;
use vigil_daemon::state::{ReleaseProof, read_release_proof};
use vigil_daemon::system_command::{Commands, Said};
use vigil_daemon::system_restore::{
    CheckedEnd, Outcome, RELEASE_LOG, RestoreRefused, RestoreReport, Step,
};
use vigil_daemon::{FirewallBackend as _, NftablesConfig, StateStore};

const APPLE_MAIN: &str =
    "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n";
const PF_ANCHOR: &str = "com.apple/000.com.exokomodo.vigil";
const DAEMON_TARGET: &str = "system/com.exokomodo.vigil.daemon";
const AGENT_TARGET: &str = "gui/501/com.exokomodo.vigil.menubar";

type Services = Vec<(String, Vec<String>)>;

struct FakeMacState {
    // pf
    anchors: BTreeMap<String, String>,
    main_rules: String,
    pf_on: bool,
    tokens: Vec<u64>,
    next_token: u64,
    // networksetup / scutil
    location: String,
    locations: BTreeMap<String, Services>,
    // launchctl & /dev/console
    console_uid: Option<u32>,
    loaded_services: BTreeSet<String>,
    bootout_error: Option<String>,
    bootout_calls: Vec<String>,
}

#[derive(Clone)]
struct FakeMac(Arc<Mutex<FakeMacState>>);

fn texts(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

impl FakeMac {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(FakeMacState {
            anchors: BTreeMap::new(),
            main_rules: APPLE_MAIN.to_owned(),
            pf_on: false,
            tokens: Vec::new(),
            next_token: 42,
            location: "Automatic".to_owned(),
            locations: BTreeMap::from([(
                "Automatic".to_owned(),
                vec![
                    (
                        "Wi-Fi".to_owned(),
                        texts(&["1.1.1.1", "2606:4700:4700::1111"]),
                    ),
                    ("Ethernet".to_owned(), texts(&[])),
                ],
            )]),
            console_uid: Some(501),
            loaded_services: BTreeSet::new(),
            bootout_error: None,
            bootout_calls: Vec::new(),
        })))
    }

    fn change<T>(&self, f: impl FnOnce(&mut FakeMacState) -> T) -> T {
        f(&mut self.0.lock().expect("lock"))
    }

    fn servers(&self, location: &str, service: &str) -> Vec<String> {
        self.change(|mac| {
            mac.locations
                .get(location)
                .expect("location")
                .iter()
                .find(|(name, _)| name == service)
                .expect("service")
                .1
                .clone()
        })
    }
}

impl FakeMacState {
    fn run_launchctl(&mut self, args: &[&str]) -> Said {
        match args {
            ["print", target] => Said {
                success: self.loaded_services.contains(*target),
                stderr: if self.loaded_services.contains(*target) {
                    String::new()
                } else {
                    "Could not find service\n".to_owned()
                },
                ..Said::default()
            },
            ["bootout", target] => {
                self.bootout_calls.push((*target).to_owned());
                if let Some(err) = self.bootout_error.clone() {
                    if err.contains("Operation now in progress") {
                        self.loaded_services.remove(*target);
                    }
                    return Said {
                        success: false,
                        stderr: format!("{err}\n"),
                        ..Said::default()
                    };
                }
                let existed = self.loaded_services.remove(*target);
                Said {
                    success: existed,
                    stderr: if existed {
                        String::new()
                    } else {
                        "Boot-out failed: 3: No such process\n".to_owned()
                    },
                    ..Said::default()
                }
            }
            _ => panic!("unexpected launchctl args: {args:?}"),
        }
    }

    fn run_pfctl(&mut self, args: &[&str], input: &str) -> Said {
        let mut stdout = String::new();
        match args {
            ["-a", anchor, "-f", "-"] => {
                self.anchors.insert((*anchor).to_owned(), input.to_owned());
            }
            ["-a", anchor, "-F", "rules"] => {
                self.anchors.remove(*anchor);
            }
            ["-a", _, "-F", "Tables"] => {}
            ["-a", anchor, "-s", "rules"] => {
                let rules = self.anchors.get(*anchor).cloned().unwrap_or_default();
                let rules = rules
                    .lines()
                    .filter(|line| line.starts_with("pass") || line.starts_with("block"));
                stdout = rules.fold(String::new(), |out, line| out + line + "\n");
            }
            ["-a", anchor, "-t", "vigil_doh", "-T", "show"] => {
                let rules = self.anchors.get(*anchor).cloned().unwrap_or_default();
                if let Some(table) = rules
                    .lines()
                    .find(|line| line.starts_with("table"))
                    .and_then(|line| line.split_once("{ "))
                {
                    stdout = table.1.trim_end_matches(" }").replace(", ", "\n   ");
                }
            }
            ["-s", "rules"] => stdout.clone_from(&self.main_rules),
            ["-R", "-f", "-"] => input.clone_into(&mut self.main_rules),
            ["-s", "info"] => {
                let state = if self.pf_on { "Enabled" } else { "Disabled" };
                stdout = format!("Status: {state} for 0 days 00:00:01\n");
            }
            ["-s", "References"] => {
                "TOKENS:\nPID Process Name TOKEN\n".clone_into(&mut stdout);
                for token in &self.tokens {
                    let _ = writeln!(stdout, "123 pfctl {token}");
                }
            }
            ["-E"] => {
                let token = self.next_token;
                self.next_token += 1;
                self.tokens.push(token);
                self.pf_on = true;
                return Said {
                    success: true,
                    stdout: String::new(),
                    stderr: format!("pf enabled\nToken : {token}\n"),
                };
            }
            ["-X", token] => {
                let token: u64 = token.parse().expect("token");
                self.tokens.retain(|held| *held != token);
                self.pf_on = !self.tokens.is_empty();
            }
            _ => panic!("unexpected pfctl args: {args:?}"),
        }
        Said {
            success: true,
            stdout,
            ..Said::default()
        }
    }

    fn run_networksetup(&mut self, args: &[&str]) -> Said {
        let stdout = match args {
            ["-getcurrentlocation"] => format!("{}\n", self.location),
            ["-listlocations"] => self
                .locations
                .keys()
                .fold(String::new(), |out, l| out + l + "\n"),
            ["-switchtolocation", to] => {
                (*to).clone_into(&mut self.location);
                "found it!\n".to_owned()
            }
            ["-listallnetworkservices"] => {
                let here = self.locations.get(&self.location).expect("location");
                here.iter().fold(
                    "An asterisk (*) denotes that a network service is disabled.\n".to_owned(),
                    |out, (name, _)| out + name + "\n",
                )
            }
            ["-getdnsservers", service] => {
                let here = self.locations.get(&self.location).expect("location");
                let servers = &here
                    .iter()
                    .find(|(name, _)| name == service)
                    .expect("service")
                    .1;
                if servers.is_empty() {
                    format!("There aren't any DNS Servers set on {service}.\n")
                } else {
                    servers.join("\n") + "\n"
                }
            }
            ["-setdnsservers", service, servers @ ..] => {
                let location = self.location.clone();
                let here = self.locations.get_mut(&location).expect("location");
                let entry = here
                    .iter_mut()
                    .find(|(name, _)| name == service)
                    .expect("service");
                entry.1 = if *servers == ["Empty"] {
                    Vec::new()
                } else {
                    texts(servers)
                };
                String::new()
            }
            _ => panic!("unexpected networksetup args: {args:?}"),
        };
        Said {
            success: true,
            stdout,
            ..Said::default()
        }
    }
}

impl Commands for FakeMac {
    fn run(&self, program: &str, args: &[&str], input: &str) -> io::Result<Said> {
        let mut mac = self.0.lock().expect("lock");
        let said = match program {
            "/usr/bin/id" => Said {
                success: true,
                stdout: "_vigil\n".to_owned(),
                ..Said::default()
            },
            "/usr/bin/stat" => {
                assert_eq!(args, ["-f", "%u", "/dev/console"]);
                match mac.console_uid {
                    Some(uid) => Said {
                        success: true,
                        stdout: format!("{uid}\n"),
                        ..Said::default()
                    },
                    None => Said {
                        success: false,
                        stderr: "stat: /dev/console: No such file or directory\n".to_owned(),
                        ..Said::default()
                    },
                }
            }
            "/bin/launchctl" => mac.run_launchctl(args),
            "/sbin/pfctl" => mac.run_pfctl(args, input),
            "/usr/sbin/scutil" => {
                assert_eq!(args, ["--dns"]);
                let mut out = "DNS configuration\n\nresolver #1\n  domain : local\n".to_owned();
                let services = mac.locations.get(&mac.location).expect("location").clone();
                for (_, servers) in services {
                    out += "\nresolver #2\n";
                    let offered = if servers.is_empty() {
                        texts(&["192.168.1.1"])
                    } else {
                        servers
                    };
                    for (idx, server) in offered.iter().enumerate() {
                        let _ = writeln!(out, "  nameserver[{idx}] : {server}");
                    }
                }
                Said {
                    success: true,
                    stdout: out,
                    ..Said::default()
                }
            }
            "/usr/sbin/networksetup" => mac.run_networksetup(args),
            other => panic!("unexpected program: {other} {args:?}"),
        };
        Ok(said)
    }
}

struct MacHost {
    root: tempfile::TempDir,
    state_dir: PathBuf,
    mac: FakeMac,
}

impl MacHost {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let state_dir = root.path().join("var/db/vigil");
        let host = Self {
            root,
            state_dir,
            mac: FakeMac::new(),
        };
        fs::create_dir_all(host.at("/var/log")).expect("log dir");
        fs::create_dir_all(&host.state_dir).expect("state dir");
        host
    }

    fn protected() -> Self {
        let host = Self::new();
        // Enforce pf and macOS DNS across two locations using the real PfBackend and MacDns.
        let pf = PfBackend::new(
            Arc::new(host.mac.clone()),
            host.state_dir(),
            SocketAddr::from(([9, 9, 9, 9], 53)),
            8443,
        );
        let policy =
            build_starter_policy(StarterProfileKind::Standard, "pol_1", "usr_1", None, 0, 30);
        let ruleset = pf.render(&policy, &NftablesConfig::default());
        pf.apply_ruleset(&ruleset).expect("apply pf");

        let mut dns = MacDns::new(Arc::new(host.mac.clone()), host.state_dir(), true);
        dns.enforce(true).expect("enforce Automatic DNS");
        host.mac.change(|mac| {
            mac.locations.insert(
                "Work".to_owned(),
                vec![("Wi-Fi".to_owned(), texts(&["198.51.100.53"]))],
            );
            "Work".clone_into(&mut mac.location);
        });
        dns.enforce(true).expect("enforce Work DNS");

        // Install unmodified LaunchDaemon & LaunchAgent plists (custom paths to verify template matching).
        host.write(
            MACOS_LAUNCHDAEMON_PLIST,
            &render_launchdaemon_plist("/opt/vigil/vigil-daemon", "/etc/vigil/daemon.env"),
        );
        host.write(
            MACOS_LAUNCHAGENT_PLIST,
            &render_launchagent_plist("/opt/vigil/vigil-menubar", "/opt/vigil/vigil-daemon"),
        );
        host.mac.change(|mac| {
            mac.loaded_services.insert(DAEMON_TARGET.to_owned());
            mac.loaded_services.insert(AGENT_TARGET.to_owned());
        });

        // Install unmodified browser policies in both Preferences and Managed Preferences.
        let chrome = render_macos_chrome_doh_plist(None);
        let firefox = render_macos_firefox_doh_plist(None);
        let safari = render_macos_safari_restrictions_plist();
        for dir in ["/Library/Preferences", "/Library/Managed Preferences"] {
            host.write(&format!("{dir}/com.google.Chrome.plist"), &chrome);
            host.write(&format!("{dir}/org.mozilla.firefox.plist"), &firefox);
            host.write(&format!("{dir}/com.apple.Safari.plist"), &safari);
        }

        // Runtime XPC snapshots and leftover settings file.
        host.write("/var/run/vigil/active_policy.json", "{}");
        host.write("/var/run/vigil/active_grants.json", "[]");
        host.write(
            "/etc/vigil/daemon.env",
            "VIGIL_SERVER_URL=https://example\n",
        );
        host
    }

    fn state_dir(&self) -> PathBuf {
        self.state_dir.clone()
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.at(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(path, text).expect("write");
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).expect("read")
    }

    fn restorer(&self) -> MacosSystemRestore<'_> {
        MacosSystemRestore::new(
            self.root.path(),
            &self.state_dir,
            Arc::new(self.mac.clone()),
        )
    }

    fn end(&self) -> Result<CheckedEnd, RestoreRefused> {
        CheckedEnd::read(&self.state_dir(), self.root.path())
    }
}

fn proof_for(device_id: &str) -> ReleaseProof {
    let (a, b) = (ModeratorKeypair::generate(), ModeratorKeypair::generate());
    ReleaseProof {
        device_id: device_id.to_owned(),
        holders: cosigned::holders(&[&a, &b], 2),
        release: cosigned::sign_all(&cosigned::release(device_id, (T0, T0 + 600)), &[&a, &b]),
        accepted_at: T0 + 1,
    }
}

fn save_and_check(host: &MacHost, proof: &ReleaseProof) -> Result<CheckedEnd, RestoreRefused> {
    let store = StateStore::open(&host.state_dir()).expect("open");
    store.save_release_proof(proof).expect("save");
    host.end()
}

fn outcome(report: &RestoreReport, what: &str) -> Option<Outcome> {
    let mut steps = report.steps.iter().filter(|step| step.what == what);
    let found = steps.next().map(|step| step.outcome);
    assert!(steps.next().is_none(), "duplicate step: {report:?}");
    found
}

fn step<'a>(report: &'a RestoreReport, what: &str) -> &'a Step {
    report
        .steps
        .iter()
        .find(|step| step.what == what)
        .expect("step")
}

struct ExitKeys {
    device: DeviceKeypair,
    server: ServerKeypair,
}

impl ExitKeys {
    fn new() -> Self {
        Self {
            device: DeviceKeypair::generate(),
            server: ServerKeypair::generate(),
        }
    }

    fn server_key(&self) -> String {
        self.server.public_key().to_base64url()
    }

    fn proof(&self, device_id: &str, way: ExitWay) -> SoloExitProof {
        const DAY: u64 = 86_400;
        let steps = [
            (ExitStep::Declared, T0),
            (ExitStep::LastDay, T0 + 13 * DAY),
            (ExitStep::Finished, T0 + 14 * DAY),
        ];
        let mut previous: Option<ExitNotice> = None;
        let mut proof = SoloExitProof {
            device_id: device_id.to_owned(),
            device_pk_b64: self.device.public_key().to_base64url(),
            server_pk_b64: self.server_key(),
            way,
            notices: Vec::new(),
            receipts: Vec::new(),
        };
        for (step, at) in steps {
            if way == ExitWay::WithoutServer && step == ExitStep::LastDay {
                continue;
            }
            let notice = ExitNotice {
                exit_id: format!("exit_{}", "0b".repeat(16)),
                device_id: device_id.to_owned(),
                step,
                wait_secs: exit_wait_secs(None),
                device_unix_ts: at,
                previous_sha256: previous.map(|n| n.sha256().expect("digest")),
            };
            let signed = sign_exit_notice(&notice, &self.device).expect("sign");
            proof.notices.push(signed);
            if way == ExitWay::AfterTheWait {
                let receipt = ExitReceipt {
                    exit_id: notice.exit_id.clone(),
                    device_id: notice.device_id.clone(),
                    step: notice.step,
                    notice_sha256: notice.sha256().expect("digest"),
                    received_at: at,
                    allies_told: 1,
                };
                proof
                    .receipts
                    .push(sign_exit_receipt(&receipt, &self.server).expect("sign"));
            }
            previous = Some(notice);
        }
        proof
    }
}

#[test]
fn refuses_without_verified_release_or_on_forged_wrong_device_or_bad_signature_proof() {
    let host = MacHost::protected();

    // 1. No release proof at all.
    assert!(matches!(host.end(), Err(RestoreRefused::NoRelease(_))));

    // 2. Device still enrolled (state.json present, not released).
    let keys = ExitKeys::new();
    let enrolled_state = json!({
        "format": 4,
        "device_id": "dev_mac_1",
        "server_pk_b64": keys.server_key(),
    });
    fs::write(
        host.state_dir().join("state.json"),
        enrolled_state.to_string(),
    )
    .expect("state");
    enrolled_device::note(host.root.path(), &host.state_dir()).expect("note");
    assert!(matches!(host.end(), Err(RestoreRefused::StillEnrolled(_))));
    fs::remove_file(host.state_dir().join("state.json")).expect("remove state");

    // 3. Forged / bad-signature / wrong-device / expired release proofs.
    let good = proof_for("dev_mac_1");
    let stranger = ModeratorKeypair::generate();
    let forged_release = cosigned::release("dev_mac_1", (T0, T0 + 600));
    let mutate = |edit: &dyn Fn(&mut ReleaseProof)| {
        let mut copy = good.clone();
        edit(&mut copy);
        copy
    };
    for (label, bad) in [
        (
            "wrong device",
            mutate(&|p| p.device_id = "dev_other".to_owned()),
        ),
        (
            "only one signature",
            mutate(&|p| drop(p.release.signatures.pop().expect("sig"))),
        ),
        (
            "tampered payload",
            mutate(&|p| p.release.payload_jcs.push(' ')),
        ),
        (
            "stranger key",
            mutate(&|p| p.release = cosigned::sign_all(&forged_release, &[&stranger])),
        ),
        ("expired", mutate(&|p| p.accepted_at = T0 + 601)),
        ("too early", mutate(&|p| p.accepted_at = T0 - 1)),
    ] {
        let err = save_and_check(&host, &bad).expect_err(label);
        assert!(matches!(err, RestoreRefused::Invalid(_)), "{label}: {err}");
    }

    // 4. Symlinked or malformed release.json.
    let release_file = host.state_dir().join("release.json");
    fs::write(&release_file, "{}").expect("bad json");
    assert!(matches!(host.end(), Err(RestoreRefused::State(_))));
    let real = host.state_dir().join("elsewhere.json");
    fs::write(&real, serde_json::to_vec(&good).expect("json")).expect("write");
    fs::remove_file(&release_file).expect("rm");
    symlink(&real, &release_file).expect("symlink");
    assert!(matches!(host.end(), Err(RestoreRefused::State(_))));
    fs::remove_file(&release_file).expect("rm symlink");

    // 5. Wrong-device solo exit proof refused against enrolled-device.json.
    let store = StateStore::open(&host.state_dir()).expect("open");
    store
        .save_exit_proof(&keys.proof("dev_other", ExitWay::AfterTheWait))
        .expect("save exit");
    assert!(matches!(
        host.end(),
        Err(RestoreRefused::NotThisDevice(SoloExitError::AnotherDevice))
    ));

    // Nothing on the protected Mac was touched.
    assert!(host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(host.at(MACOS_LAUNCHAGENT_PLIST).exists());
    assert!(host.mac.change(|m| m.anchors.contains_key(PF_ANCHOR)));
    assert_eq!(host.mac.servers("Work", "Wi-Fi"), ["127.0.0.1"]);
    assert!(host.mac.change(|m| m.bootout_calls.is_empty()));
}

#[test]
fn verified_release_restores_pf_dns_browser_plists_launchd_services_and_records_release_log() {
    let host = MacHost::protected();
    let end = save_and_check(&host, &proof_for("dev_mac_1")).expect("verified release");
    let restorer = host.restorer();
    assert!(!restorer.is_recorded(&end));

    let report = restorer.run(&end, T0 + 60);
    assert!(report.is_complete(), "{report:#?}");

    // pf anchor flushed, token released, pf turned off.
    assert_eq!(
        outcome(&report, "pf anchor of Vigil"),
        Some(Outcome::Restored)
    );
    assert!(
        host.mac
            .change(|m| m.anchors.is_empty() && !m.pf_on && m.tokens.is_empty())
    );
    assert!(!host.state_dir().join("pf-token").exists());

    // macOS DNS restored in both Automatic and Work locations.
    assert_eq!(
        outcome(&report, "DNS settings of macOS"),
        Some(Outcome::Restored)
    );
    assert_eq!(
        host.mac.servers("Automatic", "Wi-Fi"),
        ["1.1.1.1", "2606:4700:4700::1111"]
    );
    assert_eq!(host.mac.servers("Automatic", "Ethernet"), texts(&[]));
    assert_eq!(host.mac.servers("Work", "Wi-Fi"), ["198.51.100.53"]);
    assert!(!host.state_dir().join("dns-before-vigil.json").exists());

    // Unmodified LaunchDaemon and LaunchAgent unloaded and removed.
    assert_eq!(
        outcome(&report, MACOS_LAUNCHDAEMON_PLIST),
        Some(Outcome::Restored)
    );
    assert_eq!(
        step(&report, MACOS_LAUNCHDAEMON_PLIST).detail,
        "unloaded and removed"
    );
    assert_eq!(
        outcome(&report, MACOS_LAUNCHAGENT_PLIST),
        Some(Outcome::Restored)
    );
    assert_eq!(
        step(&report, MACOS_LAUNCHAGENT_PLIST).detail,
        "unloaded and removed"
    );
    assert!(!host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(!host.at(MACOS_LAUNCHAGENT_PLIST).exists());
    assert!(host.mac.change(|m| m.loaded_services.is_empty()));

    // All 6 unmodified browser policy plists and runtime snapshots removed.
    for path in [
        "/Library/Preferences/com.google.Chrome.plist",
        "/Library/Preferences/org.mozilla.firefox.plist",
        "/Library/Preferences/com.apple.Safari.plist",
        "/Library/Managed Preferences/com.google.Chrome.plist",
        "/Library/Managed Preferences/org.mozilla.firefox.plist",
        "/Library/Managed Preferences/com.apple.Safari.plist",
        "/var/run/vigil/active_policy.json",
        "/var/run/vigil/active_grants.json",
    ] {
        assert_eq!(outcome(&report, path), Some(Outcome::Restored), "{path}");
        assert!(!host.at(path).exists(), "{path}");
    }

    // Leftover settings reported as Remains and not deleted.
    assert_eq!(
        outcome(&report, "/etc/vigil/daemon.env"),
        Some(Outcome::Remains)
    );
    assert!(host.at("/etc/vigil/daemon.env").exists());

    // Release log recorded with 0600 permissions and valid JSONL.
    restorer.record(&report).expect("record");
    assert!(restorer.is_recorded(&end));
    let log = host.read(RELEASE_LOG);
    let entry: Value = serde_json::from_str(log.trim()).expect("jsonl");
    assert_eq!(entry["device_id"], "dev_mac_1");
    assert!(entry["release_id"].is_string());
    assert_eq!(entry["released_at"], T0 + 1);
    assert_eq!(entry["restored_at"], T0 + 60);
    let mode = fs::metadata(host.at(RELEASE_LOG))
        .expect("stat")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // Second run is idempotent and changes nothing.
    let again = restorer.run(&end, T0 + 120);
    assert!(again.is_complete(), "{again:#?}");
    assert!(again.changed_nothing(), "{again:#?}");
    assert_eq!(
        outcome(&again, "pf anchor of Vigil"),
        Some(Outcome::NothingToDo)
    );
    assert_eq!(
        outcome(&again, "DNS settings of macOS"),
        Some(Outcome::NothingToDo)
    );
    assert_eq!(outcome(&again, MACOS_LAUNCHDAEMON_PLIST), None);
    assert_eq!(outcome(&again, MACOS_LAUNCHAGENT_PLIST), None);
}

#[test]
fn verified_solo_exit_restores_macos_and_records_exit_evidence() {
    let host = MacHost::protected();
    let keys = ExitKeys::new();
    let enrolled = json!({
        "format": 4,
        "device_id": "dev_mac_exit",
        "server_pk_b64": keys.server_key(),
    });
    fs::write(host.state_dir().join("state.json"), enrolled.to_string()).expect("state");
    enrolled_device::note(host.root.path(), &host.state_dir()).expect("note");
    fs::remove_file(host.state_dir().join("state.json")).expect("rm state");

    let store = StateStore::open(&host.state_dir()).expect("open");
    store
        .save_exit_proof(&keys.proof("dev_mac_exit", ExitWay::AfterTheWait))
        .expect("save exit");
    let end = host.end().expect("verified solo exit");
    assert!(end.explanation().is_some());

    let restorer = host.restorer();
    let report = restorer.run(&end, T0 + 90);
    assert!(report.is_complete(), "{report:#?}");
    assert!(!host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(!host.at(MACOS_LAUNCHAGENT_PLIST).exists());
    assert_eq!(outcome(&report, DEVICE_RECORD), Some(Outcome::Remains));

    restorer.record(&report).expect("record");
    let entry: Value = serde_json::from_str(host.read(RELEASE_LOG).trim()).expect("json");
    assert_eq!(entry["device_id"], "dev_mac_exit");
    assert_eq!(entry["exit_id"], format!("exit_{}", "0b".repeat(16)));
    assert_eq!(entry["evidence"], "server_confirmed");
    assert_eq!(entry["end_has_receipt"], true);
}

#[test]
fn preserves_hand_edited_launchd_plists_without_unloading() {
    let host = MacHost::protected();

    let edited_daemon =
        render_launchdaemon_plist("/usr/local/bin/vigil-daemon", "/etc/vigil/daemon.env")
            .replace("<integer>3</integer>", "<integer>15</integer>");
    let edited_agent = format!(
        "<!-- admin override -->\n{}",
        render_launchagent_plist(
            "/usr/local/bin/vigil-menubar",
            "/usr/local/bin/vigil-daemon"
        )
    );
    host.write(MACOS_LAUNCHDAEMON_PLIST, &edited_daemon);
    host.write(MACOS_LAUNCHAGENT_PLIST, &edited_agent);

    let end = save_and_check(&host, &proof_for("dev_mac_edited")).expect("verified");
    let report = host.restorer().run(&end, T0 + 60);
    assert!(!report.is_complete());

    assert_eq!(
        outcome(&report, MACOS_LAUNCHDAEMON_PLIST),
        Some(Outcome::NotRestored)
    );
    assert_eq!(
        outcome(&report, MACOS_LAUNCHAGENT_PLIST),
        Some(Outcome::NotRestored)
    );
    assert_eq!(host.read(MACOS_LAUNCHDAEMON_PLIST), edited_daemon);
    assert_eq!(host.read(MACOS_LAUNCHAGENT_PLIST), edited_agent);
    assert!(host.mac.change(|m| m.bootout_calls.is_empty()));
    assert!(
        host.mac
            .change(|m| m.loaded_services.contains(DAEMON_TARGET))
    );
    assert!(
        host.mac
            .change(|m| m.loaded_services.contains(AGENT_TARGET))
    );
}

#[test]
fn preserves_hand_edited_and_preexisting_browser_plists_with_clear_reporting() {
    let host = MacHost::protected();

    let edited_chrome = render_macos_chrome_doh_plist(None).replace(
        "</dict>\n</plist>",
        "\t<key>HomepageLocation</key>\n\t<string>https://intranet.example</string>\n</dict>\n</plist>",
    );
    let edited_firefox = render_macos_firefox_doh_plist(None).replace(
        "</dict>\n</plist>",
        "\t<key>DisablePocket</key>\n\t<true/>\n</dict>\n</plist>",
    );
    let edited_safari = render_macos_safari_restrictions_plist().replace(
        "</dict>\n</plist>",
        "\t<key>CustomFlag</key>\n\t<true/>\n</dict>\n</plist>",
    );
    host.write(
        "/Library/Preferences/com.google.Chrome.plist",
        &edited_chrome,
    );
    host.write(
        "/Library/Preferences/org.mozilla.firefox.plist",
        &edited_firefox,
    );
    host.write(
        "/Library/Managed Preferences/com.apple.Safari.plist",
        &edited_safari,
    );

    let unrelated_safari = "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>IncludeDevelopMenu</key><true/></dict></plist>\n";
    host.write(
        "/Library/Preferences/com.apple.Safari.plist",
        unrelated_safari,
    );
    let binary_chrome_path = host.at("/Library/Managed Preferences/com.google.Chrome.plist");
    fs::write(&binary_chrome_path, b"bplist00\xff\xfe\x01\x02").expect("write bplist");

    let end = save_and_check(&host, &proof_for("dev_mac_browsers")).expect("verified");
    let report = host.restorer().run(&end, T0 + 60);
    assert!(!report.is_complete());

    for (path, expected) in [
        (
            "/Library/Preferences/com.google.Chrome.plist",
            edited_chrome.as_str(),
        ),
        (
            "/Library/Preferences/org.mozilla.firefox.plist",
            edited_firefox.as_str(),
        ),
        (
            "/Library/Managed Preferences/com.apple.Safari.plist",
            edited_safari.as_str(),
        ),
    ] {
        assert_eq!(outcome(&report, path), Some(Outcome::NotRestored), "{path}");
        assert_eq!(host.read(path), expected, "{path}");
    }

    assert_eq!(
        outcome(
            &report,
            "/Library/Managed Preferences/org.mozilla.firefox.plist"
        ),
        Some(Outcome::Restored)
    );
    assert!(
        !host
            .at("/Library/Managed Preferences/org.mozilla.firefox.plist")
            .exists()
    );

    assert_eq!(
        outcome(&report, "/Library/Preferences/com.apple.Safari.plist"),
        Some(Outcome::NothingToDo)
    );
    assert_eq!(
        host.read("/Library/Preferences/com.apple.Safari.plist"),
        unrelated_safari
    );
    assert_eq!(
        outcome(
            &report,
            "/Library/Managed Preferences/com.google.Chrome.plist"
        ),
        Some(Outcome::NothingToDo)
    );
    assert_eq!(
        fs::read(&binary_chrome_path).expect("read bplist"),
        b"bplist00\xff\xfe\x01\x02"
    );
}

#[test]
fn bootout_failure_keeps_plist_while_in_progress_succeeds() {
    let host = MacHost::protected();
    let end = save_and_check(&host, &proof_for("dev_mac_bootout")).expect("verified");

    // Permission denied leaves LaunchDaemon & LaunchAgent plists in place and fails completeness.
    host.mac
        .change(|m| m.bootout_error = Some("Permission denied".to_owned()));
    let report = host.restorer().run(&end, T0 + 60);
    assert!(!report.is_complete());
    assert_eq!(
        outcome(&report, MACOS_LAUNCHDAEMON_PLIST),
        Some(Outcome::NotRestored)
    );
    assert_eq!(
        outcome(&report, MACOS_LAUNCHAGENT_PLIST),
        Some(Outcome::NotRestored)
    );
    assert!(host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(host.at(MACOS_LAUNCHAGENT_PLIST).exists());

    // EINPROGRESS ("Operation now in progress") succeeds cleanly and removes both plists.
    host.mac.change(|m| {
        m.bootout_error = Some("Boot-out failed: 36: Operation now in progress".to_owned());
    });
    let report = host.restorer().run(&end, T0 + 70);
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(
        outcome(&report, MACOS_LAUNCHDAEMON_PLIST),
        Some(Outcome::Restored)
    );
    assert_eq!(
        outcome(&report, MACOS_LAUNCHAGENT_PLIST),
        Some(Outcome::Restored)
    );
    assert!(!host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(!host.at(MACOS_LAUNCHAGENT_PLIST).exists());
}

#[tokio::test]
async fn real_agent_release_flow_refuses_until_cosigned_and_handles_pending_report() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let host = MacHost::protected();

    let mut agent = world.enroll(&host.state_dir()).await;
    let device_id = agent.device_id().to_owned();
    assert!(matches!(host.end(), Err(RestoreRefused::StillEnrolled(_))));

    // Approve release while server drops events -> daemon keeps release.json with report_is_pending.
    world.release(&device_id);
    world.set_link(Link::LosesEvents).await;
    let now = world.clock.advance(60);
    let hb = agent
        .send_heartbeat(UPTIME + 60, now)
        .await
        .expect("heartbeat");
    assert!(hb.unenrolled);
    assert!(
        read_release_proof(&host.state_dir())
            .expect("read")
            .is_some()
    );

    let pending_end = host.end().expect("pending release accepted");
    assert!(pending_end.report_is_pending());
    let pending_report = host.restorer().run(&pending_end, now + 5);
    assert!(pending_report.is_complete(), "{pending_report:#?}");
    // Filtering & LaunchAgent are restored, but LaunchDaemon stays until the report reaches the server.
    assert!(!host.at(MACOS_LAUNCHAGENT_PLIST).exists());
    assert!(host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(
        host.mac
            .change(|m| m.loaded_services.contains(DAEMON_TARGET))
    );
    assert_eq!(
        outcome(&pending_report, "the report to the server"),
        Some(Outcome::Remains)
    );

    // Once the server receives CLEAN_UNENROLL, state.json is cleared and LaunchDaemon is unloaded & removed.
    world.set_link(Link::Up).await;
    agent
        .finish_release(now + 10)
        .await
        .expect("finish release");
    let final_end = host.end().expect("final release accepted");
    assert!(!final_end.report_is_pending());
    let final_report = host.restorer().run(&final_end, now + 15);
    assert!(final_report.is_complete(), "{final_report:#?}");
    assert!(!host.at(MACOS_LAUNCHDAEMON_PLIST).exists());
    assert!(
        !host
            .mac
            .change(|m| m.loaded_services.contains(DAEMON_TARGET))
    );
    host.restorer().record(&final_report).expect("record");
    assert!(host.restorer().is_recorded(&final_end));
    assert_eq!(MACOS_LAUNCHDAEMON_LABEL, "com.exokomodo.vigil.daemon");
    assert_eq!(MACOS_LAUNCHAGENT_LABEL, "com.exokomodo.vigil.menubar");
}
