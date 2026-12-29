//! After a release or an exit that the device verified, root puts the settings of the system back. Without one, it
//! touches nothing.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::cosigned;
use common::{Link, T0, UPTIME, World};
use serde_json::{Value, json};
use vigil_core::{
    DeviceKeypair, EnrolledDevice, ExitNotice, ExitReceipt, ExitStep, ExitWay, ModeratorKeypair,
    ServerKeypair, SignedExitMessage, SoloExitError, SoloExitProof, TYPE_A, build_query,
    exit_wait_secs, sign_exit_notice, sign_exit_receipt,
};
use vigil_daemon::enrolled_device::{self, DEVICE_RECORD, NoteError};
use vigil_daemon::extension_setup::EXTENSION_FILES;
use vigil_daemon::state::{ReleaseProof, read_release_proof};
use vigil_daemon::system_restore::{
    CheckedEnd, Outcome, RELEASE_LOG, RESOLV_CONF_BEFORE, RestoreRefused, RestoreReport, Step,
    SystemRestore,
};
use vigil_daemon::templates::{
    CHROMIUM_BROWSERS, EARLIER_POLKIT_RULES, FIREFOX_BROWSERS, FIREFOX_POLICY_TEMPLATE,
    FLATPAK_BROWSERS, POLKIT_RULE_TEMPLATE, SearchEngine, earlier_firefox_policies, firefox_policy,
};
use vigil_daemon::{FirewallBackend as _, InMemoryFirewallBackend, StateStore};

const RESOLV_CONF: &str = "/etc/resolv.conf";
const VIGIL_RESOLVER: &str = "nameserver 127.0.0.1\noptions edns0\n";
const POLKIT_RULE: &str = "/etc/polkit-1/rules.d/50-vigil-lockdown.rules";
const ENABLED_LINK: &str = "/etc/systemd/system/multi-user.target.wants/vigil-daemon.service";
const FIREFOX: &str = "/etc/firefox/policies/policies.json";

/// The files of a computer, in a temporary directory.
struct Computer {
    root: tempfile::TempDir,
    firewall: InMemoryFirewallBackend,
}

impl Computer {
    fn new() -> Self {
        let computer = Self {
            root: tempfile::tempdir().expect("tempdir"),
            firewall: InMemoryFirewallBackend::new(),
        };
        fs::create_dir_all(computer.at("/var/log")).expect("log directory");
        computer
    }

    /// Set up as the Linux guide says, with a resolver from before.
    fn protected() -> Self {
        let computer = Self::new();
        computer.write(RESOLV_CONF, VIGIL_RESOLVER);
        computer.write(RESOLV_CONF_BEFORE, "nameserver 192.0.2.1\n");
        computer.write(POLKIT_RULE, POLKIT_RULE_TEMPLATE);
        for browser in &CHROMIUM_BROWSERS {
            computer.write(browser.path, &browser.policy(None).expect("policy"));
        }
        for browser in &FIREFOX_BROWSERS {
            computer.write(browser.path, FIREFOX_POLICY_TEMPLATE);
        }
        let [chromium, firefox] = &FLATPAK_BROWSERS;
        let policy = CHROMIUM_BROWSERS[0].policy(None).expect("policy");
        for (_, path) in chromium.paths {
            computer.write(path, &policy);
        }
        for (_, path) in firefox.paths {
            computer.write(path, FIREFOX_POLICY_TEMPLATE);
        }
        for path in EXTENSION_FILES {
            computer.write(path, "{}");
        }
        let link = computer.at(ENABLED_LINK);
        fs::create_dir_all(link.parent().expect("parent")).expect("directory");
        symlink("/usr/lib/systemd/system/vigil-daemon.service", link).expect("link");
        computer.firewall.apply_ruleset("rules").expect("rules");
        computer
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.at(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        fs::write(path, text).expect("write");
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.at(path)).expect("read")
    }

    fn system(&self) -> SystemRestore<'_> {
        SystemRestore::new(self.root.path(), &self.firewall)
    }

    fn restore(&self) -> RestoreReport {
        self.system().run(&released(), T0 + 60)
    }
}

fn outcome(report: &RestoreReport, what: &str) -> Option<Outcome> {
    let mut steps = report.steps.iter().filter(|step| step.what == what);
    let found = steps.next().map(|step| step.outcome);
    assert!(
        steps.next().is_none(),
        "a step is reported twice: {report:?}"
    );
    found
}

/// A release that two key holders signed, as the daemon keeps it.
fn proof() -> ReleaseProof {
    let (a, b) = (ModeratorKeypair::generate(), ModeratorKeypair::generate());
    ReleaseProof {
        device_id: "dev_1".to_owned(),
        holders: cosigned::holders(&[&a, &b], 2),
        release: cosigned::sign_all(&cosigned::release("dev_1", (T0, T0 + 600)), &[&a, &b]),
        accepted_at: T0 + 1,
    }
}

fn check(proof: &ReleaseProof) -> Result<CheckedEnd, RestoreRefused> {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open(dir.path()).expect("open");
    store.save_release_proof(proof).expect("save");
    CheckedEnd::read(dir.path(), dir.path())
}

fn released() -> CheckedEnd {
    check(&proof()).expect("a good release")
}

#[tokio::test]
async fn only_a_release_that_the_device_verified_lets_root_restore_anything() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let refusal = |dir: &Path| CheckedEnd::read(dir, dir).expect_err("no release");
    assert!(matches!(refusal(dir), RestoreRefused::NoRelease(_)));

    let mut agent = world.enroll(dir).await;
    let device_id = agent.device_id().to_owned();
    assert!(matches!(refusal(dir), RestoreRefused::StillEnrolled(_)));

    // One signature is not a release, whatever the server says about it.
    let alone = cosigned::release(&device_id, (T0, T0 + 600));
    let signer = [(common::ALLY, &world.moderator)];
    cosigned::store_release(
        &world.state.db,
        common::USER,
        &alone,
        &signer,
        "approved",
        T0,
    );
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(!report.expect("heartbeat").unenrolled);
    assert_eq!(read_release_proof(dir).expect("read"), None);
    // Without its state the device was still not released.
    let state = dir.join("state.json");
    let aside = dir.join("aside");
    fs::rename(&state, &aside).expect("move away");
    assert!(matches!(refusal(dir), RestoreRefused::NoRelease(_)));
    fs::rename(&aside, &state).expect("move back");

    // The daemon keeps the release at once, and root does not wait until the server knows.
    world.release(&device_id);
    world.set_link(Link::LosesEvents).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 120, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    let proof = read_release_proof(dir).expect("read").expect("a release");
    assert!(agent.should_let_root_restore());
    let end = CheckedEnd::read(dir, dir).expect("released");
    assert!(end.report_is_pending());
    assert_refused_beside_a_state(dir, &proof);

    // Until then the system may have no other resolver, and it filters nothing any more.
    let query = build_query(7, "dns.google", TYPE_A).expect("query");
    let answer = agent.dns_proxy().handle_query(&query, now).await;
    // The stand-in resolver gives the query back, marked as a response.
    let mut expected = query;
    expected[2] |= 0x80;
    assert_eq!(
        answer.expect("answer"),
        expected,
        "it is passed on as it stands"
    );

    world.set_link(Link::Up).await;
    agent.finish_release(now).await.expect("reported");
    let end = CheckedEnd::read(dir, dir).expect("released");
    assert!(!end.report_is_pending());
    drop(agent);

    // A new device is not covered by the release of the old one, even if its state is lost.
    drop(world.enroll(dir).await);
    assert!(matches!(refusal(dir), RestoreRefused::StillEnrolled(_)));
    fs::remove_file(&state).expect("remove");
    assert!(matches!(refusal(dir), RestoreRefused::NoRelease(_)));
}

/// Change the state or the release of a device whose release is not reported yet, so that nothing may be restored.
fn assert_refused_beside_a_state(dir: &Path, good: &ReleaseProof) {
    let (state, release) = (dir.join("state.json"), dir.join("release.json"));
    let refusal = || CheckedEnd::read(dir, dir).expect_err("it was accepted");
    let [saved, kept] = [&state, &release].map(|path| fs::read(path).expect("read"));

    for (field, value) in [
        ("released", json!(false)),
        ("release_not_counted", json!(true)),
        ("release_holders", Value::Null),
        ("format", json!(1_000)),
    ] {
        let mut other: Value = serde_json::from_slice(&saved).expect("json");
        other[field] = value;
        fs::write(&state, other.to_string()).expect("write");
        assert!(
            matches!(refusal(), RestoreRefused::StillEnrolled(_)),
            "{field}"
        );
    }
    fs::write(&state, "{").expect("write");
    assert!(matches!(refusal(), RestoreRefused::StillEnrolled(_)));
    fs::write(&state, &saved).expect("write");

    // A good release of another device, and one that other keys signed for this device.
    let (a, b) = (ModeratorKeypair::generate(), ModeratorKeypair::generate());
    let terms = cosigned::release(&good.device_id, (T0, T0 + 600));
    let by_others = ReleaseProof {
        device_id: good.device_id.clone(),
        holders: cosigned::holders(&[&a, &b], 2),
        release: cosigned::sign_all(&terms, &[&a, &b]),
        accepted_at: T0 + 1,
    };
    for other in [proof(), by_others] {
        other.verify().expect("good in itself");
        fs::write(&release, serde_json::to_vec(&other).expect("json")).expect("write");
        assert!(matches!(refusal(), RestoreRefused::MixedUp));
    }
    let mut expired = good.clone();
    expired.accepted_at += 30 * 86_400;
    fs::write(&release, serde_json::to_vec(&expired).expect("json")).expect("write");
    assert!(matches!(refusal(), RestoreRefused::Invalid(_)));
    fs::write(&release, "{}").expect("write");
    assert!(matches!(refusal(), RestoreRefused::State(_)));
    fs::remove_file(&release).expect("remove");
    assert!(matches!(refusal(), RestoreRefused::StillEnrolled(_)));

    fs::write(&release, kept).expect("write");
    CheckedEnd::read(dir, dir).expect("everything as it was");
}

#[test]
fn root_checks_the_release_again() {
    let good = proof();
    check(&good).expect("a good release");

    let stranger = ModeratorKeypair::generate();
    let with = |edit: &dyn Fn(&mut ReleaseProof)| {
        let mut proof = good.clone();
        edit(&mut proof);
        proof
    };
    let release = cosigned::release("dev_1", (T0, T0 + 600));
    for (what, bad) in [
        (
            "another device",
            with(&|p| p.device_id = "dev_2".to_owned()),
        ),
        (
            "one signature",
            with(&|p| drop(p.release.signatures.pop().expect("signature"))),
        ),
        ("changed terms", with(&|p| p.release.payload_jcs.push(' '))),
        ("expired", with(&|p| p.accepted_at = T0 + 601)),
        ("too early", with(&|p| p.accepted_at = T0 - 1)),
        (
            "a stranger",
            with(&|p| p.release = cosigned::sign_all(&release, &[&stranger])),
        ),
    ] {
        let refusal = check(&bad).expect_err(what);
        assert!(matches!(refusal, RestoreRefused::Invalid(_)), "{what}");
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("release.json");
    fs::write(&file, "{}").expect("write");
    let refusal = CheckedEnd::read(dir.path(), dir.path()).expect_err("not a release");
    assert!(matches!(refusal, RestoreRefused::State(_)));
    // Not even a good one is read through a link.
    let real = dir.path().join("elsewhere");
    fs::write(&real, serde_json::to_vec(&good).expect("json")).expect("write");
    fs::remove_file(&file).expect("remove");
    symlink(&real, &file).expect("link");
    let refusal = CheckedEnd::read(dir.path(), dir.path()).expect_err("a link");
    assert!(matches!(refusal, RestoreRefused::State(_)));
}

#[test]
fn everything_from_the_guide_is_taken_back_and_recorded_for_root_only() {
    let computer = Computer::protected();
    computer.write("/etc/vigil/daemon.env", "VIGIL_SERVER_URL=\n");
    let release = released();
    let system = computer.system();
    assert!(!system.is_recorded(&release));
    let report = system.run(&release, T0 + 60);
    assert!(report.is_complete(), "{report:#?}");

    assert_eq!(computer.firewall.active_ruleset(), None);
    assert_eq!(computer.read(RESOLV_CONF), "nameserver 192.0.2.1\n");
    assert!(!computer.at(RESOLV_CONF_BEFORE).exists());
    let policies = CHROMIUM_BROWSERS.iter().map(|b| b.path);
    let policies = policies.chain(FIREFOX_BROWSERS.iter().map(|b| b.path));
    let flatpak = FLATPAK_BROWSERS.iter().flat_map(|b| b.paths);
    let policies = policies.chain(flatpak.map(|(_, path)| path));
    for path in policies
        .chain(EXTENSION_FILES)
        .chain([POLKIT_RULE, ENABLED_LINK])
    {
        assert_eq!(outcome(&report, path), Some(Outcome::Restored), "{path}");
        assert!(fs::symlink_metadata(computer.at(path)).is_err(), "{path}");
    }
    let settings = outcome(&report, "/etc/vigil/daemon.env");
    assert_eq!(settings, Some(Outcome::Remains));

    system.record(&report).expect("record");
    assert!(system.is_recorded(&release));
    assert!(!system.is_recorded(&released()), "that is another release");
    let again = system.run(&release, T0 + 120);
    assert!(again.is_complete());
    assert!(again.steps.iter().all(|s| s.outcome != Outcome::Restored));
    system.record(&again).expect("record");
    let log = computer.read(RELEASE_LOG);
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).expect("json"))
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["device_id"], "dev_1");
    assert_eq!(entries[0]["released_at"], T0 + 1);
    assert_eq!(entries[0]["restored_at"], T0 + 60);
    assert_eq!(entries[0]["steps"][0]["outcome"], "restored");
    let mode = fs::metadata(computer.at(RELEASE_LOG)).expect("log");
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_service_that_cannot_be_disabled_is_reported() {
    let computer = Computer::new();
    // In the way, so that nothing can be removed there.
    fs::create_dir_all(computer.at(ENABLED_LINK)).expect("directory");
    let report = computer.restore();
    assert_eq!(outcome(&report, ENABLED_LINK), Some(Outcome::NotRestored));
    assert!(!report.is_complete());
    // Not enabled, so there is nothing to say.
    assert_eq!(outcome(&Computer::new().restore(), ENABLED_LINK), None);
}

#[test]
fn a_resolver_that_was_a_link_is_a_link_again() {
    let computer = Computer::protected();
    let target = "../run/systemd/resolve/stub-resolv.conf";
    fs::remove_file(computer.at(RESOLV_CONF_BEFORE)).expect("remove");
    symlink(target, computer.at(RESOLV_CONF_BEFORE)).expect("link");
    assert!(computer.restore().is_complete());
    let link = fs::read_link(computer.at(RESOLV_CONF)).expect("a link");
    assert_eq!(link, Path::new(target));
}

#[test]
fn a_resolver_that_cannot_be_restored_is_reported_and_left_alone() {
    let edited = "nameserver 127.0.0.1\nnameserver 192.0.2.9\n";
    for (current, before, expected) in [
        (VIGIL_RESOLVER, None, Outcome::NotRestored),
        // The commands of the guide were run twice.
        (VIGIL_RESOLVER, Some(VIGIL_RESOLVER), Outcome::NotRestored),
        (edited, Some("nameserver 192.0.2.1\n"), Outcome::NotRestored),
        ("nameserver 192.0.2.9\n", None, Outcome::NothingToDo),
    ] {
        let computer = Computer::new();
        computer.write(RESOLV_CONF, current);
        if let Some(before) = before {
            computer.write(RESOLV_CONF_BEFORE, before);
        }
        let report = computer.restore();
        assert_eq!(outcome(&report, RESOLV_CONF), Some(expected), "{current}");
        assert_eq!(report.is_complete(), expected != Outcome::NotRestored);
        assert_eq!(computer.read(RESOLV_CONF), current);
    }
}

const RESOLVED: &str = "/etc/systemd/resolved.conf";
const CONNECTIONS: &str = "/etc/NetworkManager/system-connections";
const UUID: &str = "6d0c8a0e-1111-4222-8333-444455556666";

fn step<'a>(report: &'a RestoreReport, what: &str) -> &'a Step {
    let step = report.steps.iter().find(|step| step.what == what);
    step.expect("a step")
}

impl Computer {
    fn connect(&self, dir: &str, file: &str, uuid: &str, ipv4: &str) {
        let text = format!(
            "[connection]\nid=Home of Sam\nuuid={uuid}\n[wifi]\nssid=Home of Sam\n[wifi-security]\npsk=a password\n\
             [ipv4]\naddress1=192.0.2.7/24\n{ipv4}\n[ipv6]\nmethod=auto\n"
        );
        self.write(&format!("{dir}/{file}"), &text);
    }

    /// Run the command of `step` that edits a file, below the root of this computer and without what comes after.
    fn follow(&self, step: &Step) {
        let command = step.detail.find("sed -i").expect("command");
        let (edit, _) = step.detail[command..]
            .split_once(" && ")
            .expect("two commands");
        let root = self.root.path().display();
        // As the text says for a file whose name is private.
        let file = step.only_for_root.as_deref().unwrap_or_default();
        let edit = edit.replace("'FILE'", &format!("'{file}'"));
        let edit = edit.replace(" '/etc/", &format!(" '{root}/etc/"));
        assert!(edit.starts_with("sed ") && edit.contains(&root.to_string()));
        let status = Command::new("sh").args(["-c", &edit]).status();
        assert!(status.expect("sh").success());
    }
}

#[test]
fn settings_of_systemd_resolved_that_name_vigil_are_reported_with_a_command_that_works() {
    let computer = Computer::new();
    let main =
        "[Resolve]\n#DNS=127.0.0.1\nDNS=192.0.2.1 127.0.0.10\nDomains=~.\n[Other]\nDNS=127.0.0.1\n";
    computer.write(RESOLVED, main);
    let alone = "/etc/systemd/resolved.conf.d/it's vigil.conf";
    let others = "/etc/systemd/resolved.conf.d/more.conf";
    computer.write(alone, "[Resolve]\nCache=no\nDNS = 127.0.0.1\n");
    let text = "[Resolve]\nDNS=192.0.2.2 127.0.0.1:53%lo#a.example 192.0.2.3\nFallbackDNS=127.0.0.1 192.0.2.4\n";
    computer.write(others, text);
    let report = computer.restore();
    assert!(!report.is_complete());
    assert_eq!(outcome(&report, RESOLVED), None);
    for path in [alone, others] {
        assert_eq!(outcome(&report, path), Some(Outcome::NotRestored));
        let detail = &step(&report, path).detail;
        assert!(detail.ends_with(" && systemctl restart systemd-resolved"));
        assert!(!detail.contains("192.0.2."), "another address");
    }
    assert_eq!(computer.read(others), text, "nothing was changed");

    for path in [alone, others] {
        computer.follow(step(&report, path));
    }
    assert_eq!(
        computer.read(alone),
        "[Resolve]\nCache=no\n#DNS = 127.0.0.1\n"
    );
    assert_eq!(
        computer.read(others),
        "[Resolve]\nDNS=192.0.2.2 192.0.2.3\nFallbackDNS=192.0.2.4\n"
    );
    assert_eq!(computer.read(RESOLVED), main);
    assert!(computer.restore().is_complete());
}

#[test]
fn only_the_settings_of_systemd_resolved_that_count_are_reported() {
    let computer = Computer::new();
    let ours = "[Resolve]\nDNS=127.0.0.1\n";
    // A later file takes the servers back.
    computer.write(RESOLVED, ours);
    computer.write("/etc/systemd/resolved.conf.d/10.conf", "[Resolve]\nDNS=\n");
    // A file of the same name in /etc takes the place of this one, and a link to nowhere switches the other off.
    computer.write("/usr/lib/systemd/resolved.conf.d/20.conf", ours);
    computer.write("/etc/systemd/resolved.conf.d/20.conf", "[Resolve]\n");
    computer.write("/usr/lib/systemd/resolved.conf.d/30.conf", ours);
    let off = computer.at("/etc/systemd/resolved.conf.d/30.conf");
    symlink("/dev/null", off).expect("link");
    computer.write("/etc/systemd/resolved.conf.d/readme", ours);
    assert!(computer.restore().is_complete());

    let counts = "/run/systemd/resolved.conf.d/40.conf";
    computer.write(counts, ours);
    let report = computer.restore();
    assert_eq!(outcome(&report, counts), Some(Outcome::NotRestored));
    assert_eq!(outcome(&report, RESOLVED), None);
}

#[test]
fn connections_of_networkmanager_that_name_vigil_are_reported_without_their_names() {
    let other = "0b0c8a0e-1111-4222-8333-444455556667";
    let third = "1c0c8a0e-1111-4222-8333-444455556668";
    let computer = Computer::new();
    let secret = "Home of Sam.nmconnection";
    let automatic = "method=auto\nignore-auto-dns=true\ndns=127.0.0.1;";
    computer.connect(CONNECTIONS, secret, UUID, automatic);
    computer.connect(
        CONNECTIONS,
        "office",
        other,
        "method=manual\ndns=192.0.2.53;127.0.0.1#a;dns+udp://127.0.0.1:53;",
    );
    computer.connect(
        "/run/NetworkManager/system-connections",
        "vpn.nmconnection",
        third,
        "method=manual\ndns=127.0.0.1;",
    );
    let unset = "2d0c8a0e-1111-4222-8333-444455556669";
    computer.connect(CONNECTIONS, "cafe.nmconnection", unset, "dns=192.0.2.53;");
    computer.connect(CONNECTIONS, "old.bak", unset, "dns=127.0.0.1;");
    let before = computer.read(&format!("{CONNECTIONS}/{secret}"));
    let report = computer.restore();
    assert!(!report.is_complete());
    assert_eq!(
        report
            .steps
            .iter()
            .filter(|s| s.what.contains("Network"))
            .count(),
        3
    );

    for (uuid, command) in [
        (UUID, " -ipv4.dns 127.0.0.1 ipv4.ignore-auto-dns no; "),
        (other, " -ipv4.dns 2 -ipv4.dns 1; "),
        (third, " ipv4.dns ADDRESS, with the address"),
    ] {
        let what = format!("NetworkManager connection {uuid}");
        assert_eq!(outcome(&report, &what), Some(Outcome::NotRestored));
        let step = step(&report, &what);
        let expected = format!("nmcli connection modify uuid {uuid}{command}");
        assert!(step.detail.contains(&expected), "{}", step.detail);
        assert_eq!(step.only_for_root.as_deref(), Some("Home of Sam"));
    }
    assert_eq!(computer.read(&format!("{CONNECTIONS}/{secret}")), before);

    computer.system().record(&report).expect("record");
    let log = computer.read(RELEASE_LOG);
    assert!(log.contains(UUID));
    for private in ["Sam", "password", "192.0.2.", "office", "cafe"] {
        assert!(!log.contains(private), "the log has something private");
    }
}

#[test]
fn a_connection_counts_as_networkmanager_reads_it() {
    let computer = Computer::new();
    let lib = "/usr/lib/NetworkManager/system-connections";
    // Changed since, so the packaged file does not count.
    computer.connect(lib, "a.nmconnection", UUID, "method=auto\ndns=127.0.0.1;");
    computer.connect(CONNECTIONS, "b.nmconnection", UUID, "method=auto");
    assert!(computer.restore().is_complete());

    // Without a UUID the file is found through its name, which root sees with control characters taken out.
    computer.write(
        &format!("{CONNECTIONS}/c\u{1b}[2J.nmconnection"),
        "[ipv4]\nmethod=auto\ndns=127.0.0.1\n",
    );
    let report = computer.restore();
    let what = format!("a NetworkManager connection without a UUID in its file in {CONNECTIONS}");
    let step = step(&report, &what);
    assert!(
        step.detail
            .contains("nmcli --fields UUID,FILENAME connection show")
    );
    assert_eq!(step.only_for_root.as_deref(), Some("c?[2J.nmconnection"));
}

#[test]
fn global_servers_of_networkmanager_are_reported_with_a_command_that_works() {
    let computer = Computer::new();
    let main = "/etc/NetworkManager/NetworkManager.conf";
    let drop_in = "/etc/NetworkManager/conf.d/dns.conf";
    computer.write(main, "[main]\ndns=default\n");
    computer.write(
        drop_in,
        "[global-dns-domain-*]\nservers=192.0.2.1,127.0.0.1\n[global-dns-domain-a.example]\nservers=127.0.0.1\n",
    );
    let report = computer.restore();
    assert_eq!(outcome(&report, main), None);
    assert_eq!(outcome(&report, drop_in), Some(Outcome::NotRestored));
    assert!(
        step(&report, drop_in)
            .detail
            .ends_with(" && nmcli general reload")
    );
    computer.follow(step(&report, drop_in));
    assert_eq!(
        computer.read(drop_in),
        "[global-dns-domain-*]\nservers=192.0.2.1,\n[global-dns-domain-a.example]\n#servers=127.0.0.1\n"
    );
    assert!(computer.restore().is_complete());
}

#[test]
fn what_cannot_be_read_is_said_to_be_unchecked() {
    let computer = Computer::new();
    // Neither is a file, and root could read one without permissions.
    let connection = format!("{CONNECTIONS}/Home of Sam.nmconnection");
    fs::create_dir_all(computer.at(&connection)).expect("directory");
    computer.connect(CONNECTIONS, "b.nmconnection", UUID, "dns=127.0.0.1;");
    fs::create_dir_all(computer.at(RESOLVED)).expect("directory");
    computer.write("/etc/systemd/resolved.conf.d", "in place of a directory");
    computer.write("/etc/NetworkManager/conf.d", "in place of a directory");
    let report = computer.restore();
    assert!(!report.is_complete() && !report.changed_nothing());
    let unread = format!("1 of the connections in {CONNECTIONS}");
    for what in [
        unread.as_str(),
        RESOLVED,
        "/etc/systemd/resolved.conf.d",
        "/etc/NetworkManager/conf.d",
    ] {
        assert_eq!(outcome(&report, what), Some(Outcome::NotChecked), "{what}");
        assert!(
            step(&report, what)
                .detail
                .starts_with("could not be checked")
        );
    }
    let name = step(&report, &unread).only_for_root.as_deref();
    assert_eq!(name, Some("Home of Sam.nmconnection"));
    // The one beside it is found all the same.
    let found = outcome(&report, &format!("NetworkManager connection {UUID}"));
    assert_eq!(found, Some(Outcome::NotRestored));
    computer.system().record(&report).expect("record");
    let log = computer.read(RELEASE_LOG);
    assert!(log.contains("not_checked") && !log.contains("Sam"));
}

const NETWORK: &str = "/etc/systemd/network/10-wired.network";
const INTERFACES: &str = "/etc/network/interfaces";
const IFCFG: &str = "/etc/sysconfig/network-scripts";

#[test]
fn networks_of_systemd_networkd_are_reported_with_a_command_that_works() {
    let computer = Computer::new();
    computer.write(
        NETWORK,
        "[Match]\nName=eth0\n[Network]\nDHCP=yes\nDNS=127.0.0.1\nDNS=192.0.2.1 127.0.0.1\n",
    );
    let drop_in = "/etc/systemd/network/20-other.network.d/dns.conf";
    computer.write("/usr/lib/systemd/network/20-other.network", "[Network]\n");
    computer.write(drop_in, "[Network]\nDNS=127.0.0.1\n");
    let wifi = "/etc/systemd/network/Home of Sam.network";
    computer.write(
        wifi,
        "[Match]\nSSID=Home of Sam\n[Network]\nDNS=127.0.0.1\n",
    );
    let netplan = "/run/systemd/network/10-netplan-eth1.network";
    computer.write(netplan, "[Network]\nDNS=127.0.0.1\n");
    let before = computer.read(NETWORK);
    let report = computer.restore();
    assert!(!report.is_complete());
    let private = "a file in /etc/systemd/network";
    for what in [NETWORK, drop_in, private] {
        assert_eq!(outcome(&report, what), Some(Outcome::NotRestored), "{what}");
        assert!(step(&report, what).detail.contains(" && networkctl reload"));
    }
    assert_eq!(step(&report, private).only_for_root.as_deref(), Some(wifi));
    assert_eq!(outcome(&report, netplan), Some(Outcome::NotRestored));
    let detail = &step(&report, netplan).detail;
    assert!(detail.contains("netplan apply") && !detail.contains("sed "));
    assert_eq!(computer.read(NETWORK), before, "nothing was changed");
    computer.system().record(&report).expect("record");
    let log = computer.read(RELEASE_LOG);
    assert!(!log.contains("Sam") && !log.contains("192.0.2."));

    for what in [NETWORK, drop_in, private] {
        computer.follow(step(&report, what));
    }
    assert_eq!(
        computer.read(NETWORK),
        "[Match]\nName=eth0\n[Network]\nDHCP=yes\n#DNS=127.0.0.1\nDNS=192.0.2.1 \n"
    );
    fs::remove_file(computer.at(netplan)).expect("remove");
    assert!(computer.restore().is_complete());
}

#[test]
fn only_the_networks_of_systemd_networkd_that_count_are_reported() {
    let computer = Computer::new();
    let ours = "[Network]\nDNS=127.0.0.1\n";
    // A drop-in takes the servers back.
    computer.write(NETWORK, ours);
    computer.write(&format!("{NETWORK}.d/no.conf"), "[Network]\nDNS=\n");
    // A file of the same name in /etc takes the place of this one.
    computer.write("/usr/lib/systemd/network/20.network", ours);
    computer.write("/etc/systemd/network/20.network", "[Network]\n");
    computer.write("/usr/lib/systemd/network/30.network", ours);
    let off = computer.at("/etc/systemd/network/30.network");
    symlink("/dev/null", off).expect("link");
    computer.write("/etc/systemd/network/readme", ours);
    // Without the network of its name, a drop-in is not read.
    computer.write("/etc/systemd/network/40.network.d/a.conf", ours);
    computer.write(
        "/etc/systemd/network/50.network",
        "[Address]\nDNS=127.0.0.1\n",
    );
    assert!(computer.restore().is_complete());
}

#[test]
fn interfaces_of_ifupdown_are_reported_with_a_command_that_works() {
    let computer = Computer::new();
    let text = "source interfaces.d/*\nsource-directory /etc/network/more\nauto eth0\niface eth0 inet static\n  \
                address 192.0.2.7/24\n  # dns-nameservers 127.0.0.1\n  dns-nameservers 192.0.2.1 127.0.0.1\n";
    computer.write(INTERFACES, text);
    let wired = "/etc/network/interfaces.d/wired";
    computer.write(wired, "iface eth1 inet dhcp\n\tdns-nameservers 127.0.0.1\n");
    let wifi = "/etc/network/more/home_of_sam";
    computer.write(
        wifi,
        "iface wlan0 inet dhcp\n wpa-ssid Home of Sam\n wpa-psk a password\n dns-nameserver 127.0.0.1\n",
    );
    // Neither is included.
    computer.write("/etc/network/more/old.bak", " dns-nameservers 127.0.0.1\n");
    computer.write("/etc/network/unused", " dns-nameservers 127.0.0.1\n");
    let report = computer.restore();
    let private = "a file in /etc/network/more";
    for what in [INTERFACES, wired, private] {
        assert_eq!(outcome(&report, what), Some(Outcome::NotRestored), "{what}");
        let detail = &step(&report, what).detail;
        assert!(detail.contains(" && ifdown IFACE && ifup IFACE, with "));
    }
    assert_eq!(step(&report, private).only_for_root.as_deref(), Some(wifi));
    assert_eq!(computer.read(INTERFACES), text, "nothing was changed");
    computer.system().record(&report).expect("record");
    let log = computer.read(RELEASE_LOG).to_lowercase();
    for private in ["of sam", "of_sam", "password", "192.0.2."] {
        assert!(!log.contains(private), "the log has something private");
    }

    for what in [INTERFACES, wired, private] {
        computer.follow(step(&report, what));
    }
    let edited = computer.read(INTERFACES);
    assert!(edited.ends_with("  dns-nameservers 192.0.2.1 \n"));
    let edited = computer.read(wired);
    assert_eq!(
        edited,
        "iface eth1 inet dhcp\n#\tdns-nameservers 127.0.0.1\n"
    );
    assert!(computer.restore().is_complete());
}

#[test]
fn what_interfaces_include_in_a_way_that_is_not_understood_is_unchecked() {
    for line in [
        "source $HOME/interfaces",
        "source /etc/*/interfaces.d/a",
        "source-directory ~/network",
        "iface a inet dhcp\n dns-nameservers \\\n 127.0.0.1",
    ] {
        let computer = Computer::new();
        computer.write(INTERFACES, &format!("{line}\n"));
        let report = computer.restore();
        let what = "what a file in /etc/network includes";
        assert_eq!(outcome(&report, what), Some(Outcome::NotChecked), "{line}");
        assert!(!report.is_complete());
    }
    // A file that includes itself ends, and one that is not there names nothing.
    let computer = Computer::new();
    computer.write(
        INTERFACES,
        "source /etc/network/interfaces\nsource /etc/network/none\n",
    );
    assert!(computer.restore().is_complete());
}

#[test]
fn ifcfg_files_are_reported_as_connections_without_their_names() {
    let computer = Computer::new();
    let automatic = format!(
        "NAME=\"Home of Sam\"\nESSID='Home of Sam'\nUUID={UUID}\nBOOTPROTO=\"dhcp\"\nPEERDNS=no\nDNS1=\"127.0.0.1\"\n"
    );
    computer.write(&format!("{IFCFG}/ifcfg-Home_of_Sam"), &automatic);
    computer.write(&format!("{IFCFG}/ifcfg-old.rpmsave"), &automatic);
    computer.write(&format!("{IFCFG}/keys-Home_of_Sam"), "DNS1=127.0.0.1\n");
    let fixed = "0b0c8a0e-1111-4222-8333-444455556667";
    computer.write(
        &format!("{IFCFG}/ifcfg-eth0"),
        &format!("UUID={fixed}\nBOOTPROTO=none\nIPADDR=192.0.2.7\nDNS1=127.0.0.1 # Vigil\n"),
    );
    let several = "1c0c8a0e-1111-4222-8333-444455556668";
    computer.write(
        &format!("{IFCFG}/ifcfg-eth1"),
        &format!("UUID={several}\nBOOTPROTO=none\nDNS2=127.0.0.1\nDNS1=192.0.2.1\n"),
    );
    computer.write(&format!("{IFCFG}/ifcfg-eth2"), "DNS1=192.0.2.1\nDNS2=\n");
    let report = computer.restore();
    for (uuid, command) in [
        (UUID, " -ipv4.dns 127.0.0.1 ipv4.ignore-auto-dns no; "),
        (fixed, " ipv4.dns ADDRESS, with the address"),
        (several, " -ipv4.dns 127.0.0.1; "),
    ] {
        let what = format!("NetworkManager connection {uuid}");
        assert_eq!(outcome(&report, &what), Some(Outcome::NotRestored));
        let detail = &step(&report, &what).detail;
        let expected = format!("nmcli connection modify uuid {uuid}{command}");
        assert!(detail.contains(&expected), "{detail}");
        assert!(detail.contains("run ifdown and ifup"));
    }
    let named = step(&report, &format!("NetworkManager connection {UUID}"));
    assert_eq!(named.only_for_root.as_deref(), Some("Home of Sam"));
    let count = report.steps.iter().filter(|s| s.what.contains("Network"));
    assert_eq!(count.count(), 3);
    computer.system().record(&report).expect("record");
    let log = computer.read(RELEASE_LOG);
    assert!(!log.contains("Sam") && !log.contains("192.0.2."));
}

#[test]
fn network_files_that_cannot_be_read_are_said_to_be_unchecked() {
    let computer = Computer::new();
    // Root could read a file without permissions.
    let network = "/etc/systemd/network/Sam.network";
    let interface = "/etc/network/interfaces.d/sam";
    let connection = format!("{IFCFG}/ifcfg-Sam");
    for path in [network, interface, &connection] {
        fs::create_dir_all(computer.at(path)).expect("directory");
    }
    computer.write("/run/systemd/network", "in place of a directory");
    computer.write(INTERFACES, "source /etc/network/interfaces.d/*\n");
    let report = computer.restore();
    for (what, name) in [
        ("a file in /etc/systemd/network", Some(network)),
        ("a file in /etc/network/interfaces.d", Some(interface)),
        (
            "1 of the connections in /etc/sysconfig/network-scripts",
            Some("ifcfg-Sam"),
        ),
        ("/run/systemd/network", None),
    ] {
        assert_eq!(outcome(&report, what), Some(Outcome::NotChecked), "{what}");
        assert_eq!(step(&report, what).only_for_root.as_deref(), name);
    }
    assert!(!report.is_complete());
    computer.system().record(&report).expect("record");
    assert!(!computer.read(RELEASE_LOG).to_lowercase().contains("sam"));

    let computer = Computer::new();
    fs::create_dir_all(computer.at(INTERFACES)).expect("directory");
    let report = computer.restore();
    assert_eq!(outcome(&report, INTERFACES), Some(Outcome::NotChecked));
}

#[test]
fn a_link_to_a_file_that_still_names_vigil_is_back_but_not_fine() {
    let computer = Computer::new();
    let generated = "/run/resolvconf/resolv.conf";
    computer.write(
        generated,
        "# Generated by resolvconf\nnameserver 127.0.0.1\n",
    );
    computer.write(RESOLV_CONF, VIGIL_RESOLVER);
    let before = computer.at(RESOLV_CONF_BEFORE);
    fs::create_dir_all(before.parent().expect("parent")).expect("directory");
    symlink("../run/resolvconf/resolv.conf", before).expect("link");
    // The second time there is nothing left to put back.
    for _ in 0..2 {
        let report = computer.restore();
        assert_eq!(outcome(&report, RESOLV_CONF), Some(Outcome::NotRestored));
        let detail = &step(&report, RESOLV_CONF).detail;
        assert!(detail.contains("the link from before"));
        assert!(computer.at(RESOLV_CONF).is_symlink());
    }
    computer.write(generated, "nameserver 192.0.2.1\n");
    assert!(computer.restore().is_complete());
}

#[test]
fn the_dns_settings_of_an_enrolled_device_are_not_even_looked_at() {
    let computer = Computer::protected();
    computer.enroll("dev_1", &Keys::new().server_key());
    computer.connect(CONNECTIONS, "a.nmconnection", UUID, "dns=127.0.0.1;");
    computer.write(RESOLVED, "[Resolve]\nDNS=127.0.0.1\n");
    computer.write(NETWORK, "[Network]\nDNS=127.0.0.1\n");
    // There is nothing to run without an end.
    assert!(matches!(
        computer.refusal(),
        RestoreRefused::StillEnrolled(_)
    ));
}

#[test]
fn a_policy_with_a_search_engine_goes_and_an_edited_one_stays_and_is_reported() {
    let computer = Computer::new();
    let [chromium, chrome, brave, ..] = &CHROMIUM_BROWSERS;
    let with_engine = chromium.policy(Some(SearchEngine::DuckDuckGo));
    computer.write(chromium.path, &with_engine.expect("policy"));
    computer.write(chrome.path, r#"{ "DnsOverHttpsMode": "off" }"#);
    computer.write(brave.path, "not JSON");
    let report = computer.restore();
    let of = |path| outcome(&report, path);
    assert_eq!(of(chromium.path), Some(Outcome::Restored));
    assert!(!computer.at(chromium.path).exists());
    for path in [chrome.path, brave.path] {
        assert_eq!(of(path), Some(Outcome::NotRestored));
        assert!(computer.at(path).exists());
    }

    for earlier in EARLIER_POLKIT_RULES {
        computer.write(POLKIT_RULE, earlier);
        let report = computer.restore();
        assert_eq!(outcome(&report, POLKIT_RULE), Some(Outcome::Restored));
        assert!(!computer.at(POLKIT_RULE).exists());
    }

    computer.write(POLKIT_RULE, "// something else");
    let report = computer.restore();
    assert_eq!(outcome(&report, POLKIT_RULE), Some(Outcome::NotRestored));
    assert!(computer.at(POLKIT_RULE).exists());
}

#[test]
fn a_firefox_policy_from_before_comes_back_and_one_of_somebody_else_stays() {
    let before = format!("{FIREFOX}.before-vigil");
    let theirs = r#"{"policies":{"DisablePocket":true}}"#;
    let computer = Computer::new();
    computer.write(FIREFOX, &firefox_policy(None).expect("policy"));
    computer.write(&before, theirs);
    let report = computer.restore();
    assert_eq!(outcome(&report, FIREFOX), Some(Outcome::Restored));
    assert_eq!(computer.read(FIREFOX), theirs);
    assert!(!computer.at(&before).exists());

    // Not Vigil's, so there is nothing to say.
    assert_eq!(outcome(&computer.restore(), FIREFOX), None);
    assert_eq!(computer.read(FIREFOX), theirs);

    let mut merged: Value = serde_json::from_str(FIREFOX_POLICY_TEMPLATE).expect("json");
    merged["policies"]["DisablePocket"] = json!(true);
    computer.write(FIREFOX, &merged.to_string());
    let report = computer.restore();
    assert_eq!(outcome(&report, FIREFOX), Some(Outcome::NotRestored));
    assert_eq!(computer.read(FIREFOX), merged.to_string());

    // An earlier version installed it.
    for engine in [None, Some(SearchEngine::DuckDuckGo)] {
        for earlier in earlier_firefox_policies(engine) {
            let earlier = earlier.expect("policy");
            computer.write(FIREFOX, &earlier);
            assert!(computer.restore().is_complete());
            assert!(!computer.at(FIREFOX).exists());

            let mut edited: Value = serde_json::from_str(&earlier).expect("json");
            edited["policies"]["DisablePocket"] = json!(true);
            computer.write(FIREFOX, &edited.to_string());
            let report = computer.restore();
            assert_eq!(outcome(&report, FIREFOX), Some(Outcome::NotRestored));
            assert_eq!(computer.read(FIREFOX), edited.to_string());
        }
    }

    // The commands of the guide were run twice, so the copy is Vigil's as well.
    computer.write(FIREFOX, FIREFOX_POLICY_TEMPLATE);
    computer.write(&before, FIREFOX_POLICY_TEMPLATE);
    assert!(computer.restore().is_complete());
    assert!(!computer.at(FIREFOX).exists() && !computer.at(&before).exists());
}

/// The keys of a device and its server.
struct Keys {
    device: DeviceKeypair,
    server: ServerKeypair,
}

impl Keys {
    fn new() -> Self {
        Self {
            device: DeviceKeypair::generate(),
            server: ServerKeypair::generate(),
        }
    }

    /// The proof of an exit that `device_id` finished, as the daemon keeps it.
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
                exit_id: format!("exit_{}", "0a".repeat(16)),
                device_id: device_id.to_owned(),
                step,
                wait_secs: exit_wait_secs(None),
                device_unix_ts: at,
                previous_sha256: previous.map(|notice| notice.sha256().expect("digest")),
            };
            let signed = sign_exit_notice(&notice, &self.device).expect("sign");
            proof.notices.push(signed);
            if way == ExitWay::AfterTheWait {
                proof.receipts.push(self.receipt(&notice, at));
            }
            previous = Some(notice);
        }
        proof
    }

    fn receipt(&self, notice: &ExitNotice, received_at: u64) -> SignedExitMessage {
        let receipt = ExitReceipt {
            exit_id: notice.exit_id.clone(),
            device_id: notice.device_id.clone(),
            step: notice.step,
            notice_sha256: notice.sha256().expect("digest"),
            received_at,
            allies_told: 1,
        };
        sign_exit_receipt(&receipt, &self.server).expect("sign")
    }

    fn server_key(&self) -> String {
        self.server.public_key().to_base64url()
    }
}

impl Computer {
    fn state_dir(&self) -> PathBuf {
        self.at("/var/lib/vigil")
    }

    fn store(&self) -> StateStore {
        fs::create_dir_all(self.at("/var/lib")).expect("directory");
        StateStore::open(&self.state_dir()).expect("open")
    }

    /// The state of a device, as far as root reads it.
    fn enroll(&self, device_id: &str, server_key: &str) {
        drop(self.store());
        let state = json!({ "format": 3, "device_id": device_id, "server_pk_b64": server_key });
        fs::write(self.state_dir().join("state.json"), state.to_string()).expect("write");
    }

    fn forget(&self) {
        fs::remove_file(self.state_dir().join("state.json")).expect("remove");
    }

    fn note(&self) -> Result<(), NoteError> {
        enrolled_device::note(self.root.path(), &self.state_dir())
    }

    fn record(&self) -> Option<EnrolledDevice> {
        enrolled_device::read(self.root.path()).expect("record")
    }

    fn end(&self) -> Result<CheckedEnd, RestoreRefused> {
        CheckedEnd::read(&self.state_dir(), self.root.path())
    }

    #[track_caller]
    fn refusal(&self) -> RestoreRefused {
        self.end().expect_err("it was accepted")
    }
}

#[test]
fn an_exit_restores_what_a_release_restores_and_says_what_it_rests_on() {
    let expected: Vec<_> = Computer::protected().restore().steps;
    for (way, recorded, evidence, says) in [
        (
            ExitWay::AfterTheWait,
            true,
            "server_confirmed",
            "The server of this computer signed",
        ),
        (
            ExitWay::AfterTheWait,
            false,
            "server_key_unconfirmed",
            "only the service says that it was the server of this computer",
        ),
        (
            ExitWay::WithoutServer,
            true,
            "device_only",
            "Nothing else confirms that these days had passed",
        ),
        (
            ExitWay::WithoutServer,
            false,
            "device_only",
            "The allies may not have heard of it",
        ),
    ] {
        let computer = Computer::protected();
        let keys = Keys::new();
        if recorded {
            computer.enroll("dev_1", &keys.server_key());
            computer.note().expect("noted");
            let refusal = computer.refusal();
            assert!(matches!(refusal, RestoreRefused::StillEnrolled(_)));
            computer.forget();
        }
        assert!(matches!(computer.refusal(), RestoreRefused::NoRelease(_)));
        let store = computer.store();
        store
            .save_exit_proof(&keys.proof("dev_1", way))
            .expect("save");
        let end = computer.end().expect("a finished exit");
        let explanation = end.explanation().expect("an exit is explained");
        assert!(explanation.contains(says), "{evidence}");

        let system = computer.system();
        assert!(!system.is_recorded(&end));
        let mut report = system.run(&end, T0 + 60);
        assert!(report.is_complete());
        report.steps.retain(|step| step.what != DEVICE_RECORD);
        assert_eq!(report.steps, expected);
        system.record(&report).expect("record");
        assert!(system.is_recorded(&end));

        // The same once more, as after an interruption.
        let again = system.run(&computer.end().expect("still there"), T0 + 120);
        assert!(again.is_complete());
        assert!(again.steps.iter().all(|s| s.outcome != Outcome::Restored));

        let entry: Value = serde_json::from_str(&computer.read(RELEASE_LOG)).expect("json");
        assert_eq!(entry["exit_id"], format!("exit_{}", "0a".repeat(16)));
        assert_eq!(entry["evidence"], evidence);
        assert_eq!(entry["end_has_receipt"], way == ExitWay::AfterTheWait);
        assert!(entry["release_id"].is_null());
    }
    assert!(released().explanation().is_none());
}

#[test]
fn a_restoration_that_was_interrupted_is_finished_by_the_next_one() {
    let computer = Computer::protected();
    let proof = Keys::new().proof("dev_1", ExitWay::AfterTheWait);
    computer.store().save_exit_proof(&proof).expect("save");
    // It got this far.
    computer.firewall.flush_vigil_table().expect("flush");
    let before = computer.at(RESOLV_CONF_BEFORE);
    fs::rename(before, computer.at(RESOLV_CONF)).expect("rename");
    fs::remove_file(computer.at(CHROMIUM_BROWSERS[0].path)).expect("remove");

    let end = computer.end().expect("a finished exit");
    assert!(!computer.system().is_recorded(&end));
    let report = computer.system().run(&end, T0 + 60);
    assert!(report.is_complete());
    assert_eq!(computer.read(RESOLV_CONF), "nameserver 192.0.2.1\n");
    assert_eq!(outcome(&report, POLKIT_RULE), Some(Outcome::Restored));
}

#[test]
fn an_exit_that_does_not_hold_restores_nothing() {
    let computer = Computer::protected();
    let keys = Keys::new();
    let good = keys.proof("dev_1", ExitWay::AfterTheWait);
    let store = computer.store();
    let refused = |proof: &SoloExitProof| {
        store.save_exit_proof(proof).expect("save");
        computer.refusal()
    };

    let mut changed = good.clone();
    changed.notices[2].payload_jcs.push(' ');
    let mut without_receipts = good.clone();
    without_receipts.receipts.clear();
    let mut unfinished = good.clone();
    unfinished.notices.pop();
    unfinished.receipts.pop();
    let mut foreign = good.clone();
    foreign.receipts = Keys::new().proof("dev_1", good.way).receipts;
    for bad in [changed, without_receipts, unfinished, foreign] {
        assert!(matches!(refused(&bad), RestoreRefused::InvalidExit(_)));
    }

    let file = computer.state_dir().join("solo-exit.json");
    let whole = serde_json::to_vec(&good).expect("json");
    for damaged in [&b""[..], b"{}", &whole[..whole.len() / 2]] {
        fs::write(&file, damaged).expect("write");
        assert!(matches!(computer.refusal(), RestoreRefused::State(_)));
    }
    // Not even a good one is read through a link.
    let real = computer.state_dir().join("elsewhere");
    fs::write(&real, &whole).expect("write");
    fs::remove_file(&file).expect("remove");
    symlink(&real, &file).expect("link");
    assert!(matches!(computer.refusal(), RestoreRefused::State(_)));
}

#[test]
fn an_exit_of_another_device_or_server_than_the_recorded_one_is_refused() {
    let computer = Computer::protected();
    let keys = Keys::new();
    computer.enroll("dev_1", &keys.server_key());
    computer.note().expect("noted");
    computer.forget();
    let store = computer.store();
    for way in [ExitWay::AfterTheWait, ExitWay::WithoutServer] {
        let other_device = keys.proof("dev_2", way);
        store.save_exit_proof(&other_device).expect("save");
        assert!(matches!(
            computer.refusal(),
            RestoreRefused::NotThisDevice(SoloExitError::AnotherDevice)
        ));
        let other_server = Keys::new().proof("dev_1", way);
        store.save_exit_proof(&other_server).expect("save");
        assert!(matches!(
            computer.refusal(),
            RestoreRefused::NotThisDevice(SoloExitError::AnotherServer)
        ));
    }

    // A record that is damaged, or that others can write to, is not taken for a missing one.
    let good = keys.proof("dev_1", ExitWay::AfterTheWait);
    store.save_exit_proof(&good).expect("save");
    computer.end().expect("the right one");
    let record = computer.at(DEVICE_RECORD);
    fs::set_permissions(&record, fs::Permissions::from_mode(0o666)).expect("mode");
    assert!(matches!(computer.refusal(), RestoreRefused::State(_)));
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::write(&record, "{").expect("write");
    assert!(matches!(computer.refusal(), RestoreRefused::State(_)));
}

#[test]
fn with_a_release_and_an_exit_both_have_to_hold() {
    let computer = Computer::protected();
    let store = computer.store();
    let keys = Keys::new();
    let good = keys.proof("dev_1", ExitWay::WithoutServer);
    store.save_release_proof(&proof()).expect("save");
    store.save_exit_proof(&good).expect("save");
    let end = computer.end().expect("both are good");
    assert!(end.explanation().is_none(), "the release counts");

    let other = keys.proof("dev_2", ExitWay::WithoutServer);
    store.save_exit_proof(&other).expect("save");
    assert!(matches!(computer.refusal(), RestoreRefused::MixedUp));
    let mut damaged = good.clone();
    damaged.notices.pop();
    store.save_exit_proof(&damaged).expect("save");
    assert!(matches!(computer.refusal(), RestoreRefused::InvalidExit(_)));

    let mut release = proof();
    release.release.signatures.pop().expect("signature");
    store.save_release_proof(&release).expect("save");
    store.save_exit_proof(&good).expect("save");
    assert!(matches!(computer.refusal(), RestoreRefused::Invalid(_)));
}

#[test]
fn the_record_changes_only_after_the_device_in_it_has_ended() {
    let computer = Computer::protected();
    let keys = Keys::new();
    computer.store();
    computer.note().expect("nothing to note");
    assert_eq!(computer.record(), None);

    computer.enroll("dev_1", &keys.server_key());
    computer.note().expect("noted");
    let first = computer.record().expect("a record");
    assert_eq!(first.device_id, "dev_1");
    assert_eq!(first.server_pk_b64, keys.server_key());
    let mode = fs::metadata(computer.at(DEVICE_RECORD)).expect("record");
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    computer.note().expect("the same");

    let next = Keys::new();
    for (device_id, key) in [
        ("dev_2", keys.server_key()),
        ("dev_1", next.server_key()),
        ("dev_2", next.server_key()),
    ] {
        computer.enroll(device_id, &key);
        assert!(matches!(computer.note(), Err(NoteError::AnotherDevice)));
        assert_eq!(computer.record().as_ref(), Some(&first));
    }
    for (device_id, key) in [("no ID", next.server_key()), ("dev_2", "no key".to_owned())] {
        computer.enroll(device_id, &key);
        assert!(matches!(computer.note(), Err(NoteError::Malformed)));
    }

    // The first device leaves, and another one is enrolled.
    computer.forget();
    let exit = keys.proof("dev_1", ExitWay::AfterTheWait);
    computer.store().save_exit_proof(&exit).expect("save");
    let system = computer.system();
    let report = system.run(&computer.end().expect("an exit"), T0 + 60);
    system.record(&report).expect("record");
    computer.enroll("dev_2", &next.server_key());
    computer.note().expect("noted");
    assert_eq!(computer.record().expect("a record").device_id, "dev_2");

    // Even if the new state is lost and the old proof is put back.
    computer.forget();
    assert!(matches!(
        computer.refusal(),
        RestoreRefused::NotThisDevice(SoloExitError::AnotherDevice)
    ));
}
