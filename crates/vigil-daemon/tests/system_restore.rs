//! After a release that the device verified, root puts the settings of the system back. Without one, it touches
//! nothing.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use common::cosigned;
use common::{Link, T0, UPTIME, World};
use serde_json::{Value, json};
use vigil_core::{ModeratorKeypair, TYPE_A, build_query};
use vigil_daemon::extension_setup::EXTENSION_FILES;
use vigil_daemon::state::{ReleaseProof, read_release_proof};
use vigil_daemon::system_restore::{
    CheckedRelease, Outcome, RELEASE_LOG, RESOLV_CONF_BEFORE, RestoreRefused, RestoreReport,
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
    assert!(steps.next().is_none(), "{what} is reported twice");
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

fn check(proof: &ReleaseProof) -> Result<CheckedRelease, RestoreRefused> {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = StateStore::open(dir.path()).expect("open");
    store.save_release_proof(proof).expect("save");
    CheckedRelease::read(dir.path())
}

fn released() -> CheckedRelease {
    check(&proof()).expect("a good release")
}

#[tokio::test]
async fn only_a_reported_release_that_the_device_verified_lets_root_restore_anything() {
    let mut world = World::new().await;
    world.publish_policy(1);
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let refusal = |dir: &Path| CheckedRelease::read(dir).expect_err("no release");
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

    // The daemon keeps the release at once, but root waits until the server knows.
    world.release(&device_id);
    world.set_link(Link::LosesEvents).await;
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 120, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    assert!(read_release_proof(dir).expect("read").is_some());
    assert!(matches!(refusal(dir), RestoreRefused::StillEnrolled(_)));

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
    CheckedRelease::read(dir).expect("released");
    drop(agent);

    // A new device is not covered by the release of the old one, even if its state is lost.
    drop(world.enroll(dir).await);
    assert!(matches!(refusal(dir), RestoreRefused::StillEnrolled(_)));
    fs::remove_file(&state).expect("remove");
    assert!(matches!(refusal(dir), RestoreRefused::NoRelease(_)));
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
    let refusal = CheckedRelease::read(dir.path()).expect_err("not a release");
    assert!(matches!(refusal, RestoreRefused::State(_)));
    // Not even a good one is read through a link.
    let real = dir.path().join("elsewhere");
    fs::write(&real, serde_json::to_vec(&good).expect("json")).expect("write");
    fs::remove_file(&file).expect("remove");
    symlink(&real, &file).expect("link");
    let refusal = CheckedRelease::read(dir.path()).expect_err("a link");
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

#[test]
fn settings_of_systemd_resolved_that_name_vigil_are_reported() {
    let computer = Computer::new();
    computer.write(
        "/etc/systemd/resolved.conf",
        "[Resolve]\n#DNS=127.0.0.1\nDNS=192.0.2.1\n",
    );
    let drop_in = "/etc/systemd/resolved.conf.d/vigil.conf";
    computer.write(drop_in, "[Resolve]\nDNS = 127.0.0.1\n");
    let report = computer.restore();
    assert_eq!(outcome(&report, drop_in), Some(Outcome::NotRestored));
    assert_eq!(outcome(&report, "/etc/systemd/resolved.conf"), None);
    assert!(computer.at(drop_in).exists());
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
