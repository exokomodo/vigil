//! What the browser extension recognised, from its side of the local socket to the server.
#![cfg(target_os = "linux")]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::os::unix::process::parent_id;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Link, T0, UPTIME, USER, World};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vigil_core::{GrantScope, PolicyBundle, StarterProfileKind, build_starter_policy};
use vigil_daemon::browser_findings::{BrowserFinding, browser_findings};
use vigil_daemon::extension_watch::{BrowserLinks, ExtensionLook};
use vigil_daemon::{DaemonAgent, ally_requests, browser_link, site_requests};

const PATIENCE: Duration = Duration::from_secs(10);
/// How many looks a browser may take to say that it reports findings.
const LOOKS: usize = 8;

/// A daemon with its socket, and a browser whose extension is connected to it.
struct Desk {
    agent: DaemonAgent,
    findings: mpsc::Receiver<BrowserFinding>,
    links: BrowserLinks,
    proc: PathBuf,
    socket: JoinHandle<()>,
    extension: UnixStream,
}

impl Desk {
    async fn new(agent: DaemonAgent, dir: &Path) -> Self {
        let proc = dir.join("proc");
        // This process is at the other end of the connection, so the one that started it stands in for the browser.
        for (pid, name) in [(1, "init"), (parent_id(), "firefox")] {
            let dir = proc.join(pid.to_string());
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(dir.join("stat"), format!("{pid} ({name}) S 1 1")).expect("write");
        }
        let path = dir.join(format!("{}.sock", common::random()));
        let listener = browser_link::listen(&path).expect("listen");
        let (sender, findings) = browser_findings();
        let links = BrowserLinks::default();
        let socket = tokio::spawn(browser_link::serve(
            listener,
            agent.browser_state(),
            agent.dns_proxy(),
            links.clone(),
            ally_requests::ally_calls().0,
            site_requests::site_calls().0,
            sender,
        ));
        let extension = UnixStream::connect(&path).await.expect("connect");
        let mut desk = Self {
            agent,
            findings,
            links,
            proc,
            socket,
            extension,
        };
        assert_eq!(desk.read().await["reads_findings"], true);
        desk
    }

    async fn send(&mut self, message: &Value) {
        let json = message.to_string();
        let length = u32::try_from(json.len()).expect("short").to_ne_bytes();
        let message = [&length[..], json.as_bytes()].concat();
        self.extension.write_all(&message).await.expect("write");
    }

    async fn read(&mut self) -> Value {
        let read = async {
            let mut length = [0; 4];
            self.extension
                .read_exact(&mut length)
                .await
                .expect("length");
            let mut json = vec![0; u32::from_ne_bytes(length) as usize];
            self.extension.read_exact(&mut json).await.expect("message");
            serde_json::from_slice(&json).expect("json")
        };
        timeout(PATIENCE, read).await.expect("in time")
    }

    /// Wait until the daemon has read everything that was sent. It answers this question after that.
    async fn is_read(&mut self) {
        self.send(&json!({ "host": "docs.example.test" })).await;
        while self.read().await.get("host").is_none() {}
    }

    /// Send a finding, `passed` seconds after the enrollment, and let the agent have it.
    async fn find(&mut self, finding: Value, passed: u64) {
        self.send(&json!({ "finding": finding })).await;
        let found = timeout(PATIENCE, self.findings.recv()).await;
        let found = found.expect("in time").expect("a finding");
        self.agent.take_finding(found, UPTIME + passed, T0 + passed);
    }

    fn look(&mut self, times: usize) {
        for _ in 0..times {
            let look = ExtensionLook::take(&self.proc, &self.links);
            self.agent.follow_findings(Some(&look));
        }
    }

    async fn beat(&mut self, world: &World, passed: u64) -> bool {
        world.clock.set(T0 + passed);
        let sent = self.agent.send_heartbeat(UPTIME + passed, T0 + passed);
        sent.await.is_ok()
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        self.socket.abort();
    }
}

fn search() -> Value {
    json!({ "category": "adult", "confidence_percent": 100, "surface": "search", "action": "block" })
}

fn publish(world: &World, version: u64, asks_for_findings: bool) {
    let kind = StarterProfileKind::Standard;
    let mut policy = PolicyBundle {
        policy_version: version,
        ..build_starter_policy(kind, "pol", USER, None, T0, 10)
    };
    policy.local_ai.enabled = asks_for_findings;
    world.store_policy(&policy, &world.moderator);
}

fn stored(world: &World) -> Vec<Value> {
    let events = world.events().into_iter();
    let findings = events.filter(|(kind, _)| kind == "LOCAL_AI_FLAGGED");
    findings.map(|(_, metadata)| metadata).collect()
}

/// Whether `time` is `passed` seconds after the enrollment. The time that the daemon trusts is up to two seconds behind.
fn is_time(time: &Value, passed: u64) -> bool {
    time.as_u64()
        .is_some_and(|time| (T0 + passed - 2..=T0 + passed).contains(&time))
}

/// The state of content analysis in the last heartbeat that the server took.
fn state(world: &World, agent: &DaemonAgent) -> Value {
    let flags = world.state.db.last_health_flags(agent.device_id());
    json!(flags.expect("db").expect("a heartbeat"))["local_ai_state"].take()
}

#[tokio::test]
async fn a_finding_is_kept_without_its_site_until_the_server_has_it() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("state");
    publish(&world, 1, true);
    let mut desk = Box::pin(Desk::new(world.enroll(&dir).await, tmp.path())).await;
    assert!(desk.beat(&world, 10).await);

    world.set_link(Link::Down).await;
    let mut leaking = search();
    for field in ["domain", "url", "text"] {
        leaking[field] = "secret.example".into();
    }
    desk.find(leaking, 20).await;
    desk.find(search(), 30).await;
    let mut page = search();
    page["surface"] = "page".into();
    page["age_secs"] = 5.into();
    desk.find(page, 40).await;
    assert!(!desk.beat(&world, 50).await);
    // The computer stops without a warning, and nothing about the site is on its disk.
    drop(desk);
    for file in std::fs::read_dir(&dir).expect("the state") {
        let bytes = std::fs::read(file.expect("file").path()).unwrap_or_default();
        assert!(!bytes.windows(14).any(|part| part == b"secret.example"));
    }

    world.set_link(Link::Up).await;
    let mut agent = world.restart(&dir, T0 + 60).await.expect("restart");
    world.clock.set(T0 + 70);
    agent.send_heartbeat(10, T0 + 70).await.expect("heartbeat");
    let mut findings = stored(&world);
    assert_eq!(findings.len(), 2);
    for (finding, (surface, passed)) in findings.iter_mut().zip([("search", 20), ("page", 35)]) {
        assert!(is_time(&finding["found_at"].take(), passed));
        let expected = json!({
            "category": "adult",
            "confidence_percent": 100,
            "surface": surface,
            "platform": "linux",
            "found_at": null,
            "action": "block",
        });
        assert_eq!(*finding, expected);
    }
}

#[tokio::test]
async fn nothing_is_kept_unless_the_rules_in_force_ask_for_it() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::new(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    desk.find(search(), 5).await;
    for (version, asks, passed) in [(1, false, 100), (2, true, 200), (3, false, 300)] {
        publish(&world, version, asks);
        assert!(desk.beat(&world, passed).await);
        desk.find(search(), passed + 10).await;
        assert!(desk.beat(&world, passed + 20).await);
    }
    let findings = stored(&world);
    assert_eq!(findings.len(), 1);
    assert!(is_time(&findings[0]["found_at"], 210));
}

#[tokio::test]
async fn a_pause_does_not_stop_the_reports() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    publish(&world, 1, true);
    let mut desk = Box::pin(Desk::new(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    let device = desk.agent.device_id().to_owned();
    world.grant(&device, "grt_pause", GrantScope::PauseFiltering);
    assert!(desk.beat(&world, 10).await);
    assert_eq!(desk.agent.active_grants().len(), 1);
    desk.send(&json!({ "reports_findings": true })).await;
    desk.is_read().await;
    desk.look(1);
    let mut open = search();
    open["action"] = "none".into();
    desk.find(open, 20).await;
    assert!(desk.beat(&world, 30).await);
    assert_eq!(stored(&world)[0]["action"], "none");
    assert_eq!(state(&world, &desk.agent), "running");
}

#[tokio::test]
async fn the_state_is_running_only_while_the_browser_says_that_it_reports() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    publish(&world, 1, false);
    let mut desk = Box::pin(Desk::new(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    desk.look(LOOKS);
    assert!(desk.beat(&world, 10).await);
    assert_eq!(state(&world, &desk.agent), "disabled");

    publish(&world, 2, true);
    assert!(desk.beat(&world, 20).await);
    desk.look(LOOKS - 1);
    assert!(desk.beat(&world, 30).await);
    assert_eq!(state(&world, &desk.agent), Value::Null, "nobody knows yet");
    desk.look(1);
    assert!(desk.beat(&world, 40).await);
    assert_eq!(state(&world, &desk.agent), "failed", "an older extension");

    desk.send(&json!({ "reports_findings": true })).await;
    desk.is_read().await;
    desk.look(1);
    assert!(desk.beat(&world, 50).await);
    assert_eq!(state(&world, &desk.agent), "running");

    // A newer extension says something that this daemon does not know. The finding is lost, and that shows.
    let mut unknown = search();
    unknown["category"] = "something-new".into();
    desk.send(&json!({ "finding": unknown })).await;
    desk.is_read().await;
    desk.look(LOOKS);
    assert!(desk.beat(&world, 60).await);
    assert_eq!(state(&world, &desk.agent), "failed");
    assert_eq!(stored(&world), [] as [Value; 0]);
}
