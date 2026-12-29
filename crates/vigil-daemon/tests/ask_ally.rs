//! "Ask my ally to get in touch", from the browser's side of the local socket to the server.
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::time::Duration;

use common::{Link, T0, UPTIME, USER, World};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vigil_core::{ALLY_REQUEST_NOTE, GrantUses};
use vigil_daemon::ally_requests::{AllyCall, GAP_SECS, ally_calls};
use vigil_daemon::browser_findings::browser_findings;
use vigil_daemon::extension_watch::BrowserLinks;
use vigil_daemon::site_requests::site_calls;
use vigil_daemon::{DaemonAgent, browser_link};
use vigil_server::db::CheckInRecord;

const PATIENCE: Duration = Duration::from_secs(10);

/// A daemon with its socket, and an extension that is connected to it.
struct Desk {
    agent: DaemonAgent,
    calls: mpsc::Receiver<AllyCall>,
    socket: JoinHandle<()>,
    extension: UnixStream,
}

impl Desk {
    async fn new(agent: DaemonAgent, dir: &Path) -> Self {
        let path = dir.join(format!("{}.sock", common::random()));
        let listener = browser_link::listen(&path).expect("listen");
        let (sender, calls) = ally_calls();
        let socket = tokio::spawn(browser_link::serve(
            listener,
            agent.browser_state(),
            agent.dns_proxy(),
            BrowserLinks::default(),
            sender,
            site_calls().0,
            browser_findings().0,
        ));
        let extension = UnixStream::connect(&path).await.expect("connect");
        Self {
            agent,
            calls,
            socket,
            extension,
        }
    }

    async fn beat(&mut self, world: &World, passed: u64) -> bool {
        world.clock.set(T0 + passed);
        let sent = self.agent.send_heartbeat(UPTIME + passed, T0 + passed);
        sent.await.is_ok()
    }

    async fn send(&mut self, message: &Value) {
        let json = message.to_string();
        let length = u32::try_from(json.len()).expect("short").to_ne_bytes();
        let message = [&length[..], json.as_bytes()].concat();
        self.extension.write_all(&message).await.expect("write");
    }

    /// The next message, or `None` if the daemon hung up.
    async fn read(&mut self) -> Option<Value> {
        let read = async {
            let mut length = [0; 4];
            self.extension.read_exact(&mut length).await.ok()?;
            let mut json = vec![0; u32::from_ne_bytes(length) as usize];
            self.extension.read_exact(&mut json).await.ok()?;
            Some(serde_json::from_slice(&json).expect("json"))
        };
        timeout(PATIENCE, read).await.expect("in time")
    }

    /// Ask as the extension does, `passed` seconds after the enrollment, and let the daemon answer.
    async fn ask(&mut self, world: &World, question: &str, passed: u64) -> Value {
        world.clock.set(T0 + passed);
        self.send(&json!({ "ally": question })).await;
        let call = timeout(PATIENCE, self.calls.recv()).await.expect("in time");
        let call = call.expect("a question");
        self.agent
            .take_ally_call(call, UPTIME + passed, T0 + passed)
            .await;
        loop {
            let message = self.read().await.expect("an answer");
            if let Some(answer) = message.get("ally") {
                return answer.clone();
            }
        }
    }

    /// Whether the extension may offer the button, by the latest message.
    fn is_offered(&self) -> bool {
        let state = self.agent.browser_state();
        let message = state.borrow().to_message(&GrantUses::default(), 0);
        let message = message.expect("message");
        let message: Value = serde_json::from_slice(&message[4..]).expect("json");
        message["asks_ally"] == true
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        self.socket.abort();
    }
}

fn received(world: &World) -> Vec<CheckInRecord> {
    let list = world.state.db.list_check_ins_for_user(USER, 50);
    list.expect("check-ins")
}

/// Check an answer about a request that was made `asked` seconds after the enrollment.
#[track_caller]
fn assert_answer(answer: &Value, state: &str, asked: u64, is_new: bool) {
    assert_eq!(answer["state"], state);
    assert_eq!(answer["is_new"], is_new);
    assert_asked(answer["asked_at"].as_u64(), asked);
}

/// Trusted time is a little behind the server, and never ahead of it.
#[track_caller]
fn assert_asked(at: Option<u64>, asked: u64) {
    let at = at.expect("a time");
    assert!((T0 + asked - 10..=T0 + asked).contains(&at));
}

#[tokio::test]
async fn a_press_reaches_the_ally_once() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Desk::new(world.enroll(&tmp.path().join("state")).await, tmp.path()).await;

    // Until the server has said that it reads this, nothing is promised.
    assert!(!desk.is_offered());
    let early = desk.ask(&world, "ask", 5).await;
    assert_eq!(
        early,
        json!({ "state": "unavailable", "asked_at": null, "is_new": false })
    );
    assert!(desk.beat(&world, 10).await);
    assert!(desk.is_offered());
    let none = json!({ "state": "none", "asked_at": null, "is_new": false });
    assert_eq!(desk.ask(&world, "status", 15).await, none);
    assert_eq!(received(&world), []);

    assert_answer(&desk.ask(&world, "ask", 20).await, "sent", 20, true);
    let got = received(&world);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].note, ALLY_REQUEST_NOTE);
    assert_eq!(got[0].mood, "tempted");
    assert_asked(got[0].asked_at, 20);

    // Pressing again is no new message.
    for passed in [21, 22, 20 + GAP_SECS - 1] {
        let again = desk.ask(&world, "ask", passed).await;
        assert_answer(&again, "sent", 20, false);
    }
    assert_eq!(received(&world).len(), 1);
    let later = 20 + GAP_SECS;
    assert_answer(&desk.ask(&world, "ask", later).await, "sent", later, true);
    assert_eq!(received(&world).len(), 2);
}

#[tokio::test]
async fn it_is_kept_while_the_computer_is_offline_and_over_a_restart() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let mut desk = Desk::new(world.enroll(&state).await, tmp.path()).await;
    assert!(desk.beat(&world, 10).await);
    world.set_link(Link::Down).await;
    assert_answer(&desk.ask(&world, "ask", 20).await, "waiting", 20, true);
    assert!(desk.agent.has_waiting_ally_requests());
    assert!(!desk.beat(&world, 60).await);

    // The daemon ends suddenly.
    drop(desk);
    let agent = world.restart(&state, T0 + 100).await.expect("restart");
    let mut desk = Desk::new(agent, tmp.path()).await;
    // The button is there before the server was reached again.
    assert!(desk.is_offered());
    assert_answer(&desk.ask(&world, "status", 110).await, "waiting", 20, false);
    assert_eq!(received(&world), []);

    world.set_link(Link::Up).await;
    assert!(desk.beat(&world, 7_200).await);
    assert_answer(&desk.ask(&world, "status", 7_210).await, "sent", 20, false);
    let got = received(&world);
    assert_eq!(got.len(), 1);
    assert_asked(got[0].asked_at, 20);
    assert_eq!(got[0].created_at, T0 + 7_200);
    assert!(desk.beat(&world, 7_300).await);
    assert_eq!(received(&world).len(), 1);
}

#[tokio::test]
async fn an_answer_that_was_lost_does_not_make_two_of_one() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Desk::new(world.enroll(&tmp.path().join("state")).await, tmp.path()).await;
    assert!(desk.beat(&world, 10).await);
    world.set_link(Link::LosesAnswers).await;
    assert_answer(&desk.ask(&world, "ask", 20).await, "waiting", 20, true);
    assert_eq!(received(&world).len(), 1);
    world.set_link(Link::Up).await;
    assert!(desk.beat(&world, 60).await);
    assert_answer(&desk.ask(&world, "status", 70).await, "sent", 20, false);
    assert_eq!(received(&world).len(), 1);
}

#[tokio::test]
async fn an_older_server_gets_none_and_the_button_goes_away() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Desk::new(world.enroll(&tmp.path().join("state")).await, tmp.path()).await;
    assert!(desk.beat(&world, 10).await);
    world.set_link(Link::Down).await;
    assert_answer(&desk.ask(&world, "ask", 20).await, "waiting", 20, true);
    world.set_link(Link::HidesAllyRequests).await;
    assert!(desk.beat(&world, 60).await);
    assert!(!desk.is_offered());
    assert_eq!(received(&world), []);
    // It is not forgotten, and not said to be sent.
    assert_answer(&desk.ask(&world, "status", 70).await, "waiting", 20, false);
    world.set_link(Link::Up).await;
    assert!(desk.beat(&world, 120).await);
    assert_eq!(received(&world).len(), 1);
}

#[tokio::test]
async fn a_refusal_is_said() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Desk::new(world.enroll(&tmp.path().join("state")).await, tmp.path()).await;
    assert!(desk.beat(&world, 10).await);
    let device = desk.agent.device_id().to_owned();
    let set = |state, at| world.state.db.set_device_deadman_state(&device, state, at);
    set("unenrolled", Some(T0 + 15)).expect("release");
    assert_answer(&desk.ask(&world, "ask", 20).await, "refused", 20, true);
    assert_eq!(received(&world), []);
}

#[tokio::test]
async fn what_cannot_be_saved_is_not_promised() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let mut desk = Desk::new(world.enroll(&state).await, tmp.path()).await;
    assert!(desk.beat(&world, 10).await);
    world.set_link(Link::Down).await;
    let file = state.join("state.json");
    std::fs::rename(&file, state.join("kept")).expect("take the state away");
    // Nothing can replace a directory that holds something.
    std::fs::create_dir_all(file.join("in the way")).expect("directory");
    let answer = desk.ask(&world, "ask", 20).await;
    assert_eq!(answer["state"], "unavailable");
    assert!(!desk.agent.has_waiting_ally_requests());
}

#[tokio::test]
async fn other_words_end_the_connection_and_reach_nobody() {
    for wrong in [
        json!({ "ally": "example.com" }),
        json!({ "ally": true }),
        json!({ "ally": { "ask": "example.com" } }),
        json!({ "ally": null }),
    ] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let agent = world.enroll(&tmp.path().join("state")).await;
        let mut desk = Desk::new(agent, tmp.path()).await;
        assert!(desk.beat(&world, 10).await);
        desk.send(&wrong).await;
        while desk.read().await.is_some() {}
        assert!(desk.calls.try_recv().is_err());
        assert_eq!(received(&world), []);
    }
}
