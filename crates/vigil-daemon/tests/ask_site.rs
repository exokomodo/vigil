//! "Ask for this site", from the browser's side of the local socket to the server.
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{Link, T0, UPTIME, USER, World};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vigil_core::{
    Blocklist, BlocklistBuilder, GrantScope, ModeratorKeypair, StarterProfileKind, UnlistedSites,
    UnlistedSitesMode, build_starter_policy, sign_grant,
};
use vigil_daemon::ally_requests::ally_calls;
use vigil_daemon::browser_findings::browser_findings;
use vigil_daemon::category_list::PolicyLists;
use vigil_daemon::extension_watch::BrowserLinks;
use vigil_daemon::site_requests::{MAX_PER_HOUR, SiteCall, site_calls};
use vigil_daemon::{DaemonAgent, browser_link};
use vigil_server::db::AccessRequestRecord;

const PATIENCE: Duration = Duration::from_secs(10);
const SHOP: &str = "www.shop.test";
const DAYS_30: u64 = 30 * 86_400;

/// Block every site but `known.test`. Nobody signed this policy, because no test here is about that.
fn block_unlisted(agent: &DaemonAgent) {
    let mut builder = BlocklistBuilder::new();
    for (name, category) in [("known.test", "known-site"), ("part.test", "page-part")] {
        builder.add_rule(name, category).expect("a rule");
    }
    let list = Blocklist::parse(builder.build().expect("list")).expect("list");
    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", USER, None, T0, 30);
    policy.categories.deny.clear();
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: list.view().payload_sha256_hex(),
        starts_at: None,
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    let lists = PolicyLists {
        known_sites: Some(Arc::new(list)),
        ..PolicyLists::default()
    };
    agent.dns_proxy().update_policy(policy, Vec::new(), lists);
}

/// A daemon with its socket, and an extension that is connected to it.
struct Desk {
    agent: DaemonAgent,
    calls: mpsc::Receiver<SiteCall>,
    socket: JoinHandle<()>,
    extension: UnixStream,
    /// The account that runs this test, and so the extension.
    account: u32,
}

impl Desk {
    /// Nobody may ask yet.
    async fn new(agent: DaemonAgent, dir: &Path) -> Self {
        block_unlisted(&agent);
        let path = dir.join(format!("{}.sock", common::random()));
        let listener = browser_link::listen(&path).expect("listen");
        let account = std::fs::metadata(&path).expect("socket").uid();
        let (sender, calls) = site_calls();
        let socket = tokio::spawn(browser_link::serve(
            listener,
            agent.browser_state(),
            agent.dns_proxy(),
            BrowserLinks::default(),
            ally_calls().0,
            sender,
            browser_findings().0,
        ));
        let extension = UnixStream::connect(&path).await.expect("connect");
        Self {
            agent,
            calls,
            socket,
            extension,
            account,
        }
    }

    /// With the account of the extension named.
    async fn named(agent: DaemonAgent, dir: &Path) -> Self {
        let mut desk = Self::new(agent, dir).await;
        desk.agent.let_ask_for_sites(desk.account);
        desk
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

    async fn question(&mut self, world: &World, question: &Value, passed: u64) -> Value {
        self.question_and_urgency(world, question, passed).await.0
    }

    /// The answer, and whether the next heartbeat should come soon.
    async fn question_and_urgency(
        &mut self,
        world: &World,
        question: &Value,
        passed: u64,
    ) -> (Value, bool) {
        world.clock.set(T0 + passed);
        self.send(question).await;
        let call = timeout(PATIENCE, self.calls.recv()).await.expect("in time");
        let call = call.expect("a question");
        let is_urgent = self
            .agent
            .take_site_call(call, UPTIME + passed, T0 + passed)
            .await;
        loop {
            let message = self.read().await.expect("an answer");
            if let Some(answer) = message.get("asked_site") {
                return (answer.clone(), is_urgent);
            }
        }
    }

    /// Ask for the site of `host` as the extension does, `passed` seconds after the enrollment.
    async fn ask(&mut self, world: &World, host: &str, passed: u64) -> Value {
        let question = json!({ "ask_site": { "host": host, "reason": " For work " } });
        self.question(world, &question, passed).await
    }

    async fn status(&mut self, world: &World, host: &str, passed: u64) -> Value {
        self.question(world, &json!({ "site_status": host }), passed)
            .await
    }

    /// The first message that says whether this account may ask, as soon as it is `expected`.
    async fn wait_until_offered(&mut self, expected: bool) {
        while self.read().await.expect("a message")["asks_sites"] != expected {}
    }
}

impl Drop for Desk {
    fn drop(&mut self) {
        self.socket.abort();
    }
}

fn received(world: &World) -> Vec<AccessRequestRecord> {
    let list = world.state.db.list_requests_for_user(USER, 50);
    list.expect("requests")
}

#[track_caller]
fn assert_answer(answer: &Value, state: &str, is_new: bool) {
    assert_eq!(answer["state"], state);
    assert_eq!(answer["is_new"], is_new);
}

#[tokio::test]
async fn a_press_asks_for_the_blocked_site_once() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    desk.wait_until_offered(true).await;
    let none = json!({
        "state": "none",
        "site": "*.shop.test",
        "asked_at": null,
        "is_new": false,
        "decision": null,
        "opens_at": null,
        "open_until": null,
    });
    assert_eq!(desk.status(&world, SHOP, 10).await, none);
    assert_eq!(received(&world).len(), 0);

    let answer = desk.ask(&world, SHOP, 20).await;
    assert_answer(&answer, "sent", true);
    assert_eq!(answer["site"], "*.shop.test");
    let got = received(&world);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].requested_scope, "domain:*.shop.test");
    assert_eq!(got[0].requested_ttl_s, DAYS_30);
    assert_eq!(got[0].user_reason, "For work");
    assert_eq!(got[0].device_id, desk.agent.device_id());

    // Pressing again is no new request, also for another name of the site.
    for host in [SHOP, "shop.test"] {
        assert_answer(&desk.ask(&world, host, 30).await, "sent", false);
        assert_answer(&desk.status(&world, host, 40).await, "sent", false);
    }
    assert_eq!(received(&world).len(), 1);
    // It opened nothing.
    assert!(desk.agent.dns_proxy().is_unlisted(SHOP));
    // Neither the site nor the reason is in an event.
    assert!(desk.beat(&world, 60).await);
    let events = format!("{:?}", world.events());
    assert!(!events.contains("shop") && !events.contains("For work"));
}

#[tokio::test]
async fn only_what_nobody_listed_can_be_asked_for() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    for host in [
        "known.test",
        "part.test",
        "denied.test",
        "www.denied.test",
        "192.0.2.1",
        "localhost",
        "shop.test/path?q=words",
        "",
    ] {
        let answer = desk.ask(&world, host, 20).await;
        assert_answer(&answer, "not_askable", false);
        assert_answer(&desk.status(&world, host, 20).await, "not_askable", false);
    }
    assert_eq!(received(&world).len(), 0);
}

#[tokio::test]
async fn another_account_can_neither_ask_nor_look() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::new(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    let unavailable = json!({
        "state": "unavailable",
        "site": null,
        "asked_at": null,
        "is_new": false,
        "decision": null,
        "opens_at": null,
        "open_until": null,
    });
    // Nobody is named, and then somebody else is.
    for other in [None, Some(desk.account + 1)] {
        if let Some(other) = other {
            desk.agent.let_ask_for_sites(other);
        }
        desk.wait_until_offered(false).await;
        assert_eq!(desk.ask(&world, SHOP, 20).await, unavailable);
        assert_eq!(desk.status(&world, SHOP, 20).await, unavailable);
    }
    assert_eq!(received(&world).len(), 0);
}

#[tokio::test]
async fn a_reason_that_cannot_be_sent_is_refused_here() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    for reason in [" ".to_owned(), "x".repeat(501)] {
        let question = json!({ "ask_site": { "host": SHOP, "reason": reason } });
        let answer = desk.question(&world, &question, 20).await;
        assert_answer(&answer, "bad_reason", false);
    }
    assert_eq!(received(&world).len(), 0);
}

#[tokio::test]
async fn it_waits_for_the_server_also_over_a_restart_and_is_never_said_to_be_sent() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let mut desk = Box::pin(Desk::named(world.enroll(&state).await, tmp.path())).await;
    world.set_link(Link::Down).await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "waiting", true);
    assert!(!desk.beat(&world, 60).await);
    drop(desk);

    let agent = world.restart(&state, T0 + 100).await.expect("restart");
    let mut desk = Box::pin(Desk::named(agent, tmp.path())).await;
    assert_answer(&desk.status(&world, SHOP, 110).await, "waiting", false);
    assert_eq!(received(&world).len(), 0);
    world.set_link(Link::Up).await;
    assert!(desk.beat(&world, 7_200).await);
    assert_answer(&desk.status(&world, SHOP, 7_210).await, "sent", false);
    assert_eq!(received(&world).len(), 1);
    assert!(desk.beat(&world, 7_300).await);
    assert_eq!(received(&world).len(), 1);
    // The reason is not kept once the server has it.
    let saved = std::fs::read_to_string(state.join("state.json")).expect("state");
    assert!(!saved.contains("For work"));
}

#[tokio::test]
async fn an_answer_that_was_lost_does_not_make_two_of_one() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    world.set_link(Link::LosesAnswers).await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "waiting", true);
    assert_eq!(received(&world).len(), 1);
    world.set_link(Link::Up).await;
    assert!(desk.beat(&world, 60).await);
    assert_answer(&desk.status(&world, SHOP, 70).await, "sent", false);
    assert_eq!(received(&world).len(), 1);
}

#[tokio::test]
async fn too_many_are_refused_and_not_kept() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    for n in 0..MAX_PER_HOUR {
        let host = format!("site{n}.test");
        assert_answer(&desk.ask(&world, &host, 20).await, "sent", true);
    }
    assert_answer(&desk.ask(&world, SHOP, 30).await, "too_many", false);
    assert_answer(&desk.status(&world, SHOP, 30).await, "none", false);
    assert_eq!(received(&world).len(), MAX_PER_HOUR);
    let later = desk.ask(&world, SHOP, 20 + 3_600).await;
    assert_answer(&later, "sent", true);
}

#[tokio::test]
async fn the_limit_of_the_server_counts_the_other_devices_too() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut other = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("other")).await,
        tmp.path(),
    ))
    .await;
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    for n in 0..MAX_PER_HOUR {
        let host = format!("site{n}.test");
        assert_answer(&other.ask(&world, &host, 20).await, "sent", true);
    }
    assert_answer(&desk.ask(&world, SHOP, 30).await, "too_many", false);
    assert_answer(&desk.status(&world, SHOP, 30).await, "none", false);
    assert!(desk.beat(&world, 7_200).await);
    assert_eq!(received(&world).len(), MAX_PER_HOUR);
}

#[tokio::test]
async fn a_refusal_of_the_server_is_said() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    let device = desk.agent.device_id().to_owned();
    let set = |state, at| world.state.db.set_device_deadman_state(&device, state, at);
    set("unenrolled", Some(T0 + 15)).expect("release");
    assert_answer(&desk.ask(&world, SHOP, 20).await, "refused", true);
    assert_eq!(received(&world).len(), 0);
}

#[tokio::test]
async fn what_cannot_be_saved_is_not_promised() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let mut desk = Box::pin(Desk::named(world.enroll(&state).await, tmp.path())).await;
    world.set_link(Link::Down).await;
    let file = state.join("state.json");
    std::fs::rename(&file, state.join("kept")).expect("take the state away");
    // Nothing can replace a directory that holds something.
    std::fs::create_dir_all(file.join("in the way")).expect("directory");
    assert_answer(&desk.ask(&world, SHOP, 20).await, "unavailable", false);
    assert_answer(&desk.status(&world, SHOP, 20).await, "none", false);
}

#[tokio::test]
async fn an_extension_that_never_asks_hears_nothing_of_it() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    desk.wait_until_offered(true).await;
    // What an extension from before this asks is answered as before.
    desk.send(&json!({ "host": SHOP })).await;
    let answer = json!({ "host": SHOP, "page": "not_listed" });
    assert_eq!(desk.read().await, Some(answer));
    assert!(desk.calls.try_recv().is_err());
}

#[tokio::test]
async fn other_words_end_the_connection_and_reach_nobody() {
    for wrong in [
        json!({ "ask_site": SHOP }),
        json!({ "ask_site": { "host": SHOP } }),
        json!({ "ask_site": { "host": null, "reason": "For work" } }),
        json!({ "ask_site": { "host": "a".repeat(254), "reason": "For work" } }),
        json!({ "site_status": null }),
        json!({ "site_status": "a".repeat(254) }),
    ] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let agent = world.enroll(&tmp.path().join("state")).await;
        let mut desk = Box::pin(Desk::named(agent, tmp.path())).await;
        desk.send(&wrong).await;
        while desk.read().await.is_some() {}
        assert!(desk.calls.try_recv().is_err());
        assert_eq!(received(&world).len(), 0);
    }
}

/// The request that the server has for the one site that was asked for.
fn the_request(world: &World) -> AccessRequestRecord {
    let mut got = received(world);
    assert_eq!(got.len(), 1);
    got.remove(0)
}

/// Refuse the request with `id`, as the ally does in the console.
fn deny(world: &World, id: &str) {
    let denied = world
        .state
        .db
        .in_transaction(|tx| tx.deny_access_request(id, common::ALLY, T0 + 30));
    denied.expect("deny");
}

/// A grant for the whole site of the shop, as the ally signs it when they approve the request.
fn shop_grant(device_id: &str) -> vigil_core::UnlockGrant {
    let scope = GrantScope::AllowDomain("*.shop.test".to_owned());
    World::unsigned_grant(device_id, "grt_shop", scope)
}

#[tokio::test]
async fn the_page_hears_of_an_approval_only_once_the_device_verified_the_grant() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "sent", true);
    let waiting = desk.status(&world, SHOP, 30).await;
    assert_answer(&waiting, "sent", false);
    assert_eq!(waiting["decision"], "waiting");
    assert_eq!(waiting["open_until"], Value::Null);

    let grant = shop_grant(desk.agent.device_id());
    let envelope = sign_grant(&grant, &world.moderator).expect("sign");
    world.approve_request(&the_request(&world).id, grant.clone(), envelope);
    // The server says so, and this device does not have the grant yet, so nothing is open and a heartbeat should come.
    let question = json!({ "site_status": SHOP });
    let (missing, is_urgent) = desk.question_and_urgency(&world, &question, 60).await;
    assert_eq!(missing["decision"], "approval_missing");
    assert!(is_urgent);
    assert!(desk.agent.dns_proxy().is_unlisted(SHOP));

    assert!(desk.beat(&world, 70).await);
    assert!(
        !desk.agent.dns_proxy().is_unlisted(SHOP),
        "the grant opens it"
    );
    // The site is not unlisted any more, and the page still hears what became of the request.
    for host in [SHOP, "shop.test"] {
        let (approved, is_urgent) = desk
            .question_and_urgency(&world, &json!({ "site_status": host }), 80)
            .await;
        assert_answer(&approved, "sent", false);
        assert_eq!(approved["decision"], "approved");
        assert_eq!(approved["open_until"], grant.expires_at);
        assert_eq!(approved["opens_at"], Value::Null);
        assert!(!is_urgent);
    }
    // Neither the site nor the reason is in an event.
    assert!(desk.beat(&world, 90).await);
    let events = format!("{:?}", world.events());
    assert!(!events.contains("shop") && !events.contains("For work"));
}

#[tokio::test]
async fn an_approval_with_a_grant_that_the_device_cannot_verify_opens_nothing() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "sent", true);
    // Signed by somebody whose key the device did not pin, as a server that was taken over could store it.
    let grant = shop_grant(desk.agent.device_id());
    let envelope = sign_grant(&grant, &ModeratorKeypair::generate()).expect("sign");
    world.approve_request(&the_request(&world).id, grant, envelope);
    assert!(desk.beat(&world, 60).await);
    assert!(desk.agent.dns_proxy().is_unlisted(SHOP));
    let answer = desk.status(&world, SHOP, 70).await;
    assert_eq!(answer["decision"], "approval_missing");
    assert_eq!(answer["open_until"], Value::Null);
}

#[tokio::test]
async fn the_page_hears_of_a_refusal() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "sent", true);
    let id = the_request(&world).id;
    deny(&world, &id);
    let refused = desk.status(&world, SHOP, 40).await;
    assert_answer(&refused, "sent", false);
    assert_eq!(refused["decision"], "refused");
    // It cannot be asked for again at once.
    assert_answer(&desk.ask(&world, SHOP, 50).await, "sent", false);
    assert_eq!(received(&world).len(), 1);
}

#[tokio::test]
async fn what_cannot_be_looked_up_is_unknown() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut desk = Box::pin(Desk::named(
        world.enroll(&tmp.path().join("state")).await,
        tmp.path(),
    ))
    .await;
    assert_answer(&desk.ask(&world, SHOP, 20).await, "sent", true);
    world.set_link(Link::Down).await;
    let unknown = desk.status(&world, SHOP, 30).await;
    assert_answer(&unknown, "sent", false);
    assert_eq!(unknown["decision"], "unknown");
    // Once the server is reached again, it says.
    world.set_link(Link::Up).await;
    let id = the_request(&world).id;
    deny(&world, &id);
    assert_eq!(desk.status(&world, SHOP, 40).await["decision"], "refused");
}
