//! What the browser extension gets from the daemon, through the helper that a browser starts.
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use common::{T0, UPTIME, World};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vigil_core::{
    Blocklist, BlocklistBuilder, GrantScope, ModeratorKeypair, ModeratorPublicKey, SINGLE_USE_SECS,
    SignedEnvelope, StarterProfileKind, UnlistedSites, UnlistedSitesMode, UnlockGrant,
    build_starter_policy, sign_grant, verify_grant, verify_policy, verify_server_time,
};
use vigil_daemon::browser_findings::browser_findings;
use vigil_daemon::category_list::PolicyLists;
use vigil_daemon::extension_watch::BrowserLinks;
use vigil_daemon::{DaemonAgent, ally_requests, browser_link, site_requests};

const PATIENCE: Duration = Duration::from_secs(10);

/// Held while a helper is started. A program that is being started has every socket of this process open for a
/// moment. On macOS it can even keep one that was just opened, because marking a socket as not to be passed on is a
/// step of its own there.
fn no_other_start() -> MutexGuard<'static, ()> {
    static STARTS: Mutex<()> = Mutex::new(());
    STARTS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn start_helper(socket: &Path) -> (Child, ChildStdout) {
    let _alone = no_other_start();
    let mut helper = Command::new(env!("CARGO_BIN_EXE_vigil-browser-helper"))
        // Browsers pass the caller. It changes nothing.
        .arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
        .env("VIGIL_BROWSER_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start the helper");
    let messages = helper.stdout.take().expect("standard output");
    (helper, messages)
}

fn serve(listener: UnixListener, agent: &DaemonAgent) -> JoinHandle<()> {
    serve_with(listener, agent, BrowserLinks::default())
}

fn serve_with(listener: UnixListener, agent: &DaemonAgent, links: BrowserLinks) -> JoinHandle<()> {
    tokio::spawn(browser_link::serve(
        listener,
        agent.browser_state(),
        agent.dns_proxy(),
        links,
        ally_requests::ally_calls().0,
        site_requests::site_calls().0,
        browser_findings().0,
    ))
}

async fn next_message(messages: &mut ChildStdout) -> Value {
    let read = async {
        let mut length = [0; 4];
        messages.read_exact(&mut length).await.expect("length");
        let mut json = vec![0; u32::from_ne_bytes(length) as usize];
        messages.read_exact(&mut json).await.expect("message");
        serde_json::from_slice(&json).expect("json")
    };
    timeout(PATIENCE, read).await.expect("a message in time")
}

async fn send(to_daemon: &mut ChildStdin, request: &Value) {
    let request = request.to_string();
    let length = u32::try_from(request.len()).expect("short");
    let message = [&length.to_ne_bytes()[..], request.as_bytes()].concat();
    to_daemon.write_all(&message).await.expect("write");
}

/// Reads messages until one satisfies `is_wanted`. The time and the grants of one heartbeat may come apart.
async fn message_where(messages: &mut ChildStdout, is_wanted: impl Fn(&Value) -> bool) -> Value {
    loop {
        let message = next_message(messages).await;
        if is_wanted(&message) {
            return message;
        }
    }
}

fn grant_ids(message: &Value, ally: &ModeratorPublicKey) -> Vec<String> {
    let envelopes: Vec<SignedEnvelope> =
        serde_json::from_value(message["grants"].clone()).expect("grants");
    let mut ids: Vec<String> = envelopes
        .iter()
        .map(|envelope| {
            let verified = verify_grant(envelope, ally).expect("signed by the ally");
            verified.grant.grant_id
        })
        .collect();
    ids.sort();
    ids
}

async fn beat(world: &World, agent: &mut DaemonAgent, uptime: u64, now: u64) {
    world.clock.set(now);
    agent.send_heartbeat(uptime, now).await.expect("heartbeat");
}

#[tokio::test]
async fn the_extension_gets_the_signed_grants_and_the_signed_time() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let listener = browser_link::listen(&socket).expect("listen");
    let link = serve(listener, &agent);

    let (mut helper, mut messages) = start_helper(&socket);
    let first = next_message(&mut messages).await;
    assert_eq!(
        first,
        json!({
            "time": null, "grants": [], "policy": null, "uses": {}, "reads_front": true, "answers_hosts": true,
            "asks_ally": false,
            "asks_sites": false,
            "answers_pictures": true,
            "reads_findings": true,
        })
    );

    let store = |id: &str, scope: GrantScope, single_use: bool| {
        let grant = UnlockGrant {
            single_use,
            ..World::unsigned_grant(agent.device_id(), id, scope)
        };
        let envelope = sign_grant(&grant, &world.moderator).expect("sign");
        world.store_grant(grant, envelope);
    };
    let site = || GrantScope::AllowDomain("docs.example.test".to_owned());
    store("grt_site", site(), false);
    store("grt_pause", GrantScope::PauseFiltering, false);
    store("grt_once", site(), true);
    store(
        "grt_app",
        GrantScope::AllowApp("org.example".to_owned()),
        false,
    );
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;

    let message = message_where(&mut messages, |message| {
        message["grants"] != first["grants"]
    })
    .await;
    assert_eq!(
        grant_ids(&message, world.moderator.public_key()),
        ["grt_once", "grt_pause", "grt_site"]
    );
    assert_eq!(message["uses"], json!({}));
    let time = &message["time"];
    assert_eq!(time["server_unix_ts"], T0 + 10);
    let signature = time["server_time_sig_ed25519"].as_str().expect("signature");
    let version = time["latest_policy_version"].as_u64().expect("version");
    let server = world.state.server_keypair.public_key();
    verify_server_time(server, agent.device_id(), T0 + 10, version, signature)
        .expect("signed by the server");

    let asked = Instant::now();
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    let later = |message: &Value| message["time"]["server_unix_ts"] == T0 + 70;
    let mut latest = message_where(&mut messages, later).await["time"].take();
    let arrived = Instant::now();

    // The server's clock is set back. The extension keeps the time that it has.
    world.clock.set(T0 + 30);
    let report = agent.send_heartbeat(UPTIME + 80, T0 + 80).await;
    assert!(report.expect("heartbeat").acknowledged);

    // A browser that starts later gets everything at once.
    let least = arrived.elapsed().as_secs();
    let (mut second, mut second_messages) = start_helper(&socket);
    let mut again = next_message(&mut second_messages).await["time"].take();
    // The age goes on by a real clock, also while this test runs. The daemon got the time after it asked and before the
    // first browser had it.
    let age = again["age_secs"].take().as_u64().expect("age");
    let most = asked.elapsed().as_secs();
    assert!(
        (least..=most).contains(&age),
        "{age} s old, not {least} to {most}"
    );
    latest["age_secs"].take();
    assert_eq!(again, latest);
    // The browser hangs up by closing standard input.
    drop(second.stdin.take());
    let status = timeout(PATIENCE, second.wait()).await.expect("ends");
    assert!(status.expect("status").success());

    link.abort();
    let status = timeout(PATIENCE, helper.wait()).await.expect("ends");
    assert!(status.expect("status").success(), "the daemon hung up");
}

#[tokio::test]
async fn the_extension_gets_the_policy_in_force_as_the_ally_signed_it() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let mut agent = world.enroll(&state).await;
    let socket = tmp.path().join("browser.sock");
    let link = serve(browser_link::listen(&socket).expect("listen"), &agent);
    let (_helper, mut messages) = start_helper(&socket);
    let version = |message: &Value| {
        let envelope: Option<SignedEnvelope> =
            serde_json::from_value(message["policy"].clone()).expect("policy");
        envelope.map(|envelope| {
            let verified = verify_policy(&envelope, world.moderator.public_key());
            verified.expect("signed by the ally").policy.policy_version
        })
    };
    assert_eq!(version(&next_message(&mut messages).await), None);

    world.publish_policy(1);
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    message_where(&mut messages, |message| version(message) == Some(1)).await;

    // The server cannot put another one in its place.
    world.publish_policy_signed_by(2, &ModeratorKeypair::generate());
    world.clock.set(T0 + 20);
    let refused = agent.send_heartbeat(UPTIME + 20, T0 + 20).await;
    assert!(refused.is_err(), "a stranger signed it");
    let later = |message: &Value| message["time"]["server_unix_ts"] == T0 + 20;
    assert_eq!(version(&message_where(&mut messages, later).await), Some(1));
    link.abort();

    // It is there again before the first heartbeat of the next process.
    drop(agent);
    let agent = world.restart(&state, T0 + 30).await.expect("restart");
    let socket = tmp.path().join("again.sock");
    let link = serve(browser_link::listen(&socket).expect("listen"), &agent);
    let (_helper, mut messages) = start_helper(&socket);
    assert_eq!(version(&next_message(&mut messages).await), Some(1));
    link.abort();
}

#[tokio::test]
async fn a_browser_that_names_a_website_is_cut_off() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let link = serve(browser_link::listen(&socket).expect("listen"), &agent);
    for front in [
        json!("example.com"),
        json!("https://example.com/"),
        json!({ "video": 60 }),
    ] {
        let (mut helper, mut messages) = start_helper(&socket);
        next_message(&mut messages).await;
        let to_daemon = helper.stdin.as_mut().expect("standard input");
        send(to_daemon, &json!({ "front": front })).await;
        let mut rest = Vec::new();
        let ended = timeout(PATIENCE, messages.read_to_end(&mut rest)).await;
        ended.expect("the end in time").expect("read");
        assert_eq!(rest.len(), 0);
    }
    link.abort();
}

#[tokio::test]
async fn the_extension_is_told_what_a_host_is_and_other_browsers_are_not() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let link = serve(browser_link::listen(&socket).expect("listen"), &agent);
    let (mut helper, mut messages) = start_helper(&socket);
    let (_other, mut other_messages) = start_helper(&socket);
    next_message(&mut messages).await;
    next_message(&mut other_messages).await;
    let to_daemon = helper.stdin.as_mut().expect("standard input");

    let ask = json!({ "host": "docs.example.test" });
    send(to_daemon, &ask).await;
    let unknown = json!({ "host": "docs.example.test", "page": null });
    assert_eq!(
        next_message(&mut messages).await,
        unknown,
        "no such section"
    );

    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", "usr", None, T0, 30);
    policy.categories.deny.clear();
    policy.domains.allow = vec!["approved.test".to_owned()];
    policy.domains.deny = vec!["denied.test".to_owned()];
    policy.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::ApprovedOnly,
        list_sha256: "a".repeat(64),
        starts_at: None,
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    let lists = PolicyLists::default();
    agent.dns_proxy().update_policy(policy, Vec::new(), lists);
    // More than wait for the other side at once, and in their order.
    let expected = [
        ("approved.test", "site"),
        ("denied.test", "denied"),
        ("docs.example.test", "list_missing"),
    ];
    for _ in 0..20 {
        for (host, _) in expected {
            send(to_daemon, &json!({ "host": host })).await;
        }
    }
    for _ in 0..20 {
        for (host, page) in expected {
            let answer = json!({ "host": host, "page": page });
            assert_eq!(next_message(&mut messages).await, answer);
        }
    }
    // The longest name is answered, and a longer one ends the connection.
    send(to_daemon, &json!({ "host": "a".repeat(253) })).await;
    assert_eq!(next_message(&mut messages).await["page"], "list_missing");
    send(to_daemon, &json!({ "host": "a".repeat(254) })).await;
    let mut rest = Vec::new();
    let ended = timeout(PATIENCE, messages.read_to_end(&mut rest)).await;
    ended.expect("the end in time").expect("read");
    assert_eq!(rest.len(), 0);
    // The other browser hears nothing of it.
    drop(helper);
    link.abort();
    let mut rest = Vec::new();
    let ended = timeout(PATIENCE, other_messages.read_to_end(&mut rest)).await;
    ended.expect("the end in time").expect("read");
    assert_eq!(rest.len(), 0);
}

#[tokio::test]
async fn the_extension_is_told_whether_a_host_keeps_its_pictures() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let link = serve(browser_link::listen(&socket).expect("listen"), &agent);
    let (mut helper, mut messages) = start_helper(&socket);
    assert_eq!(next_message(&mut messages).await["answers_pictures"], true);
    let to_daemon = helper.stdin.as_mut().expect("standard input");
    send(to_daemon, &json!({ "document": "docs.example.test" })).await;
    let none = json!({ "host": "docs.example.test", "pictures": null });
    assert_eq!(next_message(&mut messages).await, none, "no such rule");

    let mut builder = BlocklistBuilder::new();
    builder
        .add_rule("known.test", "known-site")
        .expect("a rule");
    let list = Blocklist::parse(builder.build().expect("list")).expect("list");
    let kind = StarterProfileKind::Standard;
    let mut policy = build_starter_policy(kind, "pol", "usr", None, T0, 30);
    policy.categories.deny.clear();
    policy.domains.allow = vec!["approved.test".to_owned()];
    policy.safesearch.hide_unknown_site_images = true;
    policy.safesearch.known_sites_sha256 = Some(list.view().payload_sha256_hex());
    let with_list = PolicyLists {
        known_sites: Some(Arc::new(list)),
        ..PolicyLists::default()
    };
    // Only what depends on the list changes with it.
    for (lists, known, other) in [
        (with_list, "known", "unknown"),
        (PolicyLists::default(), "list_missing", "list_missing"),
    ] {
        let policy = policy.clone();
        agent.dns_proxy().update_policy(policy, Vec::new(), lists);
        for (host, pictures) in [
            ("approved.test", "approved"),
            ("988lifeline.org", "known"),
            ("known.test", known),
            ("docs.example.test", other),
            ("192.0.2.1", other),
        ] {
            send(to_daemon, &json!({ "document": host })).await;
            let answer = json!({ "host": host, "pictures": pictures });
            assert_eq!(next_message(&mut messages).await, answer);
        }
    }
    // A page may open, whatever becomes of its pictures.
    send(to_daemon, &json!({ "host": "docs.example.test" })).await;
    assert_eq!(next_message(&mut messages).await["page"], Value::Null);

    send(to_daemon, &json!({ "document": "a".repeat(254) })).await;
    let mut rest = Vec::new();
    let ended = timeout(PATIENCE, messages.read_to_end(&mut rest)).await;
    ended.expect("the end in time").expect("read");
    assert_eq!(rest.len(), 0);
    link.abort();
}

#[tokio::test]
async fn a_use_that_the_extension_begins_is_recorded_once_and_reaches_every_browser() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let site = GrantScope::AllowDomain("docs.example.test".to_owned());
    let app = GrantScope::AllowApp("org.example".to_owned());
    for (id, scope) in [
        ("grt_once", site.clone()),
        ("grt_app", app),
        ("grt_later", site),
    ] {
        let mut grant = World::unsigned_grant(agent.device_id(), id, scope);
        grant.single_use = true;
        if id == "grt_later" {
            grant.not_before = T0 + 500;
        }
        let envelope = sign_grant(&grant, &world.moderator).expect("sign");
        world.store_grant(grant, envelope);
    }
    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;

    let socket = tmp.path().join("browser.sock");
    let listener = browser_link::listen(&socket).expect("listen");
    let link = serve(listener, &agent);
    let (mut helper, mut messages) = start_helper(&socket);
    let (_other, mut other_messages) = start_helper(&socket);
    assert_eq!(next_message(&mut messages).await["uses"], json!({}));
    assert_eq!(next_message(&mut other_messages).await["uses"], json!({}));

    let mut to_daemon = helper.stdin.take().expect("standard input");
    // The browser began it a while ago, and says so only now.
    let end = T0 + 10 + SINGLE_USE_SECS / 2;
    // Only the last one is a grant for a site that has begun.
    let uses = ["grt_unknown", "grt_app", "grt_later", "grt_once"]
        .map(|id| json!({ "use": id, "until": end }));
    let fronts = [json!("video"), Value::Null].map(|front| json!({ "front": front }));
    for request in fronts.iter().chain(&uses) {
        send(&mut to_daemon, request).await;
    }
    let recorded = json!({ "grt_once": end });
    assert_eq!(next_message(&mut messages).await["uses"], recorded);
    assert_eq!(next_message(&mut other_messages).await["uses"], recorded);

    // Saying it again later does not move the end.
    beat(&world, &mut agent, UPTIME + 70, T0 + 70).await;
    assert!(agent.dns_proxy().begun_in_browser("grt_once", u64::MAX));
    let later = |message: &Value| message["time"]["server_unix_ts"] == T0 + 70;
    let message = message_where(&mut messages, later).await;
    assert_eq!(message["uses"], recorded);

    // JSON of another shape ends the connection.
    let nonsense = br#"{"use":"grt_once"}"#;
    let length = u32::try_from(nonsense.len()).expect("short");
    let message = [&length.to_ne_bytes()[..], nonsense].concat();
    to_daemon.write_all(&message).await.expect("write");
    let status = timeout(PATIENCE, helper.wait()).await.expect("ends");
    assert!(status.expect("status").success());
    link.abort();
}

#[tokio::test]
async fn one_account_cannot_take_every_connection_and_nonsense_ends_a_connection() {
    use tokio::net::UnixStream;

    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let listener = browser_link::listen(&socket).expect("listen");
    let link = serve(listener, &agent);

    let connect = async || {
        let mut stream = UnixStream::connect(&socket).await.expect("connect");
        let first = timeout(PATIENCE, stream.read_u8()).await.expect("in time");
        first.is_ok().then_some(stream)
    };
    let mut open = Vec::new();
    while let Some(stream) = connect().await {
        open.push(stream);
        assert!(open.len() <= 16);
    }
    assert_eq!(open.len(), 16);

    let mut talker = open.pop().expect("a connection");
    talker.write_all(b"hello").await.expect("write");
    let mut rest = Vec::new();
    let ended = timeout(PATIENCE, talker.read_to_end(&mut rest)).await;
    // Closing with unread bytes resets the connection.
    drop(ended.expect("hangs up"));
    assert!(connect().await.is_some(), "its place is free again");
    link.abort();
}

#[tokio::test]
async fn the_socket_replaces_only_one_that_was_left_behind() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("browser.sock");
    let (mut helper, _) = start_helper(&socket);
    let status = timeout(PATIENCE, helper.wait()).await.expect("ends");
    assert!(!status.expect("status").success(), "no daemon");

    // Otherwise the helper of a test beside this one could still have the first socket open.
    let alone = no_other_start();
    drop(browser_link::listen(&socket).expect("listen"));
    assert!(socket.exists());
    let _listener = browser_link::listen(&socket).expect("listen again");
    drop(alone);
    browser_link::listen(&socket).expect_err("another daemon uses it");
    let mode = std::fs::metadata(&socket)
        .expect("socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o666);

    let file = tmp.path().join("notes.txt");
    std::fs::write(&file, "keep").expect("write");
    browser_link::listen(&file).expect_err("not a socket");
    assert_eq!(std::fs::read(&file).expect("read"), b"keep");
}

/// The test stands in for the browser: it starts the helper. A copy of `/proc` gives it the name of one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_ally_learns_whether_a_running_browser_has_the_extension() {
    use vigil_daemon::browsers::BrowserSurvey;
    use vigil_daemon::extension_watch::ExtensionLook;

    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut agent = world.enroll(&tmp.path().join("state")).await;
    let socket = tmp.path().join("browser.sock");
    let listener = browser_link::listen(&socket).expect("listen");
    let links = BrowserLinks::default();
    let link = serve_with(listener, &agent, links.clone());
    let proc = tmp.path().join("proc");
    for (pid, name) in [(1, "init"), (std::process::id(), "firefox")] {
        let dir = proc.join(pid.to_string());
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("stat"), format!("{pid} ({name}) S 1 1")).expect("write");
    }
    let look = |agent: &mut DaemonAgent, times: usize| {
        for _ in 0..times {
            let look = ExtensionLook::take(&proc, &links);
            agent.report_browsers(BrowserSurvey::from([("Firefox", None)]), Some(&look));
        }
    };
    let reports = || {
        let events = world.events().into_iter();
        let of_browsers = events.filter(|(kind, _)| kind.starts_with("BROWSER"));
        of_browsers.collect::<Vec<_>>()
    };

    beat(&world, &mut agent, UPTIME + 10, T0 + 10).await;
    look(&mut agent, 1);
    beat(&world, &mut agent, UPTIME + 20, T0 + 20).await;
    let unseen = json!({ "not_covered": {}, "extension": { "Firefox": "not_seen" } });
    let mut expected = vec![("BROWSERS_COVERED".to_owned(), unseen)];
    assert_eq!(reports(), expected);

    look(&mut agent, 20);
    beat(&world, &mut agent, UPTIME + 30, T0 + 30).await;
    let missing = json!({
        "not_covered": { "Firefox": "extension_missing" },
        "extension": { "Firefox": "missing" },
    });
    expected.push(("BROWSER_NOT_COVERED".to_owned(), missing));
    assert_eq!(reports(), expected);

    let (_helper, mut messages) = start_helper(&socket);
    next_message(&mut messages).await;
    look(&mut agent, 2);
    beat(&world, &mut agent, UPTIME + 40, T0 + 40).await;
    let connected = json!({
        "not_covered": {},
        "resolved": { "Firefox": "extension_connected" },
        "extension": { "Firefox": "connected" },
    });
    expected.push(("BROWSERS_COVERED".to_owned(), connected));
    assert_eq!(reports(), expected);

    // A restarted daemon remembers what it said.
    agent.stop();
    drop(agent);
    let state = tmp.path().join("state");
    let mut agent = world.restart(&state, T0 + 50).await.expect("restart");
    look(&mut agent, 1);
    beat(&world, &mut agent, UPTIME + 60, T0 + 60).await;
    assert_eq!(reports(), expected);
    link.abort();
}
