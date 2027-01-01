//! Security refusal, CLI, status, and full lifecycle tests for `vigil-daemon offline-code` (F-011).
#![cfg(unix)]

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};

use common::{Link, T0, UPTIME, USER, World};
use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{
    Challenge, GrantScope, OfflineAction, OfflineError, OfflineSecret, TYPE_A, build_query,
    compute_response_code,
};
use vigil_daemon::browser_link::listen;
use vigil_daemon::offline_code::{
    OfflineAnswer, OfflineQuestion, ask_offline, offline_calls, serve_offline,
};
use vigil_daemon::state::{PauseState, read_saved};
use vigil_daemon::{DaemonAgent, DaemonError, DnsProxy};
use vigil_server::gaps::GapCover;

fn random_bytes<const N: usize>() -> [u8; N] {
    std::array::from_fn(|_| Uuid::new_v4().as_bytes()[0])
}

fn block_a_domain(world: &World) {
    let mut policy = vigil_core::build_starter_policy(
        vigil_core::StarterProfileKind::Standard,
        "pol",
        USER,
        None,
        T0,
        10,
    );
    policy.policy_version = 1;
    policy.domains.deny = vec!["blocked.example.test".to_owned()];
    world.store_policy(&policy, &world.moderator);
}

async fn proxy_opens(proxy: &DnsProxy, domain: &str, now: u64) -> bool {
    let query = build_query(7, domain, TYPE_A).expect("query");
    let answer = proxy.handle_query(&query, now).await;
    answer.expect("answer")[3] % 16 == 0
}

fn secret_for(world: &World, device_id: &str) -> OfflineSecret {
    let device = world.device(device_id);
    world
        .state
        .db
        .decrypt_device_offline_secret(&device)
        .expect("offline secret")
}

/// Runs `vigil-daemon offline-code --socket <socket> <args...>` with optional stdin.
async fn run_cli(socket: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vigil-daemon"));
    cmd.args(["offline-code", "--socket"])
        .arg(socket)
        .args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn vigil-daemon");
    if let Some(data) = stdin_data {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(data.as_bytes()).await.expect("write stdin");
        stdin.shutdown().await.expect("close stdin");
    }
    child.wait_with_output().await.expect("wait vigil-daemon")
}

/// Spawns an offline-code Unix socket backed by a shared `DaemonAgent` and controllable clock.
fn spawn_offline_socket(
    socket: &Path,
    agent: Arc<Mutex<DaemonAgent>>,
    clock: Arc<Mutex<(u64, u64)>>,
) -> (JoinHandle<()>, JoinHandle<()>) {
    let (tx, mut rx) = offline_calls();
    let listener = listen(socket).expect("listen offline socket");
    let server_task = tokio::spawn(serve_offline(listener, tx));
    let agent_task = tokio::spawn(async move {
        while let Some(call) = rx.recv().await {
            let (mono, wall) = *clock.lock().expect("clock");
            agent
                .lock()
                .expect("agent")
                .take_offline_call(call, mono, wall);
        }
    });
    (server_task, agent_task)
}

async fn enroll_offline_agent(
    world: &World,
    state_dir: &Path,
) -> (DaemonAgent, String, OfflineSecret) {
    block_a_domain(world);
    let mut agent = world.enroll(state_dir).await;
    let device_id = agent.device_id().to_owned();
    let secret = secret_for(world, &device_id);
    world.clock.set(T0 + 10);
    agent
        .send_heartbeat(UPTIME + 10, T0 + 10)
        .await
        .expect("initial heartbeat");
    (agent, device_id, secret)
}

#[tokio::test]
async fn unenrolled_and_missing_secret_devices_are_refused() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. CLI refuses cleanly when no daemon is running / enrolled.
    let missing_sock = tmp.path().join("offline.sock");
    let out = run_cli(&missing_sock, &[], None).await;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no answer from the daemon"),
        "expected clean refusal: {stderr}"
    );

    // 2. Unenrolled state directory refuses startup without token.
    let empty_dir = tmp.path().join("empty");
    let start_err = world.restart(&empty_dir, T0).await;
    assert!(matches!(start_err, Err(DaemonError::InvalidState(_))));

    // 3. State file with empty or corrupted offline secret is refused cleanly.
    let bad_dir = tmp.path().join("bad-secret");
    let agent = world.enroll(&bad_dir).await;
    drop(agent);
    let state_path = bad_dir.join("state.json");
    let mut raw: Value =
        serde_json::from_slice(&std::fs::read(&state_path).expect("read")).expect("json");
    raw["offline_secret_b64"] = Value::String(String::new());
    std::fs::write(&state_path, serde_json::to_vec(&raw).expect("ser")).expect("write");
    let missing_secret_err = world.restart(&bad_dir, T0 + 10).await;
    assert!(matches!(
        missing_secret_err,
        Err(DaemonError::Offline(OfflineError::InvalidSecret(_)))
    ));
}

#[tokio::test]
async fn cli_refuses_wrong_codes_and_enforces_rate_limit() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("offline.sock");
    let (agent, device_id, secret) = enroll_offline_agent(&world, &tmp.path().join("state")).await;

    let clock = Arc::new(Mutex::new((UPTIME + 100, T0 + 100)));
    let shared_agent = Arc::new(Mutex::new(agent));
    let (server_task, agent_task) =
        spawn_offline_socket(&socket, Arc::clone(&shared_agent), Arc::clone(&clock));

    // Redeeming before any challenge is displayed is refused (`no_challenge`).
    let no_chal = run_cli(&socket, &["--code", "2-0000-0000", "--json"], None).await;
    assert!(!no_chal.status.success());
    let no_chal_json: Value = serde_json::from_slice(&no_chal.stdout).expect("json");
    assert_eq!(no_chal_json["code"], "no_challenge");

    // Repeated challenge requests return the SAME pending challenge.
    let c1_out = run_cli(&socket, &["--challenge", "--json"], None).await;
    assert!(c1_out.status.success());
    let c1_json: Value = serde_json::from_slice(&c1_out.stdout).expect("json");
    assert_eq!(c1_json["device_id"], device_id);
    assert_eq!(c1_json["counter"], 1);
    let chal1_str = c1_json["challenge"].as_str().expect("challenge").to_owned();
    let chal1 = Challenge::parse(&chal1_str).expect("valid challenge");

    let c1_repeat = run_cli(&socket, &["--json"], None).await;
    let c1_repeat_json: Value = serde_json::from_slice(&c1_repeat.stdout).expect("json");
    assert_eq!(c1_repeat_json["challenge"], chal1_str);

    // Five wrong codes are refused and NEVER echo the typed input.
    let other_key = OfflineSecret::from_bytes(random_bytes());
    let wrong_key_code =
        compute_response_code(&other_key, &device_id, &chal1, OfflineAction::Pause1h);
    let wrong_device_code =
        compute_response_code(&secret, "dev_other_device", &chal1, OfflineAction::Pause1h);
    for (label, bad) in [
        ("zero_mac", "2-0000-0000"),
        ("malformed_input", "typed-sentinel-value"),
        ("invalid_action", "9-AAAA-BBBB"),
        ("wrong_key", wrong_key_code.as_str()),
        ("wrong_device", wrong_device_code.as_str()),
    ] {
        let out = run_cli(&socket, &["--code", bad, "--json"], None).await;
        assert!(!out.status.success(), "must refuse {label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("typed-sentinel-value"), "{stdout}");
        let json: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(json["code"], "wrong_code", "{label}: {json}");
    }

    // 6th attempt within an hour is rate-limited even with the RIGHT code.
    let valid_code1 = compute_response_code(&secret, &device_id, &chal1, OfflineAction::Captive15m);
    let limited = run_cli(&socket, &["--code", &valid_code1, "--json"], None).await;
    assert!(!limited.status.success());
    let limited_json: Value = serde_json::from_slice(&limited.stdout).expect("json");
    assert_eq!(limited_json["status"], "rate_limited");
    assert!(limited_json["retry_after_secs"].as_u64().unwrap_or(0) > 0);

    // Empty stdin code is refused cleanly.
    let empty_out = run_cli(&socket, &["--code", "-"], Some("   \n")).await;
    assert!(!empty_out.status.success());

    server_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn cli_refuses_foreign_superseded_and_replayed_challenges_and_accepts_stdin_code() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket = tmp.path().join("offline.sock");
    let (agent, device_id, secret) = enroll_offline_agent(&world, &tmp.path().join("state")).await;
    let proxy = agent.dns_proxy();

    let clock = Arc::new(Mutex::new((UPTIME + 100, T0 + 100)));
    let shared_agent = Arc::new(Mutex::new(agent));
    let (server_task, agent_task) =
        spawn_offline_socket(&socket, Arc::clone(&shared_agent), Arc::clone(&clock));

    let c1_json: Value =
        serde_json::from_slice(&run_cli(&socket, &["--json"], None).await.stdout).expect("json");
    let chal1_str = c1_json["challenge"].as_str().expect("chal1").to_owned();
    let chal1 = Challenge::parse(&chal1_str).expect("parse chal1");
    let valid_code1 = compute_response_code(&secret, &device_id, &chal1, OfflineAction::Captive15m);

    // Challenge for another device is refused (`other_device`).
    let foreign_chal = Challenge::next("dev_foreign", 0).expect("foreign");
    let foreign = run_cli(
        &socket,
        &[
            "--code",
            &valid_code1,
            "--for-challenge",
            &foreign_chal.encode(),
            "--json",
        ],
        None,
    )
    .await;
    assert!(!foreign.status.success());
    let foreign_json: Value = serde_json::from_slice(&foreign.stdout).expect("json");
    assert_eq!(foreign_json["code"], "other_device");

    // Issuing a fresh challenge supersedes chal1 (`expired_challenge`).
    let c2_json: Value = serde_json::from_slice(
        &run_cli(&socket, &["--new-challenge", "--json"], None)
            .await
            .stdout,
    )
    .expect("json");
    assert_eq!(c2_json["counter"], 2);
    let chal2_str = c2_json["challenge"].as_str().expect("chal2").to_owned();
    let chal2 = Challenge::parse(&chal2_str).expect("parse chal2");

    let superseded = run_cli(
        &socket,
        &[
            "--code",
            &valid_code1,
            "--for-challenge",
            &chal1_str,
            "--json",
        ],
        None,
    )
    .await;
    assert!(!superseded.status.success());
    let superseded_json: Value = serde_json::from_slice(&superseded.stdout).expect("json");
    assert_eq!(superseded_json["code"], "expired_challenge");

    // Valid code for chal2 via stdin (`--code -`) opens filtering immediately.
    let valid_code2 = compute_response_code(&secret, &device_id, &chal2, OfflineAction::Captive15m);
    assert!(!proxy_opens(&proxy, "blocked.example.test", T0 + 100).await);
    let accepted = run_cli(
        &socket,
        &["--code", "-", "--json"],
        Some(&format!("{valid_code2}\n")),
    )
    .await;
    assert!(accepted.status.success());
    let accepted_json: Value = serde_json::from_slice(&accepted.stdout).expect("json");
    assert_eq!(accepted_json["status"], "accepted");
    assert_eq!(accepted_json["action"], "captive_15m");
    assert_eq!(accepted_json["duration_secs"], 900);
    assert!(proxy_opens(&proxy, "blocked.example.test", T0 + 100).await);

    // Replaying chal2's code is refused both explicitly and implicitly.
    let replay_explicit = run_cli(
        &socket,
        &[
            "--code",
            &valid_code2,
            "--for-challenge",
            &chal2_str,
            "--json",
        ],
        None,
    )
    .await;
    assert!(!replay_explicit.status.success());
    let replay_json: Value = serde_json::from_slice(&replay_explicit.stdout).expect("json");
    assert_eq!(replay_json["code"], "replayed");

    let replay_implicit = run_cli(&socket, &["--code", &valid_code2, "--json"], None).await;
    assert!(!replay_implicit.status.success());
    let replay_implicit_json: Value =
        serde_json::from_slice(&replay_implicit.stdout).expect("json");
    assert_eq!(replay_implicit_json["code"], "no_challenge");

    server_task.abort();
    agent_task.abort();
}

fn redeem_fresh(
    agent: &mut DaemonAgent,
    secret: &OfflineSecret,
    device_id: &str,
    action: OfflineAction,
    wall_now: u64,
    mono: u64,
) -> (Challenge, String) {
    let trusted_now = agent.check_clock(mono, wall_now).trusted_now();
    let chal = agent.current_offline_challenge(true).expect("chal");
    let code = compute_response_code(secret, device_id, &chal, action);
    agent
        .redeem_offline_code(&chal, &code, trusted_now, mono)
        .expect("redeem");
    agent.follow_pause(mono, wall_now);
    (chal, code)
}

#[tokio::test]
async fn valid_code_pauses_filtering_keeps_reporting_and_survives_sync_and_restart() {
    let mut world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let (mut agent, device_id, secret) = enroll_offline_agent(&world, &state_dir).await;
    world.set_link(Link::Down).await;

    let redeem_at = T0 + 1_000;
    let redeem_mono = UPTIME + 1_000;
    // Trusted time trails wall time by ANCHOR_MARGIN_SECS (2s) after the heartbeat anchor.
    let trusted_at = agent.check_clock(redeem_mono, redeem_at).trusted_now();

    // Redeem 15m code, then 1h code (extends), then 15m code (must NOT shorten).
    let redeem = |agent: &mut DaemonAgent, action, delta| {
        redeem_fresh(
            agent,
            &secret,
            &device_id,
            action,
            redeem_at + delta,
            redeem_mono + delta,
        )
    };
    redeem(&mut agent, OfflineAction::Captive15m, 0);
    assert!(proxy_opens(&agent.dns_proxy(), "blocked.example.test", trusted_at).await);
    assert!(!proxy_opens(&agent.dns_proxy(), "dns.google", trusted_at).await);

    redeem(&mut agent, OfflineAction::Pause1h, 10);
    let expected_until = trusted_at + 10 + 3_600;
    assert_eq!(agent.pause(), PauseState::Until(expected_until));

    let (chal3, code3) = redeem(&mut agent, OfflineAction::Captive15m, 20);
    assert_eq!(agent.pause(), PauseState::Until(expected_until));

    // Saved state & linux_status immediately show the running pause.
    let saved = read_saved(&state_dir).expect("read").expect("state");
    assert_eq!(saved.pause, PauseState::Until(expected_until));
    assert!(saved.offline_pause.is_some());
    assert!(matches!(
        vigil_daemon::linux_status::Device::read(&state_dir),
        vigil_daemon::linux_status::Device::Enrolled(enrolled)
            if enrolled.pause == PauseState::Until(expected_until)
    ));

    // Offline pause survives a daemon restart while still offline; pre-restart challenges stay invalid.
    agent.stop();
    drop(agent);
    let mut agent = world
        .restart(&state_dir, redeem_at + 100)
        .await
        .expect("restart");
    assert!(proxy_opens(&agent.dns_proxy(), "blocked.example.test", redeem_at + 100).await);
    assert_eq!(agent.pause(), PauseState::Until(expected_until));
    assert!(matches!(
        agent.redeem_offline_code(&chal3, &code3, redeem_at + 100, 10),
        Err(DaemonError::Offline(OfflineError::ReplayDetected { .. }))
    ));

    // Connectivity returns: firewall tamper is remediated & reported, grant sync keeps offline pause,
    // and OFFLINE_UNLOCK_USED is delivered to the server.
    world.firewall.simulate_tamper_flush();
    world.set_link(Link::Up).await;
    world.grant(
        &device_id,
        "grt_unrelated",
        GrantScope::AllowDomain("other.example.test".to_owned()),
    );
    let hb_at = redeem_at + 300;
    world.clock.set(hb_at);
    let report = agent.send_heartbeat(300, hb_at).await.expect("heartbeat");
    assert!(report.firewall_tamper_remediated);
    assert!(proxy_opens(&agent.dns_proxy(), "blocked.example.test", hb_at).await);

    let events = world.events();
    let offline_events: Vec<_> = events
        .iter()
        .filter(|(kind, _)| kind == "OFFLINE_UNLOCK_USED")
        .collect();
    assert_eq!(offline_events.len(), 3);
    assert_eq!(offline_events[0].1["action"], "captive_15m");
    assert_eq!(offline_events[1].1["action"], "pause_1h");
    assert!(
        events
            .iter()
            .any(|(kind, _)| kind == "FIREWALL_RULE_TAMPER")
    );

    let running = world.state.db.running_pauses(USER, hb_at).expect("running");
    assert!(
        running
            .pauses
            .iter()
            .any(|p| p.device_id == device_id && p.kind == GapCover::Pause && p.given.is_none())
    );

    // Once trusted time passes expiry, blocking resumes automatically and wall rollback cannot resurrect it.
    let after_expiry = expected_until + 10;
    let after_mono = 300 + (after_expiry - hb_at);
    agent.check_clock(after_mono, after_expiry);
    agent.follow_pause(after_mono, after_expiry);
    assert!(!proxy_opens(&agent.dns_proxy(), "blocked.example.test", after_expiry).await);
    assert_eq!(agent.pause(), PauseState::None);
    assert!(
        read_saved(&state_dir)
            .expect("read")
            .expect("state")
            .offline_pause
            .is_none()
    );

    let health = agent.check_clock(after_mono + 5, redeem_at + 100);
    assert!(health.is_tampered());
    assert!(!proxy_opens(&agent.dns_proxy(), "blocked.example.test", redeem_at + 100).await);
}

#[tokio::test]
async fn clock_tamper_blocks_offline_code_redemption_and_queues_clock_tamper_event() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let socket = tmp.path().join("offline.sock");
    let (agent, device_id, secret) = enroll_offline_agent(&world, &state_dir).await;
    let proxy = agent.dns_proxy();

    let clock = Arc::new(Mutex::new((UPTIME + 100, T0 + 100)));
    let shared_agent = Arc::new(Mutex::new(agent));
    let (server_task, agent_task) =
        spawn_offline_socket(&socket, Arc::clone(&shared_agent), Arc::clone(&clock));

    let OfflineAnswer::Challenge {
        challenge: chal_str,
        ..
    } = ask_offline(&socket, &OfflineQuestion::Challenge { new: false })
        .await
        .expect("challenge")
    else {
        panic!("expected challenge");
    };
    let chal = Challenge::parse(&chal_str).expect("parse");
    let valid_code = compute_response_code(&secret, &device_id, &chal, OfflineAction::Pause1h);

    // Roll system wall clock backwards by 1 hour before redeeming.
    *clock.lock().expect("clock") = (UPTIME + 110, T0 - 3_500);
    let refused = ask_offline(
        &socket,
        &OfflineQuestion::Redeem {
            code: valid_code,
            challenge: None,
        },
    )
    .await
    .expect("answer");
    assert!(matches!(
        &refused,
        OfflineAnswer::Refused { code, .. } if code == "clock_tampered"
    ));

    assert!(!proxy_opens(&proxy, "blocked.example.test", T0 + 110).await);
    let saved = read_saved(&state_dir).expect("read").expect("state");
    assert!(
        saved
            .outbox
            .next_batch()
            .events
            .iter()
            .any(|e| e.kind == vigil_core::TamperEventKind::ClockTamper)
    );

    server_task.abort();
    agent_task.abort();
}

#[tokio::test]
async fn released_device_refuses_offline_challenge_and_redemption() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let socket = tmp.path().join("offline.sock");

    let mut agent = world.enroll(&state_dir).await;
    let device_id = agent.device_id().to_owned();
    let secret = secret_for(&world, &device_id);
    let chal = agent.current_offline_challenge(false).expect("challenge");
    let code = compute_response_code(&secret, &device_id, &chal, OfflineAction::Pause1h);

    world.release(&device_id);
    world.clock.set(T0 + 20);
    let report = agent
        .send_heartbeat(UPTIME + 20, T0 + 20)
        .await
        .expect("release heartbeat");
    assert!(report.unenrolled);

    let clock = Arc::new(Mutex::new((UPTIME + 30, T0 + 30)));
    let shared_agent = Arc::new(Mutex::new(agent));
    let (server_task, agent_task) =
        spawn_offline_socket(&socket, Arc::clone(&shared_agent), Arc::clone(&clock));

    let chal_refused = ask_offline(&socket, &OfflineQuestion::Challenge { new: false })
        .await
        .expect("answer");
    assert!(matches!(
        &chal_refused,
        OfflineAnswer::Refused { code, .. } if code == "released"
    ));

    let redeem_refused = ask_offline(
        &socket,
        &OfflineQuestion::Redeem {
            code,
            challenge: Some(chal.encode()),
        },
    )
    .await
    .expect("answer");
    assert!(matches!(
        &redeem_refused,
        OfflineAnswer::Refused { code, .. } if code == "released"
    ));

    server_task.abort();
    agent_task.abort();
}
