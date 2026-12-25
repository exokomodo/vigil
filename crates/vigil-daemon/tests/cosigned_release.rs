//! A device is released only by enough of the key holders it pinned, whatever the server says.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use std::path::Path;

use axum::Router;
use axum::routing::post;
use common::cosigned;
use common::{COSIGNER, T0, UPTIME, USER, World};
use serde_json::{Value, json};
use vigil_core::{
    CosignedEnvelope, CosignedKind, GrantScope, KeyHolderChange, ModeratorKeypair,
    ReleaseKeyHolders, SOLE_HOLDER_DELAY_SECS,
};
use vigil_daemon::{DaemonAgent, DaemonError, StateStore};
use vigil_server::db::{QuorumApprovalRecord, QuorumRequestRecord};

const CLEAN: &str = "CLEAN_UNENROLL";
const REFUSED: &str = "POLICY_ROLLBACK_ATTEMPT";

/// A server that answers every release request with `answer`, whether that is right or not.
async fn lying_server(answer: Value) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/api/v1/release/sync",
        post(move || async move { axum::Json(answer) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("listener");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (url, task)
}

/// Continue the device in `dir` with a server that answers `answer`, and ask it for a release.
async fn ask_lying_server(world: &World, dir: &Path, answer: Value) -> DaemonAgent {
    let (server_url, server) = lying_server(answer).await;
    let mut options = world.options(String::new());
    options.server_url = server_url;
    let mut agent = world
        .start_with(dir, options, 0, T0)
        .await
        .expect("restart");
    let released = agent.sync_release(T0).await.expect("sync");
    assert_eq!(released, agent.is_released());
    server.abort();
    agent
}

/// Enroll a device and let go of it, so that it can be continued with another server.
async fn enrolled(world: &World, dir: &Path) -> String {
    world.publish_policy(1);
    world.enroll(dir).await.device_id().to_owned()
}

/// The reasons why the device refused something, as it will report them.
fn refusals(dir: &Path) -> Vec<Value> {
    let saved = StateStore::open(dir).expect("open").load();
    let saved = serde_json::to_value(saved.expect("load").expect("state")).expect("json");
    let events = saved["outbox"]["events"].as_array().expect("events");
    events
        .iter()
        .filter(|e| e["kind"] == REFUSED)
        .map(|e| e["metadata"]["reason"].clone())
        .collect()
}

#[tokio::test]
async fn two_pinned_holders_release_the_device() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.publish_policy(1);
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    let release = cosigned::release(&device_id, (T0, T0 + 600));
    world.approve(&release);

    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60, now).await;
    assert!(report.expect("heartbeat").unenrolled);
    assert!(agent.is_released());
    assert_eq!(world.firewall.active_ruleset(), None);
    assert_eq!(world.device(&device_id).deadman_state, "unenrolled");
    let (kind, metadata) = world.events().remove(0);
    assert_eq!(kind, CLEAN);
    assert_eq!(metadata["release_id"], release.release_id);
}

#[tokio::test]
async fn a_grant_with_one_signature_releases_nothing_and_is_reported_once() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.publish_policy(1);
    let mut agent = world.enroll(tmp.path()).await;
    let device_id = agent.device_id().to_owned();
    world.grant(&device_id, "grt_release", GrantScope::Unenroll);
    // This server does not relay the grant any more. An earlier one would.
    let stored = world.state.db.list_active_grants(&device_id, T0);
    let stored = stored.expect("grants").remove(0);
    let entry = json!({
        "payload_jcs": stored.payload_jcs,
        "moderator_key_id": stored.moderator_key_id,
        "signature_ed25519": stored.signature_b64,
    });
    for minute in 1..=2 {
        let now = world.clock.advance(60);
        let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
        assert!(!report.expect("heartbeat").unenrolled);
    }
    drop(agent);

    let app = Router::new().route(
        "/api/v1/grants/active",
        axum::routing::get(move || async move {
            axum::Json(json!({ "grants": [entry], "server_unix_ts": T0 }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("listener");
    let mut options = world.options(String::new());
    options.server_url = format!("http://{}", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let agent = world.start_with(tmp.path(), options, 0, T0).await;
    let mut agent = agent.expect("restart");
    for _ in 0..2 {
        agent.sync_active_grants(T0).await.expect("sync");
        // This server does not know the request, as an earlier one.
        assert!(!agent.sync_release(T0).await.expect("no release"));
    }
    assert!(!agent.is_released());
    assert_eq!(agent.active_grants(), []);
    assert!(world.firewall.active_ruleset().is_some());
    server.abort();
    agent.checkpoint();
    drop(agent);
    assert_eq!(refusals(tmp.path()), ["grant_not_applied"]);
}

#[tokio::test]
async fn whatever_the_server_sends_the_device_checks_the_release_itself() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let device_id = enrolled(&world, tmp.path()).await;
    let (a, b) = (&world.moderator, &world.cosigner);
    let stranger = ModeratorKeypair::generate();
    let good = cosigned::release(&device_id, (T0, T0 + 600));
    let both = cosigned::sign_all(&good, &[a, b]);
    let edited = |edit: fn(&mut vigil_core::ReleaseGrant)| {
        let mut release = good.clone();
        edit(&mut release);
        cosigned::sign_all(&release, &[a, b])
    };
    let mut twice = cosigned::sign_all(&good, &[a]);
    twice.signatures.push(twice.signatures[0].clone());
    let mut renamed = cosigned::sign_all(&good, &[a]);
    let mut copy = renamed.signatures[0].clone();
    b.key_id().clone_into(&mut copy.moderator_key_id);
    renamed.signatures.push(copy);
    let mut changed = both.clone();
    changed.payload_jcs = edited(|r| r.expires_at += 1).payload_jcs;

    let mut expected = 0;
    for envelope in [
        cosigned::sign_all(&good, &[a]),
        twice,
        renamed,
        cosigned::sign_all(&good, &[a, &stranger]),
        cosigned::sign_all(&good, &[a, b, &stranger]),
        changed,
        edited(|r| r.device_id = "dev_other".to_owned()),
        edited(|r| r.threshold = 1),
        edited(|r| r.threshold = 3),
        edited(|r| r.holders_version = 2),
        edited(|r| r.expires_at = T0 + 15 * 86_400),
    ] {
        let answer = json!({ "key_holder_change": null, "release": envelope });
        let mut agent = ask_lying_server(&world, tmp.path(), answer).await;
        assert!(!agent.is_released());
        assert!(world.firewall.active_ruleset().is_some());
        agent.checkpoint();
        drop(agent);
        expected += 1;
        assert_eq!(refusals(tmp.path()).len(), expected);
    }

    // The signatures are good and the time is wrong, which is no sign of tampering.
    for envelope in [
        edited(|r| r.expires_at = T0 - 1),
        edited(|r| r.not_before = T0 + 1),
    ] {
        let answer = json!({ "key_holder_change": null, "release": envelope });
        let agent = ask_lying_server(&world, tmp.path(), answer).await;
        assert!(!agent.is_released());
        drop(agent);
        assert_eq!(refusals(tmp.path()).len(), expected);
    }
    // Something this version cannot read.
    let answer = json!({ "key_holder_change": null, "release": { "from": "the future" } });
    assert!(
        !ask_lying_server(&world, tmp.path(), answer)
            .await
            .is_released()
    );

    // The same device takes the right one, so the refusals above were not for another reason.
    let answer = json!({ "key_holder_change": null, "release": both });
    let (server_url, server) = lying_server(answer).await;
    let mut options = world.options(String::new());
    options.server_url = server_url;
    let agent = world.start_with(tmp.path(), options, 0, T0).await;
    let mut agent = agent.expect("restart");
    // That server takes no reports, so the release waits to be reported.
    let _ = agent.sync_release(T0).await;
    assert!(agent.is_released());
    assert_eq!(world.firewall.active_ruleset(), None);
    server.abort();
}

/// Store `change` as signed by each of `signers` and approved.
fn approve_change(
    world: &World,
    id: &str,
    change: &KeyHolderChange,
    signers: &[(&str, &ModeratorKeypair)],
) {
    let db = &world.state.db;
    db.create_quorum_request(&QuorumRequestRecord {
        id: id.to_owned(),
        device_id: change.device_id.clone(),
        user_id: USER.to_owned(),
        action: "change_key_holders".to_owned(),
        reason: change.reason.clone(),
        requested_by: signers[0].0.to_owned(),
        required_approvals: 2,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: T0,
        expires_at: T0 + 600,
        resolved_at: None,
    })
    .expect("request");
    for (moderator, key) in signers {
        let envelope = change.sign(key).expect("sign");
        db.add_quorum_approval(&QuorumApprovalRecord {
            quorum_id: id.to_owned(),
            moderator_id: (*moderator).to_owned(),
            moderator_key_id: key.key_id().to_owned(),
            grant_payload_jcs: Some(envelope.payload_jcs),
            signature_b64: Some(envelope.signatures[0].signature_ed25519.clone()),
            approved_at: T0,
        })
        .expect("signature");
    }
    db.resolve_quorum_request(id, "approved", None, T0)
        .expect("resolve");
}

/// Rewrite the state in `dir` as the previous version saved it.
fn downgrade_state(dir: &Path) {
    let path = dir.join("state.json");
    let saved = std::fs::read(&path).expect("read");
    let mut state: Value = serde_json::from_slice(&saved).expect("json");
    let fields = state.as_object_mut().expect("object");
    fields.insert("format".to_owned(), json!(1));
    fields.insert("grant_uses".to_owned(), json!({ "grt_used": T0 }));
    fields.remove("release_holders").expect("holders");
    fields.remove("refused_releases").expect("refusals");
    std::fs::write(&path, state.to_string()).expect("write");
}

#[tokio::test]
async fn a_device_from_an_earlier_version_goes_on_and_gets_a_second_holder_before_a_release() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let device_id = enrolled(&world, tmp.path()).await;
    downgrade_state(tmp.path());

    let agent = world.restart(tmp.path(), T0).await;
    let mut agent = agent.expect("the earlier state is read");
    assert_eq!(agent.device_id(), device_id);
    assert_eq!(agent.active_policy_version(), 1);
    let alone = ReleaseKeyHolders::from_single_key(world.moderator.public_key().clone());
    assert_eq!(agent.release_holders(), &alone);
    let saved = std::fs::read(tmp.path().join("state.json")).expect("read");
    let saved: Value = serde_json::from_slice(&saved).expect("json");
    assert_eq!(saved["format"], 2);
    assert_eq!(saved["grant_uses"], json!({ "grt_used": T0 }));

    // Neither one signature nor two release it, because the device trusts one key only.
    world.grant(&device_id, "grt_release", GrantScope::Unenroll);
    world.release(&device_id);
    let report = agent.send_heartbeat(0, T0).await.expect("heartbeat");
    assert!(!report.unenrolled);
    assert_eq!(world.device(&device_id).unenrolled_at, None);

    let keys = [&world.moderator, &world.cosigner];
    let change = cosigned::change(&device_id, &keys, 2, (T0, T0 + 600));
    let signers = [("mod_ally", keys[0]), (COSIGNER, keys[1])];
    approve_change(&world, "qrm_change", &change, &signers);
    agent.send_heartbeat(60, T0 + 60).await.expect("heartbeat");
    let holders = agent.release_holders().clone();
    assert_eq!(holders.version(), 2);
    assert_eq!(holders.keys().len(), 2);
    let wait_until = holders.release_not_before();
    assert!(wait_until >= T0 + SOLE_HOLDER_DELAY_SECS);

    // The new set survives a restart, and the wait with it.
    drop(agent);
    let mut release = cosigned::release(&device_id, (T0, wait_until));
    release.holders_version = 2;
    let early = json!({ "release": cosigned::sign_all(&release, &keys) });
    let agent = ask_lying_server(&world, tmp.path(), early).await;
    assert_eq!(agent.release_holders(), &holders);
    assert!(!agent.is_released());
    drop(agent);

    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    let mut release = cosigned::release(&device_id, (wait_until, wait_until + 600));
    release.holders_version = 2;
    world.approve(&release);
    world.clock.advance(wait_until - T0);
    let released = agent.sync_release(wait_until).await;
    assert!(released.expect("sync"));
}

#[tokio::test]
async fn the_holders_change_only_with_enough_signatures_and_never_go_back() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let device_id = enrolled(&world, tmp.path()).await;
    let (a, b) = (&world.moderator, &world.cosigner);
    let new = ModeratorKeypair::generate();
    let window = (T0, T0 + 600);
    let signed = |change: &KeyHolderChange, keys: &[&ModeratorKeypair]| {
        let mut envelope = change.sign(keys[0]).expect("sign");
        for key in &keys[1..] {
            envelope
                .add_signature(CosignedKind::KeyHolders, key)
                .expect("sign");
        }
        envelope
    };
    let first = cosigned::change(&device_id, &[a, &new], 2, window);
    let second = KeyHolderChange {
        version: 3,
        ..cosigned::change(&device_id, &[a, b], 2, window)
    };
    let refused: Vec<CosignedEnvelope> = vec![
        // One holder and the key that it adds.
        signed(&first, &[a, &new]),
        // The new key did not sign.
        signed(&first, &[a, b]),
        signed(&cosigned::change(&device_id, &[a, b], 1, window), &[a, b]),
        signed(&cosigned::change(&device_id, &[a], 2, window), &[a, b]),
        signed(&cosigned::change("dev_other", &[a, b], 2, window), &[a, b]),
        signed(&second, &[a, b]),
    ];
    for (i, envelope) in refused.iter().enumerate() {
        let answer = json!({ "key_holder_change": envelope, "release": null });
        let mut agent = ask_lying_server(&world, tmp.path(), answer).await;
        assert_eq!(agent.release_holders(), &world.holders(), "case {i}");
        agent.checkpoint();
        drop(agent);
        assert_eq!(refusals(tmp.path()).len(), i + 1);
    }

    let accepted = signed(&first, &[a, b, &new]);
    let answer = json!({ "key_holder_change": accepted, "release": null });
    let mut agent = ask_lying_server(&world, tmp.path(), answer.clone()).await;
    assert_eq!(agent.release_holders().version(), 2);
    assert_eq!(agent.release_holders().release_not_before(), 0);
    agent.checkpoint();
    drop(agent);

    // The same change again, and a release that the former holders signed.
    let old = cosigned::sign_all(&cosigned::release(&device_id, window), &[a, b]);
    let answer = json!({ "key_holder_change": accepted, "release": old });
    let agent = ask_lying_server(&world, tmp.path(), answer).await;
    assert_eq!(agent.release_holders().version(), 2);
    assert!(!agent.is_released());
}

#[tokio::test]
async fn the_pinned_moderator_has_to_be_a_holder() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut options = world.options(common::random());
    options.release_holders = cosigned::holders(&[&world.cosigner], 2);
    let result = world.start_with(tmp.path(), options, UPTIME, T0).await;
    assert!(matches!(result, Err(DaemonError::InvalidState(_))));
}
