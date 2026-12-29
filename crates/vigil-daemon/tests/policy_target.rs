//! A device applies only the policies that its moderator signed for it.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use common::{T0, UPTIME, World};
use serde_json::json;
use vigil_core::{
    GrantUses, ModeratorKeypair, PolicyBundle, StarterProfileKind, build_starter_policy,
};
use vigil_daemon::{DaemonAgent, StateStore};

const SITE: &str = "blocked.example.test";
const REFUSED: &str = "POLICY_ROLLBACK_ATTEMPT";

fn policy(version: u64, user: &str, device: Option<&str>) -> PolicyBundle {
    let device = device.map(str::to_owned);
    let mut policy =
        build_starter_policy(StarterProfileKind::Standard, "pol", user, device, T0, 10);
    policy.policy_version = version;
    if user == "usr_sam" {
        policy.domains.deny = vec![SITE.to_owned()];
    }
    policy
}

fn blocks_the_site(agent: &DaemonAgent) -> bool {
    let policy = agent.active_policy().expect("policy");
    policy.domains.deny.iter().any(|name| name == SITE)
}

/// Reasons of the refused policies that the server was told about.
fn refusals(world: &World) -> Vec<serde_json::Value> {
    let events = world.events().into_iter();
    events
        .filter(|(kind, _)| kind == REFUSED)
        .map(|(_, metadata)| metadata["reason"].clone())
        .collect()
}

async fn heartbeat(world: &World, agent: &mut DaemonAgent, minute: u64) -> bool {
    let now = world.clock.advance(60);
    let report = agent.send_heartbeat(UPTIME + 60 * minute, now).await;
    report.is_ok()
}

#[tokio::test]
async fn a_policy_for_another_user_or_device_is_refused_and_reported_once() {
    for (user, device) in [
        ("usr_alex", None),
        ("usr_alex", Some("dev_alex")),
        ("usr_sam", Some("dev_sam_phone")),
    ] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        world.store_policy(&policy(1, "usr_sam", None), &world.moderator);
        let mut agent = world.enroll(tmp.path()).await;

        world.store_policy(&policy(7, user, device), &world.moderator);
        assert!(!heartbeat(&world, &mut agent, 1).await);
        assert!(!heartbeat(&world, &mut agent, 2).await);
        assert_eq!(agent.active_policy_version(), 1);
        assert!(blocks_the_site(&agent));

        // Also after a restart, and it is not reported again.
        drop(agent);
        let mut agent = world.restart(tmp.path(), T0 + 120).await.expect("restart");
        assert!(!heartbeat(&world, &mut agent, 3).await);
        assert!(blocks_the_site(&agent));
        assert_eq!(refusals(&world), [json!("policy_for_another_device")]);

        world.store_policy(&policy(8, "usr_sam", None), &world.moderator);
        assert!(heartbeat(&world, &mut agent, 4).await);
        assert_eq!(agent.active_policy_version(), 8);
    }
}

#[tokio::test]
async fn a_first_policy_for_another_user_or_device_is_refused_and_reported_once() {
    for (user, device) in [
        ("usr_alex", None),
        ("usr_alex", Some("dev_alex")),
        ("usr_sam", Some("dev_sam_phone")),
    ] {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        world.store_policy(&policy(7, user, device), &world.moderator);
        let enrolled = world.try_enroll(tmp.path()).await;
        assert!(enrolled.is_err());

        // The device is enrolled all the same, without a policy, and does not take this one later either.
        let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
        assert!(agent.active_policy().is_none());
        assert!(!heartbeat(&world, &mut agent, 1).await);
        assert!(!heartbeat(&world, &mut agent, 2).await);
        assert!(agent.active_policy().is_none());
        assert_eq!(agent.active_policy_version(), 0);
        assert_eq!(refusals(&world), [json!("policy_for_another_device")]);

        world.store_policy(&policy(8, "usr_sam", None), &world.moderator);
        assert!(heartbeat(&world, &mut agent, 3).await);
        assert_eq!(agent.active_policy_version(), 8);
        assert!(blocks_the_site(&agent));
    }
}

#[tokio::test]
async fn a_policy_signed_with_another_key_is_reported() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.store_policy(&policy(1, "usr_sam", None), &world.moderator);
    let mut agent = world.enroll(tmp.path()).await;
    let stranger = ModeratorKeypair::generate();
    world.store_policy(&policy(2, "usr_sam", None), &stranger);
    assert!(!heartbeat(&world, &mut agent, 1).await);
    assert!(!heartbeat(&world, &mut agent, 2).await);
    assert_eq!(agent.active_policy_version(), 1);
    assert_eq!(refusals(&world), [json!("policy_not_applied")]);
}

/// Only the Linux daemon enforces `unlisted_sites`. `unlisted_sites.rs` tests that.
#[cfg(not(target_os = "linux"))]
mod without_unlisted_sites {
    use axum::routing::post;
    use axum::{Json, Router};
    use vigil_core::{UnlistedSites, UnlistedSitesMode};

    use super::*;

    fn listed_policy(version: u64) -> PolicyBundle {
        let mut listed = policy(version, "usr_sam", None);
        listed.unlisted_sites = Some(UnlistedSites {
            mode: UnlistedSitesMode::KnownSites,
            list_sha256: "a".repeat(64),
            starts_at: None,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        listed
    }

    /// A server that enrolls devices like the one at `real`, but without asking what they can enforce.
    async fn server_that_does_not_ask(real: String) -> String {
        let enroll = move |Json(mut request): Json<serde_json::Value>| {
            let url = format!("{real}/api/v1/enroll");
            async move {
                request["enforces_unlisted_sites"] = json!(true);
                let sent = reqwest::Client::new().post(url).json(&request).send().await;
                let answer = sent.expect("send").error_for_status().expect("enrolled");
                Json(answer.json::<serde_json::Value>().await.expect("json"))
            }
        };
        let app = Router::new().route("/api/v1/enroll", post(enroll));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
        url
    }

    #[tokio::test]
    async fn a_first_policy_with_unlisted_sites_is_refused_and_reported() {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        world.store_policy(&listed_policy(1), &world.moderator);
        // The server turns the device away, which leaves nothing behind.
        let refused = world.try_enroll(tmp.path()).await.err().expect("refused");
        let refused = refused.to_string();
        assert!(refused.contains("token was not used up"), "{refused}");

        // The device does not rely on that: another server may hand it the policy all the same.
        let mut options = world.options(world.enrollment_token());
        options.server_url = server_that_does_not_ask(options.server_url).await;
        let enrolled = world.start_with(tmp.path(), options, UPTIME, T0).await;
        let refused = enrolled.err().expect("refused");
        assert!(refused.to_string().contains("unlisted_sites"), "{refused}");

        // The device is enrolled all the same. It reports the refusal and takes the next policy that it can enforce.
        let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
        assert_eq!(agent.active_policy_version(), 0);
        assert!(!heartbeat(&world, &mut agent, 1).await);
        assert_eq!(agent.active_policy_version(), 0);
        assert_eq!(refusals(&world), [json!("policy_not_applied")]);
        world.store_policy(&policy(2, "usr_sam", None), &world.moderator);
        assert!(heartbeat(&world, &mut agent, 2).await);
        assert!(blocks_the_site(&agent));
    }

    #[tokio::test]
    async fn a_saved_policy_with_unlisted_sites_is_not_put_in_force() {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        world.store_policy(&policy(1, "usr_sam", None), &world.moderator);
        drop(world.enroll(tmp.path()).await);
        let listed = vigil_core::sign_policy(&listed_policy(2), &world.moderator).expect("sign");
        edit_state(tmp.path(), |state| state["policy"] = json!(listed));
        // As with every saved policy that cannot be verified, the daemon does not start without its rules.
        let refused = world.restart(tmp.path(), T0).await.err().expect("refused");
        assert!(refused.to_string().contains("unlisted_sites"), "{refused}");
    }

    #[tokio::test]
    async fn a_policy_with_unlisted_sites_is_refused_and_reported_and_the_old_one_stays() {
        let world = World::new().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        world.store_policy(&policy(1, "usr_sam", None), &world.moderator);
        let mut agent = world.enroll(tmp.path()).await;
        let listed = listed_policy(2);
        world.store_policy(&listed, &world.moderator);
        assert!(!heartbeat(&world, &mut agent, 1).await);
        assert!(!heartbeat(&world, &mut agent, 2).await);
        assert_eq!(agent.active_policy_version(), 1);
        assert!(blocks_the_site(&agent));
        assert_eq!(refusals(&world), [json!("policy_not_applied")]);

        world.store_policy(&policy(3, "usr_sam", None), &world.moderator);
        assert!(heartbeat(&world, &mut agent, 3).await);
        assert_eq!(agent.active_policy_version(), 3);
    }
}

#[tokio::test]
async fn a_state_file_without_a_user_learns_it_from_the_saved_policy() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.store_policy(&policy(1, "usr_sam", None), &world.moderator);
    drop(world.enroll(tmp.path()).await);
    edit_state(tmp.path(), |state| {
        state.as_object_mut().expect("object").remove("user_id");
        state
            .as_object_mut()
            .expect("object")
            .remove("refused_policy");
    });

    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    world.store_policy(&policy(2, "usr_alex", None), &world.moderator);
    assert!(!heartbeat(&world, &mut agent, 1).await);
    assert!(blocks_the_site(&agent));
}

#[tokio::test]
async fn a_saved_policy_for_another_device_gives_way_to_the_right_one() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.store_policy(&policy(3, "usr_sam", None), &world.moderator);
    drop(world.enroll(tmp.path()).await);
    let foreign = policy(9, "usr_alex", Some("dev_alex"));
    let foreign = vigil_core::sign_policy(&foreign, &world.moderator).expect("sign");
    edit_state(tmp.path(), |state| {
        state["policy"] = json!(foreign);
        state.as_object_mut().expect("object").remove("user_id");
    });

    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    assert!(!blocks_the_site(&agent));
    assert!(heartbeat(&world, &mut agent, 1).await);
    assert!(blocks_the_site(&agent));
    assert_eq!(agent.active_policy_version(), 3);
    assert_eq!(refusals(&world), [json!("policy_for_another_device")]);
    drop(agent);
    let saved = StateStore::open(tmp.path()).expect("open").load();
    let saved = saved.expect("load").expect("state");
    assert_eq!(saved.user_id.as_deref(), Some("usr_sam"));
}

/// The version of the policy that the browser extension is sent, if any.
fn version_for_browsers(agent: &DaemonAgent) -> Option<u64> {
    let state = agent.browser_state().borrow().clone();
    let message = state.to_message(&GrantUses::default(), 0).expect("message");
    let message: serde_json::Value = serde_json::from_slice(&message[4..]).expect("json");
    let payload = message["policy"]["payload_jcs"].as_str()?;
    let policy: PolicyBundle = serde_json::from_str(payload).expect("policy");
    Some(policy.policy_version)
}

#[tokio::test]
async fn a_saved_policy_for_another_user_is_not_handed_to_the_browser() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    world.store_policy(&policy(3, "usr_sam", None), &world.moderator);
    let agent = world.enroll(tmp.path()).await;
    assert_eq!(version_for_browsers(&agent), Some(3));
    drop(agent);
    let foreign = policy(9, "usr_alex", None);
    let foreign = vigil_core::sign_policy(&foreign, &world.moderator).expect("sign");
    edit_state(tmp.path(), |state| state["policy"] = json!(foreign));

    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    let enforced = agent.active_policy().expect("policy");
    assert_eq!(enforced.policy_version, 9, "better than none");
    assert_eq!(version_for_browsers(&agent), None);
    assert!(heartbeat(&world, &mut agent, 1).await);
    assert_eq!(version_for_browsers(&agent), Some(3));
}

fn edit_state(dir: &std::path::Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = dir.join("state.json");
    let text = std::fs::read(&path).expect("read");
    let mut state = serde_json::from_slice(&text).expect("json");
    edit(&mut state);
    std::fs::write(&path, state.to_string()).expect("write");
}
