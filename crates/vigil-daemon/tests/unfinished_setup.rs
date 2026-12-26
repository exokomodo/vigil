//! What the daemon says when a setup does not finish, and what it does afterwards.

#[expect(dead_code, reason = "the other tests use the rest")]
mod common;

use common::{ALLY, T0, UPTIME, USER, World, random};
use vigil_core::{ModeratorKeypair, PolicyBundle, StarterProfileKind, build_starter_policy};
use vigil_daemon::EnrollOptions;

fn policy(version: u64) -> PolicyBundle {
    PolicyBundle {
        policy_version: version,
        ..build_starter_policy(StarterProfileKind::Standard, "pol", USER, None, T0, 10)
    }
}

fn token(world: &World) -> String {
    let token = random();
    world
        .state
        .db
        .create_enrollment_token(&token, USER, ALLY, "TIER_2_HARDENED", T0 + 600)
        .expect("token");
    token
}

#[tokio::test]
async fn rules_that_ended_stop_the_setup_before_the_token_is_used() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let ended = PolicyBundle {
        not_before: T0 - 60,
        expires_at: T0 - 1,
        ..policy(1)
    };
    world.store_policy(&ended, &world.moderator);
    let options = world.options(token(&world));
    let refused = world
        .start_with(tmp.path(), options.clone(), UPTIME, T0)
        .await;
    let said = refused.err().expect("refused").to_string();
    assert!(said.contains("publish new rules"), "{said}");
    assert!(said.contains("was not used up"), "{said}");
    assert!(!said.contains("{\""), "{said}");
    assert!(
        world
            .state
            .db
            .list_devices(None)
            .expect("devices")
            .is_empty()
    );

    world.store_policy(&policy(2), &world.moderator);
    let agent = world.start_with(tmp.path(), options, UPTIME, T0).await;
    assert_eq!(agent.expect("enroll").active_policy_version(), 2);
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_named_with_the_cause() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    // A port that was free a moment ago, so nothing answers there.
    let unused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = unused.local_addr().expect("address");
    drop(unused);
    let options = EnrollOptions {
        server_url: format!("http://{address}"),
        ..world.options(token(&world))
    };
    let failed = world.start_with(tmp.path(), options, UPTIME, T0).await;
    let said = failed.err().expect("no server").to_string();
    assert!(said.contains("error sending request"), "{said}");
    assert!(said.to_lowercase().contains("refused"), "{said}");
}

#[tokio::test]
async fn a_setup_that_stops_after_the_token_was_used_says_what_to_do() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    // The server relays rules with a wrong signature, which only the device finds out.
    world.store_policy(&policy(1), &ModeratorKeypair::generate());
    let refused = world.try_enroll(tmp.path()).await;
    let said = refused.err().expect("refused").to_string();
    assert!(said.contains("did not finish"), "{said}");
    assert!(said.contains("needs no new token"), "{said}");
    let devices = world.state.db.list_devices(None).expect("devices");
    assert_eq!(devices.len(), 1);
    assert!(devices[0].setup_unfinished);

    // It is as the message says: started again without a token, the same device reports and gets its rules.
    let mut agent = world.restart(tmp.path(), T0).await.expect("restart");
    assert_eq!(agent.device_id(), devices[0].id);
    world.store_policy(&policy(2), &world.moderator);
    let now = world.clock.advance(60);
    agent.send_heartbeat(UPTIME, now).await.expect("heartbeat");
    assert_eq!(agent.active_policy_version(), 2);
    assert!(!world.device(&devices[0].id).setup_unfinished);
}

#[tokio::test]
async fn another_moderator_key_and_a_used_token_say_what_to_do() {
    let world = World::new().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let stranger = ModeratorKeypair::generate().public_key().clone();
    let token = token(&world);
    let options = world.options(token.clone());
    let wrong_key = EnrollOptions {
        release_holders: vigil_core::ReleaseKeyHolders::from_single_key(stranger.clone()),
        pinned_moderator_pk: stranger,
        ..options.clone()
    };
    let refused = world.start_with(tmp.path(), wrong_key, UPTIME, T0).await;
    let said = refused.err().expect("refused").to_string();
    assert!(said.contains("Compare the moderator key"), "{said}");
    assert!(said.contains("new token"), "{said}");

    let refused = world.start_with(tmp.path(), options, UPTIME, T0).await;
    let said = refused.err().expect("refused").to_string();
    assert!(
        said.contains("already used; ask the moderator for a new one"),
        "{said}"
    );
    assert!(!said.contains(&token), "{said}");
}
