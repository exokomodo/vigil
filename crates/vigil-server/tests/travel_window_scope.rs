//! Only a grant whose parsed scope is `travel_window` suspends the dead-man's switch.

use std::sync::Arc;

use vigil_core::{GrantScope, OfflineSecret, ServerKeypair, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, UnlockGrantRecord};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key};

const T0: u64 = 1_797_600_000;
const DEVICE: &str = "dev_target";
const GRACE: u64 = 3_600;

/// Sweep one overdue device holding active grants with the given stored scopes.
/// Returns its resulting state and the number of alerts sent.
async fn sweep_with_scopes(scopes: &[&str]) -> (String, usize) {
    let db = Database::open_in_memory(generate_master_key()).expect("open db");
    let password = uuid::Uuid::new_v4().simple().to_string();
    db.create_moderator(
        "mod_1",
        "ally@example.org",
        "Ally",
        &password,
        "pk",
        "kid",
        T0,
    )
    .expect("moderator");
    db.create_user("usr_1", "Sam", None, T0).expect("user");
    db.assign_moderator("mod_1", "usr_1", "primary", T0)
        .expect("assign");
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: "usr_1",
        name: DEVICE,
        platform: "linux",
        device_pk_b64: "pk",
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: GRACE,
        enrolled_at: T0,
    })
    .expect("device");
    let changed = db.set_device_deadman_state(DEVICE, "healthy", None);
    assert!(changed.expect("state"));
    for (index, scope_json) in scopes.iter().enumerate() {
        db.insert_unlock_grant(&UnlockGrantRecord {
            id: format!("grt_{index}"),
            device_id: DEVICE.to_owned(),
            moderator_id: "mod_1".to_owned(),
            scope_json: (*scope_json).to_owned(),
            reason: "test".to_owned(),
            not_before: T0,
            expires_at: T0 + 10 * GRACE,
            payload_jcs: "{}".to_owned(),
            moderator_key_id: "kid".to_owned(),
            signature_b64: "sig".to_owned(),
            revoked_at: None,
            created_at: T0,
        })
        .expect("grant");
    }

    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0 + GRACE + 1)),
        dispatcher,
    );

    sweep_deadman_switch(&state).await.expect("sweep");
    let device = state.db.get_device(DEVICE).expect("query").expect("device");
    (device.deadman_state, notifier.snapshot().len())
}

fn scope_json(scope: &GrantScope) -> String {
    serde_json::to_string(scope).expect("scope json")
}

#[tokio::test]
async fn travel_window_grant_suspends_the_alert() {
    let travel = scope_json(&GrantScope::TravelWindow);
    assert_eq!(
        sweep_with_scopes(&[&travel]).await,
        ("travel".to_owned(), 0)
    );
}

#[tokio::test]
async fn other_scope_containing_the_text_does_not_suspend_the_alert() {
    for scope in [
        GrantScope::AllowDomain("travel_window.example".to_owned()),
        GrantScope::AllowApp("org.example.travel_window".to_owned()),
    ] {
        assert_eq!(
            sweep_with_scopes(&[&scope_json(&scope)]).await,
            ("missing".to_owned(), 1),
            "{scope:?}"
        );
    }
}

#[tokio::test]
async fn unparseable_scope_does_not_suspend_the_alert() {
    for stored in [
        "travel_window",
        r#""travel_window""#,
        r#"{"type":"travel_window_v2"}"#,
        r#"{"type":"travel_window""#,
    ] {
        assert_eq!(
            sweep_with_scopes(&[stored]).await,
            ("missing".to_owned(), 1),
            "{stored}"
        );
    }
}

#[tokio::test]
async fn unparseable_scope_does_not_hide_a_travel_window_grant() {
    let travel = scope_json(&GrantScope::TravelWindow);
    assert_eq!(
        sweep_with_scopes(&["not json", &travel]).await,
        ("travel".to_owned(), 0)
    );
}
