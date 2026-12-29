//! What an ally needs to set somebody up from the console alone: another moderator with a role, first rules that a
//! browser signed, another way to be alerted, and whether protection works.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret, PolicyBundle,
    ProtectionTier, ServerKeypair, StarterProfileKind, TelemetryCounters, build_starter_policy,
    sign_device_request, sign_heartbeat, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const ALLY: &str = "mod_ally";
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    app: Router,
    ally_key: ModeratorKeypair,
    device_key: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness_at(now: u64) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let ally_key = ModeratorKeypair::generate();
    for (id, key) in [(ALLY, &ally_key), (STRANGER, &ModeratorKeypair::generate())] {
        let key = key.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 400 * DAY)
            .expect("session");
    }
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(now)),
        AlertDispatcher::new(),
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        app,
        ally_key,
        device_key: DeviceKeypair::generate(),
    }
}

fn harness() -> Harness {
    harness_at(T0)
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn call(
        &self,
        session: &str,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/mod/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await
    }

    async fn get(&self, session: &str, path: &str) -> (StatusCode, Value) {
        self.call(session, "GET", path, Value::Null).await
    }

    async fn add_person(&self) -> String {
        let body = json!({ "display_name": "Sam" });
        let (status, user) = self.call(ALLY, "POST", "users", body).await;
        assert_eq!(status, StatusCode::CREATED);
        user["id"].as_str().expect("id").to_owned()
    }

    /// A computer that the ally enrolled.
    fn add_device(&self, id: &str, user: &str) {
        let db = &self.state.db;
        db.create_device(&NewDevice {
            id,
            user_id: user,
            name: id,
            platform: "linux",
            device_pk_b64: &self.device_key.public_key().to_base64url(),
            offline_secret: &OfflineSecret::from_bytes([7; 32]),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
        let ally = db.get_moderator_by_id(ALLY).expect("query").expect("ally");
        db.record_device_pin(id, &ally, T0).expect("pin");
    }

    async fn publish(&self, user: &str, change: impl FnOnce(&mut PolicyBundle)) {
        let kind = StarterProfileKind::Standard;
        let mut policy = build_starter_policy(kind, random(), user, None, T0, 90);
        change(&mut policy);
        let envelope = sign_policy(&policy, &self.ally_key).expect("sign");
        let body = serde_json::to_value(&envelope).expect("json");
        let (status, answer) = self.call(ALLY, "POST", "policies", body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }

    async fn heartbeat(&self, device: &str, now: u64, seq: u64, version: u64, health: HealthFlags) {
        let payload = HeartbeatPayload {
            device_id: device.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: seq * 900,
            active_policy_version: version,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "test".to_owned(),
            client_version: "0.0.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: health,
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let signed = sign_heartbeat(payload, &self.device_key).expect("sign");
        let body = serde_json::to_vec(&signed).expect("json");
        let path = "/api/v1/heartbeat";
        let signature = sign_device_request(&self.device_key, "POST", path, now, &body);
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        let (status, answer) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// What the ally sees of the only device: heartbeat, rules, DNS, state and the verdict.
    async fn readiness(&self) -> Value {
        let (status, list) = self.get(ALLY, "readiness").await;
        assert_eq!(status, StatusCode::OK);
        let list = list.as_array().expect("list");
        assert_eq!(list.len(), 1);
        let d = &list[0];
        json!([
            d["heartbeat_received"],
            d["policy"],
            d["dns_answering"],
            d["deadman_state"],
            d["ready"]
        ])
    }
}

#[tokio::test]
async fn an_ally_registers_another_and_gives_them_a_role() {
    let h = harness();
    let user = h.add_person().await;
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key();
    let new = json!({
        "email": "kim@example.test", "display_name": "Kim",
        "password": random(), "signing_pk_b64": key.to_base64url(),
    });
    let (status, answer) = h.call("nobody", "POST", "register", new.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    let (status, answer) = h.call(ALLY, "POST", "register", new).await;
    assert_eq!(status, StatusCode::CREATED);
    let kim = answer["moderator"]["id"].as_str().expect("id").to_owned();

    let path = format!("users/{user}/moderators");
    let ally = json!({ "moderator_id": ALLY, "display_name": ALLY, "role": "primary" });
    // An account alone gives access to nobody.
    assert_eq!(h.get(ALLY, &path).await, (StatusCode::OK, json!([ally])));

    let role = json!({ "moderator_id": kim, "user_id": user, "role": "backup" });
    let (status, _) = h.call(STRANGER, "POST", "assignments", role.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h.call(ALLY, "POST", "assignments", role).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, listed) = h.get(ALLY, &path).await;
    let kim = json!({ "moderator_id": kim, "display_name": "Kim", "role": "backup" });
    let listed = listed.as_array().expect("list");
    assert!(listed.len() == 2 && listed.contains(&ally) && listed.contains(&kim));
}

#[tokio::test]
async fn only_an_assigned_moderator_sees_who_else_there_is() {
    let h = harness();
    let path = format!("users/{}/moderators", h.add_person().await);
    assert_eq!(h.get("nobody", &path).await.0, StatusCode::UNAUTHORIZED);
    let (status, answer) = h.get(STRANGER, &path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!answer.to_string().contains(ALLY));
}

#[tokio::test]
async fn the_server_takes_rules_that_a_browser_signed_and_no_changed_ones() {
    let kat: Value =
        serde_json::from_str(include_str!("../testdata/starter_rules_kat.json")).expect("json");
    let seed = kat["seed_hex"].as_str().expect("seed");
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    let keypair = ModeratorKeypair::from_secret_bytes(&seed.try_into().expect("32 bytes"));
    let key = keypair.public_key();
    for case in kat["signed"].as_array().expect("cases") {
        let h = harness_at(kat["now"].as_u64().expect("time"));
        let db = &h.state.db;
        db.create_moderator(
            "m",
            "m",
            "m",
            &random(),
            &key.to_base64url(),
            key.key_id(),
            T0,
        )
        .expect("moderator");
        db.create_moderator_session("m", "m", T0, T0 + 400 * DAY)
            .expect("session");
        let user = kat["user_id"].as_str().expect("user");
        db.create_user_with_primary(user, "Sam", None, "m", T0)
            .expect("user");

        let mut changed = case["envelope"].clone();
        let payload = changed["payload_jcs"].as_str().expect("payload");
        changed["payload_jcs"] = payload.replace("\"strict\"", "\"off\"").into();
        assert_ne!(changed, case["envelope"]);
        let (status, _) = h.call("m", "POST", "policies", changed).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let envelope = case["envelope"].clone();
        let (status, answer) = h.call("m", "POST", "policies", envelope).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }
}

#[tokio::test]
async fn a_new_alert_channel_takes_the_place_of_an_old_one() {
    let h = harness();
    let add = |topic: &str| {
        json!({
            "kind": "ntfy", "min_severity": "WARN",
            "config": { "base_url": "https://203.0.113.10", "topic": topic },
        })
    };
    let mut ids = Vec::new();
    for topic in ["old", "new"] {
        let (status, channel) = h.call(ALLY, "PUT", "alerts/channels", add(topic)).await;
        assert_eq!(status, StatusCode::OK, "{channel}");
        ids.push(channel["id"].as_str().expect("id").to_owned());
    }
    let old = format!("alerts/channels/{}", ids[0]);
    let off = json!({ "enabled": false });
    let (status, _) = h.call(STRANGER, "PATCH", &old, off.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.call(ALLY, "PATCH", &old, off).await.0, StatusCode::OK);
    let (_, channels) = h.get(ALLY, "alerts/channels").await;
    for channel in channels.as_array().expect("list") {
        assert_eq!(channel["enabled"], channel["id"] == ids[1].as_str());
    }
}

#[tokio::test]
async fn a_device_is_ready_once_every_check_passed() {
    let h = harness();
    let user = h.add_person().await;
    assert_eq!(h.get(ALLY, "readiness").await.1, json!([]));
    h.add_device("dev_sam", &user);
    let waiting = json!([false, "unknown", null, "unknown", false]);
    assert_eq!(h.readiness().await, waiting);

    h.heartbeat("dev_sam", T0, 1, 0, HealthFlags::healthy())
        .await;
    assert_eq!(
        h.readiness().await,
        json!([true, "none", true, "healthy", false])
    );
    h.publish(&user, |_| {}).await;
    assert_eq!(h.readiness().await[1], "outdated");
    h.heartbeat("dev_sam", T0, 2, 1, HealthFlags::healthy())
        .await;
    assert_eq!(
        h.readiness().await,
        json!([true, "active", true, "healthy", true])
    );
    // Rules that were never published here.
    h.heartbeat("dev_sam", T0, 3, 9, HealthFlags::healthy())
        .await;
    assert_eq!(h.readiness().await[1], "unknown");
}

#[tokio::test]
async fn a_device_whose_dns_does_not_answer_is_not_ready() {
    for (dns, state) in [(Some(false), "degraded"), (None, "unknown")] {
        let h = harness();
        let user = h.add_person().await;
        h.add_device("dev_sam", &user);
        h.publish(&user, |_| {}).await;
        let health = HealthFlags {
            dns_proxy_active: dns,
            ..HealthFlags::healthy()
        };
        h.heartbeat("dev_sam", T0, 1, 1, health).await;
        let expected = json!([true, "active", dns, state, false]);
        assert_eq!(h.readiness().await, expected);
    }
}

#[tokio::test]
async fn the_last_report_of_a_missing_device_does_not_count() {
    let h = harness();
    let user = h.add_person().await;
    h.add_device("dev_sam", &user);
    h.publish(&user, |_| {}).await;
    h.heartbeat("dev_sam", T0, 1, 1, HealthFlags::healthy())
        .await;
    h.state
        .db
        .set_device_deadman_state("dev_sam", "missing", None)
        .expect("state");
    let expected = json!([true, "unknown", null, "missing", false]);
    assert_eq!(h.readiness().await, expected);
}

#[tokio::test]
async fn rules_that_have_ended_are_not_in_force() {
    let h = harness_at(T0 + 91 * DAY);
    let user = h.add_person().await;
    h.add_device("dev_sam", &user);
    h.publish(&user, |_| {}).await;
    h.heartbeat("dev_sam", T0 + 91 * DAY, 1, 1, HealthFlags::healthy())
        .await;
    let readiness = h.readiness().await;
    assert_eq!(readiness[1], "not_in_force");
    assert_eq!(readiness[4], false);
}

#[tokio::test]
async fn readiness_shows_only_devices_of_the_callers_own_people() {
    let h = harness();
    let user = h.add_person().await;
    h.add_device("dev_sam", &user);
    let (status, list) = h.get(STRANGER, "readiness").await;
    assert_eq!((status, list), (StatusCode::OK, json!([])));
    assert_eq!(
        h.get("nobody", "readiness").await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_look_at_readiness_is_a_look_at_the_record() {
    let h = harness();
    let user = h.add_person().await;
    let looked = || {
        let views = h.state.db.list_moderator_views(&user, T0).expect("views");
        views[0].days_viewed
    };
    assert_eq!(looked(), 0);
    assert_eq!(h.get(ALLY, "readiness").await.0, StatusCode::OK);
    assert_eq!(looked(), 1);
}
