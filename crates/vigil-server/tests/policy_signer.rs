//! Whose policies the server stores, and how long they may let a device be silent.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret, PolicyBundle,
    ProtectionTier, ServerKeypair, StarterProfileKind, TelemetryCounters, build_starter_policy,
    sign_device_request, sign_heartbeat, sign_policy,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice, PolicyRecord};
use vigil_server::deadman::{sweep_deadman_switch, update_gap_ledger};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const PINNED: &str = "mod_pinned";
const COSIGNER: &str = "mod_cosigner";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    pinned: ModeratorKeypair,
    cosigner: ModeratorKeypair,
    pinned_session: String,
    cosigner_session: String,
    device: String,
    device_key: DeviceKeypair,
    base: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

async fn harness() -> Harness {
    harness_at(Path::new(":memory:")).await
}

async fn harness_at(path: &Path) -> Harness {
    let db = Database::open(path, generate_master_key()).expect("db");
    db.create_user(SAM, SAM, None, T0).expect("user");
    let mut made = Vec::new();
    for (id, role) in [(PINNED, "primary"), (COSIGNER, "quorum_cosigner")] {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        db.assign_moderator(id, SAM, role, T0).expect("assign");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 86_400 * 400)
            .expect("session");
        made.push((keypair, session));
    }
    let token = random();
    db.create_enrollment_token(&token, SAM, PINNED, "TIER_2_HARDENED", T0 + 60)
        .expect("token");
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("server");
    let base = format!("http://{addr}");
    let http = Client::new();
    let device_key = DeviceKeypair::generate();
    let response = http
        .post(format!("{base}/api/v1/enroll"))
        .json(&json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": device_key.public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("enroll");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value = response.json().await.expect("json");
    let device = body["device_id"].as_str().expect("id").to_owned();
    let (cosigner, cosigner_session) = made.pop().expect("cosigner");
    let (pinned, pinned_session) = made.pop().expect("pinned");
    Harness {
        state,
        clock,
        pinned,
        cosigner,
        pinned_session,
        cosigner_session,
        device,
        device_key,
        base,
        http,
        server,
    }
}

impl Harness {
    async fn device_call(&self, method: &str, path: &str, body: Vec<u8>) -> reqwest::Response {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(&self.device_key, method, path, now, &body);
        let request = if method == "GET" {
            self.http.get(format!("{}{path}", self.base))
        } else {
            self.http.post(format!("{}{path}", self.base))
        };
        request
            .header("Content-Type", "application/json")
            .header("X-Device-Id", &self.device)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(body)
            .send()
            .await
            .expect("device call")
    }

    async fn heartbeat(&self, seq: u64) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: self.device.clone(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: 100 + seq,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
        };
        let signed = sign_heartbeat(payload, &self.device_key).expect("sign");
        let body = serde_json::to_vec(&signed).expect("serialize");
        self.device_call("POST", "/api/v1/heartbeat", body)
            .await
            .status()
    }

    async fn sweep(&self) -> usize {
        update_gap_ledger(&self.state, Duration::from_secs(60)).expect("ledger");
        sweep_deadman_switch(&self.state)
            .await
            .expect("sweep")
            .len()
    }

    fn device_state(&self) -> String {
        let device = self.state.db.get_device(&self.device).expect("db");
        device.expect("device").deadman_state
    }
}

fn policy(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let device_id = device_id.map(str::to_owned);
    PolicyBundle {
        policy_version: version,
        ..build_starter_policy(
            StarterProfileKind::Standard,
            random(),
            SAM,
            device_id,
            T0,
            10,
        )
    }
}

impl Harness {
    /// Publish as the pinned moderator or as the cosigner.
    async fn publish(&self, as_pinned: bool, policy: &PolicyBundle) -> StatusCode {
        let (key, session) = if as_pinned {
            (&self.pinned, &self.pinned_session)
        } else {
            (&self.cosigner, &self.cosigner_session)
        };
        let response = self
            .http
            .post(format!("{}/api/v1/mod/policies", self.base))
            .bearer_auth(session)
            .json(&sign_policy(policy, key).expect("sign"))
            .send()
            .await
            .expect("publish");
        response.status()
    }

    /// Store a policy without the checks of the route, as an earlier version did.
    fn store(&self, policy: &PolicyBundle, key: &ModeratorKeypair) {
        let envelope = sign_policy(policy, key).expect("sign");
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: policy.policy_id.clone(),
                user_id: policy.user_id.clone(),
                device_id: policy.device_id.clone(),
                version: policy.policy_version,
                payload_jcs: envelope.payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: envelope.moderator_key_id,
                signature_b64: envelope.signature_ed25519,
                created_at: T0,
            })
            .expect("store");
    }

    /// Version of the policy that the device is given.
    async fn latest_version(&self) -> Option<u64> {
        let path = "/api/v1/policy/latest";
        let response = self.device_call("GET", path, Vec::new()).await;
        if response.status() == StatusCode::NOT_FOUND {
            return None;
        }
        let envelope: Value = response.json().await.expect("json");
        assert_eq!(envelope["moderator_key_id"], self.pinned.key_id());
        let payload = envelope["payload_jcs"].as_str().expect("payload");
        let policy: PolicyBundle = serde_json::from_str(payload).expect("policy");
        Some(policy.policy_version)
    }

    fn gap_count(&self) -> usize {
        let now = self.clock.now_unix_ts();
        let gaps = self.state.db.list_gaps_for_user(SAM, None, 100, now);
        let gaps = serde_json::to_value(gaps.expect("gaps")).expect("json");
        gaps["gaps"].as_array().expect("list").len()
    }

    fn add_device(&self, id: &str, enrolled_at: u64, grace: u64) {
        self.state
            .db
            .create_device(&NewDevice {
                id,
                user_id: SAM,
                name: id,
                platform: "linux",
                device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
                offline_secret: &OfflineSecret::parse_encoded(&(random() + &random()))
                    .expect("secret"),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: grace,
                enrolled_at,
            })
            .expect("device");
    }
}

#[tokio::test]
async fn a_policy_is_stored_only_if_a_device_can_verify_it() {
    let h = harness().await;
    let device = h.device.clone();
    for target in [None, Some(device.as_str())] {
        let refused = h.publish(false, &policy(5, target)).await;
        assert_eq!(refused, StatusCode::CONFLICT);
    }
    assert_eq!(h.latest_version().await, None);
    // A refused policy does not use up its version.
    assert_eq!(h.publish(true, &policy(1, None)).await, StatusCode::CREATED);
    assert_eq!(h.latest_version().await, Some(1));

    // The server cannot tell which key this device pinned.
    h.add_device("dev_unknown_pin", T0, 3_600);
    let unknown = policy(1, Some("dev_unknown_pin"));
    assert_eq!(h.publish(false, &unknown).await, StatusCode::CREATED);
    assert_eq!(h.latest_version().await, Some(1));
}

#[tokio::test]
async fn a_policy_may_come_before_the_first_device() {
    let h = harness().await;
    let mut early = policy(1, None);
    "usr_new".clone_into(&mut early.user_id);
    let db = &h.state.db;
    db.create_user("usr_new", "usr_new", None, T0)
        .expect("user");
    db.assign_moderator(COSIGNER, "usr_new", "primary", T0)
        .expect("assign");
    assert_eq!(h.publish(false, &early).await, StatusCode::CREATED);
    let latest = db.get_latest_policy("usr_new", None).expect("query");
    assert_eq!(latest.expect("policy").version, 1);
}

#[tokio::test]
async fn a_policy_cannot_allow_unlimited_silence() {
    let h = harness().await;
    for (grace, interval, expected) in [
        (86_401, 900, StatusCode::BAD_REQUEST),
        (14_400, 3_601, StatusCode::BAD_REQUEST),
        (u64::MAX / 4, u64::MAX / 4, StatusCode::BAD_REQUEST),
        (86_400, 3_600, StatusCode::CREATED),
    ] {
        let mut policy = policy(1, None);
        policy.enforcement.heartbeat_grace_sec = grace;
        policy.enforcement.heartbeat_interval_sec = interval;
        assert_eq!(
            h.publish(true, &policy).await,
            expected,
            "{grace} {interval}"
        );
    }
}

/// Policies in a database from an earlier version were stored without these checks.
#[tokio::test]
async fn policies_from_an_earlier_version_do_not_extend_the_silence() {
    for from_pinned_key in [true, false] {
        let h = harness().await;
        let mut long = policy(if from_pinned_key { 1 } else { i64::MAX as u64 }, None);
        long.enforcement.heartbeat_grace_sec = u64::MAX / 4;
        long.enforcement.heartbeat_interval_sec = u64::MAX / 4;
        let key = if from_pinned_key {
            &h.pinned
        } else {
            &h.cosigner
        };
        h.store(&long, key);
        assert_eq!(h.heartbeat(1).await, StatusCode::OK);

        h.clock.advance(86_401);
        h.sweep().await;
        assert_eq!(h.device_state(), "missing");
        assert_eq!(h.gap_count(), 1);

        assert_eq!(h.publish(true, &policy(2, None)).await, StatusCode::CREATED);
        assert_eq!(h.latest_version().await, Some(2));
        let shown = h.state.db.get_latest_policy(SAM, None).expect("query");
        assert_eq!(shown.expect("policy").version, 2);
    }
}

#[tokio::test]
async fn limits_apply_to_what_an_earlier_version_stored_for_a_silent_device() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let h = harness_at(&path).await;
    assert_eq!(h.heartbeat(1).await, StatusCode::OK);
    let conn = rusqlite::Connection::open(&path).expect("open");
    let changed = conn.execute("UPDATE devices SET heartbeat_grace_sec = ?1", [i64::MAX]);
    assert_eq!(changed.expect("grace"), 1);
    let changed = conn.execute(
        "UPDATE heartbeat_schedules SET interval_sec = ?1",
        [i64::MAX],
    );
    assert_eq!(changed.expect("interval"), 1);

    h.clock.advance(86_401);
    h.sweep().await;
    assert_eq!(h.device_state(), "missing");
    assert_eq!(h.gap_count(), 1);
}

#[tokio::test]
async fn enrollment_hands_out_only_a_policy_from_the_key_that_is_pinned() {
    let h = harness().await;
    h.store(&policy(3, None), &h.pinned);
    h.store(&policy(4, None), &h.cosigner);
    for (moderator, version) in [(PINNED, 3), (COSIGNER, 4)] {
        let token = random();
        let db = &h.state.db;
        db.create_enrollment_token(&token, SAM, moderator, "TIER_2_HARDENED", T0 + 60)
            .expect("token");
        let response = h
            .http
            .post(format!("{}/api/v1/enroll", h.base))
            .json(&json!({
                "enrollment_token": token,
                "device_name": "phone",
                "platform": "linux",
                "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
            }))
            .send()
            .await
            .expect("enroll");
        let body: Value = response.json().await.expect("json");
        let given = &body["initial_policy"];
        assert_eq!(given["moderator_key_id"], body["moderator_key_id"]);
        let payload = given["payload_jcs"].as_str().expect("payload");
        let policy: PolicyBundle = serde_json::from_str(payload).expect("policy");
        assert_eq!(policy.policy_version, version);
    }
}
