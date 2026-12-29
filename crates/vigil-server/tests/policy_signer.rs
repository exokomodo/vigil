//! Whose policies the server stores, and how long they may let a device be silent.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, FREE_POLICY_VERSIONS, HealthFlags, HeartbeatPayload, MAX_POLICY_VERSION_STEP,
    ModeratorKeypair, OfflineSecret, PolicyBundle, ProtectionTier, ServerKeypair,
    StarterProfileKind, TelemetryCounters, UnlistedSites, UnlistedSitesMode, build_starter_policy,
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
        self.heartbeat_from("0.2.0", "", seq).await
    }

    /// A heartbeat from a daemon with this version, which names this digest of its policy.
    async fn heartbeat_from(&self, client_version: &str, digest: &str, seq: u64) -> StatusCode {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: self.device.clone(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: 100 + seq,
            active_policy_version: 0,
            active_policy_sha256: digest.to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: client_version.to_owned(),
            protection_tier: ProtectionTier::Tier2Hardened,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: None,
            solo_exit: None,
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

    /// Try to enroll a device with `token`, which says `enforces` about `unlisted_sites`, or nothing.
    async fn enroll(&self, token: &str, enforces: Option<Value>) -> (StatusCode, Value) {
        self.enroll_as(token, "linux", enforces).await
    }

    async fn enroll_as(
        &self,
        token: &str,
        platform: &str,
        enforces: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": platform,
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        });
        if let Some(enforces) = enforces {
            body["enforces_unlisted_sites"] = enforces;
        }
        let url = format!("{}/api/v1/enroll", self.base);
        let response = self.http.post(url).json(&body).send().await.expect("send");
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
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

impl Harness {
    async fn compare(&self, session: Option<&str>, policy: &PolicyBundle) -> (StatusCode, Value) {
        let url = format!("{}/api/v1/mod/policies/compare", self.base);
        let mut request = self.http.post(url).json(&json!({ "policy": policy }));
        if let Some(session) = session {
            request = request.bearer_auth(session);
        }
        let response = request.send().await.expect("compare");
        let status = response.status();
        (status, response.json().await.expect("json"))
    }
}

#[tokio::test]
async fn new_rules_are_compared_with_what_each_device_has() {
    let h = harness().await;
    let session = Some(h.pinned_session.as_str());
    let first = policy(1, None);
    let (status, body) = h.compare(session, &first).await;
    assert_eq!(status, StatusCode::OK);
    let nothing_before = json!([{
        "device_ids": [h.device], "not_in_use_device_ids": [], "version": null, "is_outdated": false,
        "changes": [], "not_compared": []
    }]);
    assert_eq!(body["comparisons"], nothing_before);
    assert_eq!(h.latest_version().await, None, "nothing was published");

    assert_eq!(h.publish(true, &first).await, StatusCode::CREATED);
    h.add_device("dev_tablet", T0, 600);
    let mut own = policy(2, Some("dev_tablet"));
    own.domains.deny = vec!["a.example".to_owned()];
    assert_eq!(h.publish(true, &own).await, StatusCode::CREATED);

    // The tablet has rules of its own, which rules for everybody would replace.
    let (_, body) = h.compare(session, &policy(3, None)).await;
    let comparisons = body["comparisons"].as_array().expect("list");
    assert_eq!(comparisons.len(), 2, "{body}");
    let of = |device: &str| {
        let found = comparisons
            .iter()
            .find(|c| c["device_ids"] == json!([device]));
        found.expect("comparison")
    };
    assert_eq!(of(&h.device)["version"], 1);
    assert_eq!(of(&h.device)["changes"], json!([]));
    let tablet = of("dev_tablet");
    assert_eq!(tablet["version"], 2);
    let loosened = json!({
        "effect": "loosens", "text": "No longer blocks the site \"a.example\" (only this exact name)"
    });
    let changes = tablet["changes"].as_array().expect("changes");
    assert!(changes.contains(&loosened), "{tablet}");

    assert_eq!(tablet["not_in_use_device_ids"], json!(["dev_tablet"]));
    assert_eq!(tablet["is_outdated"], false);

    let (_, body) = h.compare(session, &policy(3, Some(&h.device))).await;
    assert_eq!(body["comparisons"].as_array().expect("list").len(), 1);
    assert_eq!(body["comparisons"][0]["device_ids"], json!([h.device]));

    // Version 2 for everybody reaches the laptop only, because the tablet has a version 2 already.
    let (_, body) = h.compare(session, &policy(2, None)).await;
    for comparison in body["comparisons"].as_array().expect("list") {
        let is_tablet = comparison["device_ids"] == json!(["dev_tablet"]);
        assert_eq!(comparison["is_outdated"], is_tablet, "{body}");
    }
}

#[tokio::test]
async fn devices_that_take_rules_from_another_ally_are_named() {
    let h = harness().await;
    assert_eq!(h.publish(true, &policy(1, None)).await, StatusCode::CREATED);
    let session = Some(h.cosigner_session.as_str());
    let (status, body) = h.compare(session, &policy(2, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["comparisons"], json!([]));
    assert_eq!(body["other_key_device_ids"], json!([h.device]));
}

#[tokio::test]
async fn a_comparison_is_recorded_as_a_view_of_the_record() {
    let h = harness().await;
    let views = || {
        let audit = h.state.db.list_audit_log(100).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == "RECORD_VIEWED" && entry.actor_id == PINNED)
            .map(|entry| entry.details_json)
            .collect::<Vec<_>>()
    };
    assert_eq!(views().len(), 0);
    let (status, _) = h.compare(Some(&h.pinned_session), &policy(1, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(views().len(), 1);
    assert!(views()[0].contains("policy"), "{:?}", views());
}

#[tokio::test]
async fn only_an_ally_who_may_publish_rules_can_compare_them() {
    let h = harness().await;
    let session = Some(h.pinned_session.as_str());
    let mut other = policy(1, None);
    let status = async |session, policy: &PolicyBundle| h.compare(session, policy).await.0;
    assert_eq!(status(None, &other).await, StatusCode::UNAUTHORIZED);
    let stranger = random();
    assert_eq!(
        status(Some(&stranger), &other).await,
        StatusCode::UNAUTHORIZED
    );
    let unknown_device = policy(1, Some("dev_other"));
    assert_eq!(
        status(session, &unknown_device).await,
        StatusCode::FORBIDDEN
    );
    other.user_id = "usr_other".to_owned();
    assert_eq!(status(session, &other).await, StatusCode::FORBIDDEN);
    other.user_id = SAM.to_owned();
    h.state
        .db
        .assign_moderator(COSIGNER, SAM, "viewer", T0)
        .expect("assign");
    let viewer = Some(h.cosigner_session.as_str());
    assert_eq!(status(viewer, &other).await, StatusCode::FORBIDDEN);

    assert_eq!(h.publish(true, &other).await, StatusCode::CREATED);
    let curfew = json!({
        "id": "c", "apps": ["org.game"], "days": ["mon"], "block_start_local": "20:00",
        "block_end_local": "21:00", "timezone": "UTC"
    });
    let curfew = serde_json::from_value(curfew).expect("curfew");
    other.apps.schedules = vec![curfew; 257];
    assert_eq!(status(session, &other).await, StatusCode::BAD_REQUEST);
    other = policy(1, None);
    other.categories.deny = vec!["adult".to_owned(); 257];
    assert_eq!(status(session, &other).await, StatusCode::BAD_REQUEST);
    other = policy(1, None);
    other.enforcement.heartbeat_grace_sec = u64::MAX;
    assert_eq!(status(session, &other).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_version_far_above_the_last_one_is_refused() {
    let h = harness().await;
    let session = Some(h.pinned_session.as_str());
    let device = h.device.clone();
    let highest = FREE_POLICY_VERSIONS + MAX_POLICY_VERSION_STEP;
    for version in [highest + 1, 9_223_372_036_854_775_807, u64::MAX] {
        for target in [None, Some(device.as_str())] {
            let refused = policy(version, target);
            assert_eq!(h.publish(true, &refused).await, StatusCode::BAD_REQUEST);
            let (status, body) = h.compare(session, &refused).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.to_string().contains("is too high"), "{body}");
        }
    }
    assert_eq!(h.latest_version().await, None);

    // The step counts from the highest version for the user, whichever device that policy is for.
    for (version, target, expected) in [
        (highest, None, StatusCode::CREATED),
        (
            highest + MAX_POLICY_VERSION_STEP,
            Some(device.as_str()),
            StatusCode::CREATED,
        ),
        (
            highest + 2 * MAX_POLICY_VERSION_STEP + 1,
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            highest + 2 * MAX_POLICY_VERSION_STEP,
            None,
            StatusCode::CREATED,
        ),
    ] {
        assert_eq!(h.publish(true, &policy(version, target)).await, expected);
    }
}

#[tokio::test]
async fn counters_dates_and_a_restored_backup_are_not_too_far() {
    let h = harness().await;
    for version in [1, 2, 20_261_226, 1_797_600_000, 20_261_226_143_000] {
        let status = h.publish(true, &policy(version, None)).await;
        assert_eq!(status, StatusCode::CREATED, "{version}");
    }
    // This server knows only what an older backup had, and the moderator goes on from the last version.
    let restored = harness().await;
    assert_eq!(
        restored.publish(true, &policy(1, None)).await,
        StatusCode::CREATED
    );
    let next = policy(20_261_226_143_001, None);
    assert_eq!(restored.publish(true, &next).await, StatusCode::CREATED);
    assert_eq!(restored.latest_version().await, Some(20_261_226_143_001));
}

fn listed(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let mut listed = policy(version, device_id);
    listed.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::ApprovedOnly,
        list_sha256: "a".repeat(64),
        starts_at: Some(T0 + 7 * 86_400),
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    listed
}

impl Harness {
    /// The server has the list that [`listed`] names.
    fn has_known_sites(&self) {
        let digest = "a".repeat(64);
        let stored = self
            .state
            .db
            .in_transaction(|tx| tx.insert_category_list(SAM, &digest, (b"list", 1), PINNED, T0));
        assert!(stored.expect("list"));
    }

    /// What the dashboard says about unlisted sites on the enrolled device.
    async fn unlisted_status(&self) -> Value {
        let url = format!("{}/api/v1/mod/dashboard", self.base);
        let request = self.http.get(url).bearer_auth(&self.pinned_session);
        let body: Value = request
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        let found = body["unlisted_sites"].as_array().expect("list");
        let status = found
            .iter()
            .find(|s| s["device_id"] == self.device.as_str());
        status.expect("device").clone()
    }

    /// Try to publish, and return the answer too.
    async fn publish_text(&self, envelope: &Value) -> (StatusCode, String) {
        let url = format!("{}/api/v1/mod/policies", self.base);
        let request = self.http.post(url).bearer_auth(&self.pinned_session);
        let response = request.json(envelope).send().await.expect("send");
        (response.status(), response.text().await.expect("text"))
    }
}

#[tokio::test]
async fn rules_about_unlisted_sites_are_only_for_devices_that_can_enforce_them() {
    let h = harness().await;
    let mine = Some(h.device.as_str());
    let signed = |policy: &PolicyBundle| {
        serde_json::to_value(sign_policy(policy, &h.pinned).expect("sign")).expect("json")
    };
    // Neither a device that said nothing nor one from before the section gets such rules.
    for version in ["0.2.0", "", "later"] {
        for device in [None, mine] {
            let (status, body) = h.publish_text(&signed(&listed(1, device))).await;
            assert_eq!(status, StatusCode::CONFLICT, "{version}: {body}");
            assert!(
                body.contains(&h.device) && body.contains("laptop"),
                "{body}"
            );
        }
        h.clock.advance(1);
        let seq = h.clock.now_unix_ts() - T0;
        assert_eq!(h.heartbeat_from(version, "", seq).await, StatusCode::OK);
    }
    let status = h.unlisted_status().await;
    assert_eq!(status["enforces"], false);
    assert!(status["rules"].is_null() && status["rules_unreadable"] == false);
    assert_eq!(h.latest_version().await, None, "nothing was stored");

    // An update is seen in a heartbeat, and only an accepted one counts.
    assert_eq!(
        h.heartbeat_from("0.3.0", "", 1).await,
        StatusCode::CONFLICT,
        "replayed"
    );
    assert_eq!(h.unlisted_status().await["enforces"], false);
    assert_eq!(h.heartbeat_from("0.3.0", "", 10).await, StatusCode::OK);
    let rules = listed(1, None);
    let (status, body) = h.publish_text(&signed(&rules)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("Upload the list"), "{body}");
    h.has_known_sites();
    let (status, body) = h.publish_text(&signed(&rules)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(h.latest_version().await, Some(1));

    // The device goes by the older rules until its heartbeat names the new ones.
    let state = h.unlisted_status().await;
    assert_eq!(
        state["rules"],
        json!({
            "policy_version": 1,
            "mode": "approved_only",
            "starts_at": T0 + 7 * 86_400,
            "in_use": null,
            "list_uploaded_at": T0,
        })
    );
    let digest = h.state.db.get_latest_policy(SAM, mine).expect("db");
    let digest = digest.expect("policy").payload_sha256;
    for (seq, named, in_use) in [
        (11, "b".repeat(64), json!(false)),
        (12, digest.to_uppercase(), json!(true)),
        (13, "https://site.example/".to_owned(), json!(null)),
        (14, format!("{digest}0"), json!(null)),
    ] {
        assert_eq!(h.heartbeat_from("0.3.0", &named, seq).await, StatusCode::OK);
        assert_eq!(
            h.unlisted_status().await["rules"]["in_use"],
            in_use,
            "{named}"
        );
    }

    // Rules for one device do not wait for the others, and a released device holds up nobody.
    h.add_device("dev_phone", T0, 3_600);
    let refused = h.publish(true, &listed(2, None)).await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let refused = h.publish(true, &listed(2, Some("dev_phone"))).await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let own = listed(2, mine);
    assert_eq!(h.publish(true, &own).await, StatusCode::CREATED);
}

#[tokio::test]
async fn the_console_learns_whether_the_rules_that_hide_pictures_are_in_use() {
    let h = harness().await;
    assert!(h.unlisted_status().await["hidden_pictures"].is_null());
    let mut policy = listed(1, None);
    let section = policy.unlisted_sites.take().expect("section");
    policy.safesearch.hide_unknown_site_images = true;
    // Any device can get these rules, because one that ignores them shows more pictures and opens the same sites.
    assert_eq!(h.publish(true, &policy).await, StatusCode::CREATED);
    let mut expected = json!({
        "policy_version": 1, "in_use": null, "names_list": false, "list_uploaded_at": null,
    });
    let state = h.unlisted_status().await;
    assert_eq!(state["hidden_pictures"], expected);
    assert!(state["rules"].is_null());

    h.has_known_sites();
    policy.policy_version = 2;
    policy.policy_id = "pol_with_list".to_owned();
    policy.safesearch.known_sites_sha256 = Some(section.list_sha256);
    assert_eq!(h.publish(true, &policy).await, StatusCode::CREATED);
    let latest = h.state.db.get_latest_policy(SAM, None).expect("db");
    let digest = latest.expect("policy").payload_sha256;
    assert_eq!(h.heartbeat_from("0.2.0", &digest, 1).await, StatusCode::OK);
    expected = json!({
        "policy_version": 2, "in_use": true, "names_list": true, "list_uploaded_at": T0,
    });
    assert_eq!(h.unlisted_status().await["hidden_pictures"], expected);
}

#[tokio::test]
async fn rules_about_unlisted_sites_need_the_right_signature_and_role() {
    let h = harness().await;
    assert_eq!(h.heartbeat_from("0.3.0", "", 1).await, StatusCode::OK);
    let rules = listed(1, None);
    h.has_known_sites();
    let stranger = sign_policy(&rules, &ModeratorKeypair::generate()).expect("sign");
    let (status, _) = h
        .publish_text(&serde_json::to_value(stranger).expect("json"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The other moderator's own key is right for them, and no device takes it.
    assert_eq!(h.publish(false, &rules).await, StatusCode::CONFLICT);
    let db = &h.state.db;
    db.create_user("usr_other", "usr_other", None, T0)
        .expect("user");
    let mut foreign = rules.clone();
    foreign.user_id = "usr_other".to_owned();
    assert_eq!(h.publish(true, &foreign).await, StatusCode::FORBIDDEN);
    let unknown = listed(1, Some("dev_unknown"));
    assert_eq!(h.publish(true, &unknown).await, StatusCode::FORBIDDEN);

    db.create_moderator("mod_viewer", "v", "v", &random(), "v", "v", T0)
        .expect("moderator");
    db.assign_moderator("mod_viewer", SAM, "viewer", T0)
        .expect("assign");
    let session = random();
    db.create_moderator_session(&session, "mod_viewer", T0, T0 + 60)
        .expect("session");
    for session in [Some(session), None] {
        let request = h
            .http
            .post(format!("{}/api/v1/mod/policies/compare", h.base));
        let request = request.json(&json!({ "policy": rules }));
        let is_viewer = session.is_some();
        let request = match session {
            Some(session) => request.bearer_auth(session),
            None => request,
        };
        let status = request.send().await.expect("send").status();
        let expected = if is_viewer {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(status, expected);
    }
    assert_eq!(h.latest_version().await, None);
    assert_eq!(h.publish(true, &rules).await, StatusCode::CREATED);
}

/// The device of the harness cannot enforce such rules, so they are written to the database.
#[tokio::test]
async fn a_device_that_cannot_block_unlisted_sites_does_not_use_up_its_token() {
    let h = harness().await;
    let listed = listed(2, None);
    let refused = h.publish(true, &listed).await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let db = &h.state.db;
    let token = |moderator: &str| {
        let token = random();
        db.create_enrollment_token(&token, SAM, moderator, "TIER_2_HARDENED", T0 + 60)
            .expect("token");
        token
    };
    let devices = || db.list_devices_for_user(SAM).expect("devices").len();

    h.store(&policy(1, None), &h.pinned);
    h.store(&listed, &h.pinned);
    let first = token(PINNED);
    for says in [None, Some(json!(false))] {
        let (status, body) = h.enroll(&first, says).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.to_string().contains("Update Vigil"), "{body}");
    }
    // A device that only MDM manages cannot do it either.
    let (status, _) = h.enroll_as(&first, "ios", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = h.enroll(&first, Some(json!("yes"))).await;
    assert!(status.is_client_error());
    // The moderator can see that somebody tried, once an hour.
    let log = db.list_audit_log_for_moderator(PINNED, 100).expect("audit");
    let refused = log.iter().filter(|e| e.action == "ENROLLMENT_REFUSED");
    let reasons: Vec<_> = refused.map(|e| e.details_json.as_str()).collect();
    assert_eq!(reasons, [r#"{"reason":"unlisted_sites_not_enforced"}"#]);
    // Somebody without a token learns nothing about the policy.
    let (status, body) = h.enroll(&random(), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(devices(), 1);

    let (status, body) = h.enroll(&first, Some(json!(true))).await;
    assert_eq!(status, StatusCode::CREATED);
    let payload = body["initial_policy"]["payload_jcs"].as_str();
    assert!(payload.expect("policy").contains("unlisted_sites"));
    let enrolled = db.list_devices_for_user(SAM).expect("devices");
    let status = db.unlisted_sites_status(&enrolled).expect("status");
    for found in status {
        assert_eq!(found.enforces, found.device_id != h.device);
    }
    let (status, _) = h.enroll(&first, Some(json!(true))).await;
    assert_eq!(status, StatusCode::CONFLICT, "the token is used up");

    // A device that pins another key is not given this policy. Nor is any, once a later one replaced it.
    let (status, body) = h.enroll(&token(COSIGNER), None).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["initial_policy"].is_null());
    h.store(&policy(3, None), &h.pinned);
    let (status, _) = h.enroll(&token(PINNED), None).await;
    assert_eq!(status, StatusCode::CREATED);
}
