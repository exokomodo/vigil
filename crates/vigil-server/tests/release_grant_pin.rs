//! A stored grant has to be signed by the moderator key that the device pinned at enrollment.

use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, ServerKeypair, UnlockGrant,
    sign_grant,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AccessRequestRecord, Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const UNKNOWN_PIN_DEVICE: &str = "dev_unknown_pin";
/// Issues the enrollment token, so its key is the one the device pins.
const PINNED: &str = "mod_pinned";
const BACKUP: &str = "mod_backup";
const COSIGNER: &str = "mod_cosigner";

struct Moderator {
    id: &'static str,
    keypair: ModeratorKeypair,
    session: String,
}

struct Harness {
    state: Arc<AppState>,
    moderators: Vec<Moderator>,
    device: String,
    base_url: String,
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

fn seed_moderators(db: &Database) -> Vec<Moderator> {
    db.create_user(SAM, SAM, None, T0).expect("user");
    [
        (PINNED, "primary"),
        (BACKUP, "backup"),
        (COSIGNER, "quorum_cosigner"),
    ]
    .map(|(id, role)| {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        db.assign_moderator(id, SAM, role, T0).expect("assign");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        Moderator {
            id,
            keypair,
            session,
        }
    })
    .into()
}

async fn serve(db: Database, moderators: Vec<Moderator>, device: &str) -> Harness {
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock,
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    Harness {
        state,
        moderators,
        device: device.to_owned(),
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

async fn harness_at(path: &Path) -> Harness {
    let db = Database::open(path, generate_master_key()).expect("db");
    let moderators = seed_moderators(&db);
    let token = random();
    db.create_enrollment_token(&token, SAM, PINNED, "TIER_1_STANDARD", T0 + 60)
        .expect("token");
    let mut h = serve(db, moderators, "").await;
    let response = h
        .http
        .post(format!("{}/api/v1/enroll", h.base_url))
        .json(&json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        }))
        .send()
        .await
        .expect("enroll");
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value = response.json().await.expect("json");
    assert_eq!(
        body["moderator_key_id"],
        h.moderator(PINNED).keypair.key_id()
    );
    body["device_id"]
        .as_str()
        .expect("device_id")
        .clone_into(&mut h.device);
    h
}

async fn enrolled() -> Harness {
    harness_at(Path::new(":memory:")).await
}

async fn unknown_pin() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let moderators = seed_moderators(&db);
    db.create_device(&NewDevice {
        id: UNKNOWN_PIN_DEVICE,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_1_STANDARD",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    serve(db, moderators, UNKNOWN_PIN_DEVICE).await
}

impl Harness {
    fn moderator(&self, id: &str) -> &Moderator {
        self.moderators
            .iter()
            .find(|m| m.id == id)
            .expect("moderator")
    }

    fn pause(&self, signer: &str, id: &str) -> Value {
        let grant = UnlockGrant {
            grant_id: id.to_owned(),
            device_id: self.device.clone(),
            issued_by_moderator_id: signer.to_owned(),
            scope: GrantScope::PauseFiltering,
            reason: "test".to_owned(),
            not_before: T0,
            expires_at: T0 + 600,
            single_use: true,
        };
        let envelope = sign_grant(&grant, &self.moderator(signer).keypair).expect("sign");
        serde_json::to_value(envelope).expect("envelope")
    }

    async fn post(&self, caller: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/api/v1/mod/{path}", self.base_url))
            .bearer_auth(&self.moderator(caller).session)
            .json(body)
            .send()
            .await
            .expect("send");
        let status = response.status();
        (status, response.json().await.expect("json"))
    }

    /// Hand in a grant that `signer` signed.
    async fn give(&self, signer: &str) -> StatusCode {
        let grant = self.pause(signer, &format!("grt_{signer}"));
        let path = format!("devices/{}/grants", self.device);
        self.post(signer, &path, &grant).await.0
    }

    fn stored_grants(&self) -> usize {
        self.state
            .db
            .list_active_grants(&self.device, T0)
            .expect("grants")
            .len()
    }

    fn unknown_pin_entries(&self) -> usize {
        let log = self.state.db.list_audit_log(100).expect("audit");
        log.iter()
            .filter(|e| e.action == "GRANT_PINNED_KEY_UNKNOWN")
            .count()
    }
}

#[tokio::test]
async fn unknown_pin_allows_a_grant_and_records_that_the_key_was_not_checked() {
    let h = unknown_pin().await;
    assert_eq!(h.give(BACKUP).await, StatusCode::CREATED);
    assert_eq!(h.unknown_pin_entries(), 1);
}

#[tokio::test]
async fn single_moderator_routes_refuse_a_grant_the_device_would_reject() {
    let h = enrolled().await;
    h.state
        .db
        .create_access_request(&AccessRequestRecord {
            id: "req_sam".to_owned(),
            device_id: h.device.clone(),
            user_id: SAM.to_owned(),
            requested_scope: "pause_filtering".to_owned(),
            requested_ttl_s: 600,
            user_reason: "test".to_owned(),
            status: "pending".to_owned(),
            resolved_by: None,
            grant_id: None,
            created_at: T0,
            resolved_at: None,
        })
        .expect("access request");
    let calls = |signer: &str| {
        [
            (
                format!("devices/{}/grants", h.device),
                h.pause(signer, "grt_direct"),
            ),
            (
                "requests/req_sam/resolve".to_owned(),
                json!({ "approve": true, "grant_envelope": h.pause(signer, "grt_request") }),
            ),
        ]
    };
    for (path, body) in calls(BACKUP) {
        let (status, response) = h.post(BACKUP, &path, &body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}");
        assert!(response["error"].to_string().contains(PINNED), "{response}");
    }
    assert_eq!(h.stored_grants(), 0);
    let request = h.state.db.get_access_request("req_sam").expect("query");
    assert_eq!(request.expect("request").status, "pending");

    for (path, body) in calls(PINNED) {
        let (status, response) = h.post(PINNED, &path, &body).await;
        assert!(status.is_success(), "{path} {response}");
    }
    assert_eq!(h.stored_grants(), 2);
    assert_eq!(h.unknown_pin_entries(), 0);
}

/// Enroll a device, remove what a server without this table would not have stored, and reopen the file.
async fn upgraded(also_consumed_by: Option<&str>) -> (Harness, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let mut old = harness_at(&path).await;
    if let Some(issuer) = also_consumed_by {
        let db = &old.state.db;
        let token = random();
        db.create_enrollment_token(&token, SAM, issuer, "TIER_1_STANDARD", T0 + 60)
            .expect("token");
        db.consume_enrollment_token(&token, T0).expect("consume");
    }
    let moderators = std::mem::take(&mut old.moderators);
    let device = old.device.clone();
    drop(old);
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute_batch("DROP TABLE IF EXISTS device_moderator_pins;")
        .expect("rewrite");
    let db = Database::open(&path, generate_master_key()).expect("upgrade");
    (serve(db, moderators, &device).await, dir)
}

#[tokio::test]
async fn upgrade_recovers_the_pin_from_the_enrollment_token() {
    for also_consumed_by in [None, Some(PINNED)] {
        let (h, _dir) = upgraded(also_consumed_by).await;
        for signer in [BACKUP, COSIGNER] {
            assert_eq!(h.give(signer).await, StatusCode::CONFLICT);
        }
        assert_eq!(h.stored_grants(), 0);
        assert_eq!(h.give(PINNED).await, StatusCode::CREATED);
        assert_eq!(h.unknown_pin_entries(), 0);
    }
}

#[tokio::test]
async fn upgrade_leaves_the_pin_unknown_when_the_tokens_disagree() {
    let (h, _dir) = upgraded(Some(BACKUP)).await;
    assert_eq!(h.give(BACKUP).await, StatusCode::CREATED);
    assert_eq!(h.unknown_pin_entries(), 1);
}
