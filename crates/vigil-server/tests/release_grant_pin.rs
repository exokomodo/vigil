//! A stored grant has to be signed by the moderator key that the device pinned at enrollment.

use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, ServerKeypair, UnlockGrant,
    sign_grant, verify_grant,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AccessRequestRecord, Database, DbError, NewDevice, QuorumApprovalRecord};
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
    clock: Arc<ManualServerClock>,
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
        clock.clone(),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    Harness {
        state,
        clock,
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

    fn grant(&self, signer: &str, grant_id: &str, scope: GrantScope) -> Value {
        self.grant_until(signer, grant_id, scope, T0 + 600)
    }

    fn grant_until(&self, signer: &str, id: &str, scope: GrantScope, expires_at: u64) -> Value {
        let grant = UnlockGrant {
            grant_id: id.to_owned(),
            device_id: self.device.clone(),
            issued_by_moderator_id: signer.to_owned(),
            scope,
            reason: "test".to_owned(),
            not_before: T0,
            expires_at,
            single_use: true,
        };
        let envelope = sign_grant(&grant, &self.moderator(signer).keypair).expect("sign");
        serde_json::to_value(envelope).expect("envelope")
    }

    fn release(&self, signer: &str) -> Value {
        self.grant(signer, &format!("grt_{signer}"), GrantScope::Unenroll)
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

    async fn try_open(&self, caller: &str, grant: Option<Value>) -> (StatusCode, Value) {
        let path = format!("devices/{}/unenroll-quorum", self.device);
        let body = json!({ "reason": "test", "grant_envelope": grant });
        self.post(caller, &path, &body).await
    }

    async fn open(&self, caller: &str, grant: Option<Value>) -> String {
        let (status, body) = self.try_open(caller, grant).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["quorum"]["id"].as_str().expect("id").to_owned()
    }

    async fn approve(
        &self,
        caller: &str,
        quorum: &str,
        grant: Option<Value>,
    ) -> (StatusCode, Value) {
        let path = format!("quorum/{quorum}/approve");
        self.post(caller, &path, &json!({ "grant_envelope": grant }))
            .await
    }

    fn stored_grants(&self) -> usize {
        self.state
            .db
            .list_active_grants(&self.device, T0)
            .expect("grants")
            .len()
    }

    fn assert_still_pending(&self, quorum: &str) {
        self.assert_pending_with(quorum, 1);
    }

    fn assert_pending_with(&self, quorum: &str, approvals: usize) {
        let db = &self.state.db;
        let request = db.get_quorum_request(quorum).expect("query");
        assert_eq!(request.expect("request").status, "pending");
        let recorded = db.list_quorum_approvals(quorum).expect("list");
        assert_eq!(recorded.len(), approvals);
        assert_eq!(self.stored_grants(), 0);
    }

    fn assert_released_by_pinned_key(&self, response: &(StatusCode, Value)) {
        let (status, body) = response;
        assert_eq!(*status, StatusCode::OK, "{body}");
        assert_eq!(body["quorum"]["status"], "approved");
        assert_eq!(body["pinned_key_known"], true);
        assert_ne!(
            body["approvals"][0]["moderator_id"],
            body["approvals"][1]["moderator_id"]
        );
        let grants = self
            .state
            .db
            .list_active_grants(&self.device, T0)
            .expect("grants");
        assert_eq!(grants.len(), 1);
        verify_grant(
            &grants[0].to_envelope(),
            self.moderator(PINNED).keypair.public_key(),
        )
        .expect("the device accepts the stored grant");
    }

    fn last_audit_action(&self) -> String {
        let log = self.state.db.list_audit_log(1).expect("audit");
        log[0].action.clone()
    }

    fn unknown_pin_entries(&self) -> usize {
        let log = self.state.db.list_audit_log(100).expect("audit");
        log.iter()
            .filter(|e| e.action == "GRANT_PINNED_KEY_UNKNOWN")
            .count()
    }
}

#[tokio::test]
async fn pinned_moderator_can_approve_last() {
    for opener_grant in [false, true] {
        let h = enrolled().await;
        let quorum = h
            .open(BACKUP, opener_grant.then(|| h.release(BACKUP)))
            .await;
        let response = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
        h.assert_released_by_pinned_key(&response);
    }
}

#[tokio::test]
async fn grant_from_the_first_approver_is_used_when_only_they_hold_the_pinned_key() {
    for final_grant in [false, true] {
        let h = enrolled().await;
        let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
        let response = h
            .approve(BACKUP, &quorum, final_grant.then(|| h.release(BACKUP)))
            .await;
        h.assert_released_by_pinned_key(&response);
        assert_eq!(h.unknown_pin_entries(), 0);
    }
}

#[tokio::test]
async fn approval_without_the_pinned_key_is_refused_and_can_still_be_completed() {
    let h = enrolled().await;
    let quorum = h.open(BACKUP, Some(h.release(BACKUP))).await;
    for grant in [None, Some(h.release(COSIGNER))] {
        let (status, body) = h.approve(COSIGNER, &quorum, grant).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let message = body["error"].as_str().expect("error");
        assert!(message.contains("approval not recorded"), "{message}");
        assert!(
            message.contains(&format!("{PINNED} has to approve")),
            "{message}"
        );
        h.assert_still_pending(&quorum);
    }
    let response = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn pinned_moderator_has_to_attach_their_grant() {
    let h = enrolled().await;
    let (status, body) = h.try_open(PINNED, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].to_string().contains("signed by your key"));
    let requests = h.state.db.list_quorum_requests_for_moderator(PINNED);
    assert!(requests.expect("requests").is_empty());

    let quorum = h.open(BACKUP, None).await;
    let (status, body) = h.approve(PINNED, &quorum, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].to_string().contains("attach"), "{body}");
    h.assert_still_pending(&quorum);
    let response = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn request_the_pinned_moderator_opened_without_a_grant_says_to_open_another() {
    let h = enrolled().await;
    let other = h.open(BACKUP, None).await;
    let db = &h.state.db;
    let mut request = db
        .get_quorum_request(&other)
        .expect("query")
        .expect("request");
    request.id = "qrm_old".to_owned();
    request.requested_by = PINNED.to_owned();
    db.create_quorum_request(&request).expect("old request");
    db.add_quorum_approval(&QuorumApprovalRecord {
        quorum_id: request.id.clone(),
        moderator_id: PINNED.to_owned(),
        moderator_key_id: h.moderator(PINNED).keypair.key_id().to_owned(),
        grant_payload_jcs: None,
        signature_b64: None,
        approved_at: T0,
    })
    .expect("old approval");

    let (status, body) = h
        .approve(BACKUP, &request.id, Some(h.release(BACKUP)))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["error"].to_string().contains("open a new request"),
        "{body}"
    );
    h.assert_still_pending(&request.id);
}

#[tokio::test]
async fn pinned_moderator_cannot_approve_twice() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    let (status, _) = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    h.assert_still_pending(&quorum);
}

#[tokio::test]
async fn approval_is_not_recorded_when_the_grant_cannot_be_stored() {
    let h = enrolled().await;
    let used = h.grant(PINNED, "grt_used", GrantScope::PauseFiltering);
    let (status, _) = h
        .post(PINNED, &format!("devices/{}/grants", h.device), &used)
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let quorum = h.open(BACKUP, None).await;
    let reused = h.grant(PINNED, "grt_used", GrantScope::Unenroll);
    let (status, _) = h.approve(PINNED, &quorum, Some(reused)).await;
    assert!(!status.is_success());
    let approvals = h.state.db.list_quorum_approvals(&quorum).expect("list");
    assert_eq!(approvals.len(), 1);

    let (status, _) = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::OK);
}

fn set_role(h: &Harness, id: &str, role: &str) {
    h.state
        .db
        .assign_moderator(id, SAM, role, T0)
        .expect("assign");
}

fn assert_conflict(response: &(StatusCode, Value), expected: &str) {
    let (status, body) = response;
    assert_eq!(*status, StatusCode::CONFLICT, "{body}");
    assert!(body["error"].to_string().contains(expected), "{body}");
}

#[tokio::test]
async fn a_grant_from_the_pinned_moderator_is_not_used_while_their_role_is_lapsed() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    set_role(&h, PINNED, "viewer");

    let (status, body) = h.approve(BACKUP, &quorum, Some(h.release(BACKUP))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["quorum"]["status"], "pending");
    for grant in [None, Some(h.release(COSIGNER))] {
        let response = h.approve(COSIGNER, &quorum, grant).await;
        assert_conflict(&response, &format!("{PINNED} has no acting role"));
    }
    assert_eq!(h.last_audit_action(), "UNENROLL_QUORUM_NOT_COMPLETED");
    h.assert_pending_with(&quorum, 2);

    set_role(&h, PINNED, "backup");
    let response = h.approve(COSIGNER, &quorum, None).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn a_new_request_completes_when_everyone_approved_before_the_role_was_restored() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    set_role(&h, PINNED, "viewer");
    let (status, _) = h.approve(BACKUP, &quorum, None).await;
    assert_eq!(status, StatusCode::OK);
    set_role(&h, PINNED, "backup");
    for id in [PINNED, BACKUP] {
        let response = h.approve(id, &quorum, Some(h.release(id))).await;
        assert_conflict(&response, "open a new request");
    }
    h.assert_pending_with(&quorum, 2);

    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    let response = h.approve(BACKUP, &quorum, None).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn pinned_moderator_attaches_a_grant_even_when_their_approval_is_not_the_last() {
    let h = enrolled().await;
    let quorum = h.open(BACKUP, None).await;
    set_role(&h, BACKUP, "viewer");

    let response = h.approve(PINNED, &quorum, None).await;
    assert_conflict(&response, "attach a grant_envelope");
    assert_eq!(h.last_audit_action(), "UNENROLL_QUORUM_NOT_COMPLETED");
    h.assert_still_pending(&quorum);

    let (status, body) = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["quorum"]["status"], "pending");
    h.assert_pending_with(&quorum, 2);
    let response = h.approve(COSIGNER, &quorum, None).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn a_lapsed_opener_does_not_count_next_to_the_pinned_moderator() {
    let h = enrolled().await;
    let quorum = h.open(BACKUP, Some(h.release(BACKUP))).await;
    set_role(&h, BACKUP, "viewer");
    let (status, body) = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["quorum"]["status"], "pending");
    h.assert_pending_with(&quorum, 2);
}

#[tokio::test]
async fn an_expired_grant_from_the_pinned_moderator_needs_a_new_request() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    h.clock.set(T0 + 601);
    let response = h.approve(BACKUP, &quorum, None).await;
    assert_conflict(&response, "open a new request");
    h.assert_still_pending(&quorum);

    let (status, body) = h.try_open(PINNED, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].to_string().contains("expired"), "{body}");

    let grant = h.grant_until(PINNED, "grt_fresh", GrantScope::Unenroll, T0 + 1_200);
    let quorum = h.open(PINNED, Some(grant)).await;
    let response = h.approve(BACKUP, &quorum, None).await;
    h.assert_released_by_pinned_key(&response);
}

#[tokio::test]
async fn unknown_pin_allows_release_and_reports_that_the_key_was_not_checked() {
    let h = unknown_pin().await;
    let quorum = h.open(PINNED, None).await;
    let (status, _) = h.approve(BACKUP, &quorum, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    h.assert_still_pending(&quorum);
    let (status, _) = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    h.assert_still_pending(&quorum);

    let (status, body) = h.approve(BACKUP, &quorum, Some(h.release(BACKUP))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["quorum"]["status"], "approved");
    assert_eq!(body["pinned_key_known"], false);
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
        let pause = |id: &str| h.grant(signer, id, GrantScope::PauseFiltering);
        [
            (format!("devices/{}/unenroll", h.device), h.release(signer)),
            (format!("devices/{}/grants", h.device), pause("grt_direct")),
            (
                "requests/req_sam/resolve".to_owned(),
                json!({ "approve": true, "grant_envelope": pause("grt_request") }),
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
    assert_eq!(h.stored_grants(), 3);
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
        let quorum = h.open(BACKUP, None).await;
        let (status, _) = h
            .approve(COSIGNER, &quorum, Some(h.release(COSIGNER)))
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        h.assert_still_pending(&quorum);
        let response = h.approve(PINNED, &quorum, Some(h.release(PINNED))).await;
        h.assert_released_by_pinned_key(&response);
    }
}

#[tokio::test]
async fn upgrade_leaves_the_pin_unknown_when_the_tokens_disagree() {
    let (h, _dir) = upgraded(Some(BACKUP)).await;
    let quorum = h.open(PINNED, None).await;
    let (status, body) = h.approve(BACKUP, &quorum, Some(h.release(BACKUP))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["pinned_key_known"], false);
}

fn audit_entries(h: &Harness, action: &str) -> usize {
    let log = h.state.db.list_audit_log(100).expect("audit");
    log.iter().filter(|e| e.action == action).count()
}

#[tokio::test]
async fn concurrent_final_approvals_release_the_device_once() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    let (backup, cosigner) = tokio::join!(
        h.approve(BACKUP, &quorum, None),
        h.approve(COSIGNER, &quorum, None),
    );
    let mut statuses = [backup.0, cosigner.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{backup:?} {cosigner:?}"
    );
    let approvals = h.state.db.list_quorum_approvals(&quorum).expect("list");
    assert_eq!(approvals.len(), 2);
    assert_eq!(h.stored_grants(), 1);
    assert_eq!(audit_entries(&h, "UNENROLL_QUORUM_APPROVED"), 1);
    assert_eq!(audit_entries(&h, "UNENROLL_QUORUM_NOT_COMPLETED"), 0);
}

#[tokio::test]
async fn a_resolved_request_takes_no_further_approval() {
    let h = enrolled().await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    let (status, body) = h.approve(BACKUP, &quorum, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let late = h.state.db.add_quorum_approval(&QuorumApprovalRecord {
        quorum_id: quorum.clone(),
        moderator_id: COSIGNER.to_owned(),
        moderator_key_id: h.moderator(COSIGNER).keypair.key_id().to_owned(),
        grant_payload_jcs: None,
        signature_b64: None,
        approved_at: T0,
    });
    assert!(matches!(late, Err(DbError::Conflict(_))), "{late:?}");
    let approvals = h.state.db.list_quorum_approvals(&quorum).expect("list");
    assert_eq!(approvals.len(), 2);
}

#[tokio::test]
async fn the_schema_refuses_changes_to_resolved_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let h = harness_at(&path).await;
    let quorum = h.open(PINNED, Some(h.release(PINNED))).await;
    let (status, body) = h.approve(BACKUP, &quorum, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    h.state
        .db
        .create_access_request(&AccessRequestRecord {
            id: "req_answered".to_owned(),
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

    let raw = rusqlite::Connection::open(&path).expect("open");
    raw.execute(
        "UPDATE access_requests SET status = 'denied', resolved_at = 1 WHERE id = 'req_answered'",
        [],
    )
    .expect("a pending request can be answered");
    for (case, sql) in [
        (
            "approval on an approved request",
            format!(
                "INSERT INTO quorum_approvals (quorum_id, moderator_id, moderator_key_id, approved_at)
                 VALUES ('{quorum}', '{COSIGNER}', 'key', {T0})"
            ),
        ),
        (
            "reopening a quorum request",
            format!("UPDATE quorum_requests SET status = 'pending' WHERE id = '{quorum}'"),
        ),
        (
            "answering an access request twice",
            "UPDATE access_requests SET status = 'approved' WHERE id = 'req_answered'".to_owned(),
        ),
    ] {
        assert!(raw.execute(&sql, []).is_err(), "{case}");
    }
    drop(raw);

    let db = &h.state.db;
    assert_eq!(db.list_quorum_approvals(&quorum).expect("list").len(), 2);
    let request = db.get_quorum_request(&quorum).expect("query");
    assert_eq!(request.expect("request").status, "approved");
    let answered = db.get_access_request("req_answered").expect("query");
    assert_eq!(answered.expect("request").status, "denied");
}
