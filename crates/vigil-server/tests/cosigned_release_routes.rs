//! What the server collects and hands on when key holders sign a release or a change of the key holders,
//! and what it refuses.

mod cosigned;
#[path = "support/mdm_signer.rs"]
mod mdm_signer;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use mdm_signer::{MDM_SIGNATURE, MdmSigner};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    CosignedEnvelope, CosignedKind, DeviceKeypair, KeyHolderChange, ModeratorKeypair,
    OfflineSecret, ReleaseGrant, ReleaseKeyHolders, SOLE_HOLDER_DELAY_SECS, ServerKeypair,
    TamperEventKind, TelemetrySeverity, sign_device_request, verify_key_holder_change,
    verify_release,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{AccessRequestRecord, Database, DbError, NewDevice, QuorumApprovalRecord};
use vigil_server::notify::{AlertDispatcher, AlertKind, MemoryNotifier, NoticeKind};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM: &str = "usr_sam";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const UDID: &str = "00008130-0011223344556677";
const ANN: &str = "mod_ann";
const BEN: &str = "mod_ben";
const CLEO: &str = "mod_cleo";
/// May act for Sam, and no device pinned the key.
const DAN: &str = "mod_dan";

static DEVICE_IDENTITY: LazyLock<MdmSigner> = LazyLock::new(MdmSigner::new);

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
    device: DeviceKeypair,
    moderators: HashMap<&'static str, (ModeratorKeypair, String)>,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// No device has reported its key holders yet.
fn harness() -> Harness {
    harness_on(Database::open_in_memory(generate_master_key()).expect("db"))
}

fn harness_on(db: Database) -> Harness {
    let device = DeviceKeypair::generate();
    db.create_user(SAM, SAM, None, T0).expect("user");
    let mut moderators = HashMap::new();
    for (id, role) in [
        (ANN, "primary"),
        (BEN, "backup"),
        (CLEO, "quorum_cosigner"),
        (DAN, "backup"),
    ] {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        db.assign_moderator(id, SAM, role, T0).expect("assign");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 60 * DAY)
            .expect("session");
        moderators.insert(id, (keypair, session));
    }
    for id in [LAPTOP, PHONE] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &device.public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_2_HARDENED",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        device,
        moderators,
    }
}

/// The laptop pinned the keys of Ann, Ben and Cleo, and needs two of them.
async fn reported() -> Harness {
    reported_on(harness()).await
}

async fn reported_on(h: Harness) -> Harness {
    let (status, _) = h.sync(LAPTOP, &h.holders(&[ANN, BEN, CLEO])).await;
    assert_eq!(status, StatusCode::OK);
    h
}

fn release() -> ReleaseGrant {
    cosigned::release(LAPTOP, (T0, T0 + DAY))
}

impl Harness {
    fn key(&self, moderator: &str) -> &ModeratorKeypair {
        &self.moderators[moderator].0
    }

    fn holders(&self, moderators: &[&str]) -> ReleaseKeyHolders {
        let keys: Vec<_> = moderators.iter().map(|id| self.key(id)).collect();
        cosigned::holders(&keys, 2)
    }

    fn signed(&self, release: &ReleaseGrant, moderators: &[&str]) -> CosignedEnvelope {
        let keys: Vec<_> = moderators.iter().map(|id| self.key(id)).collect();
        cosigned::sign_all(release, &keys)
    }

    fn change(&self, moderators: &[&str], threshold: u32) -> KeyHolderChange {
        let keys: Vec<_> = moderators.iter().map(|id| self.key(id)).collect();
        cosigned::change(LAPTOP, &keys, threshold, (T0, T0 + DAY))
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn call(
        &self,
        method: Method,
        caller: &str,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/mod/{path}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.moderators[caller].1),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.send(request).await
    }

    async fn post(
        &self,
        caller: &str,
        path: &str,
        envelope: &CosignedEnvelope,
    ) -> (StatusCode, Value) {
        self.call(Method::POST, caller, path, &json!({ "envelope": envelope }))
            .await
    }

    async fn open(&self, caller: &str, envelope: &CosignedEnvelope) -> (StatusCode, Value) {
        let path = format!("devices/{LAPTOP}/unenroll-quorum");
        self.post(caller, &path, envelope).await
    }

    async fn open_change(&self, caller: &str, change: &KeyHolderChange) -> (StatusCode, Value) {
        let envelope = change.sign(self.key(caller)).expect("sign");
        let path = format!("devices/{LAPTOP}/key-holders");
        self.post(caller, &path, &envelope).await
    }

    /// Add the signature of `moderator` to the message in `answer` and send it back.
    async fn approve(
        &self,
        moderator: &str,
        kind: CosignedKind,
        answer: &Value,
    ) -> (StatusCode, Value) {
        let mut envelope: CosignedEnvelope =
            serde_json::from_value(answer["envelope"].clone()).expect("envelope");
        envelope
            .add_signature(kind, self.key(moderator))
            .expect("sign");
        let id = answer["quorum"]["id"].as_str().expect("id");
        self.post(moderator, &format!("quorum/{id}/approve"), &envelope)
            .await
    }

    /// Open `release` as Ann and complete it as Ben.
    async fn approved(&self, release: &ReleaseGrant) {
        let opened = self.open(ANN, &self.signed(release, &[ANN])).await;
        assert_eq!(opened.0, StatusCode::CREATED);
        let done = self.approve(BEN, CosignedKind::Release, &opened.1).await;
        assert_eq!(done.0, StatusCode::OK);
        assert_eq!(done.1["quorum"]["status"], "approved");
    }

    async fn device_post(
        &self,
        device: &str,
        key: &DeviceKeypair,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(key, "POST", path, now, &body);
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    async fn sync(&self, device: &str, holders: &ReleaseKeyHolders) -> (StatusCode, Value) {
        let body = serde_json::to_vec(holders).expect("body");
        self.device_post(device, &self.device, "/api/v1/release/sync", body)
            .await
    }

    /// What the list of keys says about requests.
    async fn shown_requests(&self, moderator: &str) -> Value {
        let path = format!("users/{SAM}/key-checks");
        let (status, body) = self.call(Method::GET, moderator, &path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        body["requests"].clone()
    }

    fn alerted(&self) -> Vec<AlertKind> {
        let alerts = self.notifier.snapshot();
        alerts.iter().map(|alert| alert.kind).collect()
    }

    fn requests(&self) -> usize {
        let requests = self.state.db.list_quorum_requests_for_moderator(ANN);
        requests.expect("requests").len()
    }

    fn audited(&self, action: &str) -> Vec<Value> {
        let entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries
            .iter()
            .filter(|e| e.action == action)
            .map(|e| serde_json::from_str(&e.details_json).expect("details"))
            .collect()
    }

    fn enroll_mdm(&self, device: &str) -> String {
        let secret = random();
        let db = &self.state.db;
        db.create_mdm_enrollment_secret(&secret, device, ANN, T0)
            .expect("secret");
        let record = db.find_mdm_enrollment_secret(&secret, device).expect("db");
        db.authenticate_mdm_enrollment(&record.expect("record"), UDID, "topic", T0)
            .expect("enroll");
        format!("device_id={device}&secret={secret}")
    }

    async fn remove_profile(&self) -> StatusCode {
        let body = json!({ "request_type": "RemoveProfile", "identifier": "org.example.profile" });
        let path = format!("mdm/devices/{UDID}/commands");
        self.call(Method::POST, ANN, &path, &body).await.0
    }

    /// What the managed device gets when it asks for the next command.
    async fn next_command(&self, query: &str) -> (StatusCode, Vec<u8>) {
        let body = format!(
            "<plist version=\"1.0\"><dict><key>Status</key><string>Idle</string>\
             <key>UDID</key><string>{UDID}</string></dict></plist>"
        );
        let request = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/v1/mdm/connect?{query}"))
            .header(MDM_SIGNATURE, DEVICE_IDENTITY.sign(body.as_bytes()))
            .body(Body::from(body))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        (status, body.expect("body").to_vec())
    }
}

#[tokio::test]
async fn a_device_gets_the_release_only_after_two_holders_signed_it() {
    let h = reported().await;
    let holders = h.holders(&[ANN, BEN, CLEO]);
    let release = release();
    let (status, opened) = h.open(ANN, &h.signed(&release, &[ANN])).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(opened["quorum"]["status"], "pending");
    assert_eq!(opened["quorum"]["required_approvals"], 2);
    assert_eq!(opened["quorum"]["reason"], release.reason);
    let nothing = json!({ "key_holder_change": null, "release": null });
    assert_eq!(h.sync(LAPTOP, &holders).await.1, nothing);

    let (status, _) = h.approve(CLEO, CosignedKind::Release, &opened).await;
    assert_eq!(status, StatusCode::OK);
    let mut answer = h.sync(LAPTOP, &holders).await.1;
    let envelope = serde_json::from_value(answer["release"].take()).expect("release");
    let accepted = verify_release(&envelope, &holders, LAPTOP, T0).expect("accepted");
    assert_eq!(accepted, release);

    // The other device of the same user gets nothing, and a set of the same keys that is no longer the
    // approved version gets nothing either.
    assert_eq!(h.sync(PHONE, &holders).await.1, nothing);
    h.clock.advance(DAY + 1);
    assert_eq!(h.sync(LAPTOP, &holders).await.1, nothing);
}

#[tokio::test]
async fn a_request_that_the_device_would_refuse_is_not_opened() {
    let h = reported().await;
    let changed = |edit: fn(&mut ReleaseGrant)| {
        let mut release = release();
        edit(&mut release);
        h.signed(&release, &[ANN])
    };
    let mut forged = h.signed(&release(), &[ANN]);
    forged.payload_jcs = changed(|r| r.reason = "other".to_owned()).payload_jcs;
    let mut not_canonical = h.signed(&release(), &[ANN]);
    not_canonical.payload_jcs.push(' ');
    let as_change = h.change(&[ANN, BEN], 2).sign(h.key(ANN)).expect("sign");
    let nobody = CosignedEnvelope {
        signatures: Vec::new(),
        ..h.signed(&release(), &[ANN])
    };
    let refused = [
        (ANN, changed(|r| r.device_id = PHONE.to_owned()), 400),
        (ANN, changed(|r| r.expires_at = T0 - 1), 400),
        (ANN, changed(|r| r.not_before = T0 + 1), 400),
        (ANN, changed(|r| r.expires_at = T0 + 14 * DAY + 1), 400),
        (ANN, changed(|r| r.threshold = 1), 400),
        (ANN, changed(|r| r.holders_version = 0), 409),
        (ANN, changed(|r| r.holders_version = 2), 409),
        (ANN, forged, 400),
        (ANN, not_canonical, 400),
        (ANN, as_change, 400),
        (ANN, nobody, 409),
        // Signed by someone else, and by a key that the device did not pin.
        (ANN, h.signed(&release(), &[BEN]), 409),
        (DAN, h.signed(&release(), &[DAN]), 409),
    ];
    for (i, (caller, envelope, expected)) in refused.iter().enumerate() {
        let (status, _) = h.open(caller, envelope).await;
        assert_eq!(status.as_u16(), *expected, "case {i}");
    }
    assert_eq!(h.requests(), 0);
    assert_eq!(h.audited("UNENROLL_QUORUM_REQUESTED").len(), 0);
    assert_eq!(h.alerted().len(), 0);
    assert_eq!(h.shown_requests(ANN).await, json!([]));
}

#[tokio::test]
async fn a_second_signature_counts_only_from_another_holder_over_the_same_message() {
    let h = reported().await;
    let release = release();
    let (_, opened) = h.open(ANN, &h.signed(&release, &[ANN])).await;
    let id = opened["quorum"]["id"].as_str().expect("id");
    let path = format!("quorum/{id}/approve");
    let mut other = release.clone();
    other.reason = "other".to_owned();
    // Ann's valid signature under the name of Ben.
    let mut renamed = h.signed(&release, &[ANN]);
    h.key(BEN)
        .key_id()
        .clone_into(&mut renamed.signatures[0].moderator_key_id);
    for (caller, envelope, expected) in [
        (ANN, h.signed(&release, &[ANN]), 409),
        (BEN, h.signed(&release, &[ANN]), 409),
        (BEN, renamed, 400),
        (BEN, h.signed(&other, &[ANN, BEN]), 400),
        (DAN, h.signed(&release, &[ANN, DAN]), 409),
    ] {
        let (status, _) = h.post(caller, &path, &envelope).await;
        assert_eq!(status.as_u16(), expected);
    }
    let requested = AlertKind::from(NoticeKind::ReleaseRequested);
    assert_eq!(h.alerted(), [requested], "none for a refused signature");
    let approvals = h.state.db.list_quorum_approvals(id).expect("db");
    assert_eq!(approvals.len(), 1);
    assert!(!h.state.db.has_approved_release(LAPTOP, T0).expect("db"));

    let (status, _) = h.post(BEN, &path, &h.signed(&release, &[BEN])).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h.post(CLEO, &path, &h.signed(&release, &[CLEO])).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_request_that_ran_out_is_not_completed() {
    let h = reported().await;
    let mut release = release();
    release.expires_at = T0 + 7 * DAY;
    let (_, opened) = h.open(ANN, &h.signed(&release, &[ANN])).await;
    h.clock.advance(DAY + 1);
    let (status, _) = h.approve(BEN, CosignedKind::Release, &opened).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let id = opened["quorum"]["id"].as_str().expect("id");
    let request = h.state.db.get_quorum_request(id).expect("db");
    assert_eq!(request.expect("request").status, "expired");
}

#[tokio::test]
async fn a_device_that_never_reported_its_holders_cannot_be_released() {
    let h = harness();
    let (status, body) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, _) = h.open_change(ANN, &h.change(&[ANN, BEN], 2)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(h.requests(), 0);
}

#[tokio::test]
async fn a_device_with_one_holder_can_only_get_more_of_them() {
    let h = harness();
    let alone = h.holders(&[ANN]);
    h.sync(LAPTOP, &alone).await;
    let (status, _) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let change = h.change(&[ANN, BEN], 2);
    let (status, opened) = h.open_change(ANN, &change).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(opened["quorum"]["status"], "pending");
    let (status, done) = h.approve(BEN, CosignedKind::KeyHolders, &opened).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(done["quorum"]["status"], "approved");

    let mut answer = h.sync(LAPTOP, &alone).await.1;
    let envelope = serde_json::from_value(answer["key_holder_change"].take()).expect("change");
    let next = verify_key_holder_change(&envelope, &alone, LAPTOP, T0).expect("accepted");
    assert_eq!(next.release_not_before(), T0 + SOLE_HOLDER_DELAY_SECS);
    let (status, answer) = h.sync(LAPTOP, &next).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer["key_holder_change"].is_null());
    assert_eq!(
        h.notifier.snapshot().last().expect("alert").kind,
        AlertKind::from(NoticeKind::ReleaseKeysChanged)
    );

    // Two signatures release it, and not before the wait is over.
    let mut early = release();
    early.holders_version = 2;
    let (status, _) = h.open(ANN, &h.signed(&early, &[ANN])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    h.clock.advance(SOLE_HOLDER_DELAY_SECS);
    let now = h.clock.now_unix_ts();
    let mut late = cosigned::release(LAPTOP, (now, now + DAY));
    late.holders_version = 2;
    h.approved(&late).await;
}

#[tokio::test]
async fn a_change_of_the_holders_needs_two_of_them_and_every_new_one() {
    let h = reported().await;
    let holders = h.holders(&[ANN, BEN, CLEO]);
    let change = h.change(&[ANN, BEN, DAN], 2);
    let (status, _) = h.open_change(DAN, &change).await;
    assert_eq!(status, StatusCode::CREATED, "the new holder may begin");
    let (_, opened) = h.open_change(ANN, &change).await;
    assert_eq!(opened["quorum"]["required_approvals"], 3);
    let (_, second) = h.approve(DAN, CosignedKind::KeyHolders, &opened).await;
    assert_eq!(second["quorum"]["status"], "pending");
    let answer = h.sync(LAPTOP, &holders).await.1;
    assert!(answer["key_holder_change"].is_null());
    let (_, third) = h.approve(BEN, CosignedKind::KeyHolders, &second).await;
    assert_eq!(third["quorum"]["status"], "approved");
    let answer = h.sync(LAPTOP, &holders).await.1;
    assert!(answer["key_holder_change"].is_object());

    let mut skips = change.clone();
    skips.version = 3;
    let mut replays = change.clone();
    replays.version = 1;
    let mut elsewhere = change.clone();
    elsewhere.device_id = PHONE.to_owned();
    let mut one = change.clone();
    one.holders.truncate(1);
    for (refused, expected) in [
        (h.change(&[ANN, BEN], 1), 400),
        (h.change(&[ANN, BEN], 3), 400),
        (one, 400),
        (elsewhere, 400),
        (skips, 409),
        (replays, 409),
    ] {
        let (status, _) = h.open_change(ANN, &refused).await;
        assert_eq!(status.as_u16(), expected);
    }
}

/// The console says so before anybody signs, because the change can then never be completed.
#[tokio::test]
async fn an_added_holder_without_an_account_that_may_act_cannot_hand_in_the_signature() {
    let mut h = reported().await;
    for (id, role) in [("mod_stranger", None), ("mod_viewer", Some("viewer"))] {
        let keypair = ModeratorKeypair::generate();
        let key = keypair.public_key();
        let db = &h.state.db;
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        if let Some(role) = role {
            db.assign_moderator(id, SAM, role, T0).expect("assign");
        }
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + DAY)
            .expect("session");
        h.moderators.insert(id, (keypair, session));

        let (_, opened) = h.open_change(ANN, &h.change(&[ANN, BEN, id], 2)).await;
        let (_, second) = h.approve(BEN, CosignedKind::KeyHolders, &opened).await;
        assert_eq!(second["quorum"]["status"], "pending");
        let (status, _) = h.approve(id, CosignedKind::KeyHolders, &second).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Nor can somebody else hand it in for them.
        let mut envelope: CosignedEnvelope =
            serde_json::from_value(second["envelope"].clone()).expect("envelope");
        envelope
            .add_signature(CosignedKind::KeyHolders, h.key(id))
            .expect("sign");
        let quorum = second["quorum"]["id"].as_str().expect("id");
        let (status, _) = h
            .post(CLEO, &format!("quorum/{quorum}/approve"), &envelope)
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let answer = h.sync(LAPTOP, &h.holders(&[ANN, BEN, CLEO])).await.1;
        assert!(answer["key_holder_change"].is_null());
    }
}

#[tokio::test]
async fn a_request_to_change_the_holders_is_announced_at_once() {
    let h = reported().await;
    let changes = async |moderator| h.shown_requests(moderator).await;
    let refused = h.open_change(ANN, &h.change(&[ANN, BEN], 1)).await;
    assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    assert_eq!(h.notifier.snapshot().len(), 0);
    assert_eq!(changes(BEN).await, json!([]));

    let (_, opened) = h.open_change(ANN, &h.change(&[ANN, BEN], 2)).await;
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].kind,
        AlertKind::from(NoticeKind::KeyHolderChangeRequested)
    );
    assert_eq!(alerts[0].severity, TelemetrySeverity::Warn);
    assert_eq!(alerts[0].device_id, LAPTOP);
    assert_eq!(alerts[0].user_id, SAM);
    let mut expected = json!([{
        "device_id": LAPTOP, "action": "change_key_holders", "asked_by": ANN, "asked_at": T0, "expires_at": T0 + DAY,
        "state": "waiting",
    }]);
    assert_eq!(changes(BEN).await, expected);

    h.approve(BEN, CosignedKind::KeyHolders, &opened).await;
    expected[0]["state"] = json!("signed");
    assert_eq!(changes(BEN).await, expected);
    assert_eq!(h.notifier.snapshot().len(), 1, "one alert for the request");

    // Nobody signs the next one, and after a month neither is news.
    h.clock.advance(60);
    h.open_change(BEN, &h.change(&[ANN, BEN], 2)).await;
    h.clock.advance(DAY + 1);
    assert_eq!(changes(ANN).await[0]["state"], "not_signed");
    assert_eq!(changes(ANN).await[1]["state"], "signed");
    h.clock.advance(30 * DAY);
    assert_eq!(changes(ANN).await, json!([]));
}

#[tokio::test]
async fn a_release_is_announced_when_it_is_asked_for_and_when_it_is_signed() {
    let h = reported().await;
    let (_, opened) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    let mut expected = json!([{
        "device_id": LAPTOP, "action": "unenroll", "asked_by": ANN, "asked_at": T0,
        "expires_at": T0 + DAY, "state": "waiting",
    }]);
    let requested = AlertKind::from(NoticeKind::ReleaseRequested);
    assert_eq!(h.alerted(), [requested]);
    assert_eq!(h.shown_requests(BEN).await, expected);

    h.approve(BEN, CosignedKind::Release, &opened).await;
    let signed = AlertKind::from(NoticeKind::ReleaseSigned);
    assert_eq!(h.alerted(), [requested, signed]);
    expected[0]["state"] = json!("signed");
    assert_eq!(h.shown_requests(BEN).await, expected);
    for alert in h.notifier.snapshot() {
        assert_eq!(alert.severity, TelemetrySeverity::Warn);
        assert_eq!(
            (alert.device_id.as_str(), alert.user_id.as_str()),
            (LAPTOP, SAM)
        );
        let sent = serde_json::to_string(&alert).expect("alert");
        assert!(!sent.contains(&release().reason), "{sent}");
    }

    // The device did not take it before it ended.
    h.clock.advance(DAY + 1);
    expected[0]["state"] = json!("lapsed");
    assert_eq!(h.shown_requests(BEN).await, expected);
}

#[tokio::test]
async fn a_new_set_of_holders_cancels_releases_signed_before() {
    let h = reported().await;
    h.approved(&release()).await;
    let holders = h.holders(&[ANN, BEN, CLEO]);
    let change = h.change(&[ANN, BEN], 2);
    let (_, opened) = h.open_change(ANN, &change).await;
    h.approve(BEN, CosignedKind::KeyHolders, &opened).await;
    let mut answer = h.sync(LAPTOP, &holders).await.1;
    let envelope = serde_json::from_value(answer["key_holder_change"].take()).expect("change");
    let next = verify_key_holder_change(&envelope, &holders, LAPTOP, T0).expect("accepted");
    let (status, answer) = h.sync(LAPTOP, &next).await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer["release"].is_null());
    assert!(!h.state.db.has_approved_release(LAPTOP, T0).expect("db"));
}

#[tokio::test]
async fn a_device_that_reports_an_unapproved_set_raises_a_severe_alert() {
    let h = reported().await;
    assert_eq!(h.notifier.snapshot().len(), 0, "the first set is expected");
    let (status, _) = h.sync(LAPTOP, &h.holders(&[ANN, DAN])).await;
    assert_eq!(status, StatusCode::OK);
    let alerts = h.notifier.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, TamperEventKind::PolicyRollbackAttempt);
    assert_eq!(alerts[0].severity, TelemetrySeverity::HighTamper);
    let events = h.state.db.list_tamper_events_for_user(SAM, 10);
    let events = events.expect("events");
    assert_eq!(events.len(), 1);
    let metadata: Value = serde_json::from_str(&events[0].metadata_json).expect("metadata");
    assert_eq!(metadata["reason"], "release_keys_changed_without_approval");
    let reports = h.audited("RELEASE_KEYS_REPORTED");
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["expected"], false);

    // The same set again is no news.
    h.sync(LAPTOP, &h.holders(&[ANN, DAN])).await;
    assert_eq!(h.notifier.snapshot().len(), 1);
    assert_eq!(h.audited("RELEASE_KEYS_REPORTED").len(), 2);
}

#[tokio::test]
async fn only_an_enrolled_device_reports_its_own_holders() {
    let h = harness();
    let holders = h.holders(&[ANN, BEN]);
    let body = serde_json::to_vec(&holders).expect("body");
    let path = "/api/v1/release/sync";
    let stranger = DeviceKeypair::generate();
    let (status, _) = h.device_post(LAPTOP, &stranger, path, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let version_zero = ReleaseKeyHolders::without_device(holders.keys().to_vec()).expect("set");
    let mut low = serde_json::to_value(&holders).expect("json");
    low["threshold"] = json!(1);
    for refused in [
        serde_json::to_vec(&version_zero).expect("body"),
        low.to_string().into_bytes(),
        b"{}".to_vec(),
    ] {
        let (status, _) = h.device_post(LAPTOP, &h.device, path, refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert!(h.state.db.key_holders(LAPTOP).expect("db").is_none());

    let alias = "/api/v1/device/release/sync";
    let (status, _) = h.device_post(LAPTOP, &h.device, alias, body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.state.db.key_holders(LAPTOP).expect("db"), Some(holders));

    h.state
        .db
        .set_device_deadman_state(LAPTOP, "unenrolled", Some(T0))
        .expect("release");
    let (status, _) = h.device_post(LAPTOP, &h.device, path, body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn the_dashboard_says_who_can_release_each_device() {
    let h = reported().await;
    let (_, dashboard) = h.call(Method::GET, ANN, "dashboard", &json!({})).await;
    let mut keys = dashboard["release_keys"].as_array().expect("list").clone();
    keys.sort_by_key(|k| k["device_id"].as_str().map(str::to_owned));
    let encoded = [ANN, BEN, CLEO].map(|id| h.key(id).public_key().to_base64url());
    assert_eq!(
        keys[0],
        json!({
            "device_id": LAPTOP,
            "reported_at": T0,
            "version": 1,
            "threshold": 2,
            "holders": encoded,
            "release_not_before": 0,
        })
    );
    assert_eq!(keys[1]["reported_at"], Value::Null);
    assert_eq!(keys[1]["holders"], json!([]));
    let path = format!("devices/{LAPTOP}/key-holders");
    let (status, one) = h.call(Method::GET, ANN, &path, &json!({})).await;
    assert_eq!((status, one), (StatusCode::OK, keys[0].clone()));
}

#[tokio::test]
async fn the_route_that_released_with_one_signature_is_gone() {
    let h = reported().await;
    let path = format!("devices/{LAPTOP}/unenroll");
    let (status, _) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = h.post(ANN, &path, &h.signed(&release(), &[ANN, BEN])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_profile_is_removed_only_after_a_release() {
    let h = reported().await;
    let query = h.enroll_mdm(LAPTOP);
    assert_eq!(h.remove_profile().await, StatusCode::CONFLICT);
    // One that an earlier version queued.
    h.state
        .db
        .enqueue_mdm_command("CMD-1", UDID, "RemoveProfile", "<old/>", Some(ANN), T0)
        .expect("queue");
    assert_eq!(h.next_command(&query).await, (StatusCode::OK, Vec::new()));
    let kept_back = h.audited("MDM_COMMAND_NOT_DELIVERED");
    assert_eq!(
        kept_back[0]["reason"],
        "no_release_signed_by_enough_key_holders"
    );

    h.approved(&release()).await;
    assert_eq!(h.remove_profile().await, StatusCode::CREATED);
    let (status, body) = h.next_command(&query).await;
    assert_eq!(status, StatusCode::OK);
    let body = String::from_utf8(body).expect("text");
    assert!(body.contains("RemoveProfile"));
}

#[tokio::test]
async fn a_device_that_only_mdm_manages_needs_two_acting_moderators() {
    let h = harness();
    h.enroll_mdm(LAPTOP);
    let mut release = release();
    release.holders_version = 0;
    let (status, opened) = h.open(ANN, &h.signed(&release, &[ANN])).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(h.remove_profile().await, StatusCode::CONFLICT);
    let (status, _) = h.approve(DAN, CosignedKind::Release, &opened).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.remove_profile().await, StatusCode::CREATED);

    // The signature of a moderator who may no longer act stops counting.
    h.state
        .db
        .assign_moderator(DAN, SAM, "viewer", T0)
        .expect("assign");
    assert_eq!(h.remove_profile().await, StatusCode::CONFLICT);
}

#[tokio::test]
async fn concurrent_last_signatures_complete_a_request_once() {
    let h = reported().await;
    let (_, opened) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    let (ben, cleo) = tokio::join!(
        h.approve(BEN, CosignedKind::Release, &opened),
        h.approve(CLEO, CosignedKind::Release, &opened),
    );
    let mut statuses = [ben.0, cleo.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{ben:?} {cleo:?}"
    );
    let quorum = opened["quorum"]["id"].as_str().expect("id");
    let approvals = h.state.db.list_quorum_approvals(quorum).expect("list");
    assert_eq!(approvals.len(), 2);
    let audit = h.state.db.list_audit_log(100).expect("audit");
    let entries = |action| audit.iter().filter(|e| e.action == action).count();
    assert_eq!(entries("UNENROLL_QUORUM_APPROVED"), 1);
    assert_eq!(entries("UNENROLL_QUORUM_NOT_COMPLETED"), 0);

    let late = h.state.db.add_quorum_approval(&QuorumApprovalRecord {
        quorum_id: quorum.to_owned(),
        moderator_id: DAN.to_owned(),
        moderator_key_id: h.key(DAN).key_id().to_owned(),
        grant_payload_jcs: None,
        signature_b64: None,
        approved_at: T0,
    });
    assert!(matches!(late, Err(DbError::Conflict(_))), "{late:?}");
}

#[tokio::test]
async fn the_schema_refuses_changes_to_resolved_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("db");
    let h = reported_on(harness_on(db)).await;
    let (_, opened) = h.open(ANN, &h.signed(&release(), &[ANN])).await;
    let (status, body) = h.approve(BEN, CosignedKind::Release, &opened).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let quorum = opened["quorum"]["id"].as_str().expect("id");
    let db = &h.state.db;
    db.create_access_request(&AccessRequestRecord {
        id: "req_answered".to_owned(),
        device_id: LAPTOP.to_owned(),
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
            "signature on an approved request",
            format!(
                "INSERT INTO quorum_approvals (quorum_id, moderator_id, moderator_key_id, approved_at)
                 VALUES ('{quorum}', '{CLEO}', 'key', {T0})"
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

    assert_eq!(db.list_quorum_approvals(quorum).expect("list").len(), 2);
    let request = db.get_quorum_request(quorum).expect("query");
    assert_eq!(request.expect("request").status, "approved");
    let answered = db.get_access_request("req_answered").expect("query");
    assert_eq!(answered.expect("request").status, "denied");
}
