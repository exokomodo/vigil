//! How long what a moderator issues may last, what stops counting when the moderator may no longer act
//! for the user, which device a policy may name, and that the audit log holds no text a moderator typed.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, PolicyBundle, ServerKeypair,
    SignedEnvelope, TelemetrySeverity, UnlockGrant, sign_device_request, sign_grant, sign_policy,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{
    AccessRequestRecord, Database, NewDevice, NewHeartbeat, QuorumApprovalRecord,
    QuorumRequestRecord, UnlockGrantRecord,
};
use vigil_server::deadman::sweep_deadman_switch;
use vigil_server::destination::{DestinationPolicy, HostResolver};
use vigil_server::grant_limits::{MAX_START_DELAY_SECS, MAX_TRAVEL_WINDOW_SECS};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const DAY: u64 = 86_400;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const SAM_LAPTOP: &str = "dev_sam";
const ALEX_LAPTOP: &str = "dev_alex";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    device: DeviceKeypair,
    /// The signing key and session of each moderator.
    moderators: HashMap<&'static str, (ModeratorKeypair, String)>,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sam and Alex have one device each. `PRIMARY` and `BACKUP` may act for both.
/// Gives every host a public address, so that no test looks up a name.
struct PublicHosts;

#[async_trait]
impl HostResolver for PublicHosts {
    async fn resolve(&self, _host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![([203, 0, 113, 10], port).into()])
    }
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let device = DeviceKeypair::generate();
    let mut moderators = HashMap::new();
    for id in [PRIMARY, BACKUP] {
        let keypair = ModeratorKeypair::generate();
        let public = keypair.public_key();
        db.create_moderator(
            id,
            id,
            id,
            &random(),
            &public.to_base64url(),
            public.key_id(),
            T0,
        )
        .expect("moderator");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 30 * DAY)
            .expect("session");
        moderators.insert(id, (keypair, session));
    }
    for (user, device_id) in [(SAM, SAM_LAPTOP), (ALEX, ALEX_LAPTOP)] {
        db.create_user(user, user, None, T0).expect("user");
        db.assign_moderator(PRIMARY, user, "primary", T0)
            .expect("assign");
        db.assign_moderator(BACKUP, user, "backup", T0)
            .expect("assign");
        db.create_device(&NewDevice {
            id: device_id,
            user_id: user,
            name: device_id,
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
    let dispatcher = AlertDispatcher::new()
        .with_destinations(DestinationPolicy::default().with_resolver(Arc::new(PublicHosts)));
    dispatcher.add_notifier(TelemetrySeverity::Info, Arc::new(MemoryNotifier::new()));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    let app = build_app(Arc::clone(&state));
    Harness {
        state,
        clock,
        app,
        device,
        moderators,
    }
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
        method: Method,
        caller: Option<&str>,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = caller {
            let session = &self.moderators[id].1;
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        self.send(request.body(Body::from(body.to_string())).expect("request"))
            .await
    }

    async fn post(&self, caller: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        self.call(Method::POST, Some(caller), path, body).await
    }

    async fn set_backup_role(&self, role: &str) {
        let body = json!({ "moderator_id": BACKUP, "user_id": SAM, "role": role });
        let (status, _) = self.post(PRIMARY, "mod/assignments", &body).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    async fn enrollment_token(&self, ttl: Option<u64>) -> (StatusCode, Value) {
        let body = json!({ "user_id": SAM, "ttl_secs": ttl });
        self.post(BACKUP, "mod/enrollment-tokens", &body).await
    }

    async fn enroll(&self, token: &Value) -> StatusCode {
        let body = json!({
            "enrollment_token": token,
            "device_name": "tablet",
            "platform": "linux",
            "device_pk_b64": DeviceKeypair::generate().public_key().to_base64url(),
        });
        self.call(Method::POST, None, "enroll", &body).await.0
    }

    async fn sign_in(&self, code: &Value) -> StatusCode {
        let body = json!({ "login_code": code });
        self.call(Method::POST, None, "user/login", &body).await.0
    }

    /// A grant for Sam's device, valid from `window.0` to `window.1` and signed by `BACKUP`.
    fn grant(&self, scope: GrantScope, window: (u64, u64)) -> SignedEnvelope {
        let grant = UnlockGrant {
            grant_id: format!("grt_{}", random()),
            device_id: SAM_LAPTOP.to_owned(),
            issued_by_moderator_id: BACKUP.to_owned(),
            scope,
            reason: "test".to_owned(),
            not_before: window.0,
            expires_at: window.1,
            single_use: true,
        };
        sign_grant(&grant, &self.moderators[BACKUP].0).expect("sign")
    }

    async fn submit_grant(&self, scope: GrantScope, window: (u64, u64)) -> StatusCode {
        let body = serde_json::to_value(self.grant(scope, window)).expect("envelope");
        let path = format!("mod/devices/{SAM_LAPTOP}/grants");
        self.post(BACKUP, &path, &body).await.0
    }

    /// Issue a grant for Sam's device as `BACKUP`.
    async fn issue_grant(&self, scope: GrantScope) {
        let status = self.submit_grant(scope, (T0, T0 + DAY)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    /// Store a grant as an earlier version did, without a limit.
    fn store_earlier_grant(&self, scope: GrantScope, window: (u64, u64)) {
        let scope_json = serde_json::to_string(&scope).expect("scope");
        let envelope = self.grant(scope, window);
        let record = UnlockGrantRecord {
            id: format!("grt_{}", random()),
            device_id: SAM_LAPTOP.to_owned(),
            moderator_id: BACKUP.to_owned(),
            scope_json,
            reason: "test".to_owned(),
            not_before: window.0,
            expires_at: window.1,
            payload_jcs: envelope.payload_jcs,
            moderator_key_id: envelope.moderator_key_id,
            signature_b64: envelope.signature_ed25519,
            revoked_at: None,
            created_at: window.0,
        };
        self.state.db.insert_unlock_grant(&record).expect("grant");
    }

    fn device_was_healthy(&self) {
        let db = &self.state.db;
        let changed = db.set_device_deadman_state(SAM_LAPTOP, "healthy", None);
        assert!(changed.expect("state"));
    }

    fn device_reported(&self) {
        let now = self.clock.now_unix_ts();
        let heartbeat = NewHeartbeat {
            device_id: SAM_LAPTOP,
            seq: 1,
            device_unix_ts: now,
            received_at: now,
            monotonic_uptime_sec: 0,
            active_policy_version: 0,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: None,
        };
        let db = &self.state.db;
        let recorded = db.in_transaction(|tx| tx.record_heartbeat(&heartbeat));
        assert!(recorded.expect("heartbeat"));
    }

    async fn state_after_sweep(&self) -> String {
        sweep_deadman_switch(&self.state).await.expect("sweep");
        let device = self.state.db.get_device(SAM_LAPTOP).expect("db");
        device.expect("device").deadman_state
    }

    /// How many grants the server relays to Sam's device.
    async fn relayed_grants(&self) -> usize {
        let path = "/api/v1/grants/active";
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(&self.device, "GET", path, now, &[]);
        let request = Request::builder()
            .uri(path)
            .header("X-Device-Id", SAM_LAPTOP)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        body["grants"].as_array().expect("grants").len()
    }

    async fn publish(&self, version: u64, device_id: Option<&str>) -> StatusCode {
        let mut policy: PolicyBundle = serde_json::from_value(json!({
            "policy_id": format!("pol_{}", random()),
            "policy_version": version,
            "user_id": SAM,
            "issued_at": T0,
            "not_before": T0,
            "expires_at": T0 + DAY,
        }))
        .expect("policy");
        policy.device_id = device_id.map(str::to_owned);
        let envelope = sign_policy(&policy, &self.moderators[PRIMARY].0).expect("sign");
        let body = serde_json::to_value(envelope).expect("envelope");
        self.post(PRIMARY, "mod/policies", &body).await.0
    }
}

#[tokio::test]
async fn an_enrollment_token_lasts_a_day_at_most() {
    let h = harness();
    for refused in [DAY + 1, u64::MAX] {
        let (status, _) = h.enrollment_token(Some(refused)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.state.db.list_audit_log(10).expect("audit").len(), 0);
    for (ttl, lasts) in [(None, 1_800), (Some(DAY), DAY)] {
        let (status, body) = h.enrollment_token(ttl).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["expires_at"], T0 + lasts);
    }
}

#[tokio::test]
async fn a_two_person_request_lasts_a_week_at_most() {
    let h = harness();
    let path = format!("mod/devices/{SAM_LAPTOP}/unenroll-quorum");
    let open = |ttl: Option<u64>| json!({ "reason": "test", "ttl_secs": ttl });
    for refused in [7 * DAY + 1, u64::MAX] {
        let (status, _) = h.post(PRIMARY, &path, &open(Some(refused))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let requests = h
        .state
        .db
        .list_quorum_requests_for_moderator(PRIMARY)
        .expect("requests");
    assert_eq!(requests.len(), 0);
    for (ttl, lasts) in [(None, DAY), (Some(7 * DAY), 7 * DAY)] {
        let (status, body) = h.post(PRIMARY, &path, &open(ttl)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body["quorum"]["expires_at"], T0 + lasts);
    }
}

#[tokio::test]
async fn a_login_code_lasts_fifteen_minutes_whatever_the_caller_sends() {
    let h = harness();
    let path = format!("mod/users/{SAM}/login-code");
    let (status, body) = h.post(BACKUP, &path, &json!({ "ttl_secs": DAY })).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["expires_at"], T0 + 900);
    h.clock.advance(901);
    assert_eq!(
        h.sign_in(&body["login_code"]).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_enrollment_token_works_only_while_its_issuer_may_act() {
    let h = harness();
    let token = h.enrollment_token(None).await.1["enrollment_token"].take();
    h.set_backup_role("viewer").await;
    assert_eq!(h.enroll(&token).await, StatusCode::CONFLICT);
    let devices = h.state.db.list_devices_for_user(SAM).expect("devices");
    assert_eq!(devices.len(), 1);

    h.set_backup_role("quorum_cosigner").await;
    let token = h.enrollment_token(None).await.1["enrollment_token"].take();
    assert_eq!(h.enroll(&token).await, StatusCode::CREATED);
}

#[tokio::test]
async fn a_login_code_works_only_while_its_issuer_may_act() {
    let h = harness();
    let path = format!("mod/users/{SAM}/login-code");
    let code = h.post(BACKUP, &path, &json!({})).await.1["login_code"].take();
    h.set_backup_role("viewer").await;
    assert_eq!(h.sign_in(&code).await, StatusCode::UNAUTHORIZED);

    h.set_backup_role("backup").await;
    let code = h.post(BACKUP, &path, &json!({})).await.1["login_code"].take();
    assert_eq!(h.sign_in(&code).await, StatusCode::OK);
    assert_eq!(h.sign_in(&code).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn grants_are_relayed_only_while_their_issuer_may_act() {
    let h = harness();
    h.issue_grant(GrantScope::PauseFiltering).await;
    h.issue_grant(GrantScope::Unenroll).await;
    assert_eq!(h.relayed_grants().await, 2);
    h.set_backup_role("viewer").await;
    assert_eq!(h.relayed_grants().await, 0);
}

#[tokio::test]
async fn a_travel_window_holds_off_the_switch_only_while_its_issuer_may_act() {
    let h = harness();
    h.device_was_healthy();
    h.issue_grant(GrantScope::TravelWindow).await;
    h.clock.advance(DAY);
    sweep_deadman_switch(&h.state).await.expect("sweep");
    let state = || {
        let device = h.state.db.get_device(SAM_LAPTOP).expect("db");
        device.expect("device").deadman_state
    };
    assert_eq!(state(), "travel");
    h.set_backup_role("viewer").await;
    sweep_deadman_switch(&h.state).await.expect("sweep");
    assert_eq!(state(), "missing");
}

#[tokio::test]
async fn a_grant_lasts_no_longer_than_the_maximum_for_its_scope() {
    let h = harness();
    let scopes = [
        (GrantScope::PauseFiltering, DAY),
        (GrantScope::CaptivePortalBypass, DAY),
        (GrantScope::TravelWindow, 7 * DAY),
        (GrantScope::Unenroll, 14 * DAY),
        (GrantScope::AllowDomain("docs.example".to_owned()), 30 * DAY),
        (
            GrantScope::AllowApp("org.example.chat".to_owned()),
            30 * DAY,
        ),
    ];
    for (accepted, (scope, max)) in scopes.into_iter().enumerate() {
        for expires_at in [T0 + max + 1, u64::MAX] {
            let status = h.submit_grant(scope.clone(), (T0, expires_at)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{scope:?}");
        }
        assert_eq!(h.relayed_grants().await, accepted);
        let status = h.submit_grant(scope.clone(), (T0, T0 + max)).await;
        assert_eq!(status, StatusCode::CREATED, "{scope:?}");
    }
}

#[tokio::test]
async fn a_grant_starts_a_week_ahead_at_most() {
    let h = harness();
    let start = T0 + MAX_START_DELAY_SECS;
    for (not_before, expected) in [
        (start, StatusCode::CREATED),
        (start + 1, StatusCode::BAD_REQUEST),
    ] {
        let window = (not_before, not_before + DAY);
        let status = h.submit_grant(GrantScope::TravelWindow, window).await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn every_route_that_takes_a_grant_applies_the_limits() {
    let h = harness();
    let request = AccessRequestRecord {
        id: "req_1".to_owned(),
        device_id: SAM_LAPTOP.to_owned(),
        user_id: SAM.to_owned(),
        requested_scope: "pause_filtering".to_owned(),
        requested_ttl_s: DAY,
        user_reason: "test".to_owned(),
        status: "pending".to_owned(),
        resolved_by: None,
        grant_id: None,
        created_at: T0,
        resolved_at: None,
    };
    h.state.db.create_access_request(&request).expect("request");
    let quorum = format!("mod/devices/{SAM_LAPTOP}/unenroll-quorum");
    let opened = h.post(PRIMARY, &quorum, &json!({ "reason": "test" })).await;
    let id = opened.1["quorum"]["id"].as_str().expect("quorum id");

    let resolve = "mod/requests/req_1/resolve";
    let approve = format!("mod/quorum/{id}/approve");
    let unenroll = format!("mod/devices/{SAM_LAPTOP}/unenroll");
    for (days, expected) in [
        (31, [StatusCode::BAD_REQUEST; 4]),
        (
            1,
            [
                StatusCode::CREATED,
                StatusCode::CREATED,
                StatusCode::OK,
                StatusCode::OK,
            ],
        ),
    ] {
        let window = (T0, T0 + days * DAY);
        let release = || h.grant(GrantScope::Unenroll, window);
        let pause = h.grant(GrantScope::PauseFiltering, window);
        let calls = [
            (unenroll.as_str(), json!(release())),
            (
                &quorum,
                json!({ "reason": "test", "grant_envelope": release() }),
            ),
            (&approve, json!({ "grant_envelope": release() })),
            (resolve, json!({ "approve": true, "grant_envelope": pause })),
        ];
        for ((path, body), expected) in calls.iter().zip(expected) {
            assert_eq!(h.post(BACKUP, path, body).await.0, expected, "{days} days");
        }
        // Opening a request stores the grant with the request and does not relay it.
        let relayed = if days == 1 { 3 } else { 0 };
        assert_eq!(h.relayed_grants().await, relayed);
    }
}

#[tokio::test]
async fn an_earlier_overlong_release_in_an_open_request_needs_a_new_grant() {
    let h = harness();
    let envelope = h.grant(GrantScope::Unenroll, (T0, T0 + 365 * DAY));
    let quorum = QuorumRequestRecord {
        id: "qrm_1".to_owned(),
        device_id: SAM_LAPTOP.to_owned(),
        user_id: SAM.to_owned(),
        action: "unenroll".to_owned(),
        reason: "test".to_owned(),
        requested_by: BACKUP.to_owned(),
        required_approvals: 2,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: T0,
        expires_at: T0 + DAY,
        resolved_at: None,
    };
    h.state.db.create_quorum_request(&quorum).expect("quorum");
    h.state
        .db
        .add_quorum_approval(&QuorumApprovalRecord {
            quorum_id: quorum.id,
            moderator_id: BACKUP.to_owned(),
            moderator_key_id: envelope.moderator_key_id,
            grant_payload_jcs: Some(envelope.payload_jcs),
            signature_b64: Some(envelope.signature_ed25519),
            approved_at: T0,
        })
        .expect("approval");

    let path = "mod/quorum/qrm_1/approve";
    let (status, _) = h.post(PRIMARY, path, &json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(h.relayed_grants().await, 0);

    // The refused approval was not recorded, so the same moderator can still give it.
    let grant = UnlockGrant {
        grant_id: format!("grt_{}", random()),
        device_id: SAM_LAPTOP.to_owned(),
        issued_by_moderator_id: PRIMARY.to_owned(),
        scope: GrantScope::Unenroll,
        reason: "test".to_owned(),
        not_before: T0,
        expires_at: T0 + DAY,
        single_use: true,
    };
    let envelope = sign_grant(&grant, &h.moderators[PRIMARY].0).expect("sign");
    let body = json!({ "grant_envelope": envelope });
    assert_eq!(h.post(PRIMARY, path, &body).await.0, StatusCode::OK);
    assert_eq!(h.relayed_grants().await, 1);
}

#[tokio::test]
async fn an_earlier_overlong_travel_window_holds_off_the_switch_for_the_maximum_only() {
    let h = harness();
    h.device_was_healthy();
    h.store_earlier_grant(GrantScope::TravelWindow, (T0, T0 + 365 * DAY));
    h.clock.advance(MAX_TRAVEL_WINDOW_SECS - DAY);
    h.device_reported();
    h.clock.advance(DAY);
    assert_eq!(h.state_after_sweep().await, "travel");
    h.clock.advance(1);
    assert_eq!(h.state_after_sweep().await, "missing");
    let events = h.state.db.list_tamper_events_for_user(SAM, 10);
    let events = events.expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, "CRITICAL_DEADMAN");
}

#[tokio::test]
async fn an_earlier_overlong_grant_is_relayed_until_it_expires() {
    let h = harness();
    h.store_earlier_grant(GrantScope::PauseFiltering, (T0, T0 + 60 * DAY));
    h.clock.advance(60 * DAY);
    assert_eq!(h.relayed_grants().await, 1);
    h.clock.advance(1);
    assert_eq!(h.relayed_grants().await, 0);
}

#[tokio::test]
async fn a_policy_names_only_a_device_of_its_user() {
    let h = harness();
    for refused in [ALEX_LAPTOP, "dev_unknown"] {
        assert_eq!(h.publish(1, Some(refused)).await, StatusCode::FORBIDDEN);
    }
    let latest = |device| h.state.db.get_latest_policy(SAM, device).expect("policy");
    assert!(latest(Some(ALEX_LAPTOP)).is_none());
    assert_eq!(h.publish(1, Some(SAM_LAPTOP)).await, StatusCode::CREATED);
    assert_eq!(h.publish(2, None).await, StatusCode::CREATED);
}

#[tokio::test]
async fn alert_channel_changes_are_audited_without_their_settings() {
    let h = harness();
    let topic = random();
    let mut channel = json!({
        "kind": "ntfy",
        "config": {
            "base_url": "https://ntfy.example.test",
            "topic": topic,
            "bearer_token": topic,
        },
        "digest_mode": topic,
    });
    let (status, body) = h
        .call(Method::PUT, Some(PRIMARY), "mod/alerts/channels", &channel)
        .await;
    assert_eq!(status, StatusCode::OK);
    channel["id"] = body["id"].clone();
    for enabled in [true, false] {
        channel["enabled"] = json!(enabled);
        let (status, _) = h
            .call(Method::PUT, Some(PRIMARY), "mod/alerts/channels", &channel)
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    // Another moderator cannot change the channel, so nothing is recorded.
    let (status, _) = h
        .call(Method::PUT, Some(BACKUP), "mod/alerts/channels", &channel)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let mut entries = h.state.db.list_audit_log(10).expect("audit");
    entries.reverse();
    let actions: Vec<_> = entries.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "ALERT_CHANNEL_CREATED",
            "ALERT_CHANNEL_UPDATED",
            "ALERT_CHANNEL_DISABLED"
        ]
    );
    for entry in &entries {
        assert_eq!(entry.actor_id, PRIMARY);
        assert_eq!(entry.target_id.as_deref(), channel["id"].as_str());
        assert!(!entry.details_json.contains(&topic));
        assert!(!entry.details_json.contains("ntfy.example.test"));
    }
}

#[tokio::test]
async fn what_a_moderator_types_stays_out_of_the_audit_log() {
    let h = harness();
    let typed = random();
    let email = format!("{typed}@example.test");
    let register = json!({
        "email": email,
        "display_name": typed,
        "password": random(),
        "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
    });
    let (status, _) = h.post(PRIMARY, "mod/register", &register).await;
    assert_eq!(status, StatusCode::CREATED);

    let domain = GrantScope::AllowDomain(format!("{typed}.example.test"));
    h.issue_grant(domain).await;
    let quorum = format!("mod/devices/{SAM_LAPTOP}/unenroll-quorum");
    let (status, _) = h.post(BACKUP, &quorum, &json!({ "reason": typed })).await;
    assert_eq!(status, StatusCode::CREATED);
    for path in [
        format!("mdm/enroll-profile/{SAM_LAPTOP}?topic={typed}&server_url=https://{typed}.test"),
        format!("mdm/profile/{SAM_LAPTOP}?team_id={typed}&organization={typed}"),
    ] {
        let request = Request::builder()
            .uri(format!("/api/v1/{path}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", h.moderators[BACKUP].1),
            )
            .body(Body::empty())
            .expect("request");
        let response = h.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    let entries = h.state.db.list_audit_log(100).expect("audit");
    let details = |action: &str| -> Value {
        let entry = entries.iter().find(|e| e.action == action);
        serde_json::from_str(&entry.expect("entry").details_json).expect("details")
    };
    assert!(details("MODERATOR_REGISTERED")["key_id"].is_string());
    assert_eq!(
        details("UNENROLL_QUORUM_REQUESTED")["required_approvals"],
        2
    );
    assert_eq!(
        details("GRANT_ISSUED"),
        json!({ "device_id": SAM_LAPTOP, "scope": "allow_domain" })
    );
    assert!(details("GRANT_PINNED_KEY_UNKNOWN")["moderator_key_id"].is_string());
    assert_eq!(entries.len(), 6);
    for entry in &entries {
        let clean = !entry.details_json.contains(&typed)
            && entry.target_id.as_ref().is_none_or(|t| !t.contains(&typed));
        assert!(clean, "{} holds typed text", entry.action);
    }

    // The reason stays on the record, for the moderators of that user.
    let (status, requests) = h
        .call(Method::GET, Some(PRIMARY), "mod/quorum", &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(requests[0]["request"]["reason"] == typed.as_str(), "reason");
}
