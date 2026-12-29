//! Whether a device has the grant that approved a request, which pauses run on it, and how soon the server asks it to
//! report again.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret,
    ProtectionTier, ServerKeypair, SignedEnvelope, TamperEventKind, TelemetryCounters,
    TelemetryEvent, TelemetrySeverity, UnlockGrant, sign_device_request, sign_grant,
    sign_heartbeat, verify_heartbeat_answer,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{AccessRequestRecord, Database, NewDevice};
use vigil_server::deadman::{sweep_deadman_switch, update_gap_ledger};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
/// A user with the same ally.
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";
/// Another device of the same user.
const PHONE: &str = "dev_phone";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
const STRANGER: &str = "mod_stranger";
const REQUEST: &str = "req_1";
const GRANT: &str = "grt_1";
const GRANT_SECS: u64 = 7_200;
const GRACE: u64 = 3_600;
const FETCH: &str = "/api/v1/grants/active";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    ally: ModeratorKeypair,
    laptop: DeviceKeypair,
    phone: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    let ally = ModeratorKeypair::generate();
    for id in [ALLY, VIEWER, STRANGER] {
        let own = ModeratorKeypair::generate();
        let public = if id == ALLY { &ally } else { &own }.public_key();
        let (key, key_id) = (public.to_base64url(), public.key_id());
        db.create_moderator(id, id, id, &random(), &key, key_id, T0)
            .expect("moderator");
        db.create_moderator_session(id, id, T0, T0 + 86_400)
            .expect("session");
    }
    for (id, role) in [(ALLY, "primary"), (VIEWER, "viewer")] {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    let (laptop, phone) = (DeviceKeypair::generate(), DeviceKeypair::generate());
    for (id, keypair) in [(LAPTOP, &laptop), (PHONE, &phone)] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &keypair.public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_1_STANDARD",
            heartbeat_grace_sec: GRACE,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        ally,
        laptop,
        phone,
    }
}

impl Harness {
    fn ask(&self) {
        self.state
            .db
            .create_access_request(&AccessRequestRecord {
                id: REQUEST.to_owned(),
                device_id: LAPTOP.to_owned(),
                user_id: SAM.to_owned(),
                requested_scope: "domain:example.com".to_owned(),
                requested_ttl_s: GRANT_SECS,
                user_reason: "homework".to_owned(),
                status: "pending".to_owned(),
                resolved_by: None,
                grant_id: None,
                created_at: self.clock.now_unix_ts(),
                resolved_at: None,
            })
            .expect("access request");
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("json"))
    }

    async fn answer(&self, body: Value) {
        let request = Request::post(format!("/api/v1/mod/requests/{REQUEST}/resolve"))
            .header(header::AUTHORIZATION, format!("Bearer {ALLY}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        assert_eq!(self.send(request).await.0, StatusCode::OK);
    }

    async fn approve(&self) -> SignedEnvelope {
        let now = self.clock.now_unix_ts();
        let grant = UnlockGrant {
            grant_id: GRANT.to_owned(),
            device_id: LAPTOP.to_owned(),
            issued_by_moderator_id: ALLY.to_owned(),
            scope: GrantScope::AllowDomain("example.com".to_owned()),
            reason: String::new(),
            not_before: now,
            expires_at: now + GRANT_SECS,
            single_use: true,
        };
        let envelope = sign_grant(&grant, &self.ally).expect("sign");
        self.answer(json!({ "approve": true, "grant_envelope": envelope }))
            .await;
        envelope
    }

    /// The ally gives a device a grant that nobody asked for.
    async fn give(
        &self,
        grant_id: &str,
        device_id: &str,
        scope: GrantScope,
        (from, to): (u64, u64),
    ) {
        let grant = UnlockGrant {
            grant_id: grant_id.to_owned(),
            device_id: device_id.to_owned(),
            issued_by_moderator_id: ALLY.to_owned(),
            scope,
            reason: String::new(),
            not_before: from,
            expires_at: to,
            single_use: false,
        };
        let envelope = sign_grant(&grant, &self.ally).expect("sign");
        let request = Request::post(format!("/api/v1/mod/devices/{device_id}/grants"))
            .header(header::AUTHORIZATION, format!("Bearer {ALLY}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&envelope).expect("json")))
            .expect("request");
        assert!(self.send(request).await.0.is_success());
    }

    /// What the dashboard of the ally says is running.
    async fn running(&self) -> Value {
        self.read("dashboard", ALLY).await["running_pauses"].clone()
    }

    async fn user_reads(&self, user: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::get(format!("/api/v1/user/{user}/summary"));
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn read(&self, path: &str, moderator: &str) -> Value {
        let request = Request::get(format!("/api/v1/mod/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {moderator}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    /// When the grant was fetched and refused, as the page for the request shows it.
    async fn pickup(&self) -> (Option<u64>, Option<u64>) {
        let granted = &self.read(&format!("requests/{REQUEST}"), ALLY).await["granted"];
        // Both are always there, so that the page can tell "not yet" from "left out".
        let fields = granted.as_object().expect("granted");
        (fields["fetched_at"].as_u64(), fields["refused_at"].as_u64())
    }

    async fn device_sends(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        (device_id, keypair): (&str, &DeviceKeypair),
    ) -> (StatusCode, Value) {
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(keypair, method, path, now, &body);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("X-Device-Id", device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    /// The answer to a heartbeat with `events`.
    async fn heartbeat(
        &self,
        seq: u64,
        (device_id, keypair): (&str, &DeviceKeypair),
        events: Vec<TelemetryEvent>,
    ) -> Value {
        let now = self.clock.now_unix_ts();
        let payload = HeartbeatPayload {
            device_id: device_id.to_owned(),
            seq,
            device_unix_ts: now,
            monotonic_uptime_sec: now - T0,
            active_policy_version: 0,
            active_policy_sha256: String::new(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            client_version: "0.2.0".to_owned(),
            protection_tier: ProtectionTier::Tier1Standard,
            health_flags: HealthFlags::default(),
            counters_since_last: TelemetryCounters::default(),
            events,
            usage: None,
            one_use_grants: None,
            solo_exit: None,
        };
        let body = serde_json::to_vec(&sign_heartbeat(payload, keypair).expect("sign"));
        let body = body.expect("body");
        let (status, answer) = self
            .device_sends(
                "POST",
                "/api/v1/heartbeat",
                body.clone(),
                (device_id, keypair),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        // Whatever it says, the whole answer is signed for this request and this device.
        let signed_for = |device: &str, request: &[u8]| {
            let key = self.state.server_keypair.public_key();
            verify_heartbeat_answer(key, device, request, answer.to_string().as_bytes())
                .is_ok_and(|read| read.answers_request)
        };
        assert!(signed_for(device_id, &body));
        assert!(!signed_for(device_id, &body[1..]));
        assert!(!signed_for("dev_other", &body));
        answer
    }

    fn laptop(&self) -> (&str, &DeviceKeypair) {
        (LAPTOP, &self.laptop)
    }

    fn phone(&self) -> (&str, &DeviceKeypair) {
        (PHONE, &self.phone)
    }
}

fn event(kind: TamperEventKind, metadata: Value) -> TelemetryEvent {
    TelemetryEvent {
        event_id: random(),
        ts: T0,
        severity: TelemetrySeverity::HighTamper,
        kind,
        metadata,
    }
}

fn refusal(metadata: Value) -> TelemetryEvent {
    event(TamperEventKind::PolicyRollbackAttempt, metadata)
}

#[tokio::test]
async fn only_the_signed_request_of_the_device_itself_records_that_it_fetched_the_grant() {
    let h = harness();
    h.ask();
    h.approve().await;

    // Told that there is a grant, but it has not fetched it.
    let told = h.heartbeat(1, h.laptop(), Vec::new()).await;
    assert_eq!(told["pending_grant_ids"], json!([GRANT]));
    let unsigned = Request::get(FETCH).header("X-Device-Id", LAPTOP);
    let unsigned = unsigned.body(Body::empty()).expect("request");
    assert_eq!(h.send(unsigned).await.0, StatusCode::UNAUTHORIZED);
    let session = Request::get(FETCH).header(header::AUTHORIZATION, format!("Bearer {ALLY}"));
    let session = session.body(Body::empty()).expect("request");
    assert_eq!(h.send(session).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .device_sends("GET", FETCH, Vec::new(), (LAPTOP, &h.phone))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, others) = h.device_sends("GET", FETCH, Vec::new(), h.phone()).await;
    assert_eq!((status, &others["grants"]), (StatusCode::OK, &json!([])));
    assert_eq!(h.pickup().await, (None, None));

    let first = h.clock.advance(60);
    // A device that asks at every heartbeat has had it since the first time.
    for path in [FETCH, "/api/v1/device/grants/active"] {
        let (status, own) = h.device_sends("GET", path, Vec::new(), h.laptop()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(own["grants"].as_array().map(Vec::len), Some(1));
        assert_eq!(h.pickup().await, (Some(first), None));
        h.clock.advance(60);
    }
    let audit = h.state.db.list_audit_log(100).expect("audit");
    let fetched: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "GRANT_FETCHED")
        .collect();
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].actor_id, LAPTOP);
    assert_eq!(fetched[0].target_id.as_deref(), Some(LAPTOP));
    assert_eq!(
        fetched[0].details_json,
        json!({ "grant_id": GRANT }).to_string()
    );
}

#[tokio::test]
async fn a_refusal_counts_only_from_the_device_that_the_grant_is_for() {
    let h = harness();
    h.ask();
    let digest = hex(&h.approve().await.payload_jcs);
    h.device_sends("GET", FETCH, Vec::new(), h.laptop()).await;
    let report = json!({ "reason": "grant_not_applied", "grant_payload_sha256": digest });

    h.heartbeat(1, h.phone(), vec![refusal(report.clone())])
        .await;
    let unrelated = vec![
        refusal(json!({ "reason": "policy_not_applied", "grant_payload_sha256": digest })),
        refusal(json!({ "reason": "grant_not_applied", "grant_payload_sha256": hex("other") })),
        // An older daemon says no more than this about a grant that it cannot verify.
        refusal(json!({ "reason": "grant_not_applied", "grant_id": null })),
        event(TamperEventKind::FirewallRuleTamper, report.clone()),
    ];
    h.heartbeat(1, h.laptop(), unrelated).await;
    assert_eq!(h.pickup().await, (Some(T0), None));

    let refused = h.clock.advance(60);
    h.heartbeat(2, h.laptop(), vec![refusal(report.clone())])
        .await;
    assert_eq!(h.pickup().await, (Some(T0), Some(refused)));
    h.clock.advance(60);
    h.heartbeat(3, h.laptop(), vec![refusal(report)]).await;
    assert_eq!(h.pickup().await, (Some(T0), Some(refused)));
}

#[tokio::test]
async fn an_older_daemon_names_a_refused_grant_by_its_id() {
    let h = harness();
    h.ask();
    h.approve().await;
    let report = json!({ "reason": "grant_not_applied", "grant_id": GRANT });
    h.heartbeat(1, h.laptop(), vec![refusal(report)]).await;
    // Nothing says that it was fetched, so nothing claims it.
    assert_eq!(h.pickup().await, (None, Some(T0)));
}

fn hex(text: &str) -> String {
    let mut hex = String::new();
    for byte in Sha256::digest(text.as_bytes()) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[tokio::test]
async fn the_console_lists_running_approvals_to_the_allies_of_the_user_only() {
    let h = harness();
    h.ask();
    let list = async |moderator| h.read("dashboard", moderator).await["running_approvals"].clone();
    assert_eq!(list(ALLY).await, json!([]));
    h.approve().await;
    h.device_sends("GET", FETCH, Vec::new(), h.laptop()).await;
    for moderator in [ALLY, VIEWER] {
        let running = list(moderator).await;
        assert_eq!(running[0]["request"]["id"], REQUEST);
        assert_eq!(running[0]["granted"]["fetched_at"], T0);
        assert_eq!(running[0]["granted"]["refused_at"], Value::Null);
        assert_eq!(running[0]["granted"]["one_use"], true);
    }
    assert_eq!(list(STRANGER).await, json!([]));
    h.clock.advance(GRANT_SECS);
    assert_eq!(list(ALLY).await, json!([]));
}

#[tokio::test]
async fn the_user_sees_their_own_pickups_and_nobody_elses() {
    let h = harness();
    h.state
        .db
        .create_user(ALEX, "Alex", None, T0)
        .expect("user");
    h.state
        .db
        .assign_moderator(ALLY, ALEX, "primary", T0)
        .expect("assign");
    for id in [SAM, ALEX] {
        h.state
            .db
            .create_user_session(id, id, T0, T0 + 86_400)
            .expect("session");
    }
    let get = async |path: &str, token: Option<&str>| {
        let mut request = Request::get(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        h.send(request.body(Body::empty()).expect("request")).await
    };
    let summary = |user: &str| format!("/api/v1/user/{user}/summary");
    let own = async || {
        let (status, body) = get(&summary(SAM), Some(SAM)).await;
        assert_eq!(status, StatusCode::OK);
        body["recent_requests"][0].clone()
    };

    h.ask();
    let waiting = own().await;
    assert_eq!(waiting["id"], REQUEST);
    assert_eq!(waiting["granted"], Value::Null);
    let digest = hex(&h.approve().await.payload_jcs);
    let granted = own().await["granted"].clone();
    assert_eq!(
        granted,
        json!({
            "scope": { "type": "allow_domain", "value": "example.com" },
            "not_before": T0,
            "expires_at": T0 + GRANT_SECS,
            "one_use": true,
            "use_state": null,
            "use_ends_day": null,
            "fetched_at": null,
            "refused_at": null,
        })
    );
    let fetched = h.clock.advance(60);
    h.device_sends("GET", FETCH, Vec::new(), h.laptop()).await;
    assert_eq!(own().await["granted"]["fetched_at"], fetched);
    let refused = h.clock.advance(60);
    let report = json!({ "reason": "grant_not_applied", "grant_payload_sha256": digest });
    h.heartbeat(1, h.laptop(), vec![refusal(report)]).await;
    assert_eq!(own().await["granted"]["refused_at"], refused);

    let (status, other) = get(&summary(ALEX), Some(ALEX)).await;
    assert_eq!(
        (status, &other["recent_requests"]),
        (StatusCode::OK, &json!([]))
    );
    let request = format!("/api/v1/mod/requests/{REQUEST}");
    for (path, token, expected) in [
        (&summary(SAM), Some(ALEX), StatusCode::FORBIDDEN),
        (&summary(SAM), Some(ALLY), StatusCode::UNAUTHORIZED),
        (&summary(SAM), None, StatusCode::UNAUTHORIZED),
        // What the ally reads is not for a user, not even for the one who asked.
        (&request, Some(SAM), StatusCode::UNAUTHORIZED),
        (&request, Some(ALEX), StatusCode::UNAUTHORIZED),
        (&request, None, StatusCode::UNAUTHORIZED),
    ] {
        let (status, body) = get(path, token).await;
        assert_eq!(status, expected, "{path} {token:?}");
        assert!(!body.to_string().contains("fetched_at"));
    }
}

#[tokio::test]
async fn a_given_pause_runs_from_its_start_to_its_end_and_says_what_the_device_did() {
    let h = harness();
    let nothing = json!({ "pauses": [], "unreadable_device_ids": [] });
    assert_eq!(h.running().await, nothing);
    let (start, end) = (T0 + 60, T0 + 1_860);
    h.give("grt_p", LAPTOP, GrantScope::PauseFiltering, (start, end))
        .await;
    // A grant for a site is not a pause.
    let site = GrantScope::AllowDomain("example.com".to_owned());
    h.give("grt_s", LAPTOP, site, (T0, end)).await;
    assert_eq!(h.running().await, nothing);

    h.clock.advance(60);
    let mut expected = json!({
        "pauses": [{
            "device_id": LAPTOP,
            "kind": "pause",
            "until": end,
            "given": {
                "by_name": ALLY,
                "issuer_may_act": true,
                "answered_request": false,
                "fetched_at": null,
                "refused_at": null,
            },
        }],
        "unreadable_device_ids": [],
    });
    assert_eq!(h.running().await, expected);
    h.device_sends("GET", FETCH, Vec::new(), h.laptop()).await;
    expected["pauses"][0]["given"]["fetched_at"] = json!(start);
    assert_eq!(h.running().await, expected);
    let refused = h.clock.advance(60);
    let report = json!({ "reason": "grant_not_applied", "grant_id": "grt_p" });
    h.heartbeat(1, h.laptop(), vec![refusal(report)]).await;
    expected["pauses"][0]["given"]["refused_at"] = json!(refused);
    assert_eq!(h.running().await, expected);

    h.clock.advance(end - refused - 1);
    assert_eq!(h.running().await, expected);
    h.clock.advance(1);
    assert_eq!(h.running().await, nothing);
}

#[tokio::test]
async fn two_pauses_and_a_travel_window_are_told_apart() {
    let h = harness();
    h.ask();
    let now = T0;
    let grant = UnlockGrant {
        grant_id: GRANT.to_owned(),
        device_id: LAPTOP.to_owned(),
        issued_by_moderator_id: ALLY.to_owned(),
        scope: GrantScope::PauseFiltering,
        reason: String::new(),
        not_before: now,
        expires_at: now + 900,
        single_use: false,
    };
    let envelope = sign_grant(&grant, &h.ally).expect("sign");
    h.answer(json!({ "approve": true, "grant_envelope": envelope }))
        .await;
    let sign_in = GrantScope::CaptivePortalBypass;
    h.give("grt_2", LAPTOP, sign_in, (now, now + 1_800)).await;
    let travel = GrantScope::TravelWindow;
    h.give("grt_3", LAPTOP, travel, (now, now + 86_400)).await;

    let running = h.running().await;
    let mut seen: Vec<_> = running["pauses"]
        .as_array()
        .expect("pauses")
        .iter()
        .map(|p| {
            let answered = p["given"]["answered_request"].as_bool();
            (p["until"].as_u64(), p["kind"].as_str(), answered)
        })
        .collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        [
            (Some(now + 900), Some("pause"), Some(true)),
            (Some(now + 1_800), Some("pause"), Some(false)),
            (Some(now + 86_400), Some("travel_window"), Some(false)),
        ]
    );

    // Whoever signed them may no longer act, so the server does not hand them out any more.
    h.state
        .db
        .assign_moderator(ALLY, SAM, "viewer", now)
        .expect("assign");
    let running = h.running().await;
    let pauses = running["pauses"].as_array().expect("pauses");
    assert_eq!(pauses.len(), 3);
    assert!(pauses.iter().all(|p| p["given"]["issuer_may_act"] == false));
}

#[tokio::test]
async fn an_offline_code_pauses_for_its_length_and_an_unreadable_one_is_unknown() {
    let h = harness();
    let used = |action: &str| {
        let kind = TamperEventKind::OfflineUnlockUsed;
        vec![event(kind, json!({ "action": action }))]
    };
    h.heartbeat(1, h.laptop(), used("captive_15m")).await;
    h.heartbeat(1, h.phone(), used("pause_1y")).await;
    let pause = json!({ "device_id": LAPTOP, "kind": "pause", "until": T0 + 900, "given": null });
    h.clock.advance(899);
    assert_eq!(
        h.running().await,
        json!({ "pauses": [pause], "unreadable_device_ids": [PHONE] })
    );
    h.clock.advance(1);
    assert_eq!(
        h.running().await,
        json!({ "pauses": [], "unreadable_device_ids": [PHONE] })
    );
    // No code pauses for longer than a day.
    h.clock.advance(86_400 - 901);
    assert_eq!(h.running().await["unreadable_device_ids"], json!([PHONE]));
    h.clock.advance(1);
    assert_eq!(h.running().await["unreadable_device_ids"], json!([]));
}

#[tokio::test]
async fn only_the_user_and_their_allies_see_a_running_pause() {
    let h = harness();
    h.state
        .db
        .create_user(ALEX, "Alex", None, T0)
        .expect("user");
    h.state
        .db
        .assign_moderator(STRANGER, ALEX, "primary", T0)
        .expect("assign");
    for id in [SAM, ALEX] {
        h.state
            .db
            .create_user_session(id, id, T0, T0 + 3_600)
            .expect("session");
    }
    let end = T0 + 7_200;
    h.give("grt_p", LAPTOP, GrantScope::PauseFiltering, (T0, end))
        .await;

    let expected = h.running().await;
    assert_eq!(expected["pauses"][0]["until"], end);
    let as_viewer = h.read("dashboard", VIEWER).await;
    assert_eq!(as_viewer["running_pauses"], expected);
    let (status, own) = h.user_reads(SAM, Some(SAM)).await;
    assert_eq!(
        (status, &own["running_pauses"]),
        (StatusCode::OK, &expected)
    );

    let none = json!({ "pauses": [], "unreadable_device_ids": [] });
    let as_stranger = h.read("dashboard", STRANGER).await;
    assert_eq!(as_stranger["running_pauses"], none);
    let (status, other) = h.user_reads(ALEX, Some(ALEX)).await;
    assert_eq!((status, &other["running_pauses"]), (StatusCode::OK, &none));

    let refused = async |token: Option<&str>, expected: StatusCode| {
        let (status, body) = h.user_reads(SAM, token).await;
        assert_eq!(status, expected);
        assert!(body.get("running_pauses").is_none());
    };
    refused(Some(ALEX), StatusCode::FORBIDDEN).await;
    refused(Some(ALLY), StatusCode::UNAUTHORIZED).await;
    refused(None, StatusCode::UNAUTHORIZED).await;
    for token in [None, Some(SAM)] {
        let mut request = Request::get("/api/v1/mod/dashboard");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let (status, body) = h.send(request.body(Body::empty()).expect("request")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.get("running_pauses").is_none());
    }
    h.clock.advance(3_601);
    refused(Some(SAM), StatusCode::UNAUTHORIZED).await;
}

#[tokio::test]
async fn the_next_heartbeat_is_asked_for_soon_while_somebody_waits() {
    let h = harness();
    let mut seq = 0;
    let mut asked = async || {
        seq += 1;
        let answer = h.heartbeat(seq, h.laptop(), Vec::new()).await;
        answer.get("next_heartbeat_sec").cloned()
    };
    assert_eq!(asked().await, None);
    h.ask();
    assert_eq!(asked().await, Some(json!(60)));
    let other = h.heartbeat(1, h.phone(), Vec::new()).await;
    assert_eq!(other.get("next_heartbeat_sec"), None);

    h.clock.advance(600);
    h.approve().await;
    h.clock.advance(3_600);
    assert_eq!(asked().await, Some(json!(60)));
    h.clock.advance(1);
    assert_eq!(asked().await, None);
}

#[tokio::test]
async fn a_denied_request_ends_the_frequent_heartbeats() {
    let h = harness();
    h.ask();
    h.answer(json!({ "approve": false })).await;
    let answer = h.heartbeat(1, h.laptop(), Vec::new()).await;
    assert_eq!(answer.get("next_heartbeat_sec"), None);
}

#[tokio::test]
async fn an_hour_of_frequent_heartbeats_leaves_the_grace_as_it_was() {
    let h = harness();
    h.ask();
    let sweep = async || {
        update_gap_ledger(&h.state, std::time::Duration::from_mins(1)).expect("ledger");
        sweep_deadman_switch(&h.state).await.expect("sweep");
        let device = h.state.db.get_device(LAPTOP).expect("read");
        device.expect("device").deadman_state
    };
    let gaps = || {
        let now = h.clock.now_unix_ts();
        let page = h.state.db.list_gaps_for_user(SAM, None, 10, now);
        let gaps = page.expect("gaps").gaps;
        gaps.iter().filter(|gap| gap.device_id == LAPTOP).count()
    };
    for seq in 1..=60 {
        h.clock.advance(60);
        let answer = h.heartbeat(seq, h.laptop(), Vec::new()).await;
        assert_eq!(answer["next_heartbeat_sec"], 60);
        sweep().await;
    }
    // Back to the usual 15 minutes, although the server asked for one: that is not silence.
    h.clock.advance(900);
    assert_ne!(sweep().await, "missing");
    assert_eq!(gaps(), 0);
    h.clock.advance(GRACE - 900);
    assert_ne!(sweep().await, "missing");
    h.clock.advance(1);
    assert_eq!(sweep().await, "missing");
}
