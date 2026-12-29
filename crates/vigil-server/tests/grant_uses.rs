//! What a device reports about the use of an approval for one use, and who sees how much of it.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, HealthFlags, HeartbeatPayload, ModeratorKeypair, OfflineSecret,
    ProtectionTier, ServerKeypair, SignedHeartbeat, TelemetryCounters, UnlockGrant,
    sign_device_request, sign_grant, sign_heartbeat,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{AccessRequestRecord, Database, NewDevice};
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, build_app, generate_master_key};

const DAY: u64 = 86_400;
/// Ten hours into a UTC day.
const T0: u64 = 1_797_552_000 + 36_000;
const TODAY: u64 = 1_797_552_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const LAPTOP: &str = "dev_laptop";
const PHONE: &str = "dev_phone";
const ONCE: &str = "grt_once";
/// Lasts until it expires, so there is nothing to report about it.
const LASTING: &str = "grt_lasting";
const LIFETIME: u64 = 7_200;

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    notifier: Arc<MemoryNotifier>,
    app: Router,
    laptop: DeviceKeypair,
    phone: DeviceKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sam's laptop has two approved requests. Only the first is for one use.
async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let ally = ModeratorKeypair::generate();
    let public = ally.public_key();
    let (key, key_id) = (public.to_base64url(), public.key_id());
    db.create_moderator(ALLY, ALLY, ALLY, &random(), &key, key_id, T0)
        .expect("moderator");
    db.create_moderator_session(ALLY, ALLY, T0, T0 + 30 * DAY)
        .expect("session");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    db.create_user_session(SAM, SAM, T0, T0 + 30 * DAY)
        .expect("session");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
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
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let notifier = Arc::new(MemoryNotifier::new());
    let dispatcher = AlertDispatcher::new();
    dispatcher.add_notifier(vigil_core::TelemetrySeverity::Info, notifier.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        dispatcher,
    ));
    let h = Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        notifier,
        laptop,
        phone,
    };
    for (id, single_use) in [(ONCE, true), (LASTING, false)] {
        let request = format!("req_{id}");
        h.state
            .db
            .create_access_request(&AccessRequestRecord {
                id: request.clone(),
                device_id: LAPTOP.to_owned(),
                user_id: SAM.to_owned(),
                requested_scope: "domain:example.com".to_owned(),
                requested_ttl_s: LIFETIME,
                user_reason: "homework".to_owned(),
                status: "pending".to_owned(),
                resolved_by: None,
                grant_id: None,
                created_at: T0,
                resolved_at: None,
            })
            .expect("access request");
        let grant = UnlockGrant {
            grant_id: id.to_owned(),
            device_id: LAPTOP.to_owned(),
            issued_by_moderator_id: ALLY.to_owned(),
            scope: GrantScope::AllowDomain("example.com".to_owned()),
            reason: String::new(),
            not_before: T0,
            expires_at: T0 + LIFETIME,
            single_use,
        };
        let envelope = sign_grant(&grant, &ally).expect("sign");
        let body = json!({ "approve": true, "grant_envelope": envelope });
        let approve = Request::post(format!("/api/v1/mod/requests/{request}/resolve"))
            .header(header::AUTHORIZATION, format!("Bearer {ALLY}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        assert_eq!(h.send(approve).await.0, StatusCode::OK);
    }
    h
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("json"))
    }

    fn signed(
        &self,
        device_id: &str,
        seq: u64,
        uses: Option<&[(&str, Option<u64>)]>,
    ) -> SignedHeartbeat {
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
            client_version: "0.3.0".to_owned(),
            protection_tier: ProtectionTier::Tier1Standard,
            health_flags: HealthFlags::healthy(),
            counters_since_last: TelemetryCounters::default(),
            events: Vec::new(),
            usage: None,
            one_use_grants: uses.map(|uses| {
                let uses = uses
                    .iter()
                    .map(|(id, ends_at)| ((*id).to_owned(), *ends_at));
                uses.collect::<BTreeMap<_, _>>()
            }),
            solo_exit: None,
        };
        sign_heartbeat(payload, self.key(device_id)).expect("sign")
    }

    fn key(&self, device_id: &str) -> &DeviceKeypair {
        if device_id == LAPTOP {
            &self.laptop
        } else {
            &self.phone
        }
    }

    async fn post(&self, device_id: &str, heartbeat: &SignedHeartbeat) -> (StatusCode, Value) {
        const PATH: &str = "/api/v1/heartbeat";
        let body = serde_json::to_vec(heartbeat).expect("body");
        let now = self.clock.now_unix_ts();
        let signature = sign_device_request(self.key(device_id), "POST", PATH, now, &body);
        let request = Request::post(PATH)
            .header("X-Device-Id", device_id)
            .header("X-Device-Timestamp", now.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body))
            .expect("request");
        self.send(request).await
    }

    /// Report `uses` at the current time.
    async fn report(&self, device_id: &str, seq: u64, uses: &[(&str, Option<u64>)]) {
        let heartbeat = self.signed(device_id, seq, Some(uses));
        let (status, answer) = self.post(device_id, &heartbeat).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["reads_grant_uses"], true);
    }

    async fn read(&self, path: &str, session: &str) -> Value {
        let request = Request::get(path)
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .body(Body::empty())
            .expect("request");
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    async fn ally_sees(&self, grant: &str) -> (Value, Value) {
        let page = self
            .read(&format!("/api/v1/mod/requests/req_{grant}"), ALLY)
            .await;
        let granted = &page["granted"];
        (
            granted["use_state"].clone(),
            granted["use_ends_day"].clone(),
        )
    }

    async fn own(&self, grant: &str) -> Value {
        let summary = self.read(&format!("/api/v1/user/{SAM}/summary"), SAM).await;
        let requests = summary["recent_requests"].as_array().expect("requests");
        let id = format!("req_{grant}");
        let own = requests.iter().find(|request| request["id"] == id);
        own.expect("own request").clone()
    }
}

const UNKNOWN: (Value, Value) = (Value::Null, Value::Null);

fn not_begun() -> (Value, Value) {
    (json!("not_begun"), Value::Null)
}

fn begun(day: u64) -> (Value, Value) {
    (json!("begun"), json!(day))
}

#[tokio::test]
async fn a_device_that_reports_nothing_about_an_approval_leaves_it_unknown() {
    let h = harness().await;
    assert_eq!(h.ally_sees(ONCE).await, UNKNOWN);
    let (status, _) = h.post(LAPTOP, &h.signed(LAPTOP, 1, None)).await;
    assert_eq!(status, StatusCode::OK);
    h.report(LAPTOP, 2, &[]).await;
    assert_eq!(h.ally_sees(ONCE).await, UNKNOWN);
    assert_eq!(h.own(ONCE).await["use_ends_at"], Value::Null);
}

#[tokio::test]
async fn the_user_sees_when_the_use_ends_and_the_ally_only_the_day() {
    let h = harness().await;
    let audited = || {
        let entries = h.state.db.list_audit_log(100).expect("audit");
        let actions = entries.into_iter().map(|entry| entry.action);
        actions.collect::<Vec<_>>()
    };
    let before = audited();
    h.report(LAPTOP, 1, &[(ONCE, None)]).await;
    assert_eq!(audited(), before);
    assert_eq!(h.ally_sees(ONCE).await, not_begun());
    let end = h.clock.advance(60) + 3_600;
    // The ally's look at the request has an entry.
    let before = audited();
    h.report(LAPTOP, 2, &[(ONCE, Some(end))]).await;
    // Nothing that is kept for good says that it was used.
    assert_eq!(audited(), before);

    assert_eq!(h.ally_sees(ONCE).await, begun(TODAY));
    let own = h.own(ONCE).await;
    assert_eq!(own["use_ends_at"], end);
    assert_eq!(own["granted"]["use_state"], "begun");
    let page = h
        .read(&format!("/api/v1/mod/requests/req_{ONCE}"), ALLY)
        .await;
    let dashboard = h.read("/api/v1/mod/dashboard", ALLY).await;
    let running = dashboard["running_approvals"].as_array().expect("running");
    assert!(running.iter().any(|r| r["granted"]["use_state"] == "begun"));
    let events = h.read("/api/v1/mod/events", ALLY).await;
    for answer in [&page, &dashboard, &events] {
        let text = answer.to_string();
        assert!(!text.contains(&end.to_string()) && !text.contains("use_ends_at"));
    }
    let events = h
        .state
        .db
        .list_tamper_events_for_user(SAM, 100)
        .expect("events");
    assert_eq!(events.len(), 0);
    for alert in h.notifier.snapshot() {
        assert!(!format!("{alert:?}").contains(&end.to_string()));
    }
}

#[tokio::test]
async fn a_use_that_was_reported_is_not_taken_back_and_ends_no_later() {
    let h = harness().await;
    let end = T0 + 3_600;
    h.report(LAPTOP, 1, &[(ONCE, Some(end))]).await;
    for (seq, reported, expected) in [
        (2, None, end),
        (3, Some(end + 600), end),
        (4, Some(end - 600), end - 600),
        // The device cannot be right about these, but it was used.
        (5, Some(u64::MAX), end - 600),
        (6, Some(0), T0),
    ] {
        h.report(LAPTOP, seq, &[(ONCE, reported)]).await;
        assert_eq!(h.own(ONCE).await["use_ends_at"], expected);
        assert_eq!(h.ally_sees(ONCE).await, begun(TODAY));
    }
}

#[tokio::test]
async fn only_the_device_that_holds_an_approval_for_one_use_reports_on_it() {
    let h = harness().await;
    h.report(PHONE, 1, &[(ONCE, Some(T0 + 60))]).await;
    let unrelated = [(LASTING, Some(T0 + 60)), ("grt_missing", Some(T0 + 60))];
    h.report(LAPTOP, 1, &unrelated).await;
    for grant in [ONCE, LASTING] {
        assert_eq!(h.ally_sees(grant).await, UNKNOWN);
        assert_eq!(h.own(grant).await["use_ends_at"], Value::Null);
    }

    // What was changed after signing, or signed by another device, is refused with the whole heartbeat.
    let mut changed = h.signed(LAPTOP, 2, Some(&[(ONCE, None)]));
    changed.payload.one_use_grants = Some(BTreeMap::from([(ONCE.to_owned(), Some(T0 + 60))]));
    assert_eq!(h.post(LAPTOP, &changed).await.0, StatusCode::UNAUTHORIZED);
    let other = h.signed(LAPTOP, 2, Some(&[(ONCE, Some(T0 + 60))]));
    assert_eq!(h.post(PHONE, &other).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.ally_sees(ONCE).await, UNKNOWN);

    // Neither is a heartbeat that was replayed.
    let old = h.signed(LAPTOP, 1, Some(&[(ONCE, Some(T0 + 60))]));
    assert_eq!(h.post(LAPTOP, &old).await.0, StatusCode::CONFLICT);
    assert_eq!(h.ally_sees(ONCE).await, UNKNOWN);
}

#[tokio::test]
async fn after_the_approval_ended_only_a_later_report_says_that_it_was_not_used() {
    let h = harness().await;
    h.report(LAPTOP, 1, &[(ONCE, None)]).await;
    h.clock.advance(LIFETIME);
    assert_eq!(h.ally_sees(ONCE).await, not_begun());
    h.clock.advance(1);
    assert_eq!(h.ally_sees(ONCE).await, UNKNOWN);
    h.report(LAPTOP, 2, &[(ONCE, None)]).await;
    h.clock.advance(5 * DAY);
    assert_eq!(h.ally_sees(ONCE).await, not_begun());
}

#[tokio::test]
async fn a_day_after_the_use_only_its_day_is_kept() {
    let h = harness().await;
    let end = T0 + 3_600;
    h.report(LAPTOP, 1, &[(ONCE, Some(end))]).await;
    h.clock.advance(3_600 + DAY);
    let forget = || h.state.db.forget_use_times(h.clock.now_unix_ts());
    assert_eq!(forget().expect("forget"), 0);
    assert_eq!(h.own(ONCE).await["use_ends_at"], end);
    h.clock.advance(1);
    assert_eq!(forget().expect("forget"), 1);
    assert_eq!(forget().expect("forget"), 0);
    // The device may go on naming it, and that does not bring the time back.
    h.report(LAPTOP, 2, &[(ONCE, Some(end))]).await;
    assert_eq!(h.own(ONCE).await["use_ends_at"], Value::Null);
    assert_eq!(h.ally_sees(ONCE).await, begun(TODAY));
}
