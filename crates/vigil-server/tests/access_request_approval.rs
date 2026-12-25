//! An access request is approved only together with a signed grant that its device can use.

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
const MODERATOR: &str = "mod_primary";
const LAPTOP: &str = "dev_laptop";
const TABLET: &str = "dev_tablet";
const REQUEST: &str = "req_sam";

struct Harness {
    state: Arc<AppState>,
    key: ModeratorKeypair,
    session: String,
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

fn signed(key: &ModeratorKeypair, device: &str, id: &str, window: (u64, u64)) -> Value {
    let grant = UnlockGrant {
        grant_id: id.to_owned(),
        device_id: device.to_owned(),
        issued_by_moderator_id: MODERATOR.to_owned(),
        scope: GrantScope::PauseFiltering,
        reason: "test".to_owned(),
        not_before: window.0,
        expires_at: window.1,
        single_use: false,
    };
    let envelope = sign_grant(&grant, key).expect("sign");
    json!({ "approve": true, "grant_envelope": envelope })
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_user(SAM, SAM, None, T0).expect("user");
    let key = ModeratorKeypair::generate();
    let public = key.public_key();
    db.create_moderator(
        MODERATOR,
        MODERATOR,
        MODERATOR,
        &random(),
        &public.to_base64url(),
        public.key_id(),
        T0,
    )
    .expect("moderator");
    db.assign_moderator(MODERATOR, SAM, "primary", T0)
        .expect("assign");
    let session = random();
    db.create_moderator_session(&session, MODERATOR, T0, T0 + 86_400)
        .expect("session");
    for id in [LAPTOP, TABLET] {
        db.create_device(&NewDevice {
            id,
            user_id: SAM,
            name: id,
            platform: "linux",
            device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
            offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
            protection_tier: "TIER_1_STANDARD",
            heartbeat_grace_sec: 3_600,
            enrolled_at: T0,
        })
        .expect("device");
    }
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    let h = Harness {
        state,
        key,
        session,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    };
    h.ask(REQUEST);
    h
}

impl Harness {
    fn ask(&self, id: &str) {
        self.state
            .db
            .create_access_request(&AccessRequestRecord {
                id: id.to_owned(),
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
    }

    async fn resolve(&self, request: &str, body: &Value) -> StatusCode {
        self.http
            .post(format!(
                "{}/api/v1/mod/requests/{request}/resolve",
                self.base_url
            ))
            .bearer_auth(&self.session)
            .json(body)
            .send()
            .await
            .expect("send")
            .status()
    }

    fn status(&self, request: &str) -> String {
        let record = self.state.db.get_access_request(request).expect("query");
        record.expect("request").status
    }

    fn stored_grants(&self) -> usize {
        [LAPTOP, TABLET]
            .into_iter()
            .map(|device| {
                let grants = self.state.db.list_active_grants(device, T0);
                grants.expect("grants").len()
            })
            .sum()
    }
}

#[tokio::test]
async fn approval_needs_a_grant_that_the_device_of_the_request_can_use() {
    let h = harness().await;
    let stranger = ModeratorKeypair::generate();
    let current = (T0, T0 + 600);
    let mut altered = signed(&h.key, LAPTOP, "grt_altered", current);
    let payload = altered["grant_envelope"]["payload_jcs"]
        .as_str()
        .expect("payload")
        .replace("\"reason\":\"test\"", "\"reason\":\"more\"");
    altered["grant_envelope"]["payload_jcs"] = payload.into();

    for (case, body) in [
        ("no grant", json!({ "approve": true })),
        (
            "another signer",
            signed(&stranger, LAPTOP, "grt_1", current),
        ),
        ("altered after signing", altered),
        ("another device", signed(&h.key, TABLET, "grt_2", current)),
        (
            "expired",
            signed(&h.key, LAPTOP, "grt_3", (T0 - 600, T0 - 1)),
        ),
    ] {
        let status = h.resolve(REQUEST, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
        assert_eq!(h.status(REQUEST), "pending", "{case}");
    }
    assert_eq!(h.stored_grants(), 0);

    let last_second = signed(&h.key, LAPTOP, "grt_4", (T0 - 600, T0));
    assert_eq!(h.resolve(REQUEST, &last_second).await, StatusCode::OK);
    assert_eq!(h.status(REQUEST), "approved");
    assert_eq!(h.stored_grants(), 1);
}

#[tokio::test]
async fn a_request_that_was_already_answered_stores_no_grant() {
    let h = harness().await;
    let denied = h.resolve(REQUEST, &json!({ "approve": false })).await;
    assert_eq!(denied, StatusCode::OK);

    let grant = signed(&h.key, LAPTOP, "grt_late", (T0, T0 + 600));
    assert_eq!(h.resolve(REQUEST, &grant).await, StatusCode::CONFLICT);
    assert_eq!(h.status(REQUEST), "denied");
    assert_eq!(h.stored_grants(), 0);
}

#[tokio::test]
async fn one_grant_approves_one_request() {
    let h = harness().await;
    h.ask("req_second");
    let grant = signed(&h.key, LAPTOP, "grt_once", (T0, T0 + 600));
    assert_eq!(h.resolve(REQUEST, &grant).await, StatusCode::OK);
    assert_eq!(h.resolve("req_second", &grant).await, StatusCode::CONFLICT);
    assert_eq!(h.status("req_second"), "pending");
    assert_eq!(h.stored_grants(), 1);
}

#[tokio::test]
async fn concurrent_answers_resolve_a_request_once() {
    let h = harness().await;
    let grant = signed(&h.key, LAPTOP, "grt_race", (T0, T0 + 600));
    let deny = json!({ "approve": false });
    let (first, second, third) = tokio::join!(
        h.resolve(REQUEST, &grant),
        h.resolve(REQUEST, &deny),
        h.resolve(REQUEST, &grant),
    );
    let mut statuses = [first, second, third];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT, StatusCode::CONFLICT]
    );
    let approved = h.status(REQUEST) == "approved";
    assert_eq!(h.stored_grants(), usize::from(approved));
    let log = h.state.db.list_audit_log(100).expect("audit");
    let outcomes = log
        .iter()
        .filter(|e| e.action == "ACCESS_REQUEST_APPROVED" || e.action == "ACCESS_REQUEST_DENIED")
        .count();
    assert_eq!(outcomes, 1);
}
