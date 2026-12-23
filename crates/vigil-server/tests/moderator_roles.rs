//! What each moderator assignment role may do, and who may change assignments.

mod cosigned;

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::{Method, StatusCode};
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    Challenge, CosignedEnvelope, CosignedKind, DeviceKeypair, GrantScope, ModeratorKeypair,
    OfflineSecret, PolicyBundle, ServerKeypair, UnlockGrant, device_short_id, sign_grant,
    sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AccessRequestRecord, Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const DEVICE: &str = "dev_sam";
/// A moderator's signing key and session token.
struct Credentials {
    keypair: ModeratorKeypair,
    session: String,
}

type Moderators = HashMap<&'static str, Credentials>;

const UDID: &str = "UDID-SAM";
const REQUEST: &str = "req_sam";
/// The pending request for [`RELEASE`].
const QUORUM: &str = "qrm_rel_sam";
const RELEASE: &str = "rel_sam";

/// Moderators assigned to Sam with a role that may act.
const ACTING: [(&str, &str); 3] = [
    ("mod_primary", "primary"),
    ("mod_backup", "backup"),
    ("mod_cosigner", "quorum_cosigner"),
];
const VIEWER: &str = "mod_viewer";
/// Assigned as primary to Alex, and not to Sam.
const OTHER: &str = "mod_other";
/// Assigned to nobody.
const NEWCOMER: &str = "mod_newcomer";
/// Opened the pending quorum request, so that any other acting moderator can approve it.
const OPENER: &str = "mod_opener";

struct Harness {
    state: Arc<AppState>,
    moderators: Moderators,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Call {
    method: Method,
    path: String,
    body: Value,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn seed_moderators(db: &Database) -> Moderators {
    let mut moderators = Moderators::new();
    let acting = ACTING.map(|(id, _)| id);
    for id in acting.into_iter().chain([VIEWER, OTHER, NEWCOMER, OPENER]) {
        let keypair = ModeratorKeypair::generate();
        let public_key = keypair.public_key();
        db.create_moderator(
            id,
            id,
            id,
            &random(),
            &public_key.to_base64url(),
            public_key.key_id(),
            T0,
        )
        .expect("moderator");
        let session = random();
        db.create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        moderators.insert(id, Credentials { keypair, session });
    }
    for user in [SAM, ALEX] {
        db.create_user(user, user, None, T0).expect("user");
    }
    for (id, role) in ACTING
        .into_iter()
        .chain([(VIEWER, "viewer"), (OPENER, "backup")])
    {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    db.assign_moderator(OTHER, ALEX, "primary", T0)
        .expect("assign other");
    moderators
}

fn seed_device(db: &Database, moderators: &HashMap<&'static str, Credentials>) {
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: SAM,
        name: "phone",
        platform: "ios",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    let enrollment_secret = random();
    db.create_mdm_enrollment_secret(&enrollment_secret, DEVICE, ACTING[0].0, T0)
        .expect("enrollment secret");
    let secret_record = db
        .find_mdm_enrollment_secret(&enrollment_secret, DEVICE)
        .expect("find secret")
        .expect("secret exists");
    db.authenticate_mdm_enrollment(&secret_record, UDID, "topic", T0)
        .expect("mdm enrollment");
    db.create_access_request(&AccessRequestRecord {
        id: REQUEST.to_owned(),
        device_id: DEVICE.to_owned(),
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
    let keys: Vec<_> = moderators.values().map(|m| &m.keypair).collect();
    cosigned::report_holders(db, DEVICE, &cosigned::holders(&keys, 2), T0);
    let mut release = cosigned::release(DEVICE, (T0, T0 + 600));
    RELEASE.clone_into(&mut release.release_id);
    let opener = [(OPENER, &moderators[OPENER].keypair)];
    cosigned::store_release(db, SAM, &release, &opener, "pending", T0);
}

async fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let moderators = seed_moderators(&db);
    seed_device(&db, &moderators);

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
    Harness {
        state,
        moderators,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

fn signed_grant(key: &ModeratorKeypair, id: &str, scope: GrantScope) -> Value {
    let grant = UnlockGrant {
        grant_id: id.to_owned(),
        device_id: DEVICE.to_owned(),
        issued_by_moderator_id: "mod".to_owned(),
        scope,
        reason: "test".to_owned(),
        not_before: T0,
        expires_at: T0 + 600,
        single_use: false,
    };
    serde_json::to_value(sign_grant(&grant, key).expect("sign grant")).expect("envelope")
}

fn signed_policy(key: &ModeratorKeypair) -> Value {
    let policy: PolicyBundle = serde_json::from_value(json!({
        "policy_id": "pol_sam",
        "policy_version": 1,
        "user_id": SAM,
        "issued_at": T0,
        "not_before": T0,
        "expires_at": T0 + 86_400,
    }))
    .expect("policy");
    serde_json::to_value(sign_policy(&policy, key).expect("sign policy")).expect("envelope")
}

/// The message of the seeded request, signed by [`OPENER`] and by `key`.
fn signed_by_opener_and(h: &Harness, key: &ModeratorKeypair) -> CosignedEnvelope {
    let db = &h.state.db;
    let seeded = db.get_quorum_request(QUORUM).expect("db").expect("request");
    let collected = db.collected_signatures(&seeded).expect("db");
    let mut envelope = collected.expect("signatures").envelope;
    envelope
        .add_signature(CosignedKind::Release, key)
        .expect("sign");
    envelope
}

/// One call to every route that acts for Sam, apart from assignment. Each is signed with the
/// moderator's own key, so only the role decides the outcome.
fn acting_calls(h: &Harness, moderator: &str) -> Vec<Call> {
    let key = &h.moderators[moderator].keypair;
    let post = |path: String, body: Value| Call {
        method: Method::POST,
        path: format!("/api/v1/{path}"),
        body,
    };
    let get = |path: String| Call {
        method: Method::GET,
        path: format!("/api/v1/{path}"),
        body: Value::Null,
    };
    let random_bytes = *Uuid::new_v4().as_bytes();
    let nonce = [
        random_bytes[0],
        random_bytes[1],
        random_bytes[2],
        random_bytes[3],
    ];
    let challenge = Challenge::new(device_short_id(DEVICE), 1, nonce).encode();
    let device = format!("mod/devices/{DEVICE}");
    let window = (T0, T0 + 600);
    let everyone: Vec<_> = h.moderators.values().map(|m| &m.keypair).collect();
    let change = cosigned::change(DEVICE, &everyone, 3, window);
    vec![
        post("enroll/start".to_owned(), json!({ "user_id": SAM })),
        post(
            "mod/enrollment-tokens".to_owned(),
            json!({ "user_id": SAM }),
        ),
        post("mod/policies".to_owned(), signed_policy(key)),
        post(format!("mod/users/{SAM}/login-code"), json!({})),
        post(
            format!("mod/users/{SAM}/check-ins"),
            json!({ "note": "hello" }),
        ),
        post(
            format!("{device}/offline-code"),
            json!({ "challenge": challenge, "action": "pause_1h" }),
        ),
        post(
            format!("{device}/grants"),
            signed_grant(key, "grt_issue", GrantScope::PauseFiltering),
        ),
        post(
            format!("{device}/unenroll-quorum"),
            json!({ "envelope": cosigned::release(DEVICE, window).sign(key).expect("sign") }),
        ),
        post(
            format!("{device}/key-holders"),
            json!({ "envelope": change.sign(key).expect("sign") }),
        ),
        post(
            format!("mod/quorum/{QUORUM}/approve"),
            json!({ "envelope": signed_by_opener_and(h, key) }),
        ),
        post(
            format!("mod/requests/{REQUEST}/resolve"),
            json!({
                "approve": true,
                "grant_envelope": signed_grant(key, "grt_request", GrantScope::PauseFiltering),
            }),
        ),
        post(
            format!("mod/mdm/devices/{UDID}/commands"),
            json!({ "request_type": "Restrictions" }),
        ),
        get(format!("mdm/profile/{DEVICE}")),
        get(format!("mdm/enroll-profile/{DEVICE}")),
    ]
}

async fn send(h: &Harness, moderator: Option<&str>, call: &Call) -> StatusCode {
    let mut request = h
        .http
        .request(call.method.clone(), format!("{}{}", h.base_url, call.path));
    if let Some(id) = moderator {
        request = request.bearer_auth(&h.moderators[id].session);
    }
    if call.method != Method::GET {
        request = request.json(&call.body);
    }
    request.send().await.expect("response").status()
}

async fn get_json(h: &Harness, moderator: &str, path: &str) -> Value {
    let response = h
        .http
        .get(format!("{}/api/v1/{path}", h.base_url))
        .bearer_auth(&h.moderators[moderator].session)
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    response.json().await.expect("json")
}

async fn assign(
    h: &Harness,
    caller: Option<&str>,
    moderator: &str,
    user: &str,
    role: &str,
) -> StatusCode {
    let call = Call {
        method: Method::POST,
        path: "/api/v1/mod/assignments".to_owned(),
        body: json!({ "moderator_id": moderator, "user_id": user, "role": role }),
    };
    send(h, caller, &call).await
}

fn role_of(h: &Harness, moderator: &str, user: &str) -> Option<String> {
    h.state
        .db
        .get_moderator_assignment(moderator, user)
        .expect("assignment")
        .map(|a| a.role)
}

fn assert_nothing_changed(h: &Harness) {
    let db = &h.state.db;
    assert_eq!(db.list_audit_log(10).expect("audit").len(), 0);
    assert!(db.get_latest_policy(SAM, None).expect("policy").is_none());
    assert_eq!(db.list_active_grants(DEVICE, T0).expect("grants").len(), 0);
    assert_eq!(db.list_mdm_commands(UDID, 10).expect("commands").len(), 0);
    assert_eq!(db.list_check_ins_for_user(SAM, 10).expect("notes").len(), 0);
    let request = db.get_access_request(REQUEST).expect("request");
    assert_eq!(request.expect("request").status, "pending");
    let quorums = db
        .list_quorum_requests_for_moderator(OPENER)
        .expect("quorums");
    assert_eq!(quorums.len(), 1);
    let approvals = db.list_quorum_approvals(QUORUM).expect("approvals");
    assert_eq!(approvals.len(), 1);
}

#[tokio::test]
async fn acting_routes_refuse_viewers_unassigned_moderators_and_anonymous_callers() {
    let h = harness().await;
    for moderator in [VIEWER, OTHER] {
        for call in acting_calls(&h, moderator) {
            let status = send(&h, Some(moderator), &call).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{moderator} {}", call.path);
            // The signature is checked first when a policy is published, so the refusal above
            // also shows that the envelope itself was valid.
            let status = send(&h, None, &call).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{}", call.path);
        }
    }
    assert_nothing_changed(&h);
}

#[tokio::test]
async fn denying_an_access_request_requires_an_acting_role() {
    let h = harness().await;
    let deny = Call {
        method: Method::POST,
        path: format!("/api/v1/mod/requests/{REQUEST}/resolve"),
        body: json!({ "approve": false }),
    };
    assert_eq!(send(&h, Some(VIEWER), &deny).await, StatusCode::FORBIDDEN);
    assert_nothing_changed(&h);
    assert_eq!(send(&h, Some("mod_backup"), &deny).await, StatusCode::OK);
}

#[tokio::test]
async fn acting_routes_accept_every_role_except_viewer() {
    for (moderator, role) in ACTING {
        let h = harness().await;
        for call in acting_calls(&h, moderator) {
            let status = send(&h, Some(moderator), &call).await;
            assert!(status.is_success(), "{role} {}: {status}", call.path);
        }
    }
}

#[tokio::test]
async fn viewer_reads_the_data_of_the_assigned_user_only() {
    let h = harness().await;
    for path in [
        format!("mod/users/{SAM}/digest"),
        format!("mod/users/{SAM}/check-ins"),
        format!("mod/devices/{DEVICE}"),
        format!("mod/mdm/devices/{UDID}"),
    ] {
        get_json(&h, VIEWER, &path).await;
        let call = Call {
            method: Method::GET,
            path: format!("/api/v1/{path}"),
            body: Value::Null,
        };
        let status = send(&h, Some(OTHER), &call).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    for (path, id) in [
        ("mod/devices", DEVICE),
        ("mod/requests", REQUEST),
        ("mod/quorum", QUORUM),
    ] {
        let list = get_json(&h, VIEWER, path).await;
        assert!(list.to_string().contains(id), "{path}");
    }
    get_json(&h, VIEWER, "mod/events").await;
    let dashboard = get_json(&h, VIEWER, "mod/dashboard").await;
    let users = dashboard["users"].as_array().expect("users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["id"], SAM);
}

#[tokio::test]
async fn assignment_requires_an_acting_role_for_that_user() {
    let h = harness().await;
    assert_eq!(
        assign(&h, None, NEWCOMER, SAM, "viewer").await,
        StatusCode::UNAUTHORIZED
    );
    for caller in [VIEWER, OTHER, NEWCOMER] {
        for role in ["primary", "viewer"] {
            for target in [caller, "mod_primary"] {
                let status = assign(&h, Some(caller), target, SAM, role).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{caller} {target} {role}");
            }
        }
    }
    assert_eq!(role_of(&h, VIEWER, SAM).as_deref(), Some("viewer"));
    assert_eq!(role_of(&h, OTHER, SAM), None);
    assert_eq!(role_of(&h, NEWCOMER, SAM), None);
    assert_eq!(role_of(&h, "mod_primary", SAM).as_deref(), Some("primary"));
    assert_nothing_changed(&h);
}

#[tokio::test]
async fn acting_moderators_add_and_change_assignments_with_an_audit_entry() {
    for (caller, caller_role) in ACTING {
        let h = harness().await;
        // Only a primary appoints another primary.
        let roles = ["viewer", "quorum_cosigner", "backup", "primary"];
        let allowed = if caller_role == "primary" { 4 } else { 3 };
        for role in &roles[..allowed] {
            let status = assign(&h, Some(caller), NEWCOMER, SAM, role).await;
            assert_eq!(status, StatusCode::CREATED, "{caller_role} {role}");
            assert_eq!(role_of(&h, NEWCOMER, SAM).as_deref(), Some(*role));

            let entry = &h.state.db.list_audit_log(1).expect("audit")[0];
            assert_eq!(entry.action, "MODERATOR_ASSIGNED");
            assert_eq!(entry.actor_id, caller);
            assert_eq!(entry.target_id.as_deref(), Some(SAM));
            let details: Value = serde_json::from_str(&entry.details_json).expect("details");
            assert_eq!(details, json!({ "moderator_id": NEWCOMER, "role": role }));
        }
        for role in &roles[allowed..] {
            let status = assign(&h, Some(caller), NEWCOMER, SAM, role).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{caller_role} {role}");
        }
        assert_eq!(
            assign(&h, Some(caller), NEWCOMER, SAM, "owner").await,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn changing_a_role_takes_effect_on_the_next_request() {
    let h = harness().await;
    let primary = Some("mod_primary");
    let code = Call {
        method: Method::POST,
        path: format!("/api/v1/mod/users/{SAM}/login-code"),
        body: json!({}),
    };
    assign(&h, primary, VIEWER, SAM, "backup").await;
    assert_eq!(send(&h, Some(VIEWER), &code).await, StatusCode::CREATED);
    assign(&h, primary, VIEWER, SAM, "viewer").await;
    assert_eq!(send(&h, Some(VIEWER), &code).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn creating_a_user_always_makes_the_creator_primary() {
    let h = harness().await;
    // `auto_assign_primary` used to be an option. A client that still sends it gets a primary.
    for body in [
        json!({ "display_name": "New" }),
        json!({ "display_name": "New", "auto_assign_primary": false }),
    ] {
        let user: Value = h
            .http
            .post(format!("{}/api/v1/mod/users", h.base_url))
            .bearer_auth(&h.moderators[NEWCOMER].session)
            .json(&body)
            .send()
            .await
            .expect("create user")
            .json()
            .await
            .expect("user");
        let user_id = user["id"].as_str().expect("id");
        assert_eq!(role_of(&h, NEWCOMER, user_id).as_deref(), Some("primary"));
        let audit = h.state.db.list_audit_log(20).expect("audit");
        assert!(audit.iter().any(|entry| {
            entry.action == "MODERATOR_ASSIGNED"
                && entry.actor_id == NEWCOMER
                && entry.target_id.as_deref() == Some(user_id)
        }));
        assert_eq!(
            assign(&h, Some(NEWCOMER), VIEWER, user_id, "backup").await,
            StatusCode::CREATED
        );
    }
}
