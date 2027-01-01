//! What each moderator assignment role may do, and who may change assignments.

mod cosigned;

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::http::{Method, StatusCode};
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    BlocklistBuilder, Challenge, CosignedEnvelope, CosignedKind, DeviceKeypair, GrantScope,
    ModeratorKeypair, OfflineSecret, PolicyBundle, ServerKeypair, UnlockGrant, device_short_id,
    sign_grant, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AccessRequestRecord, Database, NewDevice, PolicyRecord};
use vigil_server::holds::{Hold, HoldKind, HoldSetter, PRECAUTION_SECS};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const DEVICE: &str = "dev_sam";
/// Nothing ever arrived from this one.
const NEVER_HEARD: &str = "dev_never_heard";
const SET_UP_AGAIN: &str = "dev_phone_again";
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
const SUGGESTION: &str = "bsg_sam";
const RELEASE: &str = "rel_sam";
/// The policy of [`signed_policy`], which only some tests store.
const POLICY: &str = "pol_sam";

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
    db.create_device(&NewDevice {
        id: NEVER_HEARD,
        user_id: SAM,
        name: "laptop",
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device without a report");
    db.create_device(&NewDevice {
        id: SET_UP_AGAIN,
        user_id: SAM,
        name: "phone",
        platform: "ios",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0 + 1,
    })
    .expect("new entry of the device");
    db.set_device_deadman_state(DEVICE, "missing", None)
        .expect("state");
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
    db.in_transaction(|tx| tx.insert_block_suggestion(SUGGESTION, SAM, "gambling", None, T0))
        .expect("suggestion");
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
        "policy_id": POLICY,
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

/// A hold that `moderator` set, whatever their role is now. Returns its ID.
fn own_hold(h: &Harness, moderator: &str) -> String {
    let hold = Hold {
        id: format!("hld_{moderator}"),
        user_id: SAM.to_owned(),
        kind: HoldKind::Precaution,
        set_by: HoldSetter::Ally,
        moderator_id: Some(moderator.to_owned()),
        moderator_name: None,
        set_at: T0,
        ends_at: Some(T0 + PRECAUTION_SECS),
        renewals: 0,
        confirmed_at: T0,
        ended_at: None,
        told: "on:0".to_owned(),
    };
    let stored = h.state.db.in_transaction(|tx| tx.insert_hold(&hold, None));
    stored.expect("hold");
    hold.id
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
    let hold = own_hold(h, moderator);
    let everyone: Vec<_> = h.moderators.values().map(|m| &m.keypair).collect();
    let change = cosigned::change(DEVICE, &everyone, 3, window);
    vec![
        post("enroll/start".to_owned(), json!({ "user_id": SAM })),
        post(
            "mod/enrollment-tokens".to_owned(),
            json!({ "user_id": SAM }),
        ),
        post("mod/policies".to_owned(), signed_policy(key)),
        // Its body is a file, which `send` adds.
        post(format!("mod/users/{SAM}/category-lists"), Value::Null),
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
        post(format!("{device}/name"), json!({ "name": "Desk" })),
        post(format!("{device}/dns-profiles"), Value::Null),
        post(format!("{device}/dns-profiles/rotate"), Value::Null),
        Call {
            method: Method::DELETE,
            path: format!("/api/v1/{device}/dns-profiles"),
            body: Value::Null,
        },
        post(
            format!("mod/devices/{NEVER_HEARD}/close-setup"),
            Value::Null,
        ),
        post(
            format!("{device}/set-up-again"),
            json!({ "new_device_id": SET_UP_AGAIN }),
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
            format!("mod/users/{SAM}/block-suggestions/{SUGGESTION}/answer"),
            json!({ "status": "done" }),
        ),
        post(
            format!("mod/mdm/devices/{UDID}/commands"),
            json!({ "request_type": "Restrictions" }),
        ),
        post(format!("mod/users/{SAM}/holds"), Value::Null),
        post(format!("mod/users/{SAM}/holds/{hold}/renew"), Value::Null),
        post(format!("mod/users/{SAM}/holds/{hold}/end"), Value::Null),
        get(format!("mdm/profile/{DEVICE}")),
        get(format!("mdm/enroll-profile/{DEVICE}")),
    ]
}

fn category_list() -> Vec<u8> {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule("bets.test", "gambling").expect("rule");
    builder.build().expect("list")
}

async fn send(h: &Harness, moderator: Option<&str>, call: &Call) -> StatusCode {
    let session = moderator.map(|id| ("Authorization", bearer(&h.moderators[id].session)));
    send_with(h, session.as_slice(), call).await
}

fn bearer(session: &str) -> String {
    format!("Bearer {session}")
}

async fn send_with(h: &Harness, headers: &[(&str, String)], call: &Call) -> StatusCode {
    let mut request = h
        .http
        .request(call.method.clone(), format!("{}{}", h.base_url, call.path));
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    if call.path.ends_with("/category-lists") {
        request = request.body(category_list());
    } else if call.method != Method::GET {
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
    assert_eq!(
        db.gateway_profiles_of(DEVICE).expect("profiles"),
        Vec::new()
    );
    let request = db.get_access_request(REQUEST).expect("request");
    assert_eq!(request.expect("request").status, "pending");
    let suggestions = db.list_block_suggestions(SAM, 10).expect("suggestions");
    assert_eq!(suggestions[0].status, "open");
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
    assert_eq!(users[0]["role"], "viewer");

    for (acting, expected_role) in ACTING {
        let dashboard = get_json(&h, acting, "mod/dashboard").await;
        let users = dashboard["users"].as_array().expect("users");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["role"], expected_role);
    }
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
async fn a_user_needs_a_name_of_reasonable_length() {
    let h = harness().await;
    for (name, expected) in [
        (String::new(), StatusCode::BAD_REQUEST),
        (" \n".to_owned(), StatusCode::BAD_REQUEST),
        ("é".repeat(101), StatusCode::BAD_REQUEST),
        ("é".repeat(100), StatusCode::CREATED),
    ] {
        let body = json!({ "display_name": name });
        let call = call(Method::POST, "mod/users", body);
        assert_eq!(send(&h, Some(NEWCOMER), &call).await, expected, "{name:?}");
    }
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

fn call(method: Method, path: impl std::fmt::Display, body: Value) -> Call {
    Call {
        method,
        path: format!("/api/v1/{path}"),
        body,
    }
}

/// Store the policy that [`reading_calls`] asks for.
fn store_policy(h: &Harness) {
    h.state
        .db
        .insert_policy(&PolicyRecord {
            id: POLICY.to_owned(),
            user_id: SAM.to_owned(),
            device_id: None,
            version: 1,
            payload_jcs: "{}".to_owned(),
            payload_sha256: String::new(),
            moderator_key_id: h.moderators[OPENER]
                .keypair
                .public_key()
                .key_id()
                .to_owned(),
            signature_b64: String::new(),
            created_at: T0,
        })
        .expect("policy");
}

/// One call to every route that reads data of one user. One of them needs [`store_policy`].
fn reading_calls() -> Vec<Call> {
    [
        format!("mod/users/{SAM}/digest"),
        format!("mod/users/{SAM}/gaps"),
        format!("mod/users/{SAM}/usage"),
        format!("mod/users/{SAM}/time-use"),
        format!("mod/users/{SAM}/weekly-reviews"),
        format!("mod/users/{SAM}/check-ins"),
        format!("mod/users/{SAM}/held-passcodes"),
        format!("mod/users/{SAM}/holds"),
        format!("mod/users/{SAM}/solo-exits"),
        format!("mod/users/{SAM}/deletion"),
        format!("mod/users/{SAM}/key-checks"),
        format!("mod/users/{SAM}/block-suggestions"),
        format!("mod/users/{SAM}/policy-changes"),
        format!("mod/users/{SAM}/policies/{POLICY}/signed"),
        format!("mod/users/{SAM}/moderators"),
        format!("mod/users/{SAM}/excluded-sites"),
        format!("mod/devices/{DEVICE}"),
        format!("mod/devices/{DEVICE}/key-holders"),
        format!("mod/devices/{DEVICE}/dns-profiles"),
        format!("mod/mdm/devices/{UDID}"),
    ]
    .into_iter()
    .map(|path| call(Method::GET, path, Value::Null))
    .collect()
}

/// Only a primary ally may use these. `ally_invitations.rs` tests that.
fn invitation_calls() -> [Call; 3] {
    [
        call(
            Method::GET,
            format!("mod/users/{SAM}/invitations"),
            Value::Null,
        ),
        call(
            Method::POST,
            format!("mod/users/{SAM}/invitations"),
            json!({ "invited_name": "New", "role": "viewer" }),
        ),
        call(
            Method::DELETE,
            format!("mod/users/{SAM}/invitations/inv_1"),
            Value::Null,
        ),
    ]
}

/// One call to every route that any moderator may use, or whose rules have tests of their own.
fn remaining_calls() -> Vec<Call> {
    let passcode = format!("mod/devices/{DEVICE}/held-passcodes/screen_time");
    let mut calls: Vec<Call> = [
        "users",
        "dashboard",
        "devices",
        "quorum",
        "requests",
        "events",
        "audit",
        "key-checks",
        "last-backup",
        "deleted-records",
        "leaving-allies",
        "account/deletion",
        "organization",
        "readiness",
        "alerts/channels",
    ]
    .into_iter()
    .map(|list| call(Method::GET, format!("mod/{list}"), Value::Null))
    .collect();
    calls.extend([
        // It answers 404, not 403, without an assignment. `request_page.rs` tests that.
        call(Method::GET, format!("mod/requests/{REQUEST}"), Value::Null),
        call(Method::POST, "mod/logout", json!({})),
        call(Method::POST, "mod/logout-all", json!({})),
        call(Method::POST, "mod/key-checks", json!({})),
        call(
            Method::POST,
            "mod/key-checks/answer",
            json!({ "signature": "" }),
        ),
        call(
            Method::POST,
            "mod/password",
            json!({ "current_password": "", "new_password": "" }),
        ),
        call(
            Method::POST,
            "mod/account/deletion",
            json!({ "current_password": "", "no_court_case": true }),
        ),
        call(Method::POST, "mod/account/deletion/cancel", json!({})),
        call(Method::POST, "mod/users", json!({ "display_name": "New" })),
        call(
            Method::PATCH,
            "mod/organization",
            json!({ "display_name": "New" }),
        ),
        call(
            Method::POST,
            "mod/assignments",
            json!({ "moderator_id": NEWCOMER, "user_id": SAM, "role": "viewer" }),
        ),
        call(
            Method::PUT,
            "mod/alerts/channels",
            json!({ "kind": "ntfy", "config": {} }),
        ),
        call(Method::POST, "mod/alerts/channels/chn_1/test", Value::Null),
        call(Method::GET, "mod/alerts/email", Value::Null),
        call(
            Method::POST,
            "mod/alerts/email",
            json!({ "address": "ally@example.test", "min_severity": "WARN" }),
        ),
        call(
            Method::POST,
            "mod/alerts/email/confirm",
            json!({ "code": "12345678" }),
        ),
        call(
            Method::PATCH,
            "mod/alerts/channels/chn_1",
            json!({ "enabled": false }),
        ),
        call(
            Method::POST,
            "mod/policies/compare",
            json!({ "policy": {} }),
        ),
        call(
            Method::POST,
            "mod/excluded-sites/check",
            json!({ "sites": [] }),
        ),
        // Every role may use it. `solo_exit.rs` tests who may not.
        call(
            Method::POST,
            format!("mod/devices/{DEVICE}/solo-exit/seen"),
            json!({ "exit_id": "" }),
        ),
        call(Method::POST, &passcode, Value::Null),
        call(Method::DELETE, &passcode, Value::Null),
        call(Method::POST, format!("{passcode}/confirm"), Value::Null),
        call(
            Method::PUT,
            format!("{passcode}/handover"),
            json!({ "to_moderator_id": NEWCOMER }),
        ),
    ]);
    calls.into_iter().chain(invitation_calls()).collect()
}

/// The moderator routes that the source registers, apart from those that need no session.
fn registered_routes() -> Vec<String> {
    let sources = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).expect("src");
    let files = sources.map(|entry| entry.expect("entry").path());
    let mut routes = Vec::new();
    for file in files.filter(|path| path.extension().is_some_and(|extension| extension == "rs")) {
        let source = fs::read_to_string(&file).expect("source");
        let quoted = source.split('"').filter(|text| {
            ["/api/v1/mod/", "/api/v1/enroll/start", "/api/v1/mdm/"]
                .iter()
                .any(|prefix| text.starts_with(prefix))
        });
        // Sign-in and account recovery have no session yet, and Apple devices send an enrollment secret.
        let with_session = quoted.filter(|path| {
            ![
                "/api/v1/mod/login",
                "/api/v1/mod/recover/challenge",
                "/api/v1/mod/recover/key",
                "/api/v1/mod/recover/code",
                "/api/v1/mdm/checkin",
                "/api/v1/mdm/connect",
            ]
            .contains(path)
        });
        routes.extend(with_session.map(str::to_owned));
    }
    routes
}

fn matches_route(route: &str, path: &str) -> bool {
    let (route, path): (Vec<_>, Vec<_>) = (route.split('/').collect(), path.split('/').collect());
    route.len() == path.len()
        && route
            .iter()
            .zip(&path)
            .all(|(expected, actual)| expected.starts_with('{') || expected == actual)
}

#[tokio::test]
async fn every_moderator_route_refuses_anonymous_callers_and_operators() {
    let h = harness().await;
    let mut calls = acting_calls(&h, ACTING[0].0);
    calls.extend(reading_calls());
    calls.extend(remaining_calls());
    let routes = registered_routes();
    assert!(routes.len() > 30, "{}", routes.len());
    for route in routes {
        assert!(
            calls.iter().any(|call| matches_route(&route, &call.path)),
            "no call covers {route}"
        );
    }
    let operator = random();
    let stored = h.state.db.in_transaction(|tx| {
        tx.insert_operator("opr_1", "robin", &random(), T0)?;
        tx.insert_operator_session(&operator, "opr_1", T0, T0 + 86_400)
    });
    stored.expect("operator session");
    let signed_in = h.state.db.authenticate_operator_session(&operator, T0);
    assert_eq!(signed_in.expect("session").as_deref(), Some("opr_1"));
    let in_every_place = [
        ("Authorization", bearer(&operator)),
        ("X-Moderator-Token", operator.clone()),
        ("Cookie", format!("vigil_session={operator}")),
    ];
    for call in &calls {
        for headers in [&[][..], &in_every_place] {
            let status = send_with(&h, headers, call).await;
            let (method, path) = (&call.method, &call.path);
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }
    assert_nothing_changed(&h);
}

#[tokio::test]
async fn reading_a_user_requires_an_assignment_of_any_role() {
    let h = harness().await;
    store_policy(&h);
    for call in reading_calls() {
        for (id, _) in ACTING.into_iter().chain([(VIEWER, "viewer")]) {
            let status = send(&h, Some(id), &call).await;
            assert_eq!(status, StatusCode::OK, "{id} {}", call.path);
        }
        for id in [OTHER, NEWCOMER] {
            let status = send(&h, Some(id), &call).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{id} {}", call.path);
        }
    }
}

#[tokio::test]
async fn every_action_is_recorded_with_the_moderator_who_took_it() {
    for (moderator, role) in ACTING {
        let h = harness().await;
        for call in acting_calls(&h, moderator) {
            let before = h.state.db.list_audit_log(1_000).expect("audit").len();
            let status = send(&h, Some(moderator), &call).await;
            assert!(status.is_success(), "{role} {}: {status}", call.path);
            let mut audit = h.state.db.list_audit_log(1_000).expect("audit");
            audit.truncate(audit.len() - before);
            assert!(!audit.is_empty(), "{role} {}", call.path);
            for entry in audit {
                assert_eq!(entry.actor_type, "moderator", "{}", call.path);
                assert_eq!(entry.actor_id, moderator, "{}", call.path);
            }
        }
    }
}

/// The user, kind of record and moderator of every `RECORD_VIEWED` entry, oldest first.
fn recorded_views(h: &Harness) -> Vec<(String, String, String)> {
    let audit = h.state.db.list_audit_log(1_000).expect("audit");
    let views = audit
        .into_iter()
        .rev()
        .filter(|e| e.action == "RECORD_VIEWED");
    views
        .map(|entry| {
            let details: Value = serde_json::from_str(&entry.details_json).expect("details");
            let kind = details["kind"].as_str().expect("kind").to_owned();
            (entry.target_id.expect("target"), kind, entry.actor_id)
        })
        .collect()
}

#[tokio::test]
async fn every_route_that_shows_a_record_records_the_view() {
    let not_a_record = [
        "/api/v1/mod/users",
        "/api/v1/mod/alerts/channels",
        "/api/v1/mod/alerts/email",
        // Says only when the caller proved their own key.
        "/api/v1/mod/key-checks",
        // About the server, and the same for every moderator.
        "/api/v1/mod/last-backup",
        // The ID and name of the caller's own organization.
        "/api/v1/mod/organization",
        // Dates only. The records are gone, and nobody knows whose they were.
        "/api/v1/mod/deleted-records",
        // Names of allies whom the caller works with.
        "/api/v1/mod/leaving-allies",
        // About the caller's own account.
        "/api/v1/mod/account/deletion",
    ];
    let reads = reading_calls().into_iter().chain(remaining_calls());
    for call in reads.filter(|c| c.method == Method::GET) {
        let h = harness().await;
        store_policy(&h);
        assert_eq!(send(&h, Some(OTHER), &call).await.is_success(), {
            let of_sam = [SAM, DEVICE, UDID, REQUEST];
            !of_sam.iter().any(|id| call.path.contains(id))
        });
        assert!(recorded_views(&h).iter().all(|(user, ..)| user == ALEX));

        // Only a primary ally sees the open invitations.
        let reader = if call.path.ends_with("/invitations") {
            ACTING[0].0
        } else {
            VIEWER
        };
        for _ in 0..2 {
            assert_eq!(send(&h, Some(reader), &call).await, StatusCode::OK);
        }
        let views = recorded_views(&h);
        let of_sam = views.iter().filter(|(user, ..)| user == SAM).count();
        let expected = usize::from(!not_a_record.contains(&call.path.as_str()));
        assert_eq!(of_sam, expected, "{}", call.path);
        assert!(
            views
                .iter()
                .all(|(user, _, by)| (user == SAM) == (by == reader))
        );
    }
}

#[tokio::test]
async fn the_user_list_holds_assigned_users_only() {
    let h = harness().await;
    for (moderator, expected) in [
        ("mod_primary", vec![SAM]),
        (VIEWER, vec![SAM]),
        (OTHER, vec![ALEX]),
        (NEWCOMER, vec![]),
    ] {
        let list = get_json(&h, moderator, "mod/users").await;
        let ids: Vec<&str> = list
            .as_array()
            .expect("users")
            .iter()
            .map(|user| user["id"].as_str().expect("id"))
            .collect();
        assert_eq!(ids, expected, "{moderator}");
    }
}

/// The audit entries that `moderator` gets, as `(action, target)` pairs.
async fn visible_audit(h: &Harness, moderator: &str) -> Vec<(String, Option<String>)> {
    let list = get_json(h, moderator, "mod/audit").await;
    list.as_array()
        .expect("audit")
        .iter()
        .map(|entry| {
            (
                entry["action"].as_str().expect("action").to_owned(),
                entry["target_id"].as_str().map(str::to_owned),
            )
        })
        // Reading the list is itself recorded, which has a test of its own.
        .filter(|(action, _)| action != "RECORD_VIEWED")
        .collect()
}

#[tokio::test]
async fn the_audit_list_follows_the_assignment() {
    let h = harness().await;
    for call in acting_calls(&h, "mod_backup") {
        assert!(send(&h, Some("mod_backup"), &call).await.is_success());
    }
    let record = |actor_type: &str, actor: &str, action: &str, target: Option<&str>| {
        h.state
            .db
            .append_audit_log(actor_type, actor, action, target, &json!({}), T0)
            .expect("audit");
    };
    record("system", "deadman", "CRITICAL_DEADMAN", Some(DEVICE));
    record("device", DEVICE, "MDM_COMMAND_RESPONSE", None);
    record("user", SAM, "USER_LOGIN", Some(SAM));
    let about_sam = h.state.db.list_audit_log(1_000).expect("audit").len();

    // The colleague and the viewer did none of this, and see all of it.
    for moderator in ["mod_primary", VIEWER] {
        assert_eq!(visible_audit(&h, moderator).await.len(), about_sam);
    }
    for moderator in [OTHER, NEWCOMER] {
        assert_eq!(visible_audit(&h, moderator).await, []);
    }

    // An entry about an account goes to its owner, and one about the server to everyone.
    record(
        "unauthenticated",
        "unknown",
        "MODERATOR_LOGIN_FAILED",
        Some(OTHER),
    );
    record("operator", "vigil-server", "SERVER_KEYS_REPLACED", None);
    let server = ("SERVER_KEYS_REPLACED".to_owned(), None);
    let own = ("MODERATOR_LOGIN_FAILED".to_owned(), Some(OTHER.to_owned()));
    assert_eq!(visible_audit(&h, OTHER).await, [server.clone(), own]);
    assert_eq!(visible_audit(&h, NEWCOMER).await, [server]);
    assert_eq!(visible_audit(&h, VIEWER).await.len(), about_sam + 1);

    assign(&h, Some("mod_primary"), NEWCOMER, SAM, "viewer").await;
    assert_eq!(visible_audit(&h, NEWCOMER).await.len(), about_sam + 2);
}

#[tokio::test]
async fn an_audit_target_is_looked_up_by_the_kind_of_action() {
    let h = harness().await;
    // Another household's policy whose ID is the same text as Sam's device ID.
    let policy: PolicyBundle = serde_json::from_value(json!({
        "policy_id": DEVICE,
        "policy_version": 1,
        "user_id": ALEX,
        "issued_at": T0,
        "not_before": T0,
        "expires_at": T0 + 86_400,
    }))
    .expect("policy");
    let envelope = sign_policy(&policy, &h.moderators[OTHER].keypair).expect("sign policy");
    let envelope = serde_json::to_value(envelope).expect("envelope");
    let publish = call(Method::POST, "mod/policies", envelope);
    assert_eq!(send(&h, Some(OTHER), &publish).await, StatusCode::CREATED);
    h.state
        .db
        .append_audit_log(
            "system",
            "deadman",
            "CRITICAL_DEADMAN",
            Some(DEVICE),
            &json!({}),
            T0,
        )
        .expect("audit");

    let actions = |entries: Vec<(String, Option<String>)>| -> Vec<String> {
        entries.into_iter().map(|(action, _)| action).collect()
    };
    let other = actions(visible_audit(&h, OTHER).await);
    assert_eq!(other, ["POLICY_PUBLISHED"]);
    let viewer = actions(visible_audit(&h, VIEWER).await);
    assert_eq!(viewer, ["CRITICAL_DEADMAN"]);
}
