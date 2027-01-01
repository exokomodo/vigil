//! Two organizations on one server: neither reads, changes or learns of anything in the other, and a server
//! with one organization never notices that there could be more.

mod cosigned;

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, ModeratorKeypair, OfflineSecret, PolicyBundle, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{
    AccessRequestRecord, AlertChannelRecord, AllyInvitation, DEFAULT_ORGANIZATION, Database,
    DbError, Inviter, NewDevice, PolicyRecord, QuorumRequestRecord,
};
use vigil_server::holds::{Hold, HoldKind, HoldSetter, PRECAUTION_SECS};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const OTHER_ORGANIZATION: &str = "org_other";

/// One moderator with a user, who has one of everything.
struct Side {
    organization: &'static str,
    moderator: &'static str,
    user: String,
    session: String,
    key: ModeratorKeypair,
}

struct Harness {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    ours: Side,
    theirs: Side,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// The ID of something that belongs to the user of `side`, for example `dev` for the device.
fn id_of(side: &Side, kind: &str) -> String {
    format!("{kind}_{}", side.moderator)
}

fn add_side(db: &Database, organization: &'static str, moderator: &'static str) -> Side {
    let key = ModeratorKeypair::generate();
    let public_key = key.public_key();
    db.create_moderator_in(
        organization,
        moderator,
        moderator,
        moderator,
        &random(),
        &public_key.to_base64url(),
        public_key.key_id(),
        T0,
    )
    .expect("moderator");
    let session = random();
    db.create_moderator_session(&session, moderator, T0, T0 + 86_400)
        .expect("session");
    let user = format!("usr_{moderator}");
    db.create_user_with_primary(&user, &user, None, moderator, T0)
        .expect("user");
    let side = Side {
        organization,
        moderator,
        user,
        session,
        key,
    };
    seed_records(db, &side);
    seed_invitation(db, &side);
    side
}

fn seed_invitation(db: &Database, side: &Side) {
    db.in_transaction(|tx| {
        let invitation = AllyInvitation {
            id: id_of(side, "inv"),
            user_id: side.user.clone(),
            invited_by: Inviter::Ally(side.moderator.to_owned()),
            invited_name: "Kim".to_owned(),
            role: "viewer".to_owned(),
            created_at: T0,
            expires_at: T0 + 86_400,
        };
        tx.insert_ally_invitation(&invitation, &random())
    })
    .expect("invitation");
}

fn seed_records(db: &Database, side: &Side) {
    let device = id_of(side, "dev");
    db.create_device(&NewDevice {
        id: &device,
        user_id: &side.user,
        name: &format!("laptop of {}", side.user),
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    db.insert_policy(&PolicyRecord {
        id: id_of(side, "pol"),
        user_id: side.user.clone(),
        device_id: None,
        version: 1,
        payload_jcs: "{}".to_owned(),
        payload_sha256: String::new(),
        moderator_key_id: side.key.key_id().to_owned(),
        signature_b64: String::new(),
        created_at: T0,
    })
    .expect("policy");
    db.create_access_request(&AccessRequestRecord {
        id: id_of(side, "req"),
        device_id: device.clone(),
        user_id: side.user.clone(),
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
    db.create_quorum_request(&QuorumRequestRecord {
        id: id_of(side, "qrm"),
        device_id: device.clone(),
        user_id: side.user.clone(),
        action: "unenroll".to_owned(),
        reason: "test".to_owned(),
        requested_by: side.moderator.to_owned(),
        required_approvals: 2,
        status: "pending".to_owned(),
        grant_id: None,
        created_at: T0,
        expires_at: T0 + 86_400,
        resolved_at: None,
    })
    .expect("quorum request");
    db.create_alert_channel(&AlertChannelRecord {
        id: id_of(side, "chn"),
        moderator_id: side.moderator.to_owned(),
        kind: "ntfy".to_owned(),
        config_json: Some("{}".to_owned()),
        min_severity: "WARN".to_owned(),
        enabled: true,
    })
    .expect("channel");
    db.in_transaction(|tx| {
        let id = id_of(side, "sug");
        tx.insert_block_suggestion(&id, &side.user, "gambling", None, T0)
    })
    .expect("suggestion");
    db.in_transaction(|tx| {
        let hold = Hold {
            id: id_of(side, "hld"),
            user_id: side.user.clone(),
            kind: HoldKind::Precaution,
            set_by: HoldSetter::Ally,
            moderator_id: Some(side.moderator.to_owned()),
            moderator_name: None,
            set_at: T0,
            ends_at: Some(T0 + PRECAUTION_SECS),
            renewals: 0,
            confirmed_at: T0,
            ended_at: None,
            told: String::new(),
        };
        tx.insert_hold(&hold, None)
    })
    .expect("hold");
    let enrollment_secret = random();
    db.create_mdm_enrollment_secret(&enrollment_secret, &device, side.moderator, T0)
        .expect("enrollment secret");
    let record = db
        .find_mdm_enrollment_secret(&enrollment_secret, &device)
        .expect("find secret")
        .expect("secret exists");
    db.authenticate_mdm_enrollment(&record, &id_of(side, "udid"), "topic", T0)
        .expect("mdm enrollment");
    db.append_audit_log("device", &device, "SEEDED", Some(&device), &json!({}), T0)
        .expect("audit entry");
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vigil.db");
    let db = Database::open(&path, generate_master_key()).expect("db");
    db.create_organization(OTHER_ORGANIZATION, "Other")
        .expect("organization");
    let ours = add_side(&db, DEFAULT_ORGANIZATION, "mod_ours");
    let theirs = add_side(&db, OTHER_ORGANIZATION, "mod_theirs");
    let conn = Connection::open(&path).expect("open directly");
    for side in [&ours, &theirs] {
        conn.execute(
            "INSERT INTO solo_exits (exit_id, device_id, wait_secs, declared_at) VALUES (?1, ?2, 0, ?3)",
            params![id_of(side, "ext"), id_of(side, "dev"), T0.cast_signed()],
        )
        .expect("exit");
    }
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new(),
    ));
    Harness {
        _dir: dir,
        path,
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        ours,
        theirs,
    }
}

impl Harness {
    /// Requests go straight to the router, so nothing is sent over a socket.
    async fn send(
        &self,
        caller: &Side,
        method: &Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/{path}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", caller.session))
            .body(if body.is_null() {
                Body::empty()
            } else {
                Body::from(body.to_string())
            })
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8(bytes.to_vec()).expect("text"))
    }

    async fn post(&self, caller: &Side, path: &str, body: &Value) -> (StatusCode, Value) {
        let (status, text) = self.send(caller, &Method::POST, path, body).await;
        (status, serde_json::from_str(&text).expect("json"))
    }

    fn open_directly(&self) -> Connection {
        Connection::open(&self.path).expect("open directly")
    }

    /// Every row of every table except those that record what the caller of a refused request did.
    fn rows(&self) -> Vec<String> {
        let conn = self.open_directly();
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                 AND name NOT IN ('audit_log', 'log_chain')",
            )
            .expect("tables");
        let tables: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .expect("tables")
            .collect::<Result<_, _>>()
            .expect("tables");
        let mut rows = Vec::new();
        for table in tables {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table}"))
                .expect("select");
            let columns = stmt.column_count();
            let found = stmt
                .query_map([], |r| {
                    let values: Vec<rusqlite::types::Value> =
                        (0..columns).map(|i| r.get(i)).collect::<Result<_, _>>()?;
                    Ok(format!("{table}: {values:?}"))
                })
                .expect("rows");
            rows.extend(found.map(|row| row.expect("row")));
        }
        rows
    }
}

/// Routes that read something by an ID.
const READS: [&str; 24] = [
    "mod/users/{user}/digest",
    "mod/users/{user}/gaps",
    "mod/users/{user}/usage",
    "mod/users/{user}/time-use",
    "mod/users/{user}/weekly-reviews",
    "mod/users/{user}/check-ins",
    "mod/users/{user}/policy-changes",
    "mod/users/{user}/policies/{pol}/signed",
    "mod/users/{user}/block-suggestions",
    "mod/users/{user}/excluded-sites",
    "mod/users/{user}/held-passcodes",
    "mod/users/{user}/holds",
    "mod/users/{user}/deletion",
    "mod/users/{user}/key-checks",
    "mod/users/{user}/moderators",
    "mod/users/{user}/solo-exits",
    "mod/users/{user}/invitations",
    "mod/devices/{dev}",
    "mod/devices/{dev}/key-holders",
    "mod/devices/{dev}/dns-profiles",
    "mod/requests/{req}",
    "mod/mdm/devices/{udid}",
    "mdm/profile/{dev}",
    "mdm/enroll-profile/{dev}",
];

/// Every moderator route that names something by its ID, with a body that the route can read.
/// `{user}`, `{dev}`, `{req}` and the others stand for the ID.
fn routes_with_ids() -> Vec<(Method, &'static str, Value)> {
    let envelope = json!({
        "payload_jcs": "{}", "moderator_key_id": "", "signature_ed25519": "",
    });
    let cosigned = json!({ "envelope": { "payload_jcs": "{}", "signatures": [] } });
    let (get, post) = (Method::GET, Method::POST);
    let none = Value::Null;
    let mut routes: Vec<(Method, &'static str, Value)> = READS
        .into_iter()
        .map(|path| (get.clone(), path, none.clone()))
        .collect();
    let posts = [
        (
            "mod/users/{user}/check-ins",
            json!({ "mood": "note", "note": "hello" }),
        ),
        (
            "mod/users/{user}/weekly-reviews",
            json!({ "to": "2026-01-04", "note": "hello" }),
        ),
        ("mod/users/{user}/login-code", json!({})),
        ("mod/users/{user}/holds", none.clone()),
        ("mod/users/{user}/holds/{hld}/renew", none.clone()),
        ("mod/users/{user}/holds/{hld}/end", none.clone()),
        ("mod/users/{user}/category-lists", none.clone()),
        (
            "mod/users/{user}/block-suggestions/{sug}/answer",
            json!({ "status": "declined", "reason": "no" }),
        ),
        (
            "mod/assignments",
            json!({ "moderator_id": "mod_ours", "user_id": "{user}", "role": "primary" }),
        ),
        ("mod/enrollment-tokens", json!({ "user_id": "{user}" })),
        ("enroll/start", json!({ "user_id": "{user}" })),
        (
            "mod/devices/{dev}/offline-code",
            json!({ "challenge": "", "action": "" }),
        ),
        ("mod/devices/{dev}/grants", envelope),
        ("mod/devices/{dev}/close-setup", none.clone()),
        (
            "mod/devices/{dev}/set-up-again",
            json!({ "new_device_id": "{dev}" }),
        ),
        ("mod/devices/{dev}/name", json!({ "name": "renamed" })),
        ("mod/devices/{dev}/dns-profiles", none.clone()),
        ("mod/devices/{dev}/dns-profiles/rotate", none.clone()),
        (
            "mod/devices/{dev}/solo-exit/seen",
            json!({ "exit_id": "{ext}" }),
        ),
        ("mod/devices/{dev}/unenroll-quorum", cosigned.clone()),
        ("mod/devices/{dev}/key-holders", cosigned.clone()),
        ("mod/quorum/{qrm}/approve", cosigned),
        ("mod/requests/{req}/resolve", json!({ "approve": false })),
        (
            "mod/mdm/devices/{udid}/commands",
            json!({ "request_type": "DeviceLock" }),
        ),
        (
            "mod/devices/{dev}/held-passcodes/administrator_password",
            none.clone(),
        ),
        (
            "mod/devices/{dev}/held-passcodes/administrator_password/confirm",
            none.clone(),
        ),
        ("mod/alerts/channels/{chn}/test", none.clone()),
    ];
    routes.extend(posts.map(|(path, body)| (post.clone(), path, body)));
    routes.extend([
        (
            Method::PUT,
            "mod/devices/{dev}/held-passcodes/administrator_password/handover",
            json!({ "to_moderator_id": "mod_ours" }),
        ),
        (
            Method::PATCH,
            "mod/alerts/channels/{chn}",
            json!({ "enabled": false }),
        ),
        (
            Method::PUT,
            "mod/alerts/channels",
            json!({
                "id": "{chn}", "kind": "ntfy",
                "config": { "base_url": "https://203.0.113.10", "topic": "t" },
            }),
        ),
        (
            Method::DELETE,
            "mod/devices/{dev}/held-passcodes/administrator_password",
            none.clone(),
        ),
        (Method::DELETE, "mod/devices/{dev}/dns-profiles", none),
    ]);
    routes.extend(invitation_routes());
    routes
}

fn invitation_routes() -> [(Method, &'static str, Value); 2] {
    [
        (
            Method::POST,
            "mod/users/{user}/invitations",
            json!({ "invited_name": "New", "role": "viewer" }),
        ),
        (
            Method::DELETE,
            "mod/users/{user}/invitations/{inv}",
            Value::Null,
        ),
    ]
}

const KINDS: [&str; 11] = [
    "user", "pol", "dev", "req", "qrm", "udid", "sug", "chn", "hld", "ext", "inv",
];

fn fill_in(text: &str, id: impl Fn(&str) -> String) -> String {
    KINDS.iter().fold(text.to_owned(), |text, kind| {
        text.replace(&format!("{{{kind}}}"), &id(kind))
    })
}

#[tokio::test]
async fn every_id_of_another_organization_is_answered_like_one_that_does_not_exist() {
    let h = harness();
    let theirs = |kind: &str| match kind {
        "user" => h.theirs.user.clone(),
        kind => id_of(&h.theirs, kind),
    };
    let before = h.rows();
    for (method, path, body) in routes_with_ids() {
        let body = body.to_string();
        let mut answers = Vec::new();
        for id in [&theirs as &dyn Fn(&str) -> String, &|kind| {
            format!("{kind}_unknown")
        }] {
            let body = serde_json::from_str(&fill_in(&body, id)).expect("body");
            let (status, answer) = h.send(&h.ours, &method, &fill_in(path, id), &body).await;
            // An answer may repeat the ID that the caller sent, and nothing else.
            let answer = KINDS.iter().fold(answer, |answer, kind| {
                answer.replace(&id(kind), &format!("{{{kind}}}"))
            });
            answers.push((status, answer));
        }
        assert!(
            matches!(answers[0].0, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "{method} {path}: {answers:?}"
        );
        assert_eq!(answers[0], answers[1], "{method} {path}");
        assert!(!answers[0].1.contains("theirs"), "{method} {path}");
    }
    assert_eq!(h.rows(), before);
}

#[tokio::test]
async fn the_same_routes_find_the_callers_own_records() {
    // Otherwise the test above would pass with a wrong path.
    let h = harness();
    let ours = |kind: &str| match kind {
        "user" => h.ours.user.clone(),
        kind => id_of(&h.ours, kind),
    };
    for (method, path, body) in routes_with_ids() {
        let body = serde_json::from_str(&fill_in(&body.to_string(), ours)).expect("body");
        let (status, answer) = h.send(&h.ours, &method, &fill_in(path, ours), &body).await;
        assert!(
            !matches!(
                status,
                StatusCode::FORBIDDEN
                    | StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "{method} {path}: {status} {answer}"
        );
    }
}

#[tokio::test]
async fn lists_hold_only_the_callers_organization() {
    let h = harness();
    for (caller, other) in [(&h.ours, &h.theirs), (&h.theirs, &h.ours)] {
        for path in [
            "mod/users",
            "mod/dashboard",
            "mod/devices",
            "mod/requests",
            "mod/quorum",
            "mod/events",
            "mod/audit",
            "mod/alerts/channels",
        ] {
            let (status, answer) = h.send(caller, &Method::GET, path, &Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{path}: {answer}");
            assert!(!answer.contains(other.moderator), "{path}: {answer}");
            if path != "mod/events" {
                assert!(answer.contains(caller.moderator), "{path}: {answer}");
            }
        }
    }
}

#[tokio::test]
async fn a_policy_for_a_user_or_device_of_another_organization_is_refused() {
    let h = harness();
    let before = h.rows();
    let publish = |user: String, device: Option<String>| {
        let policy: PolicyBundle = serde_json::from_value(json!({
            "policy_id": random(),
            "policy_version": 2,
            "user_id": user,
            "device_id": device,
            "issued_at": T0,
            "not_before": T0,
            "expires_at": T0 + 86_400,
        }))
        .expect("policy");
        let envelope = vigil_core::sign_policy(&policy, &h.ours.key).expect("sign");
        let envelope = serde_json::to_value(envelope).expect("envelope");
        let compare = json!({ "policy": serde_json::to_value(&policy).expect("policy") });
        (envelope, compare)
    };
    for (user, device) in [
        (h.theirs.user.clone(), None),
        (h.ours.user.clone(), Some(id_of(&h.theirs, "dev"))),
    ] {
        let (envelope, compare) = publish(user, device);
        for (path, body) in [
            ("mod/policies", envelope),
            ("mod/policies/compare", compare),
        ] {
            let (status, answer) = h.post(&h.ours, path, &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
        }
    }
    assert_eq!(h.rows(), before);
}

#[tokio::test]
async fn a_moderator_of_another_organization_cannot_be_assigned_or_found() {
    let h = harness();
    let assign = async |moderator: &str, role: &str| {
        let body = json!({ "moderator_id": moderator, "user_id": h.ours.user, "role": role });
        h.post(&h.ours, "mod/assignments", &body).await
    };
    let before = h.rows();
    let foreign = assign(h.theirs.moderator, "backup").await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign, assign("mod_unknown", "backup").await);
    assert_eq!(h.rows(), before);

    // A backup may not appoint a primary. The entry about the refusal does not say whether the ID exists.
    let db = &h.state.db;
    db.create_moderator("mod_backup", "b", "b", &random(), "b", "b", T0)
        .expect("backup");
    db.assign_moderator("mod_backup", &h.ours.user, "backup", T0)
        .expect("assign");
    db.create_moderator_session("backup-session", "mod_backup", T0, T0 + 600)
        .expect("session");
    let backup = Side {
        organization: DEFAULT_ORGANIZATION,
        moderator: "mod_backup",
        user: h.ours.user.clone(),
        session: "backup-session".to_owned(),
        key: ModeratorKeypair::generate(),
    };
    for target in [h.theirs.moderator, "mod_unknown"] {
        let body = json!({ "moderator_id": target, "user_id": h.ours.user, "role": "primary" });
        let (status, _) = h.post(&backup, "mod/assignments", &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let latest = &db.list_audit_log(1).expect("audit")[0];
        assert_eq!(latest.action, "ASSIGNMENT_CHANGE_REFUSED");
        let details: Value = serde_json::from_str(&latest.details_json).expect("details");
        assert_eq!(details["moderator_id"], Value::Null);
    }
}

#[tokio::test]
async fn a_key_of_another_organization_shows_as_never_proven() {
    let h = harness();
    let db = &h.state.db;
    for side in [&h.ours, &h.theirs] {
        db.in_transaction(|tx| tx.record_key_proof(side.key.key_id(), T0))
            .expect("proof");
    }
    // A device may name any key as one of those that can release it.
    let holders = cosigned::holders(&[&h.ours.key, &h.theirs.key], 2);
    cosigned::report_holders(db, &id_of(&h.ours, "dev"), &holders, T0);
    let path = format!("mod/users/{}/key-checks", h.ours.user);
    let (status, answer) = h.send(&h.ours, &Method::GET, &path, &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer: Value = serde_json::from_str(&answer).expect("json");
    let proven = |side: &Side| {
        let holders = answer["holders"].as_array().expect("holders");
        let holder = holders.iter().find(|k| k["key_id"] == side.key.key_id());
        holder.expect("key")["last_proven_at"].clone()
    };
    assert_eq!(proven(&h.ours), json!(T0));
    assert_eq!(proven(&h.theirs), Value::Null);
}

#[test]
fn an_mdm_command_cannot_put_an_entry_in_the_log_of_another_organization() {
    let h = harness();
    let db = &h.state.db;
    // The ID of our user, chosen as the ID of their command.
    db.enqueue_mdm_command(
        &h.ours.user,
        &id_of(&h.theirs, "udid"),
        "RemoveProfile",
        "",
        Some(h.theirs.moderator),
        T0,
    )
    .expect("queue");
    let sent = db.next_pending_mdm_command(&id_of(&h.theirs, "udid"), T0);
    assert!(sent.expect("next").is_none());
    let sees = |side: &Side| {
        let entries = db.list_audit_log_for_moderator(side.moderator, 200);
        let mut entries = entries.expect("audit").into_iter();
        entries.any(|e| e.action == "MDM_COMMAND_NOT_DELIVERED")
    };
    assert!(sees(&h.theirs));
    assert!(!sees(&h.ours));
}

#[tokio::test]
async fn new_moderators_join_the_organization_of_their_invitation_and_users_that_of_whoever_adds_them()
 {
    let h = harness();
    let operator = h.operator();
    for side in [&h.ours, &h.theirs] {
        let organization = json!({ "organization_id": side.organization });
        let (status, invited) = h.post(&operator, INVITATIONS, &organization).await;
        assert_eq!(status, StatusCode::CREATED, "{invited}");
        let key = ModeratorKeypair::generate().public_key().to_base64url();
        let body = json!({
            "secret": invited["secret"],
            "email": format!("new@{}.example", side.organization),
            "display_name": "New",
            "password": random(),
            "signing_pk_b64": key,
        });
        let (status, answer) = h.post(side, "invitations/accept", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let id = answer["moderator_id"].as_str().expect("id").to_owned();
        let stored = h.state.db.get_moderator_by_id(&id).expect("db");
        assert_eq!(stored.expect("stored").organization_id, side.organization);
        let body = json!({ "moderator_id": id, "user_id": side.user, "role": "backup" });
        let (status, answer) = h.post(side, "mod/assignments", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");

        // Someone can be a user of both, and neither learns of the other. Twice in one is refused.
        let body = json!({ "display_name": "Alex", "email": "alex@vigil.example" });
        let (status, answer) = h.post(side, "mod/users", &body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let user = answer["id"].as_str().expect("id");
        let db = &h.state.db;
        assert!(
            db.is_user_in_organization(side.organization, user)
                .expect("db")
        );
        let (status, _) = h.post(side, "mod/users", &body).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
}

#[test]
fn the_database_refuses_to_join_two_organizations() {
    let h = harness();
    let db = &h.state.db;
    assert!(
        db.assign_moderator(h.theirs.moderator, &h.ours.user, "viewer", T0)
            .is_err()
    );
    db.create_user("usr_alone", "alone", None, T0)
        .expect("user without a moderator");
    assert!(matches!(
        db.assign_missing_primary(h.theirs.moderator, "usr_alone", T0),
        Err(DbError::Conflict(_))
    ));

    let conn = h.open_directly();
    for (table, id) in [
        ("moderators", h.ours.moderator.to_owned()),
        ("users", h.ours.user.clone()),
        ("devices", id_of(&h.ours, "dev")),
        ("policies", id_of(&h.ours, "pol")),
        ("alert_channels", id_of(&h.ours, "chn")),
    ] {
        let moved = conn.execute(
            &format!("UPDATE {table} SET organization_id = ?1 WHERE id = ?2"),
            [OTHER_ORGANIZATION, &id],
        );
        let refused = moved.expect_err(table).to_string();
        assert!(
            refused.contains("another organization"),
            "{table}: {refused}"
        );
    }
    // A statement that forgets the organization gets the default one, which is wrong for this moderator.
    let refused = conn
        .execute(
            "INSERT INTO alert_channels (id, moderator_id, kind, config_enc) VALUES ('x', ?1, 'k', x'')",
            [h.theirs.moderator],
        )
        .expect_err("channel");
    assert!(refused.to_string().contains("belongs to the organization"));
    let refused = conn
        .execute(
            "UPDATE moderator_assignments SET user_id = ?1 WHERE moderator_id = ?2",
            [&h.theirs.user, h.ours.moderator],
        )
        .expect_err("assignment");
    assert!(refused.to_string().contains("somebody else"));
}

#[test]
fn each_organization_learns_only_of_its_own_devices_when_the_keys_are_replaced() {
    let h = harness();
    let db = &h.state.db;
    let done = db.replace_server_keys("pk", T0).expect("replace");
    assert_eq!(done.stranded_devices, 2);
    for (side, other) in [(&h.ours, &h.theirs), (&h.theirs, &h.ours)] {
        let entries = db
            .list_audit_log_for_moderator(side.moderator, 200)
            .expect("audit");
        let replaced: Vec<_> = entries
            .iter()
            .filter(|e| e.action == "SERVER_KEYS_REPLACED")
            .collect();
        let [entry] = replaced.as_slice() else {
            panic!("{replaced:?}");
        };
        assert!(entry.details_json.contains(&id_of(side, "dev")));
        assert!(!entry.details_json.contains(&id_of(other, "dev")));
    }
}

#[test]
fn audit_entries_carry_the_organization_they_are_about() {
    let h = harness();
    let db = &h.state.db;
    let user = h.theirs.user.as_str();
    let channel = id_of(&h.theirs, "chn");
    for (actor_type, actor, target) in [
        ("moderator", h.theirs.moderator, None),
        ("user", user, None),
        ("system", "test", Some(user)),
        ("system", "test", Some(h.theirs.moderator)),
        ("system", "test", Some(channel.as_str())),
        ("system", "test", None),
    ] {
        db.append_audit_log(actor_type, actor, "TEST", target, &json!({}), T0)
            .expect("append");
    }
    let found: Vec<Option<String>> = h
        .open_directly()
        .prepare(
            "SELECT organization_id FROM audit_log WHERE action IN ('TEST', 'SEEDED') ORDER BY id",
        )
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    let theirs = Some(OTHER_ORGANIZATION.to_owned());
    let mut expected = vec![Some(DEFAULT_ORGANIZATION.to_owned())];
    expected.extend(vec![theirs; 6]);
    expected.push(None);
    assert_eq!(found, expected);
}

const INVITATIONS: &str = "operator/invitations";
const ORGANIZATIONS: &str = "operator/organizations";

impl Harness {
    /// A caller with an operator's session.
    fn operator(&self) -> Side {
        let session = random();
        let db = &self.state.db;
        db.in_transaction(|tx| {
            tx.insert_operator("opr_robin", "robin", "", T0)?;
            tx.insert_operator_session(&session, "opr_robin", T0, T0 + 30 * 86_400)
        })
        .expect("operator");
        Side {
            organization: DEFAULT_ORGANIZATION,
            moderator: "opr_robin",
            user: String::new(),
            session,
            key: ModeratorKeypair::generate(),
        }
    }

    /// Create an account without a session, with the secret of an invitation.
    async fn accept(&self, secret: &str, email: &str) -> (StatusCode, Value) {
        let body = json!({
            "secret": secret,
            "email": email,
            "display_name": "First",
            "password": random(),
            "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
        });
        let request = Request::post("/api/v1/invitations/accept")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await;
        (
            status,
            serde_json::from_slice(&bytes.expect("body")).expect("json"),
        )
    }

    fn actions_seen_by(&self, moderator: &str) -> Vec<String> {
        let entries = self.state.db.list_audit_log_for_moderator(moderator, 200);
        let entries = entries.expect("audit").into_iter();
        entries.map(|entry| entry.action).collect()
    }
}

#[tokio::test]
async fn an_operator_adds_an_organization_that_its_first_moderator_joins_with_a_link() {
    let h = harness();
    let operator = h.operator();
    let name = json!({ "display_name": " Riverside " });
    let (status, created) = h.post(&operator, ORGANIZATIONS, &name).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("id");
    let secret = created["invitation"]["secret"].as_str().expect("secret");
    assert_eq!(created["invitation"]["expires_at"], T0 + 7 * 86_400);

    // The secret is stored as a hash only, and the log has neither it nor the name.
    assert!(!h.rows().iter().any(|row| row.contains(secret)));
    let entries = h.state.db.list_audit_log(2).expect("audit");
    assert_eq!(entries[0].action, "MODERATOR_INVITED");
    let entry = &entries[1];
    assert_eq!(
        (entry.action.as_str(), entry.details_json.as_str()),
        ("ORGANIZATION_CREATED", "{}")
    );

    // An account that cannot be created does not use the invitation up.
    let taken = "taken@vigil.example";
    let db = &h.state.db;
    db.create_moderator("mod_taken", taken, "Taken", &random(), "t", "t", T0)
        .expect("moderator");
    let (status, _) = h.accept(secret, taken).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, answer) = h.accept(secret, "first@riverside.example").await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let first = answer["moderator_id"].as_str().expect("id");
    let stored = h.state.db.get_moderator_by_id(first).expect("db");
    assert_eq!(stored.expect("stored").organization_id, id);

    // It works once, and then gets the answer that an invented one gets.
    let again = h.accept(secret, "second@riverside.example").await;
    assert_eq!(again.0, StatusCode::UNAUTHORIZED);
    assert_eq!(again, h.accept(&random(), "x@riverside.example").await);

    assert!(
        h.actions_seen_by(first)
            .contains(&"ORGANIZATION_CREATED".to_owned())
    );
    for side in [&h.ours, &h.theirs] {
        let seen = h.actions_seen_by(side.moderator);
        assert!(!seen.contains(&"ORGANIZATION_CREATED".to_owned()));
        assert!(!seen.contains(&"MODERATOR_INVITED".to_owned()));
        assert!(!seen.contains(&"MODERATOR_REGISTERED".to_owned()));
    }
}

#[tokio::test]
async fn the_invitation_to_an_organization_expires() {
    let h = harness();
    let operator = h.operator();
    let name = json!({ "display_name": "Riverside" });
    let (_, created) = h.post(&operator, ORGANIZATIONS, &name).await;
    let secret = created["invitation"]["secret"].as_str().expect("secret");
    h.clock.set(T0 + 7 * 86_400 + 1);
    let (status, _) = h.accept(secret, "first@riverside.example").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    h.clock.set(T0 + 7 * 86_400);
    let (status, _) = h.accept(secret, "first@riverside.example").await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_organization_can_come_before_the_first_moderator_of_the_server() {
    let h = harness();
    h.open_directly()
        .execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM moderators;")
        .expect("no moderators");
    let operator = h.operator();
    let name = json!({ "display_name": "Riverside" });
    let (status, created) = h.post(&operator, ORGANIZATIONS, &name).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let theirs = created["invitation"]["secret"].as_str().expect("secret");
    let (status, _) = h.accept(theirs, "first@riverside.example").await;
    assert_eq!(status, StatusCode::CREATED);

    // The server itself can still get its own.
    let (status, invited) = h.post(&operator, INVITATIONS, &json!({})).await;
    assert_eq!(status, StatusCode::CREATED);
    let ours = invited["secret"].as_str().expect("secret");
    let (status, answer) = h.accept(ours, "first@vigil.example").await;
    assert_eq!(status, StatusCode::CREATED);
    let first = answer["moderator_id"].as_str().expect("id");
    let stored = h.state.db.get_moderator_by_id(first).expect("db");
    assert_eq!(
        stored.expect("stored").organization_id,
        DEFAULT_ORGANIZATION
    );
}

#[tokio::test]
async fn moderators_see_and_rename_only_their_own_organization() {
    let h = harness();
    let show = async |side: &Side| {
        let path = "mod/organization";
        let (status, text) = h.send(side, &Method::GET, path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_str::<Value>(&text).expect("json")
    };
    let rename = async |side: &Side, name: &str| {
        let body = json!({ "display_name": name });
        h.send(side, &Method::PATCH, "mod/organization", &body)
            .await
            .0
    };
    // A server with one organization has nothing to show.
    let unnamed = json!({ "id": DEFAULT_ORGANIZATION, "display_name": null });
    assert_eq!(show(&h.ours).await, unnamed);
    let other = json!({ "id": OTHER_ORGANIZATION, "display_name": "Other" });
    assert_eq!(show(&h.theirs).await, other);

    assert_eq!(rename(&h.theirs, " Riverside ").await, StatusCode::OK);
    assert_eq!(show(&h.theirs).await["display_name"], "Riverside");
    assert_eq!(show(&h.ours).await, unnamed);
    let renamed = "ORGANIZATION_RENAMED".to_owned();
    assert!(h.actions_seen_by(h.theirs.moderator).contains(&renamed));
    assert!(!h.actions_seen_by(h.ours.moderator).contains(&renamed));

    // Two may have the same name, so a refusal cannot say that there is another.
    assert_eq!(rename(&h.ours, "Riverside").await, StatusCode::OK);
    assert_eq!(show(&h.ours).await["display_name"], "Riverside");

    let before = h.rows();
    let picture = format!("data:image/png;base64,{}", "A".repeat(60));
    for name in ["", " ", "two\nlines", &"é".repeat(101), &picture] {
        assert_eq!(
            rename(&h.ours, name).await,
            StatusCode::BAD_REQUEST,
            "{name}"
        );
    }
    let operator = h.operator();
    assert_eq!(rename(&operator, "Mine").await, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .post(&h.ours, ORGANIZATIONS, &json!({ "display_name": "New" }))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let after = h.rows();
    assert_eq!(after.len(), before.len() + 2, "the operator and a session");
    assert!(before.iter().all(|row| after.contains(row)));
}
