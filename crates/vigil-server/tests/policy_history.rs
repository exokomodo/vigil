//! A user and their moderators see what each published version of the user's rules changed, and nobody else does.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, PolicyBundle, SafeSearchLevel, ServerKeypair, SignedEnvelope,
    StarterProfileKind, build_starter_policy, sign_device_request, sign_policy, verify_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, PolicyRecord};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const PAT: &str = "mod_pat";
const VIEWER: &str = "mod_viewer";
/// Has no role for anybody.
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn path_of(user_id: &str) -> String {
    format!("/api/v1/user/{user_id}/policy-changes")
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for id in [PAT, VIEWER, STRANGER] {
        // The key ID of these moderators is their own ID, because no signature is checked here.
        let public_key = ModeratorKeypair::generate().public_key().to_base64url();
        let name = format!("Name of {id}");
        db.create_moderator(id, id, &name, &random(), &public_key, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.create_user_session(&session(id), id, T0, T0 + 86_400)
            .expect("user session");
    }
    for (moderator, role) in [(PAT, "primary"), (VIEWER, "viewer")] {
        db.assign_moderator(moderator, SAM, role, T0)
            .expect("assign");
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
    }
}

fn policy(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let device_id = device_id.map(str::to_owned);
    PolicyBundle {
        policy_version: version,
        ..build_starter_policy(
            StarterProfileKind::Standard,
            random(),
            SAM,
            device_id,
            T0,
            10,
        )
    }
}

/// A policy that blocks less than [`policy`] in one way and more in another.
fn looser(version: u64, device_id: Option<&str>) -> PolicyBundle {
    let mut policy = policy(version, device_id);
    policy.safesearch.google = SafeSearchLevel::Off;
    policy.domains.deny.push("new.test".to_owned());
    policy
}

impl Harness {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        let body = body.expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::get(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    /// The versions that Sam sees, newest first.
    async fn versions(&self) -> Vec<Value> {
        let (status, page) = self.get(&path_of(SAM), Some(&session(SAM))).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["versions"].as_array().expect("versions").clone()
    }

    /// Store a policy that `moderator` published, a minute after the last one.
    fn store(&self, policy: &PolicyBundle, moderator: &str) {
        let written = serde_json::to_string(policy).expect("json");
        self.store_text(policy, written, moderator);
    }

    fn store_text(&self, policy: &PolicyBundle, payload_jcs: String, moderator: &str) {
        self.clock.advance(60);
        let record = PolicyRecord {
            id: policy.policy_id.clone(),
            user_id: policy.user_id.clone(),
            device_id: policy.device_id.clone(),
            version: policy.policy_version,
            payload_jcs,
            payload_sha256: String::new(),
            moderator_key_id: moderator.to_owned(),
            signature_b64: String::new(),
            created_at: self.now(),
        };
        self.state.db.insert_policy(&record).expect("store");
    }

    fn now(&self) -> u64 {
        self.state.clock.now_unix_ts()
    }

    /// Enroll a device of Sam that pins the key of `moderator`.
    async fn enroll(&self, moderator: &str) -> (String, DeviceKeypair) {
        self.clock.advance(60);
        let token = random();
        let expires_at = self.now() + 60;
        self.state
            .db
            .create_enrollment_token(&token, SAM, moderator, "TIER_2_HARDENED", expires_at)
            .expect("token");
        let keypair = DeviceKeypair::generate();
        let body = json!({
            "enrollment_token": token,
            "device_name": "laptop",
            "platform": "linux",
            "device_pk_b64": keypair.public_key().to_base64url(),
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/enroll")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()));
        let (status, answer) = self.send(request.expect("request")).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        (
            answer["device_id"].as_str().expect("id").to_owned(),
            keypair,
        )
    }
}

fn effects(comparison: &Value) -> Vec<&str> {
    let changes = comparison["changes"].as_array().expect("changes");
    let effects = changes.iter().map(|change| change["effect"].as_str());
    effects.map(|effect| effect.expect("effect")).collect()
}

#[tokio::test]
async fn the_user_sees_what_a_new_version_loosens_first_and_who_signed_it() {
    let h = harness();
    assert_eq!(h.versions().await, Vec::<Value>::new());
    let (laptop, _) = h.enroll(PAT).await;
    h.store(&policy(1, None), PAT);
    h.store(&looser(2, None), PAT);
    let published_at = h.now();

    let versions = h.versions().await;
    assert_eq!(versions.len(), 2);
    let latest = &versions[0];
    assert_eq!(latest["version"], 2);
    assert_eq!(latest["device_id"], Value::Null);
    assert_eq!(latest["published_at"], published_at);
    assert_eq!(latest["published_by"], format!("Name of {PAT}"));
    assert_eq!(latest["not_before"], policy(2, None).not_before);
    assert_eq!(latest["expires_at"], policy(2, None).expires_at);
    let comparison = &latest["comparisons"][0];
    assert_eq!(comparison["device_ids"], json!([laptop]));
    assert_eq!(comparison["previous_version"], 1);
    assert_eq!(comparison["outcome"], "compared");
    assert_eq!(comparison["not_compared"], json!([]));
    assert_eq!(effects(comparison), ["loosens", "tightens"]);

    // The first version has nothing to compare with, which is not the same as no change.
    assert_eq!(
        versions[1]["comparisons"],
        json!([{ "device_ids": [laptop], "previous_version": null, "outcome": "no_earlier_policy" }])
    );
}

#[tokio::test]
async fn the_user_and_every_ally_see_the_prompts_and_the_wait_of_a_version_that_is_the_first() {
    let h = harness();
    let mut first = policy(1, None);
    let section = json!({ "steps": ["pause", "later"], "window_minutes": 45, "delay_seconds": 90 });
    first.interrupts = Some(serde_json::from_value(section.clone()).expect("section"));
    first.exit_wait_days = Some(21);
    first.solo_exit_enabled = Some(true);
    first.solo_exit_without_server = Some(true);
    h.store(&first, PAT);
    h.store(&policy(2, None), PAT);

    let versions = h.versions().await;
    assert_eq!(versions[1]["interrupts"], section);
    assert_eq!(versions[1]["exit_wait_days"], 21);
    assert_eq!(versions[1]["solo_exit_enabled"], true);
    assert_eq!(versions[1]["solo_exit_without_server"], true);
    assert!(versions[0].get("interrupts").is_none());
    assert!(versions[0].get("exit_wait_days").is_none());
    assert!(versions[0].get("solo_exit_enabled").is_none());
    assert!(versions[0].get("solo_exit_without_server").is_none());
    for moderator in [PAT, VIEWER] {
        let path = format!("/api/v1/mod/users/{SAM}/policy-changes");
        let (status, page) = h.get(&path, Some(&session(moderator))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["versions"], json!(versions));
    }
}

#[tokio::test]
async fn a_version_for_all_devices_is_compared_with_what_each_device_had() {
    let h = harness();
    let (laptop, _) = h.enroll(PAT).await;
    let (phone, _) = h.enroll(PAT).await;
    h.store(&looser(1, None), PAT);
    h.store(&policy(2, Some(&laptop)), PAT);
    // The same as version 1, but the laptop had stricter rules in between.
    h.store(&looser(3, None), PAT);
    h.store(&policy(9, Some(&laptop)), PAT);
    h.store(&looser(4, None), PAT);

    let versions = h.versions().await;
    let of = |version: usize, device: &str| {
        let comparisons = versions[version]["comparisons"].as_array().expect("list");
        let mut found = comparisons.iter().filter(|comparison| {
            let ids = comparison["device_ids"].as_array().expect("ids");
            ids.contains(&json!(device))
        });
        let comparison = found.next().expect("comparison").clone();
        assert!(found.next().is_none());
        comparison
    };
    let third = of(2, &laptop);
    assert_eq!(third["previous_version"], 2);
    assert_eq!(effects(&third), ["loosens", "tightens"]);
    let third = of(2, &phone);
    assert_eq!(third["previous_version"], 1);
    assert_eq!(third["changes"], json!([]));

    // A version for one device says nothing about the others.
    assert_eq!(versions[1]["device_id"], laptop);
    assert_eq!(versions[1]["comparisons"].as_array().map(Vec::len), Some(1));

    // The laptop keeps its version 9.
    let fourth = of(0, &laptop);
    assert_eq!(fourth["outcome"], "not_used");
    assert_eq!(fourth["previous_version"], 9);
    assert_eq!(fourth.get("changes"), None);
    assert_eq!(of(0, &phone)["outcome"], "compared");
}

#[tokio::test]
async fn versions_of_different_keys_are_not_compared_with_each_other() {
    let h = harness();
    let role = h.state.db.assign_moderator(STRANGER, SAM, "primary", T0);
    role.expect("assign");
    let (pats, _) = h.enroll(PAT).await;
    let (other, _) = h.enroll(STRANGER).await;
    h.store(&policy(1, None), PAT);
    h.store(&looser(2, None), STRANGER);

    let versions = h.versions().await;
    assert_eq!(versions[0]["published_by"], format!("Name of {STRANGER}"));
    assert_eq!(versions[0]["other_key_device_ids"], json!([pats]));
    assert_eq!(
        versions[0]["comparisons"],
        json!([{ "device_ids": [other], "previous_version": null, "outcome": "no_earlier_policy" }])
    );
    assert_eq!(versions[1]["other_key_device_ids"], json!([other]));
}

#[tokio::test]
async fn what_cannot_be_compared_is_never_shown_as_no_change() {
    let h = harness();
    h.store(&policy(1, None), PAT);

    // A setting that this server does not know. Its value can be something the moderator wrote for themselves.
    let second = policy(2, None);
    let mut written = serde_json::to_value(&second).expect("json");
    written["domains"]["remark"] = json!("Sam sounded low on Sunday");
    h.store_text(&second, written.to_string(), PAT);
    h.store_text(&policy(3, None), "{not a policy".to_owned(), PAT);
    h.store(&policy(4, None), PAT);
    let mut long = policy(5, None);
    long.categories.deny = (0..300).map(|n| format!("category-{n}")).collect();
    h.store(&long, PAT);
    let mut someone_else = policy(6, None);
    ALEX.clone_into(&mut someone_else.user_id);
    let written = serde_json::to_string(&someone_else).expect("json");
    h.store_text(&policy(6, None), written, PAT);
    h.store(&policy(7, None), "modkey_unknown");

    let versions = h.versions().await;
    let versions: Vec<_> = versions.iter().rev().collect();
    let outcome = |version: usize| versions[version - 1]["comparisons"][0].clone();
    let second = outcome(2);
    assert_eq!(second["changes"], json!([]));
    assert_eq!(second["not_compared"], json!(["domains.remark"]));
    assert!(!json!(versions).to_string().contains("sounded low"));
    for (version, expected) in [
        (3, "unreadable"),
        (4, "unreadable"),
        (5, "too_long"),
        (6, "too_long"),
        (7, "no_earlier_policy"),
    ] {
        let comparison = outcome(version);
        assert_eq!(comparison["outcome"], expected, "version {version}");
        assert_eq!(comparison.get("changes"), None);
    }
    // When it was published is known all the same.
    assert_eq!(versions[2]["version"], 3);
    assert_eq!(versions[2]["expires_at"], Value::Null);
    assert_eq!(versions[2]["published_by"], format!("Name of {PAT}"));
    assert_eq!(versions[6]["published_by"], Value::Null);
}

#[tokio::test]
async fn a_loosened_version_can_be_found_after_many_later_ones() {
    let h = harness();
    h.store(&policy(1, None), PAT);
    h.store(&looser(2, None), PAT);
    for version in 3..=23 {
        h.store(&looser(version, None), PAT);
    }
    let token = session(SAM);
    let mut path = path_of(SAM);
    let mut seen = Vec::new();
    for (count, older) in [(10, 13), (10, 3), (3, 0)] {
        let (_, page) = h.get(&path, Some(&token)).await;
        let versions = page["versions"].as_array().expect("versions");
        assert_eq!(versions.len(), count);
        assert_eq!(page["older"], older);
        seen.extend(versions.clone());
        path = format!("{}?before={}", path_of(SAM), page["next_before"]);
        assert_eq!(page["next_before"].is_null(), older == 0);
    }
    let numbers: Vec<_> = seen.iter().map(|one| one["version"].as_u64()).collect();
    assert_eq!(numbers, (1..=23).rev().map(Some).collect::<Vec<_>>());
    assert_eq!(
        effects(&seen[21]["comparisons"][0]),
        ["loosens", "tightens"]
    );
}

#[tokio::test]
async fn an_assigned_moderator_sees_the_same_list_and_the_view_is_recorded() {
    let h = harness();
    h.enroll(PAT).await;
    h.store(&policy(1, None), PAT);
    h.store(&looser(2, None), PAT);
    let own = h.versions().await;
    let path = format!("/api/v1/mod/users/{SAM}/policy-changes");
    let views = || {
        let views = h.state.db.list_moderator_views(SAM, h.now());
        let views = views.expect("views");
        let viewed = views.iter().filter(|view| view.last_viewed_day.is_some());
        viewed.count()
    };
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(SAM), StatusCode::UNAUTHORIZED),
        (Some(STRANGER), StatusCode::FORBIDDEN),
    ] {
        let token = token.map(session);
        let (status, body) = h.get(&path, token.as_deref()).await;
        assert_eq!(status, expected);
        assert_eq!(body.get("versions"), None);
    }
    // Having a role for one user gives no access to another.
    let of_alex = format!("/api/v1/mod/users/{ALEX}/policy-changes");
    let (status, _) = h.get(&of_alex, Some(&session(PAT))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(views(), 0);

    for (count, moderator) in [(1, PAT), (2, VIEWER)] {
        let (status, page) = h.get(&path, Some(&session(moderator))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["versions"], json!(own));
        assert_eq!(views(), count);
    }
}

#[tokio::test]
async fn an_assigned_moderator_gets_a_policy_back_as_it_was_signed() {
    let h = harness();
    let key = ModeratorKeypair::generate();
    let store = |policy: &PolicyBundle| {
        let signed = sign_policy(policy, &key).expect("sign");
        let record = PolicyRecord {
            id: policy.policy_id.clone(),
            user_id: policy.user_id.clone(),
            device_id: None,
            version: policy.policy_version,
            payload_jcs: signed.payload_jcs.clone(),
            payload_sha256: String::new(),
            moderator_key_id: signed.moderator_key_id.clone(),
            signature_b64: signed.signature_ed25519.clone(),
            created_at: h.now(),
        };
        h.state.db.insert_policy(&record).expect("store");
        signed
    };
    let of_sam = policy(1, None);
    let signed = store(&of_sam);
    let mut of_alex = policy(1, None);
    ALEX.clone_into(&mut of_alex.user_id);
    store(&of_alex);
    let path = |user: &str, id: &str| format!("/api/v1/mod/users/{user}/policies/{id}/signed");
    let views = || {
        let views = h.state.db.list_moderator_views(SAM, h.now());
        let views = views.expect("views").into_iter();
        views.filter(|view| view.last_viewed_day.is_some()).count()
    };

    let own = path(SAM, &of_sam.policy_id);
    for (path, token, expected) in [
        (&own, None, StatusCode::UNAUTHORIZED),
        // The user's own session is not a moderator's.
        (&own, Some(SAM), StatusCode::UNAUTHORIZED),
        (&own, Some(STRANGER), StatusCode::FORBIDDEN),
        (
            &path(ALEX, &of_alex.policy_id),
            Some(PAT),
            StatusCode::FORBIDDEN,
        ),
        // Naming a user of one's own does not open the policy of another.
        (
            &path(SAM, &of_alex.policy_id),
            Some(PAT),
            StatusCode::NOT_FOUND,
        ),
        (&path(SAM, "pol_unknown"), Some(PAT), StatusCode::NOT_FOUND),
    ] {
        let (status, body) = h.get(path, token.map(session).as_deref()).await;
        assert_eq!(status, expected);
        assert_eq!(body.get("payload_jcs"), None);
    }
    assert_eq!(views(), 0);

    for (count, moderator) in [(1, PAT), (2, VIEWER)] {
        let (status, body) = h.get(&own, Some(&session(moderator))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!(signed));
        let envelope: SignedEnvelope = serde_json::from_value(body).expect("envelope");
        assert!(verify_policy(&envelope, key.public_key()).is_ok());
        assert_eq!(views(), count);
    }

    // The list names the policy, so that the console can ask for it.
    assert_eq!(h.versions().await[0]["policy_id"], of_sam.policy_id);
}

#[tokio::test]
async fn only_the_user_can_read_the_page_of_the_user() {
    let h = harness();
    let (device, keypair) = h.enroll(PAT).await;
    h.store(&policy(1, None), PAT);
    let path = path_of(SAM);
    let status = async |token: Option<&str>| {
        let (status, body) = h.get(&path, token).await;
        assert_eq!(body.get("versions"), None);
        status
    };
    assert_eq!(status(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(Some("wrong")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(Some(&session(ALEX))).await, StatusCode::FORBIDDEN);
    // Not a moderator's route, whatever their role is.
    for moderator in [PAT, VIEWER, STRANGER] {
        let status = status(Some(&session(moderator))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{moderator}");
    }
    // Alex has a page of their own, without Sam's rules.
    let (_, own) = h.get(&path_of(ALEX), Some(&session(ALEX))).await;
    assert_eq!(own["versions"], json!([]));

    let now = h.now();
    let signature = sign_device_request(&keypair, "GET", &path, now, &[]);
    let request = Request::get(&path)
        .header("X-Device-Id", device)
        .header("X-Device-Timestamp", now.to_string())
        .header("X-Device-Signature", signature)
        .body(Body::empty());
    let (refused, _) = h.send(request.expect("request")).await;
    assert_eq!(refused, StatusCode::UNAUTHORIZED);

    let log = h.state.db.list_audit_log_for_moderator(PAT, 100);
    let log = log.expect("audit");
    let viewed =
        |entry: &&vigil_server::db::AuditLogRecord| entry.action == "USER_POLICY_CHANGES_VIEWED";
    assert_eq!(log.iter().filter(viewed).count(), 0);
    h.versions().await;
    let log = h.state.db.list_audit_log_for_moderator(PAT, 100);
    let log = log.expect("audit");
    let entry = log.iter().find(viewed).expect("entry");
    assert_eq!(entry.actor_id, SAM);
    assert_eq!(entry.details_json, "{}");

    h.clock.advance(86_400);
    assert_eq!(
        status(Some(&session(SAM))).await,
        StatusCode::UNAUTHORIZED,
        "the session has ended"
    );
}

#[tokio::test]
async fn a_device_whose_setup_was_closed_is_not_compared() {
    let h = harness();
    let (laptop, _) = h.enroll(PAT).await;
    let (unfinished, _) = h.enroll(PAT).await;
    h.store(&policy(1, None), PAT);
    h.store(&looser(2, None), PAT);
    let compared = |versions: &[Value]| versions[0]["comparisons"][0]["device_ids"].to_string();
    assert!(compared(&h.versions().await).contains(&unfinished));

    let db = &h.state.db;
    let closed = db.in_transaction(|tx| tx.close_unfinished_setup(&unfinished, PAT, h.now()));
    assert!(closed.expect("close"));
    let versions = h.versions().await;
    let shown = Value::from(versions.clone()).to_string();
    assert!(!shown.contains(&unfinished), "{shown}");
    assert!(compared(&versions).contains(&laptop), "{shown}");
}
