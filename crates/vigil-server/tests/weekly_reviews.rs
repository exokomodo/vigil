//! A moderator reviews the latest full week, the user sees that they did or did not, and the note stays with
//! its writer.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, ModeratorKeypair, OfflineSecret, ServerKeypair, UsageReport, moderator_key_text,
};
use vigil_server::block_suggestions::MAX_NOTE_CHARS;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, WEEKS_OF_REVIEWS};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const WEEK: u64 = 7 * DAY;
/// 2026-12-21 00:00 UTC, the Monday after the week from 2026-12-14 to 2026-12-20.
const MONDAY: u64 = 1_797_811_200;
const ENROLLED: u64 = MONDAY - 60 * DAY;
const THIS_WEEK: &str = "2026-12-20";
const NEXT_WEEK: &str = "2026-12-27";

const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_sam_laptop";
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const COSIGNER: &str = "mod_cosigner";
const VIEWER: &str = "mod_viewer";
/// An ally of Alex, and not of Sam.
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    dir: TempDir,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn harness() -> Harness {
    let dir = TempDir::new().expect("dir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(MONDAY + HOUR));
    let until = MONDAY + 200 * DAY;
    for id in [PRIMARY, BACKUP, COSIGNER, VIEWER, STRANGER] {
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator(id, id, id, &password, id, id, ENROLLED)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, ENROLLED, until)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, ENROLLED).expect("user");
        db.create_user_session(&session(id), id, ENROLLED, until)
            .expect("user session");
    }
    for (moderator, user, role) in [
        (PRIMARY, SAM, "primary"),
        (BACKUP, SAM, "backup"),
        (COSIGNER, SAM, "quorum_cosigner"),
        (VIEWER, SAM, "viewer"),
        (STRANGER, ALEX, "primary"),
    ] {
        db.assign_moderator(moderator, user, role, ENROLLED)
            .expect("assign");
    }
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: ENROLLED,
    })
    .expect("device");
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
        dir,
    }
}

fn for_mod(user_id: &str) -> String {
    format!("/api/v1/mod/users/{user_id}/weekly-reviews")
}

fn for_user(user_id: &str) -> String {
    format!("/api/v1/user/{user_id}/weekly-reviews")
}

impl Harness {
    async fn call(
        &self,
        method: Method,
        path: &str,
        caller: Option<&str>,
        body: &str,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(caller) = caller {
            request = request.header(header::AUTHORIZATION, format!("Bearer {}", session(caller)));
        }
        let request = request.body(Body::from(body.to_owned())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn sign(&self, caller: &str, body: Value) -> (StatusCode, Value) {
        let path = for_mod(SAM);
        self.call(Method::POST, &path, Some(caller), &body.to_string())
            .await
    }

    async fn page(&self, caller: &str) -> Value {
        let (status, page) = self
            .call(Method::GET, &for_mod(SAM), Some(caller), "")
            .await;
        assert_eq!(status, StatusCode::OK, "{}", page["error"]);
        page
    }

    async fn seen_by_sam(&self) -> Vec<Value> {
        let (status, seen) = self.call(Method::GET, &for_user(SAM), Some(SAM), "").await;
        assert_eq!(status, StatusCode::OK, "{}", seen["error"]);
        seen.as_array().expect("list").clone()
    }

    /// Last day and state of the reviews that Sam sees from `moderator`.
    async fn states_of(&self, moderator: &str) -> Vec<(String, String)> {
        let text = |value: &Value| value.as_str().expect("text").to_owned();
        let seen = self.seen_by_sam().await.into_iter();
        seen.filter(|entry| entry["moderator"] == moderator)
            .map(|entry| {
                (
                    text(&entry["review"]["to"]),
                    text(&entry["review"]["state"]),
                )
            })
            .collect()
    }

    /// Store an hour of use on the day that begins at `day`, at the UTC offset `offset_min`.
    fn store_usage(&self, day: u64, offset_min: i32) {
        let report: UsageReport = serde_json::from_value(json!({ "records": [{
            "start_unix_ts": day,
            "utc_offset_min": offset_min,
            "foreground_seconds": HOUR,
            "attributes": { "vigil.app.id": "some.app", "vigil.app.category": "video" },
        }] }))
        .expect("report");
        self.state
            .db
            .in_transaction(|tx| tx.store_usage(LAPTOP, &report, 0, day + DAY))
            .expect("store");
    }

    fn reviews_signed(&self) -> Vec<(String, Option<String>, String)> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == "WEEKLY_REVIEW_SIGNED")
            .map(|entry| (entry.actor_id, entry.target_id, entry.details_json))
            .collect()
    }

    /// Run SQL on the file, as nothing in the server does.
    fn tamper(&self, sql: &str) -> rusqlite::Result<usize> {
        let conn = rusqlite::Connection::open(self.dir.path().join("vigil.db")).expect("open");
        conn.execute(sql, [])
    }
}

#[tokio::test]
async fn a_review_is_made_by_the_moderator_and_never_by_reading() {
    let h = harness();
    h.store_usage(MONDAY - 3 * DAY, 0);
    h.store_usage(MONDAY - 2 * DAY, 0);
    for _ in 0..2 {
        let page = h.page(PRIMARY).await;
        assert_eq!(page["may_review"], true);
        assert_eq!(page["week"]["from"], "2026-12-14");
        assert_eq!(page["week"]["to"], THIS_WEEK);
        assert_eq!(page["reviews"][0]["review"]["state"], "open");
    }
    let open = (THIS_WEEK.to_owned(), "open".to_owned());
    assert_eq!(h.states_of(PRIMARY).await, std::slice::from_ref(&open));

    let (status, page) = h
        .sign(
            PRIMARY,
            json!({ "to": THIS_WEEK, "note": "  Ask about Friday. " }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(page["may_review"], false);
    let review = json!({
        "from": "2026-12-14", "to": THIS_WEEK, "state": "reviewed",
        "reviewed_on": "2026-12-21", "days_with_usage": 2,
    });
    let own = json!([{ "review": review, "note": "Ask about Friday." }]);
    assert_eq!(page["reviews"], own);
    assert_eq!(h.page(PRIMARY).await["reviews"], own);

    let seen = h.seen_by_sam().await;
    assert!(seen.contains(&json!({ "moderator": PRIMARY, "review": review })));
    // Each ally signs for themselves.
    assert_eq!(h.states_of(BACKUP).await, std::slice::from_ref(&open));
    assert_eq!(h.states_of(COSIGNER).await, [open]);
    assert_eq!(h.states_of(VIEWER).await, []);
    let signed = (
        PRIMARY.to_owned(),
        Some(SAM.to_owned()),
        json!({ "to": THIS_WEEK }).to_string(),
    );
    assert_eq!(h.reviews_signed(), [signed]);
}

#[tokio::test]
async fn a_week_is_missed_when_the_next_one_ends_and_cannot_be_signed_later() {
    let h = harness();
    h.state
        .db
        .expect_weekly_reviews(MONDAY + HOUR)
        .expect("sweep");
    assert_eq!(
        h.sign(BACKUP, json!({ "to": THIS_WEEK })).await.0,
        StatusCode::CREATED
    );
    h.clock.advance(WEEK);

    let of = |to: &str, state: &str| (to.to_owned(), state.to_owned());
    let open = of(NEXT_WEEK, "open");
    assert_eq!(
        h.states_of(PRIMARY).await,
        [open.clone(), of(THIS_WEEK, "missed")]
    );
    assert_eq!(h.states_of(BACKUP).await, [open, of(THIS_WEEK, "reviewed")]);

    let (status, answer) = h.sign(PRIMARY, json!({ "to": THIS_WEEK })).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        h.sign(PRIMARY, json!({ "to": NEXT_WEEK })).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        h.states_of(PRIMARY).await,
        [of(NEXT_WEEK, "reviewed"), of(THIS_WEEK, "missed")]
    );
}

#[tokio::test]
async fn a_review_needs_the_latest_week_and_is_made_once() {
    let h = harness();
    for to in ["2026-12-13", NEXT_WEEK, "2026-12-19", "", "yesterday"] {
        let (status, answer) = h.sign(PRIMARY, json!({ "to": to })).await;
        assert_eq!(status, StatusCode::CONFLICT, "{to}: {answer}");
    }
    for body in [
        json!({}),
        json!({ "to": THIS_WEEK, "user": SAM }),
        json!("text"),
    ] {
        assert_eq!(h.sign(PRIMARY, body).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(h.reviews_signed(), []);

    let first = json!({ "to": THIS_WEEK, "note": "first" });
    assert_eq!(h.sign(PRIMARY, first).await.0, StatusCode::CREATED);
    let second = json!({ "to": THIS_WEEK, "note": "second" });
    assert_eq!(h.sign(PRIMARY, second).await.0, StatusCode::CONFLICT);
    assert_eq!(h.page(PRIMARY).await["reviews"][0]["note"], "first");
    assert_eq!(h.reviews_signed().len(), 1);

    let made = "WHERE reviewed_at IS NOT NULL";
    for sql in [
        format!("UPDATE weekly_reviews SET reviewed_at = 1 {made}"),
        format!("DELETE FROM weekly_reviews {made}"),
    ] {
        let refused = h.tamper(&sql).expect_err("a review that was made stays");
        assert!(refused.to_string().contains("already made"), "{refused}");
    }
}

#[tokio::test]
async fn only_an_assigned_moderator_who_may_act_reviews_a_week() {
    let h = harness();
    let body = json!({ "to": THIS_WEEK }).to_string();
    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(SAM), StatusCode::UNAUTHORIZED),
        (Some(VIEWER), StatusCode::FORBIDDEN),
        (Some(STRANGER), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = h.call(Method::POST, &for_mod(SAM), caller, &body).await;
        assert_eq!(status, expected, "{caller:?}");
    }
    // A stranger does not learn whether the body was right.
    let (status, _) = h
        .call(Method::POST, &for_mod(SAM), Some(STRANGER), "{")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(SAM), StatusCode::UNAUTHORIZED),
        (Some(STRANGER), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = h.call(Method::GET, &for_mod(SAM), caller, "").await;
        assert_eq!(status, expected, "{caller:?}");
    }
    assert_eq!(h.reviews_signed(), []);

    for caller in [PRIMARY, BACKUP, COSIGNER] {
        let (status, _) = h.sign(caller, json!({ "to": THIS_WEEK })).await;
        assert_eq!(status, StatusCode::CREATED, "{caller}");
    }
    assert_eq!(h.reviews_signed().len(), 3);
    let page = h.page(VIEWER).await;
    assert_eq!(page["may_review"], false);
    assert_eq!(page["reviews"], json!([]));
}

#[tokio::test]
async fn a_former_moderator_cannot_review_and_is_not_said_to_have_missed_the_open_week() {
    let h = harness();
    h.state
        .db
        .expect_weekly_reviews(MONDAY + HOUR)
        .expect("sweep");
    h.clock.advance(WEEK);
    h.state
        .db
        .expect_weekly_reviews(MONDAY + WEEK + HOUR)
        .expect("sweep");
    h.state
        .db
        .change_assignment(PRIMARY, BACKUP, SAM, "viewer", MONDAY + WEEK + HOUR)
        .expect("demote");
    // The change ended Sam's sessions of unknown origin.
    let now = MONDAY + WEEK + HOUR;
    h.state
        .db
        .create_user_session(&session(SAM), SAM, now, now + 30 * DAY)
        .expect("session");

    let (status, _) = h.sign(BACKUP, json!({ "to": NEXT_WEEK })).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.page(BACKUP).await["may_review"], false);
    let missed = (THIS_WEEK.to_owned(), "missed".to_owned());
    assert_eq!(h.states_of(BACKUP).await, std::slice::from_ref(&missed));
    h.clock.advance(WEEK);
    assert_eq!(h.states_of(BACKUP).await, [missed]);

    let removed = format!("DELETE FROM moderator_assignments WHERE moderator_id = '{BACKUP}'");
    h.tamper(&removed).expect("remove");
    for method in [Method::GET, Method::POST] {
        let body = json!({ "to": "2027-01-03" }).to_string();
        let (status, _) = h.call(method, &for_mod(SAM), Some(BACKUP), &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn a_user_sees_their_own_reviews_only() {
    let h = harness();
    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(PRIMARY), StatusCode::UNAUTHORIZED),
        (Some(ALEX), StatusCode::FORBIDDEN),
    ] {
        let (status, _) = h.call(Method::GET, &for_user(SAM), caller, "").await;
        assert_eq!(status, expected, "{caller:?}");
    }
    // A user has no way to make a review.
    let body = json!({ "to": THIS_WEEK }).to_string();
    let (status, _) = h.call(Method::POST, &for_user(SAM), Some(SAM), &body).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_note_reaches_nobody_but_its_writer() {
    let h = harness();
    let note = Uuid::new_v4().simple().to_string();
    let (status, _) = h
        .sign(PRIMARY, json!({ "to": THIS_WEEK, "note": note }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(h.page(PRIMARY).await["reviews"][0]["note"], note.as_str());

    let mut answers = Vec::new();
    for caller in [BACKUP, COSIGNER, VIEWER] {
        for part in ["weekly-reviews", "digest", "time-use", "check-ins"] {
            let path = format!("/api/v1/mod/users/{SAM}/{part}");
            answers.push(h.call(Method::GET, &path, Some(caller), "").await);
        }
        for list in ["mod/audit", "mod/dashboard", "mod/users"] {
            let path = format!("/api/v1/{list}");
            answers.push(h.call(Method::GET, &path, Some(caller), "").await);
        }
    }
    for part in ["weekly-reviews", "summary", "time-use"] {
        let path = format!("/api/v1/user/{SAM}/{part}");
        answers.push(h.call(Method::GET, &path, Some(SAM), "").await);
    }
    for (status, answer) in answers {
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert!(!answer.to_string().contains(&note), "{answer}");
    }
    // The user does not learn that there is one either.
    for entry in h.seen_by_sam().await {
        let names: Vec<_> = entry.as_object().expect("entry").keys().collect();
        assert_eq!(names, ["moderator", "review"]);
        assert_eq!(entry["review"].as_object().expect("review").len(), 5);
    }
    for entry in h.state.db.list_audit_log(1_000).expect("audit") {
        assert!(!entry.details_json.contains(&note));
        assert!(!entry.details_json.contains("note"), "{}", entry.action);
    }
}

#[tokio::test]
async fn a_note_is_short_and_has_no_signing_key_or_image_in_it() {
    let h = harness();
    let key = moderator_key_text(&ModeratorKeypair::generate());
    let secret = ModeratorKeypair::generate().secret_base64url();
    for note in [
        format!("My key is {}", *key),
        format!("Keep {secret}"),
        "a ".repeat(MAX_NOTE_CHARS),
        "data:image/png;base64,iVBORw0KGgo=".to_owned(),
    ] {
        let (status, answer) = h
            .sign(PRIMARY, json!({ "to": THIS_WEEK, "note": note }))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let answer = answer.to_string();
        assert!(answer.contains("note"));
        assert!(!answer.contains(&*key) && !answer.contains(&secret));
        assert!(!answer.contains(&note));
    }
    assert_eq!(h.reviews_signed(), []);

    let (status, page) = h
        .sign(PRIMARY, json!({ "to": THIS_WEEK, "note": " \n " }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(page["reviews"][0]["note"], Value::Null);
}

#[tokio::test]
async fn a_week_without_usage_is_reviewed_as_one_that_nothing_is_known_about() {
    let h = harness();
    let (status, page) = h.sign(PRIMARY, json!({ "to": THIS_WEEK })).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(page["reviews"][0]["review"]["days_with_usage"], 0);
    // Usage that arrives later was not there to be seen.
    h.store_usage(MONDAY - DAY, 0);
    let review = &h.page(PRIMARY).await["reviews"][0]["review"];
    assert_eq!(review["days_with_usage"], 0);
}

#[tokio::test]
async fn a_review_is_expected_only_where_there_was_something_to_review() {
    let h = harness();
    // No device: nothing about Alex.
    let (_, page) = h
        .call(Method::GET, &for_mod(ALEX), Some(STRANGER), "")
        .await;
    assert_eq!(page["may_review"], false);
    assert_eq!(page["reviews"], json!([]));
    let body = json!({ "to": THIS_WEEK }).to_string();
    let (status, _) = h
        .call(Method::POST, &for_mod(ALEX), Some(STRANGER), &body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A moderator who came after the week had ended.
    h.state
        .db
        .assign_moderator(STRANGER, SAM, "backup", MONDAY)
        .expect("assign");
    let (status, _) = h.sign(STRANGER, json!({ "to": THIS_WEEK })).await;
    assert_eq!(status, StatusCode::CONFLICT);
    h.clock.advance(WEEK);
    let (status, _) = h.sign(STRANGER, json!({ "to": NEXT_WEEK })).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn weeks_that_the_server_slept_through_are_not_called_missed() {
    let h = harness();
    h.state
        .db
        .expect_weekly_reviews(MONDAY + HOUR)
        .expect("sweep");
    h.clock.advance(4 * WEEK);
    let of = |to: &str, state: &str| (to.to_owned(), state.to_owned());
    assert_eq!(
        h.states_of(PRIMARY).await,
        [of("2027-01-17", "open"), of(THIS_WEEK, "missed")]
    );
    h.clock
        .advance(WEEK * (u64::try_from(WEEKS_OF_REVIEWS).expect("weeks") - 4));
    assert_eq!(h.states_of(PRIMARY).await.len(), 2);
}

#[tokio::test]
async fn weeks_and_days_follow_the_users_calendar() {
    let h = harness();
    // Ten hours behind UTC, where it is still Sunday.
    h.store_usage(MONDAY - 2 * DAY, -600);
    let page = h.page(PRIMARY).await;
    assert_eq!(page["week"]["to"], "2026-12-13");
    h.clock.advance(10 * HOUR);
    assert_eq!(h.page(PRIMARY).await["week"]["to"], THIS_WEEK);
    h.clock.advance(12 * HOUR);
    let (status, page) = h.sign(PRIMARY, json!({ "to": THIS_WEEK })).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(page["reviews"][0]["review"]["reviewed_on"], "2026-12-21");
}
