//! A user suggests what to block, a moderator answers, and nothing else changes.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{BlockChoices, DeviceKeypair, OfflineSecret, ServerKeypair, sign_device_request};
use vigil_server::block_suggestions::{
    BLOCK_SUGGESTION_LIMIT, MAX_NOTE_CHARS, MAX_OPEN_SUGGESTIONS,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_sam_laptop";
const ALLY: &str = "mod_ally";
const VIEWER: &str = "mod_viewer";
/// An ally of Alex, and not of Sam.
const STRANGER: &str = "mod_stranger";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keypair: DeviceKeypair,
    app: Router,
}

fn session(id: &str) -> String {
    format!("session_{id}")
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let clock = Arc::new(ManualServerClock::new(T0));
    for id in [ALLY, VIEWER, STRANGER] {
        let password = Uuid::new_v4().simple().to_string();
        db.create_moderator(id, id, id, &password, id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&session(id), id, T0, T0 + 86_400)
            .expect("moderator session");
    }
    for id in [SAM, ALEX] {
        db.create_user(id, id, None, T0).expect("user");
        db.create_user_session(&session(id), id, T0, T0 + 86_400)
            .expect("user session");
    }
    for (moderator, user, role) in [
        (ALLY, SAM, "primary"),
        (VIEWER, SAM, "viewer"),
        (STRANGER, ALEX, "primary"),
    ] {
        db.assign_moderator(moderator, user, role, T0)
            .expect("assign");
    }
    let keypair = DeviceKeypair::generate();
    db.create_device(&NewDevice {
        id: LAPTOP,
        user_id: SAM,
        name: LAPTOP,
        platform: "linux",
        device_pk_b64: &keypair.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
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
        keypair,
    }
}

fn suggestions_of(user_id: &str) -> String {
    format!("/api/v1/user/{user_id}/block-suggestions")
}

fn answer_path(user_id: &str, id: &str) -> String {
    format!("/api/v1/mod/users/{user_id}/block-suggestions/{id}/answer")
}

fn choice_ids() -> Vec<String> {
    let choices = BlockChoices::bundled().expect("choices").choices;
    choices.into_iter().map(|choice| choice.id).collect()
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
        self.send(request.body(Body::from(body.to_owned())).expect("request"))
            .await
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn suggest(&self, body: &Value) -> (StatusCode, Value) {
        let path = suggestions_of(SAM);
        self.call(Method::POST, &path, Some(SAM), &body.to_string())
            .await
    }

    /// Suggest gambling as Sam, and return the suggestion's ID.
    async fn suggested(&self) -> String {
        let (status, created) = self.suggest(&json!({ "choice_id": "gambling" })).await;
        assert_eq!(status, StatusCode::CREATED, "{}", created["error"]);
        created["id"].as_str().expect("id").to_owned()
    }

    async fn answer(&self, caller: Option<&str>, id: &str, body: &Value) -> (StatusCode, Value) {
        let path = answer_path(SAM, id);
        self.call(Method::POST, &path, caller, &body.to_string())
            .await
    }

    fn statuses(&self, user_id: &str) -> Vec<String> {
        let stored = self.state.db.list_block_suggestions(user_id, 100);
        let stored = stored.expect("suggestions").into_iter();
        stored.map(|suggestion| suggestion.status).collect()
    }

    fn audited(&self, action: &str) -> Vec<(String, Option<String>, String)> {
        let audit = self.state.db.list_audit_log(1_000).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == action)
            .map(|entry| (entry.actor_id, entry.target_id, entry.details_json))
            .collect()
    }
}

#[tokio::test]
async fn the_ally_sees_a_suggestion_and_the_user_sees_the_answer() {
    let h = harness();
    let (status, created) = h
        .suggest(&json!({ "choice_id": "gambling", "note": "  Payday is hard. " }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["choice_id"], "gambling");
    assert_eq!(created["note"], "Payday is hard.");
    assert_eq!(created["status"], "open");
    assert_eq!(created["answered_by"], Value::Null);
    let id = created["id"].as_str().expect("id");

    let for_mod = format!("/api/v1/mod/users/{SAM}/block-suggestions");
    for moderator in [ALLY, VIEWER] {
        let (status, seen) = h.call(Method::GET, &for_mod, Some(moderator), "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(seen, json!([created]));
    }

    h.clock.advance(60);
    let declined = json!({ "status": "declined", "reason": " Let us talk first. " });
    let (status, answered) = h.answer(Some(ALLY), id, &declined).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answered["status"], "declined");
    assert_eq!(answered["answer_reason"], "Let us talk first.");
    assert_eq!(answered["answered_by"], ALLY);
    assert_eq!(answered["answered_at"], T0 + 60);

    let own = suggestions_of(SAM);
    let (status, seen) = h.call(Method::GET, &own, Some(SAM), "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(seen, json!([answered]));
    let own = suggestions_of(ALEX);
    let (_, seen) = h.call(Method::GET, &own, Some(ALEX), "").await;
    assert_eq!(seen, json!([]));

    let again = h.suggested().await;
    let (status, answered) = h
        .answer(Some(ALLY), &again, &json!({ "status": "done" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answered["status"], "done");
    assert_eq!(answered["answer_reason"], Value::Null);
}

#[tokio::test]
async fn the_audit_log_names_the_suggestion_and_not_what_was_written() {
    let h = harness();
    let body = json!({ "choice_id": "gambling", "note": "Payday is hard." });
    let (_, created) = h.suggest(&body).await;
    let id = created["id"].as_str().expect("id");
    let declined = json!({ "status": "declined", "reason": "Talk first." });
    h.answer(Some(ALLY), id, &declined).await;

    for (action, actor, details) in [
        ("BLOCK_SUGGESTED", SAM, json!({ "suggestion_id": id })),
        (
            "BLOCK_SUGGESTION_ANSWERED",
            ALLY,
            json!({ "suggestion_id": id, "status": "declined" }),
        ),
    ] {
        let entries = h.audited(action);
        assert_eq!(entries.len(), 1, "{action}");
        let (by, target, stored) = &entries[0];
        assert_eq!(by, actor);
        assert_eq!(target.as_deref(), Some(SAM));
        let stored: Value = serde_json::from_str(stored).expect("details");
        assert_eq!(stored, details);
    }
}

#[tokio::test]
async fn only_the_users_own_session_can_suggest_or_read() {
    let h = harness();
    let path = suggestions_of(SAM);
    let body = json!({ "choice_id": "gambling" }).to_string();
    for method in [Method::POST, Method::GET] {
        for (case, (caller, expected)) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("nobody"), StatusCode::UNAUTHORIZED),
            (Some(ALLY), StatusCode::UNAUTHORIZED),
            (Some(ALEX), StatusCode::FORBIDDEN),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _) = h.call(method.clone(), &path, caller, &body).await;
            assert_eq!(status, expected, "{method}, caller {case}");
        }
        let signature =
            sign_device_request(&h.keypair, method.as_str(), &path, T0, body.as_bytes());
        let signed = Request::builder()
            .method(method.clone())
            .uri(&path)
            .header("X-Device-Id", LAPTOP)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .body(Body::from(body.clone()))
            .expect("request");
        assert_eq!(h.send(signed).await.0, StatusCode::UNAUTHORIZED, "{method}");
    }
    h.clock.advance(86_401);
    let (status, _) = h.call(Method::POST, &path, Some(SAM), &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.statuses(SAM).len(), 0);
    assert_eq!(h.audited("BLOCK_SUGGESTED").len(), 0);
}

#[tokio::test]
async fn only_a_moderator_who_may_act_for_the_user_can_answer() {
    let h = harness();
    let id = h.suggested().await;
    let done = json!({ "status": "done" });
    for (case, (caller, expected)) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(SAM), StatusCode::UNAUTHORIZED),
        (Some(VIEWER), StatusCode::FORBIDDEN),
        (Some(STRANGER), StatusCode::FORBIDDEN),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _) = h.answer(caller, &id, &done).await;
        assert_eq!(status, expected, "caller {case}");
    }
    // The stranger may act for Alex, but the suggestion is Sam's.
    let through_alex = answer_path(ALEX, &id);
    let body = done.to_string();
    let (status, _) = h
        .call(Method::POST, &through_alex, Some(STRANGER), &body)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let for_mod = format!("/api/v1/mod/users/{SAM}/block-suggestions");
    for (case, (caller, expected)) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(SAM), StatusCode::UNAUTHORIZED),
        (Some(STRANGER), StatusCode::FORBIDDEN),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _) = h.call(Method::GET, &for_mod, caller, "").await;
        assert_eq!(status, expected, "caller {case}");
    }
    h.clock.advance(86_401);
    let (status, _) = h.answer(Some(ALLY), &id, &done).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.statuses(SAM), ["open"]);
    assert_eq!(h.audited("BLOCK_SUGGESTION_ANSWERED").len(), 0);
}

#[tokio::test]
async fn only_known_choices_with_a_short_note_are_accepted() {
    let h = harness();
    let long = |chars: usize| "é".repeat(chars);
    for body in [
        json!({}),
        json!({ "choice_id": "" }),
        json!({ "choice_id": "Gambling" }),
        // The name of a category, and scopes of an access request.
        json!({ "choice_id": "proxy-bypass" }),
        json!({ "choice_id": "pause_filtering" }),
        json!({ "choice_id": "domain:example.com" }),
        json!({ "choice_id": "gambling", "requested_scope": "pause_filtering" }),
        json!({ "choice_id": "gambling", "status": "done" }),
        json!({ "choice_id": "gambling", "note": long(MAX_NOTE_CHARS + 1) }),
        json!({ "choice_id": "gambling", "note": 1 }),
    ] {
        let (status, _) = h.suggest(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let huge = json!({ "choice_id": "gambling", "note": long(20_000) });
    assert_eq!(h.suggest(&huge).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(h.statuses(SAM).len(), 0);

    let longest = json!({ "choice_id": "gambling", "note": long(MAX_NOTE_CHARS) });
    assert_eq!(h.suggest(&longest).await.0, StatusCode::CREATED);
    let empty = json!({ "choice_id": "adult", "note": "  " });
    assert_eq!(h.suggest(&empty).await.1["note"], Value::Null);
}

#[tokio::test]
async fn a_body_that_cannot_be_read_is_not_repeated_and_not_judged_before_the_session() {
    let h = harness();
    let id = h.suggested().await;
    let huge = json!({ "note": "private words ".repeat(2_000) }).to_string();
    let bodies = [
        ("private words", StatusCode::BAD_REQUEST),
        (r#"{"private words": 1}"#, StatusCode::BAD_REQUEST),
        (r#"{"status": "private words"}"#, StatusCode::BAD_REQUEST),
        (&huge, StatusCode::PAYLOAD_TOO_LARGE),
    ];
    let routes = [
        ("suggest", suggestions_of(SAM), SAM),
        ("answer", answer_path(SAM, &id), ALLY),
    ];
    for (route, path, caller) in routes {
        for (case, (body, expected)) in bodies.into_iter().enumerate() {
            let (status, _) = h.call(Method::POST, &path, None, body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{route}, body {case}");
            let (status, _) = h.call(Method::POST, &path, Some(STRANGER), body).await;
            assert!(
                status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
                "{route}, body {case}"
            );
            let (status, answer) = h.call(Method::POST, &path, Some(caller), body).await;
            assert_eq!(status, expected, "{route}, body {case}");
            assert!(answer["error"].is_string(), "{route}, body {case}");
            assert!(
                !answer.to_string().contains("private"),
                "{route}, body {case}"
            );
        }
    }
    assert_eq!(h.statuses(SAM), ["open"]);
}

#[tokio::test]
async fn an_answer_is_done_or_a_refusal_with_a_reason() {
    let h = harness();
    let id = h.suggested().await;
    for body in [
        json!({}),
        json!({ "status": "open" }),
        json!({ "status": "approved" }),
        json!({ "status": "done", "reason": "Added." }),
        json!({ "status": "done", "grant_envelope": {} }),
        json!({ "status": "declined" }),
        json!({ "status": "declined", "reason": "  " }),
        json!({ "status": "declined", "reason": "x".repeat(MAX_NOTE_CHARS + 1) }),
        json!({ "status": "declined", "reason": "data:image/png;base64,iVBORw0KGgo=" }),
    ] {
        let (status, _) = h.answer(Some(ALLY), &id, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(h.statuses(SAM), ["open"]);

    let done = json!({ "status": "done" });
    assert_eq!(h.answer(Some(ALLY), &id, &done).await.0, StatusCode::OK);
    let declined = json!({ "status": "declined", "reason": "No" });
    for body in [&done, &declined] {
        let (status, _) = h.answer(Some(ALLY), &id, body).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    assert_eq!(h.statuses(SAM), ["done"]);
    let (status, _) = h.answer(Some(ALLY), "bsg_unknown", &done).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn few_suggestions_wait_at_once_and_each_choice_only_once() {
    let h = harness();
    let choices = choice_ids();
    assert!(choices.len() > MAX_OPEN_SUGGESTIONS);
    let id = h.suggested().await;
    let suggest = async |choice: &str| h.suggest(&json!({ "choice_id": choice })).await.0;
    assert_eq!(suggest("gambling").await, StatusCode::CONFLICT);

    let mut others = choices.iter().filter(|choice| *choice != "gambling");
    for choice in others.by_ref().take(MAX_OPEN_SUGGESTIONS - 1) {
        assert_eq!(suggest(choice).await, StatusCode::CREATED);
    }
    let one_more = others.next().expect("another choice");
    assert_eq!(suggest(one_more).await, StatusCode::CONFLICT);
    assert_eq!(h.statuses(SAM).len(), MAX_OPEN_SUGGESTIONS);

    let done = json!({ "status": "done" });
    assert_eq!(h.answer(Some(ALLY), &id, &done).await.0, StatusCode::OK);
    assert_eq!(suggest(one_more).await, StatusCode::CREATED);
}

#[tokio::test]
async fn suggestions_are_limited_per_hour() {
    let h = harness();
    let done = json!({ "status": "done" });
    for _ in 0..BLOCK_SUGGESTION_LIMIT.max_requests {
        let id = h.suggested().await;
        assert_eq!(h.answer(Some(ALLY), &id, &done).await.0, StatusCode::OK);
    }
    let body = json!({ "choice_id": "gambling" });
    assert_eq!(h.suggest(&body).await.0, StatusCode::TOO_MANY_REQUESTS);
    h.clock.advance(BLOCK_SUGGESTION_LIMIT.window_secs);
    assert_eq!(h.suggest(&body).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn a_suggestion_is_no_access_request_and_changes_no_rules() {
    let h = harness();
    let id = h.suggested().await;
    let resolve = format!("/api/v1/mod/requests/{id}/resolve");
    let deny = json!({ "approve": false }).to_string();
    let (status, _) = h.call(Method::POST, &resolve, Some(ALLY), &deny).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, waiting) = h
        .call(Method::GET, "/api/v1/mod/requests", Some(ALLY), "")
        .await;
    assert_eq!(waiting, json!([]));

    let done = json!({ "status": "done" });
    assert_eq!(h.answer(Some(ALLY), &id, &done).await.0, StatusCode::OK);
    let db = &h.state.db;
    let requests = db.list_requests_for_user(SAM, 10).expect("requests");
    assert!(requests.is_empty());
    let grants = db.list_active_grants(LAPTOP, T0).expect("grants");
    assert!(grants.is_empty());
    assert!(db.get_latest_policy(SAM, None).expect("policy").is_none());
}
