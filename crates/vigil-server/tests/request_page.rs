//! The page for one access request: who may open the request, what the page gets, and the link in the alert.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{
    DeviceKeypair, GrantScope, ModeratorKeypair, OfflineSecret, ServerKeypair, TelemetrySeverity,
    UnlockGrant, sign_grant,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AccessRequestRecord, Database, NewDevice};
use vigil_server::destination::DestinationPolicy;
use vigil_server::notify::{
    AlertDetails, AlertDispatcher, AlertMessage, NoticeKind, Notifier, NtfyNotifier,
};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const PRIMARY: &str = "mod_primary";
const VIEWER: &str = "mod_viewer";
/// Helps nobody.
const STRANGER: &str = "mod_stranger";
const REQUEST: &str = "req_sam";
const SESSION_SECS: u64 = 86_400;

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    key: ModeratorKeypair,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn harness() -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    let key = ModeratorKeypair::generate();
    for id in [PRIMARY, VIEWER, STRANGER] {
        let own = ModeratorKeypair::generate();
        let public = if id == PRIMARY { &key } else { &own }.public_key();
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
    }
    for (id, role) in [(PRIMARY, "primary"), (VIEWER, "viewer")] {
        db.assign_moderator(id, SAM, role, T0).expect("assign");
    }
    db.create_device(&NewDevice {
        id: "dev_laptop",
        user_id: SAM,
        name: "Work laptop",
        platform: "linux",
        device_pk_b64: &DeviceKeypair::generate().public_key().to_base64url(),
        offline_secret: &OfflineSecret::parse_encoded(&(random() + &random())).expect("secret"),
        protection_tier: "TIER_1_STANDARD",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    db.create_access_request(&AccessRequestRecord {
        id: REQUEST.to_owned(),
        device_id: "dev_laptop".to_owned(),
        user_id: SAM.to_owned(),
        requested_scope: "domain:*.example.com".to_owned(),
        requested_ttl_s: 3_600,
        user_reason: "<b>homework</b>".to_owned(),
        status: "pending".to_owned(),
        resolved_by: None,
        grant_id: None,
        created_at: T0,
        resolved_at: None,
    })
    .expect("access request");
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
        key,
    }
}

impl Harness {
    fn session(&self, moderator: &str) -> String {
        let session = random();
        self.state
            .db
            .create_moderator_session(&session, moderator, T0, T0 + SESSION_SECS)
            .expect("session");
        session
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        session: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/mod/requests/{path}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn open(&self, request: &str, session: Option<&str>) -> (StatusCode, Value) {
        self.send("GET", request, session, Value::Null).await
    }

    fn views(&self) -> Vec<(String, Option<String>)> {
        let audit = self.state.db.list_audit_log(100).expect("audit");
        audit
            .into_iter()
            .filter(|entry| entry.action == "RECORD_VIEWED")
            .map(|entry| (entry.actor_id, entry.target_id))
            .collect()
    }
}

#[tokio::test]
async fn a_moderator_of_the_user_sees_the_request_and_the_user_sees_that_they_did() {
    let h = harness();
    for (moderator, may_answer) in [(PRIMARY, true), (VIEWER, false)] {
        let session = h.session(moderator);
        let (status, opened) = h.open(REQUEST, Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(opened["request"]["id"], REQUEST);
        assert_eq!(opened["request"]["user_reason"], "<b>homework</b>");
        assert_eq!(opened["user_name"], "Sam");
        assert_eq!(opened["device_name"], "Work laptop");
        assert_eq!(opened["moderator_id"], moderator);
        assert_eq!(opened["may_answer"], may_answer);
        assert_eq!(opened["granted"], Value::Null);
        assert_eq!(opened["device_last_seen"], Value::Null);
    }
    let sam = Some(SAM.to_owned());
    let mut views = h.views();
    views.sort();
    assert_eq!(
        views,
        [(PRIMARY.to_owned(), sam.clone()), (VIEWER.to_owned(), sam)]
    );
}

#[tokio::test]
async fn a_request_of_somebody_elses_user_looks_like_one_that_does_not_exist() {
    let h = harness();
    let session = h.session(STRANGER);
    let theirs = h.open(REQUEST, Some(&session)).await;
    let missing = h.open("req_missing", Some(&session)).await;
    assert_eq!(theirs.0, StatusCode::NOT_FOUND);
    assert_eq!(theirs, missing);
    assert_eq!(h.views(), []);
}

#[tokio::test]
async fn the_id_alone_gives_no_access() {
    let h = harness();
    let session = h.session(PRIMARY);
    h.clock.advance(SESSION_SECS + 1);
    for session in [None, Some("wrong"), Some(session.as_str())] {
        let known = h.open(REQUEST, session).await;
        assert_eq!(known.0, StatusCode::UNAUTHORIZED);
        assert_eq!(known, h.open("req_missing", session).await);
    }
    assert_eq!(h.views(), []);
}

#[tokio::test]
async fn an_approval_for_less_than_was_asked_shows_what_it_allowed() {
    let h = harness();
    let session = h.session(PRIMARY);
    let grant = UnlockGrant {
        grant_id: "grt_1".to_owned(),
        device_id: "dev_laptop".to_owned(),
        issued_by_moderator_id: PRIMARY.to_owned(),
        scope: GrantScope::AllowDomain("example.com".to_owned()),
        reason: "test".to_owned(),
        not_before: T0,
        expires_at: T0 + 600,
        single_use: false,
    };
    let envelope = sign_grant(&grant, &h.key).expect("sign");
    let body = json!({ "approve": true, "grant_envelope": envelope });
    let resolve = format!("{REQUEST}/resolve");
    let (status, _) = h.send("POST", &resolve, Some(&session), body).await;
    assert_eq!(status, StatusCode::OK);

    let (_, opened) = h.open(REQUEST, Some(&session)).await;
    assert_eq!(opened["request"]["status"], "approved");
    assert_eq!(opened["request"]["resolved_by"], PRIMARY);
    assert_eq!(
        opened["granted"],
        json!({
            "scope": { "type": "allow_domain", "value": "example.com" },
            "not_before": T0,
            "expires_at": T0 + 600,
            "one_use": false,
            "use_state": null,
            "use_ends_day": null,
            "fetched_at": null,
            "refused_at": null,
        })
    );
}

#[tokio::test]
async fn the_page_is_the_same_for_every_id() {
    let h = harness();
    let mut pages = Vec::new();
    for id in [REQUEST, "req_missing"] {
        let request = Request::get(format!("/request/{id}"))
            .body(Body::empty())
            .expect("request");
        let response = h.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX).await;
        pages.push(bytes.expect("body"));
    }
    assert_eq!(pages[0], pages[1]);
}

/// The headers of the `ntfy` push for an alert about [`REQUEST`].
async fn pushed_headers(link: Option<&str>) -> HeaderMap {
    let pushed = Arc::new(Mutex::new(HeaderMap::new()));
    let record = Arc::clone(&pushed);
    let router = Router::new().fallback(move |headers: HeaderMap| {
        *record.lock().expect("headers") = headers;
        std::future::ready("")
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, router).await });
    let policy = DestinationPolicy::new(vec![base.parse().expect("destination")]);
    let ntfy = NtfyNotifier::new(&base, "topic", None, Arc::new(policy)).expect("ntfy");
    let alert = AlertMessage::new(
        TelemetrySeverity::Info,
        NoticeKind::AccessRequestSubmitted,
        "dev_laptop",
        SAM,
        T0,
        &AlertDetails::AccessRequest {
            request_id: REQUEST.to_owned(),
            link: link.map(str::to_owned),
        },
    );
    ntfy.send(&alert).await.expect("push");
    let headers = pushed.lock().expect("headers");
    headers.clone()
}

#[tokio::test]
async fn a_tap_on_an_ntfy_push_opens_the_request() {
    let link = "https://vigil.example.org/request/req_sam";
    assert_eq!(pushed_headers(Some(link)).await["click"], link);
    assert!(!pushed_headers(None).await.contains_key("click"));
}
