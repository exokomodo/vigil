//! An operator signs in to see how the server is doing. Their session opens nothing else, and nobody else's
//! credentials open theirs.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::{env, fs};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{DeviceKeypair, OfflineSecret, ServerKeypair, sign_device_request};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{DEFAULT_ORGANIZATION, Database, DbError, ModeratorInvitation, NewDevice};
use vigil_server::notify::AlertDispatcher;
use vigil_server::operators::{CreateOperatorError, create_operator, remove_operator};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const NAME: &str = "Robin";
const ALLY: &str = "mod_ally";
const SAM: &str = "usr_sam";
const DEVICE: &str = "dev_sam";
const OTHER_ALLY: &str = "mod_other";
const INVITATIONS: &str = "/api/v1/operator/invitations";
const LOGIN: &str = "/api/v1/operator/login";
const LOGOUT: &str = "/api/v1/operator/logout";
const MODERATORS: &str = "/api/v1/operator/moderators";
const ORGANIZATIONS: &str = "/api/v1/operator/organizations";
const STATUS: &str = "/api/v1/operator/status";

/// Routes that need no session, or whose own test shows what they need instead.
const WITHOUT_SESSION: [&str; 10] = [
    "/api/v1/block-choices",
    "/api/v1/deleted-records/{id}",
    "/api/v1/health",
    "/api/v1/health/ready",
    "/api/v1/mod/login",
    "/api/v1/profiles",
    "/api/v1/user/login",
    // `moderator_invitations.rs` sends this one every session.
    "/api/v1/invitations/accept",
    "/api/v1/enroll",
    "/api/v1/enroll/complete",
];

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    device: DeviceKeypair,
    password: String,
    /// The password of the moderator, and the sessions of the moderator and the user.
    others: Others,
}

struct Others {
    password: String,
    moderator_session: String,
    user_session: String,
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Create an operator, and return the password that was written for them.
fn new_operator(db: &Database) -> String {
    let directory = tempfile::tempdir().expect("tempdir");
    let file = directory.path().join("password");
    create_operator(db, NAME, &file, T0).expect("operator");
    let password = fs::read_to_string(file).expect("password file");
    password.trim().to_owned()
}

fn seed(db: &Database, device: &DeviceKeypair) -> Others {
    let others = Others {
        password: random(),
        moderator_session: random(),
        user_session: random(),
    };
    db.create_moderator(
        ALLY,
        "ally@example.test",
        "Ally",
        &others.password,
        "pk",
        "kid",
        T0,
    )
    .expect("moderator");
    db.create_moderator_session(&others.moderator_session, ALLY, T0, T0 + 86_400)
        .expect("moderator session");
    db.create_user(SAM, "Sam", None, T0).expect("user");
    db.create_user_session(&others.user_session, SAM, T0, T0 + 86_400)
        .expect("user session");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assignment");
    db.create_device(&NewDevice {
        id: DEVICE,
        user_id: SAM,
        name: "Laptop",
        platform: "linux",
        device_pk_b64: &device.public_key().to_base64url(),
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_2_HARDENED",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
    db.create_organization("org_other", "Riverside")
        .expect("organization");
    db.create_moderator_in(
        "org_other",
        OTHER_ALLY,
        "other@example.test",
        "Other",
        &random(),
        "other pk",
        "other kid",
        T0,
    )
    .expect("other moderator");
    others
}

impl Harness {
    fn new() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        let device = DeviceKeypair::generate();
        let others = seed(&db, &device);
        let password = new_operator(&db);
        let clock = Arc::new(ManualServerClock::new(T0));
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new(),
        ));
        Self {
            app: build_app(Arc::clone(&state)),
            state,
            clock,
            device,
            password,
            others,
        }
    }

    async fn send(
        &self,
        method: &Method,
        path: &str,
        headers: &[(&str, String)],
        body: &Value,
    ) -> (StatusCode, String) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = if *method == Method::GET {
            request.body(Body::empty())
        } else {
            request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
        };
        let response = self
            .app
            .clone()
            .oneshot(request.expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn sign_in(&self, name: &str, password: &str) -> (StatusCode, String) {
        let body = json!({ "name": name, "password": password });
        self.send(&Method::POST, LOGIN, &[], &body).await
    }

    async fn session(&self) -> String {
        let (status, body) = self.sign_in(NAME, &self.password).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(answer["expires_at"], T0 + 12 * 3_600);
        answer["token"].as_str().expect("token").to_owned()
    }

    async fn status_with(&self, token: &str) -> (StatusCode, String) {
        self.send(&Method::GET, STATUS, &[bearer(token)], &Value::Null)
            .await
    }

    fn actions(&self) -> Vec<String> {
        let audit = self.state.db.list_audit_log(100).expect("audit");
        audit.into_iter().rev().map(|entry| entry.action).collect()
    }
}

fn bearer(token: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {token}"))
}

/// Every place in which some route looks for a session.
fn in_every_place(token: &str) -> [(&'static str, String); 3] {
    [
        bearer(token),
        ("X-Moderator-Token", token.to_owned()),
        ("Cookie", format!("vigil_session={token}")),
    ]
}

/// Every API route in the source, with IDs that exist in place of the parameters.
fn api_routes() -> BTreeSet<String> {
    let mut directories = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut routes = BTreeSet::new();
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).expect("src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = fs::read_to_string(&path).expect("source");
                let quoted = source.split('"').filter(|text| {
                    text.starts_with("/api/v1/") && !text.contains([' ', '?', '\\'])
                });
                routes.extend(quoted.map(str::to_owned));
            }
        }
    }
    routes
}

fn with_ids(route: &str) -> String {
    let device = if route.starts_with("/api/v1/mod/devices/") {
        DEVICE
    } else {
        "id_1"
    };
    route
        .replace("{user_id}", SAM)
        .replace("{device_id}", DEVICE)
        .replace("{policy_id}", "pol_1")
        .replace("{hold_id}", "hld_1")
        .replace("{goal_id}", "goal_1")
        .replace("{invitation_id}", "inv_1")
        .replace("{id}", device)
        .replace("{udid}", "UDID-1")
        .replace("{kind}", "screen_time")
        .replace("{part}", "person")
        .replace("{sha256}", &"0".repeat(64))
}

/// Bodies that the routes of users accept, so that the session is what they refuse.
fn body_for(route: &str) -> Value {
    if route == "/api/v1/user/{user_id}/invitations" {
        return json!({ "invited_name": "Kim" });
    }
    match route.rsplit('/').next().expect("last part") {
        "check-ins" => json!({ "mood": "struggled", "note": "hello" }),
        "access-requests" | "requests" => json!({
            "target_domain": "example.org", "duration_sec": 900, "justification": "work"
        }),
        "block-suggestions" => json!({ "kind": "domain", "value": "example.org" }),
        "weekly-reviews" => json!({ "to": "2026-01-04", "note": "hello" }),
        "invitations" => json!({ "invited_name": "Kim", "role": "viewer" }),
        "holds" => json!({ "kind": "case" }),
        "deletion" => json!({ "confirm": "delete", "no_court_case": true }),
        "goals" => json!({ "app_category": "video", "daily_minutes": 60 }),
        "private" => json!({ "code": "hold_1", "action": "show" }),
        _ => json!({}),
    }
}

#[tokio::test]
async fn an_operators_session_gets_the_answer_of_an_invented_one() {
    let h = Harness::new();
    let token = h.session().await;
    let invented_token = random();
    let before = h.actions();
    let routes = api_routes();
    assert!(routes.len() > 80, "{}", routes.len());
    for public in WITHOUT_SESSION {
        assert!(routes.contains(public), "{public}");
    }
    let mut refused = BTreeSet::new();
    for route in &routes {
        if route.starts_with("/api/v1/operator/") {
            continue;
        }
        let path = with_ids(route);
        assert!(!path.contains('{'), "no value for a parameter of {route}");
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            let body = body_for(route);
            let invented = h
                .send(&method, &path, &in_every_place(&invented_token), &body)
                .await;
            let operator = h.send(&method, &path, &in_every_place(&token), &body).await;
            assert_eq!(operator, invented, "{method} {route}");
            if !WITHOUT_SESSION.contains(&route.as_str()) {
                assert!(!operator.0.is_success(), "{method} {route}: {}", operator.0);
            }
            if operator.0 == StatusCode::UNAUTHORIZED {
                refused.insert(route.clone());
            }
        }
    }
    let otherwise: Vec<_> = routes
        .difference(&refused)
        .filter(|route| !WITHOUT_SESSION.contains(&route.as_str()))
        .filter(|route| !route.starts_with("/api/v1/operator/"))
        // `moderator_roles.rs` sends these a complete body, and fails if it leaves one out.
        .filter(|route| !route.starts_with("/api/v1/mod/") && *route != "/api/v1/enroll/start")
        .collect();
    // An enrollment secret and a metrics token open these, and none is set up here. The loop saw them refuse.
    assert_eq!(
        otherwise,
        [
            "/api/v1/mdm/checkin",
            "/api/v1/mdm/connect",
            "/api/v1/metrics"
        ]
    );
    assert_eq!(h.actions(), before);
}

#[tokio::test]
async fn nobody_elses_credentials_open_an_operator_route() {
    let h = Harness::new();
    let routes: Vec<_> = api_routes()
        .into_iter()
        .filter(|route| route.starts_with("/api/v1/operator/"))
        .collect();
    assert_eq!(
        routes,
        [
            INVITATIONS,
            "/api/v1/operator/invitations/{invitation_id}",
            LOGIN,
            LOGOUT,
            MODERATORS,
            "/api/v1/operator/moderators/{moderator_id}/sign-in",
            ORGANIZATIONS,
            // `operator_setup.rs` shows who can use this one.
            "/api/v1/operator/register",
            STATUS
        ]
    );
    let switch = format!("{MODERATORS}/{ALLY}/sign-in");

    // A complete body, so that the credentials are what is refused.
    let named = json!({ "display_name": "New" });
    let off = json!({ "sign_in_on": false });
    let invitation = ModeratorInvitation {
        id: "inv_1".to_owned(),
        organization_id: DEFAULT_ORGANIZATION.to_owned(),
        created_at: T0,
        expires_at: T0 + 86_400,
    };
    let operator = h
        .state
        .db
        .get_operator(NAME)
        .expect("db")
        .expect("operator");
    h.state
        .db
        .in_transaction(|tx| tx.insert_moderator_invitation(&invitation, &random(), &operator.id))
        .expect("invitation");
    let take_back = format!("{INVITATIONS}/inv_1");
    let nothing = json!({});
    for (method, path, sent) in [
        (Method::GET, STATUS, &named),
        (Method::GET, MODERATORS, &named),
        (Method::PUT, switch.as_str(), &off),
        (Method::POST, LOGOUT, &named),
        (Method::POST, ORGANIZATIONS, &named),
        (Method::GET, INVITATIONS, &named),
        (Method::POST, INVITATIONS, &nothing),
        (Method::DELETE, take_back.as_str(), &nothing),
    ] {
        let body = if method == Method::GET {
            String::new()
        } else {
            sent.to_string()
        };
        let signature = sign_device_request(&h.device, method.as_str(), path, T0, body.as_bytes());
        let device = vec![
            ("X-Device-Id", DEVICE.to_owned()),
            ("X-Device-Timestamp", T0.to_string()),
            ("X-Device-Signature", signature),
        ];
        for headers in [
            Vec::new(),
            in_every_place(&h.others.moderator_session).to_vec(),
            in_every_place(&h.others.user_session).to_vec(),
            in_every_place(&h.password).to_vec(),
            device,
        ] {
            let (status, _) = h.send(&method, path, &headers, sent).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }
    // Also the moderator's own session, which the loop used for their own account.
    assert!(
        h.state
            .db
            .moderator_accounts()
            .expect("accounts")
            .iter()
            .all(|account| account.is_on)
    );
    let open = h.state.db.open_moderator_invitations(T0).expect("open");
    assert_eq!(open, [invitation]);
    // An operator's own session counts in the one header only, so another site cannot make a browser send it.
    let token = h.session().await;
    let [_, elsewhere @ ..] = in_every_place(&token);
    let (status, _) = h.send(&Method::GET, STATUS, &elsewhere, &Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A moderator's account is not an operator's either.
    let (status, _) = h.sign_in("ally@example.test", &h.others.password).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_status_is_about_the_server_and_nobody_else() {
    let h = Harness::new();
    let token = h.session().await;
    let (status, body) = h.status_with(&token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer: Value = serde_json::from_str(&body).expect("json");
    let bytes = answer["database_bytes"].as_u64().expect("size");
    assert!(bytes > 0);
    let started_at = answer["started_at"].as_u64().expect("start");
    // A sweep that has not run and a backup that nobody set up are said, and not left out.
    assert_eq!(
        answer,
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "server_unix_ts": T0,
            "started_at": started_at,
            "checks": answer["checks"],
            "last_sweep_at": null,
            "deletions": "unknown",
            "deletion_list": "unknown",
            "database_bytes": bytes,
            "alerts": { "delivered": 0, "failed": 0, "dropped": 0, "waiting": 0 },
            "last_backup": answer["last_backup"],
            "list_sources": null,
            "list_made_at": null,
            "list_remake_failed": false,
            "apple_push": {
                "configured": false,
                "certificate": "not_configured",
                "certificate_expires_at": null,
                "topic": null,
                "pushes_accepted": 0,
                "pushes_failed": 0,
                "pushes_rejected": 0,
            },
        })
    );
    assert_eq!(answer["last_backup"]["state"], "not_set_up");
    for (check, state) in answer["checks"].as_object().expect("checks") {
        assert!(
            ["ok", "failing", "unknown"].contains(&state.as_str().expect("state")),
            "{check}"
        );
    }
    for private in [
        SAM,
        "Sam",
        ALLY,
        "Ally",
        "example.test",
        DEVICE,
        "Laptop",
        "org_",
        "Riverside",
    ] {
        assert!(!body.contains(private), "{private}");
    }
}

#[tokio::test]
async fn a_session_ends_by_itself_by_signing_out_and_with_the_account() {
    let h = Harness::new();
    let (first, second) = (h.session().await, h.session().await);
    let headers = [bearer(&first)];
    let (status, body) = h.send(&Method::POST, LOGOUT, &headers, &Value::Null).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::OK, r#"{"sessions_ended":2}"#)
    );
    for token in [&first, &second] {
        assert_eq!(h.status_with(token).await.0, StatusCode::UNAUTHORIZED);
    }

    let third = h.session().await;
    h.clock.set(T0 + 12 * 3_600);
    assert_eq!(h.status_with(&third).await.0, StatusCode::OK);
    h.clock.set(T0 + 12 * 3_600 + 1);
    assert_eq!(h.status_with(&third).await.0, StatusCode::UNAUTHORIZED);

    h.clock.set(T0);
    remove_operator(&h.state.db, "robin", T0).expect("removed");
    assert_eq!(h.status_with(&third).await.0, StatusCode::UNAUTHORIZED);
    let (status, _) = h.sign_in(NAME, &h.password).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.actions(),
        [
            "OPERATOR_CREATED",
            "OPERATOR_LOGIN",
            "OPERATOR_LOGIN",
            "OPERATOR_LOGOUT",
            "OPERATOR_LOGIN",
            "OPERATOR_REMOVED",
        ]
    );
    // Whoever is a moderator learns that there is an account, and not when it was used.
    // The account is one of the whole server, so this holds in every organization.
    for moderator in [ALLY, OTHER_ALLY] {
        let shown = h.state.db.list_audit_log_for_moderator(moderator, 100);
        let shown: Vec<_> = shown
            .expect("audit")
            .into_iter()
            .map(|entry| entry.action)
            .collect();
        assert_eq!(
            shown,
            ["OPERATOR_REMOVED", "OPERATOR_CREATED"],
            "{moderator}"
        );
    }
}

#[tokio::test]
async fn wrong_passwords_are_refused_limited_and_recorded() {
    let h = Harness::new();
    let wrong = random();
    let unknown = h.sign_in("nobody", &wrong).await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    // The answer does not say whether the account exists.
    assert_eq!(h.sign_in(NAME, &wrong).await, unknown);
    let mut last = unknown.0;
    for _ in 0..20 {
        last = h.sign_in(NAME, &wrong).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = h.sign_in(NAME, &h.password).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // The entries are written in the background.
    for _ in 0..200 {
        if h.actions().len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let actions: BTreeSet<_> = h.actions().into_iter().collect();
    assert_eq!(
        actions.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "OPERATOR_CREATED",
            "OPERATOR_LOGIN_FAILED",
            "OPERATOR_LOGIN_LIMITED"
        ]
    );
}

#[test]
fn a_name_is_short_plain_and_used_once() {
    let h = Harness::new();
    let directory = tempfile::tempdir().expect("tempdir");
    let file = directory.path().join("password");
    for name in [
        "",
        "two words",
        "a@b",
        "a\n",
        &"a".repeat(65),
        "robin",
        NAME,
    ] {
        let refused = create_operator(&h.state.db, name, &file, T0);
        let is_conflict = matches!(refused, Err(CreateOperatorError::Db(DbError::Conflict(_))));
        assert!(is_conflict, "{name:?}");
        assert!(!file.exists(), "{name:?}");
    }
    let missing = remove_operator(&h.state.db, "nobody", T0);
    assert!(matches!(missing, Err(DbError::NotFound(_))));
    assert_eq!(h.actions(), ["OPERATOR_CREATED"]);
}

#[test]
fn the_command_writes_the_password_to_a_new_private_file_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("vigil.db");
    let file = directory.path().join("password");
    let run = |command: &str, more: &[&Path]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_vigil-server"))
            .args([command, "--name", NAME, "--db"])
            .arg(&path)
            .args(more)
            .env_remove(vigil_server::keys::SERVER_KEYS_ENV)
            .output()
            .expect("run vigil-server")
    };
    let create = |file: &Path| run("create-operator", &[Path::new("--password-file"), file]);
    // It does not make a database where there is none.
    assert!(!create(&file).status.success());
    assert!(!path.exists() && !file.exists());

    let keys = vigil_server::keys::KeySource::File(directory.path().join("vigil.db.keys"));
    let (db, _) = vigil_server::keys::open_database(&path, &keys, T0).expect("database");
    let has_account = || db.get_operator(NAME).expect("operator").is_some();

    // Without a file for the password there is no account.
    fs::write(&file, "something else").expect("file");
    assert!(!create(&file).status.success());
    assert_eq!(fs::read_to_string(&file).expect("file"), "something else");
    assert!(
        !create(&directory.path().join("missing/password"))
            .status
            .success()
    );
    assert!(!run("create-operator", &[]).status.success());
    assert!(!has_account());
    fs::remove_file(&file).expect("removed");

    let created = create(&file);
    assert!(created.status.success(), "{created:?}");
    assert!(has_account());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let password = fs::read_to_string(&file).expect("password");
    let password = password.trim();
    assert!(password.len() >= 32 && !password.contains(char::is_whitespace));
    let said = String::from_utf8_lossy(&created.stderr);
    assert!(said.contains(&*file.to_string_lossy()) && said.contains("Delete"));

    // A name that is taken leaves no file behind.
    let second = directory.path().join("second");
    assert!(!create(&second).status.success());
    assert!(!second.exists());

    let mut elsewhere = vec![created.stdout, created.stderr];
    for entry in fs::read_dir(directory.path()).expect("files") {
        let entry = entry.expect("entry").path();
        if entry != file {
            elsewhere.push(fs::read(entry).expect("file"));
        }
    }
    for bytes in elsewhere {
        assert!(
            !bytes
                .windows(password.len())
                .any(|part| part == password.as_bytes())
        );
    }
    assert!(run("remove-operator", &[]).status.success());
    assert!(!run("remove-operator", &[]).status.success());
}
