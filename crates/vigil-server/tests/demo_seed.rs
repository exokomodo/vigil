//! Seeds a real server over HTTP and reads the result back the way the console does.

#[path = "../examples/demo/client.rs"]
mod client;
#[path = "../examples/demo/seed.rs"]
mod seed;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde_json::{Value, json};
use vigil_core::OfflineAction;
use vigil_server::bootstrap::BootstrapToken;
use vigil_server::db::Database;
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::operators::create_operator;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

use crate::client::{Api, MODERATOR_EMAIL, MODERATOR_PASSWORD, OPERATOR_NAME, unix_now};

struct Server {
    base_url: String,
    bootstrap_token: String,
    operator_password: String,
    http: Client,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Drop for Server {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Server {
    async fn start() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        let dir = tempfile::tempdir().expect("directory");
        let file = dir.path().join("password");
        create_operator(&db, OPERATOR_NAME, &file, unix_now()).expect("operator");
        let operator_password = std::fs::read_to_string(&file).expect("password");
        let (token, bootstrap_token) = BootstrapToken::generate();
        let state = Arc::new(AppState::new(db).with_bootstrap_token(token));
        let (addr, server) =
            spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
                .await
                .expect("spawn server");
        let scheduler = spawn_deadman_scheduler(state, Duration::from_millis(200));
        Self {
            base_url: format!("http://{addr}"),
            bootstrap_token,
            operator_password: operator_password.trim().to_owned(),
            http: Client::new(),
            tasks: [server, scheduler],
        }
    }

    async fn sign_in(&self, path: &str, credentials: Value) -> String {
        let session: Value = self
            .http
            .post(format!("{}{path}", self.base_url))
            .json(&credentials)
            .send()
            .await
            .expect("sign in")
            .json()
            .await
            .expect("session");
        session["token"].as_str().expect("token").to_owned()
    }

    async fn get(&self, path: &str, token: &str) -> Value {
        let url = format!("{}{path}", self.base_url);
        let request = self.http.get(url).bearer_auth(token);
        let response = request.send().await.expect("response");
        let status = response.status();
        assert!(status.is_success(), "request failed with status {status}");
        response.json().await.expect("json")
    }
}

fn strings<'a>(items: &'a Value, field: &str) -> BTreeSet<&'a str> {
    let items = items.as_array().expect("array");
    items
        .iter()
        .map(|item| item[field].as_str().expect("string"))
        .collect()
}

fn device_states(devices: &Value) -> BTreeMap<&str, &str> {
    let devices = devices.as_array().expect("devices");
    devices
        .iter()
        .map(|d| {
            (
                d["name"].as_str().expect("name"),
                d["deadman_state"].as_str().expect("state"),
            )
        })
        .collect()
}

/// The ally and the user are shown the same release keys, and the same reports about browsers, categories
/// and app limits.
/// The user is also shown whose key was proven.
fn check_coverage(dashboard: &Value, summary: &Value) {
    assert_eq!(summary["release_keys"], dashboard["release_keys"]);
    let coverage = &dashboard["browser_coverage"];
    assert_eq!(coverage[0]["not_covered"]["Vivaldi"], "settings_missing");
    assert_eq!(&summary["browser_coverage"], coverage);
    let coverage = &dashboard["category_coverage"];
    assert_eq!(coverage[0]["report"]["not_blocked"][0], "adult");
    assert_eq!(&summary["category_coverage"], coverage);
    let limits = &dashboard["limit_enforcement"];
    assert_eq!(limits[0]["report"]["problem"], "helper_missing");
    assert_eq!(&summary["limit_enforcement"], limits);
    let connections = &dashboard["unnamed_connections"];
    assert_eq!(connections[0]["report"]["udp"], 41);
    assert_eq!(&summary["unnamed_connections"], connections);
    assert_eq!(summary["app_blocks"], dashboard["app_blocks"]);
    assert_eq!(
        strings(&summary["key_checks"]["holders"], "state"),
        BTreeSet::from(["never_checked", "proven"])
    );
    assert_eq!(
        strings(&summary["key_checks"]["requests"], "state"),
        BTreeSet::from(["released", "waiting"])
    );
}

fn release_key_counts(dashboard: &Value) -> BTreeMap<&str, usize> {
    let names: BTreeMap<_, _> = dashboard["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|d| {
            (
                d["id"].as_str().expect("id"),
                d["name"].as_str().expect("name"),
            )
        })
        .collect();
    dashboard["release_keys"]
        .as_array()
        .expect("release keys")
        .iter()
        .map(|r| {
            let id = r["device_id"].as_str().expect("device");
            (names[id], r["holders"].as_array().expect("holders").len())
        })
        .collect()
}

/// The seed has events of many kinds, and of every severity.
fn check_event_kinds(events: &Value) {
    assert_eq!(
        strings(events, "kind"),
        BTreeSet::from([
            "APPS_BLOCKED",
            "APP_LIMIT_NOT_ENFORCED",
            "BROWSER_NOT_COVERED",
            "BYPASS_DOH_ATTEMPT",
            "CATEGORY_NOT_BLOCKED",
            "CLEAN_UNENROLL",
            "CLOCK_TAMPER",
            "CRITICAL_DEADMAN",
            "DAEMON_KILLED_RESTARTED",
            "FIREWALL_RULE_TAMPER",
            "OFFLINE_UNLOCK_USED",
            "UNNAMED_CONNECTIONS",
        ])
    );
    assert_eq!(
        strings(events, "severity"),
        BTreeSet::from(["CRITICAL_DEADMAN", "HIGH_TAMPER", "INFO", "WARN"])
    );
}

#[tokio::test]
async fn seeded_server_shows_every_state_in_the_console() {
    let server = Server::start().await;
    let api = Api::new(&server.base_url).expect("api");
    let seeded = seed::seed(&api, &server.bootstrap_token, &server.operator_password)
        .await
        .expect("seed");
    assert!(seeded.to_string().contains(&server.base_url));

    let index = server.http.get(&server.base_url).send().await;
    let index = index.expect("index").text().await.expect("html");
    assert!(index.contains("Moderator Console"));

    let credentials = json!({ "email": MODERATOR_EMAIL, "password": MODERATOR_PASSWORD });
    let token = server.sign_in("/api/v1/mod/login", credentials).await;

    let dashboard = server.get("/api/v1/mod/dashboard", &token).await;
    let expected = BTreeMap::from([
        ("Work laptop", "healthy"),
        ("Family desktop", "degraded"),
        ("Old MacBook", "tamper_suspected"),
        ("Traded-in phone", "unenrolled"),
        ("Spare laptop", "unknown"),
        ("Travel tablet", "travel"),
        ("Pocket phone", "missing"),
    ]);
    assert_eq!(device_states(&dashboard["devices"]), expected);
    assert_eq!(
        release_key_counts(&dashboard),
        BTreeMap::from([
            ("Work laptop", 2),
            ("Family desktop", 1),
            ("Old MacBook", 0),
            ("Spare laptop", 0),
            ("Travel tablet", 0),
            ("Pocket phone", 0),
        ])
    );
    assert_eq!(
        strings(&dashboard["users"], "id"),
        BTreeSet::from([seeded.user_id.as_str()])
    );
    assert_eq!(
        strings(&dashboard["pending_requests"], "requested_scope"),
        BTreeSet::from(["allow_domain:forum.example.com", "pause_filtering"])
    );
    assert_eq!(
        strings(&dashboard["triage"], "category"),
        BTreeSet::from(["deadman", "tamper", "tier", "unenrolled"])
    );

    let devices = server.get("/api/v1/mod/devices", &token).await;
    assert_eq!(device_states(&devices), expected);

    let events = server.get("/api/v1/mod/events", &token).await;
    check_event_kinds(&events);
    let offline_unlock = events
        .as_array()
        .expect("events")
        .iter()
        .find(|event| event["kind"] == "OFFLINE_UNLOCK_USED")
        .expect("offline unlock");
    let metadata = offline_unlock["metadata_json"].as_str().expect("metadata");
    let metadata: Value = serde_json::from_str(metadata).expect("metadata json");
    let action: OfflineAction = metadata["action"]
        .as_str()
        .expect("action")
        .parse()
        .expect("offline action");
    assert_eq!(metadata["action_code"], action.code());

    let path = format!("/api/v1/mod/users/{}/solo-exits", seeded.user_id);
    let leaving = server.get(&path, &token).await;
    assert_eq!(leaving["devices"].as_array().map(Vec::len), Some(1));
    assert_eq!(leaving["devices"][0]["exits"][0]["state"], "waiting");
    assert_eq!(leaving["devices"][0]["comparison"]["result"], "agrees");

    let login_code = json!({ "login_code": seeded.login_code });
    let session = server.sign_in("/api/v1/user/login", login_code).await;
    let path = format!("/api/v1/user/{}/summary", seeded.user_id);
    let summary = server.get(&path, &session).await;
    assert_eq!(summary["active_policy_version"], 1);
    check_coverage(&dashboard, &summary);
    assert_eq!(
        strings(&summary["recent_requests"], "status"),
        BTreeSet::from(["approved", "denied", "pending"])
    );
    assert_eq!(
        strings(&summary["recent_check_ins"], "author_role"),
        BTreeSet::from(["moderator", "user"])
    );

    let again = seed::seed(&api, &server.bootstrap_token, &server.operator_password)
        .await
        .err()
        .expect("second seed fails");
    assert!(again.to_string().contains("already has a moderator"));

    simulated_device_goes_dark_and_recovers(&server, &api, &token).await;
}

async fn simulated_device_goes_dark_and_recovers(server: &Server, api: &Api, token: &str) {
    for (tamper, state) in [(false, "healthy"), (true, "degraded")] {
        let mut device = seed::simulated_device(api, 1, 2).await.expect("connect");
        seed::beat(&mut device, tamper).await.expect("heartbeat");
        let devices = server.get("/api/v1/mod/devices", token).await;
        assert_eq!(device_states(&devices)["Simulated laptop"], state);
        assert_eq!(devices.as_array().map(Vec::len), Some(8));

        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let devices = server.get("/api/v1/mod/devices", token).await;
                if device_states(&devices)["Simulated laptop"] == "missing" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the silent device goes missing");
    }
}

#[test]
fn only_loopback_servers_are_accepted() {
    for url in [
        "http://127.0.0.1:8080",
        "http://localhost:1",
        "http://[::1]:1",
    ] {
        assert!(Api::new(url).is_ok(), "{url}");
    }
    for url in ["https://vigil.example", "http://192.168.1.2:8080"] {
        assert!(Api::new(url).is_err(), "{url}");
    }
}
