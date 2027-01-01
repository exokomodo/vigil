//! Secret DNS profiles of devices: who may make, rotate, revoke and list them, what a query through one answers, that
//! they survive a restart, and the two checks that compare the gateway with heartbeats.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    DnsMessage, ModeratorKeypair, OfflineSecret, PolicyBundle, RCODE_NOERROR, RCODE_NXDOMAIN,
    ServerKeypair, StarterProfileKind, TYPE_A, TamperEventKind, TelemetrySeverity, build_query,
    build_starter_policy, sign_policy,
};
use vigil_server::clock::{ManualServerClock, ServerClock};
use vigil_server::db::{Database, NewDevice, NewHeartbeat, PolicyRecord};
use vigil_server::deadman::spawn_deadman_scheduler;
use vigil_server::dns_gateway::{
    DOH_CONTENT_TYPE, DnsGateway, DnsGatewayError, GATEWAY_USED_WHILE_SILENT, GatewayProfile,
    GatewayUpstreamResolver, is_secret_profile_id, new_secret_profile_id,
};
use vigil_server::gateway_profiles;
use vigil_server::notify::{AlertDispatcher, MemoryNotifier};
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const KIM: &str = "usr_kim";
const LAPTOP: &str = "dev_laptop";
const KIMS_PHONE: &str = "dev_kim";
const GRACE: u64 = 3_600;
const ALLOWED: &str = "docs.rs";
/// Denied by Sam's policy, and allowed by the gateway's default profile.
const DENIED: &str = "denied.test";

/// Answers every query with the query itself, without a network.
struct Echo;

#[async_trait]
impl GatewayUpstreamResolver for Echo {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Ok(answer)
    }
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn default_policy() -> PolicyBundle {
    build_starter_policy(
        StarterProfileKind::Standard,
        "pol_default",
        "gateway",
        None,
        T0,
        30,
    )
}

struct Server {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    alerts: Arc<MemoryNotifier>,
    base_url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Server {
    /// A server on the database in `path`, at `now`, with a new gateway that knows no profile yet.
    async fn start(path: &Path, key: [u8; 32], now: u64) -> Self {
        let db = Database::open(path, key).expect("db");
        let clock = Arc::new(ManualServerClock::new(now));
        let alerts = Arc::new(MemoryNotifier::new());
        let dispatcher = AlertDispatcher::new();
        dispatcher.add_notifier(TelemetrySeverity::Info, alerts.clone());
        let gateway = DnsGateway::new(GatewayProfile::new(default_policy()), Arc::new(Echo));
        let state =
            AppState::with_components(db, ServerKeypair::generate(), clock.clone(), dispatcher)
                .with_gateway(Arc::new(gateway));
        let state = Arc::new(state);
        let address = "127.0.0.1:0".parse().expect("address");
        let (address, handle) = spawn_http_server(Arc::clone(&state), address)
            .await
            .expect("server");
        Self {
            state,
            clock,
            alerts,
            base_url: format!("http://{address}"),
            handle,
        }
    }
}

struct Harness {
    server: Server,
    http: Client,
    key: [u8; 32],
    dir: tempfile::TempDir,
    /// Session of Sam's primary ally, who signed Sam's policy.
    ally: String,
    /// Session of a viewer of Sam.
    viewer: String,
    /// Session of Kim's ally, who has nothing to do with Sam.
    stranger: String,
    /// Session of the operator of the server.
    operator: String,
}

impl Harness {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let key = generate_master_key();
        let server = Server::start(&dir.path().join("vigil.db"), key, T0).await;
        let db = &server.state.db;
        for user in [SAM, KIM] {
            db.create_user(user, user, None, T0).expect("user");
        }
        for (device, user) in [(LAPTOP, SAM), (KIMS_PHONE, KIM)] {
            db.create_device(&NewDevice {
                id: device,
                user_id: user,
                name: device,
                platform: "linux",
                device_pk_b64: "pk",
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: GRACE,
                enrolled_at: T0,
            })
            .expect("device");
        }
        let ally_key = ModeratorKeypair::generate();
        let moderator = |id: &str, user: &str, role: &str, key: &ModeratorKeypair| {
            let (public, session) = (key.public_key(), random());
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
            db.assign_moderator(id, user, role, T0).expect("assign");
            db.create_moderator_session(&session, id, T0, T0 + 30 * 86_400)
                .expect("session");
            session
        };
        let ally = moderator("mod_ally", SAM, "primary", &ally_key);
        let viewer = moderator("mod_viewer", SAM, "viewer", &ModeratorKeypair::generate());
        let stranger = moderator("mod_kim", KIM, "primary", &ModeratorKeypair::generate());
        let operator = random();
        db.in_transaction(|tx| {
            tx.insert_operator("opr_robin", "robin", "", T0)?;
            tx.insert_operator_session(&operator, "opr_robin", T0, T0 + 30 * 86_400)
        })
        .expect("operator");

        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol_sam", SAM, None, T0, 30);
        policy.domains.deny.push(DENIED.to_owned());
        let envelope = sign_policy(&policy, &ally_key).expect("sign");
        db.insert_policy(&PolicyRecord {
            id: policy.policy_id.clone(),
            user_id: SAM.to_owned(),
            device_id: None,
            version: policy.policy_version,
            payload_jcs: envelope.payload_jcs,
            payload_sha256: String::new(),
            moderator_key_id: envelope.moderator_key_id,
            signature_b64: envelope.signature_ed25519,
            created_at: T0,
        })
        .expect("policy");

        Self {
            server,
            http: Client::new(),
            key,
            dir,
            ally,
            viewer,
            stranger,
            operator,
        }
    }

    fn state(&self) -> &AppState {
        &self.server.state
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!("{}/api/v1/mod/devices/{path}", self.server.base_url);
        let mut request = self.http.request(method, url);
        if let Some(session) = session {
            request = request.bearer_auth(session);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("send");
        let status = response.status();
        (status, response.json().await.unwrap_or_default())
    }

    async fn create(
        &self,
        session: &str,
        device: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let path = format!("{device}/dns-profiles");
        self.call(Some(session), Method::POST, &path, body).await
    }

    /// Make a profile for Sam's laptop as the ally, and return its secret path.
    async fn create_laptop_profile(&self, body: Option<Value>) -> String {
        let (status, issued) = self.create(&self.ally, LAPTOP, body).await;
        assert_eq!(status, StatusCode::CREATED, "{issued}");
        issued["doh_path"].as_str().expect("path").to_owned()
    }

    /// Resolve `name` on `path`, and return the status and the DNS answer code.
    async fn resolve(&self, path: &str, name: &str) -> (StatusCode, Option<u16>) {
        let query = build_query(7, name, TYPE_A).expect("query");
        let response = self
            .http
            .post(format!("{}{path}", self.server.base_url))
            .header("Content-Type", DOH_CONTENT_TYPE)
            .body(query)
            .send()
            .await
            .expect("send");
        let status = response.status();
        let body = response.bytes().await.expect("body");
        let rcode = (status == StatusCode::OK)
            .then(|| DnsMessage::parse(&body).expect("answer").header.rcode());
        (status, rcode)
    }

    fn last_query(&self) -> Option<u64> {
        let witness = self.state().db.get_gateway_witness(LAPTOP).expect("db");
        witness.and_then(|w| w.last_dns_query_at)
    }

    fn audit_actions(&self) -> Vec<String> {
        let entries = self.state().db.list_audit_log(100).expect("audit");
        entries
            .into_iter()
            .filter(|e| e.actor_id == "mod_ally")
            .map(|e| e.action)
            .collect()
    }

    fn heartbeat(&self, seq: u64) {
        let heartbeat = NewHeartbeat {
            device_id: LAPTOP,
            seq,
            device_unix_ts: self.server.clock.now_unix_ts(),
            received_at: self.server.clock.now_unix_ts(),
            monotonic_uptime_sec: seq,
            active_policy_version: 1,
            protection_tier: "TIER_2_HARDENED",
            health_flags_json: "{}",
            counters_json: "{}",
            deadman_state: "healthy",
            heartbeat_grace_sec: Some(GRACE),
        };
        let recorded = self
            .state()
            .db
            .in_transaction(|tx| tx.record_heartbeat(&heartbeat));
        assert!(recorded.expect("heartbeat"));
    }

    fn silent_alerts(&self) -> usize {
        let alerts = self.server.alerts.snapshot();
        alerts
            .iter()
            .filter(|a| a.kind.as_str() == GATEWAY_USED_WHILE_SILENT && a.device_id == LAPTOP)
            .inspect(|a| assert_eq!(a.severity, TelemetrySeverity::HighTamper))
            .count()
    }
}

#[tokio::test]
async fn a_new_profile_answers_with_the_policy_of_its_device_and_counts_as_its_activity() {
    let h = Harness::new().await;
    let path = h.create_laptop_profile(None).await;
    let secret = path.strip_prefix("/dns-query/").expect("prefix");
    // No message: a failure must not print the secret.
    assert!(is_secret_profile_id(secret));

    assert_eq!(
        h.resolve(&path, ALLOWED).await,
        (StatusCode::OK, Some(RCODE_NOERROR))
    );
    assert_eq!(h.last_query(), Some(T0));
    assert_eq!(
        h.resolve(&path, DENIED).await,
        (StatusCode::OK, Some(RCODE_NXDOMAIN))
    );
    // The default profile does not deny it, and a query there is nobody's activity.
    h.server.clock.advance(10);
    assert_eq!(
        h.resolve("/dns-query", DENIED).await,
        (StatusCode::OK, Some(RCODE_NOERROR))
    );
    assert_eq!(h.last_query(), Some(T0));

    // Nobody can read the secret again, the server included.
    let (status, list) = h
        .call(
            Some(&h.ally),
            Method::GET,
            &format!("{LAPTOP}/dns-profiles"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!list.to_string().contains(secret));
    assert_eq!(list["profiles"].as_array().expect("profiles").len(), 1);
    assert_eq!(list["last_dns_query_at"], json!(T0));
    assert_eq!(list["witness_checked"], json!(false));
    let stored = h.state().db.gateway_profiles_of(LAPTOP).expect("db");
    assert_ne!(stored[0].secret_hash, secret);
    assert!(!stored[0].secret_hash.contains(secret));
    assert!(
        h.audit_actions()
            .contains(&"GATEWAY_PROFILE_CREATED".to_owned())
    );
}

#[tokio::test]
async fn only_an_ally_who_may_act_makes_rotates_or_revokes_a_profile() {
    let h = Harness::new().await;
    let list = format!("{LAPTOP}/dns-profiles");
    let rotate = format!("{LAPTOP}/dns-profiles/rotate");
    let changes = [
        (Method::POST, list.as_str()),
        (Method::POST, rotate.as_str()),
        (Method::DELETE, list.as_str()),
    ];
    for (method, path) in changes
        .iter()
        .cloned()
        .chain([(Method::GET, list.as_str())])
    {
        let (status, _) = h.call(None, method.clone(), path, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} without a session"
        );
        let (status, _) = h.call(Some(&h.operator), method.clone(), path, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} as the operator"
        );
        let (status, _) = h.call(Some(&h.stranger), method.clone(), path, None).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {path} as another user's ally"
        );
    }
    for (method, path) in changes {
        let (status, _) = h.call(Some(&h.viewer), method.clone(), path, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} as a viewer");
    }
    let (status, _) = h.call(Some(&h.viewer), Method::GET, &list, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a viewer may see that a profile exists"
    );
    assert_eq!(
        h.state().db.gateway_profiles_of(LAPTOP).expect("db"),
        Vec::new()
    );
    assert_eq!(
        h.state().gateway.devices_with_profiles(),
        Vec::<String>::new()
    );

    // Kim's ally makes one for Kim, and cannot see Sam's.
    let (status, _) = h.create(&h.stranger, KIMS_PHONE, None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = h.create(&h.stranger, LAPTOP, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A grace outside the bounds, and an unknown field, are refused.
    for body in [json!({ "witness_grace_sec": 10 }), json!({ "grace": 600 })] {
        let (status, _) = h.create(&h.ally, LAPTOP, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // The body is read only after the caller is known to be allowed: a viewer with a broken
    // body is refused as a viewer. It has to be small, declared as JSON, and an object.
    let url = format!("{}/api/v1/mod/devices/{list}", h.server.base_url);
    let raw = |session: &str, content_type: &str, body: Vec<u8>| {
        h.http
            .post(&url)
            .bearer_auth(session)
            .header("Content-Type", content_type)
            .body(body)
            .send()
    };
    let status = raw(&h.viewer, "application/json", b"{".to_vec())
        .await
        .expect("send")
        .status();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let grace = br#"{"witness_grace_sec":600}"#.to_vec();
    let status = raw(&h.ally, "text/plain", grace)
        .await
        .expect("send")
        .status();
    assert_eq!(status, StatusCode::BAD_REQUEST, "not declared as JSON");
    let status = raw(&h.ally, "application/json", b"[600]".to_vec())
        .await
        .expect("send")
        .status();
    assert_eq!(status, StatusCode::BAD_REQUEST, "not an object");
    let mut long = br#"{"witness_grace_sec":600}"#.to_vec();
    long.resize(4096, b' ');
    let status = raw(&h.ally, "application/json", long)
        .await
        .expect("send")
        .status();
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // Nothing to rotate or revoke yet, and only one profile at a time.
    let (status, _) = h.call(Some(&h.ally), Method::POST, &rotate, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = h.call(Some(&h.ally), Method::DELETE, &list, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.create_laptop_profile(None).await;
    let (status, _) = h.create(&h.ally, LAPTOP, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_rotated_or_revoked_profile_stops_answering_at_once() {
    let h = Harness::new().await;
    let first = h.create_laptop_profile(None).await;
    let rotate = format!("{LAPTOP}/dns-profiles/rotate");
    let (status, issued) = h.call(Some(&h.ally), Method::POST, &rotate, None).await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let second = issued["doh_path"].as_str().expect("path").to_owned();
    assert_ne!(first, second);
    assert_eq!(h.resolve(&first, ALLOWED).await.0, StatusCode::NOT_FOUND);
    assert_eq!(h.resolve(&second, ALLOWED).await.0, StatusCode::OK);

    let list = format!("{LAPTOP}/dns-profiles");
    let (status, revoked) = h.call(Some(&h.ally), Method::DELETE, &list, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["revoked_at"], json!(T0));
    assert_eq!(h.resolve(&second, ALLOWED).await.0, StatusCode::NOT_FOUND);

    let (_, listed) = h.call(Some(&h.ally), Method::GET, &list, None).await;
    let profiles = listed["profiles"].as_array().expect("profiles");
    assert_eq!(profiles.len(), 2);
    assert!(profiles.iter().all(|p| p["revoked_at"] == json!(T0)));
    let actions = h.audit_actions();
    for action in ["GATEWAY_PROFILE_ROTATED", "GATEWAY_PROFILE_REVOKED"] {
        assert!(
            actions.contains(&action.to_owned()),
            "{action}: {actions:?}"
        );
    }
}

#[tokio::test]
async fn a_released_device_gets_no_profile_and_its_old_one_stops_answering() {
    let h = Harness::new().await;
    let path = h.create_laptop_profile(None).await;
    let released: Result<bool, _> = h
        .state()
        .db
        .in_transaction(|tx| tx.set_device_deadman_state(LAPTOP, "unenrolled", Some(T0)));
    assert!(released.expect("release"));
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        h.state().gateway.devices_with_profiles(),
        Vec::<String>::new()
    );
    let rotate = format!("{LAPTOP}/dns-profiles/rotate");
    let (status, _) = h.call(Some(&h.ally), Method::POST, &rotate, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn profiles_answer_again_after_a_restart_once_they_are_loaded() {
    let h = Harness::new().await;
    let path = h.create_laptop_profile(None).await;
    let db_path = h.dir.path().join("vigil.db");
    let restarted = Server::start(&db_path, h.key, T0 + 60).await;
    let query = |base: String| {
        let (http, url) = (h.http.clone(), format!("{base}{path}"));
        async move {
            let query = build_query(7, ALLOWED, TYPE_A).expect("query");
            let response = http
                .post(url)
                .header("Content-Type", DOH_CONTENT_TYPE)
                .body(query)
                .send()
                .await
                .expect("send");
            response.status()
        }
    };
    assert_eq!(
        query(restarted.base_url.clone()).await,
        StatusCode::NOT_FOUND
    );
    // What the binary does before it serves.
    gateway_profiles::sync_all(&restarted.state).expect("sync");
    assert_eq!(query(restarted.base_url.clone()).await, StatusCode::OK);
    let witness = restarted.state.db.get_gateway_witness(LAPTOP).expect("db");
    assert_eq!(witness.and_then(|w| w.last_dns_query_at), Some(T0 + 60));
}

#[tokio::test]
async fn an_id_that_is_not_secret_never_stands_for_a_device() {
    let h = Harness::new().await;
    h.create_laptop_profile(None).await;
    let patterned = format!("dgw_{}", "A".repeat(43));
    for guess in [
        LAPTOP.to_owned(),
        patterned.clone(),
        random(),
        "dgw_".to_owned(),
    ] {
        assert!(!is_secret_profile_id(&guess), "{guess}");
        let (status, _) = h.resolve(&format!("/dns-query/{guess}"), ALLOWED).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{guess}");
    }
    assert_eq!(h.last_query(), None);

    let gateway = DnsGateway::new(GatewayProfile::new(default_policy()), Arc::new(Echo));
    for weak in [LAPTOP.to_owned(), patterned, random()] {
        let bound = GatewayProfile::new(default_policy()).with_device_id(LAPTOP);
        assert!(matches!(
            gateway.register_profile(weak, bound),
            Err(DnsGatewayError::WeakProfileId)
        ));
    }
    let bound = GatewayProfile::new(default_policy()).with_device_id(LAPTOP);
    gateway
        .register_profile(new_secret_profile_id(), bound)
        .expect("a secret ID");
    assert_ne!(new_secret_profile_id(), new_secret_profile_id());
}

#[tokio::test]
async fn the_sweep_alerts_once_when_a_silent_device_still_uses_its_profile() {
    let h = Harness::new().await;
    let path = h.create_laptop_profile(None).await;
    // A query before a heartbeat is overdue says nothing.
    h.server.clock.advance(100);
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::OK);
    h.server.clock.advance(GRACE);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    assert_eq!(h.silent_alerts(), 0);

    // A query after it is.
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::OK);
    h.server.clock.advance(60);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    h.state().dispatcher.idle().await;
    assert_eq!(h.silent_alerts(), 1);
    let entries: Vec<_> = (h.state().db.list_audit_log(100).expect("audit").into_iter())
        .filter(|e| e.actor_id == "gateway-witness")
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, GATEWAY_USED_WHILE_SILENT);
    assert_eq!(entries[0].target_id.as_deref(), Some(LAPTOP));

    // Once for each silence.
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::OK);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    h.state().dispatcher.idle().await;
    assert_eq!(h.silent_alerts(), 1);

    // A heartbeat ends the silence, and the next one is reported again.
    h.heartbeat(1);
    h.server.clock.advance(GRACE + 1);
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::OK);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    h.state().dispatcher.idle().await;
    assert_eq!(h.silent_alerts(), 2);
}

#[tokio::test]
async fn the_scheduler_of_the_server_runs_the_check() {
    let h = Harness::new().await;
    let path = h.create_laptop_profile(None).await;
    h.server.clock.advance(GRACE + 60);
    assert_eq!(h.resolve(&path, ALLOWED).await.0, StatusCode::OK);
    let scheduler =
        spawn_deadman_scheduler(Arc::clone(&h.server.state), Duration::from_secs(3_600));
    let reported = async {
        while h.silent_alerts() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), reported)
        .await
        .expect("reported by the scheduler");
    scheduler.abort();
}

#[tokio::test]
async fn a_device_that_sends_heartbeats_but_no_queries_is_reported_when_checked() {
    let h = Harness::new().await;
    h.create_laptop_profile(Some(json!({ "witness_grace_sec": 600 })))
        .await;
    let (_, listed) = h
        .call(
            Some(&h.ally),
            Method::GET,
            &format!("{LAPTOP}/dns-profiles"),
            None,
        )
        .await;
    assert_eq!(listed["witness_checked"], json!(true));
    assert_eq!(listed["witness_grace_sec"], json!(600));

    h.server.clock.advance(500);
    h.heartbeat(1);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    let events = h
        .state()
        .db
        .list_tamper_events_for_user(SAM, 50)
        .expect("events");
    let missing = TamperEventKind::GatewayWitnessMissing.as_str();
    assert!(!events.iter().any(|e| e.kind == missing));

    h.server.clock.advance(500);
    h.heartbeat(2);
    gateway_profiles::sweep(h.state()).await.expect("sweep");
    let events = h
        .state()
        .db
        .list_tamper_events_for_user(SAM, 50)
        .expect("events");
    let found: Vec<_> = events.iter().filter(|e| e.kind == missing).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].device_id, LAPTOP);
    assert_eq!(found[0].severity, TelemetrySeverity::HighTamper.as_str());
}
