//! Where alert channels may send alerts, and what is recorded when one may not or cannot.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Redirect;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tower::ServiceExt;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;
use vigil_core::{ModeratorKeypair, ServerKeypair, TamperEventKind, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::destination::{DestinationPolicy, HostResolver};
use vigil_server::notify::{AlertDetails, AlertDispatcher, AlertMessage};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const PUBLIC: [u8; 4] = [203, 0, 113, 10];
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Answers from a table that a test can change, and counts the lookups.
#[derive(Default)]
struct TableResolver {
    hosts: Mutex<HashMap<String, IpAddr>>,
    lookups: AtomicUsize,
}

impl TableResolver {
    fn set(&self, host: &str, ip: [u8; 4]) {
        let mut hosts = self.hosts.lock().expect("hosts");
        hosts.insert(host.to_owned(), ip.into());
    }
}

#[async_trait]
impl HostResolver for TableResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let hosts = self.hosts.lock().expect("hosts");
        let ip = hosts.get(host).ok_or(io::ErrorKind::NotFound)?;
        Ok(vec![SocketAddr::new(*ip, port)])
    }
}

struct Harness {
    state: Arc<AppState>,
    app: Router,
    session: String,
    resolver: Arc<TableResolver>,
}

/// A server with one moderator, assigned to Sam, whose operator allowed `allowed`.
fn harness(allowed: &[&str]) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    let keypair = ModeratorKeypair::generate();
    let public_key = keypair.public_key();
    db.create_moderator(
        ALLY,
        ALLY,
        ALLY,
        &random(),
        &public_key.to_base64url(),
        public_key.key_id(),
        T0,
    )
    .expect("moderator");
    let session = random();
    db.create_moderator_session(&session, ALLY, T0, T0 + 86_400)
        .expect("session");
    db.create_user(SAM, SAM, None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");

    let resolver = Arc::new(TableResolver::default());
    let allowed = allowed
        .iter()
        .map(|text| text.parse().expect("destination"))
        .collect();
    let policy = DestinationPolicy::new(allowed).with_resolver(resolver.clone());
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new().with_destinations(policy),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        session,
        resolver,
    }
}

impl Harness {
    async fn save(&self, kind: &str, config: &Value) -> (StatusCode, Value) {
        let body = json!({ "kind": kind, "config": config });
        let request = Request::builder()
            .method("PUT")
            .uri("/api/v1/mod/alerts/channels")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json"))
    }

    async fn save_ok(&self, kind: &str, config: &Value) -> String {
        let (status, saved) = self.save(kind, config).await;
        assert_eq!(status, StatusCode::OK);
        saved["id"].as_str().expect("id").to_owned()
    }

    async fn assert_refused(&self, kind: &str, config: &Value, reason: &str) {
        let (status, body) = self.save(kind, config).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let error = body["error"].as_str().expect("error");
        assert!(error.contains(reason), "the error does not say {reason}");
        let saved = self.state.db.list_alert_channels(ALLY).expect("channels");
        assert_eq!(saved.len(), 0);
    }

    async fn alert(&self) -> Vec<(String, String)> {
        let alert = AlertMessage::new(
            TelemetrySeverity::CriticalDeadman,
            TamperEventKind::CriticalDeadman,
            "dev_sam",
            SAM,
            T0,
            &AlertDetails::None,
        );
        let dispatcher = &self.state.dispatcher;
        dispatcher
            .dispatch_for_user(&self.state.db, SAM, &alert)
            .await
            .finished()
            .await
    }
}

/// A web server on loopback that counts requests and answers each with `answer`.
async fn sink<R>(answer: R) -> (SocketAddr, Arc<AtomicUsize>)
where
    R: axum::response::IntoResponse + Clone + Send + Sync + 'static,
{
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    let router = Router::new().fallback(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        std::future::ready(answer.clone())
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, router).await });
    (addr, count)
}

/// A mail server on loopback without STARTTLS. It records the commands it gets, and answers `RCPT`
/// with `rcpt_reply`.
async fn mail_sink(rcpt_reply: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let commands = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&commands);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.split();
            let mut lines = BufReader::new(reader).lines();
            let mut reply = "220 ready";
            let mut in_message = false;
            loop {
                if !reply.is_empty() {
                    let sent = writer.write_all(format!("{reply}\r\n").as_bytes()).await;
                    sent.expect("reply");
                }
                let Ok(Some(line)) = lines.next_line().await else {
                    break;
                };
                if in_message {
                    in_message = line != ".";
                    reply = if in_message { "" } else { "250 ok" };
                    continue;
                }
                let command = line.get(..4).unwrap_or(&line).to_owned();
                reply = match command.as_str() {
                    "RCPT" => rcpt_reply,
                    "DATA" => {
                        in_message = true;
                        "354 go on"
                    }
                    _ => "250 ok",
                };
                record.lock().expect("commands").push(command);
            }
        }
    });
    (port, commands)
}

fn webhook(url: &str) -> Value {
    json!({ "url": url, "secret": random() })
}

fn ntfy(base_url: &str) -> Value {
    json!({ "base_url": base_url, "topic": random() })
}

fn smtp(host: &str, port: u16, starttls: bool) -> Value {
    json!({
        "host": host,
        "port": port,
        "from": "vigil@example.test",
        "to": "ally@example.test",
        "starttls": starttls,
    })
}

/// Every kind of channel, sending to `host` over an encrypted connection.
fn every_kind(host: &str) -> [(&'static str, Value); 5] {
    let base = format!("https://{host}");
    [
        ("webhook", webhook(&base)),
        ("ntfy", ntfy(&base)),
        (
            "matrix",
            json!({ "homeserver_url": base, "room_id": "!room", "access_token": random() }),
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+15550001111", "recipients": ["+15550002222"] }),
        ),
        ("smtp", smtp(host, 587, true)),
    ]
}

#[tokio::test]
async fn every_kind_of_channel_may_use_a_public_host_and_no_private_one() {
    let h = harness(&[]);
    h.resolver.set("private.example.test", [10, 0, 0, 1]);
    h.resolver.set("public.example.test", PUBLIC);
    for host in ["127.0.0.1", "169.254.169.254", "private.example.test"] {
        for (kind, config) in every_kind(host) {
            h.assert_refused(kind, &config, "public addresses").await;
        }
    }
    for (kind, config) in every_kind("public.example.test") {
        h.save_ok(kind, &config).await;
    }
}

#[tokio::test]
async fn unknown_host_is_refused_with_the_same_answer_as_a_private_one() {
    let h = harness(&[]);
    h.resolver.set("private.example.test", [10, 0, 0, 1]);
    let private = h.save("ntfy", &ntfy("https://private.example.test")).await;
    let unknown = h.save("ntfy", &ntfy("https://unknown.example.test")).await;
    assert_eq!(private.0, StatusCode::BAD_REQUEST);
    assert_eq!(private, unknown);
}

#[tokio::test]
async fn channel_must_be_encrypted() {
    let h = harness(&[]);
    h.resolver.set("public.example.test", PUBLIC);
    let refused = [
        ("webhook", webhook("http://public.example.test/hook")),
        ("ntfy", ntfy("http://public.example.test")),
        ("smtp", smtp("public.example.test", 25, false)),
    ];
    for (kind, config) in &refused {
        h.assert_refused(kind, config, "must use https").await;
    }
    for config in [
        smtp("public.example.test", 587, true),
        // Port 465 is TLS from the first byte, whatever the STARTTLS setting says.
        smtp("public.example.test", 465, false),
    ] {
        h.save_ok("smtp", &config).await;
    }

    let h = harness(&[
        "http://public.example.test",
        "smtp://public.example.test:25",
    ]);
    h.resolver.set("public.example.test", PUBLIC);
    for (kind, config) in &refused {
        h.save_ok(kind, config).await;
    }
}

#[tokio::test]
async fn text_that_is_not_a_web_address_is_refused() {
    let h = harness(&[]);
    for url in ["", "example.test", "file:///etc/hostname"] {
        h.assert_refused("webhook", &webhook(url), "not a valid address")
            .await;
    }
}

#[tokio::test]
async fn destination_is_checked_again_for_each_alert_and_other_channels_still_get_it() {
    let (addr, delivered) = sink(StatusCode::OK).await;
    let sink_url = format!("http://{addr}");
    let h = harness(&[&sink_url]);
    h.resolver.set("moved.example.test", PUBLIC);
    let config = ntfy(&format!("https://moved.example.test:{}", addr.port()));
    let refused = h.save_ok("ntfy", &config).await;
    h.save_ok("webhook", &webhook(&sink_url)).await;

    h.resolver.set("moved.example.test", LOOPBACK);
    let errors = h.alert().await;
    assert_eq!(errors.len(), 1);
    assert_eq!(delivered.load(Ordering::SeqCst), 1);

    let mut audit = h.state.db.list_audit_log(10).expect("audit");
    audit.retain(|entry| entry.action == "ALERT_DESTINATION_REFUSED");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].action, "ALERT_DESTINATION_REFUSED");
    assert_eq!(audit[0].target_id.as_deref(), Some(refused.as_str()));
    assert_eq!(audit[0].created_at, T0);
    let details: Value = serde_json::from_str(&audit[0].details_json).expect("details");
    assert_eq!(
        details,
        json!({
            "kind": "ntfy",
            "reason": "the destination host must resolve to public addresses only",
        })
    );
}

#[tokio::test]
async fn alert_goes_to_the_address_that_was_checked() {
    let (addr, delivered) = sink(StatusCode::OK).await;
    // Only the test's resolver knows this name, so a second lookup would fail.
    let base = format!("http://ntfy.example.test:{}", addr.port());
    let h = harness(&[&base]);
    h.resolver.set("ntfy.example.test", LOOPBACK);
    h.save_ok("ntfy", &ntfy(&base)).await;
    let lookups = h.resolver.lookups.load(Ordering::SeqCst);

    assert_eq!(h.alert().await, []);
    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    assert_eq!(h.resolver.lookups.load(Ordering::SeqCst), lookups + 1);
}

#[tokio::test]
async fn redirect_is_a_failed_delivery_and_is_not_followed() {
    let (target, reached) = sink(StatusCode::OK).await;
    let (addr, asked) = sink(Redirect::temporary(&format!("http://{target}/"))).await;
    let base = format!("http://{addr}");
    // The target is allowed too, so only the missing redirect keeps the alert from it.
    let h = harness(&[&base, &format!("http://{target}")]);
    h.save_ok("webhook", &webhook(&base)).await;

    let errors = h.alert().await;
    assert_eq!(errors.len(), 1);
    assert!(errors[0].1.contains("307"));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn email_goes_to_the_checked_address_and_unencrypted_only_if_allowed() {
    let (port, commands) = mail_sink("250 ok").await;
    let host = "mail.example.test";
    let allowed = ["smtp", "smtps"].map(|scheme| format!("{scheme}://{host}:{port}"));
    let h = harness(&[&allowed[0], &allowed[1]]);
    h.resolver.set(host, LOOPBACK);

    // This channel asks for STARTTLS, which the mail server does not offer.
    let id = h.save_ok("smtp", &smtp(host, port, true)).await;
    assert_eq!(h.alert().await.len(), 1);
    let sent = std::mem::take(&mut *commands.lock().expect("commands"));
    assert!(sent.iter().all(|command| command != "MAIL"));

    let mut channel = h.state.db.list_alert_channels(ALLY).expect("channels");
    let mut channel = channel.pop().expect("channel");
    assert_eq!(channel.id, id);
    channel.config_json = Some(smtp(host, port, false).to_string());
    let updated = h.state.db.update_alert_channel(&channel);
    updated.expect("update");
    assert_eq!(h.alert().await, []);
    let sent = commands.lock().expect("commands").clone();
    assert!(sent.iter().any(|command| command == "DATA"));
}

#[tokio::test]
async fn refusal_by_a_mail_server_is_reported_without_its_text() {
    let (port, _) = mail_sink("550 no mailbox for ally@example.test").await;
    let h = harness(&[&format!("smtp://127.0.0.1:{port}")]);
    h.save_ok("smtp", &smtp("127.0.0.1", port, false)).await;
    let errors = h.alert().await;
    assert_eq!(errors.len(), 1);
    assert!(errors[0].1.ends_with("mail server replied 550"));
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for LogBuffer {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

/// The log of the whole test process. A subscriber set for one thread loses events when other tests
/// reach the same log statements first, so this one is installed for the process and kept. Lines from
/// other tests land in it too, which the assertions allow for: they look for this test's own values.
fn process_log() -> LogBuffer {
    static LOG: OnceLock<LogBuffer> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(log.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one subscriber");
        log
    })
    .clone()
}

#[tokio::test]
async fn failures_name_the_channel_and_host_but_no_secret_part_of_the_address() {
    let (failing, _) = sink(StatusCode::INTERNAL_SERVER_ERROR).await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("address")
    };
    let h = harness(&[&format!("http://{failing}"), &format!("http://{closed}")]);
    h.resolver.set("moved.example.test", PUBLIC);
    let secrets: Vec<String> = (0..4).map(|_| random()).collect();
    let [first, second, path, query] = secrets.as_slice() else {
        unreachable!("four secrets")
    };
    let mut ids = Vec::new();
    for authority in [
        format!("http://{first}:{second}@{failing}"),
        format!("http://{first}:{second}@{closed}"),
        format!("https://{first}:{second}@moved.example.test"),
    ] {
        let config = webhook(&format!("{authority}/{path}?key={query}"));
        ids.push(h.save_ok("webhook", &config).await);
    }
    h.resolver.set("moved.example.test", LOOPBACK);

    let log = process_log();
    let errors = h.alert().await;

    assert_eq!(errors.len(), 3);
    let log = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
    // Only what this server logs: its default filter leaves out the libraries it uses.
    let log: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("vigil_server"))
        .collect();
    let log = log.join("\n");
    for expected in ids
        .iter()
        .map(String::as_str)
        .chain(["http://127.0.0.1", "https://moved.example.test"])
    {
        assert!(log.contains(expected), "the log lacks an expected field");
    }
    let mut audit = h.state.db.list_audit_log(10).expect("audit");
    audit.retain(|entry| entry.action == "ALERT_DESTINATION_REFUSED");
    assert_eq!(audit.len(), 1);
    for secret in &secrets {
        assert!(!log.contains(secret), "the log holds a secret");
        assert!(!audit[0].details_json.contains(secret), "audit secret");
        for (_, error) in &errors {
            assert!(!error.contains(secret), "an error holds a secret");
        }
    }
}

impl Harness {
    async fn list(&self) -> String {
        let request = Request::builder()
            .uri("/api/v1/mod/alerts/channels")
            .header(header::AUTHORIZATION, format!("Bearer {}", self.session))
            .body(Body::empty())
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("text")
    }
}

/// A web server on loopback that answers 200 and records the path and query of each request.
async fn recorder() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let router = Router::new().fallback(move |uri: axum::http::Uri| {
        let target = uri.path_and_query().map(ToString::to_string);
        record
            .lock()
            .expect("seen")
            .push(target.unwrap_or_default());
        std::future::ready(StatusCode::OK)
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, router).await });
    (addr, seen)
}

#[tokio::test]
async fn listed_channels_show_where_alerts_go_and_no_credential() {
    let h = harness(&[]);
    h.resolver.set("public.example.test", PUBLIC);
    let secrets: Vec<String> = (0..12).map(|_| random()).collect();
    let [
        user,
        pass,
        path,
        query,
        hook,
        topic,
        ntfy_token,
        room,
        matrix_token,
        signal_token,
        smtp_user,
        smtp_pass,
    ] = secrets.as_slice()
    else {
        unreachable!("twelve secrets")
    };
    let base = "https://public.example.test";
    let channels = [
        (
            "webhook",
            json!({ "url": format!("https://{user}:{pass}@public.example.test/{path}?key={query}"), "secret": hook }),
        ),
        (
            "ntfy",
            json!({ "base_url": base, "topic": topic, "bearer_token": ntfy_token }),
        ),
        (
            "matrix",
            json!({ "homeserver_url": base, "room_id": format!("!{room}"), "access_token": matrix_token }),
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+15550001111", "recipients": ["+15550002222"], "bearer_token": signal_token }),
        ),
        (
            "smtp",
            json!({ "host": "public.example.test", "port": 587, "username": smtp_user, "password": smtp_pass, "from": "vigil@example.test", "to": "ally@example.test" }),
        ),
    ];
    let mut answers = Vec::new();
    for (kind, config) in &channels {
        let (status, saved) = h.save(kind, config).await;
        assert_eq!(status, StatusCode::OK);
        answers.push(saved.to_string());
    }
    let listed = h.list().await;
    for text in answers.iter().chain([&listed]) {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "a credential was returned");
        }
    }

    let listed: Vec<Value> = serde_json::from_str(&listed).expect("json");
    assert_eq!(listed.len(), 5);
    for entry in &listed {
        assert_eq!(entry["status"], "ready");
        assert_eq!(entry["config_json"], Value::Null);
        let expected = if entry["kind"] == "smtp" {
            "smtps://public.example.test"
        } else {
            base
        };
        assert_eq!(entry["destination"], expected);
    }
}

#[tokio::test]
async fn unusable_channel_is_listed_without_a_destination() {
    let h = harness(&[]);
    h.resolver.set("public.example.test", PUBLIC);
    let id = h
        .save_ok("ntfy", &ntfy("https://public.example.test"))
        .await;
    let mut channel = h.state.db.list_alert_channels(ALLY).expect("channels");
    let mut channel = channel.pop().expect("channel");
    assert_eq!(channel.id, id);
    // Settings that name no topic.
    channel.config_json = Some("{}".to_owned());
    h.state.db.update_alert_channel(&channel).expect("update");

    let listed: Value = serde_json::from_str(&h.list().await).expect("json");
    assert_eq!(listed[0]["status"], "unusable");
    assert_eq!(listed[0]["destination"], Value::Null);
}

#[tokio::test]
async fn ntfy_and_matrix_settings_that_would_change_the_address_or_a_header_are_refused() {
    let h = harness(&[]);
    h.resolver.set("public.example.test", PUBLIC);
    let base = "https://public.example.test";
    let topic = "ntfy topic must be";
    let token = "token must be";
    let refused = [
        ("ntfy", json!({ "base_url": base, "topic": "" }), topic),
        (
            "ntfy",
            json!({ "base_url": base, "topic": "a/../b" }),
            topic,
        ),
        ("ntfy", json!({ "base_url": base, "topic": "a?b" }), topic),
        ("ntfy", json!({ "base_url": base, "topic": "a#b" }), topic),
        (
            "ntfy",
            json!({ "base_url": base, "topic": "x".repeat(65) }),
            topic,
        ),
        (
            "ntfy",
            json!({ "base_url": format!("{base}/?up=1"), "topic": "alerts" }),
            "not a valid address",
        ),
        (
            "ntfy",
            json!({ "base_url": format!("{base}/#x"), "topic": "alerts" }),
            "not a valid address",
        ),
        (
            "ntfy",
            json!({ "base_url": base, "topic": "alerts", "bearer_token": "a\r\nX-Injected: 1" }),
            token,
        ),
        (
            "matrix",
            json!({ "homeserver_url": base, "room_id": "#alias:example.test", "access_token": "t" }),
            "room_id must start with '!'",
        ),
        (
            "matrix",
            json!({ "homeserver_url": format!("{base}?x=1"), "room_id": "!room", "access_token": "t" }),
            "not a valid address",
        ),
        (
            "matrix",
            json!({ "homeserver_url": base, "room_id": "!room", "access_token": "t\nX: 1" }),
            token,
        ),
    ];
    for (kind, config, reason) in &refused {
        h.assert_refused(kind, config, reason).await;
    }
}

#[tokio::test]
async fn signal_mail_and_webhook_settings_that_would_change_the_address_or_a_header_are_refused() {
    let h = harness(&[]);
    h.resolver.set("public.example.test", PUBLIC);
    let base = "https://public.example.test";
    let token = "token must be";
    let refused = [
        (
            "signal",
            json!({ "api_url": base, "sender_number": "15550001111", "recipients": ["+15550002222"] }),
            "sender_number must be",
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+1555000111a", "recipients": ["+15550002222"] }),
            "sender_number must be",
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+15550001111", "recipients": ["+1555\n0002222"] }),
            "recipients must be",
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+15550001111", "recipients": [" "] }),
            "recipients must be",
        ),
        (
            "signal",
            json!({ "api_url": format!("{base}#x"), "sender_number": "+15550001111", "recipients": ["+15550002222"] }),
            "not a valid address",
        ),
        (
            "signal",
            json!({ "api_url": base, "sender_number": "+15550001111", "recipients": ["+15550002222"], "bearer_token": "a\rb" }),
            token,
        ),
        (
            "smtp",
            json!({ "host": "public.example.test", "port": 587, "from": "vigil@example.test", "to": "ally@example.test\r\nBcc: other@example.test" }),
            "to address",
        ),
        (
            "smtp",
            json!({ "host": "public.example.test", "port": 587, "from": "not an address", "to": "ally@example.test" }),
            "from address",
        ),
        (
            "smtp",
            json!({ "host": "public.example.test", "port": 0, "from": "vigil@example.test", "to": "ally@example.test" }),
            "not a valid address",
        ),
        (
            "smtp",
            json!({ "host": "public.example.test/x", "port": 587, "from": "vigil@example.test", "to": "ally@example.test" }),
            "not a valid address",
        ),
        (
            "webhook",
            json!({ "url": "https://public.example.test/hook#part", "secret": "s" }),
            "not a valid address",
        ),
    ];
    for (kind, config, reason) in &refused {
        h.assert_refused(kind, config, reason).await;
    }
}

#[tokio::test]
async fn parameters_stay_in_their_own_part_of_the_address() {
    let (addr, seen) = recorder().await;
    let base = format!("http://{addr}");
    let h = harness(&[&base]);
    let channels = [
        (
            "matrix",
            json!({ "homeserver_url": format!("{base}/prefix/"), "room_id": "!a/b?c#d%e:example.test", "access_token": "t" }),
        ),
        (
            "signal",
            json!({ "api_url": format!("{base}/signal"), "sender_number": "+15550001111", "recipients": ["group.abc+/="] }),
        ),
        (
            "ntfy",
            json!({ "base_url": format!("{base}/ntfy/"), "topic": "alerts_1-a" }),
        ),
        (
            "webhook",
            json!({ "url": format!("{base}/hook/a%2Fb?key=v&x=1"), "secret": "s" }),
        ),
    ];
    for (kind, config) in &channels {
        h.save_ok(kind, config).await;
    }
    assert_eq!(h.alert().await, []);

    let mut seen = seen.lock().expect("seen").clone();
    seen.sort();
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[0], "/hook/a%2Fb?key=v&x=1");
    assert_eq!(seen[1], "/ntfy/alerts_1-a");
    let matrix = seen[2]
        .strip_prefix("/prefix/_matrix/client/v3/rooms/!a%2Fb%3Fc%23d%25e:example.test/send/m.room.message/vigil_")
        .expect("matrix path");
    assert!(
        matrix.bytes().all(|b| b.is_ascii_hexdigit()),
        "transaction ID"
    );
    assert_eq!(seen[3], "/signal/v2/send");
}
