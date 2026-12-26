//! Alerts by email from the operator's mail account: only a code that reached the address starts them.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use vigil_core::{ServerKeypair, TamperEventKind, TelemetrySeverity};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::email_alerts::{
    CODE_TTL_SECS, CODES_PER_ADDRESS, CODES_PER_MODERATOR, MAX_WRONG_CODES, MailAccount,
};
use vigil_server::notify::{AlertDetails, AlertDispatcher, AlertMessage};
use vigil_server::{AppState, build_app, generate_master_key};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALLY: &str = "mod_ally";
const OTHER: &str = "mod_other";
const ADDRESS: &str = "ally@example.test";

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

type Inbox = Arc<Mutex<Vec<String>>>;

/// A mail server on loopback without encryption. It keeps every message with the lines of its envelope.
async fn mail_server() -> (u16, Inbox) {
    let inbox = Inbox::default();
    let kept = Arc::clone(&inbox);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.split();
            let mut lines = BufReader::new(reader).lines();
            writer.write_all(b"220 ready\r\n").await.expect("greet");
            let (mut message, mut in_message) = (String::new(), false);
            while let Ok(Some(line)) = lines.next_line().await {
                message.push_str(&line);
                message.push('\n');
                if in_message && line != "." {
                    continue;
                }
                if in_message {
                    kept.lock()
                        .expect("inbox")
                        .push(std::mem::take(&mut message));
                }
                in_message = line == "DATA";
                let refused = line.starts_with("RCPT") && line.contains("nobody@");
                let reply = match (in_message, refused) {
                    (true, _) => "354 go on\r\n",
                    (_, true) => "550 no such mailbox\r\n",
                    _ => "250 ok\r\n",
                };
                writer.write_all(reply.as_bytes()).await.expect("reply");
            }
        }
    });
    (port, inbox)
}

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    app: Router,
    inbox: Inbox,
}

async fn harness(with_mail: bool) -> Harness {
    let (port, inbox) = mail_server().await;
    let account = json!({
        "host": "127.0.0.1",
        "port": port,
        "from": "vigil@example.test",
        "starttls": false,
    });
    let account = MailAccount::parse(&account.to_string()).expect("account");
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    for id in [ALLY, OTHER] {
        db.create_moderator(id, id, id, &random(), id, id, T0)
            .expect("moderator");
        db.create_moderator_session(&format!("session_{id}"), id, T0, T0 + 30 * 86_400)
            .expect("session");
    }
    db.create_user(SAM, SAM, None, T0).expect("user");
    db.assign_moderator(ALLY, SAM, "primary", T0)
        .expect("assign");
    let clock = Arc::new(ManualServerClock::new(T0));
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        clock.clone(),
        AlertDispatcher::new().with_mail_account(with_mail.then_some(account)),
    ));
    Harness {
        app: build_app(Arc::clone(&state)),
        state,
        clock,
        inbox,
    }
}

impl Harness {
    async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/mod/alerts/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer session_{who}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn ask(&self, who: &str, address: &str) -> (StatusCode, Value) {
        let body = json!({ "address": address, "min_severity": "WARN" });
        self.call(who, "POST", "email", &body).await
    }

    async fn confirm(&self, who: &str, code: &str) -> (StatusCode, Value) {
        let body = json!({ "code": code });
        self.call(who, "POST", "email/confirm", &body).await
    }

    /// The code in the latest message.
    fn code(&self) -> String {
        let inbox = self.inbox.lock().expect("inbox");
        let message = inbox.last().expect("a message");
        let line = message
            .lines()
            .find_map(|line| line.strip_prefix("Your code is "));
        line.expect("a code").to_owned()
    }

    async fn alert(&self) -> Vec<(String, String)> {
        let kind = TamperEventKind::CriticalDeadman;
        let severity = TelemetrySeverity::CriticalDeadman;
        let alert = AlertMessage::new(severity, kind, "dev_sam", SAM, T0, &AlertDetails::None);
        let dispatcher = &self.state.dispatcher;
        let deliveries = dispatcher
            .dispatch_for_user(&self.state.db, SAM, &alert)
            .await;
        deliveries.finished().await
    }

    fn channels(&self, who: &str) -> usize {
        self.state
            .db
            .list_alert_channels(who)
            .expect("channels")
            .len()
    }
}

#[tokio::test]
async fn an_address_gets_alerts_once_its_code_was_entered() {
    let h = harness(true).await;
    let (_, offered) = h.call(ALLY, "GET", "email", &Value::Null).await;
    assert_eq!(offered, json!({ "available": true }));
    let (status, answer) = h.ask(ALLY, ADDRESS).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        answer,
        json!({ "sent": true, "expires_at": T0 + CODE_TTL_SECS })
    );
    assert_eq!(h.alert().await, []);
    assert_eq!(
        h.inbox.lock().expect("inbox").len(),
        1,
        "no alert before the code"
    );

    // The code is written in two halves.
    let (status, channel) = h.confirm(ALLY, &h.code()).await;
    assert_eq!(status, StatusCode::OK, "{channel}");
    assert_eq!(channel["kind"], "server_email");
    assert_eq!(channel["status"], "ready");
    assert!(!channel.to_string().contains(ADDRESS));
    assert_eq!(h.alert().await, []);
    {
        let inbox = h.inbox.lock().expect("inbox");
        assert_eq!(inbox.len(), 2);
        assert!(inbox[1].contains(&format!("RCPT TO:<{ADDRESS}>")));
        assert!(inbox[1].contains("CRITICAL_DEADMAN"));
    }
    let test = format!("channels/{}/test", channel["id"].as_str().expect("id"));
    let (_, tested) = h.call(ALLY, "POST", &test, &Value::Null).await;
    assert_eq!(tested, json!({ "delivered": true }));

    // The same address again changes the channel and does not add a second one.
    h.ask(ALLY, "Ally@Example.test").await;
    let (_, again) = h.confirm(ALLY, &h.code()).await;
    assert_eq!(again["id"], channel["id"]);
    assert_eq!(h.channels(ALLY), 1);

    let entries = h.state.db.list_audit_log(100).expect("audit log");
    assert!(
        entries
            .iter()
            .any(|e| e.action == "ALERT_EMAIL_CODE_REQUESTED")
    );
    assert!(
        entries
            .iter()
            .all(|e| !e.details_json.to_lowercase().contains(ADDRESS))
    );
}

#[tokio::test]
async fn nobody_starts_alerts_without_the_code_that_was_sent_to_them() {
    let h = harness(true).await;
    h.ask(ALLY, ADDRESS).await;
    let code = h.code();
    let refused = StatusCode::BAD_REQUEST;
    assert_eq!(
        h.confirm(OTHER, &code).await.0,
        refused,
        "another moderator"
    );
    for _ in 0..MAX_WRONG_CODES {
        assert_eq!(h.confirm(ALLY, "no").await.0, refused);
    }
    assert_eq!(h.confirm(ALLY, &code).await.0, refused, "after wrong ones");

    h.ask(ALLY, ADDRESS).await;
    let code = h.code();
    h.clock.set(T0 + CODE_TTL_SECS);
    assert_eq!(h.confirm(ALLY, &code).await.0, refused, "too late");
    assert_eq!(h.channels(ALLY) + h.channels(OTHER), 0);

    // The route for other channels does not take an address that nobody confirmed.
    let channel = json!({ "kind": "server_email", "config": { "to": ADDRESS } });
    assert_eq!(h.call(ALLY, "PUT", "channels", &channel).await.0, refused);
    for (path, body) in [
        (
            "email",
            json!({ "address": ADDRESS, "min_severity": "WARN" }),
        ),
        ("email/confirm", json!({ "code": code })),
    ] {
        let status = h.call("nobody", "POST", path, &body).await.0;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let status = h.call("nobody", "GET", "email", &Value::Null).await.0;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_address_that_is_none_or_gets_no_mail_is_refused() {
    let h = harness(true).await;
    let long = format!("{}@example.test", "a".repeat(250));
    for address in [
        "",
        "ally",
        "Ally <ally@example.test>",
        "ally@example.test, other@example.test",
        "ally@example.test\r\nBcc: other@example.test",
        &long,
    ] {
        let status = h.ask(ALLY, address).await.0;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address:?}");
    }
    let (status, answer) = h.ask(ALLY, "nobody@example.test").await;
    assert_eq!((status, &answer["sent"]), (StatusCode::OK, &json!(false)));
    assert_eq!(h.inbox.lock().expect("inbox").len(), 0);
}

#[tokio::test]
async fn codes_are_limited_for_a_moderator_and_for_an_address() {
    let h = harness(true).await;
    let too_many = StatusCode::TOO_MANY_REQUESTS;
    for n in 0..CODES_PER_MODERATOR.max_requests {
        let address = format!("ally{n}@example.test");
        assert_eq!(h.ask(ALLY, &address).await.0, StatusCode::OK);
    }
    assert_eq!(h.ask(ALLY, "one@example.test").await.0, too_many);

    // Upper case does not make it another address, and asking as somebody else does not help.
    h.clock.set(T0 + CODES_PER_MODERATOR.window_secs);
    for n in 0..CODES_PER_ADDRESS.max_requests {
        let address = if n == 0 {
            "ONE@example.test"
        } else {
            "one@example.test"
        };
        assert_eq!(h.ask(ALLY, address).await.0, StatusCode::OK);
    }
    assert_eq!(h.ask(OTHER, "one@example.test").await.0, too_many);
    assert_eq!(h.ask(OTHER, "two@example.test").await.0, StatusCode::OK);
}

#[tokio::test]
async fn without_a_mail_account_email_is_not_offered_and_a_stored_channel_is_unusable() {
    let h = harness(false).await;
    let (_, offered) = h.call(ALLY, "GET", "email", &Value::Null).await;
    assert_eq!(offered, json!({ "available": false }));
    assert_eq!(h.ask(ALLY, ADDRESS).await.0, StatusCode::CONFLICT);

    let channel = vigil_server::db::AlertChannelRecord {
        id: "chn_mail".to_owned(),
        moderator_id: ALLY.to_owned(),
        kind: "server_email".to_owned(),
        config_json: Some(json!({ "to": ADDRESS }).to_string()),
        min_severity: "WARN".to_owned(),
        enabled: true,
    };
    h.state.db.create_alert_channel(&channel).expect("channel");
    let (_, channels) = h.call(ALLY, "GET", "channels", &Value::Null).await;
    assert_eq!(channels[0]["status"], "unusable");
    assert_eq!(h.alert().await.len(), 1, "the alert is not lost silently");
}
