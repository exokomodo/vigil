//! Rules renewed with `vigilctl fetch-lists`, published to a server that already has the old ones.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use reqwest::{Client, StatusCode};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use uuid::Uuid;
use vigil_core::{ModeratorPublicKey, PolicyBundle, ServerKeypair};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const DAY: u64 = 86_400;
const ALLY: &str = "mod_ally";
const SAM: &str = "usr_sam";

/// Run `vigilctl` in `dir` and return what it says on standard error.
async fn vigilctl(dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vigilctl"));
    command.current_dir(dir).args(args);
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .expect("join")
        .expect("run vigilctl");
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(output.status.success(), "{args:?}: {stderr}");
    stderr
}

/// Write a source file for a list of one site, served on loopback.
async fn write_sources(dir: &Path) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).await;
            let answer =
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbets.test\n";
            let _ = stream.write_all(answer).await;
        }
    });
    let sources = format!(
        "schema_version = 1\nlicense = \"CC0-1.0\"\nhelp_sites = [\"help.test\"]\n[[sources]]\n\
         id = \"bets\"\ncategories = [\"gambling\"]\nurl = \"http://{address}/list\"\n\
         homepage = \"https://l.test\"\nlicence = \"MIT\"\nmin_entries = 1\nmust_have = [\"bets.test\"]\n"
    );
    fs::write(dir.join("sources.toml"), sources).expect("write");
}

struct Server {
    base: String,
    session: String,
    http: Client,
}

impl Server {
    async fn start(signing_key: &ModeratorPublicKey, now: u64) -> Self {
        let random = || Uuid::new_v4().simple().to_string();
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        db.create_user(SAM, SAM, None, now).expect("user");
        db.create_moderator(
            ALLY,
            ALLY,
            ALLY,
            &random(),
            &signing_key.to_base64url(),
            signing_key.key_id(),
            now,
        )
        .expect("moderator");
        db.assign_moderator(ALLY, SAM, "primary", now)
            .expect("assign");
        let session = random();
        db.create_moderator_session(&session, ALLY, now, now + DAY)
            .expect("session");
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            Arc::new(ManualServerClock::new(now)),
            AlertDispatcher::new(),
        ));
        let (address, _) = spawn_http_server(state, "127.0.0.1:0".parse().expect("address"))
            .await
            .expect("server");
        Self {
            base: format!("http://{address}/api/v1/mod"),
            session,
            http: Client::new(),
        }
    }

    /// Upload the list and publish the signed rules, as the console does.
    async fn publish(&self, dir: &Path, signed: &str) -> (StatusCode, String) {
        let post = |path: &str, file: &str| {
            self.http
                .post(format!("{}/{path}", self.base))
                .bearer_auth(&self.session)
                .body(fs::read(dir.join(file)).expect("read"))
        };
        let list = post(&format!("users/{SAM}/category-lists"), "lists.blk").send();
        let list = list.await.expect("upload");
        assert!(list.status().is_success(), "{}", list.status());
        let answer = post("policies", signed)
            .header("Content-Type", "application/json")
            .send()
            .await
            .expect("publish");
        (answer.status(), answer.text().await.expect("text"))
    }
}

fn policy(dir: &Path, file: &str) -> PolicyBundle {
    serde_json::from_slice(&fs::read(dir.join(file)).expect("read")).expect("policy")
}

#[tokio::test]
async fn renewed_rules_can_be_published_without_editing_them() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dir = temp.path();
    write_sources(dir).await;
    vigilctl(
        dir,
        &["keygen", "--out", "key.json", "--pub-out", "key.pub"],
    )
    .await;
    let init = "init-policy --user-id usr_sam --block gambling --ttl-days 10 --out rules.toml";
    vigilctl(dir, &Vec::from_iter(init.split(' '))).await;
    let key = fs::read_to_string(dir.join("key.pub")).expect("key");
    let key = ModeratorPublicKey::from_base64url(key.trim()).expect("key");

    let mut server = None;
    let mut published = Vec::new();
    // The first rules, two renewals, and one with a new end. Each is made from the one before.
    let steps: [(&str, &[&str], &str); 4] = [
        ("rules.toml", &[], "warning: the policy ends in 10 days"),
        ("1.json", &[], "warning: the policy ends in 10 days"),
        ("2.json", &[], "its end was not changed"),
        (
            "3.json",
            &["--ttl-days", "90"],
            "the policy now ends in 90 days",
        ),
    ];
    for (i, (from, ttl, expected)) in (1..).zip(steps) {
        let (next, signed) = (format!("{i}.json"), format!("{i}.signed.json"));
        let fetch = format!(
            "fetch-lists --sources sources.toml --policy {from} --policy-out {next} --out lists.blk"
        );
        let said = vigilctl(dir, &[&Vec::from_iter(fetch.split(' ')), ttl].concat()).await;
        assert!(said.contains(expected), "{said}");
        let sign = format!(
            "sign-policy --policy {next} --key key.json --category-list lists.blk --out {signed}"
        );
        vigilctl(dir, &Vec::from_iter(sign.split(' '))).await;

        let made = policy(dir, &next);
        if server.is_none() {
            server = Some(Server::start(&key, made.issued_at).await);
        }
        let (status, text) = server.as_ref().expect("server").publish(dir, &signed).await;
        assert_eq!(status, StatusCode::CREATED, "{next}: {text}");
        published.push(made);
    }
    let [first, second, third, last] = &published[..] else {
        panic!("four policies");
    };
    assert_eq!(first.expires_at, first.issued_at + 10 * DAY);
    assert_eq!(second.expires_at, first.expires_at);
    assert_eq!(third.expires_at, first.expires_at);
    assert!(last.expires_at >= first.issued_at + 90 * DAY);

    // The rule of the server that makes the new ID necessary is still there.
    let mut reused: Value = serde_json::to_value(last).expect("json");
    reused["policy_id"] = first.policy_id.clone().into();
    reused["policy_version"] = (last.policy_version + 1).into();
    fs::write(dir.join("reused.json"), reused.to_string()).expect("write");
    let sign = "sign-policy --policy reused.json --key key.json --out reused.signed.json";
    vigilctl(dir, &Vec::from_iter(sign.split(' '))).await;
    let server = server.expect("server");
    let (status, _) = server.publish(dir, "reused.signed.json").await;
    assert_eq!(status, StatusCode::CONFLICT);
}
