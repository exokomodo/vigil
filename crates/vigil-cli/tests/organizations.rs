//! Two organizations on a running server, from the operator who adds the second one with `vigilctl` to what their
//! moderators can reach.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::ModeratorKeypair;
use vigil_server::db::Database;
use vigil_server::operators::create_operator;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

struct Harness {
    dir: tempfile::TempDir,
    url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Moderator {
    id: String,
    email: String,
    password_file: PathBuf,
    session: String,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Database::open(&dir.path().join("vigil.db"), generate_master_key()).expect("db");
    create_operator(&db, "robin", &dir.path().join("operator"), 0).expect("operator");
    let state = Arc::new(AppState::new(db));
    let (address, server) = spawn_http_server(state, "127.0.0.1:0".parse().expect("address"))
        .await
        .expect("server");
    Harness {
        dir,
        url: format!("http://{address}"),
        http: Client::new(),
        server,
    }
}

impl Harness {
    async fn vigilctl(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vigilctl"));
        command
            .arg("organization")
            .args(args)
            .stdin(Stdio::null())
            .env("NO_PROXY", "127.0.0.1");
        tokio::task::spawn_blocking(move || command.output().expect("run vigilctl"))
            .await
            .expect("vigilctl")
    }

    async fn create(&self, name: &str, link_file: &str) -> Output {
        let password = self.dir.path().join("operator");
        self.vigilctl(&[
            "create",
            "--server",
            &self.url,
            "--operator",
            "robin",
            "--password-file",
            password.to_str().expect("path"),
            "--name",
            name,
            "--invitation-file",
            self.dir.path().join(link_file).to_str().expect("path"),
        ])
        .await
    }

    async fn as_moderator(&self, command: &str, who: &Moderator, more: &[&str]) -> Output {
        let password = who.password_file.to_str().expect("path");
        let args = [
            command,
            "--server",
            &self.url,
            "--email",
            &who.email,
            "--password-file",
            password,
        ];
        self.vigilctl(&[&args, more].concat()).await
    }

    async fn api(
        &self,
        method: Method,
        path: &str,
        session: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut request = self
            .http
            .request(method.clone(), format!("{}/api/v1/{path}", self.url))
            .bearer_auth(session);
        if method != Method::GET {
            request = request.json(body);
        }
        let response = request.send().await.expect("response");
        (response.status(), response.json().await.expect("json"))
    }

    /// The secret of an invitation for the first moderator of the server itself.
    async fn invite(&self) -> String {
        let password = fs::read_to_string(self.dir.path().join("operator")).expect("password");
        let body = json!({ "name": "robin", "password": password.trim() });
        let (status, login) = self.api(Method::POST, "operator/login", "", &body).await;
        assert_eq!(status, StatusCode::OK);
        let session = login["token"].as_str().expect("token");
        let (status, made) = self
            .api(Method::POST, "operator/invitations", session, &json!({}))
            .await;
        assert_eq!(status, StatusCode::CREATED);
        made["secret"].as_str().expect("secret").to_owned()
    }

    async fn accept(&self, name: &str, secret: &str) -> Moderator {
        let email = format!("{name}@vigil.example");
        let password = Uuid::new_v4().to_string();
        let response = self
            .http
            .post(format!("{}/api/v1/invitations/accept", self.url))
            .json(&json!({
                "secret": secret,
                "email": email,
                "display_name": name,
                "password": password,
                "signing_pk_b64": ModeratorKeypair::generate().public_key().to_base64url(),
            }))
            .send()
            .await
            .expect("accept");
        assert_eq!(response.status(), StatusCode::CREATED);
        let answer: Value = response.json().await.expect("json");
        let body = json!({ "email": email, "password": password });
        let (status, login) = self.api(Method::POST, "mod/login", "", &body).await;
        assert_eq!(status, StatusCode::OK);
        let password_file = self.dir.path().join(name);
        fs::write(&password_file, format!("{password}\n")).expect("password");
        Moderator {
            id: answer["moderator_id"].as_str().expect("id").to_owned(),
            email,
            password_file,
            session: login["token"].as_str().expect("token").to_owned(),
        }
    }
}

fn stdout(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout.clone()).expect("text")
}

fn stderr_of_failure(output: &Output) -> String {
    assert!(!output.status.success(), "{output:?}");
    String::from_utf8(output.stderr.clone()).expect("text")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_organization_is_added_with_vigilctl_and_reaches_nothing_of_the_first() {
    let h = harness().await;
    // A refusal leaves no file.
    assert!(stderr_of_failure(&h.create(" ", "link").await).contains("1 to 100 characters"));
    assert!(!h.dir.path().join("link").exists());

    let ours = h.accept("ours", &h.invite().await).await;
    // With one organization there is none to speak of.
    let shown = stdout(&h.as_moderator("show", &ours, &[]).await);
    assert_eq!(shown, "(no name yet)\torg_default\n");

    let created = h.create("Riverside", "link").await;
    let organization = stdout(&created).trim().to_owned();
    let link_file = h.dir.path().join("link");
    let link = fs::read_to_string(&link_file).expect("link");
    let start = format!("{}/invitation#invitation=", h.url);
    let secret = link.trim().strip_prefix(&start).expect("a link");
    assert!(!String::from_utf8_lossy(&created.stderr).contains(secret));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&link_file)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A file that is there already is not replaced.
    assert!(stderr_of_failure(&h.create("Again", "link").await).contains("cannot be created"));
    assert_eq!(fs::read_to_string(&link_file).expect("link"), link);

    let theirs = h.accept("theirs", secret).await;
    let shown = stdout(&h.as_moderator("show", &theirs, &[]).await);
    assert_eq!(shown, format!("Riverside\t{organization}\n"));
    let renamed = h
        .as_moderator("rename", &theirs, &["--name", "Hillside"])
        .await;
    assert_eq!(stdout(&renamed), format!("Hillside\t{organization}\n"));
    let shown = stdout(&h.as_moderator("show", &ours, &[]).await);
    assert_eq!(shown, "(no name yet)\torg_default\n");

    // Neither side reads or changes anything of the other's user.
    let mut users = Vec::new();
    for side in [&ours, &theirs] {
        let body = json!({ "display_name": format!("friend of {}", side.id) });
        let (status, user) = h.api(Method::POST, "mod/users", &side.session, &body).await;
        assert_eq!(status, StatusCode::CREATED, "{user}");
        users.push(user["id"].as_str().expect("id").to_owned());
    }
    let sides = [(&ours, &theirs, &users[1]), (&theirs, &ours, &users[0])];
    for (side, other, foreign_user) in sides {
        for list in ["mod/users", "mod/dashboard", "mod/audit"] {
            let (status, answer) = h.api(Method::GET, list, &side.session, &Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            let answer = answer.to_string();
            assert!(!answer.contains(&other.id), "{list}: {answer}");
            assert!(!answer.contains(foreign_user), "{list}: {answer}");
        }
        for (method, path, body) in [
            (
                Method::GET,
                format!("mod/users/{foreign_user}/digest"),
                Value::Null,
            ),
            (
                Method::POST,
                format!("mod/users/{foreign_user}/check-ins"),
                json!({ "mood": "note", "note": "hello" }),
            ),
            (
                Method::POST,
                "mod/enrollment-tokens".to_owned(),
                json!({ "user_id": foreign_user }),
            ),
            (
                Method::POST,
                "mod/assignments".to_owned(),
                json!({ "moderator_id": side.id, "user_id": foreign_user, "role": "primary" }),
            ),
        ] {
            let (status, answer) = h.api(method, &path, &side.session, &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
        }
        // Nor can they hand their own user to a moderator of the other.
        let own_user = users.iter().find(|user| *user != foreign_user);
        let body = json!({ "moderator_id": other.id, "user_id": own_user, "role": "backup" });
        let (status, _) = h
            .api(Method::POST, "mod/assignments", &side.session, &body)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vigilctl_does_not_send_a_password_where_others_can_read_it() {
    let h = harness().await;
    let password = h.dir.path().join("operator");
    for server in [
        "http://vigil.example.org",
        "http://127.0.0.1.example.org",
        "https://vigil.example.org/console",
        "vigil.example.org",
    ] {
        let refused = h
            .vigilctl(&[
                "show",
                "--server",
                server,
                "--email",
                "a@vigil.example",
                "--password-file",
                password.to_str().expect("path"),
            ])
            .await;
        assert!(stderr_of_failure(&refused).contains("--server"), "{server}");
    }
    let wrong = Moderator {
        id: String::new(),
        email: "nobody@vigil.example".to_owned(),
        password_file: password,
        session: String::new(),
    };
    let refused = stderr_of_failure(&h.as_moderator("show", &wrong, &[]).await);
    assert!(refused.contains("invalid email or password"), "{refused}");
}
