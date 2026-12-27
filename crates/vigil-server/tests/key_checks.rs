//! Key check-ups: what proves a key, what is refused, and who sees the result.

mod cosigned;

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use reqwest::Client;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    KEY_CHECK_INTERVAL_SECS, KeyCheckChallenge, ModeratorKeypair, OfflineSecret, ServerKeypair,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{AuditLogRecord, Database, NewDevice};
use vigil_server::key_checks::KEY_CHECK_TTL_SECS;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const ALEX: &str = "usr_alex";
const LAPTOP: &str = "dev_laptop";

/// Responsible for Sam and Alex.
const PRIMARY: &str = "mod_primary";
const BACKUP: &str = "mod_backup";
const VIEWER: &str = "mod_viewer";
/// Assigned to nobody.
const STRANGER: &str = "mod_stranger";
const MODERATORS: [&str; 4] = [PRIMARY, BACKUP, VIEWER, STRANGER];

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    keys: Vec<ModeratorKeypair>,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn session(id: &str) -> String {
    format!("session-{id}")
}

fn add_device(db: &Database, id: &str) {
    db.create_device(&NewDevice {
        id,
        user_id: SAM,
        name: id,
        platform: "linux",
        device_pk_b64: id,
        offline_secret: &OfflineSecret::from_bytes([7; 32]),
        protection_tier: "TIER_1_STANDARD",
        heartbeat_grace_sec: 3_600,
        enrolled_at: T0,
    })
    .expect("device");
}

impl Harness {
    async fn start() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        let keys = MODERATORS.map(|id| {
            let keypair = ModeratorKeypair::generate();
            let key = keypair.public_key();
            let password = Uuid::new_v4().simple().to_string();
            let name = format!("Name of {id}");
            let public = key.to_base64url();
            db.create_moderator(id, id, &name, &password, &public, key.key_id(), T0)
                .expect("moderator");
            let ends = T0 + 2 * KEY_CHECK_INTERVAL_SECS;
            db.create_moderator_session(&session(id), id, T0, ends)
                .expect("session");
            keypair
        });
        for user in [SAM, ALEX] {
            db.create_user(user, user, None, T0).expect("user");
            db.create_user_session(&session(user), user, T0, T0 + 2 * KEY_CHECK_INTERVAL_SECS)
                .expect("user session");
        }
        // Moderators are listed in the order in which they were assigned.
        for (id, user, role, at) in [
            (PRIMARY, SAM, "primary", T0 - 2),
            (PRIMARY, ALEX, "primary", T0 - 2),
            (BACKUP, SAM, "backup", T0 - 1),
            (VIEWER, SAM, "viewer", T0),
        ] {
            db.assign_moderator(id, user, role, at).expect("assign");
        }
        let clock = Arc::new(ManualServerClock::new(T0));
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new(),
        ));
        let address = "127.0.0.1:0".parse().expect("address");
        let (addr, server) = spawn_http_server(state.clone(), address)
            .await
            .expect("server");
        Self {
            state,
            clock,
            keys: keys.into(),
            base_url: format!("http://{addr}"),
            http: Client::new(),
            server,
        }
    }

    fn key(&self, id: &str) -> &ModeratorKeypair {
        let at = MODERATORS.iter().position(|m| *m == id);
        &self.keys[at.expect("moderator")]
    }

    async fn send(
        &self,
        who: &str,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let response = self
            .http
            .request(method, format!("{}/api/v1/{path}", self.base_url))
            .bearer_auth(session(who))
            .json(body)
            .send()
            .await
            .expect("response");
        let status = response.status();
        let text = response.text().await.expect("body");
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    async fn ask(&self, id: &str) -> KeyCheckChallenge {
        let (status, body) = self
            .send(id, Method::POST, "mod/key-checks", &Value::Null)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let challenge = body["challenge"].as_str().expect("challenge");
        KeyCheckChallenge::parse(challenge).expect("readable challenge")
    }

    async fn answer(&self, id: &str, signature: &str) -> StatusCode {
        let body = json!({ "signature": signature });
        self.send(id, Method::POST, "mod/key-checks/answer", &body)
            .await
            .0
    }

    async fn prove(&self, id: &str) {
        let signature = self.ask(id).await.sign(self.key(id)).expect("sign");
        assert_eq!(self.answer(id, &signature).await, StatusCode::OK);
    }

    async fn own_state(&self, id: &str) -> Value {
        let (status, body) = self
            .send(id, Method::GET, "mod/key-checks", &Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["key_id"], self.key(id).key_id());
        body["state"].clone()
    }

    async fn holders(&self, id: &str, user: &str) -> Value {
        let path = format!("mod/users/{user}/key-checks");
        let (status, body) = self.send(id, Method::GET, &path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    async fn seen_by_user(&self, user: &str) -> Value {
        let path = format!("user/{user}/summary");
        let (status, body) = self.send(user, Method::GET, &path, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        body["key_checks"].clone()
    }

    /// Entries about the outcome of check-ups, oldest first.
    fn outcomes(&self) -> Vec<AuditLogRecord> {
        let mut entries = self.state.db.list_audit_log(1_000).expect("audit");
        entries.retain(|e| ["KEY_PROVEN", "KEY_CHECK_FAILED"].contains(&e.action.as_str()));
        entries.reverse();
        entries
    }
}

fn states(holders: &Value) -> Vec<(&str, &str)> {
    let holders = holders["holders"].as_array().expect("holders");
    holders
        .iter()
        .map(|h| {
            (
                h["display_name"].as_str().unwrap_or("nobody here"),
                h["state"].as_str().expect("state"),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_proof_is_shown_to_the_user_and_the_other_holders_until_it_is_overdue() {
    let h = Harness::start().await;
    let [primary, backup] = ["Name of mod_primary", "Name of mod_backup"];
    let unproven = [(primary, "never_checked"), (backup, "never_checked")];
    assert_eq!(states(&h.holders(BACKUP, SAM).await), unproven);
    assert_eq!(states(&h.seen_by_user(SAM).await), unproven);

    h.clock.set(T0 + 100);
    h.prove(PRIMARY).await;
    let proven = [(primary, "proven"), (backup, "never_checked")];
    for seen in [
        h.holders(BACKUP, SAM).await,
        h.holders(VIEWER, SAM).await,
        h.seen_by_user(SAM).await,
    ] {
        assert_eq!(states(&seen), proven);
        assert_eq!(seen["holders"][0]["last_proven_at"], T0 + 100);
        let due = T0 + 100 + KEY_CHECK_INTERVAL_SECS;
        assert_eq!(seen["holders"][0]["due_at"], due);
        assert_eq!(seen["holders"][1]["last_proven_at"], Value::Null);
        assert_eq!(seen["holders"][1]["due_at"], Value::Null);
    }
    assert_eq!(states(&h.seen_by_user(ALEX).await), proven[..1]);

    h.clock.set(T0 + 99 + KEY_CHECK_INTERVAL_SECS);
    assert_eq!(h.own_state(PRIMARY).await, "proven");
    h.clock.set(T0 + 100 + KEY_CHECK_INTERVAL_SECS);
    assert_eq!(h.own_state(PRIMARY).await, "overdue");
    let overdue = [(primary, "overdue"), (backup, "never_checked")];
    assert_eq!(states(&h.holders(BACKUP, SAM).await), overdue);
    assert_eq!(states(&h.seen_by_user(SAM).await), overdue);

    h.prove(PRIMARY).await;
    assert_eq!(h.own_state(PRIMARY).await, "proven");
}

#[tokio::test]
async fn the_result_is_in_the_audit_log_of_every_user_of_the_holder() {
    let h = Harness::start().await;
    h.prove(PRIMARY).await;
    h.ask(PRIMARY).await;
    let status = h.answer(PRIMARY, "wrong").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    h.prove(STRANGER).await;

    let entries = h.outcomes();
    let seen: Vec<_> = entries
        .iter()
        .map(|e| (e.action.as_str(), e.target_id.as_deref().expect("target")))
        .collect();
    assert_eq!(
        seen,
        [
            ("KEY_PROVEN", ALEX),
            ("KEY_PROVEN", SAM),
            ("KEY_CHECK_FAILED", ALEX),
            ("KEY_CHECK_FAILED", SAM),
            ("KEY_PROVEN", STRANGER),
        ]
    );
    let failed: Value = entries[2].details_json.parse().expect("details");
    let key_id = h.key(PRIMARY).key_id();
    assert_eq!(
        failed,
        json!({ "key_id": key_id, "reason": "wrong_signature" })
    );

    let visible = |id| {
        let db = &h.state.db;
        let log = db.list_audit_log_for_moderator(id, 1_000).expect("audit");
        log.iter().filter(|e| e.action == "KEY_PROVEN").count()
    };
    assert_eq!([BACKUP, VIEWER, STRANGER].map(visible), [1, 1, 1]);
}

#[tokio::test]
async fn an_answer_counts_once() {
    let h = Harness::start().await;
    let nothing_open = h.answer(PRIMARY, "wrong").await;
    assert_eq!(nothing_open, StatusCode::CONFLICT);
    assert_eq!(h.outcomes().len(), 0);

    let signature = h.ask(PRIMARY).await.sign(h.key(PRIMARY)).expect("sign");
    let answers = tokio::join!(
        h.answer(PRIMARY, &signature),
        h.answer(PRIMARY, &signature),
        h.answer(PRIMARY, &signature),
    );
    let mut answers: [StatusCode; 3] = answers.into();
    answers.sort();
    let [ok, conflict] = [StatusCode::OK, StatusCode::CONFLICT];
    assert_eq!(answers, [ok, conflict, conflict]);
    assert_eq!(h.outcomes().len(), 2);

    h.clock.set(T0 + 60);
    h.ask(PRIMARY).await;
    let replayed = h.answer(PRIMARY, &signature).await;
    assert_eq!(replayed, StatusCode::BAD_REQUEST);
    let proven_at = h.state.db.key_proven_at(h.key(PRIMARY).key_id(), None);
    assert_eq!(proven_at.expect("db"), Some(T0));
}

#[tokio::test]
async fn a_wrong_answer_uses_up_the_challenge() {
    let h = Harness::start().await;
    let right = h.ask(PRIMARY).await.sign(h.key(PRIMARY)).expect("sign");
    assert_eq!(h.answer(PRIMARY, "wrong").await, StatusCode::BAD_REQUEST);
    assert_eq!(h.answer(PRIMARY, &right).await, StatusCode::CONFLICT);
    assert_eq!(h.own_state(PRIMARY).await, "never_checked");
}

#[tokio::test]
async fn a_new_challenge_replaces_the_last_one() {
    let h = Harness::start().await;
    let first = h.ask(PRIMARY).await.sign(h.key(PRIMARY)).expect("sign");
    h.ask(PRIMARY).await;
    assert_eq!(h.answer(PRIMARY, &first).await, StatusCode::BAD_REQUEST);
    assert_eq!(h.own_state(PRIMARY).await, "never_checked");
}

#[tokio::test]
async fn a_late_answer_is_refused_and_recorded() {
    let h = Harness::start().await;
    let signature = h.ask(BACKUP).await.sign(h.key(BACKUP)).expect("sign");
    h.clock.set(T0 + KEY_CHECK_TTL_SECS);
    assert_eq!(h.answer(BACKUP, &signature).await, StatusCode::CONFLICT);
    assert_eq!(h.own_state(BACKUP).await, "never_checked");
    let entries = h.outcomes();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].details_json.contains("\"expired\""));
}

/// Makes a signature that must not count from the challenge that was asked for.
type Forge<'a> = dyn Fn(&KeyCheckChallenge) -> String + 'a;

#[tokio::test]
async fn only_the_own_key_over_the_own_challenge_proves_it() {
    let h = Harness::start().await;
    let elsewhere = ServerKeypair::generate().public_key().to_base64url();
    let release = |_: &KeyCheckChallenge| {
        let signed = cosigned::release(LAPTOP, (T0, T0 + 600)).sign(h.key(PRIMARY));
        signed.expect("sign").signatures[0]
            .signature_ed25519
            .clone()
    };
    let another_key = |asked: &KeyCheckChallenge| {
        let mut asked = asked.clone();
        h.key(BACKUP)
            .key_id()
            .clone_into(&mut asked.moderator_key_id);
        asked.sign(h.key(BACKUP)).expect("sign")
    };
    let another_server = |asked: &KeyCheckChallenge| {
        let mut asked = asked.clone();
        asked.server_pk_b64.clone_from(&elsewhere);
        asked.sign(h.key(PRIMARY)).expect("sign")
    };
    let another_account = |asked: &KeyCheckChallenge| {
        let mut asked = asked.clone();
        BACKUP.clone_into(&mut asked.moderator_id);
        asked.sign(h.key(PRIMARY)).expect("sign")
    };
    let a_longer_time = |asked: &KeyCheckChallenge| {
        let mut asked = asked.clone();
        asked.expires_at += 1;
        asked.sign(h.key(PRIMARY)).expect("sign")
    };
    let forgeries: [(&str, &Forge<'_>); 5] = [
        ("a release", &release),
        ("another key", &another_key),
        ("another server", &another_server),
        ("another account", &another_account),
        ("a longer time", &a_longer_time),
    ];
    for (what, forge) in forgeries {
        let signature = forge(&h.ask(PRIMARY).await);
        let status = h.answer(PRIMARY, &signature).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(h.own_state(PRIMARY).await, "never_checked", "{what}");
    }

    // A holder cannot answer for another one, and the attempt leaves the other one's challenge open.
    let signature = h.ask(PRIMARY).await.sign(h.key(PRIMARY)).expect("sign");
    assert_eq!(h.answer(BACKUP, &signature).await, StatusCode::CONFLICT);
    h.ask(BACKUP).await;
    assert_eq!(h.answer(BACKUP, &signature).await, StatusCode::BAD_REQUEST);
    assert_eq!(h.own_state(BACKUP).await, "never_checked");
    assert_eq!(h.answer(PRIMARY, &signature).await, StatusCode::OK);
}

#[tokio::test]
async fn a_check_up_needs_a_session_that_has_not_ended() {
    let h = Harness::start().await;
    let signature = h.ask(PRIMARY).await.sign(h.key(PRIMARY)).expect("sign");
    // A user's session is not a moderator's.
    let ended = StatusCode::UNAUTHORIZED;
    assert_eq!(h.answer(SAM, &signature).await, ended);
    h.clock.set(T0 + 2 * KEY_CHECK_INTERVAL_SECS + 1);
    assert_eq!(h.answer(PRIMARY, &signature).await, ended);
    for path in ["mod/key-checks", "mod/users/usr_sam/key-checks"] {
        let (status, _) = h.send(PRIMARY, Method::GET, path, &Value::Null).await;
        assert_eq!(status, ended, "{path}");
    }
}

#[tokio::test]
async fn a_moderator_cannot_ask_for_challenges_without_end() {
    let h = Harness::start().await;
    for _ in 0..10 {
        h.ask(PRIMARY).await;
    }
    let ask = |id| h.send(id, Method::POST, "mod/key-checks", &Value::Null);
    assert_eq!(ask(PRIMARY).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ask(BACKUP).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn keys_that_only_a_device_knows_and_devices_that_report_none_are_shown() {
    let h = Harness::start().await;
    let db = &h.state.db;
    for id in [LAPTOP, "dev_silent"] {
        add_device(db, id);
    }
    let outsider = ModeratorKeypair::generate();
    let pinned = [h.key(PRIMARY), h.key(VIEWER), h.key(STRANGER), &outsider];
    cosigned::report_holders(db, LAPTOP, &cosigned::holders(&pinned, 2), T0);
    h.prove(STRANGER).await;

    let seen = h.holders(BACKUP, SAM).await;
    assert_eq!(
        states(&seen),
        [
            ("Name of mod_primary", "never_checked"),
            ("Name of mod_backup", "never_checked"),
            ("Name of mod_viewer", "never_checked"),
            // Its holder has an account and proved it, but is nobody that this user knows.
            ("nobody here", "proven"),
            ("nobody here", "never_checked"),
        ]
    );
    assert_eq!(seen["holders"][0]["device_ids"], json!([LAPTOP]));
    assert_eq!(seen["holders"][1]["device_ids"], json!([]));
    assert_eq!(seen["holders"][4]["key_id"], outsider.key_id());
    assert_eq!(seen["unknown_device_ids"], json!(["dev_silent"]));
    assert_eq!(h.seen_by_user(SAM).await, seen);

    // Alex does not depend on the keys that Sam's devices pinned.
    let alex = h.holders(PRIMARY, ALEX).await;
    assert_eq!(states(&alex), [("Name of mod_primary", "never_checked")]);
}
