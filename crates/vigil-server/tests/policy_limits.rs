//! The server stores policies whose app limits are within bounds, policies written before limits
//! existed, and refuses limits outside the bounds.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use vigil_core::{
    ModeratorKeypair, ModeratorPublicKey, PolicyBundle, ServerKeypair, SignedEnvelope,
    StarterProfileKind, UnlistedSites, UnlistedSitesMode, build_starter_policy, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const MODERATOR: &str = "mod_primary";

struct Harness {
    keypair: ModeratorKeypair,
    state: Arc<AppState>,
    session: String,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn harness() -> Harness {
    let keypair = ModeratorKeypair::generate();
    let key = keypair.public_key().clone();
    harness_with(keypair, &key).await
}

/// A server that knows `key` as the key of the moderator.
async fn harness_with(keypair: ModeratorKeypair, key: &ModeratorPublicKey) -> Harness {
    let db = Database::open_in_memory(generate_master_key()).expect("db");
    db.create_user(SAM, SAM, None, T0).expect("user");
    let random = || Uuid::new_v4().simple().to_string();
    db.create_moderator(
        MODERATOR,
        MODERATOR,
        MODERATOR,
        &random(),
        &key.to_base64url(),
        key.key_id(),
        T0,
    )
    .expect("moderator");
    db.assign_moderator(MODERATOR, SAM, "primary", T0)
        .expect("assign");
    let session = random();
    db.create_moderator_session(&session, MODERATOR, T0, T0 + 86_400)
        .expect("session");
    let state = Arc::new(AppState::with_components(
        db,
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    ));
    let (addr, server) =
        spawn_http_server(Arc::clone(&state), "127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("spawn server");
    Harness {
        keypair,
        state,
        session,
        base_url: format!("http://{addr}"),
        http: Client::new(),
        server,
    }
}

impl Harness {
    async fn publish(&self, policy: &PolicyBundle) -> (StatusCode, Value) {
        self.send(&sign_policy(policy, &self.keypair).expect("sign"))
            .await
    }

    async fn send(&self, envelope: &SignedEnvelope) -> (StatusCode, Value) {
        let response = self
            .http
            .post(format!("{}/api/v1/mod/policies", self.base_url))
            .bearer_auth(&self.session)
            .json(envelope)
            .send()
            .await
            .expect("publish");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

fn starter(kind: StarterProfileKind, version: u64) -> PolicyBundle {
    let mut policy = build_starter_policy(kind, format!("pol_{version}"), SAM, None, T0, 30);
    policy.policy_version = version;
    policy
}

#[tokio::test]
async fn policies_with_and_without_limits_are_stored() {
    let h = harness().await;
    // Written before `apps.limits` existed.
    let old: PolicyBundle = serde_json::from_value(json!({
        "policy_id": "pol_old",
        "policy_version": 1,
        "user_id": SAM,
        "issued_at": T0,
        "not_before": T0,
        "expires_at": T0 + 86_400,
        "apps": { "deny": [], "schedules": [] },
    }))
    .expect("old policy");
    assert_eq!(h.publish(&old).await.0, StatusCode::CREATED);
    for (version, kind) in (2..).zip(StarterProfileKind::all()) {
        let (status, body) = h.publish(&starter(kind, version)).await;
        assert_eq!(status, StatusCode::CREATED, "{kind}: {body}");
    }
}

type Edit = fn(&mut vigil_core::AppLimit);

#[tokio::test]
async fn limits_outside_the_bounds_are_refused() {
    let h = harness().await;
    let edits: [(&str, Edit); 4] = [
        ("daily_budget_minutes", |l| l.daily_budget_minutes = Some(0)),
        ("max_opens_per_day", |l| l.max_opens_per_day = Some(1_001)),
        ("cool_down_minutes", |l| l.cool_down_minutes = Some(1_441)),
        ("category", |l| l.apps = vec!["category:nope".to_owned()]),
    ];
    for (version, (field, edit)) in (1..).zip(edits) {
        let mut policy = starter(StarterProfileKind::Strict, version);
        edit(&mut policy.apps.limits[0]);
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        let error = body.to_string();
        assert!(error.contains("apps.limits[0]"), "{field}: {error}");
        assert!(error.contains(field), "{field}: {error}");
    }
    let mut policy = starter(StarterProfileKind::Strict, 1);
    policy.local_ai.excluded_sites = vec!["www.example.com".to_owned()];
    let (status, body) = h.publish(&policy).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("excluded_sites"), "{body}");
    let mut policy = starter(StarterProfileKind::Strict, 1);
    // A device would show `block` for a name that it does not know, but the one who publishes is told.
    for (name, expected) in [("dealy", "does not know prompt 2"), ("pause", "steps")] {
        policy.interrupts = Some(vigil_core::Interrupts {
            steps: ["delay", name].map(|name| name.to_owned().into()).into(),
            ..Default::default()
        });
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{expected}");
        assert!(body.to_string().contains(expected), "{expected}");
    }
    policy.interrupts = None;
    for days in [0, 13, 366] {
        policy.exit_wait_days = Some(days);
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{days}");
        assert!(
            body.to_string().contains("must be 14 to 365 days"),
            "{days}"
        );
    }
    policy.exit_wait_days = None;
    policy.solo_exit_enabled = Some(false);
    policy.solo_exit_without_server = Some(true);
    let (status, body) = h.publish(&policy).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.to_string().contains("solo_exit_without_server"),
        "{body}"
    );
    policy.solo_exit_enabled = None;
    policy.solo_exit_without_server = None;
    policy.categories.list_bundle_sha256 = Some("newest".to_owned());
    let (status, body) = h.publish(&policy).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("list_bundle_sha256"), "{body}");
    // Nothing was stored, so the first valid version is accepted.
    assert_eq!(
        h.publish(&starter(StarterProfileKind::Strict, 1)).await.0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_wait_of_14_to_365_days_and_solo_exit_options_are_stored_as_signed() {
    let h = harness().await;
    for (version, days) in [(1, 14), (2, 90), (3, 365)] {
        let mut policy = starter(StarterProfileKind::Strict, version);
        policy.exit_wait_days = Some(days);
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::CREATED, "{days}");
        let stored = body["policy"]["payload_jcs"].as_str().expect("payload");
        assert!(stored.contains(&format!(r#""exit_wait_days":{days},"#)));
    }
    let mut disabled = starter(StarterProfileKind::Strict, 4);
    disabled.solo_exit_enabled = Some(false);
    let (status, body) = h.publish(&disabled).await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = body["policy"]["payload_jcs"].as_str().expect("payload");
    assert!(stored.contains(r#""solo_exit_enabled":false"#));

    let mut offline = starter(StarterProfileKind::Strict, 5);
    offline.solo_exit_without_server = Some(true);
    let (status, body) = h.publish(&offline).await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = body["policy"]["payload_jcs"].as_str().expect("payload");
    assert!(stored.contains(r#""solo_exit_without_server":true"#));
}

#[tokio::test]
async fn a_policy_with_unlisted_sites_is_compared_and_stored() {
    let h = harness().await;
    let plain = starter(StarterProfileKind::Standard, 1);
    let mut listed = plain.clone();
    listed.unlisted_sites = Some(UnlistedSites {
        mode: UnlistedSitesMode::KnownSites,
        list_sha256: "a".repeat(64),
        starts_at: None,
        part_hosts: Vec::new(),
        step_hosts: Vec::new(),
    });
    let compare = async |policy: &PolicyBundle| {
        let response = h
            .http
            .post(format!("{}/api/v1/mod/policies/compare", h.base_url))
            .bearer_auth(&h.session)
            .json(&json!({ "policy": policy }))
            .send()
            .await
            .expect("compare");
        let status = response.status();
        (status, response.text().await.expect("text"))
    };
    assert_eq!(h.publish(&plain).await.0, StatusCode::CREATED);
    listed.policy_id = "pol_listed".to_owned();
    listed.policy_version = 2;
    let (status, body) = compare(&listed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("tightens"), "{body}");

    let edits: [fn(&mut UnlistedSites); 3] = [
        |s| s.list_sha256 = "newest".to_owned(),
        |s| s.starts_at = Some(T0 + 15 * 86_400),
        |s| s.part_hosts = vec!["printer.lan".to_owned()],
    ];
    for edit in edits {
        let mut wrong = listed.clone();
        edit(wrong.unlisted_sites.as_mut().expect("section"));
        let (status, body) = compare(&wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = h.publish(&wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // There is no device yet. One that cannot enforce these rules is refused when it enrolls.
    let (status, body) = h.publish(&listed).await;
    assert_eq!(status, StatusCode::CONFLICT, "nobody uploaded the list");
    assert!(body.to_string().contains("Upload the list"), "{body}");
    let stored = h.state.db.in_transaction(|tx| {
        tx.insert_category_list(SAM, &"a".repeat(64), (b"list", 1), MODERATOR, T0)
    });
    assert!(stored.expect("list"));
    let (status, body) = h.publish(&listed).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn a_policy_that_closes_denied_apps_needs_names_of_single_programs() {
    let h = harness().await;
    let mut policy = starter(StarterProfileKind::Standard, 1);
    policy.apps.close_denied = true;
    for (name, expected) in [
        ("python3", "many programs run under the name 'python3'"),
        ("konsole", "Vigil never closes 'konsole'"),
    ] {
        policy.apps.deny = vec!["supertux".to_owned(), name.to_owned()];
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.to_string().contains(expected), "{expected}");
    }
    policy.apps.deny = vec!["supertux".to_owned()];
    assert_eq!(h.publish(&policy).await.0, StatusCode::CREATED);

    // Without the switch, every name is stored as before.
    policy.policy_id = "pol_without_closing".to_owned();
    policy.policy_version = 2;
    policy.apps.close_denied = false;
    policy.apps.deny = vec!["python3".to_owned()];
    assert_eq!(h.publish(&policy).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn a_policy_that_hides_pictures_needs_the_list_that_it_names() {
    let h = harness().await;
    let mut policy = starter(StarterProfileKind::Standard, 1);
    let digest = "a".repeat(64);
    // Named without the switch, and not a digest.
    for (is_on, list, expected) in [
        (false, digest.as_str(), "does nothing without"),
        (true, "newest", "known_sites_sha256 must be"),
    ] {
        policy.safesearch.hide_unknown_site_images = is_on;
        policy.safesearch.known_sites_sha256 = Some(list.to_owned());
        let (status, body) = h.publish(&policy).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.to_string().contains(expected), "{expected}");
    }
    policy.safesearch.known_sites_sha256 = Some(digest.clone());
    let (status, body) = h.publish(&policy).await;
    assert_eq!(status, StatusCode::CONFLICT, "nobody uploaded the list");
    assert!(body.to_string().contains("Upload the list"));
    let stored = h
        .state
        .db
        .in_transaction(|tx| tx.insert_category_list(SAM, &digest, (b"list", 1), MODERATOR, T0));
    assert!(stored.expect("list"));
    assert_eq!(h.publish(&policy).await.0, StatusCode::CREATED);

    // Without a list, pictures are hidden on every site that is not approved, and nothing has to be uploaded.
    policy.policy_id = "pol_without_list".to_owned();
    policy.policy_version = 2;
    policy.safesearch.known_sites_sha256 = None;
    assert_eq!(h.publish(&policy).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn unlisted_sites_are_only_accepted_under_their_own_signature() {
    let file: Value = serde_json::from_str(include_str!(
        "../../vigil-core/testdata/unlisted_sites_kat.json"
    ))
    .expect("examples");
    let examples = &file["examples"];
    let key = examples["ally_public_key"].as_str().expect("key");
    let key = ModeratorPublicKey::from_base64url(key).expect("key");
    let h = harness_with(ModeratorKeypair::generate(), &key).await;
    let read = |example: &Value| SignedEnvelope::deserialize(example).expect("envelope");
    // The signature is right, and only the user is somebody else.
    for example in [&examples["plain"], &examples["readable"]["known sites"]] {
        let (status, body) = h.send(&read(example)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    for example in [
        &examples["refused"]["v1 with the section"],
        &examples["refused"]["v2 without the section"],
    ] {
        let (status, body) = h.send(&read(example)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
}
