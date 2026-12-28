//! A moderator uploads compiled lists of sites for a user, and only that user's devices get them.

use std::sync::Arc;

use axum::http::StatusCode;
use reqwest::Client;
use serde_json::Value;
use uuid::Uuid;
use vigil_core::{
    BlocklistBuilder, BlocklistRef, DeviceKeypair, ModeratorKeypair, OfflineSecret, PolicyBundle,
    ServerKeypair, StarterProfileKind, UnlistedSites, UnlistedSitesMode, build_starter_policy,
    sign_device_request, sign_policy,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::{Database, NewDevice, PolicyRecord, TamperEventRecord};
use vigil_server::list_fetch::{ListFacts, SourceFacts};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

const T0: u64 = 1_797_600_000;
const SAM: &str = "usr_sam";
const KIM: &str = "usr_kim";

struct Harness {
    state: Arc<AppState>,
    clock: Arc<ManualServerClock>,
    base_url: String,
    http: Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

fn list(site: &str) -> (Vec<u8>, String) {
    let mut builder = BlocklistBuilder::new();
    builder.add_rule(site, "gambling").expect("rule");
    let bytes = builder.build().expect("build");
    let digest = BlocklistRef::parse(&bytes)
        .expect("parse")
        .payload_sha256_hex();
    (bytes, digest)
}

impl Harness {
    async fn new() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        for user in [SAM, KIM] {
            db.create_user(user, user, None, T0).expect("user");
        }
        let clock = Arc::new(ManualServerClock::new(T0));
        let state = Arc::new(AppState::with_components(
            db,
            ServerKeypair::generate(),
            clock.clone(),
            AlertDispatcher::new(),
        ));
        let address = "127.0.0.1:0".parse().expect("address");
        let (address, server) = spawn_http_server(Arc::clone(&state), address)
            .await
            .expect("server");
        Self {
            state,
            clock,
            base_url: format!("http://{address}"),
            http: Client::new(),
            server,
        }
    }

    /// A moderator with `role` for `user`, and their session.
    fn moderator(&self, id: &str, user: &str, role: &str) -> String {
        let key = ModeratorKeypair::generate();
        let (key, session) = (key.public_key(), random());
        let db = &self.state.db;
        db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
            .expect("moderator");
        db.assign_moderator(id, user, role, T0).expect("assign");
        db.create_moderator_session(&session, id, T0, T0 + 86_400)
            .expect("session");
        session
    }

    fn device(&self, id: &str, user: &str) -> DeviceKeypair {
        let key = DeviceKeypair::generate();
        self.state
            .db
            .create_device(&NewDevice {
                id,
                user_id: user,
                name: id,
                platform: "linux",
                device_pk_b64: &key.public_key().to_base64url(),
                offline_secret: &OfflineSecret::from_bytes([7; 32]),
                protection_tier: "TIER_2_HARDENED",
                heartbeat_grace_sec: 3_600,
                enrolled_at: T0,
            })
            .expect("device");
        key
    }

    async fn upload(&self, session: &str, user: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let url = format!("{}/api/v1/mod/users/{user}/category-lists", self.base_url);
        let request = self.http.post(url).bearer_auth(session).body(body);
        let response = request.send().await.expect("send");
        let status = StatusCode::from_u16(response.status().as_u16()).expect("status");
        (status, response.json().await.unwrap_or_default())
    }

    async fn fetch(&self, device: &str, key: &DeviceKeypair, path: &str) -> (u16, Vec<u8>) {
        let signature = sign_device_request(key, "GET", path, T0, &[]);
        let response = self
            .http
            .get(format!("{}{path}", self.base_url))
            .header("X-Device-Id", device)
            .header("X-Device-Timestamp", T0.to_string())
            .header("X-Device-Signature", signature)
            .send()
            .await
            .expect("send");
        let status = response.status().as_u16();
        (status, response.bytes().await.expect("body").to_vec())
    }

    fn publish(&self, version: u64, digest: &str) {
        self.publish_for(None, version, digest);
    }

    fn publish_for(&self, device_id: Option<&str>, version: u64, digest: &str) {
        self.store(device_id, version, digest, None);
    }

    /// Store a policy that names a category list and perhaps a list of known sites.
    fn store(&self, device_id: Option<&str>, version: u64, digest: &str, known: Option<&str>) {
        self.store_edited(device_id, version, digest, |policy| {
            policy.unlisted_sites = known.map(|known| UnlistedSites {
                mode: UnlistedSitesMode::KnownSites,
                list_sha256: known.to_owned(),
                starts_at: None,
                part_hosts: Vec::new(),
                step_hosts: Vec::new(),
            });
        });
    }

    fn store_edited(
        &self,
        device_id: Option<&str>,
        version: u64,
        digest: &str,
        edit: impl FnOnce(&mut PolicyBundle),
    ) {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", SAM, None, T0, 10);
        policy.policy_version = version;
        policy.categories.list_bundle_sha256 = Some(digest.to_uppercase());
        edit(&mut policy);
        let envelope = sign_policy(&policy, &ModeratorKeypair::generate()).expect("sign");
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: format!("pol_{version}_{device_id:?}"),
                user_id: SAM.to_owned(),
                device_id: device_id.map(str::to_owned),
                version,
                payload_jcs: envelope.payload_jcs,
                payload_sha256: String::new(),
                moderator_key_id: "key".to_owned(),
                signature_b64: envelope.signature_ed25519,
                created_at: T0,
            })
            .expect("policy");
    }

    /// Store a list as one that the server fetched. The oldest part is from `T0 + 1`.
    fn store_fetched(&self, (bytes, digest): &(Vec<u8>, String)) {
        let db = &self.state.db;
        let source = |id: &str, fetched_at| {
            db.store_list_text(id, (id, id), 1, fetched_at)
                .expect("text");
            SourceFacts {
                id: id.to_owned(),
                categories: vec!["gambling".to_owned()],
                homepage: "https://lists.test".to_owned(),
                licence: "GPL-3.0".to_owned(),
                entries: 1,
                modified_at: None,
                fetched_at,
                text_sha256: id.to_owned(),
            }
        };
        let facts = ListFacts {
            categories: [("gambling".to_owned(), 1)].into(),
            sources: vec![source("new", T0 + 9), source("old", T0 + 1)],
        };
        db.store_fetched_list(digest, bytes, &facts, &[], T0 + 9)
            .expect("list");
    }

    /// What the comparison says about the list that rules for Sam name.
    async fn is_here(&self, session: &str, digest: Option<&str>) -> Value {
        let mut policy =
            build_starter_policy(StarterProfileKind::Standard, "pol", SAM, None, T0, 10);
        policy.categories.list_bundle_sha256 = digest.map(str::to_owned);
        let url = format!("{}/api/v1/mod/policies/compare", self.base_url);
        let request = self.http.post(url).bearer_auth(session);
        let request = request.json(&serde_json::json!({ "policy": policy }));
        let answer: Value = request
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        answer["has_category_list"].clone()
    }

    fn has(&self, digest: &str) -> bool {
        self.state
            .db
            .category_list(SAM, digest)
            .expect("db")
            .is_some()
    }
}

#[tokio::test]
async fn a_list_reaches_the_devices_of_its_user_and_nobody_else() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    let (sams, kims) = (h.device("dev_sam", SAM), h.device("dev_kim", KIM));
    let (bytes, digest) = list("*.bets.test");

    let (status, body) = h.upload(&ally, SAM, bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["payload_sha256"], digest);
    assert_eq!(body["categories"], serde_json::json!(["gambling"]));
    assert_eq!(h.upload(&ally, SAM, bytes.clone()).await.0, StatusCode::OK);
    let entries = h.state.db.list_audit_log(50).expect("audit");
    let uploads = entries
        .iter()
        .filter(|e| e.action == "CATEGORY_LIST_UPLOADED");
    assert_eq!(uploads.count(), 1);

    for prefix in ["/api/v1", "/api/v1/device"] {
        let path = format!("{prefix}/category-lists/{digest}");
        assert_eq!(h.fetch("dev_sam", &sams, &path).await, (200, bytes.clone()));
        assert_eq!(h.fetch("dev_kim", &kims, &path).await.0, 404);
        // Signed with the key of another device, and not signed at all.
        assert_eq!(h.fetch("dev_sam", &kims, &path).await.0, 401);
        let bare = h.http.get(format!("{}{path}", h.base_url));
        assert_eq!(bare.send().await.expect("send").status().as_u16(), 401);
    }
    let other = format!("/api/v1/device/category-lists/{}", "ab".repeat(32));
    assert_eq!(h.fetch("dev_sam", &sams, &other).await.0, 404);
    let no_digest = "/api/v1/device/category-lists/newest";
    assert_eq!(h.fetch("dev_sam", &sams, no_digest).await.0, 400);
}

#[tokio::test]
async fn a_list_that_the_server_fetched_reaches_every_device_and_no_stranger() {
    let h = Harness::new().await;
    let (sams, kims) = (h.device("dev_sam", SAM), h.device("dev_kim", KIM));
    let fetched = list("bets.test");
    h.store_fetched(&fetched);
    let (bytes, digest) = fetched;
    let path = format!("/api/v1/device/category-lists/{digest}");
    assert_eq!(h.fetch("dev_sam", &sams, &path).await, (200, bytes.clone()));
    assert_eq!(h.fetch("dev_kim", &kims, &path).await, (200, bytes));
    assert_eq!(h.fetch("dev_sam", &kims, &path).await.0, 401);
    let bare = h.http.get(format!("{}{path}", h.base_url));
    assert_eq!(bare.send().await.expect("send").status().as_u16(), 401);
}

#[tokio::test]
async fn anybody_can_save_a_list_that_the_server_made_but_not_one_that_a_moderator_uploaded() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    let (made, uploaded) = (list("made.test"), list("uploaded.test"));
    h.store_fetched(&made);
    let (status, _) = h.upload(&ally, SAM, uploaded.0).await;
    assert_eq!(status, StatusCode::CREATED);

    let save = async |digest: &str| {
        let url = format!("{}/lists/compiled/{digest}", h.base_url);
        let response = h.http.get(url).send().await.expect("send");
        (
            response.status().as_u16(),
            response.bytes().await.expect("body").to_vec(),
        )
    };
    let digest = made.1.as_str();
    assert_eq!(save(digest).await, (200, made.0.clone()));
    assert_eq!(save(&digest.to_uppercase()).await.0, 200);
    assert_eq!(save(&uploaded.1).await.0, 404);
    assert_eq!(save("newest").await.0, 400);
    // The limit of the page for these downloads. A digest that is none does not count.
    for _ in 0..27 {
        assert_eq!(save(digest).await.0, 200);
    }
    assert_eq!(save(digest).await.0, 429);
}

#[tokio::test]
async fn the_ally_learns_whether_the_server_has_the_list_that_new_rules_name() {
    let h = Harness::new().await;
    let sams = h.moderator("mod_ally", SAM, "primary");
    let kims = h.moderator("mod_kim", KIM, "primary");
    let (fetched, uploaded, other) = (list("a.test"), list("b.test"), list("c.test"));
    h.store_fetched(&fetched);
    h.upload(&sams, SAM, uploaded.0).await;
    h.upload(&kims, KIM, other.0).await;
    assert_eq!(h.is_here(&sams, None).await, Value::Null);
    assert_eq!(h.is_here(&sams, Some(&fetched.1)).await, true);
    assert_eq!(
        h.is_here(&sams, Some(&uploaded.1.to_uppercase())).await,
        true
    );
    assert_eq!(h.is_here(&sams, Some(&"ab".repeat(32))).await, false);
    // Sam's devices would not get a list that was uploaded for Kim.
    assert_eq!(h.is_here(&sams, Some(&other.1)).await, false);
}

#[tokio::test]
async fn only_a_moderator_who_may_act_can_upload_and_only_a_real_list() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    let viewer = h.moderator("mod_viewer", SAM, "viewer");
    let stranger = h.moderator("mod_stranger", KIM, "primary");
    let (bytes, digest) = list("bets.test");
    for (session, status) in [
        (viewer.as_str(), StatusCode::FORBIDDEN),
        (&stranger, StatusCode::FORBIDDEN),
        (&random(), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(h.upload(session, SAM, bytes.clone()).await.0, status);
    }
    let mut damaged = bytes.clone();
    *damaged.last_mut().expect("byte") ^= 1;
    let png = b"\x89PNG\r\n\x1a\n".to_vec();
    for body in [damaged, png, Vec::new(), b"bets.test\n".to_vec()] {
        assert_eq!(h.upload(&ally, SAM, body).await.0, StatusCode::BAD_REQUEST);
    }
    h.clock.advance(86_401);
    let status = h.upload(&ally, SAM, bytes).await.0;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the session has ended");
    assert!(!h.has(&digest));
}

#[tokio::test]
async fn old_lists_go_but_never_one_that_a_policy_in_force_names() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    let mut digests = Vec::new();
    for number in 0..5 {
        let (bytes, digest) = list(&format!("bets{number}.test"));
        h.clock.advance(1);
        assert_eq!(h.upload(&ally, SAM, bytes).await.0, StatusCode::CREATED);
        if number == 0 {
            h.publish(1, &digest);
        }
        digests.push(digest);
    }
    let kept: Vec<bool> = digests.iter().map(|digest| h.has(digest)).collect();
    assert_eq!(kept, [true, false, false, true, true]);

    h.publish(2, &digests[4]);
    let (bytes, _) = list("bets6.test");
    h.clock.advance(1);
    h.upload(&ally, SAM, bytes).await;
    assert!(
        !h.has(&digests[0]),
        "a later policy replaced the one that names it"
    );
    assert!(h.has(&digests[4]));
}

#[tokio::test]
async fn both_lists_of_a_policy_in_force_stay() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    let upload = async |site: &str| {
        let (bytes, digest) = list(site);
        h.clock.advance(1);
        assert_eq!(h.upload(&ally, SAM, bytes).await.0, StatusCode::CREATED);
        digest
    };
    let (bets, known) = (upload("bets.test").await, upload("known.test").await);
    h.store(None, 1, &bets, Some(&known));
    for number in 0..3 {
        upload(&format!("spare{number}.test")).await;
    }
    assert!(h.has(&bets) && h.has(&known));

    // A policy for one device does not replace the one for all devices. A later one for all of them does.
    h.device("dev_sam", SAM);
    h.publish_for(Some("dev_sam"), 2, &bets);
    upload("spare3.test").await;
    assert!(h.has(&bets) && h.has(&known));
    h.publish(3, &bets);
    upload("spare4.test").await;
    assert!(h.has(&bets) && !h.has(&known));

    // The same list stays while rules hide pictures on every site that is not on it.
    let known = upload("known.test").await;
    h.store_edited(None, 4, &bets, |policy| {
        policy.safesearch.hide_unknown_site_images = true;
        policy.safesearch.known_sites_sha256 = Some(known.clone());
    });
    for number in 5..8 {
        upload(&format!("spare{number}.test")).await;
    }
    assert!(h.has(&bets) && h.has(&known));
}

#[tokio::test]
async fn the_console_learns_when_the_list_of_a_reported_policy_was_uploaded() {
    let h = Harness::new().await;
    let ally = h.moderator("mod_ally", SAM, "primary");
    h.device("dev_sam", SAM);
    let (bytes, digest) = list("bets.test");
    h.clock.advance(5);
    h.upload(&ally, SAM, bytes).await;
    h.publish(1, &digest);
    h.publish(2, &"ab".repeat(32));
    // The device may have either policy of version 4, and only one of the lists is here.
    h.publish(4, &digest);
    h.publish_for(Some("dev_sam"), 4, &"ab".repeat(32));
    // A fetched list is as old as its oldest part.
    let fetched = list("fetched.test");
    h.store_fetched(&fetched);
    h.publish(5, &fetched.1);

    let db = &h.state.db;
    for (version, uploaded_at) in [
        (1, Some(T0 + 5)),
        (2, None),
        (3, None),
        (4, None),
        (5, Some(T0 + 1)),
    ] {
        let report = serde_json::json!({
            "policy_version": version, "list": "in_use", "not_blocked": [],
        });
        db.insert_tamper_event(&TamperEventRecord {
            id: format!("evt_{version}"),
            device_id: "dev_sam".to_owned(),
            severity: "INFO".to_owned(),
            kind: "CATEGORIES_CHECKED".to_owned(),
            seq: version,
            event_ts: T0 + version,
            received_at: T0 + version,
            metadata_json: report.to_string(),
        })
        .expect("event");
        let devices = db.list_devices_for_user(SAM).expect("devices");
        let coverage = db.category_coverage(&devices).expect("coverage");
        assert_eq!(coverage[0].list_uploaded_at, uploaded_at, "{version}");
    }
}

#[tokio::test]
async fn an_ally_is_asked_once_a_month_to_renew_rules_with_an_old_list_and_before_they_end() {
    let h = Harness::new().await;
    let asked = async |id: &str, role: &str, days: u64| {
        h.clock.set(T0 + days * 86_400);
        let session = h.moderator(id, SAM, role);
        let db = &h.state.db;
        db.create_moderator_session(&format!("{session}2"), id, T0, T0 + 400 * 86_400)
            .expect("session");
        let url = format!("{}/api/v1/mod/dashboard", h.base_url);
        let request = h.http.get(url).bearer_auth(format!("{session}2"));
        let answer: Value = request
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        let rules = answer["rules_to_renew"].as_array().expect("rules").clone();
        let parts = |rules: Value| {
            assert_eq!(rules["user_id"], SAM);
            let reason = rules["reason"].as_str().expect("reason").to_owned();
            let known = |name: &str| rules[name].is_u64();
            (
                reason,
                rules["version"].as_u64(),
                [known("list_made_at"), known("newer_list_made_at")],
            )
        };
        rules.into_iter().map(parts).collect::<Vec<_>>()
    };
    let due = |reason: &str, version, lists| vec![(reason.to_owned(), Some(version), lists)];
    let ends_in =
        |days: u64| move |policy: &mut PolicyBundle| policy.expires_at = T0 + days * 86_400;

    // Without a device too, because the first one cannot join with rules that have ended.
    let (old, new) = (list("old.test"), list("new.test"));
    h.store_fetched(&old);
    h.store_edited(None, 1, &old.1, ends_in(90));
    assert_eq!(asked("mod_1", "primary", 45).await, []);
    h.store_fetched(&new);
    h.device("dev_sam", SAM);
    h.device("dev_sam_2", SAM);
    assert_eq!(asked("mod_2", "primary", 29).await, []);
    let with_newer = [true, true];
    assert_eq!(
        asked("mod_3", "backup", 30).await,
        due("newer_list", 1, with_newer)
    );
    assert_eq!(
        asked("mod_4", "viewer", 30).await,
        [],
        "a viewer cannot sign"
    );
    assert_eq!(
        asked("mod_5", "primary", 60).await,
        due("newer_list", 1, with_newer)
    );
    assert_eq!(
        asked("mod_6", "primary", 61).await,
        due("ends_soon", 1, with_newer)
    );
    assert_eq!(
        asked("mod_7", "primary", 90).await,
        due("ended", 1, with_newer)
    );

    // Renewed with the newest list, and later with one that an ally made: no list here is newer than that.
    h.store_edited(None, 2, &new.1, ends_in(200));
    assert_eq!(asked("mod_8", "primary", 100).await, []);
    h.store_edited(None, 3, &list("own.test").1, ends_in(200));
    assert_eq!(asked("mod_9", "primary", 100).await, []);
    assert_eq!(
        asked("mod_10", "primary", 180).await,
        due("ends_soon", 3, [false, false])
    );

    // One device has rules of its own. The other still has those for all.
    h.store_edited(Some("dev_sam"), 4, &new.1, ends_in(181));
    let both = asked("mod_11", "primary", 180).await;
    let versions: Vec<_> = both.iter().map(|(_, version, _)| *version).collect();
    assert_eq!(versions, [Some(4), Some(3)], "what ends first comes first");
}
