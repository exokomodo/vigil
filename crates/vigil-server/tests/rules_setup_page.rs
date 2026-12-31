//! The pages for the first rules, for renewing them, for a pause, for a release and for its key holders: they are served with a policy that lets
//! them send nothing, and they make and sign the same messages as vigil-core.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use vigil_core::{
    BlockChoices, CosignedKind, GrantScope, ModeratorKeypair, PolicyBundle, ReleaseError,
    ReleaseGrant, ReleaseKeyHolders, ServerKeypair, StarterProfileKind, UnlockGrant,
    block_app_category, build_starter_policy, moderator_key_text, sign_grant, sign_policy,
    starter_profile_catalog, verify_grant, verify_release,
};
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::list_fetch::{ListFacts, SourceFacts};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const PAGES: [&str; 5] = [
    "/rules-setup",
    "/rules-renew",
    "/pause-sign",
    "/release-sign",
    "/holders-sign",
];
const COPY_TEXT: &str = include_str!("../../../web/dist/copy-text.js");
const SCRIPTS: [&str; 19] = [
    include_str!("../../../web/dist/holders-sign.js"),
    include_str!("../../../web/dist/sign-holders.js"),
    include_str!("../../../web/dist/cosign-page.js"),
    include_str!("../../../web/dist/release-sign.js"),
    include_str!("../../../web/dist/sign-release.js"),
    include_str!("../../../web/dist/pause-sign.js"),
    include_str!("../../../web/dist/sign-pause.js"),
    include_str!("../../../web/dist/signing.js"),
    include_str!("../../../web/dist/signing-page.js"),
    include_str!("../../../web/dist/rules-renew.js"),
    include_str!("../../../web/dist/renew-rules.js"),
    include_str!("../../../web/dist/exit-wait.js"),
    include_str!("../../../web/dist/grant-text.js"),
    include_str!("../../../web/dist/rules-setup.js"),
    include_str!("../../../web/dist/starter-rules.js"),
    include_str!("../../../web/dist/key-text.js"),
    include_str!("../../../web/dist/elements.js"),
    include_str!("../../../web/dist/status.js"),
    COPY_TEXT,
];
const T0: u64 = 1_797_600_000;

/// The digest of the stored list is this, 32 times.
const LIST_DIGEST: &str = "c4";

/// A server, with a list of sites that it fetched if `with_list`.
fn app(with_list: bool) -> Router {
    let state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(T0)),
        AlertDispatcher::new(),
    );
    if with_list {
        store_list(&state.db);
    }
    build_app(Arc::new(state))
}

/// Store a list with sites for adult content and gambling only.
fn store_list(db: &Database) {
    let source = |id: &str, categories: [&str; 2], entries, modified_at| {
        let sha256 = id.repeat(32);
        db.store_list_text(id, (&sha256, id), entries, T0)
            .expect("text");
        SourceFacts {
            id: id.to_owned(),
            categories: categories.map(str::to_owned).to_vec(),
            homepage: format!("https://{id}.test/<lists>"),
            licence: "GPL-3.0".to_owned(),
            entries,
            modified_at,
            fetched_at: T0,
            text_sha256: sha256,
        }
    };
    let sources = vec![
        source(
            "aa",
            ["adult", "explicit-video"],
            504_507,
            Some(T0 - 86_400),
        ),
        source("bb", ["gambling", "gambling"], 73_956, None),
    ];
    let categories = [
        ("adult", 504_507),
        ("explicit-video", 504_507),
        ("gambling", 73_956),
        ("social", 0),
    ];
    let facts = ListFacts {
        categories: categories.map(|(name, n)| (name.to_owned(), n)).into(),
        sources,
    };
    db.store_fetched_list(&LIST_DIGEST.repeat(32), b"list", &facts, &[], T0)
        .expect("list");
}

async fn send(method: &str, path: &str) -> (StatusCode, HeaderMap, String) {
    send_to(app(false), method, path).await
}

async fn send_to(app: Router, method: &str, path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf8");
    (parts.status, parts.headers, text)
}

fn quoted_after<'a>(text: &'a str, start: &'a str) -> impl Iterator<Item = &'a str> {
    text.split(start)
        .skip(1)
        .map(|rest| rest.split('"').next().expect("closing quote"))
}

/// What the page has for its script in the element `id`.
fn data_in(page: &str, id: &str) -> Value {
    let (_, rest) = page
        .split_once(&format!("<script id=\"{id}\" type=\"application/json\">"))
        .expect("the data");
    let (data, _) = rest.split_once("</script>").expect("the end");
    serde_json::from_str(data).expect("json")
}

/// The policy with all choices ticked, as `vigilctl init-policy --block` makes it, or with none.
fn tick(policy: &mut PolicyBundle, all: bool) {
    policy.safesearch.block_image_search = all;
    policy.safesearch.block_video_search = all;
    if !all {
        policy.categories.deny.clear();
        return;
    }
    for choice in BlockChoices::bundled().expect("choices").choices {
        for category in choice.categories {
            if !policy.categories.deny.contains(&category) {
                policy.categories.deny.push(category);
            }
        }
        if let Some(category) = choice.app_category {
            block_app_category(policy, category);
        }
    }
}

/// What `web/tests/starter-rules.test.mjs` checks the page's script against.
fn known_answers(profiles: &Value, choices: &Value, site_list: &Value) -> Value {
    let seed = [0x11; 32];
    let key = ModeratorKeypair::from_secret_bytes(&seed);
    let (user, random, time_zone) = ("usr_sam", "00ff00ff00ff00ff", "Europe/Oslo");
    let sign_all = |ticked: Option<bool>, list: Option<String>| -> Vec<Value> {
        StarterProfileKind::all()
            .into_iter()
            .map(|kind| {
                let id = format!("pol_{}_{T0}_{random}", kind.as_str());
                let mut policy = build_starter_policy(kind, id, user, None, T0, 90);
                if let Some(all) = ticked {
                    tick(&mut policy, all);
                }
                policy.categories.list_bundle_sha256.clone_from(&list);
                for schedule in &mut policy.apps.schedules {
                    time_zone.clone_into(&mut schedule.timezone);
                }
                json!({
                    "profile": kind.as_str(),
                    "envelope": sign_policy(&policy, &key).expect("signed"),
                })
            })
            .collect()
    };
    // The next version of rules that name an older list.
    let renewed_at = T0 + 80 * 86_400;
    let renewed: Vec<Value> = sign_all(Some(true), Some("aa".repeat(32)))
        .into_iter()
        .map(|old| {
            let payload = old["envelope"]["payload_jcs"].as_str().expect("text");
            let mut policy: PolicyBundle = serde_json::from_str(payload).expect("policy");
            policy.policy_id = format!("pol_{renewed_at}_{random}");
            policy.policy_version = 2;
            policy.issued_at = renewed_at;
            policy.not_before = renewed_at;
            policy.expires_at = renewed_at + 90 * 86_400;
            policy.categories.list_bundle_sha256 = Some(LIST_DIGEST.repeat(32));
            json!({
                "old": old["envelope"],
                "envelope": sign_policy(&policy, &key).expect("signed"),
            })
        })
        .collect();
    json!({
        "renewed_at": renewed_at,
        "renewed": renewed,
        "about": "The first rules that the page at /rules-setup signs. The key is public, so never use it.",
        "now": T0,
        "seed_hex": "11".repeat(32),
        "key_text": *moderator_key_text(&key),
        "user_id": user,
        "random": random,
        "time_zone": time_zone,
        "profiles": profiles,
        "choices": choices,
        "site_list": site_list,
        "signed": sign_all(None, None),
        "signed_with_all_choices": sign_all(Some(true), None),
        "signed_with_no_choice": sign_all(Some(false), None),
        "signed_with_list": sign_all(Some(true), Some(LIST_DIGEST.repeat(32))),
    })
}

#[tokio::test]
async fn the_page_has_the_profiles_and_known_answers_that_its_script_is_tested_with() {
    let (_, _, page) = send("GET", "/rules-setup").await;
    let profiles = data_in(&page, "starter-rules");
    let choices = data_in(&page, "rule-choices");
    assert_eq!(data_in(&page, "site-list"), Value::Null);
    let (_, _, with_list) = send_to(app(true), "GET", "/rules-setup").await;
    let site_list = data_in(&with_list, "site-list");
    let names: Vec<String> = starter_profile_catalog()
        .into_iter()
        .map(|p| p.name)
        .collect();
    let shown: Vec<&str> = profiles
        .as_array()
        .expect("a list")
        .iter()
        .map(|profile| profile["name"].as_str().expect("name"))
        .collect();
    assert_eq!(shown, names);

    let stored: Value =
        serde_json::from_str(include_str!("../testdata/starter_rules_kat.json")).expect("json");
    assert_eq!(known_answers(&profiles, &choices, &site_list), stored);
    let ids: Vec<&Value> = choices
        .as_array()
        .expect("a list")
        .iter()
        .map(|choice| &choice["id"])
        .collect();
    let bundled = BlockChoices::bundled().expect("choices").choices;
    assert_eq!(
        ids,
        bundled.iter().map(|choice| &choice.id).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn the_pages_may_load_their_own_files_and_send_nothing() {
    for path in PAGES {
        check_sends_nothing(path).await;
    }
}

async fn check_sends_nothing(path: &str) {
    let (status, headers, _) = send("GET", path).await;
    assert_eq!(status, StatusCode::OK);
    let (_, key_setup, _) = send("GET", "/key-setup").await;
    let policy = &headers[header::CONTENT_SECURITY_POLICY];
    assert_eq!(policy, key_setup[header::CONTENT_SECURITY_POLICY]);
    let policy = policy.to_str().expect("text");
    assert!(policy.starts_with("default-src 'none'; script-src 'self'; style-src 'self';"));
    assert!(!policy.contains("connect-src"));

    let (status, _, _) = send("POST", path).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn every_file_the_pages_need_is_served_and_checked_here() {
    let mut paths = PAGES.map(str::to_owned).to_vec();
    let mut next = 0;
    let mut scripts = 0;
    while let Some(path) = paths.get(next).cloned() {
        next += 1;
        let (status, headers, body) = send("GET", &path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let kind = headers[header::CONTENT_TYPE].to_str().expect("text");
        if PAGES.contains(&path.as_str()) {
            for file in quoted_after(&body, "src=\"").chain(quoted_after(&body, "href=\"")) {
                if !paths.iter().any(|path| path == file) {
                    paths.push(file.to_owned());
                }
            }
        }
        if !kind.starts_with("application/javascript") {
            continue;
        }
        scripts += 1;
        assert!(SCRIPTS.contains(&body.as_str()), "{path} is not in SCRIPTS");
        for import in quoted_after(&body, "from \"./") {
            let import = format!("/assets/{import}");
            if !paths.contains(&import) {
                paths.push(import);
            }
        }
    }
    assert_eq!(scripts, SCRIPTS.len());
}

#[test]
fn the_scripts_use_nothing_that_sends_or_stores() {
    for script in SCRIPTS {
        for name in [
            "fetch(",
            "XMLHttpRequest",
            "sendBeacon",
            "WebSocket",
            "EventSource",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "cookie",
            "location",
            "opener",
            "window.name",
            "window.open",
            "history",
            "clipboard",
            "BroadcastChannel",
            "import(",
            "postMessage",
            "console.",
            "innerHTML",
        ] {
            let is_copying = name == "clipboard" && script == COPY_TEXT;
            assert!(is_copying || !script.contains(name), "a script uses {name}");
        }
    }
}

/// One function writes to the clipboard and none reads it, and only the part that offers what was signed calls it.
#[test]
fn only_what_was_signed_can_be_copied() {
    assert_eq!(COPY_TEXT.matches(".clipboard").count(), 1);
    assert!(COPY_TEXT.contains("navigator.clipboard.writeText(source.textContent"));
    let signing_page = include_str!("../../../web/dist/signing-page.js");
    for script in SCRIPTS.into_iter().filter(|script| *script != COPY_TEXT) {
        assert!(!script.contains("execCommand"));
        assert_eq!(script.contains("copyText"), script == signing_page);
    }
    assert_eq!(signing_page.matches("copyText(").count(), 1);
    assert!(signing_page.contains("copyText(text,"));
    assert!(signing_page.contains("textEl(\"pre\", JSON.stringify(signed)"));
}

#[tokio::test]
async fn only_the_key_is_offered_to_a_password_manager() {
    let (_, _, page) = send("GET", "/rules-setup").await;
    let inputs: Vec<&str> = page
        .split("<input ")
        .skip(1)
        .map(|rest| rest.split_once('>').expect("end of the tag").0)
        .collect();
    let has = |input: &str, id: &str, autocomplete: &str| {
        input.contains(&format!("id=\"{id}\""))
            && input.contains(&format!("autocomplete=\"{autocomplete}\""))
    };
    let (_, _, renew) = send("GET", "/rules-renew").await;
    assert!(renew.contains("<form id=\"renew-form\" method=\"post\""));
    assert_eq!(
        renew.matches("autocomplete=\"current-password\"").count(),
        1
    );
    assert_eq!(renew.matches("type=\"password\"").count(), 1);

    let (_, _, pause) = send("GET", "/pause-sign").await;
    assert_eq!(pause.matches("<form ").count(), 1);
    assert!(pause.contains("<form id=\"pause-sign-form\" method=\"post\""));
    assert_eq!(pause.matches("<input ").count(), 3);
    assert_eq!(
        pause.matches("autocomplete=\"current-password\"").count(),
        1
    );
    assert_eq!(pause.matches("type=\"password\"").count(), 1);
    assert_eq!(pause.matches("autocomplete=\"off\"").count(), 1);

    for name in ["release-sign", "holders-sign"] {
        let (_, _, page) = send("GET", &format!("/{name}")).await;
        assert_eq!(page.matches("<form ").count(), 1);
        assert!(page.contains(&format!("<form id=\"{name}-form\" method=\"post\"")));
        assert_eq!(page.matches("<input ").count(), 4);
        assert_eq!(page.matches("autocomplete=\"current-password\"").count(), 1);
        assert_eq!(page.matches("type=\"password\"").count(), 1);
        assert_eq!(page.matches("autocomplete=\"off\"").count(), 2);
    }

    assert_eq!(inputs.len(), 3);
    assert!(has(inputs[0], "sign-person", "off"));
    assert!(has(inputs[1], "sign-key-name", "username"));
    assert!(has(inputs[2], "sign-key", "current-password"));
    assert!(inputs[2].contains("type=\"password\""));
    assert_eq!(page.matches("<form ").count(), 1);
    assert!(page.contains("<form id=\"sign-form\" method=\"post\""));
}

/// The script says it of a choice only if it is not so for all of them.
#[tokio::test]
async fn the_page_says_above_the_choices_what_holds_for_all_of_them() {
    let (_, _, page) = send("GET", "/rules-setup").await;
    let (above, _) = page
        .split_once("<div id=\"sign-choices\">")
        .expect("the choices");
    for text in [
        "<strong>No website of a kind, such as adult sites, is blocked yet.</strong>",
        "Only Linux computers and Android phones with Vigil block the websites on the list.",
    ] {
        assert!(above.contains(text), "missing: {text}");
    }
}

#[tokio::test]
async fn the_pages_name_the_file_that_their_script_saves() {
    for (page, file) in [
        ("pause-sign", "vigil-pause.signed.json"),
        ("release-sign", "vigil-release.signed.json"),
        ("holders-sign", "vigil-key-holders.signed.json"),
    ] {
        let (_, _, html) = send("GET", &format!("/{page}")).await;
        assert!(html.contains(&format!("The file is called <code>{file}</code>")));
        let (_, _, js) = send("GET", &format!("/assets/{page}.js")).await;
        assert!(js.contains(&format!("\"{file}\"")), "{page}");
    }
}

/// What `web/tests/sign-pause.test.mjs` checks the script of the page for a pause against.
fn known_pauses() -> Value {
    let key = ModeratorKeypair::from_secret_bytes(&[0x11; 32]);
    let random = "00ff00ff00ff00ff";
    let signed: Vec<Value> = [
        (900, "A download"),
        (1800, "Sam's \"big\" file: 4 GB \\ <b> \u{f8} \u{1f642}"),
        (3600, "\u{5b66}\u{6821}"),
    ]
    .into_iter()
    .map(|(seconds, reason)| {
        let grant = UnlockGrant {
            grant_id: format!("grt_{T0}_{random}"),
            device_id: "dev_laptop".to_owned(),
            issued_by_moderator_id: "mod_ally".to_owned(),
            scope: GrantScope::PauseFiltering,
            reason: reason.to_owned(),
            not_before: T0,
            expires_at: T0 + seconds,
            single_use: false,
        };
        let envelope = sign_grant(&grant, &key).expect("signed");
        let verified = verify_grant(&envelope, key.public_key()).expect("verified");
        assert_eq!(verified.grant, grant);
        json!({ "seconds": seconds, "reason": reason, "envelope": envelope })
    })
    .collect();
    json!({
        "about": "The pauses that the page at /pause-sign signs. The key is public, so never use it.",
        "now": T0,
        "key_text": *moderator_key_text(&key),
        "key_id": key.key_id(),
        "device_id": "dev_laptop",
        "moderator_id": "mod_ally",
        "random": random,
        "signed": signed,
    })
}

#[test]
fn the_page_for_a_pause_signs_what_vigil_core_signs() {
    let stored: Value =
        serde_json::from_str(include_str!("../testdata/pause_kat.json")).expect("json");
    let known = known_pauses();
    assert!(known == stored, "pause_kat.json should be:\n{known:#}");
}

/// What `web/tests/sign-release.test.mjs` checks the script of the page for a release against.
fn known_releases() -> Value {
    let [first, second, third] =
        [0x11, 0x22, 0x33].map(|byte| ModeratorKeypair::from_secret_bytes(&[byte; 32]));
    let keys = || {
        [&first, &second, &third]
            .map(|key| key.public_key().clone())
            .to_vec()
    };
    let random = "00ff00ff00ff00ff";
    let device = "dev_laptop";
    let of_device = ReleaseKeyHolders::at_enrollment(keys(), 2).expect("holders");
    let three = ReleaseKeyHolders::at_enrollment(keys(), 3).expect("holders");
    // Of a device that only Apple's device management protects.
    let managed = ReleaseKeyHolders::without_device(keys()).expect("holders");
    let signed: Vec<Value> = [
        (&of_device, "The computer is sold"),
        (&three, "Sam's \"old\" one: 4 GB \\ <b> \u{f8} \u{1f642}"),
        (&managed, "\u{5b66}\u{6821}"),
    ]
    .into_iter()
    .map(|(holders, reason)| {
        let release = ReleaseGrant {
            release_id: format!("rel_{T0}_{random}"),
            device_id: device.to_owned(),
            holders_version: holders.version(),
            threshold: holders.threshold(),
            reason: reason.to_owned(),
            // The times that `vigilctl sign-release` gives it, if nothing else is asked for.
            not_before: T0 - 300,
            expires_at: T0 + 3 * 86_400,
        };
        let one = release.sign(&first).expect("signed");
        let mut two = one.clone();
        two.add_signature(CosignedKind::Release, &second)
            .expect("cosigned");
        let mut all = two.clone();
        all.add_signature(CosignedKind::Release, &third)
            .expect("cosigned");
        assert!(matches!(
            verify_release(&one, holders, device, T0),
            Err(ReleaseError::NotEnoughSignatures { have: 1, .. })
        ));
        let verified = verify_release(&all, holders, device, T0).expect("verified");
        assert_eq!(verified, release);
        json!({
            "holders_version": holders.version(),
            "threshold": holders.threshold(),
            "reason": reason,
            "signed_by_one": one,
            "signed_by_two": two,
        })
    })
    .collect();
    let key = |key: &ModeratorKeypair| json!({ "key_text": *moderator_key_text(key), "key_id": key.key_id() });
    json!({
        "about": "The releases that the page at /release-sign signs. The keys are public, so never use them.",
        "now": T0,
        "keys": [key(&first), key(&second)],
        "device_id": device,
        "user_id": "usr_sam",
        "random": random,
        "signed": signed,
    })
}

#[test]
fn the_page_for_a_release_signs_what_vigil_core_signs() {
    let stored: Value =
        serde_json::from_str(include_str!("../testdata/release_sign_kat.json")).expect("json");
    let known = known_releases();
    assert!(
        known == stored,
        "release_sign_kat.json should be:\n{known:#}"
    );
}
