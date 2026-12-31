//! The key setup page: it is served with a policy that lets it send nothing, and its inputs suit
//! password managers.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use tower::ServiceExt;
use vigil_core::ServerKeypair;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

const PAGE: &str = include_str!("../../../web/dist/key-setup.html");
const SCRIPTS: [&str; 3] = [
    include_str!("../../../web/dist/key-setup.js"),
    include_str!("../../../web/dist/key-text.js"),
    include_str!("../../../web/dist/copy-text.js"),
];

fn app() -> Router {
    let state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(1_797_600_000)),
        AlertDispatcher::new(),
    );
    build_app(Arc::new(state))
}

async fn send(method: &str, path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .expect("request");
    let response = app().oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf8");
    (parts.status, parts.headers, text)
}

fn opening_tags(element: &str) -> Vec<&'static str> {
    PAGE.split(&format!("<{element} "))
        .skip(1)
        .map(|rest| rest.split_once('>').expect("end of the tag").0)
        .collect()
}

fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    format!(" {tag}")
        .find(&format!(" {name}=\""))
        .and_then(|start| tag[start..].split('"').nth(1))
        .unwrap_or_default()
}

#[tokio::test]
async fn the_page_may_load_its_own_files_and_send_nothing() {
    let (status, headers, body) = send("GET", "/key-setup").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, PAGE);

    let policy = headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("text");
    let directives: Vec<&str> = policy.split("; ").collect();
    assert_eq!(
        directives,
        [
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            "form-action 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        ]
    );
}

#[tokio::test]
async fn every_file_the_page_needs_is_served() {
    let page_files = ["src=\"", "href=\""]
        .iter()
        .flat_map(|start| PAGE.split(start).skip(1))
        .map(|rest| rest.split('"').next().expect("end of the path").to_owned());
    let imports = SCRIPTS
        .iter()
        .flat_map(|script| script.split("from \"./").skip(1))
        .map(|rest| format!("/assets/{}", rest.split('"').next().expect("end")));
    let paths: Vec<String> = page_files.chain(imports).collect();
    assert!(paths.contains(&"/assets/key-text.js".to_owned()));
    for path in paths {
        let (status, headers, _) = send("GET", &path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let is_script = std::path::Path::new(&path)
            .extension()
            .is_some_and(|e| e == "js");
        let kind = headers[header::CONTENT_TYPE].to_str().expect("text");
        assert_eq!(kind.starts_with("application/javascript"), is_script);
    }
}

#[tokio::test]
async fn the_server_takes_nothing_back_from_the_page() {
    let (status, _, _) = send("POST", "/key-setup").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[test]
fn the_scripts_use_nothing_that_sends_or_stores() {
    for script in SCRIPTS {
        for name in [
            "fetch",
            "XMLHttpRequest",
            "sendBeacon",
            "WebSocket",
            "EventSource",
            "localStorage",
            "sessionStorage",
            "indexedDB",
            "cookie",
            "location",
            "postMessage",
            "console.",
        ] {
            assert!(!script.contains(name), "a script uses {name}");
        }
    }
}

#[test]
fn every_input_says_what_it_holds() {
    let inputs: Vec<[&str; 4]> = opening_tags("input")
        .into_iter()
        .map(|tag| ["id", "name", "type", "autocomplete"].map(|name| attribute(tag, name)))
        .collect();
    assert_eq!(
        inputs,
        [
            ["key-label", "key_label", "text", "off"],
            ["save-username", "username", "text", "username"],
            ["save-password", "password", "password", "new-password"],
            ["confirm-username", "username", "text", "username"],
            [
                "confirm-password",
                "password",
                "password",
                "current-password"
            ],
            ["confirm-show", "", "checkbox", ""],
        ]
    );
    for form in opening_tags("form") {
        assert_eq!(attribute(form, "method"), "post", "<form {form}>");
    }
}
