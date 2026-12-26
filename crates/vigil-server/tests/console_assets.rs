//! The console page loads only files that this server serves.

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;
use vigil_core::ServerKeypair;
use vigil_server::clock::ManualServerClock;
use vigil_server::db::Database;
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, build_app, generate_master_key};

async fn get(path: &str) -> (StatusCode, String, String) {
    let state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(1_797_600_000)),
        AlertDispatcher::new(),
    );
    let request = Request::get(path).body(Body::empty()).expect("request");
    let response = build_app(Arc::new(state))
        .oneshot(request)
        .await
        .expect("response");
    let status = response.status();
    let kind = response.headers()[header::CONTENT_TYPE]
        .to_str()
        .expect("text")
        .to_owned();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        kind,
        String::from_utf8(body.to_vec()).expect("utf8"),
    )
}

fn quoted_after<'a>(text: &'a str, start: &'a str) -> impl Iterator<Item = &'a str> {
    text.split(start)
        .skip(1)
        .map(|rest| rest.split('"').next().expect("closing quote"))
}

#[tokio::test]
async fn every_file_of_the_console_comes_from_this_server() {
    let (_, _, console) = get("/").await;
    let (_, _, request_page) = get("/request/req_1").await;
    let mut paths: Vec<String> = [&console, &request_page]
        .into_iter()
        .flat_map(|page| quoted_after(page, "src=\"").chain(quoted_after(page, "href=\"")))
        .map(str::to_owned)
        .collect();
    assert!(paths.contains(&"/assets/favicon.svg".to_owned()));

    let mut next = 0;
    while let Some(path) = paths.get(next).cloned() {
        next += 1;
        assert!(path.starts_with('/') && !path.starts_with("//"), "{path}");
        let (status, _, body) = get(&path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for import in quoted_after(&body, "from \"./") {
            let import = format!("/assets/{import}");
            if !paths.contains(&import) {
                paths.push(import);
            }
        }
    }
    assert!(paths.contains(&"/assets/passcode.js".to_owned()));
    assert!(paths.contains(&"/assets/request-details.js".to_owned()));
}

#[tokio::test]
async fn the_icon_is_served_where_browsers_look_for_it() {
    for path in ["/assets/favicon.svg", "/favicon.ico"] {
        let (status, kind, body) = get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(kind, "image/svg+xml");
        assert!(body.starts_with("<svg "));
    }
}
