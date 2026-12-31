//! Every response tells the browser not to frame it, guess its type, pass on its address or load
//! anything from elsewhere.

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

fn app() -> Router {
    let state = AppState::with_components(
        Database::open_in_memory(generate_master_key()).expect("db"),
        ServerKeypair::generate(),
        Arc::new(ManualServerClock::new(1_797_600_000)),
        AlertDispatcher::new(),
    );
    build_app(Arc::new(state))
}

async fn get(path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::get(path).body(Body::empty()).expect("request");
    let response = app().oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (parts.status, parts.headers, text)
}

fn directives(headers: &HeaderMap) -> Vec<&str> {
    let policies: Vec<_> = headers
        .get_all(header::CONTENT_SECURITY_POLICY)
        .iter()
        .collect();
    assert_eq!(policies.len(), 1);
    policies[0].to_str().expect("text").split("; ").collect()
}

#[tokio::test]
async fn every_kind_of_response_has_the_headers() {
    for (path, expected) in [
        ("/", StatusCode::OK),
        ("/key-setup", StatusCode::OK),
        ("/rules-setup", StatusCode::OK),
        ("/rules-renew", StatusCode::OK),
        ("/pause-sign", StatusCode::OK),
        ("/release-sign", StatusCode::OK),
        ("/holders-sign", StatusCode::OK),
        ("/request/req_1", StatusCode::OK),
        ("/operator", StatusCode::OK),
        ("/invitation", StatusCode::OK),
        ("/assets/app.js", StatusCode::OK),
        ("/assets/styles.css", StatusCode::OK),
        ("/assets/favicon.svg", StatusCode::OK),
        ("/api/v1/health", StatusCode::OK),
        ("/api/v1/mod/dashboard", StatusCode::UNAUTHORIZED),
        ("/api/v1/mod/login", StatusCode::METHOD_NOT_ALLOWED),
        ("/dns-query", StatusCode::BAD_REQUEST),
        ("/no-such-page", StatusCode::NOT_FOUND),
    ] {
        let (status, headers, _) = get(path).await;
        assert_eq!(status, expected, "{path}");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer", "{path}");
        let policy = directives(&headers);
        for directive in [
            "default-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        ] {
            assert!(policy.contains(&directive), "{path}: {directive}");
        }
        assert!(
            !headers.contains_key(header::STRICT_TRANSPORT_SECURITY),
            "{path}"
        );
    }
}

#[tokio::test]
async fn the_console_may_use_this_server_only() {
    for (path, script) in [
        ("/", include_str!("../../../web/dist/app.js")),
        (
            "/request/req_1",
            include_str!("../../../web/dist/request-page.js"),
        ),
        ("/operator", include_str!("../../../web/dist/operator.js")),
        (
            "/invitation",
            include_str!("../../../web/dist/invitation-page.js"),
        ),
    ] {
        let (_, headers, page) = get(path).await;
        assert_eq!(
            directives(&headers),
            [
                "default-src 'none'",
                "script-src 'self'",
                "style-src 'self'",
                "img-src 'self'",
                "connect-src 'self'",
                "form-action 'self'",
                "base-uri 'none'",
                "frame-ancestors 'none'",
            ]
        );
        // The policy blocks inline code and styles, so the page must not depend on any.
        for text in [page.as_str(), script] {
            for inline in ["<style", " style=\"", " onclick=\"", "<script>"] {
                assert!(!text.contains(inline), "{path}: {inline}");
            }
        }
    }
}

// The text on the page comes from the person who asks, and the page holds the moderator's session.
#[test]
fn the_pages_outside_the_console_never_read_text_as_html() {
    for script in [
        include_str!("../../../web/dist/request-page.js"),
        include_str!("../../../web/dist/request-details.js"),
        include_str!("../../../web/dist/grant-pickup.js"),
        include_str!("../../../web/dist/approve-panel.js"),
        include_str!("../../../web/dist/answer-request.js"),
        include_str!("../../../web/dist/sign-pause.js"),
        include_str!("../../../web/dist/signing.js"),
        include_str!("../../../web/dist/elements.js"),
        include_str!("../../../web/dist/operator.js"),
        include_str!("../../../web/dist/operator-setup.js"),
        include_str!("../../../web/dist/operator-status.js"),
        include_str!("../../../web/dist/operator-invitations.js"),
        include_str!("../../../web/dist/ally-invitations.js"),
        include_str!("../../../web/dist/invitation-page.js"),
        include_str!("../../../web/dist/accept-invitation.js"),
        include_str!("../../../web/dist/new-account.js"),
        include_str!("../../../web/dist/copy-text.js"),
    ] {
        for name in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
        ] {
            assert!(!script.contains(name), "{name}");
        }
    }
}

#[tokio::test]
async fn a_response_that_is_not_a_page_may_load_nothing() {
    for path in ["/api/v1/health", "/assets/app.js", "/no-such-page"] {
        let (_, headers, _) = get(path).await;
        assert_eq!(
            directives(&headers),
            [
                "default-src 'none'",
                "form-action 'none'",
                "base-uri 'none'",
                "frame-ancestors 'none'",
            ],
            "{path}"
        );
    }
}
