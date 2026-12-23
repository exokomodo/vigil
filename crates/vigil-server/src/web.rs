//! Embedded static assets for the Moderator Admin Portal & Transparent User View (`web/dist/`).

use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

const INDEX_HTML: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/app.js");
const PASSCODE_JS: &str = include_str!("../../../web/dist/passcode.js");
const HELD_PASSCODES_JS: &str = include_str!("../../../web/dist/held-passcodes.js");
const STYLES_CSS: &str = include_str!("../../../web/dist/styles.css");

/// Serve the single-page Moderator & Transparent User Portal HTML.
pub async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

/// Serve the compiled TypeScript frontend bundle.
pub async fn app_js() -> Response {
    script(APP_JS)
}

/// Serve the module that creates passcodes in the browser.
pub async fn passcode_js() -> Response {
    script(PASSCODE_JS)
}

/// Serve the module that guides a moderator through holding a passcode.
pub async fn held_passcodes_js() -> Response {
    script(HELD_PASSCODES_JS)
}

fn script(source: &'static str) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        source,
    )
        .into_response()
}

/// Serve the portal stylesheet.
pub async fn styles_css() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
        .into_response()
}
