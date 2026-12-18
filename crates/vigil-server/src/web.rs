//! Embedded static assets for the Moderator Admin Portal & Transparent User View (`web/dist/`).

use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

const INDEX_HTML: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/app.js");
const STYLES_CSS: &str = include_str!("../../../web/dist/styles.css");

/// Serve the single-page Moderator & Transparent User Portal HTML.
pub async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

/// Serve the compiled TypeScript frontend bundle.
pub async fn app_js() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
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
