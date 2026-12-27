//! The page that says where the fetched lists of sites come from and under which licences, and offers their original
//! texts. Whoever gets a compiled list from this server is entitled to both under the GPL.
//!
//! It is public, because a device gets the list without anybody signing in. It says nothing about a user.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use vigil_core::{utc_date_text, validate_sha256_hex};

use crate::AppState;
use crate::api::ApiError;
use crate::db::FetchedList;
use crate::dns_gateway::{Client, query_source};
use crate::notify::html_escape;
use crate::rate_limit::RateLimit;

/// The texts and lists are large, so a stranger may not fetch them again and again.
pub(crate) const LIST_TEXT_LIMIT: RateLimit = RateLimit {
    max_requests: 30,
    window_secs: 3_600,
};

const GPL_3: &str = include_str!("../licences/GPL-3.0.txt");

const LIST_PAGE_CSP: &str = "default-src 'none'; style-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/lists", get(page))
        .route("/lists/gpl-3.0.txt", get(gpl_3))
        .route("/lists/texts/{sha256}", get(text))
        .route("/lists/compiled/{sha256}", get(compiled))
}

async fn page(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let kept = state.db.fetched_lists()?;
    let mut body = String::new();
    if kept.is_empty() {
        body.push_str("<p>This server has fetched no lists.</p>");
    }
    for (list, was_replaced) in &kept {
        write_list(&mut body, list, *was_replaced);
    }
    let page = include_str!("list_page.html").replace("<!-- LISTS -->", &body);
    Ok((
        [(header::CONTENT_SECURITY_POLICY, LIST_PAGE_CSP)],
        Html(page),
    )
        .into_response())
}

fn write_list(body: &mut String, list: &FetchedList, was_replaced: bool) {
    let made_at = utc_date_text(list.made_at);
    let title = if was_replaced {
        format!("Older list, made {made_at}")
    } else {
        format!("Newest list, made {made_at}")
    };
    // Writing to a string cannot fail.
    let _ = write!(
        body,
        "<section class=\"card\"><h2>{title}</h2><p class=\"muted\">Its digest is <code class=\"key-text\">{}</code></p>",
        html_escape(&list.sha256)
    );
    let _ = write!(
        body,
        "<p><a href=\"/lists/compiled/{}\">Save this list</a> to compare it with one of your own</p>",
        html_escape(&list.sha256)
    );
    for source in &list.facts.sources {
        let changed = source.modified_at.map_or_else(
            || "The publisher does not say when it was last changed".to_owned(),
            |at| format!("Last changed by the publisher {}", utc_date_text(at)),
        );
        let _ = write!(
            body,
            "<h3>{id}</h3><p>For: {categories}. {entries} sites. {changed}. Fetched {fetched}.</p>\
             <p>From <a href=\"{homepage}\" rel=\"noreferrer\">{homepage}</a>, under the licence {licence}. \
             <a href=\"/lists/texts/{text}\">Original text</a></p>",
            id = html_escape(&source.id),
            categories = html_escape(&source.categories.join(", ")),
            entries = source.entries,
            fetched = utc_date_text(source.fetched_at),
            homepage = html_escape(&source.homepage),
            licence = html_escape(&source.licence),
            text = html_escape(&source.text_sha256),
        );
    }
    body.push_str("</section>");
}

async fn gpl_3() -> &'static str {
    GPL_3
}

/// The original text of a list that this server still gives to devices, as a file to save.
async fn text(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
    client: Client,
) -> Result<Response, ApiError> {
    let sha256 = allowed_digest(&state, &sha256, &client)?;
    let text = state
        .db
        .list_text(&sha256)?
        .ok_or_else(|| ApiError::NotFound("this server has no such text".to_owned()))?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"list.txt\""),
        )],
        text,
    )
        .into_response())
}

/// A list that this server made, as `vigilctl compare-lists` reads it. One that a moderator uploaded is not public, so
/// it is not found here.
async fn compiled(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
    client: Client,
) -> Result<Response, ApiError> {
    let sha256 = allowed_digest(&state, &sha256, &client)?;
    let list = state
        .db
        .fetched_list_bytes(&sha256)?
        .ok_or_else(|| ApiError::NotFound("this server made no such list".to_owned()))?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"server-lists.blk\""),
            ),
        ],
        list,
    )
        .into_response())
}

/// The digest that a download asks for, in lowercase, if its address may download more.
fn allowed_digest(state: &AppState, sha256: &str, client: &Client) -> Result<String, ApiError> {
    validate_sha256_hex(sha256).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    if !state
        .list_text_limiter
        .allow(query_source(client), state.clock.now_unix_ts())
    {
        return Err(ApiError::TooManyRequests(
            "too many downloads from this address; try again in an hour".to_owned(),
        ));
    }
    Ok(sha256.to_ascii_lowercase())
}
