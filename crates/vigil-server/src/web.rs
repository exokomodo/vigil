//! Embedded static assets for the Moderator Admin Portal & Transparent User View (`web/dist/`).

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

const INDEX_HTML: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/app.js");
const KEY_SETUP_HTML: &str = include_str!("../../../web/dist/key-setup.html");
const KEY_SETUP_JS: &str = include_str!("../../../web/dist/key-setup.js");
const KEY_TEXT_JS: &str = include_str!("../../../web/dist/key-text.js");
const KEY_CHECKS_JS: &str = include_str!("../../../web/dist/key-checks.js");
const LAST_BACKUP_JS: &str = include_str!("../../../web/dist/last-backup.js");
const PASSCODE_JS: &str = include_str!("../../../web/dist/passcode.js");
const STATUS_JS: &str = include_str!("../../../web/dist/status.js");
const TABS_JS: &str = include_str!("../../../web/dist/tabs.js");
const HELD_PASSCODES_JS: &str = include_str!("../../../web/dist/held-passcodes.js");
const FAILURE_MESSAGES_JS: &str = include_str!("../../../web/dist/failure-messages.js");
const CLOSE_SETUP_JS: &str = include_str!("../../../web/dist/close-setup.js");
const DEVICE_NAMES_JS: &str = include_str!("../../../web/dist/device-names.js");
const ANSWER_REQUEST_JS: &str = include_str!("../../../web/dist/answer-request.js");
const ADD_DEVICE_JS: &str = include_str!("../../../web/dist/add-device.js");
const RELEASE_KEYS_JS: &str = include_str!("../../../web/dist/release-keys.js");
const ALERT_CHANNELS_JS: &str = include_str!("../../../web/dist/alert-channels.js");
const BLOCK_CHOICES_JS: &str = include_str!("../../../web/dist/block-choices.js");
const BLOCK_SUGGESTIONS_JS: &str = include_str!("../../../web/dist/block-suggestions.js");
const ASK_ACCESS_JS: &str = include_str!("../../../web/dist/ask-access.js");
const PUBLISH_RULES_JS: &str = include_str!("../../../web/dist/publish-rules.js");
const RELEASE_DEVICE_JS: &str = include_str!("../../../web/dist/release-device.js");
const RELEASE_TEXT_JS: &str = include_str!("../../../web/dist/release-text.js");
const RULE_CHANGES_JS: &str = include_str!("../../../web/dist/rule-changes.js");
const GRANT_TEXT_JS: &str = include_str!("../../../web/dist/grant-text.js");
const APPROVE_PANEL_JS: &str = include_str!("../../../web/dist/approve-panel.js");
const READABLE_JS: &str = include_str!("../../../web/dist/readable.js");
const TABLE_SCROLL_JS: &str = include_str!("../../../web/dist/table-scroll.js");
const TAB_URL_JS: &str = include_str!("../../../web/dist/tab-url.js");
const REQUEST_PAGE_HTML: &str = include_str!("../../../web/dist/request.html");
const REQUEST_PAGE_JS: &str = include_str!("../../../web/dist/request-page.js");
const ORGANIZATION_JS: &str = include_str!("../../../web/dist/organization.js");
const OPERATOR_HTML: &str = include_str!("../../../web/dist/operator.html");
const OPERATOR_JS: &str = include_str!("../../../web/dist/operator.js");
const OPERATOR_STATUS_JS: &str = include_str!("../../../web/dist/operator-status.js");
const REQUEST_DETAILS_JS: &str = include_str!("../../../web/dist/request-details.js");
const SERVER_REQUEST_JS: &str = include_str!("../../../web/dist/server-request.js");
const GRANT_PICKUP_JS: &str = include_str!("../../../web/dist/grant-pickup.js");
const ELEMENTS_JS: &str = include_str!("../../../web/dist/elements.js");
const FAVICON_SVG: &str = include_str!("../../../web/dist/favicon.svg");
const FINDINGS_JS: &str = include_str!("../../../web/dist/findings.js");
const PAUSES_JS: &str = include_str!("../../../web/dist/pauses.js");
const DEVICE_ENROLLER_JS: &str = include_str!("../../../web/dist/device-enroller.js");
const RECORD_VIEWS_JS: &str = include_str!("../../../web/dist/record-views.js");
const TIME_USE_JS: &str = include_str!("../../../web/dist/time-use.js");
const SESSION_FORMS_JS: &str = include_str!("../../../web/dist/session-forms.js");
const STYLES_CSS: &str = include_str!("../../../web/dist/styles.css");

/// The console loads its own scripts, style and icon, and talks to this server only.
const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// For every response that is not a page. A browser that shows one as a page loads and runs nothing.
const NO_PAGE_CSP: &str =
    "default-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Add the headers that tell a browser how to treat a response. A policy that a handler set stays.
///
/// `Strict-Transport-Security` is missing because this server speaks plain HTTP: the proxy that ends
/// TLS sends it.
pub async fn with_security_headers(mut response: Response) -> Response {
    const HEADERS: [(HeaderName, &str); 3] = [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ];
    let headers = response.headers_mut();
    for (name, value) in HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(NO_PAGE_CSP));
    response
}

/// Serve the single-page Moderator & Transparent User Portal HTML.
pub async fn index() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, CONSOLE_CSP)],
        Html(INDEX_HTML),
    )
        .into_response()
}

/// Serve the page for one access request. It is the same for every ID: the page asks for the request itself,
/// with the session of the moderator, so opening the address says nothing about whether the request exists.
pub async fn request_page() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, CONSOLE_CSP)],
        Html(REQUEST_PAGE_HTML),
    )
        .into_response()
}

/// Serve the page for whoever runs the server. It holds nothing until an operator signs in on it.
pub async fn operator_page() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, CONSOLE_CSP)],
        Html(OPERATOR_HTML),
    )
        .into_response()
}

/// Serve the script of the page for whoever runs the server.
pub async fn operator_js() -> Response {
    script(OPERATOR_JS)
}

/// Serve the module that words the state of the server.
pub async fn operator_status_js() -> Response {
    script(OPERATOR_STATUS_JS)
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

/// Serve the module for key check-ups.
pub async fn key_checks_js() -> Response {
    script(KEY_CHECKS_JS)
}

/// Serve the module that says when the last backup was made.
pub async fn last_backup_js() -> Response {
    script(LAST_BACKUP_JS)
}

/// Serve the module that shows a moderator their organization.
pub async fn organization_js() -> Response {
    script(ORGANIZATION_JS)
}

/// Serve the module that shows and announces status messages.
pub async fn status_js() -> Response {
    script(STATUS_JS)
}

/// Serve the module that maps keys to tabs.
pub async fn tabs_js() -> Response {
    script(TABS_JS)
}

/// Serve the module that words failed requests.
pub async fn failure_messages_js() -> Response {
    script(FAILURE_MESSAGES_JS)
}

/// Serve the module that sends a moderator's answer to an access request.
pub async fn answer_request_js() -> Response {
    script(ANSWER_REQUEST_JS)
}

/// Serve the module that closes the entry of a setup that never finished.
pub async fn close_setup_js() -> Response {
    script(CLOSE_SETUP_JS)
}

/// Serve the module that names devices.
pub async fn device_names_js() -> Response {
    script(DEVICE_NAMES_JS)
}

/// Serve the module with which a user asks for access and sees their requests.
pub async fn ask_access_js() -> Response {
    script(ASK_ACCESS_JS)
}

/// Serve the module that adds a person and writes the settings of a new device.
pub async fn add_device_js() -> Response {
    script(ADD_DEVICE_JS)
}

/// Serve the module that says who can release a device.
pub async fn release_keys_js() -> Response {
    script(RELEASE_KEYS_JS)
}

/// Serve the module that shows, tests and sets up where a moderator's alerts go.
pub async fn alert_channels_js() -> Response {
    script(ALERT_CHANNELS_JS)
}

/// Serve the module with the plain words for what can be blocked.
pub async fn block_choices_js() -> Response {
    script(BLOCK_CHOICES_JS)
}

/// Serve the module with which a user suggests what to block, and a moderator answers.
pub async fn block_suggestions_js() -> Response {
    script(BLOCK_SUGGESTIONS_JS)
}

/// Serve the module that publishes signed rules and the list of sites that they name.
pub async fn publish_rules_js() -> Response {
    script(PUBLISH_RULES_JS)
}

/// Serve the module with which moderators ask for the release of a device, and sign it.
pub async fn release_device_js() -> Response {
    script(RELEASE_DEVICE_JS)
}

/// Serve the module that says how the release of a device stands and checks a pasted one.
pub async fn release_text_js() -> Response {
    script(RELEASE_TEXT_JS)
}

/// Serve the module that shows a user what each version of their rules changed.
pub async fn rule_changes_js() -> Response {
    script(RULE_CHANGES_JS)
}

/// Serve the module that checks a pasted grant and writes the command that signs one.
pub async fn grant_text_js() -> Response {
    script(GRANT_TEXT_JS)
}

/// Serve the module in which a moderator pastes a signed grant.
pub async fn approve_panel_js() -> Response {
    script(APPROVE_PANEL_JS)
}

/// Serve the module that puts times, IDs and event details into words.
pub async fn readable_js() -> Response {
    script(READABLE_JS)
}

/// Serve the module that shows when a table has more columns than fit.
pub async fn table_scroll_js() -> Response {
    script(TABLE_SCROLL_JS)
}

/// Serve the module that keeps the open tab in the address.
pub async fn tab_url_js() -> Response {
    script(TAB_URL_JS)
}

/// Serve the icon that browsers show for the console.
pub async fn favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG).into_response()
}

/// Serve the module that describes cross-check findings.
pub async fn findings_js() -> Response {
    script(FINDINGS_JS)
}

/// Serve the module that describes pauses and travel windows.
pub async fn pauses_js() -> Response {
    script(PAUSES_JS)
}

/// Serve the module that says when moderators opened a user's record.
pub async fn record_views_js() -> Response {
    script(RECORD_VIEWS_JS)
}

/// Serve the module that says who enrolled a device.
pub async fn device_enroller_js() -> Response {
    script(DEVICE_ENROLLER_JS)
}

/// Serve the module that shows a week of time use.
pub async fn time_use_js() -> Response {
    script(TIME_USE_JS)
}

/// Serve the module that shows either sign-in forms or active session controls.
pub async fn session_forms_js() -> Response {
    script(SESSION_FORMS_JS)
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

const KEY_SETUP_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

/// Serve the page on which a moderator creates a signing key.
///
/// Its content security policy lets the page load its own script and style and send nothing, so the
/// private key cannot leave the browser in a request or a form.
pub async fn key_setup() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(KEY_SETUP_HTML),
    )
        .into_response()
}

/// Serve the compiled script of the key setup page.
pub async fn key_setup_js() -> Response {
    script(KEY_SETUP_JS)
}

/// Serve the compiled script that reads and writes the text form of a signing key.
pub async fn key_text_js() -> Response {
    script(KEY_TEXT_JS)
}

/// Serve the script of the page for one access request.
pub async fn request_page_js() -> Response {
    script(REQUEST_PAGE_JS)
}

/// Serve the module that puts an access request and its answer into words.
pub async fn request_details_js() -> Response {
    script(REQUEST_DETAILS_JS)
}

/// Serve the module that sends requests to this server.
pub async fn server_request_js() -> Response {
    script(SERVER_REQUEST_JS)
}

/// Serve the module that says whether a device has a grant.
pub async fn grant_pickup_js() -> Response {
    script(GRANT_PICKUP_JS)
}

/// Serve the module that creates elements from plain text.
pub async fn elements_js() -> Response {
    script(ELEMENTS_JS)
}
