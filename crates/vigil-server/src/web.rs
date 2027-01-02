//! Embedded static assets for the Moderator Admin Portal & Transparent User View (`web/dist/`).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use serde::Serialize;
use vigil_core::{
    AppSchedule, StarterProfileKind, block_app_category, build_starter_policy,
    starter_profile_catalog,
};

use crate::AppState;
use crate::api::{ApiError, BlockChoiceResp, block_choices};
use crate::db::FetchedList;
use crate::list_fetch::ListFacts;

const INDEX_HTML: &str = include_str!("../../../web/dist/index.html");
const APP_JS: &str = include_str!("../../../web/dist/app.js");
const KEY_SETUP_HTML: &str = include_str!("../../../web/dist/key-setup.html");
const KEY_SETUP_JS: &str = include_str!("../../../web/dist/key-setup.js");
const RULES_SETUP_HTML: &str = include_str!("../../../web/dist/rules-setup.html");
const RULES_RENEW_HTML: &str = include_str!("../../../web/dist/rules-renew.html");
const RULES_RENEW_JS: &str = include_str!("../../../web/dist/rules-renew.js");
const RENEW_RULES_JS: &str = include_str!("../../../web/dist/renew-rules.js");
const RULES_SETUP_JS: &str = include_str!("../../../web/dist/rules-setup.js");
const STARTER_RULES_JS: &str = include_str!("../../../web/dist/starter-rules.js");
const MODERATORS_JS: &str = include_str!("../../../web/dist/moderators.js");
const READINESS_JS: &str = include_str!("../../../web/dist/readiness.js");
const RENEWALS_JS: &str = include_str!("../../../web/dist/renewals.js");
const KEY_TEXT_JS: &str = include_str!("../../../web/dist/key-text.js");
const KEY_CHECKS_JS: &str = include_str!("../../../web/dist/key-checks.js");
const LAST_BACKUP_JS: &str = include_str!("../../../web/dist/last-backup.js");
const PASSCODE_JS: &str = include_str!("../../../web/dist/passcode.js");
const STATUS_JS: &str = include_str!("../../../web/dist/status.js");
const PARTS_JS: &str = include_str!("../../../web/dist/parts.js");
const TABS_JS: &str = include_str!("../../../web/dist/tabs.js");
const HELD_PASSCODES_JS: &str = include_str!("../../../web/dist/held-passcodes.js");
const DNS_PROFILES_JS: &str = include_str!("../../../web/dist/dns-profiles.js");
const DELETE_ACCOUNT_JS: &str = include_str!("../../../web/dist/delete-account.js");
const DELETE_RECORD_JS: &str = include_str!("../../../web/dist/delete-record.js");
const HOLDS_JS: &str = include_str!("../../../web/dist/holds.js");
const FAILURE_MESSAGES_JS: &str = include_str!("../../../web/dist/failure-messages.js");
const CLOSE_SETUP_JS: &str = include_str!("../../../web/dist/close-setup.js");
const SET_UP_AGAIN_JS: &str = include_str!("../../../web/dist/set-up-again.js");
const DEVICE_ROWS_JS: &str = include_str!("../../../web/dist/device-rows.js");
const DEVICE_NAMES_JS: &str = include_str!("../../../web/dist/device-names.js");
const ANSWER_REQUEST_JS: &str = include_str!("../../../web/dist/answer-request.js");
const ADD_DEVICE_JS: &str = include_str!("../../../web/dist/add-device.js");
const RELEASE_KEYS_JS: &str = include_str!("../../../web/dist/release-keys.js");
const ALERT_CHANNELS_JS: &str = include_str!("../../../web/dist/alert-channels.js");
const BLOCK_CHOICES_JS: &str = include_str!("../../../web/dist/block-choices.js");
const BLOCK_SUGGESTIONS_JS: &str = include_str!("../../../web/dist/block-suggestions.js");
const ASK_ACCESS_JS: &str = include_str!("../../../web/dist/ask-access.js");
const ASK_APP_TIME_JS: &str = include_str!("../../../web/dist/ask-app-time.js");
const LIMIT_RULES_JS: &str = include_str!("../../../web/dist/limit-rules.js");
const LIMITS_EDITOR_JS: &str = include_str!("../../../web/dist/limits-editor.js");
const PROMPT_RULES_JS: &str = include_str!("../../../web/dist/prompt-rules.js");
const PROMPTS_EDITOR_JS: &str = include_str!("../../../web/dist/prompts-editor.js");
const EXIT_WAIT_JS: &str = include_str!("../../../web/dist/exit-wait.js");
const EXIT_WAIT_EDITOR_JS: &str = include_str!("../../../web/dist/exit-wait-editor.js");
const RULES_FILE_JS: &str = include_str!("../../../web/dist/rules-file.js");
const PUBLISH_RULES_JS: &str = include_str!("../../../web/dist/publish-rules.js");
const RELEASE_SIGN_HTML: &str = include_str!("../../../web/dist/release-sign.html");
const RELEASE_SIGN_JS: &str = include_str!("../../../web/dist/release-sign.js");
const HOLDERS_SIGN_HTML: &str = include_str!("../../../web/dist/holders-sign.html");
const HOLDERS_SIGN_JS: &str = include_str!("../../../web/dist/holders-sign.js");
const SIGN_HOLDERS_JS: &str = include_str!("../../../web/dist/sign-holders.js");
const COSIGN_PAGE_JS: &str = include_str!("../../../web/dist/cosign-page.js");
const COSIGN_PANEL_JS: &str = include_str!("../../../web/dist/cosign-panel.js");
const CHANGE_HOLDERS_JS: &str = include_str!("../../../web/dist/change-holders.js");
const HOLDERS_TEXT_JS: &str = include_str!("../../../web/dist/holders-text.js");
const SIGN_RELEASE_JS: &str = include_str!("../../../web/dist/sign-release.js");
const PAUSE_SIGN_HTML: &str = include_str!("../../../web/dist/pause-sign.html");
const PAUSE_SIGN_JS: &str = include_str!("../../../web/dist/pause-sign.js");
const SIGN_PAUSE_JS: &str = include_str!("../../../web/dist/sign-pause.js");
const SIGNING_JS: &str = include_str!("../../../web/dist/signing.js");
const SIGNING_PAGE_JS: &str = include_str!("../../../web/dist/signing-page.js");
const PAUSE_DEVICE_JS: &str = include_str!("../../../web/dist/pause-device.js");
const RELEASE_DEVICE_JS: &str = include_str!("../../../web/dist/release-device.js");
const RELEASE_TEXT_JS: &str = include_str!("../../../web/dist/release-text.js");
const END_DATES_JS: &str = include_str!("../../../web/dist/end-dates.js");
const EXCLUDED_SITES_JS: &str = include_str!("../../../web/dist/excluded-sites.js");
const RULE_CHANGES_JS: &str = include_str!("../../../web/dist/rule-changes.js");
const GRANT_TEXT_JS: &str = include_str!("../../../web/dist/grant-text.js");
const APPROVE_PANEL_JS: &str = include_str!("../../../web/dist/approve-panel.js");
const READABLE_JS: &str = include_str!("../../../web/dist/readable.js");
const TABLE_SCROLL_JS: &str = include_str!("../../../web/dist/table-scroll.js");
const TAB_URL_JS: &str = include_str!("../../../web/dist/tab-url.js");
const REQUEST_PAGE_HTML: &str = include_str!("../../../web/dist/request.html");
const REQUEST_PAGE_JS: &str = include_str!("../../../web/dist/request-page.js");
const ORGANIZATION_JS: &str = include_str!("../../../web/dist/organization.js");
const INVITATION_HTML: &str = include_str!("../../../web/dist/invitation.html");
const INVITATION_PAGE_JS: &str = include_str!("../../../web/dist/invitation-page.js");
const ACCEPT_INVITATION_JS: &str = include_str!("../../../web/dist/accept-invitation.js");
const NEW_ACCOUNT_JS: &str = include_str!("../../../web/dist/new-account.js");
const OPERATOR_HTML: &str = include_str!("../../../web/dist/operator.html");
const OPERATOR_JS: &str = include_str!("../../../web/dist/operator.js");
const ALLY_INVITATIONS_JS: &str = include_str!("../../../web/dist/ally-invitations.js");
const OPERATOR_INVITATIONS_JS: &str = include_str!("../../../web/dist/operator-invitations.js");
const OPERATOR_MODERATORS_JS: &str = include_str!("../../../web/dist/operator-moderators.js");
const OPERATOR_SETUP_JS: &str = include_str!("../../../web/dist/operator-setup.js");
const OPERATOR_STATUS_JS: &str = include_str!("../../../web/dist/operator-status.js");
const REQUEST_DETAILS_JS: &str = include_str!("../../../web/dist/request-details.js");
const SERVER_REQUEST_JS: &str = include_str!("../../../web/dist/server-request.js");
const GRANT_PICKUP_JS: &str = include_str!("../../../web/dist/grant-pickup.js");
const TOP_NUMBERS_JS: &str = include_str!("../../../web/dist/top-numbers.js");
const RUNNING_PAUSES_JS: &str = include_str!("../../../web/dist/running-pauses.js");
const SOLO_EXITS_JS: &str = include_str!("../../../web/dist/solo-exits.js");
const ELEMENTS_JS: &str = include_str!("../../../web/dist/elements.js");
const FAVICON_SVG: &str = include_str!("../../../web/dist/favicon.svg");
const FINDINGS_JS: &str = include_str!("../../../web/dist/findings.js");
const PAUSES_JS: &str = include_str!("../../../web/dist/pauses.js");
const DEVICE_ENROLLER_JS: &str = include_str!("../../../web/dist/device-enroller.js");
const KEPT_WORK_JS: &str = include_str!("../../../web/dist/kept-work.js");
const RECORD_VIEWS_JS: &str = include_str!("../../../web/dist/record-views.js");
const TIME_USE_JS: &str = include_str!("../../../web/dist/time-use.js");
const TRENDS_JS: &str = include_str!("../../../web/dist/trends.js");
const RECORD_COPY_JS: &str = include_str!("../../../web/dist/record-copy.js");
const COPY_PAGE_JS: &str = include_str!("../../../web/dist/copy-page.js");
const COPY_TEXT_JS: &str = include_str!("../../../web/dist/copy-text.js");
const WEEKLY_REVIEWS_JS: &str = include_str!("../../../web/dist/weekly-reviews.js");
const SESSION_FORMS_JS: &str = include_str!("../../../web/dist/session-forms.js");
const PASSWORD_JS: &str = include_str!("../../../web/dist/password.js");
const SIGN_IN_CHANGES_JS: &str = include_str!("../../../web/dist/sign-in-changes.js");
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

/// Serve the page on which an invited moderator creates their account. It is the same for every invitation, because a
/// browser does not send what is after the `#`.
pub async fn invitation_page() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, CONSOLE_CSP)],
        Html(INVITATION_HTML),
    )
        .into_response()
}

/// Serve the script of the page for an invited moderator.
pub async fn invitation_page_js() -> Response {
    script(INVITATION_PAGE_JS)
}

/// Serve the module that reads the link of an invitation and creates the account.
pub async fn accept_invitation_js() -> Response {
    script(ACCEPT_INVITATION_JS)
}

/// Serve the module that checks what somebody enters for an account of their own.
pub async fn new_account_js() -> Response {
    script(NEW_ACCOUNT_JS)
}

/// Serve the module with which whoever runs the server invites moderators.
pub async fn operator_invitations_js() -> Response {
    script(OPERATOR_INVITATIONS_JS)
}

/// Serve the script for the invitations of an ally.
pub async fn ally_invitations_js() -> Response {
    script(ALLY_INVITATIONS_JS)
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

/// Serve the module with which whoever runs the server turns a sign-in off and on.
pub async fn operator_moderators_js() -> Response {
    script(OPERATOR_MODERATORS_JS)
}

/// Serve the module that creates the account of whoever runs a new server.
pub async fn operator_setup_js() -> Response {
    script(OPERATOR_SETUP_JS)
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

/// Serve the module with which a moderator makes, replaces and revokes the secret DNS address of a device.
pub async fn dns_profiles_js() -> Response {
    script(DNS_PROFILES_JS)
}

/// Serve the module with which an ally has their own account deleted.
pub async fn delete_account_js() -> Response {
    script(DELETE_ACCOUNT_JS)
}

/// Serve the module with which a person has their record deleted.
pub async fn delete_record_js() -> Response {
    script(DELETE_RECORD_JS)
}

/// Serve the module that shows, sets and ends holds on the deletion of a record.
pub async fn holds_js() -> Response {
    script(HOLDS_JS)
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

/// Serve the module that copies what a page shows.
pub async fn copy_text_js() -> Response {
    script(COPY_TEXT_JS)
}

/// Serve the module that repeats the warnings of a closed part.
pub async fn parts_js() -> Response {
    script(PARTS_JS)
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

/// Serve the module that marks a device as set up again.
pub async fn set_up_again_js() -> Response {
    script(SET_UP_AGAIN_JS)
}

/// Serve the module that draws the rows of a device.
pub async fn device_rows_js() -> Response {
    script(DEVICE_ROWS_JS)
}

/// Serve the module that names devices.
pub async fn device_names_js() -> Response {
    script(DEVICE_NAMES_JS)
}

/// Serve the module with which a user asks for access and sees their requests.
pub async fn ask_access_js() -> Response {
    script(ASK_ACCESS_JS)
}

/// Serve the module with which a user asks for more time in an app.
pub async fn ask_app_time_js() -> Response {
    script(ASK_APP_TIME_JS)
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

/// Serve the module that reads and changes the time limits in signed rules.
pub async fn limit_rules_js() -> Response {
    script(LIMIT_RULES_JS)
}

/// Serve the module with which a moderator edits the time limits in their signed rules.
pub async fn limits_editor_js() -> Response {
    script(LIMITS_EDITOR_JS)
}

/// Serve the module that reads the prompts for blocked searches in signed rules.
pub async fn prompt_rules_js() -> Response {
    script(PROMPT_RULES_JS)
}

/// Serve the module with which a moderator chooses those prompts.
pub async fn prompts_editor_js() -> Response {
    script(PROMPTS_EDITOR_JS)
}

/// Serve the module that reads the days to wait before leaving alone in signed rules.
pub async fn exit_wait_js() -> Response {
    script(EXIT_WAIT_JS)
}

/// Serve the module with which a moderator chooses those days.
pub async fn exit_wait_editor_js() -> Response {
    script(EXIT_WAIT_EDITOR_JS)
}

/// Serve the module that opens a moderator's own signed rules to change a part of them.
pub async fn rules_file_js() -> Response {
    script(RULES_FILE_JS)
}

/// Serve the module that publishes signed rules and the list of sites that they name.
pub async fn publish_rules_js() -> Response {
    script(PUBLISH_RULES_JS)
}

/// Serve the module with which moderators pause blocking on a device.
pub async fn pause_device_js() -> Response {
    script(PAUSE_DEVICE_JS)
}

/// Serve the module with which moderators ask for the release of a device, and sign it.
pub async fn release_device_js() -> Response {
    script(RELEASE_DEVICE_JS)
}

/// Serve the module that says how the release of a device stands and checks a pasted one.
pub async fn release_text_js() -> Response {
    script(RELEASE_TEXT_JS)
}

/// Serve the module about the sites that content analysis never looks at.
pub async fn excluded_sites_js() -> Response {
    script(EXCLUDED_SITES_JS)
}

/// Serve the module that says which older entries were deleted on schedule.
pub async fn end_dates_js() -> Response {
    script(END_DATES_JS)
}

/// Serve the module that shows a user what each version of their rules changed.
pub async fn rule_changes_js() -> Response {
    script(RULE_CHANGES_JS)
}

/// Serve the module that fetches a copy of a person's record.
pub async fn record_copy_js() -> Response {
    script(RECORD_COPY_JS)
}

/// Serve the module that writes that copy as a page to read.
pub async fn copy_page_js() -> Response {
    script(COPY_PAGE_JS)
}

/// Serve the module of the weekly review.
pub async fn weekly_reviews_js() -> Response {
    script(WEEKLY_REVIEWS_JS)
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

/// Serve the module that keeps what was typed in a list while the list is drawn again.
pub async fn kept_work_js() -> Response {
    script(KEPT_WORK_JS)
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

/// Serve the module that shows a person their trends and goals.
pub async fn trends_js() -> Response {
    script(TRENDS_JS)
}

/// Serve the module that shows either sign-in forms or active session controls.
pub async fn session_forms_js() -> Response {
    script(SESSION_FORMS_JS)
}

/// Serve the module that changes and recovers a moderator's password.
pub async fn password_js() -> Response {
    script(PASSWORD_JS)
}

/// Serve the module that describes changes to how a moderator signs in.
pub async fn sign_in_changes_js() -> Response {
    script(SIGN_IN_CHANGES_JS)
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

/// Days for which rules signed on the rules page are valid, as with `vigilctl init-policy`.
const STARTER_RULES_DAYS: u64 = 90;

/// Where the page for signing the first rules has the starter profiles.
const STARTER_RULES_PLACE: &str = "[\"STARTER_RULES\"]";

/// Where the page for signing the first rules has what can be blocked.
const RULE_CHOICES_PLACE: &str = "[\"RULE_CHOICES\"]";

/// Where the page for signing the first rules has the list of sites that the server fetched.
const SITE_LIST_PLACE: &str = "[\"SITE_LIST\"]";

/// Where the page for renewing rules has how the older lists differ from the newest.
const OLDER_LISTS_PLACE: &str = "[\"OLDER_LISTS\"]";

/// The newest list that the server fetched, as the pages for signing rules get it.
#[derive(Serialize)]
struct FetchedSiteList {
    /// What rules name to use the list.
    sha256: String,
    #[serde(flatten)]
    facts: ListFacts,
}

/// Something to block as the page for signing the first rules gets it.
#[derive(Serialize)]
struct RuleChoice {
    #[serde(flatten)]
    choice: BlockChoiceResp,
    /// The curfew that blocks the apps of this choice, if it is about apps.
    #[serde(skip_serializing_if = "Option::is_none")]
    schedule: Option<AppSchedule>,
}

/// A starter profile as the page for signing the first rules gets it.
#[derive(Serialize)]
struct StarterRules {
    name: String,
    summary: String,
    /// The policy without its ID and user, issued at 0. A number has the digits that the signature covers.
    policy: serde_json::Value,
}

/// Serve the page on which a moderator chooses and signs the first rules for somebody.
///
/// It takes a private key, so like [`key_setup`] it may send nothing. The profiles, what can be blocked and what is known
/// about the server's list of sites are in the page for that reason: it could not ask for them.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if the database fails, or if a profile or a choice cannot be written as JSON.
pub async fn rules_setup(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let choices = block_choices()?;
    let list = state.db.newest_fetched_list()?;
    let page = rules_setup_page(choices, list).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(page),
    )
        .into_response())
}

fn rules_setup_page(
    choices: Vec<BlockChoiceResp>,
    list: Option<FetchedList>,
) -> Result<String, serde_json::Error> {
    let profiles = starter_profile_catalog()
        .into_iter()
        .zip(StarterProfileKind::all())
        .map(|(profile, kind)| {
            let policy = build_starter_policy(kind, kind.as_str(), "", None, 0, STARTER_RULES_DAYS);
            Ok(StarterRules {
                name: profile.name,
                summary: profile.summary,
                policy: serde_json::to_value(policy)?,
            })
        })
        .collect::<Result<Vec<_>, serde_json::Error>>()?;
    let choices: Vec<RuleChoice> = choices
        .into_iter()
        .map(|choice| RuleChoice {
            schedule: choice.choice.app_category.and_then(|category| {
                let mut policy =
                    build_starter_policy(StarterProfileKind::Standard, "", "", None, 0, 1);
                policy.apps.schedules.clear();
                block_app_category(&mut policy, category);
                policy.apps.schedules.pop()
            }),
            choice,
        })
        .collect();
    let list = list.map(|FetchedList { sha256, facts, .. }| FetchedSiteList { sha256, facts });
    Ok(RULES_SETUP_HTML
        .replace(STARTER_RULES_PLACE, &json_in_page(&profiles)?)
        .replace(RULE_CHOICES_PLACE, &json_in_page(&choices)?)
        .replace(SITE_LIST_PLACE, &json_in_page(&list)?))
}

/// Serve the page on which a moderator signs their last rules again, with new dates and the newest list of sites.
///
/// Like [`rules_setup`] it takes a private key and may send nothing, so what it has to know is in the page.
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if the database fails, or if something cannot be written as JSON.
pub async fn rules_renew(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let choices = block_choices()?;
    let list = state.db.newest_fetched_list()?;
    let list = list.map(|FetchedList { sha256, facts, .. }| FetchedSiteList { sha256, facts });
    let in_page = |value| json_in_page(value).map_err(|e| ApiError::Internal(e.to_string()));
    let page = RULES_RENEW_HTML
        .replace(RULE_CHOICES_PLACE, &in_page(&serde_json::json!(choices))?)
        .replace(SITE_LIST_PLACE, &in_page(&serde_json::json!(list))?)
        .replace(
            OLDER_LISTS_PLACE,
            &in_page(&serde_json::json!(state.db.fetched_list_changes()?))?,
        );
    Ok((
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(page),
    )
        .into_response())
}

/// Serve the script of the page for renewing rules.
pub async fn rules_renew_js() -> Response {
    script(RULES_RENEW_JS)
}

/// Serve the module that makes the next version of signed rules.
pub async fn renew_rules_js() -> Response {
    script(RENEW_RULES_JS)
}

/// Serve the page on which a moderator signs a pause that they chose in the console.
///
/// Like [`rules_setup`] it takes a private key and may send nothing. It is the same for everybody: which pause to sign is
/// in the part of the address that a browser does not send.
pub async fn pause_sign() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(PAUSE_SIGN_HTML),
    )
        .into_response()
}

/// Serve the page on which a key holder signs the release of a device.
///
/// Like [`pause_sign`] it takes a private key, may send nothing, and is the same for everybody.
pub async fn release_sign() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(RELEASE_SIGN_HTML),
    )
        .into_response()
}

/// Serve the script of the page for signing a release.
pub async fn release_sign_js() -> Response {
    script(RELEASE_SIGN_JS)
}

/// Serve the module that makes and signs a release.
pub async fn sign_release_js() -> Response {
    script(SIGN_RELEASE_JS)
}

/// Serve the page on which a key holder signs a change of the people who can release a device.
///
/// Like [`pause_sign`] it takes a private key, may send nothing, and is the same for everybody.
pub async fn holders_sign() -> Response {
    (
        [(header::CONTENT_SECURITY_POLICY, KEY_SETUP_CSP)],
        Html(HOLDERS_SIGN_HTML),
    )
        .into_response()
}

/// Serve the script of the page for signing a change of the key holders.
pub async fn holders_sign_js() -> Response {
    script(HOLDERS_SIGN_JS)
}

/// Serve the module that makes and signs a change of the key holders.
pub async fn sign_holders_js() -> Response {
    script(SIGN_HOLDERS_JS)
}

/// Serve the module that the pages share on which key holders sign one after the other.
pub async fn cosign_page_js() -> Response {
    script(COSIGN_PAGE_JS)
}

/// Serve the module that the cards share in which key holders sign one after the other.
pub async fn cosign_panel_js() -> Response {
    script(COSIGN_PANEL_JS)
}

/// Serve the card for changing the key holders of a device.
pub async fn change_holders_js() -> Response {
    script(CHANGE_HOLDERS_JS)
}

/// Serve what the console says about a change of the key holders.
pub async fn holders_text_js() -> Response {
    script(HOLDERS_TEXT_JS)
}

/// Serve the script of the page for signing a pause.
pub async fn pause_sign_js() -> Response {
    script(PAUSE_SIGN_JS)
}

/// Serve the module that makes and signs a pause.
pub async fn sign_pause_js() -> Response {
    script(SIGN_PAUSE_JS)
}

/// Serve the module that signs a payload in the browser.
pub async fn signing_js() -> Response {
    script(SIGNING_JS)
}

/// Serve the module that the pages for signing share.
pub async fn signing_page_js() -> Response {
    script(SIGNING_PAGE_JS)
}

/// JSON for a `<script>` element. Nothing in it can end the element.
fn json_in_page(value: &impl Serialize) -> Result<String, serde_json::Error> {
    Ok(serde_json::to_string(value)?.replace('<', "\\u003c"))
}

/// Serve the script of the page for signing the first rules.
pub async fn rules_setup_js() -> Response {
    script(RULES_SETUP_JS)
}

/// Serve the module that makes and signs the first rules.
pub async fn starter_rules_js() -> Response {
    script(STARTER_RULES_JS)
}

/// Serve the module that shows who is there for a person and gives moderators a role.
pub async fn moderators_js() -> Response {
    script(MODERATORS_JS)
}

/// Serve the module that says whether each device is protected.
pub async fn readiness_js() -> Response {
    script(READINESS_JS)
}

/// Serve the module that says which rules should be signed again.
pub async fn renewals_js() -> Response {
    script(RENEWALS_JS)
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

/// Serve the module that works out the numbers at the top of the console.
pub async fn top_numbers_js() -> Response {
    script(TOP_NUMBERS_JS)
}

/// Serve the module that says on a device that a pause or a travel window runs.
pub async fn running_pauses_js() -> Response {
    script(RUNNING_PAUSES_JS)
}

/// Serve the module that shows who is leaving alone.
pub async fn solo_exits_js() -> Response {
    script(SOLO_EXITS_JS)
}

/// Serve the module that creates elements from plain text.
pub async fn elements_js() -> Response {
    script(ELEMENTS_JS)
}
