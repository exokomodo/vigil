//! Requests of a person to their moderator, sent by the device. The rules are in `vigil_core::access_request`.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{
    AccessRequest, AnswerNews, AskedFor, GrantUses, GrantsNow, ListedRequest, SendResult,
    ShownRequest, UnconfirmedRequest, UnlockGrant, news_of_answers, prepare_access_request,
    show_requests,
};

use crate::{FfiError, make_clock_health, requests, run_ffi_json};

/// JSON request payload for `vigil_ffi_prepare_access_request`.
#[derive(Deserialize)]
struct PrepareAccessRequestRequest {
    asked_for: AskedFor,
    secs: u64,
    reason: String,
}

/// JSON response data for `vigil_ffi_prepare_access_request`.
#[derive(Serialize)]
struct PrepareAccessRequestResponse {
    /// The body to send.
    request: AccessRequest,
}

/// JSON request payload for `vigil_ffi_settle_access_request`.
#[derive(Debug, Deserialize)]
struct SettleAccessRequestRequest {
    /// Whether there was a connection to the server.
    connected: bool,
    /// The status of its answer. Left out if there was none.
    #[serde(default)]
    status: Option<u16>,
}

/// JSON response data for `vigil_ffi_settle_access_request`.
#[derive(Debug, Serialize)]
struct SettleAccessRequestResponse {
    result: SendResult,
    /// Whether the device sends it again by itself.
    try_again: bool,
}

/// JSON request payload for `vigil_ffi_show_access_requests`.
#[derive(Debug, Deserialize)]
struct ShowAccessRequestsRequest {
    /// As the server listed them.
    requests: Vec<ListedRequest>,
    /// Grants that `vigil_ffi_verify_grant` accepted.
    #[serde(default)]
    grants: Vec<UnlockGrant>,
    #[serde(default)]
    grant_uses: Option<GrantUses>,
    trusted_now: u64,
    #[serde(default)]
    clock_tampered: bool,
    /// The request for which there was no answer, if there is one.
    #[serde(default)]
    unconfirmed: Option<UnconfirmedRequest>,
    /// IDs of the requests that waited for an answer the last time.
    #[serde(default)]
    awaited: Option<Vec<String>>,
}

/// JSON response data for `vigil_ffi_show_access_requests`.
#[derive(Debug, Serialize)]
struct ShowAccessRequestsResponse {
    requests: Vec<ShownRequest>,
    /// Whether `unconfirmed` is among them. Null if there was none.
    has_arrived: Option<bool>,
    /// Which of them the person should hear about. Null without `awaited`.
    news: Option<AnswerNews>,
}

requests!(without_policy: PrepareAccessRequestRequest, SettleAccessRequestRequest, ShowAccessRequestsRequest);

fn handle_prepare(
    req: &PrepareAccessRequestRequest,
) -> Result<PrepareAccessRequestResponse, FfiError> {
    let request = prepare_access_request(&req.asked_for, req.secs, &req.reason)
        .map_err(|error| FfiError::new(error.code(), &error))?;
    Ok(PrepareAccessRequestResponse { request })
}

fn handle_settle(req: &SettleAccessRequestRequest) -> SettleAccessRequestResponse {
    let result = SendResult::of(req.connected, req.status);
    SettleAccessRequestResponse {
        result,
        try_again: result.tries_again(),
    }
}

fn handle_show(req: &ShowAccessRequestsRequest) -> ShowAccessRequestsResponse {
    let no_uses = GrantUses::default();
    let now = GrantsNow {
        grants: &req.grants,
        uses: req.grant_uses.as_ref().unwrap_or(&no_uses),
        clock: make_clock_health(req.trusted_now, req.clock_tampered),
        opening: None,
    };
    let shown = show_requests(&req.requests, now);
    ShowAccessRequestsResponse {
        news: req
            .awaited
            .as_ref()
            .map(|awaited| news_of_answers(awaited, &shown)),
        requests: shown,
        has_arrived: req
            .unconfirmed
            .as_ref()
            .map(|sent| sent.has_arrived(&req.requests)),
    }
}

/// Make the body of a request to the moderator from what a person asks for.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `PrepareAccessRequestRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_prepare_access_request(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_prepare(&req))
}

/// Say what a try to send a request came to.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `SettleAccessRequestRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_settle_access_request(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_settle(&req)))
}

/// Say how things stand with the requests that the server lists. Only a verified grant makes one approved.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ShowAccessRequestsRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_show_access_requests(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_show(&req)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};

    const NOW: u64 = 1_797_600_000;

    #[test]
    fn a_request_is_made_and_a_refusal_has_a_code_and_does_not_repeat_what_was_typed() {
        let ask = |asked_for: Value, reason: &str| {
            let request = json!({ "asked_for": asked_for, "secs": 3_600, "reason": reason });
            call_ffi(vigil_ffi_prepare_access_request, &request)
        };
        let site = json!({ "kind": "site", "address": "https://example.com/x" });
        assert_eq!(
            ask(site.clone(), "Parts")["data"]["request"],
            json!({
                "requested_scope": "domain:example.com",
                "requested_ttl_s": 3_600,
                "user_reason": "Parts",
            })
        );
        assert_eq!(ask(json!({ "kind": "pause" }), "Parts")["ok"], true);
        assert_eq!(ask(site, " ")["code"], "no_reason");

        let refused = ask(
            json!({ "kind": "site", "address": "hidden words" }),
            "Parts",
        );
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["code"], "not_a_website");
        assert!(!refused.to_string().contains("hidden"));

        let unknown = ask(json!({ "kind": "hidden" }), "Parts");
        assert_eq!(unknown["ok"], false);
    }

    #[test]
    fn a_try_without_an_answer_is_not_taken_for_sent() {
        let settle = |request: Value| call_ffi(vigil_ffi_settle_access_request, &request);
        let answer = settle(json!({ "connected": true, "status": 201 }));
        assert_eq!(
            answer["data"],
            json!({ "result": "sent", "try_again": false })
        );
        let none = settle(json!({ "connected": true }));
        assert_eq!(
            none["data"],
            json!({ "result": "no_answer", "try_again": true })
        );
        assert_eq!(settle(json!({}))["ok"], false);
    }

    #[test]
    fn a_request_is_approved_only_with_its_grant() {
        let show = |grants: Value| {
            let request = json!({
                "requests": [{
                    "id": "req_1", "requested_scope": "pause_filtering", "requested_ttl_s": 600,
                    "status": "approved", "grant_id": "grt_1", "approved_until": NOW + 600,
                    "created_at": NOW,
                }],
                "grants": grants,
                "trusted_now": NOW,
                "unconfirmed": {
                    "requested_scope": "pause_filtering", "requested_ttl_s": 600, "first_try_at": NOW,
                },
            });
            call_ffi(vigil_ffi_show_access_requests, &request)["data"].clone()
        };
        let without = show(json!([]));
        assert_eq!(without["requests"][0]["state"], "approval_missing");
        assert_eq!(without["has_arrived"], true);
        assert_eq!(without["news"], Value::Null);
        let with = show(json!([{
            "grant_id": "grt_1", "device_id": "dev_1", "issued_by_moderator_id": "mod_1",
            "scope": { "type": "pause_filtering" }, "reason": "r", "not_before": NOW,
            "expires_at": NOW + 600, "single_use": false,
        }]));
        assert_eq!(
            with["requests"][0],
            json!({
                "id": "req_1", "asked_for": { "kind": "pause" }, "asked_secs": 600, "asked_at": NOW,
                "state": "approved", "opens": { "kind": "pause" }, "differs": false,
                "begins_at": null, "ends_at": NOW + 600, "waits_for_use": false,
            })
        );
        let denied = json!({
            "requests": [{
                "id": "req_1", "requested_scope": "pause_filtering", "requested_ttl_s": 600,
                "status": "denied", "grant_id": null, "approved_until": null, "created_at": NOW,
            }],
            "trusted_now": NOW,
            "awaited": ["req_1"],
        });
        assert_eq!(
            call_ffi(vigil_ffi_show_access_requests, &denied)["data"]["news"],
            json!({ "answered": ["req_1"], "awaited": [] })
        );
        let refused = call_ffi(
            vigil_ffi_show_access_requests,
            &json!({ "requests": "none", "trusted_now": NOW }),
        );
        assert_eq!(refused["ok"], false);
    }
}
