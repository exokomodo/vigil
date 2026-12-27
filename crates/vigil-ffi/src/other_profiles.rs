//! Other users and profiles on an Android phone. The rules are in `vigil_core::other_profiles`.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{OtherProfiles, OtherProfilesReport, TamperEventKind, TelemetrySeverity};

use crate::{FfiError, requests, run_ffi_json};

/// JSON request payload for `vigil_ffi_check_other_profiles`.
#[derive(Debug, Deserialize)]
struct CheckOtherProfilesRequest {
    /// As an earlier call returned it. Left out if there is none.
    #[serde(default)]
    state: OtherProfiles,
    /// Left out if Android does not say. That is not the same as 0.
    #[serde(default)]
    count: Option<u32>,
}

/// JSON response data for `vigil_ffi_check_other_profiles`.
#[derive(Debug, Serialize)]
struct CheckOtherProfilesResponse {
    /// To save after the event was queued.
    state: OtherProfiles,
    /// What to report now, if anything.
    tamper_kind: Option<TamperEventKind>,
    tamper_severity: Option<TelemetrySeverity>,
    tamper_metadata: Option<OtherProfilesReport>,
}

requests!(without_policy: CheckOtherProfilesRequest);

fn handle_check(req: CheckOtherProfilesRequest) -> CheckOtherProfilesResponse {
    let mut state = req.state;
    let found = state.check(req.count);
    CheckOtherProfilesResponse {
        state,
        tamper_kind: found.map(OtherProfilesReport::kind),
        tamper_severity: found.map(OtherProfilesReport::severity),
        tamper_metadata: found,
    }
}

/// Say whether the number of other users and profiles on the phone has to be reported.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckOtherProfilesRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_check_other_profiles(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_check(req)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};

    fn check(request: &Value) -> Value {
        call_ffi(vigil_ffi_check_other_profiles, request)
    }

    #[test]
    fn a_number_is_reported_once_and_a_missing_one_is_not_zero() {
        let first = check(&json!({ "count": 1 }))["data"].take();
        assert_eq!(first["tamper_kind"], "OTHER_PROFILE_FOUND");
        assert_eq!(first["tamper_severity"], "HIGH_TAMPER");
        assert_eq!(first["tamper_metadata"], json!({ "other_profiles": 1 }));
        let again = check(&json!({ "state": first["state"], "count": 1 }))["data"].take();
        assert_eq!(again["tamper_kind"], Value::Null);
        let once = check(&json!({ "state": again["state"] }))["data"].take();
        assert_eq!(once["tamper_kind"], Value::Null);
        let unknown = check(&json!({ "state": once["state"] }))["data"].take();
        assert_eq!(unknown["tamper_kind"], "OTHER_PROFILE_FOUND");
        assert_eq!(unknown["tamper_metadata"], json!({}));
    }

    #[test]
    fn a_number_or_state_that_cannot_be_read_is_an_error() {
        for request in [
            json!({ "count": -1 }),
            json!({ "count": "1" }),
            json!({ "state": 3, "count": 0 }),
        ] {
            assert_eq!(check(&request)["ok"], false, "{request}");
        }
    }
}
