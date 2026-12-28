//! Connections to addresses that no DNS answer named. The rules are in `vigil_core::unnamed_connections`.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{
    TamperEventKind, TelemetrySeverity, UnnamedConnections, UnnamedConnectionsReport,
};

use crate::{FfiError, requests, run_ffi_json};

/// JSON request payload for `vigil_ffi_count_unnamed_connections`.
#[derive(Debug, Deserialize)]
struct CountUnnamedConnectionsRequest {
    /// As an earlier call returned it. Left out if there is none.
    #[serde(default)]
    state: UnnamedConnections,
    /// Those since the last call: how much `unnamed` in `vigil_ffi_relay_status` rose.
    connections: u64,
    /// The same for `unnamed_udp`.
    #[serde(default)]
    udp: u64,
    /// The same for `unreadable`. Left out by a caller that does not know it, and then not reported as 0.
    #[serde(default)]
    unreadable: Option<u64>,
    trusted_now: u64,
}

/// JSON response data for `vigil_ffi_count_unnamed_connections`.
#[derive(Debug, Serialize)]
struct CountUnnamedConnectionsResponse {
    /// To save after the event was queued.
    state: UnnamedConnections,
    /// What to report now, if anything.
    tamper_kind: Option<TamperEventKind>,
    tamper_severity: Option<TelemetrySeverity>,
    tamper_metadata: Option<UnnamedConnectionsReport>,
}

requests!(without_policy: CountUnnamedConnectionsRequest);

fn handle_count(req: CountUnnamedConnectionsRequest) -> CountUnnamedConnectionsResponse {
    let mut state = req.state;
    let report = state.add(req.connections, req.udp, req.unreadable, req.trusted_now);
    CountUnnamedConnectionsResponse {
        state,
        tamper_kind: report.map(UnnamedConnectionsReport::kind),
        tamper_severity: report.map(UnnamedConnectionsReport::severity),
        tamper_metadata: report,
    }
}

/// Add to the number of connections without a name, and say once a day what to report.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CountUnnamedConnectionsRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_count_unnamed_connections(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_count(req)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};

    fn count(request: &Value) -> Value {
        call_ffi(vigil_ffi_count_unnamed_connections, request)
    }

    #[test]
    fn the_number_is_reported_after_a_day() {
        let first = count(&json!({ "connections": 2, "trusted_now": 1_000 }))["data"].take();
        assert_eq!(first["tamper_kind"], Value::Null);
        let later =
            json!({ "state": first["state"], "connections": 1, "udp": 4, "trusted_now": 87_400 });
        let report = count(&later)["data"].take();
        assert_eq!(report["tamper_kind"], "UNNAMED_CONNECTIONS");
        assert_eq!(report["tamper_severity"], "INFO");
        let numbers = json!({ "connections": 3, "udp": 4, "days": 1 });
        assert_eq!(report["tamper_metadata"], numbers);

        let first = json!({ "connections": 2, "unreadable": 5, "trusted_now": 1_000 });
        let state = count(&first)["data"]["state"].take();
        let later =
            json!({ "state": state, "connections": 0, "unreadable": 1, "trusted_now": 87_400 });
        let numbers = json!({ "connections": 2, "udp": 0, "unreadable": 6, "days": 1 });
        assert_eq!(count(&later)["data"]["tamper_metadata"], numbers);
    }

    #[test]
    fn a_number_time_or_state_that_cannot_be_read_is_an_error() {
        for request in [
            json!({ "trusted_now": 1 }),
            json!({ "connections": 1 }),
            json!({ "connections": -1, "trusted_now": 1 }),
            json!({ "connections": 1, "udp": -1, "trusted_now": 1 }),
            json!({ "connections": 1, "unreadable": -1, "trusted_now": 1 }),
            json!({ "state": 3, "connections": 0, "trusted_now": 1 }),
        ] {
            assert_eq!(count(&request)["ok"], false, "{request}");
        }
    }
}
