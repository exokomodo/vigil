//! Time in apps on an Android phone. The rules are in `vigil_core::android_usage`.
//!
//! The caller keeps the state that each call returns, and does not look into it.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{
    ANDROID_EVENT_TYPES, AndroidEvent, AndroidReading, AndroidUsage, TamperEventKind,
    TelemetrySeverity, UsageProblemReason, UsageProblemReport, UsageReport,
};

use crate::{FfiError, requests, run_ffi_json};

/// JSON request payload for `vigil_ffi_plan_android_usage`.
#[derive(Debug, Deserialize)]
struct PlanAndroidUsageRequest {
    /// As an earlier call returned it. Left out if there is none.
    #[serde(default)]
    state: Option<AndroidUsage>,
    reading: AndroidReading,
}

/// JSON response data for `vigil_ffi_plan_android_usage`.
#[derive(Debug, Serialize)]
struct PlanAndroidUsageResponse {
    /// Ask Android for the events from here to `reading.wall_ms`.
    events_from_ms: u64,
    /// The types to hand on. All others are left out.
    event_types: [i32; 7],
}

/// JSON request payload for `vigil_ffi_collect_android_usage`.
#[derive(Debug, Deserialize)]
struct CollectAndroidUsageRequest {
    #[serde(default)]
    state: Option<AndroidUsage>,
    /// Whether there was a state that cannot be read.
    #[serde(default)]
    state_lost: bool,
    /// The one that the plan was made for.
    reading: AndroidReading,
    /// Whether the user has given usage access. Left out if that cannot be found out.
    #[serde(default)]
    access: Option<bool>,
    /// Left out if Android gave none.
    #[serde(default)]
    events: Option<Vec<AndroidEvent>>,
}

/// JSON response data for `vigil_ffi_collect_android_usage`.
#[derive(Debug, Serialize)]
struct CollectAndroidUsageResponse {
    /// To save before `usage` is sent.
    state: AndroidUsage,
    /// The `usage` of the next heartbeat. `null` if it has to go without.
    usage: Option<UsageReport>,
    /// What to report now, if anything.
    tamper_kind: Option<TamperEventKind>,
    tamper_severity: Option<TelemetrySeverity>,
    tamper_metadata: Option<UsageProblemReport>,
}

/// JSON request payload for `vigil_ffi_settle_android_usage`.
#[derive(Debug, Deserialize)]
struct SettleAndroidUsageRequest {
    state: AndroidUsage,
    /// What went out with the heartbeat, as `vigil_ffi_collect_android_usage` returned it.
    #[serde(default)]
    sent: Option<UsageReport>,
    /// The `trusted_now` of that reading.
    trusted_now: u64,
    /// From `vigil_ffi_verify_heartbeat_answer`. Left out without a verified answer.
    #[serde(default)]
    acknowledged: bool,
    #[serde(default)]
    usage_schema_version: Option<u32>,
}

/// JSON response data for `vigil_ffi_settle_android_usage`.
#[derive(Debug, Serialize)]
struct SettleAndroidUsageResponse {
    state: AndroidUsage,
}

requests!(
    without_policy: PlanAndroidUsageRequest, CollectAndroidUsageRequest, SettleAndroidUsageRequest,
);

fn handle_plan(req: PlanAndroidUsageRequest) -> PlanAndroidUsageResponse {
    PlanAndroidUsageResponse {
        events_from_ms: req.state.unwrap_or_default().events_from_ms(&req.reading),
        event_types: ANDROID_EVENT_TYPES,
    }
}

fn handle_collect(req: CollectAndroidUsageRequest) -> CollectAndroidUsageResponse {
    let mut state = req.state.unwrap_or_default();
    let found = if req.state_lost {
        // The next call looks at the access, and reports that.
        state = AndroidUsage::starting_at(req.reading);
        Some(UsageProblemReport {
            problem: UsageProblemReason::RecordLost,
        })
    } else {
        state.collect(req.reading, req.access, req.events.as_deref())
    };
    CollectAndroidUsageResponse {
        usage: state.report(req.reading.trusted_now),
        state,
        tamper_kind: found.map(UsageProblemReport::kind),
        tamper_severity: found.map(UsageProblemReport::severity),
        tamper_metadata: found,
    }
}

fn handle_settle(req: SettleAndroidUsageRequest) -> SettleAndroidUsageResponse {
    let mut state = req.state;
    state.settle(
        req.sent.as_ref(),
        req.trusted_now,
        req.acknowledged,
        req.usage_schema_version,
    );
    SettleAndroidUsageResponse { state }
}

/// Say which events to ask Android for, before `vigil_ffi_collect_android_usage`.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `PlanAndroidUsageRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_plan_android_usage(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_plan(req)))
}

/// Count the time in apps since the last call, and return the usage for the next heartbeat.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CollectAndroidUsageRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_collect_android_usage(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_collect(req)))
}

/// Take over what a heartbeat's answer says about the usage in it, or that there was no answer.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `SettleAndroidUsageRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_settle_android_usage(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_settle(req)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};

    const T0: u64 = 1_790_000_000 / 3_600 * 3_600;

    fn reading(passed_secs: u64) -> Value {
        json!({
            "wall_ms": (T0 + passed_secs) * 1_000,
            "monotonic_ms": (500 + passed_secs) * 1_000,
            "boot_count": 3,
            "utc_offset_min": 60,
            "trusted_now": T0 + passed_secs,
        })
    }

    fn data(answer: &Value) -> Value {
        assert_eq!(answer["ok"], true, "{answer}");
        answer["data"].clone()
    }

    #[test]
    fn usage_goes_from_events_to_a_confirmed_report() {
        let first = data(&call_ffi(
            vigil_ffi_collect_android_usage,
            &json!({ "reading": reading(0), "access": true, "events": [] }),
        ));
        assert_eq!(first["usage"], Value::Null);
        assert_eq!(first["tamper_kind"], Value::Null);
        let settled = data(&call_ffi(
            vigil_ffi_settle_android_usage,
            &json!({ "state": first["state"], "trusted_now": T0, "acknowledged": true, "usage_schema_version": 2 }),
        ));
        let plan = data(&call_ffi(
            vigil_ffi_plan_android_usage,
            &json!({ "state": settled["state"], "reading": reading(600) }),
        ));
        assert_eq!(plan["events_from_ms"], (T0 - 60) * 1_000);
        assert_eq!(plan["event_types"], json!(ANDROID_EVENT_TYPES));

        let events = json!([
            { "type": 1, "time_ms": T0 * 1_000 + 1, "package": "org.game", "class": "Main", "category": 0 },
        ]);
        let request = json!({ "state": settled["state"], "reading": reading(600), "access": true, "events": events });
        let counted = data(&call_ffi(vigil_ffi_collect_android_usage, &request));
        let record = &counted["usage"]["records"][0];
        assert_eq!(record["attributes"]["vigil.app.id"], "org.game");
        assert_eq!(record["attributes"]["vigil.app.category"], "games");
        assert_eq!(record["utc_offset_min"], 60);

        let confirmed = data(&call_ffi(
            vigil_ffi_settle_android_usage,
            &json!({
                "state": counted["state"], "sent": counted["usage"], "trusted_now": T0 + 600,
                "acknowledged": true, "usage_schema_version": 2,
            }),
        ));
        let again = json!({ "state": confirmed["state"], "reading": reading(600), "access": true, "events": [] });
        assert_eq!(
            data(&call_ffi(vigil_ffi_collect_android_usage, &again))["usage"],
            Value::Null
        );
    }

    #[test]
    fn missing_access_and_a_lost_state_are_reported() {
        let request = json!({ "reading": reading(0), "access": false, "events": [] });
        let missing = data(&call_ffi(vigil_ffi_collect_android_usage, &request));
        assert_eq!(missing["tamper_kind"], "USAGE_NOT_MEASURED");
        assert_eq!(missing["tamper_severity"], "WARN");
        assert_eq!(
            missing["tamper_metadata"],
            json!({ "problem": "access_missing" })
        );

        let request =
            json!({ "state_lost": true, "reading": reading(0), "access": false, "events": [] });
        let lost = data(&call_ffi(vigil_ffi_collect_android_usage, &request));
        assert_eq!(lost["tamper_severity"], "HIGH_TAMPER");
        assert_eq!(lost["tamper_metadata"], json!({ "problem": "record_lost" }));
        let next = json!({ "state": lost["state"], "reading": reading(60), "access": false, "events": [] });
        let next = data(&call_ffi(vigil_ffi_collect_android_usage, &next));
        assert_eq!(next["tamper_metadata"]["problem"], "access_missing");
    }

    #[test]
    fn a_request_that_cannot_be_read_is_an_error() {
        for function in [
            vigil_ffi_plan_android_usage,
            vigil_ffi_collect_android_usage,
            vigil_ffi_settle_android_usage,
        ] {
            assert_eq!(call_ffi(function, &json!({}))["ok"], false);
            assert_eq!(call_ffi(function, &json!("text"))["ok"], false);
        }
        let event = json!([{ "type": "a secret" }]);
        let request = json!({ "reading": reading(0), "access": true, "events": event });
        let answer = call_ffi(vigil_ffi_collect_android_usage, &request);
        assert_eq!(answer["ok"], false);
        assert!(!answer.to_string().contains("secret"), "{answer}");
    }
}
