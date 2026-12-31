//! Apps that the policy blocks on an Android phone. The rules are in `vigil_core::app_blocks`.

use std::collections::BTreeSet;
use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{
    AndroidUsage, AppBlockReport, AppBlockStatus, AppBlocks, AppLimitReport, BudgetNotice,
    GrantUses, GrantsNow, PhoneApp, PhoneNow, PhoneRoles, PolicyBundle, TamperEventKind,
    TelemetrySeverity, UnlockGrant, needs_usage,
};

use crate::offline::OpeningNow;
use crate::{FfiError, make_clock_health, requests, run_ffi_json};

/// JSON request payload for `vigil_ffi_list_apps_to_check`.
#[derive(Debug, Deserialize)]
struct ListAppsToCheckRequest {
    policy: PolicyBundle,
    /// As an earlier call of `vigil_ffi_check_apps` returned it. Left out if there is none.
    #[serde(default)]
    state: Option<AppBlocks>,
}

/// JSON response data for `vigil_ffi_list_apps_to_check`.
#[derive(Debug, Serialize)]
struct ListAppsToCheckResponse {
    names: BTreeSet<String>,
    /// Whether the policy has a daily budget, a number of opens or a cool-down, so that the check needs `usage`.
    needs_usage: bool,
}

/// JSON request payload for `vigil_ffi_check_apps`.
#[derive(Debug, Deserialize)]
// Each is one word of the C ABI.
#[allow(clippy::struct_excessive_bools)]
struct CheckAppsRequest {
    policy: PolicyBundle,
    #[serde(default)]
    grants: Vec<UnlockGrant>,
    /// The uses of grants that the device has saved. Without them, no single-use grant opens an app.
    #[serde(default)]
    grant_uses: Option<GrantUses>,
    /// What an offline code opened, if there is something. It counts until it ends, whatever the clock says.
    #[serde(default)]
    offline_opening: Option<OpeningNow>,
    trusted_now: u64,
    #[serde(default)]
    clock_tampered: bool,
    /// Whether the server confirmed the time since the app started. Left out, the hour counts as unknown.
    #[serde(default)]
    clock_confirmed: bool,
    /// By how many minutes local time is ahead of UTC at `trusted_now`. Left out if Android does not say.
    #[serde(default)]
    utc_offset_min: Option<i32>,
    /// The state that `vigil_ffi_collect_android_usage` returned just now. Left out if time in apps could not be read.
    #[serde(default)]
    usage: Option<AndroidUsage>,
    /// From the last answer of `vigil_ffi_verify_heartbeat_answer`. Without it there is no `limit_report`.
    #[serde(default)]
    reads_limit_reports: bool,
    /// As an earlier call returned it. Left out if there is none, and then `apps` also has each suspended app.
    #[serde(default)]
    state: Option<AppBlocks>,
    apps: Vec<PhoneApp>,
    roles: PhoneRoles,
    /// Whether the phone has just done what the last call asked for.
    #[serde(default)]
    acted: bool,
}

/// JSON response data for `vigil_ffi_check_apps`.
#[derive(Debug, Serialize)]
struct CheckAppsResponse {
    /// To save before the phone does anything, and after the event was queued.
    state: AppBlocks,
    suspend: Vec<String>,
    open: Vec<String>,
    grant_to_begin: Option<String>,
    check_again_in_secs: Option<u64>,
    /// What to report now, if anything.
    tamper_kind: Option<TamperEventKind>,
    tamper_severity: Option<TelemetrySeverity>,
    tamper_metadata: Option<AppBlockReport>,
    /// A second one, about curfews and strict limits.
    limit_report: Option<LimitReportEvent>,
    /// What to tell the user now.
    notices: Vec<BudgetNotice>,
    /// Check again after this many seconds in which the phone was awake.
    check_budgets_in_secs: Option<u64>,
    /// How the apps stand by the last report, for the person who uses the phone.
    status: AppBlockStatus,
}

#[derive(Debug, Serialize)]
struct LimitReportEvent {
    #[serde(rename = "tamper_kind")]
    kind: TamperEventKind,
    #[serde(rename = "tamper_severity")]
    severity: TelemetrySeverity,
    #[serde(rename = "tamper_metadata")]
    metadata: AppLimitReport,
}

requests!(with_policy: ListAppsToCheckRequest, CheckAppsRequest);

fn handle_list(req: ListAppsToCheckRequest) -> ListAppsToCheckResponse {
    ListAppsToCheckResponse {
        names: req.state.unwrap_or_default().to_ask_about(&req.policy),
        needs_usage: needs_usage(&req.policy),
    }
}

fn handle_check(req: CheckAppsRequest) -> CheckAppsResponse {
    let is_first = req.state.is_none();
    let mut state = req.state.unwrap_or_default();
    let opening = req.offline_opening.as_ref().and_then(OpeningNow::running);
    let now = PhoneNow {
        grants: GrantsNow {
            grants: &req.grants,
            uses: &req.grant_uses.unwrap_or_default(),
            clock: make_clock_health(req.trusted_now, req.clock_tampered),
            opening: opening.as_ref(),
        },
        clock_confirmed: req.clock_confirmed,
        utc_offset_min: req.utc_offset_min,
        usage: req.usage.as_ref(),
        reads_limit_reports: req.reads_limit_reports,
    };
    let steps = state.check(&req.policy, now, &req.apps, &req.roles, is_first, req.acted);
    CheckAppsResponse {
        status: state.status(&req.policy),
        state,
        suspend: steps.suspend,
        open: steps.open,
        grant_to_begin: steps.grant_to_begin,
        check_again_in_secs: steps.check_again_in_secs,
        tamper_kind: steps.report.as_ref().map(AppBlockReport::kind),
        tamper_severity: steps.report.as_ref().map(AppBlockReport::severity),
        tamper_metadata: steps.report,
        limit_report: steps.limit_report.map(|report| LimitReportEvent {
            kind: report.kind(),
            severity: report.kind().report_rule().min_severity,
            metadata: report,
        }),
        notices: steps.notices,
        check_budgets_in_secs: steps.check_budgets_in_secs,
    }
}

/// Name the apps that the phone has to look at for [`vigil_ffi_check_apps`].
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ListAppsToCheckRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_list_apps_to_check(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_list(req)))
}

/// Say which apps to suspend and which to open again, and what to report.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckAppsRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_check_apps(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_check(req)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::call_ffi;
    use serde_json::{Value, json};
    use vigil_core::{StarterProfileKind, build_starter_policy};

    const GAME: &str = "org.example.game";

    fn policy() -> PolicyBundle {
        let kind = StarterProfileKind::Standard;
        let mut policy =
            build_starter_policy(kind, "pol_a", "usr_a", Some("dev_a".to_owned()), 1_000, 90);
        policy.apps.deny = vec![GAME.to_owned()];
        policy
    }

    fn check(change: &Value) -> Value {
        let mut request = json!({
            "policy": policy(),
            "trusted_now": 2_000,
            "apps": [{ "name": GAME, "state": "open", "system": false }],
            "roles": {
                "phone": [], "messages": [], "launcher": ["org.example.home"], "keyboards": [],
                "settings": ["com.android.settings"], "accessibility": [],
            },
        });
        for (name, value) in change.as_object().expect("object") {
            request[name] = value.clone();
        }
        call_ffi(vigil_ffi_check_apps, &request)
    }

    #[test]
    fn an_app_is_listed_suspended_and_reported_without_its_name() {
        let listed = call_ffi(vigil_ffi_list_apps_to_check, &json!({ "policy": policy() }));
        assert_eq!(listed["data"]["names"], json!([GAME]));

        let first = check(&json!({}))["data"].take();
        assert_eq!(first["suspend"], json!([GAME]));
        assert_eq!(first["tamper_kind"], Value::Null);
        assert_eq!(first["status"], "unknown");
        let suspended = json!([{ "name": GAME, "state": "suspended", "system": false }]);
        let acted = json!({ "state": first["state"], "apps": suspended, "acted": true });
        let second = check(&acted)["data"].take();
        assert_eq!(second["suspend"], json!([]));
        assert_eq!(second["tamper_kind"], "APPS_BLOCKED");
        assert_eq!(second["tamper_severity"], "INFO");
        assert_eq!(second["status"], "in_place");
        assert_eq!(
            second["tamper_metadata"],
            json!({ "policy_version": policy().policy_version, "blocked": ["named"], "not_blocked": [] })
        );
    }

    #[test]
    fn a_grant_opens_the_app_and_a_single_use_one_has_to_begin() {
        let grant = |single_use: bool| {
            json!({
                "grant_id": "grt_a", "device_id": "dev_a", "issued_by_moderator_id": "mod_a",
                "scope": { "type": "allow_app", "value": GAME }, "reason": "",
                "not_before": 1_000, "expires_at": 3_000, "single_use": single_use,
            })
        };
        let open = check(&json!({ "grants": [grant(false)] }))["data"].take();
        assert_eq!(open["suspend"], json!([]));
        assert_eq!(open["check_again_in_secs"], 1_003);
        let unused = check(&json!({ "grants": [grant(true)] }))["data"].take();
        assert_eq!(unused["suspend"], json!([GAME]));
        assert_eq!(unused["grant_to_begin"], "grt_a");
        let uses = json!({ "grt_a": 2_500 });
        let begun = check(&json!({ "grants": [grant(true)], "grant_uses": uses }))["data"].take();
        assert_eq!(begun["suspend"], json!([]));
        assert_eq!(begun["check_again_in_secs"], 503);
    }

    #[test]
    fn blocked_hours_need_a_confirmed_time_and_the_time_zone() {
        let mut policy = json!(policy());
        policy["apps"] = json!({ "schedules": [{
            "id": "night", "apps": [GAME], "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
            "block_start_local": "22:00", "block_end_local": "07:00", "timezone": "UTC",
        }] });
        let noon = 1_797_508_800;
        let hours = |confirmed: Value, offset: Value| {
            let mut state = Value::Null;
            // The second check in a row at which the hour is unknown suspends.
            for _ in 0..2 {
                let request = json!({
                    "policy": policy, "trusted_now": noon, "state": state,
                    "clock_confirmed": confirmed, "utc_offset_min": offset,
                });
                let answer = check(&request)["data"].take();
                if answer["suspend"] == json!([GAME]) {
                    return true;
                }
                state = answer["state"].clone();
            }
            false
        };
        assert!(!hours(json!(true), json!(0)));
        assert!(hours(json!(true), json!(660)), "23:00 there");
        assert!(hours(json!(true), Value::Null));
        assert!(hours(json!(false), json!(0)));
        // An older shim names neither.
        let first = check(&json!({ "policy": policy, "trusted_now": noon }))["data"].take();
        assert_eq!(first["check_again_in_secs"], 60);
        let again = json!({ "policy": policy, "trusted_now": noon, "state": first["state"] });
        assert_eq!(check(&again)["data"]["suspend"], json!([GAME]));
        for (name, value) in [
            ("clock_confirmed", json!("yes")),
            ("utc_offset_min", json!("UTC")),
        ] {
            let mut request = json!({ "policy": policy, "trusted_now": noon });
            request[name] = value;
            assert_eq!(check(&request)["ok"], false, "{name}");
        }
    }

    #[test]
    fn a_used_up_budget_suspends_and_tells_and_what_a_phone_cannot_do_is_reported() {
        let noon = 1_797_508_800_u64;
        let reading = |passed: u64| {
            json!({
                "wall_ms": (noon + passed) * 1_000, "monotonic_ms": (500 + passed) * 1_000, "boot_count": 3,
                "utc_offset_min": 0, "trusted_now": noon + passed, "clock_confirmed": true,
            })
        };
        let collect = |request: Value| {
            let answer = call_ffi(
                crate::android_usage::vigil_ffi_collect_android_usage,
                &request,
            );
            assert_eq!(answer["ok"], true);
            answer["data"]["state"].clone()
        };
        let begun = collect(json!({ "reading": reading(0), "access": true, "events": [] }));
        let opened =
            json!([{ "type": 1, "time_ms": noon * 1_000, "package": GAME, "class": "Main" }]);
        let used = collect(
            json!({ "state": begun, "reading": reading(600), "access": true, "events": opened }),
        );

        let ask = |apps: Value, usage: &Value| {
            let mut policy = json!(policy());
            policy["apps"] =
                json!({ "limits": [{ "id": "play", "apps": apps, "daily_budget_minutes": 10 }] });
            let listed = call_ffi(vigil_ffi_list_apps_to_check, &json!({ "policy": policy }));
            assert_eq!(listed["data"]["needs_usage"], true);
            let request = json!({
                "policy": policy, "trusted_now": noon + 600, "clock_confirmed": true, "utc_offset_min": 0,
                "usage": usage, "reads_limit_reports": true,
            });
            check(&request)["data"].take()
        };
        let named = ask(json!([GAME]), &used);
        assert_eq!(named["suspend"], json!([GAME]));
        let told = json!([{ "kind": "used_up", "minutes_left": 0, "closes": true }]);
        assert_eq!(named["notices"], told);
        assert_eq!(named["check_again_in_secs"], 43_200 - 600 + 2);

        let kind = ask(json!(["category:games"]), &used);
        assert_eq!(kind["suspend"], json!([]));
        assert_eq!(
            kind["limit_report"]["tamper_kind"],
            "APP_LIMIT_NOT_ENFORCED"
        );
        assert_eq!(kind["limit_report"]["tamper_severity"], "WARN");
        assert_eq!(
            kind["limit_report"]["tamper_metadata"],
            json!({ "policy_version": policy().policy_version, "limit_id": "play", "problem": "still_running" })
        );

        // Left out, time in apps is unknown, and one such check closes nothing.
        let unknown = ask(json!([GAME]), &Value::Null);
        assert_eq!(unknown["suspend"], json!([]));
        assert_eq!(unknown["check_budgets_in_secs"], 60);
        assert_eq!(check(&json!({ "usage": "none" }))["ok"], false);
    }

    #[test]
    fn a_missing_role_suspends_nothing_and_a_bad_request_is_an_error() {
        let unknown = check(&json!({ "roles": {} }))["data"].take();
        assert_eq!(unknown["suspend"], json!([]));
        assert_eq!(unknown["tamper_kind"], "APP_NOT_BLOCKED");
        for change in [
            json!({ "roles": null }),
            json!({ "apps": null }),
            json!({ "apps": [{ "name": GAME, "state": "maybe" }] }),
            json!({ "state": 3 }),
            json!({ "trusted_now": null }),
        ] {
            assert_eq!(check(&change)["ok"], false, "{change}");
        }
    }

    #[test]
    fn preinstalled_and_trading_apps_suspend_while_critical_os_apps_stay_open() {
        let mut pol = policy();
        pol.apps.deny = vec![
            "com.android.chrome".to_owned(),
            "com.coinbase.android".to_owned(),
            "com.android.systemui".to_owned(),
            GAME.to_owned(),
        ];
        let answer = check(&json!({
            "policy": pol,
            "apps": [
                { "name": "com.android.chrome", "state": "open", "system": true, "persistent": false },
                { "name": "com.coinbase.android", "state": "open", "system": false, "persistent": false },
                { "name": "com.android.systemui", "state": "open", "system": true, "persistent": true },
                { "name": GAME, "state": "open", "system": true, "persistent": true },
            ],
        }))["data"]
            .take();
        assert_eq!(
            answer["suspend"],
            json!(["com.android.chrome", "com.coinbase.android"])
        );
    }
}
