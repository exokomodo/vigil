//! Offline codes on a phone: a try that is saved before the code is checked, and what the code opened. The rules are in
//! `vigil_core::offline` and `vigil_core::offline_opening`.

use std::ffi::c_char;

use serde::{Deserialize, Serialize};
use vigil_core::{
    Challenge, OfflineError, OfflineOpening, OfflineSecret, OfflineTries, OfflineVerifier,
    RunningOpening, SinceBoot, TamperEventKind, TelemetrySeverity, device_short_id,
};

use crate::{FfiError, requests, run_ffi_json};

/// What an offline code opened, for a decision at `since_boot`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OpeningNow {
    /// As `vigil_ffi_redeem_offline_code` returned it.
    opening: OfflineOpening,
    since_boot: SinceBoot,
}

impl OpeningNow {
    pub(crate) fn running(&self) -> Option<RunningOpening> {
        self.opening.running(&self.since_boot)
    }
}

/// JSON request payload for `vigil_ffi_begin_offline_try`. Every field is required, because tries that are left out would
/// not count.
#[derive(Debug, Deserialize)]
struct BeginOfflineTryRequest {
    /// As the last call returned them, or an empty list.
    tries: OfflineTries,
    since_boot: SinceBoot,
}

/// JSON response data for `vigil_ffi_begin_offline_try`.
#[derive(Debug, Serialize)]
struct BeginOfflineTryResponse {
    /// To save before the code is checked.
    tries: OfflineTries,
    /// If there were too many tries: the seconds until the next one. No code may be checked then.
    wait_secs: Option<u64>,
}

/// JSON request payload for `vigil_ffi_redeem_offline_code`. Every field but the last is required.
#[derive(Deserialize)]
struct RedeemOfflineCodeRequest {
    device_id: String,
    offline_secret_b64: String,
    challenge: String,
    /// What the person typed.
    code: String,
    /// Counter of the last challenge that was used, or 0.
    consumed_counter: u32,
    /// As `vigil_ffi_begin_offline_try` returned them, and as they are saved now.
    tries: OfflineTries,
    since_boot: SinceBoot,
    /// What an earlier code opened. The longer one stays.
    #[serde(default)]
    opening: Option<OfflineOpening>,
}

/// JSON response data for `vigil_ffi_redeem_offline_code`. All of it has to be saved and the event queued before
/// anything opens.
#[derive(Debug, Serialize)]
struct RedeemOfflineCodeResponse {
    consumed_counter: u32,
    tries: OfflineTries,
    opening: OfflineOpening,
    tamper_kind: TamperEventKind,
    tamper_severity: TelemetrySeverity,
    tamper_metadata: serde_json::Value,
}

/// JSON request payload for `vigil_ffi_show_offline_opening`.
#[derive(Debug, Deserialize)]
struct ShowOfflineOpeningRequest {
    offline_opening: OpeningNow,
}

/// JSON response data for `vigil_ffi_show_offline_opening`.
#[derive(Debug, Serialize)]
struct ShowOfflineOpeningResponse {
    /// The seconds until it ends. `null` if it is over.
    left_secs: Option<u64>,
}

requests!(without_policy: BeginOfflineTryRequest, RedeemOfflineCodeRequest, ShowOfflineOpeningRequest);

fn handle_begin(req: BeginOfflineTryRequest) -> Result<BeginOfflineTryResponse, FfiError> {
    let mut tries = req.tries;
    let wait_secs = match tries.begin(req.since_boot.secs) {
        Ok(()) => None,
        Err(OfflineError::RateLimited { retry_after_secs }) => Some(retry_after_secs),
        Err(other) => return Err(FfiError::new("unreadable", &other)),
    };
    Ok(BeginOfflineTryResponse { tries, wait_secs })
}

fn handle_redeem(req: RedeemOfflineCodeRequest) -> Result<RedeemOfflineCodeResponse, FfiError> {
    if req.tries.is_empty() {
        return Err(FfiError::new(
            "no_try_begun",
            &"the try has to be saved first",
        ));
    }
    let secret = OfflineSecret::parse_encoded(&req.offline_secret_b64)
        .map_err(|e| FfiError::new("unreadable", &e))?;
    let challenge =
        Challenge::parse(&req.challenge).map_err(|e| FfiError::new("unreadable", &e))?;
    let short_id = device_short_id(&req.device_id);
    let mut verifier = OfflineVerifier::new(req.device_id, short_id, secret)
        .resuming_after(req.consumed_counter)
        .with_tries(req.tries);
    let action = verifier
        .finish_try(&challenge, &req.code)
        .map_err(|err| match err {
            // Its text could repeat what was typed.
            OfflineError::InvalidResponseCode
            | OfflineError::InvalidResponseFormat(_)
            | OfflineError::InvalidActionCode(_) => {
                FfiError::new("wrong_code", &"this is not the code for the challenge")
            }
            OfflineError::ReplayDetected { .. } => FfiError::new("used_up", &err),
            OfflineError::DeviceMismatch => FfiError::new("other_device", &err),
            other => FfiError::new("unreadable", &other),
        })?;
    let opening = OfflineOpening::begin(action, challenge.counter, &req.since_boot)
        .ok_or_else(|| {
            FfiError::new(
                "start_unknown",
                &"the device cannot tell when it was restarted",
            )
        })?
        .or_longer(req.opening, &req.since_boot);
    Ok(RedeemOfflineCodeResponse {
        consumed_counter: verifier.last_consumed_counter(),
        tries: verifier.tries().clone(),
        opening,
        tamper_kind: TamperEventKind::OfflineUnlockUsed,
        tamper_severity: TelemetrySeverity::Warn,
        tamper_metadata: action.report_metadata(challenge.counter),
    })
}

fn handle_show(req: &ShowOfflineOpeningRequest) -> ShowOfflineOpeningResponse {
    ShowOfflineOpeningResponse {
        left_secs: req
            .offline_opening
            .running()
            .map(|running| running.left_secs),
    }
}

/// Count the try of an offline code before the code is checked.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `BeginOfflineTryRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_begin_offline_try(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_begin)
}

/// Check an offline code, and say what it opens and what to report.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `RedeemOfflineCodeRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_redeem_offline_code(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_redeem)
}

/// Say how long what an offline code opened still lasts.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ShowOfflineOpeningRequest`. The returned pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_show_offline_opening(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| Ok::<_, FfiError>(handle_show(&req)))
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use base64::Engine as _;
    use serde_json::{Value, json};
    use vigil_core::{DeviceKeypair, OfflineAction, TYPE_A, build_query, compute_response_code};

    use super::*;
    use crate::tests::call_ffi;
    use crate::{vigil_ffi_evaluate_dns_packet, vigil_ffi_evaluate_sni, vigil_ffi_evaluate_url};

    const DEVICE: &str = "dev_1";

    fn secret() -> OfflineSecret {
        static SECRET: LazyLock<OfflineSecret> = LazyLock::new(|| {
            let any = DeviceKeypair::generate().secret_base64url();
            OfflineSecret::parse_encoded(&any).expect("32 bytes")
        });
        SECRET.clone()
    }

    fn at(secs: u64) -> Value {
        json!({ "boot": "4", "secs": secs })
    }

    fn redeem(challenge: &Challenge, code: &str, changes: &[(&str, Value)]) -> Value {
        let mut request = json!({
            "device_id": DEVICE, "offline_secret_b64": secret().to_base64url(),
            "challenge": challenge.encode(), "code": code, "consumed_counter": 0,
            "tries": [1_000], "since_boot": at(1_000),
        });
        for (name, value) in changes {
            request[*name] = value.clone();
        }
        call_ffi(vigil_ffi_redeem_offline_code, &request)
    }

    fn code(challenge: &Challenge, device: &str, action: OfflineAction) -> String {
        compute_response_code(&secret(), device, challenge, action)
    }

    #[test]
    fn a_try_is_counted_before_the_code_is_checked() {
        let begin = |tries: &Value, secs| {
            let request = json!({ "tries": tries, "since_boot": at(secs) });
            call_ffi(vigil_ffi_begin_offline_try, &request)["data"].clone()
        };
        let mut tries = json!([]);
        for _ in 0..5 {
            let answer = begin(&tries, 1_000);
            assert_eq!(answer["wait_secs"], Value::Null);
            tries = answer["tries"].clone();
        }
        let refused = begin(&tries, 1_600);
        assert_eq!(refused["wait_secs"], 3_000);
        assert_eq!(refused["tries"], tries);
        let without = json!({ "since_boot": at(1_000) });
        assert_eq!(call_ffi(vigil_ffi_begin_offline_try, &without)["ok"], false);
    }

    #[test]
    fn a_code_opens_and_is_reported_and_a_wrong_one_is_refused() {
        let challenge = Challenge::next(DEVICE, 0).expect("challenge");
        let right = code(&challenge, DEVICE, OfflineAction::Pause1h);
        let accepted = redeem(&challenge, &right, &[]);
        let data = &accepted["data"];
        assert_eq!(data["consumed_counter"], 1);
        assert_eq!(data["tries"], json!([]));
        assert_eq!(data["tamper_kind"], "OFFLINE_UNLOCK_USED");
        assert_eq!(
            data["tamper_metadata"],
            json!({ "action": "pause_1h", "action_code": 2, "challenge_counter": 1 })
        );

        let foreign = Challenge::next("dev_2", 0).expect("challenge");
        for (refusal, answer) in [
            ("wrong_code", redeem(&challenge, "2-0000-0000", &[])),
            ("wrong_code", redeem(&challenge, "hidden words", &[])),
            // The code that another device would take, and the challenge of another one.
            (
                "wrong_code",
                redeem(
                    &challenge,
                    &code(&challenge, "dev_2", OfflineAction::Pause1h),
                    &[],
                ),
            ),
            (
                "other_device",
                redeem(
                    &foreign,
                    &code(&foreign, "dev_2", OfflineAction::Pause1h),
                    &[],
                ),
            ),
            (
                "used_up",
                redeem(&challenge, &right, &[("consumed_counter", json!(1))]),
            ),
            (
                "no_try_begun",
                redeem(&challenge, &right, &[("tries", json!([]))]),
            ),
            (
                "start_unknown",
                redeem(
                    &challenge,
                    &right,
                    &[("since_boot", json!({ "boot": "", "secs": 1_000 }))],
                ),
            ),
        ] {
            assert_eq!(answer["ok"], false);
            assert_eq!(answer["code"], refusal);
            let text = answer["error"].as_str().expect("text");
            assert!(!text.contains("hidden"));
        }
    }

    #[test]
    fn what_a_code_opened_decides_until_it_ends_and_no_longer() {
        let challenge = Challenge::next(DEVICE, 0).expect("challenge");
        let right = code(&challenge, DEVICE, OfflineAction::Captive15m);
        let opening = redeem(&challenge, &right, &[])["data"]["opening"].clone();
        let is_open = |boot: &str, secs: u64, tampered: bool| {
            let now = json!({ "opening": opening, "since_boot": { "boot": boot, "secs": secs } });
            let request = json!({
                "policy": {
                    "policy_id": "pol_1", "policy_version": 1, "user_id": "usr_1",
                    "issued_at": 1_000, "not_before": 1_000, "expires_at": 9_000,
                    "domains": { "deny": ["denied.test"] },
                },
                "trusted_now": 2_000, "clock_tampered": tampered, "offline_opening": now,
                "hostname": "denied.test", "url": "https://denied.test/",
                "packet_b64": crate::BASE64_STANDARD
                    .encode(build_query(1, "denied.test", TYPE_A).expect("query")),
            });
            let dns =
                call_ffi(vigil_ffi_evaluate_dns_packet, &request)["data"]["action"] == "allow";
            let sni = call_ffi(vigil_ffi_evaluate_sni, &request)["data"]["action"] == "allow";
            let url = call_ffi(vigil_ffi_evaluate_url, &request)["data"]["allowed"] == true;
            let left = call_ffi(vigil_ffi_show_offline_opening, &request);
            assert_eq!((dns, url), (sni, sni));
            assert_eq!(left["data"]["left_secs"].is_u64(), sni);
            sni
        };
        for tampered in [false, true] {
            assert!(is_open("4", 1_000, tampered));
            assert!(is_open("4", 1_899, tampered));
            assert!(!is_open("4", 1_900, tampered));
            // After a restart, also if its clock is past the saved time.
            assert!(!is_open("5", 10, tampered));
            assert!(!is_open("5", 1_100, tampered));
            assert!(!is_open("", 1_100, tampered));
        }
    }
}
