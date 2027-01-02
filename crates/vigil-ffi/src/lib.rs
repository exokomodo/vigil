//! Thin C ABI JSON-envelope FFI bridge delegating 100% of Vigil policy, cryptography,
//! DNS/SNI/QUIC inspection, URL keyword filtering, anti-bypass detection, and offline
//! challenge-response verification to [`vigil_core`].
//!
//! All `extern "C"` functions but the two for the packets of a relay accept UTF-8 NUL-terminated C strings (`const char*`),
//! catch unwinds before crossing the FFI boundary, and return a newly allocated
//! NUL-terminated UTF-8 JSON envelope (`char*`) that callers must release via
//! [`vigil_ffi_string_free`].
//!
//! Response envelope format:
//! - Success: `{"ok":true,"data":{...}}`
//! - Failure: `{"ok":false,"error":"<message>"}`

mod access_requests;
mod android_usage;
mod app_blocks;
mod device;
mod journal;
mod lists;
mod offline;
mod other_profiles;
mod relay;
mod unnamed_connections;

use std::ffi::{CStr, CString, c_char};
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use lists::{GivenList, VerifyBlocklistFileRequest, handle_verify_blocklist_file};
use offline::OpeningNow;
use serde::{Deserialize, Serialize};
use vigil_core::{
    AntiBypassDetector, Blocklist, BlocklistRef, Challenge, ClientQuery, ClockHealth,
    ClockTamperReason, CosignedEnvelope, CosignedKind, Decision, DecisionReason, DnsMessage,
    GrantUses, ModeratorPublicKey, OfflineSecret, OfflineVerifier, PolicyBundle, PolicyEvaluator,
    PolicyTarget, PolicyVersionGuard, QuicInspectResult, ReleaseError, ReleaseGrant,
    ReleaseKeyHolders, SafeSearchMap, SignedEnvelope, SniParseResult, TamperEventKind,
    TelemetrySeverity, UnlockGrant, UnnamedReason, UrlFilterEvaluator, build_nxdomain_response,
    build_safesearch_answer, build_safesearch_cname_response, build_safesearch_query,
    extract_alias_targets, extract_client_hello_sni, inspect_quic_initial, read_client_query,
    refuse_unlisted_sites, strip_ech_from_response, verify_key_holder_change, verify_release,
};

#[derive(Debug, Serialize)]
struct FfiOkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Debug, Serialize)]
struct FfiErrEnvelope {
    ok: bool,
    #[serde(flatten)]
    error: FfiError,
}

/// Why a call was refused. Only the text is there for every function.
#[derive(Debug, Default, Serialize)]
struct FfiError {
    #[serde(rename = "error")]
    message: String,
    /// The kind of refusal, for a caller that has to tell them apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    /// Kind of the tamper event to report for the refusal, with its severity and metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    tamper_kind: Option<TamperEventKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tamper_severity: Option<TelemetrySeverity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tamper_metadata: Option<serde_json::Value>,
}

impl FfiError {
    fn new(code: &'static str, reason: &impl ToString) -> Self {
        Self {
            message: reason.to_string(),
            code: Some(code),
            ..Self::default()
        }
    }
}

impl From<String> for FfiError {
    fn from(message: String) -> Self {
        Self {
            message,
            ..Self::default()
        }
    }
}

/// JSON request payload for `vigil_ffi_verify_policy`.
#[derive(Debug, Deserialize)]
struct VerifyPolicyRequest {
    envelope: SignedEnvelope,
    moderator_pk_b64: String,
    /// The device's user. Without it, the policy's user is not checked.
    #[serde(default)]
    user_id: Option<String>,
    /// This device. Without it, a policy for a single device is refused.
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    last_applied_version: u64,
    #[serde(default)]
    last_applied_sha256: Option<String>,
    #[serde(default)]
    trusted_now: Option<u64>,
}

/// JSON response data for `vigil_ffi_verify_policy`.
#[derive(Debug, Serialize)]
struct VerifyPolicyResponse {
    /// SHA-256 of the compiled list without which the policy cannot be enforced as it is meant, in lowercase. Null
    /// if it needs none, or names something that is not a digest and can never arrive.
    list_to_fetch: Option<String>,
    policy: PolicyBundle,
    payload_sha256_hex: String,
    moderator_key_id: String,
}

/// JSON request payload for `vigil_ffi_validate_moderator_key`.
#[derive(Debug, Deserialize)]
struct ValidateModeratorKeyRequest {
    moderator_pk_b64: String,
}

/// JSON response data for `vigil_ffi_validate_moderator_key`.
#[derive(Debug, Serialize)]
struct ValidateModeratorKeyResponse {
    /// Always `true`: a key that is not valid is an error.
    valid: bool,
    moderator_key_id: String,
}

/// A request to one of the functions. [`run_ffi_json`] takes nothing else, so every request says whether it has a policy.
trait Request: for<'de> Deserialize<'de> {
    /// The policy that the caller wants to be enforced.
    fn policy(&self) -> Option<&PolicyBundle>;
}

macro_rules! requests {
    (with_policy: $($with:ty),+; without_policy: $($without:ty),+ $(,)?) => {
        $crate::requests!(with_policy: $($with),+);
        $crate::requests!(without_policy: $($without),+);
    };
    (with_policy: $($with:ty),+ $(,)?) => {
        $(impl $crate::Request for $with {
            fn policy(&self) -> Option<&vigil_core::PolicyBundle> {
                Some(&self.policy)
            }
        })+
    };
    (without_policy: $($without:ty),+ $(,)?) => {
        $(impl $crate::Request for $without {
            fn policy(&self) -> Option<&vigil_core::PolicyBundle> {
                None
            }
        })+
    };
}
use requests;

requests!(
    with_policy: EvaluateDnsRequest, EvaluateSniRequest, EvaluateUrlRequest, CheckAntiBypassRequest;
    // `vigil_core` refuses the policy in a `VerifyPolicyRequest` once it has checked the signature.
    without_policy: VerifyPolicyRequest, ValidateModeratorKeyRequest, IssueOfflineChallengeRequest,
        VerifyOfflineRequest, VerifyCosignedRequest, EvaluateBlocklistRequest, VerifyBlocklistFileRequest,
);

/// JSON request payload for `vigil_ffi_evaluate_dns_packet`.
#[derive(Debug, Clone, Deserialize)]
struct EvaluateDnsRequest {
    policy: PolicyBundle,
    #[serde(default)]
    grants: Vec<UnlockGrant>,
    /// The uses of grants that the device has saved. With them, a single-use grant opens nothing before its use has
    /// begun or after it is over. Without them, a caller must leave such grants out itself.
    #[serde(default)]
    grant_uses: Option<GrantUses>,
    /// What an offline code opened, if there is something. It counts until it ends, whatever the clock says.
    #[serde(default)]
    offline_opening: Option<OpeningNow>,
    /// Raw DNS wire-format query or response packet encoded as standard base64.
    packet_b64: String,
    /// The query that `packet_b64` came back for, before Rust changed it. With it, both are checked, and the answer
    /// has what to give to whoever asked.
    #[serde(default)]
    query_b64: Option<String>,
    /// The relay of the tunnel that the answer goes into. With it, the relay remembers which addresses an allowed answer
    /// to `query_b64` gives for the name, before the app gets it.
    #[serde(default)]
    relay: Option<u64>,
    #[serde(default)]
    domain_categories: Vec<String>,
    /// Optional compiled binary `lists.blk` artifact encoded as standard base64.
    #[serde(default)]
    lists_blk_b64: Option<String>,
    /// Path of the file with the list, for a caller that cannot hand it over each time. It is read only if the
    /// policy needs a list, and not if `lists_blk_b64` has one.
    #[serde(default)]
    lists_blk_path: Option<PathBuf>,
    trusted_now: u64,
    #[serde(default)]
    clock_tampered: bool,
}

/// JSON response data for `vigil_ffi_evaluate_dns_packet`.
#[derive(Debug, Serialize)]
struct EvaluateDnsResponse {
    /// `"allow"`, `"block"`, `"rewrite_safesearch"`, or `"strip_ech"`. With `query_b64` also `"ignore"` for a packet
    /// that does not answer the query, and `"retry_tcp"` for an answer that was cut.
    action: String,
    /// Normalized queried domain name (if parsed).
    queried_domain: Option<String>,
    /// Reason string explaining the decision.
    reason: String,
    /// Optional synthetic or rewritten DNS wire-format response packet (standard base64).
    response_packet_b64: Option<String>,
    /// What to send to a DNS server to answer this query (standard base64). Nothing else may be sent.
    forward_packet_b64: Option<String>,
    /// Whether ECH parameters were stripped from an `HTTPS`/`SVCB` DNS response.
    ech_stripped: bool,
    /// Optional tamper/bypass event kind if an anti-bypass rule fired.
    tamper_kind: Option<TamperEventKind>,
    /// Optional telemetry severity if `tamper_kind` is present.
    tamper_severity: Option<TelemetrySeverity>,
}

/// JSON request payload for `vigil_ffi_evaluate_sni`.
#[derive(Debug, Clone, Deserialize)]
struct EvaluateSniRequest {
    policy: PolicyBundle,
    #[serde(default)]
    grants: Vec<UnlockGrant>,
    /// The uses of grants that the device has saved. With them, a single-use grant opens nothing before its use has
    /// begun or after it is over. Without them, a caller must leave such grants out itself.
    #[serde(default)]
    grant_uses: Option<GrantUses>,
    /// What an offline code opened, if there is something. It counts until it ends, whatever the clock says.
    #[serde(default)]
    offline_opening: Option<OpeningNow>,
    /// Optional raw TLS `ClientHello` records (TCP) or QUIC Initial datagram (UDP), standard base64.
    #[serde(default)]
    payload_b64: Option<String>,
    /// Optional pre-parsed SNI / hostname provided by the OS filter (e.g., `NEFilterSocketFlow`).
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    dst_ip: Option<String>,
    #[serde(default = "default_https_port")]
    dst_port: u16,
    #[serde(default)]
    is_udp: bool,
    /// Whether a relay saw a QUIC connection start. Never taken from a caller, who gives the datagram instead.
    #[serde(skip)]
    is_quic: bool,
    #[serde(default)]
    domain_categories: Vec<String>,
    /// Optional compiled binary `lists.blk` artifact encoded as standard base64.
    #[serde(default)]
    lists_blk_b64: Option<String>,
    /// Path of the file with the list, for a caller that cannot hand it over each time. It is read only if the
    /// policy needs a list, and not if `lists_blk_b64` has one.
    #[serde(default)]
    lists_blk_path: Option<PathBuf>,
    trusted_now: u64,
    #[serde(default)]
    clock_tampered: bool,
}

const fn default_https_port() -> u16 {
    443
}

/// JSON response data for `vigil_ffi_evaluate_sni`.
#[derive(Debug, Serialize)]
struct EvaluateSniResponse {
    /// `"allow"`, `"block"`, or `"need_more_data"`.
    action: String,
    /// Extracted or supplied normalized SNI hostname, if available.
    sni: Option<String>,
    /// Whether the inspected UDP payload was identified as a QUIC Initial packet.
    is_quic_initial: bool,
    /// Human-readable reason explaining the decision.
    reason: String,
    /// Optional tamper/bypass event kind.
    tamper_kind: Option<TamperEventKind>,
    /// Optional telemetry severity.
    tamper_severity: Option<TelemetrySeverity>,
    /// Set if no rule for a site could decide, because nobody can say which site it is for. An allowed connection with
    /// this has to be counted, and not taken for one to an allowed site. A relay counts its own.
    unnamed: Option<UnnamedReason>,
}

/// JSON request payload for `vigil_ffi_evaluate_url`.
#[derive(Debug, Clone, Deserialize)]
struct EvaluateUrlRequest {
    policy: PolicyBundle,
    #[serde(default)]
    grants: Vec<UnlockGrant>,
    /// The uses of grants that the device has saved. With them, a single-use grant opens nothing before its use has
    /// begun or after it is over. Without them, a caller must leave such grants out itself.
    #[serde(default)]
    grant_uses: Option<GrantUses>,
    /// What an offline code opened, if there is something. It counts until it ends, whatever the clock says.
    #[serde(default)]
    offline_opening: Option<OpeningNow>,
    url: String,
    #[serde(default)]
    domain_categories: Vec<String>,
    /// Optional compiled binary `lists.blk` artifact encoded as standard base64.
    #[serde(default)]
    lists_blk_b64: Option<String>,
    /// Path of the file with the list, for a caller that cannot hand it over each time. It is read only if the
    /// policy needs a list, and not if `lists_blk_b64` has one.
    #[serde(default)]
    lists_blk_path: Option<PathBuf>,
    trusted_now: u64,
    #[serde(default)]
    clock_tampered: bool,
}

/// JSON response data for `vigil_ffi_evaluate_url`.
#[derive(Debug, Serialize)]
struct EvaluateUrlResponse {
    allowed: bool,
    host: String,
    normalized_path: String,
    reason: String,
    /// Optional tamper/bypass event kind.
    tamper_kind: Option<TamperEventKind>,
    /// Optional telemetry severity.
    tamper_severity: Option<TelemetrySeverity>,
}

/// JSON request payload for `vigil_ffi_check_antibypass`.
#[derive(Debug, Deserialize)]
struct CheckAntiBypassRequest {
    policy: PolicyBundle,
    #[serde(default)]
    dst_ip: Option<String>,
    #[serde(default)]
    dst_host: Option<String>,
    dst_port: u16,
    #[serde(default)]
    is_udp: bool,
}

/// The decision, and the grant that the caller can use to change it.
#[derive(Debug, Serialize)]
struct WithGrantToBegin<T> {
    #[serde(flatten)]
    decision: T,
    /// ID of a single-use grant that would open what is blocked. The caller begins its use with
    /// `vigil_ffi_begin_grant_use`, saves that and asks again. Until then it stays blocked.
    grant_to_begin: Option<String>,
}

/// A request for a decision that grants can change.
trait TakesGrants: Clone {
    type Decision;
    fn grants(&mut self) -> &mut Vec<UnlockGrant>;
    fn uses(&self) -> Option<&GrantUses>;
    fn trusted_now(&self) -> u64;
    fn decide(self) -> Result<Self::Decision, String>;
    fn is_blocked(decision: &Self::Decision) -> bool;
}

macro_rules! takes_grants {
    ($request:ty, $decision:ty, $handler:ident, $is_blocked:expr) => {
        impl TakesGrants for $request {
            type Decision = $decision;
            fn grants(&mut self) -> &mut Vec<UnlockGrant> {
                &mut self.grants
            }
            fn uses(&self) -> Option<&GrantUses> {
                self.grant_uses.as_ref()
            }
            fn trusted_now(&self) -> u64 {
                self.trusted_now
            }
            fn decide(self) -> Result<$decision, String> {
                $handler(self)
            }
            fn is_blocked(decision: &$decision) -> bool {
                let is_blocked: fn(&$decision) -> bool = $is_blocked;
                is_blocked(decision)
            }
        }
    };
}

takes_grants!(
    EvaluateDnsRequest,
    EvaluateDnsResponse,
    handle_evaluate_dns,
    |decision| decision.action == "block"
);
takes_grants!(
    EvaluateSniRequest,
    EvaluateSniResponse,
    handle_evaluate_sni,
    |decision| decision.action == "block"
);
takes_grants!(
    EvaluateUrlRequest,
    EvaluateUrlResponse,
    handle_evaluate_url,
    |decision| !decision.allowed
);

/// Decide with the grants that apply now. Only if that blocks, look for one whose use has not begun.
fn decide_with_grants<R: TakesGrants>(mut req: R) -> Result<WithGrantToBegin<R::Decision>, String> {
    let mut unused = Vec::new();
    if let Some(uses) = req.uses().cloned() {
        let now = req.trusted_now();
        let grants = std::mem::take(req.grants());
        (*req.grants(), unused) = uses.split(grants, now);
    }
    let decision = req.clone().decide()?;
    let mut grant_to_begin = None;
    if R::is_blocked(&decision) {
        for grant in unused {
            let id = grant.grant_id.clone();
            let mut with_it = req.clone();
            with_it.grants().push(grant);
            if !R::is_blocked(&with_it.decide()?) {
                grant_to_begin = Some(id);
                break;
            }
        }
    }
    Ok(WithGrantToBegin {
        decision,
        grant_to_begin,
    })
}

/// JSON response data for `vigil_ffi_check_antibypass`.
#[derive(Debug, Serialize)]
struct CheckAntiBypassResponse {
    blocked: bool,
    finding: Option<vigil_core::BypassFinding>,
}

/// JSON request payload for `vigil_ffi_issue_offline_challenge`. Every field is required, because a counter that is
/// left out would be used again.
#[derive(Debug, Deserialize)]
struct IssueOfflineChallengeRequest {
    device_id: String,
    /// Counter of the last challenge that this device made, or 0.
    last_issued_counter: u32,
}

/// JSON response data for `vigil_ffi_issue_offline_challenge`.
#[derive(Debug, Serialize)]
struct IssueOfflineChallengeResponse {
    /// In groups of four, to read out.
    challenge: String,
    /// What the caller has to save before it shows the challenge.
    issued_counter: u32,
}

/// JSON request payload for `vigil_ffi_verify_offline_response`.
#[derive(Debug, Deserialize)]
struct VerifyOfflineRequest {
    device_id: String,
    /// 4-byte device short ID encoded as 8 hex chars (e.g., `"AABBCCDD"`).
    device_short_id_hex: String,
    /// 256-bit offline secret encoded as 64-char hex or base64/base64url.
    offline_secret_encoded: String,
    /// Crockford Base32 challenge string.
    challenge: String,
    /// Crockford Base32 response code (`<action>-XXXX-XXXX`).
    response_code: String,
    /// Highest previously consumed challenge counter (replay floor).
    #[serde(default)]
    last_consumed_counter: u32,
    /// Current Unix timestamp in seconds.
    now_secs: u64,
}

/// JSON response data for `vigil_ffi_verify_offline_response`.
#[derive(Debug, Serialize)]
struct VerifyOfflineResponse {
    valid: bool,
    action_code: u8,
    action_name: String,
    consumed_counter: u32,
}

/// JSON request payload for `vigil_ffi_verify_release` and `vigil_ffi_verify_key_holder_change`. Every field
/// is required.
#[derive(Debug, Deserialize)]
struct VerifyCosignedRequest {
    /// As the server handed it over, so that a refusal can say that it is no envelope.
    envelope: serde_json::Value,
    /// The key holders that the device pinned.
    holders: ReleaseKeyHolders,
    device_id: String,
    /// Trusted Unix timestamp in seconds.
    trusted_now: u64,
}

/// JSON response data for `vigil_ffi_verify_release`.
#[derive(Debug, Serialize)]
struct VerifyReleaseResponse {
    release: ReleaseGrant,
}

/// JSON response data for `vigil_ffi_verify_key_holder_change`.
#[derive(Debug, Serialize)]
struct VerifyKeyHolderChangeResponse {
    /// The key holders to pin instead.
    holders: ReleaseKeyHolders,
}

/// JSON request payload for `vigil_ffi_evaluate_blocklist`.
#[derive(Debug, Deserialize)]
struct EvaluateBlocklistRequest {
    /// Compiled binary `lists.blk` artifact encoded as standard base64.
    lists_blk_b64: String,
    /// Domain name to query against the sorted reverse-label table.
    domain: String,
    /// Optional denied category names (when supplied, reports whether `domain` is blocked).
    #[serde(default)]
    deny_categories: Vec<String>,
    /// Optional expected `PolicyBundle.categories.list_bundle_sha256` hex digest.
    #[serde(default)]
    expected_sha256: Option<String>,
}

/// JSON response data for `vigil_ffi_evaluate_blocklist`.
#[derive(Debug, Serialize)]
struct EvaluateBlocklistResponse {
    matched: bool,
    blocked: bool,
    matched_categories: Vec<String>,
    blocked_category: Option<String>,
    payload_sha256: String,
    entry_count: usize,
}

fn make_clock_health(trusted_now: u64, clock_tampered: bool) -> ClockHealth {
    if clock_tampered {
        ClockHealth::Tampered {
            reason: ClockTamperReason::WallDriftExceeded { drift_secs: 3_600 },
            trusted_now,
            detected_wall_ts: trusted_now.saturating_add(3_600),
        }
    } else {
        ClockHealth::Verified { trusted_now }
    }
}

fn serialize_ok<T: Serialize>(data: T) -> *mut c_char {
    let envelope = FfiOkEnvelope { ok: true, data };
    let json = serde_json::to_string(&envelope)
        .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"serialization error: {e}\"}}"));
    string_into_raw(&json)
}

fn serialize_err(error: FfiError) -> *mut c_char {
    let envelope = FfiErrEnvelope { ok: false, error };
    let json = serde_json::to_string(&envelope)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"internal serialization error\"}".to_owned());
    string_into_raw(&json)
}

fn string_into_raw(s: &str) -> *mut c_char {
    let sanitized = s.replace('\0', "");
    CString::new(sanitized)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"nul byte\"}").expect("valid"))
        .into_raw()
}

/// Read a NUL-terminated UTF-8 C string safely.
///
/// # Safety
///
/// `ptr` must either be null (returns an error) or point to a valid NUL-terminated C string
/// readable for the duration of this call.
#[allow(unsafe_code)]
unsafe fn read_c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null input pointer".to_owned());
    }
    // SAFETY: Caller guarantees `ptr` is non-null and points to a valid NUL-terminated buffer.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(ToOwned::to_owned)
        .map_err(|e| format!("invalid UTF-8 input: {e}"))
}

fn run_ffi_json<Req, Resp, E, F>(request_json: *const c_char, handler: F) -> *mut c_char
where
    Req: Request,
    Resp: Serialize,
    E: Into<FfiError>,
    F: FnOnce(Req) -> Result<Resp, E>,
{
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<Resp, FfiError> {
        // SAFETY: `request_json` is checked for null inside `read_c_str` and must be a valid
        // NUL-terminated UTF-8 string supplied by the FFI caller.
        #[allow(unsafe_code)]
        let raw = unsafe { read_c_str(request_json)? };
        let req: Req = serde_json::from_str(&raw).map_err(|e| unreadable_json(&e))?;
        if let Some(policy) = req.policy() {
            refuse_unlisted_sites(policy).map_err(|e| e.to_string())?;
        }
        handler(req).map_err(Into::into)
    }));

    match result {
        Ok(Ok(resp)) => serialize_ok(resp),
        Ok(Err(err)) => serialize_err(err),
        Err(_) => serialize_err("internal panic across FFI boundary".to_owned().into()),
    }
}

/// Says where a request cannot be read, and not what is there: `serde_json` can quote the value, and that may be a
/// secret, a token or a whole answer of the server.
fn unreadable_json(err: &serde_json::Error) -> String {
    format!(
        "invalid JSON request at line {}, column {}",
        err.line(),
        err.column()
    )
}

fn decision_reason_label(reason: &DecisionReason) -> String {
    match reason {
        DecisionReason::ActiveGrant { grant_id } => format!("active_grant:{grant_id}"),
        DecisionReason::ExplicitDeny => "explicit_deny".to_owned(),
        DecisionReason::ExplicitAllow => "explicit_allow".to_owned(),
        DecisionReason::CategoryDeny { category } => format!("category_deny:{category}"),
        DecisionReason::ScheduleCurfew { schedule_id } => format!("schedule_curfew:{schedule_id}"),
        DecisionReason::CurfewTimeUnknown { schedule_id } => {
            format!("curfew_time_unknown:{schedule_id}")
        }
        DecisionReason::LimitReached { limit_id, kind } => {
            format!("limit_reached:{}:{limit_id}", kind.as_str())
        }
        DecisionReason::ClockTamperFailClosed => "clock_tamper_fail_closed".to_owned(),
        DecisionReason::BlocklistMissing => "blocklist_missing".to_owned(),
        DecisionReason::StarterSite => "starter_site".to_owned(),
        DecisionReason::KnownSite => "known_site".to_owned(),
        DecisionReason::HelperHost => "helper_host".to_owned(),
        DecisionReason::LearningWeek => "learning_week".to_owned(),
        DecisionReason::KnownSitesMissing => "known_sites_missing".to_owned(),
        DecisionReason::NotListed => "not_listed".to_owned(),
        DecisionReason::DefaultAllow => "default_allow".to_owned(),
    }
}

fn handle_verify_policy(req: VerifyPolicyRequest) -> Result<VerifyPolicyResponse, FfiError> {
    let mod_pk = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)
        .map_err(|e| format!("invalid moderator public key: {e}"))?;
    let mut guard = PolicyVersionGuard::new(req.last_applied_version, req.last_applied_sha256);
    let target = PolicyTarget {
        user_id: req.user_id.as_deref(),
        device_id: req.device_id.as_deref(),
    };
    let verified = guard.verify_and_apply(&req.envelope, &mod_pk, target, req.trusted_now)?;
    Ok(VerifyPolicyResponse {
        list_to_fetch: verified.policy.categories.list_to_fetch(),
        policy: verified.policy,
        payload_sha256_hex: verified.payload_sha256_hex,
        moderator_key_id: verified.moderator_key_id,
    })
}

#[allow(clippy::needless_pass_by_value)]
fn handle_validate_moderator_key(
    req: ValidateModeratorKeyRequest,
) -> Result<ValidateModeratorKeyResponse, String> {
    let key = ModeratorPublicKey::from_base64url(&req.moderator_pk_b64)
        .map_err(|e| format!("invalid moderator public key: {e}"))?;
    Ok(ValidateModeratorKeyResponse {
        valid: true,
        moderator_key_id: key.key_id().to_owned(),
    })
}

/// Seconds for which an answer from `SafeSearch` may be kept.
const SAFESEARCH_TTL: u32 = 60;

fn handle_evaluate_dns(mut req: EvaluateDnsRequest) -> Result<EvaluateDnsResponse, String> {
    match req.query_b64.take() {
        Some(query_b64) => {
            let relay = req.relay;
            let decision = evaluate_dns_answer(req, &query_b64)?;
            if let (Some(relay), "allow" | "strip_ech", Some(answer)) = (
                relay,
                decision.action.as_str(),
                &decision.response_packet_b64,
            ) {
                let answer = BASE64_STANDARD
                    .decode(answer)
                    .map_err(|e| format!("invalid base64 DNS packet: {e}"))?;
                relay::remember_names(relay, &answer)?;
            }
            Ok(decision)
        }
        None => evaluate_dns_packet(req),
    }
}

/// Decide on what a DNS server sent back for `query_b64`.
///
/// The query is decided on again, because the policy, a grant or the time may have changed since it was sent.
fn evaluate_dns_answer(
    req: EvaluateDnsRequest,
    query_b64: &str,
) -> Result<EvaluateDnsResponse, String> {
    let asked = evaluate_dns_packet(EvaluateDnsRequest {
        packet_b64: query_b64.to_owned(),
        ..req.clone()
    })?;
    if asked.action == "block" {
        return Ok(asked);
    }
    let decode = |b64: &str| {
        BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid base64 DNS packet: {e}"))
    };
    let query = decode(query_b64)?;
    let sent = decode(
        asked
            .forward_packet_b64
            .as_deref()
            .ok_or("this query must not be sent to a DNS server")?,
    )?;
    let sent = DnsMessage::parse(&sent).map_err(|e| format!("invalid DNS query: {e}"))?;
    let received = decode(&req.packet_b64)?;
    let no_answer = |action: &str, reason: &str| EvaluateDnsResponse {
        action: action.to_owned(),
        queried_domain: asked.queried_domain.clone(),
        reason: reason.to_owned(),
        response_packet_b64: None,
        forward_packet_b64: None,
        ech_stripped: false,
        tamper_kind: None,
        tamper_severity: None,
    };
    let Some(answer) = DnsMessage::parse(&received)
        .ok()
        .filter(|answer| answer.is_response_to(&sent))
    else {
        return Ok(no_answer("ignore", "not_an_answer_to_the_query"));
    };
    if answer.header.is_truncated() {
        // For a caller that cannot ask over TCP itself. It says "cut" to the app and nothing else.
        let mut cut = DnsMessage::parse(&query).map_err(|e| format!("invalid DNS query: {e}"))?;
        cut.header.flags = answer.header.flags;
        cut.additionals.clear();
        let cut = cut
            .to_bytes()
            .map_err(|e| format!("failed to build the cut answer: {e}"))?;
        return Ok(EvaluateDnsResponse {
            response_packet_b64: Some(BASE64_STANDARD.encode(cut)),
            ..no_answer("retry_tcp", "dns_answer_truncated")
        });
    }

    let mut decision = evaluate_dns_packet(req)?;
    decision.queried_domain.clone_from(&asked.queried_domain);
    let reply = if decision.action == "block" {
        build_nxdomain_response(&query).map_err(|e| format!("failed to build NXDOMAIN: {e}"))?
    } else {
        let checked = match &decision.response_packet_b64 {
            Some(rewritten) => decode(rewritten)?,
            None => received,
        };
        if asked.action == "rewrite_safesearch" {
            let target = sent.questions.first().map_or("", |q| q.name.as_str());
            DnsMessage::parse(&checked)
                .and_then(|m| build_safesearch_answer(&query, target, SAFESEARCH_TTL, &m))
                .map_err(|e| format!("failed to build SafeSearch answer: {e}"))?
        } else {
            checked
        }
    };
    decision.response_packet_b64 = Some(BASE64_STANDARD.encode(reply));
    Ok(decision)
}

#[allow(clippy::too_many_lines)]
fn evaluate_dns_packet(req: EvaluateDnsRequest) -> Result<EvaluateDnsResponse, String> {
    let raw_packet = BASE64_STANDARD
        .decode(req.packet_b64.trim())
        .map_err(|e| format!("invalid base64 DNS packet: {e}"))?;
    let msg = DnsMessage::parse(&raw_packet).map_err(|e| format!("malformed DNS packet: {e}"))?;
    let asked = msg.questions.first().map_or("", |q| q.name.as_str());
    let clock = make_clock_health(req.trusted_now, req.clock_tampered);
    let cat_refs: Vec<&str> = req.domain_categories.iter().map(String::as_str).collect();
    let opening = req.offline_opening.as_ref().and_then(OpeningNow::running);
    let evaluator = PolicyEvaluator::new(req.policy.clone())
        .with_grants(req.grants)
        .with_opening(opening);
    let antibypass = AntiBypassDetector::new(req.policy.anti_bypass.clone());
    let blocklist = GivenList {
        b64: req.lists_blk_b64.as_deref(),
        path: req.lists_blk_path.as_deref(),
    }
    .for_domain(asked, &evaluator)?;
    let blocklist_ref = blocklist.as_deref().map(Blocklist::view);

    if msg.header.is_response() {
        let queried = msg.questions.first().map(|q| q.name.clone());
        // 1. CNAME cloaking check on response answers.
        let targets =
            extract_alias_targets(&msg).map_err(|e| format!("malformed DNS packet: {e}"))?;
        for target in targets {
            if let Some(finding) = antibypass.check_domain(&target) {
                let blocked = build_nxdomain_response(&raw_packet).ok();
                return Ok(EvaluateDnsResponse {
                    action: "block".to_owned(),
                    queried_domain: queried,
                    reason: format!("cname_cloaking_antibypass:{target}"),
                    response_packet_b64: blocked.map(|b| BASE64_STANDARD.encode(b)),
                    forward_packet_b64: None,
                    ech_stripped: false,
                    tamper_kind: Some(finding.kind),
                    tamper_severity: Some(finding.severity),
                });
            }
            if let Decision::Deny(reason) = evaluator.evaluate_alias_requiring_blocklist(
                asked,
                &target,
                &cat_refs,
                blocklist_ref.as_ref(),
                clock,
            ) {
                let blocked = build_nxdomain_response(&raw_packet).ok();
                return Ok(EvaluateDnsResponse {
                    action: "block".to_owned(),
                    queried_domain: queried,
                    reason: format!("cname_cloaking:{target}:{}", decision_reason_label(&reason)),
                    response_packet_b64: blocked.map(|b| BASE64_STANDARD.encode(b)),
                    forward_packet_b64: None,
                    ech_stripped: false,
                    tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
                    tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
                });
            }
        }

        // 2. Strip ECH from HTTPS/SVCB responses when enabled.
        if req.policy.enforcement.strip_ech_records {
            let (rewritten, stripped) = strip_ech_from_response(&raw_packet)
                .map_err(|e| format!("failed to strip ECH: {e}"))?;
            if stripped {
                return Ok(EvaluateDnsResponse {
                    action: "strip_ech".to_owned(),
                    queried_domain: queried,
                    reason: "ech_stripped_from_https_svcb".to_owned(),
                    response_packet_b64: Some(BASE64_STANDARD.encode(rewritten)),
                    forward_packet_b64: None,
                    ech_stripped: true,
                    tamper_kind: None,
                    tamper_severity: None,
                });
            }
        }

        return Ok(EvaluateDnsResponse {
            action: "allow".to_owned(),
            queried_domain: queried,
            reason: "dns_response_clean".to_owned(),
            response_packet_b64: None,
            forward_packet_b64: None,
            ech_stripped: false,
            tamper_kind: None,
            tamper_severity: None,
        });
    }

    // DNS Query evaluation
    let question =
        match read_client_query(&raw_packet).map_err(|e| format!("invalid DNS query: {e}"))? {
            ClientQuery::Plain(question) => question,
            ClientQuery::Refused(refusal) => {
                return Ok(EvaluateDnsResponse {
                    action: "block".to_owned(),
                    queried_domain: None,
                    reason: "not_a_plain_query".to_owned(),
                    response_packet_b64: Some(BASE64_STANDARD.encode(refusal)),
                    forward_packet_b64: None,
                    ech_stripped: false,
                    tamper_kind: None,
                    tamper_severity: None,
                });
            }
        };
    let domain = question.name;
    let forward = Some(BASE64_STANDARD.encode(&raw_packet));

    // 1. Anti-bypass check (public DoH domains, iCloud Private Relay canaries, VPN domains of browsers)
    if let Some(finding) = antibypass.check_domain(&domain) {
        let nx = build_nxdomain_response(&raw_packet)
            .map_err(|e| format!("failed to build NXDOMAIN: {e}"))?;
        return Ok(EvaluateDnsResponse {
            action: "block".to_owned(),
            queried_domain: Some(domain),
            reason: finding.reason,
            response_packet_b64: Some(BASE64_STANDARD.encode(nx)),
            forward_packet_b64: None,
            ech_stripped: false,
            tamper_kind: Some(finding.kind),
            tamper_severity: Some(finding.severity),
        });
    }

    // 2. Policy domain evaluation (active grants -> explicit deny -> explicit allow -> categories/lists.blk)
    match evaluator.evaluate_domain_requiring_blocklist(
        &domain,
        &cat_refs,
        blocklist_ref.as_ref(),
        clock,
    ) {
        Decision::Deny(reason) => {
            let nx = build_nxdomain_response(&raw_packet)
                .map_err(|e| format!("failed to build NXDOMAIN: {e}"))?;
            return Ok(EvaluateDnsResponse {
                action: "block".to_owned(),
                queried_domain: Some(domain),
                reason: decision_reason_label(&reason),
                response_packet_b64: Some(BASE64_STANDARD.encode(nx)),
                forward_packet_b64: None,
                ech_stripped: false,
                tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
                tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
            });
        }
        Decision::Allow(DecisionReason::ActiveGrant { grant_id }) => {
            return Ok(EvaluateDnsResponse {
                action: "allow".to_owned(),
                queried_domain: Some(domain),
                reason: format!("active_grant:{grant_id}"),
                response_packet_b64: None,
                forward_packet_b64: forward,
                ech_stripped: false,
                tamper_kind: None,
                tamper_severity: None,
            });
        }
        Decision::Allow(reason) if reason.tamper_signal().is_some() => {
            return Ok(EvaluateDnsResponse {
                action: "allow".to_owned(),
                queried_domain: Some(domain),
                reason: decision_reason_label(&reason),
                response_packet_b64: None,
                forward_packet_b64: forward,
                ech_stripped: false,
                tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
                tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
            });
        }
        Decision::Allow(_) => {}
    }

    // 3. SafeSearch / Restricted Mode CNAME rewrite
    let safesearch = SafeSearchMap::bundled();
    if let Some(target_cname) = safesearch.lookup_rewrite(&domain, &req.policy.safesearch) {
        let rewritten = build_safesearch_cname_response(&raw_packet, target_cname, SAFESEARCH_TTL)
            .map_err(|e| format!("failed to build SafeSearch CNAME: {e}"))?;
        let forward = build_safesearch_query(&raw_packet, target_cname)
            .map_err(|e| format!("failed to build SafeSearch query: {e}"))?;
        return Ok(EvaluateDnsResponse {
            action: "rewrite_safesearch".to_owned(),
            queried_domain: Some(domain),
            reason: format!("safesearch_cname:{target_cname}"),
            response_packet_b64: Some(BASE64_STANDARD.encode(rewritten)),
            forward_packet_b64: Some(BASE64_STANDARD.encode(forward)),
            ech_stripped: false,
            tamper_kind: None,
            tamper_severity: None,
        });
    }

    Ok(EvaluateDnsResponse {
        action: "allow".to_owned(),
        queried_domain: Some(domain),
        reason: "default_allow".to_owned(),
        response_packet_b64: None,
        forward_packet_b64: forward,
        ech_stripped: false,
        tamper_kind: None,
        tamper_severity: None,
    })
}

#[allow(clippy::too_many_lines)]
fn handle_evaluate_sni(req: EvaluateSniRequest) -> Result<EvaluateSniResponse, String> {
    let dst_ip: Option<IpAddr> = match req.dst_ip.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            raw.trim()
                .parse()
                .map_err(|e| format!("invalid dst_ip: {e}"))?,
        ),
        _ => None,
    };

    let mut extracted_sni = req
        .hostname
        .as_deref()
        .map(vigil_core::normalize_domain)
        .filter(|s| !s.is_empty());
    let mut is_quic_initial = req.is_quic;
    let mut unnamed = UnnamedReason::NoName;

    if let Some(ref b64) = req.payload_b64
        && !b64.trim().is_empty()
    {
        let payload = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid base64 payload: {e}"))?;
        if req.is_udp {
            match inspect_quic_initial(&payload) {
                QuicInspectResult::InitialWithSni { sni, .. } => {
                    is_quic_initial = true;
                    extracted_sni = Some(sni);
                }
                QuicInspectResult::InitialWithoutSni { .. } => {
                    is_quic_initial = true;
                }
                QuicInspectResult::NotQuicInitial => {}
            }
        } else {
            match extract_client_hello_sni(&payload) {
                Ok(SniParseResult::Found(sni)) => extracted_sni = Some(sni),
                Ok(SniParseResult::Incomplete) if extracted_sni.is_none() => {
                    return Ok(EvaluateSniResponse {
                        action: "need_more_data".to_owned(),
                        sni: None,
                        is_quic_initial: false,
                        reason: "incomplete_tls_client_hello".to_owned(),
                        tamper_kind: None,
                        tamper_severity: None,
                        unnamed: None,
                    });
                }
                Ok(SniParseResult::NoSni | SniParseResult::Incomplete) | Err(_) => {
                    unnamed = UnnamedReason::of_tcp(req.dst_port, &payload);
                }
            }
        }
    }

    let antibypass = AntiBypassDetector::new(req.policy.anti_bypass.clone());
    let block_quic = req.policy.enforcement.block_quic_for_monitored
        && (is_quic_initial || (req.is_udp && req.dst_port == 443));

    // Check Layer 4 anti-bypass first (DoH IPs/SNIs, direct DNS/DoT, unauthorized VPN, QUIC).
    if let Some(finding) = antibypass.check_connection(
        dst_ip,
        extracted_sni.as_deref(),
        req.dst_port,
        req.is_udp,
        block_quic,
    ) {
        return Ok(EvaluateSniResponse {
            action: "block".to_owned(),
            sni: extracted_sni,
            is_quic_initial,
            reason: finding.reason,
            tamper_kind: Some(finding.kind),
            tamper_severity: Some(finding.severity),
            unnamed: None,
        });
    }

    // Evaluate SNI hostname against Layer 2 domain policy + lists.blk + UnlockGrants.
    if let Some(ref sni) = extracted_sni {
        let opening = req.offline_opening.as_ref().and_then(OpeningNow::running);
        let evaluator = PolicyEvaluator::new(req.policy)
            .with_grants(req.grants)
            .with_opening(opening);
        let blocklist = GivenList {
            b64: req.lists_blk_b64.as_deref(),
            path: req.lists_blk_path.as_deref(),
        }
        .for_domain(sni, &evaluator)?;
        let blocklist_ref = blocklist.as_deref().map(Blocklist::view);

        let clock = make_clock_health(req.trusted_now, req.clock_tampered);
        let cat_refs: Vec<&str> = req.domain_categories.iter().map(String::as_str).collect();
        match evaluator.evaluate_domain_requiring_blocklist(
            sni,
            &cat_refs,
            blocklist_ref.as_ref(),
            clock,
        ) {
            Decision::Deny(reason) => {
                return Ok(EvaluateSniResponse {
                    action: "block".to_owned(),
                    sni: extracted_sni,
                    is_quic_initial,
                    reason: decision_reason_label(&reason),
                    tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
                    tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
                    unnamed: None,
                });
            }
            Decision::Allow(reason) => {
                return Ok(EvaluateSniResponse {
                    action: "allow".to_owned(),
                    sni: extracted_sni,
                    is_quic_initial,
                    reason: decision_reason_label(&reason),
                    tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
                    tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
                    unnamed: None,
                });
            }
        }
    }

    // No name could be read, so no domain rule applies.
    if is_quic_initial
        && let Some(finding) = antibypass.check_unnamed_quic(dst_ip, req.dst_port, block_quic)
    {
        return Ok(EvaluateSniResponse {
            action: "block".to_owned(),
            sni: None,
            is_quic_initial,
            reason: finding.reason,
            tamper_kind: Some(finding.kind),
            tamper_severity: Some(finding.severity),
            unnamed: Some(unnamed),
        });
    }

    Ok(EvaluateSniResponse {
        action: "allow".to_owned(),
        sni: None,
        is_quic_initial,
        reason: "allowed_without_site_name".to_owned(),
        tamper_kind: None,
        tamper_severity: None,
        unnamed: Some(unnamed),
    })
}

fn handle_evaluate_url(req: EvaluateUrlRequest) -> Result<EvaluateUrlResponse, String> {
    let parsed = vigil_core::parse_url(&req.url);
    let clock = make_clock_health(req.trusted_now, req.clock_tampered);
    let cat_refs: Vec<&str> = req.domain_categories.iter().map(String::as_str).collect();

    let opening = req.offline_opening.as_ref().and_then(OpeningNow::running);
    let domain_eval = PolicyEvaluator::new(req.policy.clone())
        .with_grants(req.grants.clone())
        .with_opening(opening.clone());
    let blocklist = GivenList {
        b64: req.lists_blk_b64.as_deref(),
        path: req.lists_blk_path.as_deref(),
    }
    .for_domain(&parsed.host, &domain_eval)?;
    let blocklist_ref = blocklist.as_deref().map(Blocklist::view);

    // 1. Check domain policy first (so blocked domains are also blocked at URL layer).
    let domain_decision = domain_eval.evaluate_domain_requiring_blocklist(
        &parsed.host,
        &cat_refs,
        blocklist_ref.as_ref(),
        clock,
    );
    if !parsed.host.is_empty()
        && let Decision::Deny(reason) = domain_decision
    {
        return Ok(EvaluateUrlResponse {
            allowed: false,
            host: parsed.host,
            normalized_path: parsed.normalized_path,
            reason: decision_reason_label(&reason),
            tamper_kind: reason.tamper_signal().map(|(kind, _)| kind),
            tamper_severity: reason.tamper_signal().map(|(_, severity)| severity),
        });
    }

    // 2. Check Layer 3 URL-path & search-query keyword rules.
    let url_eval = UrlFilterEvaluator::new(req.policy)
        .with_grants(req.grants)
        .with_opening(opening);
    let decision = url_eval.evaluate_url(&req.url, clock);
    let allowed = decision.is_allowed();
    if allowed
        && let Decision::Allow(reason) = domain_decision
        && let Some((kind, severity)) = reason.tamper_signal()
    {
        return Ok(EvaluateUrlResponse {
            allowed,
            host: parsed.host,
            normalized_path: parsed.normalized_path,
            reason: decision_reason_label(&reason),
            tamper_kind: Some(kind),
            tamper_severity: Some(severity),
        });
    }
    let reason = serde_json::to_string(&decision).map_err(|e| e.to_string())?;

    Ok(EvaluateUrlResponse {
        allowed,
        host: parsed.host,
        normalized_path: parsed.normalized_path,
        reason,
        tamper_kind: None,
        tamper_severity: None,
    })
}

fn handle_check_antibypass(req: CheckAntiBypassRequest) -> Result<CheckAntiBypassResponse, String> {
    let dst_ip: Option<IpAddr> = match req.dst_ip.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            raw.trim()
                .parse()
                .map_err(|e| format!("invalid dst_ip: {e}"))?,
        ),
        _ => None,
    };
    let detector = AntiBypassDetector::new(req.policy.anti_bypass);
    let finding = detector.check_connection(
        dst_ip,
        req.dst_host.as_deref(),
        req.dst_port,
        req.is_udp,
        req.policy.enforcement.block_quic_for_monitored,
    );
    Ok(CheckAntiBypassResponse {
        blocked: finding.is_some(),
        finding,
    })
}

#[allow(clippy::needless_pass_by_value)]
fn handle_evaluate_blocklist(
    req: EvaluateBlocklistRequest,
) -> Result<EvaluateBlocklistResponse, String> {
    let bytes = BASE64_STANDARD
        .decode(req.lists_blk_b64.trim())
        .map_err(|e| format!("invalid base64 lists.blk: {e}"))?;
    let bl = BlocklistRef::parse(&bytes).map_err(|e| format!("invalid lists.blk: {e}"))?;
    if let Some(ref expected) = req.expected_sha256 {
        bl.verify_expected_sha256(expected)
            .map_err(|e| e.to_string())?;
    }

    let mask = bl.lookup_mask(&req.domain);
    let matched_categories: Vec<String> = bl
        .categories_for_mask(mask)
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let denied_mask = bl.mask_for_categories(req.deny_categories.iter().map(String::as_str));
    let blocked_category = if req.deny_categories.is_empty() {
        matched_categories.first().cloned()
    } else {
        bl.first_matching_category(&req.domain, denied_mask)
            .map(ToOwned::to_owned)
    };

    Ok(EvaluateBlocklistResponse {
        matched: mask != 0,
        blocked: blocked_category.is_some(),
        matched_categories,
        blocked_category,
        payload_sha256: bl.payload_sha256_hex(),
        entry_count: bl.entry_count(),
    })
}

// `requests!` hands every handler its request by value.
#[allow(clippy::needless_pass_by_value)]
fn handle_issue_offline_challenge(
    req: IssueOfflineChallengeRequest,
) -> Result<IssueOfflineChallengeResponse, String> {
    let challenge =
        Challenge::next(&req.device_id, req.last_issued_counter).map_err(|e| e.to_string())?;
    Ok(IssueOfflineChallengeResponse {
        challenge: challenge.encode(),
        issued_counter: challenge.counter,
    })
}

fn handle_verify_offline(req: VerifyOfflineRequest) -> Result<VerifyOfflineResponse, String> {
    let short_id = parse_hex_4(&req.device_short_id_hex)?;
    let secret =
        OfflineSecret::parse_encoded(&req.offline_secret_encoded).map_err(|e| e.to_string())?;
    let challenge =
        Challenge::parse(&req.challenge).map_err(|e| format!("invalid offline challenge: {e}"))?;

    if challenge.counter <= req.last_consumed_counter {
        return Err(format!(
            "offline challenge replay rejected: counter {} <= last consumed {}",
            challenge.counter, req.last_consumed_counter
        ));
    }

    let mut verifier = OfflineVerifier::new(req.device_id, short_id, secret);
    let action = verifier
        .verify_response(&challenge, &req.response_code, req.now_secs)
        .map_err(|e| e.to_string())?;

    Ok(VerifyOfflineResponse {
        valid: true,
        action_code: action.code(),
        action_name: action.name().to_owned(),
        consumed_counter: challenge.counter,
    })
}

impl FfiError {
    fn refused_cosigned(err: &ReleaseError, kind: CosignedKind, entry: &serde_json::Value) -> Self {
        let Some(metadata) = err.report(kind, entry) else {
            return Self::new("not_in_force", err);
        };
        Self {
            tamper_kind: Some(TamperEventKind::PolicyRollbackAttempt),
            tamper_severity: Some(TelemetrySeverity::HighTamper),
            tamper_metadata: Some(metadata),
            ..Self::new("refused", err)
        }
    }
}

fn handle_verify_release(req: &VerifyCosignedRequest) -> Result<VerifyReleaseResponse, FfiError> {
    CosignedEnvelope::read(&req.envelope)
        .and_then(|envelope| {
            verify_release(&envelope, &req.holders, &req.device_id, req.trusted_now)
        })
        .map(|release| VerifyReleaseResponse { release })
        .map_err(|e| FfiError::refused_cosigned(&e, CosignedKind::Release, &req.envelope))
}

fn handle_verify_key_holder_change(
    req: &VerifyCosignedRequest,
) -> Result<VerifyKeyHolderChangeResponse, FfiError> {
    CosignedEnvelope::read(&req.envelope)
        .and_then(|envelope| {
            verify_key_holder_change(&envelope, &req.holders, &req.device_id, req.trusted_now)
        })
        .map(|holders| VerifyKeyHolderChangeResponse { holders })
        .map_err(|e| FfiError::refused_cosigned(&e, CosignedKind::KeyHolders, &req.envelope))
}

fn parse_hex_4(hex: &str) -> Result<[u8; 4], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 8 {
        return Err(format!(
            "device_short_id_hex must be 8 hex chars, got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex in device_short_id_hex: {e}"))?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Exported C ABI Surface
// ---------------------------------------------------------------------------

/// Verify a Moderator-signed policy envelope and enforce monotonic anti-rollback.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyPolicyRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_policy(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_verify_policy)
}

/// Check that a moderator public key can verify signatures, and return its key ID.
///
/// Callers pin a key only after this succeeds. A key that is not valid gives an error envelope.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `ValidateModeratorKeyRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_validate_moderator_key(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_validate_moderator_key)
}

/// Evaluate a DNS query or response wire packet against policy, anti-bypass, `SafeSearch`,
/// CNAME-cloaking defense, and `HTTPS`/`SVCB` ECH stripping.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `EvaluateDnsRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_evaluate_dns_packet(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, decide_with_grants::<EvaluateDnsRequest>)
}

/// Evaluate a TLS `ClientHello` (TCP) or QUIC Initial (UDP) connection flow and SNI hostname.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `EvaluateSniRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_evaluate_sni(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, decide_with_grants::<EvaluateSniRequest>)
}

/// Evaluate a Layer 3 URL against domain policy, `keywords.url_path_deny`,
/// `keywords.search_query_deny_lists`, and active `UnlockGrant`s.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `EvaluateUrlRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_evaluate_url(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, decide_with_grants::<EvaluateUrlRequest>)
}

/// Evaluate an outbound connection tuple against Layer 4 anti-bypass rules.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `CheckAntiBypassRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_check_antibypass(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_check_antibypass)
}

/// Check a downloaded `lists.blk` file against the digest that the verified policy names, before it is kept.
///
/// An error has the code `missing`, `unreadable`, `damaged` or `different`.
///
/// # Safety
///
/// `request_json` must be a valid pointer to a NUL-terminated UTF-8 JSON string.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vigil_ffi_verify_blocklist_file(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_verify_blocklist_file(&req))
}

/// Query a compiled binary blocklist (`lists.blk`) for exact/wildcard domain category matches.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `EvaluateBlocklistRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_evaluate_blocklist(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, handle_evaluate_blocklist)
}

/// Make the next offline challenge of a device. The caller saves the counter in the answer before it shows the
/// challenge, and never asks with a lower one.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `IssueOfflineChallengeRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_issue_offline_challenge(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_issue_offline_challenge)
}

/// Verify an offline break-glass challenge-response code against `K_offline`.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyOfflineRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_offline_response(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, handle_verify_offline)
}

/// Check that enough of the pinned key holders signed the release of this device.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyCosignedRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_release(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_verify_release(&req))
}

/// Check that enough of the pinned key holders signed a new set, and return the set to pin.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching
/// `VerifyCosignedRequest`. The returned pointer must be freed via [`vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_verify_key_holder_change(
    request_json: *const c_char,
) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_verify_key_holder_change(&req))
}

/// Free a UTF-8 JSON string previously returned by any `vigil_ffi_*` function.
///
/// Passing a null pointer is a safe no-op.
///
/// # Safety
///
/// `ptr` must either be null or a pointer previously returned by a `vigil_ffi_*` function
/// that has not yet been freed.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `ptr` originated from `CString::into_raw` inside this library
    // and is freed at most once.
    unsafe {
        drop(CString::from_raw(ptr));
    }
}

/// Safe Rust wrappers that invoke the exact `extern "C"` C ABI functions and release
/// the returned heap string via [`vigil_ffi_string_free`], enabling `unsafe_code = "forbid"`
/// integration tests in sibling crates to verify full C ABI round-trips.
pub mod c_abi_bridge {
    use super::{
        CStr, CString, c_char, vigil_ffi_check_antibypass, vigil_ffi_evaluate_blocklist,
        vigil_ffi_evaluate_dns_packet, vigil_ffi_evaluate_sni, vigil_ffi_evaluate_url,
        vigil_ffi_string_free, vigil_ffi_verify_offline_response, vigil_ffi_verify_policy,
    };

    #[allow(unsafe_code)]
    fn round_trip(
        func: unsafe extern "C" fn(*const c_char) -> *mut c_char,
        request_json: &str,
    ) -> serde_json::Value {
        let input = CString::new(request_json).expect("valid CString JSON");
        // SAFETY: `input` is a valid NUL-terminated UTF-8 C string for the duration of the call,
        // and the returned pointer is immediately read and freed with `vigil_ffi_string_free`.
        let out_ptr = unsafe { func(input.as_ptr()) };
        assert!(!out_ptr.is_null(), "vigil_ffi_* must never return null");
        let output = unsafe {
            let s = CStr::from_ptr(out_ptr)
                .to_str()
                .expect("vigil_ffi_* returns valid UTF-8")
                .to_owned();
            vigil_ffi_string_free(out_ptr);
            s
        };
        serde_json::from_str(&output).expect("vigil_ffi_* returns valid JSON envelope")
    }

    /// Invoke `vigil_ffi_verify_policy` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn verify_policy(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_verify_policy, request_json)
    }

    /// Invoke `vigil_ffi_evaluate_dns_packet` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn evaluate_dns_packet(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_evaluate_dns_packet, request_json)
    }

    /// Invoke `vigil_ffi_evaluate_sni` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn evaluate_sni(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_evaluate_sni, request_json)
    }

    /// Invoke `vigil_ffi_evaluate_url` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn evaluate_url(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_evaluate_url, request_json)
    }

    /// Invoke `vigil_ffi_check_antibypass` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn check_antibypass(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_check_antibypass, request_json)
    }

    /// Invoke `vigil_ffi_evaluate_blocklist` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn evaluate_blocklist(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_evaluate_blocklist, request_json)
    }

    /// Invoke `vigil_ffi_verify_offline_response` through the C ABI.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn verify_offline_response(request_json: &str) -> serde_json::Value {
        round_trip(vigil_ffi_verify_offline_response, request_json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        AntiBypassConfig, AppsConfig, BlocklistBuilder, BlocklistRef, CLASS_IN, CategoriesConfig,
        DnsRecord, DomainsConfig, EnforcementConfig, GrantScope, KeyHolderChange, KeywordsConfig,
        LocalAiConfig, ModeratorKeypair, OfflineAction, SafeSearchConfig, TYPE_A, TYPE_CNAME,
        TYPE_HTTPS, build_query, build_test_client_hello_handshake, build_test_quic_initial_packet,
        compute_response_code, derive_offline_secret, sign_policy, wrap_tls_records,
    };

    #[allow(unsafe_code)]
    pub(crate) fn call_ffi(
        func: unsafe extern "C" fn(*const c_char) -> *mut c_char,
        payload: &serde_json::Value,
    ) -> serde_json::Value {
        let input = CString::new(payload.to_string()).expect("cstring");
        // SAFETY: `input` is a valid NUL-terminated UTF-8 string; returned pointer is freed
        // immediately after reading into a Rust `String`.
        let out_ptr = unsafe { func(input.as_ptr()) };
        assert!(!out_ptr.is_null());
        let parsed = unsafe {
            let s = CStr::from_ptr(out_ptr)
                .to_str()
                .expect("valid UTF-8 FFI output")
                .to_owned();
            vigil_ffi_string_free(out_ptr);
            s
        };
        serde_json::from_str(&parsed).expect("valid JSON FFI output")
    }

    pub(crate) fn sample_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_ffi_test".to_owned(),
            policy_version: 5,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_ffi_1".to_owned()),
            issued_at: 1_000,
            not_before: 1_000,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig {
                allowed_vpn_endpoints: vec!["vpn.company.example:51820".to_owned()],
                ..AntiBypassConfig::default()
            },
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig {
                deny: vec!["adult".to_owned()],
                list_bundle_sha256: None,
            },
            domains: DomainsConfig {
                allow: vec!["docs.rs".to_owned()],
                deny: vec!["blocked.example.test".to_owned()],
            },
            apps: AppsConfig::default(),
            keywords: KeywordsConfig {
                url_path_deny: vec!["/r/nsfw".to_owned()],
                search_query_deny_lists: vec!["cc0-explicit-terms-v1".to_owned()],
            },
            local_ai: LocalAiConfig::default(),
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
        }
    }

    #[test]
    fn a_single_use_grant_opens_nothing_before_its_use_has_begun() {
        let policy: serde_json::Value = serde_json::json!({
            "policy_id": "pol_1", "policy_version": 1, "user_id": "usr_1", "issued_at": 1_000,
            "not_before": 1_000, "expires_at": 9_000,
            "domains": { "deny": ["denied.test", "other.test"] },
        });
        let grant = |id: &str, domain: &str| {
            serde_json::json!({
                "grant_id": id, "device_id": "dev_1", "issued_by_moderator_id": "mod_1",
                "scope": { "type": "allow_domain", "value": domain }, "reason": "", "not_before": 1_000,
                "expires_at": 9_000, "single_use": true,
            })
        };
        let grants = [
            grant("grt_other", "other.test"),
            grant("grt_1", "denied.test"),
        ];
        let request = |uses: serde_json::Value, host: &str, tampered: bool| {
            serde_json::json!({
                "policy": policy, "grants": grants, "grant_uses": uses, "trusted_now": 2_000,
                "clock_tampered": tampered, "hostname": host, "url": format!("https://{host}/"),
                "packet_b64": BASE64_STANDARD.encode(build_query(1, host, TYPE_A).expect("query")),
            })
        };
        let ask = |uses: serde_json::Value, host: &str, tampered: bool| {
            let request = request(uses, host, tampered);
            let [dns, sni, url] = [
                vigil_ffi_evaluate_dns_packet,
                vigil_ffi_evaluate_sni,
                vigil_ffi_evaluate_url,
            ]
            .map(|function| call_ffi(function, &request)["data"].clone());
            assert_eq!(dns["action"], sni["action"]);
            assert_eq!(url["allowed"], sni["action"] == "allow");
            assert_eq!(dns["grant_to_begin"], sni["grant_to_begin"]);
            assert_eq!(url["grant_to_begin"], sni["grant_to_begin"]);
            (sni["action"].clone(), sni["grant_to_begin"].clone())
        };
        let none = serde_json::Value::Null;
        let answer = |action: &str, id: serde_json::Value| (serde_json::json!(action), id);
        let id = serde_json::json!("grt_1");
        let empty = serde_json::json!({});
        assert_eq!(
            ask(empty.clone(), "denied.test", false),
            answer("block", id)
        );
        // Nothing begins without need, or while the clock cannot be trusted.
        assert_eq!(
            ask(empty.clone(), "free.test", false),
            answer("allow", none.clone())
        );
        assert_eq!(
            ask(empty, "denied.test", true),
            answer("block", none.clone())
        );
        for (ends_at, action) in [(2_000, "allow"), (1_999, "block")] {
            let uses = serde_json::json!({ "grt_1": ends_at });
            assert_eq!(
                ask(uses, "denied.test", false),
                answer(action, none.clone())
            );
        }
        // As before for a caller that does not say what was used.
        assert_eq!(
            ask(none.clone(), "denied.test", false),
            answer("allow", none.clone())
        );
        let unreadable = request(serde_json::json!({ "grt_1": "soon" }), "denied.test", false);
        assert_eq!(call_ffi(vigil_ffi_evaluate_sni, &unreadable)["ok"], false);
    }

    #[test]
    fn ffi_verify_policy_round_trip_and_rollback_rejection() {
        let mod_kp = ModeratorKeypair::generate();
        let mut policy = sample_policy();
        policy.local_ai.excluded_sites = vec!["forum.example.com".to_owned()];
        let env = sign_policy(&policy, &mod_kp).expect("sign policy");

        let ok = call_ffi(
            vigil_ffi_verify_policy,
            &serde_json::json!({
                "envelope": env,
                "moderator_pk_b64": mod_kp.public_key().to_base64url(),
                "user_id": "usr_1",
                "device_id": "dev_ffi_1",
                "last_applied_version": 4,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["data"]["policy"]["policy_version"], 5);
        let excluded = &ok["data"]["policy"]["local_ai"]["excluded_sites"];
        assert_eq!(*excluded, serde_json::json!(["forum.example.com"]));

        // Downgrade rollback rejected cleanly.
        let rollback = call_ffi(
            vigil_ffi_verify_policy,
            &serde_json::json!({
                "envelope": env,
                "moderator_pk_b64": mod_kp.public_key().to_base64url(),
                "user_id": "usr_1",
                "device_id": "dev_ffi_1",
                "last_applied_version": 6,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(rollback["ok"], false);
        assert!(
            rollback["error"]
                .as_str()
                .expect("err")
                .contains("rollback")
        );
    }

    #[test]
    fn no_function_takes_a_policy_with_unlisted_sites() {
        let mod_kp = ModeratorKeypair::generate();
        let mut policy = sample_policy();
        let requests = |policy: &PolicyBundle| {
            let query = build_query(1, "unlisted.example.com", TYPE_A).expect("query");
            [
                (
                    vigil_ffi_verify_policy as unsafe extern "C" fn(*const c_char) -> *mut c_char,
                    serde_json::json!({
                        "envelope": sign_policy(policy, &mod_kp).expect("sign policy"),
                        "moderator_pk_b64": mod_kp.public_key().to_base64url(),
                        "user_id": "usr_1",
                        "device_id": "dev_ffi_1",
                    }),
                ),
                (
                    vigil_ffi_evaluate_dns_packet,
                    serde_json::json!({
                        "policy": policy, "packet_b64": BASE64_STANDARD.encode(query), "trusted_now": 2_000,
                    }),
                ),
                (
                    vigil_ffi_evaluate_sni,
                    serde_json::json!({
                        "policy": policy, "sni": "unlisted.example.com", "dst_port": 443, "trusted_now": 2_000,
                    }),
                ),
                (
                    vigil_ffi_evaluate_url,
                    serde_json::json!({
                        "policy": policy, "url": "https://unlisted.example.com/", "trusted_now": 2_000,
                    }),
                ),
                (
                    vigil_ffi_check_antibypass,
                    serde_json::json!({ "policy": policy, "dst_port": 443 }),
                ),
            ]
        };
        for (function, request) in requests(&policy) {
            let answer = call_ffi(function, &request);
            assert_eq!(answer["ok"], true, "{answer}");
        }
        policy.unlisted_sites = Some(vigil_core::UnlistedSites {
            mode: vigil_core::UnlistedSitesMode::KnownSites,
            list_sha256: "a".repeat(64),
            starts_at: None,
            part_hosts: Vec::new(),
            step_hosts: Vec::new(),
        });
        for (function, request) in requests(&policy) {
            let answer = call_ffi(function, &request);
            assert_eq!(answer["ok"], false, "{answer}");
            let error = answer["error"].as_str().expect("error");
            assert!(error.contains("unlisted_sites"), "{error}");
        }
    }

    #[test]
    fn unlisted_sites_are_refused_under_either_signature() {
        let file: serde_json::Value = serde_json::from_str(include_str!(
            "../../vigil-core/testdata/unlisted_sites_kat.json"
        ))
        .expect("examples");
        let examples = &file["examples"];
        let verify = |envelope: &serde_json::Value| {
            let request = serde_json::json!({
                "envelope": envelope,
                "moderator_pk_b64": examples["ally_public_key"],
                "device_id": examples["device_id"],
            });
            call_ffi(vigil_ffi_verify_policy, &request)
        };
        assert_eq!(verify(&examples["plain"])["ok"], true);
        for example in [
            &examples["refused"]["v1 with the section"],
            &examples["refused"]["v2 without the section"],
            &examples["readable"]["known sites"],
        ] {
            assert_eq!(verify(example)["ok"], false);
        }
    }

    /// A response to `query` with these answers.
    fn dns_response(query: &[u8], answers: Vec<DnsRecord>) -> DnsMessage {
        let mut message = DnsMessage::parse(query).expect("query");
        message.header.flags = 0x8180;
        message.answers = answers;
        message
    }

    fn dns_record(name: &str, rtype: u16, rdata: Vec<u8>) -> DnsRecord {
        DnsRecord {
            name: name.to_owned(),
            rtype,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        }
    }

    fn cname(name: &str, target: &str) -> DnsRecord {
        let mut rdata = Vec::new();
        for label in target.split('.') {
            rdata.push(u8::try_from(label.len()).expect("label"));
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        dns_record(name, TYPE_CNAME, rdata)
    }

    fn decide_dns(packet: &[u8], query: Option<&[u8]>) -> serde_json::Value {
        let mut request = serde_json::json!({
            "policy": sample_policy(),
            "packet_b64": BASE64_STANDARD.encode(packet),
            "trusted_now": 2_000,
        });
        if let Some(query) = query {
            request["query_b64"] = BASE64_STANDARD.encode(query).into();
        }
        call_ffi(vigil_ffi_evaluate_dns_packet, &request)
    }

    fn packet_in(answer: &serde_json::Value, field: &str) -> Vec<u8> {
        let b64 = answer["data"][field].as_str().expect(field);
        BASE64_STANDARD.decode(b64).expect("base64")
    }

    #[test]
    fn only_an_allowed_plain_query_is_sent_to_a_dns_server() {
        let query = build_query(7, "example.org", TYPE_A).expect("query");
        let allowed = decide_dns(&query, None);
        assert_eq!(allowed["data"]["action"], "allow");
        assert_eq!(packet_in(&allowed, "forward_packet_b64"), query);

        let blocked = build_query(7, "blocked.example.test", TYPE_A).expect("query");
        let plain = DnsMessage::parse(&query).expect("query");
        let mut two_questions = plain.clone();
        two_questions
            .questions
            .extend(DnsMessage::parse(&blocked).expect("query").questions);
        let mut update = plain.clone();
        update.header.flags |= 5 << 11;
        let mut with_answer = plain.clone();
        with_answer
            .answers
            .push(dns_record("example.org", TYPE_A, vec![1; 4]));
        let response = dns_response(&query, Vec::new());
        for (name, packet) in [
            ("blocked", blocked),
            ("two questions", two_questions.to_bytes().expect("bytes")),
            ("update", update.to_bytes().expect("bytes")),
            ("with an answer", with_answer.to_bytes().expect("bytes")),
            ("a response", response.to_bytes().expect("bytes")),
        ] {
            let decision = decide_dns(&packet, None);
            assert!(decision["data"]["forward_packet_b64"].is_null(), "{name}");
            // Nor is an answer to it passed on.
            let answer = dns_response(&packet, Vec::new()).to_bytes().expect("bytes");
            let decision = decide_dns(&answer, Some(&packet));
            assert_ne!(decision["data"]["action"], "allow", "{name}");
        }
    }

    #[test]
    fn only_the_answer_to_the_query_counts() {
        let query = build_query(7, "example.org", TYPE_A).expect("query");
        let good = dns_response(
            &query,
            vec![dns_record("example.org", TYPE_A, vec![192, 0, 2, 1])],
        );
        let bytes = good.to_bytes().expect("bytes");
        let decision = decide_dns(&bytes, Some(&query));
        assert_eq!(decision["data"]["action"], "allow");
        assert_eq!(packet_in(&decision, "response_packet_b64"), bytes);

        let changed = |change: fn(&mut DnsMessage)| {
            let mut message = good.clone();
            change(&mut message);
            message.to_bytes().expect("bytes")
        };
        for packet in [
            changed(|m| m.header.id = 8),
            changed(|m| m.header.flags = 0x0100),
            changed(|m| m.questions[0].name = "other.example".to_owned()),
            changed(|m| m.questions[0].qtype = TYPE_HTTPS),
            changed(|m| m.questions.clear()),
            bytes[..bytes.len() - 1].to_vec(),
            Vec::new(),
        ] {
            let decision = decide_dns(&packet, Some(&query));
            assert_eq!(decision["data"]["action"], "ignore");
            assert!(decision["data"]["response_packet_b64"].is_null());
        }

        let cut = decide_dns(&changed(|m| m.header.flags |= 0x0200), Some(&query));
        assert_eq!(cut["data"]["action"], "retry_tcp");
        let reply = DnsMessage::parse(&packet_in(&cut, "response_packet_b64")).expect("reply");
        assert!(reply.header.is_truncated());
        assert!(reply.is_response_to(&DnsMessage::parse(&query).expect("query")));
        assert_eq!(reply.answers, Vec::new());
    }

    #[test]
    fn a_query_that_is_not_plain_is_refused_with_an_answer() {
        let plain = DnsMessage::parse(&build_query(7, "example.org", TYPE_A).expect("query"));
        let plain = plain.expect("query");
        let mut two_questions = plain.clone();
        two_questions.questions.extend(plain.questions.clone());
        let mut update = plain;
        update.header.flags |= 5 << 11;
        for (query, code) in [(two_questions, 1), (update, 4)] {
            let decision = decide_dns(&query.to_bytes().expect("bytes"), None);
            assert_eq!(decision["data"]["action"], "block");
            assert_eq!(decision["data"]["reason"], "not_a_plain_query");
            let reply = DnsMessage::parse(&packet_in(&decision, "response_packet_b64"));
            let reply = reply.expect("reply");
            assert_eq!(reply.header.rcode(), code);
            assert!(reply.is_response_to(&query));
        }
    }

    #[test]
    fn an_answer_that_leads_to_a_blocked_name_is_blocked() {
        let query = build_query(7, "example.org", TYPE_A).expect("query");
        for target in ["blocked.example.test", "dns.google"] {
            let answer = dns_response(&query, vec![cname("example.org", target)]);
            let decision = decide_dns(&answer.to_bytes().expect("bytes"), Some(&query));
            assert_eq!(decision["data"]["action"], "block", "{target}");
            let reply =
                DnsMessage::parse(&packet_in(&decision, "response_packet_b64")).expect("reply");
            assert_eq!(reply.header.rcode(), 3);
            assert_eq!(reply.answers, Vec::new());
            assert!(reply.is_response_to(&DnsMessage::parse(&query).expect("query")));
        }
    }

    #[test]
    fn an_answer_without_the_key_for_a_hidden_name_is_given() {
        let query = build_query(7, "example.org", TYPE_HTTPS).expect("query");
        // Priority 1, the name itself, and `ech` with four bytes.
        let record = dns_record(
            "example.org",
            TYPE_HTTPS,
            vec![0, 1, 0, 0, 5, 0, 4, 1, 2, 3, 4],
        );
        let answer = dns_response(&query, vec![record])
            .to_bytes()
            .expect("bytes");
        let decision = decide_dns(&answer, Some(&query));
        assert_eq!(decision["data"]["action"], "strip_ech");
        let reply = DnsMessage::parse(&packet_in(&decision, "response_packet_b64")).expect("reply");
        assert_eq!(reply.answers[0].rdata, vec![0, 1, 0]);
    }

    #[test]
    fn a_safesearch_name_gets_the_addresses_of_the_safe_one() {
        let query = build_query(7, "www.google.com", TYPE_A).expect("query");
        let decision = decide_dns(&query, None);
        assert_eq!(decision["data"]["action"], "rewrite_safesearch");
        let sent = packet_in(&decision, "forward_packet_b64");
        let safe = "forcesafesearch.google.com";
        assert_eq!(vigil_core::parse_query(&sent).expect("query").name, safe);

        let address = dns_record(safe, TYPE_A, vec![192, 0, 2, 9]);
        let answer = dns_response(&sent, vec![address.clone()]);
        let decision = decide_dns(&answer.to_bytes().expect("bytes"), Some(&query));
        assert_eq!(decision["data"]["queried_domain"], "www.google.com");
        let reply = DnsMessage::parse(&packet_in(&decision, "response_packet_b64")).expect("reply");
        assert!(reply.is_response_to(&DnsMessage::parse(&query).expect("query")));
        assert_eq!(reply.answers, vec![cname("www.google.com", safe), address]);

        // An answer about the name itself, for example because the rule is new, is not passed on.
        let unsafe_answer = dns_response(
            &query,
            vec![dns_record("www.google.com", TYPE_A, vec![192, 0, 2, 1])],
        );
        let decision = decide_dns(&unsafe_answer.to_bytes().expect("bytes"), Some(&query));
        assert_eq!(decision["data"]["action"], "ignore");
    }

    #[test]
    fn ffi_verify_policy_refuses_a_policy_for_another_user_or_device() {
        let mod_kp = ModeratorKeypair::generate();
        let one_device = sample_policy();
        let mut all_devices = sample_policy();
        all_devices.device_id = None;
        for (case, (policy, user_id, device_id, refusal)) in [
            (&one_device, Some("usr_1"), Some("dev_ffi_1"), None),
            (
                &one_device,
                Some("usr_2"),
                Some("dev_ffi_1"),
                Some("another_user"),
            ),
            (
                &one_device,
                Some("usr_1"),
                Some("dev_ffi_2"),
                Some("another_device"),
            ),
            (
                &one_device,
                Some("usr_2"),
                Some("dev_ffi_2"),
                Some("another_user"),
            ),
            (&one_device, None, None, Some("another_device")),
            (&all_devices, Some("usr_1"), Some("dev_ffi_2"), None),
            (
                &all_devices,
                Some("usr_2"),
                Some("dev_ffi_2"),
                Some("another_user"),
            ),
            (&all_devices, None, None, None),
        ]
        .into_iter()
        .enumerate()
        {
            let answer = call_ffi(
                vigil_ffi_verify_policy,
                &serde_json::json!({
                    "envelope": sign_policy(policy, &mod_kp).expect("sign policy"),
                    "moderator_pk_b64": mod_kp.public_key().to_base64url(),
                    "user_id": user_id,
                    "device_id": device_id,
                }),
            );
            assert_eq!(answer["ok"], refusal.is_none(), "case {case}");
            if let Some(code) = refusal {
                assert_eq!(answer["code"], code, "case {case}");
            }
        }
    }

    /// The floor that a caller stored from the last answer is the one that holds after a restart: the library keeps
    /// nothing between calls, so a second call with that floor is what a restarted app makes.
    #[test]
    fn ffi_verify_policy_refuses_each_case_with_its_own_code() {
        let mod_kp = ModeratorKeypair::generate();
        let stranger = ModeratorKeypair::generate();
        let at = |version: u64| PolicyBundle {
            policy_version: version,
            ..sample_policy()
        };
        let verify = |envelope: &SignedEnvelope, floor: u64, sha: Option<&str>| {
            call_ffi(
                vigil_ffi_verify_policy,
                &serde_json::json!({
                    "envelope": envelope,
                    "moderator_pk_b64": mod_kp.public_key().to_base64url(),
                    "user_id": "usr_1",
                    "device_id": "dev_ffi_1",
                    "last_applied_version": floor,
                    "last_applied_sha256": sha,
                    "trusted_now": 2_000,
                }),
            )
        };

        let v6 = sign_policy(&at(6), &mod_kp).expect("sign");
        let applied = verify(&v6, 5, None);
        assert_eq!(applied["ok"], true);
        let floor = applied["data"]["policy"]["policy_version"]
            .as_u64()
            .expect("version");
        let sha = applied["data"]["payload_sha256_hex"]
            .as_str()
            .expect("digest")
            .to_owned();
        assert_eq!(floor, 6);

        // What the app stored survives a restart; an older policy is still refused, and so is another one at the
        // same version.
        let v5 = sign_policy(&at(5), &mod_kp).expect("sign");
        let mut other_v6 = at(6);
        other_v6.domains.deny.push("other.example.test".to_owned());
        let other_v6 = sign_policy(&other_v6, &mod_kp).expect("sign");
        let expired = sign_policy(
            &PolicyBundle {
                expires_at: 1_500,
                ..at(7)
            },
            &mod_kp,
        )
        .expect("sign");
        let by_stranger = sign_policy(&at(7), &stranger).expect("sign");
        for (case, envelope, code) in [
            ("older", &v5, "rollback"),
            ("same version, other payload", &other_v6, "rollback"),
            ("outside its validity", &expired, "not_in_force"),
            ("another moderator key", &by_stranger, "wrong_key"),
        ] {
            let answer = verify(envelope, floor, Some(&sha));
            assert_eq!(answer["ok"], false, "{case}");
            assert_eq!(answer["code"], code, "{case}");
        }

        // The same policy again, and a newer one, pass.
        assert_eq!(verify(&v6, floor, Some(&sha))["ok"], true);
        let v7 = sign_policy(&at(7), &mod_kp).expect("sign");
        assert_eq!(verify(&v7, floor, Some(&sha))["ok"], true);
    }

    #[test]
    fn ffi_validates_a_moderator_key_before_it_is_pinned() {
        let validate = |encoded: &str| {
            call_ffi(
                vigil_ffi_validate_moderator_key,
                &serde_json::json!({ "moderator_pk_b64": encoded }),
            )
        };
        let keypair = ModeratorKeypair::generate();
        let encoded = keypair.public_key().to_base64url();

        let ok = validate(&encoded);
        assert_eq!(ok["ok"], true);
        assert_eq!(ok["data"]["valid"], true);
        assert_eq!(ok["data"]["moderator_key_id"], keypair.key_id());

        let bytes = keypair.public_key().to_bytes();
        // About half of all 32-byte values are not a point on the curve.
        let off_curve = (1..=u8::MAX)
            .map(|flip| {
                let mut changed = bytes;
                changed[0] ^= flip;
                changed
            })
            .find(|changed| ModeratorPublicKey::from_bytes(changed).is_err())
            .expect("an encoding off the curve");
        let weak = bytes.map(|_| u8::default());
        let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD;

        for (case, invalid) in [
            ("empty", String::new()),
            ("truncated text", encoded[..encoded.len() - 1].to_owned()),
            ("too few bytes", url_safe.encode(&bytes[..31])),
            (
                "too many bytes",
                url_safe.encode([&bytes[..], &bytes[..1]].concat()),
            ),
            ("not base64url", encoded.replacen(|_: char| true, "!", 1)),
            ("not on the curve", url_safe.encode(off_curve)),
            ("weak", url_safe.encode(weak)),
        ] {
            let refused = validate(&invalid);
            assert_eq!(refused["ok"], false, "{case}");
            assert!(refused["data"].is_null(), "{case}");
        }

        let missing = call_ffi(vigil_ffi_validate_moderator_key, &serde_json::json!({}));
        assert_eq!(missing["ok"], false);
    }

    #[test]
    fn ffi_connection_without_a_readable_name_follows_the_quic_setting() {
        let mut policy = sample_policy();
        let evaluate = |policy: &PolicyBundle, payload: &[u8], port: u16, is_udp: bool| {
            let response = call_ffi(
                vigil_ffi_evaluate_sni,
                &serde_json::json!({
                    "policy": policy,
                    "payload_b64": BASE64_STANDARD.encode(payload),
                    "dst_port": port,
                    "is_udp": is_udp,
                    "trusted_now": 2_000,
                }),
            );
            assert_eq!(response["ok"], true);
            response["data"].clone()
        };
        let quic = build_test_quic_initial_packet(
            None,
            &std::array::from_fn::<u8, 8, _>(|i| u8::try_from(i).expect("small")),
        );
        let tls = wrap_tls_records(&build_test_client_hello_handshake(None), 512);

        for port in [443, 8443] {
            let data = evaluate(&policy, &quic, port, true);
            assert_eq!(data["action"], "block");
            assert_eq!(data["is_quic_initial"], true);
            assert_eq!(data["tamper_kind"], "BYPASS_QUIC_ATTEMPT");
            assert_eq!(data["tamper_severity"], "INFO");
        }

        // The policy has no setting for TLS without a name, so the default applies.
        let data = evaluate(&policy, &tls, 443, false);
        assert_eq!(data["action"], "allow");
        assert_eq!(data["reason"], "allowed_without_site_name");
        assert_eq!(data["unnamed"], "no_name");

        policy.enforcement.block_quic_for_monitored = false;
        let data = evaluate(&policy, &quic, 8443, true);
        assert_eq!(data["action"], "allow");
        assert_eq!(data["unnamed"], "no_name");
        assert!(data["tamper_kind"].is_null());
    }

    #[test]
    fn ffi_tls_is_decided_by_its_name_on_every_port_and_marked_without_one() {
        let hello =
            |name, record| wrap_tls_records(&build_test_client_hello_handshake(name), record);
        let evaluate = |payload: Option<&[u8]>, port: u16| {
            let response = call_ffi(
                vigil_ffi_evaluate_sni,
                &serde_json::json!({
                    "policy": sample_policy(),
                    "payload_b64": payload.map(|bytes| BASE64_STANDARD.encode(bytes)),
                    "dst_ip": "192.0.2.1",
                    "dst_port": port,
                    "trusted_now": 2_000,
                }),
            );
            assert_eq!(response["ok"], true);
            response["data"].clone()
        };
        let mut damaged = hello(Some("blocked.example.test"), 100);
        // The length of the session ID, which now goes past the end.
        damaged[5 + 4 + 34] = 0xFF;
        for port in [443, 8443, 993] {
            for (name, action) in [("docs.rs", "allow"), ("blocked.example.test", "block")] {
                // In several records, as it may come.
                let whole = hello(Some(name), 30);
                let data = evaluate(Some(&whole), port);
                assert_eq!(data["action"], action);
                assert_eq!(data["sni"], name);
                assert!(data["unnamed"].is_null());
                // Part of a greeting is no greeting without a name.
                for length in [1, 5, 34, 35, 40, whole.len() - 1] {
                    let data = evaluate(Some(&whole[..length]), port);
                    assert_eq!(data["action"], "need_more_data", "{length}");
                    assert!(data["unnamed"].is_null());
                }
            }
            for (payload, unnamed) in [
                (Some(&hello(None, 30)[..]), "no_name"),
                (Some(&damaged), "unreadable"),
                (Some(b"SSH-2.0-x"), "no_name"),
                (None, "no_name"),
            ] {
                let data = evaluate(payload, port);
                assert_eq!(data["action"], "allow");
                assert_eq!(data["unnamed"], unnamed);
                assert!(data["sni"].is_null());
            }
        }
        // The rules for ports count without a name too.
        let data = evaluate(Some(&hello(None, 30)), 853);
        assert_eq!(data["action"], "block");
        assert_eq!(data["tamper_kind"], "BYPASS_DNS_ATTEMPT");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ffi_dns_sni_quic_url_antibypass_and_offline_round_trips() {
        let policy = sample_policy();

        // 1. DNS query blocked & SafeSearch rewritten
        let blocked_q = build_query(0x1234, "blocked.example.test", TYPE_A).expect("query");
        let dns_block = call_ffi(
            vigil_ffi_evaluate_dns_packet,
            &serde_json::json!({
                "policy": policy,
                "packet_b64": BASE64_STANDARD.encode(&blocked_q),
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(dns_block["ok"], true);
        assert_eq!(dns_block["data"]["action"], "block");
        assert!(dns_block["data"]["response_packet_b64"].is_string());

        let google_q = build_query(0x2345, "www.google.com", TYPE_A).expect("google query");
        let dns_ss = call_ffi(
            vigil_ffi_evaluate_dns_packet,
            &serde_json::json!({
                "policy": policy,
                "packet_b64": BASE64_STANDARD.encode(&google_q),
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(dns_ss["ok"], true);
        assert_eq!(dns_ss["data"]["action"], "rewrite_safesearch");

        // 2. TLS SNI & QUIC Initial detection via vigil_ffi_evaluate_sni
        let tls_pkt = wrap_tls_records(
            &build_test_client_hello_handshake(Some("blocked.example.test")),
            512,
        );
        let sni_block = call_ffi(
            vigil_ffi_evaluate_sni,
            &serde_json::json!({
                "policy": policy,
                "payload_b64": BASE64_STANDARD.encode(&tls_pkt),
                "dst_port": 443,
                "is_udp": false,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(sni_block["ok"], true);
        assert_eq!(sni_block["data"]["action"], "block");
        assert_eq!(sni_block["data"]["sni"], "blocked.example.test");

        let quic_pkt = build_test_quic_initial_packet(
            Some("blocked.example.test"),
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
        );
        let quic_res = call_ffi(
            vigil_ffi_evaluate_sni,
            &serde_json::json!({
                "policy": policy,
                "payload_b64": BASE64_STANDARD.encode(&quic_pkt),
                "dst_port": 443,
                "is_udp": true,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(quic_res["ok"], true);
        assert_eq!(quic_res["data"]["action"], "block");
        assert_eq!(quic_res["data"]["is_quic_initial"], true);
        assert_eq!(quic_res["data"]["sni"], "blocked.example.test");

        // 3. URL evaluation with percent-encoding and UnlockGrant
        let url_block = call_ffi(
            vigil_ffi_evaluate_url,
            &serde_json::json!({
                "policy": policy,
                "url": "https://www.reddit.com/r/%4E%53%46%57/top",
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(url_block["ok"], true);
        assert_eq!(url_block["data"]["allowed"], false);

        let grant = UnlockGrant {
            grant_id: "grt_1".to_owned(),
            device_id: "dev_ffi_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope: GrantScope::AllowDomain("*.reddit.com".to_owned()),
            reason: "Work".to_owned(),
            not_before: 1_500,
            expires_at: 2_500,
            single_use: false,
        };
        let url_allowed = call_ffi(
            vigil_ffi_evaluate_url,
            &serde_json::json!({
                "policy": policy,
                "grants": [grant],
                "url": "https://www.reddit.com/r/nsfw",
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(url_allowed["ok"], true);
        assert_eq!(url_allowed["data"]["allowed"], true);

        // 4. Anti-bypass check (allowlisted VPN passes, unauthorized blocked)
        let vpn_ok = call_ffi(
            vigil_ffi_check_antibypass,
            &serde_json::json!({
                "policy": policy,
                "dst_host": "vpn.company.example",
                "dst_port": 51_820,
                "is_udp": true,
            }),
        );
        assert_eq!(vpn_ok["ok"], true);
        assert_eq!(vpn_ok["data"]["blocked"], false);

        let vpn_block = call_ffi(
            vigil_ffi_check_antibypass,
            &serde_json::json!({
                "policy": policy,
                "dst_host": "wg.mullvad.net",
                "dst_port": 51_820,
                "is_udp": true,
            }),
        );
        assert_eq!(vpn_block["ok"], true);
        assert_eq!(vpn_block["data"]["blocked"], true);
        assert_eq!(vpn_block["data"]["finding"]["kind"], "BYPASS_VPN_ATTEMPT");

        // 5. Offline challenge-response verification
        let issued = call_ffi(
            vigil_ffi_issue_offline_challenge,
            &serde_json::json!({ "device_id": "dev_ffi_1", "last_issued_counter": 6 }),
        );
        assert_eq!(issued["data"]["issued_counter"], 7);
        let shown = issued["data"]["challenge"].as_str().expect("challenge");
        let parsed = Challenge::parse(shown).expect("the server can read it");
        assert_eq!(parsed.counter, 7);
        assert_eq!(
            parsed.device_short_id,
            vigil_core::device_short_id("dev_ffi_1")
        );
        for refused in [
            serde_json::json!({ "device_id": "dev_ffi_1" }),
            serde_json::json!({ "device_id": "dev_ffi_1", "last_issued_counter": u32::MAX }),
            serde_json::json!({ "device_id": "dev_ffi_1", "last_issued_counter": -1 }),
        ] {
            let answer = call_ffi(vigil_ffi_issue_offline_challenge, &refused);
            assert_eq!(answer["ok"], false);
        }

        let secret = derive_offline_secret(b"shared", b"salt", "dev_ffi_1").expect("secret");
        let chal = Challenge::new([0xAA, 0xBB, 0xCC, 0xDD], 3, [1, 2, 3, 4]);
        let code = compute_response_code(&secret, "dev_ffi_1", &chal, OfflineAction::Pause1h);
        let offline_ok = call_ffi(
            vigil_ffi_verify_offline_response,
            &serde_json::json!({
                "device_id": "dev_ffi_1",
                "device_short_id_hex": "AABBCCDD",
                "offline_secret_encoded": secret.to_base64url(),
                "challenge": chal.encode(),
                "response_code": code,
                "last_consumed_counter": 2,
                "now_secs": 2_000,
            }),
        );
        assert_eq!(offline_ok["ok"], true);
        assert_eq!(offline_ok["data"]["valid"], true);
        assert_eq!(offline_ok["data"]["action_code"], 2);
        assert_eq!(offline_ok["data"]["action_name"], "pause_1h");
    }

    #[test]
    fn ffi_releases_only_with_the_signatures_of_two_pinned_holders() {
        let keys = [1, 2, 3].map(|seed| ModeratorKeypair::from_secret_bytes(&[seed; 32]));
        let public = |i: usize| keys[i].public_key().clone();
        let holders =
            ReleaseKeyHolders::at_enrollment(vec![public(0), public(1)], 2).expect("holders");
        let release = ReleaseGrant {
            release_id: "rel_1".to_owned(),
            device_id: "dev_ffi_1".to_owned(),
            holders_version: 1,
            threshold: 2,
            reason: "sold".to_owned(),
            not_before: 1_000,
            expires_at: 2_000,
        };
        let request = |envelope: &CosignedEnvelope, now: u64| {
            serde_json::json!({
                "envelope": envelope,
                "holders": holders,
                "device_id": "dev_ffi_1",
                "trusted_now": now,
            })
        };
        let one = release.sign(&keys[0]).expect("sign");
        let mut two = one.clone();
        two.add_signature(CosignedKind::Release, &keys[1])
            .expect("cosign");
        let mut stranger = one.clone();
        stranger
            .add_signature(CosignedKind::Release, &keys[2])
            .expect("cosign");

        let accepted = call_ffi(vigil_ffi_verify_release, &request(&two, 1_500));
        assert_eq!(accepted["ok"], true);
        assert_eq!(accepted["data"]["release"]["release_id"], "rel_1");
        for envelope in [&one, &stranger] {
            let refused = call_ffi(vigil_ffi_verify_release, &request(envelope, 1_500));
            assert_eq!(refused["ok"], false);
            assert_eq!(refused["code"], "refused");
            assert_eq!(refused["tamper_kind"], "POLICY_ROLLBACK_ATTEMPT");
            assert_eq!(refused["tamper_severity"], "HIGH_TAMPER");
            assert_eq!(refused["tamper_metadata"]["reason"], "release_not_applied");
        }
        // The signatures are good, so nothing is to be reported.
        for now in [999, 2_001] {
            let refused = call_ffi(vigil_ffi_verify_release, &request(&two, now));
            assert_eq!(refused["ok"], false);
            assert_eq!(refused["code"], "not_in_force");
            assert!(refused.get("tamper_kind").is_none());
        }
        let mut no_envelope = request(&two, 1_500);
        no_envelope["envelope"] = "nothing".into();
        let refused = call_ffi(vigil_ffi_verify_release, &no_envelope);
        assert_eq!(refused["error"], "not a signed envelope");
        assert_eq!(refused["code"], "refused");
        let mut without_time = request(&two, 1_500);
        without_time
            .as_object_mut()
            .expect("object")
            .remove("trusted_now");
        let mut weak = request(&two, 1_500);
        weak["holders"]["threshold"] = 1.into();
        for invalid in [without_time, weak] {
            assert_eq!(call_ffi(vigil_ffi_verify_release, &invalid)["ok"], false);
        }

        let change = KeyHolderChange {
            device_id: "dev_ffi_1".to_owned(),
            version: 2,
            threshold: 2,
            holders: [0, 2].map(|i| public(i).to_base64url()).to_vec(),
            reason: "new ally".to_owned(),
            not_before: 1_000,
            expires_at: 2_000,
        };
        let mut signed = change.sign(&keys[0]).expect("sign");
        signed
            .add_signature(CosignedKind::KeyHolders, &keys[2])
            .expect("cosign");
        let refused = call_ffi(vigil_ffi_verify_key_holder_change, &request(&signed, 1_500));
        assert_eq!(refused["ok"], false);
        signed
            .add_signature(CosignedKind::KeyHolders, &keys[1])
            .expect("cosign");
        let changed = call_ffi(vigil_ffi_verify_key_holder_change, &request(&signed, 1_500));
        assert_eq!(changed["data"]["holders"]["version"], 2);
        let malformed = call_ffi(vigil_ffi_verify_key_holder_change, &serde_json::json!({}));
        assert_eq!(malformed["ok"], false);
    }

    #[test]
    #[allow(unsafe_code)]
    fn ffi_handles_null_pointers_safely() {
        // SAFETY: Passing null is explicitly handled and tested by the C ABI contract.
        unsafe {
            vigil_ffi_string_free(std::ptr::null_mut());
            let ptr = vigil_ffi_check_antibypass(std::ptr::null());
            assert!(!ptr.is_null());
            let txt = CStr::from_ptr(ptr).to_str().expect("utf8").to_owned();
            vigil_ffi_string_free(ptr);
            let parsed: serde_json::Value = serde_json::from_str(&txt).expect("json");
            assert_eq!(parsed["ok"], false);
        }
    }

    #[test]
    fn ffi_blocklist_round_trip_and_dns_sni_lists_blk_integration() {
        let mut builder = BlocklistBuilder::new();
        builder
            .add_rule("explicit-cat.test", "adult")
            .expect("add adult exact");
        builder
            .add_rule("*.explicit-mirror.test", "explicit-video")
            .expect("add wildcard");
        builder
            .add_rule("docs.rs", "adult")
            .expect("add explicitly allowed domain to test precedence");
        let blk_bytes = builder.build().expect("build lists.blk");
        let blk_ref = BlocklistRef::parse(&blk_bytes).expect("parse lists.blk");
        let blk_sha = blk_ref.payload_sha256_hex();
        let blk_b64 = BASE64_STANDARD.encode(&blk_bytes);

        // 1. Direct C ABI `vigil_ffi_evaluate_blocklist`
        let hit = call_ffi(
            vigil_ffi_evaluate_blocklist,
            &serde_json::json!({
                "lists_blk_b64": blk_b64,
                "domain": "cdn.explicit-mirror.test",
                "deny_categories": ["adult", "explicit-video"],
                "expected_sha256": blk_sha,
            }),
        );
        assert_eq!(hit["ok"], true);
        assert_eq!(hit["data"]["matched"], true);
        assert_eq!(hit["data"]["blocked"], true);
        assert_eq!(hit["data"]["blocked_category"], "explicit-video");

        // Digest mismatch rejected cleanly
        let bad_sha = call_ffi(
            vigil_ffi_evaluate_blocklist,
            &serde_json::json!({
                "lists_blk_b64": blk_b64,
                "domain": "explicit-cat.test",
                "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            }),
        );
        assert_eq!(bad_sha["ok"], false);

        // Corrupt checksum rejected cleanly
        let mut corrupt = blk_bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        let bad_crc = call_ffi(
            vigil_ffi_evaluate_blocklist,
            &serde_json::json!({
                "lists_blk_b64": BASE64_STANDARD.encode(&corrupt),
                "domain": "explicit-cat.test",
            }),
        );
        assert_eq!(bad_crc["ok"], false);

        // 2. DNS & SNI evaluation using `lists_blk_b64` bound to `policy.categories.list_bundle_sha256`
        let mut policy = sample_policy();
        policy.categories.deny = vec!["adult".to_owned(), "explicit-video".to_owned()];
        policy.categories.list_bundle_sha256 = Some(blk_sha);

        let dns_q = build_query(0x3456, "video.explicit-mirror.test", TYPE_A).expect("query");
        let dns_blk = call_ffi(
            vigil_ffi_evaluate_dns_packet,
            &serde_json::json!({
                "policy": policy,
                "packet_b64": BASE64_STANDARD.encode(&dns_q),
                "lists_blk_b64": blk_b64,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(dns_blk["ok"], true);
        assert_eq!(dns_blk["data"]["action"], "block");
        assert_eq!(dns_blk["data"]["reason"], "category_deny:explicit-video");

        // Explicit `domains.allow` (`docs.rs`) overrides `lists.blk` category block!
        let docs_q = build_query(0x4567, "docs.rs", TYPE_A).expect("docs query");
        let dns_allow = call_ffi(
            vigil_ffi_evaluate_dns_packet,
            &serde_json::json!({
                "policy": policy,
                "packet_b64": BASE64_STANDARD.encode(&docs_q),
                "lists_blk_b64": blk_b64,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(dns_allow["ok"], true);
        assert_eq!(dns_allow["data"]["action"], "allow");

        // SNI check blocks category hit from `lists_blk_b64`
        let tls_pkt = wrap_tls_records(
            &build_test_client_hello_handshake(Some("explicit-cat.test")),
            512,
        );
        let sni_blk = call_ffi(
            vigil_ffi_evaluate_sni,
            &serde_json::json!({
                "policy": policy,
                "payload_b64": BASE64_STANDARD.encode(&tls_pkt),
                "dst_port": 443,
                "is_udp": false,
                "lists_blk_b64": blk_b64,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(sni_blk["ok"], true);
        assert_eq!(sni_blk["data"]["action"], "block");
        assert_eq!(sni_blk["data"]["reason"], "category_deny:adult");
    }

    /// Evaluate `domain` as a DNS query, a TLS connection and a URL, and return each `data` object
    /// with whether it was allowed.
    fn evaluate_everywhere(
        policy: &PolicyBundle,
        domain: &str,
        lists_blk_b64: Option<&str>,
    ) -> [(bool, serde_json::Value); 3] {
        let query = build_query(0x5678, domain, TYPE_A).expect("query");
        let request = |extra: serde_json::Value| {
            let mut req = serde_json::json!({
                "policy": policy,
                "lists_blk_b64": lists_blk_b64,
                "trusted_now": 2_000,
            });
            let fields = req.as_object_mut().expect("object");
            fields.extend(extra.as_object().expect("object").clone());
            req
        };
        let data = |response: serde_json::Value| {
            assert_eq!(response["ok"], true);
            response["data"].clone()
        };
        let dns = data(call_ffi(
            vigil_ffi_evaluate_dns_packet,
            &request(serde_json::json!({ "packet_b64": BASE64_STANDARD.encode(&query) })),
        ));
        let sni = data(call_ffi(
            vigil_ffi_evaluate_sni,
            &request(serde_json::json!({ "hostname": domain, "dst_port": 443 })),
        ));
        let url = data(call_ffi(
            vigil_ffi_evaluate_url,
            &request(serde_json::json!({ "url": format!("https://{domain}/") })),
        ));
        [
            (dns["action"] == "allow", dns),
            (sni["action"] == "allow", sni),
            (url["allowed"] == true, url),
        ]
    }

    #[test]
    fn ffi_blocks_and_flags_when_the_named_blocklist_is_missing() {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("listed.test", "adult").expect("rule");
        let bytes = builder.build().expect("build lists.blk");
        let list_b64 = BASE64_STANDARD.encode(&bytes);
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(
            BlocklistRef::parse(&bytes)
                .expect("parse")
                .payload_sha256_hex(),
        );

        // Places to get help are open without the list, and with one that is damaged or has another
        // digest. The flag is the same.
        let mut other = BlocklistBuilder::new();
        other.add_rule("other.test", "adult").expect("rule");
        let other = BASE64_STANDARD.encode(other.build().expect("build lists.blk"));
        for unusable in [
            None,
            Some(""),
            Some("%"),
            Some("AAAA"),
            Some(other.as_str()),
        ] {
            for (allowed, data) in evaluate_everywhere(&policy, "www.988lifeline.org", unusable) {
                assert!(allowed);
                assert_eq!(data["reason"], "blocklist_missing");
                assert_eq!(data["tamper_kind"], "FIREWALL_RULE_TAMPER");
                assert_eq!(data["tamper_severity"], "HIGH_TAMPER");
            }
        }
        for (allowed, _) in evaluate_everywhere(&policy, "not988lifeline.org", None) {
            assert!(!allowed);
        }
        let mut denying = policy.clone();
        denying.domains.deny.push("988lifeline.org".to_owned());
        for (allowed, data) in evaluate_everywhere(&denying, "988lifeline.org", None) {
            assert!(!allowed);
            assert_eq!(data["reason"], "explicit_deny");
        }

        // An empty string is no list either.
        for missing in [None, Some("")] {
            for (allowed, data) in evaluate_everywhere(&policy, "undecided.test", missing) {
                assert!(!allowed);
                assert_eq!(data["reason"], "blocklist_missing");
                assert_eq!(data["tamper_kind"], "FIREWALL_RULE_TAMPER");
                assert_eq!(data["tamper_severity"], "HIGH_TAMPER");
            }
            // An explicitly allowed domain does not need the list.
            for (allowed, data) in evaluate_everywhere(&policy, "docs.rs", missing) {
                assert!(allowed);
                assert!(data["tamper_kind"].is_null());
            }
        }

        // With the list, the category applies in every function and nothing is flagged.
        for (allowed, data) in evaluate_everywhere(&policy, "undecided.test", Some(&list_b64)) {
            assert!(allowed);
            assert!(data["tamper_kind"].is_null());
        }
        for (allowed, data) in evaluate_everywhere(&policy, "listed.test", Some(&list_b64)) {
            assert!(!allowed);
            assert_eq!(data["reason"], "category_deny:adult");
            assert!(data["tamper_kind"].is_null());
        }

        // A list with another digest is an error, never an allow.
        policy.categories.list_bundle_sha256 = Some("0".repeat(64));
        let mismatch = call_ffi(
            vigil_ffi_evaluate_url,
            &serde_json::json!({
                "policy": policy,
                "url": "https://undecided.test/",
                "lists_blk_b64": list_b64,
                "trusted_now": 2_000,
            }),
        );
        assert_eq!(mismatch["ok"], false);
    }

    #[test]
    fn a_list_in_a_file_counts_only_with_the_digest_that_the_policy_names() {
        let compile = |domain: &str| {
            let mut builder = BlocklistBuilder::new();
            builder.add_rule(domain, "adult").expect("rule");
            let bytes = builder.build().expect("build");
            let digest = BlocklistRef::parse(&bytes)
                .expect("parse")
                .payload_sha256_hex();
            (bytes, digest)
        };
        let (good, digest) = compile("listed.test");
        let (other, other_digest) = compile("other.test");
        let mut damaged = good.clone();
        *damaged.last_mut().expect("byte") ^= 1;
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("list.blk");
        let verify = |digest: &str| {
            call_ffi(
                vigil_ffi_verify_blocklist_file,
                &serde_json::json!({ "path": path, "expected_sha256": digest }),
            )
        };
        let mut policy = sample_policy();
        policy.categories.list_bundle_sha256 = Some(digest.clone());
        let ask = |policy: &PolicyBundle, domain: &str| {
            let packet = BASE64_STANDARD.encode(build_query(1, domain, TYPE_A).expect("query"));
            [
                (
                    vigil_ffi_evaluate_dns_packet as unsafe extern "C" fn(_) -> _,
                    serde_json::json!({ "packet_b64": packet }),
                ),
                (
                    vigil_ffi_evaluate_sni,
                    serde_json::json!({ "hostname": domain }),
                ),
                (
                    vigil_ffi_evaluate_url,
                    serde_json::json!({ "url": format!("https://{domain}/") }),
                ),
            ]
            .map(|(function, mut request)| {
                request["policy"] = serde_json::to_value(policy).expect("policy");
                request["trusted_now"] = 2_000.into();
                request["lists_blk_path"] = serde_json::to_value(&path).expect("path");
                call_ffi(function, &request)
            })
        };

        // Without a file it is as without a list.
        assert_eq!(verify(&digest)["code"], "missing");
        for answer in ask(&policy, "undecided.test") {
            assert_eq!(answer["data"]["reason"], "blocklist_missing");
            assert_eq!(answer["data"]["tamper_kind"], "FIREWALL_RULE_TAMPER");
        }
        // One that is there and cannot be used is an error, except for a place to get help.
        for (bytes, code) in [(&damaged, "damaged"), (&other, "different")] {
            std::fs::write(&path, bytes).expect("write");
            assert_eq!(verify(&digest)["code"], code);
            for answer in ask(&policy, "undecided.test") {
                assert_eq!(answer["ok"], false);
            }
            for answer in ask(&policy, "988lifeline.org") {
                assert_eq!(answer["data"]["reason"], "blocklist_missing");
            }
        }

        std::fs::write(&path, &good).expect("write");
        assert_eq!(verify(&digest)["data"]["entry_count"], 1);
        for answer in ask(&policy, "listed.test") {
            assert_eq!(answer["data"]["reason"], "category_deny:adult");
        }
        for answer in ask(&policy, "undecided.test") {
            assert!(answer["data"]["tamper_kind"].is_null());
            assert!(answer["data"]["action"] == "allow" || answer["data"]["allowed"] == true);
        }
        // The list that was read before is not used for a policy that names another one.
        policy.categories.list_bundle_sha256 = Some(other_digest);
        for answer in ask(&policy, "undecided.test") {
            assert_eq!(answer["ok"], false);
        }
        std::fs::write(&path, &other).expect("write");
        for answer in ask(&policy, "other.test") {
            assert_eq!(answer["data"]["reason"], "category_deny:adult");
        }
    }

    #[test]
    fn ffi_policy_without_a_named_blocklist_is_unchanged() {
        for (allowed, data) in evaluate_everywhere(&sample_policy(), "undecided.test", None) {
            assert!(allowed);
            assert!(data["tamper_kind"].is_null());
        }
    }
}
