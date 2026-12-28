//! The relay of a VPN tunnel. See `docs/architecture/platforms.md` for what it does with a TCP connection or a UDP flow.
//! Both are called a connection here.
//!
//! A relay lives between calls, which nothing else here does. The caller has only a number for it, never a pointer, so
//! a number that is wrong or old gives an error and nothing worse. It cannot approve a connection by itself either:
//! only [`handle_decide`] says yes, with the address and the name that the relay read.

use std::collections::HashMap;
use std::ffi::c_char;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vigil_core::{DnsMessage, PolicyBundle};
use vigil_relay::{Limits, Question, Relay, Transport};

use crate::{
    EvaluateSniRequest, EvaluateSniResponse, FfiError, Request, WithGrantToBegin,
    decide_with_grants, requests, run_ffi_json,
};

struct Running {
    relay: Relay,
    mtu: usize,
}

static RELAYS: LazyLock<Mutex<HashMap<u64, Arc<Running>>>> = LazyLock::new(Mutex::default);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The longest that a call may wait, so that its thread can look around now and then.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

fn relays() -> MutexGuard<'static, HashMap<u64, Arc<Running>>> {
    RELAYS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn find(id: u64) -> Result<Arc<Running>, FfiError> {
    let found = relays().get(&id).map(Arc::clone);
    found.ok_or_else(|| FfiError::new("no_relay", &"there is no such relay"))
}

fn wait(milliseconds: u32) -> Duration {
    Duration::from_millis(milliseconds.into()).min(LONGEST_WAIT)
}

/// JSON request payload for `vigil_ffi_relay_start`.
#[derive(Debug, Deserialize)]
struct StartRequest {
    /// The longest packet that the tunnel takes.
    mtu: usize,
    /// Addresses that exist only in the tunnel, such as that of its DNS server. The relay carries nothing to them, asks
    /// nothing about them, and so nothing is reported as a way around the filter.
    #[serde(default)]
    tunnel_addresses: Vec<IpAddr>,
}

/// JSON response data for `vigil_ffi_relay_start`.
#[derive(Debug, Serialize)]
struct StartResponse {
    relay: u64,
}

/// JSON request payload for the functions that need nothing but the relay.
#[derive(Debug, Deserialize)]
struct RelayRequest {
    relay: u64,
}

/// JSON response data for the functions that have nothing to tell.
#[derive(Debug, Serialize)]
struct Done {}

/// JSON request payload for `vigil_ffi_relay_next_question`.
#[derive(Debug, Deserialize)]
struct NextQuestionRequest {
    relay: u64,
    timeout_ms: u32,
}

/// JSON response data for `vigil_ffi_relay_next_question`.
#[derive(Debug, Serialize)]
struct NextQuestionResponse {
    /// The connection to decide on, or `null` if there was none in time.
    connection: Option<usize>,
}

/// JSON request payload for `vigil_ffi_relay_decide`: that of `vigil_ffi_evaluate_sni` and these fields.
#[derive(Debug, Deserialize)]
struct DecideRequest {
    relay: u64,
    connection: usize,
    /// Whether the caller tried to begin the use of the grant that the first answer named. This decision then stands.
    #[serde(default)]
    last_try: bool,
    /// What it says about the connection itself is not used. The relay knows that.
    #[serde(flatten)]
    decision: EvaluateSniRequest,
}

/// JSON request payload for `vigil_ffi_relay_refuse`.
#[derive(Debug, Deserialize)]
struct RefuseRequest {
    relay: u64,
    connection: usize,
}

/// JSON response data for `vigil_ffi_relay_status`. Numbers only.
#[derive(Debug, Serialize)]
struct StatusResponse {
    open: usize,
    open_udp: usize,
    over_limit: u64,
    undecided: u64,
    unnamed: u64,
    unnamed_udp: u64,
    unreadable: u64,
    restarts: u64,
}

requests!(without_policy: StartRequest, RelayRequest, NextQuestionRequest, RefuseRequest);

impl Request for DecideRequest {
    fn policy(&self) -> Option<&PolicyBundle> {
        self.decision.policy()
    }
}

fn handle_start(req: &StartRequest) -> Result<StartResponse, FfiError> {
    // IPv6 needs 1280, and no IP packet is longer than 65535.
    if !(1_280..=65_535).contains(&req.mtu) {
        return Err(FfiError::new("mtu", &"the mtu is not from 1280 to 65535"));
    }
    let limits = Limits {
        mtu: req.mtu,
        ..Limits::default()
    };
    let relay = Relay::start(limits, req.tunnel_addresses.clone())
        .map_err(|e| FfiError::new("system", &format!("the relay cannot start: {}", e.kind())))?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let running = Running {
        relay,
        mtu: req.mtu,
    };
    relays().insert(id, Arc::new(running));
    Ok(StartResponse { relay: id })
}

fn handle_next_question(req: &NextQuestionRequest) -> Result<NextQuestionResponse, FfiError> {
    let question = find(req.relay)?.relay.next_question(wait(req.timeout_ms));
    Ok(NextQuestionResponse {
        connection: question.map(|question| question.connection),
    })
}

fn handle_decide(req: &DecideRequest) -> Result<WithGrantToBegin<EvaluateSniResponse>, FfiError> {
    let running = find(req.relay)?;
    // It may have ended meanwhile, or a call before this one answered.
    let question = running
        .relay
        .question(req.connection)
        .ok_or_else(|| FfiError::new("no_question", &"there is no question about it"))?;
    let decision = decide_on(&question, &req.decision);
    let waits_for_grant = !req.last_try
        && decision
            .as_ref()
            .is_ok_and(|decision| decision.grant_to_begin.is_some());
    if !waits_for_grant {
        let allowed = decision
            .as_ref()
            .is_ok_and(|decision| decision.decision.action == "allow");
        running.relay.answer(req.connection, allowed);
    }
    decision.map_err(FfiError::from)
}

/// Decide by the name that the app gave. Without one, all names of the address have to be allowed, because nobody knows
/// which one is meant.
fn decide_on(
    question: &Question,
    request: &EvaluateSniRequest,
) -> Result<WithGrantToBegin<EvaluateSniResponse>, String> {
    let decide = |name: Option<&String>| {
        decide_with_grants(EvaluateSniRequest {
            payload_b64: None,
            hostname: name.cloned(),
            dst_ip: Some(question.destination.ip().to_string()),
            dst_port: question.destination.port(),
            is_udp: question.transport != Transport::Tcp,
            is_quic: question.transport == Transport::Quic,
            ..request.clone()
        })
    };
    if question.transport == Transport::Quic && question.site_name.is_none() {
        // The policy can refuse QUIC because its greeting has no name. Those of the address do not change that.
        let unnamed = decide(None)?;
        if unnamed.decision.action != "allow" {
            return Ok(unnamed);
        }
    }
    let names = match &question.site_name {
        Some(name) => std::slice::from_ref(name),
        None => &question.address_names[..],
    };
    let Some((first, others)) = names.split_first() else {
        return decide(None);
    };
    let mut decision = decide(Some(first))?;
    for name in others {
        if decision.decision.action != "allow" {
            break;
        }
        let next = decide(Some(name))?;
        // Something to report must not get lost.
        if next.decision.action != "allow" || next.decision.tamper_kind.is_some() {
            decision = next;
        }
    }
    Ok(decision)
}

/// Have a relay remember the addresses in `answer`, which an app is about to get.
///
/// Without that relay its tunnel has ended, and nobody gets the answer.
pub fn remember_names(relay: u64, answer: &[u8]) -> Result<(), String> {
    let Ok(running) = find(relay) else {
        return Ok(());
    };
    DnsMessage::parse(answer)
        .and_then(|answer| running.relay.remember_names(&answer))
        .map_err(|e| format!("malformed DNS packet: {e}"))
}

fn handle_refuse(req: &RefuseRequest) -> Result<Done, FfiError> {
    find(req.relay)?.relay.answer(req.connection, false);
    Ok(Done {})
}

fn handle_recheck(req: &RelayRequest) -> Result<Done, FfiError> {
    find(req.relay)?.relay.recheck();
    Ok(Done {})
}

fn handle_status(req: &RelayRequest) -> Result<StatusResponse, FfiError> {
    let status = find(req.relay)?.relay.status();
    Ok(StatusResponse {
        open: status.open,
        open_udp: status.open_udp,
        over_limit: status.over_limit,
        undecided: status.undecided,
        unnamed: status.unnamed,
        unnamed_udp: status.unnamed_udp,
        unreadable: status.unreadable,
        restarts: status.restarts,
    })
}

fn handle_stop(req: &RelayRequest) -> Result<Done, FfiError> {
    let stopped = relays().remove(&req.relay);
    // Calls that wait in other threads end now. The last one of them, or this one, ends the relay's own thread.
    stopped
        .ok_or_else(|| FfiError::new("no_relay", &"there is no such relay"))?
        .relay
        .stop();
    Ok(Done {})
}

/// Start a relay. It carries nothing before a decision. Call [`vigil_ffi_relay_stop`] when the tunnel ends.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `StartRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_start(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_start(&req))
}

/// Wait for the next connection that needs a decision.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `NextQuestionRequest`. The returned
/// pointer must be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_next_question(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_next_question(&req))
}

/// Decide on a connection as [`crate::vigil_ffi_evaluate_sni`] does, and have the relay do what was decided. An error
/// refuses the connection.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `DecideRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_decide(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_decide(&req))
}

/// Refuse a connection, for a caller that has no policy to decide by.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `RefuseRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_refuse(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_refuse(&req))
}

/// Have all open connections decided on again. Call it after each change of the policy or the grants.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `RelayRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_recheck(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_recheck(&req))
}

/// What the relay does now, in numbers.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `RelayRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_status(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_status(&req))
}

/// End a relay and all its connections. Every call that waits for it returns.
///
/// # Safety
///
/// `request_json` must be a valid NUL-terminated UTF-8 JSON string matching `RelayRequest`. The returned pointer must
/// be freed via [`crate::vigil_ffi_string_free`].
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_stop(request_json: *const c_char) -> *mut c_char {
    run_ffi_json(request_json, |req| handle_stop(&req))
}

/// There is no such relay, or the call cannot be used.
const UNUSABLE: i32 = -1;

/// Hand over an IP packet that an app sent. The relay takes TCP segments and UDP datagrams, and drops the
/// rest.
///
/// Returns 0, or -1 if there is no such relay. This and [`vigil_ffi_relay_next_packet`] take bytes instead of JSON,
/// because all data that the apps send and get goes through them.
///
/// # Safety
///
/// `packet` must be null or point to `length` bytes that can be read during this call.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_packet_from_app(
    relay: u64,
    packet: *const u8,
    length: u32,
) -> i32 {
    let Ok(length) = usize::try_from(length) else {
        return UNUSABLE;
    };
    if packet.is_null() {
        return UNUSABLE;
    }
    // SAFETY: `packet` is not null, and the caller guarantees that `length` bytes can be read there during this call.
    let packet = unsafe { std::slice::from_raw_parts(packet, length) };
    without_unwinding(|| {
        let Ok(running) = find(relay) else {
            return UNUSABLE;
        };
        running.relay.packet_from_app(packet);
        0
    })
}

/// Wait for the next IP packet for the apps, and copy it to `buffer`.
///
/// Returns its length, 0 if none came in time, or -1 if there is no such relay or `capacity` is less than its MTU.
///
/// # Safety
///
/// `buffer` must be null or point to `capacity` bytes that nothing else uses during this call.
#[unsafe(no_mangle)]
#[allow(unsafe_code)]
pub unsafe extern "C" fn vigil_ffi_relay_next_packet(
    relay: u64,
    buffer: *mut u8,
    capacity: u32,
    timeout_ms: u32,
) -> i32 {
    without_unwinding(|| {
        let (Ok(running), Ok(capacity)) = (find(relay), usize::try_from(capacity)) else {
            return UNUSABLE;
        };
        if buffer.is_null() || capacity < running.mtu {
            return UNUSABLE;
        }
        let Some(packet) = running.relay.next_packet(wait(timeout_ms)) else {
            return 0;
        };
        let Some(length) = i32::try_from(packet.len())
            .ok()
            .filter(|_| packet.len() <= capacity)
        else {
            return UNUSABLE;
        };
        // SAFETY: `buffer` is not null, and the caller guarantees that `capacity` bytes there are its own. The packet is
        // not longer, and it is memory of the relay, so the two do not overlap.
        unsafe { std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len()) };
        length
    })
}

fn without_unwinding(call: impl FnOnce() -> i32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).unwrap_or(UNUSABLE)
}

#[cfg(test)]
mod tests;
