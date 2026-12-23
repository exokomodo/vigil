//! Optional Self-Hosted DNS Gateway (`DoH` RFC 8484, `DoT` RFC 7858, `WireGuard` DNS-only
//! config generator, and `GatewayWitness` cross-check against device heartbeats).
//!
//! Backed directly by `vigil-core` (`PolicyEvaluator`, `SafeSearchMap`, CNAME cloaking,
//! `HTTPS`/`SVCB` ECH stripping, Layer 4 anti-bypass, and optional compiled `lists.blk`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use uuid::Uuid;
use vigil_core::{
    AntiBypassConfig, AntiBypassDetector, AppsConfig, CategoriesConfig, CategoryGap, ClockHealth,
    Decision, DnsMessage, DomainsConfig, EnforcementConfig, KeywordsConfig, LocalAiConfig,
    PolicyBundle, PolicyEvaluator, SafeSearchConfig, SafeSearchMap, TamperEventKind,
    TelemetrySeverity, build_nxdomain_response, build_safesearch_cname_response,
    extract_cname_targets, normalize_domain, parse_query, strip_ech_from_response,
};

use crate::AppState;
use crate::api::ApiError;
use crate::db::{Database, DbError, GatewayWitnessRecord, TamperEventRecord};
use crate::notify::{AlertDetails, AlertMessage};

/// RFC 8484 MIME media type for binary DNS wire messages.
pub const DOH_CONTENT_TYPE: &str = "application/dns-message";

/// Errors produced by the self-hosted DNS gateway (`DoH` / `DoT`).
#[derive(Debug, thiserror::Error)]
pub enum DnsGatewayError {
    /// Failed to parse or construct DNS wire-format packet.
    #[error("DNS wire error: {0}")]
    Wire(#[from] vigil_core::DnsError),

    /// Referenced profile ID is not registered on this gateway.
    #[error("unknown DNS gateway profile '{0}'")]
    UnknownProfile(String),

    /// Upstream DNS forwarder error or timeout.
    #[error("upstream DNS error: {0}")]
    Upstream(String),

    /// Invalid RFC 7858 `DoT` length-prefixed framing.
    #[error("invalid DoT stream framing: {0}")]
    InvalidFraming(String),

    /// Underlying network or stream I/O error.
    #[error("DNS gateway I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Async upstream DNS resolver abstraction for [`DnsGateway`].
#[async_trait]
pub trait GatewayUpstreamResolver: Send + Sync {
    /// Forward a raw DNS query packet and return the raw DNS response packet.
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError>;
}

/// Real UDP upstream DNS forwarder with timeout protection.
#[derive(Debug, Clone)]
pub struct UdpGatewayUpstream {
    upstream: SocketAddr,
    timeout: Duration,
}

impl UdpGatewayUpstream {
    /// Create a new UDP upstream DNS forwarder targeting `upstream`.
    #[must_use]
    pub const fn new(upstream: SocketAddr, timeout: Duration) -> Self {
        Self { upstream, timeout }
    }
}

#[async_trait]
impl GatewayUpstreamResolver for UdpGatewayUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsGatewayError> {
        let bind_addr: SocketAddr = if self.upstream.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid IPv4 bind")
        } else {
            "[::]:0".parse().expect("valid IPv6 bind")
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.upstream).await?;
        sock.send(query).await?;

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| DnsGatewayError::Upstream("upstream DNS query timed out".to_owned()))??;
        buf.truncate(n);
        Ok(buf)
    }
}

/// Filtering policy profile mounted on [`DnsGateway`] (default or `/dns-query/{profile_id}`).
#[derive(Debug, Clone)]
pub struct GatewayProfile {
    /// Active policy bundle evaluated for queries hitting this profile.
    pub policy: PolicyBundle,
    /// Optional compiled binary `lists.blk` artifact checked via `vigil_core::BlocklistRef`.
    pub blocklist_bytes: Option<Vec<u8>>,
    /// Optional enrolled Vigil `device_id` whose `GatewayWitness` timestamp updates on each query.
    pub device_id: Option<String>,
    /// Optional static domain-to-categories map for ad-hoc category tags.
    pub domain_categories: HashMap<String, Vec<String>>,
}

impl GatewayProfile {
    /// Create a gateway profile backed by `policy`.
    #[must_use]
    pub fn new(policy: PolicyBundle) -> Self {
        Self {
            policy,
            blocklist_bytes: None,
            device_id: None,
            domain_categories: HashMap::new(),
        }
    }

    /// Attach compiled `lists.blk` binary bytes to this profile.
    #[must_use]
    pub fn with_blocklist(mut self, blocklist_bytes: Vec<u8>) -> Self {
        self.blocklist_bytes = Some(blocklist_bytes);
        self
    }

    /// Associate this profile with an enrolled Vigil `device_id` for [`GatewayWitness`] tracking.
    #[must_use]
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }
}

/// Outcome returned after [`DnsGateway::handle_query`] processes a DNS wire query.
#[derive(Debug, Clone)]
pub struct DnsGatewayOutcome {
    /// Enforced raw DNS wire response packet.
    pub response_packet: Vec<u8>,
    /// Queried domain name.
    pub domain: String,
    /// Enrolled device ID bound to the matched profile, if any.
    pub matched_device_id: Option<String>,
    /// `true` if blocked by policy, `lists.blk`, CNAME cloaking, or Layer 4 anti-bypass.
    pub blocked: bool,
    /// `true` if rewritten to a `SafeSearch` / Restricted Mode CNAME.
    pub safesearch_rewritten: bool,
    /// `true` if RFC 9460 ECH parameters were stripped from `HTTPS`/`SVCB` records.
    pub ech_stripped: bool,
    /// Why the profile's denied categories could not be checked, if they could not. The caller must
    /// report it, because [`DnsGateway`] has no store or alert channel of its own.
    pub category_gap: Option<CategoryGap>,
}

/// Self-hosted enforcing DNS gateway (`DoH` RFC 8484 + `DoT` RFC 7858).
pub struct DnsGateway {
    default_profile: RwLock<GatewayProfile>,
    profiles: RwLock<HashMap<String, GatewayProfile>>,
    safesearch_map: SafeSearchMap,
    upstream: RwLock<Arc<dyn GatewayUpstreamResolver>>,
    /// Profiles whose [`CategoryGap`] has been reported. The default profile is the empty string.
    reported_gaps: Mutex<HashSet<String>>,
}

impl DnsGateway {
    /// Create a new [`DnsGateway`] with an explicit default [`GatewayProfile`] and upstream.
    #[must_use]
    pub fn new(
        default_profile: GatewayProfile,
        upstream: Arc<dyn GatewayUpstreamResolver>,
    ) -> Self {
        Self {
            default_profile: RwLock::new(default_profile),
            profiles: RwLock::new(HashMap::new()),
            safesearch_map: SafeSearchMap::bundled(),
            upstream: RwLock::new(upstream),
            reported_gaps: Mutex::new(HashSet::new()),
        }
    }

    /// Create a default gateway enforcing Vigil's standard `SafeSearch` + anti-bypass + ECH rules
    /// forwarding allowed queries to `9.9.9.9:53`.
    #[must_use]
    pub fn default_gateway() -> Self {
        let policy = PolicyBundle {
            schema_version: 1,
            policy_id: "pol_gateway_default".to_owned(),
            policy_version: 1,
            user_id: "gateway".to_owned(),
            device_id: None,
            issued_at: 0,
            not_before: 0,
            expires_at: u64::MAX,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig::default(),
            categories: CategoriesConfig::default(),
            domains: DomainsConfig::default(),
            apps: AppsConfig::default(),
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
        };
        let upstream = Arc::new(UdpGatewayUpstream::new(
            SocketAddr::from(([9, 9, 9, 9], 53)),
            Duration::from_secs(3),
        ));
        Self::new(GatewayProfile::new(policy), upstream)
    }

    /// Replace the upstream DNS forwarder (handy for tests or runtime reconfiguration).
    #[allow(clippy::missing_panics_doc)]
    pub fn set_upstream(&self, upstream: Arc<dyn GatewayUpstreamResolver>) {
        *self.upstream.write().expect("gateway upstream lock") = upstream;
    }

    /// Replace the default [`GatewayProfile`] served on `/dns-query`.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_default_profile(&self, profile: GatewayProfile) {
        *self.default_profile.write().expect("gateway default lock") = profile;
        self.release_gap_report("");
    }

    /// Register or update a named [`GatewayProfile`] served on `/dns-query/{profile_id}`.
    #[allow(clippy::missing_panics_doc)]
    pub fn register_profile(&self, profile_id: impl Into<String>, profile: GatewayProfile) {
        let profile_id = profile_id.into();
        self.profiles
            .write()
            .expect("gateway profiles lock")
            .insert(profile_id.clone(), profile);
        self.release_gap_report(&profile_id);
    }

    /// Returns `true` for the first caller that is to report the gap of `profile_id`.
    fn claim_gap_report(&self, profile_id: &str) -> bool {
        let mut reported = self.reported_gaps.lock().expect("gateway gaps lock");
        !reported.contains(profile_id) && reported.insert(profile_id.to_owned())
    }

    /// Let the gap of `profile_id` be reported again: its profile changed, or the report failed.
    fn release_gap_report(&self, profile_id: &str) {
        self.reported_gaps
            .lock()
            .expect("gateway gaps lock")
            .remove(profile_id);
    }

    /// Evaluate and resolve a raw DNS wire query under `profile_id` (or the default profile).
    ///
    /// Enforces:
    /// 1. Layer 4 anti-bypass (public `DoH` domains & iCloud Private Relay canaries -> `NXDOMAIN`)
    /// 2. `PolicyEvaluator` explicit deny/allow + category + optional compiled `lists.blk` (`BlocklistRef`)
    /// 3. `SafeSearchMap` CNAME rewriting
    /// 4. Upstream resolution + CNAME cloaking inspection across every hop
    /// 5. RFC 9460 `HTTPS`/`SVCB` ECH parameter stripping
    ///
    /// # Errors
    ///
    /// Returns [`DnsGatewayError`] if the query packet is malformed, the profile ID is unknown, or
    /// upstream forwarding fails. A `lists.blk` that is missing or fails validation is not an error:
    /// see [`DnsGatewayOutcome::category_gap`].
    #[allow(clippy::missing_panics_doc, clippy::too_many_lines)]
    pub async fn handle_query(
        &self,
        profile_id: Option<&str>,
        query_packet: &[u8],
        now_ts: u64,
    ) -> Result<DnsGatewayOutcome, DnsGatewayError> {
        let question = parse_query(query_packet)?;
        let profile = self.resolve_profile(profile_id)?;
        let upstream = Arc::clone(&self.upstream.read().expect("gateway upstream lock"));

        let clock = ClockHealth::Verified {
            trusted_now: now_ts,
        };
        let antibypass = AntiBypassDetector::new(profile.policy.anti_bypass.clone());
        let evaluator = PolicyEvaluator::new(profile.policy.clone());

        // 1. Layer 4 anti-bypass check.
        if antibypass.check_domain(&question.name).is_some() {
            return Ok(DnsGatewayOutcome {
                response_packet: build_nxdomain_response(query_packet)?,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: true,
                safesearch_rewritten: false,
                ech_stripped: false,
                category_gap: None,
            });
        }

        // 2. Policy + optional compiled `lists.blk` evaluation.
        let cats_owned = profile
            .domain_categories
            .get(&normalize_domain(&question.name))
            .cloned()
            .unwrap_or_default();
        let cat_refs: Vec<&str> = cats_owned.iter().map(String::as_str).collect();
        let rules = evaluator.category_rules(profile.blocklist_bytes.as_deref());
        let category_gap = rules.gap();
        let decision =
            evaluator.evaluate_domain_with_rules(&question.name, &cat_refs, &rules, clock);
        if matches!(decision, Decision::Deny(_)) {
            return Ok(DnsGatewayOutcome {
                response_packet: build_nxdomain_response(query_packet)?,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: true,
                safesearch_rewritten: false,
                ech_stripped: false,
                category_gap,
            });
        }

        // 3. SafeSearch / YouTube Restricted Mode CNAME rewriting.
        if let Some(cname_target) = self
            .safesearch_map
            .lookup_rewrite(&question.name, &profile.policy.safesearch)
        {
            return Ok(DnsGatewayOutcome {
                response_packet: build_safesearch_cname_response(query_packet, cname_target, 300)?,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: false,
                safesearch_rewritten: true,
                ech_stripped: false,
                category_gap,
            });
        }

        // 4. Forward allowed query to upstream DNS resolver.
        let upstream_resp = upstream.forward(query_packet).await?;

        // 5. CNAME-cloaking defense: inspect every CNAME hop against policy + lists.blk.
        if let Ok(parsed_resp) = DnsMessage::parse(&upstream_resp) {
            let cname_targets = extract_cname_targets(&parsed_resp);
            for target in &cname_targets {
                let target_cats = profile
                    .domain_categories
                    .get(&normalize_domain(target))
                    .cloned()
                    .unwrap_or_default();
                let target_cat_refs: Vec<&str> = target_cats.iter().map(String::as_str).collect();
                let cname_dec =
                    evaluator.evaluate_domain_with_rules(target, &target_cat_refs, &rules, clock);
                if cname_dec.is_denied() {
                    return Ok(DnsGatewayOutcome {
                        response_packet: build_nxdomain_response(query_packet)?,
                        domain: question.name,
                        matched_device_id: profile.device_id,
                        blocked: true,
                        safesearch_rewritten: false,
                        ech_stripped: false,
                        category_gap,
                    });
                }
            }
        }

        // 6. Strip RFC 9460 ECH parameters from HTTPS/SVCB answers when configured.
        if profile.policy.enforcement.strip_ech_records
            && let Ok((rewritten, stripped)) = strip_ech_from_response(&upstream_resp)
        {
            return Ok(DnsGatewayOutcome {
                response_packet: rewritten,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: false,
                safesearch_rewritten: false,
                ech_stripped: stripped,
                category_gap,
            });
        }

        Ok(DnsGatewayOutcome {
            response_packet: upstream_resp,
            domain: question.name,
            matched_device_id: profile.device_id,
            blocked: false,
            safesearch_rewritten: false,
            ech_stripped: false,
            category_gap,
        })
    }

    fn resolve_profile(&self, profile_id: Option<&str>) -> Result<GatewayProfile, DnsGatewayError> {
        if let Some(id) = profile_id {
            let profiles = self.profiles.read().expect("gateway profiles lock");
            profiles
                .get(id)
                .cloned()
                .ok_or_else(|| DnsGatewayError::UnknownProfile(id.to_owned()))
        } else {
            Ok(self
                .default_profile
                .read()
                .expect("gateway default lock")
                .clone())
        }
    }
}

/// Query string parameters for RFC 8484 `GET /dns-query?dns=<base64url>`.
#[derive(Debug, Deserialize)]
pub struct DohGetQuery {
    /// Base64url-encoded (unpadded) DNS wire-format query message.
    pub dns: String,
}

/// RFC 8484 `POST /dns-query` handler (`application/dns-message`).
///
/// # Errors
///
/// Returns [`ApiError`] on unsupported media type, malformed DNS packet, or upstream error.
pub async fn doh_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    handle_doh_post_inner(&state, &headers, None, &body).await
}

/// RFC 8484 `GET /dns-query?dns=<base64url>` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on invalid base64url, malformed DNS packet, or upstream error.
pub async fn doh_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<DohGetQuery>,
) -> Result<Response, ApiError> {
    handle_doh_get_inner(&state, &headers, None, &query.dns).await
}

/// RFC 8484 `POST /dns-query/{profile_id}` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on unknown profile, unsupported media type, or malformed DNS packet.
pub async fn doh_post_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    handle_doh_post_inner(&state, &headers, Some(&profile_id), &body).await
}

/// RFC 8484 `GET /dns-query/{profile_id}?dns=<base64url>` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on unknown profile, invalid base64url, or malformed DNS packet.
pub async fn doh_get_profile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    Query(query): Query<DohGetQuery>,
) -> Result<Response, ApiError> {
    handle_doh_get_inner(&state, &headers, Some(&profile_id), &query.dns).await
}

async fn handle_doh_post_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    profile_id: Option<&str>,
    body: &[u8],
) -> Result<Response, ApiError> {
    if let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        let mime = ct.split(';').next().unwrap_or("").trim();
        if !mime.eq_ignore_ascii_case(DOH_CONTENT_TYPE) {
            return Ok((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                format!("expected Content-Type: {DOH_CONTENT_TYPE}"),
            )
                .into_response());
        }
    }
    execute_doh_query(state, headers, profile_id, body).await
}

async fn handle_doh_get_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    profile_id: Option<&str>,
    dns_b64: &str,
) -> Result<Response, ApiError> {
    let trimmed = dns_b64.trim().trim_end_matches('=');
    let wire_query = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| ApiError::BadRequest(format!("invalid base64url 'dns' query param: {e}")))?;
    execute_doh_query(state, headers, profile_id, &wire_query).await
}

async fn execute_doh_query(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    profile_id: Option<&str>,
    wire_query: &[u8],
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix_ts();
    let outcome = state
        .gateway
        .handle_query(profile_id, wire_query, now)
        .await
        .map_err(map_gateway_error)?;

    // Reported once per profile, off the data path.
    if let Some(gap) = outcome.category_gap
        && state
            .gateway
            .claim_gap_report(profile_id.unwrap_or_default())
    {
        tokio::spawn(report_category_gap(
            Arc::clone(state),
            profile_id.unwrap_or_default().to_owned(),
            outcome.matched_device_id.clone(),
            gap,
            now,
        ));
    }

    // Record GatewayWitness timestamp if profile is bound to a device or X-Vigil-Device-Id is sent.
    let witness_device_id = outcome.matched_device_id.as_deref().or_else(|| {
        headers
            .get("x-vigil-device-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    if let Some(dev_id) = witness_device_id {
        let _ = state.db.record_gateway_dns_query(dev_id, now);
    }

    let mut resp = (StatusCode::OK, outcome.response_packet).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(DOH_CONTENT_TYPE),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    Ok(resp)
}

/// Record that a gateway profile cannot check its denied categories, and alert the moderators of the
/// device it is bound to. If the record cannot be stored, a later query tries again.
async fn report_category_gap(
    state: Arc<AppState>,
    profile_id: String,
    device_id: Option<String>,
    gap: CategoryGap,
    now: u64,
) {
    tracing::error!(
        profile_id,
        reason = gap.as_str(),
        "DNS gateway cannot check the categories that a profile denies"
    );
    if let Err(err) = record_category_gap(&state, &profile_id, device_id.as_deref(), gap, now).await
    {
        tracing::error!(profile_id, error = %err, "failed to record a DNS gateway category gap");
        state.gateway.release_gap_report(&profile_id);
    }
}

async fn record_category_gap(
    state: &AppState,
    profile_id: &str,
    device_id: Option<&str>,
    gap: CategoryGap,
    now: u64,
) -> Result<(), DbError> {
    let metadata = serde_json::json!({
        "reason": gap.as_str(),
        "source": "dns_gateway",
        "profile_id": profile_id,
    });
    let device = match device_id {
        Some(id) => state.db.get_device(id)?,
        None => None,
    };
    let (kind, severity) = gap.tamper_signal();
    if let Some(ref device) = device {
        state.db.insert_tamper_event(&TamperEventRecord {
            id: format!("evt_{}", Uuid::new_v4().simple()),
            device_id: device.id.clone(),
            seq: device.last_heartbeat_seq,
            event_ts: now,
            received_at: now,
            severity: severity.as_str().to_owned(),
            kind: kind.as_str().to_owned(),
            metadata_json: serde_json::to_string(&metadata)?,
        })?;
    }
    state.db.append_audit_log(
        "system",
        "dns-gateway",
        "CATEGORY_RULES_NOT_ENFORCED",
        device_id,
        &metadata,
        now,
    )?;
    if let Some(device) = device {
        let alert = AlertMessage::new(
            severity,
            kind,
            device.id,
            device.user_id.clone(),
            now,
            &AlertDetails::None,
        );
        let _ = state
            .dispatcher
            .dispatch_for_user(&state.db, &device.user_id, &alert)
            .await;
    }
    Ok(())
}

fn map_gateway_error(err: DnsGatewayError) -> ApiError {
    match err {
        DnsGatewayError::UnknownProfile(id) => {
            ApiError::NotFound(format!("unknown profile '{id}'"))
        }
        DnsGatewayError::Wire(e) => ApiError::BadRequest(format!("malformed DNS query: {e}")),
        other => ApiError::Internal(other.to_string()),
    }
}

/// Handle an RFC 7858 DNS-over-TLS (`DoT`) 2-byte big-endian length-prefixed stream
/// over any `AsyncRead + AsyncWrite` transport (e.g., `tokio_rustls::TlsStream` or
/// `tokio::io::DuplexStream` in tests).
///
/// Processes sequential or pipelined DNS messages until the client closes the stream cleanly,
/// returning the number of handled queries.
///
/// # Errors
///
/// Returns [`DnsGatewayError`] on truncated/zero-length frames, malformed DNS queries,
/// upstream errors, or I/O failures.
pub async fn handle_dot_stream<S>(
    mut stream: S,
    gateway: &DnsGateway,
    profile_id: Option<&str>,
    now_ts: u64,
) -> Result<usize, DnsGatewayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut handled = 0usize;
    let mut len_buf = [0u8; 2];
    let mut gap_logged = false;

    loop {
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(DnsGatewayError::Io(err)),
        }

        let query_len = usize::from(u16::from_be_bytes(len_buf));
        if query_len == 0 {
            return Err(DnsGatewayError::InvalidFraming(
                "zero-length DNS message frame".to_owned(),
            ));
        }

        let mut query = vec![0u8; query_len];
        stream.read_exact(&mut query).await?;

        let outcome = gateway.handle_query(profile_id, &query, now_ts).await?;
        if let Some(gap) = outcome.category_gap
            && !gap_logged
        {
            // This handler has no store to record it in.
            tracing::error!(
                reason = gap.as_str(),
                "DNS gateway cannot check the categories that a profile denies"
            );
            gap_logged = true;
        }
        let resp_len = u16::try_from(outcome.response_packet.len()).map_err(|_| {
            DnsGatewayError::InvalidFraming(
                "DNS response exceeds 65535-byte TCP/DoT limit".to_owned(),
            )
        })?;

        stream.write_all(&resp_len.to_be_bytes()).await?;
        stream.write_all(&outcome.response_packet).await?;
        stream.flush().await?;
        handled += 1;
    }

    Ok(handled)
}

/// Parameters for generating a declarative split-tunnel DNS-only `WireGuard` client config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardDnsConfig {
    /// Base64 `WireGuard` client private key (or placeholder `<CLIENT_PRIVATE_KEY>`).
    pub client_private_key: String,
    /// Tunnel IPv4/IPv6 CIDR assigned to this device (e.g., `10.77.0.2/32`).
    pub client_address_cidr: String,
    /// Self-hosted Vigil DNS gateway tunnel IP (e.g., `10.77.0.1`).
    pub gateway_dns_ip: String,
    /// Base64 `WireGuard` server public key.
    pub server_public_key: String,
    /// Optional Base64 `WireGuard` pre-shared key for post-quantum defense-in-depth.
    pub preshared_key: Option<String>,
    /// Public host:port of the Vigil `WireGuard` gateway (e.g., `dns.vigil.example:51820`).
    pub server_endpoint: String,
    /// NAT traversal keepalive interval in seconds (recommended: `25`).
    pub persistent_keepalive_sec: u16,
    /// Optional interface MTU override (e.g., `1280` for mobile networks).
    pub mtu: Option<u16>,
}

/// Render a declarative `WireGuard` DNS-only split-tunnel client configuration (`wg-quick` /
/// iOS / Android / macOS / Windows `WireGuard` app compatible).
///
/// Only `gateway_dns_ip` (`/32` for IPv4 or `/128` for IPv6) is routed into `AllowedIPs`
/// so normal browsing latency is unaffected while every DNS lookup traverses the encrypted
/// Vigil DNS gateway.
#[must_use]
pub fn render_wireguard_dns_config(cfg: &WireGuardDnsConfig) -> String {
    let host_prefix = match cfg.gateway_dns_ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => 128,
        _ => 32,
    };
    let mut out = String::with_capacity(512);
    out.push_str("# Vigil Defense-in-Depth WireGuard DNS-Only Split-Tunnel Profile\n");
    out.push_str("[Interface]\n");
    out.push_str("PrivateKey = ");
    out.push_str(cfg.client_private_key.trim());
    out.push('\n');
    out.push_str("Address = ");
    out.push_str(cfg.client_address_cidr.trim());
    out.push('\n');
    out.push_str("DNS = ");
    out.push_str(cfg.gateway_dns_ip.trim());
    out.push('\n');
    if let Some(mtu) = cfg.mtu {
        use std::fmt::Write as _;
        let _ = writeln!(out, "MTU = {mtu}");
    }
    out.push('\n');
    out.push_str("[Peer]\n");
    out.push_str("PublicKey = ");
    out.push_str(cfg.server_public_key.trim());
    out.push('\n');
    if let Some(ref psk) = cfg.preshared_key
        && !psk.trim().is_empty()
    {
        out.push_str("PresharedKey = ");
        out.push_str(psk.trim());
        out.push('\n');
    }
    out.push_str("Endpoint = ");
    out.push_str(cfg.server_endpoint.trim());
    out.push('\n');
    {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "AllowedIPs = {}/{host_prefix}",
            cfg.gateway_dns_ip.trim()
        );
        if cfg.persistent_keepalive_sec > 0 {
            let _ = writeln!(
                out,
                "PersistentKeepalive = {}",
                cfg.persistent_keepalive_sec
            );
        }
    }
    out
}

/// Finding emitted by [`GatewayWitness::sweep`] when a home-enrolled device continues
/// heartbeating while silent on the self-hosted DNS gateway beyond its configured grace window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayWitnessFinding {
    /// Device ID that stopped querying the DNS gateway while actively heartbeating.
    pub device_id: String,
    /// Owning protected user ID.
    pub user_id: String,
    /// Latest verified heartbeat timestamp.
    pub last_heartbeat_at: u64,
    /// Most recent recorded gateway DNS query timestamp (or `None` if never observed).
    pub last_dns_query_at: Option<u64>,
    /// Seconds elapsed since last gateway DNS query (or device enrollment).
    pub silent_secs: u64,
    /// Configured DNS gateway witness grace window in seconds.
    pub grace_sec: u64,
}

/// Independent network-layer witness cross-checking per-device DNS gateway query timestamps
/// against active device heartbeats stored in `SQLite` (Design 0001 Section 2.4).
pub struct GatewayWitness;

impl GatewayWitness {
    /// Enroll a home-network device for DNS gateway witness checks with `grace_sec`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on persistence failure.
    pub fn enroll_home_device(
        db: &Database,
        device_id: &str,
        grace_sec: u64,
        initial_query_at: Option<u64>,
    ) -> Result<GatewayWitnessRecord, DbError> {
        db.upsert_gateway_witness(device_id, true, grace_sec, initial_query_at)
    }

    /// Record a live DNS gateway query timestamp for `device_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] on persistence failure.
    pub fn record_query(db: &Database, device_id: &str, query_ts: u64) -> Result<(), DbError> {
        db.record_gateway_dns_query(device_id, query_ts)
    }

    /// Cross-check all home-enrolled devices against their active heartbeats in `SQLite`.
    ///
    /// When a home-enrolled device is actively heartbeating (within its heartbeat grace window,
    /// not `unenrolled`/`missing`/`travel`) while silent on the DNS gateway for more than
    /// `grace_sec`, persists a `GATEWAY_WITNESS_MISSING` (`HIGH_TAMPER`) telemetry event +
    /// audit log entry and fans out Moderator alerts to all assigned moderators.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if `SQLite` queries or writes fail.
    pub async fn sweep(state: &AppState) -> Result<Vec<GatewayWitnessFinding>, DbError> {
        let now = state.clock.now_unix_ts();
        let witnesses = state.db.list_home_gateway_witnesses()?;
        let mut findings = Vec::new();

        for w in witnesses {
            if w.last_alerted_at.is_some() {
                continue;
            }
            let Some(device) = state.db.get_device(&w.device_id)? else {
                continue;
            };
            if matches!(
                device.deadman_state.as_str(),
                "unenrolled" | "missing" | "travel"
            ) {
                continue;
            }
            let Some(last_hb) = device.last_heartbeat_at else {
                continue;
            };
            // Only flag if the device is actively heartbeating (not offline/asleep).
            if now.saturating_sub(last_hb) > device.heartbeat_grace_sec {
                continue;
            }

            let reference_dns_ts = w.last_dns_query_at.unwrap_or(device.enrolled_at);
            let silent_secs = now.saturating_sub(reference_dns_ts);
            if silent_secs <= w.grace_sec || last_hb <= reference_dns_ts {
                continue;
            }

            state.db.mark_gateway_witness_alerted(&device.id, now)?;

            let metadata = serde_json::json!({
                "last_heartbeat_at": last_hb,
                "last_dns_query_at": w.last_dns_query_at,
                "silent_secs": silent_secs,
                "gateway_grace_sec": w.grace_sec,
            });
            let metadata_json = serde_json::to_string(&metadata)?;

            state.db.insert_tamper_event(&TamperEventRecord {
                id: format!("evt_{}", Uuid::new_v4().simple()),
                device_id: device.id.clone(),
                seq: device.last_heartbeat_seq,
                event_ts: now,
                received_at: now,
                severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
                kind: TamperEventKind::GatewayWitnessMissing.as_str().to_owned(),
                metadata_json,
            })?;

            state.db.append_audit_log(
                "system",
                "gateway-witness",
                "GATEWAY_WITNESS_MISSING",
                Some(&device.id),
                &metadata,
                now,
            )?;

            let alert = AlertMessage::new(
                TelemetrySeverity::HighTamper,
                TamperEventKind::GatewayWitnessMissing,
                device.id.clone(),
                device.user_id.clone(),
                now,
                &AlertDetails::GatewaySilent {
                    last_heartbeat_at: last_hb,
                    last_dns_query_at: w.last_dns_query_at,
                    silent_secs,
                    gateway_grace_sec: w.grace_sec,
                },
            );
            let _ = state
                .dispatcher
                .dispatch_for_user(&state.db, &device.user_id, &alert)
                .await;

            findings.push(GatewayWitnessFinding {
                device_id: device.id,
                user_id: device.user_id,
                last_heartbeat_at: last_hb,
                last_dns_query_at: w.last_dns_query_at,
                silent_secs,
                grace_sec: w.grace_sec,
            });
        }

        Ok(findings)
    }
}
