//! Optional Self-Hosted DNS Gateway (`DoH` RFC 8484, `DoT` RFC 7858, `WireGuard` DNS-only
//! config generator, and `GatewayWitness` cross-check against device heartbeats).
//!
//! Backed directly by `vigil-core` (`PolicyEvaluator`, `SafeSearchMap`, CNAME cloaking,
//! `HTTPS`/`SVCB` ECH stripping, Layer 4 anti-bypass, and optional compiled `lists.blk`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use uuid::Uuid;
use vigil_core::{
    AntiBypassConfig, AntiBypassDetector, AppsConfig, BlocklistError, CategoriesConfig,
    ClientQuery, ClockHealth, Decision, DnsMessage, DomainsConfig, EnforcementConfig,
    KeywordsConfig, LocalAiConfig, PolicyBundle, PolicyEvaluator, SafeSearchConfig, SafeSearchMap,
    TamperEventKind, TelemetrySeverity, build_nxdomain_response, build_safesearch_cname_response,
    extract_alias_targets, is_reply_packet, normalize_domain, read_client_query,
    strip_ech_from_response,
};

use crate::AppState;
use crate::api::ApiError;
use crate::closed_setups::note_contact;
use crate::db::{Database, DbError, GatewayWitnessRecord, TamperEventRecord, sha256_hex};
use crate::deadman::allowed_silence_secs;
use crate::notify::{AlertDetails, AlertMessage, NoticeKind};
use crate::rate_limit::{RateLimit, SharedCounters};
use crate::refusals::Refusal;

/// RFC 8484 MIME media type for binary DNS wire messages.
pub const DOH_CONTENT_TYPE: &str = "application/dns-message";

/// Queries answered per minute for one source address, unless the operator chooses another number. A
/// busy household behind one address stays well below it.
pub const DEFAULT_QUERIES_PER_MINUTE: u32 = 3_000;

/// The connection a query came from. Missing only if the router is served without client addresses.
pub(crate) type Client = Option<Extension<ConnectInfo<SocketAddr>>>;

/// Counters that allow each source address `per_minute` queries a minute.
#[must_use]
pub fn query_limiter(per_minute: u32) -> SharedCounters {
    SharedCounters::new(RateLimit {
        max_requests: per_minute,
        window_secs: 60,
    })
}

/// The address that queries are counted for. One IPv6 customer usually has a whole /64, so the rest of
/// the address is ignored.
pub(crate) fn query_source(client: &Client) -> Option<IpAddr> {
    let Extension(ConnectInfo(address)) = client.as_ref()?;
    Some(match address.ip().to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
        v4 @ IpAddr::V4(_) => v4,
    })
}

/// What every secret profile ID starts with.
pub const SECRET_PROFILE_PREFIX: &str = "dgw_";

/// Random bytes in a secret profile ID: 256 bits, so that nobody can guess one.
const SECRET_PROFILE_BYTES: usize = 32;

/// Fewest different characters in the random part of a secret profile ID. 43 random characters have about 31, and
/// fewer than 12 turn up by chance about once in 10^21 IDs, so an ID with fewer was not drawn at random.
const MIN_DISTINCT_CHARS: usize = 12;

/// A new secret profile ID: [`SECRET_PROFILE_PREFIX`] and 256 random bits from the operating system, in unpadded
/// base64url. Nothing about the device goes into it.
#[must_use]
pub fn new_secret_profile_id() -> String {
    let mut bytes = [0u8; SECRET_PROFILE_BYTES];
    OsRng.fill_bytes(&mut bytes);
    format!("{SECRET_PROFILE_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Whether `profile_id` has the form of an ID from [`new_secret_profile_id`]: the prefix, then exactly 256 bits in
/// unpadded base64url that do not look like a pattern. Only such an ID may stand for a device, because anyone who
/// knows it can make the device look active on the gateway.
#[must_use]
pub fn is_secret_profile_id(profile_id: &str) -> bool {
    let Some(random) = profile_id.strip_prefix(SECRET_PROFILE_PREFIX) else {
        return false;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(random) else {
        return false;
    };
    if bytes.len() != SECRET_PROFILE_BYTES || URL_SAFE_NO_PAD.encode(&bytes) != random {
        return false;
    }
    let mut seen = [false; 128];
    for byte in random.bytes() {
        seen[usize::from(byte & 0x7f)] = true;
    }
    seen.iter().filter(|&&s| s).count() >= MIN_DISTINCT_CHARS
}

/// What the server stores of a secret profile ID: its SHA-256 in lowercase hex. `None` if it is not one.
#[must_use]
pub fn secret_profile_hash(profile_id: &str) -> Option<String> {
    is_secret_profile_id(profile_id).then(|| sha256_hex(profile_id.as_bytes()))
}

/// Errors produced by the self-hosted DNS gateway (`DoH` / `DoT`).
#[derive(Debug, thiserror::Error)]
pub enum DnsGatewayError {
    /// Failed to parse or construct DNS wire-format packet.
    #[error("DNS wire error: {0}")]
    Wire(#[from] vigil_core::DnsError),

    /// Compiled `lists.blk` validation failed.
    #[error("blocklist error: {0}")]
    Blocklist(#[from] BlocklistError),

    /// Referenced profile ID is not registered on this gateway. It is not repeated, because it may be a secret.
    #[error("unknown DNS gateway profile")]
    UnknownProfile,

    /// A profile bound to a device has an ID that is not from [`new_secret_profile_id`].
    #[error("a profile bound to a device needs a secret profile ID")]
    WeakProfileId,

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
        let received = tokio::time::timeout(self.timeout, async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if is_reply_packet(query, &buf[..n]) {
                    return Ok::<_, std::io::Error>(n);
                }
            }
        });
        let n = received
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
    /// Queries carry no other proof of the device, so the profile ID has to be a secret of that device.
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
    ///
    /// Register it under a random profile ID that only this device knows. Anyone who knows the ID can
    /// make the device look active on the gateway.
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
    /// Queried domain name. Empty if the query was refused because it is not a plain one.
    pub domain: String,
    /// Enrolled device ID bound to the matched profile, if any.
    pub matched_device_id: Option<String>,
    /// `true` if refused, or blocked by policy, `lists.blk`, CNAME cloaking, or Layer 4 anti-bypass.
    pub blocked: bool,
    /// `true` if rewritten to a `SafeSearch` / Restricted Mode CNAME.
    pub safesearch_rewritten: bool,
    /// `true` if RFC 9460 ECH parameters were stripped from `HTTPS`/`SVCB` records.
    pub ech_stripped: bool,
}

/// Self-hosted enforcing DNS gateway (`DoH` RFC 8484 + `DoT` RFC 7858).
pub struct DnsGateway {
    default_profile: RwLock<GatewayProfile>,
    profiles: RwLock<HashMap<String, GatewayProfile>>,
    /// Profiles of devices, by [`secret_profile_hash`] of their ID. The server keeps no ID itself.
    device_profiles: RwLock<HashMap<String, GatewayProfile>>,
    safesearch_map: SafeSearchMap,
    upstream: RwLock<Arc<dyn GatewayUpstreamResolver>>,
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
            device_profiles: RwLock::new(HashMap::new()),
            safesearch_map: SafeSearchMap::bundled(),
            upstream: RwLock::new(upstream),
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
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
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
    }

    /// The policy of the default profile, which a device without a policy of its own gets too.
    #[allow(clippy::missing_panics_doc)]
    pub fn default_policy(&self) -> PolicyBundle {
        self.default_profile
            .read()
            .expect("gateway default lock")
            .policy
            .clone()
    }

    /// Register or update a named [`GatewayProfile`] served on `/dns-query/{profile_id}`.
    ///
    /// # Errors
    ///
    /// Returns [`DnsGatewayError::WeakProfileId`] for a profile bound to a device whose ID is not
    /// [secret](is_secret_profile_id). Nothing is registered then.
    #[allow(clippy::missing_panics_doc)]
    pub fn register_profile(
        &self,
        profile_id: impl Into<String>,
        profile: GatewayProfile,
    ) -> Result<(), DnsGatewayError> {
        let profile_id = profile_id.into();
        if profile.device_id.is_some() {
            let hash = secret_profile_hash(&profile_id).ok_or(DnsGatewayError::WeakProfileId)?;
            self.register_device_profile(hash, profile);
            return Ok(());
        }
        self.profiles
            .write()
            .expect("gateway profiles lock")
            .insert(profile_id, profile);
        Ok(())
    }

    /// Serve `profile` for the secret profile ID whose [`secret_profile_hash`] is `secret_hash`, in place of any
    /// other profile of the same device.
    #[allow(clippy::missing_panics_doc)]
    pub fn register_device_profile(&self, secret_hash: impl Into<String>, profile: GatewayProfile) {
        let mut profiles = self.device_profiles.write().expect("gateway profiles lock");
        if let Some(device_id) = &profile.device_id {
            profiles.retain(|_, p| p.device_id.as_ref() != Some(device_id));
        }
        profiles.insert(secret_hash.into(), profile);
    }

    /// Stop serving every profile of `device_id`.
    #[allow(clippy::missing_panics_doc)]
    pub fn remove_device_profiles(&self, device_id: &str) {
        self.device_profiles
            .write()
            .expect("gateway profiles lock")
            .retain(|_, p| p.device_id.as_deref() != Some(device_id));
    }

    /// The devices whose profiles are served.
    #[allow(clippy::missing_panics_doc)]
    pub fn devices_with_profiles(&self) -> Vec<String> {
        let profiles = self.device_profiles.read().expect("gateway profiles lock");
        profiles
            .values()
            .filter_map(|p| p.device_id.clone())
            .collect()
    }

    /// The device that a profile ID stands for, if it is served and bound to one.
    #[allow(clippy::missing_panics_doc)]
    pub fn device_of_profile(&self, profile_id: &str) -> Option<String> {
        self.resolve_profile(Some(profile_id)).ok()?.device_id
    }

    /// Evaluate and resolve a raw DNS wire query under `profile_id` (or the default profile).
    ///
    /// Only a plain query is evaluated. Anything else gets a refusal as [`read_client_query`] builds it.
    ///
    /// Enforces:
    /// 1. Layer 4 anti-bypass (public `DoH` domains, iCloud Private Relay canaries & VPN domains of browsers
    ///    -> `NXDOMAIN`)
    /// 2. `PolicyEvaluator` explicit deny/allow + category + optional compiled `lists.blk` (`BlocklistRef`)
    /// 3. `SafeSearchMap` CNAME rewriting
    /// 4. Upstream resolution + CNAME cloaking inspection across every hop
    /// 5. RFC 9460 `HTTPS`/`SVCB` ECH parameter stripping
    ///
    /// # Errors
    ///
    /// Returns [`DnsGatewayError`] if the query packet is malformed, the profile ID is unknown,
    /// `lists.blk` fails checksum/digest validation, or upstream forwarding fails. Places to get help
    /// still resolve without a valid `lists.blk`.
    #[allow(clippy::missing_panics_doc, clippy::too_many_lines)]
    pub async fn handle_query(
        &self,
        profile_id: Option<&str>,
        query_packet: &[u8],
        now_ts: u64,
    ) -> Result<DnsGatewayOutcome, DnsGatewayError> {
        let query = read_client_query(query_packet)?;
        let profile = self.resolve_profile(profile_id)?;
        let question = match query {
            ClientQuery::Plain(question) => question,
            ClientQuery::Refused(refusal) => {
                return Ok(DnsGatewayOutcome {
                    response_packet: refusal,
                    domain: String::new(),
                    matched_device_id: profile.device_id,
                    blocked: true,
                    safesearch_rewritten: false,
                    ech_stripped: false,
                });
            }
        };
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
            });
        }

        // 2. Policy + optional compiled `lists.blk` evaluation.
        let cats_owned = profile
            .domain_categories
            .get(&normalize_domain(&question.name))
            .cloned()
            .unwrap_or_default();
        let cat_refs: Vec<&str> = cats_owned.iter().map(String::as_str).collect();
        let decision = evaluator.evaluate_domain_with_blocklist_bytes(
            &question.name,
            &question.name,
            &cat_refs,
            profile.blocklist_bytes.as_deref(),
            clock,
        )?;
        if matches!(decision, Decision::Deny(_)) {
            return Ok(DnsGatewayOutcome {
                response_packet: build_nxdomain_response(query_packet)?,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: true,
                safesearch_rewritten: false,
                ech_stripped: false,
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
            });
        }

        // 4. Forward allowed query to upstream DNS resolver.
        let upstream_resp = upstream.forward(query_packet).await?;

        // 5. Fail closed on a response that is malformed or not the answer to the query, and inspect
        //    every name it leads to against anti-bypass rules, policy, and lists.blk.
        let parsed_resp = DnsMessage::parse(&upstream_resp)?;
        if !parsed_resp.is_response_to(&DnsMessage::parse(query_packet)?) {
            return Err(DnsGatewayError::Upstream(
                "this is not the answer to the query".to_owned(),
            ));
        }
        for target in &extract_alias_targets(&parsed_resp)? {
            if antibypass.check_domain(target).is_some() {
                return Ok(DnsGatewayOutcome {
                    response_packet: build_nxdomain_response(query_packet)?,
                    domain: question.name,
                    matched_device_id: profile.device_id,
                    blocked: true,
                    safesearch_rewritten: false,
                    ech_stripped: false,
                });
            }
            let target_cats = profile
                .domain_categories
                .get(&normalize_domain(target))
                .cloned()
                .unwrap_or_default();
            let target_cat_refs: Vec<&str> = target_cats.iter().map(String::as_str).collect();
            let cname_dec = evaluator.evaluate_domain_with_blocklist_bytes(
                &question.name,
                target,
                &target_cat_refs,
                profile.blocklist_bytes.as_deref(),
                clock,
            )?;
            if cname_dec.is_denied() {
                return Ok(DnsGatewayOutcome {
                    response_packet: build_nxdomain_response(query_packet)?,
                    domain: question.name,
                    matched_device_id: profile.device_id,
                    blocked: true,
                    safesearch_rewritten: false,
                    ech_stripped: false,
                });
            }
        }

        // 6. Strip RFC 9460 ECH parameters from HTTPS/SVCB answers when configured, failing
        //    closed on malformed SVCB/HTTPS records.
        if profile.policy.enforcement.strip_ech_records {
            let (rewritten, stripped) = strip_ech_from_response(&upstream_resp)?;
            return Ok(DnsGatewayOutcome {
                response_packet: rewritten,
                domain: question.name,
                matched_device_id: profile.device_id,
                blocked: false,
                safesearch_rewritten: false,
                ech_stripped: stripped,
            });
        }

        Ok(DnsGatewayOutcome {
            response_packet: upstream_resp,
            domain: question.name,
            matched_device_id: profile.device_id,
            blocked: false,
            safesearch_rewritten: false,
            ech_stripped: false,
        })
    }

    fn resolve_profile(&self, profile_id: Option<&str>) -> Result<GatewayProfile, DnsGatewayError> {
        if let Some(id) = profile_id {
            if let Some(hash) = secret_profile_hash(id) {
                let profiles = self.device_profiles.read().expect("gateway profiles lock");
                if let Some(profile) = profiles.get(&hash) {
                    return Ok(profile.clone());
                }
            }
            let profiles = self.profiles.read().expect("gateway profiles lock");
            profiles
                .get(id)
                .filter(|p| p.device_id.is_none())
                .cloned()
                .ok_or(DnsGatewayError::UnknownProfile)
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
    client: Client,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    handle_doh_post_inner(&state, &client, &headers, None, &body).await
}

/// RFC 8484 `GET /dns-query?dns=<base64url>` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on invalid base64url, malformed DNS packet, or upstream error.
pub async fn doh_get(
    State(state): State<Arc<AppState>>,
    client: Client,
    Query(query): Query<DohGetQuery>,
) -> Result<Response, ApiError> {
    handle_doh_get_inner(&state, &client, None, &query.dns).await
}

/// RFC 8484 `POST /dns-query/{profile_id}` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on unknown profile, unsupported media type, or malformed DNS packet.
pub async fn doh_post_profile(
    State(state): State<Arc<AppState>>,
    client: Client,
    headers: HeaderMap,
    Path(profile_id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    handle_doh_post_inner(&state, &client, &headers, Some(&profile_id), &body).await
}

/// RFC 8484 `GET /dns-query/{profile_id}?dns=<base64url>` handler.
///
/// # Errors
///
/// Returns [`ApiError`] on unknown profile, invalid base64url, or malformed DNS packet.
pub async fn doh_get_profile(
    State(state): State<Arc<AppState>>,
    client: Client,
    Path(profile_id): Path<String>,
    Query(query): Query<DohGetQuery>,
) -> Result<Response, ApiError> {
    handle_doh_get_inner(&state, &client, Some(&profile_id), &query.dns).await
}

async fn handle_doh_post_inner(
    state: &AppState,
    client: &Client,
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
    execute_doh_query(state, client, profile_id, body).await
}

async fn handle_doh_get_inner(
    state: &AppState,
    client: &Client,
    profile_id: Option<&str>,
    dns_b64: &str,
) -> Result<Response, ApiError> {
    let trimmed = dns_b64.trim().trim_end_matches('=');
    let wire_query = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|e| ApiError::BadRequest(format!("invalid base64url 'dns' query param: {e}")))?;
    execute_doh_query(state, client, profile_id, &wire_query).await
}

async fn execute_doh_query(
    state: &AppState,
    client: &Client,
    profile_id: Option<&str>,
    wire_query: &[u8],
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix_ts();
    if !state.dns_limiter.allow(query_source(client), now) {
        state.metrics.record_dns_rate_limited();
        state
            .refusals
            .record(&state.db, &Refusal::DnsQueryLimit, now)?;
        return Err(ApiError::TooManyRequests(
            "too many DNS queries from this address; try again in a minute".to_owned(),
        ));
    }
    // A profile of a device that was released is not served, also before the next sync notices.
    if let Some(device_id) = profile_id.and_then(|id| state.gateway.device_of_profile(id)) {
        let device = state.db.get_device(&device_id)?;
        if device.is_none_or(|d| d.unenrolled_at.is_some() || d.deadman_state == "unenrolled") {
            state.gateway.remove_device_profiles(&device_id);
            return Err(map_gateway_error(DnsGatewayError::UnknownProfile));
        }
    }
    let outcome = state
        .gateway
        .handle_query(profile_id, wire_query, now)
        .await
        .map_err(map_gateway_error)?;

    // Only the profile says which device is asking. A request header would prove nothing.
    if let Some(dev_id) = outcome.matched_device_id.as_deref() {
        if let Err(err) = state.db.record_gateway_dns_query(dev_id, now) {
            tracing::error!(error = %err, "could not record a query of a device at the gateway");
        }
        if let Err(err) = note_contact(state, dev_id, now) {
            tracing::error!(error = %err, "could not record that a device was heard from");
        }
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

fn map_gateway_error(err: DnsGatewayError) -> ApiError {
    match err {
        DnsGatewayError::UnknownProfile => ApiError::NotFound("unknown profile".to_owned()),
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
    /// not `unenrolled`/`missing`/`travel`, and with no active travel window) while silent on the
    /// DNS gateway for more than `grace_sec`, persists a `GATEWAY_WITNESS_MISSING` (`HIGH_TAMPER`)
    /// telemetry event + audit log entry and fans out Moderator alerts to all assigned moderators.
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
            ) || state.db.has_active_travel_window(&device.id, now)?
            {
                continue;
            }
            let Some(last_hb) = device.last_heartbeat_at else {
                continue;
            };
            // Only flag if the device is actively heartbeating (not offline/asleep).
            if now.saturating_sub(last_hb) > device.heartbeat_grace_sec {
                continue;
            }

            // A profile made later gets its grace from when it was made, also if an older profile was used.
            let profile_since = state
                .db
                .gateway_profile_in_use(&device.id)?
                .map_or(0, |p| p.created_at);
            let reference_dns_ts = w
                .last_dns_query_at
                .unwrap_or(device.enrolled_at)
                .max(profile_since);
            let silent_secs = now.saturating_sub(reference_dns_ts);
            if silent_secs <= w.grace_sec || last_hb <= reference_dns_ts {
                continue;
            }

            let metadata = serde_json::json!({
                "last_heartbeat_at": last_hb,
                "last_dns_query_at": w.last_dns_query_at,
                "silent_secs": silent_secs,
                "gateway_grace_sec": w.grace_sec,
            });
            let metadata_json = serde_json::to_string(&metadata)?;

            // A device that is marked is not looked at again, so the mark must not be stored without the
            // event.
            state.db.in_transaction(|tx| {
                tx.mark_gateway_witness_alerted(&device.id, now)?;
                tx.insert_tamper_event(&TamperEventRecord {
                    id: format!("evt_{}", Uuid::new_v4().simple()),
                    device_id: device.id.clone(),
                    seq: device.last_heartbeat_seq,
                    event_ts: now,
                    received_at: now,
                    severity: TelemetrySeverity::HighTamper.as_str().to_owned(),
                    kind: TamperEventKind::GatewayWitnessMissing.as_str().to_owned(),
                    metadata_json,
                })?;
                tx.append_audit_log(
                    "system",
                    "gateway-witness",
                    "GATEWAY_WITNESS_MISSING",
                    Some(&device.id),
                    &metadata,
                    now,
                )
            })?;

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

    /// Alert when the secret profile of a device answered a query after a heartbeat of the device was overdue. The
    /// device is then on and in use while Vigil on it does not report, which a dead battery cannot explain.
    ///
    /// The silence is measured as the dead-man's switch measures it, with the same travel window. Each silence is
    /// reported once: the audit entry `GATEWAY_USED_WHILE_SILENT` is stored in the same transaction as the check that
    /// none was stored since the last heartbeat, and the alert is of a kind that is sent again until a channel has it.
    /// Returns the devices that were reported.
    ///
    /// # Errors
    ///
    /// Returns [`DbError`] if a query or write fails.
    pub async fn sweep_used_while_silent(state: &AppState) -> Result<Vec<String>, DbError> {
        let now = state.clock.now_unix_ts();
        let mut reported = Vec::new();
        for w in state.db.gateway_witnesses_heard()? {
            let Some(last_query) = w.last_dns_query_at else {
                continue;
            };
            let Some(device) = state.db.get_device(&w.device_id)? else {
                continue;
            };
            if device.unenrolled_at.is_some()
                || device.deadman_state == "unenrolled"
                || device.is_setup_closed()
            {
                continue;
            }
            let heard_at = device.last_heartbeat_at.unwrap_or(device.enrolled_at);
            let window_active = state.db.has_active_travel_window(&device.id, now)?;
            let allowed = allowed_silence_secs(device.heartbeat_grace_sec, window_active);
            let overdue_at = heard_at.saturating_add(allowed);
            if now <= overdue_at || last_query <= overdue_at {
                continue;
            }
            let metadata = serde_json::json!({
                "last_heartbeat_at": device.last_heartbeat_at,
                "last_dns_query_at": last_query,
                "heartbeat_grace_sec": allowed,
            });
            let is_new = state.db.in_transaction(|tx| {
                if !tx.is_still_silent(&device.id, device.last_heartbeat_seq)?
                    || tx.has_audit_entry_after(GATEWAY_USED_WHILE_SILENT, &device.id, heard_at)?
                {
                    return Ok::<_, DbError>(false);
                }
                tx.append_audit_log(
                    "system",
                    "gateway-witness",
                    GATEWAY_USED_WHILE_SILENT,
                    Some(&device.id),
                    &metadata,
                    now,
                )?;
                Ok(true)
            })?;
            if !is_new {
                continue;
            }
            let alert = AlertMessage::new(
                TelemetrySeverity::HighTamper,
                NoticeKind::GatewayUsedWhileSilent,
                device.id.clone(),
                device.user_id.clone(),
                now,
                &AlertDetails::GatewayUsedWhileSilent {
                    last_heartbeat_at: device.last_heartbeat_at,
                    last_dns_query_at: last_query,
                    heartbeat_grace_sec: allowed,
                },
            );
            let _ = state
                .dispatcher
                .dispatch_for_user(&state.db, &device.user_id, &alert)
                .await;
            reported.push(device.id);
        }
        Ok(reported)
    }
}

/// The audit action of [`GatewayWitness::sweep_used_while_silent`].
pub const GATEWAY_USED_WHILE_SILENT: &str = "GATEWAY_USED_WHILE_SILENT";
