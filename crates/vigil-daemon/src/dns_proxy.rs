//! Local UDP DNS resolver proxy enforcing `vigil-core` policies, `SafeSearch` CNAME rewriting,
//! CNAME-cloaking defense, `HTTPS`/`SVCB` ECH stripping, and Layer 4 anti-bypass telemetry.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{
    AntiBypassDetector, ClockHealth, Decision, DnsMessage, PolicyBundle, PolicyEvaluator,
    SafeSearchMap, TelemetryCounters, TelemetryEvent, UnlockGrant, build_nxdomain_response,
    build_safesearch_cname_response, extract_cname_targets, normalize_domain, parse_query,
    strip_ech_from_response,
};

/// Errors produced by [`DnsProxy`] or upstream DNS resolution.
#[derive(Debug, thiserror::Error)]
pub enum DnsProxyError {
    /// Failed to parse or construct DNS wire-format packet.
    #[error("DNS wire error: {0}")]
    Wire(#[from] vigil_core::DnsError),

    /// Network I/O or socket bind error.
    #[error("DNS socket I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Upstream DNS forwarder timed out or failed.
    #[error("upstream DNS error: {0}")]
    Upstream(String),
}

/// Async upstream DNS resolver abstraction (real UDP forwarder in production, mock in tests).
#[async_trait]
pub trait UpstreamResolver: Send + Sync {
    /// Forward a raw DNS query packet and return the raw DNS response packet.
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError>;
}

/// Real UDP upstream DNS forwarder with timeout protection.
#[derive(Debug, Clone)]
pub struct UdpUpstreamResolver {
    upstream: SocketAddr,
    timeout: Duration,
}

impl UdpUpstreamResolver {
    /// Create a UDP upstream resolver forwarding queries to `upstream`.
    #[must_use]
    pub const fn new(upstream: SocketAddr, timeout: Duration) -> Self {
        Self { upstream, timeout }
    }
}

#[async_trait]
impl UpstreamResolver for UdpUpstreamResolver {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let bind_addr: SocketAddr = if self.upstream.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid v4 bind")
        } else {
            "[::]:0".parse().expect("valid v6 bind")
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.upstream).await?;
        sock.send(query).await?;

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(self.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| DnsProxyError::Upstream("upstream DNS query timed out".to_owned()))??;
        buf.truncate(n);
        Ok(buf)
    }
}

struct EnforcementRuntime {
    evaluator: PolicyEvaluator,
    antibypass: AntiBypassDetector,
    clock_health: ClockHealth,
    domain_categories: HashMap<String, Vec<String>>,
}

struct ProxyMetrics {
    counters: TelemetryCounters,
    events: Vec<TelemetryEvent>,
    ech_stripped: u64,
}

/// Local enforcing DNS proxy backed by `vigil-core`.
pub struct DnsProxy {
    runtime: RwLock<EnforcementRuntime>,
    safesearch_map: SafeSearchMap,
    upstream: Arc<dyn UpstreamResolver>,
    metrics: Mutex<ProxyMetrics>,
    server_host: Option<String>,
}

impl DnsProxy {
    /// Create a new [`DnsProxy`] enforcing `policy` with bundled `SafeSearch` rules.
    #[must_use]
    pub fn new(
        policy: PolicyBundle,
        clock_health: ClockHealth,
        upstream: Arc<dyn UpstreamResolver>,
    ) -> Self {
        let antibypass = AntiBypassDetector::new(policy.anti_bypass.clone());
        let events = category_gap_event(&policy, clock_health)
            .into_iter()
            .collect();
        let evaluator = PolicyEvaluator::new(policy);
        Self {
            runtime: RwLock::new(EnforcementRuntime {
                evaluator,
                antibypass,
                clock_health,
                domain_categories: HashMap::new(),
            }),
            safesearch_map: SafeSearchMap::bundled(),
            upstream,
            metrics: Mutex::new(ProxyMetrics {
                counters: TelemetryCounters::default(),
                events,
                ech_stripped: 0,
            }),
            server_host: None,
        }
    }

    /// Name the `vigil-server` host, which a [`vigil_core::CategoryGap`] does not block.
    ///
    /// Without this, a policy whose blocklist is missing would also cut the daemon off from the
    /// server that it reports the problem to and gets a corrected policy from. An explicit deny
    /// still blocks the host.
    #[must_use]
    pub fn with_server_host(mut self, host: &str) -> Self {
        self.server_host = Some(normalize_domain(host));
        self
    }

    fn is_server_host(&self, domain: &str) -> bool {
        self.server_host
            .as_deref()
            .is_some_and(|host| domain.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    /// Atomically replace the active [`PolicyBundle`] while preserving active grants and clock state.
    ///
    /// Queues an event when the denied categories of a new policy cannot be checked.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_policy(&self, policy: PolicyBundle, grants: Vec<UnlockGrant>) {
        let gap_event = {
            let mut rt = self.runtime.write().expect("dns runtime write lock");
            let gap_event = if policy == *rt.evaluator.policy() {
                None
            } else {
                category_gap_event(&policy, rt.clock_health)
            };
            rt.antibypass = AntiBypassDetector::new(policy.anti_bypass.clone());
            rt.evaluator = PolicyEvaluator::new(policy).with_grants(grants);
            gap_event
        };
        if let Some(event) = gap_event {
            self.metrics
                .lock()
                .expect("dns metrics lock")
                .events
                .push(event);
        }
    }

    /// Replace the active [`UnlockGrant`] set on the current policy evaluator.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_grants(&self, grants: Vec<UnlockGrant>) {
        let mut rt = self.runtime.write().expect("dns runtime write lock");
        let policy = rt.evaluator.policy().clone();
        rt.evaluator = PolicyEvaluator::new(policy).with_grants(grants);
    }

    /// Update the monotonic-anchored [`ClockHealth`] evaluated on every DNS query.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_clock_health(&self, health: ClockHealth) {
        self.runtime
            .write()
            .expect("dns runtime write lock")
            .clock_health = health;
    }

    /// Register category tags for a domain (for category-based blocklist testing/enforcement).
    #[allow(clippy::missing_panics_doc)]
    pub fn set_domain_categories(&self, domain: &str, categories: Vec<String>) {
        self.runtime
            .write()
            .expect("dns runtime write lock")
            .domain_categories
            .insert(normalize_domain(domain), categories);
    }

    /// Drain accumulated telemetry counters and anti-bypass events for heartbeat upload.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn drain_telemetry(&self) -> (TelemetryCounters, Vec<TelemetryEvent>) {
        let mut guard = self.metrics.lock().expect("dns metrics lock");
        let counters = std::mem::take(&mut guard.counters);
        let events = std::mem::take(&mut guard.events);
        (counters, events)
    }

    /// Total number of DNS responses that had ECH parameters stripped.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn ech_stripped_count(&self) -> u64 {
        self.metrics.lock().expect("dns metrics lock").ech_stripped
    }

    /// Process a single raw DNS query packet and return the enforced raw DNS response packet.
    ///
    /// # Errors
    ///
    /// Returns [`DnsProxyError`] on malformed packets or upstream resolution failure.
    #[allow(clippy::missing_panics_doc)]
    pub async fn handle_query(
        &self,
        query_packet: &[u8],
        now_ts: u64,
    ) -> Result<Vec<u8>, DnsProxyError> {
        let question = parse_query(query_packet)?;
        {
            self.metrics
                .lock()
                .expect("dns metrics lock")
                .counters
                .dns_queries_total += 1;
        }

        // Snapshot enforcement decision under a brief read lock before any async upstream I/O.
        let (bypass_finding, decision, safesearch_target, strip_ech) = {
            let rt = self.runtime.read().expect("dns runtime read lock");
            let bypass = rt.antibypass.check_domain(&question.name);
            let cats_owned = rt
                .domain_categories
                .get(&question.name)
                .cloned()
                .unwrap_or_default();
            let cat_refs: Vec<&str> = cats_owned.iter().map(String::as_str).collect();
            let dec = rt
                .evaluator
                .evaluate_domain(&question.name, &cat_refs, rt.clock_health);
            let ss = self
                .safesearch_map
                .lookup_rewrite(&question.name, &rt.evaluator.policy().safesearch)
                .map(ToOwned::to_owned);
            let strip = rt.evaluator.policy().enforcement.strip_ech_records;
            (bypass, dec, ss, strip)
        };

        // 1. Layer 4 anti-bypass: block public DoH domains & iCloud Private Relay canaries.
        if let Some(finding) = bypass_finding {
            {
                let mut m = self.metrics.lock().expect("dns metrics lock");
                m.counters.dns_blocked += 1;
                m.counters.bypass_attempts_blocked += 1;
                m.events.push(TelemetryEvent {
                    event_id: format!("evt_{}", Uuid::new_v4().simple()),
                    ts: now_ts,
                    severity: finding.severity,
                    kind: finding.kind,
                    metadata: serde_json::json!({
                        "domain": question.name,
                        "reason": finding.reason,
                    }),
                });
            }
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // 2. Policy allow/deny & category evaluation (honoring active grants unless clock tampered).
        let is_server_host = self.is_server_host(&question.name);
        if blocks(&decision, is_server_host) {
            self.metrics
                .lock()
                .expect("dns metrics lock")
                .counters
                .dns_blocked += 1;
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // 3. SafeSearch / YouTube Restricted Mode CNAME rewriting.
        if let Some(cname_target) = safesearch_target {
            return Ok(build_safesearch_cname_response(
                query_packet,
                &cname_target,
                300,
            )?);
        }

        // 4. Forward to upstream resolver.
        let upstream_resp = self.upstream.forward(query_packet).await?;

        // 5. CNAME-cloaking defense: inspect every CNAME hop in upstream answer against policy.
        if let Ok(parsed_resp) = DnsMessage::parse(&upstream_resp) {
            let cname_targets = extract_cname_targets(&parsed_resp);
            if !cname_targets.is_empty() {
                let cname_blocked = {
                    let rt = self.runtime.read().expect("dns runtime read lock");
                    cname_targets.iter().any(|target| {
                        let cats_owned = rt
                            .domain_categories
                            .get(target)
                            .cloned()
                            .unwrap_or_default();
                        let cat_refs: Vec<&str> = cats_owned.iter().map(String::as_str).collect();
                        let decision =
                            rt.evaluator
                                .evaluate_domain(target, &cat_refs, rt.clock_health);
                        blocks(&decision, is_server_host)
                    })
                };
                if cname_blocked {
                    self.metrics
                        .lock()
                        .expect("dns metrics lock")
                        .counters
                        .dns_blocked += 1;
                    return Ok(build_nxdomain_response(query_packet)?);
                }
            }
        }

        // 6. Strip ECH parameters from HTTPS/SVCB records so TLS SNI remains inspectable.
        if strip_ech && let Ok((rewritten, did_strip)) = strip_ech_from_response(&upstream_resp) {
            if did_strip {
                self.metrics.lock().expect("dns metrics lock").ech_stripped += 1;
            }
            return Ok(rewritten);
        }

        Ok(upstream_resp)
    }

    /// Bind a local UDP socket on `bind_addr` (e.g., `127.0.0.1:53` or `127.0.0.1:0` in tests)
    /// and spawn the serving task.
    ///
    /// # Errors
    ///
    /// Returns [`DnsProxyError::Io`] if binding fails.
    pub async fn bind_and_serve(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, JoinHandle<()>), DnsProxyError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let bound = socket.local_addr()?;

        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let query = buf[..len].to_vec();
                let proxy = Arc::clone(&self);
                let sock = Arc::clone(&socket);
                tokio::spawn(async move {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    match proxy.handle_query(&query, now_ts).await {
                        Ok(resp) => {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "dropped invalid DNS query");
                        }
                    }
                });
            }
        });

        Ok((bound, handle))
    }
}

/// Whether `decision` blocks a query. A gap in the category rules does not block the server's host.
const fn blocks(decision: &Decision, is_server_host: bool) -> bool {
    decision.is_denied() && !(is_server_host && decision.reason().category_gap().is_some())
}

/// The event to report when the daemon, which holds no compiled blocklist, cannot check the
/// categories that `policy` denies. Raised once for each policy, not for each query.
fn category_gap_event(policy: &PolicyBundle, clock: ClockHealth) -> Option<TelemetryEvent> {
    let gap = policy.categories.gap_without_list()?;
    let (kind, severity) = gap.tamper_signal();
    tracing::error!(
        policy_version = policy.policy_version,
        reason = gap.as_str(),
        "cannot check the categories that the policy denies"
    );
    Some(TelemetryEvent {
        event_id: format!("evt_{}", Uuid::new_v4().simple()),
        ts: clock.trusted_now(),
        severity,
        kind,
        metadata: serde_json::json!({
            "reason": gap.as_str(),
            "policy_version": policy.policy_version,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        AntiBypassConfig, AppsConfig, CLASS_IN, CategoriesConfig, DnsHeader, DnsQuestion,
        DnsRecord, DomainsConfig, EnforcementConfig, KeywordsConfig, LocalAiConfig, RCODE_NOERROR,
        RCODE_NXDOMAIN, SVCB_PARAM_ECH, SafeSearchConfig, SafeSearchLevel, TYPE_A, TYPE_CNAME,
        TYPE_HTTPS, TamperEventKind, TelemetrySeverity, build_query,
    };

    struct TestUpstream {
        responses: HashMap<String, Vec<u8>>,
    }

    #[async_trait]
    impl UpstreamResolver for TestUpstream {
        async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
            let q = parse_query(query)?;
            let parsed_q = DnsMessage::parse(query)?;
            if let Some(template) = self.responses.get(&q.name) {
                let mut msg = DnsMessage::parse(template)?;
                msg.header.id = parsed_q.header.id;
                return Ok(msg.to_bytes()?);
            }
            // Default A record 93.184.216.34
            let resp = DnsMessage {
                header: DnsHeader {
                    id: parsed_q.header.id,
                    flags: 0x8180,
                    qdcount: 1,
                    ancount: 1,
                    nscount: 0,
                    arcount: 0,
                },
                questions: vec![q.clone()],
                answers: vec![DnsRecord {
                    name: q.name,
                    rtype: TYPE_A,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: vec![93, 184, 216, 34],
                }],
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            Ok(resp.to_bytes()?)
        }
    }

    fn make_policy() -> PolicyBundle {
        PolicyBundle {
            schema_version: 1,
            policy_id: "pol_dns_test".to_owned(),
            policy_version: 1,
            user_id: "usr_1".to_owned(),
            device_id: Some("dev_1".to_owned()),
            issued_at: 1_000,
            not_before: 1_000,
            expires_at: 9_999_999,
            enforcement: EnforcementConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            safesearch: SafeSearchConfig {
                google: SafeSearchLevel::Strict,
                youtube: SafeSearchLevel::Moderate,
                bing: SafeSearchLevel::Strict,
                duckduckgo: SafeSearchLevel::Strict,
            },
            categories: CategoriesConfig {
                deny: vec!["adult".to_owned()],
                list_bundle_sha256: None,
            },
            domains: DomainsConfig {
                allow: vec!["docs.rs".to_owned()],
                deny: vec!["blocked.example.test".to_owned()],
            },
            apps: AppsConfig::default(),
            keywords: KeywordsConfig::default(),
            local_ai: LocalAiConfig::default(),
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn enforces_blocklist_safesearch_cname_cloaking_ech_and_antibypass() {
        let mut responses = HashMap::new();

        // CNAME cloaking fixture: innocent.test -> CNAME blocked.example.test
        let mut cname_rdata = Vec::new();
        for label in ["blocked", "example", "test"] {
            cname_rdata.push(u8::try_from(label.len()).expect("len"));
            cname_rdata.extend_from_slice(label.as_bytes());
        }
        cname_rdata.push(0);
        let cloaked = DnsMessage {
            header: DnsHeader {
                id: 1,
                flags: 0x8180,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: "innocent.test".to_owned(),
                qtype: TYPE_A,
                qclass: CLASS_IN,
            }],
            answers: vec![DnsRecord {
                name: "innocent.test".to_owned(),
                rtype: TYPE_CNAME,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: cname_rdata,
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
        .to_bytes()
        .expect("encode cloaked");
        responses.insert("innocent.test".to_owned(), cloaked);

        // HTTPS record containing ECH param 5
        let mut https_rdata = vec![0, 1, 0]; // priority=1, target="."
        https_rdata.extend_from_slice(&SVCB_PARAM_ECH.to_be_bytes());
        https_rdata.extend_from_slice(&4u16.to_be_bytes());
        https_rdata.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let https_resp = DnsMessage {
            header: DnsHeader {
                id: 2,
                flags: 0x8180,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: "docs.rs".to_owned(),
                qtype: TYPE_HTTPS,
                qclass: CLASS_IN,
            }],
            answers: vec![DnsRecord {
                name: "docs.rs".to_owned(),
                rtype: TYPE_HTTPS,
                rclass: CLASS_IN,
                ttl: 300,
                rdata: https_rdata,
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
        .to_bytes()
        .expect("encode https");
        responses.insert("docs.rs".to_owned(), https_resp);

        let proxy = Arc::new(DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream { responses }),
        ));

        // 1. Explicit deny returns NXDOMAIN
        let q_blocked = build_query(10, "blocked.example.test", TYPE_A).expect("q");
        let r_blocked = proxy.handle_query(&q_blocked, 2_000).await.expect("handle");
        assert_eq!(
            DnsMessage::parse(&r_blocked).expect("parse").header.rcode(),
            RCODE_NXDOMAIN
        );

        // 2. SafeSearch rewrites www.google.com -> forcesafesearch.google.com
        let q_google = build_query(11, "www.google.com", TYPE_A).expect("q");
        let r_google = proxy.handle_query(&q_google, 2_000).await.expect("handle");
        let parsed_google = DnsMessage::parse(&r_google).expect("parse");
        assert_eq!(parsed_google.header.rcode(), RCODE_NOERROR);
        assert_eq!(
            extract_cname_targets(&parsed_google),
            vec!["forcesafesearch.google.com".to_owned()]
        );

        // 3. CNAME cloaking blocked
        let q_cloak = build_query(12, "innocent.test", TYPE_A).expect("q");
        let r_cloak = proxy.handle_query(&q_cloak, 2_000).await.expect("handle");
        assert_eq!(
            DnsMessage::parse(&r_cloak).expect("parse").header.rcode(),
            RCODE_NXDOMAIN
        );

        // 4. ECH stripped on HTTPS response for allowed domain
        let q_https = build_query(13, "docs.rs", TYPE_HTTPS).expect("q");
        let r_https = proxy.handle_query(&q_https, 2_000).await.expect("handle");
        let parsed_https = DnsMessage::parse(&r_https).expect("parse");
        assert_eq!(parsed_https.answers[0].rdata, vec![0, 1, 0]);
        assert_eq!(proxy.ech_stripped_count(), 1);

        // 5. Public DoH domain blocked and emits BYPASS_DOH_ATTEMPT telemetry
        let q_doh = build_query(14, "dns.google", TYPE_A).expect("q");
        let r_doh = proxy.handle_query(&q_doh, 2_000).await.expect("handle");
        assert_eq!(
            DnsMessage::parse(&r_doh).expect("parse").header.rcode(),
            RCODE_NXDOMAIN
        );

        let (counters, events) = proxy.drain_telemetry();
        assert_eq!(counters.dns_queries_total, 5);
        assert_eq!(counters.dns_blocked, 3);
        assert_eq!(counters.bypass_attempts_blocked, 1);
        // The policy denies a category without naming a list, which is reported first.
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(events[0].severity, TelemetrySeverity::HighTamper);
        assert_eq!(events[0].metadata["reason"], "categories_unenforced");
        assert_eq!(events[1].kind, TamperEventKind::BypassDohAttempt);
    }

    async fn rcode(proxy: &DnsProxy, domain: &str) -> u16 {
        let query = build_query(20, domain, TYPE_A).expect("q");
        let response = proxy.handle_query(&query, 2_000).await.expect("handle");
        DnsMessage::parse(&response).expect("parse").header.rcode()
    }

    #[tokio::test]
    async fn missing_named_blocklist_blocks_undecided_domains_and_is_reported_once_per_policy() {
        let mut policy = make_policy();
        policy.categories.list_bundle_sha256 = Some("0".repeat(64));
        let proxy = DnsProxy::new(
            policy.clone(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream {
                responses: HashMap::new(),
            }),
        )
        .with_server_host("Vigil.Example.Test");

        for (domain, expected) in [
            ("undecided.test", RCODE_NXDOMAIN),
            ("also-undecided.test", RCODE_NXDOMAIN),
            ("blocked.example.test", RCODE_NXDOMAIN),
            ("docs.rs", RCODE_NOERROR),
            // The daemon must still reach its server to report this and to get another policy.
            ("vigil.example.test", RCODE_NOERROR),
            ("other.vigil.example.test", RCODE_NXDOMAIN),
        ] {
            assert_eq!(rcode(&proxy, domain).await, expected);
        }

        let (counters, events) = proxy.drain_telemetry();
        assert_eq!(counters.dns_blocked, 4);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, TamperEventKind::FirewallRuleTamper);
        assert_eq!(events[0].severity, TelemetrySeverity::HighTamper);
        assert_eq!(events[0].metadata["reason"], "blocklist_missing");

        // Applying the same policy again is not news. A new one with the same gap is.
        proxy.update_policy(policy.clone(), Vec::new());
        assert_eq!(proxy.drain_telemetry().1.len(), 0);
        policy.policy_version = 2;
        policy.domains.deny.push("vigil.example.test".to_owned());
        proxy.update_policy(policy.clone(), Vec::new());
        assert_eq!(proxy.drain_telemetry().1.len(), 1);
        assert_eq!(rcode(&proxy, "vigil.example.test").await, RCODE_NXDOMAIN);

        // Without denied categories there is nothing to check.
        policy.categories.deny.clear();
        proxy.update_policy(policy, Vec::new());
        assert_eq!(proxy.drain_telemetry().1.len(), 0);
        assert_eq!(rcode(&proxy, "undecided.test").await, RCODE_NOERROR);
    }
}
