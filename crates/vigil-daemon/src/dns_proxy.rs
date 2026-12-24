//! Local UDP DNS resolver proxy enforcing `vigil-core` policies, `SafeSearch` CNAME rewriting,
//! CNAME-cloaking defense, `HTTPS`/`SVCB` ECH stripping, and Layer 4 anti-bypass telemetry.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{
    AntiBypassDetector, ClockHealth, DnsMessage, PolicyBundle, PolicyEvaluator, SafeSearchMap,
    TYPE_A, TelemetryCounters, TelemetryEvent, UnlockGrant, build_nxdomain_response, build_query,
    build_safesearch_cname_response, extract_cname_targets, normalize_domain, parse_query,
    records_use, strip_ech_from_response,
};

use crate::grant_ledger::GrantLedger;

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
    /// The same policy with only the grants whose use has to be recorded.
    recorded_grants: PolicyEvaluator,
    antibypass: AntiBypassDetector,
    clock_health: ClockHealth,
    domain_categories: HashMap<String, Vec<String>>,
}

impl EnforcementRuntime {
    fn enforce(&mut self, policy: PolicyBundle, grants: Vec<UnlockGrant>) {
        let (recorded, others) = grants.into_iter().partition(records_use);
        self.recorded_grants = PolicyEvaluator::new(policy.clone()).with_grants(recorded);
        self.evaluator = PolicyEvaluator::new(policy).with_grants(others);
    }

    /// Whether `name` is blocked. A single-use grant is used only when nothing else allows the name.
    fn denies(&self, name: &str, ledger: &GrantLedger) -> bool {
        let categories: Vec<&str> = self
            .domain_categories
            .get(name)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        self.evaluator
            .evaluate_domain(name, &categories, self.clock_health)
            .is_denied()
            && !self
                .recorded_grants
                .active_domain_grants(name, self.clock_health)
                .any(|grant| ledger.permits(grant, self.clock_health.trusted_now()))
    }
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
    probe: Probe,
    grant_ledger: GrantLedger,
}

/// What [`DnsProxy::answers_queries`] needs to recognize its own query.
struct Probe {
    /// Name that nobody else knows, so that a lookup of it is never a person's.
    name: String,
    answered: AtomicU64,
    bound: Mutex<Option<SocketAddr>>,
}

/// How long the proxy may take to answer one probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

impl DnsProxy {
    /// Create a new [`DnsProxy`] enforcing `policy` with bundled `SafeSearch` rules.
    #[must_use]
    pub fn new(
        policy: PolicyBundle,
        clock_health: ClockHealth,
        upstream: Arc<dyn UpstreamResolver>,
    ) -> Self {
        let antibypass = AntiBypassDetector::new(policy.anti_bypass.clone());
        Self {
            runtime: RwLock::new(EnforcementRuntime {
                evaluator: PolicyEvaluator::new(policy.clone()),
                recorded_grants: PolicyEvaluator::new(policy),
                antibypass,
                clock_health,
                domain_categories: HashMap::new(),
            }),
            safesearch_map: SafeSearchMap::bundled(),
            upstream,
            metrics: Mutex::new(ProxyMetrics {
                counters: TelemetryCounters::default(),
                events: Vec::new(),
                ech_stripped: 0,
            }),
            probe: Probe {
                name: format!("vigil-probe-{}.invalid", Uuid::new_v4().simple()),
                answered: AtomicU64::new(0),
                bound: Mutex::new(None),
            },
            grant_ledger: GrantLedger::default(),
        }
    }

    /// Atomically replace the active [`PolicyBundle`] while preserving active grants and clock state.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_policy(&self, policy: PolicyBundle, grants: Vec<UnlockGrant>) {
        let mut rt = self.runtime.write().expect("dns runtime write lock");
        rt.antibypass = AntiBypassDetector::new(policy.anti_bypass.clone());
        rt.enforce(policy, grants);
    }

    /// The uses of single-use grants.
    #[must_use]
    pub const fn grant_ledger(&self) -> &GrantLedger {
        &self.grant_ledger
    }

    /// Replace the active [`UnlockGrant`] set on the current policy evaluator.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_grants(&self, grants: Vec<UnlockGrant>) {
        let mut rt = self.runtime.write().expect("dns runtime write lock");
        let policy = rt.evaluator.policy().clone();
        rt.enforce(policy, grants);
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

    /// Count a lookup of `name`, and return whether it is a probe instead, which does not count.
    fn count_query(&self, name: &str) -> bool {
        let is_probe = name == self.probe.name;
        let mut metrics = self.metrics.lock().expect("dns metrics lock");
        metrics.counters.dns_queries_total += u64::from(!is_probe);
        is_probe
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
        let is_probe = self.count_query(&question.name);

        // Snapshot enforcement decision under a brief read lock before any async upstream I/O.
        let (bypass_finding, denied, safesearch_target, strip_ech) = {
            let rt = self.runtime.read().expect("dns runtime read lock");
            let bypass = rt.antibypass.check_domain(&question.name);
            let denied = bypass.is_none() && rt.denies(&question.name, &self.grant_ledger);
            let ss = self
                .safesearch_map
                .lookup_rewrite(&question.name, &rt.evaluator.policy().safesearch)
                .map(ToOwned::to_owned);
            let strip = rt.evaluator.policy().enforcement.strip_ech_records;
            (bypass, denied, ss, strip)
        };

        // A probe gets this far, so that it fails when the policy or the counters cannot be used.
        if is_probe {
            self.probe.answered.fetch_add(1, Ordering::Relaxed);
            return Ok(build_nxdomain_response(query_packet)?);
        }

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
        if denied {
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
                    cname_targets
                        .iter()
                        .any(|target| rt.denies(target, &self.grant_ledger))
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

    /// Whether this proxy is bound and answers a query sent to its address right now. The probe is not
    /// counted and does not leave the machine.
    ///
    /// It says nothing about whether the system sends its lookups here.
    #[allow(clippy::missing_panics_doc)]
    pub async fn answers_queries(&self) -> bool {
        let bound = *self.probe.bound.lock().expect("dns probe lock");
        let Some(bound) = bound else {
            return false;
        };
        for _ in 0..2 {
            let answered = self.probe.answered.load(Ordering::Relaxed);
            let answer = tokio::time::timeout(PROBE_TIMEOUT, self.send_probe(bound)).await;
            // The count shows that the answer came from here and not from another program that took over
            // the port.
            if matches!(answer, Ok(Ok(())))
                && self.probe.answered.load(Ordering::Relaxed) > answered
            {
                return true;
            }
        }
        false
    }

    async fn send_probe(&self, bound: SocketAddr) -> Result<(), DnsProxyError> {
        let (any, loopback): (IpAddr, IpAddr) = if bound.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into())
        } else {
            (Ipv6Addr::UNSPECIFIED.into(), Ipv6Addr::LOCALHOST.into())
        };
        let target = if bound.ip().is_unspecified() {
            SocketAddr::new(loopback, bound.port())
        } else {
            bound
        };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(target).await?;
        socket
            .send(&build_query(1, &self.probe.name, TYPE_A)?)
            .await?;
        let mut answer = [0u8; 512];
        socket.recv(&mut answer).await?;
        Ok(())
    }

    /// Bind a local UDP socket on `bind_addr` (e.g., `127.0.0.1:53` or `127.0.0.1:0` in tests)
    /// and spawn the serving task.
    ///
    /// # Errors
    ///
    /// Returns [`DnsProxyError::Io`] if binding fails.
    #[allow(clippy::missing_panics_doc)]
    pub async fn bind_and_serve(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, JoinHandle<()>), DnsProxyError> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let bound = socket.local_addr()?;
        *self.probe.bound.lock().expect("dns probe lock") = Some(bound);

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

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        AntiBypassConfig, AppsConfig, CLASS_IN, CategoriesConfig, DnsHeader, DnsQuestion,
        DnsRecord, DomainsConfig, EnforcementConfig, KeywordsConfig, LocalAiConfig, RCODE_NOERROR,
        RCODE_NXDOMAIN, SVCB_PARAM_ECH, SafeSearchConfig, SafeSearchLevel, TYPE_CNAME, TYPE_HTTPS,
        TamperEventKind,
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
    async fn a_probe_tells_whether_the_proxy_answers_and_leaves_no_trace() {
        let proxy = Arc::new(DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream {
                responses: HashMap::new(),
            }),
        ));
        assert!(!proxy.answers_queries().await);

        for address in ["127.0.0.1:0", "0.0.0.0:0"] {
            let address = address.parse().expect("address");
            let (bound, task) = Arc::clone(&proxy)
                .bind_and_serve(address)
                .await
                .expect("bind");
            assert!(proxy.answers_queries().await);
            let (counters, events) = proxy.drain_telemetry();
            assert_eq!(counters, TelemetryCounters::default());
            assert_eq!(events.len(), 0);

            task.abort();
            let _ = task.await;
            assert!(!proxy.answers_queries().await);

            // Another program on the same port does not pass for the proxy.
            let other = UdpSocket::bind(bound).await.expect("bind the port again");
            let echo = tokio::spawn(async move {
                let mut packet = [0u8; 512];
                while let Ok((n, peer)) = other.recv_from(&mut packet).await {
                    let _ = other.send_to(&packet[..n], peer).await;
                }
            });
            assert!(!proxy.answers_queries().await);
            echo.abort();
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
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, TamperEventKind::BypassDohAttempt);
    }
}
