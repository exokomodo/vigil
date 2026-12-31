//! Local UDP DNS resolver proxy enforcing `vigil-core` policies, `SafeSearch` CNAME rewriting,
//! CNAME-cloaking defense, `HTTPS`/`SVCB` ECH stripping, and Layer 4 anti-bypass telemetry.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{
    AddressNames, AntiBypassDetector, Blocklist, BypassFinding, ClientQuery, ClockHealth, Decision,
    DecisionReason, DnsMessage, MAX_DNS_MESSAGE_LEN, PageHost, PictureHost, PolicyBundle,
    PolicyEvaluator, RCODE_NOERROR, SafeSearchMap, TYPE_A, TelemetryCounters, TelemetryEvent,
    UnlockGrant, build_nxdomain_response, build_query, build_safesearch_cname_response,
    extract_alias_targets, is_reply_packet, normalize_domain, parse_query, read_client_query,
    records_use, strip_ech_from_response,
};

use crate::category_list::PolicyLists;
use crate::grant_ledger::GrantLedger;
use crate::learning_week::{Gap, LearningNotes};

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
            .map_err(|_| DnsProxyError::Upstream("upstream DNS query timed out".to_owned()))??;
        buf.truncate(n);
        Ok(buf)
    }
}

/// What becomes of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Open,
    /// It opens only because the learning week runs.
    Learning,
    /// It opens in the learning week, and nobody can tell what happens afterwards, because there is no list.
    LearningWithoutList,
    Denied,
}

struct EnforcementRuntime {
    evaluator: PolicyEvaluator,
    /// The same policy with only the grants whose use has to be recorded.
    recorded_grants: PolicyEvaluator,
    antibypass: AntiBypassDetector,
    clock_health: ClockHealth,
    domain_categories: HashMap<String, Vec<String>>,
    /// The compiled lists that the policy names, as far as there are any that match.
    lists: PolicyLists,
}

impl EnforcementRuntime {
    fn enforce(&mut self, policy: PolicyBundle, grants: Vec<UnlockGrant>) {
        let (recorded, others) = grants.into_iter().partition(records_use);
        self.recorded_grants = PolicyEvaluator::new(policy.clone()).with_grants(recorded);
        self.evaluator = PolicyEvaluator::new(policy).with_grants(others);
        self.use_known_sites();
    }

    /// Give the evaluator its list of known sites. A new one has none, and blocks every name that needs it.
    fn use_known_sites(&mut self) {
        let list = self.lists.known_sites.clone();
        if let Err(err) = self.evaluator.set_known_sites(list) {
            tracing::error!(error = %err, "the list of known sites is not the one that the policy names");
        }
    }

    /// Whether a single-use grant opens `name`. This begins its use.
    fn opens_once(&self, name: &str, ledger: &GrantLedger) -> bool {
        self.recorded_grants
            .active_domain_grants(name, self.clock_health)
            .any(|grant| ledger.permits(grant, self.clock_health.trusted_now()))
    }

    fn categories_of(&self, name: &str) -> Vec<&str> {
        let categories = self.domain_categories.get(name).into_iter().flatten();
        categories.map(String::as_str).collect()
    }

    /// Whether `name` is blocked or opens, which is what the lookup of `asked` leads to, or `asked` itself. A
    /// single-use grant is used only when nothing else allows the name.
    ///
    /// `for_server` says that the lookup is for the Vigil server, which is not blocked because a list is missing or
    /// has no entry for it. Every other rule applies to it.
    fn judge(
        &self,
        asked: &str,
        name: &str,
        for_server: bool,
        safesearch: &SafeSearchMap,
        ledger: &GrantLedger,
    ) -> Verdict {
        let categories = self.categories_of(name);
        let list = self.lists.categories.as_deref().map(Blocklist::view);
        let decision = self.evaluator.evaluate_alias_requiring_blocklist(
            asked,
            name,
            &categories,
            list.as_ref(),
            self.clock_health,
        );
        let reason = match decision {
            Decision::Allow(_) if for_server => return Verdict::Open,
            Decision::Allow(DecisionReason::LearningWeek) => return Verdict::Learning,
            Decision::Allow(DecisionReason::KnownSitesMissing) => {
                return Verdict::LearningWithoutList;
            }
            Decision::Allow(_) => return Verdict::Open,
            Decision::Deny(reason) => reason,
        };
        let is_unlisted = matches!(
            reason,
            DecisionReason::NotListed | DecisionReason::KnownSitesMissing
        );
        if for_server && (is_unlisted || reason == DecisionReason::BlocklistMissing) {
            return Verdict::Open;
        }
        if self.opens_once(name, ledger) {
            return Verdict::Open;
        }
        // A resolver that follows aliases itself asks for the name that SafeSearch answered with. The evaluator opens
        // it with the search engine, but does not know the grants that are used once.
        let config = &self.evaluator.policy().safesearch;
        let mut engines = safesearch.domains_answered_with(name, config);
        if is_unlisted && engines.any(|engine| self.opens_once(engine, ledger)) {
            Verdict::Open
        } else {
            Verdict::Denied
        }
    }

    /// What a page at `host` may do, by the time that `clock` has.
    fn page_host(&self, host: &str, clock: ClockHealth) -> Option<PageHost> {
        let list = self.lists.categories.as_deref().map(Blocklist::view);
        let categories = self.categories_of(host);
        self.evaluator
            .page_host(host, &categories, list.as_ref(), clock)
    }

    /// Whether the pages of `host` keep their pictures.
    fn pictures_at(&self, host: &str) -> Option<PictureHost> {
        let list = self.lists.categories.as_deref().map(Blocklist::view);
        let categories = self.categories_of(host);
        self.evaluator
            .pictures_at(host, &categories, list.as_ref(), self.clock_health)
    }

    /// What a page at `host` may do once blocking starts, if the learning week runs.
    fn page_host_after_learning(&self, host: &str) -> Option<PageHost> {
        let policy = self.evaluator.policy();
        let starts_at = policy.unlisted_sites.as_ref()?.starts_at?;
        let now = self.clock_health.trusted_now();
        let runs =
            !self.clock_health.is_tampered() && (policy.not_before..starts_at).contains(&now);
        let at_start = ClockHealth::Verified {
            trusted_now: starts_at,
        };
        runs.then(|| self.page_host(host, at_start)).flatten()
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
    server_host: Option<String>,
    learning: LearningNotes,
    /// The addresses in the answers that were let through.
    names: Mutex<AddressNames>,
    /// `names` counts its seconds from here.
    started: Instant,
    /// Whether a verified release ended filtering. Never set back.
    released: AtomicBool,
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

/// Maximum concurrent DNS queries processed at once by [`DnsProxy::bind_and_serve`].
const MAX_IN_FLIGHT_QUERIES: usize = 256;

/// Brief pause after a transient UDP `recv_from` error so repeated socket errors do not busy-spin.
const SOCKET_ERROR_BACKOFF: Duration = Duration::from_millis(10);

#[async_trait]
trait PacketIo: Send + Sync + 'static {
    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>>;
    async fn send_packet(&self, buf: &[u8], peer: SocketAddr) -> std::io::Result<usize>;
}

#[async_trait]
impl PacketIo for UdpSocket {
    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>> {
        self.recv_from(buf).await.map(Some)
    }

    async fn send_packet(&self, buf: &[u8], peer: SocketAddr) -> std::io::Result<usize> {
        self.send_to(buf, peer).await
    }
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
        Self {
            runtime: RwLock::new(EnforcementRuntime {
                evaluator: PolicyEvaluator::new(policy.clone()),
                recorded_grants: PolicyEvaluator::new(policy),
                antibypass,
                clock_health,
                domain_categories: HashMap::new(),
                lists: PolicyLists::default(),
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
            server_host: None,
            learning: LearningNotes::default(),
            names: Mutex::default(),
            started: Instant::now(),
            released: AtomicBool::new(false),
        }
    }

    /// Pass every lookup on unchanged and uncounted from now on. Only for a device that verified its release.
    pub(crate) fn stop_filtering(&self) {
        self.released.store(true, Ordering::Release);
    }

    /// Name the host of the Vigil server, which stays reachable while a list is missing, and if none has it.
    ///
    /// The daemon looks its server up through this proxy. Without the exception it could neither report
    /// the missing list nor get a corrected policy.
    #[must_use]
    pub fn with_server_host(mut self, host: &str) -> Self {
        self.server_host = Some(normalize_domain(host));
        self
    }

    /// Whether an answer that was let through lately had `address`.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn has_named(&self, address: IpAddr) -> bool {
        let names = self.names.lock().expect("dns names lock");
        !names
            .of(address, self.started.elapsed().as_secs())
            .is_empty()
    }

    fn is_server_host(&self, name: &str) -> bool {
        self.server_host
            .as_ref()
            .is_some_and(|host| *host == normalize_domain(name))
    }

    /// Atomically replace the active [`PolicyBundle`], its grants and the lists that it names,
    /// while preserving clock state.
    #[allow(clippy::missing_panics_doc)]
    pub fn update_policy(
        &self,
        policy: PolicyBundle,
        grants: Vec<UnlockGrant>,
        lists: PolicyLists,
    ) {
        let mut rt = self.runtime.write().expect("dns runtime write lock");
        rt.antibypass = AntiBypassDetector::new(policy.anti_bypass.clone());
        rt.lists = lists;
        rt.enforce(policy, grants);
    }

    /// Replace the lists. The caller has checked that they are the ones that the active policy names.
    #[allow(clippy::missing_panics_doc)]
    pub fn set_lists(&self, lists: PolicyLists) {
        let mut rt = self.runtime.write().expect("dns runtime write lock");
        rt.lists = lists;
        rt.use_known_sites();
    }

    /// What would be blocked after the learning week.
    #[must_use]
    pub const fn learning(&self) -> &LearningNotes {
        &self.learning
    }

    /// The uses of single-use grants.
    #[must_use]
    pub const fn grant_ledger(&self) -> &GrantLedger {
        &self.grant_ledger
    }

    /// Record that a browser has begun the use of the single-use grant for a domain with this ID, which ends at
    /// `ends_at`. Returns whether there is such a grant now and its use is saved.
    #[allow(clippy::missing_panics_doc)]
    pub fn begun_in_browser(&self, grant_id: &str, ends_at: u64) -> bool {
        let rt = self.runtime.read().expect("dns runtime read lock");
        rt.recorded_grants
            .active_domain_grant(grant_id, rt.clock_health)
            .is_some_and(|grant| {
                self.grant_ledger
                    .begun_elsewhere(grant, ends_at, rt.clock_health.trusted_now())
            })
    }

    /// What a browser may do with `host` as the address of a page, or `None` if the policy does not block unlisted
    /// sites. This counts and logs nothing, and begins no use of a grant. In a learning week, it notes the host on this
    /// device if it would be blocked afterwards.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn page_host(&self, host: &str) -> Option<PageHost> {
        let rt = self.runtime.read().expect("dns runtime read lock");
        let found = rt.page_host(host, rt.clock_health)?;
        if found == PageHost::Site && !self.is_server_host(host) {
            let now = rt.clock_health.trusted_now();
            match rt.page_host_after_learning(host) {
                Some(PageHost::NotListed | PageHost::Part) => self.learning.note_site(host, now),
                Some(PageHost::ListMissing) => self.learning.miss(Gap::ListMissing, now),
                _ => {}
            }
        }
        // As for its lookups.
        let is_unlisted = matches!(found, PageHost::NotListed | PageHost::ListMissing);
        Some(if is_unlisted && self.is_server_host(host) {
            PageHost::Site
        } else {
            found
        })
    }

    /// Whether `host` may not be a page only because nobody listed or approved it. This counts, logs and notes nothing.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn is_unlisted(&self, host: &str) -> bool {
        let rt = self.runtime.read().expect("dns runtime read lock");
        rt.page_host(host, rt.clock_health) == Some(PageHost::NotListed)
            && !self.is_server_host(host)
    }

    /// Whether `host` may not be a page for another reason, such as the deny list. This counts, logs and notes nothing.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn is_denied_page(&self, host: &str) -> bool {
        let rt = self.runtime.read().expect("dns runtime read lock");
        rt.page_host(host, rt.clock_health) == Some(PageHost::Denied)
    }

    /// Whether the pages of `host` keep their pictures, or `None` if the policy hides none. This counts, logs and notes
    /// nothing, and begins no use of a grant.
    #[allow(clippy::missing_panics_doc)]
    #[must_use]
    pub fn pictures_at(&self, host: &str) -> Option<PictureHost> {
        let rt = self.runtime.read().expect("dns runtime read lock");
        let found = rt.pictures_at(host)?;
        let is_unlisted = matches!(found, PictureHost::Unknown | PictureHost::ListMissing);
        // As for its lookups.
        Some(if is_unlisted && self.is_server_host(host) {
            PictureHost::Known
        } else {
            found
        })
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
        if health.is_tampered() {
            self.learning
                .miss(Gap::ClockNotTrusted, health.trusted_now());
        }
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

    /// Count a blocked bypass attempt and queue its event. `cname_target` is the alias that `domain`
    /// led to, if that is what was blocked.
    fn record_bypass(
        &self,
        finding: &BypassFinding,
        domain: &str,
        cname_target: Option<&str>,
        now_ts: u64,
    ) {
        let mut metadata = serde_json::json!({
            "domain": domain,
            "reason": finding.reason,
        });
        if let Some(target) = cname_target {
            metadata["cname_target"] = target.into();
        }
        let mut metrics = self.metrics.lock().expect("dns metrics lock");
        metrics.counters.dns_blocked += 1;
        metrics.counters.bypass_attempts_blocked += 1;
        metrics.events.push(TelemetryEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            ts: now_ts,
            severity: finding.severity,
            kind: finding.kind,
            metadata,
        });
    }

    /// Whether one of `targets`, which are the names that the answer for `domain` leads to, is blocked by the
    /// anti-bypass rules or the policy. Counts and reports the block.
    fn blocks_alias(&self, domain: &str, targets: &[String], now_ts: u64) -> bool {
        let for_server = self.is_server_host(domain);
        let (bypass, denied) = {
            let rt = self.runtime.read().expect("dns runtime read lock");
            let bypass = targets
                .iter()
                .find_map(|target| Some((target, rt.antibypass.check_domain(target)?)));
            let denied = bypass.is_none()
                && targets.iter().any(|target| {
                    let (map, ledger) = (&self.safesearch_map, &self.grant_ledger);
                    rt.judge(domain, target, for_server, map, ledger) == Verdict::Denied
                });
            (bypass, denied)
        };
        if let Some((target, finding)) = bypass {
            self.record_bypass(&finding, domain, Some(target), now_ts);
            return true;
        }
        if denied {
            self.metrics
                .lock()
                .expect("dns metrics lock")
                .counters
                .dns_blocked += 1;
        }
        denied
    }

    /// Note on this device what a lookup of `name` says about the time after the learning week. What the name leads to
    /// is never noted.
    fn note_learning(&self, verdict: Verdict, name: &str, now: u64) {
        match verdict {
            Verdict::Learning => self.learning.note_lookup(name, now),
            Verdict::LearningWithoutList => self.learning.miss(Gap::ListMissing, now),
            Verdict::Open | Verdict::Denied => {}
        }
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
        if self.released.load(Ordering::Acquire) {
            return self.upstream.forward(query_packet).await;
        }
        let question = match read_client_query(query_packet)? {
            ClientQuery::Plain(question) => question,
            ClientQuery::Refused(refusal) => {
                let mut metrics = self.metrics.lock().expect("dns metrics lock");
                metrics.counters.dns_queries_total += 1;
                metrics.counters.dns_blocked += 1;
                return Ok(refusal);
            }
        };
        let is_probe = self.count_query(&question.name);

        // Snapshot enforcement decision under a brief read lock before any async upstream I/O.
        let (bypass_finding, verdict, trusted_now, safesearch_target, strip_ech) = {
            let rt = self.runtime.read().expect("dns runtime read lock");
            let bypass = rt.antibypass.check_domain(&question.name);
            let for_server = self.is_server_host(&question.name);
            let verdict = if bypass.is_some() || is_probe {
                Verdict::Open
            } else {
                rt.judge(
                    &question.name,
                    &question.name,
                    for_server,
                    &self.safesearch_map,
                    &self.grant_ledger,
                )
            };
            let ss = self
                .safesearch_map
                .lookup_rewrite(&question.name, &rt.evaluator.policy().safesearch)
                .map(ToOwned::to_owned);
            let strip = rt.evaluator.policy().enforcement.strip_ech_records;
            (bypass, verdict, rt.clock_health.trusted_now(), ss, strip)
        };

        // A probe gets this far, so that it fails when the policy or the counters cannot be used.
        if is_probe {
            self.probe.answered.fetch_add(1, Ordering::Relaxed);
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // 1. Layer 4 anti-bypass: block public DoH domains, iCloud Private Relay canaries
        //    & the VPN domains of browsers.
        if let Some(finding) = bypass_finding {
            self.record_bypass(&finding, &question.name, None, now_ts);
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // 2. Policy allow/deny & category evaluation (honoring active grants unless clock tampered).
        if verdict == Verdict::Denied {
            self.metrics
                .lock()
                .expect("dns metrics lock")
                .counters
                .dns_blocked += 1;
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // 3. SafeSearch / YouTube Restricted Mode CNAME rewriting.
        if let Some(cname_target) = safesearch_target {
            self.note_learning(verdict, &question.name, trusted_now);
            return Ok(build_safesearch_cname_response(
                query_packet,
                &cname_target,
                300,
            )?);
        }

        // 4. Forward to upstream resolver.
        let upstream_resp = self.upstream.forward(query_packet).await?;

        // 5. Fail closed if this is not the answer to the query or cannot be parsed, and inspect every
        //    name it leads to against both anti-bypass and policy rules.
        let parsed_resp = DnsMessage::parse(&upstream_resp)?;
        if !parsed_resp.is_response_to(&DnsMessage::parse(query_packet)?) {
            return Err(DnsProxyError::Upstream(
                "this is not the answer to the query".to_owned(),
            ));
        }
        let targets = extract_alias_targets(&parsed_resp)?;
        if self.blocks_alias(&question.name, &targets, now_ts) {
            return Ok(build_nxdomain_response(query_packet)?);
        }

        // Before anybody gets the answer, so that no connection comes first. An address that cannot be read explains none.
        let now = self.started.elapsed().as_secs();
        let mut names = self.names.lock().expect("dns names lock");
        let _ = names.remember(&parsed_resp, now);
        drop(names);

        // A name that does not exist is no site to approve.
        if parsed_resp.header.rcode() == RCODE_NOERROR {
            self.note_learning(verdict, &question.name, trusted_now);
        }

        // 6. Strip ECH parameters from HTTPS/SVCB records so TLS SNI remains inspectable.
        //    Malformed SVCB/HTTPS records fail closed instead of passing unstripped bytes.
        if strip_ech {
            let (rewritten, did_strip) = strip_ech_from_response(&upstream_resp)?;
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

        let handle = self.spawn_packet_loop(socket, MAX_IN_FLIGHT_QUERIES);
        Ok((bound, handle))
    }

    fn spawn_packet_loop<I: PacketIo>(
        self: Arc<Self>,
        io: Arc<I>,
        max_in_flight: usize,
    ) -> JoinHandle<()> {
        let limiter = Arc::new(Semaphore::new(max_in_flight.max(1)));
        tokio::spawn(async move {
            // Read one extra byte so datagrams exceeding MAX_DNS_MESSAGE_LEN are recognized and dropped.
            let mut buf = vec![0u8; MAX_DNS_MESSAGE_LEN + 1];
            let mut errors_in_a_row = 0u32;
            loop {
                let (len, peer) = match io.recv_packet(&mut buf).await {
                    Ok(Some(received)) => received,
                    Ok(None) => break,
                    Err(err) => {
                        errors_in_a_row = errors_in_a_row.saturating_add(1);
                        // Ever more rarely, so that a lasting error does not fill the log. The health
                        // probe reports that one, because it gets no answer.
                        if errors_in_a_row.is_power_of_two() {
                            tracing::warn!(error = %err, errors_in_a_row, "DNS socket receive error");
                        }
                        tokio::time::sleep(SOCKET_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                errors_in_a_row = 0;
                if len == 0 || len > MAX_DNS_MESSAGE_LEN {
                    tracing::debug!(len, "dropped out-of-bounds DNS datagram");
                    continue;
                }
                let query = buf[..len].to_vec();
                // The probe asks whether the proxy still works, not whether it is busy, so it takes no
                // permit. It never waits for the upstream resolver.
                if parse_query(&query).is_ok_and(|q| q.name == self.probe.name) {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    if let Ok(resp) = self.handle_query(&query, now_ts).await {
                        let _ = io.send_packet(&resp, peer).await;
                    }
                    continue;
                }
                let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
                    tracing::debug!("dropped DNS query while concurrency limit is saturated");
                    continue;
                };
                let proxy = Arc::clone(&self);
                let sock = Arc::clone(&io);
                tokio::spawn(async move {
                    let _permit = permit;
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    match proxy.handle_query(&query, now_ts).await {
                        Ok(resp) => {
                            let _ = sock.send_packet(&resp, peer).await;
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "dropped invalid DNS query");
                        }
                    }
                });
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_core::{
        AntiBypassConfig, AppsConfig, BlocklistBuilder, CLASS_IN, CategoriesConfig, DnsHeader,
        DnsQuestion, DnsRecord, DomainsConfig, EnforcementConfig, GrantScope, KeywordsConfig,
        LocalAiConfig, RCODE_NOERROR, RCODE_NXDOMAIN, SVCB_PARAM_ECH, SafeSearchConfig,
        SafeSearchLevel, TYPE_CNAME, TYPE_HTTPS, TamperEventKind,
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
                ..SafeSearchConfig::default()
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
            unlisted_sites: None,
            interrupts: None,
            exit_wait_days: None,
            solo_exit_enabled: None,
            solo_exit_without_server: None,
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
            extract_alias_targets(&parsed_google).expect("targets"),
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

    #[tokio::test]
    async fn the_vpn_domain_of_a_browser_is_blocked_and_reported() {
        let proxy = DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream {
                responses: HashMap::new(),
            }),
        );
        for domain in vigil_core::BROWSER_VPN_DOMAINS {
            assert_eq!(
                rcode(&proxy, &format!("api.{domain}")).await,
                RCODE_NXDOMAIN
            );
        }
        let (counters, events) = proxy.drain_telemetry();
        assert_eq!(counters.bypass_attempts_blocked, 1);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, TamperEventKind::BypassVpnAttempt);
    }

    async fn rcode(proxy: &DnsProxy, domain: &str) -> u16 {
        let query = build_query(20, domain, TYPE_A).expect("query");
        let response = proxy.handle_query(&query, 2_000).await.expect("handle");
        DnsMessage::parse(&response).expect("parse").header.rcode()
    }

    /// An upstream answer that makes `name` an alias of `target`.
    fn alias(name: &str, target: &str) -> (String, Vec<u8>) {
        let mut rdata = Vec::new();
        for label in target.split('.') {
            rdata.push(u8::try_from(label.len()).expect("length"));
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        let query = build_query(1, name, TYPE_A).expect("query");
        let mut message = DnsMessage::parse(&query).expect("parse");
        message.header.flags = 0x8180;
        message.header.ancount = 1;
        message.answers = vec![DnsRecord {
            name: name.to_owned(),
            rtype: TYPE_CNAME,
            rclass: CLASS_IN,
            ttl: 60,
            rdata,
        }];
        (name.to_owned(), message.to_bytes().expect("encode"))
    }

    fn grant(scope: GrantScope, single_use: bool) -> UnlockGrant {
        UnlockGrant {
            grant_id: "grt_1".to_owned(),
            device_id: "dev_1".to_owned(),
            issued_by_moderator_id: "mod_1".to_owned(),
            scope,
            reason: String::new(),
            not_before: 1_000,
            expires_at: 9_000,
            single_use,
        }
    }

    fn proxy_with(policy: PolicyBundle, aliases: &[(&str, &str)]) -> DnsProxy {
        let responses = aliases.iter().map(|(name, to)| alias(name, to)).collect();
        DnsProxy::new(
            policy,
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream { responses }),
        )
        .with_server_host("Vigil.Example.Test")
    }

    async fn assert_rcodes(proxy: &DnsProxy, expected: &[(&str, u16)]) {
        for (domain, code) in expected {
            assert_eq!(rcode(proxy, domain).await, *code, "{domain}");
        }
    }

    #[tokio::test]
    async fn the_category_list_blocks_names_subdomains_and_aliases() {
        let mut builder = BlocklistBuilder::new();
        for (pattern, category) in [
            ("exact.test", "adult"),
            ("*.wild.test", "adult"),
            ("docs.rs", "adult"),
            ("games.test", "gaming"),
        ] {
            builder.add_rule(pattern, category).expect("rule");
        }
        let list = Blocklist::parse(builder.build().expect("build")).expect("parse");
        let mut policy = make_policy();
        policy.categories.list_bundle_sha256 = Some(list.view().payload_sha256_hex());
        let proxy = proxy_with(
            policy.clone(),
            &[
                ("alias.test", "cdn.wild.test"),
                ("harmless.test", "other.test"),
            ],
        );
        proxy.set_lists(PolicyLists {
            categories: Some(Arc::new(list)),
            known_sites: None,
        });

        assert_rcodes(
            &proxy,
            &[
                ("exact.test", RCODE_NXDOMAIN),
                ("sub.exact.test", RCODE_NOERROR),
                ("wild.test", RCODE_NXDOMAIN),
                ("a.b.WILD.test", RCODE_NXDOMAIN),
                ("alias.test", RCODE_NXDOMAIN),
                ("harmless.test", RCODE_NOERROR),
                ("docs.rs", RCODE_NOERROR),
                ("games.test", RCODE_NOERROR),
                ("undecided.test", RCODE_NOERROR),
            ],
        )
        .await;
        assert_eq!(proxy.drain_telemetry().0.dns_blocked, 4);

        proxy.update_grants(vec![grant(
            GrantScope::AllowDomain("wild.test".to_owned()),
            false,
        )]);
        assert_rcodes(
            &proxy,
            &[("wild.test", RCODE_NOERROR), ("exact.test", RCODE_NXDOMAIN)],
        )
        .await;
        proxy.update_grants(vec![grant(GrantScope::PauseFiltering, true)]);
        assert_rcodes(
            &proxy,
            &[("exact.test", RCODE_NOERROR), ("alias.test", RCODE_NOERROR)],
        )
        .await;
    }

    #[tokio::test]
    async fn a_missing_category_list_blocks_all_but_what_is_decided_and_the_server() {
        let mut policy = make_policy();
        policy.categories.list_bundle_sha256 = Some("0".repeat(64));
        let aliases = [
            ("vigil.example.test", "edge.hosting.test"),
            ("docs.rs", "edge.hosting.test"),
            ("www.988lifeline.org", "edge.hosting.test"),
            ("lookalike.test", "988lifeline.org"),
        ];
        let proxy = proxy_with(policy.clone(), &aliases);
        assert_rcodes(
            &proxy,
            &[
                ("undecided.test", RCODE_NXDOMAIN),
                ("vigil.example.test", RCODE_NOERROR),
                ("sub.vigil.example.test", RCODE_NXDOMAIN),
                ("edge.hosting.test", RCODE_NXDOMAIN),
                ("docs.rs", RCODE_NXDOMAIN),
                ("other.docs.rs", RCODE_NXDOMAIN),
                // Places to get help, and names that only look like one.
                ("988lifeline.org", RCODE_NOERROR),
                ("www.988lifeline.org", RCODE_NOERROR),
                ("not988lifeline.org", RCODE_NXDOMAIN),
                ("988lifeline.org.example.test", RCODE_NXDOMAIN),
                ("lookalike.test", RCODE_NXDOMAIN),
                ("dns.gamcare.org.uk", RCODE_NXDOMAIN),
                ("nofap.com", RCODE_NXDOMAIN),
                ("nhs.uk", RCODE_NXDOMAIN),
            ],
        )
        .await;

        policy.domains.deny = vec!["edge.hosting.test".to_owned()];
        proxy.update_policy(policy.clone(), Vec::new(), PolicyLists::default());
        assert_eq!(rcode(&proxy, "vigil.example.test").await, RCODE_NXDOMAIN);
        assert_eq!(rcode(&proxy, "www.988lifeline.org").await, RCODE_NXDOMAIN);
        policy.domains.deny = vec!["988lifeline.org".to_owned()];
        proxy.update_policy(policy.clone(), Vec::new(), PolicyLists::default());
        assert_eq!(rcode(&proxy, "988lifeline.org").await, RCODE_NXDOMAIN);
        policy.domains.deny = vec!["vigil.example.test".to_owned()];
        proxy.update_policy(policy.clone(), Vec::new(), PolicyLists::default());
        assert_eq!(rcode(&proxy, "vigil.example.test").await, RCODE_NXDOMAIN);

        policy.categories.list_bundle_sha256 = None;
        proxy.update_policy(policy, Vec::new(), PolicyLists::default());
        assert_eq!(rcode(&proxy, "undecided.test").await, RCODE_NOERROR);
    }

    #[tokio::test]
    async fn a_missing_category_list_does_not_make_the_daemon_use_up_a_grant() {
        let mut policy = make_policy();
        policy.categories.list_bundle_sha256 = Some("0".repeat(64));
        let proxy = Arc::new(proxy_with(policy, &[]));
        let pause = grant(GrantScope::PauseFiltering, true);
        proxy.update_grants(vec![pause.clone()]);
        let address = "127.0.0.1:0".parse().expect("address");
        let (_, task) = Arc::clone(&proxy)
            .bind_and_serve(address)
            .await
            .expect("bind");
        assert!(proxy.answers_queries().await);
        assert_eq!(rcode(&proxy, "vigil.example.test").await, RCODE_NOERROR);
        task.abort();

        let later = ClockHealth::Verified { trusted_now: 8_000 };
        proxy.set_clock_health(later);
        assert_eq!(rcode(&proxy, "undecided.test").await, RCODE_NOERROR);
        assert!(proxy.grant_ledger().permits(&pause, 8_000));
    }

    struct SilentUpstream;
    #[async_trait]
    impl UpstreamResolver for SilentUpstream {
        async fn forward(&self, _query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
            std::future::pending().await
        }
    }

    struct RawUpstream(HashMap<String, Vec<u8>>);
    #[async_trait]
    impl UpstreamResolver for RawUpstream {
        async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
            let q = parse_query(query)?;
            Ok(self.0.get(&q.name).cloned().unwrap_or_default())
        }
    }

    type ScriptedPacket = std::io::Result<Option<(Vec<u8>, SocketAddr)>>;

    struct ScriptedPacketIo {
        inbound: Mutex<std::collections::VecDeque<ScriptedPacket>>,
        outbound: Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        done: tokio::sync::Notify,
    }

    #[async_trait]
    impl PacketIo for ScriptedPacketIo {
        async fn recv_packet(
            &self,
            buf: &mut [u8],
        ) -> std::io::Result<Option<(usize, SocketAddr)>> {
            let next = self.inbound.lock().expect("inbound lock").pop_front();
            match next {
                Some(Ok(Some((data, peer)))) => {
                    let len = data.len().min(buf.len());
                    buf[..len].copy_from_slice(&data[..len]);
                    Ok(Some((len, peer)))
                }
                Some(Ok(None)) | None => Ok(None),
                Some(Err(err)) => Err(err),
            }
        }

        async fn send_packet(&self, buf: &[u8], peer: SocketAddr) -> std::io::Result<usize> {
            self.outbound
                .lock()
                .expect("outbound lock")
                .push((buf.to_vec(), peer));
            self.done.notify_waiters();
            Ok(buf.len())
        }
    }

    #[tokio::test]
    async fn packet_loop_recovers_from_transient_socket_errors_and_drops_oversized_packets() {
        let peer: SocketAddr = "127.0.0.1:54321".parse().expect("peer");
        let valid_query = build_query(77, "docs.rs", TYPE_A).expect("query");
        let oversized = vec![0u8; MAX_DNS_MESSAGE_LEN + 1];

        let io = Arc::new(ScriptedPacketIo {
            inbound: Mutex::new(std::collections::VecDeque::from([
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "transient icmp unreachable",
                )),
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "interrupted recv",
                )),
                Ok(Some((oversized, peer))),
                Ok(Some((valid_query, peer))),
                Ok(None),
            ])),
            outbound: Mutex::new(Vec::new()),
            done: tokio::sync::Notify::new(),
        });

        let proxy = Arc::new(DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(TestUpstream {
                responses: HashMap::new(),
            }),
        ));

        let notified = io.done.notified();
        let handle = Arc::clone(&proxy).spawn_packet_loop(Arc::clone(&io), 2);
        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("query answered after transient socket errors");
        handle.await.expect("packet loop finished cleanly");

        let sent = io.outbound.lock().expect("outbound lock");
        assert_eq!(sent.len(), 1);
        let parsed = DnsMessage::parse(&sent[0].0).expect("parse answer");
        assert_eq!(parsed.header.id, 77);
        assert_eq!(parsed.header.rcode(), RCODE_NOERROR);
    }

    #[tokio::test]
    async fn a_busy_proxy_drops_further_queries_and_still_answers_its_probe() {
        let peer: SocketAddr = "127.0.0.1:54321".parse().expect("peer");
        let proxy = Arc::new(DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(SilentUpstream),
        ));
        let packets = [
            build_query(1, "docs.rs", TYPE_A).expect("waits for upstream"),
            build_query(2, "blocked.example.test", TYPE_A).expect("no permit left"),
            build_query(3, &proxy.probe.name, TYPE_A).expect("probe"),
        ];
        let io = Arc::new(ScriptedPacketIo {
            inbound: Mutex::new(
                packets
                    .into_iter()
                    .map(|packet| Ok(Some((packet, peer))))
                    .collect(),
            ),
            outbound: Mutex::new(Vec::new()),
            done: tokio::sync::Notify::new(),
        });
        Arc::clone(&proxy)
            .spawn_packet_loop(Arc::clone(&io), 1)
            .await
            .expect("the loop ends with the script");
        tokio::task::yield_now().await;

        let sent = io.outbound.lock().expect("outbound lock");
        let answered: Vec<u16> = sent
            .iter()
            .map(|(packet, _)| DnsMessage::parse(packet).expect("answer").header.id)
            .collect();
        assert_eq!(answered, [3]);
    }

    #[tokio::test]
    async fn cname_to_antibypass_domain_and_malformed_upstream_packets_fail_closed() {
        let mut cname_doh_rdata = Vec::new();
        for label in ["dns", "google"] {
            cname_doh_rdata.push(u8::try_from(label.len()).expect("len"));
            cname_doh_rdata.extend_from_slice(label.as_bytes());
        }
        cname_doh_rdata.push(0);
        let cname_doh = DnsMessage {
            header: DnsHeader {
                id: 21,
                flags: 0x8180,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: "alias-doh.test".to_owned(),
                qtype: TYPE_A,
                qclass: CLASS_IN,
            }],
            answers: vec![DnsRecord {
                name: "alias-doh.test".to_owned(),
                rtype: TYPE_CNAME,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: cname_doh_rdata,
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
        .to_bytes()
        .expect("encode cname doh");

        let mut map = HashMap::new();
        map.insert("alias-doh.test".to_owned(), cname_doh);
        map.insert("corrupt.test".to_owned(), vec![0x00, 0x01, 0x02]);
        let bad_https = DnsMessage {
            header: DnsHeader {
                id: 23,
                flags: 0x8180,
                qdcount: 1,
                ancount: 1,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: "bad-svcb.test".to_owned(),
                qtype: TYPE_HTTPS,
                qclass: CLASS_IN,
            }],
            answers: vec![DnsRecord {
                name: "bad-svcb.test".to_owned(),
                rtype: TYPE_HTTPS,
                rclass: CLASS_IN,
                ttl: 60,
                rdata: vec![0x00], // truncated SVCB rdata
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
        .to_bytes()
        .expect("encode bad https");
        map.insert("bad-svcb.test".to_owned(), bad_https);

        let proxy = DnsProxy::new(
            make_policy(),
            ClockHealth::Verified { trusted_now: 2_000 },
            Arc::new(RawUpstream(map)),
        );

        let q_doh = build_query(21, "alias-doh.test", TYPE_A).expect("q");
        let r_doh = proxy.handle_query(&q_doh, 2_000).await.expect("cname doh");
        assert_eq!(
            DnsMessage::parse(&r_doh).expect("parse").header.rcode(),
            RCODE_NXDOMAIN
        );
        let (_, events) = proxy.drain_telemetry();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, TamperEventKind::BypassDohAttempt);

        let q_corrupt = build_query(22, "corrupt.test", TYPE_A).expect("q");
        assert!(proxy.handle_query(&q_corrupt, 2_000).await.is_err());

        let q_bad_svcb = build_query(23, "bad-svcb.test", TYPE_HTTPS).expect("q");
        assert!(proxy.handle_query(&q_bad_svcb, 2_000).await.is_err());
    }
}
