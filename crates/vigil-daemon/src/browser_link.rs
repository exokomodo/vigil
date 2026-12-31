//! Hands signed grants, the signed policy and the signed time to the browser extension, over a local socket.
//!
//! Browsers start `vigil-browser-helper` for the extension, as the user. It connects here and copies bytes both
//! ways, so the daemon speaks the browsers' own format for this: each message is JSON after its length, in four
//! bytes of the machine's byte order. The extension checks every signature itself, because
//! somebody can take the place of the daemon or of the helper. A signature does not say that a time is recent.
//! The extension says nine things. One is that the use of a single-use grant has begun. Somebody else who says so only
//! ends that grant sooner. Another is whether the user looks at the browser, and what the page is for, such as
//! video. `usage_today`, the usage report and the limits that include websites use that. It does not say which page.
//! The third is the host of a page that somebody opens, and only under a policy that blocks unlisted sites. The daemon
//! answers with [`PageHost`](vigil_core::PageHost), and does not count, log or send the host. It keeps the host only in
//! a learning week, on this device and for its user, if it would be blocked afterwards
//! ([`learning_week`](crate::learning_week)).
//! The fourth is the host of a document whose pictures may have to be hidden, and only under a policy that hides pictures.
//! The daemon answers with [`PictureHost`](vigil_core::PictureHost), and does not count, log, keep or send the host. The
//! fifth is whether the extension follows that rule, for the report about browsers.
//! The sixth is what it recognised, such as a blocked search for adult content, and the seventh whether it says so. The
//! daemon keeps that only if the signed policy asks for it, and never with the name of a site
//! ([`browser_findings`](crate::browser_findings)).
//! It can also ask that the ally gets in touch ([`ally_requests`](crate::ally_requests)).
//! And it can ask the ally for a site that is blocked because nobody listed it, with a reason
//! ([`site_requests`](crate::site_requests)). The daemon does that for one account only.
//! Nothing here is secret from the people who use the computer: any local account can connect.

use std::time::Instant;

use std::collections::BTreeMap;

use serde::Serialize;
use vigil_core::{
    GrantScope, GrantUses, HeartbeatResponse, SignedEnvelope, UnlockGrant, records_use,
};

/// How much of a message the grants may fill. Browsers end the connection over a message above 1 MiB.
const MAX_GRANT_BYTES: usize = 500_000;
/// How much of it the policy may fill.
const MAX_POLICY_BYTES: usize = 500_000;

/// A time that the server signed for this device, as the heartbeat answer has it.
#[derive(Debug, Clone)]
struct SignedTime {
    server_unix_ts: u64,
    latest_policy_version: u64,
    signature: String,
    received: Instant,
}

/// A grant that the extension can do something with.
#[derive(Debug, Clone)]
pub(crate) struct BrowserGrant {
    envelope: SignedEnvelope,
    /// The ID, if one use can end before the grant expires.
    single_use_id: Option<String>,
}

impl BrowserGrant {
    /// `grant` is what `envelope` holds. `None` if no browser has a use for it.
    pub(crate) fn new(grant: &UnlockGrant, envelope: SignedEnvelope) -> Option<Self> {
        let opens_pages = matches!(
            grant.scope,
            GrantScope::AllowDomain(_) | GrantScope::PauseFiltering
        );
        opens_pages.then(|| Self {
            envelope,
            single_use_id: records_use(grant).then(|| grant.grant_id.clone()),
        })
    }

    /// How much of a message it takes, with the end of its use.
    fn length(&self) -> usize {
        // The end is `"":,` and up to 20 digits.
        let id = serde_json::to_vec(&self.single_use_id).map_or(usize::MAX, |json| json.len() + 24);
        serde_json::to_vec(&self.envelope)
            .map_or(usize::MAX, |json| (json.len() + 1).saturating_add(id))
    }
}

/// What the extension gets, again whenever it changes.
#[derive(Debug, Clone, Default)]
pub struct BrowserState {
    /// `None` until the server has answered a heartbeat of this process.
    time: Option<SignedTime>,
    grants: Vec<BrowserGrant>,
    /// The policy in force, for the settings that only a browser can apply. `None` without one, or if it does not
    /// fit in a message.
    policy: Option<SignedEnvelope>,
    /// Whether this device can ask the ally to get in touch.
    asks_ally: bool,
    /// The account that can ask the ally for a site on this device.
    site_asker: Option<u32>,
}

impl BrowserState {
    /// Take over which account can ask the ally for a site. Returns whether that changed.
    pub(crate) fn set_site_asker(&mut self, account: Option<u32>) -> bool {
        std::mem::replace(&mut self.site_asker, account) != account
    }

    /// Take over whether this device can ask the ally to get in touch. Returns whether that changed.
    pub(crate) fn set_asks_ally(&mut self, asks_ally: bool) -> bool {
        std::mem::replace(&mut self.asks_ally, asks_ally) != asks_ally
    }

    /// Take over the time in `answer`, whose signature was checked and whose time the clock accepted.
    pub(crate) fn set_time(&mut self, answer: &HeartbeatResponse) {
        self.time = Some(SignedTime {
            server_unix_ts: answer.server_unix_ts,
            latest_policy_version: answer.latest_policy_version,
            // Verifying ignores space around it, of which a server could send any amount.
            signature: answer.server_time_sig_ed25519.trim().to_owned(),
            received: Instant::now(),
        });
    }

    /// Take over the policy in force. If it is too long for a message, the extension keeps what it had.
    pub(crate) fn set_policy(&mut self, envelope: &SignedEnvelope) {
        let length = serde_json::to_vec(envelope).map_or(usize::MAX, |json| json.len());
        let fits = length <= MAX_POLICY_BYTES;
        if !fits {
            tracing::warn!(length, "the policy is too long for the browser extension");
        }
        self.policy = fits.then(|| envelope.clone());
    }

    /// Take over `grants`, oldest first. If they are too many for one message, the oldest are left out, and the
    /// pages that they open stay blocked.
    pub(crate) fn set_grants(&mut self, mut grants: Vec<BrowserGrant>) {
        let mut room = MAX_GRANT_BYTES;
        let fitting = grants.iter().rev().take_while(|grant| {
            let length = grant.length();
            let fits = length <= room;
            room = room.saturating_sub(length);
            fits
        });
        let left_out = grants.len() - fitting.count();
        if left_out > 0 {
            tracing::warn!(left_out, "too many grants for the browser extension");
        }
        self.grants = grants.split_off(left_out);
    }

    /// The message for `account` with its length before it. Of `uses`, it has those of the grants in it.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if a grant cannot be written as JSON.
    pub fn to_message(&self, uses: &GrantUses, account: u32) -> serde_json::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct BrowserTime<'a> {
            server_unix_ts: u64,
            latest_policy_version: u64,
            server_time_sig_ed25519: &'a str,
            /// How long ago the daemon got it. This is not signed.
            age_secs: u64,
        }
        // Each is a field of its own in the message, so that an extension reads only the ones that it knows.
        #[derive(Serialize)]
        #[allow(clippy::struct_excessive_bools)]
        struct BrowserMessage<'a> {
            time: Option<BrowserTime<'a>>,
            grants: Vec<&'a SignedEnvelope>,
            policy: Option<&'a SignedEnvelope>,
            /// When the use of a single-use grant ends, by grant ID, for those whose use has begun.
            uses: BTreeMap<&'a str, u64>,
            /// That this daemon reads which browser is in front. An older one ends the connection over it.
            reads_front: bool,
            /// That this daemon answers what a host is. An older one ends the connection over it.
            answers_hosts: bool,
            /// That this device can ask the ally to get in touch. An older daemon ends the connection over it.
            asks_ally: bool,
            /// That this account can ask the ally for a site. An older daemon ends the connection over it.
            asks_sites: bool,
            /// That this daemon answers whether a host keeps its pictures, and reads whether the extension hides them.
            /// An older one ends the connection over either.
            answers_pictures: bool,
            /// That this daemon reads what the extension recognised, and whether it says so. An older one ends the
            /// connection over either.
            reads_findings: bool,
        }
        let time = self.time.as_ref().map(|time| BrowserTime {
            server_unix_ts: time.server_unix_ts,
            latest_policy_version: time.latest_policy_version,
            server_time_sig_ed25519: &time.signature,
            age_secs: time.received.elapsed().as_secs(),
        });
        let grants = self.grants.iter().map(|grant| &grant.envelope).collect();
        let ids = self
            .grants
            .iter()
            .filter_map(|g| g.single_use_id.as_deref());
        let uses = ids.filter_map(|id| Some((id, uses.ends_at(id)?))).collect();
        let mut message = vec![0; 4];
        serde_json::to_writer(
            &mut message,
            &BrowserMessage {
                time,
                grants,
                policy: self.policy.as_ref(),
                uses,
                reads_front: true,
                answers_hosts: true,
                asks_ally: self.asks_ally,
                asks_sites: self.site_asker == Some(account),
                answers_pictures: true,
                reads_findings: true,
            },
        )?;
        Ok(with_length(message))
    }
}

/// Write the length of what follows into the first four bytes of `message`.
fn with_length(mut message: Vec<u8>) -> Vec<u8> {
    let length = u32::try_from(message.len() - 4).unwrap_or(u32::MAX);
    message[..4].copy_from_slice(&length.to_ne_bytes());
    message
}

#[cfg(unix)]
mod socket {
    use std::collections::HashMap;
    use std::fs::{self, Permissions};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf, UCred};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinSet;
    use vigil_core::{AppCategory, PageHost, PictureHost};

    use super::{BrowserState, with_length};
    use crate::ally_requests::{AllyAnswer, AllyCall, AllyQuestion, call};
    use crate::browser_findings::{BrowserFinding, SentFinding};
    use crate::dns_proxy::DnsProxy;
    use crate::extension_watch::{BrowserLink, BrowserLinks};
    use crate::site_requests::{self, SiteAnswer, SiteCall, SiteQuestion};

    /// Every profile of a browser that runs has one connection.
    const MAX_CONNECTIONS: usize = 64;
    /// One account cannot take the connections of the others.
    const MAX_CONNECTIONS_PER_ACCOUNT: usize = 16;
    /// The longest message that the extension may send.
    const MAX_REQUEST_BYTES: u32 = 4096;
    /// The longest name that a host can have.
    const MAX_HOST_BYTES: usize = 253;
    /// How many answers wait for the other side to read. The next question is read when there is room again.
    const MAX_WAITING_ANSWERS: usize = 16;
    /// How long the other side may take to read a message.
    const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

    /// Listen at `path`, for every account of this computer. A socket there that nobody listens on any more is
    /// replaced.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the directory is missing or not writable, or if something else is at `path`.
    pub fn listen(path: &Path) -> io::Result<UnixListener> {
        let is_socket = fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_socket());
        if is_socket && std::os::unix::net::UnixStream::connect(path).is_err() {
            fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o666))?;
        Ok(listener)
    }

    /// Send `state` and the uses of its grants to everybody who connects, now and whenever they change, and tell
    /// `proxy` which uses begin. `links` has the open connections, `calls` takes what is asked of the ally,
    /// `site_calls` which sites it is asked for, and `findings` what the extension recognised. Runs until its task is
    /// aborted, which ends the connections too.
    pub async fn serve(
        listener: UnixListener,
        state: watch::Receiver<BrowserState>,
        proxy: Arc<DnsProxy>,
        links: BrowserLinks,
        calls: mpsc::Sender<AllyCall>,
        site_calls: mpsc::Sender<SiteCall>,
        findings: mpsc::Sender<BrowserFinding>,
    ) {
        serve_each(listener, |stream, peer| {
            let state = state.clone();
            let proxy = Arc::clone(&proxy);
            let pid = peer.pid().and_then(|pid| u32::try_from(pid).ok());
            let link = links.open(Path::new("/proc"), pid);
            let caller = Caller {
                account: peer.uid(),
                calls: calls.clone(),
                site_calls: site_calls.clone(),
                findings: findings.clone(),
            };
            async move { attend(stream, state, &proxy, &link, &caller).await }
        })
        .await;
    }

    /// Run `attend` for everybody who connects, side by side, up to a number for each account. Runs until its task is
    /// aborted, which ends the connections too.
    pub(crate) async fn serve_each<F>(
        listener: UnixListener,
        attend: impl Fn(UnixStream, UCred) -> F,
    ) where
        F: Future<Output = io::Result<()>> + Send + 'static,
    {
        // Each task returns the account that it was for.
        let mut connections = JoinSet::new();
        let mut per_account: HashMap<u32, usize> = HashMap::new();
        loop {
            let accepted = listener.accept().await;
            while let Some(ended) = connections.try_join_next() {
                if let Ok(account) = ended {
                    per_account.entry(account).and_modify(|open| *open -= 1);
                }
            }
            per_account.retain(|_, open| *open > 0);
            let stream = match accepted {
                Ok((stream, _)) => stream,
                Err(err) => {
                    // Often too many open files, which passes.
                    tracing::warn!(error = %err, "could not accept a connection");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            // macOS does not say who it was once they have hung up. That must not hold up the others.
            let Ok(peer) = stream.peer_cred() else {
                continue;
            };
            let account = peer.uid();
            let of_account = per_account.get(&account).copied().unwrap_or(0);
            if connections.len() >= MAX_CONNECTIONS || of_account >= MAX_CONNECTIONS_PER_ACCOUNT {
                tracing::debug!("too many connections; refused one");
                continue;
            }
            per_account.insert(account, of_account + 1);
            let attended = attend(stream, peer);
            connections.spawn(async move {
                if let Err(err) = attended.await {
                    tracing::debug!(error = %err, "a connection ended");
                }
                account
            });
        }
    }

    /// The account at the other end, and where its questions for the ally and its findings go.
    struct Caller {
        account: u32,
        calls: mpsc::Sender<AllyCall>,
        site_calls: mpsc::Sender<SiteCall>,
        findings: mpsc::Sender<BrowserFinding>,
    }

    async fn attend(
        stream: UnixStream,
        state: watch::Receiver<BrowserState>,
        proxy: &DnsProxy,
        link: &BrowserLink,
        caller: &Caller,
    ) -> io::Result<()> {
        let (requests, messages) = stream.into_split();
        let (answer, answers) = mpsc::channel(MAX_WAITING_ANSWERS);
        tokio::select! {
            ended = send_messages(messages, state, answers, proxy, caller.account) => ended,
            ended = take_requests(requests, answer, proxy, link, caller) => ended,
        }
    }

    async fn send(messages: &mut OwnedWriteHalf, message: &[u8]) -> io::Result<()> {
        tokio::time::timeout(WRITE_TIMEOUT, messages.write_all(message)).await?
    }

    /// Sends the state now and whenever it changes, and `answers` in between.
    async fn send_messages(
        mut messages: OwnedWriteHalf,
        mut state: watch::Receiver<BrowserState>,
        mut answers: mpsc::Receiver<Vec<u8>>,
        proxy: &DnsProxy,
        account: u32,
    ) -> io::Result<()> {
        let mut uses = proxy.grant_ledger().uses();
        loop {
            // Copied, because the agent waits while they are borrowed.
            let latest = state.borrow_and_update().clone();
            let latest_uses = uses.borrow_and_update().clone();
            let message = latest.to_message(&latest_uses, account)?;
            send(&mut messages, &message).await?;
            let changed = loop {
                tokio::select! {
                    changed = state.changed() => break changed,
                    changed = uses.changed() => break changed,
                    Some(answer) = answers.recv() => send(&mut messages, &answer).await?,
                }
            };
            if changed.is_err() {
                return Ok(());
            }
        }
    }

    /// What the extension says.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BrowserRequest {
        Use {
            /// The ID of a single-use grant that it has begun to use.
            #[serde(rename = "use")]
            begun: String,
            /// When that use ends.
            until: u64,
        },
        Front {
            /// What the page that the user looks at is for, or `None` if they do not look at the browser. The
            /// attribute makes serde refuse a message without it.
            #[serde(deserialize_with = "Option::deserialize")]
            front: Option<AppCategory>,
        },
        Host {
            /// The host of a page that somebody opens. It is answered and then forgotten, except in a learning week.
            host: String,
        },
        Ally {
            /// Whether to ask the ally to get in touch, or only what became of that.
            ally: AllyQuestion,
        },
        AskSite {
            /// The site to ask the ally for.
            ask_site: AskedSite,
        },
        SiteStatus {
            /// The host whose site was asked for, to hear what became of that.
            site_status: String,
        },
        Pictures {
            /// The host of a document that somebody opens, also in a frame. It is answered and then forgotten.
            document: String,
        },
        HidesPictures {
            /// Whether this browser hides pictures on unknown sites, because the policy in force says so.
            hides_pictures: bool,
        },
        Finding {
            /// What this browser recognised. Only the few labels of it are read.
            finding: SentFinding,
        },
        ReportsFindings {
            /// Whether this browser says what it recognises, because the policy in force asks for it.
            reports_findings: bool,
        },
    }

    /// A site that the person asks for, after a press of the button on the block page.
    #[derive(Deserialize)]
    struct AskedSite {
        /// The host that was blocked.
        host: String,
        /// The person's own words.
        reason: String,
    }

    /// What became of a request for a site.
    #[derive(Serialize)]
    struct SiteMessage {
        asked_site: SiteAnswer,
    }

    /// What became of the request to the ally.
    #[derive(Serialize)]
    struct AllyMessage {
        ally: AllyAnswer,
    }

    /// What a page at `host` may do. This is not signed, so the extension may only block because of it.
    #[derive(Serialize)]
    struct HostAnswer<'a> {
        host: &'a str,
        /// `None` if the policy does not block unlisted sites.
        page: Option<PageHost>,
    }

    /// Whether a document at `host` keeps its pictures. This is not signed either.
    #[derive(Serialize)]
    struct PictureAnswer<'a> {
        host: &'a str,
        /// `None` if the policy hides no pictures.
        pictures: Option<PictureHost>,
    }

    /// `answer` with its length before it.
    fn to_message(answer: &impl Serialize) -> serde_json::Result<Vec<u8>> {
        let mut message = vec![0; 4];
        serde_json::to_writer(&mut message, answer)?;
        Ok(with_length(message))
    }

    /// Sends the `answer` when it is there. The server may take a while, and pages wait for what their hosts are. Returns
    /// whether anybody still listens.
    async fn answer_later<A: Serialize + Send>(
        answers: &mpsc::Sender<Vec<u8>>,
        answer: impl Future<Output = A> + Send + 'static,
    ) -> bool {
        let Ok(room) = answers.clone().reserve_owned().await else {
            return false;
        };
        tokio::spawn(async move {
            if let Ok(message) = to_message(&answer.await) {
                room.send(message);
            }
        });
        true
    }

    impl Caller {
        async fn answer_about_site(
            &self,
            answers: &mpsc::Sender<Vec<u8>>,
            question: SiteQuestion,
        ) -> bool {
            let answer = site_requests::call(&self.site_calls, self.account, question);
            let message = async {
                SiteMessage {
                    asked_site: answer.await,
                }
            };
            answer_later(answers, message).await
        }
    }

    /// Runs until the browser hangs up, or sends something else.
    async fn take_requests(
        mut requests: OwnedReadHalf,
        answers: mpsc::Sender<Vec<u8>>,
        proxy: &DnsProxy,
        link: &BrowserLink,
        caller: &Caller,
    ) -> io::Result<()> {
        loop {
            let mut length = [0; 4];
            requests.read_exact(&mut length).await?;
            let length = u32::from_ne_bytes(length);
            if length > MAX_REQUEST_BYTES {
                return Err(io::Error::other("the message is too long"));
            }
            let mut json = vec![0; length as usize];
            requests.read_exact(&mut json).await?;
            let answer = match serde_json::from_slice(&json)? {
                BrowserRequest::Use { begun, until } => {
                    if !proxy.begun_in_browser(&begun, until) {
                        tracing::debug!("the use of a grant in a browser was not recorded");
                    }
                    continue;
                }
                BrowserRequest::Front { front } => {
                    link.set_front(front, Instant::now());
                    continue;
                }
                BrowserRequest::HidesPictures { hides_pictures } => {
                    link.set_hides_pictures(hides_pictures);
                    continue;
                }
                BrowserRequest::ReportsFindings { reports_findings } => {
                    link.set_reports_findings(reports_findings);
                    continue;
                }
                BrowserRequest::Finding { finding } => {
                    if let Some(finding) = finding.known() {
                        if caller.findings.send(finding).await.is_err() {
                            return Ok(());
                        }
                    } else {
                        // It is lost, so nobody may say that this browser reports what it recognises.
                        link.set_reports_findings(false);
                        tracing::warn!("a browser sent a finding that this version cannot read");
                    }
                    continue;
                }
                BrowserRequest::Host { host } | BrowserRequest::Pictures { document: host }
                    if host.len() > MAX_HOST_BYTES =>
                {
                    return Err(io::Error::other("the name of the host is too long"));
                }
                BrowserRequest::AskSite {
                    ask_site: AskedSite { host, .. },
                }
                | BrowserRequest::SiteStatus { site_status: host }
                    if host.len() > MAX_HOST_BYTES =>
                {
                    return Err(io::Error::other("the name of the host is too long"));
                }
                BrowserRequest::Host { host } => {
                    let page = proxy.page_host(&host);
                    to_message(&HostAnswer { host: &host, page })?
                }
                BrowserRequest::Ally { ally } => {
                    let answer = call(&caller.calls, caller.account, ally);
                    let message = async { AllyMessage { ally: answer.await } };
                    if answer_later(&answers, message).await {
                        continue;
                    }
                    return Ok(());
                }
                BrowserRequest::AskSite {
                    ask_site: AskedSite { host, reason },
                } => {
                    let question = SiteQuestion::Ask { host, reason };
                    if caller.answer_about_site(&answers, question).await {
                        continue;
                    }
                    return Ok(());
                }
                BrowserRequest::SiteStatus { site_status } => {
                    let question = SiteQuestion::Status(site_status);
                    if caller.answer_about_site(&answers, question).await {
                        continue;
                    }
                    return Ok(());
                }
                BrowserRequest::Pictures { document: host } => {
                    let pictures = proxy.pictures_at(&host);
                    to_message(&PictureAnswer {
                        host: &host,
                        pictures,
                    })?
                }
            };
            if answers.send(answer).await.is_err() {
                return Ok(());
            }
        }
    }
}

#[cfg(unix)]
pub(crate) use socket::serve_each;
#[cfg(unix)]
pub use socket::{listen, serve};

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(length: usize) -> BrowserGrant {
        BrowserGrant {
            envelope: SignedEnvelope {
                payload_jcs: "x".repeat(length),
                moderator_key_id: String::new(),
                signature_ed25519: String::new(),
            },
            single_use_id: None,
        }
    }

    #[test]
    fn grants_that_do_not_fit_in_a_message_are_left_out_from_the_oldest_on() {
        let mut state = BrowserState::default();
        state.set_grants(vec![
            envelope(1),
            envelope(MAX_GRANT_BYTES / 2),
            envelope(MAX_GRANT_BYTES / 2),
            envelope(2),
        ]);
        let lengths: Vec<_> = state
            .grants
            .iter()
            .map(|g| g.envelope.payload_jcs.len())
            .collect();
        assert_eq!(lengths, [MAX_GRANT_BYTES / 2, 2]);
        state.set_grants(vec![envelope(3), envelope(4)]);
        assert_eq!(state.grants.len(), 2);
        state.set_grants(vec![envelope(MAX_GRANT_BYTES)]);
        assert_eq!(state.grants.len(), 0);
    }

    #[test]
    fn a_message_has_its_length_before_it_and_stays_below_what_browsers_take() {
        let mut state = BrowserState::default();
        state.set_grants(vec![envelope(MAX_GRANT_BYTES - 1_000)]);
        assert_eq!(state.grants.len(), 1);
        state.set_policy(&envelope(MAX_POLICY_BYTES - 1_000).envelope);
        assert!(state.policy.is_some());
        let message = state.to_message(&GrantUses::default(), 0).expect("message");
        let (length, json) = message.split_at(4);
        let length = u32::from_ne_bytes(length.try_into().expect("four bytes"));
        assert_eq!(length as usize, json.len());
        assert!(json.len() < 1024 * 1024);
        let json: serde_json::Value = serde_json::from_slice(json).expect("json");
        assert_eq!(json["time"], serde_json::Value::Null);

        state.set_policy(&envelope(MAX_POLICY_BYTES).envelope);
        assert!(state.policy.is_none());
    }
}
