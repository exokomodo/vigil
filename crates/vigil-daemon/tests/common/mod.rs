//! A real server, two moderators with one user, and a connection to the server that can be broken.

#[path = "../../../vigil-server/tests/cosigned/mod.rs"]
pub mod cosigned;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vigil_core::{
    GrantScope, ModeratorKeypair, PolicyBundle, ReleaseGrant, ReleaseKeyHolders, ServerKeypair,
    SignedEnvelope, StarterProfileKind, UnlockGrant, build_starter_policy, sign_grant, sign_policy,
};
use vigil_daemon::{
    DaemonAgent, DaemonError, DnsProxyError, EnrollOptions, InMemoryFirewallBackend,
    NftablesConfig, StateError, StateStore, UpstreamResolver,
};
use vigil_server::clock::{ManualServerClock, ServerClock as _};
use vigil_server::db::{
    AccessRequestRecord, Database, DeviceRecord, PolicyRecord, UnlockGrantRecord,
};
use vigil_server::deadman::{spawn_deadman_scheduler, update_gap_ledger};
use vigil_server::keys::{KeySource, open_database};
use vigil_server::notify::AlertDispatcher;
use vigil_server::{AppState, generate_master_key, spawn_http_server};

pub const T0: u64 = 1_797_600_000;

/// How often the server's scheduler runs. Tests do not run it, so it is long enough that a server
/// counts as running between its start and [`World::restart_server`].
const SWEEP: std::time::Duration = std::time::Duration::from_hours(1);

/// Reading of the device's monotonic clock at enrollment.
pub const UPTIME: u64 = 100;

pub const ALLY: &str = "mod_ally";
pub const COSIGNER: &str = "mod_cosigner";
pub const USER: &str = "usr_sam";

pub fn random() -> String {
    Uuid::new_v4().simple().to_string()
}

pub struct NoUpstream;

#[async_trait]
impl UpstreamResolver for NoUpstream {
    async fn forward(&self, query: &[u8]) -> Result<Vec<u8>, DnsProxyError> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Ok(answer)
    }
}

/// What happens to requests on their way to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Up,
    /// Nothing listens, as when the server is stopped.
    Down,
    /// The server gets the request, and its answer is lost.
    LosesAnswers,
    /// Only `/api/v1/events` cannot be reached.
    LosesEvents,
    /// Only the answers from `/api/v1/events` are lost.
    LosesEventAnswers,
    /// Only the notices of a person who leaves alone do not arrive.
    LosesExitNotices,
    /// Only the receipts for them are lost.
    LosesExitReceipts,
    /// The server is from before it read exits.
    HidesSoloExits,
    /// The server is from before it read the versions of browsers.
    HidesBrowserVersions,
    /// The server is from before it read whether grants for one use were used.
    HidesGrantUses,
    /// The server is from before it read requests to get in touch.
    HidesAllyRequests,
    /// The server is from before it read reports about denied apps.
    HidesDeniedApps,
    /// The server is from before it read reports about connections without a site name.
    HidesUnnamedConnections,
    /// The server is from before it signed its whole answers.
    HidesAnswerSignature,
    /// Something in the server's answers is changed.
    ChangesAnswers,
    /// Every heartbeat gets the answer of the last one before this.
    RepeatsHeartbeatAnswer,
}

/// Forwards connections from `listener` to `server` until the link goes down.
async fn relay(listener: TcpListener, server: SocketAddr, link: watch::Receiver<Link>) {
    let last_answer = Arc::new(Mutex::new(Vec::new()));
    loop {
        let Ok((client, _)) = listener.accept().await else {
            return;
        };
        let Ok(upstream) = TcpStream::connect(server).await else {
            return;
        };
        tokio::spawn(forward(
            client,
            upstream,
            link.clone(),
            Arc::clone(&last_answer),
        ));
    }
}

/// Give a field in `answer` a name that nobody knows, of the same length.
fn rename_field<const N: usize>(answer: &mut [u8], field: &[u8; N], unknown: &[u8; N]) {
    let start = answer.windows(field.len()).position(|part| part == field);
    if let Some(start) = start {
        answer[start..start + field.len()].copy_from_slice(unknown);
    }
}

async fn forward(
    mut client: TcpStream,
    mut server: TcpStream,
    link: watch::Receiver<Link>,
    last_answer: Arc<Mutex<Vec<u8>>>,
) {
    let mut changes = link.clone();
    let mut down = std::pin::pin!(async move {
        let _ = changes.wait_for(|link| *link == Link::Down).await.is_ok();
    });
    // The daemon makes one connection for each request.
    let mut for_events = false;
    let mut for_heartbeat = false;
    let mut for_exit = false;
    let (mut request, mut answer) = (vec![0; 65_536], vec![0; 65_536]);
    loop {
        tokio::select! {
            () = &mut down => return,
            read = client.read(&mut request) => {
                let Ok(n @ 1..) = read else { return };
                for_events |= request[..n].starts_with(b"POST /api/v1/events");
                for_heartbeat |= request[..n].starts_with(b"POST /api/v1/heartbeat");
                for_exit |= request[..n].starts_with(b"POST /api/v1/solo-exit");
                let lost = match *link.borrow() {
                    Link::LosesEvents => for_events,
                    Link::LosesExitNotices => for_exit,
                    _ => false,
                };
                if lost || server.write_all(&request[..n]).await.is_err() {
                    return;
                }
            }
            read = server.read(&mut answer) => {
                let Ok(mut n @ 1..) = read else { return };
                let now = *link.borrow();
                if now == Link::HidesBrowserVersions {
                    rename_field(&mut answer[..n], b"reads_browser_versions", b"unknown_field_of_later");
                }
                if now == Link::HidesGrantUses {
                    rename_field(&mut answer[..n], b"reads_grant_uses", b"unknown_of_later");
                }
                if now == Link::HidesSoloExits {
                    rename_field(&mut answer[..n], b"reads_solo_exits", b"unknown_of_later");
                }
                if now == Link::HidesDeniedApps {
                    rename_field(&mut answer[..n], b"reads_denied_app_reports", b"unknown_field_of_a_later");
                }
                if now == Link::HidesUnnamedConnections {
                    rename_field(&mut answer[..n], b"reads_unnamed_connections", b"unknown_field_of_a_later1");
                }
                if now == Link::HidesAllyRequests {
                    rename_field(&mut answer[..n], b"reads_ally_requests", b"unknown_field_later");
                }
                if matches!(
                    now,
                    Link::HidesSoloExits
                        | Link::HidesBrowserVersions
                        | Link::HidesGrantUses
                        | Link::HidesAllyRequests
                        | Link::HidesDeniedApps
                        | Link::HidesUnnamedConnections
                        | Link::HidesAnswerSignature
                ) {
                    rename_field(&mut answer[..n], b"answer_sig_ed25519", b"unknown_field_late");
                }
                if now == Link::ChangesAnswers {
                    rename_field(&mut answer[..n], b"reads_category_reports", b"unknown_field_of_later");
                }
                if for_heartbeat {
                    let mut last = last_answer.lock().expect("last answer");
                    if now == Link::RepeatsHeartbeatAnswer {
                        n = last.len();
                        answer[..n].copy_from_slice(&last);
                    } else {
                        last.clear();
                        last.extend_from_slice(&answer[..n]);
                    }
                }
                let lost = match *link.borrow() {
                    Link::LosesAnswers => true,
                    Link::LosesEventAnswers => for_events,
                    Link::LosesExitReceipts => for_exit,
                    _ => false,
                };
                if lost || client.write_all(&answer[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Whether [`World`] keeps the port of a link that is down, so that no other test gets it. macOS does not
/// refuse a connection to a port that is bound and does not listen, but lets it wait until it times out.
/// A link that is down must refuse, so there the port is given back and bound again later.
const KEEPS_PORT: bool = !cfg!(target_os = "macos");

/// Takes the port of `address` without listening yet.
fn hold_port(address: SocketAddr) -> TcpSocket {
    let socket = TcpSocket::new_v4().expect("socket");
    // As `TcpListener::bind` does, so that connections that have just ended do not stand in the way. On
    // Windows the option would let another program take the port.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true).expect("reuse the address");
    socket.bind(address).expect("keep the port of the link");
    socket
}

pub struct World {
    pub state: Arc<AppState>,
    pub clock: Arc<ManualServerClock>,
    pub moderator: ModeratorKeypair,
    /// Signs releases together with `moderator`.
    pub cosigner: ModeratorKeypair,
    pub firewall: Arc<InMemoryFirewallBackend>,
    /// Path of the compiled list that daemons started from now on use. No such file exists at first.
    pub category_list: PathBuf,
    /// Directory of the account files that daemons started from now on read. There are none at first.
    pub etc: PathBuf,
    server: SocketAddr,
    server_task: JoinHandle<()>,
    link_addr: SocketAddr,
    link: watch::Sender<Link>,
    link_task: Option<JoinHandle<()>>,
    /// The port of a link that is down, with [`KEEPS_PORT`].
    link_port: Option<TcpSocket>,
    /// The database and key file of a server that can be restarted.
    files: Option<(PathBuf, PathBuf)>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.server_task.abort();
        if let Some(task) = &self.link_task {
            task.abort();
        }
    }
}

impl World {
    pub async fn new() -> Self {
        let db = Database::open_in_memory(generate_master_key()).expect("db");
        Self::with_database(db, ServerKeypair::generate(), None).await
    }

    /// A server on `db` and its key file `keys`, as `vigil-server` runs, that [`Self::restart_server`]
    /// can stop and start again.
    pub async fn on_disk(db: &Path, keys: &Path) -> Self {
        let (database, keypair) =
            open_database(db, &KeySource::File(keys.to_owned()), T0).expect("open database");
        let files = Some((db.to_owned(), keys.to_owned()));
        let world = Self::with_database(database, keypair, files).await;
        spawn_deadman_scheduler(Arc::clone(&world.state), SWEEP).abort();
        world
    }

    async fn with_database(
        db: Database,
        keypair: ServerKeypair,
        files: Option<(PathBuf, PathBuf)>,
    ) -> Self {
        let [moderator, cosigner] = [ALLY, COSIGNER].map(|id| {
            let keypair = ModeratorKeypair::generate();
            let key = keypair.public_key();
            db.create_moderator(id, id, id, &random(), &key.to_base64url(), key.key_id(), T0)
                .expect("moderator");
            keypair
        });
        db.create_user_with_primary(USER, USER, None, ALLY, T0)
            .expect("user");
        db.assign_moderator(COSIGNER, USER, "quorum_cosigner", T0)
            .expect("assign");
        let clock = Arc::new(ManualServerClock::new(T0));
        let state = Arc::new(AppState::with_components(
            db,
            keypair,
            clock.clone(),
            AlertDispatcher::new(),
        ));
        let loopback = "127.0.0.1:0".parse().expect("address");
        let (server, server_task) = spawn_http_server(Arc::clone(&state), loopback)
            .await
            .expect("server");
        let listener = TcpListener::bind(loopback).await.expect("link");
        let link_addr = listener.local_addr().expect("address");
        let (link, _) = watch::channel(Link::Up);
        let mut world = Self {
            state,
            clock,
            moderator,
            cosigner,
            firewall: Arc::new(InMemoryFirewallBackend::new()),
            category_list: PathBuf::new(),
            etc: PathBuf::new(),
            server,
            server_task,
            link_addr,
            link,
            link_task: None,
            link_port: None,
            files,
        };
        world.link_task = Some(world.serve_link(listener));
        world
    }

    /// Stop the server for `secs` right after its scheduler ran, then start another one on the same
    /// database and key file, as after a crash. The daemon reaches it at the same address.
    pub async fn restart_server(&mut self, secs: u64) {
        update_gap_ledger(&self.state, SWEEP).expect("ledger");
        let link = *self.link.borrow();
        self.set_link(Link::Down).await;
        self.server_task.abort();
        let _ = (&mut self.server_task).await;
        self.clock.advance(secs);
        self.start_server_on(&self.files.clone().expect("a server on disk"))
            .await;
        self.set_link(link).await;
    }

    /// Start a server on `files`, a database and its key file, in place of the running one.
    pub async fn start_server_on(&mut self, (db, keys): &(PathBuf, PathBuf)) {
        self.server_task.abort();
        let (database, keypair) =
            open_database(db, &KeySource::File(keys.clone()), self.clock.now_unix_ts())
                .expect("reopen database");
        self.state = Arc::new(AppState::with_components(
            database,
            keypair,
            self.clock.clone(),
            AlertDispatcher::new(),
        ));
        spawn_deadman_scheduler(Arc::clone(&self.state), SWEEP).abort();
        let loopback = "127.0.0.1:0".parse().expect("address");
        (self.server, self.server_task) = spawn_http_server(Arc::clone(&self.state), loopback)
            .await
            .expect("server");
        self.files = Some((db.clone(), keys.clone()));
        if self.link_task.is_some() {
            self.set_link(Link::Down).await;
            self.set_link(Link::Up).await;
        }
    }

    fn serve_link(&self, listener: TcpListener) -> JoinHandle<()> {
        tokio::spawn(relay(listener, self.server, self.link.subscribe()))
    }

    pub async fn set_link(&mut self, link: Link) {
        self.link.send_replace(link);
        if link == Link::Down {
            if let Some(task) = self.link_task.take() {
                task.abort();
                let _ = task.await;
                self.link_port = KEEPS_PORT.then(|| hold_port(self.link_addr));
            }
        } else if self.link_task.is_none() {
            let port = self.link_port.take();
            let port = port.unwrap_or_else(|| hold_port(self.link_addr));
            let listener = port.listen(1024).expect("link");
            self.link_task = Some(self.serve_link(listener));
        }
    }

    pub fn publish_policy(&self, version: u64) {
        self.publish_policy_signed_by(version, &self.moderator);
    }

    pub fn publish_policy_signed_by(&self, version: u64, signer: &ModeratorKeypair) {
        let policy = PolicyBundle {
            policy_version: version,
            ..build_starter_policy(StarterProfileKind::Standard, "pol", USER, None, T0, 10)
        };
        self.store_policy(&policy, signer);
    }

    pub fn store_policy(&self, policy: &PolicyBundle, signer: &ModeratorKeypair) {
        let version = policy.policy_version;
        let envelope = sign_policy(policy, signer).expect("sign");
        self.state
            .db
            .insert_policy(&PolicyRecord {
                id: format!("pol_{version}"),
                user_id: USER.to_owned(),
                device_id: None,
                version,
                payload_jcs: envelope.payload_jcs,
                payload_sha256: String::new(),
                // The server relays only what claims to come from the pinned key, whoever signed it.
                moderator_key_id: self.moderator.key_id().to_owned(),
                signature_b64: envelope.signature_ed25519,
                created_at: T0,
            })
            .expect("policy");
    }

    /// Store a grant on the server, as if the moderator had sent it.
    pub fn grant(&self, device_id: &str, id: &str, scope: GrantScope) {
        let grant = Self::unsigned_grant(device_id, id, scope);
        let envelope = sign_grant(&grant, &self.moderator).expect("sign");
        self.store_grant(grant, envelope);
    }

    pub fn unsigned_grant(device_id: &str, id: &str, scope: GrantScope) -> UnlockGrant {
        UnlockGrant {
            grant_id: id.to_owned(),
            device_id: device_id.to_owned(),
            issued_by_moderator_id: ALLY.to_owned(),
            scope,
            reason: String::new(),
            not_before: T0,
            expires_at: T0 + 100_000,
            single_use: false,
        }
    }

    /// Store `envelope` as the signed form of `grant`, whether it is or not.
    pub fn store_grant(&self, grant: UnlockGrant, envelope: SignedEnvelope) {
        let record = Self::grant_record(grant, envelope);
        self.state.db.insert_unlock_grant(&record).expect("grant");
    }

    /// Store an open request for the device.
    pub fn ask(&self, device_id: &str, request_id: &str) {
        let request = AccessRequestRecord {
            id: request_id.to_owned(),
            device_id: device_id.to_owned(),
            user_id: USER.to_owned(),
            requested_scope: "domain:docs.example".to_owned(),
            requested_ttl_s: 600,
            user_reason: "test".to_owned(),
            status: "pending".to_owned(),
            resolved_by: None,
            grant_id: None,
            created_at: T0,
            resolved_at: None,
        };
        self.state
            .db
            .create_access_request(&request)
            .expect("request");
    }

    /// Approve an open request with `envelope`, whether it is the signed form of `grant` or not.
    pub fn approve_request(&self, request_id: &str, grant: UnlockGrant, envelope: SignedEnvelope) {
        let record = Self::grant_record(grant, envelope);
        let approved = self
            .state
            .db
            .in_transaction(|tx| tx.approve_access_request(request_id, &record, T0));
        approved.expect("approve");
    }

    fn grant_record(grant: UnlockGrant, envelope: SignedEnvelope) -> UnlockGrantRecord {
        UnlockGrantRecord {
            id: grant.grant_id,
            device_id: grant.device_id,
            moderator_id: ALLY.to_owned(),
            scope_json: serde_json::to_string(&grant.scope).expect("scope"),
            reason: grant.reason,
            not_before: grant.not_before,
            expires_at: grant.expires_at,
            payload_jcs: envelope.payload_jcs,
            moderator_key_id: envelope.moderator_key_id,
            signature_b64: envelope.signature_ed25519,
            revoked_at: None,
            created_at: T0,
        }
    }

    /// The keys of both moderators, as pinned at enrollment.
    pub fn holders(&self) -> ReleaseKeyHolders {
        cosigned::holders(&[&self.moderator, &self.cosigner], 2)
    }

    /// Store `release` on the server as signed by both moderators.
    pub fn approve(&self, release: &ReleaseGrant) {
        let signers = [(ALLY, &self.moderator), (COSIGNER, &self.cosigner)];
        cosigned::store_release(&self.state.db, USER, release, &signers, "approved", T0);
    }

    /// Release the device with the signatures of both moderators.
    pub fn release(&self, device_id: &str) {
        self.approve(&cosigned::release(device_id, (T0, T0 + 100_000)));
    }

    pub fn options(&self, enrollment_token: String) -> EnrollOptions {
        EnrollOptions {
            server_url: format!("http://{}", self.link_addr),
            enrollment_token,
            device_name: "laptop".to_owned(),
            platform: "linux".to_owned(),
            os_version: "6.12".to_owned(),
            etc: self.etc.clone(),
            pinned_moderator_pk: self.moderator.public_key().clone(),
            release_holders: self.holders(),
            nft_config: NftablesConfig::default(),
            category_list: self.category_list.clone(),
        }
    }

    /// Start a daemon as `vigil-daemon run` does.
    pub async fn start_with(
        &self,
        dir: &Path,
        options: EnrollOptions,
        uptime: u64,
        now: u64,
    ) -> Result<DaemonAgent, DaemonError> {
        // Boxed, so that the futures of the tests stay small.
        Box::pin(DaemonAgent::start(
            StateStore::open(dir)?,
            options,
            uptime,
            now,
            self.firewall.clone(),
            Arc::new(NoUpstream),
        ))
        .await
    }

    pub async fn enroll(&self, dir: &Path) -> DaemonAgent {
        self.try_enroll(dir).await.expect("enroll")
    }

    pub async fn try_enroll(&self, dir: &Path) -> Result<DaemonAgent, DaemonError> {
        let options = self.options(self.enrollment_token());
        self.start_with(dir, options, UPTIME, T0).await
    }

    pub fn enrollment_token(&self) -> String {
        let token = random();
        self.state
            .db
            .create_enrollment_token(&token, USER, ALLY, "TIER_2_HARDENED", T0 + 600)
            .expect("token");
        token
    }

    /// Start again without a token, as after a restart.
    pub async fn restart(&self, dir: &Path, now: u64) -> Result<DaemonAgent, DaemonError> {
        // A program that a test beside this one is just starting has the lock file open for a moment.
        for _ in 0..50 {
            if !matches!(StateStore::open(dir), Err(StateError::InUse(_))) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        self.start_with(dir, self.options(String::new()), 0, now)
            .await
    }

    pub fn device(&self, device_id: &str) -> DeviceRecord {
        let device = self.state.db.get_device(device_id).expect("db");
        device.expect("device")
    }

    /// Kinds and metadata of everything the server stored, oldest first.
    pub fn events(&self) -> Vec<(String, serde_json::Value)> {
        let mut events = self
            .state
            .db
            .list_tamper_events_for_user(USER, 10_000)
            .expect("events");
        events.reverse();
        events
            .into_iter()
            .map(|e| {
                let metadata = serde_json::from_str(&e.metadata_json).expect("metadata");
                (e.kind, metadata)
            })
            .collect()
    }

    pub fn event_kinds(&self) -> Vec<String> {
        self.events().into_iter().map(|(kind, _)| kind).collect()
    }
}
