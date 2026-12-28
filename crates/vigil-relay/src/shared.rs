//! What the callers and the relay's thread hand each other.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use vigil_core::{AddressNames, DnsError, DnsMessage};

/// Packets that may wait in each direction. TCP sends again what does not fit, and UDP may lose it.
pub const MAX_WAITING_PACKETS: usize = 1_024;

/// What carries a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    /// UDP that starts as a QUIC connection does.
    Quic,
}

/// A TCP connection or a UDP flow that needs a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Names the connection in [`crate::Relay::answer`]. Not used again.
    pub connection: usize,
    /// Where the app wants to connect to.
    pub destination: SocketAddr,
    pub transport: Transport,
    /// The site name in what the app sent first. On other ports than 443 a TCP connection is decided on once before that
    /// is read, and again after it.
    pub site_name: Option<String>,
    /// The names that DNS answers gave for the address when the app began to connect. They count if there is no
    /// `site_name`.
    pub address_names: Vec<String>,
}

/// Counts since the start. They hold no names and no addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Status {
    /// TCP connections that are there now.
    pub open: usize,
    /// UDP flows that are there now, those that were refused lately included.
    pub open_udp: usize,
    /// TCP connections refused, and datagrams dropped, because there were too many connections or flows.
    pub over_limit: u64,
    /// Connections and flows ended because no decision came in time.
    pub undecided: u64,
    /// Allowed TCP connections to public addresses that no DNS answer had named.
    pub unnamed: u64,
    /// The same for UDP flows. Calls between two phones are among them.
    pub unnamed_udp: u64,
    /// TCP connections to public addresses that ended because what the app sent first could not be read, was unclear about
    /// the site or did not come whole. The server got none of it.
    pub unreadable: u64,
    /// How often an error made the relay end all connections and start afresh.
    pub restarts: u64,
}

#[derive(Default)]
struct Queue {
    packets: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
}

#[derive(Default)]
struct Desk {
    /// Not handed out yet.
    waiting: VecDeque<usize>,
    unanswered: HashMap<usize, Question>,
    answers: Vec<(usize, bool)>,
}

#[derive(Default)]
pub struct Counters {
    pub open: AtomicUsize,
    pub open_udp: AtomicUsize,
    pub over_limit: AtomicU64,
    pub undecided: AtomicU64,
    pub unnamed: AtomicU64,
    pub unnamed_udp: AtomicU64,
    pub unreadable: AtomicU64,
    pub restarts: AtomicU64,
}

#[derive(Default)]
pub struct Shared {
    to_relay: Queue,
    to_apps: Queue,
    desk: Mutex<Desk>,
    asked: Condvar,
    stopped: AtomicBool,
    recheck: AtomicBool,
    names: Names,
    pub counters: Counters,
    #[cfg(test)]
    pub panic_next: AtomicBool,
    #[cfg(test)]
    pub turns: AtomicU64,
}

/// What the DNS answers said. It outlives a restart of the relay's connections.
struct Names {
    known: Mutex<AddressNames>,
    clock: Instant,
}

impl Default for Names {
    fn default() -> Self {
        Self {
            known: Mutex::default(),
            clock: Instant::now(),
        }
    }
}

/// A panic elsewhere leaves nothing half done in these queues.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wait until `take` gives something, for `timeout` at most.
fn wait<T, R>(
    mutex: &Mutex<T>,
    ready: &Condvar,
    timeout: Duration,
    stopped: &AtomicBool,
    mut take: impl FnMut(&mut T) -> Option<R>,
) -> Option<R> {
    let end = Instant::now() + timeout;
    let mut guard = lock(mutex);
    loop {
        if stopped.load(Ordering::Acquire) {
            return None;
        }
        if let Some(found) = take(&mut guard) {
            return Some(found);
        }
        let left = end.checked_duration_since(Instant::now())?;
        guard = ready
            .wait_timeout(guard, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

impl Shared {
    /// Whether the packet was taken.
    pub fn push_to_relay(&self, packet: &[u8]) -> bool {
        let mut packets = lock(&self.to_relay.packets);
        let fits = packets.len() < MAX_WAITING_PACKETS;
        if fits {
            packets.push_back(packet.to_vec());
        }
        fits
    }

    pub fn take_for_relay(&self) -> Option<Vec<u8>> {
        lock(&self.to_relay.packets).pop_front()
    }

    pub fn push_to_apps(&self, packet: Vec<u8>) {
        lock(&self.to_apps.packets).push_back(packet);
        self.to_apps.ready.notify_one();
    }

    pub fn has_room_to_apps(&self) -> bool {
        lock(&self.to_apps.packets).len() < MAX_WAITING_PACKETS
    }

    /// The next packet, and whether the queue was full before.
    pub fn next_to_apps(&self, timeout: Duration) -> Option<(Vec<u8>, bool)> {
        let queue = &self.to_apps;
        wait(
            &queue.packets,
            &queue.ready,
            timeout,
            &self.stopped,
            |packets| {
                let was_full = packets.len() >= MAX_WAITING_PACKETS;
                packets.pop_front().map(|packet| (packet, was_full))
            },
        )
    }

    pub fn ask(&self, question: Question) {
        let mut desk = lock(&self.desk);
        desk.waiting.push_back(question.connection);
        desk.unanswered.insert(question.connection, question);
        self.asked.notify_one();
    }

    pub fn next_question(&self, timeout: Duration) -> Option<Question> {
        wait(&self.desk, &self.asked, timeout, &self.stopped, |desk| {
            // Some may have been answered without being handed out.
            while let Some(connection) = desk.waiting.pop_front() {
                if let Some(question) = desk.unanswered.get(&connection) {
                    return Some(question.clone());
                }
            }
            None
        })
    }

    pub fn question(&self, connection: usize) -> Option<Question> {
        lock(&self.desk).unanswered.get(&connection).cloned()
    }

    /// Whether the question was still open.
    pub fn answer(&self, connection: usize, allowed: bool) -> bool {
        let mut desk = lock(&self.desk);
        let open = desk.unanswered.remove(&connection).is_some();
        if open {
            desk.answers.push((connection, allowed));
        }
        open
    }

    pub fn take_answers(&self) -> Vec<(usize, bool)> {
        std::mem::take(&mut lock(&self.desk).answers)
    }

    pub fn withdraw(&self, connection: usize) {
        let mut desk = lock(&self.desk);
        if desk.unanswered.remove(&connection).is_some() {
            desk.waiting.retain(|&waiting| waiting != connection);
        }
    }

    pub fn withdraw_all(&self) {
        *lock(&self.desk) = Desk::default();
    }

    pub fn request_recheck(&self) {
        self.recheck.store(true, Ordering::Release);
    }

    pub fn take_recheck(&self) -> bool {
        self.recheck.swap(false, Ordering::AcqRel)
    }

    pub fn remember_names(&self, answer: &DnsMessage) -> Result<(), DnsError> {
        let now = self.names.clock.elapsed().as_secs();
        lock(&self.names.known).remember(answer, now)
    }

    pub fn names_of(&self, address: IpAddr) -> Vec<String> {
        let now = self.names.clock.elapsed().as_secs();
        lock(&self.names.known).of(address, now)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        // With the locks held, so that nobody checks `stopped` just before and then sleeps.
        let _packets = lock(&self.to_apps.packets);
        self.to_apps.ready.notify_all();
        let _desk = lock(&self.desk);
        self.asked.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub fn status(&self) -> Status {
        let count = &self.counters;
        Status {
            open: count.open.load(Ordering::Relaxed),
            open_udp: count.open_udp.load(Ordering::Relaxed),
            over_limit: count.over_limit.load(Ordering::Relaxed),
            undecided: count.undecided.load(Ordering::Relaxed),
            unnamed: count.unnamed.load(Ordering::Relaxed),
            unnamed_udp: count.unnamed_udp.load(Ordering::Relaxed),
            unreadable: count.unreadable.load(Ordering::Relaxed),
            restarts: count.restarts.load(Ordering::Relaxed),
        }
    }
}
