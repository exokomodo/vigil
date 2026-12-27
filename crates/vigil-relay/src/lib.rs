//! Carries the TCP connections and UDP flows of apps from a VPN tunnel to the internet, and only those that were decided on.
//!
//! The tunnel hands over IP packets. The relay ends each TCP connection itself, has the caller decide, and only then
//! connects to the server. It opens no connection without a decision, and ends one when no decision comes. The same goes
//! for UDP: no datagram leaves before the decision on its flow.
//!
//! It knows no policy and logs nothing. What may be decided on at all is in `vigil-core`.

mod engine;
mod packet;
mod shared;
#[cfg(test)]
mod tests;
mod udp;

use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;

use mio::{Events, Poll, Token, Waker};

use engine::{Engine, Outside};
use shared::Shared;
pub use shared::{MAX_WAITING_PACKETS, Question, Status, Transport};
use vigil_core::{DnsError, DnsMessage};

const WAKE: Token = Token(0);

/// How much the relay carries, and how long it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// TCP connections at a time. Each has buffers of 96 KiB. More are refused.
    pub connections: usize,
    /// The longest packet that the tunnel takes.
    pub mtu: usize,
    /// For the whole TLS greeting or HTTP head. On other ports than 443 it begins with the first byte.
    pub greeting: Duration,
    /// For the answer to a [`Question`].
    pub decision: Duration,
    /// For the server to accept the connection.
    pub connect: Duration,
    /// Without data in either direction.
    pub idle: Duration,
    /// The same, when one side has said that it sends nothing more.
    pub half_closed: Duration,
    /// UDP flows at a time, those that were refused lately included. Up to 16 KiB of each wait for its decision. More
    /// flows are dropped.
    pub udp_flows: usize,
    /// For a UDP flow without data in either direction.
    pub udp_idle: Duration,
    /// How long a refused UDP flow is remembered after the last datagram of the app.
    pub udp_refused: Duration,
    /// How often each open connection is decided on again, because a grant can end by itself and the clock can
    /// turn out to be wrong.
    pub recheck_every: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 512,
            mtu: 1_400,
            greeting: Duration::from_secs(10),
            decision: Duration::from_secs(10),
            connect: Duration::from_secs(20),
            idle: Duration::from_secs(3_600),
            half_closed: Duration::from_secs(300),
            udp_flows: 512,
            udp_idle: Duration::from_mins(2),
            udp_refused: Duration::from_secs(30),
            recheck_every: Duration::from_secs(60),
        }
    }
}

/// A running relay. Dropping it ends all its connections and its thread.
pub struct Relay {
    shared: Arc<Shared>,
    waker: Arc<Waker>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    /// Start a relay with a thread of its own. `tunnel` has the addresses that exist only in the tunnel, such as that
    /// of its DNS server. The relay carries nothing to them and asks nothing about them.
    ///
    /// # Errors
    ///
    /// Returns the error of the system if it gives no thread or no way to wait for sockets.
    pub fn start(limits: Limits, tunnel: Vec<IpAddr>) -> io::Result<Self> {
        Self::start_with(limits, Outside::real(tunnel))
    }

    fn start_with(limits: Limits, outside: Outside) -> io::Result<Self> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKE)?);
        let shared = Arc::new(Shared::default());
        let for_thread = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("vigil-relay".to_owned())
            .spawn(move || run(limits, outside, poll, &for_thread))?;
        Ok(Self {
            shared,
            waker,
            thread: Some(thread),
        })
    }

    /// Hand over a packet that an app sent. It is dropped if it is not a whole TCP segment or UDP datagram, or if
    /// too many wait.
    pub fn packet_from_app(&self, packet: &[u8]) {
        if self.shared.push_to_relay(packet) {
            self.wake();
        }
    }

    /// The next packet for the apps. Waits for `timeout` at most, and not at all once the relay has stopped.
    #[must_use]
    pub fn next_packet(&self, timeout: Duration) -> Option<Vec<u8>> {
        let (packet, was_full) = self.shared.next_to_apps(timeout)?;
        if was_full {
            self.wake();
        }
        Some(packet)
    }

    /// The next connection that needs a decision. Waits like [`Self::next_packet`].
    #[must_use]
    pub fn next_question(&self, timeout: Duration) -> Option<Question> {
        self.shared.next_question(timeout)
    }

    /// The open question about a connection.
    #[must_use]
    pub fn question(&self, connection: usize) -> Option<Question> {
        self.shared.question(connection)
    }

    /// Answer a question. Returns whether it was still open.
    #[allow(clippy::must_use_candidate)]
    pub fn answer(&self, connection: usize, allowed: bool) -> bool {
        let open = self.shared.answer(connection, allowed);
        self.wake();
        open
    }

    /// Have every connection decided on again. Call it when the policy, a grant or a pause changed.
    pub fn recheck(&self) {
        self.shared.request_recheck();
        self.wake();
    }

    /// Remember which addresses a DNS answer gave for a name, for a limited time. Call it before an app gets the answer.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if an address in it cannot be read. The app must not get the answer then.
    pub fn remember_names(&self, answer: &DnsMessage) -> Result<(), DnsError> {
        self.shared.remember_names(answer)
    }

    /// What the relay does now, in numbers.
    #[must_use]
    pub fn status(&self) -> Status {
        self.shared.status()
    }

    /// Stop. Everyone who waits for a packet or a question gets none.
    pub fn stop(&self) {
        self.shared.stop();
        self.wake();
    }

    fn wake(&self) {
        // It fails only if the system is out of memory. The next call wakes the relay as well.
        let _ = self.waker.wake();
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(limits: Limits, outside: Outside, mut poll: Poll, shared: &Shared) {
    let mut events = Events::with_capacity(1_024);
    let mut engine = Engine::new(limits, outside, shared, WAKE.0 + 1);
    while !shared.is_stopped() {
        // A packet from an app must not be able to end the thread, whatever is wrong in here.
        let turn = catch_unwind(AssertUnwindSafe(|| {
            engine.turn(&mut poll, &mut events, shared)
        }));
        match turn {
            Ok(Ok(())) => {}
            // Nothing in `poll` fails for long. Without the pause, a lasting error would take all of a processor.
            Ok(Err(_)) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => {
                shared.counters.restarts.fetch_add(1, Ordering::Relaxed);
                shared.withdraw_all();
                let (limits, outside, next_id) = engine.into_parts();
                engine = Engine::new(limits, outside, shared, next_id);
            }
        }
    }
}
