//! The UDP flows, and what happens to them. All of it runs on the relay's own thread.
//!
//! A flow is what one address and port of an app sends to one address and port outside, and the answers from there.
//! It is decided on as a whole. What the relay cannot carry or may not carry is dropped, and UDP has no way to say so.

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use mio::event::Event;
use mio::net::UdpSocket;
use mio::{Interest, Poll, Token};

use crate::Limits;
use crate::engine::{Outside, take_id};
use crate::packet::{Datagram, Ends, write_datagram};
use crate::shared::{Question, Shared, Transport};
use vigil_core::{FirstStep, Greeting, is_public, read_quic_greeting};

/// What may wait in a flow for its decision. A QUIC greeting needs two datagrams or three. More are dropped.
const HELD_DATAGRAMS: usize = 16;
const HELD_BYTES: usize = 16 * 1_024;

/// Datagrams taken from a socket in one turn, so that a busy one leaves time for the others.
const AT_ONCE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The app started a QUIC connection and has not sent its whole greeting. Nothing was sent on.
    Greeting,
    /// Waits for the first decision. Nothing was sent on.
    Asking,
    /// Allowed. Data flows.
    Open,
    /// Not allowed. It is kept while the app goes on sending. Otherwise its next datagram, from the middle of a
    /// connection, would be asked about as a new flow without a name.
    Refused,
}

struct Flow {
    ends: Ends,
    stage: Stage,
    since: Instant,
    /// When the question about it was asked, if it is not answered yet.
    asked: Option<Instant>,
    /// Something changed after the question was asked, so its answer does not count.
    ask_again: bool,
    transport: Transport,
    site_name: Option<String>,
    /// Those that the address had when the flow began.
    address_names: Vec<String>,
    /// Its QUIC greeting cannot be read, or it goes to port 443 without one. It is asked about only so that the caller
    /// can report it, and refused in any case.
    unreadable: bool,
    /// Datagrams of the app that wait for the decision.
    held: Vec<Vec<u8>>,
    last_data: Instant,
}

impl Flow {
    fn hold(&mut self, payload: &[u8]) {
        let bytes: usize = self.held.iter().map(Vec::len).sum();
        if self.held.len() < HELD_DATAGRAMS && bytes + payload.len() <= HELD_BYTES {
            self.held.push(payload.to_vec());
        }
    }

    fn ask(&mut self, id: usize, shared: &Shared) {
        self.asked = Some(Instant::now());
        shared.ask(Question {
            connection: id,
            destination: self.ends.destination,
            transport: self.transport,
            site_name: self.site_name.clone(),
            address_names: self.address_names.clone(),
        });
    }

    /// Ask about the flow if what the app sent so far is enough for that.
    fn read_greeting(&mut self, id: usize, step: FirstStep, shared: &Shared) {
        match read_quic_greeting(&self.held) {
            Some(Greeting::Incomplete) => return,
            Some(Greeting::Complete(name)) => {
                self.transport = Transport::Quic;
                self.site_name = name;
            }
            unreadable => {
                let is_quic = unreadable.is_some();
                if is_quic {
                    self.transport = Transport::Quic;
                }
                self.unreadable = is_quic || step == FirstStep::ReadGreeting;
            }
        }
        self.stage = Stage::Asking;
        self.ask(id, shared);
    }

    /// When the flow ends if nothing more happens.
    fn end(&self, limits: &Limits) -> Instant {
        let end = match self.stage {
            Stage::Greeting => self.since + limits.greeting,
            // The question ends it before that.
            Stage::Asking | Stage::Open => self.last_data + limits.udp_idle,
            Stage::Refused => self.last_data + limits.udp_refused,
        };
        self.asked
            .map_or(end, |asked| end.min(asked + limits.decision))
    }
}

/// The socket for all open flows of one address and port of an app. With one for each flow, a server that tells the app
/// its public address, as for calls, would name one that nobody else can reach.
struct Way {
    app: SocketAddr,
    socket: UdpSocket,
    readable: bool,
    flows: usize,
}

pub struct Flows {
    limits: Limits,
    by_id: HashMap<usize, Flow>,
    by_ends: HashMap<Ends, usize>,
    ways: HashMap<usize, Way>,
    by_app: HashMap<SocketAddr, usize>,
    buffer: Vec<u8>,
}

impl Flows {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            by_id: HashMap::new(),
            by_ends: HashMap::new(),
            ways: HashMap::new(),
            by_app: HashMap::new(),
            buffer: vec![0; 65_535],
        }
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// When a flow ends next if nothing more happens, or now if a socket has more to read.
    pub fn next_end(&self, shared: &Shared) -> Option<Instant> {
        if shared.has_room_to_apps() && self.ways.values().any(|way| way.readable) {
            return Some(Instant::now());
        }
        self.by_id.values().map(|flow| flow.end(&self.limits)).min()
    }

    pub fn note(&mut self, event: &Event) {
        if let Some(way) = self.ways.get_mut(&event.token().0) {
            way.readable = true;
        }
    }

    pub fn take_from_app(
        &mut self,
        datagram: Datagram<'_>,
        outside: &Outside,
        next_id: &mut usize,
        shared: &Shared,
    ) {
        let Datagram { ends, payload } = datagram;
        let step = outside.first_step(ends.destination);
        if let Some(&id) = self.by_ends.get(&ends)
            && let Some(flow) = self.by_id.get_mut(&id)
        {
            flow.last_data = Instant::now();
            match flow.stage {
                Stage::Greeting => {
                    flow.hold(payload);
                    flow.read_greeting(id, step, shared);
                }
                Stage::Asking => flow.hold(payload),
                Stage::Open => self.send(ends, payload),
                Stage::Refused => {}
            }
            return;
        }
        if step == FirstStep::Refuse {
            return;
        }
        if self.by_id.len() >= self.limits.udp_flows {
            shared.counters.over_limit.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = Instant::now();
        let mut flow = Flow {
            ends,
            stage: Stage::Greeting,
            since: now,
            asked: None,
            ask_again: false,
            transport: Transport::Udp,
            site_name: None,
            address_names: shared.names_of(ends.destination.ip()),
            unreadable: false,
            held: Vec::new(),
            last_data: now,
        };
        flow.hold(payload);
        let id = take_id(next_id);
        flow.read_greeting(id, step, shared);
        self.by_id.insert(id, flow);
        self.by_ends.insert(ends, id);
    }

    /// Have every flow decided on again. A refused one can be allowed now.
    pub fn recheck(&mut self, shared: &Shared) {
        for (&id, flow) in &mut self.by_id {
            if flow.asked.is_some() {
                flow.ask_again = true;
            } else if flow.stage != Stage::Greeting {
                flow.ask(id, shared);
            }
        }
    }

    pub fn answered(
        &mut self,
        id: usize,
        allowed: bool,
        outside: &Outside,
        poll: &Poll,
        next_id: &mut usize,
        shared: &Shared,
    ) {
        let Some(flow) = self.by_id.get_mut(&id) else {
            return;
        };
        // It may have ended after the answer was given.
        if flow.asked.take().is_none() {
            return;
        }
        if std::mem::take(&mut flow.ask_again) {
            flow.ask(id, shared);
        } else if !allowed || flow.unreadable {
            self.refuse(id);
        } else if flow.stage != Stage::Open {
            let ends = flow.ends;
            if !outside.leads_out(ends) || self.add_way(ends, poll, next_id).is_err() {
                // The next datagram starts it again, maybe on another network.
                self.remove(id, shared);
                return;
            }
            let held = self.by_id.get_mut(&id).map(|flow| {
                flow.stage = Stage::Open;
                if flow.address_names.is_empty() && is_public(ends.destination.ip()) {
                    shared.counters.unnamed_udp.fetch_add(1, Ordering::Relaxed);
                }
                std::mem::take(&mut flow.held)
            });
            for payload in held.unwrap_or_default() {
                self.send(ends, &payload);
            }
        }
    }

    /// End what took too long.
    pub fn end_old(&mut self, shared: &Shared) {
        let now = Instant::now();
        let old: Vec<_> = self
            .by_id
            .iter()
            .filter(|(_, flow)| now >= flow.end(&self.limits))
            .map(|(&id, flow)| (id, flow.asked))
            .collect();
        for (id, asked) in old {
            if asked.is_some_and(|at| now >= at + self.limits.decision) {
                shared.counters.undecided.fetch_add(1, Ordering::Relaxed);
                shared.withdraw(id);
                self.refuse(id);
            } else {
                self.remove(id, shared);
            }
        }
    }

    /// Give the apps what came for them, as long as there is room.
    pub fn receive(&mut self, shared: &Shared) {
        for way in self.ways.values_mut().filter(|way| way.readable) {
            for _ in 0..AT_ONCE {
                if !shared.has_room_to_apps() {
                    return;
                }
                let (length, from) = match way.socket.recv_from(&mut self.buffer) {
                    Ok(received) => received,
                    Err(error) => {
                        way.readable = false;
                        if error.kind() == ErrorKind::WouldBlock {
                            break;
                        }
                        // Some systems tell here that an earlier datagram did not arrive.
                        continue;
                    }
                };
                way.readable = true;
                let ends = Ends {
                    app: way.app,
                    // Without the scope that an IPv6 address can have here.
                    destination: SocketAddr::new(from.ip(), from.port()),
                };
                // Anyone can send to the socket. Only an allowed destination may answer.
                if let Some(id) = self.by_ends.get(&ends)
                    && let Some(flow) = self.by_id.get_mut(id)
                    && flow.stage == Stage::Open
                    && let Some(packet) =
                        write_datagram(ends, &self.buffer[..length], self.limits.mtu)
                {
                    flow.last_data = Instant::now();
                    shared.push_to_apps(packet);
                }
            }
        }
    }

    /// The network may drop a datagram, and so may the system when it has no room for it.
    fn send(&self, ends: Ends, payload: &[u8]) {
        if let Some(way) = self
            .by_app
            .get(&ends.app)
            .and_then(|token| self.ways.get(token))
        {
            let _ = way.socket.send_to(payload, ends.destination);
        }
    }

    fn add_way(&mut self, ends: Ends, poll: &Poll, next_id: &mut usize) -> io::Result<()> {
        if let Some(way) = self
            .by_app
            .get(&ends.app)
            .and_then(|token| self.ways.get_mut(token))
        {
            way.flows += 1;
            return Ok(());
        }
        let any: SocketAddr = if ends.destination.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let mut socket = UdpSocket::bind(any)?;
        let token = take_id(next_id);
        poll.registry()
            .register(&mut socket, Token(token), Interest::READABLE)?;
        let way = Way {
            app: ends.app,
            socket,
            readable: false,
            flows: 1,
        };
        self.ways.insert(token, way);
        self.by_app.insert(ends.app, token);
        Ok(())
    }

    /// Close the socket of an open flow, unless another one still needs it.
    fn leave_way(&mut self, app: SocketAddr) {
        if let Some(token) = self.by_app.get(&app)
            && let Some(way) = self.ways.get_mut(token)
        {
            way.flows -= 1;
            if way.flows == 0 {
                self.ways.remove(token);
                self.by_app.remove(&app);
            }
        }
    }

    fn refuse(&mut self, id: usize) {
        if let Some(flow) = self.by_id.get_mut(&id) {
            let was = std::mem::replace(&mut flow.stage, Stage::Refused);
            flow.asked = None;
            flow.ask_again = false;
            flow.held = Vec::new();
            let app = flow.ends.app;
            if was == Stage::Open {
                self.leave_way(app);
            }
        }
    }

    fn remove(&mut self, id: usize, shared: &Shared) {
        if let Some(flow) = self.by_id.remove(&id) {
            self.by_ends.remove(&flow.ends);
            shared.withdraw(id);
            if flow.stage == Stage::Open {
                self.leave_way(flow.ends.app);
            }
        }
    }
}
