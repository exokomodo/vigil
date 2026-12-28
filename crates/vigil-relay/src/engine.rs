//! The connections, and what happens to them. All of it runs on the relay's own thread.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use mio::event::Event;
use mio::net::TcpStream;
use mio::{Events, Interest, Poll, Token};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::wire::{HardwareAddress, IpListenEndpoint};

use crate::packet::{Ends, Link, Segment, read_datagram, read_segment};
use crate::shared::{Question, Shared, Transport};
use crate::udp::Flows;
use crate::{Limits, WAKE};
use vigil_core::{
    FirstStep, Greeting, MAX_GREETING_BYTES, first_step, is_public, read_first_bytes, read_greeting,
};

/// The network outside the tunnel. A test has its own.
pub struct Outside {
    /// Opens a connection without waiting for it.
    pub connect: Box<dyn Fn(SocketAddr) -> io::Result<TcpStream> + Send>,
    /// The phone's own address on the way to this one, or `None` if the network has no way there.
    pub way_to: fn(SocketAddr) -> Option<IpAddr>,
    /// Addresses that exist only in the tunnel. Android tries DNS over TLS at that of the tunnel's DNS server by itself.
    pub tunnel: Vec<IpAddr>,
}

impl Outside {
    pub fn real(tunnel: Vec<IpAddr>) -> Self {
        Self {
            connect: Box::new(TcpStream::connect),
            way_to,
            tunnel,
        }
    }

    pub fn first_step(&self, destination: SocketAddr) -> FirstStep {
        if self.tunnel.contains(&destination.ip()) {
            FirstStep::Refuse
        } else {
            first_step(destination)
        }
    }

    /// Whether a connection of the relay would leave the phone. The apps' own address is that of the tunnel, so a way
    /// from there leads back into it.
    pub fn leads_out(&self, ends: Ends) -> bool {
        (self.way_to)(ends.destination).is_some_and(|from| from != ends.app.ip())
    }
}

/// Bytes from the app that may wait for the server. It has to hold a whole greeting or HTTP head.
const FROM_APP_BYTES: usize = 32 * 1_024;
/// Bytes from the server that may wait for the app.
const TO_APP_BYTES: usize = 64 * 1_024;
const _: () = assert!(FROM_APP_BYTES > MAX_GREETING_BYTES);

/// How long the app may leave data unanswered. An app that has stopped reading, such as a paused video, still answers,
/// but `smoltcp` asks it only once a minute.
const APP_TIMEOUT: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(180);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Accepted from the app, which has not sent its whole TLS greeting. There is no connection to the server.
    Greeting,
    /// Waits for the first decision. There is no connection to the server.
    Asking,
    /// Allowed. The server has not answered yet.
    Connecting,
    /// Data flows. What the app sends has to pass [`FirstBytes`] before.
    Open,
}

/// What the app sends first, on other ports than 443. The server gets none of it before the name in it was decided on,
/// but may send something itself, as mail servers do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstBytes {
    /// Not all there yet. Has how many were read, and when the first one came.
    Waiting { read: usize, since: Option<Instant> },
    /// They have a name, and it is being decided on.
    Asking,
    /// Everything is passed on.
    Passed,
}

#[allow(clippy::struct_excessive_bools)]
struct Connection {
    ends: Ends,
    socket: SocketHandle,
    stage: Stage,
    since: Instant,
    /// When the question about it was asked, if it is not answered yet.
    asked: Option<Instant>,
    /// Something changed after the question was asked, so its answer does not count.
    ask_again: bool,
    site_name: Option<String>,
    address_names: Vec<String>,
    first_bytes: FirstBytes,
    server: Option<TcpStream>,
    readable: bool,
    writable: bool,
    /// The server sent everything.
    server_done: bool,
    /// The app said that it sends nothing more. Some of what it sent may still wait here.
    app_ended: bool,
    /// The server got all of that, and was told.
    app_done: bool,
    last_data: Instant,
    greeting_bytes: usize,
}

/// Why a connection ends with a reset.
struct Failed;

impl From<io::Error> for Failed {
    fn from(_: io::Error) -> Self {
        Self
    }
}

pub struct Engine {
    limits: Limits,
    outside: Outside,
    clock: Instant,
    interface: Interface,
    sockets: SocketSet<'static>,
    connections: HashMap<usize, Connection>,
    by_ends: HashMap<Ends, usize>,
    flows: Flows,
    next_id: usize,
    recheck_at: Instant,
}

impl Engine {
    pub fn new(limits: Limits, outside: Outside, shared: &Shared, next_id: usize) -> Self {
        let now = Instant::now();
        let mut link = Link {
            shared,
            received: None,
            mtu: limits.mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        // Sequence numbers must differ between starts.
        config.random_seed = random_seed();
        let mut interface = Interface::new(config, &mut link, smoltcp::time::Instant::ZERO);
        // The apps' packets are for every address there is.
        interface.set_any_ip(true);
        Self {
            recheck_at: now + limits.recheck_every,
            limits,
            outside,
            clock: now,
            interface,
            sockets: SocketSet::new(Vec::new()),
            connections: HashMap::new(),
            by_ends: HashMap::new(),
            flows: Flows::new(limits),
            next_id,
        }
    }

    /// End all connections and give back what a new engine needs.
    pub fn into_parts(self) -> (Limits, Outside, usize) {
        (self.limits, self.outside, self.next_id)
    }

    /// Wait until there is something to do, and do it.
    pub fn turn(
        &mut self,
        poll: &mut Poll,
        events: &mut Events,
        shared: &Shared,
    ) -> io::Result<()> {
        let timeout = self.time_to_next(shared);
        match poll.poll(events, timeout) {
            Err(error) if error.kind() == ErrorKind::Interrupted => return Ok(()),
            other => other?,
        }
        #[cfg(test)]
        shared.turns.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        assert!(
            !shared.panic_next.swap(false, Ordering::Relaxed),
            "asked for by a test"
        );
        for event in events.iter() {
            self.note(event);
            self.flows.note(event);
        }
        let mut link = Link {
            shared,
            received: None,
            mtu: self.limits.mtu,
        };
        if shared.take_recheck() {
            self.recheck(shared);
        }
        for (id, allowed) in shared.take_answers() {
            self.answered(id, allowed, poll, shared);
            let next_id = &mut self.next_id;
            self.flows
                .answered(id, allowed, &self.outside, poll, next_id, shared);
        }
        self.receive(&mut link);
        self.advance_all(shared);
        self.send(&mut link);
        self.flows.receive(shared);
        self.clean_up(shared);
        // A reset leaves the socket only when it is sent.
        self.send(&mut link);
        Ok(())
    }

    fn now(&self) -> smoltcp::time::Instant {
        let since = self.clock.elapsed();
        smoltcp::time::Instant::from_micros(i64::try_from(since.as_micros()).unwrap_or(i64::MAX))
    }

    fn time_to_next(&mut self, shared: &Shared) -> Option<Duration> {
        let next_flow = self.flows.next_end(shared);
        if self.connections.is_empty() && next_flow.is_none() {
            return None;
        }
        let now = Instant::now();
        let mut next = next_flow.map_or(self.recheck_at, |end| end.min(self.recheck_at));
        for connection in self.connections.values() {
            // One that is over waits only for room in the queue.
            if !self.is_over(connection) {
                next = next.min(self.limits.end_of(connection));
            }
        }
        let mut timeout = next.saturating_duration_since(now);
        // With a full queue nothing can be sent. Taking a packet out of it ends the wait.
        if shared.has_room_to_apps() {
            let now = self.now();
            if let Some(delay) = self.interface.poll_delay(now, &self.sockets) {
                timeout = timeout.min(delay.into());
            }
        }
        // `poll` rounds down to milliseconds on some systems.
        Some(timeout + Duration::from_micros(u64::from(!timeout.is_zero()) * 999))
    }

    fn note(&mut self, event: &Event) {
        if let Some(connection) = self.connections.get_mut(&event.token().0) {
            connection.readable |=
                event.is_readable() || event.is_read_closed() || event.is_error();
            connection.writable |= event.is_writable() || event.is_error();
        }
    }

    fn receive(&mut self, link: &mut Link<'_>) {
        // Each packet can cause one answer.
        while link.shared.has_room_to_apps()
            && let Some(packet) = link.shared.take_for_relay()
        {
            let Some(segment) = read_segment(&packet) else {
                if let Some(datagram) = read_datagram(&packet) {
                    let next_id = &mut self.next_id;
                    self.flows
                        .take_from_app(datagram, &self.outside, next_id, link.shared);
                }
                continue;
            };
            let new = segment
                .opens
                .then(|| self.open(segment, link.shared))
                .flatten();
            link.received = Some(packet);
            let now = self.now();
            // Without a socket for it, `smoltcp` refuses the segment with a reset.
            self.interface
                .poll_ingress_single(now, link, &mut self.sockets);
            link.received = None;
            if let Some(id) = new
                && self
                    .connections
                    .get(&id)
                    .is_some_and(|c| self.sockets.get::<Socket>(c.socket).is_listening())
            {
                // `smoltcp` did not take the segment, for example because of its checksum.
                self.remove(id, link.shared);
            }
        }
    }

    /// Make a connection for a segment that asks for one, unless it is refused.
    fn open(&mut self, segment: Segment, shared: &Shared) -> Option<usize> {
        let ends = segment.ends;
        if let Some(&id) = self.by_ends.get(&ends) {
            let known = self.connections.get(&id);
            if known.is_some_and(|connection| !self.is_over(connection)) {
                // Sent again, because the answer takes a while.
                return None;
            }
            self.remove(id, shared);
        }
        let step = self.outside.first_step(ends.destination);
        if step == FirstStep::Refuse {
            return None;
        }
        // The app would take the connection for made and not try its other addresses.
        if step == FirstStep::ReadGreeting && !self.outside.leads_out(ends) {
            return None;
        }
        if self.connections.len() >= self.limits.connections {
            shared.counters.over_limit.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let mut socket = Socket::new(
            SocketBuffer::new(vec![0; FROM_APP_BYTES]),
            SocketBuffer::new(vec![0; TO_APP_BYTES]),
        );
        socket.set_nagle_enabled(false);
        socket.set_timeout(Some(APP_TIMEOUT));
        // Without a greeting to wait for, the app learns whether the server answers.
        socket.pause_synack(step == FirstStep::Decide);
        socket
            .listen(IpListenEndpoint {
                addr: Some(ends.destination.ip().into()),
                port: ends.destination.port(),
            })
            .ok()?;
        let id = take_id(&mut self.next_id);
        let now = Instant::now();
        let mut connection = Connection {
            ends,
            socket: self.sockets.add(socket),
            stage: Stage::Greeting,
            since: now,
            asked: None,
            ask_again: false,
            site_name: None,
            address_names: shared.names_of(ends.destination.ip()),
            // Those on port 443 are read and decided on before there is a server.
            first_bytes: if step == FirstStep::ReadGreeting {
                FirstBytes::Passed
            } else {
                FirstBytes::Waiting {
                    read: 0,
                    since: None,
                }
            },
            server: None,
            readable: false,
            writable: false,
            server_done: false,
            app_ended: false,
            app_done: false,
            last_data: now,
            greeting_bytes: 0,
        };
        if step == FirstStep::Decide {
            connection.enter(Stage::Asking);
            connection.ask(id, shared);
        }
        self.connections.insert(id, connection);
        self.by_ends.insert(ends, id);
        Some(id)
    }

    /// Have every connection decided on again, with what applies now.
    fn recheck(&mut self, shared: &Shared) {
        self.recheck_at = Instant::now() + self.limits.recheck_every;
        for (&id, connection) in &mut self.connections {
            if connection.stage != Stage::Greeting {
                connection.ask(id, shared);
            }
        }
        self.flows.recheck(shared);
    }

    fn answered(&mut self, id: usize, allowed: bool, poll: &Poll, shared: &Shared) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        // It may have ended after the answer was given.
        if connection.asked.take().is_none() {
            return;
        }
        if std::mem::take(&mut connection.ask_again) {
            connection.ask(id, shared);
            return;
        }
        if !allowed {
            self.reset(id, shared);
        } else if connection.stage == Stage::Asking {
            let connected = connection.connect_to_server(id, &self.outside, poll);
            if connected.is_err() {
                self.reset(id, shared);
            } else if connection.address_names.is_empty()
                && is_public(connection.ends.destination.ip())
            {
                shared.counters.unnamed.fetch_add(1, Ordering::Relaxed);
            }
        } else if connection.first_bytes == FirstBytes::Asking {
            connection.first_bytes = FirstBytes::Passed;
        }
    }

    fn advance_all(&mut self, shared: &Shared) {
        let now = Instant::now();
        if now >= self.recheck_at {
            self.recheck(shared);
        }
        self.flows.end_old(shared);
        let mut failed = Vec::new();
        for (&id, connection) in &mut self.connections {
            let socket = self.sockets.get_mut::<Socket>(connection.socket);
            if connection
                .asked
                .is_some_and(|at| now >= at + self.limits.decision)
            {
                shared.counters.undecided.fetch_add(1, Ordering::Relaxed);
                failed.push(id);
            } else if now >= self.limits.end_of(connection) {
                // One that was ended before may still wait for its reset to be sent.
                if connection.waits_for_the_rest() && socket.state() != State::Closed {
                    connection.unreadable(shared);
                }
                failed.push(id);
            } else if connection.advance(id, socket, shared).is_err() {
                failed.push(id);
            }
        }
        for id in failed {
            self.reset(id, shared);
        }
    }

    fn send(&mut self, link: &mut Link<'_>) {
        let now = self.now();
        while link.shared.has_room_to_apps() {
            let result = self.interface.poll_egress(now, link, &mut self.sockets);
            if matches!(result, smoltcp::iface::PollResult::None) {
                break;
            }
        }
    }

    /// End a connection at once: the app gets a reset, and the server is not connected any more.
    fn reset(&mut self, id: usize, shared: &Shared) {
        if let Some(connection) = self.connections.get_mut(&id) {
            connection.server = None;
            connection.asked = None;
            shared.withdraw(id);
            self.sockets.get_mut::<Socket>(connection.socket).abort();
        }
    }

    /// Whether both sides are done with a connection. Its last segment may still wait to be sent.
    fn is_over(&self, connection: &Connection) -> bool {
        let state = self.sockets.get::<Socket>(connection.socket).state();
        matches!(state, State::TimeWait | State::Closed) && connection.server.is_none()
    }

    /// Forget the connections that are over.
    fn clean_up(&mut self, shared: &Shared) {
        let over: Vec<usize> = self
            .connections
            .iter()
            .filter(|(_, connection)| connection.server.is_none())
            .filter(|(_, connection)| {
                let socket = self.sockets.get::<Socket>(connection.socket);
                match socket.state() {
                    // The remote end is known until the reset is sent.
                    State::Closed => socket.remote_endpoint().is_none(),
                    // Nothing gets lost inside the phone, so the app has the last segment once it was sent.
                    State::TimeWait => shared.has_room_to_apps(),
                    _ => false,
                }
            })
            .map(|(&id, _)| id)
            .collect();
        for id in over {
            self.remove(id, shared);
        }
        let open = self.connections.len();
        shared.counters.open.store(open, Ordering::Relaxed);
        let flows = self.flows.len();
        shared.counters.open_udp.store(flows, Ordering::Relaxed);
    }

    fn remove(&mut self, id: usize, shared: &Shared) {
        if let Some(connection) = self.connections.remove(&id) {
            self.sockets.remove(connection.socket);
            self.by_ends.remove(&connection.ends);
            shared.withdraw(id);
        }
    }
}

impl Limits {
    /// When a connection ends if nothing more happens.
    fn end_of(&self, connection: &Connection) -> Instant {
        let end = match connection.stage {
            Stage::Greeting => connection.since + self.greeting,
            Stage::Asking => connection.since + self.decision * 2,
            Stage::Connecting => connection.since + self.connect,
            Stage::Open if connection.app_done || connection.server_done => {
                connection.last_data + self.half_closed
            }
            Stage::Open => connection.last_data + self.idle,
        };
        let end = match connection.first_bytes {
            FirstBytes::Waiting {
                since: Some(since), ..
            } => end.min(since + self.greeting),
            _ => end,
        };
        connection
            .asked
            .map_or(end, |asked| end.min(asked + self.decision))
    }
}

impl Connection {
    fn enter(&mut self, stage: Stage) {
        self.stage = stage;
        self.since = Instant::now();
    }

    /// Have it decided on with what is known now. A question that is open already was asked with less.
    fn ask(&mut self, id: usize, shared: &Shared) {
        if self.asked.is_some() {
            self.ask_again = true;
            return;
        }
        self.asked = Some(Instant::now());
        shared.ask(Question {
            connection: id,
            destination: self.ends.destination,
            transport: Transport::Tcp,
            site_name: self.site_name.clone(),
            address_names: self.address_names.clone(),
        });
    }

    fn connect_to_server(&mut self, id: usize, outside: &Outside, poll: &Poll) -> io::Result<()> {
        if !outside.leads_out(self.ends) {
            return Err(ErrorKind::NetworkUnreachable.into());
        }
        let mut server = (outside.connect)(self.ends.destination)?;
        poll.registry().register(
            &mut server,
            Token(id),
            Interest::READABLE | Interest::WRITABLE,
        )?;
        self.server = Some(server);
        self.enter(Stage::Connecting);
        Ok(())
    }

    /// Do what can be done now.
    fn advance(
        &mut self,
        id: usize,
        socket: &mut Socket<'_>,
        shared: &Shared,
    ) -> Result<(), Failed> {
        let state = socket.state();
        self.app_ended |= matches!(
            state,
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        );
        if matches!(state, State::Closed | State::TimeWait) {
            // Done, reset by the app, or the app does not answer. Only after a proper end the server gets the rest.
            if self.app_ended && !self.app_done && self.server.is_some() {
                self.pass_on(id, socket, shared)?;
            }
            // What was not decided on is lost with the end of the connection.
            if self.app_done || !self.app_ended || self.first_bytes != FirstBytes::Passed {
                self.server = None;
            }
            if self.asked.take().is_some() {
                shared.withdraw(id);
            }
            return Ok(());
        }
        match self.stage {
            Stage::Greeting => self.read_greeting(id, socket, shared),
            Stage::Asking => Ok(()),
            Stage::Connecting => self.finish_connecting(id, socket, shared),
            Stage::Open => self.pass_on(id, socket, shared),
        }
    }

    /// Whether the app has sent a part of what a name can be in, and the rest is missing.
    fn waits_for_the_rest(&self) -> bool {
        (self.stage == Stage::Greeting && self.greeting_bytes > 0)
            || matches!(self.first_bytes, FirstBytes::Waiting { read, .. } if read > 0)
    }

    /// Count it as ended because nobody can read which site it is for.
    fn unreadable(&self, shared: &Shared) -> Failed {
        if is_public(self.ends.destination.ip()) {
            shared.counters.unreadable.fetch_add(1, Ordering::Relaxed);
        }
        Failed
    }

    fn read_greeting(
        &mut self,
        id: usize,
        socket: &mut Socket<'_>,
        shared: &Shared,
    ) -> Result<(), Failed> {
        let received = socket.recv_queue();
        if received > self.greeting_bytes {
            self.greeting_bytes = received;
            match read_greeting(&waiting_bytes(socket)?) {
                Greeting::Complete(name) => {
                    self.site_name = name;
                    self.enter(Stage::Asking);
                    self.ask(id, shared);
                    return Ok(());
                }
                Greeting::Unreadable => return Err(self.unreadable(shared)),
                Greeting::Incomplete => {}
            }
        }
        // The app is done, so the rest never comes.
        if socket.state() == State::CloseWait {
            // One that sent nothing was only opened ahead of time, as browsers do.
            return Err(if received > 0 {
                self.unreadable(shared)
            } else {
                Failed
            });
        }
        Ok(())
    }

    /// Read the name in what the app sent first, and have it decided on.
    fn read_first_bytes(
        &mut self,
        id: usize,
        socket: &mut Socket<'_>,
        shared: &Shared,
    ) -> Result<(), Failed> {
        let FirstBytes::Waiting { read, since } = self.first_bytes else {
            return Ok(());
        };
        let received = socket.recv_queue();
        if received > read {
            match read_first_bytes(self.ends.destination.port(), &waiting_bytes(socket)?) {
                Greeting::Complete(None) => {
                    // The decision on the address stands.
                    self.first_bytes = FirstBytes::Passed;
                    return Ok(());
                }
                Greeting::Complete(name) => {
                    self.site_name = name;
                    self.first_bytes = FirstBytes::Asking;
                    self.ask(id, shared);
                    return Ok(());
                }
                Greeting::Unreadable => return Err(self.unreadable(shared)),
                Greeting::Incomplete => {
                    self.first_bytes = FirstBytes::Waiting {
                        read: received,
                        since: since.or_else(|| Some(Instant::now())),
                    };
                }
            }
        }
        if self.app_ended {
            if received > 0 {
                // The rest never comes.
                return Err(self.unreadable(shared));
            }
            self.first_bytes = FirstBytes::Passed;
        }
        Ok(())
    }

    fn finish_connecting(
        &mut self,
        id: usize,
        socket: &mut Socket<'_>,
        shared: &Shared,
    ) -> Result<(), Failed> {
        let server = self.server.as_ref().ok_or(Failed)?;
        if !self.writable {
            return Ok(());
        }
        if server.take_error()?.is_some() {
            return Err(Failed);
        }
        match server.peer_addr() {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotConnected => {
                self.writable = false;
                return Ok(());
            }
            Err(_) => return Err(Failed),
        }
        // Data waits in buffers here already.
        let _ = server.set_nodelay(true);
        socket.pause_synack(false);
        self.enter(Stage::Open);
        self.last_data = self.since;
        self.pass_on(id, socket, shared)
    }

    fn pass_on(
        &mut self,
        id: usize,
        socket: &mut Socket<'_>,
        shared: &Shared,
    ) -> Result<(), Failed> {
        self.read_first_bytes(id, socket, shared)?;
        let passes = self.first_bytes == FirstBytes::Passed;
        let server = self.server.as_mut().ok_or(Failed)?;
        while passes && self.writable && socket.can_recv() {
            let written = socket
                .recv(|bytes| match retry(|| server.write(bytes)) {
                    Ok(count) => (count, Ok(count)),
                    Err(error) => (0, Err(error)),
                })
                .map_err(|_| Failed)?;
            match written {
                Ok(0) => return Err(Failed),
                Ok(_) => self.last_data = Instant::now(),
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.writable = false,
                Err(_) => return Err(Failed),
            }
        }
        if passes && self.app_ended && !socket.can_recv() && !self.app_done {
            self.app_done = true;
            // The server may be gone already, which reading shows.
            let _ = server.shutdown(Shutdown::Write);
        }

        while self.readable && !self.server_done && socket.can_send() {
            let read = socket
                .send(|space| match retry(|| server.read(space)) {
                    Ok(count) => (count, Ok(count)),
                    Err(error) => (0, Err(error)),
                })
                .map_err(|_| Failed)?;
            match read {
                Ok(0) => {
                    self.server_done = true;
                    // After what still waits for the app.
                    socket.close();
                }
                Ok(_) => self.last_data = Instant::now(),
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.readable = false,
                Err(_) => return Err(Failed),
            }
        }
        Ok(())
    }
}

/// What the app sent and nobody took yet, as far as a name can be in it.
fn waiting_bytes(socket: &mut Socket<'_>) -> Result<Vec<u8>, Failed> {
    let mut bytes = vec![0; socket.recv_queue().min(MAX_GREETING_BYTES)];
    let length = socket.peek_slice(&mut bytes).map_err(|_| Failed)?;
    bytes.truncate(length);
    Ok(bytes)
}

fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// The address that a connection to `destination` would come from. Asks the system and sends nothing.
fn way_to(destination: SocketAddr) -> Option<IpAddr> {
    let any: SocketAddr = if destination.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let from = UdpSocket::bind(any).and_then(|socket| {
        socket.connect(destination)?;
        socket.local_addr()
    });
    let from = from.ok()?.ip();
    leads_there(from, destination.ip()).then_some(from)
}

/// Whether answers from `destination` can find `from`. A network without IPv6 to the internet can still give the phone
/// a local IPv6 address and a route, and then connections to public addresses only time out.
pub fn leads_there(from: IpAddr, destination: IpAddr) -> bool {
    let is_local = |address: Ipv6Addr| {
        // `fec0::/10` is an old form of `fc00::/7`, which emulators still use.
        address.is_unique_local()
            || address.is_unicast_link_local()
            || address.segments()[0] & 0xFFC0 == 0xFEC0
    };
    match (from, destination) {
        (IpAddr::V6(from), IpAddr::V6(destination)) => !is_local(from) || is_local(destination),
        _ => true,
    }
}

/// A number for a connection, a flow or a socket, which nothing else had before.
pub fn take_id(next: &mut usize) -> usize {
    let id = *next;
    *next = id.checked_add(1).unwrap_or(WAKE.0 + 1);
    id
}

fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher, RandomState};
    RandomState::new().build_hasher().finish()
}
