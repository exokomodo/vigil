//! Reading the packets of the apps, and the link between them and `smoltcp`.

use std::net::{IpAddr, SocketAddr};

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{IpProtocol, IpVersion, Ipv4Packet, Ipv6Packet, TcpPacket};

use crate::shared::Shared;

/// The two ends of a connection, as the app sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ends {
    pub app: SocketAddr,
    pub destination: SocketAddr,
}

/// A TCP segment that an app sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub ends: Ends,
    /// Whether it asks for a new connection.
    pub opens: bool,
}

/// Read the headers of a whole TCP segment. `None` for anything else, among it fragments and IPv6 with extension
/// headers.
#[must_use]
pub fn read_segment(packet: &[u8]) -> Option<Segment> {
    // `smoltcp` reads the first byte without looking whether there is one.
    if packet.is_empty() {
        return None;
    }
    let (source, destination, payload): (IpAddr, IpAddr, &[u8]) =
        match IpVersion::of_packet(packet).ok()? {
            IpVersion::Ipv4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                if ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
                    return None;
                }
                (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
            }
            IpVersion::Ipv6 => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                if ip.next_header() != IpProtocol::Tcp {
                    return None;
                }
                (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
            }
        };
    let tcp = TcpPacket::new_checked(payload).ok()?;
    Some(Segment {
        ends: Ends {
            app: SocketAddr::new(source, tcp.src_port()),
            destination: SocketAddr::new(destination, tcp.dst_port()),
        },
        opens: tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin(),
    })
}

/// The link to the apps: one packet in at a time, and a queue out.
pub struct Link<'a> {
    pub shared: &'a Shared,
    pub received: Option<Vec<u8>>,
    pub mtu: usize,
}

pub struct Received(Vec<u8>);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

pub struct ToApps<'a>(&'a Shared);

impl TxToken for ToApps<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut packet = vec![0; length];
        let result = write(&mut packet);
        self.0.push_to_apps(packet);
        result
    }
}

impl Device for Link<'_> {
    type RxToken<'t>
        = Received
    where
        Self: 't;
    type TxToken<'t>
        = ToApps<'t>
    where
        Self: 't;

    fn receive(&mut self, _now: Instant) -> Option<(Received, ToApps<'_>)> {
        let packet = self.received.take()?;
        Some((Received(packet), ToApps(self.shared)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<ToApps<'_>> {
        self.shared
            .has_room_to_apps()
            .then_some(ToApps(self.shared))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}
