//! Reading the packets of the apps, and the link between them and `smoltcp`.

use std::net::{IpAddr, SocketAddr};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{
    IpProtocol, IpVersion, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, TcpPacket, UdpPacket,
    UdpRepr,
};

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

/// A UDP datagram that an app sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub ends: Ends,
    pub payload: &'a [u8],
}

/// The addresses and the payload of an IP packet that has a whole message of `protocol`. `None` for anything else,
/// among it fragments and IPv6 with extension headers.
fn read_ip(packet: &[u8], protocol: IpProtocol) -> Option<(IpAddr, IpAddr, &[u8])> {
    // `smoltcp` reads the first byte without looking whether there is one.
    if packet.is_empty() {
        return None;
    }
    match IpVersion::of_packet(packet).ok()? {
        IpVersion::Ipv4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            (ip.next_header() == protocol && !ip.more_frags() && ip.frag_offset() == 0)
                .then(|| (ip.src_addr().into(), ip.dst_addr().into(), ip.payload()))
        }
        IpVersion::Ipv6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            (ip.next_header() == protocol)
                .then(|| (ip.src_addr().into(), ip.dst_addr().into(), ip.payload()))
        }
    }
}

/// Read the headers of a whole TCP segment.
#[must_use]
pub fn read_segment(packet: &[u8]) -> Option<Segment> {
    let (source, destination, payload) = read_ip(packet, IpProtocol::Tcp)?;
    let tcp = TcpPacket::new_checked(payload).ok()?;
    Some(Segment {
        ends: Ends {
            app: SocketAddr::new(source, tcp.src_port()),
            destination: SocketAddr::new(destination, tcp.dst_port()),
        },
        opens: tcp.syn() && !tcp.ack() && !tcp.rst() && !tcp.fin(),
    })
}

/// Read a whole UDP datagram with a good checksum.
#[must_use]
pub fn read_datagram(packet: &[u8]) -> Option<Datagram<'_>> {
    let (source, destination, payload) = read_ip(packet, IpProtocol::Udp)?;
    let udp = UdpPacket::new_checked(payload).ok()?;
    udp.verify_checksum(&source.into(), &destination.into())
        .then(|| Datagram {
            ends: Ends {
                app: SocketAddr::new(source, udp.src_port()),
                destination: SocketAddr::new(destination, udp.dst_port()),
            },
            payload: udp.payload(),
        })
}

/// The IP packet that brings the app an answer from the destination, or `None` if the tunnel does not take one that long.
#[must_use]
pub fn write_datagram(ends: Ends, payload: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let udp = UdpRepr {
        src_port: ends.destination.port(),
        dst_port: ends.app.port(),
    };
    let udp_length = udp.header_len() + payload.len();
    let sums = ChecksumCapabilities::default();
    let (mut packet, ip_length) = match (ends.destination.ip(), ends.app.ip()) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => {
            let ip = Ipv4Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: udp_length,
                hop_limit: 64,
            };
            let length = ip.buffer_len();
            if length + udp_length > mtu {
                return None;
            }
            let mut packet = vec![0; length + udp_length];
            ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet), &sums);
            (packet, length)
        }
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => {
            let ip = Ipv6Repr {
                src_addr,
                dst_addr,
                next_header: IpProtocol::Udp,
                payload_len: udp_length,
                hop_limit: 64,
            };
            let length = ip.buffer_len();
            if length + udp_length > mtu {
                return None;
            }
            let mut packet = vec![0; length + udp_length];
            ip.emit(&mut Ipv6Packet::new_unchecked(&mut packet));
            (packet, length)
        }
        _ => return None,
    };
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut packet[ip_length..]),
        &ends.destination.ip().into(),
        &ends.app.ip().into(),
        payload.len(),
        |space| space.copy_from_slice(payload),
        &sums,
    );
    Some(packet)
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
