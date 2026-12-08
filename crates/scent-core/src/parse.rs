//! Zero-copy parsing of link, IP, TCP, UDP and ICMP headers.
//!
//! Every read goes through `slice::get`, so a truncated or hostile packet
//! returns `None` instead of panicking. Nothing here allocates.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::event::Proto;

/// The link-layer framing in front of the IP header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    /// Ethernet II, with up to two VLAN tags.
    Ethernet,
    /// The packet starts at the IP header (Linux cooked `SOCK_DGRAM`, tun).
    Raw,
    /// BSD loopback: a 4-byte address family in host byte order.
    Null,
    /// OpenBSD loopback: a 4-byte address family in network byte order.
    Loop,
    /// Linux cooked capture v1 (16-byte header).
    Sll,
    /// Linux cooked capture v2 (20-byte header).
    Sll2,
}

impl Link {
    /// The link type for a pcap DLT number.
    pub fn from_dlt(dlt: i32) -> Option<Self> {
        Some(match dlt {
            0 => Link::Null,
            1 => Link::Ethernet,
            12 | 14 | 101 => Link::Raw,
            108 => Link::Loop,
            113 => Link::Sll,
            276 => Link::Sll2,
            _ => return None,
        })
    }
}

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unreachable {
    /// Port unreachable: nothing listens (for UDP, the "refused" of TCP).
    Port,
    /// Administratively prohibited: a firewall rejected the packet.
    Prohibited,
    /// Host or network unreachable, no route.
    Host,
}

/// The ports and addresses of the packet an ICMP error quotes. That packet
/// was sent by the receiver of the ICMP error, so `src` is the local side.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Quoted {
    pub proto: Proto,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport<'a> {
    Tcp {
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &'a [u8],
    },
    Udp {
        sport: u16,
        dport: u16,
        payload: &'a [u8],
    },
    Unreachable {
        kind: Unreachable,
        quoted: Quoted,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The IP total length: bytes on the wire above the link layer, even when
    /// the capture kept only the first part of the packet.
    pub ip_len: u32,
    pub transport: Transport<'a>,
}

impl Packet<'_> {
    /// DNS on port 53, or an ICMP error about it (a resolver that refuses).
    pub fn is_dns(&self) -> bool {
        match self.transport {
            Transport::Tcp { sport, dport, .. } | Transport::Udp { sport, dport, .. } => {
                sport == 53 || dport == 53
            }
            Transport::Unreachable { quoted, .. } => quoted.sport == 53 || quoted.dport == 53,
        }
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn v4_at(data: &[u8], at: usize) -> Option<IpAddr> {
    let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(b)))
}

fn v6_at(data: &[u8], at: usize) -> Option<IpAddr> {
    let b: [u8; 16] = data.get(at..at + 16)?.try_into().ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(b)))
}

/// Strip the link layer. Returns the IP packet, or `None` for non-IP frames.
pub fn strip_link(link: Link, data: &[u8]) -> Option<&[u8]> {
    match link {
        Link::Raw => Some(data),
        Link::Ethernet => {
            let mut at = 12;
            let mut ethertype = u16_at(data, at)?;
            for _ in 0..2 {
                if ethertype == 0x8100 || ethertype == 0x88a8 {
                    at += 4;
                    ethertype = u16_at(data, at)?;
                }
            }
            is_ip_ethertype(ethertype).then(|| data.get(at + 2..))?
        }
        Link::Null | Link::Loop => {
            let family: [u8; 4] = data.get(..4)?.try_into().ok()?;
            let family = if link == Link::Loop {
                u32::from_be_bytes(family)
            } else {
                u32::from_ne_bytes(family)
            };
            // AF_INET is 2 everywhere; AF_INET6 is 24, 28 or 30 on the BSDs.
            matches!(family, 2 | 24 | 28 | 30).then(|| data.get(4..))?
        }
        Link::Sll => is_ip_ethertype(u16_at(data, 14)?).then(|| data.get(16..))?,
        Link::Sll2 => is_ip_ethertype(u16_at(data, 0)?).then(|| data.get(20..))?,
    }
}

fn is_ip_ethertype(ethertype: u16) -> bool {
    ethertype == 0x0800 || ethertype == 0x86dd
}

/// Parse an IP packet down to the transport header.
pub fn parse_ip(data: &[u8]) -> Option<Packet<'_>> {
    match data.first()? >> 4 {
        4 => parse_v4(data, false),
        6 => parse_v6(data, false),
        _ => None,
    }
}

pub fn parse(link: Link, data: &[u8]) -> Option<Packet<'_>> {
    parse_ip(strip_link(link, data)?)
}

/// Where the transport header of an IPv4 packet starts and ends, from the
/// captured length, the header length and the IP total length; `None` when
/// the header does not fit in what was captured.
///
/// The IP total length is trusted over the capture when it is shorter
/// (Ethernet padding), but nothing past the capture is read.
/// `formal/lean/ScentModel/Ipv4.lean` proves this never panics and stays
/// inside the capture, for every input; the first version clamped before it
/// checked that the header fit, and one short packet with a long header made
/// `clamp` panic.
pub fn ipv4_body(captured: usize, ihl: usize, total: usize) -> Option<(usize, usize)> {
    if ihl < 20 || captured < ihl {
        return None;
    }
    Some((ihl, total.clamp(ihl, captured)))
}

/// `quoted` is set inside an ICMP error, where the inner packet is cut after
/// 8 transport bytes and must not recurse into another ICMP error.
fn parse_v4(data: &[u8], quoted: bool) -> Option<Packet<'_>> {
    let ihl = usize::from(data.first()? & 0x0f) * 4;
    let total = u16_at(data, 2)?;
    let fragment = u16_at(data, 6)? & 0x1fff;
    let proto = *data.get(9)?;
    let src = v4_at(data, 12)?;
    let dst = v4_at(data, 16)?;
    if fragment != 0 {
        // Later fragments carry no transport header.
        return None;
    }
    let (start, end) = ipv4_body(data.len(), ihl, usize::from(total))?;
    let body = data.get(start..end)?;
    let transport = parse_transport(proto, body, quoted, false)?;
    Some(Packet {
        src,
        dst,
        ip_len: u32::from(total),
        transport,
    })
}

fn parse_v6(data: &[u8], quoted: bool) -> Option<Packet<'_>> {
    let payload_len = u16_at(data, 4)?;
    let mut next = *data.get(6)?;
    let src = v6_at(data, 8)?;
    let dst = v6_at(data, 24)?;
    // `v6_at(data, 24)` above proves 40 bytes are there.
    let end = (40 + usize::from(payload_len)).min(data.len());
    let mut at = 40;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                next = *data.get(at)?;
                at += (usize::from(*data.get(at + 1)?) + 1) * 8;
            }
            44 => {
                let offset = u16_at(data, at + 2)? >> 3;
                if offset != 0 {
                    return None;
                }
                next = *data.get(at)?;
                at += 8;
            }
            51 => {
                next = *data.get(at)?;
                at += (usize::from(*data.get(at + 1)?) + 2) * 4;
            }
            _ => break,
        }
    }
    let body = data.get(at..end.max(at))?;
    let transport = parse_transport(next, body, quoted, true)?;
    Some(Packet {
        src,
        dst,
        ip_len: 40 + u32::from(payload_len),
        transport,
    })
}

fn parse_transport(proto: u8, body: &[u8], quoted: bool, v6: bool) -> Option<Transport<'_>> {
    match proto {
        6 => {
            let sport = u16_at(body, 0)?;
            let dport = u16_at(body, 2)?;
            let seq = u32_at(body, 4)?;
            if quoted {
                return Some(Transport::Tcp {
                    sport,
                    dport,
                    seq,
                    flags: 0,
                    payload: &[],
                });
            }
            let offset = usize::from(body.get(12)? >> 4) * 4;
            let flags = *body.get(13)?;
            let payload = body.get(offset.max(20)..).unwrap_or_default();
            Some(Transport::Tcp {
                sport,
                dport,
                seq,
                flags,
                payload,
            })
        }
        17 => Some(Transport::Udp {
            sport: u16_at(body, 0)?,
            dport: u16_at(body, 2)?,
            payload: body.get(8..).unwrap_or_default(),
        }),
        1 if !v6 && !quoted => parse_icmp(body, false),
        58 if v6 && !quoted => parse_icmp(body, true),
        _ => None,
    }
}

fn parse_icmp(body: &[u8], v6: bool) -> Option<Transport<'_>> {
    let kind = *body.first()?;
    let code = *body.get(1)?;
    let kind = match (v6, kind, code) {
        (false, 3, 3) | (true, 1, 4) => Unreachable::Port,
        (false, 3, 9 | 10 | 13) | (true, 1, 1 | 5 | 6) => Unreachable::Prohibited,
        // Fragmentation needed: path MTU discovery, not a blocked path.
        (false, 3, 4) => return None,
        (false, 3, _) | (true, 1, _) => Unreachable::Host,
        _ => return None,
    };
    let inner = body.get(8..)?;
    let packet = if v6 {
        parse_v6(inner, true)?
    } else {
        parse_v4(inner, true)?
    };
    let quoted = match packet.transport {
        Transport::Tcp { sport, dport, .. } => Quoted {
            proto: Proto::Tcp,
            src: packet.src,
            dst: packet.dst,
            sport,
            dport,
        },
        Transport::Udp { sport, dport, .. } => Quoted {
            proto: Proto::Udp,
            src: packet.src,
            dst: packet.dst,
            sport,
            dport,
        },
        Transport::Unreachable { .. } => return None,
    };
    Some(Transport::Unreachable { kind, quoted })
}

#[cfg(test)]
pub(crate) mod build {
    fn checksum_free_v4(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
        let total = (20 + body.len()) as u16;
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(body);
        p
    }

    pub fn tcp_v4(
        src: [u8; 4],
        sport: u16,
        dst: [u8; 4],
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut t = Vec::with_capacity(20 + payload.len());
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t.extend_from_slice(payload);
        checksum_free_v4(6, src, dst, &t)
    }

    pub fn udp_v4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::with_capacity(8 + payload.len());
        u.extend_from_slice(&sport.to_be_bytes());
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(payload);
        checksum_free_v4(17, src, dst, &u)
    }

    /// An ICMP destination unreachable from `router` that quotes `original`.
    pub fn icmp_unreachable_v4(router: [u8; 4], to: [u8; 4], code: u8, original: &[u8]) -> Vec<u8> {
        let mut body = vec![3, code, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&original[..original.len().min(28)]);
        checksum_free_v4(1, router, to, &body)
    }

    pub fn ethernet(ip: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        let v6 = ip.first().is_some_and(|b| b >> 4 == 6);
        frame.extend_from_slice(if v6 { &[0x86, 0xdd] } else { &[0x08, 0x00] });
        frame.extend_from_slice(ip);
        frame
    }

    pub fn tcp_v6(src: [u8; 16], sport: u16, dst: [u8; 16], dport: u16, flags: u8) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        // A hop-by-hop extension header in front of TCP.
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((8 + t.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 64]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(&t);
        p
    }

    /// An ICMPv6 destination unreachable (type 1) quoting `original`.
    pub fn icmp_unreachable_v6(
        router: [u8; 16],
        to: [u8; 16],
        code: u8,
        original: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((8 + original.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[58, 64]);
        p.extend_from_slice(&router);
        p.extend_from_slice(&to);
        p.extend_from_slice(&[1, code, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(original);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn parses_tcp_over_ethernet_with_a_vlan_tag() {
        let ip = tcp_v4([10, 0, 0, 2], 50000, [93, 184, 216, 34], 443, 9, SYN, b"");
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x05, 0x08, 0x00]);
        frame.extend_from_slice(&ip);
        let packet = parse(Link::Ethernet, &frame).unwrap();
        assert_eq!(packet.src.to_string(), "10.0.0.2");
        assert_eq!(packet.ip_len, 40);
        assert!(matches!(
            packet.transport,
            Transport::Tcp {
                sport: 50000,
                dport: 443,
                seq: 9,
                flags: SYN,
                payload: []
            }
        ));
    }

    #[test]
    fn skips_ipv6_extension_headers() {
        let mut a = [0u8; 16];
        a[15] = 1;
        let mut b = [0u8; 16];
        b[0] = 0x20;
        b[1] = 0x01;
        let wire = tcp_v6(a, 1234, b, 80, SYN | ACK);
        let packet = parse(Link::Raw, &wire).unwrap();
        assert!(matches!(
            packet.transport,
            Transport::Tcp { sport: 1234, dport: 80, flags, .. } if flags == SYN | ACK
        ));
    }

    #[test]
    fn reads_the_quoted_packet_of_an_icmp_prohibited() {
        let original = udp_v4([10, 0, 0, 2], 40000, [8, 8, 8, 8], 53, b"xxxx");
        let icmp = icmp_unreachable_v4([10, 0, 0, 1], [10, 0, 0, 2], 13, &original);
        let packet = parse(Link::Raw, &icmp).unwrap();
        let Transport::Unreachable { kind, quoted } = packet.transport else {
            panic!("{packet:?}");
        };
        assert_eq!(kind, Unreachable::Prohibited);
        assert_eq!(
            (quoted.proto, quoted.sport, quoted.dport),
            (Proto::Udp, 40000, 53)
        );
        assert_eq!(quoted.dst.to_string(), "8.8.8.8");
        // Fragmentation needed (code 4) is path MTU discovery, not a block.
        let mtu = icmp_unreachable_v4([10, 0, 0, 1], [10, 0, 0, 2], 4, &original);
        assert!(parse(Link::Raw, &mtu).is_none());
    }

    #[test]
    fn truncated_and_hostile_input_returns_none() {
        let ip = tcp_v4([1, 2, 3, 4], 1, [5, 6, 7, 8], 2, 0, SYN, b"hello");
        for cut in 0..40 {
            // Before the TCP flags (byte 13 after a 20-byte IP header) there
            // is no packet to report.
            assert_eq!(
                parse(Link::Raw, &ip[..cut]).is_none(),
                cut < 34,
                "cut {cut}"
            );
            let _ = parse(Link::Ethernet, &ip[..cut]);
            let _ = parse(Link::Sll2, &ip[..cut]);
        }
        // A data offset that points past the end yields an empty payload.
        let mut bad = ip.clone();
        bad[20 + 12] = 0xf0;
        assert!(matches!(
            parse(Link::Raw, &bad).unwrap().transport,
            Transport::Tcp { payload: [], .. }
        ));
        assert!(parse(Link::Raw, &[0x45]).is_none());
        assert!(parse(Link::Raw, &[0x75; 64]).is_none());
    }

    #[test]
    fn a_header_longer_than_the_capture_is_rejected_not_a_panic() {
        // IHL says 60 bytes of header; only 30 bytes were captured.
        let mut ip = tcp_v4([1, 2, 3, 4], 1, [5, 6, 7, 8], 2, 0, SYN, b"");
        ip[0] = 0x4f;
        ip.truncate(30);
        assert!(parse(Link::Raw, &ip).is_none());
    }

    #[test]
    fn strips_bsd_loopback_and_cooked_headers() {
        let ip = udp_v4([127, 0, 0, 1], 1, [127, 0, 0, 1], 2, b"");
        let mut null = 2u32.to_ne_bytes().to_vec();
        null.extend_from_slice(&ip);
        assert!(parse(Link::Null, &null).is_some());
        let mut sll2 = vec![0x08, 0x00];
        sll2.extend_from_slice(&[0; 18]);
        sll2.extend_from_slice(&ip);
        assert!(parse(Link::Sll2, &sll2).is_some());
        assert!(parse(Link::Ethernet, &ethernet(&ip)).is_some());
    }
}
