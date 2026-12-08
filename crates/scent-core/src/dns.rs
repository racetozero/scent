//! A small DNS message reader: the first question, and the A, AAAA and CNAME
//! answers. It follows compression pointers with a jump limit, so a hostile
//! packet cannot loop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    pub rcode: u8,
    /// The question name: lower case, no final dot.
    pub name: String,
    pub qtype: u16,
    pub ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    /// The smallest TTL of the address answers.
    pub ttl: u32,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read the name at `at` into `out`. Returns the offset after the name where
/// it starts (not after a pointer target).
fn read_name(data: &[u8], mut at: usize, out: &mut String) -> Option<usize> {
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *data.get(at)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return Some(end.unwrap_or(at + 1));
                }
                let label = data.get(at + 1..at + 1 + usize::from(len))?;
                if !out.is_empty() {
                    out.push('.');
                }
                if out.len() + label.len() > 253 {
                    return None;
                }
                out.extend(label.iter().map(|&b| {
                    if b.is_ascii_graphic() {
                        char::from(b.to_ascii_lowercase())
                    } else {
                        '?'
                    }
                }));
                at += 1 + usize::from(len);
            }
            0xc0 => {
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                let target = usize::from(u16_at(data, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                at = target;
            }
            _ => return None,
        }
    }
}

pub fn parse(data: &[u8]) -> Option<Message> {
    let id = u16_at(data, 0)?;
    let flags = u16_at(data, 2)?;
    let qdcount = u16_at(data, 4)?;
    let ancount = u16_at(data, 6)?;
    // Standard queries only; opcode 0.
    if qdcount == 0 || (flags >> 11) & 0x0f != 0 {
        return None;
    }
    let mut name = String::new();
    let mut at = read_name(data, 12, &mut name)?;
    let qtype = u16_at(data, at)?;
    at += 4;
    let response = flags & 0x8000 != 0;
    let mut message = Message {
        id,
        response,
        rcode: (flags & 0x000f) as u8,
        name,
        qtype,
        ips: Vec::new(),
        cnames: Vec::new(),
        ttl: u32::MAX,
    };
    for _ in 1..qdcount.min(4) {
        let mut skip = String::new();
        at = read_name(data, at, &mut skip)? + 4;
    }
    if response {
        // A response cut inside its answers (the first segment of DNS over
        // TCP) keeps the records that arrived.
        for _ in 0..ancount.min(64) {
            let Some(next) = read_answer(data, at, &mut message) else {
                break;
            };
            at = next;
        }
    }
    if message.ttl == u32::MAX {
        message.ttl = 0;
    }
    Some(message)
}

/// Read one answer record into `message`; returns the offset after it.
fn read_answer(data: &[u8], at: usize, message: &mut Message) -> Option<usize> {
    let mut owner = String::new();
    let at = read_name(data, at, &mut owner)?;
    let rtype = u16_at(data, at)?;
    let ttl = u32_at(data, at + 4)?;
    let rdlen = usize::from(u16_at(data, at + 8)?);
    let rdata_at = at + 10;
    let rdata = data.get(rdata_at..rdata_at + rdlen)?;
    match (rtype, rdlen) {
        (1, 4) => {
            let b: [u8; 4] = rdata.try_into().ok()?;
            message.ips.push(IpAddr::V4(Ipv4Addr::from(b)));
            message.ttl = message.ttl.min(ttl);
        }
        (28, 16) => {
            let b: [u8; 16] = rdata.try_into().ok()?;
            message.ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            message.ttl = message.ttl.min(ttl);
        }
        (5, _) => {
            let mut target = String::new();
            read_name(data, rdata_at, &mut target)?;
            message.cnames.push(target);
        }
        _ => {}
    }
    Some(rdata_at + rdlen)
}
#[cfg(test)]
pub(crate) mod build {
    fn name(out: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    pub fn query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        name(&mut m, qname);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m
    }

    /// A response with a CNAME (compressed against the question) and A records.
    pub fn response(
        id: u16,
        qname: &str,
        cname: Option<&str>,
        ips: &[[u8; 4]],
        rcode: u8,
    ) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        let count = ips.len() as u16 + u16::from(cname.is_some());
        m.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1]);
        m.extend_from_slice(&count.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        name(&mut m, qname);
        m.extend_from_slice(&[0, 1, 0, 1]);
        let mut owner = vec![0xc0, 12];
        if let Some(cname) = cname {
            m.extend_from_slice(&owner);
            m.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60]);
            let mut target = Vec::new();
            name(&mut target, cname);
            m.extend_from_slice(&(target.len() as u16).to_be_bytes());
            let at = m.len() as u16;
            m.extend_from_slice(&target);
            owner = vec![0xc0 | (at >> 8) as u8, at as u8];
        }
        for ip in ips {
            m.extend_from_slice(&owner);
            m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
            m.extend_from_slice(ip);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_query() {
        let m = parse(&build::query(0xbeef, "API.Example.com", 1)).unwrap();
        assert!(!m.response);
        assert_eq!(
            (m.id, m.name.as_str(), m.qtype),
            (0xbeef, "api.example.com", 1)
        );
    }

    #[test]
    fn reads_cname_and_addresses_through_compression() {
        let wire = build::response(
            7,
            "www.example.com",
            Some("edge.cdn.net"),
            &[[1, 2, 3, 4], [5, 6, 7, 8]],
            0,
        );
        let m = parse(&wire).unwrap();
        assert!(m.response);
        assert_eq!(m.cnames, ["edge.cdn.net"]);
        assert_eq!(m.ips.len(), 2);
        assert_eq!(m.ttl, 300);
    }

    #[test]
    fn reads_nxdomain() {
        let m = parse(&build::response(1, "nope.example", None, &[], 3)).unwrap();
        assert_eq!((m.rcode, m.ips.len()), (3, 0));
    }

    #[test]
    fn pointer_loops_and_truncation_fail_cleanly() {
        let mut looped = build::query(1, "a", 1);
        // Replace the name with a pointer to itself.
        looped.truncate(12);
        looped.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(parse(&looped).is_none());
        let wire = build::response(7, "www.example.com", Some("x.net"), &[[1, 2, 3, 4]], 0);
        for cut in 0..wire.len() {
            let _ = parse(&wire[..cut]);
        }
    }

    #[test]
    fn a_response_cut_inside_its_answers_keeps_what_arrived() {
        // DNS over TCP: the first segment of a large answer ends mid-record.
        let wire = build::response(7, "big.example.com", None, &[[1, 2, 3, 4], [5, 6, 7, 8]], 0);
        let m = parse(&wire[..wire.len() - 2]).unwrap();
        assert_eq!((m.name.as_str(), m.rcode), ("big.example.com", 0));
        assert_eq!(m.ips, [IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }
}
