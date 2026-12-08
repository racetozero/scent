//! Properties of the tracker over random packet traces, beyond the example
//! tests: what it concludes about a flow must not depend on the other flows
//! around it, on how often the capture flushes, or lose or double a packet.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use proptest::prelude::*;

use crate::dns;
use crate::event::{DnsRecord, Event, Flow, SECOND, Ts};
use crate::parse::build::*;
use crate::parse::{ACK, FIN, Link, RST, SYN};
use crate::tracker::{Config, Meta, Tracker};

const ME: [u8; 4] = [10, 0, 0, 2];
const RESOLVER: [u8; 4] = [10, 0, 0, 53];
const T0: Ts = 1_765_000_000 * SECOND;

/// One thing that can happen on a flow.
#[derive(Clone, Copy, Debug)]
enum Act {
    /// The client's SYN; `fresh` picks another sequence number (a new
    /// connection on the same ports) instead of a retry.
    Syn {
        fresh: bool,
    },
    SynAck,
    ClientData(u8),
    ServerData(u8),
    ClientRst,
    ServerRst,
    ClientFin,
    ServerFin,
    /// An ICMP error about the flow: port, prohibited or host unreachable.
    Icmp(u8),
    /// A DNS question on the flow's resolver port, and maybe its answer.
    Lookup {
        answered: bool,
        delay_ms: u16,
    },
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        any::<bool>().prop_map(|fresh| Act::Syn { fresh }),
        Just(Act::SynAck),
        (1u8..=200).prop_map(Act::ClientData),
        (1u8..=200).prop_map(Act::ServerData),
        Just(Act::ClientRst),
        Just(Act::ServerRst),
        Just(Act::ClientFin),
        Just(Act::ServerFin),
        prop_oneof![Just(3u8), Just(13), Just(1)].prop_map(Act::Icmp),
        (any::<bool>(), 0u16..9000)
            .prop_map(|(answered, delay_ms)| Act::Lookup { answered, delay_ms }),
    ]
}

/// A flow: UDP or TCP, and its actions with the milliseconds before each.
#[derive(Clone, Debug)]
struct Script {
    udp: bool,
    start_ms: u32,
    acts: Vec<(u16, Act)>,
}

fn script() -> impl Strategy<Value = Script> {
    (
        any::<bool>(),
        0u32..5000,
        prop::collection::vec((0u16..4000, act()), 1..10),
    )
        .prop_map(|(udp, start_ms, acts)| Script {
            udp,
            start_ms,
            acts,
        })
}

/// The packets of flow `n`, with their times. Every flow has its own ports
/// and remote address, so flows never share a key.
fn packets(n: usize, s: &Script) -> Vec<(Ts, Vec<u8>)> {
    let port = 40000 + n as u16 * 10;
    let remote = [93, 184, 0, n as u8 + 1];
    let rport = 443;
    let mut out = Vec::new();
    let mut ms = u64::from(s.start_ms);
    let mut isn = 1000u32;
    let mut query_id = n as u16 * 100;
    for &(gap, a) in &s.acts {
        ms += u64::from(gap);
        let at = T0 + ms * 1000;
        if let Act::Syn { fresh: true } = a {
            isn = isn.wrapping_add(7919);
        }
        let client = |flags, payload: &[u8]| {
            if s.udp {
                udp_v4(ME, port, remote, rport, payload)
            } else {
                tcp_v4(ME, port, remote, rport, isn, flags, payload)
            }
        };
        let server = |flags, payload: &[u8]| {
            if s.udp {
                udp_v4(remote, rport, ME, port, payload)
            } else {
                tcp_v4(remote, rport, ME, port, 7, flags, payload)
            }
        };
        let packet = match a {
            Act::Syn { .. } => client(SYN, b""),
            Act::SynAck => server(SYN | ACK, b""),
            Act::ClientData(n) => client(ACK, &vec![0x41; usize::from(n)]),
            Act::ServerData(n) => server(ACK, &vec![0x42; usize::from(n)]),
            Act::ClientRst => client(RST, b""),
            Act::ServerRst => server(RST | ACK, b""),
            Act::ClientFin => client(FIN | ACK, b""),
            Act::ServerFin => server(FIN | ACK, b""),
            Act::Icmp(code) => icmp_unreachable_v4([10, 0, 0, 1], ME, code, &client(SYN, b"")),
            Act::Lookup { answered, delay_ms } => {
                query_id += 1;
                let dport = port + 1;
                let name = format!("flow{n}.example.com");
                out.push((
                    at,
                    udp_v4(
                        ME,
                        dport,
                        RESOLVER,
                        53,
                        &dns::build::query(query_id, &name, 1),
                    ),
                ));
                if answered {
                    let answer = dns::build::response(query_id, &name, None, &[remote], 0);
                    out.push((
                        at + u64::from(delay_ms) * 1000,
                        udp_v4(RESOLVER, 53, ME, dport, &answer),
                    ));
                }
                continue;
            }
        };
        out.push((at, packet));
    }
    out
}

/// What a capture concluded: the last record of every flow (by id) and the
/// DNS records, sorted; and the packet totals.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    flows: BTreeMap<u64, Flow>,
    dns: Vec<DnsRecord>,
    packets: u64,
    bytes: u64,
}

/// Feed `packets` (sorted by time) and flush every `cadence`, or only at
/// the end when `cadence` is `None`.
fn run(packets: &[(Ts, Vec<u8>)], cadence: Option<Ts>) -> Outcome {
    let mut t = Tracker::new(Config::default());
    t.set_local([IpAddr::V4(Ipv4Addr::from(ME))]);
    let mut events = Vec::new();
    let mut next = cadence.map(|c| T0 + c);
    for (at, bytes) in packets {
        while let (Some(n), Some(c)) = (next, cadence)
            && n <= *at
        {
            t.flush(n, &mut events);
            next = Some(n + c);
        }
        t.ingest(&Meta::at(*at), Link::Raw, bytes);
    }
    let end = packets.last().map_or(T0, |p| p.0) + 20 * SECOND;
    t.flush(end, &mut events);
    let mut flows = BTreeMap::new();
    let mut dns = Vec::new();
    for e in events {
        match e {
            Event::Flow(f) => {
                flows.insert(f.id, f);
            }
            Event::Dns(d) => dns.push(d),
            _ => {}
        }
    }
    dns.sort_by_key(|d| (d.ts, d.client, d.name.clone(), d.answered));
    Outcome {
        flows,
        dns,
        packets: t.stats().packets,
        bytes: t.stats().bytes,
    }
}

fn merged(scripts: &[Script]) -> Vec<(Ts, Vec<u8>)> {
    let mut all: Vec<(Ts, Vec<u8>)> = scripts
        .iter()
        .enumerate()
        .flat_map(|(n, s)| packets(n, s))
        .collect();
    all.sort_by_key(|p| p.0);
    all
}

/// A flow record without its id, which depends on creation order.
fn anonymous(f: &Flow) -> Flow {
    Flow { id: 0, ..f.clone() }
}

proptest! {
    // 2000 cases per run; PROPTEST_CASES=100000 searches deeper.
    #![proptest_config(ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|n| n.parse().ok()).unwrap_or(2000),
        ..ProptestConfig::default()
    })]

    /// A flow's records are the same whether it runs alone or among others.
    #[test]
    fn a_flow_ends_the_same_alone_or_among_others(
        scripts in prop::collection::vec(script(), 1..6)
    ) {
        let together = run(&merged(&scripts), Some(SECOND / 4));
        let mut expected: Vec<Flow> = Vec::new();
        let mut expected_dns: Vec<DnsRecord> = Vec::new();
        for (n, s) in scripts.iter().enumerate() {
            let mut alone = packets(n, s);
            alone.sort_by_key(|p| p.0);
            let outcome = run(&alone, Some(SECOND / 4));
            expected.extend(outcome.flows.values().map(anonymous));
            expected_dns.extend(outcome.dns);
        }
        let mut got: Vec<Flow> = together.flows.values().map(anonymous).collect();
        let order = |f: &Flow| (f.key.local.port, f.key.proto, f.first_seen, f.last_seen);
        got.sort_by_key(order);
        expected.sort_by_key(order);
        prop_assert_eq!(got, expected);
        expected_dns.sort_by_key(|d| (d.ts, d.client, d.name.clone(), d.answered));
        prop_assert_eq!(together.dns, expected_dns);
    }

    /// The capture's conclusions do not depend on how often it flushes.
    #[test]
    fn the_outcome_does_not_depend_on_the_flush_cadence(
        scripts in prop::collection::vec(script(), 1..6)
    ) {
        let trace = merged(&scripts);
        let reference = run(&trace, Some(SECOND / 4));
        prop_assert_eq!(&run(&trace, Some(SECOND)), &reference);
        prop_assert_eq!(&run(&trace, Some(7 * SECOND)), &reference);
        prop_assert_eq!(&run(&trace, None), &reference);
    }

    /// Every packet of a flow is counted once, in the flow and the totals.
    #[test]
    fn every_packet_is_counted_once(
        scripts in prop::collection::vec(script(), 1..6)
    ) {
        let trace = merged(&scripts);
        let outcome = run(&trace, Some(SECOND / 4));
        let icmp: Vec<&(Ts, Vec<u8>)> = trace.iter().filter(|p| p.1[9] == 1).collect();
        let in_flows: u64 = outcome.flows.values().map(|f| f.tx_packets + f.rx_packets).sum();
        let flow_bytes: u64 = outcome.flows.values().map(|f| f.tx_bytes + f.rx_bytes).sum();
        let icmp_bytes: u64 = icmp.iter().map(|p| p.1.len() as u64).sum();
        prop_assert_eq!(in_flows + icmp.len() as u64, outcome.packets);
        prop_assert_eq!(in_flows + icmp.len() as u64, trace.len() as u64);
        prop_assert_eq!(flow_bytes + icmp_bytes, outcome.bytes);
    }
}
