//! Per-packet cost of the hot path: parse, find the flow, update it.
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use scent_core::event::SECOND;
use scent_core::parse::{ACK, Link, SYN};
use scent_core::tracker::{Config, Meta, Tracker};

fn tcp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8, payload: usize) -> Vec<u8> {
    let total = (40 + payload) as u16;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    p.resize(p.len() + payload, 0x17);
    p
}

fn bench(c: &mut Criterion) {
    let me = [10, 0, 0, 2];
    // 4096 established flows, data packets in both directions, round robin:
    // the steady state of a busy host after the handshakes.
    let flows = 4096u32;
    let packets: Vec<Vec<u8>> = (0..flows)
        .flat_map(|i| {
            let remote = [93, 184, (i >> 8) as u8, i as u8];
            let port = 30000 + (i % 30000) as u16;
            [
                tcp(me, port, remote, 443, ACK, 1200),
                tcp(remote, 443, me, port, ACK, 1400),
            ]
        })
        .collect();
    let mut group = c.benchmark_group("tracker");
    group.throughput(Throughput::Elements(packets.len() as u64));
    group.bench_function("established_4096_flows", |b| {
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::V4(Ipv4Addr::from(me))]);
        for i in 0..flows {
            let remote = [93, 184, (i >> 8) as u8, i as u8];
            let port = 30000 + (i % 30000) as u16;
            t.ingest(&Meta::at(0), Link::Raw, &tcp(me, port, remote, 443, SYN, 0));
        }
        let mut out = Vec::new();
        let mut now = SECOND;
        b.iter(|| {
            for p in &packets {
                t.ingest(&Meta::at(now), Link::Raw, black_box(p));
            }
            now += 1000;
            out.clear();
            t.flush(now, &mut out);
            black_box(out.len());
        });
    });
    group.throughput(Throughput::Elements(u64::from(flows)));
    group.bench_function("new_flow_syn", |b| {
        let syns: Vec<Vec<u8>> = (0..flows)
            .map(|i| {
                tcp(
                    me,
                    1024 + (i % 60000) as u16,
                    [198, 51, (i >> 8) as u8, i as u8],
                    443,
                    SYN,
                    0,
                )
            })
            .collect();
        // Build and drop the table outside the timed part.
        b.iter_batched(
            || {
                let mut t = Tracker::new(Config::default());
                t.set_local([IpAddr::V4(Ipv4Addr::from(me))]);
                t
            },
            |mut t| {
                for p in &syns {
                    t.ingest(&Meta::at(0), Link::Raw, black_box(p));
                }
                t
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

/// The floor under `tracker/established_4096_flows`: the same packets
/// parsed, and their flow found by one or two probes of a hash map with an
/// integer key, and a counter bumped. No status, no names, no flush. The
/// tracker cannot get much cheaper than this per packet.
fn bench_floor(c: &mut Criterion) {
    use scent_core::parse::{self, Transport};
    use std::collections::HashMap;
    let me = [10, 0, 0, 2];
    let flows = 4096u32;
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    };
    let mut index: HashMap<(u128, u128, u32), u32, foldhash::fast::RandomState> =
        HashMap::default();
    let packets: Vec<Vec<u8>> = (0..flows)
        .flat_map(|i| {
            let remote = [93, 184, (i >> 8) as u8, i as u8];
            let port = 30000 + (i % 30000) as u16;
            index.insert(
                (
                    bits(IpAddr::V4(Ipv4Addr::from(me))),
                    bits(IpAddr::V4(Ipv4Addr::from(remote))),
                    (u32::from(port) << 16) | 443,
                ),
                i,
            );
            [
                tcp(me, port, remote, 443, ACK, 1200),
                tcp(remote, 443, me, port, ACK, 1400),
            ]
        })
        .collect();
    let mut counts = vec![0u64; flows as usize];
    let mut group = c.benchmark_group("floor");
    group.throughput(Throughput::Elements(packets.len() as u64));
    group.bench_function("parse_and_probe_4096_flows", |b| {
        b.iter(|| {
            for p in &packets {
                let Some(packet) = parse::parse(Link::Raw, black_box(p)) else {
                    continue;
                };
                let Transport::Tcp { sport, dport, .. } = packet.transport else {
                    continue;
                };
                let (src, dst) = (bits(packet.src), bits(packet.dst));
                let found = index
                    .get(&(src, dst, (u32::from(sport) << 16) | u32::from(dport)))
                    .or_else(|| {
                        index.get(&(dst, src, (u32::from(dport) << 16) | u32::from(sport)))
                    });
                if let Some(&at) = found {
                    counts[at as usize] += u64::from(packet.ip_len);
                }
            }
            black_box(&counts);
        });
    });
    group.finish();
}

/// Grouping every flow into destinations: what a report and each UI refresh
/// cost with 100,000 flows to 10,000 destinations, named by TLS or by address
/// only (no name seen).
fn bench_store(c: &mut Criterion) {
    use scent_core::event::{Direction, Endpoint, Event, Flow, FlowKey, Proto, Status};
    use scent_core::store::{Filter, Scope, Store};
    let mut group = c.benchmark_group("store");
    group.sample_size(20);
    for (bench, named) in [
        ("destinations_100k", true),
        ("destinations_100k_ip_only", false),
    ] {
        let mut store = Store::new(0);
        let source = store.add_source("local", None, Scope::All);
        let me = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        for id in 0..100_000u64 {
            let dest = id % 10_000;
            let mut flow = Flow::new(
                id,
                FlowKey {
                    proto: Proto::Tcp,
                    local: Endpoint::new(me, 1024 + (id % 60_000) as u16),
                    remote: Endpoint::new(
                        IpAddr::V4(Ipv4Addr::new(93, 184, (dest >> 8) as u8, dest as u8)),
                        443,
                    ),
                },
                Direction::Egress,
                id,
            );
            flow.status = if id % 7 == 0 {
                Status::NoReply
            } else {
                Status::Closed
            };
            flow.sni = named.then(|| format!("host{dest}.example.com"));
            store.apply(source, Event::Flow(flow));
        }
        group.bench_function(bench, |b| {
            b.iter(|| black_box(store.destinations(&Filter::default()).attributed.len()));
        });
    }
    group.finish();
}

criterion_group!(benches, bench, bench_store, bench_floor);
criterion_main!(benches);
