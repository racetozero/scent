//! The whole user-space path of a capture, from packet bytes to the rows a
//! view draws: parse, track, flush every 250 ms of capture time, apply the
//! events to the store, and group the destinations once per second (the UI
//! refresh). The kernel's part (copying packets to scent) is measured
//! separately in a Linux container.
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use scent_core::event::{Event, SECOND, Ts};
use scent_core::parse::{ACK, FIN, Link, SYN};
use scent_core::store::{Filter, Scope, Store};
use scent_core::tracker::{Config, Meta, Tracker};

const ME: [u8; 4] = [10, 0, 0, 2];
const RESOLVER: [u8; 4] = [10, 0, 0, 53];

fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
    let total = (20 + body.len()) as u16;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(body);
    p
}

#[allow(clippy::too_many_arguments)]
fn tcp(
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
    t.extend_from_slice(&[0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend_from_slice(payload);
    ipv4(6, src, dst, &t)
}

fn udp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    ipv4(17, src, dst, &u)
}

fn dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    dns_name(&mut m, name);
    m.extend_from_slice(&[0, 1, 0, 1]);
    m
}

fn dns_answer(id: u16, name: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut m = id.to_be_bytes().to_vec();
    m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    dns_name(&mut m, name);
    m.extend_from_slice(&[0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
    m.extend_from_slice(&ip);
    m
}

/// A TLS record holding a ClientHello for `sni`, padded like a browser's.
fn client_hello(sni: &str) -> Vec<u8> {
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni.as_bytes());
    let mut exts = vec![0x00, 0x15, 0x01, 0x00];
    exts.extend(std::iter::repeat_n(0u8, 256));
    exts.extend_from_slice(&[0, 0]);
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&[0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(32);
    body.extend_from_slice(&[9; 32]);
    body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02, 1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// A busy host: `conns` HTTPS connections to `hosts` names, each looked up
/// first, then a handshake, a ClientHello, `data` packets each way and a
/// close, interleaved 64 connections at a time; one in 16 is dropped by a
/// firewall. Timestamps advance 10 µs per packet.
fn workload(conns: u32, hosts: u32, data: u32) -> Vec<(Ts, Vec<u8>)> {
    let mut lanes: Vec<Vec<Vec<u8>>> = Vec::new();
    for c in 0..conns {
        let h = c % hosts;
        let name = format!("svc{h}.example.com");
        let ip = [93, 184, (h >> 8) as u8, h as u8];
        let port = 1024 + (c % 60_000) as u16;
        let mut p = vec![
            udp(ME, port, RESOLVER, 53, &dns_query(c as u16, &name)),
            udp(RESOLVER, 53, ME, port, &dns_answer(c as u16, &name, ip)),
            tcp(ME, port, ip, 443, 1, SYN, b""),
        ];
        if c % 16 == 15 {
            lanes.push(p);
            continue;
        }
        p.push(tcp(ip, 443, ME, port, 1, SYN | ACK, b""));
        let hello = client_hello(&name);
        p.push(tcp(ME, port, ip, 443, 2, ACK, &hello));
        let mut seq = 2 + hello.len() as u32;
        for i in 0..data {
            p.push(tcp(ip, 443, ME, port, 2 + i * 1400, ACK, &[0x17; 1400]));
            p.push(tcp(ME, port, ip, 443, seq, ACK, &[0x17; 100]));
            seq += 100;
        }
        p.push(tcp(ME, port, ip, 443, seq, FIN | ACK, b""));
        p.push(tcp(ip, 443, ME, port, 2 + data * 1400, FIN | ACK, b""));
        lanes.push(p);
    }
    let mut out = Vec::new();
    let mut ts = 1_765_000_000 * SECOND;
    for group in lanes.chunks(64) {
        let longest = group.iter().map(Vec::len).max().unwrap_or(0);
        for i in 0..longest {
            for lane in group {
                if let Some(p) = lane.get(i) {
                    out.push((ts, p.clone()));
                    ts += 10;
                }
            }
        }
    }
    out
}

/// One capture session over `packets`; returns the destination count so
/// nothing is optimized away.
fn session(packets: &[(Ts, Vec<u8>)]) -> usize {
    let mut tracker = Tracker::new(Config::default());
    tracker.set_local([IpAddr::V4(Ipv4Addr::from(ME))]);
    let mut store = Store::new(packets[0].0);
    let source = store.add_source("local", None, Scope::All);
    let mut events: Vec<Event> = Vec::new();
    let mut next_flush = packets[0].0 + SECOND / 4;
    let mut next_view = packets[0].0 + SECOND;
    let mut rows = 0;
    for (ts, bytes) in packets {
        if *ts >= next_flush {
            tracker.flush(*ts, &mut events);
            store.apply_all(source, events.drain(..));
            next_flush = ts + SECOND / 4;
            if *ts >= next_view {
                rows = store.destinations(&Filter::default()).attributed.len();
                next_view = ts + SECOND;
            }
        }
        tracker.ingest(&Meta::at(*ts), Link::Raw, black_box(bytes));
    }
    let end = packets.last().map_or(0, |p| p.0) + 10 * SECOND;
    tracker.flush(end, &mut events);
    store.apply_all(source, events.drain(..));
    rows.max(store.destinations(&Filter::default()).attributed.len())
}

fn bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("pipeline");
    group.sample_size(10);
    // 20k connections to 2k names, 8 data packets each way: ~400k packets,
    // 4 s of capture time.
    let packets = workload(20_000, 2_000, 8);
    group.throughput(Throughput::Elements(packets.len() as u64));
    group.bench_function("https_20k_conns", |b| {
        b.iter_batched(|| (), |()| session(&packets), BatchSize::SmallInput);
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
