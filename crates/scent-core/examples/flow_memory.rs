//! Memory per flow: `cargo run --release -p scent-core --example flow_memory -- 1000000`
//! opens that many TLS connections (SYN, SYN-ACK, ClientHello) through a
//! tracker, flushes them into a store, and prints the heap bytes held per
//! flow, counted exactly by dhat (resident size varies with the OS's memory
//! compression).
use std::net::{IpAddr, Ipv4Addr};

use scent_core::event::{Event, SECOND};
use scent_core::parse::{ACK, Link, SYN};
use scent_core::store::{Filter, Scope, Store};
use scent_core::tracker::{Config, Meta, Tracker};

fn tcp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let total = (40 + payload.len()) as u16;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    p.extend_from_slice(payload);
    p
}

fn hello(sni: &str) -> Vec<u8> {
    let mut ext = vec![0, 0];
    ext.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni.as_bytes());
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![22, 3, 1];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

fn main() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let flows: u32 = std::env::args()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("usage: flow_memory <flows> [names], such as flow_memory 100000 1000");
    let names: u32 = std::env::args()
        .nth(2)
        .and_then(|n| n.parse().ok())
        .unwrap_or(1000)
        .max(1);
    let me = [10, 0, 0, 2];
    let mut tracker = Tracker::new(Config::default());
    tracker.set_local([IpAddr::V4(Ipv4Addr::from(me))]);
    let mut store = Store::new(0);
    let source = store.add_source("local", None, Scope::All);
    let mut events: Vec<Event> = Vec::new();
    let t0 = 1_765_000_000 * SECOND;
    for i in 0..flows {
        // `names` names (1000 by default) over the addresses: CDN-like sharing.
        let remote = [
            100,
            64 + (i >> 24) as u8 % 64,
            (i >> 16) as u8,
            (i >> 8) as u8,
        ];
        let remote = [remote[0], remote[1], remote[2], remote[3] ^ i as u8];
        let port = 1024 + (i % 60_000) as u16;
        let ts = t0 + u64::from(i);
        let meta = Meta::at(ts);
        tracker.ingest(&meta, Link::Raw, &tcp(me, port, remote, 443, SYN, b""));
        tracker.ingest(
            &meta,
            Link::Raw,
            &tcp(remote, 443, me, port, SYN | ACK, b""),
        );
        let name = format!("svc{}.example.com", i % names);
        tracker.ingest(
            &meta,
            Link::Raw,
            &tcp(me, port, remote, 443, ACK, &hello(&name)),
        );
        if i % 100_000 == 99_999 {
            tracker.flush(ts, &mut events);
            store.apply_all(source, events.drain(..));
        }
    }
    tracker.flush(t0 + u64::from(flows), &mut events);
    store.apply_all(source, events.drain(..));
    let destinations = store.destinations(&Filter::default()).attributed.len();
    let heap = dhat::HeapStats::get();
    println!(
        "{flows} flows ({} in the tracker, {} store rows, {destinations} destinations): {} heap bytes held, {} at peak, {} per flow held",
        tracker.stats().flows,
        store.rows().len(),
        heap.curr_bytes,
        heap.max_bytes,
        heap.curr_bytes / flows.max(1) as usize,
    );
}
