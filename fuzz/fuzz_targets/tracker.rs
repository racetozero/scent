//! A whole capture from hostile packets: each record is a time step, a link
//! type, a direction hint, an interface and the packet bytes. They go
//! through the tracker with flushes, into a store, and out as every report
//! format. Checks: no panic, no overflow, and the totals agree.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use scent_core::event::{Event, SECOND};
use scent_core::parse::Link;
use scent_core::report::{self, Format};
use scent_core::store::{Filter, Scope, Store};
use scent_core::tracker::{Config, Hint, Meta, Tracker};

const LINKS: [Link; 6] = [Link::Raw, Link::Ethernet, Link::Null, Link::Loop, Link::Sll, Link::Sll2];

fuzz_target!(|data: &[u8]| {
    let mut tracker = Tracker::new(Config::default());
    tracker.set_local([
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
    ]);
    let mut store = Store::new(0);
    let source = store.add_source("fuzz", None, Scope::All);
    let mut events: Vec<Event> = Vec::new();
    // Timestamps may start anywhere, the end of time included.
    let mut ts: u64 = match data.first() {
        Some(0xff) => u64::MAX - 1000 * SECOND,
        Some(b) => u64::from(*b) * 1_000_000_000,
        None => return,
    };
    let mut at = 1;
    let mut fed = 0u64;
    while let Some(header) = data.get(at..at + 5) {
        at += 5;
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]) & 0x0fff);
        let Some(bytes) = data.get(at..at + len) else { break };
        at += len;
        // A step of up to ~65 s, so timeouts, retries and the sweep all run.
        ts = ts.saturating_add(u64::from(header[0]) << (header[1] & 0x0f));
        let meta = Meta {
            ts,
            hint: [Hint::Unknown, Hint::Outgoing, Hint::Incoming][usize::from(header[2] % 3)],
            ifindex: u32::from(header[2] >> 6),
            pid: (header[1] & 0x80 != 0).then_some(u32::from(header[2])),
            comm: (header[1] & 0x40 != 0).then_some("proc"),
        };
        tracker.ingest(&meta, LINKS[usize::from(header[1] >> 4) % LINKS.len()], bytes);
        fed += 1;
        if header[1] & 0x20 != 0 {
            tracker.flush(ts, &mut events);
            store.apply_all(source, events.drain(..));
        }
    }
    tracker.flush(ts.saturating_add(400 * SECOND), &mut events);
    store.apply_all(source, events.drain(..));
    let stats = tracker.stats();
    // Every packet is counted once, except a copy dropped as a duplicate.
    assert!(stats.packets <= fed, "{} packets counted from {fed} fed", stats.packets);
    assert!(stats.skipped <= stats.packets + fed);
    let report = report::build(
        &store,
        &report::Options { target: "fuzz".into(), filter: Filter::default(), ended: ts },
    );
    for format in [Format::Table, Format::Markdown, Format::Csv, Format::Json, Format::Ndjson, Format::List] {
        let _ = report::render(&report, format);
    }
});
