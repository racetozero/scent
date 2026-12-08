//! The golden session: a fixed packet trace through the whole pipeline
//! (parse, track, flush, store, report) with every report format compared
//! byte for byte against `tests/golden/`. Any change to a verdict, a name,
//! a count or a format shows up here.
//!
//! Run with `SCENT_BLESS=1` to write the files again after a change that is
//! meant to alter the output; review the diff before committing it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::dns;
use crate::event::{Event, Flow, Owner, ProcInfo, Proto, SECOND, Ts};
use crate::parse::build::*;
use crate::parse::{ACK, FIN, Link, RST, SYN};
use crate::report::{self, Format};
use crate::store::{Filter, Scope, Store};
use crate::tls;
use crate::tracker::{Config, Hint, Meta, Tracker};

const T0: Ts = 1_765_000_000 * SECOND;
const ME: [u8; 4] = [10, 0, 0, 2];
const ROUTER: [u8; 4] = [10, 0, 0, 1];
const RESOLVER: [u8; 4] = [10, 0, 0, 53];
const LO: [u8; 4] = [127, 0, 0, 1];
/// The virtual flush cadence of a capture thread.
const FLUSH: Ts = SECOND / 4;

struct Step {
    at: Ts,
    link: Link,
    hint: Hint,
    ifindex: u32,
    pid: Option<u32>,
    comm: Option<&'static str>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Trace {
    steps: Vec<Step>,
}

impl Trace {
    fn raw(&mut self, ms: u64, bytes: Vec<u8>) -> &mut Step {
        self.steps.push(Step {
            at: T0 + ms * 1000,
            link: Link::Raw,
            hint: Hint::Unknown,
            ifindex: 0,
            pid: None,
            comm: None,
            bytes,
        });
        self.steps.last_mut().unwrap()
    }
}

fn v6(text: &str) -> [u8; 16] {
    text.parse::<Ipv6Addr>().unwrap().octets()
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Every behaviour the tracker and store distinguish, in one capture.
fn trace() -> Trace {
    let mut t = Trace::default();
    let hello = |sni| tls::build::records(&tls::build::handshake(sni, "h2", 1500), 16384);

    // A TLS connection named by SNI, the hello split over two segments,
    // closed by both sides; the process comes with the packets (PKTAP).
    let web = [93, 184, 216, 34];
    let h = hello("example.com");
    for (ms, packet) in [
        (0, tcp_v4(ME, 50000, web, 443, 100, SYN, b"")),
        (10, tcp_v4(web, 443, ME, 50000, 900, SYN | ACK, b"")),
        (20, tcp_v4(ME, 50000, web, 443, 101, ACK, &h[..1000])),
        (21, tcp_v4(ME, 50000, web, 443, 1101, ACK, &h[1000..])),
        (40, tcp_v4(web, 443, ME, 50000, 901, ACK, b"answer")),
        (900, tcp_v4(ME, 50000, web, 443, 1101 + 600, FIN | ACK, b"")),
        (910, tcp_v4(web, 443, ME, 50000, 907, FIN | ACK, b"")),
    ] {
        let step = t.raw(ms, packet);
        step.pid = Some(4242);
        step.comm = Some("curl");
    }

    // HTTP: the Host header arrives in the second segment, over Ethernet
    // with a VLAN tag.
    let api = [93, 184, 216, 40];
    let head = b"GET /x HTTP/1.1\r\nCookie: aaaaaaaa\r\nHost: api.example.com\r\n\r\n";
    for (ms, packet) in [
        (100, tcp_v4(ME, 50100, api, 80, 100, SYN, b"")),
        (105, tcp_v4(api, 80, ME, 50100, 7, SYN | ACK, b"")),
        (110, tcp_v4(ME, 50100, api, 80, 101, ACK, &head[..20])),
        (111, tcp_v4(ME, 50100, api, 80, 121, ACK, &head[20..])),
    ] {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x05, 0x08, 0x00]);
        frame.extend_from_slice(&packet);
        let step = t.raw(ms, frame);
        step.link = Link::Ethernet;
    }

    // TCP Fast Open: the first part of the hello rides on the SYN.
    let tfo = [151, 101, 1, 69];
    let h = hello("fast.example.org");
    t.raw(200, tcp_v4(ME, 50200, tfo, 443, 100, SYN, &h[..1000]));
    t.raw(201, tcp_v4(ME, 50200, tfo, 443, 1101, ACK, &h[1000..]));
    t.raw(230, tcp_v4(tfo, 443, ME, 50200, 5, SYN | ACK, b""));

    // A silent drop with SYN retries.
    let dropped = [198, 51, 100, 7];
    for ms in [300, 1300, 3300] {
        t.raw(ms, tcp_v4(ME, 40000, dropped, 8443, 5, SYN, b""));
    }

    // Refused by RST, rejected by ICMP prohibited, unreachable by ICMP host.
    let mail = [203, 0, 113, 25];
    t.raw(400, tcp_v4(ME, 40001, mail, 25, 5, SYN, b""));
    t.raw(405, tcp_v4(mail, 25, ME, 40001, 0, RST | ACK, b""));
    let ssh = tcp_v4(ME, 40002, mail, 22, 9, SYN, b"");
    t.raw(406, ssh.clone());
    t.raw(407, icmp_unreachable_v4(ROUTER, ME, 13, &ssh));
    let far = tcp_v4(ME, 40003, [192, 0, 2, 99], 9000, 9, SYN, b"");
    t.raw(408, far.clone());
    t.raw(409, icmp_unreachable_v4(ROUTER, ME, 1, &far));
    // Fragmentation needed is not a block.
    let mtu = tcp_v4(ME, 40004, mail, 587, 9, SYN, b"");
    t.raw(410, mtu.clone());
    t.raw(411, icmp_unreachable_v4(ROUTER, ME, 4, &mtu));
    t.raw(412, tcp_v4(mail, 587, ME, 40004, 1, SYN | ACK, b""));

    // Reset after the client named the server: a TLS filter.
    let filtered = [104, 16, 0, 1];
    t.raw(500, tcp_v4(ME, 40010, filtered, 443, 1, SYN, b""));
    t.raw(501, tcp_v4(filtered, 443, ME, 40010, 1, SYN | ACK, b""));
    t.raw(
        502,
        tcp_v4(ME, 40010, filtered, 443, 2, ACK, &hello("blocked.example")),
    );
    t.raw(503, tcp_v4(filtered, 443, ME, 40010, 2, RST, b""));

    // An inbound connection, and a flow the capture joined mid-stream.
    let peer = [203, 0, 113, 9];
    t.raw(600, tcp_v4(peer, 51000, ME, 8080, 1, SYN, b""));
    t.raw(601, tcp_v4(ME, 8080, peer, 51000, 1, SYN | ACK, b""));
    t.raw(
        602,
        tcp_v4(peer, 51000, ME, 8080, 2, ACK, b"GET / HTTP/1.1\r\n\r\n"),
    );
    t.raw(
        650,
        tcp_v4([140, 82, 114, 4], 443, ME, 55555, 1, ACK, b"data"),
    );

    // DNS over UDP: an answer that names a later connection, a CNAME, an
    // NXDOMAIN, an empty AAAA, and two lookups that time out together.
    let cdn = [151, 101, 65, 140];
    t.raw(
        700,
        udp_v4(
            ME,
            33000,
            RESOLVER,
            53,
            &dns::build::query(9, "www.example.net", 1),
        ),
    );
    t.raw(
        705,
        udp_v4(
            RESOLVER,
            53,
            ME,
            33000,
            &dns::build::response(9, "www.example.net", Some("edge.cdn.example"), &[cdn], 0),
        ),
    );
    t.raw(
        706,
        udp_v4(
            ME,
            33001,
            RESOLVER,
            53,
            &dns::build::query(10, "www.example.net", 28),
        ),
    );
    t.raw(
        707,
        udp_v4(
            RESOLVER,
            53,
            ME,
            33001,
            &dns::build::response(10, "www.example.net", None, &[], 0),
        ),
    );
    t.raw(710, tcp_v4(ME, 50300, cdn, 443, 1, SYN, b""));
    t.raw(715, tcp_v4(cdn, 443, ME, 50300, 1, SYN | ACK, b""));
    t.raw(
        720,
        udp_v4(
            ME,
            33002,
            RESOLVER,
            53,
            &dns::build::query(11, "nope.example", 1),
        ),
    );
    t.raw(
        725,
        udp_v4(
            RESOLVER,
            53,
            ME,
            33002,
            &dns::build::response(11, "nope.example", None, &[], 3),
        ),
    );
    t.raw(
        730,
        udp_v4(
            ME,
            33003,
            RESOLVER,
            53,
            &dns::build::query(12, "lost-a.example", 1),
        ),
    );
    t.raw(
        731,
        udp_v4(
            ME,
            33004,
            RESOLVER,
            53,
            &dns::build::query(13, "lost-b.example", 1),
        ),
    );
    t.raw(
        732,
        udp_v4(
            ME,
            33005,
            RESOLVER,
            53,
            &dns::build::query(14, "lost-c.example", 1),
        ),
    );

    // A DNS answer that arrives after the connection it names.
    let late = [185, 199, 108, 153];
    t.raw(740, tcp_v4(ME, 50310, late, 443, 1, SYN, b""));
    t.raw(
        741,
        udp_v4(
            ME,
            33006,
            RESOLVER,
            53,
            &dns::build::query(15, "late.example.io", 1),
        ),
    );
    t.raw(
        742,
        udp_v4(
            RESOLVER,
            53,
            ME,
            33006,
            &dns::build::response(15, "late.example.io", None, &[late], 0),
        ),
    );
    t.raw(743, tcp_v4(late, 443, ME, 50310, 1, SYN | ACK, b""));

    // DNS over TCP.
    let mut query = (dns::build::query(16, "tcp.example.com", 1).len() as u16)
        .to_be_bytes()
        .to_vec();
    query.extend_from_slice(&dns::build::query(16, "tcp.example.com", 1));
    let answer_ip = [93, 184, 216, 50];
    let response = dns::build::response(16, "tcp.example.com", None, &[answer_ip], 0);
    let mut answer = (response.len() as u16).to_be_bytes().to_vec();
    answer.extend_from_slice(&response);
    t.raw(800, tcp_v4(ME, 50400, RESOLVER, 53, 1, SYN, b""));
    t.raw(801, tcp_v4(RESOLVER, 53, ME, 50400, 1, SYN | ACK, b""));
    t.raw(802, tcp_v4(ME, 50400, RESOLVER, 53, 2, ACK, &query));
    t.raw(803, tcp_v4(RESOLVER, 53, ME, 50400, 2, ACK, &answer));
    t.raw(810, tcp_v4(ME, 50410, answer_ip, 8443, 1, SYN, b""));
    t.raw(811, tcp_v4(answer_ip, 8443, ME, 50410, 1, SYN | ACK, b""));

    // UDP: answered then a late ICMP error (stays open); a datagram with no
    // answer; one refused by ICMP port unreachable.
    let ntp = [162, 159, 200, 1];
    let q = udp_v4(ME, 33100, ntp, 123, b"ntp-request");
    t.raw(900, q.clone());
    t.raw(901, udp_v4(ntp, 123, ME, 33100, b"ntp-answer"));
    t.raw(950, q.clone());
    t.raw(951, icmp_unreachable_v4(ntp, ME, 3, &q));
    t.raw(960, udp_v4(ME, 33101, [192, 0, 2, 10], 5000, b"hello?"));
    let refused = udp_v4(ME, 33102, [192, 0, 2, 11], 5001, b"hello?");
    t.raw(970, refused.clone());
    t.raw(971, icmp_unreachable_v4([192, 0, 2, 11], ME, 3, &refused));

    // QUIC: the RFC 9001 client Initial names its server.
    let initial = hex(include_str!("../testdata/rfc9001-client-initial.hex"));
    t.raw(1000, udp_v4(ME, 44000, [142, 250, 80, 46], 443, &initial));
    t.raw(
        1010,
        udp_v4([142, 250, 80, 46], 443, ME, 44000, b"server initial"),
    );

    // IPv6: open, refused, rejected by ICMPv6 prohibited.
    let me6 = v6("2001:db8::2");
    let web6 = v6("2606:2800:220:1::248");
    t.raw(1100, tcp_v6(me6, 40443, web6, 443, SYN));
    t.raw(1101, tcp_v6(web6, 443, me6, 40443, SYN | ACK));
    t.raw(1102, tcp_v6(me6, 40025, web6, 25, SYN));
    t.raw(1103, tcp_v6(web6, 25, me6, 40025, RST | ACK));
    t.raw(1104, tcp_v6(me6, 40022, web6, 22, SYN));
    t.raw(
        1105,
        icmp_unreachable_v6(web6, me6, 1, &tcp_v6(me6, 40022, web6, 22, SYN)),
    );

    // Partly blocked: one address of a name answers, the other drops.
    let pool = [[198, 18, 0, 1], [198, 18, 0, 2]];
    t.raw(
        1200,
        udp_v4(
            ME,
            33200,
            RESOLVER,
            53,
            &dns::build::query(17, "pool.example.com", 1),
        ),
    );
    t.raw(
        1201,
        udp_v4(
            RESOLVER,
            53,
            ME,
            33200,
            &dns::build::response(17, "pool.example.com", None, &pool, 0),
        ),
    );
    t.raw(1210, tcp_v4(ME, 50500, pool[0], 443, 1, SYN, b""));
    t.raw(1211, tcp_v4(pool[0], 443, ME, 50500, 1, SYN | ACK, b""));
    t.raw(1212, tcp_v4(ME, 50501, pool[1], 443, 1, SYN, b""));

    // A port refused and reused before the next flush.
    t.raw(1300, tcp_v4(ME, 40500, mail, 81, 1, SYN, b""));
    t.raw(1301, tcp_v4(mail, 81, ME, 40500, 0, RST | ACK, b""));
    t.raw(1302, tcp_v4(ME, 40500, mail, 81, 999, SYN, b""));

    // Two local ends over loopback (only the received copy, as on Linux).
    for (ms, packet) in [
        (1400, tcp_v4(LO, 40400, LO, 8081, 1, SYN, b"")),
        (1401, tcp_v4(LO, 8081, LO, 40400, 1, SYN | ACK, b"")),
        (1402, tcp_v4(LO, 40400, LO, 8081, 2, ACK, b"ping")),
    ] {
        t.raw(ms, packet).hint = Hint::Incoming;
    }

    // A copy of the same packet on a second interface counts once; a reply
    // on another interface counts.
    let pr = [34, 117, 59, 81];
    t.raw(1500, tcp_v4(ME, 40310, pr, 443, 1, SYN, b"")).ifindex = 2;
    t.raw(1500, tcp_v4(ME, 40310, pr, 443, 1, SYN, b"")).ifindex = 7;
    t.raw(1501, tcp_v4(pr, 443, ME, 40310, 9, SYN | ACK, b""))
        .ifindex = 3;

    // Junk the parser rejects: counted as skipped.
    t.raw(1600, vec![0x45; 10]);
    t.raw(1601, vec![0x60, 0, 0]);
    t.raw(1602, b"not a packet at all".to_vec());

    // A finished flow forgotten after the done timeout, then the same port
    // used again much later: a new attempt.
    t.raw(2000, tcp_v4(ME, 40700, mail, 82, 1, SYN, b""));
    t.raw(2001, tcp_v4(mail, 82, ME, 40700, 0, RST | ACK, b""));
    t.raw(80_000, tcp_v4(ME, 40700, mail, 82, 1, SYN, b""));
    t.raw(80_001, tcp_v4(mail, 82, ME, 40700, 1, SYN | ACK, b""));

    t.steps.sort_by_key(|s| s.at);
    t
}

/// The events of the whole trace, flushed every [`FLUSH`] of virtual time.
fn run(trace: &Trace) -> (Vec<Event>, Ts) {
    let mut tracker = Tracker::new(Config::default());
    tracker.set_local([
        IpAddr::V4(Ipv4Addr::from(ME)),
        IpAddr::V6(Ipv6Addr::from(v6("2001:db8::2"))),
    ]);
    let mut events = Vec::new();
    let mut next_flush = T0 + FLUSH;
    for step in &trace.steps {
        while next_flush <= step.at {
            tracker.flush(next_flush, &mut events);
            next_flush += FLUSH;
        }
        let meta = Meta {
            ts: step.at,
            hint: step.hint,
            ifindex: step.ifindex,
            pid: step.pid,
            comm: step.comm,
        };
        tracker.ingest(&meta, step.link, &step.bytes);
    }
    let end = trace.steps.last().unwrap().at + 10 * SECOND;
    while next_flush <= end {
        tracker.flush(next_flush, &mut events);
        next_flush += FLUSH;
    }
    (events, end)
}

fn session(events: &[Event], scope: Scope, extra: &[Event]) -> Store {
    let mut store = Store::new(T0);
    let source = store.add_source("local", None, scope);
    store.apply(
        source,
        Event::Hello(crate::event::SourceInfo {
            wire: crate::event::WIRE_VERSION,
            version: "VERSION".into(),
            backend: "afpacket".into(),
            privileged: true,
            host: "golden".into(),
            os: "linux".into(),
            addresses: vec![IpAddr::V4(Ipv4Addr::from(ME))],
            warnings: Vec::new(),
        }),
    );
    store.apply_all(source, extra.iter().cloned());
    store.apply_all(source, events.iter().cloned());
    store
}

fn check(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    // The tool version is the only field a release changes.
    let version = env!("CARGO_PKG_VERSION");
    let actual = actual
        .replace(&format!("scent {version} "), "scent VERSION ")
        .replace(
            &format!("\"version\": \"{version}\""),
            "\"version\": \"VERSION\"",
        );
    if std::env::var_os("SCENT_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}; run `SCENT_BLESS=1 cargo test -p scent-core golden` to create it",
            path.display()
        )
    });
    if expected != actual {
        let line = expected
            .lines()
            .zip(actual.lines())
            .position(|(a, b)| a != b)
            .unwrap_or(expected.lines().count().min(actual.lines().count()));
        panic!(
            "{name} differs from the golden file at line {}:\n  expected: {:?}\n  actual:   {:?}\nIf the change is intended, run `SCENT_BLESS=1 cargo test -p scent-core golden` and review the diff.",
            line + 1,
            expected.lines().nth(line).unwrap_or("<end>"),
            actual.lines().nth(line).unwrap_or("<end>"),
        );
    }
}

/// The last record of every flow, by id, and every DNS record: what the
/// tracker concluded, independent of when it flushed.
fn final_records(events: &[Event]) -> String {
    let mut flows: BTreeMap<u64, &Flow> = BTreeMap::new();
    let mut dns = Vec::new();
    let mut stats = None;
    for event in events {
        match event {
            Event::Flow(f) => {
                flows.insert(f.id, f);
            }
            Event::Dns(d) => dns.push(serde_json::to_string(d).unwrap()),
            Event::Stats(s) => stats = Some(s),
            _ => {}
        }
    }
    dns.sort();
    let mut out = String::new();
    for f in flows.values() {
        out.push_str(&serde_json::to_string(f).unwrap());
        out.push('\n');
    }
    for d in dns {
        out.push_str(&d);
        out.push('\n');
    }
    out.push_str(&serde_json::to_string(&stats).unwrap());
    out.push('\n');
    out
}

fn reports(prefix: &str, store: &Store, end: Ts) {
    let report = report::build(
        store,
        &report::Options {
            target: "golden trace".into(),
            filter: Filter::default(),
            ended: end,
        },
    );
    for (format, ext) in [
        (Format::Table, "txt"),
        (Format::Markdown, "md"),
        (Format::Csv, "csv"),
        (Format::Json, "json"),
        (Format::Ndjson, "ndjson"),
        (Format::List, "list"),
    ] {
        check(&format!("{prefix}.{ext}"), &report::render(&report, format));
    }
}

#[test]
fn the_golden_session_renders_byte_for_byte() {
    let trace = trace();
    let (events, end) = run(&trace);
    check("flows.jsonl", &final_records(&events));
    reports("all", &session(&events, Scope::All, &[]), end);

    // The same capture scoped to one program: owners and processes decide
    // which attempts are its own, which are unattributed, which are out.
    let owner = |port, pid| {
        Event::Owner(Owner {
            proto: Proto::Tcp,
            local: crate::event::Endpoint::new(IpAddr::V4(Ipv4Addr::from(ME)), port),
            remote: None,
            pid,
            ts: T0 + 100_000,
        })
    };
    let proc = |pid, name: &str| {
        Event::Proc(ProcInfo {
            pid,
            ppid: Some(1),
            name: name.into(),
            cmd: format!("/usr/bin/{name}"),
            user: None,
            container: None,
        })
    };
    let extra = [
        proc(4242, "curl"),
        proc(777, "sshd"),
        owner(50100, 4242),
        owner(40000, 4242),
        owner(40001, 777),
    ];
    let scoped = Scope::Processes {
        pids: Vec::new(),
        names: vec!["curl".into()],
        children: true,
    };
    reports("scoped", &session(&events, scoped, &extra), end);
}

/// The report must not depend on hash seeds or thread timing: two runs in
/// one process (different `RandomState` seeds) render the same bytes.
#[test]
fn the_golden_session_is_deterministic() {
    let trace = trace();
    let render = || {
        let (events, end) = run(&trace);
        let store = session(&events, Scope::All, &[]);
        let report = report::build(
            &store,
            &report::Options {
                target: "golden trace".into(),
                filter: Filter::default(),
                ended: end,
            },
        );
        (
            final_records(&events),
            report::render(&report, Format::Json),
        )
    };
    let first = render();
    for _ in 0..20 {
        assert_eq!(render(), first);
    }
}

/// Seed corpora for the fuzz targets (fuzz/README.md), from the golden
/// trace: `SCENT_FUZZ_SEEDS=fuzz/corpus cargo test -p scent-core golden`.
#[test]
fn write_fuzz_seeds() {
    let Some(dir) = std::env::var_os("SCENT_FUZZ_SEEDS") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let write = |target: &str, name: String, bytes: &[u8]| {
        let path = dir.join(target);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join(name), bytes).unwrap();
    };
    let trace = trace();
    // The tracker target: a start byte, then (step, flags, hint, len) records.
    let mut whole = vec![1u8];
    let mut last = T0;
    for (i, step) in trace.steps.iter().enumerate() {
        let link = [Link::Raw, Link::Ethernet]
            .iter()
            .position(|l| *l == step.link)
            .unwrap() as u8;
        let dt = ((step.at - last) / 1000).min(255) as u8;
        last = step.at;
        let hint = match step.hint {
            Hint::Unknown => 0,
            Hint::Outgoing => 1,
            Hint::Incoming => 2,
        } | ((step.ifindex.min(3) as u8) << 6);
        let flags = (link << 4) | 10 | if i % 8 == 0 { 0x20 } else { 0 };
        let mut record = vec![dt, flags, hint];
        record.extend_from_slice(&(step.bytes.len() as u16).to_be_bytes());
        record.extend_from_slice(&step.bytes);
        let mut single = vec![1u8];
        single.extend_from_slice(&record);
        write("tracker", format!("step-{i}"), &single);
        whole.extend_from_slice(&record);
        // Payloads for the name parsers: the transport payload of each packet.
        if step.link == Link::Raw
            && let Some(packet) = crate::parse::parse(Link::Raw, &step.bytes)
        {
            let payload = match packet.transport {
                crate::parse::Transport::Tcp { payload, .. }
                | crate::parse::Transport::Udp { payload, .. } => payload,
                crate::parse::Transport::Unreachable { .. } => &[],
            };
            if !payload.is_empty() {
                write("names", format!("payload-{i}"), payload);
            }
        }
    }
    write("tracker", "whole".into(), &whole);
    write(
        "names",
        "hello".into(),
        &tls::build::handshake("seed.example.com", "h2", 64),
    );
    // QUIC frames: a dcid length and id, then a CRYPTO frame with a hello.
    let hs = tls::build::handshake("quic.example.net", "h3", 200);
    let mut frames = vec![8u8, 1, 2, 3, 4, 5, 6, 7, 8, 0x06, 0x00];
    frames.extend_from_slice(&(0x4000 | hs.len() as u16).to_be_bytes());
    frames.extend_from_slice(&hs);
    write("quic_frames", "hello".into(), &frames);
    // The probe wire: the golden events as JSON lines.
    let (events, _) = run(&trace);
    let lines: String = events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap() + "\n")
        .collect();
    write("wire", "golden".into(), lines.as_bytes());
}
