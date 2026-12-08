//! Throw random and mutated bytes at every parser and the tracker; report the
//! first input that panics.
use scent_core::parse::Link;
use scent_core::tracker::{Config, Meta, Tracker};
use scent_core::{dns, http, quic, tls};

fn main() {
    let mut seed: u64 = 0x1234_5678_9abc_def1;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut tracker = Tracker::new(Config::default());
    let links = [
        Link::Raw,
        Link::Ethernet,
        Link::Null,
        Link::Loop,
        Link::Sll,
        Link::Sll2,
    ];
    for i in 0..400_000u64 {
        let len = (rnd() % 1600) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        let mut link = links[(rnd() % 6) as usize];
        // Make many of them look like IPv4/IPv6 TCP/UDP/ICMP so the parsers
        // run deep; the header bytes only mean that without a link header.
        if len > 9 {
            match rnd() % 4 {
                0 => {
                    link = Link::Raw;
                    buf[0] = 0x40 | (rnd() as u8 & 0x0f);
                    if rnd() % 2 == 0 {
                        // Not a later fragment, so the transport header is parsed.
                        buf[6] &= 0xe0;
                        buf[7] = 0;
                    }
                    buf[9] = [1, 6, 17][(rnd() % 3) as usize];
                }
                1 => {
                    link = Link::Raw;
                    buf[0] = 0x60;
                    buf[6] = [6, 17, 58, 0, 43][(rnd() % 5) as usize];
                }
                _ => {}
            }
        }
        // 1 ms apart, so timers fire, flows retire and slots are reused.
        let now = i * 1000;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tracker.ingest(&Meta::at(now), link, &buf);
            let _ = dns::parse(&buf);
            let _ = tls::from_records(&buf);
            let _ = tls::parse_handshake(&buf);
            let _ = http::parse(&buf);
            let _ = quic::hello_from(&buf);
            if i % 1000 == 0 {
                let mut out = Vec::new();
                tracker.flush(now, &mut out);
            }
        }));
        if result.is_err() {
            println!(
                "panic on input {i}: {} bytes: {:02x?}",
                buf.len(),
                &buf[..buf.len().min(64)]
            );
            return;
        }
    }
    println!("no panic in 400,000 inputs");
}
