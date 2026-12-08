//! Differential test: the Rust functions against the Lean model in
//! `formal/lean`. The Lean theorems are about the model; this test is what
//! ties them to the code. It checks every flow-status input (32,768), every
//! count vector with counts 0 to 2 (19,683), sequence numbers at and around
//! every boundary of the wrap, addresses at and around the IPv4 forms, and
//! every IPv4 header bound up to 80 captured bytes.
//!
//! Without `lake` on PATH the test is skipped, unless SCENT_REQUIRE_FORMAL is
//! set (CI).

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

use scent_core::addr::canonical;
use scent_core::parse::{Unreachable, ipv4_body};
use scent_core::store::{headline_of, verdict_of};
use scent_core::tracker::{Observed, seq_behind, status_of};

struct Case {
    query: String,
    expected: String,
}

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn status_cases(out: &mut Vec<Case>) {
    for n in 0u32..(1 << 13) {
        for icmp in 0..4u8 {
            let b = |i: u32| n >> i & 1 == 1;
            let o = Observed {
                udp: b(0),
                client_syn: b(1),
                synack: b(2),
                client_data: b(3),
                server_data: b(4),
                rst_client: b(5),
                rst_server: b(6),
                fin_client: b(7),
                fin_server: b(8),
                icmp: match icmp {
                    1 => Some(Unreachable::Port),
                    2 => Some(Unreachable::Prohibited),
                    3 => Some(Unreachable::Host),
                    _ => None,
                },
                retried: b(9),
                server_packets: b(10),
                client_packets: b(11),
                late: b(12),
            };
            let digit = |i: u32| if b(i) { '1' } else { '0' };
            let bits: String = (0..9)
                .map(digit)
                .chain(std::iter::once(char::from(b'0' + icmp)))
                .chain((9..13).map(digit))
                .collect();
            out.push(Case {
                query: format!("s {bits}"),
                expected: status_of(&o).as_str().to_owned(),
            });
        }
    }
}

fn verdict_cases(out: &mut Vec<Case>) {
    for n in 0..3u32.pow(9) {
        let mut counts = [0u32; 9];
        let mut rest = n;
        for c in &mut counts {
            *c = rest % 3;
            rest /= 3;
        }
        let v = verdict_of(&counts);
        out.push(Case {
            query: format!("v {}", counts.map(|c| c.to_string()).join(" ")),
            expected: format!("{} {}", v.as_str(), headline_of(&counts, v).as_str()),
        });
    }
}

fn seq_cases(out: &mut Vec<Case>) {
    let edges: [u32; 12] = [
        0,
        1,
        2,
        (1 << 30) - 1,
        1 << 30,
        (1 << 30) + 1,
        (1 << 31) - 1,
        1 << 31,
        (1 << 31) + 1,
        u32::MAX - 1,
        u32::MAX,
        0x9e37_79b9,
    ];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut values = edges.to_vec();
    for _ in 0..200 {
        values.push(next(&mut seed) as u32);
    }
    for &base in &values {
        for &delta in &edges {
            for seq in [base.wrapping_sub(delta), base.wrapping_add(delta)] {
                out.push(Case {
                    query: format!("q {base} {seq}"),
                    expected: if seq_behind(base, seq) { "1" } else { "0" }.to_owned(),
                });
            }
        }
    }
}

fn addr_cases(out: &mut Vec<Case>) {
    let answer = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => format!("4 {}", u32::from(v4)),
        IpAddr::V6(v6) => format!("6 {}", u128::from(v6)),
    };
    let mut v6s: Vec<u128> = vec![0, 1, 2, 0xffff, u128::MAX];
    for low in [0u128, 1, 0x7f00_0001, 0x5db8_d822, 0xffff_ffff] {
        for prefix in [0u128, 0xffff, 0xfffe, 0x1_0000, 1, 0xffff_0000] {
            v6s.push(prefix << 32 | low);
        }
        v6s.push(0x2001_0db8u128 << 96 | low);
        v6s.push(0xfe80u128 << 112 | low);
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..500 {
        let hi = u128::from(next(&mut seed));
        let lo = next(&mut seed);
        v6s.push(hi << 64 | u128::from(lo));
        v6s.push(u128::from(lo as u32) | (u128::from(lo % 3) * 0xffff) << 32);
    }
    for n in v6s {
        out.push(Case {
            query: format!("a 6 {n}"),
            expected: answer(canonical(IpAddr::V6(Ipv6Addr::from(n)))),
        });
    }
    for n in [0u32, 1, 0x7f00_0001, u32::MAX] {
        out.push(Case {
            query: format!("a 4 {n}"),
            expected: answer(canonical(IpAddr::V4(Ipv4Addr::from(n)))),
        });
    }
}

fn ipv4_cases(out: &mut Vec<Case>) {
    let mut totals: Vec<usize> = (0..=80).collect();
    totals.extend([1500, 65_535]);
    for captured in 0..=80usize {
        for ihl in (0..=60).step_by(4) {
            for &total in &totals {
                out.push(Case {
                    query: format!("b {captured} {ihl} {total}"),
                    expected: match ipv4_body(captured, ihl, total) {
                        Some((start, stop)) => format!("{start} {stop}"),
                        None => "reject".to_owned(),
                    },
                });
            }
        }
    }
}

#[test]
fn rust_matches_the_lean_model() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../formal/lean");
    // From formal/lean: elan picks the Lean version from its lean-toolchain.
    let available = Command::new("lake")
        .arg("--version")
        .current_dir(dir)
        .output()
        .is_ok_and(|o| o.status.success());
    if !available {
        assert!(
            std::env::var_os("SCENT_REQUIRE_FORMAL").is_none(),
            "lake is not installed; install elan (https://github.com/leanprover/elan)"
        );
        eprintln!("skipped: lake is not installed");
        return;
    }
    let build = Command::new("lake")
        .arg("build")
        .current_dir(dir)
        .output()
        .expect("run lake build");
    assert!(
        build.status.success(),
        "lake build failed:\n{}",
        String::from_utf8_lossy(&build.stdout)
    );

    let mut cases = Vec::new();
    status_cases(&mut cases);
    verdict_cases(&mut cases);
    seq_cases(&mut cases);
    addr_cases(&mut cases);
    ipv4_cases(&mut cases);

    let mut child = Command::new("lake")
        .args(["exe", "scent-model"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run the Lean model");
    let input: String = cases.iter().map(|c| format!("{}\n", c.query)).collect();
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().expect("Lean model output");
    writer.join().expect("writer").expect("write queries");
    let text = String::from_utf8(output.stdout).expect("UTF-8 answers");
    let answers: Vec<&str> = text.lines().collect();
    assert_eq!(answers.len(), cases.len(), "one answer per query");
    let wrong: Vec<String> = cases
        .iter()
        .zip(&answers)
        .filter(|(c, a)| c.expected != **a)
        .take(20)
        .map(|(c, a)| format!("{}: Rust {}, Lean {}", c.query, c.expected, a))
        .collect();
    assert!(
        wrong.is_empty(),
        "Rust and the Lean model disagree:\n{}",
        wrong.join("\n")
    );
    eprintln!("{} cases agree", cases.len());
}
