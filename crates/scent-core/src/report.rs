//! The allowlist report: what a firewall or proxy team needs to open, and the
//! formats it goes out in.

use std::collections::HashSet;
use std::fmt::Write as _;

use serde::Serialize;

use crate::event::{Direction, Endpoint, Proto, Ts};
use crate::store::{Class, Destination, DnsEntry, Filter, PodRef, SourceId, Store, Verdict};

#[derive(Clone, Debug, Serialize)]
pub struct SourceSummary {
    pub label: String,
    pub backend: String,
    pub privileged: bool,
    pub host: String,
    pub os: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<PodRef>,
    pub addresses: Vec<std::net::IpAddr>,
    pub packets: u64,
    /// Packets the kernel dropped. Above zero, the report can miss attempts.
    pub drops: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Meta {
    pub tool: &'static str,
    pub version: String,
    /// What was captured: `all processes`, `pid 123`, `deployment/api`...
    pub target: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_secs: f64,
    pub sources: Vec<SourceSummary>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Summary {
    pub destinations: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub partial: usize,
    pub pending: usize,
    /// Attempts that ended without a known outcome (socket polling only).
    pub unknown: usize,
    pub unattributed: usize,
    pub ingress: usize,
    /// The attempts behind the listed destinations.
    pub flows: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub meta: Meta,
    pub summary: Summary,
    /// Egress destinations of the target, blocked first.
    pub destinations: Vec<Destination>,
    /// Egress attempts with no known process while the capture was limited
    /// to some processes. Fast failures often land here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unattributed: Vec<Destination>,
    /// Inbound connections to the target, by local port.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ingress: Vec<Destination>,
    /// Looked-up names: the answered ones behind the destinations, and the
    /// failed ones (a failed lookup can hide a blocked DNS server).
    pub dns: Vec<DnsEntry>,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub target: String,
    pub filter: Filter,
    pub ended: Ts,
}

pub fn build(store: &Store, options: &Options) -> Report {
    let grouped = store.destinations(&options.filter);
    let (destinations, ingress): (Vec<_>, Vec<_>) = grouped
        .attributed
        .into_iter()
        .partition(|d| d.direction == Direction::Egress);
    let unattributed: Vec<_> = grouped
        .unattributed
        .into_iter()
        .filter(|d| d.direction == Direction::Egress)
        .collect();

    let scoped = store.sources.iter().any(|s| !s.scope.is_all());
    let mut wanted_names: HashSet<&str> = HashSet::new();
    for d in destinations.iter().chain(&unattributed) {
        if let Some(host) = &d.host {
            wanted_names.insert(host);
        }
    }
    // A failed lookup belongs to the target when its client socket does.
    let target_sockets: HashSet<(SourceId, Endpoint)> = if scoped {
        store
            .rows()
            .iter()
            .filter(|r| r.flow.key.proto == Proto::Udp && store.class(r) != Class::OutOfScope)
            .map(|r| (r.source, r.flow.key.local))
            .collect()
    } else {
        HashSet::new()
    };
    let dns: Vec<DnsEntry> = store
        .dns()
        .iter()
        .filter(|e| {
            !scoped
                || wanted_names.contains(e.name.as_str())
                || (e.answered == 0 && e.clients.iter().any(|c| target_sockets.contains(c)))
        })
        .cloned()
        .collect();

    let count = |v: Verdict| destinations.iter().filter(|d| d.verdict == v).count();
    let summary = Summary {
        destinations: destinations.len(),
        allowed: count(Verdict::Allowed),
        blocked: count(Verdict::Blocked),
        partial: count(Verdict::Partial),
        pending: count(Verdict::Pending),
        unknown: count(Verdict::Unknown),
        unattributed: unattributed.len(),
        ingress: ingress.len(),
        flows: destinations
            .iter()
            .chain(&unattributed)
            .chain(&ingress)
            .map(|d| d.attempts as usize)
            .sum(),
    };
    let sources = store
        .sources
        .iter()
        .map(|s| {
            let info = s.info.clone().unwrap_or_default();
            SourceSummary {
                label: s.label.clone(),
                backend: info.backend,
                privileged: info.privileged,
                host: info.host,
                os: info.os,
                pod: s.pod.clone(),
                addresses: info.addresses,
                packets: s.stats.packets,
                drops: s.stats.drops,
                ended: s.ended.clone(),
            }
        })
        .collect();
    let mut warnings = store.warnings.clone();
    let drops: u64 = store.sources.iter().map(|s| s.stats.drops).sum();
    if drops > 0 {
        warnings.push(format!(
            "the kernel dropped {drops} packets; the list can miss destinations. Narrow the capture or run it again"
        ));
    }
    Report {
        meta: Meta {
            tool: "scent",
            version: env!("CARGO_PKG_VERSION").to_owned(),
            target: options.target.clone(),
            started_at: rfc3339(store.started),
            ended_at: rfc3339(options.ended),
            duration_secs: options.ended.saturating_sub(store.started) as f64 / 1e6,
            sources,
            warnings,
        },
        summary,
        destinations,
        unattributed,
        ingress,
        dns,
    }
}

/// UTC time as `2026-12-07T23:10:05Z`.
pub fn rfc3339(ts: Ts) -> String {
    let secs = ts / 1_000_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Aligned columns for a terminal.
    Table,
    /// A firewall request ready to paste into a ticket.
    Markdown,
    Csv,
    Json,
    /// One destination per JSON line.
    Ndjson,
    /// `host:port/proto`, one egress destination per line.
    List,
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Json => serde_json::to_string_pretty(report).unwrap_or_default() + "\n",
        Format::Ndjson => {
            let mut out = String::new();
            for d in report
                .destinations
                .iter()
                .chain(&report.unattributed)
                .chain(&report.ingress)
            {
                out.push_str(&serde_json::to_string(d).unwrap_or_default());
                out.push('\n');
            }
            out
        }
        Format::List => report
            .destinations
            .iter()
            .chain(&report.unattributed)
            .map(|d| match d.name.parse::<std::net::Ipv6Addr>() {
                Ok(_) => format!("[{}]:{}/{}\n", d.name, d.port, d.proto),
                Err(_) => format!("{}:{}/{}\n", d.name, d.port, d.proto),
            })
            .collect(),
        Format::Csv => csv(report),
        Format::Markdown => markdown(report),
        Format::Table => table(report),
    }
}

fn csv_field(out: &mut String, value: &str) {
    // Names come from the captured traffic; a leading `=` would run as a
    // formula in a spreadsheet.
    let guarded;
    let value = if value.starts_with(['=', '+', '-', '@']) {
        guarded = format!("'{value}");
        &guarded
    } else {
        value
    };
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(&value.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn join<T: ToString>(items: &[T], sep: &str) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(sep)
}

fn csv(report: &Report) -> String {
    let mut out = String::from(
        "direction,verdict,status,destination,host,port,proto,addresses,attempts,first_seen,last_seen,processes,sources,source_addresses,via,private,attributed,tx_bytes,rx_bytes\n",
    );
    let rows = report
        .destinations
        .iter()
        .map(|d| (d, true))
        .chain(report.unattributed.iter().map(|d| (d, false)))
        .chain(report.ingress.iter().map(|d| (d, true)));
    for (d, attributed) in rows {
        let fields = [
            d.direction.as_str().to_owned(),
            d.verdict.as_str().to_owned(),
            d.status.as_str().to_owned(),
            d.name.clone(),
            d.host.clone().unwrap_or_default(),
            d.port.to_string(),
            d.proto.to_string(),
            join(&d.ips, " "),
            d.attempts.to_string(),
            rfc3339(d.first_seen),
            rfc3339(d.last_seen),
            d.processes.join(" "),
            d.sources.join(" "),
            join(&d.source_ips, " "),
            d.via.as_str().to_owned(),
            d.private.to_string(),
            attributed.to_string(),
            d.tx_bytes.to_string(),
            d.rx_bytes.to_string(),
        ];
        for (i, field) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            csv_field(&mut out, field);
        }
        out.push('\n');
    }
    out
}

pub fn verdict_mark(v: Verdict) -> &'static str {
    match v {
        Verdict::Allowed => "✔ allowed",
        Verdict::Blocked => "✘ blocked",
        Verdict::Partial => "◐ partial",
        Verdict::Unknown => "? unknown",
        Verdict::Pending => "… pending",
    }
}

/// "refused ×3, open": each outcome of a destination with its count.
pub fn status_detail(d: &Destination) -> String {
    d.statuses
        .iter()
        .map(|(s, n)| {
            if *n == 1 {
                s.label().to_owned()
            } else {
                format!("{} ×{n}", s.label())
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The first `max` items, then "+N" for the rest.
pub fn short_list<T: ToString>(items: &[T], max: usize) -> String {
    let mut text = items
        .iter()
        .take(max)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    if items.len() > max {
        let _ = write!(text, " +{}", items.len() - max);
    }
    text
}

fn md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn markdown(report: &Report) -> String {
    let m = &report.meta;
    let mut out = String::new();
    let _ = writeln!(out, "# Network access request: {}\n", md_cell(&m.target));
    let _ = writeln!(
        out,
        "Captured with scent {} from {} to {} ({:.0} s).\n",
        m.version, m.started_at, m.ended_at, m.duration_secs
    );
    let sources: Vec<String> = m
        .sources
        .iter()
        .map(|s| {
            let addrs = short_list(&s.addresses, 4);
            if addrs.is_empty() {
                format!("- **{}** ({})", md_cell(&s.label), s.backend)
            } else {
                format!(
                    "- **{}** ({}), source addresses before NAT: {addrs}",
                    md_cell(&s.label),
                    s.backend
                )
            }
        })
        .collect();
    let _ = writeln!(out, "## Source\n\n{}\n", sources.join("\n"));
    let _ = writeln!(
        out,
        "The firewall sees the address after NAT (the node, NAT gateway or egress proxy address) when there is one.\n"
    );
    let needs: Vec<&Destination> = report
        .destinations
        .iter()
        .filter(|d| matches!(d.verdict, Verdict::Blocked | Verdict::Partial))
        .collect();
    let section = |out: &mut String, title: &str, rows: &[&Destination]| {
        if rows.is_empty() {
            return;
        }
        let _ = writeln!(out, "## {title}\n");
        let _ = writeln!(
            out,
            "| Destination | Port | Protocol | Result | Addresses seen | Name from | Process |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|");
        for d in rows {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                md_cell(&d.name),
                d.port,
                d.proto.as_str().to_uppercase(),
                md_cell(&status_detail(d)),
                short_list(&d.ips, 4),
                d.via.as_str(),
                md_cell(&short_list(&d.processes, 3)),
            );
        }
        let _ = writeln!(out);
    };
    section(&mut out, "Blocked: please allow", &needs);
    let allowed: Vec<&Destination> = report
        .destinations
        .iter()
        .filter(|d| d.verdict == Verdict::Allowed)
        .collect();
    section(&mut out, "Already reachable", &allowed);
    let unknown: Vec<&Destination> = report
        .destinations
        .iter()
        .filter(|d| d.verdict == Verdict::Unknown)
        .collect();
    section(
        &mut out,
        "Unclear: the attempt ended, reason unknown (capture again with packet capture)",
        &unknown,
    );
    let pending: Vec<&Destination> = report
        .destinations
        .iter()
        .filter(|d| d.verdict == Verdict::Pending)
        .collect();
    section(&mut out, "No result yet", &pending);
    let unattributed: Vec<&Destination> = report.unattributed.iter().collect();
    section(
        &mut out,
        "Attempts with no known process (check before you request)",
        &unattributed,
    );
    if !report.ingress.is_empty() {
        let _ = writeln!(
            out,
            "## Inbound\n\n| Local port | Protocol | Result | Peers | Process |\n|---|---|---|---|---|"
        );
        for d in &report.ingress {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                d.port,
                d.proto.as_str().to_uppercase(),
                md_cell(&status_detail(d)),
                short_list(&d.peers, 4),
                md_cell(&short_list(&d.processes, 3))
            );
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "Notes: request rules by host name where the firewall supports it; cloud and CDN addresses change. \"no reply\" means the attempt was dropped silently, \"refused\" or \"rejected\" means something answered with a refusal, \"reset\" means the connection was cut after the client named the server (often a proxy or TLS filter)."
    );
    if !m.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings:\n");
        for w in &m.warnings {
            let _ = writeln!(out, "- {}", md_cell(w));
        }
    }
    out
}

fn width(text: &str) -> usize {
    text.chars().count()
}

fn table(report: &Report) -> String {
    let m = &report.meta;
    let s = &report.summary;
    let mut out = String::new();
    let mut backends: Vec<String> = m.sources.iter().map(|s| s.backend.clone()).collect();
    backends.sort();
    backends.dedup();
    let _ = writeln!(
        out,
        "scent · {} · {:.1}s · {} · {} destinations: {} blocked, {} partial, {} allowed",
        m.target,
        m.duration_secs,
        backends.join("+"),
        s.destinations,
        s.blocked,
        s.partial,
        s.allowed
    );
    let header = [
        "RESULT",
        "DESTINATION",
        "PORT",
        "STATUS",
        "ADDRESSES",
        "PROCESS",
        "VIA",
    ];
    let mut rows: Vec<[String; 7]> = Vec::new();
    let mut push = |d: &Destination, tag: &str| {
        let process = if d.processes.is_empty() {
            short_list(&d.sources, 2)
        } else {
            short_list(&d.processes, 2)
        };
        rows.push([
            format!("{}{tag}", verdict_mark(d.verdict)),
            d.name.clone(),
            format!("{}/{}", d.port, d.proto),
            status_detail(d),
            short_list(&d.ips, 2),
            process,
            d.via.as_str().to_owned(),
        ]);
    };
    for d in &report.destinations {
        push(d, "");
    }
    for d in &report.unattributed {
        push(d, " ?");
    }
    for d in &report.ingress {
        let mut d = d.clone();
        d.name = format!("inbound {}", short_list(&d.peers, 2));
        push(&d, " ←");
    }
    if rows.is_empty() {
        let _ = writeln!(out, "No traffic matched. Check the target, or run longer.");
    } else {
        let mut widths = header.map(width);
        for row in &rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(width(cell)).min(48);
            }
        }
        let line = |cells: &[String; 7]| -> String {
            let mut line = String::new();
            for (i, (cell, w)) in cells.iter().zip(widths).enumerate() {
                let cell: String = if width(cell) > w {
                    cell.chars()
                        .take(w.saturating_sub(1))
                        .chain(std::iter::once('…'))
                        .collect()
                } else {
                    cell.clone()
                };
                line.push_str(&cell);
                if i + 1 < cells.len() {
                    line.push_str(&" ".repeat(w - width(&cell) + 2));
                }
            }
            line.trim_end().to_owned()
        };
        let _ = writeln!(out, "{}", line(&header.map(str::to_owned)));
        for row in &rows {
            let _ = writeln!(out, "{}", line(row));
        }
        if !report.unattributed.is_empty() {
            let _ = writeln!(
                out,
                "? no process found for the socket (it closed before scent saw it)"
            );
        }
    }
    for w in &m.warnings {
        let _ = writeln!(out, "warning: {w}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, Flow, FlowKey, SECOND, Status};
    use crate::store::Scope;
    use std::net::IpAddr;

    fn store() -> Store {
        let mut store = Store::new(1_765_148_400 * SECOND);
        let s = store.add_source("local", None, Scope::All);
        let me: IpAddr = "10.0.0.2".parse().unwrap();
        for (id, remote, port, status, sni) in [
            (1, "93.184.216.34", 443, Status::Open, Some("example.com")),
            (
                2,
                "140.82.112.3",
                443,
                Status::NoReply,
                Some("api.github.com"),
            ),
            (3, "203.0.113.5", 8443, Status::Refused, None),
        ] {
            let mut f = Flow::new(
                id,
                FlowKey {
                    proto: Proto::Tcp,
                    local: Endpoint::new(me, 40000 + id as u16),
                    remote: Endpoint::new(remote.parse().unwrap(), port),
                },
                Direction::Egress,
                store.started + id * SECOND,
            );
            f.status = status;
            f.sni = sni.map(str::to_owned);
            store.apply(s, Event::Flow(f));
        }
        store
    }

    fn report() -> Report {
        let store = store();
        build(
            &store,
            &Options {
                target: "all processes".into(),
                filter: Filter::default(),
                ended: store.started + 10 * SECOND,
            },
        )
    }

    #[test]
    fn blocked_destinations_come_first() {
        let r = report();
        assert_eq!(r.summary.blocked, 2);
        assert_eq!(r.summary.allowed, 1);
        assert_eq!(r.destinations[0].verdict, Verdict::Blocked);
        assert_eq!(r.destinations[2].name, "example.com");
        assert_eq!(r.meta.started_at, "2025-12-07T23:00:00Z");
        assert_eq!(r.meta.duration_secs, 10.0);
    }

    #[test]
    fn formats_render() {
        let r = report();
        let md = render(&r, Format::Markdown);
        assert!(md.contains("## Blocked: please allow"));
        assert!(md.contains("| api.github.com | 443 | TCP | no reply |"));
        let csv = render(&r, Format::Csv);
        assert_eq!(csv.lines().count(), 4);
        assert!(csv.lines().nth(1).unwrap().starts_with("egress,blocked,"));
        let list = render(&r, Format::List);
        assert!(list.contains("api.github.com:443/tcp\n"));
        let table = render(&r, Format::Table);
        assert!(table.contains("✘ blocked"), "{table}");
        let json: serde_json::Value = serde_json::from_str(&render(&r, Format::Json)).unwrap();
        assert_eq!(json["summary"]["blocked"], 2);
        assert_eq!(json["destinations"][0]["status"], "refused");
        assert_eq!(render(&r, Format::Ndjson).lines().count(), 3);
    }

    #[test]
    fn the_list_brackets_ipv6_addresses() {
        let mut r = report();
        r.destinations[0].name = "2606:4700::1111".into();
        assert!(render(&r, Format::List).starts_with("[2606:4700::1111]:"));
    }

    #[test]
    fn a_failed_lookup_of_the_target_stays_in_a_long_capture() {
        let mut store = Store::new(0);
        let s = store.add_source(
            "local",
            None,
            Scope::Processes {
                pids: vec![7],
                names: vec![],
                children: false,
            },
        );
        let me: IpAddr = "10.0.0.2".parse().unwrap();
        let client = Endpoint::new(me, 5353);
        let mut f = Flow::new(
            1,
            FlowKey {
                proto: Proto::Udp,
                local: client,
                remote: Endpoint::new(me, 53),
            },
            Direction::Egress,
            SECOND,
        );
        f.pid = Some(7);
        store.apply(s, Event::Flow(f));
        let lookup = |name: &str, client: Endpoint| {
            Event::Dns(crate::event::DnsRecord {
                ts: SECOND,
                name: name.into(),
                qtype: 1,
                answered: true,
                rcode: 3,
                ips: vec![],
                cnames: vec![],
                ttl: 0,
                client,
                server: Endpoint::new(me, 53),
            })
        };
        store.apply(s, lookup("license.vendor.com", client));
        for n in 0..20_001 {
            store.apply(s, lookup(&format!("other{n}.com"), Endpoint::new(me, 6000)));
        }
        let r = build(
            &store,
            &Options {
                target: "pid 7".into(),
                filter: Filter::default(),
                ended: 2 * SECOND,
            },
        );
        let names: Vec<&str> = r.dns.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["license.vendor.com"]);
    }

    #[test]
    fn csv_fields_cannot_start_a_formula() {
        let mut out = String::new();
        csv_field(&mut out, "=HYPERLINK(\"x\")");
        assert_eq!(out, "\"'=HYPERLINK(\"\"x\"\")\"");
    }

    #[test]
    fn rfc3339_handles_leap_years() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400 * SECOND), "2000-02-29T00:00:00Z");
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(1_500_000), "1.5 MB");
    }
}
