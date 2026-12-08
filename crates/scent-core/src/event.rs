//! The records that flow from capture to store, and over the wire from a
//! Kubernetes probe as JSON lines (one [`Event`] per line).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Microseconds since the Unix epoch.
pub type Ts = u64;

pub const SECOND: Ts = 1_000_000;

/// The wire format version. A probe that speaks another version is refused.
pub const WIRE_VERSION: u32 = 1;

pub fn now() -> Ts {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_micros() as Ts)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    pub const fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

/// A flow as seen from this host (or pod): `local` is the address on this
/// side, whichever side started the flow.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct FlowKey {
    pub proto: Proto,
    pub local: Endpoint,
    pub remote: Endpoint,
}

/// Which side started the flow: the sender of the first SYN, or of the first
/// datagram. `Egress` means this host (or pod) opened it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Egress,
    Ingress,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Egress => "egress",
            Direction::Ingress => "ingress",
        }
    }
}

/// What happened to a flow, from the point of view of a firewall request.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// A SYN (or first datagram) left and the timeout has not passed yet.
    Connecting,
    /// The peer answered.
    Open,
    /// The flow opened and then closed normally.
    Closed,
    /// No answer before the timeout: typical of a firewall that drops.
    NoReply,
    /// The peer (or a firewall on its behalf) answered the SYN with a RST, or
    /// an ICMP port unreachable came back for a datagram.
    Refused,
    /// An ICMP "administratively prohibited" came back: a firewall rejected it.
    Rejected,
    /// An ICMP host or network unreachable came back.
    Unreachable,
    /// The handshake finished, the client spoke first (for example a TLS
    /// ClientHello), and the connection was reset before any answer: typical
    /// of a proxy or firewall that filters on the server name.
    Reset,
    /// A socket-table poll saw the attempt disappear without opening. Without
    /// packets scent cannot tell a refusal from an attempt the program
    /// cancelled itself (programs race several addresses and close the
    /// losers), so this is not counted as blocked.
    Failed,
}

impl Status {
    pub const ALL: [Status; 9] = [
        Status::Connecting,
        Status::Open,
        Status::Closed,
        Status::NoReply,
        Status::Refused,
        Status::Rejected,
        Status::Unreachable,
        Status::Reset,
        Status::Failed,
    ];

    /// The attempt did not get through.
    pub fn blocked(self) -> bool {
        matches!(
            self,
            Status::NoReply
                | Status::Refused
                | Status::Rejected
                | Status::Unreachable
                | Status::Reset
        )
    }

    /// The attempt got through.
    pub fn allowed(self) -> bool {
        matches!(self, Status::Open | Status::Closed)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Status::Connecting => "connecting",
            Status::Open => "open",
            Status::Closed => "closed",
            Status::NoReply => "no_reply",
            Status::Refused => "refused",
            Status::Rejected => "rejected",
            Status::Unreachable => "unreachable",
            Status::Reset => "reset",
            Status::Failed => "failed",
        }
    }

    /// A short label for people.
    pub fn label(self) -> &'static str {
        match self {
            Status::Connecting => "connecting",
            Status::Open => "open",
            Status::Closed => "closed",
            Status::NoReply => "no reply",
            Status::Refused => "refused",
            Status::Rejected => "rejected",
            Status::Unreachable => "unreachable",
            Status::Reset => "reset",
            Status::Failed => "failed",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// One flow. Every update carries the whole record (counters are totals), so
/// the store replaces rows instead of adding deltas, and a lost line on the
/// wire only delays a row.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Flow {
    /// Unique within one source for the whole session.
    pub id: u64,
    pub key: FlowKey,
    pub direction: Direction,
    /// The capture started after the flow opened, so `direction` is a guess
    /// from the port numbers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub inferred: bool,
    pub status: Status,
    pub first_seen: Ts,
    pub last_seen: Ts,
    /// Packets and IP bytes from `local` to `remote`.
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    /// The packet and byte counters are real. Socket-table polling cannot
    /// count, so it leaves them at zero and this false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub metered: bool,
    /// SYNs (or first datagrams) sent again without an answer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub retries: u32,
    /// The TLS server name (from a TCP ClientHello or a QUIC Initial).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// The HTTP Host header of a plain-text request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    /// The first ALPN protocol the client offered (h2, http/1.1, h3...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// The process, when the backend reports it with each packet (macOS PKTAP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
}

impl Flow {
    pub fn new(id: u64, key: FlowKey, direction: Direction, at: Ts) -> Self {
        Self {
            id,
            key,
            direction,
            inferred: false,
            status: Status::Connecting,
            first_seen: at,
            last_seen: at,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            rx_bytes: 0,
            metered: false,
            retries: 0,
            sni: None,
            http_host: None,
            alpn: None,
            pid: None,
            comm: None,
        }
    }

    /// The end that serves: the remote end of egress, this host's end of
    /// ingress. Its port names the service.
    pub fn server(&self) -> Endpoint {
        match self.direction {
            Direction::Egress => self.key.remote,
            Direction::Ingress => self.key.local,
        }
    }

    /// The end that connects: the other one.
    pub fn client(&self) -> Endpoint {
        match self.direction {
            Direction::Egress => self.key.local,
            Direction::Ingress => self.key.remote,
        }
    }
}

/// The Kubernetes pod a source captures.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PodRef {
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The owning workload, such as `deployment/api`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// The pod shares the node network namespace: its traffic mixes with the
    /// node's and the other host-network pods'.
    #[serde(default)]
    pub host_network: bool,
}

/// One DNS lookup: the query, and the answer when one came back.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecord {
    pub ts: Ts,
    /// The name that was asked, lower case, without the final dot.
    pub name: String,
    /// The query type (1 A, 28 AAAA, 65 HTTPS...).
    pub qtype: u16,
    /// A response came back. False means the query timed out: DNS itself may
    /// be blocked.
    pub answered: bool,
    /// The response code (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED).
    #[serde(default)]
    pub rcode: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cnames: Vec<String>,
    #[serde(default)]
    pub ttl: u32,
    /// The side that asked, and the server.
    pub client: Endpoint,
    pub server: Endpoint,
}

impl DnsRecord {
    pub fn rcode_name(&self) -> &'static str {
        if !self.answered {
            return "timeout";
        }
        match self.rcode {
            0 if self.ips.is_empty() => "no data",
            0 => "ok",
            1 => "format error",
            2 => "servfail",
            3 => "nxdomain",
            4 => "not implemented",
            5 => "refused",
            _ => "error",
        }
    }
}

/// The process that owns a local socket.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Owner {
    pub proto: Proto,
    pub local: Endpoint,
    /// The remote end of a connected socket. Two connections can share a
    /// local port when their remote ends differ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<Endpoint>,
    pub pid: u32,
    pub ts: Ts,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ProcInfo {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The container ID or Kubernetes container the process runs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

/// One request through the built-in logging proxy (`scent run --proxy`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyRecord {
    pub ts: Ts,
    pub host: String,
    pub port: u16,
    /// The address the proxy connected to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// `CONNECT` for tunnels, otherwise the HTTP method.
    pub method: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Totals from one capture source.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CaptureStats {
    pub packets: u64,
    pub bytes: u64,
    /// Packets the kernel dropped because scent did not read fast enough.
    /// Anything above zero means the report can miss destinations.
    pub drops: u64,
    /// Packets scent could not parse (non-IP, truncated, fragments).
    pub skipped: u64,
    pub flows: u64,
}

/// The first event of every source: what captured and with which rights.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SourceInfo {
    pub wire: u32,
    pub version: String,
    /// The capture method: `afpacket`, `pktap`, `pcap`, `sockets`, `proxy`.
    pub backend: String,
    /// The capture ran with packet-capture rights (root, CAP_NET_RAW, ...).
    pub privileged: bool,
    pub host: String,
    pub os: String,
    /// Addresses on this side: the source addresses before any NAT.
    #[serde(default)]
    pub addresses: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    /// Names the source of this batch (a pod joining a workload capture). The
    /// store creates the source when it is new.
    Source {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pod: Option<PodRef>,
    },
    Hello(SourceInfo),
    Flow(Flow),
    Dns(DnsRecord),
    Owner(Owner),
    Proc(ProcInfo),
    Proxy(ProxyRecord),
    Stats(CaptureStats),
    Warning {
        message: String,
    },
    /// The source stopped; `reason` says why when it was not asked to.
    End {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn flow_event_round_trips_as_one_json_line() {
        let key = FlowKey {
            proto: Proto::Tcp,
            local: Endpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50000),
            remote: Endpoint::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
        };
        let mut flow = Flow::new(7, key, Direction::Egress, 5);
        flow.sni = Some("one.one.one.one".into());
        let line = serde_json::to_string(&Event::Flow(flow.clone())).unwrap();
        assert!(line.starts_with(r#"{"t":"flow","id":7,"#), "{line}");
        assert!(!line.contains('\n'));
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, Event::Flow(flow));
    }

    #[test]
    fn statuses_split_into_blocked_and_allowed() {
        for status in Status::ALL {
            assert!(!(status.blocked() && status.allowed()), "{status:?}");
            assert_eq!(Status::ALL[status.index()], status);
        }
        assert!(Status::NoReply.blocked());
        assert!(Status::Closed.allowed());
        assert!(!Status::Connecting.blocked() && !Status::Connecting.allowed());
    }
}
