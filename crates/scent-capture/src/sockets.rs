//! Socket tables: who owns which local socket, and a capture method that
//! needs no packet rights.
//!
//! Linux reads `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` and maps socket inodes
//! to processes through `/proc/<pid>/fd`. macOS and Windows use `netstat2`
//! (libproc and the IP Helper API).
//!
//! The poller turns successive table reads into flows. A connection that
//! stays in SYN-SENT is an attempt nobody answers, which is the typical
//! firewall drop; it is visible for seconds, so polling catches it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use scent_core::event::{self, Direction, Endpoint, Event, Flow, FlowKey, Proto, Status, Ts};

use crate::{Options, Shared};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Listen,
    SynSent,
    SynRecv,
    Established,
    /// FIN-WAIT, CLOSE-WAIT, LAST-ACK, CLOSING.
    Closing,
    TimeWait,
    /// A UDP socket (connected when it has a remote).
    Udp,
    Other,
}

use scent_core::addr::canonical;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sock {
    pub proto: Proto,
    pub local: Endpoint,
    pub remote: Option<Endpoint>,
    pub state: State,
    /// The owning process, when scent could read it.
    pub pid: Option<u32>,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    /// The most one refresh spends reading `/proc/*/fd`.
    const SCAN_BUDGET: Duration = Duration::from_millis(5);

    pub struct Table {
        /// Read `/proc/<pid>/net` (another network namespace) instead of
        /// `/proc/self/net`.
        netns_pid: Option<u32>,
        inodes: HashMap<u64, u32>,
        /// Inodes a whole sweep did not find (no readable process holds
        /// them); not looked for again while they last.
        unresolved: HashSet<u64>,
        /// The sweep of every process in progress: pids still to read
        /// (ascending, newest popped first), the inodes wanted when it began,
        /// and its time so far.
        sweep: Vec<u32>,
        sweep_wanted: HashSet<u64>,
        sweep_cost: Duration,
        /// The next sweep waits five times the last one's time (2 to 200
        /// ms), so a busy host does not spend a core on them.
        next_sweep: Instant,
        /// The processes when the last sweep began: any other is new and,
        /// with the newest socket owners, scanned first on every refresh (see
        /// `refresh`). A set, not the highest pid: pids wrap around.
        swept_pids: HashSet<u32>,
        recent: VecDeque<u32>,
        socks: Vec<Sock>,
        raw: Vec<(Proto, Endpoint, Option<Endpoint>, State, u64)>,
    }

    fn hex_ip(text: &str) -> Option<IpAddr> {
        match text.len() {
            8 => Some(IpAddr::V4(Ipv4Addr::from(
                u32::from_str_radix(text, 16).ok()?.to_ne_bytes(),
            ))),
            32 => {
                let mut bytes = [0u8; 16];
                for (i, chunk) in bytes.chunks_mut(4).enumerate() {
                    let word = u32::from_str_radix(text.get(i * 8..i * 8 + 8)?, 16).ok()?;
                    chunk.copy_from_slice(&word.to_ne_bytes());
                }
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    fn endpoint(text: &str) -> Option<Endpoint> {
        let (ip, port) = text.split_once(':')?;
        // A dual-stack socket lists IPv4 peers as ::ffff:a.b.c.d; packets
        // show them as IPv4.
        Some(Endpoint::new(
            canonical(hex_ip(ip)?),
            u16::from_str_radix(port, 16).ok()?,
        ))
    }

    /// Parse one `/proc/net/{tcp,udp}{,6}` file.
    pub(crate) fn parse_table(
        text: &str,
        proto: Proto,
        out: &mut Vec<(Proto, Endpoint, Option<Endpoint>, State, u64)>,
    ) {
        for line in text.lines().skip(1) {
            let mut fields = line.split_ascii_whitespace();
            let (Some(_), Some(local), Some(remote), Some(state)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let inode = fields
                .nth(5)
                .and_then(|f| f.parse::<u64>().ok())
                .unwrap_or(0);
            let (Some(local), Some(remote)) = (endpoint(local), endpoint(remote)) else {
                continue;
            };
            let remote = (!remote.ip.is_unspecified() || remote.port != 0).then_some(remote);
            let state = match (proto, state) {
                (Proto::Udp, _) => State::Udp,
                (_, "01") => State::Established,
                (_, "02") => State::SynSent,
                (_, "03") => State::SynRecv,
                (_, "04" | "05" | "08" | "09" | "0B") => State::Closing,
                (_, "06") => State::TimeWait,
                (_, "0A") => State::Listen,
                _ => State::Other,
            };
            out.push((proto, local, remote, state, inode));
        }
    }

    impl Table {
        pub fn new(netns_pid: Option<u32>) -> Self {
            Self {
                netns_pid,
                inodes: HashMap::new(),
                unresolved: HashSet::new(),
                sweep: Vec::new(),
                sweep_wanted: HashSet::new(),
                sweep_cost: Duration::ZERO,
                next_sweep: Instant::now(),
                swept_pids: HashSet::new(),
                recent: VecDeque::new(),
                socks: Vec::new(),
                raw: Vec::new(),
            }
        }

        /// Read the fds of `pids` (ascending; newest popped first) until no
        /// inode is `missing` or `deadline` passes, and record each owner.
        /// Only sockets of this table are kept (node mode walks every
        /// process of the host).
        fn scan_fds(
            &mut self,
            pids: &mut Vec<u32>,
            missing: &mut HashSet<u64>,
            table: &HashSet<u64>,
            deadline: Instant,
        ) {
            while !missing.is_empty() && Instant::now() < deadline {
                let Some(pid) = pids.pop() else { break };
                let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                    continue;
                };
                for entry in dir.flatten() {
                    let Ok(target) = std::fs::read_link(entry.path()) else {
                        continue;
                    };
                    let target = target.as_os_str().to_string_lossy();
                    if let Some(inode) = target
                        .strip_prefix("socket:[")
                        .and_then(|rest| rest.strip_suffix(']'))
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        if table.contains(&inode) {
                            self.inodes.entry(inode).or_insert(pid);
                        }
                        if missing.remove(&inode) && !self.recent.contains(&pid) {
                            if self.recent.len() == 64 {
                                self.recent.pop_front();
                            }
                            self.recent.push_back(pid);
                        }
                    }
                }
            }
        }

        /// The sockets now, or `None` when the table cannot be read (the
        /// process whose network namespace it is has gone): never an empty
        /// table that would look like every socket closed.
        pub fn refresh(&mut self) -> Option<&[Sock]> {
            let base = match self.netns_pid {
                Some(pid) => format!("/proc/{pid}/net"),
                None => "/proc/self/net".to_owned(),
            };
            self.raw.clear();
            for (file, proto) in [
                ("tcp", Proto::Tcp),
                ("tcp6", Proto::Tcp),
                ("udp", Proto::Udp),
                ("udp6", Proto::Udp),
            ] {
                match std::fs::read_to_string(format!("{base}/{file}")) {
                    Ok(text) => parse_table(&text, proto, &mut self.raw),
                    // tcp6 and udp6 are missing where IPv6 is off.
                    Err(_) if file == "tcp" => return None,
                    Err(_) => {}
                }
            }
            let table: HashSet<u64> = self.raw.iter().map(|r| r.4).collect();
            self.unresolved.retain(|inode| table.contains(inode));
            let wanted: HashSet<u64> = self
                .raw
                .iter()
                .filter(|r| {
                    r.4 != 0
                        && r.3 != State::TimeWait
                        && !self.inodes.contains_key(&r.4)
                        && !self.unresolved.contains(&r.4)
                })
                .map(|r| r.4)
                .collect();
            if !wanted.is_empty() {
                // A refused connection lives one round trip, and reading every
                // fd of a busy host takes hundreds of milliseconds. So each
                // refresh first reads where a new socket most likely is
                // (processes newer than the sweep, recent socket owners), then
                // goes on with the sweep of every process, each for at most
                // SCAN_BUDGET, newest first.
                let deadline = Instant::now() + SCAN_BUDGET;
                let mut missing = wanted;
                let mut pids = crate::procs::proc_pids();
                pids.sort_unstable();
                let mut likely: Vec<u32> = pids
                    .iter()
                    .copied()
                    .filter(|pid| !self.swept_pids.contains(pid) || self.recent.contains(pid))
                    .collect();
                self.scan_fds(&mut likely, &mut missing, &table, deadline);
                if self.sweep.is_empty() && !missing.is_empty() && Instant::now() >= self.next_sweep
                {
                    self.swept_pids = pids.iter().copied().collect();
                    self.sweep = pids;
                    self.sweep_wanted = missing.clone();
                    self.sweep_cost = Duration::ZERO;
                }
                if !self.sweep.is_empty() {
                    let sweep_started = Instant::now();
                    let mut sweep = std::mem::take(&mut self.sweep);
                    self.scan_fds(&mut sweep, &mut missing, &table, deadline);
                    self.sweep_cost += sweep_started.elapsed();
                    if sweep.is_empty() || missing.is_empty() {
                        let inodes = &self.inodes;
                        self.sweep_wanted
                            .retain(|inode| !inodes.contains_key(inode));
                        self.unresolved = std::mem::take(&mut self.sweep_wanted);
                        self.next_sweep = Instant::now()
                            + (self.sweep_cost * 5)
                                .clamp(Duration::from_millis(2), Duration::from_millis(200));
                    } else {
                        self.sweep = sweep;
                    }
                }
            }
            if self.inodes.len() > 2 * table.len() + 1024 {
                self.inodes.retain(|inode, _| table.contains(inode));
            }
            self.socks.clear();
            for &(proto, local, remote, state, inode) in &self.raw {
                self.socks.push(Sock {
                    proto,
                    local,
                    remote,
                    state,
                    pid: self.inodes.get(&inode).copied(),
                });
            }
            Some(&self.socks)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};

    pub struct Table {
        socks: Vec<Sock>,
    }

    impl Table {
        pub fn new(_netns_pid: Option<u32>) -> Self {
            Self { socks: Vec::new() }
        }

        /// The sockets now, or `None` when the table cannot be read.
        pub fn refresh(&mut self) -> Option<&[Sock]> {
            self.socks.clear();
            let families = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
            let protocols = ProtocolFlags::TCP | ProtocolFlags::UDP;
            let list = netstat2::get_sockets_info(families, protocols).ok()?;
            for info in list {
                let sock = match info.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(tcp) => {
                        let remote = Endpoint::new(canonical(tcp.remote_addr), tcp.remote_port);
                        Sock {
                            proto: Proto::Tcp,
                            local: Endpoint::new(canonical(tcp.local_addr), tcp.local_port),
                            remote: (!remote.ip.is_unspecified() || remote.port != 0)
                                .then_some(remote),
                            state: match tcp.state {
                                TcpState::Listen => State::Listen,
                                TcpState::SynSent => State::SynSent,
                                TcpState::SynReceived => State::SynRecv,
                                TcpState::Established => State::Established,
                                TcpState::FinWait1
                                | TcpState::FinWait2
                                | TcpState::CloseWait
                                | TcpState::Closing
                                | TcpState::LastAck => State::Closing,
                                TcpState::TimeWait => State::TimeWait,
                                _ => State::Other,
                            },
                            pid: info.associated_pids.first().copied(),
                        }
                    }
                    ProtocolSocketInfo::Udp(udp) => Sock {
                        proto: Proto::Udp,
                        local: Endpoint::new(canonical(udp.local_addr), udp.local_port),
                        remote: None,
                        state: State::Udp,
                        pid: info.associated_pids.first().copied(),
                    },
                };
                self.socks.push(sock);
            }
            Some(&self.socks)
        }
    }
}

pub use imp::Table;

/// The owner of a connection, and whether the match was by both ends.
///
/// A connected socket is matched by its local and remote end: Linux lets two
/// connections share a local port when their remote ends differ. Without one,
/// an unconnected socket on the local endpoint, then a socket bound to the
/// wildcard address on the same port (servers, unconnected UDP), owns it.
pub fn owner(
    socks: &[Sock],
    proto: Proto,
    local: &Endpoint,
    remote: &Endpoint,
) -> Option<(u32, bool)> {
    let owned = |s: &&Sock| s.proto == proto && s.pid.is_some();
    if let Some(s) = socks
        .iter()
        .filter(owned)
        .find(|s| s.local == *local && s.remote == Some(*remote))
    {
        return s.pid.map(|pid| (pid, true));
    }
    socks
        .iter()
        .filter(owned)
        .find(|s| s.local == *local && s.remote.is_none())
        .or_else(|| {
            socks.iter().filter(owned).find(|s| {
                s.local.port == local.port && s.local.ip.is_unspecified() && s.remote.is_none()
            })
        })
        .and_then(|s| s.pid.map(|pid| (pid, false)))
}

struct Tracked {
    flow: Flow,
    state: State,
    seen: u64,
}

/// Turns socket table reads into flows (TCP only).
pub struct Poller {
    table: Table,
    /// Its own process reader: a request to the attribution thread could
    /// arrive after the stop and be lost with the last round's processes.
    procs: crate::procs::Procs,
    flows: HashMap<(Endpoint, Endpoint), Tracked>,
    next_id: u64,
    round: u64,
    syn_timeout: Ts,
    unreadable: bool,
}

fn status_of(state: State, age: Ts, syn_timeout: Ts) -> Status {
    match state {
        State::SynSent if age >= syn_timeout => Status::NoReply,
        State::SynSent | State::SynRecv => Status::Connecting,
        State::Established => Status::Open,
        _ => Status::Closed,
    }
}

impl Poller {
    pub fn new(table: Table, syn_timeout: Ts) -> Self {
        Self {
            table,
            procs: crate::procs::Procs::new(),
            flows: HashMap::new(),
            next_id: 1,
            round: 0,
            syn_timeout,
            unreadable: false,
        }
    }

    /// Read the table once and append the flows that changed.
    /// Turn one table read into flow and process events.
    pub fn poll(&mut self, now: Ts, out: &mut Vec<Event>) {
        let Some(socks) = self.table.refresh() else {
            // Skip the round: an unreadable table is not every flow closing.
            if !self.unreadable {
                self.unreadable = true;
                out.push(Event::Warning {
                    message: "the socket table cannot be read; flows are not updated until it can"
                        .into(),
                });
            }
            return;
        };
        self.unreadable = false;
        self.round += 1;
        let first = self.round == 1;
        let listening: HashSet<u16> = socks
            .iter()
            .filter(|s| s.proto == Proto::Tcp && s.state == State::Listen)
            .map(|s| s.local.port)
            .collect();
        for sock in socks {
            let Some(remote) = sock.remote else { continue };
            if sock.proto != Proto::Tcp
                || matches!(sock.state, State::Listen | State::TimeWait | State::Other)
            {
                continue;
            }
            let key = (sock.local, remote);
            let tracked = self.flows.entry(key).or_insert_with(|| {
                let direction =
                    if listening.contains(&sock.local.port) || sock.state == State::SynRecv {
                        Direction::Ingress
                    } else {
                        Direction::Egress
                    };
                let id = self.next_id;
                self.next_id += 1;
                let mut flow = Flow::new(
                    id,
                    FlowKey {
                        proto: Proto::Tcp,
                        local: sock.local,
                        remote,
                    },
                    direction,
                    now,
                );
                flow.inferred = first && sock.state != State::SynSent;
                flow.status = Status::Failed;
                Tracked {
                    flow,
                    state: State::Other,
                    seen: 0,
                }
            });
            tracked.seen = self.round;
            let status = status_of(
                sock.state,
                now.saturating_sub(tracked.flow.first_seen),
                self.syn_timeout,
            );
            let pid = sock.pid;
            if let Some(pid) = pid
                && Some(pid) != tracked.flow.pid
            {
                // Read the process while it is alive (a short command may be
                // gone before the next process refresh); once per flow and
                // pid, not on every poll.
                if let Some(info) = self.procs.get(pid) {
                    out.push(Event::Proc(info));
                }
            }
            // A socket that outlives its process (FIN-WAIT) keeps the old pid.
            let pid = pid.or(tracked.flow.pid);
            if status != tracked.flow.status || pid != tracked.flow.pid {
                tracked.flow.status = status;
                tracked.flow.pid = pid;
                tracked.flow.last_seen = now;
                out.push(Event::Flow(tracked.flow.clone()));
            }
            tracked.state = sock.state;
        }
        let round = self.round;
        let syn_timeout = self.syn_timeout;
        self.flows.retain(|_, tracked| {
            if tracked.seen == round {
                return true;
            }
            // Gone: an attempt that never opened failed; anything else closed.
            // A refusal ends a SYN-SENT socket within one round trip; one
            // that waited past the first SYN retransmission (1 s) was dropped.
            let age = now.saturating_sub(tracked.flow.first_seen);
            let dropped_after = syn_timeout.min(scent_core::event::SECOND);
            tracked.flow.status = match tracked.state {
                State::SynSent if age >= dropped_after => Status::NoReply,
                State::SynSent | State::SynRecv => Status::Failed,
                _ => Status::Closed,
            };
            tracked.flow.last_seen = now;
            out.push(Event::Flow(tracked.flow.clone()));
            false
        });
    }
}

pub(crate) fn spawn_poller(options: &Options, shared: Arc<Shared>) -> JoinHandle<()> {
    let table = Table::new(options.netns_pid);
    let mut poller = Poller::new(table, options.tracker.syn_timeout);
    let poll = options.poll;
    std::thread::Builder::new()
        .name("scent-sockets".into())
        .spawn(move || {
            let mut out = Vec::new();
            loop {
                let started = Instant::now();
                let stopping = shared.stopped();
                poller.poll(event::now(), &mut out);
                if !shared.send(std::mem::take(&mut out)) || stopping {
                    break;
                }
                std::thread::sleep(poll.saturating_sub(started.elapsed()));
            }
        })
        .expect("spawn the socket poller")
}

#[cfg(all(test, target_os = "linux"))]
mod properties {
    use super::imp::parse_table;
    use proptest::prelude::*;
    use scent_core::event::Proto;

    proptest! {
        /// Any text in place of /proc/net/tcp is safe.
        #[test]
        fn any_socket_table_text_is_safe(text in "(?s)[0-9A-Fa-f: \n]{0,400}|(?s).{0,200}") {
            let mut out = Vec::new();
            parse_table(&text, Proto::Tcp, &mut out);
            parse_table(&text, Proto::Udp, &mut out);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::imp::parse_table;
    use super::*;

    #[test]
    fn parses_proc_net_tcp() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 23456 1 0000000000000000 100 0 0 10 0\n   1: 0200000A:C350 22D8B85D:01BB 02 00000000:00000000 00:00000000 00000000  1000        0 99 1 0000000000000000 100 0 0 10 0\n";
        let mut out = Vec::new();
        parse_table(text, Proto::Tcp, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].1.to_string(), "127.0.0.1:53");
        assert_eq!(out[0].3, State::Listen);
        assert_eq!(out[1].2.unwrap().to_string(), "93.184.216.34:443");
        assert_eq!((out[1].3, out[1].4), (State::SynSent, 99));
        let tcp6 = "  sl  local_address remote_address st\n   0: 0000000000000000FFFF00000200000A:C350 0000000000000000FFFF000022D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 77 1\n";
        out.clear();
        parse_table(tcp6, Proto::Tcp, &mut out);
        assert_eq!(out[0].1.to_string(), "10.0.0.2:50000");
        assert_eq!(out[0].2.unwrap().to_string(), "93.184.216.34:443");
    }
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    fn sock(local: u16, remote: Option<(u8, u16)>, pid: u32, state: State) -> Sock {
        let ip = |last: u8| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last));
        Sock {
            proto: Proto::Tcp,
            local: Endpoint::new(ip(2), local),
            remote: remote.map(|(last, port)| Endpoint::new(ip(last), port)),
            state,
            pid: Some(pid),
        }
    }

    #[test]
    fn connections_sharing_a_local_port_have_their_own_owners() {
        let ip = |last: u8| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last));
        let socks = [
            sock(41000, Some((7, 443)), 100, State::Established),
            sock(41000, Some((8, 443)), 200, State::Established),
            sock(8080, None, 300, State::Listen),
        ];
        let local = Endpoint::new(ip(2), 41000);
        assert_eq!(
            owner(&socks, Proto::Tcp, &local, &Endpoint::new(ip(8), 443)),
            Some((200, true))
        );
        assert_eq!(
            owner(&socks, Proto::Tcp, &local, &Endpoint::new(ip(7), 443)),
            Some((100, true))
        );
        // A connection whose socket is gone matches nothing on that port.
        assert_eq!(
            owner(&socks, Proto::Tcp, &local, &Endpoint::new(ip(9), 443)),
            None
        );
    }
}
