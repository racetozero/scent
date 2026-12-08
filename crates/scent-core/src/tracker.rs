//! The per-capture flow table: the hot path.
//!
//! A capture thread owns one [`Tracker`]. For each packet it parses the
//! headers, finds the flow with one or two hash lookups, updates counters and
//! the TCP state, and looks into the first client payload for a server name.
//! Nothing allocates per packet once a flow exists. [`Tracker::flush`] turns
//! the flows that changed since the last call into [`Event`]s.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;

use foldhash::fast::RandomState;

use crate::event::{
    CaptureStats, Direction, DnsRecord, Endpoint, Event, Flow, FlowKey, Proto, SECOND, Status, Ts,
};
use crate::parse::{self, ACK, FIN, Link, Quoted, RST, SYN, Transport, Unreachable};
use crate::tls::Progress;
use crate::{dns, http, quic, tls};

#[derive(Clone, Debug)]
pub struct Config {
    /// A SYN without an answer for this long counts as `no_reply`.
    pub syn_timeout: Ts,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            syn_timeout: 3 * SECOND,
        }
    }
}

/// A first datagram without an answer for this long counts as `no_reply`.
const UDP_TIMEOUT: Ts = 5 * SECOND;
const DNS_TIMEOUT: Ts = 5 * SECOND;
/// Forget flows idle for this long (they were already reported).
const IDLE_TIMEOUT: Ts = 300 * SECOND;
/// Forget finished flows idle for this long: above the longest SYN backoff
/// gap (32 s), so a late retry stays in its attempt.
const DONE_TIMEOUT: Ts = 70 * SECOND;
/// Stop adding flows past this many.
const MAX_FLOWS: usize = 1 << 20;

impl Config {
    /// How long a new flow waits for an answer; its timer and its `late` flag
    /// must agree, or the timer fires while the flow still looks on time.
    fn answer_timeout(&self, proto: Proto) -> Ts {
        match proto {
            Proto::Tcp => self.syn_timeout,
            Proto::Udp => UDP_TIMEOUT,
        }
    }
}

/// What the capture layer knows about a packet besides its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hint {
    Unknown,
    /// This host sent it.
    Outgoing,
    /// This host received it.
    Incoming,
}

#[derive(Clone, Copy, Debug)]
pub struct Meta<'a> {
    pub ts: Ts,
    pub hint: Hint,
    /// The interface index, or 0.
    pub ifindex: u32,
    /// The sending or receiving process, when the capture reports it.
    pub pid: Option<u32>,
    pub comm: Option<&'a str>,
}

impl Meta<'_> {
    pub fn at(ts: Ts) -> Self {
        Self {
            ts,
            hint: Hint::Unknown,
            ifindex: 0,
            pid: None,
            comm: None,
        }
    }
}

#[derive(Default)]
struct Tcp {
    client_syn: bool,
    client_isn: u32,
    server_synack: bool,
    client_payload: u64,
    server_payload: u64,
    rst_by_client: bool,
    rst_by_server: bool,
    fin_client: bool,
    fin_server: bool,
    icmp: Option<Unreachable>,
}

/// Looking for a server name in the first client bytes.
enum Inspect {
    /// Waiting for the first client payload.
    Start,
    /// A TLS ClientHello, or an HTTP request head, longer than one segment.
    Head {
        buf: Vec<u8>,
        next_seq: u32,
        http: bool,
    },
    Quic(Box<quic::Reader>),
}

struct Slot {
    flow: Flow,
    tcp: Tcp,
    inspect: Option<Inspect>,
    /// The interface that first showed a packet from the remote side [0]
    /// and from the local side [1].
    ifindex: [u32; 2],
    live: bool,
    dirty: bool,
    /// Both ends are on this host: the server's view of the flow (ingress at
    /// the server end, id `flow.id + 1`) is reported beside the client's
    /// egress, so each side is scoped by its own process, as socket tables
    /// show it. A bool, not an id, to keep the slot small.
    mirror: bool,
}

impl Slot {
    /// The flow's records: the flow, and the server's view of a flow
    /// between two local ends.
    fn emit(&self, out: &mut Vec<Event>) {
        out.push(Event::Flow(self.flow.clone()));
        if self.mirror {
            let f = &self.flow;
            out.push(Event::Flow(Flow {
                id: f.id + 1,
                key: FlowKey {
                    proto: f.key.proto,
                    local: f.key.remote,
                    remote: f.key.local,
                },
                direction: Direction::Ingress,
                tx_packets: f.rx_packets,
                tx_bytes: f.rx_bytes,
                rx_packets: f.tx_packets,
                rx_bytes: f.tx_bytes,
                pid: None,
                comm: None,
                ..f.clone()
            }));
        }
    }
}

struct Pending {
    ts: Ts,
    name: String,
    qtype: u16,
}

impl Pending {
    const EMPTY: Pending = Pending {
        ts: 0,
        name: String::new(),
        qtype: 0,
    };
}

type DnsKey = (Endpoint, Endpoint, u16);

/// The record of a question that got no answer in time.
fn timed_out((client, server, _): DnsKey, pending: Pending) -> Event {
    Event::Dns(DnsRecord {
        ts: pending.ts,
        name: pending.name,
        qtype: pending.qtype,
        answered: false,
        rcode: 0,
        ips: Vec::new(),
        cnames: Vec::new(),
        ttl: 0,
        client,
        server,
    })
}

/// A [`FlowKey`] packed into integers for the flow index: hashing and
/// comparing five integers costs a fraction of the enum-rich `FlowKey`.
/// IPv4 addresses take the low 32 bits; the family is part of `rest`, so an
/// IPv4 flow never equals an IPv6 one. `u64` halves, not `u128`, keep the
/// index entry at 48 bytes (a `u128` is 16-byte aligned on most targets).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    local: [u64; 2],
    remote: [u64; 2],
    /// Local port, remote port, IPv6 bits, protocol bit.
    rest: u64,
}

fn ip_bits(ip: IpAddr) -> ([u64; 2], u64) {
    let (bits, v6) = match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 0),
        IpAddr::V6(v6) => (u128::from(v6), 1),
    };
    ([(bits >> 64) as u64, bits as u64], v6)
}

impl Key {
    fn new(proto: Proto, local: Endpoint, remote: Endpoint) -> Self {
        let (l, l6) = ip_bits(local.ip);
        let (r, r6) = ip_bits(remote.ip);
        Key {
            local: l,
            remote: r,
            rest: (u64::from(local.port) << 32)
                | (u64::from(remote.port) << 16)
                | (l6 << 2)
                | (r6 << 3)
                | u64::from(proto == Proto::Udp),
        }
    }
}

pub struct Tracker {
    cfg: Config,
    local: HashSet<IpAddr, RandomState>,
    index: HashMap<Key, u32, RandomState>,
    slots: Vec<Slot>,
    free: Vec<u32>,
    dirty: Vec<u32>,
    timers: BinaryHeap<Reverse<(Ts, u32, u64)>>,
    dns_pending: HashMap<DnsKey, Pending, RandomState>,
    dns_swept: Ts,
    events: Vec<Event>,
    new_locals: Vec<(Proto, Endpoint, Endpoint)>,
    next_id: u64,
    sweep_at: usize,
    full_warned: bool,
    stats: CaptureStats,
    /// The totals last sent, so an idle capture sends nothing.
    reported: Option<CaptureStats>,
}

fn guess_server_is_first(a: u16, b: u16) -> bool {
    match (a < 1024, b < 1024) {
        (true, false) => true,
        (false, true) => false,
        _ => a < b,
    }
}

fn icmp_status(kind: Unreachable) -> Status {
    match kind {
        Unreachable::Port => Status::Refused,
        Unreachable::Prohibited => Status::Rejected,
        Unreachable::Host => Status::Unreachable,
    }
}

/// Everything the outcome of a flow depends on, reduced to facts that are
/// true or false. `formal/lean/ScentModel/Status.lean` defines the same
/// function and proves its properties; a differential test compares the two
/// on every one of the 32,768 inputs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    pub udp: bool,
    /// The client's SYN was seen (the flow did not start mid-stream).
    pub client_syn: bool,
    pub synack: bool,
    pub client_data: bool,
    pub server_data: bool,
    pub rst_client: bool,
    pub rst_server: bool,
    pub fin_client: bool,
    pub fin_server: bool,
    pub icmp: Option<Unreachable>,
    /// The client sent its SYN again.
    pub retried: bool,
    pub server_packets: bool,
    pub client_packets: bool,
    /// The timeout passed since the first packet.
    pub late: bool,
}

pub fn status_of(o: &Observed) -> Status {
    if o.udp {
        // An answer proves the path works; an ICMP error after it (the
        // server went away) does not make the flow blocked.
        return if o.server_packets {
            Status::Open
        } else if let Some(kind) = o.icmp {
            icmp_status(kind)
        } else if o.late {
            Status::NoReply
        } else {
            Status::Connecting
        };
    }
    let answered =
        o.synack || o.server_data || (!o.client_syn && o.server_packets && o.client_packets);
    if !answered {
        if o.rst_server {
            return Status::Refused;
        }
        if let Some(kind) = o.icmp {
            return icmp_status(kind);
        }
        if !o.client_syn {
            // Joined mid-stream and saw one side only.
            return Status::Open;
        }
        return if o.late || o.retried {
            Status::NoReply
        } else {
            Status::Connecting
        };
    }
    if (o.rst_server || o.fin_server) && !o.server_data && o.client_data {
        Status::Reset
    } else if o.rst_server || o.rst_client || (o.fin_client && o.fin_server) {
        Status::Closed
    } else {
        Status::Open
    }
}

/// A TCP segment that starts before `next` (a retransmission) rather than
/// after it (a gap), modulo 2^32. `formal/lean/ScentModel/Seq.lean` proves it
/// classifies every distance correctly across the wrap.
pub fn seq_behind(next: u32, seq: u32) -> bool {
    next.wrapping_sub(seq) < (1 << 30)
}

impl Slot {
    fn status(&self, now: Ts, cfg: &Config) -> Status {
        let flow = &self.flow;
        let tcp = &self.tcp;
        let (server_packets, client_packets) = match flow.direction {
            Direction::Egress => (flow.rx_packets, flow.tx_packets),
            Direction::Ingress => (flow.tx_packets, flow.rx_packets),
        };
        let timeout = cfg.answer_timeout(flow.key.proto);
        status_of(&Observed {
            udp: flow.key.proto == Proto::Udp,
            client_syn: tcp.client_syn,
            synack: tcp.server_synack,
            client_data: tcp.client_payload > 0,
            server_data: tcp.server_payload > 0,
            rst_client: tcp.rst_by_client,
            rst_server: tcp.rst_by_server,
            fin_client: tcp.fin_client,
            fin_server: tcp.fin_server,
            icmp: tcp.icmp,
            retried: flow.retries > 0,
            server_packets: server_packets > 0,
            client_packets: client_packets > 0,
            late: now >= flow.first_seen.saturating_add(timeout),
        })
    }
}

impl Tracker {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            local: HashSet::default(),
            index: HashMap::default(),
            slots: Vec::new(),
            free: Vec::new(),
            dirty: Vec::new(),
            timers: BinaryHeap::new(),
            dns_pending: HashMap::default(),
            dns_swept: 0,
            events: Vec::new(),
            new_locals: Vec::new(),
            next_id: 1,
            sweep_at: 0,
            full_warned: false,
            stats: CaptureStats::default(),
            reported: None,
        }
    }

    /// The addresses that belong to this side (host interfaces, or the pod
    /// addresses when capturing a pod from its node).
    pub fn set_local(&mut self, addrs: impl IntoIterator<Item = IpAddr>) {
        self.local.clear();
        self.local.extend(addrs);
    }

    pub fn add_drops(&mut self, drops: u64) {
        self.stats.drops += drops;
    }

    pub fn stats(&self) -> &CaptureStats {
        &self.stats
    }

    /// Local endpoints of flows created since the last call, for process
    /// attribution while the socket still exists.
    pub fn take_new_locals(&mut self, into: &mut Vec<(Proto, Endpoint, Endpoint)>) {
        into.append(&mut self.new_locals);
    }

    pub fn ingest(&mut self, meta: &Meta<'_>, link: Link, data: &[u8]) {
        match parse::parse(link, data) {
            Some(packet) => self.ingest_parsed(meta, &packet),
            None => self.skip(),
        }
    }

    /// Count a packet the backend could not or chose not to parse.
    pub fn skip(&mut self) {
        self.stats.packets += 1;
        self.stats.skipped += 1;
    }

    pub fn ingest_parsed(&mut self, meta: &Meta<'_>, packet: &parse::Packet<'_>) {
        // TCP and UDP packets count in `touch`, once their flow accepts them,
        // so a copy from another interface does not count twice.
        match packet.transport {
            Transport::Tcp {
                sport,
                dport,
                seq,
                flags,
                payload,
            } => self.on_tcp(meta, packet, sport, dport, seq, flags, payload),
            Transport::Udp {
                sport,
                dport,
                payload,
            } => self.on_udp(meta, packet, sport, dport, payload),
            Transport::Unreachable { kind, quoted } => {
                self.stats.packets += 1;
                self.stats.bytes += u64::from(packet.ip_len);
                self.on_icmp(meta, kind, quoted);
            }
        }
    }

    /// Whether the packet's source is this host's side of the flow, and
    /// whether both ends are here (loopback, or the host's own address). Then
    /// the side that started the flow is the local client; packets of an
    /// existing flow are matched in either orientation, so this only orients
    /// new flows.
    fn src_is_local(
        &self,
        src: &IpAddr,
        dst: &IpAddr,
        hint: Hint,
        initiator_is_src: bool,
    ) -> (bool, bool) {
        // 127.0.0.53 (systemd-resolved) is never in the interface list.
        let here = |ip: &IpAddr| ip.is_loopback() || self.local.contains(ip);
        match (here(src), here(dst)) {
            (true, false) => (true, false),
            (false, true) => (false, false),
            (true, true) => (initiator_is_src, true),
            (false, false) => (hint != Hint::Incoming, false),
        }
    }

    /// Find the flow of a packet. Returns the slot and whether the packet came
    /// from the local side, or `None` for a duplicate or a full table. For a
    /// new flow, `(initiator_is_src, inferred)` gives its direction.
    fn find(
        &mut self,
        meta: &Meta<'_>,
        proto: Proto,
        src: Endpoint,
        dst: Endpoint,
        (initiator_is_src, inferred): (bool, bool),
    ) -> Option<(u32, bool)> {
        // A known flow, in either orientation; which one matched says
        // whether the packet came from its local end. Only a new flow needs
        // to know which addresses are local.
        if let Some((slot, from_local)) = self.lookup(proto, src, dst) {
            // One interface per direction: a copy of the same packet on a
            // bridge or veth is dropped, a reply on another interface is not.
            let seen = &mut self.slots[slot as usize].ifindex[usize::from(from_local)];
            // Only Linux names the interface (meta.ifindex).
            if meta.ifindex != 0 {
                if *seen == 0 {
                    *seen = meta.ifindex;
                } else if *seen != meta.ifindex {
                    return None;
                }
            }
            return Some((slot, from_local));
        }
        let (src_local, both_local) =
            self.src_is_local(&src.ip, &dst.ip, meta.hint, initiator_is_src);
        let (local, remote) = if src_local { (src, dst) } else { (dst, src) };
        let key = FlowKey {
            proto,
            local,
            remote,
        };
        if self.index.len() >= MAX_FLOWS {
            self.stats.skipped += 1;
            if !self.full_warned {
                self.full_warned = true;
                self.events.push(Event::Warning {
                    message: format!(
                        "the flow table is full ({} flows); new flows are not counted until old ones expire",
                        MAX_FLOWS
                    ),
                });
            }
            return None;
        }
        let direction = if initiator_is_src == src_local {
            Direction::Egress
        } else {
            Direction::Ingress
        };
        let id = self.next_id;
        self.next_id += 1;
        let mut flow = Flow::new(id, key, direction, meta.ts);
        flow.inferred = inferred;
        flow.metered = true;
        flow.pid = meta.pid;
        flow.comm = meta.comm.map(str::to_owned);
        if flow.pid.is_none() {
            self.new_locals.push((proto, local, remote));
        }
        let mirror = both_local && direction == Direction::Egress;
        if mirror {
            // Its id is the next one (see `Slot::mirror`).
            self.next_id += 1;
            self.new_locals.push((proto, remote, local));
        }
        let timeout = self.cfg.answer_timeout(proto);
        let mut slot = Slot {
            flow,
            tcp: Tcp::default(),
            inspect: Some(Inspect::Start),
            ifindex: if src_local {
                [0, meta.ifindex]
            } else {
                [meta.ifindex, 0]
            },
            live: true,
            dirty: false,
            mirror,
        };
        let index = match self.free.pop() {
            Some(index) => {
                // A slot retired since the last flush may still be on the
                // dirty list; keep its mark so the list holds it once
                // (formal/spock/flow_table.spock, model `queued_twice`).
                slot.dirty = self.slots[index as usize].dirty;
                self.slots[index as usize] = slot;
                index
            }
            None => {
                self.slots.push(slot);
                (self.slots.len() - 1) as u32
            }
        };
        self.index.insert(Key::new(proto, local, remote), index);
        self.timers
            .push(Reverse((meta.ts.saturating_add(timeout), index, id)));
        Some((index, src_local))
    }

    fn touch(&mut self, slot: u32, from_local: bool, meta: &Meta<'_>, ip_len: u32) {
        self.stats.packets += 1;
        self.stats.bytes += u64::from(ip_len);
        let s = &mut self.slots[slot as usize];
        let flow = &mut s.flow;
        flow.last_seen = flow.last_seen.max(meta.ts);
        if from_local {
            flow.tx_packets += 1;
            flow.tx_bytes += u64::from(ip_len);
        } else {
            flow.rx_packets += 1;
            flow.rx_bytes += u64::from(ip_len);
        }
        if flow.pid.is_none() && meta.pid.is_some() {
            flow.pid = meta.pid;
            flow.comm = meta.comm.map(str::to_owned);
        }
        self.mark(slot);
    }

    /// Queue a changed flow for the next flush, once.
    fn mark(&mut self, slot: u32) {
        let s = &mut self.slots[slot as usize];
        if !s.dirty {
            s.dirty = true;
            self.dirty.push(slot);
        }
    }

    /// The slot of a flow seen in either orientation, and whether `src` is
    /// its local end.
    fn lookup(&self, proto: Proto, src: Endpoint, dst: Endpoint) -> Option<(u32, bool)> {
        self.index
            .get(&Key::new(proto, src, dst))
            .map(|&slot| (slot, true))
            .or_else(|| {
                self.index
                    .get(&Key::new(proto, dst, src))
                    .map(|&slot| (slot, false))
            })
    }

    /// Free a live slot.
    fn retire(&mut self, slot: u32) {
        let s = &mut self.slots[slot as usize];
        if s.dirty {
            // Send the last record now: the slot may hold another flow by
            // the next flush (formal/spock/flow_table.spock, `drop_on_retire`).
            s.emit(&mut self.events);
        }
        s.live = false;
        s.inspect = None;
        let k = &s.flow.key;
        self.index.remove(&Key::new(k.proto, k.local, k.remote));
        self.free.push(slot);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_tcp(
        &mut self,
        meta: &Meta<'_>,
        packet: &parse::Packet<'_>,
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) {
        let src = Endpoint::new(packet.src, sport);
        let dst = Endpoint::new(packet.dst, dport);
        let syn_only = flags & (SYN | ACK) == SYN;
        let new_direction = if syn_only {
            (true, false)
        } else if flags & (SYN | ACK) == SYN | ACK {
            (false, false)
        } else {
            (!guess_server_is_first(sport, dport), true)
        };
        let Some((mut slot, mut from_local)) = self.find(meta, Proto::Tcp, src, dst, new_direction)
        else {
            return;
        };
        // A new SYN with another sequence number on a finished flow: the port
        // was reused, so start a new flow. "Finished" is judged at this
        // packet's time, not from the status of the last flush, so the
        // answer does not depend on when the capture flushed.
        if syn_only {
            let s = &mut self.slots[slot as usize];
            let from_client = from_local == (s.flow.direction == Direction::Egress);
            let status = s.status(meta.ts, &self.cfg);
            let finished = (!s.tcp.client_syn || s.tcp.client_isn != seq)
                && from_client
                && !matches!(status, Status::Connecting | Status::Open);
            if finished {
                // Its last record carries the outcome it ended with.
                if s.flow.status != status {
                    s.flow.status = status;
                    self.mark(slot);
                }
                self.retire(slot);
                match self.find(meta, Proto::Tcp, src, dst, (true, false)) {
                    Some(found) => (slot, from_local) = found,
                    None => return,
                }
            }
        }
        self.touch(slot, from_local, meta, packet.ip_len);
        let s = &mut self.slots[slot as usize];
        let from_client = from_local == (s.flow.direction == Direction::Egress);
        let tcp = &mut s.tcp;
        if syn_only && from_client {
            if tcp.client_syn && tcp.client_isn == seq {
                s.flow.retries += 1;
            }
            tcp.client_syn = true;
            tcp.client_isn = seq;
        } else if flags & (SYN | ACK) == SYN | ACK && !from_client {
            tcp.server_synack = true;
        }
        if flags & RST != 0 {
            if from_client {
                tcp.rst_by_client = true;
            } else {
                tcp.rst_by_server = true;
            }
        }
        if flags & FIN != 0 {
            if from_client {
                tcp.fin_client = true;
            } else {
                tcp.fin_server = true;
            }
        }
        let mut dns_message = None;
        if !payload.is_empty() {
            if from_client {
                tcp.client_payload += payload.len() as u64;
                if s.inspect.is_some() {
                    // Data on a SYN (TCP Fast Open) starts one after its seq.
                    inspect_tcp(s, seq.wrapping_add(u32::from(flags & SYN != 0)), payload);
                }
            } else {
                tcp.server_payload += payload.len() as u64;
            }
            if packet.is_dns() {
                // DNS over TCP: a 2-byte length, then the message.
                dns_message = payload.get(2..).and_then(dns::parse);
            }
        }
        if let Some(message) = dns_message {
            self.on_dns(meta.ts, src, dst, message);
        }
        let s = &mut self.slots[slot as usize];
        s.flow.status = s.status(meta.ts, &self.cfg);
    }

    fn on_udp(
        &mut self,
        meta: &Meta<'_>,
        packet: &parse::Packet<'_>,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) {
        let src = Endpoint::new(packet.src, sport);
        let dst = Endpoint::new(packet.dst, dport);
        let new_direction = if sport < 1024 && dport >= 1024 {
            (false, true)
        } else {
            (true, false)
        };
        let Some((slot, from_local)) = self.find(meta, Proto::Udp, src, dst, new_direction) else {
            return;
        };
        self.touch(slot, from_local, meta, packet.ip_len);
        let s = &mut self.slots[slot as usize];
        let from_client = from_local == (s.flow.direction == Direction::Egress);
        if from_client && s.inspect.is_some() && !payload.is_empty() {
            inspect_quic(s, payload);
        }
        if packet.is_dns()
            && let Some(message) = dns::parse(payload)
        {
            self.on_dns(meta.ts, src, dst, message);
        }
        let s = &mut self.slots[slot as usize];
        s.flow.status = s.status(meta.ts, &self.cfg);
    }

    fn on_icmp(&mut self, meta: &Meta<'_>, kind: Unreachable, quoted: Quoted) {
        let src = Endpoint::new(quoted.src, quoted.sport);
        let dst = Endpoint::new(quoted.dst, quoted.dport);
        let Some((slot, _)) = self.lookup(quoted.proto, src, dst) else {
            return;
        };
        let s = &mut self.slots[slot as usize];
        s.tcp.icmp = Some(kind);
        s.flow.status = s.status(meta.ts, &self.cfg);
        self.mark(slot);
    }

    fn on_dns(&mut self, ts: Ts, src: Endpoint, dst: Endpoint, message: dns::Message) {
        let key = if message.response {
            (dst, src, message.id)
        } else {
            (src, dst, message.id)
        };
        // A question past its timeout timed out, whether or not a flush has
        // reported it yet: the outcome must not depend on the flush cadence.
        let asked = match self.dns_pending.remove(&key) {
            Some(pending) if pending.ts.saturating_add(DNS_TIMEOUT) <= ts => {
                self.events.push(timed_out(key, pending));
                None
            }
            asked => asked,
        };
        if !message.response {
            if self.dns_pending.len() < 65_536 {
                self.dns_pending.insert(
                    key,
                    Pending {
                        ts,
                        name: message.name,
                        qtype: message.qtype,
                    },
                );
            }
            return;
        }
        // Search-path expansions (name.default.svc.cluster.local) fail by the
        // dozen; an unanswered or NXDOMAIN name never reaches an allowlist, but
        // the record still shows in the DNS view.
        self.events.push(Event::Dns(DnsRecord {
            ts: asked.as_ref().map_or(ts, |p| p.ts),
            name: message.name,
            qtype: message.qtype,
            answered: true,
            rcode: message.rcode,
            ips: message.ips,
            cnames: message.cnames,
            ttl: message.ttl,
            client: dst,
            server: src,
        }));
    }

    /// Emit the flows that changed, DNS records, timeouts and totals.
    pub fn flush(&mut self, now: Ts, out: &mut Vec<Event>) {
        while let Some(&Reverse((deadline, slot, id))) = self.timers.peek() {
            if deadline > now {
                break;
            }
            self.timers.pop();
            let s = &mut self.slots[slot as usize];
            if s.live && s.flow.id == id {
                let status = s.status(now, &self.cfg);
                if status != s.flow.status {
                    s.flow.status = status;
                    self.mark(slot);
                }
            }
        }
        if now >= self.dns_swept.saturating_add(SECOND) {
            self.dns_swept = now;
            let mut expired = Vec::new();
            self.dns_pending.retain(|&key, pending| {
                if pending.ts.saturating_add(DNS_TIMEOUT) > now {
                    return true;
                }
                expired.push((key, std::mem::replace(pending, Pending::EMPTY)));
                false
            });
            // The map iterates in hash-seed order; the records go out in the
            // order the questions were asked, so every run reports the same.
            expired.sort_unstable_by_key(|(key, pending)| (pending.ts, *key));
            self.events
                .extend(expired.into_iter().map(|(key, p)| timed_out(key, p)));
        }
        // DNS records first, so the store knows a name before the flows to it.
        out.reserve(self.dirty.len() + self.events.len() + 1);
        out.append(&mut self.events);
        for slot in self.dirty.drain(..) {
            let s = &mut self.slots[slot as usize];
            s.dirty = false;
            if s.live {
                s.emit(out);
            }
        }
        self.sweep(now);
        self.stats.flows = self.index.len() as u64;
        if self.reported.as_ref() != Some(&self.stats) {
            self.reported = Some(self.stats.clone());
            out.push(Event::Stats(self.stats.clone()));
        }
    }

    /// Forget idle flows, a bounded slice of the table per call.
    fn sweep(&mut self, now: Ts) {
        let total = self.slots.len();
        if total == 0 {
            return;
        }
        for _ in 0..total.min(4096) {
            self.sweep_at = (self.sweep_at + 1) % total;
            let s = &self.slots[self.sweep_at];
            if !s.live {
                continue;
            }
            let idle = now.saturating_sub(s.flow.last_seen);
            let done = !matches!(s.flow.status, Status::Open | Status::Connecting);
            if idle > IDLE_TIMEOUT || (done && idle > DONE_TIMEOUT) {
                self.retire(self.sweep_at as u32);
            }
        }
    }
}

/// Read the client's first bytes for a TLS server name or an HTTP host,
/// across segments. `seq` is the sequence number of `payload`'s first byte.
fn inspect_tcp(s: &mut Slot, seq: u32, payload: &[u8]) {
    // Borrowed until it must wait for more: most heads fit one segment.
    let (buf, http): (Cow<'_, [u8]>, bool) = match s.inspect.take() {
        Some(Inspect::Start) => (Cow::Borrowed(payload), http::looks_like_request(payload)),
        Some(Inspect::Head {
            mut buf,
            next_seq,
            http,
        }) => {
            // A retransmission may repeat what arrived and add new bytes; a
            // gap means the head is lost.
            let repeated = next_seq.wrapping_sub(seq) as usize;
            if seq != next_seq && !seq_behind(next_seq, seq) {
                return;
            }
            if seq != next_seq && repeated >= payload.len() {
                s.inspect = Some(Inspect::Head {
                    buf,
                    next_seq,
                    http,
                });
                return;
            }
            buf.extend_from_slice(&payload[if seq == next_seq { 0 } else { repeated }..]);
            (Cow::Owned(buf), http)
        }
        _ => return,
    };
    let next_seq = seq.wrapping_add(payload.len() as u32);
    if http {
        match http::parse(&buf) {
            Some(host) => s.flow.http_host = Some(host),
            // Headers so far, no Host yet: wait for the rest of the head.
            None if !http::head_complete(&buf) && buf.len() < http::MAX_HEAD => {
                let buf = buf.into_owned();
                s.inspect = Some(Inspect::Head {
                    buf,
                    next_seq,
                    http,
                });
            }
            None => {}
        }
        return;
    }
    match tls::from_records(&buf) {
        Progress::NeedMore if buf.len() < tls::MAX_HELLO + 5 => {
            let buf = buf.into_owned();
            s.inspect = Some(Inspect::Head {
                buf,
                next_seq,
                http,
            });
        }
        Progress::Done(hello) => {
            s.flow.sni = hello.sni;
            s.flow.alpn = hello.alpn;
        }
        _ => {}
    }
}

fn inspect_quic(s: &mut Slot, payload: &[u8]) {
    let progress = match s.inspect.take() {
        Some(Inspect::Start) => match quic::Reader::new(payload) {
            Some(mut reader) => match reader.feed(payload) {
                Progress::NeedMore => {
                    s.inspect = Some(Inspect::Quic(Box::new(reader)));
                    return;
                }
                progress => progress,
            },
            None => return,
        },
        Some(Inspect::Quic(mut reader)) => match reader.feed(payload) {
            Progress::NeedMore => {
                s.inspect = Some(Inspect::Quic(reader));
                return;
            }
            progress => progress,
        },
        _ => return,
    };
    if let Progress::Done(hello) = progress {
        s.flow.sni = hello.sni;
        s.flow.alpn = hello.alpn;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::build::*;
    use crate::{dns, tls};
    use std::net::Ipv4Addr;

    const ME: [u8; 4] = [10, 0, 0, 2];
    const WEB: [u8; 4] = [93, 184, 216, 34];

    fn tracker() -> Tracker {
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::V4(Ipv4Addr::from(ME))]);
        t
    }

    fn feed(t: &mut Tracker, at: Ts, packet: &[u8]) {
        t.ingest(&Meta::at(at), Link::Raw, packet);
    }

    fn flows(t: &mut Tracker, now: Ts) -> Vec<Flow> {
        let mut out = Vec::new();
        t.flush(now, &mut out);
        out.into_iter()
            .filter_map(|e| match e {
                Event::Flow(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn an_answered_handshake_with_a_hello_is_open_and_named() {
        let mut t = tracker();
        let hello = tls::build::records(&tls::build::handshake("example.com", "h2", 1500), 16384);
        feed(&mut t, 0, &tcp_v4(ME, 50000, WEB, 443, 100, SYN, b""));
        feed(
            &mut t,
            10,
            &tcp_v4(WEB, 443, ME, 50000, 900, SYN | ACK, b""),
        );
        // The hello arrives in two segments.
        feed(
            &mut t,
            20,
            &tcp_v4(ME, 50000, WEB, 443, 101, ACK, &hello[..1000]),
        );
        feed(
            &mut t,
            21,
            &tcp_v4(ME, 50000, WEB, 443, 1101, ACK, &hello[1000..]),
        );
        let f = flows(&mut t, 30);
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!((f.direction, f.status), (Direction::Egress, Status::Open));
        assert_eq!(f.sni.as_deref(), Some("example.com"));
        assert_eq!(f.alpn.as_deref(), Some("h2"));
        assert_eq!((f.tx_packets, f.rx_packets), (3, 1));
        assert!(f.metered);
    }

    #[test]
    fn a_host_header_in_a_later_segment_is_read() {
        let mut t = tracker();
        let head = b"GET /x HTTP/1.1\r\nCookie: aaaaaaaa\r\nHost: api.example.com\r\n\r\n";
        feed(&mut t, 0, &tcp_v4(ME, 50100, WEB, 80, 100, SYN, b""));
        feed(
            &mut t,
            1,
            &tcp_v4(ME, 50100, WEB, 80, 101, ACK, &head[..20]),
        );
        feed(
            &mut t,
            2,
            &tcp_v4(ME, 50100, WEB, 80, 121, ACK, &head[20..]),
        );
        let f = flows(&mut t, 3);
        assert_eq!(f[0].http_host.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn hellos_on_a_fast_open_syn_and_in_coalesced_retransmissions_are_read() {
        let hello = tls::build::records(&tls::build::handshake("example.com", "h2", 1500), 16384);
        // TCP Fast Open: the first part rides on the SYN (data starts at ISN+1).
        let mut t = tracker();
        feed(
            &mut t,
            0,
            &tcp_v4(ME, 50200, WEB, 443, 100, SYN, &hello[..1000]),
        );
        feed(
            &mut t,
            1,
            &tcp_v4(ME, 50200, WEB, 443, 1101, ACK, &hello[1000..]),
        );
        assert_eq!(flows(&mut t, 2)[0].sni.as_deref(), Some("example.com"));
        // A retransmission that repeats the first part and adds the rest.
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 50300, WEB, 443, 100, SYN, b""));
        feed(
            &mut t,
            1,
            &tcp_v4(ME, 50300, WEB, 443, 101, ACK, &hello[..1000]),
        );
        feed(&mut t, 2, &tcp_v4(ME, 50300, WEB, 443, 101, ACK, &hello));
        assert_eq!(flows(&mut t, 3)[0].sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn unanswered_syns_become_no_reply_and_count_retries() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40000, WEB, 8443, 5, SYN, b""));
        assert_eq!(flows(&mut t, 1)[0].status, Status::Connecting);
        assert!(flows(&mut t, 2).is_empty(), "nothing changed");
        let f = flows(&mut t, 3 * SECOND);
        assert_eq!(f[0].status, Status::NoReply);
        feed(
            &mut t,
            3 * SECOND + 1,
            &tcp_v4(ME, 40000, WEB, 8443, 5, SYN, b""),
        );
        let f = flows(&mut t, 3 * SECOND + 2);
        assert_eq!((f[0].status, f[0].retries), (Status::NoReply, 1));
    }

    #[test]
    fn a_rst_answer_is_refused_and_icmp_prohibited_is_rejected() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40001, WEB, 25, 5, SYN, b""));
        feed(&mut t, 5, &tcp_v4(WEB, 25, ME, 40001, 0, RST | ACK, b""));
        let syn = tcp_v4(ME, 40002, WEB, 22, 9, SYN, b"");
        feed(&mut t, 6, &syn);
        feed(&mut t, 7, &icmp_unreachable_v4([10, 0, 0, 1], ME, 13, &syn));
        let mut f = flows(&mut t, 10);
        f.sort_by_key(|f| f.key.remote.port);
        assert_eq!(f[0].status, Status::Rejected);
        assert_eq!(f[1].status, Status::Refused);
    }

    #[test]
    fn ipv6_flows_get_the_same_outcomes() {
        let me: [u8; 16] = "2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let web: [u8; 16] = "2606:2800:220:1::248"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::from(me)]);
        let syn = |port| tcp_v6(me, 40000 + port, web, port, SYN);
        feed(&mut t, 0, &syn(443));
        feed(&mut t, 1, &tcp_v6(web, 443, me, 40443, SYN | ACK));
        feed(&mut t, 2, &syn(25));
        feed(&mut t, 3, &tcp_v6(web, 25, me, 40025, RST | ACK));
        feed(&mut t, 4, &syn(22));
        feed(&mut t, 5, &icmp_unreachable_v6(web, me, 1, &syn(22)));
        let mut f = flows(&mut t, 6);
        f.sort_by_key(|f| f.key.remote.port);
        let got: Vec<_> = f
            .iter()
            .map(|f| (f.key.remote.port, f.direction, f.status))
            .collect();
        assert_eq!(
            got,
            [
                (22, Direction::Egress, Status::Rejected),
                (25, Direction::Egress, Status::Refused),
                (443, Direction::Egress, Status::Open),
            ]
        );
        assert!(f.iter().all(|f| f.key.remote.ip == IpAddr::from(web)));
    }

    #[test]
    fn a_reset_after_the_client_hello_means_filtered() {
        let mut t = tracker();
        let hello = tls::build::records(&tls::build::handshake("blocked.example", "h2", 0), 16384);
        feed(&mut t, 0, &tcp_v4(ME, 40003, WEB, 443, 1, SYN, b""));
        feed(&mut t, 1, &tcp_v4(WEB, 443, ME, 40003, 1, SYN | ACK, b""));
        feed(&mut t, 2, &tcp_v4(ME, 40003, WEB, 443, 2, ACK, &hello));
        feed(&mut t, 3, &tcp_v4(WEB, 443, ME, 40003, 2, RST, b""));
        let f = flows(&mut t, 4);
        assert_eq!(
            (f[0].status, f[0].sni.as_deref()),
            (Status::Reset, Some("blocked.example"))
        );
    }

    #[test]
    fn inbound_connections_are_ingress() {
        let mut t = tracker();
        feed(
            &mut t,
            0,
            &tcp_v4([203, 0, 113, 9], 51000, ME, 8080, 1, SYN, b""),
        );
        feed(
            &mut t,
            1,
            &tcp_v4(ME, 8080, [203, 0, 113, 9], 51000, 1, SYN | ACK, b""),
        );
        let f = flows(&mut t, 2);
        assert_eq!(
            (f[0].direction, f[0].status),
            (Direction::Ingress, Status::Open)
        );
        assert_eq!(f[0].key.local.port, 8080);
        assert_eq!((f[0].tx_packets, f[0].rx_packets), (1, 1));
    }

    #[test]
    fn a_mid_stream_flow_guesses_direction_from_ports() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(WEB, 443, ME, 55555, 1, ACK, b"data"));
        let f = flows(&mut t, 1);
        assert_eq!((f[0].direction, f[0].inferred), (Direction::Egress, true));
    }

    #[test]
    fn dns_answers_and_timeouts_become_records() {
        let mut t = tracker();
        let resolver = [10, 0, 0, 53];
        feed(
            &mut t,
            0,
            &udp_v4(
                ME,
                33000,
                resolver,
                53,
                &dns::build::query(9, "api.example.com", 1),
            ),
        );
        feed(
            &mut t,
            1000,
            &udp_v4(
                resolver,
                53,
                ME,
                33000,
                &dns::build::response(9, "api.example.com", None, &[[1, 2, 3, 4]], 0),
            ),
        );
        feed(
            &mut t,
            2000,
            &udp_v4(
                ME,
                33001,
                resolver,
                53,
                &dns::build::query(10, "lost.example.com", 1),
            ),
        );
        let mut out = Vec::new();
        t.flush(10 * SECOND, &mut out);
        let records: Vec<&DnsRecord> = out
            .iter()
            .filter_map(|e| if let Event::Dns(d) = e { Some(d) } else { None })
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].name, "api.example.com");
        assert!(records[0].answered);
        assert_eq!(records[0].ts, 0, "the time of the question");
        assert_eq!(records[1].name, "lost.example.com");
        assert!(!records[1].answered);
        let udp: Vec<&Flow> = out
            .iter()
            .filter_map(|e| {
                if let Event::Flow(f) = e {
                    Some(f)
                } else {
                    None
                }
            })
            .collect();
        let lost = udp.iter().find(|f| f.key.local.port == 33001).unwrap();
        assert_eq!(lost.status, Status::NoReply);
    }

    #[test]
    fn an_answered_udp_flow_stays_open_after_a_late_icmp_error() {
        let mut t = tracker();
        let server = [10, 0, 0, 53];
        let query = udp_v4(ME, 33000, server, 53, &dns::build::query(1, "a.example", 1));
        feed(&mut t, 0, &query);
        feed(
            &mut t,
            1,
            &udp_v4(
                server,
                53,
                ME,
                33000,
                &dns::build::response(1, "a.example", None, &[[1, 2, 3, 4]], 0),
            ),
        );
        // Later the server's socket is gone and an ICMP port unreachable comes back.
        feed(&mut t, 2, &query);
        feed(&mut t, 3, &icmp_unreachable_v4(server, ME, 3, &query));
        let f = flows(&mut t, 4);
        let f = f.iter().find(|f| f.key.remote.port == 53).unwrap();
        assert_eq!(f.status, Status::Open, "it was answered: it is not blocked");
    }

    /// Replays random packet sequences through the real tracker and checks
    /// every run against `formal/spock/flow_status.spock` (model `trace`)
    /// with `spock trace`. Without spock on PATH the test is skipped, unless
    /// SCENT_REQUIRE_FORMAL is set (CI).
    #[test]
    fn tracker_runs_conform_to_the_flow_status_spec() {
        use std::fmt::Write as _;
        let available = std::process::Command::new("spock")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !available {
            assert!(
                std::env::var_os("SCENT_REQUIRE_FORMAL").is_none(),
                "spock is not installed; run `cargo install --locked spock-cli`"
            );
            eprintln!("skipped: spock is not installed");
            return;
        }
        const ACTIONS: [&str; 10] = [
            "syn_retry",
            "synack",
            "client_data",
            "server_data",
            "client_rst",
            "server_rst",
            "client_fin",
            "server_fin",
            "icmp_error",
            "timeout",
        ];
        let spec = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../formal/spock/flow_status.spock"
        );
        let dir = std::env::temp_dir().join(format!("scent-flow-traces-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut seed: u64 = 0x5eed_1234_abcd_ef01;
        let mut random = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut used = [0u32; 10];
        let mut failures = Vec::new();
        for run in 0..150 {
            let mut t = tracker();
            let port = 41000;
            let syn = tcp_v4(ME, port, WEB, 443, 1000, SYN, b"");
            let mut now: Ts = 0;
            feed(&mut t, now, &syn);
            let mut status = flows(&mut t, now)[0].status;
            assert_eq!(status, Status::Connecting);
            let mut log = String::from("{\"state\":{\"status\":\"Connecting\"}}\n");
            let mut late = false;
            for _ in 0..1 + random(10) {
                let mut pick = random(10) as usize;
                if pick == 9 && late {
                    pick = random(9) as usize;
                }
                used[pick] += 1;
                now += 1;
                let mut args = String::new();
                match ACTIONS[pick] {
                    "syn_retry" => feed(&mut t, now, &syn),
                    "synack" => feed(
                        &mut t,
                        now,
                        &tcp_v4(WEB, 443, ME, port, 5000, SYN | ACK, b""),
                    ),
                    "client_data" => feed(
                        &mut t,
                        now,
                        &tcp_v4(ME, port, WEB, 443, 1001, ACK, b"hello"),
                    ),
                    "server_data" => feed(
                        &mut t,
                        now,
                        &tcp_v4(WEB, 443, ME, port, 5001, ACK, b"world"),
                    ),
                    "client_rst" => feed(&mut t, now, &tcp_v4(ME, port, WEB, 443, 1001, RST, b"")),
                    "server_rst" => feed(
                        &mut t,
                        now,
                        &tcp_v4(WEB, 443, ME, port, 5001, RST | ACK, b""),
                    ),
                    "client_fin" => feed(
                        &mut t,
                        now,
                        &tcp_v4(ME, port, WEB, 443, 1001, FIN | ACK, b""),
                    ),
                    "server_fin" => feed(
                        &mut t,
                        now,
                        &tcp_v4(WEB, 443, ME, port, 5001, FIN | ACK, b""),
                    ),
                    "icmp_error" => {
                        let (code, name) =
                            [(3, "Port"), (13, "Prohibited"), (1, "Host")][random(3) as usize];
                        args = format!(",\"args\":[\"{name}\"]");
                        feed(
                            &mut t,
                            now,
                            &icmp_unreachable_v4([10, 0, 0, 1], ME, code, &syn),
                        );
                    }
                    _ => {
                        late = true;
                        now = now.max(Config::default().syn_timeout + 1);
                    }
                }
                if let Some(f) = flows(&mut t, now)
                    .into_iter()
                    .find(|f| f.key.local.port == port)
                {
                    status = f.status;
                }
                let name = match status {
                    Status::Connecting => "Connecting",
                    Status::Open => "Open",
                    Status::Closed => "Closed",
                    Status::NoReply => "NoReply",
                    Status::Refused => "Refused",
                    Status::Rejected => "Rejected",
                    Status::Unreachable => "Unreachable",
                    Status::Reset => "Reset",
                    Status::Failed => "Failed",
                };
                let _ = writeln!(
                    log,
                    "{{\"action\":\"{}\"{args},\"state\":{{\"status\":\"{name}\"}}}}",
                    ACTIONS[pick]
                );
            }
            let path = dir.join(format!("run-{run}.jsonl"));
            std::fs::write(&path, &log).unwrap();
            let out = std::process::Command::new("spock")
                .args(["trace", spec])
                .arg(&path)
                .args(["--model", "trace"])
                .output()
                .unwrap();
            if !out.status.success() {
                failures.push(format!(
                    "{}\n{log}{}",
                    path.display(),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        assert!(
            used.iter().all(|&n| n > 0),
            "every action is exercised: {used:?}"
        );
        assert!(
            failures.is_empty(),
            "{} runs do not conform:\n{}",
            failures.len(),
            failures.join("\n")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_flow_refused_and_reused_between_flushes_is_still_reported() {
        let mut t = tracker();
        // Refused, and the port used again, all before the next flush.
        feed(&mut t, 0, &tcp_v4(ME, 40500, WEB, 81, 1, SYN, b""));
        feed(&mut t, 1, &tcp_v4(WEB, 81, ME, 40500, 0, RST | ACK, b""));
        feed(&mut t, 2, &tcp_v4(ME, 40500, WEB, 81, 999, SYN, b""));
        let mut f = flows(&mut t, 3);
        f.sort_by_key(|f| f.id);
        let statuses: Vec<Status> = f.iter().map(|f| f.status).collect();
        assert_eq!(statuses, [Status::Refused, Status::Connecting], "{f:?}");
    }

    #[test]
    fn ports_reused_after_close_start_a_new_flow() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40100, WEB, 80, 1, SYN, b""));
        feed(&mut t, 1, &tcp_v4(WEB, 80, ME, 40100, 1, RST | ACK, b""));
        let first = flows(&mut t, 2)[0].id;
        feed(&mut t, 3, &tcp_v4(ME, 40100, WEB, 80, 777, SYN, b""));
        let f = flows(&mut t, 4);
        assert_eq!(f.len(), 1);
        assert_ne!(f[0].id, first);
        assert_eq!(f[0].status, Status::Connecting);
    }

    #[test]
    fn a_port_reused_after_a_flow_joined_mid_stream_starts_a_new_flow() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40600, WEB, 443, 5000, ACK, b"x"));
        feed(
            &mut t,
            1,
            &tcp_v4(ME, 40600, WEB, 443, 5001, FIN | ACK, b""),
        );
        feed(
            &mut t,
            2,
            &tcp_v4(WEB, 443, ME, 40600, 9000, FIN | ACK, b"y"),
        );
        let first = flows(&mut t, 3);
        assert_eq!(first[0].status, Status::Closed);
        feed(&mut t, 4, &tcp_v4(ME, 40600, WEB, 443, 777, SYN, b""));
        let f = flows(&mut t, 5);
        assert_eq!(f.len(), 1);
        assert_ne!(f[0].id, first[0].id);
        assert_eq!(f[0].status, Status::Connecting);
    }

    #[test]
    fn the_last_syn_retry_stays_in_its_flow() {
        let mut t = tracker();
        // Linux sends SYNs at 0, 1, 3, 7, 15, 31 and 63 s.
        let mut seen = Vec::new();
        for at in 0..64 {
            if [0, 1, 3, 7, 15, 31, 63].contains(&at) {
                feed(
                    &mut t,
                    at * SECOND,
                    &tcp_v4(ME, 40700, WEB, 81, 1, SYN, b""),
                );
            }
            seen.extend(flows(&mut t, at * SECOND + SECOND / 2));
        }
        assert!(seen.iter().all(|f| f.id == seen[0].id), "{seen:?}");
        assert_eq!(seen.last().map(|f| f.retries), Some(6));
    }

    #[test]
    fn idle_flows_are_forgotten_and_new_locals_reported() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40200, WEB, 80, 1, SYN, b""));
        let mut locals = Vec::new();
        t.take_new_locals(&mut locals);
        assert_eq!(
            locals,
            [(
                Proto::Tcp,
                Endpoint::new(IpAddr::V4(Ipv4Addr::from(ME)), 40200),
                Endpoint::new(IpAddr::V4(Ipv4Addr::from(WEB)), 80)
            )]
        );
        flows(&mut t, 1);
        flows(&mut t, DONE_TIMEOUT + SECOND);
        assert_eq!(t.stats().flows, 0);
    }

    /// Linux keeps only the received copy of a loopback packet, so every
    /// packet says "incoming"; the client is the side that started the flow.
    #[test]
    fn a_connection_between_two_local_ends_is_egress_and_ingress() {
        let lo = [127, 0, 0, 1];
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::V4(Ipv4Addr::from(lo))]);
        let incoming = |at| Meta {
            hint: Hint::Incoming,
            ..Meta::at(at)
        };
        for (at, packet) in [
            (0, tcp_v4(lo, 40400, lo, 8080, 1, SYN, b"")),
            (1, tcp_v4(lo, 8080, lo, 40400, 1, SYN | ACK, b"")),
            (2, tcp_v4(lo, 40400, lo, 8080, 2, ACK, b"")),
            // A lookup to systemd-resolved, which is not an interface address.
            (
                3,
                udp_v4(
                    lo,
                    40500,
                    [127, 0, 0, 53],
                    53,
                    &dns::build::query(7, "example.com", 1),
                ),
            ),
        ] {
            t.ingest(&incoming(at), Link::Raw, &packet);
        }
        let mut locals = Vec::new();
        t.take_new_locals(&mut locals);
        let ports: Vec<_> = locals.iter().map(|l| (l.1.port, l.2.port)).collect();
        assert_eq!(
            ports,
            [(40400, 8080), (8080, 40400), (40500, 53), (53, 40500)],
            "owners are asked for both ends"
        );
        let f = flows(&mut t, 4);
        let view = |proto, direction| {
            f.iter()
                .find(|f| f.key.proto == proto && f.direction == direction)
                .unwrap()
        };
        let client = view(Proto::Tcp, Direction::Egress);
        assert_eq!(
            (client.key.local.port, client.status),
            (40400, Status::Open)
        );
        assert_eq!((client.tx_packets, client.rx_packets), (2, 1));
        // The server's view: its own end local, the counts turned around.
        let server = view(Proto::Tcp, Direction::Ingress);
        assert_eq!((server.key.local.port, server.status), (8080, Status::Open));
        assert_eq!((server.tx_packets, server.rx_packets), (1, 2));
        assert_ne!(client.id, server.id);
        assert_eq!(view(Proto::Udp, Direction::Egress).key.remote.port, 53);
    }

    #[test]
    fn duplicate_copies_from_another_interface_count_once() {
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::V4(Ipv4Addr::from(ME))]);
        let syn = tcp_v4(ME, 40300, WEB, 443, 1, SYN, b"");
        let mut meta = Meta::at(0);
        meta.ifindex = 7;
        t.ingest(&meta, Link::Raw, &syn);
        meta.ifindex = 3;
        t.ingest(&meta, Link::Raw, &syn);
        let f = flows(&mut t, 1);
        assert_eq!((f[0].tx_packets, f[0].retries), (1, 0));
        assert_eq!(t.stats().packets, 1, "the copy is not a packet of its own");
    }

    /// A late DNS answer: the question timed out at 5 s whether or not a
    /// flush ran in between (found by the flush-cadence property).
    #[test]
    fn a_dns_answer_after_the_timeout_counts_as_a_timeout_at_any_flush_cadence() {
        let resolver = [10, 0, 0, 53];
        let query = udp_v4(
            ME,
            33000,
            resolver,
            53,
            &dns::build::query(9, "slow.example", 1),
        );
        let answer = udp_v4(
            resolver,
            53,
            ME,
            33000,
            &dns::build::response(9, "slow.example", None, &[[1, 2, 3, 4]], 0),
        );
        let records = |flush_at: Option<Ts>| {
            let mut t = tracker();
            let mut out = Vec::new();
            feed(&mut t, 0, &query);
            if let Some(at) = flush_at {
                t.flush(at, &mut out);
            }
            feed(&mut t, 6 * SECOND, &answer);
            t.flush(7 * SECOND, &mut out);
            out.into_iter()
                .filter_map(|e| match e {
                    Event::Dns(d) => Some((d.ts, d.answered)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let expected = [(0, false), (6 * SECOND, true)];
        assert_eq!(records(Some(5 * SECOND + 1)), expected);
        assert_eq!(
            records(None),
            expected,
            "no flush between question and answer"
        );
    }

    /// A new connection on the ports of an unanswered SYN, after its timeout
    /// and before any flush: a new flow, and the old one ends as no reply
    /// (found by the flush-cadence property).
    #[test]
    fn a_new_syn_after_the_timeout_starts_a_new_flow_without_a_flush() {
        let mut t = tracker();
        feed(&mut t, 0, &tcp_v4(ME, 40800, WEB, 443, 100, SYN, b""));
        feed(
            &mut t,
            400_000,
            &tcp_v4(ME, 40800, WEB, 443, 101, FIN | ACK, b""),
        );
        feed(
            &mut t,
            3 * SECOND,
            &tcp_v4(ME, 40800, WEB, 443, 9000, SYN, b""),
        );
        let mut f = flows(&mut t, 3 * SECOND + 1);
        f.sort_by_key(|f| f.id);
        let got: Vec<(u64, Status)> = f.iter().map(|f| (f.tx_packets, f.status)).collect();
        assert_eq!(
            got,
            [(2, Status::NoReply), (1, Status::Connecting)],
            "{f:?}"
        );
    }

    #[test]
    fn replies_on_another_interface_still_count() {
        // Policy routing: requests leave on one interface, replies come back
        // on another.
        let mut t = Tracker::new(Config::default());
        t.set_local([IpAddr::V4(Ipv4Addr::from(ME))]);
        let mut meta = Meta::at(0);
        meta.ifindex = 2;
        t.ingest(&meta, Link::Raw, &tcp_v4(ME, 40310, WEB, 443, 1, SYN, b""));
        meta.ifindex = 3;
        t.ingest(
            &meta,
            Link::Raw,
            &tcp_v4(WEB, 443, ME, 40310, 9, SYN | ACK, b""),
        );
        let f = flows(&mut t, 10 * SECOND);
        assert_eq!(f[0].status, Status::Open, "{f:?}");
    }
}
