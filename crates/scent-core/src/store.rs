//! The session: every flow from every source, joined with DNS answers,
//! socket owners and processes, and grouped into destinations.
//!
//! The store lives on the consumer side (the TUI loop or the report writer)
//! and applies [`Event`] batches. It never blocks a capture thread.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use foldhash::fast::RandomState;
use serde::{Deserialize, Serialize};

use crate::event::{
    CaptureStats, Direction, DnsRecord, Endpoint, Event, Flow, Owner, ProcInfo, Proto, ProxyRecord,
    SourceInfo, Status, Ts,
};

pub type SourceId = u16;

/// Events from one source, as they travel from a capture to the store.
pub type Batch = (SourceId, Vec<Event>);

/// The source of warnings about the whole session (such as a workload with no
/// pods yet), which no capture source sent.
pub const SESSION: SourceId = SourceId::MAX;

pub use crate::event::PodRef;

/// Which processes a source keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Scope {
    #[default]
    All,
    Processes {
        pids: Vec<u32>,
        /// Case-insensitive parts of a process name or command line.
        names: Vec<String>,
        /// Also keep the descendants of matching processes.
        children: bool,
    },
}

impl Scope {
    pub fn is_all(&self) -> bool {
        matches!(self, Scope::All)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Source {
    pub id: SourceId,
    pub label: String,
    pub pod: Option<PodRef>,
    pub scope: Scope,
    pub info: Option<SourceInfo>,
    pub stats: CaptureStats,
    pub ended: Option<String>,
    pub finished: bool,
}

/// Where the name of a destination came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    /// The TLS server name of the connection itself.
    Sni,
    /// The HTTP Host header of the connection itself.
    Http,
    /// A DNS answer seen before the connection.
    Dns,
    /// The target of a request through the built-in proxy.
    Proxy,
    /// No name: the address only.
    Ip,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Sni => "sni",
            Via::Http => "http",
            Via::Dns => "dns",
            Via::Proxy => "proxy",
            Via::Ip => "ip",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Row {
    pub source: SourceId,
    pub flow: Flow,
    pub pid: Option<u32>,
    pub host: Option<Arc<str>>,
    pub via: Via,
    /// The flows this row stands for: 1, or more once old finished flows
    /// with the same destination and outcome were merged (bytes, packets
    /// and retries are their sums).
    pub attempts: u32,
}

impl Row {
    /// A later DNS answer for the remote address may still name it.
    fn awaits_name(&self) -> bool {
        self.host.is_none() && self.flow.direction == Direction::Egress
    }
}

/// How a row relates to the scope of its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    InScope,
    /// The scope names processes and no owner was found. Short attempts that
    /// fail fast are often in this group, so reports keep them.
    Unattributed,
    OutOfScope,
}

#[derive(Clone, Debug)]
pub struct DnsName {
    pub name: Arc<str>,
    pub ts: Ts,
    pub source: SourceId,
}

/// One looked-up name, with every answer seen for it.
#[derive(Clone, Debug, Serialize, Default)]
pub struct DnsEntry {
    pub name: String,
    pub queries: u32,
    pub answered: u32,
    pub failed: u32,
    /// The last response code name (ok, nxdomain, timeout...).
    pub last: String,
    pub ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub first_seen: Ts,
    pub last_seen: Ts,
    /// The client sockets that asked (at most 16), to tie a failed lookup to
    /// the process that made it.
    #[serde(skip)]
    pub clients: Vec<(SourceId, Endpoint)>,
}

/// The pid, when it was read, and the remote end it was read for.
type OwnerSeen = (u32, Ts, Option<Endpoint>);

/// Attempts by outcome, indexed by [`Status::index`].
pub type StatusCounts = [u32; Status::ALL.len()];

/// Rows kept before old finished flows are merged: a long capture of a busy
/// service would otherwise keep every flow (hundreds of bytes each).
const ROW_LIMIT: usize = 200_000;
/// A flow this long idle is final: the tracker forgets flows idle for 300 s.
const MERGE_AFTER: Ts = 600 * crate::event::SECOND;

/// How far apart an owner reading and a flow may be to belong together.
const OWNER_WINDOW: Ts = 5_000_000;

#[derive(Default)]
pub struct Store {
    pub sources: Vec<Source>,
    rows: Vec<Row>,
    index: HashMap<(SourceId, u64), u32, RandomState>,
    dns_by_ip: HashMap<IpAddr, Vec<DnsName>, RandomState>,
    unnamed: HashMap<IpAddr, Vec<u32>, RandomState>,
    dns: Vec<DnsEntry>,
    dns_index: HashMap<Arc<str>, usize, RandomState>,
    /// The last owner seen for a local endpoint, and when. Ports are reused,
    /// so an owner only applies to flows active around that time.
    owners: HashMap<(SourceId, Proto, Endpoint), OwnerSeen, RandomState>,
    by_local: HashMap<(SourceId, Proto, Endpoint), Vec<u32>, RandomState>,
    /// One shared string per host name, so the rows of a busy destination
    /// do not each hold a copy.
    hosts: HashSet<Arc<str>, RandomState>,
    procs: HashMap<(SourceId, u32), ProcInfo, RandomState>,
    in_scope: std::cell::RefCell<HashMap<(SourceId, u32), bool, RandomState>>,
    pub proxies: Vec<(SourceId, ProxyRecord)>,
    pub warnings: Vec<String>,
    /// Bumped on every change, so a view redraws only when needed.
    pub version: u64,
    pub started: Ts,
    /// The newest flow time seen, and the row count that triggers the next
    /// merge of old flows.
    latest: Ts,
    compact_at: usize,
}

impl Store {
    pub fn new(started: Ts) -> Self {
        Self {
            started,
            ..Self::default()
        }
    }

    pub fn add_source(
        &mut self,
        label: impl Into<String>,
        pod: Option<PodRef>,
        scope: Scope,
    ) -> SourceId {
        let id = self.sources.len() as SourceId;
        self.sources.push(Source {
            id,
            label: label.into(),
            pod,
            scope,
            ..Source::default()
        });
        id
    }

    pub fn source(&self, id: SourceId) -> &Source {
        &self.sources[usize::from(id)]
    }

    pub fn source_mut(&mut self, id: SourceId) -> &mut Source {
        &mut self.sources[usize::from(id)]
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The row of a flow, by its source and id; gone once it was merged into
    /// another (see `compact`).
    pub fn row(&self, source: SourceId, id: u64) -> Option<&Row> {
        let &at = self.index.get(&(source, id))?;
        self.rows.get(at as usize).filter(|r| r.flow.id == id)
    }

    pub fn proc(&self, source: SourceId, pid: u32) -> Option<&ProcInfo> {
        self.procs.get(&(source, pid))
    }

    pub fn dns(&self) -> &[DnsEntry] {
        &self.dns
    }

    /// Merge finished flows idle for more than [`MERGE_AFTER`] that share a
    /// destination, process and outcome into one row each. Destinations keep
    /// their counts and bytes; an ingress row keeps one of its peers.
    fn compact(&mut self) {
        #[derive(PartialEq, Eq, Hash)]
        struct Same {
            source: SourceId,
            direction: Direction,
            proto: Proto,
            local: IpAddr,
            remote: Option<IpAddr>,
            port: u16,
            host: Option<Arc<str>>,
            via: Via,
            pid: Option<u32>,
            status: Status,
        }
        let cutoff = self.latest.saturating_sub(MERGE_AFTER);
        let mut kept: Vec<Row> = Vec::with_capacity(self.rows.len() / 2);
        let mut merged: HashMap<Same, usize, RandomState> = HashMap::default();
        for row in std::mem::take(&mut self.rows) {
            let f = &row.flow;
            if f.last_seen > cutoff || matches!(f.status, Status::Connecting | Status::Open) {
                kept.push(row);
                continue;
            }
            let same = Same {
                source: row.source,
                direction: f.direction,
                proto: f.key.proto,
                local: f.key.local.ip,
                remote: (f.direction == Direction::Egress).then_some(f.key.remote.ip),
                port: f.server().port,
                host: row.host.clone(),
                via: row.via,
                pid: row.pid,
                status: f.status,
            };
            match merged.get(&same) {
                Some(&at) => {
                    let into = &mut kept[at];
                    into.attempts += row.attempts;
                    let (a, b) = (&mut into.flow, &row.flow);
                    a.first_seen = a.first_seen.min(b.first_seen);
                    a.last_seen = a.last_seen.max(b.last_seen);
                    a.tx_packets += b.tx_packets;
                    a.rx_packets += b.rx_packets;
                    a.tx_bytes += b.tx_bytes;
                    a.rx_bytes += b.rx_bytes;
                    a.retries += b.retries;
                }
                None => {
                    merged.insert(same, kept.len());
                    kept.push(row);
                }
            }
        }
        self.rows = kept;
        self.index.clear();
        self.by_local.clear();
        self.unnamed.clear();
        for (at, row) in self.rows.iter().enumerate() {
            let at = at as u32;
            let key = row.flow.key;
            self.index.insert((row.source, row.flow.id), at);
            self.by_local
                .entry((row.source, key.proto, key.local))
                .or_default()
                .push(at);
            if row.awaits_name() {
                self.unnamed.entry(key.remote.ip).or_default().push(at);
            }
        }
    }

    /// A warning from one source, named when there are several.
    fn warn_from(&mut self, source: SourceId, message: String) {
        let message = if self.sources.len() > 1 {
            format!("{}: {message}", self.source(source).label)
        } else {
            message
        };
        self.warn(message);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        let message = message.into();
        if !self.warnings.contains(&message) {
            self.warnings.push(message);
            self.version += 1;
        }
    }

    pub fn apply_all(&mut self, source: SourceId, events: impl IntoIterator<Item = Event>) {
        for event in events {
            self.apply(source, event);
        }
    }

    pub fn apply(&mut self, source: SourceId, event: Event) {
        self.version += 1;
        if source == SESSION {
            if let Event::Warning { message } = event {
                self.warn(message);
            }
            return;
        }
        while self.sources.len() <= usize::from(source) {
            let id = self.sources.len() as SourceId;
            self.add_source(format!("source {id}"), None, Scope::All);
        }
        match event {
            Event::Source { label, pod } => {
                let s = self.source_mut(source);
                s.label = label;
                s.pod = pod;
            }
            Event::Hello(info) => {
                for warning in &info.warnings {
                    self.warn_from(source, warning.clone());
                }
                self.source_mut(source).info = Some(info);
            }
            Event::Flow(flow) => self.apply_flow(source, flow),
            Event::Dns(record) => self.apply_dns(source, record),
            Event::Owner(owner) => self.apply_owner(source, owner),
            Event::Proc(info) => {
                let key = (source, info.pid);
                // Another program under a known pid is a reused pid: judge it
                // again. The same program reported again (re-parented after
                // its parent exited) keeps its answer, as do other positive
                // answers.
                let reused = self
                    .procs
                    .get(&key)
                    .is_some_and(|old| old.name != info.name || old.cmd != info.cmd);
                self.procs.insert(key, info);
                let cache = self.in_scope.get_mut();
                if reused {
                    cache.remove(&key);
                }
                cache.retain(|_, in_scope| *in_scope);
            }
            Event::Proxy(record) => self.proxies.push((source, record)),
            Event::Stats(stats) => self.source_mut(source).stats = stats,
            Event::Warning { message } => self.warn_from(source, message),
            Event::End { reason } => {
                let s = self.source_mut(source);
                s.finished = true;
                // Several sides can end a source (the manager, the probe,
                // the connection); the first reason given stays.
                s.ended = s.ended.take().or(reason);
            }
        }
    }

    fn apply_flow(&mut self, source: SourceId, flow: Flow) {
        let key = (source, flow.id);
        let local = (source, flow.key.proto, flow.key.local);
        match self.index.get(&key) {
            Some(&at) => {
                let row = &mut self.rows[at as usize];
                // Unnamed rows already wait in `unnamed`; only a name the
                // flow itself now carries can change the name.
                let named_now = row.via != Via::Sni
                    && row.via != Via::Http
                    && (flow.sni.is_some() || flow.http_host.is_some());
                row.pid = flow.pid.or(row.pid);
                row.flow = flow;
                if named_now {
                    self.name_row(at);
                }
            }
            None => {
                let at = self.rows.len() as u32;
                let pid = flow.pid.or_else(|| {
                    self.owners
                        .get(&local)
                        .filter(|owner| owner_fits(owner, &flow))
                        .map(|&(pid, ..)| pid)
                });
                self.latest = self.latest.max(flow.last_seen);
                self.rows.push(Row {
                    source,
                    flow,
                    pid,
                    host: None,
                    via: Via::Ip,
                    attempts: 1,
                });
                self.index.insert(key, at);
                self.by_local.entry(local).or_default().push(at);
                self.name_row(at);
                if self.rows.len() >= self.compact_at.max(ROW_LIMIT) {
                    self.compact();
                    self.compact_at = self.rows.len() * 2;
                }
            }
        }
    }

    /// Give a row the best name: its own SNI or Host header, else the DNS
    /// answer for its remote address closest before it started.
    fn name_row(&mut self, at: u32) {
        let row = &self.rows[at as usize];
        let mut intern = |name: &str| match self.hosts.get(name) {
            Some(shared) => shared.clone(),
            None => {
                let shared: Arc<str> = Arc::from(name);
                self.hosts.insert(shared.clone());
                shared
            }
        };
        let (host, via) = if let Some(sni) = &row.flow.sni {
            (Some(intern(sni)), Via::Sni)
        } else if let Some(host) = &row.flow.http_host {
            (Some(intern(host)), Via::Http)
        } else if row.flow.direction == Direction::Egress {
            match self.dns_name(row.source, &row.flow.key.remote.ip, row.flow.first_seen) {
                Some(name) => (Some(name), Via::Dns),
                None => (None, Via::Ip),
            }
        } else {
            (None, Via::Ip)
        };
        let row = &mut self.rows[at as usize];
        row.host = host;
        row.via = via;
        if row.awaits_name() {
            let ip = row.flow.key.remote.ip;
            self.unnamed.entry(ip).or_default().push(at);
        }
    }

    fn dns_name(&self, source: SourceId, ip: &IpAddr, at: Ts) -> Option<Arc<str>> {
        let names = self.dns_by_ip.get(ip)?;
        // Prefer this source, then the latest answer before the flow started
        // (with one second of clock slack between sources).
        names
            .iter()
            .filter(|n| n.ts <= at.saturating_add(1_000_000))
            .max_by_key(|n| (n.source == source, n.ts))
            .or_else(|| names.iter().max_by_key(|n| (n.source == source, n.ts)))
            .map(|n| n.name.clone())
    }

    fn apply_dns(&mut self, source: SourceId, record: DnsRecord) {
        // A known name reuses its shared string: most records repeat one.
        let (at, name) = match self.dns_index.get_key_value(record.name.as_str()) {
            Some((name, &at)) => (at, name.clone()),
            None => {
                let name: Arc<str> = Arc::from(record.name.as_str());
                self.dns.push(DnsEntry {
                    name: record.name.clone(),
                    first_seen: record.ts,
                    ..DnsEntry::default()
                });
                self.dns_index.insert(name.clone(), self.dns.len() - 1);
                (self.dns.len() - 1, name)
            }
        };
        let entry = &mut self.dns[at];
        entry.queries += 1;
        entry.last_seen = entry.last_seen.max(record.ts);
        let resolved = record.answered && record.rcode == 0 && !record.ips.is_empty();
        // An empty answer for the other address family (AAAA on an IPv4-only
        // network) does not undo a name that resolved.
        if resolved || entry.answered == 0 || !record.answered || record.rcode != 0 {
            entry.last = record.rcode_name().to_owned();
        }
        let client = (source, record.client);
        if entry.clients.len() < 16 && !entry.clients.contains(&client) {
            entry.clients.push(client);
        }
        if resolved {
            entry.answered += 1;
            // Pools such as S3 answer with new addresses each time.
            for ip in &record.ips {
                if !entry.ips.contains(ip) && entry.ips.len() < 64 {
                    entry.ips.push(*ip);
                }
            }
            for cname in &record.cnames {
                if !entry.cnames.contains(cname) && entry.cnames.len() < 16 {
                    entry.cnames.push(cname.clone());
                }
            }
        } else if !record.answered || record.rcode != 0 {
            entry.failed += 1;
        }
        if resolved {
            for ip in &record.ips {
                let names = self.dns_by_ip.entry(*ip).or_default();
                if let Some(known) = names
                    .iter_mut()
                    .find(|n| n.name == name && n.source == source)
                {
                    known.ts = known.ts.max(record.ts);
                } else {
                    let fresh = DnsName {
                        name: name.clone(),
                        ts: record.ts,
                        source,
                    };
                    // Shared CDN addresses collect many names; the newest wins.
                    if names.len() < 32 {
                        names.push(fresh);
                    } else if let Some(oldest) = names.iter_mut().min_by_key(|n| n.ts) {
                        *oldest = fresh;
                    }
                }
                if let Some(waiting) = self.unnamed.remove(ip) {
                    for row in waiting {
                        self.name_row(row);
                    }
                }
            }
        }
    }

    fn apply_owner(&mut self, source: SourceId, owner: Owner) {
        let key = (source, owner.proto, owner.local);
        let seen = (owner.pid, owner.ts, owner.remote);
        self.owners.insert(key, seen);
        if let Some(rows) = self.by_local.get(&key) {
            for &at in rows {
                let row = &mut self.rows[at as usize];
                // A process the packets named stays; otherwise the owner seen
                // while the flow was alive wins over an older guess.
                if row.flow.pid.is_none() && owner_fits(&seen, &row.flow) {
                    row.pid = Some(owner.pid);
                }
            }
        }
    }

    pub fn process_name<'a>(&'a self, row: &'a Row) -> Option<Cow<'a, str>> {
        let comm = row.flow.comm.as_deref().map(Cow::Borrowed);
        let Some(pid) = row.pid else { return comm };
        match self.procs.get(&(row.source, pid)) {
            Some(info) => Some(Cow::Borrowed(&info.name)),
            None => comm.or_else(|| Some(Cow::Owned(format!("pid {pid}")))),
        }
    }

    pub fn class(&self, row: &Row) -> Class {
        let scope = &self.source(row.source).scope;
        if scope.is_all() {
            return Class::InScope;
        }
        match row.pid {
            None => Class::Unattributed,
            Some(pid) if self.pid_in_scope(row.source, pid) => Class::InScope,
            // A process that ended before scent could read it: keep it, marked.
            Some(pid) if !self.procs.contains_key(&(row.source, pid)) => Class::Unattributed,
            Some(_) => Class::OutOfScope,
        }
    }

    pub fn pid_in_scope(&self, source: SourceId, pid: u32) -> bool {
        let Scope::Processes {
            pids,
            names,
            children,
        } = &self.source(source).scope
        else {
            return true;
        };
        if let Some(&known) = self.in_scope.borrow().get(&(source, pid)) {
            return known;
        }
        let matches = |pid: u32| {
            pids.contains(&pid)
                || self.procs.get(&(source, pid)).is_some_and(|info| {
                    names.iter().any(|needle| {
                        let needle = needle.to_ascii_lowercase();
                        info.name.to_ascii_lowercase().contains(&needle)
                            || info.cmd.to_ascii_lowercase().contains(&needle)
                    })
                })
        };
        let mut found = matches(pid);
        if !found && *children {
            let mut seen = HashSet::new();
            let mut at = pid;
            while let Some(parent) = self.procs.get(&(source, at)).and_then(|p| p.ppid) {
                if parent == at || !seen.insert(parent) || seen.len() > 64 {
                    break;
                }
                if self.in_scope.borrow().get(&(source, parent)) == Some(&true) || matches(parent) {
                    found = true;
                    break;
                }
                at = parent;
            }
        }
        // Only cache answers about known processes; an unknown pid may become
        // known on the next process refresh.
        if found || self.procs.contains_key(&(source, pid)) {
            self.in_scope.borrow_mut().insert((source, pid), found);
        }
        found
    }

    pub fn destinations(&self, filter: &Filter) -> Grouped {
        // "Only blocked" keeps whole destinations, so a partly blocked one
        // keeps its open attempts and its verdict.
        let only_blocked = filter.only_blocked;
        let filter = &Filter {
            only_blocked: false,
            ..filter.clone()
        };
        let mut grouped = Grouped::default();
        let mut index_in: HashMap<GroupKey<'_>, usize, RandomState> = HashMap::default();
        let mut index_out: HashMap<GroupKey<'_>, usize, RandomState> = HashMap::default();
        for row in &self.rows {
            if !filter.keeps(row) {
                continue;
            }
            let class = self.class(row);
            if class == Class::OutOfScope {
                continue;
            }
            let attributed = class == Class::InScope;
            let flow = &row.flow;
            let name = match (&row.host, flow.direction) {
                (Some(host), Direction::Egress) => GroupName::Host(host),
                (_, Direction::Egress) => GroupName::Ip(flow.key.remote.ip),
                (_, Direction::Ingress) => GroupName::Any,
            };
            let port = flow.server().port;
            let key = GroupKey {
                direction: flow.direction,
                name,
                port,
                proto: flow.key.proto,
            };
            let (list, index) = if attributed {
                (&mut grouped.attributed, &mut index_in)
            } else {
                (&mut grouped.unattributed, &mut index_out)
            };
            let at = *index.entry(key).or_insert_with(|| {
                list.push(Destination::new(&key, row, flow.first_seen));
                list.len() - 1
            });
            let dest = &mut list[at];
            dest.add_flow(row);
            if let Some(name) = self.process_name(row) {
                push_unique(&mut dest.processes, &name, 16);
            }
            push_unique(&mut dest.sources, &self.source(row.source).label, 64);
        }
        for (source, record) in &self.proxies {
            if !filter.keeps_proxy(record) {
                continue;
            }
            let key = GroupKey {
                direction: Direction::Egress,
                name: GroupName::Host(&record.host),
                port: record.port,
                proto: Proto::Tcp,
            };
            let at = *index_in.entry(key).or_insert_with(|| {
                grouped.attributed.push(Destination::proxy(&key, record));
                grouped.attributed.len() - 1
            });
            let dest = &mut grouped.attributed[at];
            dest.add_proxy(record);
            push_unique(&mut dest.sources, &self.source(*source).label, 64);
        }
        for list in [&mut grouped.attributed, &mut grouped.unattributed] {
            for dest in list.iter_mut() {
                dest.finish();
            }
            if only_blocked {
                list.retain(|d| matches!(d.verdict, Verdict::Blocked | Verdict::Partial));
            }
            list.sort_by(|a, b| {
                (a.direction, a.verdict, &a.name, a.port).cmp(&(
                    b.direction,
                    b.verdict,
                    &b.name,
                    b.port,
                ))
            });
        }
        grouped
    }
}

/// Whether an owner reading belongs to `flow` (formal/spock/attribution.spock):
/// it was read for the flow's own connection, or for an unconnected socket,
/// while the flow was alive. Ports are reused, so the time matters.
fn owner_fits(&(_, ts, remote): &OwnerSeen, flow: &Flow) -> bool {
    remote.is_none_or(|r| r == flow.key.remote)
        && flow.first_seen <= ts.saturating_add(OWNER_WINDOW)
        && ts <= flow.last_seen.saturating_add(OWNER_WINDOW)
}

/// Allocates only for a value it keeps: called for every row.
fn push_unique(list: &mut Vec<String>, value: &str, limit: usize) {
    if list.len() < limit && !list.iter().any(|v| v == value) {
        list.push(value.to_owned());
    }
}

/// Which rows a view or report keeps.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub direction: Option<Direction>,
    /// Drop destinations in private, loopback and link-local ranges.
    pub external_only: bool,
    pub only_blocked: bool,
    /// Keep loopback flows (normally only noise between local processes).
    pub loopback: bool,
}

/// Addresses that never cross a firewall: multicast, broadcast, unspecified.
pub fn is_noise(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified(),
    }
}

/// Private, loopback, link-local, CGNAT and unique-local addresses.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private(&IpAddr::V4(v4)))
        }
    }
}

impl Filter {
    pub fn keeps(&self, row: &Row) -> bool {
        let flow = &row.flow;
        let remote = &flow.key.remote.ip;
        if is_noise(remote) || is_noise(&flow.key.local.ip) {
            return false;
        }
        if !self.loopback && remote.is_loopback() {
            return false;
        }
        if self.direction.is_some_and(|d| d != flow.direction) {
            return false;
        }
        if self.external_only && is_private(remote) {
            return false;
        }
        !self.only_blocked || flow.status.blocked()
    }

    fn keeps_proxy(&self, record: &ProxyRecord) -> bool {
        let private = record.ip.is_some_and(|ip| is_private(&ip));
        let loopback = record.ip.is_some_and(|ip| ip.is_loopback());
        self.direction != Some(Direction::Ingress)
            && !(self.external_only && private)
            && (self.loopback || !loopback)
    }
}

/// What a destination is called: built per row and borrowed from it, so it
/// allocates nothing and touches no reference count.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum GroupName<'a> {
    Host(&'a str),
    Ip(IpAddr),
    /// Ingress: any remote peer.
    Any,
}

impl std::fmt::Display for GroupName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupName::Host(host) => f.write_str(host),
            GroupName::Ip(ip) => ip.fmt(f),
            GroupName::Any => f.write_str("*"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct GroupKey<'a> {
    direction: Direction,
    name: GroupName<'a>,
    port: u16,
    proto: Proto,
}

/// The summary of all attempts to one destination, declared in sort order:
/// what needs a firewall change first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No attempt got through.
    Blocked,
    /// Some got through and some did not (for example IPv6 blocked, IPv4 open).
    Partial,
    /// Attempts ended without a known outcome (socket polling only).
    Unknown,
    /// Attempts still running.
    Pending,
    /// Every finished attempt got through.
    Allowed,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allowed => "allowed",
            Verdict::Blocked => "blocked",
            Verdict::Partial => "partial",
            Verdict::Unknown => "unknown",
            Verdict::Pending => "pending",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Destination {
    pub direction: Direction,
    /// The host name, or the address when no name is known; `*` for ingress.
    pub name: String,
    /// The DNS or TLS host name, when one is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub port: u16,
    pub proto: Proto,
    pub verdict: Verdict,
    /// Attempts by outcome.
    pub statuses: Vec<(Status, u32)>,
    /// The single most telling outcome (the worst blocked one, else open).
    pub status: Status,
    pub attempts: u32,
    /// For egress: the remote addresses. For ingress: the local addresses.
    pub ips: Vec<IpAddr>,
    /// For ingress: the remote peers that connected (at most 64).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<IpAddr>,
    pub via: Via,
    pub first_seen: Ts,
    pub last_seen: Ts,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub metered: bool,
    pub processes: Vec<String>,
    /// The sources (host, pods) that made the attempts.
    pub sources: Vec<String>,
    /// The source addresses before NAT.
    pub source_ips: Vec<IpAddr>,
    /// Every address is in a private, loopback or link-local range.
    pub private: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(skip)]
    counts: StatusCounts,
}

impl Destination {
    /// A destination with no attempts yet.
    fn empty(key: &GroupKey<'_>, via: Via, at: Ts) -> Self {
        Self {
            direction: key.direction,
            name: key.name.to_string(),
            host: None,
            port: key.port,
            proto: key.proto,
            verdict: Verdict::Pending,
            statuses: Vec::new(),
            status: Status::Connecting,
            attempts: 0,
            ips: Vec::new(),
            peers: Vec::new(),
            via,
            first_seen: at,
            last_seen: at,
            tx_bytes: 0,
            rx_bytes: 0,
            metered: false,
            processes: Vec::new(),
            sources: Vec::new(),
            source_ips: Vec::new(),
            private: true,
            alpn: Vec::new(),
            counts: StatusCounts::default(),
        }
    }

    fn new(key: &GroupKey<'_>, row: &Row, at: Ts) -> Self {
        Self {
            host: row
                .host
                .as_deref()
                .filter(|_| key.direction == Direction::Egress)
                .map(str::to_owned),
            ..Self::empty(key, row.via, at)
        }
    }

    fn proxy(key: &GroupKey<'_>, record: &ProxyRecord) -> Self {
        Self {
            host: Some(record.host.clone()),
            ..Self::empty(key, Via::Proxy, record.ts)
        }
    }

    fn add_flow(&mut self, row: &Row) {
        let flow = &row.flow;
        self.attempts += row.attempts;
        self.counts[flow.status.index()] += row.attempts;
        self.first_seen = self.first_seen.min(flow.first_seen);
        self.last_seen = self.last_seen.max(flow.last_seen);
        self.tx_bytes += flow.tx_bytes;
        self.rx_bytes += flow.rx_bytes;
        self.metered |= flow.metered;
        if row.via < self.via {
            self.via = row.via;
        }
        if self.host.is_none() && flow.direction == Direction::Egress {
            self.host = row.host.as_deref().map(str::to_owned);
        }
        let addr = flow.server().ip;
        let peer = (flow.direction == Direction::Ingress).then_some(flow.client().ip);
        if !self.ips.contains(&addr) && self.ips.len() < 64 {
            self.ips.push(addr);
        }
        if let Some(peer) = peer
            && !self.peers.contains(&peer)
            && self.peers.len() < 64
        {
            self.peers.push(peer);
        }
        let source_ip = flow.key.local.ip;
        if flow.direction == Direction::Egress
            && !self.source_ips.contains(&source_ip)
            && self.source_ips.len() < 16
        {
            self.source_ips.push(source_ip);
        }
        self.private &= is_private(&flow.key.remote.ip);
        if let Some(alpn) = &flow.alpn {
            push_unique(&mut self.alpn, alpn, 4);
        }
    }

    fn add_proxy(&mut self, record: &ProxyRecord) {
        self.attempts += 1;
        self.counts[record.status.index()] += 1;
        self.first_seen = self.first_seen.min(record.ts);
        self.last_seen = self.last_seen.max(record.ts);
        self.tx_bytes += record.tx_bytes;
        self.rx_bytes += record.rx_bytes;
        if let Some(ip) = record.ip {
            if !self.ips.contains(&ip) && self.ips.len() < 64 {
                self.ips.push(ip);
            }
            self.private &= is_private(&ip);
        } else {
            self.private = false;
        }
        push_unique(&mut self.processes, "proxy client", 16);
    }

    fn finish(&mut self) {
        self.verdict = verdict_of(&self.counts);
        self.status = headline_of(&self.counts, self.verdict);
        self.statuses = Status::ALL
            .iter()
            .filter(|s| self.counts[s.index()] > 0)
            .map(|&s| (s, self.counts[s.index()]))
            .collect();
        self.ips.sort();
        self.peers.sort();
        self.processes.sort();
    }
}

/// The verdict of a destination from its attempts by outcome (indexed by
/// [`Status::index`]). `formal/lean/ScentModel/Verdict.lean` defines the same
/// function and proves that merging attempts in any order gives the same
/// verdict.
pub fn verdict_of(counts: &StatusCounts) -> Verdict {
    let sum = |keep: fn(Status) -> bool| -> u32 {
        Status::ALL
            .iter()
            .filter(|s| keep(**s))
            .map(|s| counts[s.index()])
            .sum()
    };
    let (blocked, allowed) = (sum(Status::blocked), sum(Status::allowed));
    match (allowed > 0, blocked > 0) {
        (true, true) => Verdict::Partial,
        (true, false) => Verdict::Allowed,
        (false, true) => Verdict::Blocked,
        (false, false) if counts[Status::Failed.index()] > 0 => Verdict::Unknown,
        (false, false) => Verdict::Pending,
    }
}

/// The single most telling outcome: a hard rejection over a silent drop, and
/// for an allowed or pending destination the best one.
pub fn headline_of(counts: &StatusCounts, verdict: Verdict) -> Status {
    const WORST_FIRST: [Status; 6] = [
        Status::Rejected,
        Status::Reset,
        Status::Refused,
        Status::Unreachable,
        Status::NoReply,
        Status::Failed,
    ];
    const BEST_FIRST: [Status; 3] = [Status::Open, Status::Closed, Status::Connecting];
    let worst: &[Status] = if matches!(verdict, Verdict::Allowed | Verdict::Pending) {
        &[]
    } else {
        &WORST_FIRST
    };
    worst
        .iter()
        .chain(&BEST_FIRST)
        .copied()
        .find(|s| counts[s.index()] > 0)
        .unwrap_or(Status::Connecting)
}

#[derive(Default)]
pub struct Grouped {
    pub attributed: Vec<Destination>,
    pub unattributed: Vec<Destination>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{FlowKey, SECOND};
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, last))
    }

    fn me() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }

    fn flow(id: u64, lport: u16, remote: IpAddr, rport: u16, status: Status) -> Flow {
        let mut f = Flow::new(
            id,
            FlowKey {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), lport),
                remote: Endpoint::new(remote, rport),
            },
            Direction::Egress,
            10 * SECOND,
        );
        f.status = status;
        f
    }

    fn dns(name: &str, ips: &[IpAddr], ts: Ts) -> DnsRecord {
        DnsRecord {
            ts,
            name: name.into(),
            qtype: 1,
            answered: true,
            rcode: 0,
            ips: ips.to_vec(),
            cnames: vec![],
            ttl: 60,
            client: Endpoint::new(me(), 5000),
            server: Endpoint::new(me(), 53),
        }
    }

    /// A probe sends every timestamp; one at the end of time must not
    /// overflow (a panic in debug builds, a wrong owner in release ones).
    #[test]
    fn timestamps_at_the_end_of_time_do_not_overflow() {
        let mut store = Store::new(0);
        let s = store.add_source("probe", None, Scope::All);
        let mut late = flow(1, 4000, ip(1), 443, Status::Open);
        late.first_seen = Ts::MAX;
        late.last_seen = Ts::MAX;
        store.apply(s, Event::Dns(dns("end.example", &[ip(1)], Ts::MAX)));
        store.apply(
            s,
            Event::Owner(Owner {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), 4000),
                remote: None,
                pid: 7,
                ts: Ts::MAX,
            }),
        );
        store.apply(s, Event::Flow(late));
        let row = store.row(s, 1).unwrap();
        assert_eq!(
            (row.pid, row.host.as_deref()),
            (Some(7), Some("end.example"))
        );
    }

    #[test]
    fn names_come_from_dns_even_when_the_answer_arrives_later() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(s, Event::Flow(flow(1, 40000, ip(1), 443, Status::Refused)));
        assert!(store.rows()[0].host.is_none());
        store.apply(s, Event::Dns(dns("api.example.com", &[ip(1)], 9 * SECOND)));
        assert_eq!(store.rows()[0].host.as_deref(), Some("api.example.com"));
        assert_eq!(store.rows()[0].via, Via::Dns);
    }

    #[test]
    fn sni_wins_over_dns_and_groups_merge_addresses() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(
            s,
            Event::Dns(dns("cdn.example.net", &[ip(1), ip(2)], SECOND)),
        );
        let mut a = flow(1, 40000, ip(1), 443, Status::Open);
        a.sni = Some("api.example.com".into());
        let mut b = flow(2, 40001, ip(2), 443, Status::NoReply);
        b.sni = Some("api.example.com".into());
        store.apply(s, Event::Flow(a));
        store.apply(s, Event::Flow(b));
        let grouped = store.destinations(&Filter::default());
        assert_eq!(grouped.attributed.len(), 1);
        let d = &grouped.attributed[0];
        assert_eq!(
            (d.name.as_str(), d.via, d.verdict),
            ("api.example.com", Via::Sni, Verdict::Partial)
        );
        assert_eq!((d.ips.len(), d.attempts, d.status), (2, 2, Status::NoReply));
    }

    #[test]
    fn process_scope_keeps_children_and_separates_unattributed() {
        let mut store = Store::new(0);
        let s = store.add_source(
            "local",
            None,
            Scope::Processes {
                pids: vec![100],
                names: vec![],
                children: true,
            },
        );
        for (pid, ppid, name) in [(100, 1, "sh"), (101, 100, "curl"), (200, 1, "chrome")] {
            store.apply(
                s,
                Event::Proc(ProcInfo {
                    pid,
                    ppid: Some(ppid),
                    name: name.into(),
                    ..ProcInfo::default()
                }),
            );
        }
        for (id, port, pid) in [
            (1, 41000, Some(101)),
            (2, 41001, Some(200)),
            (3, 41002, None),
        ] {
            let mut f = flow(id, port, ip(id as u8), 443, Status::Open);
            f.pid = pid;
            store.apply(s, Event::Flow(f));
        }
        let grouped = store.destinations(&Filter::default());
        assert_eq!(grouped.attributed.len(), 1);
        assert_eq!(grouped.attributed[0].processes, ["curl"]);
        assert_eq!(grouped.unattributed.len(), 1);
        // An owner found later moves the third flow out of "unattributed".
        store.apply(
            s,
            Event::Owner(Owner {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), 41002),
                remote: None,
                pid: 100,
                ts: 10 * SECOND,
            }),
        );
        let grouped = store.destinations(&Filter::default());
        assert_eq!(
            (grouped.attributed.len(), grouped.unattributed.len()),
            (2, 0)
        );
    }

    #[test]
    fn attempts_that_only_failed_are_unknown_not_blocked() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(s, Event::Flow(flow(1, 40000, ip(1), 443, Status::Failed)));
        store.apply(s, Event::Flow(flow(2, 40001, ip(2), 443, Status::Failed)));
        store.apply(s, Event::Flow(flow(3, 40002, ip(2), 443, Status::Closed)));
        let grouped = store.destinations(&Filter::default());
        let verdict = |last: u8| {
            grouped
                .attributed
                .iter()
                .find(|d| d.ips == [ip(last)])
                .unwrap()
                .verdict
        };
        assert_eq!(verdict(1), Verdict::Unknown);
        // A failure next to a success is a cancelled race, not a block.
        assert_eq!(verdict(2), Verdict::Allowed);
    }

    #[test]
    fn a_reused_port_gets_its_new_owner_not_the_old_one() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        let owner = |pid, ts| {
            Event::Owner(Owner {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), 41000),
                remote: None,
                pid,
                ts,
            })
        };
        store.apply(s, Event::Flow(flow(1, 41000, ip(1), 443, Status::Closed)));
        store.apply(s, owner(100, 10 * SECOND));
        // Ten minutes later another process gets the same local port.
        let mut later = flow(2, 41000, ip(2), 443, Status::Open);
        later.first_seen = 600 * SECOND;
        later.last_seen = 600 * SECOND;
        store.apply(s, Event::Flow(later));
        assert_eq!(store.rows()[1].pid, None, "the old owner does not apply");
        store.apply(s, owner(200, 600 * SECOND));
        assert_eq!(
            (store.rows()[0].pid, store.rows()[1].pid),
            (Some(100), Some(200))
        );
    }

    #[test]
    fn an_owner_applies_only_to_the_connection_it_was_read_for() {
        // Linux lets two connections share a local port when their remote
        // ends differ. Each gets its own owner.
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(s, Event::Flow(flow(1, 41000, ip(1), 443, Status::Open)));
        store.apply(s, Event::Flow(flow(2, 41000, ip(2), 443, Status::Open)));
        store.apply(
            s,
            Event::Owner(Owner {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), 41000),
                remote: Some(Endpoint::new(ip(2), 443)),
                pid: 200,
                ts: 10 * SECOND,
            }),
        );
        assert_eq!(
            (store.rows()[0].pid, store.rows()[1].pid),
            (None, Some(200))
        );
    }

    #[test]
    fn noise_and_private_filters() {
        assert!(is_noise(&"224.0.0.251".parse().unwrap()));
        assert!(is_noise(&"ff02::fb".parse().unwrap()));
        assert!(is_private(&"100.64.1.1".parse().unwrap()));
        assert!(is_private(&"fd00::1".parse().unwrap()));
        assert!(!is_private(&"8.8.8.8".parse().unwrap()));
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(
            s,
            Event::Flow(flow(1, 1, "10.1.1.1".parse().unwrap(), 5432, Status::Open)),
        );
        store.apply(s, Event::Flow(flow(2, 2, ip(9), 443, Status::NoReply)));
        let external = Filter {
            external_only: true,
            ..Filter::default()
        };
        assert_eq!(store.destinations(&external).attributed.len(), 1);
        let blocked = Filter {
            only_blocked: true,
            ..Filter::default()
        };
        let grouped = store.destinations(&blocked);
        assert_eq!(grouped.attributed[0].verdict, Verdict::Blocked);
    }

    #[test]
    fn only_blocked_keeps_partly_blocked_destinations_whole() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        for (id, status) in [(1, Status::Open), (2, Status::NoReply)] {
            let mut f = flow(id, 40000 + id as u16, ip(id as u8), 443, status);
            f.sni = Some("api.example.com".into());
            store.apply(s, Event::Flow(f));
        }
        store.apply(s, Event::Flow(flow(3, 40003, ip(3), 443, Status::Open)));
        let blocked = Filter {
            only_blocked: true,
            ..Filter::default()
        };
        let grouped = store.destinations(&blocked);
        assert_eq!(grouped.attributed.len(), 1);
        let d = &grouped.attributed[0];
        assert_eq!((d.verdict, d.attempts), (Verdict::Partial, 2));
    }

    #[test]
    fn a_full_name_list_keeps_the_newest_answer() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        for n in 0..32 {
            store.apply(
                s,
                Event::Dns(dns(&format!("site{n}.com"), &[ip(1)], SECOND)),
            );
        }
        store.apply(s, Event::Dns(dns("db.mine.com", &[ip(1)], 2 * SECOND)));
        store.apply(s, Event::Flow(flow(1, 40000, ip(1), 5432, Status::Open)));
        assert_eq!(store.rows()[0].host.as_deref(), Some("db.mine.com"));
    }

    #[test]
    fn a_reused_pid_is_judged_again() {
        let mut store = Store::new(0);
        let s = store.add_source(
            "local",
            None,
            Scope::Processes {
                pids: vec![],
                names: vec!["cc".into()],
                children: false,
            },
        );
        let proc = |name: &str| {
            Event::Proc(ProcInfo {
                pid: 4242,
                name: name.into(),
                ..ProcInfo::default()
            })
        };
        store.apply(s, proc("cc"));
        assert!(store.pid_in_scope(s, 4242));
        store.apply(s, proc("chrome"));
        assert!(!store.pid_in_scope(s, 4242));
    }

    #[test]
    fn old_finished_flows_merge_and_keep_their_counts() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        for id in 0..ROW_LIMIT as u64 {
            let mut f = flow(id, 1024 + (id % 60_000) as u16, ip(1), 443, Status::Closed);
            f.tx_bytes = 10;
            if id == ROW_LIMIT as u64 - 1 {
                f.first_seen = 1800 * SECOND;
                f.last_seen = 1800 * SECOND;
            }
            store.apply(s, Event::Flow(f));
        }
        assert_eq!(store.rows().len(), 2);
        // Views find flows by id: a merged one is gone, the others resolve.
        assert!(store.row(s, 5).is_none());
        let last = ROW_LIMIT as u64 - 1;
        assert_eq!(store.row(s, last).map(|r| r.flow.id), Some(last));
        let grouped = store.destinations(&Filter::default());
        let d = &grouped.attributed[0];
        assert_eq!(
            (d.attempts, d.tx_bytes),
            (ROW_LIMIT as u32, 10 * ROW_LIMIT as u64)
        );
        // A DNS answer still names the merged rows.
        store.apply(s, Event::Dns(dns("api.example.com", &[ip(1)], 9 * SECOND)));
        assert!(
            store
                .rows()
                .iter()
                .all(|r| r.host.as_deref() == Some("api.example.com"))
        );
    }

    #[test]
    fn an_empty_aaaa_answer_keeps_a_resolved_name_ok() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(s, Event::Dns(dns("api.example.com", &[ip(1)], SECOND)));
        let mut aaaa = dns("api.example.com", &[], 2 * SECOND);
        aaaa.qtype = 28;
        store.apply(s, Event::Dns(aaaa));
        assert_eq!(store.dns()[0].last, "ok");
    }

    #[test]
    fn a_child_stays_in_scope_when_its_parent_exits() {
        let mut store = Store::new(0);
        let s = store.add_source(
            "local",
            None,
            Scope::Processes {
                pids: vec![100],
                names: vec![],
                children: true,
            },
        );
        let proc = |pid: u32, ppid: u32| {
            Event::Proc(ProcInfo {
                pid,
                ppid: Some(ppid),
                name: "curl".into(),
                ..ProcInfo::default()
            })
        };
        store.apply(s, proc(101, 100));
        assert!(store.pid_in_scope(s, 101));
        // Reported again (the socket poller and the owner thread each read
        // processes), now re-parented to init.
        store.apply(s, proc(101, 1));
        assert!(store.pid_in_scope(s, 101));
    }

    #[test]
    fn a_pid_from_the_packets_wins_over_an_owner_guess() {
        let mut store = Store::new(0);
        let s = store.add_source("local", None, Scope::All);
        store.apply(
            s,
            Event::Owner(Owner {
                proto: Proto::Tcp,
                local: Endpoint::new(me(), 40000),
                remote: None,
                pid: 100,
                ts: 10 * SECOND,
            }),
        );
        let mut f = flow(1, 40000, ip(1), 443, Status::Connecting);
        store.apply(s, Event::Flow(f.clone()));
        assert_eq!(store.rows()[0].pid, Some(100));
        f.pid = Some(200);
        store.apply(s, Event::Flow(f));
        assert_eq!(store.rows()[0].pid, Some(200));
    }
}
