//! What every packet backend does around its reads: hand each packet to the
//! tracker and each new local endpoint to the owner thread, send the changes
//! every `flush`, refresh the local addresses, and count drops. The backends
//! only read packets.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use scent_core::event::{self, Endpoint, Event, Proto};
use scent_core::parse::Packet;
use scent_core::tracker::{Meta, Tracker};

use crate::attrib::Request;
use crate::{Options, Shared, local_addresses};

const ADDRESS_REFRESH: Duration = Duration::from_secs(5);

pub(crate) struct Pump {
    tracker: Tracker,
    shared: Arc<Shared>,
    loopback: bool,
    flush: Duration,
    next_flush: Instant,
    /// `None` when the local addresses are fixed (node mode).
    next_addresses: Option<Instant>,
    out: Vec<Event>,
    locals: Vec<(Proto, Endpoint, Endpoint)>,
    /// The process name each pid had when it was last asked for: a new name
    /// under a known pid is a reused pid.
    pids: HashMap<u32, String>,
}

impl Pump {
    pub fn new(
        options: &Options,
        addresses: &[IpAddr],
        shared: Arc<Shared>,
        tracker: Tracker,
    ) -> Self {
        let mut tracker = tracker;
        tracker.set_local(addresses.iter().copied());
        Self {
            tracker,
            shared,
            loopback: options.loopback,
            flush: options.flush,
            next_flush: Instant::now() + options.flush,
            next_addresses: options
                .local_addrs
                .is_none()
                .then(|| Instant::now() + ADDRESS_REFRESH),
            out: Vec::with_capacity(1024),
            locals: Vec::new(),
            pids: HashMap::new(),
        }
    }

    /// One packet, or `None` for one that did not parse. Traffic between
    /// local processes is kept only with --loopback, except DNS.
    pub fn packet(&mut self, meta: &Meta<'_>, packet: Option<&Packet<'_>>) {
        let Some(packet) = packet else {
            self.tracker.skip();
            return;
        };
        if !self.loopback && packet.dst.is_loopback() && !packet.is_dns() {
            return;
        }
        self.tracker.ingest_parsed(meta, packet);
        self.tracker.take_new_locals(&mut self.locals);
        let mut requests: Vec<Request> = self
            .locals
            .drain(..)
            .map(|(p, l, r)| Request::Local(p, l, r))
            .collect();
        let comm = meta.comm.unwrap_or_default();
        if let Some(pid) = meta.pid
            && self.pids.get(&pid).map(String::as_str) != Some(comm)
        {
            self.pids.insert(pid, comm.to_owned());
            requests.push(Request::Pid(pid));
        }
        if !requests.is_empty() {
            let _ = self.shared.owners.send(requests);
        }
    }

    /// Packets the kernel or the driver dropped since the last call.
    pub fn add_drops(&mut self, drops: u64) {
        self.tracker.add_drops(drops);
    }

    pub fn warn(&self, message: String) {
        self.shared.send(vec![Event::Warning { message }]);
    }

    /// The next [`Pump::tick`] sends: the moment to read drop counters.
    #[cfg(target_os = "macos")]
    pub fn due(&self) -> bool {
        Instant::now() >= self.next_flush || self.shared.stopped()
    }

    /// Call after every read or read timeout. Sends the changes when they
    /// are due, and a last time on stop; false when the backend must end.
    pub fn tick(&mut self) -> bool {
        let now = Instant::now();
        let stopping = self.shared.stopped();
        if now < self.next_flush && !stopping {
            return true;
        }
        self.next_flush = now + self.flush;
        self.tracker.flush(event::now(), &mut self.out);
        if !self.shared.send(std::mem::take(&mut self.out)) || stopping {
            return false;
        }
        if let Some(at) = self.next_addresses
            && now >= at
        {
            self.next_addresses = Some(now + ADDRESS_REFRESH);
            self.tracker.set_local(local_addresses(self.loopback));
        }
        true
    }
}
