//! The attribution thread: maps the local endpoints of new flows to the
//! processes that own them, and reports the process table.
//!
//! A refused connection lives for one round trip, so the capture thread sends
//! each new local endpoint here at once and this thread reads the socket
//! table within milliseconds. Endpoints not found are tried again on the next
//! reads; the socket may be gone by then, and the flow stays unattributed.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use scent_core::event::{self, Endpoint, Event, Owner, Proto};

use crate::procs::Procs;
use crate::sockets::{self, Table};
use crate::{Options, Shared};

const PROCESS_REFRESH: Duration = Duration::from_millis(500);
/// How long an endpoint is looked for: longer than the slowest fd rescan
/// wait (200 ms). A time, not a number of reads: under load the reads come
/// back to back.
const LOOK_FOR: Duration = Duration::from_millis(300);

/// What a capture thread asks the attribution thread. (Windows without
/// Npcap has no capture thread, only the socket poller.)
#[derive(Clone, Copy, Debug)]
#[cfg_attr(all(windows, not(feature = "npcap")), allow(dead_code))]
pub(crate) enum Request {
    /// Find the owner of the socket with this local and remote end.
    Local(Proto, Endpoint, Endpoint),
    /// Read this process now, before it exits (backends that report the
    /// process of each packet).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Pid(u32),
}

pub(crate) fn spawn(
    options: &Options,
    rx: Receiver<Vec<Request>>,
    shared: Arc<Shared>,
) -> JoinHandle<()> {
    let mut table = Table::new(options.netns_pid);
    let pod_uid = options.pod_uid.clone();
    std::thread::Builder::new()
        .name("scent-owners".into())
        .spawn(move || {
            let mut procs = Procs::new();
            let mut pending: HashMap<(Proto, Endpoint, Endpoint), Instant> = HashMap::new();
            let mut next_procs = Instant::now();
            loop {
                if shared.stopped() {
                    break;
                }
                let wait = if pending.is_empty() {
                    // At most 50 ms, so a stop is seen soon.
                    next_procs
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50))
                } else {
                    Duration::from_millis(20)
                };
                // `shared` holds the other end, so the channel never closes.
                if let Ok(batch) = rx.recv_timeout(wait.max(Duration::from_millis(1))) {
                    let mut pids = Vec::new();
                    let mut take = |batch: Vec<Request>| {
                        for request in batch {
                            match request {
                                Request::Local(proto, local, remote) => {
                                    pending
                                        .entry((proto, local, remote))
                                        .or_insert_with(|| Instant::now() + LOOK_FOR);
                                }
                                Request::Pid(pid) => pids.push(pid),
                            }
                        }
                    };
                    take(batch);
                    // Gather what is already queued into one table read;
                    // never wait, a refused socket lives one round trip.
                    while let Ok(batch) = rx.try_recv() {
                        take(batch);
                    }
                    let mut events = Vec::new();
                    for pid in pids {
                        if let Some(info) = procs.get(pid) {
                            events.push(Event::Proc(info));
                        }
                    }
                    if !shared.send(events) {
                        break;
                    }
                }
                let mut events = Vec::new();
                if Instant::now() >= next_procs {
                    next_procs = Instant::now() + PROCESS_REFRESH;
                    let pod = pod_uid.as_deref().map(crate::procs::pod_pids);
                    for info in procs.refresh(pod.as_deref()) {
                        events.push(Event::Proc(info));
                    }
                }
                if !pending.is_empty() {
                    // An unreadable table finds nothing; the deadline still applies.
                    let socks = table.refresh().unwrap_or_default();
                    let now = event::now();
                    let mut owners = Vec::new();
                    let at = Instant::now();
                    pending.retain(|&(proto, local, remote), until| {
                        match sockets::owner(socks, proto, &local, &remote) {
                            Some((pid, connected)) => {
                                owners.push(Owner {
                                    proto,
                                    local,
                                    // Only a socket matched by both ends names
                                    // one connection; a shared one names a port.
                                    remote: connected.then_some(remote),
                                    pid,
                                    ts: now,
                                });
                                false
                            }
                            None => at < *until,
                        }
                    });
                    for owner in owners {
                        if let Some(info) = procs.get(owner.pid) {
                            events.push(Event::Proc(info));
                        }
                        events.push(Event::Owner(owner));
                    }
                }
                if !shared.send(events) {
                    break;
                }
            }
        })
        .expect("spawn the attribution thread")
}
