//! Capture backends for scent.
//!
//! [`start`] picks the best method the platform and the rights allow and
//! returns a running [`Capture`]. Every backend sends [`Event`] batches into
//! one channel:
//!
//! | Platform | Packets (names, refusals, drops)        | Without rights       |
//! |----------|-----------------------------------------|----------------------|
//! | Linux    | `AF_PACKET`, all interfaces, no libpcap | `/proc` socket table |
//! | macOS    | PKTAP (`pktap,all`), process per packet | `libproc` sockets    |
//! | Windows  | Npcap (feature `npcap`)                 | TCP table + DNS cache|
//!
//! A separate thread maps local sockets to processes and reports the process
//! table, so the capture thread never waits on `/proc` or system calls.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use scent_core::event::{Event, SourceInfo, WIRE_VERSION};
use scent_core::store::{Batch, SourceId};
use scent_core::tracker;

mod attrib;
#[cfg(windows)]
mod dnscache;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", all(windows, feature = "npcap")))]
mod pcap_backend;
pub mod privilege;
pub mod procs;
pub mod proxy;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, feature = "npcap")
))]
mod pump;
pub mod sockets;

/// Where batches of events go. Capture threads block when the consumer falls
/// behind, so the kernel drops (and counts) packets instead of scent growing
/// without bound.
/// Where a capture sends its events: the consumer's channel, each batch
/// tagged with the capture's source. No task sits in between, so once the
/// capture threads have joined, their last batch is already queued.
#[derive(Clone)]
pub struct Sender {
    tx: tokio::sync::mpsc::Sender<Batch>,
    source: SourceId,
}

impl Sender {
    pub fn new(tx: tokio::sync::mpsc::Sender<Batch>, source: SourceId) -> Self {
        Self { tx, source }
    }

    /// Send from a capture thread; false when the consumer is gone.
    pub fn blocking_send(&self, events: Vec<Event>) -> bool {
        events.is_empty() || self.tx.blocking_send((self.source, events)).is_ok()
    }

    /// Send from a task; false when the consumer is gone.
    pub async fn send(&self, events: Vec<Event>) -> bool {
        self.tx.send((self.source, events)).await.is_ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Method {
    /// Packets when the rights allow, else socket tables.
    #[default]
    Auto,
    /// Packets only; fail without the rights.
    Packets,
    /// Socket tables only: no rights needed for your own processes, TCP only,
    /// no names from DNS or TLS.
    Sockets,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub method: Method,
    /// Capture on this interface only (Linux name or index, pcap device).
    pub interface: Option<String>,
    /// Keep traffic between local processes.
    pub loopback: bool,
    /// How often the capture thread sends its changes.
    pub flush: Duration,
    /// How often socket tables are read.
    pub poll: Duration,
    pub tracker: tracker::Config,
    /// Node mode: these addresses (the pods') are the local side.
    pub local_addrs: Option<Vec<IpAddr>>,
    /// Node mode: keep packets of these interface indexes only.
    pub ifindexes: Vec<u32>,
    /// Node mode: read sockets from the network namespace of this process.
    pub netns_pid: Option<u32>,
    /// Look for socket owners among these processes only (faster).
    pub owner_pids: Option<Vec<u32>>,
    /// Node mode: report the processes of the pod with this UID, found by
    /// cgroup on every process refresh (its processes come and go).
    pub pod_uid: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            method: Method::Auto,
            interface: None,
            loopback: false,
            flush: Duration::from_millis(250),
            poll: Duration::from_millis(50),
            tracker: tracker::Config::default(),
            local_addrs: None,
            ifindexes: Vec::new(),
            netns_pid: None,
            owner_pids: None,
            pod_uid: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The capture needs rights the process does not have.
    #[error("{message}")]
    Permission { message: String, fix: String },
    #[error("{0}")]
    Unsupported(String),
    /// `--interface` names no interface: a typo, never a reason to change
    /// the capture method.
    #[error("there is no interface named `{name}`; use one of: {known}")]
    NoInterface { name: String, known: String },
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

impl Error {
    pub fn fix(&self) -> Option<&str> {
        match self {
            Error::Permission { fix, .. } => Some(fix),
            Error::NoInterface { .. } => {
                Some("Pass one of the listed names to --interface, or leave it out.")
            }
            _ => None,
        }
    }
}

/// A running capture. Dropping it without [`Capture::stop`] leaves the
/// threads to end with the process.
pub struct Capture {
    pub info: SourceInfo,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Capture {
    /// Ask every thread to send its last changes and end, then wait for them.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(any(unix, feature = "npcap"))]
pub(crate) fn no_interface(name: &str, mut known: Vec<String>) -> Error {
    known.sort();
    known.dedup();
    Error::NoInterface {
        name: name.to_owned(),
        known: known.join(", "),
    }
}

#[cfg(unix)]
fn local_names() -> Vec<String> {
    if_addrs::get_if_addrs()
        .map(|list| list.into_iter().map(|i| i.name).collect())
        .unwrap_or_default()
}

pub fn local_addresses(loopback: bool) -> Vec<IpAddr> {
    if_addrs::get_if_addrs()
        .map(|list| {
            list.into_iter()
                .map(|i| i.ip())
                .filter(|ip| loopback || !ip.is_loopback())
                .collect()
        })
        .unwrap_or_default()
}

pub fn host_name() -> String {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Ok(name) = nix::unistd::gethostname() {
        return name.to_string_lossy().into_owned();
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".into())
}

/// Context the packet and socket backends share.
pub(crate) struct Shared {
    pub tx: Sender,
    pub stop: Arc<AtomicBool>,
    #[cfg_attr(all(windows, not(feature = "npcap")), allow(dead_code))]
    pub owners: std::sync::mpsc::Sender<Vec<attrib::Request>>,
}

impl Shared {
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Send a batch; returns false when the consumer is gone.
    pub fn send(&self, events: Vec<Event>) -> bool {
        self.tx.blocking_send(events)
    }
}

/// Start capturing. The caller reports `Capture::info` (the Hello) itself,
/// so it can put it first.
pub fn start(options: Options, tx: Sender) -> Result<Capture, Error> {
    let stop = Arc::new(AtomicBool::new(false));
    let (owners_tx, owners_rx) = std::sync::mpsc::channel();
    let shared = Arc::new(Shared {
        tx: tx.clone(),
        stop: stop.clone(),
        owners: owners_tx,
    });
    let addresses = options
        .local_addrs
        .clone()
        .unwrap_or_else(|| local_addresses(options.loopback));
    let mut warnings = Vec::new();
    let mut threads = Vec::new();

    #[cfg(unix)]
    if let Some(name) = &options.interface
        && name.parse::<u32>().is_err()
        && nix::net::if_::if_nametoindex(name.as_str()).is_err()
    {
        return Err(no_interface(name, local_names()));
    }
    let packets = match options.method {
        Method::Sockets => None,
        Method::Packets => Some(start_packets(&options, &addresses, shared.clone())?),
        Method::Auto => match start_packets(&options, &addresses, shared.clone()) {
            Ok(started) => Some(started),
            Err(error) => {
                let fix = error.fix().map(|fix| format!(" {fix}")).unwrap_or_default();
                warnings.push(format!(
                    "packet capture is not available ({error}); scent reads socket tables instead, which sees TCP only, has no host names from DNS or TLS, and can miss attempts that fail in under {} ms.{fix}",
                    options.poll.as_millis()
                ));
                None
            }
        },
    };
    let (backend, privileged) = match packets {
        Some((name, thread)) => {
            threads.push(thread);
            (name, true)
        }
        None => {
            threads.push(sockets::spawn_poller(&options, shared.clone()));
            #[cfg(windows)]
            threads.push(dnscache::spawn(shared.clone()));
            ("sockets", privilege::is_elevated())
        }
    };
    threads.push(attrib::spawn(&options, owners_rx, shared.clone()));

    let info = SourceInfo {
        wire: WIRE_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        backend: backend.to_owned(),
        privileged,
        host: host_name(),
        os: std::env::consts::OS.to_owned(),
        addresses,
        warnings,
    };
    Ok(Capture {
        info,
        stop,
        threads,
    })
}

#[allow(unused_variables)]
fn start_packets(
    options: &Options,
    addresses: &[IpAddr],
    shared: Arc<Shared>,
) -> Result<(&'static str, JoinHandle<()>), Error> {
    #[cfg(target_os = "linux")]
    {
        linux::spawn(options, addresses, shared).map(|t| ("afpacket", t))
    }
    #[cfg(target_os = "macos")]
    {
        pcap_backend::spawn_pktap(options, addresses, shared).map(|t| ("pktap", t))
    }
    #[cfg(all(windows, feature = "npcap"))]
    {
        pcap_backend::spawn_devices(options, addresses, shared).map(|t| ("npcap", t))
    }
    #[cfg(all(windows, not(feature = "npcap")))]
    {
        Err(Error::Unsupported(
            "this build has no packet capture for Windows (build with the npcap feature)".into(),
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(Error::Unsupported(format!(
            "packet capture is not available on {}",
            std::env::consts::OS
        )))
    }
}
