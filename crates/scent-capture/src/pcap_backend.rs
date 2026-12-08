//! libpcap capture: macOS PKTAP, and Npcap devices on Windows.
//!
//! On macOS the `pktap` pseudo-interface sees every interface at once and
//! puts a header in front of each packet that names the process that sent or
//! received it. That attribution is exact, even for a connection that lives
//! for a millisecond. Opening it needs root.

use std::net::IpAddr;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::Mutex;
use std::thread::JoinHandle;

use scent_core::event;
use scent_core::parse::Link;
#[cfg(target_os = "macos")]
use scent_core::tracker::Hint;
use scent_core::tracker::Meta;

use crate::pump::Pump;
use crate::{Error, Options, Shared};

pub const SNAPLEN: i32 = 4096;

/// DLT_PKTAP: 149 (DLT_USER2) on macOS, 258 elsewhere.
#[cfg(target_os = "macos")]
const DLT_PKTAP: [i32; 2] = [149, 258];

/// The fields scent needs from a macOS `struct pktap_header`.
#[cfg(target_os = "macos")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Pktap<'a> {
    pub len: usize,
    pub dlt: i32,
    pub flags: u32,
    pub pid: Option<u32>,
    pub comm: Option<&'a str>,
}

#[cfg(target_os = "macos")]
fn le32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(target_os = "macos")]
fn cstr(data: &[u8]) -> Option<&str> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    std::str::from_utf8(&data[..end])
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
pub(crate) fn pktap_header(data: &[u8]) -> Option<Pktap<'_>> {
    let len = le32(data, 0)? as usize;
    if !(108..=512).contains(&len) || len > data.len() {
        return None;
    }
    let dlt = le32(data, 8)? as i32;
    let flags = le32(data, 36)?;
    let pid = le32(data, 52)? as i32;
    let epid = le32(data, 84)? as i32;
    let (pid, comm) = if pid > 0 {
        (Some(pid as u32), cstr(data.get(56..73)?))
    } else if epid > 0 {
        (Some(epid as u32), cstr(data.get(88..105)?))
    } else {
        (None, None)
    };
    Some(Pktap {
        len,
        dlt,
        flags,
        pid,
        comm,
    })
}

#[cfg(target_os = "macos")]
fn permission(error: &pcap::Error) -> Error {
    let text = error.to_string();
    if text.contains("ermission")
        || text.contains("not permitted")
        || text.contains("Operation not permitted")
    {
        Error::Permission {
            message: format!("opening the PKTAP capture device needs root ({text})"),
            fix: "Run scent with sudo.".into(),
        }
    } else {
        Error::Unsupported(format!("cannot open the PKTAP capture device: {text}"))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn spawn_pktap(
    options: &Options,
    addresses: &[IpAddr],
    shared: Arc<Shared>,
) -> Result<JoinHandle<()>, Error> {
    if !crate::privilege::is_elevated() {
        return Err(Error::Permission {
            message: "packet capture on macOS needs root".into(),
            fix: "Run scent with sudo.".into(),
        });
    }
    let device = match &options.interface {
        Some(name) => format!("pktap,{name}"),
        None => "pktap,all".to_owned(),
    };
    let mut capture = pcap::Capture::from_device(device.as_str())
        .and_then(|c| {
            // Without want_pktap, libpcap strips the PKTAP header and hands
            // out plain IP packets (link type 12) with no process in them.
            c.want_pktap(true)
                .snaplen(SNAPLEN)
                .immediate_mode(true)
                .buffer_size(32 << 20)
                .timeout(50)
                .open()
        })
        .map_err(|e| permission(&e))?;
    let dlt = capture.get_datalink().0;
    // If the system still hands out plain packets, capture them anyway: names
    // and outcomes come from the packets, processes from the socket table.
    let plain = if DLT_PKTAP.contains(&dlt) {
        None
    } else {
        Some(Link::from_dlt(dlt).ok_or_else(|| {
            Error::Unsupported(format!(
                "the PKTAP device reports link type {dlt}, which scent cannot read"
            ))
        })?)
    };
    let mut pump = Pump::new(options, addresses, shared);
    let thread = std::thread::Builder::new()
        .name("scent-pktap".into())
        .spawn(move || {
            let mut reported_drops = 0;
            loop {
                match capture.next_packet() {
                    Ok(packet) => {
                        let data = packet.data;
                        let frame = match plain {
                            Some(link) => Some((Meta::at(event::now()), link, data)),
                            None => pktap_header(data).and_then(|header| {
                                let link = Link::from_dlt(header.dlt)?;
                                let meta = Meta {
                                    ts: event::now(),
                                    hint: match header.flags & 0x3 {
                                        1 => Hint::Incoming,
                                        2 => Hint::Outgoing,
                                        _ => Hint::Unknown,
                                    },
                                    ifindex: 0,
                                    pid: header.pid,
                                    comm: header.comm,
                                };
                                Some((meta, link, &data[header.len..]))
                            }),
                        };
                        match frame {
                            Some((meta, link, body)) => {
                                pump.packet(&meta, scent_core::parse::parse(link, body).as_ref());
                            }
                            None => pump.packet(&Meta::at(event::now()), None),
                        }
                    }
                    Err(pcap::Error::TimeoutExpired) => {}
                    Err(error) => {
                        pump.warn(format!("packet capture stopped: {error}"));
                        break;
                    }
                }
                if pump.due()
                    && let Ok(stats) = capture.stats()
                {
                    let drops = u64::from(stats.dropped) + u64::from(stats.if_dropped);
                    pump.add_drops(drops.saturating_sub(reported_drops));
                    reported_drops = drops;
                }
                if !pump.tick() {
                    break;
                }
            }
        })
        .map_err(|source| Error::Io {
            context: "cannot start the capture thread".into(),
            source,
        })?;
    Ok(thread)
}

#[cfg(windows)]
fn lock(pump: &Mutex<Pump>) -> std::sync::MutexGuard<'_, Pump> {
    pump.lock().unwrap_or_else(|e| e.into_inner())
}

/// Windows: one thread for each Npcap device that has an address.
#[cfg(all(windows, feature = "npcap"))]
pub(crate) fn spawn_devices(
    options: &Options,
    addresses: &[IpAddr],
    shared: Arc<Shared>,
) -> Result<JoinHandle<()>, Error> {
    // Without Npcap's wpcap.dll the first pcap call would end the process, so
    // look for it before calling pcap at all.
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let dll = std::path::Path::new(&system).join(r"System32\wpcap.dll");
    if !dll.exists() {
        return Err(Error::Unsupported(format!(
            "Npcap is not installed ({} is missing). Install it from https://npcap.com with \"WinPcap API-compatible mode\"",
            dll.display()
        )));
    }
    let devices = pcap::Device::list()
        .map_err(|e| Error::Unsupported(format!("cannot list Npcap devices: {e}")))?;
    let devices: Vec<pcap::Device> = devices
        .into_iter()
        .filter(|d| !d.addresses.is_empty())
        .collect();
    let names: Vec<String> = devices.iter().map(|d| d.name.clone()).collect();
    let devices: Vec<pcap::Device> = devices
        .into_iter()
        .filter(|d| {
            options
                .interface
                .as_ref()
                .is_none_or(|name| d.name.contains(name.as_str()))
        })
        .collect();
    match (&options.interface, devices.is_empty()) {
        (Some(name), true) => return Err(crate::no_interface(name, names)),
        (None, true) => {
            return Err(Error::Unsupported(
                "Npcap lists no device with an address".into(),
            ));
        }
        _ => {}
    }
    let pump = Arc::new(Mutex::new(Pump::new(options, addresses, shared.clone())));
    let flush = options.flush;
    let mut captures = Vec::new();
    for device in devices {
        let name = device.name.clone();
        let capture = pcap::Capture::from_device(device)
            .and_then(|c| c.snaplen(SNAPLEN).immediate_mode(true).timeout(50).open())
            .map_err(|e| Error::Permission {
                message: format!("cannot open {name}: {e}"),
                fix: "Run scent from an Administrator terminal.".into(),
            })?;
        captures.push(capture);
    }
    let thread = std::thread::Builder::new()
        .name("scent-npcap".into())
        .spawn(move || {
            let mut readers = Vec::new();
            for mut capture in captures {
                let pump = pump.clone();
                let shared = shared.clone();
                let link = Link::from_dlt(capture.get_datalink().0).unwrap_or(Link::Ethernet);
                readers.push(std::thread::spawn(move || {
                    let mut reported_drops = 0;
                    while !shared.stopped() {
                        match capture.next_packet() {
                            Ok(packet) => {
                                let parsed = scent_core::parse::parse(link, packet.data);
                                lock(&pump).packet(&Meta::at(event::now()), parsed.as_ref());
                            }
                            Err(pcap::Error::TimeoutExpired) => {
                                if let Ok(stats) = capture.stats() {
                                    let drops =
                                        u64::from(stats.dropped) + u64::from(stats.if_dropped);
                                    lock(&pump).add_drops(drops.saturating_sub(reported_drops));
                                    reported_drops = drops;
                                }
                            }
                            // The adapter went away: stop reading it instead
                            // of spinning on the same error.
                            Err(error) => {
                                lock(&pump)
                                    .warn(format!("stopped reading a network adapter: {error}"));
                                break;
                            }
                        }
                    }
                }));
            }
            loop {
                std::thread::sleep(flush);
                if shared.stopped() {
                    // The last flush must come after the last packet.
                    for reader in readers.drain(..) {
                        let _ = reader.join();
                    }
                }
                if !lock(&pump).tick() {
                    break;
                }
            }
        })
        .map_err(|source| Error::Io {
            context: "cannot start the capture thread".into(),
            source,
        })?;
    Ok(thread)
}

#[cfg(all(test, target_os = "macos"))]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Any bytes in front of a packet are safe, and a header never
        /// claims more bytes than there are.
        #[test]
        fn any_pktap_header_is_safe(data in prop::collection::vec(any::<u8>(), 0..600), len in 0u32..700) {
            let _ = pktap_header(&data);
            let mut framed = data.clone();
            if framed.len() >= 4 {
                framed[..4].copy_from_slice(&len.to_le_bytes());
            }
            if let Some(header) = pktap_header(&framed) {
                prop_assert!(header.len <= framed.len());
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn reads_the_process_from_a_pktap_header() {
        let mut header = vec![0u8; 156];
        header[0..4].copy_from_slice(&156u32.to_le_bytes());
        header[8..12].copy_from_slice(&1u32.to_le_bytes());
        header[36..40].copy_from_slice(&2u32.to_le_bytes());
        header[52..56].copy_from_slice(&4242i32.to_le_bytes());
        header[56..60].copy_from_slice(b"curl");
        let parsed = pktap_header(&header).unwrap();
        assert_eq!(
            parsed,
            Pktap {
                len: 156,
                dlt: 1,
                flags: 2,
                pid: Some(4242),
                comm: Some("curl")
            }
        );
        assert!(pktap_header(&header[..100]).is_none());
    }
}
