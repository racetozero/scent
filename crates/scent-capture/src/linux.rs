//! Linux packet capture with one `AF_PACKET` socket for every interface.
//!
//! The socket is `SOCK_DGRAM` ("cooked"), so each packet starts at the IP
//! header whatever the link type, and `recvfrom` reports the interface and the
//! packet type (outgoing or incoming) with it. A one-instruction classic BPF
//! filter makes the kernel copy at most [`SNAPLEN`] bytes of each packet: the
//! IP length field still gives the real size, and bulk transfers stay cheap.
//! There is no libpcap, so the binary links statically for containers.

use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread::JoinHandle;

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, ControlMessageOwned, LinkAddr, MsgFlags, SockFlag, SockProtocol, SockType,
    recvmsg, setsockopt, socket, sockopt,
};
use nix::sys::time::{TimeVal, TimeValLike};
use scent_core::event;
use scent_core::parse;
use scent_core::tracker::{Config, Hint, Meta, Tracker};

use crate::pump::Pump;
use crate::{Error, Options, Shared};

/// Bytes kept of each packet: a full post-quantum TLS ClientHello fits.
pub const SNAPLEN: u32 = 4096;

const PACKET_OUTGOING: u8 = 4;

fn index_of(name: &str) -> Result<u32, Error> {
    if let Ok(index) = name.parse::<u32>() {
        return Ok(index);
    }
    nix::net::if_::if_nametoindex(name).map_err(|_| crate::no_interface(name, crate::local_names()))
}

pub(crate) fn spawn(
    options: &Options,
    addresses: &[IpAddr],
    shared: Arc<Shared>,
) -> Result<JoinHandle<()>, Error> {
    let fd = socket(
        AddressFamily::Packet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::EthAll,
    )
    .map_err(|errno| match errno {
        Errno::EPERM | Errno::EACCES => Error::Permission {
            message: "opening a packet socket needs CAP_NET_RAW".into(),
            fix: "Run scent with sudo, or give it the capability once: sudo setcap cap_net_raw,cap_net_admin+eip \"$(command -v scent)\"".into(),
        },
        other => Error::Io {
            context: "cannot open a packet socket".into(),
            source: io::Error::from(other),
        },
    })?;
    // A large receive buffer absorbs bursts; the forced size needs
    // CAP_NET_ADMIN, the plain one is capped by net.core.rmem_max.
    if setsockopt(&fd, sockopt::RcvBufForce, &(64 << 20)).is_err() {
        let _ = setsockopt(&fd, sockopt::RcvBuf, &(16 << 20));
    }
    setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::milliseconds(50)).map_err(|e| {
        Error::Io {
            context: "cannot set the packet socket timeout".into(),
            source: io::Error::from(e),
        }
    })?;
    // Ask the kernel to report, with each packet, how many it dropped
    // because scent read too slowly. Without it the report cannot tell.
    let drops_known = setsockopt(&fd, sockopt::RxqOvfl, &1).is_ok();
    // BPF_RET | BPF_K: accept every packet, keep SNAPLEN bytes.
    socket2::SockRef::from(&fd)
        .attach_filter(&[socket2::SockFilter::new(0x06, 0, 0, SNAPLEN)])
        .map_err(|source| Error::Io {
            context: "cannot attach the packet filter".into(),
            source,
        })?;
    let only: Option<u32> = options.interface.as_deref().map(index_of).transpose()?;
    let loopback_index = nix::net::if_::if_nametoindex("lo").unwrap_or(1);
    let mut cfg: Config = options.tracker.clone();
    cfg.dedupe_ifindex = true;
    let ifindexes = options.ifindexes.clone();
    let mut pump = Pump::new(options, addresses, shared, Tracker::new(cfg));

    let thread = std::thread::Builder::new()
        .name("scent-afpacket".into())
        .spawn(move || {
            let raw = fd.as_raw_fd();
            let mut buf = vec![0u8; 65_536];
            let mut cmsg = nix::cmsg_space!(u32);
            let mut reported_drops: u32 = 0;
            if !drops_known {
                pump.warn("this kernel does not report packet drops (SO_RXQ_OVFL); the drop count stays 0 even if packets were lost".into());
            }
            loop {
                let received = {
                    let mut iov = [std::io::IoSliceMut::new(&mut buf)];
                    recvmsg::<LinkAddr>(raw, &mut iov, Some(&mut cmsg), MsgFlags::empty()).map(|msg| {
                        let mut dropped = None;
                        if let Ok(cmsgs) = msg.cmsgs() {
                            for c in cmsgs {
                                if let ControlMessageOwned::RxqOvfl(n) = c {
                                    dropped = Some(n);
                                }
                            }
                        }
                        (msg.bytes, msg.address, dropped)
                    })
                };
                match received {
                    Ok((len, addr, dropped)) => {
                        if let Some(total) = dropped {
                            // A running total since the socket opened.
                            pump.add_drops(u64::from(total.wrapping_sub(reported_drops)));
                            reported_drops = total;
                        }
                        let (ifindex, pkttype) =
                            addr.map_or((0, u8::MAX), |a| (a.ifindex() as u32, a.pkttype()));
                        // Loopback shows each packet twice: keep the incoming copy.
                        let keep = (ifindexes.is_empty() || ifindexes.contains(&ifindex))
                            && only.is_none_or(|i| i == ifindex)
                            && !(ifindex == loopback_index && pkttype == PACKET_OUTGOING);
                        if keep {
                            let meta = Meta {
                                ts: event::now(),
                                // On a pod's host-side interface (node mode)
                                // what the host sends, the pod receives.
                                hint: match (pkttype, ifindexes.is_empty()) {
                                    (PACKET_OUTGOING, true) | (0..=2, false) => Hint::Outgoing,
                                    (PACKET_OUTGOING, false) | (0..=2, true) => Hint::Incoming,
                                    _ => Hint::Unknown,
                                },
                                ifindex,
                                pid: None,
                                comm: None,
                            };
                            pump.packet(&meta, parse::parse_ip(buf.get(..len).unwrap_or_default()).as_ref());
                        }
                    }
                    Err(Errno::EAGAIN | Errno::EINTR | Errno::ENETDOWN) => {}
                    Err(errno) => {
                        pump.warn(format!("packet capture stopped: {errno}"));
                        break;
                    }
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
