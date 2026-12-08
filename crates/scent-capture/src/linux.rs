//! Linux packet capture with one `AF_PACKET` socket for every interface.
//!
//! The socket is `SOCK_DGRAM` ("cooked"), so each packet starts at the IP
//! header whatever the link type, and the kernel reports the interface and
//! the packet type (outgoing or incoming) with it. A classic BPF filter makes
//! the kernel copy at most [`SNAPLEN`] bytes of each packet (the IP length
//! field still gives the real size, so bulk transfers stay cheap), and drops
//! in the kernel what scent would drop anyway: the outgoing copy of each
//! loopback packet, and other interfaces when the capture names some.
//! `recvmmsg` reads up to [`BATCH`] packets per system call. There is no
//! libpcap, so the binary links statically for containers.

use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread::JoinHandle;

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, ControlMessageOwned, LinkAddr, MsgFlags, MultiHeaders, SockFlag, SockProtocol,
    SockType, recvmmsg, setsockopt, socket, sockopt,
};
use nix::sys::time::{TimeVal, TimeValLike};
use scent_core::event;
use scent_core::parse;
use scent_core::tracker::{Hint, Meta};

use crate::pump::Pump;
use crate::{Error, Options, Shared};

/// Bytes kept of each packet: a full post-quantum TLS ClientHello fits.
pub const SNAPLEN: u32 = 4096;

/// Packets read per system call.
const BATCH: usize = 64;

const PACKET_OUTGOING: u8 = 4;

/// The filter can name this many interfaces (a jump spans at most 255).
const MAX_FILTERED_INTERFACES: usize = 200;

/// Whether scent keeps a packet seen on `ifindex` with `pkttype`: on the
/// wanted interfaces (all when `wanted` is empty), and not the outgoing copy
/// of a loopback packet (loopback shows each packet twice; the incoming copy
/// is kept). [`filter`] makes the kernel apply the same rule.
fn keep(wanted: &[u32], loopback: u32, ifindex: u32, pkttype: u8) -> bool {
    (wanted.is_empty() || wanted.contains(&ifindex))
        && !(ifindex == loopback && pkttype == PACKET_OUTGOING)
}

/// One classic BPF instruction: code, jump if true, jump if false, constant.
type Insn = (u16, u8, u8, u32);

/// A classic BPF program equal to [`keep`]: it returns [`SNAPLEN`] (keep
/// that many bytes) or 0 (drop). With more than [`MAX_FILTERED_INTERFACES`]
/// wanted interfaces it keeps every interface and leaves the choice to
/// [`keep`] in user space.
fn filter(wanted: &[u32], loopback: u32) -> Vec<Insn> {
    // Ancillary loads (linux/filter.h): SKF_AD_OFF + SKF_AD_IFINDEX / PKTTYPE.
    const LD_IFINDEX: u32 = 0xffff_f000 + 8;
    const LD_PKTTYPE: u32 = 0xffff_f000 + 4;
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    let wanted: &[u32] = if wanted.len() > MAX_FILTERED_INTERFACES {
        &[]
    } else {
        wanted
    };
    let mut program: Vec<Insn> = vec![(LD_W_ABS, 0, 0, LD_IFINDEX)];
    // Each wanted interface jumps over the rest of the list and the drop.
    for (i, &ifindex) in wanted.iter().enumerate() {
        let skip = (wanted.len() - i) as u8;
        program.push((JEQ_K, skip, 0, ifindex));
    }
    if !wanted.is_empty() {
        program.push((RET_K, 0, 0, 0));
    }
    program.extend([
        // Not loopback: keep. Loopback: drop the outgoing copy.
        (JEQ_K, 0, 2, loopback),
        (LD_W_ABS, 0, 0, LD_PKTTYPE),
        (JEQ_K, 1, 0, u32::from(PACKET_OUTGOING)),
        (RET_K, 0, 0, SNAPLEN),
        (RET_K, 0, 0, 0),
    ]);
    program
}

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
    let only: Option<u32> = options.interface.as_deref().map(index_of).transpose()?;
    let loopback_index = nix::net::if_::if_nametoindex("lo").unwrap_or(1);
    let ifindexes = options.ifindexes.clone();
    // The interfaces both the node-mode list and --interface allow.
    let wanted: Vec<u32> = match only {
        Some(only) if ifindexes.is_empty() || ifindexes.contains(&only) => vec![only],
        // Nothing can match; an interface no packet carries says so.
        Some(_) => vec![0],
        None => ifindexes.clone(),
    };
    socket2::SockRef::from(&fd)
        .attach_filter(
            &filter(&wanted, loopback_index)
                .into_iter()
                .map(|(code, jt, jf, k)| socket2::SockFilter::new(code, jt, jf, k))
                .collect::<Vec<_>>(),
        )
        .map_err(|source| Error::Io {
            context: "cannot attach the packet filter".into(),
            source,
        })?;
    let mut pump = Pump::new(options, addresses, shared);

    let thread = std::thread::Builder::new()
        .name("scent-afpacket".into())
        .spawn(move || {
            let raw = fd.as_raw_fd();
            let mut bufs = vec![[0u8; SNAPLEN as usize]; BATCH];
            // What each read message carried: length, interface, packet type.
            let mut got = [(0usize, 0u32, 0u8); BATCH];
            let mut reported_drops: u32 = 0;
            if !drops_known {
                pump.warn("this kernel does not report packet drops (SO_RXQ_OVFL); the drop count stays 0 even if packets were lost".into());
            }
            loop {
                let received = {
                    // Fresh headers for every read: the kernel shrinks each
                    // control length to what it wrote, and attaches the drop
                    // count only once there are drops, so headers reused
                    // after a read with no drops never report drops again.
                    let mut headers =
                        MultiHeaders::<LinkAddr>::preallocate(BATCH, Some(nix::cmsg_space!(u32)));
                    let mut iovs: Vec<[std::io::IoSliceMut; 1]> = bufs
                        .iter_mut()
                        .map(|b| [std::io::IoSliceMut::new(b)])
                        .collect();
                    // Blocks for the first packet (up to the socket timeout),
                    // then takes what else is queued, without waiting.
                    recvmmsg(raw, &mut headers, iovs.iter_mut(), MsgFlags::MSG_WAITFORONE, None)
                        .map(|messages| {
                            let mut count = 0;
                            let mut dropped = None;
                            for msg in messages {
                                if let Ok(cmsgs) = msg.cmsgs() {
                                    for c in cmsgs {
                                        if let ControlMessageOwned::RxqOvfl(n) = c {
                                            dropped = Some(n);
                                        }
                                    }
                                }
                                let (ifindex, pkttype) = msg
                                    .address
                                    .map_or((0, u8::MAX), |a| (a.ifindex() as u32, a.pkttype()));
                                got[count] = (msg.bytes, ifindex, pkttype);
                                count += 1;
                            }
                            (count, dropped)
                        })
                };
                match received {
                    Ok((count, dropped)) => {
                        if let Some(total) = dropped {
                            // A running total since the socket opened.
                            pump.add_drops(u64::from(total.wrapping_sub(reported_drops)));
                            reported_drops = total;
                        }
                        // One clock read per batch: the packets of a batch
                        // were queued within microseconds of each other.
                        let ts = event::now();
                        for (&(len, ifindex, pkttype), buf) in got[..count].iter().zip(&bufs) {
                            if !keep(&wanted, loopback_index, ifindex, pkttype) {
                                continue;
                            }
                            let meta = Meta {
                                ts,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the subset of classic BPF that [`filter`] emits.
    fn run(program: &[Insn], ifindex: u32, pkttype: u8) -> u32 {
        let (mut pc, mut a) = (0usize, 0u32);
        loop {
            let (code, jt, jf, k) = program[pc];
            pc += 1;
            match code {
                0x20 if k == 0xffff_f008 => a = ifindex,
                0x20 if k == 0xffff_f004 => a = u32::from(pkttype),
                0x15 => pc += usize::from(if a == k { jt } else { jf }),
                0x06 => return k,
                other => panic!("unexpected instruction {other:#x}"),
            }
        }
    }

    /// The kernel filter drops exactly what the user-space check drops, for
    /// every interface list shape, interface and packet type.
    #[test]
    fn the_kernel_filter_keeps_exactly_what_scent_keeps() {
        let lo = 1;
        let lists: [&[u32]; 6] = [&[], &[2], &[1], &[3, 5, 9], &[0], &[2, 1]];
        let many: Vec<u32> = (10..10 + MAX_FILTERED_INTERFACES as u32 + 1).collect();
        for wanted in lists.iter().copied().chain([many.as_slice()]) {
            let program = filter(wanted, lo);
            for ifindex in (0..12).chain([1000, u32::MAX]) {
                for pkttype in [0, 1, 2, 3, PACKET_OUTGOING, 5, u8::MAX] {
                    let kernel = run(&program, ifindex, pkttype);
                    let user = keep(wanted, lo, ifindex, pkttype);
                    // A list too long for the filter is left to user space.
                    let expected = if wanted.len() > MAX_FILTERED_INTERFACES {
                        keep(&[], lo, ifindex, pkttype)
                    } else {
                        user
                    };
                    assert_eq!(
                        kernel != 0,
                        expected,
                        "wanted {wanted:?}, ifindex {ifindex}, pkttype {pkttype}"
                    );
                    if kernel != 0 {
                        assert_eq!(kernel, SNAPLEN);
                    }
                }
            }
        }
    }
}
