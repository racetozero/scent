//! kernel-bench gen <dst-ip> <threads> <secs>      flood UDP to dst on 1024 ports from 64 sockets per thread
//! kernel-bench sink <recvmsg|recvmmsg> <secs>     count AF_PACKET packets and kernel drops, doing nothing else
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use nix::sys::socket::*;
use nix::sys::time::{TimeVal, TimeValLike};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "gen" => {
            let dst: std::net::IpAddr = args[2].parse().unwrap();
            let threads: usize = args[3].parse().unwrap();
            let secs: u64 = args[4].parse().unwrap();
            let handles: Vec<_> = (0..threads).map(|t| std::thread::spawn(move || {
                let socks: Vec<UdpSocket> = (0..64).map(|_| UdpSocket::bind("0.0.0.0:0").unwrap()).collect();
                let payload = [0u8; 64];
                let end = Instant::now() + Duration::from_secs(secs);
                let mut sent = 0u64;
                let mut i = t as u32 * 7919;
                while Instant::now() < end {
                    for _ in 0..1024 {
                        i = i.wrapping_add(1);
                        let s = &socks[(i % 64) as usize];
                        let port = 20000 + (i / 64 % 1024) as u16;
                        if s.send_to(&payload, (dst, port)).is_ok() { sent += 1; }
                    }
                }
                sent
            })).collect();
            let total: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
            println!("gen sent {} pps", total / secs);
        }
        "sink" => {
            let batched = args[2] == "recvmmsg";
            let secs: u64 = args[3].parse().unwrap();
            let fd = socket(AddressFamily::Packet, SockType::Datagram, SockFlag::SOCK_CLOEXEC, SockProtocol::EthAll).unwrap();
            if setsockopt(&fd, sockopt::RcvBufForce, &(64 << 20)).is_err() { let _ = setsockopt(&fd, sockopt::RcvBuf, &(16 << 20)); }
            setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::milliseconds(50)).unwrap();
            setsockopt(&fd, sockopt::RxqOvfl, &1).unwrap();
            socket2::SockRef::from(&fd).attach_filter(&[socket2::SockFilter::new(0x06, 0, 0, 4096)]).unwrap();
            let raw = fd.as_raw_fd();
            let end = Instant::now() + Duration::from_secs(secs);
            let mut packets = 0u64; let mut drops = 0u32;
            if batched {
                const N: usize = 64;
                let mut bufs = vec![vec![0u8; 4096]; N];
                while Instant::now() < end {
                    let mut headers = MultiHeaders::<LinkAddr>::preallocate(N, Some(nix::cmsg_space!(u32)));
                    let mut iovs: Vec<[std::io::IoSliceMut; 1]> = bufs.iter_mut().map(|b| [std::io::IoSliceMut::new(b)]).collect();
                    match recvmmsg(raw, &mut headers, iovs.iter_mut(), MsgFlags::MSG_WAITFORONE, None) {
                        Ok(msgs) => for m in msgs {
                            packets += 1;
                            std::hint::black_box((m.bytes, m.address.map(|a| a.ifindex())));
                            if let Ok(c) = m.cmsgs() { for c in c { if let ControlMessageOwned::RxqOvfl(n) = c { drops = n; } } }
                        },
                        Err(_) => {}
                    }
                }
            } else {
                let mut buf = vec![0u8; 65536];
                let mut cmsg = nix::cmsg_space!(u32);
                while Instant::now() < end {
                    let mut iov = [std::io::IoSliceMut::new(&mut buf)];
                    if let Ok(m) = recvmsg::<LinkAddr>(raw, &mut iov, Some(&mut cmsg), MsgFlags::empty()) {
                        packets += 1;
                        std::hint::black_box((m.bytes, m.address.map(|a| a.ifindex())));
                        if let Ok(c) = m.cmsgs() { for c in c { if let ControlMessageOwned::RxqOvfl(n) = c { drops = n; } } }
                    }
                }
            }
            println!("sink {} read {} pps, kernel dropped {} pps", args[2], packets / secs, u64::from(drops) / secs);
        }
        _ => panic!("unknown mode"),
    }
}
