//! `scent probe`: the capture side of `scent k8s`, inside the cluster.
//!
//! It waits for `start` on stdin (so no output is lost before the client
//! attaches), captures, and writes one event per line on stdout. When stdin
//! closes (the client detached or quit), it stops.

use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

use scent_capture::{Method as CaptureMethod, Options};
use scent_core::event::{Event, SECOND};
use scent_core::tracker;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

use crate::cli::{Method, ProbeArgs};
use crate::output::{Code, Failure};

/// Node mode: the host-side interface of the pod's eth0 (its peer index).
fn host_ifindex(pid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{pid}/root/sys/class/net/eth0/iflink"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn emit(out: &mut impl Write, events: &[Event]) -> bool {
    for event in events {
        if serde_json::to_writer(&mut *out, event).is_err() || out.write_all(b"\n").is_err() {
            return false;
        }
    }
    out.flush().is_ok()
}

pub async fn run(args: ProbeArgs) -> Result<i32, Failure> {
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    if !args.no_wait {
        match tokio::time::timeout(Duration::from_secs(300), stdin.next_line()).await {
            Ok(Ok(Some(line))) if line.trim() == "start" => {}
            _ => return Ok(0),
        }
    }
    let mut options = Options {
        method: match args.method {
            Method::Auto => CaptureMethod::Auto,
            Method::Packets => CaptureMethod::Packets,
            Method::Sockets => CaptureMethod::Sockets,
        },
        flush: Duration::from_millis(args.flush_ms.clamp(50, 10_000)),
        tracker: tracker::Config {
            syn_timeout: (args.syn_timeout * SECOND as f64) as u64,
            ..tracker::Config::default()
        },
        ..Options::default()
    };
    let mut warnings = Vec::new();
    if let Some(uid) = &args.pod_uid {
        let pids = scent_capture::procs::pod_pids(uid);
        let Some(&first) = pids.first() else {
            let message =
                format!("no process of pod {uid} is visible on this node; is hostPID set?");
            emit(
                &mut std::io::stdout().lock(),
                &[Event::End {
                    reason: Some(message.clone()),
                }],
            );
            return Err(Failure::new(Code::NotFound, message));
        };
        options.netns_pid = Some(first);
        // Socket inodes are unique on the host, so owners are searched among
        // all processes: the pod starts new ones all the time.
        options.pod_uid = Some(uid.clone());
        let addrs: Vec<IpAddr> = args.pod_ips.clone();
        if addrs.is_empty() {
            warnings.push("the pod has no address yet; direction may be guessed".to_owned());
        } else {
            options.local_addrs = Some(addrs);
        }
        match host_ifindex(first) {
            Some(index) => options.ifindexes = vec![index],
            None => warnings.push(
                "cannot find the pod's host interface; packets are matched by address only".into(),
            ),
        }
    }
    let (tx, mut rx) = mpsc::channel(256);
    let mut capture = match scent_capture::start(options, scent_capture::Sender::new(tx, 0)) {
        Ok(capture) => capture,
        Err(error) => {
            let mut reason = error.to_string();
            if let Some(fix) = error.fix() {
                reason.push_str(". ");
                reason.push_str(fix);
            }
            emit(
                &mut std::io::stdout().lock(),
                &[Event::End {
                    reason: Some(reason),
                }],
            );
            return Err(error.into());
        }
    };
    // A plain thread writes stdout, so a slow reader never stalls the
    // runtime. The channel is bounded: when the client reads slowly, the
    // capture threads wait and the kernel counts drops, instead of the probe
    // growing in the target pod's memory.
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<Event>>(64);
    // The Hello is the first line: the client waits for it before it counts
    // the probe as started.
    let mut first = vec![Event::Hello(capture.info.clone())];
    first.extend(
        warnings
            .into_iter()
            .map(|message| Event::Warning { message }),
    );
    let _ = out_tx.send(first).await;
    let writer = std::thread::spawn(move || {
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        while let Some(events) = out_rx.blocking_recv() {
            if !emit(&mut out, &events) {
                break;
            }
        }
    });
    let stop = async {
        tokio::select! {
            _ = async { while let Ok(Some(_)) = stdin.next_line().await {} } => {}
            _ = tokio::time::sleep(args.max_duration) => {}
            // Kubernetes deletes a pod with SIGTERM: send what is left first.
            _ = crate::session::interrupted() => {}
        }
    };
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            batch = rx.recv() => match batch {
                Some((_, events)) => if out_tx.send(events).await.is_err() { break },
                None => break,
            },
        }
    }
    let join = tokio::task::spawn_blocking(move || capture.stop());
    tokio::pin!(join);
    loop {
        tokio::select! {
            _ = &mut join => break,
            batch = rx.recv() => match batch {
                Some((_, events)) => { let _ = out_tx.send(events).await; }
                None => break,
            },
        }
    }
    while let Ok((_, events)) = rx.try_recv() {
        let _ = out_tx.send(events).await;
    }
    let _ = out_tx.send(vec![Event::End { reason: None }]).await;
    drop(out_tx);
    let _ = writer.join();
    Ok(0)
}
