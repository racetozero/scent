//! Regression tests for fixed bugs, one per bug; each names its fix commit.

use std::time::Duration;

use scent_capture::proxy::{self, Upstream};
use scent_capture::sockets::{Poller, Table};
use scent_core::event::{Event, ProxyRecord, SECOND, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A local upstream proxy that reads each CONNECT and answers it with
/// `reply`, or never answers when `reply` is `None`.
async fn upstream(reply: Option<&'static [u8]>) -> Option<Upstream> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 1024];
                let _ = stream.read(&mut head).await;
                match reply {
                    Some(reply) => {
                        let _ = stream.write_all(reply).await;
                    }
                    // Hold the connection open, silent.
                    None => std::future::pending::<()>().await,
                }
            });
        }
    });
    Upstream::parse(&format!("http://127.0.0.1:{port}"))
}

/// Send `CONNECT authority` through a new scent proxy that forwards to
/// `upstream`, and return the proxy's record of it, if one comes within `wait`.
async fn record_of(
    authority: &str,
    upstream: Option<Upstream>,
    wait: Duration,
) -> Option<ProxyRecord> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let proxy = proxy::start(scent_capture::Sender::new(tx, 0), upstream)
        .await
        .unwrap();
    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (_, batch) = tokio::time::timeout(wait, rx.recv()).await.ok()??;
    match batch.into_iter().next() {
        Some(Event::Proxy(record)) => Some(record),
        other => panic!("not a proxy record: {other:?}"),
    }
}

/// dfb020e: a proxy request for `example.com.` kept the root dot, so it was a
/// destination apart from `example.com`.
#[tokio::test]
async fn a_proxy_request_with_the_root_dot_names_the_same_host() {
    let upstream = upstream(Some(b"HTTP/1.1 200 OK\r\n\r\n")).await;
    let record = record_of("Example.COM.:443", upstream, Duration::from_secs(5))
        .await
        .expect("a record");
    assert_eq!(record.host, "example.com");
}

/// 1b0a296: an upstream proxy that held a CONNECT without answering kept the
/// attempt open forever, so it never reached the report. The whole attempt
/// now ends at the proxy's connect timeout.
#[tokio::test]
async fn an_upstream_that_never_answers_ends_the_attempt_as_no_reply() {
    let upstream = upstream(None).await;
    let wait = proxy::CONNECT_TIMEOUT + Duration::from_secs(5);
    let record = record_of("example.com:443", upstream, wait)
        .await
        .expect("a record within the connect timeout");
    assert_eq!(
        (record.host.as_str(), record.status),
        ("example.com", Status::NoReply)
    );
}

/// 4dcee0d: the socket poller handed the processes it saw to the attribution
/// thread, which could get the request after the stop; the last round's
/// processes then had no name. The poller now reports them itself.
#[test]
fn the_socket_poller_reports_the_process_of_each_new_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let mut poller = Poller::new(Table::new(None), 3 * SECOND);
    let mut out = Vec::new();
    poller.poll(scent_core::event::now(), &mut out);
    let me = std::process::id();
    let flow = out
        .iter()
        .any(|e| matches!(e, Event::Flow(f) if f.pid == Some(me)));
    assert!(flow, "the poller sees this process's connection");
    let proc = out
        .iter()
        .any(|e| matches!(e, Event::Proc(p) if p.pid == me));
    assert!(proc, "and reports the process with it");
    drop(client);
}
