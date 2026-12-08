//! A logging HTTP proxy for `scent run --proxy`.
//!
//! It needs no rights at all: the traced command gets `HTTPS_PROXY` and
//! friends pointing here, and every `CONNECT host:port` names a destination
//! exactly as the application asked for it. The proxy really connects, so a
//! firewall block shows up as a failed connect with the reason. When the
//! environment already had a corporate proxy, requests chain through it.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use scent_core::event::{self, Event, ProxyRecord, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The longest an attempt through the proxy waits for its outcome.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEAD_LIMIT: usize = 64 * 1024;

/// A proxy that this proxy forwards to (`http://[user:password@]host:port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    /// `Proxy-Authorization` value for a proxy that needs a login.
    auth: Option<String>,
}

impl Upstream {
    /// Read `http://[user:password@]host[:port][/]`. Returns `None` for other
    /// schemes.
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.trim().strip_prefix("http://")?;
        let authority = rest.split('/').next()?;
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hostport)) => (Some(userinfo), hostport),
            None => (None, authority),
        };
        let (host, port) = split_authority(hostport, 80)?;
        (!host.is_empty()).then(|| Self {
            host,
            port,
            auth: userinfo.map(|u| format!("Basic {}", base64(&percent_decode(u)))),
        })
    }

    fn auth_header(&self) -> String {
        self.auth
            .as_ref()
            .map(|auth| format!("Proxy-Authorization: {auth}\r\n"))
            .unwrap_or_default()
    }
}

/// `p%40ss` -> `p@ss`: URLs encode reserved characters of a password.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Two hex digits exactly: from_str_radix alone also takes "+f".
        let hex = bytes
            .get(i + 1..i + 3)
            .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok());
        match (bytes[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

/// Standard base64 with padding (for `Proxy-Authorization: Basic`).
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ABC[(n >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

pub fn status_of(error: &io::Error) -> Status {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Status::Refused,
        io::ErrorKind::TimedOut => Status::NoReply,
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => Status::Unreachable,
        io::ErrorKind::PermissionDenied => Status::Rejected,
        io::ErrorKind::ConnectionReset => Status::Reset,
        _ => Status::Failed,
    }
}

/// A running proxy: its address, and how many attempts still wait for their
/// outcome (a capture waits for them before it reports).
pub struct Proxy {
    pub addr: SocketAddr,
    pub in_flight: Arc<AtomicUsize>,
}

/// Start the proxy on 127.0.0.1 and an ephemeral port.
pub async fn start(tx: crate::Sender, upstream: Option<Upstream>) -> io::Result<Proxy> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let counter = in_flight.clone();
    tokio::spawn(async move {
        loop {
            let client = match listener.accept().await {
                Ok((client, _)) => client,
                // Out of file descriptors (EMFILE) is temporary: keep serving.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let tx = tx.clone();
            let upstream = upstream.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let _ = handle(client, tx, upstream, &counter).await;
            });
        }
    });
    Ok(Proxy { addr, in_flight })
}

async fn read_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&chunk[..n]);
        if memchr::memmem::find(&head, b"\r\n\r\n").is_some() {
            return Ok(head);
        }
        if head.len() > HEAD_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
    }
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .map_or(Some(default_port), |p| p.parse().ok())?;
        return Some((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((host.to_owned(), port.parse().ok()?)),
        None => Some((authority.to_owned(), default_port)),
    }
}

async fn connect_via(upstream: &Upstream, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    stream
        .write_all(
            format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{}\r\n",
                upstream.auth_header()
            )
            .as_bytes(),
        )
        .await?;
    let head = read_head(&mut stream).await?;
    let status = head.split(|&b| b == b' ').nth(1).unwrap_or_default();
    if status == b"200" {
        Ok(stream)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the upstream proxy answered {}",
                String::from_utf8_lossy(head.split(|&b| b == b'\r').next().unwrap_or_default())
            ),
        ))
    }
}

async fn handle(
    mut client: TcpStream,
    tx: crate::Sender,
    upstream: Option<Upstream>,
    in_flight: &AtomicUsize,
) -> io::Result<()> {
    let head = read_head(&mut client).await?;
    let end = memchr::memmem::find(&head, b"\r\n\r\n").map_or(head.len(), |n| n + 4);
    let line_end = memchr::memmem::find(&head, b"\r\n").unwrap_or(end);
    let line = String::from_utf8_lossy(&head[..line_end]).into_owned();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();
    let version = parts.next().unwrap_or("HTTP/1.1").to_owned();

    let (host, port, rewritten) = if method == "CONNECT" {
        let Some((host, port)) = split_authority(&target, 443) else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await?;
            return Ok(());
        };
        (host, port, None)
    } else if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let Some((host, port)) = split_authority(authority, 80) else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await?;
            return Ok(());
        };
        // Forward one request per connection: drop proxy headers, close
        // after, so every request is recorded. An upstream proxy needs the
        // absolute URL and its own login.
        let path = if path.is_empty() { "/" } else { path };
        let mut request = match &upstream {
            Some(up) => format!("{method} {target} {version}\r\n{}", up.auth_header()),
            None => format!("{method} {path} {version}\r\n"),
        };
        for header in String::from_utf8_lossy(&head[line_end + 2..end]).split("\r\n") {
            let lower = header.to_ascii_lowercase();
            if header.is_empty() || lower.starts_with("proxy-") || lower.starts_with("connection:")
            {
                continue;
            }
            request.push_str(header);
            request.push_str("\r\n");
        }
        request.push_str("Connection: close\r\n\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(&head[end..]);
        (host, port, Some(bytes))
    } else {
        let body = "scent proxy: use an absolute URL or CONNECT";
        client
            .write_all(
                format!("HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    .as_bytes(),
            )
            .await?;
        return Ok(());
    };

    let started = event::now();
    in_flight.fetch_add(1, Ordering::Relaxed);
    // One limit for the whole attempt: an upstream proxy can hold a CONNECT
    // it will not allow without ever answering.
    let attempt = async {
        match (&upstream, &rewritten) {
            (Some(up), None) => connect_via(up, &host, port).await,
            (Some(up), Some(_)) => TcpStream::connect((up.host.as_str(), up.port)).await,
            (None, _) => TcpStream::connect((host.as_str(), port)).await,
        }
    };
    let result = tokio::time::timeout(CONNECT_TIMEOUT, attempt)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    let mut record = ProxyRecord {
        ts: started,
        host: scent_core::addr::host_name(host.as_bytes())
            .unwrap_or_else(|| host.to_ascii_lowercase()),
        port,
        ip: None,
        status: Status::Open,
        error: None,
        method: method.clone(),
        tx_bytes: 0,
        rx_bytes: 0,
    };
    let mut server = match result {
        Ok(server) => {
            if upstream.is_none() {
                record.ip = server.peer_addr().ok().map(|a| a.ip());
            }
            server
        }
        Err(error) => {
            record.status = status_of(&error);
            record.error = Some(error.to_string());
            tx.send(vec![Event::Proxy(record)]).await;
            in_flight.fetch_sub(1, Ordering::Relaxed);
            let body = format!("scent proxy could not reach {host}:{port}: {error}\n");
            client
                .write_all(format!("HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                .await?;
            return Ok(());
        }
    };
    tx.send(vec![Event::Proxy(record)]).await;
    in_flight.fetch_sub(1, Ordering::Relaxed);
    match rewritten {
        None => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
            // Bytes the client sent after the head belong to the tunnel.
            if end < head.len() {
                server.write_all(&head[end..]).await?;
            }
        }
        Some(bytes) => server.write_all(&bytes).await?,
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    Ok(())
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    fn unbase64(text: &str) -> Vec<u8> {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let digits: Vec<u32> = text
            .bytes()
            .filter(|&b| b != b'=')
            .map(|b| ABC.iter().position(|&c| c == b).unwrap() as u32)
            .collect();
        let mut out = Vec::new();
        for chunk in digits.chunks(4) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &d)| n | d << (18 - 6 * i));
            for i in 0..chunk.len().saturating_sub(1) {
                out.push((n >> (16 - 8 * i)) as u8);
            }
        }
        out
    }

    proptest! {
        /// Every byte survives percent-encoding, and text without a valid
        /// escape is left as it is.
        #[test]
        fn percent_decoding_inverts_encoding(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
            let encoded: String = bytes.iter().map(|b| format!("%{b:02X}")).collect();
            prop_assert_eq!(percent_decode(&encoded), bytes);
        }

        #[test]
        fn percent_decoding_never_panics(text in ".{0,64}") {
            let _ = percent_decode(&text);
            if !text.contains('%') {
                prop_assert_eq!(percent_decode(&text), text.as_bytes());
            }
        }

        #[test]
        fn base64_round_trips(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
            let text = base64(&bytes);
            prop_assert_eq!(text.len(), bytes.len().div_ceil(3) * 4);
            prop_assert_eq!(unbase64(&text), bytes);
        }

        /// Any string is a URL scent can be given (`--upstream`); a valid
        /// one gives back its host and port.
        #[test]
        fn upstream_urls_parse_or_are_refused(text in ".{0,80}", host in "[a-z][a-z0-9.-]{0,30}", port in any::<u16>()) {
            let _ = Upstream::parse(&text);
            let _ = split_authority(&text, 80);
            let up = Upstream::parse(&format!("http://{host}:{port}/")).unwrap();
            prop_assert_eq!((up.host.as_str(), up.port), (host.as_str(), port));
        }
    }

    #[test]
    fn a_signed_escape_is_not_a_byte() {
        assert_eq!(percent_decode("p%+1ss"), b"p%+1ss");
        assert_eq!(percent_decode("p%40ss"), b"p@ss");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_urls() {
        assert_eq!(
            Upstream::parse("http://user:pw@proxy.corp:3128/"),
            Some(Upstream {
                host: "proxy.corp".into(),
                port: 3128,
                auth: Some("Basic dXNlcjpwdw==".into()),
            })
        );
        assert_eq!(
            Upstream::parse("http://proxy"),
            Some(Upstream {
                host: "proxy".into(),
                port: 80,
                auth: None,
            })
        );
        assert_eq!(Upstream::parse("http://[::1]").map(|u| u.port), Some(80));
        assert_eq!(percent_decode("p%40ss%"), b"p@ss%");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(Upstream::parse("socks5://x:1"), None);
        assert_eq!(
            split_authority("[::1]:8443", 443),
            Some(("::1".into(), 8443))
        );
        assert_eq!(
            split_authority("example.com", 443),
            Some(("example.com".into(), 443))
        );
    }

    #[tokio::test]
    async fn an_upstream_proxy_gets_its_login() {
        let corp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let corp_port = corp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = corp.accept().await.unwrap();
            let head = read_head(&mut s).await.unwrap();
            let reply: &[u8] = if memchr::memmem::find(
                &head,
                b"Proxy-Authorization: Basic dXNlcjpwdw==",
            )
            .is_some()
            {
                b"HTTP/1.1 200 OK\r\n\r\n"
            } else {
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"
            };
            s.write_all(reply).await.unwrap();
        });
        let upstream = Upstream::parse(&format!("http://user:pw@127.0.0.1:{corp_port}"));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let proxy = start(crate::Sender::new(tx, 0), upstream).await.unwrap();
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let Some((_, batch)) = rx.recv().await else {
            panic!("no record")
        };
        let Event::Proxy(record) = &batch[0] else {
            panic!("{batch:?}")
        };
        assert_eq!(record.status, Status::Open, "{record:?}");
    }

    #[tokio::test]
    async fn tunnels_and_records_connects() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(b"pong").await.unwrap();
        });
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let proxy = start(crate::Sender::new(tx, 0), None).await.unwrap();
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n\r\nping").as_bytes())
            .await
            .unwrap();
        let mut reply = vec![0u8; 39 + 4];
        client.read_exact(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        assert!(reply.ends_with(b"pong"));
        let Some((_, batch)) = rx.recv().await else {
            panic!("no record")
        };
        let Event::Proxy(record) = &batch[0] else {
            panic!("{batch:?}")
        };
        assert_eq!((record.port, record.status), (target_port, Status::Open));

        // A closed port: the proxy answers 502 and records a refusal.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 502"));
        let Some((_, batch)) = rx.recv().await else {
            panic!("no record")
        };
        let Event::Proxy(record) = &batch[0] else {
            panic!("{batch:?}")
        };
        assert_eq!(record.status, Status::Refused);
    }
}
