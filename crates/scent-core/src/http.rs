//! Plain-text HTTP request reading: the Host header, or the target of a
//! `CONNECT` sent to a proxy. A `CONNECT` names the real destination behind a
//! corporate proxy, which is what a proxy allowlist entry needs.

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

pub fn looks_like_request(data: &[u8]) -> bool {
    METHODS.iter().any(|m| data.starts_with(m))
}

fn host_only(authority: &[u8]) -> Option<String> {
    let authority = std::str::from_utf8(authority).ok()?.trim();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if port.bytes().all(|b| b.is_ascii_digit()) {
                    host
                } else {
                    authority
                }
            })
    };
    crate::addr::host_name(host.as_bytes())
}

/// The longest request head scent reads.
pub const MAX_HEAD: usize = 8192;

/// The head ends (a blank line), so a missing Host will not come later.
pub fn head_complete(data: &[u8]) -> bool {
    memchr::memmem::find(data, b"\r\n\r\n").is_some()
}

/// The host (without the port) of the request head in `data`: from a proxy
/// `CONNECT` or absolute-form target, else the Host header. `None` when it is
/// not a request or has no host (yet).
pub fn parse(data: &[u8]) -> Option<String> {
    if !looks_like_request(data) {
        return None;
    }
    let head = &data[..data.len().min(MAX_HEAD)];
    let line_end = memchr::memmem::find(head, b"\r\n").unwrap_or(head.len());
    let line = &head[..line_end];
    let mut parts = line.split(|&b| b == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    if method == b"CONNECT" {
        return host_only(target);
    }
    for scheme in [&b"http://"[..], b"https://"] {
        if let Some(rest) = target.strip_prefix(scheme) {
            let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
            return host_only(&rest[..end]);
        }
    }
    let mut at = line_end;
    while at + 2 < head.len() {
        let start = at + 2;
        let end = memchr::memmem::find(&head[start..], b"\r\n").map_or(head.len(), |n| start + n);
        let header = &head[start..end];
        if header.is_empty() {
            break;
        }
        if header.len() > 5 && header[..5].eq_ignore_ascii_case(b"host:") {
            return host_only(&header[5..]);
        }
        at = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_host_header() {
        let r =
            parse(b"GET /x HTTP/1.1\r\nUser-Agent: a\r\nHOST: Example.COM:8080\r\n\r\n").unwrap();
        assert_eq!(r, "example.com");
    }

    #[test]
    fn reads_proxy_targets() {
        let r = parse(b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
            .unwrap();
        assert_eq!(r, "api.github.com");
        let r = parse(b"GET http://[2001:db8::1]:80/a HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(r, "2001:db8::1");
    }

    #[test]
    fn ignores_other_bytes() {
        assert!(parse(b"\x16\x03\x01").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse(b"GET").is_none());
    }
}
