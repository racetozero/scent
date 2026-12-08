//! TLS ClientHello reading: the server name (SNI) and the first ALPN value.
//!
//! The server name is the exact host the client asked for, in clear text even
//! in TLS 1.3, which makes it the best name for an FQDN firewall rule.

/// What a ClientHello says about the destination.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hello {
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The bytes so far start a ClientHello; more are needed.
    NeedMore,
    Done(Hello),
    /// Not a ClientHello: stop looking.
    NotHello,
}

/// The largest ClientHello scent waits for. Post-quantum key shares make
/// hellos of 1.8 kB common; 16 kB covers the largest record.
pub const MAX_HELLO: usize = 16 * 1024;

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    let b = data.get(at..at + 2)?;
    Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// Read a ClientHello from the start of a TCP stream (TLS records).
pub fn from_records(stream: &[u8]) -> Progress {
    // Content type 22 (handshake), major version 3.
    match stream {
        [] | [22] | [22, 3] => return Progress::NeedMore,
        [22, 3, minor, ..] if *minor <= 4 => {}
        _ => return Progress::NotHello,
    }
    // The handshake message can span records: gather the record bodies.
    let mut handshake: Vec<u8> = Vec::new();
    let mut at = 0;
    loop {
        let Some(&kind) = stream.get(at) else {
            return Progress::NeedMore;
        };
        if kind != 22 {
            return Progress::NotHello;
        }
        let Some(len) = u16_at(stream, at + 3) else {
            return Progress::NeedMore;
        };
        let body = &stream[(at + 5).min(stream.len())..(at + 5 + len).min(stream.len())];
        handshake.extend_from_slice(body);
        match handshake_len(&handshake) {
            Some(need) if handshake.len() >= need => {
                return match parse_handshake(&handshake[..need]) {
                    Some(hello) => Progress::Done(hello),
                    None => Progress::NotHello,
                };
            }
            Some(need) if need > MAX_HELLO => return Progress::NotHello,
            None if handshake.len() >= 4 => return Progress::NotHello,
            _ => {}
        }
        if body.len() < len {
            return Progress::NeedMore;
        }
        at += 5 + len;
    }
}

/// The full length of a ClientHello handshake message (header included), or
/// `None` when `hs` does not start one or is too short to tell.
pub fn handshake_len(hs: &[u8]) -> Option<usize> {
    match hs {
        [1, a, b, c, ..] => {
            Some(4 + ((usize::from(*a) << 16) | (usize::from(*b) << 8) | usize::from(*c)))
        }
        _ => None,
    }
}

fn clean_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 || !raw.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let name = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let name = name.trim_end_matches('.');
    (!name.is_empty()).then(|| name.to_owned())
}

/// Parse a complete ClientHello handshake message (starting with type 1).
pub fn parse_handshake(hs: &[u8]) -> Option<Hello> {
    let need = handshake_len(hs)?;
    let body = hs.get(4..need)?;
    // Version (2) and random (32).
    let mut at = 34;
    at += 1 + usize::from(*body.get(at)?);
    at += 2 + u16_at(body, at)?;
    at += 1 + usize::from(*body.get(at)?);
    let mut hello = Hello::default();
    let Some(ext_len) = u16_at(body, at) else {
        // A hello without extensions has no server name.
        return Some(hello);
    };
    let exts = body.get(at + 2..at + 2 + ext_len)?;
    let mut at = 0;
    while at + 4 <= exts.len() {
        let kind = u16_at(exts, at)?;
        let len = u16_at(exts, at + 2)?;
        let data = exts.get(at + 4..at + 4 + len)?;
        match kind {
            0 => {
                // server_name_list: list length, then (type, length, name).
                if data.get(2) == Some(&0) {
                    let name_len = u16_at(data, 3)?;
                    hello.sni = clean_name(data.get(5..5 + name_len)?);
                }
            }
            16 => {
                let first = usize::from(*data.get(2)?);
                let raw = data.get(3..3 + first)?;
                if raw.iter().all(u8::is_ascii_graphic) {
                    hello.alpn = Some(String::from_utf8_lossy(raw).into_owned());
                }
            }
            _ => {}
        }
        at += 4 + len;
    }
    Some(hello)
}

#[cfg(test)]
pub(crate) mod build {
    /// A ClientHello handshake message with SNI, ALPN and a padding extension
    /// of `pad` bytes in front of SNI (as browsers that shuffle do).
    pub fn handshake(sni: &str, alpn: &str, pad: usize) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x15]);
        exts.extend_from_slice(&(pad as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0u8, pad));
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());
        exts.extend_from_slice(&[0, 0]);
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&((alpn.len() + 1) as u16).to_be_bytes());
        alpn_ext.push(alpn.len() as u8);
        alpn_ext.extend_from_slice(alpn.as_bytes());
        exts.extend_from_slice(&[0, 16]);
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);

        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(32);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![1];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        hs
    }

    /// Wrap a handshake message in TLS records of at most `max` bytes each.
    pub fn records(hs: &[u8], max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in hs.chunks(max) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sni_and_alpn() {
        let stream = build::records(&build::handshake("Api.GitHub.com", "h2", 0), 16384);
        assert_eq!(
            from_records(&stream),
            Progress::Done(Hello {
                sni: Some("api.github.com".into()),
                alpn: Some("h2".into())
            })
        );
    }

    #[test]
    fn waits_for_a_hello_split_across_segments_and_records() {
        let stream = build::records(&build::handshake("example.org", "http/1.1", 1500), 700);
        for cut in [1, 3, 5, 100, 1000, stream.len() - 1] {
            assert_eq!(
                from_records(&stream[..cut]),
                Progress::NeedMore,
                "cut at {cut}"
            );
        }
        assert!(
            matches!(from_records(&stream), Progress::Done(Hello { sni: Some(s), .. }) if s == "example.org")
        );
    }

    #[test]
    fn rejects_other_protocols() {
        assert_eq!(from_records(b"GET / HTTP/1.1\r\n"), Progress::NotHello);
        assert_eq!(from_records(&[23, 3, 3, 0, 5]), Progress::NotHello);
        assert_eq!(
            from_records(&[22, 3, 1, 0, 4, 2, 0, 0, 0]),
            Progress::NotHello
        );
    }
}
