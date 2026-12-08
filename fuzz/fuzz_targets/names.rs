//! Every parser that reads a name out of captured bytes: TLS ClientHello
//! (records and bare handshake), DNS, HTTP heads, host names and QUIC
//! Initials (header and decryption path).
#![no_main]

use libfuzzer_sys::fuzz_target;
use scent_core::{addr, dns, http, quic, tls};

fuzz_target!(|data: &[u8]| {
    let _ = tls::from_records(data);
    if let Some(hello) = tls::parse_handshake(data) {
        if let Some(sni) = hello.sni {
            assert_eq!(addr::host_name(sni.as_bytes()).as_deref(), Some(sni.as_str()));
        }
    }
    if let Some(message) = dns::parse(data) {
        assert!(message.name.len() <= 253, "{}", message.name.len());
    }
    let _ = http::looks_like_request(data);
    let _ = http::head_complete(data);
    if let Some(host) = http::parse(data) {
        assert_eq!(addr::host_name(host.as_bytes()).as_deref(), Some(host.as_str()));
    }
    if let Some(name) = addr::host_name(data) {
        // Normal form is a fixed point.
        assert_eq!(addr::host_name(name.as_bytes()).as_deref(), Some(name.as_str()));
    }
    if let Ok(octets) = <[u8; 16]>::try_from(data.get(..16).unwrap_or_default()) {
        let ip = std::net::IpAddr::from(octets);
        assert_eq!(addr::canonical(addr::canonical(ip)), addr::canonical(ip));
    }
    let _ = quic::hello_from(data);
    if let Some(mut reader) = quic::Reader::new(data) {
        for chunk in data.chunks(1200) {
            let _ = reader.feed(chunk);
        }
    }
});
