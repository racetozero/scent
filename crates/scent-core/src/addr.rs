//! Address rules shared by the capture backends.

/// IPv4 addresses that a dual-stack socket reports in IPv6 form
/// (`::ffff:a.b.c.d`, and the old `::a.b.c.d` that macOS uses), as IPv4, so
/// they match the packets and the same connection keeps one key.
/// `formal/lean/ScentModel/Addr.lean` proves the rule idempotent and exact on
/// mapped addresses; a differential test compares the two.
pub fn canonical(ip: std::net::IpAddr) -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv4Addr};
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let segments = v6.segments();
    if segments[..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
        let bits = u128::from(v6) as u32;
        return IpAddr::V4(Ipv4Addr::from(bits));
    }
    ip
}

/// A host name as every source names it (TLS SNI, HTTP Host, proxy
/// requests, OS DNS caches): lowercase, without the trailing root dot, so
/// `Example.COM.` and `example.com` group as one destination. `None` for
/// anything that is not printable ASCII of at most 253 bytes.
///
/// Every trailing dot goes, not only one: `example.com..` once became
/// `example.com.`, a destination apart from `example.com`, and `..` became
/// the name `.` (found by `fuzz/fuzz_targets/names.rs`).
pub fn host_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().rposition(|&b| b != b'.').map_or(0, |i| i + 1);
    let raw = &raw[..end];
    let ok = !raw.is_empty() && raw.len() <= 253 && raw.iter().all(u8::is_ascii_graphic);
    ok.then(|| String::from_utf8_lossy(raw).to_ascii_lowercase())
}

#[cfg(test)]
mod host_name_tests {
    use super::host_name;

    #[test]
    fn trailing_dots_go_and_the_result_is_its_own_normal_form() {
        assert_eq!(host_name(b"Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(host_name(b"example.com..").as_deref(), Some("example.com"));
        assert_eq!(host_name(b".."), None);
        assert_eq!(host_name(b"."), None);
        for raw in [&b"a.b."[..], b"..x..", b"X", b"a b", b""] {
            if let Some(name) = host_name(raw) {
                assert_eq!(host_name(name.as_bytes()), Some(name.clone()), "{raw:?}");
            }
        }
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::canonical;

    #[test]
    fn dual_stack_addresses_become_ipv4() {
        let c = |s: &str| canonical(s.parse().unwrap()).to_string();
        assert_eq!(c("::ffff:93.184.216.34"), "93.184.216.34");
        assert_eq!(c("::7f00:1"), "127.0.0.1");
        assert_eq!(c("::"), "::");
        assert_eq!(c("::1"), "::1");
        assert_eq!(c("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn host_names_lose_case_and_the_root_dot() {
        let h = |s: &str| super::host_name(s.as_bytes());
        assert_eq!(h("Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(h("."), None);
        assert_eq!(h("bad name"), None);
    }
}
