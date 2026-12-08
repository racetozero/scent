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
}
