//! Regression tests for fixed bugs, one per bug; each names its fix commit.

/// dfb020e: an HTTP Host header with the root dot (`example.com.`) kept it,
/// so the host was a destination apart from `example.com`.
#[test]
fn an_http_host_with_the_root_dot_names_the_same_host() {
    let host = scent_core::http::parse(b"GET / HTTP/1.1\r\nHost: Example.COM.:8080\r\n\r\n");
    assert_eq!(host.as_deref(), Some("example.com"));
}
