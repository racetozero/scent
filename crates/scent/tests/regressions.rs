//! Regression tests for fixed bugs that show at the command line, one per
//! bug; each names its fix commit. They run the built `scent` binary.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

/// `scent` with no Kubernetes config, no cluster in reach and no proxy or
/// agent variables from the environment.
fn scent(home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scent"));
    command
        .env("KUBECONFIG", home.join("no-kubeconfig"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in [
        "SCENT_AGENT",
        "KUBERNETES_SERVICE_HOST",
        "KUBERNETES_SERVICE_PORT",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        command.env_remove(name);
    }
    command
}

/// Run `command` (killed after 60 s) and parse its one line of stdout.
fn envelope(mut command: Command) -> (Option<i32>, Value) {
    let mut child = command.spawn().expect("run scent");
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("scent did not exit within 60 s");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let text = reader.join().unwrap();
    let value = serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("stdout is not one JSON envelope ({e}): {text:?}"));
    (status.code(), value)
}

/// 3ad9d21: an argument error named the command "scent" (not the one typed)
/// and carried clap's "error:" prefix and usage block into the message.
#[test]
fn an_argument_error_envelope_names_the_command_without_clap_usage() {
    let home = tempfile::tempdir().unwrap();
    let mut command = scent(home.path());
    command.args(["--agent", "run", "--bogus", "--", "true"]);
    let (code, out) = envelope(command);
    assert_eq!(code, Some(3), "{out}");
    assert_eq!(out["ok"], false, "{out}");
    assert_eq!(out["command"], "run", "{out}");
    assert_eq!(out["error"]["code"], "invalid", "{out}");
    let message = out["error"]["message"].as_str().unwrap_or_default();
    assert!(!message.starts_with("error:"), "{message}");
    assert!(!message.contains("Usage:"), "{message}");
}

/// 9233ee3: `scent k8s` accepted --interface and ignored it (each probe
/// captures its pod's interface).
#[test]
fn k8s_rejects_interface() {
    let home = tempfile::tempdir().unwrap();
    let mut command = scent(home.path());
    command.args(["k8s", "deploy/web", "--interface", "eth0", "--agent"]);
    let (code, out) = envelope(command);
    assert_eq!(code, Some(3), "{out}");
    assert_eq!(out["error"]["code"], "invalid", "{out}");
    let message = out["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("--interface"), "{message}");
}

/// 4dcee0d: the envelope of a command typed by an alias (`kube` for `k8s`)
/// named it "watch".
#[test]
fn a_command_typed_by_its_alias_is_named_in_the_envelope() {
    let home = tempfile::tempdir().unwrap();
    let mut command = scent(home.path());
    // With no Kubernetes config this fails fast, as `k8s`.
    command.args(["--agent", "kube", "deploy/web"]);
    let (_, out) = envelope(command);
    assert_eq!(out["command"], "k8s", "{out}");
}

/// 1b0a296: with `scent run --proxy`, an attempt still connecting when the
/// command exited was lost: the destination was missing from the report.
/// Here the upstream proxy never answers the CONNECT, so the attempt is
/// still in flight when the command exits.
#[cfg(unix)]
#[test]
fn run_with_proxy_reports_an_attempt_still_connecting_at_exit() {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // Accept and hold every connection, silent.
        let mut held = Vec::new();
        for stream in upstream.incoming() {
            held.push(stream);
        }
    });
    let home = tempfile::tempdir().unwrap();
    let mut command = scent(home.path());
    command
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{port}"))
        .args(["run", "--agent", "--proxy", "--", "sh", "-c"])
        .arg("curl -s -o /dev/null -m 20 https://example.com/ & sleep 1");
    let (_, out) = envelope(command);
    let rows = |list: &str| out["data"][list].as_array().cloned().unwrap_or_default();
    let found = rows("destinations")
        .into_iter()
        .chain(rows("unattributed"))
        .any(|d| d["name"] == "example.com" && d["port"] == 443);
    assert!(found, "example.com:443 is in the report: {out}");
}
