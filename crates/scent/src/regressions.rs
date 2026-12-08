//! Regression tests for fixed bugs, one per bug; each names its fix commit.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::cli::CaptureArgs;
use crate::session::Session;

/// 1b0a296: back from the terminal UI, `-o FILE` was ignored and the report
/// was never written.
#[test]
fn the_report_file_is_written_after_the_terminal_ui() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.txt");
    let mut args = CaptureArgs::default();
    args.report.output = Some(path.clone());
    let session = Session::new("t", None).unwrap();
    crate::capture::finish(&session, &args, false, true, serde_json::json!({})).unwrap();
    assert!(path.is_file(), "-o after the UI writes the report");
}

/// 4dcee0d: a recording named its writer "recording" instead of the scent
/// version, so a format mismatch could not say which scent renders it.
#[test]
fn a_recording_names_the_scent_version_that_wrote_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rec.ndjson");
    let mut session = Session::new("t", Some(&path)).unwrap();
    session.drain();
    let text = std::fs::read_to_string(&path).unwrap();
    let header: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(header["scent"], env!("CARGO_PKG_VERSION"));
}

/// 4dcee0d: linger slept until the next batch or the proxy's whole connect
/// timeout (10 s). The proxy sends its record before it counts the attempt
/// as done, so no batch came to wake it, and every `scent run --proxy` with
/// an attempt in flight waited the full 10 s.
#[tokio::test]
async fn linger_ends_soon_after_the_last_proxy_attempt() {
    let mut session = Session::new("t", None).unwrap();
    let in_flight = Arc::new(AtomicUsize::new(1));
    session.proxy_in_flight = Some(in_flight.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The attempt ends; no batch follows.
        in_flight.store(0, Ordering::Relaxed);
    });
    let started = Instant::now();
    session.linger(Duration::from_secs(1)).await;
    let waited = started.elapsed();
    assert!(waited < Duration::from_secs(3), "lingered {waited:?}");
}

/// 4dcee0d: when the last write of a recording failed (a full disk, a closed
/// pipe), scent still announced a complete recording.
#[cfg(unix)]
#[test]
fn a_recording_that_cannot_be_flushed_says_so() {
    use scent_core::event::Event;
    use scent_core::store::Scope;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rec.fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo {}", path.display());
    // The reader opens the pipe and closes it at once, so the recording's
    // writes fail with a broken pipe.
    let reader = {
        let path = path.clone();
        std::thread::spawn(move || drop(std::fs::File::open(path).unwrap()))
    };
    let mut session = Session::new("t", Some(&path)).unwrap();
    reader.join().unwrap();
    let id = session.add_source("local", None, Scope::All);
    session.apply((
        id,
        vec![Event::Warning {
            message: "buffered, not yet written".into(),
        }],
    ));
    session.drain();
    assert!(
        session
            .store
            .warnings
            .iter()
            .any(|w| w.contains("cut short")),
        "{:?}",
        session.store.warnings
    );
}
