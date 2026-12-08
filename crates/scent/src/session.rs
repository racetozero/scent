//! One capture session: the store, the sources that feed it, the recording,
//! and how it ends (a duration, Ctrl-C, the traced command exiting).

use std::io::{BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use scent_core::event::{self, Event, SECOND, Status};
use scent_core::report::{self, Report};
pub use scent_core::store::Batch;
use scent_core::store::{Filter, PodRef, Scope, SourceId, Store};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::output::{Code, Failure};

#[derive(Serialize, Deserialize)]
struct Header {
    scent: String,
    version: u32,
    started: u64,
    target: String,
}

#[derive(Serialize, Deserialize)]
struct SourceLine {
    id: SourceId,
    label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pod: Option<PodRef>,
    #[serde(default)]
    scope: Scope,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Event { s: SourceId, e: Event },
    Source { source: SourceLine },
    Header(Header),
}

/// `Line::Event` for writing, without cloning the event.
#[derive(Serialize)]
struct EventLine<'a> {
    s: SourceId,
    e: &'a Event,
}

pub struct Session {
    pub store: Store,
    pub target: String,
    pub rx: mpsc::Receiver<Batch>,
    tx: mpsc::Sender<Batch>,
    recorder: Option<(PathBuf, BufWriter<std::fs::File>)>,
    /// Attempts through `scent run --proxy` that wait for their outcome.
    pub proxy_in_flight: Option<Arc<AtomicUsize>>,
}

/// Why a capture ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    Duration,
    Interrupted,
    /// The traced command exited.
    Done,
}

/// Ctrl-C, `kill` (SIGTERM) or a closed terminal (SIGHUP): every way a person
/// or a supervisor stops scent, so each one detaches probes, deletes probe
/// Jobs and stops the traced command before scent exits.
pub async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let (Ok(mut term), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
                _ = hup.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

impl Session {
    pub fn new(target: impl Into<String>, save: Option<&Path>) -> Result<Self, Failure> {
        let (tx, rx) = mpsc::channel(1024);
        let started = event::now();
        let target = target.into();
        let recorder = match save {
            Some(path) => {
                let file = std::fs::File::create(path).map_err(|e| {
                    Failure::new(
                        Code::Invalid,
                        format!("cannot create the recording {}: {e}", path.display()),
                    )
                    .fix("Choose a writable path for --save.")
                })?;
                let mut writer = BufWriter::new(file);
                let header = Header {
                    scent: env!("CARGO_PKG_VERSION").into(),
                    version: event::WIRE_VERSION,
                    started,
                    target: target.clone(),
                };
                let _ = writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&header).unwrap_or_default()
                );
                Some((path.to_owned(), writer))
            }
            None => None,
        };
        Ok(Self {
            store: Store::new(started),
            target,
            rx,
            tx,
            recorder,
            proxy_in_flight: None,
        })
    }

    pub fn recording(&self) -> Option<&Path> {
        self.recorder.as_ref().map(|(path, _)| path.as_path())
    }

    pub fn sender(&self) -> mpsc::Sender<Batch> {
        self.tx.clone()
    }

    fn record_source(&mut self, id: SourceId) {
        if let Some((_, writer)) = &mut self.recorder {
            let s = self.store.source(id);
            let line = Line::Source {
                source: SourceLine {
                    id,
                    label: s.label.clone(),
                    pod: s.pod.clone(),
                    scope: s.scope.clone(),
                },
            };
            let _ = writeln!(
                writer,
                "{}",
                serde_json::to_string(&line).unwrap_or_default()
            );
        }
    }

    pub fn add_source(
        &mut self,
        label: impl Into<String>,
        pod: Option<PodRef>,
        scope: Scope,
    ) -> SourceId {
        let id = self.store.add_source(label, pod, scope);
        self.record_source(id);
        id
    }

    pub fn set_scope(&mut self, id: SourceId, scope: Scope) {
        self.store.source_mut(id).scope = scope;
        self.record_source(id);
    }

    /// Where the capture of `source` sends its events.
    pub fn capture_sender(&self, source: SourceId) -> scent_capture::Sender {
        scent_capture::Sender::new(self.tx.clone(), source)
    }

    pub fn apply(&mut self, (source, events): Batch) {
        if let Some((path, writer)) = &mut self.recorder {
            let written = events.iter().try_for_each(|e| {
                serde_json::to_writer(&mut *writer, &EventLine { s: source, e })?;
                writer.write_all(b"\n")
            });
            if let Err(error) = written {
                // Say so instead of announcing a complete recording at the end.
                let message = format!("the recording {} is cut short: {error}", path.display());
                self.recorder = None;
                self.store.warn(message);
            }
        }
        self.store.apply_all(source, events);
    }

    /// Apply batches until the duration passes, Ctrl-C, or `done` resolves.
    pub async fn collect(
        &mut self,
        duration: Option<Duration>,
        done: impl std::future::Future<Output = ()>,
        progress: bool,
    ) -> Ended {
        let deadline = duration.map(|d| tokio::time::Instant::now() + d);
        let sleep = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        // One listener for the whole wait, so no Ctrl-C falls between two.
        let interrupt = interrupted();
        tokio::pin!(sleep);
        tokio::pin!(done);
        tokio::pin!(interrupt);
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        let started = Instant::now();
        let ended = loop {
            tokio::select! {
                // The session holds a sender too, so the channel never closes.
                Some(batch) = self.rx.recv() => self.apply(batch),
                _ = &mut sleep => break Ended::Duration,
                _ = &mut interrupt => break Ended::Interrupted,
                _ = &mut done => break Ended::Done,
                _ = ticker.tick(), if progress => self.progress(started.elapsed()),
            }
        };
        if progress {
            eprint!("\r\x1b[2K");
        }
        ended
    }

    fn progress(&self, elapsed: Duration) {
        let grouped = self.store.destinations(&Filter::default());
        let blocked = grouped
            .attributed
            .iter()
            .filter(|d| d.status.blocked())
            .count();
        eprint!(
            "\r\x1b[2Kscent: {:>4.0}s  {} flows  {} destinations  {} blocked  (Ctrl-C to stop)",
            elapsed.as_secs_f64(),
            self.store.rows().len(),
            grouped.attributed.len(),
            blocked
        );
    }

    /// Keep applying batches while attempts still wait for an answer, so they
    /// end as "no reply" instead of "connecting". At most `max`, or the
    /// proxy's connect timeout while proxy attempts wait.
    pub async fn linger(&mut self, max: Duration) {
        let in_flight = self.proxy_in_flight.clone();
        let proxying = || {
            in_flight
                .as_ref()
                .is_some_and(|n| n.load(Ordering::Relaxed) > 0)
        };
        let max = if proxying() {
            max.max(scent_capture::proxy::CONNECT_TIMEOUT)
        } else {
            max
        };
        let until = tokio::time::Instant::now() + max;
        loop {
            let waiting = proxying()
                || self
                    .store
                    .rows()
                    .iter()
                    .any(|r| r.flow.status == Status::Connecting);
            if !waiting {
                return;
            }
            if tokio::time::Instant::now() >= until {
                return;
            }
            // Short steps: the proxy sends its record before it counts the
            // attempt as done, so no further batch may come to wake this.
            let step = (tokio::time::Instant::now() + Duration::from_millis(50)).min(until);
            match tokio::time::timeout_at(step, self.rx.recv()).await {
                Ok(Some(batch)) => self.apply(batch),
                Ok(None) => return,
                Err(_) => {}
            }
        }
    }

    pub fn drain(&mut self) {
        while let Ok(batch) = self.rx.try_recv() {
            self.apply(batch);
        }
        if let Some((path, writer)) = &mut self.recorder
            && let Err(error) = writer.flush()
        {
            let message = format!("the recording {} is cut short: {error}", path.display());
            self.recorder = None;
            self.store.warn(message);
        }
    }

    pub fn report(&self, filter: Filter) -> Report {
        report::build(
            &self.store,
            &report::Options {
                target: self.target.clone(),
                filter,
                ended: event::now(),
            },
        )
    }

    /// Load a recording into a new store.
    pub fn load(path: &Path) -> Result<(Store, String, u64), Failure> {
        let file = std::fs::File::open(path).map_err(|e| {
            Failure::new(
                Code::NotFound,
                format!("cannot open the recording {}: {e}", path.display()),
            )
            .fix("Give the path of a file written with --save.")
        })?;
        let mut store = Store::new(0);
        let mut target = String::new();
        let mut last = 0;
        for (n, line) in std::io::BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| {
                Failure::new(
                    Code::Invalid,
                    format!("cannot read {}: {e}", path.display()),
                )
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let parsed: Line = serde_json::from_str(&line).map_err(|e| {
                Failure::new(
                    Code::Invalid,
                    format!(
                        "line {} of {} is not a scent recording line: {e}",
                        n + 1,
                        path.display()
                    ),
                )
                .fix("Use a file written by `scent ... --save FILE`.")
            })?;
            match parsed {
                Line::Header(h) => {
                    if h.version != event::WIRE_VERSION {
                        return Err(Failure::new(
                            Code::Invalid,
                            format!(
                                "{} was recorded by scent {} (event format {}); this scent reads format {}",
                                path.display(),
                                h.scent,
                                h.version,
                                event::WIRE_VERSION
                            ),
                        )
                        .fix(format!("Render it with scent {}.", h.scent)));
                    }
                    store.started = h.started;
                    target = h.target;
                }
                Line::Source { source } => {
                    while store.sources.len() <= usize::from(source.id) {
                        store.add_source("", None, Scope::All);
                    }
                    let s = store.source_mut(source.id);
                    s.label = source.label;
                    s.pod = source.pod;
                    s.scope = source.scope;
                }
                Line::Event { s, e } => {
                    if let Event::Flow(f) = &e {
                        last = last.max(f.last_seen);
                    }
                    store.apply(s, e);
                }
            }
        }
        if store.sources.is_empty() {
            return Err(
                Failure::new(Code::Invalid, format!("{} has no sources", path.display()))
                    .fix("Use a file written by `scent ... --save FILE`."),
            );
        }
        let ended = last.max(store.started + SECOND);
        Ok((store, target, ended))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scent_core::event::{Direction, Endpoint, Flow, FlowKey, Proto};

    #[tokio::test]
    async fn a_recording_loads_back_into_the_same_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rec.ndjson");
        let mut session = Session::new("pid 7", Some(&path)).unwrap();
        let id = session.add_source("local", None, Scope::All);
        let mut flow = Flow::new(
            1,
            FlowKey {
                proto: Proto::Tcp,
                local: Endpoint::new("10.0.0.2".parse().unwrap(), 40000),
                remote: Endpoint::new("1.1.1.1".parse().unwrap(), 443),
            },
            Direction::Egress,
            session.store.started,
        );
        flow.status = Status::NoReply;
        flow.sni = Some("one.one.one.one".into());
        session.apply((id, vec![Event::Flow(flow)]));
        session.drain();
        let (store, target, _) = Session::load(&path).unwrap();
        assert_eq!(target, "pid 7");
        let grouped = store.destinations(&Filter::default());
        assert_eq!(grouped.attributed[0].name, "one.one.one.one");
        assert!(Session::load(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_recording_in_another_event_format_names_the_scent_that_wrote_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rec.ndjson");
        let header = serde_json::json!({
            "scent": "9.9.9",
            "version": event::WIRE_VERSION + 1,
            "started": 0,
            "target": "x",
        });
        std::fs::write(&path, format!("{header}\n")).unwrap();
        let Err(failure) = Session::load(&path) else {
            panic!("a newer format loaded")
        };
        assert!(
            failure.message.contains("scent 9.9.9"),
            "{}",
            failure.message
        );
    }

    #[tokio::test]
    async fn a_k8s_recording_declares_its_sources_in_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rec.ndjson");
        let mut session = Session::new("deployment/api", Some(&path)).unwrap();
        let pod = PodRef {
            name: "api-0".into(),
            ..PodRef::default()
        };
        session.apply((
            0,
            vec![Event::Source {
                label: "api-0".into(),
                pod: Some(pod),
            }],
        ));
        session.drain();
        let (store, _, _) = Session::load(&path).unwrap();
        assert_eq!(store.source(0).label, "api-0");
    }
}
