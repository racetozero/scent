//! `scent watch`, `scent run` and `scent report`.

use std::io::IsTerminal;
use std::time::Duration;

use scent_capture::{Capture, Method as CaptureMethod, Options};
use scent_core::event::{Event, SECOND};
use scent_core::report::{self, Format, Report};
use scent_core::store::{Filter, Scope, SourceId, Store};
use scent_core::tracker;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use crate::cli::{CaptureArgs, Method, ReportArgs, RunArgs, WatchArgs};
use crate::output::{self, Code, Failure};
use crate::session::{Ended, Session};

/// Agents cannot press Ctrl-C, so their captures end by themselves.
pub const AGENT_DURATION: Duration = Duration::from_secs(30);
/// `run` ends when its command exits; this bounds commands that never do.
pub const AGENT_RUN_DURATION: Duration = Duration::from_secs(600);

pub fn capture_options(args: &CaptureArgs) -> Options {
    Options {
        method: match args.method {
            Method::Auto => CaptureMethod::Auto,
            Method::Packets => CaptureMethod::Packets,
            Method::Sockets => CaptureMethod::Sockets,
        },
        interface: args.interface.clone(),
        loopback: args.loopback,
        tracker: tracker::Config {
            syn_timeout: (args.syn_timeout * SECOND as f64) as u64,
            ..tracker::Config::default()
        },
        ..Options::default()
    }
}

fn linger(args: &CaptureArgs) -> Duration {
    Duration::from_secs_f64(args.syn_timeout + 0.5)
}

fn duration(args: &CaptureArgs, agent: bool) -> Option<Duration> {
    args.duration.or_else(|| agent.then_some(AGENT_DURATION))
}

impl scent_tui::Feed for Session {
    fn store(&self) -> &Store {
        &self.store
    }

    fn receiver(&mut self) -> &mut mpsc::Receiver<(SourceId, Vec<Event>)> {
        &mut self.rx
    }

    fn apply(&mut self, batch: (SourceId, Vec<Event>)) {
        Session::apply(self, batch);
    }

    fn report(&self, filter: Filter) -> Report {
        Session::report(self, filter)
    }
}

pub async fn run_tui(
    session: &mut Session,
    args: &CaptureArgs,
    duration: Option<Duration>,
    k8s: bool,
    status: Option<watch::Receiver<String>>,
) -> Result<(), Failure> {
    let config = scent_tui::Config {
        target: session.target.clone(),
        duration,
        filter: args.report.filter(args.loopback),
        k8s,
        replay: false,
        status,
    };
    scent_tui::run(session, config).await.map_err(|e| {
        Failure::new(Code::Internal, format!("the terminal UI failed: {e}"))
            .fix("Run again with --no-tui to print a report instead.")
    })
}

/// Stop the capture threads while still draining their last batches.
pub async fn stop(session: &mut Session, mut capture: Capture) {
    let mut join = tokio::task::spawn_blocking(move || capture.stop());
    loop {
        tokio::select! {
            _ = &mut join => break,
            Some(batch) = session.rx.recv() => session.apply(batch),
        }
    }
    // The threads have joined, so their last batches are queued.
    session.drain();
}

/// Print the report (or the agent envelope) and pick the exit code.
pub fn finish(
    session: &Session,
    args: &CaptureArgs,
    agent: bool,
    after_tui: bool,
    extra: Value,
) -> Result<i32, Failure> {
    let report = session.report(args.report.filter(args.loopback));
    let code = args.report.exit_code(&report);
    if agent {
        let mut meta = json!({ "exit_code": code });
        if let Some(path) = session.recording() {
            meta["recording"] = json!(path.display().to_string());
        }
        if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
            meta.extend(extra);
        }
        let data = serde_json::to_value(&report).unwrap_or(Value::Null);
        output::print_envelope(data, meta);
        return Ok(code);
    }
    if after_tui {
        // Back from the UI: leave the blocked part on screen.
        let mut short = report.clone();
        short
            .destinations
            .retain(|d| d.verdict != scent_core::store::Verdict::Allowed);
        short.ingress.clear();
        if short.destinations.is_empty() && short.unattributed.is_empty() {
            eprintln!(
                "scent: {} destinations, none blocked. Press e in the UI, or use --format markdown, for a report.",
                report.summary.destinations
            );
        } else {
            print!("{}", report::render(&short, Format::Table));
        }
    } else {
        let format = args.report.format.map(Into::into).unwrap_or(Format::Table);
        output::write_text(
            args.report.output.as_deref(),
            &report::render(&report, format),
        )?;
        if let Some(path) = &args.report.output {
            eprintln!("scent: wrote {}", path.display());
        }
    }
    if let Some(path) = session.recording() {
        eprintln!(
            "scent: recording saved in {0}; render it again with `scent report {0} --format markdown`",
            path.display()
        );
    }
    Ok(code)
}

fn scope_of(args: &WatchArgs) -> Scope {
    if args.pids.is_empty() && args.names.is_empty() {
        Scope::All
    } else {
        Scope::Processes {
            pids: args.pids.clone(),
            names: args.names.clone(),
            children: !args.no_children,
        }
    }
}

fn describe(args: &WatchArgs) -> String {
    let mut parts = Vec::new();
    for pid in &args.pids {
        parts.push(format!("pid {pid}"));
    }
    for name in &args.names {
        parts.push(format!("\"{name}\""));
    }
    if parts.is_empty() {
        "all processes".into()
    } else if args.no_children {
        parts.join(", ")
    } else {
        format!("{} and children", parts.join(", "))
    }
}

/// Stop a traced command: SIGTERM, and SIGKILL after 3 s; with its own process
/// group, the whole group, so nothing it started stays behind.
async fn stop_command(
    child: &mut tokio::process::Child,
    group: bool,
) -> Option<std::process::ExitStatus> {
    #[cfg(unix)]
    {
        let pid = child.id()?;
        scent_capture::privilege::signal_command(pid, group, false);
        let status = match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
            Ok(status) => status.ok(),
            Err(_) => {
                scent_capture::privilege::signal_command(pid, group, true);
                child.wait().await.ok()
            }
        };
        if group {
            // Children that outlived it, such as background jobs.
            scent_capture::privilege::signal_command(pid, true, true);
        }
        status
    }
    #[cfg(not(unix))]
    {
        let _ = group;
        let _ = child.kill().await;
        child.wait().await.ok()
    }
}

/// The program `name` runs: a path that exists, or a name found on PATH.
fn find_program(name: &str) -> Option<std::path::PathBuf> {
    let path = std::path::Path::new(name);
    if path.components().count() > 1 {
        return path.is_file().then(|| path.to_owned());
    }
    let suffixes: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .flat_map(|dir| suffixes.iter().map(move |s| dir.join(format!("{name}{s}"))))
        .find(|candidate| candidate.is_file())
}

/// Start capturing into source `id`, with its Hello applied first.
fn start(session: &mut Session, id: SourceId, options: Options) -> Result<Capture, Failure> {
    let capture = scent_capture::start(options, session.capture_sender(id))?;
    session.apply((id, vec![Event::Hello(capture.info.clone())]));
    Ok(capture)
}

pub async fn watch(args: WatchArgs, agent: bool) -> Result<i32, Failure> {
    let capture_args = &args.capture;
    let tui = crate::use_tui(agent, capture_args);
    let duration = duration(capture_args, agent);
    let mut session = Session::new(describe(&args), capture_args.save.as_deref())?;
    let id = session.add_source(scent_capture::host_name(), None, scope_of(&args));
    let capture = start(&mut session, id, capture_options(capture_args))?;
    let mut ended = Ended::Done;
    if tui {
        run_tui(&mut session, capture_args, duration, false, None).await?;
    } else {
        let progress = !agent && std::io::stderr().is_terminal();
        ended = session
            .collect(duration, std::future::pending::<()>(), progress)
            .await;
        if ended != Ended::Interrupted {
            session.linger(linger(capture_args)).await;
        }
    }
    stop(&mut session, capture).await;
    finish(
        &session,
        capture_args,
        agent,
        tui,
        json!({ "ended": ended }),
    )
}

fn shell_join(words: &[String]) -> String {
    words
        .iter()
        .map(|w| {
            if w.is_empty() || w.contains(|c: char| c.is_whitespace() || "'\"$`\\".contains(c)) {
                format!("'{}'", w.replace('\'', "'\\''"))
            } else {
                w.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The proxy set in the environment, of any scheme, without credentials.
fn existing_proxy() -> Option<String> {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
    .map(|value| match value.split_once("://") {
        Some((scheme, rest)) => format!("{scheme}://{}", rest.rsplit('@').next().unwrap_or(rest)),
        None => value.rsplit('@').next().unwrap_or(&value).to_owned(),
    })
}

fn upstream_proxy() -> Option<scent_capture::proxy::Upstream> {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .find_map(|name| {
        std::env::var(name)
            .ok()
            .and_then(|v| scent_capture::proxy::Upstream::parse(&v))
    })
}

pub async fn run(args: RunArgs, agent: bool) -> Result<i32, Failure> {
    let capture_args = &args.capture;
    let target = format!("run {}", shell_join(&args.command));
    let tui = args.tui && !agent && std::io::stdout().is_terminal();
    let duration = capture_args
        .duration
        .or_else(|| agent.then_some(AGENT_RUN_DURATION));
    let mut session = Session::new(&target, capture_args.save.as_deref())?;
    let id = session.add_source(
        scent_capture::host_name(),
        None,
        Scope::Processes {
            pids: Vec::new(),
            names: Vec::new(),
            children: true,
        },
    );
    // Auto tries packets first: with CAP_NET_RAW (setcap) they work without
    // root, and without rights it falls back to socket tables.
    let capture = start(&mut session, id, capture_options(capture_args))?;

    // Variables the command gets on top of scent's own environment.
    let mut extra: Vec<(String, String)> = Vec::new();
    let mut proxy_addr = None;
    if args.proxy {
        let upstream = upstream_proxy();
        let proxy = scent_capture::proxy::start(session.capture_sender(id), upstream.clone())
            .await
            .map_err(|e| {
                Failure::new(
                    Code::Internal,
                    format!("cannot start the logging proxy: {e}"),
                )
            })?;
        let url = format!("http://{proxy}");
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            extra.push((name.into(), url.clone()));
        }
        // Node 24+ honours the variables only when asked; Java reads properties.
        extra.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
        let java = format!(
            "-Dhttp.proxyHost={0} -Dhttp.proxyPort={1} -Dhttps.proxyHost={0} -Dhttps.proxyPort={1}",
            proxy.ip(),
            proxy.port()
        );
        let existing = std::env::var("JAVA_TOOL_OPTIONS").unwrap_or_default();
        extra.push((
            "JAVA_TOOL_OPTIONS".into(),
            format!("{existing} {java}").trim().to_owned(),
        ));
        match (&upstream, existing_proxy()) {
            (Some(up), _) => session.store.warn(format!(
                "the logging proxy forwards to the existing proxy {}:{}",
                up.host, up.port
            )),
            (None, Some(other)) => session.store.warn(format!(
                "the existing proxy {other} is not an http:// proxy, which the logging proxy cannot chain to; it connects directly, so destinations that need that proxy can show as blocked. Run without --proxy (with sudo) instead"
            )),
            (None, None) => {}
        }
        proxy_addr = Some(proxy.to_string());
    }
    // Under sudo, run the command as the user who ran sudo. `sudo -u` also
    // sets that user's groups (a plain setuid would keep root's groups), and
    // /usr/bin/env passes PATH and scent's variables even where sudo resets
    // the environment.
    #[cfg(unix)]
    let as_user = if args.as_root {
        None
    } else {
        scent_capture::privilege::sudo_user()
    };
    #[cfg(not(unix))]
    let as_user: Option<scent_capture::privilege::SudoUser> = None;
    // Found here, not by the spawn: under sudo the spawned program is
    // `sudo`, and a typo would only show as exit 127 and an empty report.
    if find_program(&args.command[0]).is_none() {
        return Err(Failure::new(
            Code::NotFound,
            format!("cannot find the command `{}`", args.command[0]),
        )
        .fix("Check the command name and your PATH; put scent's own flags before `--`."));
    }
    let mut command = match &as_user {
        Some(user) => {
            let mut c = tokio::process::Command::new("sudo");
            c.args([
                "-n",
                "-E",
                "-u",
                &format!("#{}", user.uid),
                "--",
                "/usr/bin/env",
            ]);
            c.arg(format!(
                "PATH={}",
                std::env::var("PATH").unwrap_or_default()
            ));
            if let Some(home) = &user.home {
                c.arg(format!("HOME={home}"));
            }
            if let Some(name) = &user.name {
                c.arg(format!("USER={name}")).arg(format!("LOGNAME={name}"));
            }
            for (key, value) in &extra {
                c.arg(format!("{key}={value}"));
            }
            c.args(&args.command);
            c
        }
        None => {
            let mut c = tokio::process::Command::new(&args.command[0]);
            c.args(&args.command[1..])
                .envs(extra.iter().map(|(k, v)| (k, v)));
            c
        }
    };
    // A command that does not use the terminal gets its own process group,
    // so stopping it reaches every process it started. One that reads the
    // terminal stays in scent's group (and gets Ctrl-C from it).
    let own_group = tui || !std::io::stdin().is_terminal();
    #[cfg(unix)]
    if own_group {
        command.process_group(0);
    }
    let mut log_path = None;
    if tui {
        let path = std::env::temp_dir().join(format!("scent-run-{}.log", std::process::id()));
        // A new file only: scent may run as root, and /tmp is shared.
        let file = std::fs::File::create_new(&path).map_err(|e| {
            Failure::new(
                Code::Internal,
                format!("cannot create the command log {}: {e}", path.display()),
            )
            .fix(format!("Remove {} and run again.", path.display()))
        })?;
        let err = file.try_clone().map_err(|e| {
            Failure::new(Code::Internal, format!("cannot share the command log: {e}"))
        })?;
        command
            .stdin(std::process::Stdio::null())
            .stdout(file)
            .stderr(err);
        log_path = Some(path);
    }
    let mut child = command.spawn().map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::NotFound {
            Code::NotFound
        } else {
            Code::Invalid
        };
        Failure::new(code, format!("cannot run `{}`: {e}", args.command[0]))
            .fix("Check the command name and your PATH; put scent's own flags before `--`.")
    })?;
    let pid = child.id().unwrap_or(0);
    session.set_scope(
        id,
        Scope::Processes {
            pids: vec![pid],
            names: Vec::new(),
            children: true,
        },
    );

    let mut exit: Option<std::process::ExitStatus> = None;
    let mut killed = false;
    let mut ended = Ended::Done;
    if tui {
        let (status_tx, status_rx) = watch::channel(
            log_path
                .as_ref()
                .map(|p| format!("output in {}", p.display()))
                .unwrap_or_default(),
        );
        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
        let waiter = tokio::spawn(async move {
            tokio::select! {
                status = child.wait() => {
                    let text = match &status {
                        Ok(s) => format!("command exited ({})", s.code().map_or("signal".into(), |c| c.to_string())),
                        Err(e) => format!("command failed: {e}"),
                    };
                    let _ = status_tx.send(text);
                    (status.ok(), false)
                }
                _ = kill_rx => (stop_command(&mut child, own_group).await, true),
            }
        });
        run_tui(&mut session, capture_args, duration, false, Some(status_rx)).await?;
        let _ = kill_tx.send(());
        if let Ok((status, was_killed)) = waiter.await {
            exit = status;
            killed = was_killed;
        }
    } else {
        // The command's own output shares the terminal: no progress line.
        {
            let done = async {
                exit = child.wait().await.ok();
            };
            ended = session.collect(duration, done, false).await;
        }
        if exit.is_none() {
            killed = true;
            exit = stop_command(&mut child, own_group).await;
        }
        session.linger(linger(capture_args)).await;
    }
    stop(&mut session, capture).await;
    let child_exit = exit.and_then(|s| s.code());
    if !agent && !tui {
        match (child_exit, killed) {
            (_, true) => eprintln!("scent: stopped `{}` ({ended:?})", args.command[0]),
            (Some(code), false) if code != 0 => {
                eprintln!("scent: `{}` exited with {code}", args.command[0])
            }
            _ => {}
        }
    }
    finish(
        &session,
        capture_args,
        agent,
        tui,
        json!({
            "command": args.command,
            "pid": pid,
            "child_exit": child_exit,
            "child_killed": killed,
            "ended": ended,
            "proxy": proxy_addr,
            "log": log_path.map(|p| p.display().to_string()),
        }),
    )
}

struct Replay {
    store: Store,
    rx: mpsc::Receiver<(SourceId, Vec<Event>)>,
    target: String,
    ended: u64,
}

impl scent_tui::Feed for Replay {
    fn store(&self) -> &Store {
        &self.store
    }

    fn receiver(&mut self) -> &mut mpsc::Receiver<(SourceId, Vec<Event>)> {
        &mut self.rx
    }

    fn apply(&mut self, (source, events): (SourceId, Vec<Event>)) {
        self.store.apply_all(source, events);
    }

    fn report(&self, filter: Filter) -> Report {
        report::build(
            &self.store,
            &report::Options {
                target: self.target.clone(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                filter,
                ended: self.ended,
            },
        )
    }
}

pub async fn report(args: ReportArgs, agent: bool) -> Result<i32, Failure> {
    let (store, target, ended) = Session::load(&args.recording)?;
    let filter = args.report.filter(true);
    let k8s = store.sources.iter().any(|s| s.pod.is_some());
    let (_, rx) = mpsc::channel(1);
    let mut replay = Replay {
        store,
        rx,
        target,
        ended,
    };
    if args.tui && !agent {
        let config = scent_tui::Config {
            target: format!("{} (recording)", replay.target),
            duration: None,
            filter: filter.clone(),
            k8s,
            replay: true,
            status: None,
        };
        scent_tui::run(&mut replay, config)
            .await
            .map_err(|e| Failure::new(Code::Internal, format!("the terminal UI failed: {e}")))?;
        return Ok(0);
    }
    let report = scent_tui::Feed::report(&replay, filter);
    let code = args.report.exit_code(&report);
    if agent {
        output::print_envelope(
            serde_json::to_value(&report).unwrap_or(Value::Null),
            json!({ "exit_code": code, "recording": args.recording.display().to_string() }),
        );
    } else {
        let format = args.report.format.map(Into::into).unwrap_or(Format::Table);
        output::write_text(
            args.report.output.as_deref(),
            &report::render(&report, format),
        )?;
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_quoted_for_display() {
        let words = [
            "curl".to_owned(),
            "-H".to_owned(),
            "X: y".to_owned(),
            "it's".to_owned(),
        ];
        assert_eq!(shell_join(&words), r#"curl -H 'X: y' 'it'\''s'"#);
    }
}
