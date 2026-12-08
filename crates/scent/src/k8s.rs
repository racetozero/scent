//! `scent k8s`: capture a pod, or every pod of a workload, through probes.
//!
//! A manager task lists the target's pods every few seconds, starts a probe
//! for each new running pod (up to --max-pods), and ends the source of each
//! pod that goes away. A rollout therefore keeps being captured.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::time::Duration;

use scent_core::event::Event;
use scent_core::store::SourceId;
use scent_k8s::{Cluster, Probe, ProbeOptions, Resolved};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::capture;
use crate::cli::{K8sArgs, Via};
use crate::output::{Code, Failure};
use crate::session::{self, Batch, Ended, Session};
use clap::ValueEnum;

const RESCAN: Duration = Duration::from_secs(3);

/// How long the command waits for its first probe: every start of a node
/// probe, each begun at the next scan.
fn first_probe_timeout() -> Duration {
    (scent_k8s::START_TIMEOUT + RESCAN) * u32::from(STARTS)
}

fn confirm_node_mode(args: &K8sArgs, agent: bool) -> Result<(), Failure> {
    if args.via != Via::Node || args.yes {
        return Ok(());
    }
    let message = "node mode creates a privileged pod (hostNetwork, hostPID) on the node of each target pod; scent deletes it when it stops";
    if agent || !std::io::stdin().is_terminal() {
        return Err(Failure::new(Code::ConfirmationRequired, message.to_owned())
            .fix("Run again with --yes only if the user agreed to privileged probe pods, or use --via ephemeral."));
    }
    eprint!("scent: {message}. Continue? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().lock().read_line(&mut answer);
    if matches!(answer.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err(
            Failure::new(Code::ConfirmationRequired, "node mode was not confirmed")
                .fix("Use --via ephemeral, or answer y."),
        )
    }
}

struct Manager {
    cluster: Arc<Cluster>,
    resolved: Resolved,
    options: ProbeOptions,
    main: mpsc::Sender<Batch>,
    max_pods: usize,
    single: bool,
}

/// One pod's probe (formal/spock/probe_manager.spock). `Done` covers a probe
/// that could not start and one that ended on its own: neither is tried
/// again, and neither counts against --max-pods.
enum PodState {
    /// Starting, for the n-th time.
    Starting(SourceId, u8),
    /// The last start failed in a way worth another try; the next scan does.
    Retry(SourceId, u8),
    Attached(SourceId, Box<Probe>),
    Done,
}

/// Starts of one node probe, counting the first.
const STARTS: u8 = 3;

impl Manager {
    async fn send(&self, source: SourceId, events: Vec<Event>) {
        let _ = self.main.send((source, events)).await;
    }

    async fn run(
        self,
        mut stop: watch::Receiver<bool>,
        first: oneshot::Sender<Result<(), Failure>>,
        status: watch::Sender<String>,
    ) {
        let mut first = Some(first);
        let mut next_id: SourceId = 0;
        let mut pods: HashMap<String, PodState> = HashMap::new();
        let mut starting: JoinSet<(String, Result<Probe, scent_k8s::Error>)> = JoinSet::new();
        // Probes being stopped; awaited (with a deadline) before the manager ends.
        let mut stopping: JoinSet<()> = JoinSet::new();
        let mut last_failure: Option<Failure> = None;
        let mut over_limit = 0usize;
        let mut warned_ephemeral = false;
        let mut warned_empty = false;
        let mut warned_limit = false;
        let mut interval = tokio::time::interval(RESCAN);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Pods of the last scan that are not running yet (Pending): while
        // there are any, a failed start does not end the waiting command.
        let mut waiting = 0usize;
        let deadline = tokio::time::sleep(first_probe_timeout());
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                () = &mut deadline, if first.is_some() => {
                    let failure = last_failure.take().unwrap_or_else(|| {
                        Failure::new(Code::Kubernetes, format!("no probe started within {} s", first_probe_timeout().as_secs()))
                            .fix("Check that the target has running pods (`kubectl get pods`) and that the probe image can be pulled (--image).")
                    });
                    if let Some(first) = first.take() {
                        let _ = first.send(Err(failure));
                    }
                }
                Some(joined) = starting.join_next() => {
                    let Ok((uid, result)) = joined else { continue };
                    let slot = pods.get_mut(&uid);
                    match (result, slot) {
                        (Ok(probe), Some(state @ PodState::Starting(..))) => {
                            let PodState::Starting(id, _) = *state else { unreachable!() };
                            *state = PodState::Attached(id, Box::new(probe));
                            if let Some(first) = first.take() {
                                let _ = first.send(Ok(()));
                            }
                        }
                        // The pod went away while its probe started.
                        (Ok(probe), _) => { stopping.spawn(probe.stop()); }
                        (Err(error), slot) => {
                            // A node probe leaves nothing behind, so a timeout or
                            // an API error gets another try; an ephemeral
                            // container cannot be removed, so it gets none.
                            let retry = error.kind == scent_k8s::Kind::Api
                                && self.options.via == scent_k8s::Via::Node;
                            let failure: Failure = error.into();
                            if let Some(state) = slot
                                && let PodState::Starting(id, starts) = *state
                            {
                                if retry && starts < STARTS {
                                    *state = PodState::Retry(id, starts);
                                    self.send(id, vec![Event::Warning { message: format!("{}; scent tries again", failure.message) }]).await;
                                    // The reason the deadline gives, should no try succeed.
                                    last_failure = Some(failure);
                                } else {
                                    *state = PodState::Done;
                                    let mut message = failure.message.clone();
                                    if let Some(fix) = &failure.fix {
                                        message.push_str(". ");
                                        message.push_str(fix);
                                    }
                                    self.send(id, vec![Event::Warning { message }, Event::End { reason: Some(failure.message.clone()) }]).await;
                                    last_failure = Some(failure);
                                }
                            }
                        }
                    }
                }
                _ = interval.tick() => {
                    // Probes that ended on their own free their place, also
                    // while the API does not answer.
                    for state in pods.values_mut() {
                        if let PodState::Attached(_, probe) = state
                            && probe.ended()
                            && let PodState::Attached(_, probe) = std::mem::replace(state, PodState::Done)
                        {
                            stopping.spawn(probe.stop());
                        }
                    }
                    // A hung API call must not keep scent from stopping.
                    let found = tokio::select! {
                        _ = stop.changed() => break,
                        found = tokio::time::timeout(RESCAN * 5, self.cluster.find(&self.resolved)) => found,
                    };
                    let found = match found {
                        Ok(Ok(found)) => found,
                        // The captured pod was deleted: no pods, so its probe stops.
                        Ok(Err(error)) if self.single && error.kind == scent_k8s::Kind::NotFound && first.is_none() => Vec::new(),
                        Ok(Err(error)) => {
                            if self.single
                                && let Some(first) = first.take() {
                                    let _ = first.send(Err(error.into()));
                                }
                            continue;
                        }
                        Err(_) => continue,
                    };
                    if found.is_empty() && !warned_empty {
                        warned_empty = true;
                        let message = if self.single {
                            format!("{} was deleted; nothing is left to capture", self.resolved.label)
                        } else {
                            format!("{} has no pods yet; scent waits for them", self.resolved.label)
                        };
                        self.send(scent_core::store::SESSION, vec![Event::Warning { message }]).await;
                    }
                    if self.single
                        && let Some(pod) = found.first()
                        && let Some(phase @ ("Succeeded" | "Failed")) = pod.status.as_ref().and_then(|s| s.phase.as_deref())
                        && let Some(first) = first.take()
                    {
                        let _ = first.send(Err(Failure::new(Code::Kubernetes, format!("{} is not running (phase {phase})", self.resolved.label))
                            .fix("Capture a running pod, or the workload that replaces it.")));
                    }
                    let mut current = HashSet::new();
                    over_limit = 0;
                    waiting = 0;
                    for pod in &found {
                        let uid = pod.metadata.uid.clone().unwrap_or_default();
                        current.insert(uid.clone());
                        if !scent_k8s::is_running(pod) {
                            let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
                            if matches!(phase, None | Some("Pending")) && pod.metadata.deletion_timestamp.is_none() {
                                waiting += 1;
                            }
                            // A pod waiting for another try that stopped
                            // running (finished, or terminating on a lost
                            // node) is not tried again.
                            if let Some(state @ PodState::Retry(..)) = pods.get_mut(&uid)
                                && let PodState::Retry(id, _) = std::mem::replace(state, PodState::Done)
                            {
                                self.send(id, vec![Event::End { reason: Some("the pod stopped running".into()) }]).await;
                            }
                            continue;
                        }
                        let (id, starts) = match pods.get(&uid) {
                            Some(PodState::Retry(id, starts)) => (*id, starts + 1),
                            Some(_) => continue,
                            None => {
                                let active = pods.values().filter(|p| !matches!(p, PodState::Done)).count();
                                if active >= self.max_pods {
                                    over_limit += 1;
                                    continue;
                                }
                                next_id += 1;
                                (next_id - 1, 1)
                            }
                        };
                        if starts == 1 {
                        let reference = scent_k8s::pod_ref(pod, &self.resolved.label);
                        let mut events = vec![Event::Source { label: reference.name.clone(), pod: Some(reference.clone()) }];
                        if reference.host_network {
                            events.push(Event::Warning {
                                message: format!("pod {} uses the host network: its traffic mixes with the node's and other host-network pods'", reference.name),
                            });
                        }
                        if self.options.via == scent_k8s::Via::Ephemeral && !warned_ephemeral {
                            warned_ephemeral = true;
                            events.push(Event::Warning {
                                message: "each captured pod keeps a stopped scent ephemeral container in its spec until the pod is replaced (Kubernetes cannot remove ephemeral containers)".into(),
                            });
                        }
                        self.send(id, events).await;
                        }
                        pods.insert(uid.clone(), PodState::Starting(id, starts));
                        let cluster = self.cluster.clone();
                        let options = self.options.clone();
                        let tx = self.main.clone();
                        let pod = pod.clone();
                        let cancel = stop.clone();
                        starting.spawn(async move {
                            let result = cluster.start_probe(&pod, &options, tx, id, cancel).await;
                            (uid, result)
                        });
                    }
                    if over_limit > 0 && !warned_limit {
                        warned_limit = true;
                        self.send(scent_core::store::SESSION, vec![Event::Warning { message: format!("{} has more running pods than --max-pods {}; the others are not captured", self.resolved.label, self.max_pods) }]).await;
                    }
                    let gone: Vec<String> = pods.keys().filter(|uid| !current.contains(*uid)).cloned().collect();
                    for uid in gone {
                        match pods.remove(&uid) {
                            Some(PodState::Attached(id, probe)) => {
                                self.send(id, vec![Event::End { reason: Some("the pod is gone".into()) }]).await;
                                stopping.spawn(probe.stop());
                            }
                            // Its start result stops the probe when it comes.
                            Some(PodState::Starting(id, _) | PodState::Retry(id, _)) => {
                                self.send(id, vec![Event::End { reason: Some("the pod is gone".into()) }]).await;
                            }
                            Some(PodState::Done) | None => {}
                        }
                    }
                }
            }
            let live = pods
                .values()
                .filter(|p| matches!(p, PodState::Attached(..)))
                .count();
            let active = pods
                .values()
                .filter(|p| !matches!(p, PodState::Done))
                .count();
            let _ = status.send(format!("{live} of {} pods attached", active + over_limit));
            // Every running pod was tried and failed: say why now, or the
            // waiting command waits its whole timeout for a generic error.
            if active == 0
                && over_limit == 0
                && waiting == 0
                && let Some(failure) = last_failure.take()
                && let Some(first) = first.take()
            {
                let _ = first.send(Err(failure));
            }
        }
        // Detach every probe. Probes still starting see `stop` and delete
        // what they created.
        for (_, state) in pods.drain() {
            if let PodState::Attached(_, probe) = state {
                stopping.spawn(probe.stop());
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, starting.join_next()).await {
            if let Ok((_, Ok(probe))) = joined {
                stopping.spawn(probe.stop());
            }
        }
        while tokio::time::timeout_at(deadline, stopping.join_next())
            .await
            .is_ok_and(|j| j.is_some())
        {}
    }
}

/// The command-line name of a flag value.
fn name_of(value: impl ValueEnum) -> String {
    value
        .to_possible_value()
        .map(|v| v.get_name().to_owned())
        .unwrap_or_default()
}

pub async fn run(args: K8sArgs, agent: bool) -> Result<u8, Failure> {
    if args.capture.interface.is_some() {
        return Err(Failure::new(
            Code::Invalid,
            "--interface does not apply to `scent k8s`: each probe captures its pod's own interface",
        )
        .fix("Run again without --interface."));
    }
    let target = args
        .target
        .as_deref()
        .map(scent_k8s::parse_target)
        .transpose()?;
    confirm_node_mode(&args, agent)?;
    let cluster =
        Arc::new(Cluster::connect(args.context.as_deref(), args.namespace.as_deref()).await?);
    let resolved = cluster
        .resolve(target.as_ref(), args.selector.as_deref())
        .await?;
    let single = matches!(
        target,
        Some(scent_k8s::Target {
            kind: scent_k8s::WorkloadKind::Pod,
            ..
        })
    );
    let label = format!("{} in {}", resolved.label, cluster.namespace);
    let capture_args = &args.capture;
    let tui = crate::use_tui(agent, capture_args);
    let duration = capture::duration(capture_args, agent);
    let mut session = Session::new(&label, capture_args.save.as_deref())?;

    let mut probe_args = vec![
        "--method".to_owned(),
        name_of(capture_args.method),
        "--syn-timeout".to_owned(),
        capture_args.syn_timeout.to_string(),
    ];
    if capture_args.loopback {
        probe_args.push("--loopback".to_owned());
    }
    let options = ProbeOptions {
        via: match args.via {
            Via::Ephemeral => scent_k8s::Via::Ephemeral,
            Via::Node => scent_k8s::Via::Node,
        },
        image: args
            .image
            .clone()
            .unwrap_or_else(|| scent_k8s::DEFAULT_IMAGE.to_owned()),
        container: args.container.clone(),
        probe_namespace: args.probe_namespace.clone(),
        // The capture's own limit plus a margin; without one, 12 hours.
        max_duration: duration.map_or(Duration::from_secs(12 * 3600), |d| {
            d + first_probe_timeout() + Duration::from_secs(60)
        }),
        args: probe_args,
    };
    let manager = Manager {
        cluster: cluster.clone(),
        resolved,
        options,
        main: session.sender(),
        max_pods: args.max_pods.max(1),
        single,
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let (first_tx, first_rx) = oneshot::channel();
    let (status_tx, status_rx) = watch::channel("starting probes".to_owned());
    let manager = tokio::spawn(manager.run(stop_rx, first_tx, status_tx));

    let mut ended = Ended::Done;
    let mut fatal = None;
    if tui {
        // Never return before the probes are told to stop.
        let shown =
            capture::run_tui(&mut session, capture_args, duration, true, Some(status_rx)).await;
        // A probe that cannot start shows only in the Log view; when none
        // ran, say why after the UI closes instead of "0 destinations".
        let mut first_rx = first_rx;
        let attached = session.store.sources.iter().any(|s| s.info.is_some());
        fatal = match (shown, first_rx.try_recv()) {
            (Err(failure), _) => Some(failure),
            (Ok(()), Ok(Err(failure))) if !attached => Some(failure),
            (Ok(()), Err(oneshot::error::TryRecvError::Empty)) if !attached => Some(
                Failure::new(Code::Kubernetes, "no probe started before the UI closed").fix(
                    "Run with --no-tui to wait for the first probe and see why it fails; check that the cluster can pull the probe image (--image).",
                ),
            ),
            _ => None,
        };
    } else {
        // The duration counts from the first running probe: an image pull
        // must not eat an agent's capture time.
        let progress = !agent && std::io::stderr().is_terminal();
        if progress {
            eprint!("scent: starting probes for {label}…");
        }
        // The manager answers: a running probe, the reason none can start,
        // or its own deadline.
        let first = {
            let interrupt = session::interrupted();
            tokio::pin!(first_rx);
            tokio::pin!(interrupt);
            loop {
                tokio::select! {
                    result = &mut first_rx => break Some(result),
                    Some(batch) = session.rx.recv() => session.apply(batch),
                    // Stopped while waiting: report what there is, like watch.
                    _ = &mut interrupt => break None,
                }
            }
        };
        match first {
            None => ended = Ended::Interrupted,
            Some(Ok(Ok(()))) => {
                ended = session
                    .collect(duration, std::future::pending::<()>(), progress)
                    .await;
                if ended != Ended::Interrupted {
                    session
                        // Probes send every 500 ms, over the network.
                        .linger(capture::linger(capture_args) + Duration::from_secs(1))
                        .await;
                }
            }
            Some(Ok(Err(failure))) => fatal = Some(failure),
            // The manager ended without an answer: scent is stopping.
            Some(Err(_)) => {}
        }
    }
    let _ = stop_tx.send(true);
    let mut manager = manager;
    loop {
        tokio::select! {
            _ = &mut manager => break,
            Some(batch) = session.rx.recv() => session.apply(batch),
        }
    }
    session.drain();
    if let Some(failure) = fatal {
        return Err(failure);
    }
    capture::finish(
        &session,
        capture_args,
        agent,
        tui,
        json!({
            "ended": ended,
            "namespace": cluster.namespace,
            "via": name_of(args.via),
            "pods": session.store.sources.iter().map(|s| json!({
                "pod": s.label,
                "node": s.pod.as_ref().and_then(|p| p.node.clone()),
                "attached": s.info.is_some(),
                "ended": s.ended,
                "drops": s.stats.drops,
            })).collect::<Vec<_>>(),
        }),
    )
}
