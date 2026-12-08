//! Command-line definitions.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};

const ABOUT: &str = "Find every host, address and port that a process, a pod or a workload reaches, or fails to reach.";

const AFTER_HELP: &str = "\
Examples:
  scent                                 watch every process in the terminal UI
  sudo scent run -- ./installer.sh      run a command; print what it reached and what was blocked
  scent run --proxy -- npm install      no root: log the hosts a proxy-aware command asks for
  scent watch --name java -d 2m --format markdown > request.md
  scent k8s deploy/api -n prod          watch every pod of a Deployment
  scent k8s pod/web-0 --via node        capture from the node when ephemeral containers are not allowed

Agents: add --agent (or set SCENT_AGENT=1) and read `scent skill`.
Output: a terminal UI in a terminal; a report when piped or with --format; one JSON envelope with --agent.";

#[derive(Parser, Debug)]
#[command(name = "scent", version, about = ABOUT, after_help = AFTER_HELP, max_term_width = 100)]
pub struct Cli {
    /// Machine mode for coding agents: one JSON envelope on stdout, no prompts,
    /// no terminal UI, a 30 s default duration.
    #[arg(
        long,
        global = true,
        env = "SCENT_AGENT",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    pub agent: bool,

    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub watch: WatchArgs,
}

impl Cli {
    /// Parse, and reject `watch` flags given before another command
    /// (`scent -f json run`), which that command would silently ignore.
    pub fn parse_from_args(argv: &[String]) -> Result<Self, clap::Error> {
        let matches = Self::command().try_get_matches_from(argv)?;
        let cli = Self::from_arg_matches(&matches)?;
        if let Some((name, _)) = matches.subcommand()
            && let Some(flag) = matches.ids().find(|id| {
                id.as_str() != "agent"
                    && matches.value_source(id.as_str())
                        == Some(clap::parser::ValueSource::CommandLine)
            })
        {
            let mut command = Self::command();
            let flag = command
                .get_arguments()
                .find(|a| a.get_id() == flag)
                .and_then(|a| a.get_long())
                .map_or_else(|| flag.to_string(), |long| format!("--{long}"));
            return Err(command.error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("`{flag}` was given before `{name}`; put the flags of `{name}` after it, such as `scent {name} --format json`"),
            ));
        }
        Ok(cli)
    }
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Watch traffic of every process, or of some (--pid, --name). The default command.
    Watch(WatchArgs),
    /// Run a command and record every destination it and its children reach.
    Run(RunArgs),
    /// Watch a pod, or every pod of a Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob or Service.
    #[command(alias = "kube", alias = "kubernetes")]
    K8s(K8sArgs),
    /// Render a recording (--save) as a report, in any format.
    Report(ReportArgs),
    /// Check rights, capture methods and Kubernetes access.
    Doctor(DoctorArgs),
    /// Print an agent skill, list them, or install them for Claude Code, Codex and others.
    Skill(SkillArgs),
    /// Update scent to the newest release (or check with --check).
    Update(UpdateArgs),
    /// Print a shell completion script.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// The capture side of `scent k8s` (runs inside a cluster).
    #[command(hide = true)]
    Probe(ProbeArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Aligned columns.
    Table,
    /// A network access request to paste into a ticket.
    Markdown,
    Csv,
    Json,
    /// One destination per JSON line.
    Ndjson,
    /// host:port/proto lines.
    List,
}

impl From<Format> for scent_core::report::Format {
    fn from(format: Format) -> Self {
        use scent_core::report::Format as F;
        match format {
            Format::Table => F::Table,
            Format::Markdown => F::Markdown,
            Format::Csv => F::Csv,
            Format::Json => F::Json,
            Format::Ndjson => F::Ndjson,
            Format::List => F::List,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Default)]
pub enum Method {
    /// Packets when the rights allow, else socket tables.
    #[default]
    Auto,
    /// Packets only (root, CAP_NET_RAW or Npcap).
    Packets,
    /// Socket tables only: no rights, TCP only, no names.
    Sockets,
}

impl From<Method> for scent_capture::Method {
    fn from(method: Method) -> Self {
        match method {
            Method::Auto => Self::Auto,
            Method::Packets => Self::Packets,
            Method::Sockets => Self::Sockets,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Default)]
pub enum DirectionArg {
    #[default]
    Both,
    Egress,
    Ingress,
}

pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number.parse().map_err(|_| {
        format!("`{text}` is not a duration; use a number with s, m or h, such as 30s, 5m or 1h")
    })?;
    let seconds = match unit {
        "" | "s" => value,
        "ms" => value / 1000.0,
        "m" => value * 60.0,
        "h" => value * 3600.0,
        _ => {
            return Err(format!(
                "`{text}` has an unknown unit `{unit}`; use ms, s, m or h"
            ));
        }
    };
    if !(0.0..=7.0 * 86400.0).contains(&seconds) {
        return Err(format!(
            "`{text}` is out of range; use a duration up to 7 days"
        ));
    }
    Ok(Duration::from_secs_f64(seconds))
}

pub fn parse_syn_timeout(text: &str) -> Result<f64, String> {
    match text.trim().parse::<f64>() {
        Ok(seconds) if (0.2..=120.0).contains(&seconds) => Ok(seconds),
        _ => Err(format!(
            "`{text}` is not a timeout scent accepts; use seconds from 0.2 to 120, such as 3 or 0.5"
        )),
    }
}

/// How a report is written: shared by the capture commands and `report`.
#[derive(Args, Debug, Clone, Default)]
pub struct ReportOpts {
    /// Report format (default: table). With a capture, choosing one turns off the terminal UI.
    #[arg(short = 'f', long, value_enum, help_heading = "Report")]
    pub format: Option<Format>,
    /// Write the report to this file instead of stdout.
    #[arg(short = 'o', long, value_name = "FILE", help_heading = "Report")]
    pub output: Option<PathBuf>,
    /// Which direction to report.
    #[arg(long, value_enum, default_value_t, help_heading = "Report")]
    pub direction: DirectionArg,
    /// Leave out private, loopback and link-local destinations.
    #[arg(long, help_heading = "Report")]
    pub external_only: bool,
    /// Report blocked and partly blocked destinations only.
    #[arg(long, help_heading = "Report")]
    pub only_blocked: bool,
    /// Exit with code 10 when a destination is blocked (for CI).
    #[arg(long, help_heading = "Report")]
    pub fail_on_blocked: bool,
}

impl ReportOpts {
    /// The rows a report keeps; loopback flows only when they were captured
    /// on purpose (`--loopback`, or anything in a recording).
    pub fn filter(&self, loopback: bool) -> scent_core::store::Filter {
        scent_core::store::Filter {
            direction: match self.direction {
                DirectionArg::Both => None,
                DirectionArg::Egress => Some(scent_core::Direction::Egress),
                DirectionArg::Ingress => Some(scent_core::Direction::Ingress),
            },
            external_only: self.external_only,
            only_blocked: self.only_blocked,
            loopback,
        }
    }

    /// 0, or [`EXIT_BLOCKED`] with --fail-on-blocked when something is blocked.
    pub fn exit_code(&self, report: &scent_core::report::Report) -> i32 {
        let blocked = report.summary.blocked + report.summary.partial;
        if self.fail_on_blocked && blocked > 0 {
            EXIT_BLOCKED
        } else {
            0
        }
    }
}

/// The exit code of a capture or report that found blocked destinations
/// (--fail-on-blocked).
pub const EXIT_BLOCKED: i32 = 10;

/// Options shared by every command that captures.
#[derive(Args, Debug, Clone, Default)]
pub struct CaptureArgs {
    /// Stop after this long (30s, 5m, 1h). Without it, stop with Ctrl-C, or for `run` when the command exits (agents: after 30s, or 10m for `run`).
    #[arg(short = 'd', long, value_parser = parse_duration, help_heading = "Capture")]
    pub duration: Option<Duration>,
    /// How to capture.
    #[arg(long, value_enum, default_value_t, help_heading = "Capture")]
    pub method: Method,
    /// Capture on one interface only (name or index).
    #[arg(short = 'i', long, help_heading = "Capture")]
    pub interface: Option<String>,
    /// Keep traffic between local processes (loopback). DNS on loopback is always kept.
    #[arg(long, help_heading = "Capture")]
    pub loopback: bool,
    /// Seconds without an answer before an attempt counts as "no reply".
    #[arg(long, default_value_t = 3.0, value_parser = parse_syn_timeout, help_heading = "Capture")]
    pub syn_timeout: f64,
    /// Also write every event to this file (JSON lines), to render later with `scent report`.
    #[arg(long, value_name = "FILE", help_heading = "Capture")]
    pub save: Option<PathBuf>,

    #[command(flatten)]
    pub report: ReportOpts,
    /// No terminal UI: capture, then print the report.
    #[arg(long, help_heading = "Report")]
    pub no_tui: bool,
}

#[derive(Args, Debug, Clone, Default)]
pub struct WatchArgs {
    /// Keep only this process and its children (repeat for more).
    #[arg(short = 'p', long = "pid", value_name = "PID")]
    pub pids: Vec<u32>,
    /// Keep only processes whose name or command line contains this text (repeat for more).
    #[arg(short = 'n', long = "name", value_name = "TEXT")]
    pub names: Vec<String>,
    /// Do not follow the children of matching processes.
    #[arg(long)]
    pub no_children: bool,
    #[command(flatten)]
    pub capture: CaptureArgs,
}

#[derive(Args, Debug, Clone)]
pub struct RunArgs {
    /// Also start a logging HTTP proxy and point the command at it (HTTPS_PROXY and friends).
    /// Works without root for proxy-aware programs; chains to an existing proxy.
    #[arg(long)]
    pub proxy: bool,
    /// Show the terminal UI while the command runs (its output goes to a log file).
    #[arg(long)]
    pub tui: bool,
    /// Under sudo, run the command as root instead of as the user that ran sudo.
    #[arg(long)]
    pub as_root: bool,
    #[command(flatten)]
    pub capture: CaptureArgs,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Default)]
pub enum Via {
    /// An ephemeral container in each pod: shares the pod network; no node rights.
    #[default]
    Ephemeral,
    /// A privileged pod on each node (hostNetwork, hostPID); for pods that refuse ephemeral containers.
    Node,
}

#[derive(Args, Debug, Clone)]
pub struct K8sArgs {
    /// pod/NAME, deploy/NAME, sts/NAME, ds/NAME, rs/NAME, job/NAME, cronjob/NAME, svc/NAME, or a pod name.
    #[arg(
        value_name = "TARGET",
        required_unless_present = "selector",
        conflicts_with = "selector"
    )]
    pub target: Option<String>,
    /// Select pods by label instead of a target (app=api,tier=web).
    #[arg(short = 'l', long)]
    pub selector: Option<String>,
    #[arg(short = 'n', long)]
    pub namespace: Option<String>,
    /// The kubeconfig context.
    #[arg(long)]
    pub context: Option<String>,
    /// The container to share a process namespace with (default: the first).
    #[arg(short = 'c', long)]
    pub container: Option<String>,
    /// How to reach the pod network.
    #[arg(long, value_enum, default_value_t)]
    pub via: Via,
    /// The probe image (for air-gapped clusters, a mirror of ghcr.io/racetozero/scent).
    #[arg(long, env = "SCENT_IMAGE")]
    pub image: Option<String>,
    /// Namespace for node-mode probe pods (needs a privileged pod security level).
    #[arg(long)]
    pub probe_namespace: Option<String>,
    /// Capture at most this many pods of a workload.
    #[arg(long, default_value_t = 20)]
    pub max_pods: usize,
    /// Allow node mode to create privileged pods without asking (required with --agent).
    #[arg(long)]
    pub yes: bool,
    #[command(flatten)]
    pub capture: CaptureArgs,
}

#[derive(Args, Debug, Clone)]
pub struct ReportArgs {
    /// A file written with --save.
    pub recording: PathBuf,
    #[command(flatten)]
    pub report: ReportOpts,
    /// Open the recording in the terminal UI.
    #[arg(long)]
    pub tui: bool,
}

#[derive(Args, Debug, Clone)]
pub struct UpdateArgs {
    /// Only report whether a newer release exists; change nothing.
    #[arg(long)]
    pub check: bool,
    /// Install this release (such as 0.2.0) instead of the newest one.
    #[arg(long, value_name = "VERSION")]
    pub version: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct DoctorArgs {
    /// Also check Kubernetes access with this context.
    #[arg(long)]
    pub context: Option<String>,
    /// Check Kubernetes access: every permission `scent k8s` needs.
    #[arg(long)]
    pub k8s: bool,
    #[arg(short = 'n', long)]
    pub namespace: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct SkillArgs {
    /// The skill to print (default: scent).
    pub name: Option<String>,
    /// List the skills.
    #[arg(long)]
    pub list: bool,
    /// Write every skill into DIR/<name>/SKILL.md (for example ~/.claude/skills).
    #[arg(long, value_name = "DIR")]
    pub install: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct ProbeArgs {
    #[arg(long, value_enum, default_value_t)]
    pub method: Method,
    /// Node mode: the UID of the pod to capture.
    #[arg(long)]
    pub pod_uid: Option<String>,
    /// Node mode: the pod addresses.
    #[arg(long = "pod-ip")]
    pub pod_ips: Vec<std::net::IpAddr>,
    /// Keep traffic between the pod's own processes (loopback).
    #[arg(long)]
    pub loopback: bool,
    #[arg(long, default_value_t = 3.0, value_parser = parse_syn_timeout)]
    pub syn_timeout: f64,
    /// Stop after this long even if the client stays attached.
    #[arg(long, value_parser = parse_duration, default_value = "12h")]
    pub max_duration: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn agent_is_a_flag_anywhere() {
        for argv in [
            &["scent", "--agent", "k8s", "deploy/x"][..],
            &["scent", "k8s", "deploy/x", "--agent"][..],
            &["scent", "skill", "--agent", "--list"][..],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert!(cli.agent, "{argv:?}");
            assert!(cli.command.is_some(), "{argv:?}");
        }
    }

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration("1.5h"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_duration("45"), Ok(Duration::from_secs(45)));
        assert!(
            parse_duration("5 weeks")
                .unwrap_err()
                .contains("unknown unit")
        );
        assert!(
            parse_duration("abc")
                .unwrap_err()
                .contains("not a duration")
        );
    }

    #[test]
    fn watch_flags_before_another_command_are_rejected() {
        let argv = |s: &str| s.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert!(Cli::parse_from_args(&argv("scent -f json run -- true")).is_err());
        assert!(Cli::parse_from_args(&argv("scent --agent run -- true")).is_ok());
        assert!(Cli::parse_from_args(&argv("scent -f json -d 1s")).is_ok());
    }

    #[test]
    fn syn_timeouts_outside_the_range_are_rejected() {
        assert_eq!(parse_syn_timeout("0.5"), Ok(0.5));
        for bad in ["nan", "inf", "-2", "0.1", "121", "x"] {
            assert!(parse_syn_timeout(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn run_takes_the_command_after_dashes() {
        let cli = Cli::try_parse_from([
            "scent",
            "run",
            "--proxy",
            "-d",
            "10s",
            "--",
            "curl",
            "-s",
            "https://x",
        ])
        .unwrap();
        let Some(Command::Run(run)) = cli.command else {
            panic!()
        };
        assert!(run.proxy);
        assert_eq!(run.command, ["curl", "-s", "https://x"]);
        assert_eq!(run.capture.duration, Some(Duration::from_secs(10)));
    }
}
