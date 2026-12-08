//! scent: find every host, address and port that a process, a pod or a
//! workload reaches, or fails to reach, and hand the firewall team the list.

mod capture;
mod cli;
mod doctor;
mod k8s;
mod output;
mod probe;
#[cfg(test)]
mod regressions;
mod session;
mod skill;
mod update;

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::CommandFactory;

use cli::{Cli, Command};
use output::{Code, Failure};

/// Every subcommand, as the envelope names it (`watch` is the default).
const COMMANDS: [&str; 9] = [
    "watch",
    "run",
    "k8s",
    "report",
    "doctor",
    "skill",
    "completions",
    "update",
    "probe",
];

/// The arguments before `--` (the rest belong to the traced command).
fn own_args(argv: &[String]) -> &[String] {
    let args = argv.get(1..).unwrap_or_default();
    args.iter()
        .position(|a| a == "--")
        .map_or(args, |end| &args[..end])
}

/// Agent mode when the arguments do not parse, so even that error is an
/// envelope: `--agent` anywhere, or SCENT_AGENT set to a true value (clap's
/// falsey values otherwise).
fn agent_mode(argv: &[String]) -> bool {
    own_args(argv).iter().any(|a| a == "--agent")
        || std::env::var("SCENT_AGENT").is_ok_and(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "" | "0" | "n" | "no" | "f" | "false" | "off"
            )
        })
}

/// The command the arguments name when they do not parse (aliases too).
fn command_of(argv: &[String]) -> &'static str {
    let cli = Cli::command();
    own_args(argv)
        .iter()
        .filter(|a| !a.starts_with('-'))
        .find_map(|a| {
            let name = cli.find_subcommand(a)?.get_name();
            COMMANDS.iter().find(|c| **c == name).copied()
        })
        .unwrap_or("watch")
}

fn command_name(command: &Option<Command>) -> &'static str {
    match command {
        None | Some(Command::Watch(_)) => "watch",
        Some(Command::Run(_)) => "run",
        Some(Command::K8s(_)) => "k8s",
        Some(Command::Report(_)) => "report",
        Some(Command::Doctor(_)) => "doctor",
        Some(Command::Skill(_)) => "skill",
        Some(Command::Completions { .. }) => "completions",
        Some(Command::Update(_)) => "update",
        Some(Command::Probe(_)) => "probe",
    }
}

// main returns its code instead of calling `std::process::exit`: on Windows
// that is `ExitProcess`, which skips the C runtime's exit handlers (and with
// them the PGO profile write of the training build).
fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    let cli = match Cli::parse_from_args(&argv) {
        Ok(cli) => cli,
        Err(error) => {
            let agent = agent_mode(&argv);
            output::set_command(command_of(&argv));
            // Help and version go to stdout and are not errors.
            if !error.use_stderr() {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            // The first paragraph, without clap's "error:" and usage block.
            let text = error.to_string();
            let message = text.split("\n\n").next().unwrap_or(&text);
            let message = message.trim().trim_start_matches("error: ").to_owned();
            let failure = Failure::new(Code::Invalid, message)
                .fix("Run `scent --help` or `scent skill` for the commands and flags.");
            if agent {
                output::print_failure(true, &failure);
            } else {
                let _ = error.print();
            }
            return ExitCode::from(Code::Invalid.exit());
        }
    };
    let agent = cli.agent;
    output::set_command(command_name(&cli.command));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            output::print_failure(
                agent,
                &Failure::new(Code::Internal, format!("cannot start the runtime: {error}")),
            );
            return ExitCode::from(Code::Internal.exit());
        }
    };
    let code = match runtime.block_on(dispatch(cli)) {
        Ok(code) => code,
        Err(failure) => {
            output::print_failure(agent, &failure);
            failure.code.exit()
        }
    };
    // Capture threads blocked in a system call end with the process.
    runtime.shutdown_timeout(std::time::Duration::from_millis(200));
    ExitCode::from(code)
}

async fn dispatch(cli: Cli) -> Result<u8, Failure> {
    let agent = cli.agent;
    match cli.command {
        None => capture::watch(cli.watch, agent).await,
        Some(Command::Watch(args)) => capture::watch(args, agent).await,
        Some(Command::Run(args)) => capture::run(args, agent).await,
        Some(Command::K8s(args)) => k8s::run(args, agent).await,
        Some(Command::Report(args)) => capture::report(args, agent).await,
        Some(Command::Doctor(args)) => doctor::run(args, agent).await,
        Some(Command::Skill(args)) => skill::run(args, agent),
        Some(Command::Completions { shell }) => {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "scent", &mut script);
            let script = String::from_utf8_lossy(&script);
            if agent {
                output::print_envelope(
                    serde_json::json!({ "shell": shell.to_string(), "script": script }),
                    serde_json::Value::Null,
                );
            } else {
                print!("{script}");
            }
            Ok(0)
        }
        Some(Command::Update(args)) => update::run(args, agent).await,
        Some(Command::Probe(args)) => probe::run(args).await,
    }
}

/// The terminal UI runs only for a person at a terminal who asked for no
/// particular output.
pub fn use_tui(agent: bool, capture: &cli::CaptureArgs) -> bool {
    !agent
        && !capture.no_tui
        && capture.report.format.is_none()
        && capture.report.output.is_none()
        && std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn every_subcommand_has_an_envelope_name() {
        let mut names: Vec<_> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        names.sort();
        let mut known = COMMANDS.map(str::to_owned).to_vec();
        known.sort();
        assert_eq!(names, known);
    }

    #[test]
    fn agent_mode_and_command_are_read_without_parsing() {
        // A bad flag before --agent: clap stops at the first error.
        assert!(agent_mode(&argv("scent watch --nope --agent")));
        assert_eq!(
            command_of(&argv("scent --agent run --bogus -- curl")),
            "run"
        );
        // After `--`, words belong to the traced command.
        assert!(!agent_mode(&argv("scent run -- tool --agent")));
        assert_eq!(command_of(&argv("scent run -- scent k8s")), "run");
        assert_eq!(command_of(&argv("scent -n curl")), "watch");
        assert_eq!(command_of(&argv("scent --agent kube --bad")), "k8s");
    }
}
