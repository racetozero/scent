//! scent: find every host, address and port that a process, a pod or a
//! workload reaches, or fails to reach, and hand the firewall team the list.

mod capture;
mod cli;
mod doctor;
mod k8s;
mod output;
mod probe;
mod session;
mod skill;
mod update;

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::CommandFactory;

use cli::{Cli, Command};
use output::{Code, Failure};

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
            // Help and version go to stdout and are not errors.
            if !error.use_stderr() {
                let _ = error.print();
                return ExitCode::SUCCESS;
            }
            // Agent mode decides how even argument errors are printed; read
            // `--agent` and SCENT_AGENT the way the parser does.
            let agent = Cli::command()
                .ignore_errors(true)
                .try_get_matches_from(&argv)
                .is_ok_and(|m| m.get_flag("agent"));
            let failure = Failure::new(Code::Invalid, error.to_string().trim().to_owned())
                .fix("Run `scent --help` or `scent skill` for the commands and flags.");
            if agent {
                output::print_failure(true, &failure);
            } else {
                let _ = error.print();
            }
            return exit(Code::Invalid.exit());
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
            return exit(Code::Internal.exit());
        }
    };
    let code = runtime.block_on(dispatch(cli));
    let code = match code {
        Ok(code) => code,
        Err(failure) => {
            output::print_failure(agent, &failure);
            failure.code.exit()
        }
    };
    // Capture threads blocked in a system call end with the process.
    runtime.shutdown_timeout(std::time::Duration::from_millis(200));
    exit(code)
}

fn exit(code: i32) -> ExitCode {
    // Every code scent returns is 0 to 10.
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

async fn dispatch(cli: Cli) -> Result<i32, Failure> {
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
