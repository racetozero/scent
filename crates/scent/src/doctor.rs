//! `scent doctor`: what this machine (and cluster) lets scent do.

use serde::Serialize;
use serde_json::json;

use crate::cli::DoctorArgs;
use crate::output::{self, Code, Failure};

#[derive(Serialize)]
struct Check {
    name: String,
    ok: bool,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<String>,
}

fn check(name: &str, ok: bool, detail: impl Into<String>, fix: Option<&str>) -> Check {
    Check {
        name: name.to_owned(),
        ok,
        detail: detail.into(),
        fix: if ok { None } else { fix.map(str::to_owned) },
    }
}

pub async fn run(args: DoctorArgs, agent: bool) -> Result<i32, Failure> {
    let mut checks = Vec::new();
    checks.push(check(
        "platform",
        true,
        format!(
            "scent {} on {} {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        None,
    ));
    let elevated = scent_capture::privilege::is_elevated();
    checks.push(check(
        "rights",
        elevated,
        if elevated { "running as root / Administrator" } else { "running as a normal user" },
        Some("Packet capture needs root (sudo), CAP_NET_RAW on Linux, or Administrator with Npcap on Windows. Without it scent reads socket tables."),
    ));

    // Try the packet backend for real, then stop it at once.
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let options = scent_capture::Options {
        method: scent_capture::Method::Packets,
        ..scent_capture::Options::default()
    };
    match scent_capture::start(options, scent_capture::Sender::new(tx, 0)) {
        Ok(mut capture) => {
            let backend = capture.info.backend.clone();
            // Nobody reads the events: close the channel first, so a capture
            // thread blocked on a full channel ends instead of hanging the join.
            drop(rx);
            tokio::task::spawn_blocking(move || capture.stop())
                .await
                .ok();
            checks.push(check(
                "packets",
                true,
                format!(
                    "{backend}: host names from DNS and TLS, refusals, resets and drops are visible"
                ),
                None,
            ));
        }
        Err(error) => checks.push(Check {
            name: "packets".into(),
            ok: false,
            detail: error.to_string(),
            fix: Some(error.fix().map(str::to_owned).unwrap_or_else(|| {
                "Use --method sockets, or `scent run --proxy` for proxy-aware programs.".into()
            })),
        }),
    }

    let mut table = scent_capture::sockets::Table::new(None, None);
    let socks = table.refresh().unwrap_or_default();
    let owned = socks.iter().filter(|s| !s.pids.is_empty()).count();
    checks.push(check(
        "sockets",
        !socks.is_empty(),
        format!(
            "{} sockets visible, {owned} with a known process",
            socks.len()
        ),
        Some("The socket table is not readable here."),
    ));
    let mut procs = scent_capture::procs::Procs::new();
    let me = procs.get(std::process::id());
    checks.push(check(
        "processes",
        me.is_some(),
        me.map(|p| format!("process table readable (this is {})", p.name))
            .unwrap_or_else(|| "cannot read the process table".into()),
        Some("Process names will be missing; flows still show addresses."),
    ));

    if args.k8s || args.context.is_some() {
        match scent_k8s::Cluster::connect(args.context.as_deref(), args.namespace.as_deref()).await
        {
            Ok(cluster) => {
                match cluster.version().await {
                    Ok(version) => checks.push(check(
                        "cluster",
                        true,
                        format!("API server {version}, namespace {}", cluster.namespace),
                        None,
                    )),
                    Err(e) => checks.push(check("cluster", false, e.to_string(), e.fix.as_deref())),
                }
                for (verb, group, resource, sub, why) in scent_k8s::PERMISSIONS {
                    let group_prefix = if group.is_empty() {
                        String::new()
                    } else {
                        format!("{group}/")
                    };
                    let name = format!(
                        "k8s {verb} {group_prefix}{resource}{}",
                        sub.map(|s| format!("/{s}")).unwrap_or_default()
                    );
                    match cluster.can_i(verb, group, resource, sub).await {
                        Ok(ok) => checks.push(check(
                            &name,
                            ok,
                            format!("needed to {why}"),
                            Some("Ask a cluster admin for this permission in the namespace, or use the other --via mode."),
                        )),
                        Err(e) => checks.push(check(&name, false, e.to_string(), e.fix.as_deref())),
                    }
                }
            }
            Err(e) => checks.push(check("cluster", false, e.to_string(), e.fix.as_deref())),
        }
    }

    // Rights and packets only say what scent falls back from; the socket and
    // process tables, and Kubernetes access when asked, are what it needs.
    let needed_failure = checks
        .iter()
        .filter(|c| !c.ok && !matches!(c.name.as_str(), "rights" | "packets"))
        .map(|c| {
            if c.name == "cluster" || c.name.starts_with("k8s") {
                Code::Kubernetes
            } else {
                Code::Permission
            }
        })
        .next();
    let code = needed_failure.map_or(0, Code::exit);
    if agent {
        let ok = checks.iter().all(|c| c.ok);
        output::print_envelope(
            json!({ "checks": checks }),
            json!({ "all_ok": ok, "ready": needed_failure.is_none(), "exit_code": code }),
        );
    } else {
        for c in &checks {
            println!(
                "{} {:<34} {}",
                if c.ok { "✔" } else { "✘" },
                c.name,
                c.detail
            );
            if let Some(fix) = &c.fix {
                println!("  {:<34} fix: {fix}", "");
            }
        }
    }
    Ok(code)
}
