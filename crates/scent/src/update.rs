//! `scent update`: replace this binary with the newest release (or a chosen
//! one), the way the installers would, or only report what is available.
//!
//! The release's own installer (install.sh or install.ps1, from the release
//! tag) downloads and checks the archive into a staging folder; scent then
//! replaces itself with the staged binary. Homebrew installs are left to
//! Homebrew, and SCENT_SELF_UPDATE_COMMAND overrides everything (for package
//! managers scent does not know).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;

use crate::cli::UpdateArgs;
use crate::output::{self, Code, Failure};

const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// `owner/name` of the GitHub repository releases come from.
fn repository() -> String {
    std::env::var("SCENT_REPOSITORY").unwrap_or_else(|_| {
        env!("CARGO_PKG_REPOSITORY")
            .trim_start_matches("https://github.com/")
            .to_owned()
    })
}

/// `1.2.3` or `1.2.3-rc.1` as comparable parts; a pre-release sorts before
/// its release.
fn version_key(text: &str) -> Option<(u64, u64, u64, bool, String)> {
    let text = text.trim().trim_start_matches('v');
    let (core, pre) = text.split_once('-').unwrap_or((text, ""));
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let key = (
        parts.next()??,
        parts.next()??,
        parts.next()??,
        pre.is_empty(),
        pre.to_owned(),
    );
    parts.next().is_none().then_some(key)
}

fn newer(candidate: &str, current: &str) -> bool {
    matches!((version_key(candidate), version_key(current)), (Some(a), Some(b)) if a > b)
}

fn curl(url: &str) -> Result<Vec<u8>, Failure> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "30",
            "-H",
            "Accept: application/vnd.github+json",
            url,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            Failure::new(
                Code::Unsupported,
                format!("cannot run curl to reach GitHub: {e}"),
            )
            .fix("Install curl, or update with the installer from the release page.")
        })?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        if error.contains("404") {
            return Err(Failure::new(
                Code::NotFound,
                format!("{url} does not exist: {} has no such release", repository()),
            )
            .fix("Check the version, or set SCENT_REPOSITORY when releases come from a fork."));
        }
        return Err(Failure::new(
            Code::Internal,
            format!("cannot download {url}: {}", error.trim()),
        )
        .fix("Check the network and proxy settings, then run `scent update` again."));
    }
    Ok(output.stdout)
}

fn latest() -> Result<String, Failure> {
    let url = format!(
        "https://api.github.com/repos/{}/releases/latest",
        repository()
    );
    let body: serde_json::Value = serde_json::from_slice(&curl(&url)?).map_err(|e| {
        Failure::new(
            Code::Internal,
            format!("GitHub answered something that is not JSON: {e}"),
        )
    })?;
    body["tag_name"]
        .as_str()
        .map(|tag| tag.trim_start_matches('v').to_owned())
        .ok_or_else(|| Failure::new(Code::Internal, "the newest GitHub release has no tag"))
}

/// The Homebrew formula owns this binary (it lives in a Cellar).
fn homebrew(exe: &Path) -> bool {
    exe.components().any(|c| c.as_os_str() == "Cellar")
}

fn staging() -> Result<PathBuf, Failure> {
    let dir = std::env::temp_dir().join(format!("scent-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).map_err(|e| {
        Failure::new(
            Code::Internal,
            format!("cannot create {}: {e}", dir.display()),
        )
        .fix("Set TMPDIR to a writable folder.")
    })?;
    Ok(dir)
}

/// Run the release's own installer for `version` into `into`.
fn install(version: &str, into: &Path, agent: bool) -> Result<PathBuf, Failure> {
    let (script, file) = if cfg!(windows) {
        ("install.ps1", "install.ps1")
    } else {
        ("install.sh", "install.sh")
    };
    let url = format!(
        "https://raw.githubusercontent.com/{}/v{version}/{script}",
        repository()
    );
    let path = into.join(file);
    std::fs::write(&path, curl(&url)?).map_err(|e| {
        Failure::new(
            Code::Internal,
            format!("cannot write {}: {e}", path.display()),
        )
    })?;
    let bin = into.join("bin");
    let mut command = if cfg!(windows) {
        let mut c = Command::new("powershell.exe");
        c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&path);
        c
    } else {
        let mut c = Command::new("/bin/sh");
        c.arg(&path);
        c
    };
    command
        .env("SCENT_VERSION", format!("v{version}"))
        .env("SCENT_INSTALL_DIR", &bin)
        .env("SCENT_REPOSITORY", repository())
        .current_dir(into)
        .stdin(Stdio::null());
    // An agent reads one JSON line on stdout: keep the installer's text off it.
    let output = if agent {
        command.output()
    } else {
        command
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
    }
    .map_err(|e| Failure::new(Code::Internal, format!("cannot run the installer: {e}")))?;
    if !output.status.success() {
        return Err(Failure::new(
            Code::Internal,
            format!(
                "the installer for {version} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        )
        .fix("Run the installer by hand from the release page, or try again later."));
    }
    let staged = bin.join(if cfg!(windows) { "scent.exe" } else { "scent" });
    staged.is_file().then_some(staged.clone()).ok_or_else(|| {
        Failure::new(
            Code::Internal,
            format!("the installer left no binary at {}", staged.display()),
        )
    })
}

pub async fn run(args: UpdateArgs, agent: bool) -> Result<i32, Failure> {
    tokio::task::spawn_blocking(move || update(args, agent))
        .await
        .map_err(|e| Failure::new(Code::Internal, format!("the update stopped: {e}")))?
}

fn update(args: UpdateArgs, agent: bool) -> Result<i32, Failure> {
    let target = match &args.version {
        Some(version) => {
            version_key(version).ok_or_else(|| {
                Failure::new(Code::Invalid, format!("`{version}` is not a version"))
                    .fix("Give a release version such as 0.2.0.")
            })?;
            version.trim_start_matches('v').to_owned()
        }
        None => latest()?,
    };
    let available = args.version.is_some() || newer(&target, CURRENT);
    if args.check || !available {
        if agent {
            output::print_envelope(
                json!({ "current": CURRENT, "latest": target, "update_available": newer(&target, CURRENT) }),
                serde_json::Value::Null,
            );
        } else if newer(&target, CURRENT) {
            println!("scent {target} is available (this is {CURRENT}). Run `scent update`.");
        } else {
            println!("scent {CURRENT} is the newest release.");
        }
        return Ok(0);
    }
    if let Ok(command) = std::env::var("SCENT_SELF_UPDATE_COMMAND") {
        let words: Vec<String> = command
            .split_whitespace()
            .map(|w| w.replace("{version}", &target))
            .collect();
        let Some((program, rest)) = words.split_first() else {
            return Err(
                Failure::new(Code::Invalid, "SCENT_SELF_UPDATE_COMMAND is empty")
                    .fix("Set it to the command that updates scent, or unset it."),
            );
        };
        let status = Command::new(program)
            .args(rest)
            .status()
            .map_err(|e| Failure::new(Code::Internal, format!("cannot run `{program}`: {e}")))?;
        if !status.success() {
            return Err(Failure::new(
                Code::Internal,
                format!("`{command}` failed ({status})"),
            ));
        }
    } else {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| Failure::new(Code::Internal, format!("cannot find this binary: {e}")))?;
        if homebrew(&exe) {
            return Err(
                Failure::new(Code::Unsupported, "Homebrew installed this scent")
                    .fix("Run `brew upgrade racetozero/tap/scent`."),
            );
        }
        if cfg!(debug_assertions) {
            return Err(
                Failure::new(Code::Unsupported, "this is a development build of scent").fix(
                    "Build the new version from source, or install a release with the installer.",
                ),
            );
        }
        if !agent {
            eprintln!("Updating scent from {CURRENT} to {target}…");
        }
        let dir = staging()?;
        let result = install(&target, &dir, agent).and_then(|staged| {
            self_replace::self_replace(&staged).map_err(|e| {
                Failure::new(
                    Code::Internal,
                    format!("cannot replace {}: {e}", exe.display()),
                )
                .fix("Check that you can write to that folder, or reinstall with the installer.")
            })
        });
        let _ = std::fs::remove_dir_all(&dir);
        result?;
    }
    if agent {
        output::print_envelope(
            json!({ "previous": CURRENT, "version": target, "updated": true }),
            serde_json::Value::Null,
        );
    } else {
        println!("Updated scent from {CURRENT} to {target}.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_like_releases() {
        assert!(newer("0.2.0", "0.1.9"));
        assert!(newer("v1.0.0", "0.99.0"));
        assert!(newer("0.2.0", "0.2.0-rc.1"));
        assert!(!newer("0.2.0-rc.1", "0.2.0"));
        assert!(!newer("0.1.0", "0.1.0"));
        assert!(!newer("garbage", "0.1.0"));
        assert!(version_key("1.2").is_none());
    }

    #[test]
    fn homebrew_installs_are_recognized() {
        assert!(homebrew(Path::new(
            "/opt/homebrew/Cellar/scent/0.1.0/bin/scent"
        )));
        assert!(!homebrew(Path::new("/Users/me/.local/bin/scent")));
    }
}
