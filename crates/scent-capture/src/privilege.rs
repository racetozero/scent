//! Rights checks, the user to run a traced command as under sudo, and how to
//! stop that command.

/// The process runs as root (or Administrator, where scent can tell).
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        nix::unistd::geteuid().is_root()
    }
    #[cfg(not(unix))]
    {
        // `net session` succeeds only in an elevated prompt.
        std::process::Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// Ask a traced command to stop (SIGTERM), or force it (SIGKILL); with
/// `group`, every process in its process group too. Under sudo the command is
/// `sudo`, which passes SIGTERM on but cannot pass SIGKILL on, so the group
/// is what reaches the real program. A process already gone is no error.
#[cfg(unix)]
pub fn signal_command(pid: u32, group: bool, force: bool) {
    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;
    let signal = if force {
        Signal::SIGKILL
    } else {
        Signal::SIGTERM
    };
    let Ok(raw) = i32::try_from(pid) else { return };
    let pid = Pid::from_raw(raw);
    let _ = if group {
        killpg(pid, signal)
    } else {
        kill(pid, signal)
    };
}

/// The user that ran `sudo scent ...`: a traced command runs as that user, not
/// as root, so it behaves (and fails) as it would without scent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SudoUser {
    pub uid: u32,
    pub gid: u32,
    pub name: Option<String>,
    pub home: Option<String>,
}

pub fn sudo_user() -> Option<SudoUser> {
    // SUDO_UID can be inherited by a shell that is no longer root (`sudo -s`
    // then `su user`); only a root scent can hand the command back.
    if !is_elevated() {
        return None;
    }
    let uid = std::env::var("SUDO_UID").ok()?.parse().ok()?;
    let gid = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    if uid == 0 {
        return None;
    }
    let name = std::env::var("SUDO_USER").ok();
    #[cfg(unix)]
    let home = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.dir.to_string_lossy().into_owned());
    #[cfg(not(unix))]
    let home = None;
    Some(SudoUser {
        uid,
        gid,
        name,
        home,
    })
}
