//! The process table: names, parents and command lines, so flows can show a
//! process and a scope can follow children.

use std::collections::HashMap;

use scent_core::event::ProcInfo;

/// Keep command lines short: they travel with every process event.
const CMD_LIMIT: usize = 400;

fn clip(mut text: String) -> String {
    if text.len() > CMD_LIMIT {
        let mut end = CMD_LIMIT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

/// The container a process runs in, from its cgroup path: a 64-hex
/// container ID (shortened to 12) or a Kubernetes pod UID.
pub fn container_from_cgroup(text: &str) -> Option<String> {
    for line in text.lines() {
        let path = line.rsplit(':').next().unwrap_or(line);
        for part in path.rsplit('/') {
            let part = part.trim_end_matches(".scope");
            let id = part.rsplit(['-', ':']).next().unwrap_or(part);
            if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(id[..12].to_owned());
            }
        }
    }
    None
}

/// The Kubernetes pod UID in a cgroup path (`pod<uid>` with dashes or
/// underscores), lower case with dashes.
pub fn pod_uid_from_cgroup(text: &str) -> Option<String> {
    let at = text.find("pod")?;
    let rest = &text[at + 3..];
    let uid: String = rest
        .chars()
        .take(36)
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    let ok = uid.len() == 36
        && uid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if ok {
        Some(uid)
    } else {
        pod_uid_from_cgroup(rest)
    }
}

/// The pids under `/proc` (none where there is no procfs).
pub(crate) fn proc_pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .map(|dir| {
            dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Node mode: the processes of the pod with this UID, from their cgroups,
/// oldest first: the first is the pod's sandbox (pause) process, which holds
/// its network namespace as long as the pod lives. Start time, not pid order:
/// pids wrap around.
pub fn pod_pids(uid: &str) -> Vec<u32> {
    let wanted = uid.to_ascii_lowercase();
    let mut pids = Vec::new();
    for pid in proc_pids() {
        let Ok(cgroup) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
            continue;
        };
        if pod_uid_from_cgroup(&cgroup).as_deref() == Some(wanted.as_str()) {
            pids.push(pid);
        }
    }
    #[cfg(target_os = "linux")]
    // Cached: a process that exits mid-sort must not change its key.
    pids.sort_by_cached_key(|&pid| {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| imp::parse_stat(&stat))
            .map_or(u64::MAX, |(_, _, start)| start)
    });
    pids
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;

    /// The parent and start time from `/proc/<pid>/stat`. The name sits in
    /// parentheses and may hold spaces or parentheses itself.
    pub(crate) fn parse_stat(text: &str) -> Option<(String, u32, u64)> {
        let open = text.find('(')?;
        let close = text.rfind(')')?;
        let name = text.get(open + 1..close)?.to_owned();
        let mut fields = text.get(close + 2..)?.split_ascii_whitespace();
        let ppid = fields.nth(1)?.parse().ok()?;
        let start = fields.nth(17)?.parse().ok()?;
        Some((name, ppid, start))
    }

    pub fn read(pid: u32) -> Option<(ProcInfo, u64)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (name, ppid, start) = parse_stat(&stat)?;
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|raw| {
                let text = String::from_utf8_lossy(&raw).replace('\0', " ");
                clip(text.trim_end().to_owned())
            })
            .unwrap_or_default();
        let user = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| {
                let line = status.lines().find(|l| l.starts_with("Uid:"))?;
                let uid: u32 = line.split_ascii_whitespace().nth(1)?.parse().ok()?;
                let name = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map(|u| u.name);
                Some(name.unwrap_or_else(|| uid.to_string()))
            });
        let container = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|c| container_from_cgroup(&c));
        Some((
            ProcInfo {
                pid,
                ppid: (ppid != 0).then_some(ppid),
                name,
                cmd,
                user,
                container,
            },
            start,
        ))
    }

    pub struct Procs {
        known: HashMap<u32, u64>,
    }

    impl Procs {
        pub fn new() -> Self {
            Self {
                known: HashMap::new(),
            }
        }

        /// New or replaced processes since the last call.
        pub fn refresh(&mut self, only: Option<&[u32]>) -> Vec<ProcInfo> {
            let pids = only.map_or_else(super::proc_pids, <[u32]>::to_vec);
            let mut fresh = Vec::new();
            let mut alive = HashMap::with_capacity(pids.len());
            for pid in pids {
                // Read stat first: cheap, and enough to detect a reused pid.
                let start = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|s| parse_stat(&s))
                    .map(|(_, _, start)| start);
                let Some(start) = start else { continue };
                if self.known.get(&pid) != Some(&start)
                    && let Some((info, start)) = read(pid)
                {
                    alive.insert(pid, start);
                    fresh.push(info);
                    continue;
                }
                alive.insert(pid, start);
            }
            self.known = alive;
            fresh
        }

        /// The process, unless it was already reported with this start time:
        /// a reused pid is reported again, the same process once.
        pub fn get(&mut self, pid: u32) -> Option<ProcInfo> {
            let start = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| parse_stat(&s))
                .map(|(_, _, start)| start)?;
            if self.known.get(&pid) == Some(&start) {
                return None;
            }
            let (info, start) = read(pid)?;
            self.known.insert(pid, start);
            Some(info)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    pub struct Procs {
        /// `None` when the platform refused process information.
        system: Option<System>,
        known: HashMap<u32, u64>,
    }

    fn info(pid: u32, process: &sysinfo::Process) -> ProcInfo {
        let cmd: Vec<String> = process
            .cmd()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        ProcInfo {
            pid,
            ppid: process.parent().map(|p| p.as_u32()),
            name: process.name().to_string_lossy().into_owned(),
            cmd: clip(cmd.join(" ")),
            user: None,
            container: None,
        }
    }

    impl Procs {
        pub fn new() -> Self {
            Self {
                system: System::new().ok(),
                known: HashMap::new(),
            }
        }

        fn kind() -> ProcessRefreshKind {
            ProcessRefreshKind::nothing().with_cmd(UpdateKind::OnlyIfNotSet)
        }

        pub fn refresh(&mut self, only: Option<&[u32]>) -> Vec<ProcInfo> {
            let pids: Vec<Pid>;
            let which = match only {
                Some(list) => {
                    pids = list.iter().map(|&p| Pid::from_u32(p)).collect();
                    ProcessesToUpdate::Some(&pids)
                }
                None => ProcessesToUpdate::All,
            };
            let Some(system) = self.system.as_mut() else {
                return Vec::new();
            };
            system.refresh_processes_specifics(which, true, Self::kind());
            let mut fresh = Vec::new();
            let mut alive = HashMap::with_capacity(system.processes().len());
            for (pid, process) in system.processes() {
                let pid = pid.as_u32();
                let start = process.start_time();
                if self.known.get(&pid) != Some(&start) {
                    fresh.push(info(pid, process));
                }
                alive.insert(pid, start);
            }
            self.known = alive;
            fresh
        }

        /// The process, unless it was already reported with this start time:
        /// a reused pid is reported again, the same process once.
        pub fn get(&mut self, pid: u32) -> Option<ProcInfo> {
            let id = Pid::from_u32(pid);
            let system = self.system.as_mut()?;
            system.refresh_processes_specifics(ProcessesToUpdate::Some(&[id]), false, Self::kind());
            let process = system.process(id)?;
            let start = process.start_time();
            if self.known.insert(pid, start) == Some(start) {
                return None;
            }
            Some(info(pid, process))
        }
    }
}

pub use imp::Procs;

impl Default for Procs {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// cgroup text is read from every process: any text is safe, and an
        /// embedded container ID or pod UID is found.
        #[test]
        fn cgroup_paths_never_panic_and_ids_are_found(
            noise in "[a-z0-9:/._-]{0,80}",
            id in "[0-9a-f]{64}",
            uid in "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        ) {
            let _ = container_from_cgroup(&noise);
            let _ = pod_uid_from_cgroup(&noise);
            let docker = format!("0::/system.slice/docker-{id}.scope");
            prop_assert_eq!(container_from_cgroup(&docker), Some(id[..12].to_owned()));
            let pod = format!("0::/kubepods.slice/kubepods-pod{}.slice", uid.replace('-', "_"));
            prop_assert_eq!(pod_uid_from_cgroup(&pod), Some(uid));
        }

        #[test]
        fn any_text_is_safe(text in "(?s).{0,200}") {
            let _ = container_from_cgroup(&text);
            let _ = pod_uid_from_cgroup(&text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_containers_and_pods_in_cgroup_paths() {
        let docker = "0::/system.slice/docker-4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c.scope\n";
        assert_eq!(
            container_from_cgroup(docker).as_deref(),
            Some("4f1c2d3e4f5a")
        );
        let k8s = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1b2c3d4e_5f6a_7b8c_9d0e_1f2a3b4c5d6e.slice/cri-containerd-aaaabbbbccccddddeeeeffff00001111222233334444555566667777888899990000.scope";
        assert_eq!(
            pod_uid_from_cgroup(k8s).as_deref(),
            Some("1b2c3d4e-5f6a-7b8c-9d0e-1f2a3b4c5d6e")
        );
        assert!(pod_uid_from_cgroup("0::/user.slice").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_stat_with_odd_names() {
        let stat = "1234 (my (odd) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 10";
        let (name, ppid, start) = imp::parse_stat(stat).unwrap();
        assert_eq!((name.as_str(), ppid, start), ("my (odd) proc", 1, 98765));
    }

    #[test]
    fn this_process_is_in_the_table() {
        let mut procs = Procs::new();
        let me = std::process::id();
        let info = procs.get(me).expect("own process");
        assert_eq!(info.pid, me);
        assert!(!info.name.is_empty());
    }
}
