# Changelog

## Unreleased

- Formal verification: Spock models of probe cleanup, process attribution and capture shutdown; a trace check of the flow tracker against its spec; Lean 4 proofs of the flow outcome, verdict, sequence wraparound and address rules, tied to the Rust code by a differential test (`just verify`, docs/formal-verification.md).
- Fixed: a process read for one connection was given to every connection sharing its local port. Owners now match by both ends.
- Fixed: `scent k8s --via node` could leave privileged probe pods behind (stop deadline, UI failure, exit, crash). Node probes are now Jobs that Kubernetes deletes once they finish, and scent always stops and awaits its probes.
- Fixed: an answered UDP flow became `refused` after a later ICMP error.
- Fixed: `scent doctor` could hang joining a capture whose channel was full.
- Fixed: one packet whose IPv4 header claimed more bytes than were captured stopped the capture thread (a panic in `clamp`). Found by a Lean proof attempt.
- Fixed: a refused flow whose port was used again before the next flush was never reported, and the new flow was sent twice.
- Fixed: when every probe of a workload failed, `scent k8s` waited 180 s and printed a generic error; it now stops with the real reason. Failed pods no longer take --max-pods room from healthy ones.
- `doctor --k8s` checks `create`/`delete` on jobs instead of pods.
- Fixed: `--only-blocked` showed a partly blocked destination as blocked, with only its failed attempts. It now keeps whole destinations whose verdict is blocked or partial.
- Fixed: on a shared CDN address with many names, the newest DNS answer was dropped, so a flow got an old name.
- Fixed: a reused pid kept the scope answer of the process that had it before.
- Fixed: an owner guess from the socket table won over the process the packets named.
- Fixed: in long captures, failed DNS lookups of the target disappeared from the report; the report also took seconds to find them. The `list` format now writes IPv6 addresses in brackets, and CSV fields cannot start a spreadsheet formula.
- Fixed: a cut DNS-over-TCP answer lost its question, so a resolved name looked unanswered.
- Fixed: a reused port after a flow joined mid-stream merged into the old flow; the last SYN retry (after 63 s) showed as a second attempt.
- Fixed: `scent report` could not read a `scent k8s --save` recording.
- Fixed: `scent k8s` could hang on stop when the API server stopped answering; a probe that could not capture counted as started; a probe that ended on its own kept its `--max-pods` place; a probe that finished starting for a deleted pod was left running; stopping during a node probe start left its Job. Probes now report a hello first, and the manager keeps one state per pod (formal/spock/probe_manager.spock).
- Fixed: the last batch of a capture could be lost at stop (a relay task between the capture and the session; formal/spock/shutdown.spock).
- Fixed: `--syn-timeout nan` crashed scent; flags given before a subcommand (`scent -f json run`) were ignored; a usage error exited with 2 (permission) instead of 3.
- Fixed: the logging proxy dropped the login of an upstream proxy (`http://user:password@proxy:3128`), stopped after one accept error, and kept HTTP keep-alive through an upstream proxy, so later requests were not recorded.
- Fixed: on Linux, dual-stack sockets (`::ffff:a.b.c.d`) got no process; under load the owner lookup gave up after milliseconds instead of 300 ms.
- Fixed: the terminal UI could not move the cursor inside a page, filtered only the newest 5000 flows, reordered tied rows on every refresh, did not show the first status line, and left the terminal broken on SIGTERM or SIGHUP.
- Fixed: `scent run --tui` could write its command log through a link placed in /tmp.
- Fixed: the installer failed when `SHELL` was not set (Docker builds); a release candidate moved the `:latest` image.
- `scent update` (and `--check`, `--version`) updates from GitHub releases through the release's own installer; Homebrew installs are left to `brew upgrade`. The dist installers now use `~/.local/bin`, like install.sh.
- Every command has an agent envelope: `completions` returns its script in `data`, and `doctor` exits 0 when scent can capture and 2 or 5 when something it needs is missing (`meta.ready`).
- The terminal UI works with the mouse: tabs, rows (again for details), column headers (sort, again to reverse), the blocked/direction/external/filter chips, Export and Help buttons, footer hints, and the wheel. Any column sorts; ages and rates move when traffic stops; the help fits short terminals; export errors show in red.
- Kubernetes node probes leave nothing behind: a 5-minute start deadline, raised once the probe runs, ends a Job whose image never pulls after scent was killed; SIGTERM and SIGHUP stop scent like Ctrl-C (probes deleted, traced command stopped). Node probe starts get up to 3 tries after a timeout or API error. `doctor --k8s` checks every permission scent uses.
- Fixed: `scent run` under sudo, or with a duration, left the command's children running (the command now has its own process group: SIGTERM, then SIGKILL); a mistyped command under sudo gave an empty report; a wrong `--interface` silently changed to socket tables; an unreadable socket table made every flow look closed.
- Fixed: long captures kept every flow in memory; old finished flows are now merged per destination and outcome, with exact counts.
- Fixed: replies on another interface (policy routing) made working flows look unanswered on Linux, and copies across a bridge counted twice in the packet total; an HTTP Host header in a later segment, a TLS hello on a Fast Open SYN or in a coalesced retransmission were missed; an empty AAAA answer turned a resolved name into "no data"; a reused pid kept the old process.

## 0.1.0

First release.

- `scent run -- CMD` records every destination a command and its children reach, including attempts a firewall drops (`no_reply`), refuses, rejects (ICMP) or resets after the TLS ClientHello.
- `scent watch` for all processes, or by `--pid` / `--name`, in a terminal UI or as a report.
- `scent k8s` for pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, Services and label selectors, through ephemeral containers or node probes. Follows rollouts.
- Host names from TLS SNI (TCP and QUIC), HTTP Host and proxy CONNECT, and DNS answers.
- Linux AF_PACKET capture without libpcap; macOS PKTAP with the process of each packet; socket tables without root on Linux, macOS and Windows; a logging proxy (`--proxy`) that needs no rights.
- Reports as a table, Markdown network access request, CSV, JSON, JSON lines or `host:port/proto` list; recordings with `--save` and `scent report`.
- `--agent` mode with one JSON envelope, typed errors with fixes, and agent skills (`scent skill`).
