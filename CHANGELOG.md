# Changelog

## Unreleased

## 0.0.3

- Faster: on Linux, packets are read 64 per system call, and the kernel drops what scent would drop anyway (the outgoing copy of each loopback packet, and interfaces outside `--interface` or the node-mode list). Under a loopback flood scent keeps 2.6 to 3.7 times as many packets; loss fell from 76-80% to 2-6%.
- Fixed: DNS lookups that timed out together appeared in a different order in each report.
- Fixed: `example.com..` was a destination apart from `example.com`.
- Fixed: a DNS answer after the 5 s timeout, a new SYN on the ports of an unanswered attempt, and that attempt's last status all depended on when the capture last flushed. A late DNS answer is now always a timeout and then a separate answer.
- Fixed: a probe timestamp near the end of time overflowed in the store.
- Fixed: `%+1` in an `--upstream` proxy password decoded to a wrong byte.
- Tests: a golden session compares every report format byte for byte; property tests check that a flow's outcome depends neither on other flows nor on the flush cadence; fuzz targets cover every untrusted parser and the whole pipeline (`fuzz/`); past fixes are mapped to regression tests (`docs/fix-regressions.md`). Results and measured floors: `crates/scent-core/benches/RESULTS.md`.

## 0.0.2

- Fixed: on Linux, a connection between two local ends (127.0.0.1 to a local server, or a lookup to systemd-resolved at 127.0.0.53) showed only as the server's ingress, so the client's egress and failed lookups to a local resolver were missing. Both sides are now reported, each with its own process. IPv6 is covered by tests end to end.
- Fixed: on busy Linux hosts, short connections (a refusal, a quick HTTPS request) were often unattributed: reading every process's sockets took longer than the connection lived. The likely owners are read first, and the full scan resumes in 5 ms steps.
- Fixed: the Windows x64 release had no PGO profile (`std::process::exit` skips the exit handlers that write it).
- Fixed: `scent k8s`: a hung API call kept a probe starting forever; the first-probe wait cut the third node start short and printed a generic error; a pod waiting for a retry that stopped running held a `--max-pods` place; a rollout could end the command during startup; ephemeral probes ignored the capture length; `--loopback` was ignored and `--interface` silently accepted (now rejected); Ctrl-C before the first probe exited as an argument error.
- Fixed: `scent run --proxy` lost an attempt still connecting when the command exited, and an upstream proxy holding a CONNECT had no timeout. `scent run --tui` left the command running when the UI failed, and ignored `-f`/`-o` after it; `scent report --tui` ignored `--fail-on-blocked`.
- Fixed: `--agent` after a bad flag printed plain text, argument errors named the command `scent`, and aliases (`kube`) were named `watch`.
- Fixed: `example.com.` and `example.com` were two destinations; a node probe for a pod without an IP used the node's addresses; pid wraparound broke the fast owner lookup and the node probe's namespace choice; the Processes view counted each client of a local server as a destination; `scent update` showed the installer's staging messages.
- A recording or probe image with another event format fails with both versions and the fix. QUIC v1 and v2 are tested against the RFC packets.

## 0.0.1

First public release.

- `scent run -- CMD` records every destination a command and its children reach, including attempts a firewall drops (`no_reply`), refuses, rejects (ICMP) or resets after the TLS ClientHello.
- `scent watch` for all processes, or by `--pid` / `--name`, in a terminal UI or as a report.
- `scent k8s` for pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, Services and label selectors, through ephemeral containers or node probes. Follows rollouts.
- Host names from TLS SNI (TCP and QUIC), HTTP Host and proxy CONNECT, and DNS answers.
- Linux AF_PACKET capture without libpcap; macOS PKTAP with the process of each packet; socket tables without root on Linux, macOS and Windows; a logging proxy (`--proxy`) that needs no rights.
- Reports as a table, Markdown network access request, CSV, JSON, JSON lines or `host:port/proto` list; recordings with `--save` and `scent report`.
- `--agent` mode with one JSON envelope, typed errors with fixes, and agent skills (`scent skill`).
- Every command has an agent envelope (`--agent`), including `completions`, `doctor` (`meta.ready`) and `update`.
- `scent update` (and `--check`, `--version`) updates from GitHub releases through the release's own installer; Homebrew installs are left to `brew upgrade`.
- The terminal UI works with the mouse as well as the keyboard: tabs, rows, sortable column headers, filter chips, buttons and the wheel.
- Kubernetes node probes leave nothing behind when scent stops, is killed, or the probe image never pulls.
- Formal verification: Spock models of probe cleanup, process attribution, the probe manager, capture shutdown and flow status, and Lean 4 proofs of the decision logic, tied to the Rust code by a trace check and a differential test (`just verify`, docs/formal-verification.md).
- Release binaries are built with profile-guided optimization, trained on startup, a packet capture and every report format (Windows on ARM excepted).
