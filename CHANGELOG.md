# Changelog

## Unreleased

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
