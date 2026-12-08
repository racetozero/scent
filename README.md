# scent

[![CI](https://github.com/racetozero/scent/actions/workflows/ci.yml/badge.svg)](https://github.com/racetozero/scent/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/racetozero/scent?include_prereleases&sort=semver)](https://github.com/racetozero/scent/releases)
[![Downloads](https://img.shields.io/github/downloads/racetozero/scent/total)](https://github.com/racetozero/scent/releases)
[![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust)](https://github.com/racetozero/scent/blob/main/rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Kubernetes-informational)](#how-it-captures)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)](https://github.com/rust-secure-code/safety-dance)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

<img width="1822" height="1185" alt="image" src="https://github.com/user-attachments/assets/e2114ed5-533a-4796-b035-f4ef3d8d5c23" />


Find every host and port that a program, a pod, or a whole workload needs,
including the ones your firewall silently drops, and hand your network team
an allowlist they can apply.

Behind a corporate firewall, a program fails and nobody can say which rule is
missing. scent watches the program's traffic, records every connection
attempt, names each destination, and tells you which attempts got through and
which did not, and why.

```console
$ sudo scent run -- sh -c 'curl -so /dev/null https://github.com; curl -so /dev/null https://example.com; curl -so /dev/null -m 4 http://198.51.100.7:8443'
scent · run sh -c '…' · 4.5s · afpacket · 4 destinations: 1 blocked, 0 partial, 3 allowed
RESULT     DESTINATION   PORT      STATUS    ADDRESSES       PROCESS  VIA
✘ blocked  198.51.100.7  8443/tcp  no reply  198.51.100.7    curl     ip
✔ allowed  192.168.5.1   53/udp    open ×2   192.168.5.1     curl     ip
✔ allowed  example.com   443/tcp   closed    172.66.147.243  curl     sni
✔ allowed  github.com    443/tcp   closed    140.82.114.4    curl     sni
```

A real run in a Linux container. `VIA` says where each name came from: `sni`
is the TLS server name that the program asked for.

## Why scent

- **See what is blocked, not only what works.** scent records attempts that a
  firewall drops, refuses, rejects, or cuts after the TLS handshake, and says
  which of these happened.
- **Get names, not only addresses.** Each destination is named by the TLS
  server name of the connection itself (TCP and QUIC), its HTTP host or proxy
  target, or the DNS answer before it. Firewall teams want names, because
  cloud addresses change.
- **Use one tool everywhere your code runs.** Linux, macOS, Windows, and
  Kubernetes: one pod, or every pod of a Deployment, StatefulSet, DaemonSet,
  ReplicaSet, Job, CronJob, or Service.
- **File the request in one step.** scent writes a Markdown network access
  request, CSV, JSON, or a plain `host:port/proto` list.
- **Clean up after itself.** Node probes leave nothing behind, even when
  scent is killed. The default probe leaves one stopped container per pod,
  because Kubernetes cannot remove ephemeral containers.
- **Let your coding agent do it.** Every command has a JSON mode with typed
  errors and fixes, and scent ships skills that teach agents the workflow.
- **Trust the result.** The flow tracker handles about 26 million packets per
  second, no crate uses `unsafe` code, and the decision logic is checked with
  model checking and machine-checked proofs.

## Install

macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/racetozero/scent/main/install.sh | sh
```

Windows, including ARM64:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/racetozero/scent/main/install.ps1 | iex"
```

The installer selects the correct release, verifies its SHA-256 checksum, and
installs `scent` in `~/.local/bin`. On Linux, if the glibc release needs a
newer glibc than your system has, the installer uses the static musl release.

Update later with:

```bash
scent update
```

`scent update --check` only reports whether a newer release exists.

Homebrew on macOS and Linux:

```bash
brew install racetozero/tap/scent
```

Homebrew owns this binary, so update it with `brew upgrade racetozero/tap/scent`
instead of `scent update`.

From source: `cargo install --git https://github.com/racetozero/scent scent`.
Release archives for macOS, Linux (glibc and static musl), and Windows, for
x86-64 and ARM64, are on the [releases page](https://github.com/racetozero/scent/releases).

The release workflow publishes the Kubernetes probe image as
`ghcr.io/racetozero/scent:<version>`. Until the first release exists, build
it yourself with `docker build -t REGISTRY/scent:dev .` and pass `--image`.

## Start in two commands

Check what this machine allows, then record a command:

```bash
scent doctor
sudo scent run -- npm install
```

scent runs `npm install` as you (not as root), records everything it and its
children try to reach, and prints the report when the command exits.

## Find what a program needs

| You want to know                 | Run                                                                 |
| -------------------------------- | ------------------------------------------------------------------- |
| What a command needs             | `sudo scent run -- CMD ARGS`                                        |
| What a running program needs     | `sudo scent watch --pid 1234` or `--name java`                      |
| Everything on this machine, live | `sudo scent`                                                        |
| The same without root            | `scent run --proxy -- CMD` or `scent watch --method sockets`        |
| What a pod or workload needs     | `scent k8s deploy/api -n prod`                                      |
| A ticket-ready request           | add `--format markdown -o request.md`                               |
| What this machine allows         | `scent doctor` (`--k8s` for cluster permissions)                    |

In a terminal, `scent watch` and `scent k8s` open the terminal interface.
With `--format`, `--output`, `--no-tui`, or a pipe, they capture until Ctrl-C
or `--duration` ends, then print a report.

Without root, packet capture is not available. `--proxy` starts a logging
proxy that names every host a proxy-aware program asks for, and
`--method sockets` reads the operating system's socket tables (TCP only, no
host names).

### Work in the terminal interface

The interface has five views: **Destinations** (the allowlist, blocked
first), **Flows** (every connection), **Processes** or **Pods**, **DNS**
lookups, and a **Log**. Everything works with the keyboard and the mouse:

- Click a tab, a row, or a column header. Click a row again for details that
  explain its result. Click a header again to reverse the sort.
- Click **✘ blocked** to show only what is blocked. Click the direction or
  **external only** chips to narrow the list, or **/ filter** to search.
- Click **[e] Export** to write the request as Markdown, CSV, and JSON in the
  current folder.
- Scroll the list or the details with the mouse wheel.

| Key            | Action                                     |
| -------------- | ------------------------------------------ |
| `Tab`, `1`-`5` | Change the view                            |
| `/`            | Filter rows by text                        |
| `b`            | Show only blocked and partly blocked       |
| `d`            | Cycle egress, ingress, and both            |
| `Enter`        | Show or hide the details of the row        |
| `s`, `S`       | Sort by the next column, reverse the order |
| `e`            | Export the request                         |
| `p` or Space   | Freeze the view; the capture continues     |
| `?`            | Show every key                             |
| `q`, Ctrl-C    | Quit and print the summary                 |

Hold Shift to select text with the mouse. Set `NO_COLOR` to turn colors off.

### Read the results

Each attempt gets a status:

| Status            | What happened                                                                                                    |
| ----------------- | ---------------------------------------------------------------------------------------------------------------- |
| `no reply`        | Nothing answered: typical of a firewall that drops.                                                              |
| `refused`         | The host answered with a TCP reset (or ICMP port unreachable): nothing listens there.                            |
| `rejected`        | ICMP "administratively prohibited": a firewall that rejects.                                                     |
| `unreachable`     | ICMP host or network unreachable: no route.                                                                      |
| `reset`           | The connection was cut right after the program named the server: a proxy or TLS filter blocks that name.        |
| `failed`          | Socket polling saw the attempt disappear and cannot say why. Not counted as blocked.                             |
| `open`, `closed`  | The connection worked.                                                                                           |

Each destination gets a verdict: **blocked** (nothing got through),
**partial** (some attempts did, often IPv6 blocked and IPv4 open),
**allowed**, **unknown** (only `failed` attempts), or **pending** (still
running).

### Write the firewall request

- `--format markdown` writes a network access request with a "please allow"
  table, the source addresses before NAT, and notes for the firewall team.
- `--format csv`, `json`, `ndjson`, or `list` (`host:port/proto` lines) feed
  other tools.
- `--only-blocked`, `--external-only`, and `--direction egress|ingress`
  narrow the report.
- `--fail-on-blocked` exits with code 10 when something is blocked, for CI.
- `--save capture.ndjson` records every event. `scent report capture.ndjson`
  renders it again later, in any format or in the interface (`--tui`).

Programs often stop at the first blocked host. Run once on an unrestricted
network to collect the full list in one request.

## Capture Kubernetes workloads

```bash
scent k8s pod/web-0 -n shop
scent k8s deploy/api -n prod -d 2m --format markdown
scent k8s -l app=worker -n jobs --max-pods 5
scent k8s cronjob/nightly -n batch
```

scent follows the workload: pods that start later are captured, and pods
that go away are marked. It reaches the pod network in one of two ways:

| Mode                       | How                                                                 | Needs                                                                                       | Leaves behind                                                                                      |
| -------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `--via ephemeral` (default) | An ephemeral container in each pod, sharing its network             | `patch` on `pods/ephemeralcontainers`, `create` on `pods/attach`, `get`/`list` on pods      | A stopped container in each pod's spec until the pod is replaced (Kubernetes cannot remove it)     |
| `--via node`               | A privileged Job on each pod's node that captures on the pod's interface | `create`, `patch`, `delete` on jobs, `get`/`list` on pods, a namespace that allows privileged pods, and `--yes` | Nothing                                                                                            |

Node probes clean up in every case: scent deletes the Job when it stops, on
Ctrl-C, and on SIGTERM. If scent is killed, the probe exits as its connection
drops and Kubernetes deletes it within seconds. If scent dies while the probe
image still downloads, a 5-minute start deadline ends the Job.

For air-gapped clusters, mirror the probe image and pass
`--image registry.corp/scent:0.0.1` (or set `SCENT_IMAGE`). Run
`scent doctor --k8s -n NAMESPACE` to check the pod and probe permissions
first. A workload target also needs `get` on its kind (deployments,
statefulsets, daemonsets, replicasets, jobs, cronjobs or services), and a
CronJob `list` on jobs.

Remember that the firewall sees the node, NAT gateway, or egress gateway
address, not the pod address.

## Use scent from coding agents

Add `--agent` to any command, or set `SCENT_AGENT=1`. scent then prints
exactly one JSON line on stdout, never prompts, never opens the interface,
and stops `watch` and `k8s` after 30 seconds unless you pass `--duration`:

```json
{"ok":true,"command":"run","data":{"summary":{"blocked":2,...},"destinations":[...],"dns":[...],"meta":{...}},"meta":{"exit_code":0,"child_exit":0}}
{"ok":false,"command":"k8s","error":{"code":"permission","message":"cannot add an ephemeral container to pod web-0: forbidden","fix":"Ask for `patch` on pods/ephemeralcontainers ..."}}
```

Errors say what went wrong and, where scent knows, how to fix it. Exit codes:

| Code | Meaning                                       |
| ---: | --------------------------------------------- |
|    0 | Success                                       |
|    1 | Internal error                                |
|    2 | Missing permission                            |
|    3 | Invalid input                                 |
|    4 | Not found                                     |
|    5 | Kubernetes error                              |
|    6 | Not supported on this platform or build       |
|   10 | Blocked destinations, with `--fail-on-blocked` |

Install the skills that teach agents the workflow:

```bash
npx skills add racetozero/scent
scent skill --install ~/.claude/skills
```

`scent doctor --agent` says whether scent can capture on this machine,
`scent update --agent --check` reports the newest release, and
`scent completions --agent zsh` returns a completion script.

## How it captures

| Platform | With rights (root, `CAP_NET_RAW`, Administrator)         | Without rights                                                |
| -------- | -------------------------------------------------------- | ------------------------------------------------------------- |
| Linux    | `AF_PACKET` on every interface; static binary, no libpcap | `/proc` socket tables, TCP only                               |
| macOS    | PKTAP: every interface, and the process of each packet    | `libproc` socket tables, TCP only                             |
| Windows  | Npcap (build with `--features npcap`)                     | TCP table with process IDs, names from the DNS client cache   |
| Any      |                                                          | `scent run --proxy`: a logging HTTP proxy, names from `CONNECT` |

Every path tracks IPv4 and IPv6 alike: IPv6 extension headers, ICMPv6
rejections, AAAA answers, and dual-stack sockets that report IPv4 peers as
`::ffff:a.b.c.d`. Packets give host names (DNS, TLS server names including
QUIC, HTTP hosts), refusals, ICMP rejections, resets after the TLS
handshake, and the kernel's drop count. A separate thread maps each new connection to its process within
milliseconds. When an attempt ends before scent can read its process, it
stays in the report as **unattributed** instead of disappearing.

Under `sudo`, `scent run` runs the command as the user who ran sudo
(`--as-root` keeps root).

## Performance

Local work only. Apple M4, macOS 27.0.1, Rust 1.100.1, release build,
`cargo bench -p scent-core` (criterion). Lower is better. Release archives are
also built with profile-guided optimization (PGO); these numbers are from the
plain build, so they do not include that gain.

### Packet processing

The flow tracker is the per-packet path: it parses headers in place, finds
the flow with one or two hash lookups over a `Vec` arena, and allocates
nothing per packet once the flow exists.

| Workload                                                     |   Median | Per packet |               Rate |
| ------------------------------------------------------------ | -------: | ---------: | -----------------: |
| Established traffic: 8,192 data packets over 4,096 flows     |   297 µs |      36 ns | 27.5 M packets/s   |
| New connections: 4,096 SYNs into an empty table              |   259 µs |      63 ns | 15.8 M flows/s     |

Two runs gave 297–330 µs and 252–259 µs. The times include sending the
batch of changed flows.

### Reports and interface refresh

Grouping flows into destinations is the work behind every report and every
interface refresh (at most four times a second).

| Workload                                                  | Median  | Range over two runs |
| --------------------------------------------------------- | ------: | ------------------: |
| 100,000 flows to 10,000 destinations, named by TLS        | 4.07 ms |      4.07–4.26 ms   |
| 100,000 flows to 10,000 destinations, addresses only      | 4.92 ms |      4.91–4.92 ms   |

The address-only case took 14.5–21.8 ms before scent stopped allocating per
row; long captures also merge old finished flows, so memory stays bounded.

### Startup and footprint

| Measure                                           |                               Result |
| ------------------------------------------------- | -----------------------------------: |
| `scent --version` (300 runs, hyperfine 2.0)       | 3.39 ± 0.91 ms mean, 4.81 ms p95     |
| `scent --help` (300 runs)                         | 3.50 ± 0.55 ms mean, 4.43 ms p95     |
| Peak memory of a 5 s capture with socket tables   |                 11.6 MiB RSS (3 runs) |
| CPU of that capture (tables read every 50 ms)     |               0.9 s of 5 s, mostly system time |
| Binary size, macOS arm64                          |                               9.4 MB |
| Binary size, Linux arm64 static musl              |                               8.5 MB |

Not measured: the end-to-end Linux receive loop, which adds one `recvmsg`
system call per packet. The kernel copies at most 4 KiB of each packet and
reports its drops (`SO_RXQ_OVFL`), and scent shows that count.

To repeat:

```bash
just bench
hyperfine -N --warmup 20 --runs 300 'target/release/scent --version'
/usr/bin/time -l target/release/scent watch --agent --method sockets -d 5s
```

## Correctness

| Check                                                                 | What it shows                                                                                                         |
| --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| 22 [Spock](https://spock.leostera.dev) models                         | Probe cleanup, process attribution, capture shutdown, the probe manager, and the flow table keep their properties in every reachable state |
| Trace check                                                           | 150 random runs of the real flow tracker follow its Spock specification                                               |
| 26 Lean 4 theorems                                                    | Flow outcomes, verdicts, TCP sequence wraparound, dual-stack addresses, and IPv4 header bounds, for every input      |
| Differential test                                                     | The Rust functions give the Lean model's answer on 166,156 inputs                                                     |
| Fuzzing                                                               | 400,000 mutated packets through every parser and the tracker, with no panic                                           |

Each Spock model comes with variants that contain a known bug and must fail,
so the checks are shown to catch what they claim. This work found and fixed real
bugs, among them a packet that crashed the capture. See
[docs/formal-verification.md](docs/formal-verification.md), and run
everything with `just verify`.

## Limitations

- A host firewall that drops packets in the host's own OUTPUT chain stops
  them before any capture point. Socket polling still sees these attempts.
- On Linux, scent reads a connection's process after the fact. An attempt
  refused in under a millisecond can close first; it is then listed as
  unattributed. macOS PKTAP attributes every packet exactly.
- Windows packet capture needs Npcap and a build with `--features npcap`.
- Socket polling sees TCP only and cannot name destinations, except on
  Windows, where names come from the DNS cache.

## Development

```bash
just check          # format, clippy (this OS, Windows, Linux musl in Docker), tests
just capture-test   # packet capture end to end in Docker
just k8s-test       # the probe image and a Deployment in a throwaway kind cluster
just verify         # Spock models, Lean proofs, and the Rust code checked against both
just bench          # per-packet cost
just pgo-build      # a PGO release binary (add --packets to train packet capture under sudo)
```

The workspace has five crates: `scent-core` (parsers, flow tracker, store,
reports; no platform code), `scent-capture` (capture backends, process
attribution, proxy), `scent-k8s` (workloads and probes), `scent-tui`, and the
`scent` binary.

## Release

1. Set `[workspace.package].version` in `Cargo.toml`.
2. Rename `## Unreleased` in `CHANGELOG.md` to the version.
3. Run `just release-check VERSION`.
4. Commit the version, lock file, and changelog.
5. Run `scripts/release.sh release VERSION` from a clean `main` branch.

The release script runs every check, tags the release, and starts the GitHub
release workflow, which also publishes the Homebrew formula and the probe
image. Each build job trains a PGO profile for its target with
`scripts/pgo.py` (startup, a capture of loopback traffic with packet capture
under sudo, and every report format), then builds the archive with it. Windows
on ARM is built without PGO, because Rust has no profiling runtime for it.

## License

MIT
