---
name: scent
description: Use the `scent` CLI to find every host, IP and port that a process, a command or a machine reaches or fails to reach, and to write the allowlist for a firewall or proxy request. Use when a program fails behind a corporate firewall or proxy, when someone asks which endpoints an application needs, or to check egress and ingress of a process. For Kubernetes pods and workloads, load the scent-k8s skill.
---

# scent

Always add `--agent` (or set `SCENT_AGENT=1`). Agent mode never prompts, never opens the terminal UI, and prints exactly one JSON line on stdout:

```json
{"ok":true,"command":"run","data":{"summary":{...},"destinations":[...],"unattributed":[...],"ingress":[...],"dns":[...],"meta":{...}},"meta":{"exit_code":0,"child_exit":0}}
{"ok":false,"command":"run","error":{"code":"permission","message":"...","fix":"..."}}
```

- `error.code`: `invalid`, `permission`, `not_found`, `kubernetes`, `unsupported`, `confirmation_required`, `internal`. Do what `error.fix` says, or tell the user.
- Exit codes: 0 ok, 1 internal, 2 permission, 3 invalid input, 4 not found, 5 Kubernetes, 6 unsupported, 10 blocked destinations with `--fail-on-blocked`.
- Every command takes `--agent`, put anywhere. Put a command's own flags after its name: `scent -f json run` is an error (`invalid`), `scent run -f json` is not.
- To stop a capture early, send SIGTERM or SIGINT, never SIGKILL: scent then stops the traced command and its children, removes Kubernetes probes, and still prints its envelope.

## Pick the command

- A command you can start: `scent run --agent -- CMD ARGS`. It records the command and all its children until the command exits. Put scent flags before `--`.
- A process that already runs: `scent watch --agent --pid PID -d 60s` or `--name java`. Ask the user to use the program during the capture.
- The whole machine: `scent watch --agent -d 60s`.
- Without root: `scent run --agent --proxy -- CMD` starts a logging proxy and sets `HTTPS_PROXY`, `HTTP_PROXY`, `NODE_USE_ENV_PROXY` and `JAVA_TOOL_OPTIONS`. It names every host a proxy-aware program asks for, and it chains to a proxy that is already set.
- Check what the machine allows first: `scent doctor --agent`. `meta.ready` is true (exit 0) when scent can capture here, also without root (socket tables); it exits 2 or 5 when something it needs is missing. `checks[]` with `name` `rights` or `packets` and `ok:false` mean "no packet capture": see Rights.

Watch and k8s stop after `--duration` (`-d 30s`, `5m`); in agent mode the default is 30s. `run` stops when the command exits, or at `--duration` (agent default 10m, after which scent stops the command). For a server or any command that does not exit, pass `-d`.

## Rights

Packet capture needs root (Linux: CAP_NET_RAW; macOS: sudo; Windows: Npcap). Never run `sudo` yourself: a password prompt hangs. If `data.meta.sources[].privileged` is false or `data.meta.warnings` says socket tables were used, scent saw TCP only, without host names, and can miss attempts that fail in milliseconds. Tell the user to run the same command with `sudo`, or use `--proxy`. Under sudo, `scent run` runs the command as the user who ran sudo (`--as-root` keeps root).

## Read the result

`data.destinations` lists egress destinations, blocked first. Each has:

- `name` (host name, else address), `host`, `port`, `proto`, `ips`.
- `verdict`: `blocked` (no attempt got through), `partial` (some did: often IPv6 blocked and IPv4 open), `allowed`, `unknown` (socket polling saw attempts end and cannot say why; programs also cancel attempts they race, so do not request these without a packet capture), `pending`.
- `status`, the most telling outcome: `no_reply` (dropped silently, typical firewall), `refused` (RST), `rejected` (ICMP administratively prohibited), `unreachable` (no route), `reset` (cut after the TLS ClientHello: a proxy or TLS filter blocks the name), `failed` (socket polling could not tell; not counted as blocked), `open`, `closed`.
- `via`: where the name came from: `sni` (TLS server name, best for FQDN rules), `http`, `dns`, `proxy`, `ip` (no name).
- `processes`, `sources`, `source_ips` (addresses before NAT), `private`, `attempts` (in long captures old finished attempts with the same outcome are counted together; counts and bytes stay exact).

`data.unattributed` holds attempts with no known process while the capture was limited to some processes. Fast failures often land there: check them before you leave them out. `data.dns` lists looked-up names; a lookup with `last: "timeout"` can mean DNS itself is blocked. `data.meta.sources[].drops` above 0 means the list can be incomplete.

## Write the firewall request

- Ask for host names (FQDN), not addresses: cloud addresses change. Use `name` when `via` is `sni`, `http`, `dns` or `proxy`.
- Programs often stop at the first blocked host. Say so to the user, and suggest one run on an unrestricted network to collect the full list at once.
- The firewall sees the source address after NAT (node, NAT gateway, egress proxy), not `source_ips`.
- Ready-made outputs: `--format markdown` (a request to paste into a ticket), `--format csv`, `--format list` (`host:port/proto` lines), `--format json`. Write a file with `-o FILE`. These print the report itself, not the envelope; use them without `--agent` when the user wants a file.
- Narrow the report: `--only-blocked`, `--external-only`, `--direction egress`.
- Record once, render many times: add `--save capture.ndjson`, then `scent report capture.ndjson --format markdown`.

## Other commands

- `scent update --agent --check`: `data.update_available`, `data.current`, `data.latest`. `scent update --agent` installs the newest release (`--version X.Y.Z` for one release); update only when the user asks. For a Homebrew install it fails with `unsupported`; tell the user the `fix` command.
- `scent skill --agent [NAME]`, `--list`, `--install DIR`: these skills.
- `scent completions --agent SHELL`: `data.script`.
- Flags with a fixed range say so in `error.message`: `--syn-timeout` takes 0.2 to 120 seconds; `--interface` must name an interface, and the error lists them.

## Examples

```sh
scent doctor --agent
scent run --agent -- ./install.sh
scent run --agent --proxy -- npm install
scent watch --agent --name java -d 2m --only-blocked
scent run --save run.ndjson -- ./app && scent report run.ndjson --format markdown -o request.md
```
