# Performance and correctness results

Before: 0.0.2 (`3d7990f`). After: branch `delusional/correct-and-fast`.
Machine: Apple M4, 10 cores, macOS, with desktop apps running (load 4 to 6).
Linux numbers come from Docker Desktop's VM (4 vCPUs, aarch64): compare them
only with each other.

Same-binary noise on this machine is about 20%, so every user-space number
below is the best of 5 runs, before and after alternating.

## End to end: packets from the kernel (Linux, `AF_PACKET`)

`scripts/kernel-bench/compare.sh`, UDP flood over loopback, 2 generator threads.

| | Packets counted per second | Kernel drops reported | Lost |
|---|---|---|---|
| scent 0.0.2 | 356k | 1.24M/s | 78% |
| scent after | 1.12M | 110k/s | 9% |
| No-op reader, `recvmsg` (1 packet per call) | 1.89M reads | 1.44M/s | 43% |
| No-op reader, `recvmmsg` (64 per call) | 2.14M reads | 0 | 0% |

At the same load scent now keeps 3.1x as many packets. What changed:
`recvmmsg` (64 packets per system call), one clock read per batch, and a BPF
filter that drops in the kernel the outgoing copy of each loopback packet and
interfaces outside `--interface` or the node-mode list. In node mode on a busy
node, the kernel now drops the other pods' packets before they are copied to
scent; this run does not measure that.

Counted plus reported drops add up to what the generator caused, so scent
loses no packet without saying so. (A first version reported 0 drops while the
kernel dropped packets; see `debc5ed`.)

The ceiling: a reader that does nothing reads at most 2.14M packets per second
in this VM with 4 vCPUs shared with the generator. scent reaches about half of
it; the rest is the tracker and the process lookup for each new flow. A memory
mapped ring (`PACKET_RX_RING`) would save the copy, but needs `unsafe`, which
this workspace forbids.

## User space (`cargo bench -p scent-core`)

| Bench | Before | After | |
|---|---|---|---|
| `tracker/established_4096_flows` (8192 packets) | 332.7 µs | 279.9 µs | 1.19x |
| `tracker/new_flow_syn` (4096 SYNs) | 329.3 µs | 292.2 µs | 1.13x |
| `store/destinations_100k` | 4.43 ms | 4.17 ms | 1.06x |
| `store/destinations_100k_ip_only` | 5.97 ms | 5.43 ms | 1.10x |
| `pipeline/https_20k_conns` (~400k packets, new) | 55.0 ms | 53.0 ms | within noise |

The floor: `floor/parse_and_probe_4096_flows` parses the same 8192 packets and
finds each flow with one or two probes of an integer-keyed hash map, and
nothing else: 82 to 116 µs, 10 to 14 ns per packet. The tracker is about 3x
above it, and that includes flushing all 4096 flows in every round. So 100x
is not available in the tracker: at most about 3x, by cutting status updates,
name inspection and flush copies. User space already handles about 8M packets
per second through the whole pipeline, 7x what the kernel path delivers.

## Memory per flow

`cargo run --release -p scent-core --example flow_memory -- <flows>`: heap
bytes held by the tracker and the store, counted by dhat.

| Flows | Before | After |
|---|---|---|
| 10,000 | 1,515 B | 1,509 B |
| 100,000 | 1,267 B | 1,249 B |
| 1,000,000 | 1,042 B | 1,035 B |

Each flow is held twice: a 296-byte tracker slot and a 248-byte store row,
each with its hash index entries and its own name strings. Halving this needs
a store that keeps a compact row instead of a copy of the whole `Flow`.

## Correctness

- **Golden session** (`src/golden.rs`, `tests/golden/`): one packet trace with
  every outcome scent tells apart, through parse, track, flush, store and all
  six report formats, compared byte for byte. It is rendered 20 times in one
  process to catch hash-order effects.
- **Property tests** (`src/proptests.rs`, 2000 cases each per run, 30,000 run
  once): a flow ends the same alone or among others; the outcome does not
  depend on the flush cadence; every packet is counted once.
- **Fuzzing** (`fuzz/`): `tracker` 1 h (2.6M runs), `names` 1 h (76M runs, after
  the fix below), `quic_frames` 1 h (19.2M runs), `wire` 1 h (1.1M runs), then
  15 minutes each on the final code.
- **Past fixes** (`docs/fix-regressions.md`): 47 bugs in 10 fix commits. 20
  have a test or check seen to fail on the fix commit's parent; 5 are covered
  by CI or scripts not run on the parent; 22 have no automated coverage
  (Kubernetes clusters, terminal UI, timing, Windows).

Bugs found and fixed:

| Commit | Bug | Found by |
|---|---|---|
| `874290e` | DNS timeouts in one flush came out in hash-seed order, so reports changed between runs | golden determinism test |
| `58bdae0` | `host_name` removed one trailing dot: `example.com..` became a destination apart from `example.com` | fuzzing (`names`) |
| `8597633` | A DNS answer after the timeout was one record or two, depending on the flush cadence | flush-cadence property |
| `8597633` | A new SYN after the SYN timeout joined the old attempt when no flush had run | flush-cadence property |
| `8597633` | The old attempt then retired as `connecting`, not `no_reply` | flush-cadence property |
| `542e0bd` | Timestamps near the end of time overflowed in the store (probe input) | review, then a test |
| `debc5ed` | Batched reads stopped reporting kernel drops (introduced and fixed on this branch) | kernel bench accounting |
