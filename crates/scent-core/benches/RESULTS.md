# Performance and correctness results

Before: 0.0.2 (`3d7990f`). After: branch `delusional/correct-and-fast`.
Machine: Apple M4, 10 cores, macOS, with desktop apps running (load 4 to 6).
Linux numbers come from Docker Desktop's VM (4 vCPUs, aarch64): compare them
only with each other.

Same-binary noise on this machine is about 20%, so every user-space number
below is the best of 5 runs, before and after alternating.

## Summary

The 10x target was not met. The Linux capture path keeps 2.6 to 3.7 times as
many packets under load; user space is 1.04 to 1.12 times as fast; memory per
flow is unchanged. Floors are measured for the tracker only. Not measured:
the macOS (PKTAP) and Windows (Npcap) capture loops, which are unchanged, and
the time to the first report row.

## End to end: packets from the kernel (Linux, `AF_PACKET`)

`scripts/kernel-bench/compare.sh`, UDP flood over loopback, 2 generator
threads, 3 rounds, before and after alternating. Each generated datagram
gives two packets scent keeps: the datagram and its ICMP answer.

| | Packets counted per second | Kernel drops reported | Lost |
|---|---|---|---|
| scent 0.0.2 | 248k to 363k | 0.97M to 1.16M/s | 76% to 80% |
| scent after | 896k to 1.10M | 23k to 59k/s | 2% to 6% |
| No-op reader, `recvmsg` (1 packet per call, all copies) | 1.37M reads | 0.92M/s | 40% |
| No-op reader, `recvmmsg` (64 per call, all copies) | 1.96M reads | 0 | 0% |

What changed: `recvmmsg` (64 packets per system call), one clock read per
batch, and a BPF filter that drops in the kernel the outgoing copy of each
loopback packet and interfaces outside `--interface` or the node-mode list.
The interface branch of the filter was checked on a real kernel with
`--interface eth0`, `--interface 2` and `--interface lo`: the chosen
interface keeps its traffic and other interfaces give 0 packets. A node-mode
list of more than one interface was checked only against the filter test's
interpreter.

Counted plus reported drops reach about 92% of the expected count, for 0.0.2
and for the new code alike. (A first version of the batched reads reported 0
drops while the kernel dropped packets; see `debc5ed`.)

The ceiling is not proven: the `recvmmsg` reader had no drops at 1.96M reads
per second, so that is a lower bound, and it reads all four copies of each
datagram where scent reads two. A memory mapped ring (`PACKET_RX_RING`) would
save the copy, but needs `unsafe`, which this workspace forbids. Docker
Desktop's VM numbers vary by up to 2x between runs with the host's load.

## User space (`cargo bench -p scent-core`)

| Bench | Before | After | |
|---|---|---|---|
| `tracker/established_4096_flows` (8192 packets) | 353.3 µs | 315.9 µs | 1.12x |
| `tracker/new_flow_syn` (4096 SYNs) | 319.0 µs | 306.9 µs | 1.04x |
| `store/destinations_100k` | 4.70 ms | 4.52 ms | 1.04x |
| `store/destinations_100k_ip_only` | 5.68 ms | 5.38 ms | 1.06x |
| `pipeline/https_20k_conns` (~400k packets, new) | 56.8 ms | 53.0 ms | 1.07x |

These gains are inside or near the 20% noise band.

The floor: `floor/parse_and_probe_4096_flows` parses the same 8192 packets and
finds each flow with one or two probes of an integer-keyed hash map, and
nothing else: 82 to 116 µs, 10 to 14 ns per packet. The tracker is about 3x
above it, and that includes flushing all 4096 flows in every round. So 100x
is not available in the tracker: at most about 3x, by cutting status updates,
name inspection and flush copies. User space already handles about 8M packets
per second through the whole pipeline, 7x what the kernel path delivers. No
floor was measured for `destinations()`.

## Memory per flow

`cargo run --release -p scent-core --example flow_memory -- <flows> <names>`:
heap bytes held by the tracker and the store, counted by dhat.

| Flows | Names | Before | After |
|---|---|---|---|
| 10,000 | 1,000 | 1,515 B | 1,515 B |
| 100,000 | 1,000 | 1,267 B | 1,267 B |
| 1,000,000 | 1,000 | 1,042 B | 1,042 B |
| 100,000 | 100,000 | 1,271 B | 1,271 B |
| 1,000,000 | 1,000,000 | 1,048 B | 1,048 B |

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
  15 minutes each on later code (1.2M, 26.7M, 4.9M and 0.8M runs). No crash
  except the `host_name` bug below.
- **Capture parsers** (`scent-capture`): property tests on arbitrary input for
  the proxy URL, percent and base64 coding, cgroup paths, `/proc` socket tables
  and PKTAP headers. They are not fuzzed with libFuzzer.
- **Past fixes** (`docs/fix-regressions.md`): 47 bugs in 10 fix commits. 20
  have a test or check seen to fail on the fix commit's parent; 5 are covered
  by CI or scripts not run on the parent; 22 have no automated coverage
  (Kubernetes clusters, terminal UI, timing, Windows). Not every past fix has
  a test.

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
| `711102d` | `%+1` in an `--upstream` password decoded to byte 1 | review, then a test |

Behaviour change: a DNS answer that arrives more than 5 s after its question
is now always recorded as a timeout and then a separate answer. Before, it was
one answered record when no flush ran in between.
