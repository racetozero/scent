# Formal verification

scent checks its concurrent designs with [Spock](https://spock.leostera.dev) (a typed successor of TLA+) and its pure decision logic with [Lean 4](https://lean-lang.org). Two further checks tie the models to the Rust code. Run everything with `just verify`.

| Layer | What it shows | How strong |
|---|---|---|
| Spock `check` | Every reachable state of a small model keeps the property | Exact for the bounds in the model (2 pods, 2 processes, …), not beyond |
| Spock `trace` | Each recorded run of the real `Tracker` is a behavior of the spec | As good as the generated runs (150 random runs, every action used) |
| Lean proofs | The model functions have the property for **every** input | Proof, checked by Lean's kernel; standard axioms only |
| Differential test | The Rust functions give the Lean model's answer | 166,156 inputs: all 32,768 status inputs, all 19,683 count vectors with counts 0-2, every IPv4 header bound up to 80 captured bytes, boundary and random values for the rest |

A Spock model passing proves the model, not the code. A Lean theorem proves the Lean function, not the Rust one. The trace check and the differential test are what connect the two, and each of them has been run with a bug put back into the Rust code to show that it fails.

Pinned tools: Spock 0.13.0 (`cargo install --locked spock-cli --version 0.13.0`), Lean `v4.36.0` (`formal/lean/lean-toolchain`), no Mathlib.

## Spock models (`formal/spock`)

Each file has the model of the current design and one model per mutation that must fail (`expect = …`), so `spock test formal/spock` shows both that the design holds and that each property can catch a bug.

| File | Code | Property | Mutation that fails |
|---|---|---|---|
| `probe_cleanup.spock` | `scent-k8s` `start_node`, `scent/src/k8s.rs` `Manager` | Once scent is gone, every node probe object disappears (`leads_to`, with fairness for the cluster) | `bare_pods`: probes as bare pods. Counterexample: create → crash → start → timeout, and the pod stays forever |
| `attribution.spock` | `scent-capture` `attrib.rs`, `sockets::owner`, `scent-core` `Store::apply_owner` | Every pid the store shows is the connection's real owner | `by_local_port`: match owners by local port only. Counterexample in 4 steps: two connections share a port; one owner goes to both. `no_window`: keep owners forever (the first design); a later connection on the same 4-tuple gives its owner to the old row. `reuse_inside_window`: without TIME_WAIT, the fix is not enough |
| `flow_table.spock` | `Tracker::find`, `touch`, `retire`, `flush` | After a flush the store has every flow's latest change; a slot is queued at most once per flush | `drop_on_retire`: a refused flow whose port is used again before the flush is never reported. `queued_twice`: the reused slot is sent twice |
| `probe_manager.spock` | `scent/src/k8s.rs` `Manager::run` (`PodState`) | The waiting command always gets an answer; again and again, every healthy pod gets a probe while there is room, also after a probe ends on its own; never more than --max-pods probes | `no_answer`: two pods that both fail leave the command waiting for its full timeout. `failed_take_room`: a failed pod keeps the only slot and a healthy pod never gets a probe. `ended_take_room`: a probe that ended keeps its slot (the manager did not notice) |
| `shutdown.spock` | `Capture::stop` and its callers | Every stop ends (no deadlock, terminal state `Done`); a caller that reads gets every batch, the last one included | `join_only`: join without reading the channel (old `doctor`). Deadlock in 4 steps when the channel is full. `forward_hop`: a relay task between the capture and the session (old `session::forward`) still holds the last batch when the join returns; 4 states |
| `flow_status.spock` | `Tracker::on_tcp`, `status_of` | A refusal means nothing answered; `connecting` means nothing happened yet; once the server answered, the flow never becomes a failed attempt | `errors_win_*`: a RST or ICMP error after the answer wins; `timeout_ignored` |

### Assumptions the models make

These are stated in the specs as `require`s and constants; the code relies on them:

- **TIME_WAIT outlasts the owner window.** The kernel keeps a closed 4-tuple out of use for 60 s; the store applies an owner only to flows seen within 5 s; a lookup ends within about 300 ms. `reuse_inside_window` shows the attribution fix needs this.
- **A probe exits when its stdin closes.** Both probe containers use `stdinOnce`, so the kubelet closes stdin when the attach connection drops; a probe never attached exits after 5 minutes (`scent probe`).
- **The TTL controller runs** (Kubernetes 1.23 and later): it deletes a finished Job with `ttlSecondsAfterFinished: 0` and its pod.
- **A created probe pod eventually starts or ends** (fairness on `start`). If its image never pulls and scent is gone, the Job's start deadline (`activeDeadlineSeconds` of 5 minutes, which scent raises to the capture length once the probe is attached) ends it, and the TTL controller deletes it. Measured in kind: gone 290 s after `kill -9` of scent during a pull that never succeeds.
- **An abandoned probe that was never attached** keeps running, unattended, for up to its 5-minute start timeout before it exits.

Node probe starts that fail with a timeout or an API error are tried up to 3 times (`PodState::Retry`), and a pod that stops running while it waits for its next try is not tried again; the model treats every failed start as final, which is the ephemeral-container rule. Each start has its own deadline (`START_TIMEOUT`, 180 s), because the Kubernetes client has no read timeout and one hung API call would otherwise keep a pod starting forever. The manager owns the first-probe deadline and answers the waiting command with the last real failure, and a failed start does not end the command while the last scan saw a pod that is still Pending (a rollout). What ran in a real cluster (kind, `tests/kind_test.sh`, which the CI `kubernetes` job also runs): ephemeral and node mode, a normal stop (no Job or pod left about 2 s later), and `kill -9` of scent while the probe was attached (Job and pod gone about 5 s later). Run by hand: an image the cluster cannot pull (both modes stop with the pull error, nothing left), and a probe pod deleted mid-capture (the capture ends normally, the pod shows "the probe connection closed"). The never-attached path (the 5-minute timeout) was not run.

### Trace check of the real tracker

It covers outbound TCP flows that start with the client's SYN; UDP, inbound flows and flows joined mid-stream are covered by unit tests and the Lean proofs, not by the trace check.

`tracker_runs_conform_to_the_flow_status_spec` (in `crates/scent-core/src/tracker.rs`) sends 150 random packet sequences (SYN, retries, SYN-ACK, data, RST and FIN from either side, the three ICMP errors, the timeout) through the real `Tracker`, logs the status after each packet, and checks every log with `spock trace` against model `trace`. With "two FINs close a flow" removed from the tracker, 6 of the 150 runs fail.

## Lean proofs (`formal/lean`)

| Module | Rust | Theorems |
|---|---|---|
| `Status.lean` | `tracker::status_of` | An answered UDP flow is open whatever ICMP error follows; an answered TCP flow is blocked only as `reset`; what `reset` means exactly; a TCP refusal means nothing answered; time changes an outcome only from `connecting`; `connecting` holds only before the timeout and before anything decided the flow (TCP and UDP stated apart); no outcome is both blocked and allowed |
| `Verdict.lean` | `store::verdict_of`, `headline_of` | The verdict of merged attempts is the `join` of the verdicts, and `join` is commutative and associative, so merging in any order gives the same verdict; a blocked destination had no attempt that got through; `unknown` never hides a blocked attempt |
| `Seq.lean` | `tracker::seq_behind` | A segment up to 2^30 - 1 bytes before the expected point is a retransmission, and one 1 to 2^31 bytes after it is a gap, at every point of the 2^32 wrap |
| `Ipv4.lean` | `parse::ipv4_body` | No input makes it panic (Rust's `clamp` panic is modeled); the transport header lies inside the capture, after a full IP header, and never past the IP total length. `old_panics` is the counterexample for the first version: 42 bytes captured, a header that claims 48 |
| `Addr.lean` | `addr::canonical` | Normalizing twice changes nothing; `::ffff:a.b.c.d` becomes exactly `a.b.c.d`; `::` and `::1` stay IPv6; any other address with its top 96 bits set stays IPv6 |

The status theorems quantify over a finite domain (13 Booleans and an ICMP kind); Lean's kernel checks them on all 32,768 inputs with `decide +kernel`, after a proved lemma that the enumeration misses none. No proof uses `sorry` or `admit`, and the project declares no axiom of its own. Nothing trusts code the kernel does not check (`native_decide`, `unsafe`, `implemented_by`, `extern`). `formal/lean/audit.sh` fails on any of these, and on any axiom beyond Lean's standard three (`propext`, `Classical.choice`, `Quot.sound`); it prints the axioms of all 26 theorems.

`crates/scent-core/tests/lean_model.rs` runs the Lean functions (`lake exe scent-model`) and the Rust functions on 166,156 inputs and requires the same answer. With the old UDP rule put back into Rust, it reports `Rust refused, Lean open`.

## Bugs this work found

| Bug | Found by | Reachable in real use? | Fix |
|---|---|---|---|
| An owner read for one connection was given to every connection on the same local port | Failing store test, then `attribution.spock` `by_local_port` | Yes: Linux lets connections to different remote ends share a local port | Owners match by local **and** remote end (`sockets::owner`, `Owner.remote`, `Store::apply_owner`) |
| Node probe pods could be left behind: a start canceled at the stop deadline, an early return when the UI fails, a detached stop cut off at exit, any crash | Code review, then `probe_cleanup.spock` `bare_pods` | Yes, on each of those paths | Node probes are Jobs with `ttlSecondsAfterFinished: 0`; scent always sends the stop signal and awaits every stop |
| An answered UDP flow became `refused` when an ICMP error came later | Writing the Lean theorem `udp_answer_is_final`; a failing tracker test | Yes, for example a DNS server that restarts | The answer outranks a later ICMP error |
| One packet whose IPv4 header claims more bytes than were captured made `clamp` panic and stopped the capture thread | Program verification in Lean (`Ipv4.lean`); a guided fuzzer then found it in 10,000 inputs (blind fuzzing missed it in 3 million, because random bytes almost never clear the fragment field) | Yes: any host on the captured network can send such a packet | `ipv4_body` checks that the header fits before it clamps |
| A refused flow whose port was used again before the next flush was never reported, and the new flow was sent twice | `flow_table.spock`; a failing tracker test | Yes, when a client retries from the same port within 250 ms | Retiring a dirty slot sends its last record; a reused slot keeps its place in the queue |
| A workload whose probes all failed made the command wait 180 s and then print a generic error; failed pods also took --max-pods room from healthy ones | `probe_manager.spock` | Yes: for example a 2-pod Deployment with an image the cluster cannot pull | Failed pods are not retried and not counted; the command gets the real error once every running pod failed (kind: 14 s, with the image-pull reason and its fix) |
| `doctor` joined the capture threads without reading their channel | `shutdown.spock` `join_only` | Not in practice: the 64-batch channel does not fill in the moment `doctor` runs | `doctor` closes the channel before joining |
| A probe that ended on its own (connection dropped, killed) kept its --max-pods place, and the status still counted it as attached | A code review, then `probe_manager.spock` `ended_take_room` (the first form of the property, "eventually settled", passed with the bug; it is now "always eventually settled") | Yes, in long captures | `Probe::ended`, checked on every rescan; the pod moves to `Done` |
| The last batch of a capture could be lost at stop | A code review, then `shutdown.spock` `forward_hop` | Yes: the final statistics or a probe's end could be missing | Captures send tagged batches straight into the session channel (`scent_capture::Sender`); no relay task |

Lean also rejected one claim: "`connecting` means the server sent nothing" is false, because a bare ACK from the server is not counted as an answer. The theorem now states exactly what holds.

Of the bugs found earlier by hand, this work would have caught the stale owner after port reuse: model `no_window` is that first design, and it fails. It would not have caught the macOS PKTAP setup, the `--agent` argument parsing, the missing dual-stack normalization or the fd-scan rate limit: those are platform APIs, command-line handling, or timing, outside these models.

## Not covered

- The k8s manager and the attribution thread are checked as models only; no trace from the running code is checked against them yet.
- The packet parsers beyond the IPv4 header bounds (DNS, TLS, QUIC, HTTP) have unit tests, RFC test vectors and the guided fuzzer (`cargo run -p scent-core --example shake`), not proofs.
- The models are small (two of each thing). Larger bounds, or `spock prove` for unbounded sizes, are the next step.
