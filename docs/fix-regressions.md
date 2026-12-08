# Fix regressions

Each bug fixed by the `fix:` commits up to 0.0.2 (e53307a, 3b1cb57, 7174f3c,
dfb020e, 9233ee3, 1b0a296, 3ad9d21, 875c915, d38597f, 4dcee0d), the check that
keeps it fixed, and whether that check was seen to fail on the fix commit's
parent (`<hash>~1`).

How the parent runs were made: a scratch worktree at `<hash>~1`, only the test
copied in, then `cargo nextest run` on that test. "Adapted" means the test was
changed only for an API that did not exist yet, not in what it asserts.
Each listed test passes at HEAD.

Values in the last column:

- **FAILS**: an assertion failed on the parent (the message seen is quoted).
- **COMPILE-ERROR**: the test calls an API the parent does not have. This is
  not proof; the row names the test that gives the proof.
- **not verified on parent**: the check runs only in CI, in a cluster, on
  Windows, or under sudo on Linux.
- **no automated coverage**: no test or script exercises the bug. These need a
  Kubernetes API that hangs, a terminal that drops, a signal at a set moment,
  wrapped pids or Windows. A wall-clock test would be flaky.

New tests live in `crates/*/tests/regressions.rs` and
`crates/{scent,scent-tui}/src/regressions.rs`.

| Commit | Bug | Test | Fails on parent? |
|---|---|---|---|
| e53307a | `crates/scent-tui/src/app.rs` was not rustfmt-formatted, so the CI format step failed. | `.github/workflows/ci.yml` job `test`, step "Format" (`cargo fmt --all --check`) | FAILS: `cargo fmt --all --check` on 164a423 prints a diff in `crates/scent-tui/src/app.rs` |
| e53307a | The Lean model test ran `lake --version` outside `formal/lean`, so elan did not use the pinned Lean version and the Rust-against-Lean check did not run as required. | `.github/workflows/ci.yml` job `formal`, step "Rust against the Lean model and the Spock spec" (`crates/scent-core/tests/lean_model.rs::rust_matches_the_lean_model` with `SCENT_REQUIRE_FORMAL=1`) | not verified on parent |
| e53307a | Windows checkouts had CRLF line ends, so the embedded agent skills did not equal `.agents/skills` and shell scripts failed in Linux containers. | `crates/scent/src/skill.rs::tests::embedded_skills_match_agents_skills` on the `windows-latest` leg of job `test` | not verified on parent |
| 3b1cb57 | On a busy Linux host one `/proc/*/fd` scan took hundreds of ms, so a refused or short connection closed before a scan and stayed unattributed. | `tests/capture_test.sh` check "slower attempts are attributed to curl" (job `capture-linux`) | not verified on parent |
| 7174f3c | `std::process::exit` is `ExitProcess` on Windows and skips C runtime exit handlers, so the PGO training run wrote no profile and the Windows release had no PGO. | `.github/workflows/release.yml` step "Train target-specific PGO profile" (`scripts/pgo.py` fails when no profile is usable) | not verified on parent |
| dfb020e | A connection between two local ends (127.0.0.1, or a lookup to 127.0.0.53) was keyed at the server as ingress: the client's egress never showed, and a scoped capture lost failed lookups to a local resolver. | `crates/scent-core/src/tracker.rs::tests::a_connection_between_two_local_ends_is_egress_and_ingress` (existing); also `tests/capture_test.sh` check "IPv6: a served port is the client's allowed egress" | FAILS: owners asked for `[(8080, 40400), (40500, 53)]` (the TCP flow is oriented at the server) |
| dfb020e | An HTTP Host header `example.com.` kept the root dot, so it was a destination apart from `example.com`. | `crates/scent-core/tests/regressions.rs::an_http_host_with_the_root_dot_names_the_same_host` (new). `crates/scent-core/src/addr.rs::canonical_tests::host_names_lose_case_and_the_root_dot` (existing) is COMPILE-ERROR: `addr::host_name` is not on the parent (seen absent, not compiled). | FAILS (adapted: `http::parse` returned a `Request`): got `Some("example.com.")` |
| dfb020e | A proxy request for `example.com.` kept the root dot, so it was a separate destination. | `crates/scent-capture/tests/regressions.rs::a_proxy_request_with_the_root_dot_names_the_same_host` (new) | FAILS (adapted: `proxy::start` returned the address): got `"example.com."` |
| 9233ee3 | The Kubernetes client has no read timeout, so one hung API call kept a pod "Starting" for ever. | none | no automated coverage |
| 9233ee3 | The fixed 210 s first-probe deadline cut the second retry short and printed a generic error. | none | no automated coverage |
| 9233ee3 | A pod waiting for a retry that stopped running kept its `--max-pods` place for ever. | none | no automated coverage |
| 9233ee3 | Probes that ended were not noticed while the API failed, and the probe of a deleted single pod did not stop. | none | no automated coverage |
| 9233ee3 | A failed start of a pod no longer tracked, or during a rollout, ended the waiting command. | none | no automated coverage |
| 9233ee3 | Ephemeral probes ignored `--max-duration` and ran the 12 h default. | none | no automated coverage |
| 9233ee3 | `scent k8s` accepted `--interface` and ignored it. | `crates/scent/tests/regressions.rs::k8s_rejects_interface` (new) | FAILS: message was "cannot load the Kubernetes configuration ...", no `--interface` |
| 9233ee3 | `scent k8s --loopback` was not passed to the probes. | none | no automated coverage |
| 1b0a296 | `scent run --proxy`: an attempt still connecting when the command exited was lost from the report and the exit code. | `crates/scent/tests/regressions.rs::run_with_proxy_reports_an_attempt_still_connecting_at_exit` (new, unix) | FAILS: `"destinations":[]` |
| 1b0a296 | An upstream proxy that held a CONNECT without an answer kept the attempt open for ever. | `crates/scent-capture/tests/regressions.rs::an_upstream_that_never_answers_ends_the_attempt_as_no_reply` (new) | FAILS (adapted: `proxy::start` returned the address; `CONNECT_TIMEOUT` was private): no record within 15 s |
| 1b0a296 | `scent run --tui` left the command running when the UI failed (a dropped terminal). | none (needs a terminal) | no automated coverage |
| 1b0a296 | After the UI, `-f`/`-o` were ignored and the report file was never written. | `crates/scent/src/regressions.rs::the_report_file_is_written_after_the_terminal_ui` (new) | FAILS: "-o after the UI writes the report" |
| 1b0a296 | `scent report --tui` always exited 0 and ignored `--fail-on-blocked`. | none (needs a terminal) | no automated coverage |
| 1b0a296 | `scent update` showed the installer's messages about its staging folder. | none (downloads the installer) | no automated coverage |
| 3ad9d21 | `scent watch --nope --agent` printed plain text, not an agent envelope (agent mode was read by a parse that stopped at the bad flag). | `.github/workflows/ci.yml` job `test`, step "Agent envelope for a bad flag". `crates/scent/src/main.rs::tests::agent_mode_and_command_are_read_without_parsing` (existing) is COMPILE-ERROR: `agent_mode` and `command_of` are not on the parent. | FAILS: the step's check run against the parent binary printed clap's plain text |
| 3ad9d21 | Every argument error envelope named the command "scent" and kept clap's "error:" prefix and usage block in the message. | `crates/scent/tests/regressions.rs::an_argument_error_envelope_names_the_command_without_clap_usage` (new) | FAILS: `"command":"scent"`, message "error: unexpected argument ..." |
| 875c915 | The Processes view counted every client of a local server as its own destination. | `crates/scent-tui/src/regressions.rs::the_processes_view_counts_a_servers_clients_as_one_destination` (new) | FAILS: flows and destinations were `["3", "3"]` |
| 875c915 | A node probe for a pod with no IP yet took the node's addresses as the pod's, and reported them as its source addresses. | none (node probe in a cluster) | no automated coverage |
| 875c915 | The fd sweep took the highest pid as the newest process; after pids wrap, new processes were not read first. | none (needs wrapped pids) | no automated coverage |
| 875c915 | The node probe entered the pod's network namespace through its lowest pid, not its oldest process (the sandbox). | none (needs wrapped pids on a node) | no automated coverage |
| d38597f | A recording from a scent with another event format gave a parse error or wrong data, not the two versions and the fix. | `crates/scent/src/session.rs::tests::a_recording_in_another_event_format_names_the_scent_that_wrote_it` (existing) | FAILS: "rec.ndjson has no sources" |
| d38597f | A probe from a scent with another event format gave a parse error or wrong data. | none (needs an attached pod) | no automated coverage |
| d38597f | CI and `scripts/release.sh` did not run doc tests, and CI nextest did not run bench and example targets. | `.github/workflows/ci.yml` job `test`, step "Test" | not verified on parent |
| 4dcee0d | A connection between two local ends was only the client's egress, so a capture scoped to a local server lost its loopback clients. | `crates/scent-core/src/tracker.rs::tests::a_connection_between_two_local_ends_is_egress_and_ingress` (existing) | FAILS: owners asked for `[(40400, 8080), (40500, 53)]` (no server view) |
| 4dcee0d | Node probe API calls (Job create, deadline patch, delete) had no time limit. | none | no automated coverage |
| 4dcee0d | A retried start lost its failure, so the first-probe deadline gave a generic error. | none | no automated coverage |
| 4dcee0d | Interrupting `scent k8s` before a probe ran was an invalid-argument error, not exit 0 with "ended: interrupted". | none (cluster and a signal) | no automated coverage |
| 4dcee0d | A deleted single pod was reported as "has no pods yet". | none | no automated coverage |
| 4dcee0d | An argument error typed with an alias (`kube --bad`) was named "watch". | `crates/scent/src/main.rs::tests::agent_mode_and_command_are_read_without_parsing` (existing) | FAILS: `command_of("scent --agent kube --bad")` was `"watch"` |
| 4dcee0d | A parsed command was named from a guess at argv, so a command typed by its alias (`kube`) was named "watch". | `crates/scent/tests/regressions.rs::a_command_typed_by_its_alias_is_named_in_the_envelope` (new) | FAILS: `"command":"watch"` |
| 4dcee0d | Recordings named their writer "recording", not the scent version, so a format mismatch could not say which scent renders the file. | `crates/scent/src/regressions.rs::a_recording_names_the_scent_version_that_wrote_it` (new) | FAILS: header `scent` was `"recording"` |
| 4dcee0d | `pod_pids` sorted by an uncached start time, so a process that exited during the sort could make it panic. | none (a race on Linux `/proc`) | no automated coverage |
| 4dcee0d | The socket poller sent its processes to the attribution thread, which could get them after the stop, so the last round's processes had no name. | `crates/scent-capture/tests/regressions.rs::the_socket_poller_reports_the_process_of_each_new_connection` (new) | FAILS (adapted: `Poller::poll` took a third argument): "and reports the process with it" |
| 4dcee0d | The attribution thread saw a stop only after up to 500 ms. | none (timing) | no automated coverage |
| 4dcee0d | `linger` waited for the next batch or the whole 10 s proxy timeout, so `scent run --proxy` with an attempt in flight always waited 10 s. | `crates/scent/src/regressions.rs::linger_ends_soon_after_the_last_proxy_attempt` (new) | FAILS: "lingered 10.0s" |
| 4dcee0d | `scent run` lingered after an interrupt. | none (a signal with a connection pending) | no automated coverage |
| 4dcee0d | A failed final flush of a recording was not reported, so scent announced a complete recording. | `crates/scent/src/regressions.rs::a_recording_that_cannot_be_flushed_says_so` (new, unix) | FAILS: no "cut short" warning |
| 4dcee0d | A missing or blocked PowerShell was retried every 3 s without a word. | none (Windows only) | no automated coverage |
| 4dcee0d | The TUI row key left out attribution, so a selected row jumped when the same host:port was also unattributed. | `crates/scent-tui/src/regressions.rs::a_selected_row_stays_put_when_the_same_host_is_also_unattributed` (new) | FAILS: selection moved from 1 to 0 |

Incomplete at 0.0.2: the dfb020e host-name rule removes only one trailing dot,
so `example.com..` is still a destination apart from `example.com`. 58bdae0
fixes it, with a test in `crates/scent-core/src/addr.rs`.

Left out, because they fix no product bug: refactors and dead code ("Structure",
"Dead"), checks added without a bug (Npcap lint, nextest filters, the second CI
envelope check, IPv6 tracker tests, QUIC v2 and TUI test fixes, the
`capture_test.sh` failure output), the `pgo.py` cleanup, and the `-d` help
text.
