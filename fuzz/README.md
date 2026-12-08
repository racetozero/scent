# Fuzz targets

Every parser that reads untrusted bytes, and the whole pipeline, under
libFuzzer. This is its own Cargo workspace: it needs nightly, and the main
workspace's `unsafe` ban and cross-target checks do not apply to it.

| Target | Input | Checks |
|---|---|---|
| `tracker` | A sequence of packets (time step, link type, direction hint, interface, bytes) | Parse, track, flush, store and every report format: no panic, no overflow, no packet counted twice |
| `names` | Bytes | TLS ClientHello, DNS, HTTP head, host names, QUIC Initial: no panic, and names are in normal form |
| `quic_frames` | A connection ID and up to six payloads, sealed as valid QUIC v1 Initials | The frame and CRYPTO reassembly code behind the encryption |
| `wire` | JSON lines, as a Kubernetes probe sends them | Store and every report format with hostile field values |

## Run

```sh
cargo install cargo-fuzz
# Seeds from the golden trace (crates/scent-core/src/golden.rs):
SCENT_FUZZ_SEEDS=$PWD/fuzz/corpus cargo test -p scent-core golden
cd fuzz
cargo +nightly fuzz run tracker corpus/tracker -- -max_len=65536 -max_total_time=3600
cargo +nightly fuzz run names corpus/names -- -max_len=20000 -max_total_time=3600
cargo +nightly fuzz run quic_frames corpus/quic_frames -- -max_len=20000 -max_total_time=3600
cargo +nightly fuzz run wire corpus/wire -- -max_len=65536 -max_total_time=3600
```

A crash writes its input to `artifacts/<target>/`. Reproduce it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`, then add a unit
test with the same input next to the code it breaks.
