default:
    @just --list

# Run every Rust test (nextest; doc tests need cargo test).
test:
    @cargo nextest run --workspace --all-targets
    @cargo test --workspace --doc

# Format, lint with warnings as errors (this OS, Linux musl and Windows), and test.
check: test
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
    cargo clippy -p scent-capture --features npcap --target x86_64-pc-windows-gnu -- -D warnings
    just linux "cargo clippy --workspace --all-targets -- -D warnings"

# Run a command in a Linux (musl) build container: just linux "cargo build -p scent"
linux CMD:
    docker run --rm -v "$PWD":/src -v scent-cargo:/usr/local/cargo/registry -w /src -e CARGO_TARGET_DIR=/src/target/linux rust:alpine sh -c 'apk add -q musl-dev && {{CMD}}'

# Packet capture end to end inside a Linux container (allowed, dropped and refused attempts).
capture-test:
    just linux "cargo build -q -p scent"
    sh tests/capture_test.sh target/linux/debug/scent docker

# Build the probe image and capture a deployment in a throwaway kind cluster.
k8s-test:
    sh tests/kind_test.sh

# Formal checks: Spock models, Lean proofs and their audit, and the Rust code against both.
verify:
    spock test formal/spock
    sh formal/lean/audit.sh
    SCENT_REQUIRE_FORMAL=1 cargo nextest run -p scent-core

# Measure the per-packet cost of the flow tracker.
bench:
    cargo bench -p scent-core --bench ingest

# Build a release binary with profile-guided optimization (--packets trains the packet path under sudo).
pgo-build *ARGS:
    python3 scripts/pgo.py {{ARGS}}

# Build and verify the release archive for this machine (versions and CHANGELOG must match).
release-check VERSION:
    scripts/release.sh check {{VERSION}}

# Test the shell installer against a local release.
installer-test:
    sh tests/installer_regression.sh
    shellcheck -x install.sh tests/installer_regression.sh scripts/release.sh

# Install scent into ~/.cargo/bin.
install:
    cargo install --path crates/scent
