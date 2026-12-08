default:
    @just --list

# Run every Rust test.
test:
    @cargo nextest run --workspace
    @cargo test --workspace --doc

# Format, lint with warnings as errors (this OS, Linux musl and Windows), and test.
check: test
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
    just linux "cargo clippy --workspace --all-targets -- -D warnings"

# Run a command in a Linux (musl) build container: just linux "cargo test --workspace"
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
    SCENT_REQUIRE_FORMAL=1 cargo test -p scent-core --test lean_model
    SCENT_REQUIRE_FORMAL=1 cargo test -p scent-core tracker_runs_conform

# Measure the per-packet cost of the flow tracker.
bench:
    cargo bench -p scent-core --bench ingest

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
