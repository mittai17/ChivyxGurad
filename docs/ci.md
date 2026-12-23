# CI/CD and Reproducible Builds

This document describes the GitHub Actions workflows and reproducible Soroban contract build checks in [`.github/workflows/p0.yml`](../.github/workflows/p0.yml) and [`.github/workflows/p1.yml`](../.github/workflows/p1.yml).

## Action Pinning and Runner Environment

Both workflows run on `ubuntu-24.04` with least-privilege permissions (`contents: read`, elevated only in the manual `publish` job for `github-pages`) and pin all third-party actions to full 40-character commit SHAs:

- `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`, `persist-credentials: false`)
- `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` (`v1`, honors [`rust-toolchain.toml`](../rust-toolchain.toml))
- `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`v2.9.3`)
- `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`)
- `actions/upload-pages-artifact@56afc609e74202658d3ffba0e8f6dda462b719fa` (`v3.0.1`)
- `actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e` (`v4.0.5`)

Tooling installed in CI matches the pinned workspace toolchain:
- Rust `1.99.1` with `rustfmt`, `clippy`, `wasm32v1-none`, and `wasm32-unknown-unknown`
- `stellar-cli` `30.1.0` (`--locked`)
- `cargo-audit` `0.23.0` (`--locked`)
- `gitleaks` `v8.30.1` (`linux_x64` tarball verified against SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`)

## P0 Workflow Coverage (`.github/workflows/p0.yml`)

Triggered on `push` and `pull_request` across two jobs:

1. **`checks`**:
   - Toolchain & target verification (`rustup show active-toolchain`, `rustup target list --installed`)
   - `cargo fmt --all -- --check`
   - `cargo check --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none`
   - `cargo clippy --locked --workspace --all-targets -- -D warnings`
   - `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`
   - `chivyxgurad-demo-target` feature-matrix tests: default (`V1`), `--features buggy-v2`, `--features corrected-v2`, and `--features corrected-v3`
   - `cargo test --locked --workspace`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
   - `stellar contract build --locked` plus variant builds (`release-gate`, `demo-target` V1, `buggy-v2`, `corrected-v2`, `corrected-v3`), deterministic rebuild byte-equality verification (`cmp -s`), `artifacts/SHA256SUMS`, and `BuildInfo` metadata (`artifacts/build-info-*.json`) uploaded as `p0-reproducible-wasm-artifacts`
2. **`security`**:
   - `git diff --check` (working tree and full repository whitespace/conflict-marker check)
   - Deterministic tracked-file scan blocking `local-keys/`, `*.key`, `*.pem`, `*.sk`, `*.secret`, `.env*` (except `.env.example`), PEM private key headers, and non-fixture Stellar secret seeds
   - Full git history scan via pinned `gitleaks git --no-banner --redact`
   - `cargo audit` using pinned `cargo-audit 0.23.0`: prints the full unfiltered advisory report and fails closed on any vulnerability other than the two upstream `soroban-sdk 30.1.0` / `soroban-env-host 30.0.1`-locked transitive advisories (`RUSTSEC-2026-0387`, `RUSTSEC-2026-0620`) documented in [`SECURITY.md`](../SECURITY.md) and [`docs/limitations.md`](limitations.md)

## Clean-Checkout Onboarding Verification

To verify the workflows and [`README.md`](../README.md) build steps from a clean checkout without relying on a pre-warmed workspace `target/` directory:

1. Copy all tracked and non-ignored files into a fresh directory and initialize a clean Git repository.
2. Run the exact `checks` and `security` command sequence (`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, `--locked`).
3. Verify byte-identical WASM output (`sha256sum` / `cmp -s`) across independent builds.

Note: Hosted GitHub Actions execution requires a Git remote and repository push by the operator.
