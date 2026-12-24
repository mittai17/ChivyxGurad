# CI/CD and Reproducible Builds

This document describes the GitHub Actions workflows and reproducible Soroban contract build checks in [`.github/workflows/p0.yml`](../.github/workflows/p0.yml) and [`.github/workflows/p1.yml`](../.github/workflows/p1.yml).

## Action Pinning and Runner Environment

Both workflows run on `ubuntu-24.04` with least-privilege permissions (`contents: read`, elevated only in the manual `publish` job for `github-pages`) and pin all third-party actions to full 40-character commit SHAs:

- `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`, `persist-credentials: false`)
- `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` (`v1`, explicit inputs match [`rust-toolchain.toml`](../rust-toolchain.toml))
- `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`v2.9.3`)
- `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`)
- `actions/upload-pages-artifact@56afc609e74202658d3ffba0e8f6dda462b719fa` (`v3.0.1`)
- `actions/deploy-pages@d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e` (`v4.0.5`)

Tooling installed in CI matches the pinned workspace toolchain:
- Rust `1.99.1` with `rustfmt`, `clippy`, `wasm32v1-none`, and `wasm32-unknown-unknown`
- `stellar-cli` `30.1.0` (`--locked`)
- `cargo-audit` `0.23.0` (`--locked`)
- `gitleaks` `v8.30.1` (`linux_x64` tarball verified against SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`)

The Linux Stellar CLI source build uses `hidapi` with the `libudev` backend. Both workflows install Ubuntu's `libudev-dev` package so `pkg-config` can locate the headers and `.pc` file. The [first public run](https://github.com/mittai17/ChivyxGurad/actions/runs/51487357394) passed its security job but stopped at Stellar CLI installation before the hosted tests. A separate public clone reproduced the exact demo WASMs and passed 112 workspace tests, both Clippy modes, and warning-free rustdoc locally; that does not turn the first hosted run into a pass.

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
   - `cargo audit` using pinned `cargo-audit 0.23.0`: refreshes the advisory database and checks one JSON result. It prints every vulnerability and warning and fails on scan errors or any vulnerability other than the two exact advisory/package/version tuples in [known limitations](limitations.md#dependency-advisories). A pass does not mean the lockfile is advisory-free.

## Clean-Checkout Onboarding Verification

To verify the workflows and [`README.md`](../README.md) build steps from a clean checkout without relying on a pre-warmed workspace `target/` directory:

1. In a separate directory, create a detached worktree at the exact reviewed commit: `git worktree add --detach <new-directory> <commit>`. Do not copy untracked files, local settings, or keys. Retain Git history for the history scan.
2. Run the workflow's exact `checks` and `security` commands (`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, `--locked`), with a fresh build directory and `RUNNER_TEMP` set.
3. Verify byte-identical V1 and release-gate WASMs using `cmp` across the two independent Cargo target directories. The other fixture variants are built separately and recorded in `SHA256SUMS`.

Local verification exercised the dependency gate against real audit output, ran the redacted history scan, and produced matching V1 and release-gate WASMs in separate target directories. The full clean-checkout workflow and GitHub runs are still open. Hosted execution requires an authorized remote and push.

The 2026-12-23 working-tree run passed all 111 tests, including the research registry, with no exclusions. The [verification handoff](submission/phase-1-verification.md) lists the exact commands, local WASM hashes, and dependency and secret scan results. That run does not establish hosted CI or clean-checkout reproducibility for the intended public commit.

## Studio desktop smoke

Generate two `compare` reports from V1: one against buggy V2 (exit `3`, five failures), one against corrected V2 (exit `0`, nine passes). Start Studio with the buggy report:

```bash
cargo run --locked -p chivyxgurad-studio -- --evidence <buggy-report.json>
```

Open each of the nine sidebar areas: **Command Center**, **Smart Contract Explorer**, **Contract Intelligence**, **Regression Findings**, **Quantum Security**, **Release Management**, **Policy & Authorization**, **Evidence Explorer**, and **Transaction Explorer**. In **Regression Findings**, select **Fail / Error**, then **Passed**, and check the rows change. Replace the evidence path with the corrected report and load it. Verify the passing result replaces the buggy report. Load a nonexistent path and check that the old comparison is no longer shown; then select **Clear** and check the empty state. If using Xvfb on a Wayland host, unset `WAYLAND_DISPLAY` and set `GDK_BACKEND=x11` for the smoke process. This checks local report interactions, not live RPC or a populated Testnet packet.

[Hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) passed for the 2026-12-24 Studio follow-up at `d40cd84`. The local 2026-12-24 final native QA harness recorded **134 checks, 0 failures** with screenshots and AT-SPI accessible-text captures under `/tmp/opencode/chivyx-phase1-final.Sqq5z4/` (local temporary evidence, not a published artifact). It covered all nine screens at 1500×960, 1024×768, 900×700, 720×640, and 640×600; six packet states (`completed`, `signed`, missing signature, rejected signature, pending journal, failed journal); 65 ms path typing; a missing-path error; findings filters; keyboard Tab; command-palette search/no-match/Enter/Escape focus restoration; and palette bounds after scrolling at 640×600. Smart Contract Explorer's release-history and observed-event tables are stacked full-width to avoid desktop column squeezing.

## CLI dashboard and completion smoke

Build with the optional dashboard feature and verify streaming commands reject JSON:

```bash
cargo build --locked -p chivyxgurad-cli --features dashboard
target/debug/chivyxgurad completions bash > /tmp/chivyxgurad.bash
target/debug/chivyxgurad --json dashboard --packet <DIR>
target/debug/chivyxgurad dashboard --packet <DIR>
```

The completion script prints to stdout (all five shells exit `0`); `dashboard` without a TTY or with `--json` exits `2`. In a PTY, the local 2026-12-23 run of 34 checks / 0 failures exercised **Verify**, **Comparison**, and **Receipt**, keyboard tab/back-tab, End/Home/PageDown/PageUp/arrow scrolling, `r` reload, `q` and `Ctrl+C` exit with alternate-screen/cursor restoration, `NO_COLOR`, explicit `--report` override, packet `report.json` fallback, missing `receipt.json` honesty, and the small-terminal resize guard. The dashboard never contacts RPC and has no signing, release-approval, deployment, or submission action.
