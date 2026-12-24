<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" width="360" alt="ChivyxGurad — Registration Cut">
</picture>

# ChivyxGurad

**Test the upgrade. Approve the exact bytes. Verify what landed.**

Release assurance for Stellar Soroban smart contracts — differential testing, hybrid Ed25519 + ML-DSA-65 approvals, and independent verification from reviewed source to the installed executable.

[![P0 release checks](https://github.com/mittai17/ChivyxGurad/actions/workflows/p0.yml/badge.svg?branch=main)](https://github.com/mittai17/ChivyxGurad/actions/workflows/p0.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)
[![Rust 1.99.1](https://img.shields.io/badge/rust-1.99.1-orange?style=flat-square)](rust-toolchain.toml)
[![Stellar Testnet · Protocol 30](https://img.shields.io/badge/Stellar-Testnet%20%C2%B7%20Protocol%2030-6f42c1?style=flat-square)](docs/testnet.md)
[![Status: experimental prototype](https://img.shields.io/badge/status-experimental%20prototype-ffb000?style=flat-square)](#status--limitations)

[Quick start](#quickstart) · [Key features](#key-features) · [Architecture](#architecture) · [Testnet evidence](#verified-testnet-evidence) · [CLI](#cli-at-a-glance) · [Studio](#studio) · [Security](#security-model) · [Docs](#documentation)

</div>

![ChivyxGurad Studio Command Center showing offline signature outcomes, recorded receipt and a pending live check](docs/images/studio-command-center.png)

<p align="center"><sub>Native Dioxus Studio Command Center, cropped to remove the local path. Imported receipts are shown as recorded evidence, not live ledger verification.</sub></p>

## Overview

A Soroban contract can keep its address and stored state while its executable changes. A passing test run does not prove that the tested artifact is the artifact that landed. ChivyxGurad links the **exact candidate WASM**, its **differential test report**, a **contract-enforced hybrid approval**, and the resulting **on-chain receipt** into one independently verifiable release.

It is built for Soroban maintainers, security reviewers, and protocol teams preparing post-quantum contract governance on Stellar Protocol 30 (CAP-87), where Soroban verifies Ed25519 and ML-DSA-65 natively.

> [!IMPORTANT]
> ChivyxGurad is an unaudited, Testnet-only experimental prototype for the guarded-counter contract ABI. The release gate requires both Ed25519 and ML-DSA-65 approvals at the contract level; outer Stellar account transaction authorization remains separate. Never supply a secret key or seed phrase as a command-line argument.

## Key features

- **Hybrid post-quantum approval gate** — Ed25519 **and** ML-DSA-65 signatures over the same canonical 340-byte `ReleaseManifestV1`, verified on-chain with Soroban's native `ed25519_verify` and `ml_dsa_65_verify`.
- **Exact-artifact binding** — the signed manifest commits to the previous and candidate WASM hashes, report hash, optional build commitment, target and network IDs, policy epoch, release sequence, and expiry ledger.
- **Differential + static assurance** — real Soroban WASM execution against persisted state for nine guarded-counter scenarios, plus non-executing `interface` checks over exports, `contractenvmetav0`, `contractspecv0`, and host imports.
- **Fail-closed live workflow** — two-step simulate/sign/broadcast flow, transaction journals before broadcast, finality polling, exact installed-WASM equality checks, and resume-from-journal recovery.
- **Independent seven-check verifier** — recomputes digests, verifies both signatures and policy binding, and reports `is_verified: true` only after live ledger reconciliation of transaction, receipt, event, policy, and active executable.
- **Read-only evidence surfaces** — a nine-area native Studio desktop/HTML console, a Ratatui terminal dashboard, and portable `export` / `import` packets for air-gapped review.
- **Honest evidence labels** — imported receipts are labeled unverified, pending submissions never report success, and stored policy snapshots are not presented as current chain state.

## Verified Testnet evidence

| Evidence | Observed result |
| --- | --- |
| [Guarded-counter contract](https://stellar.expert/explorer/testnet/contract/CAYFFCT5QEI45UGEQLXPITCI232GSC3HPQFV7V57LM4JXSAINQ6B4NB3) | Stellar Testnet, Protocol 30 |
| [V1 → corrected V2 upgrade](https://stellar.expert/explorer/testnet/tx/4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12) | Succeeded at ledger `6405595`; persisted counter stayed `2` |
| [Published release packet](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/ChivyxGurad-v0.1.0-Testnet-evidence.zip) | Offline verify: `Executed`, `is_verified: false`, exit `5` — a stored receipt is not current ledger proof |
| Independent read-only replay | `Verified`, `is_verified: true`, all seven checks passed using only public information |
| Negative cases | Classical-only approval and replay were rejected in simulation; a modified candidate byte was rejected offline. None was broadcast. |

See the [Testnet record](docs/testnet.md) and [completed-packet replay](docs/submission/testnet-scope.md#completed-evidence-and-independent-replay) for transaction hashes, ledger numbers, RPC scope, and the distinction between simulations and confirmed transactions.

## Architecture

```mermaid
flowchart LR
  A["Current and candidate WASMs"] --> B["Rust runner: differential report"]
  B --> C["Canonical 340-byte release manifest"]
  D["Ed25519 approval"] --> E["Soroban gate: require both signatures"]
  F["ML-DSA-65 approval"] --> E
  C --> E
  E --> G["Executable update and receipt"]
  C --> H["Independent CLI verifier"]
  G --> H
  H --> I["7-check verification result"]
```

| Layer | Crates / contracts | Responsibility |
| --- | --- | --- |
| Protocol | `crates/protocol` | Canonical `ReleaseManifestV1`, domain tags, key IDs, golden vectors; `no_std` |
| Cryptography | `crates/crypto` | Ed25519 + ML-DSA-65 key generation, signing, verification, `zeroize` key containers |
| Evidence & runner | `crates/evidence`, `crates/runner` | Bounded packet I/O, differential execution, static interface inspection |
| Stellar adapter | `crates/stellar` | Testnet RPC, simulation, submission journals, finality polling, event indexing |
| Verification | `crates/verifier` | Independent offline checks and live ledger reconciliation |
| Contracts | `contracts/guard-interface`, `contracts/demo-target`, `contracts/release-gate` | `no_std` policy, hybrid signature enforcement, guarded upgrade and standalone gate |
| Applications | `apps/cli`, `apps/studio` | CLI/TUI reviewer tools and native Dioxus read-only evidence console |

Read the [architecture guide](docs/architecture.md), [interfaces](docs/interfaces.md), and [wire format](docs/protocol.md) for the full design.

## Quickstart

**Prerequisites:** [rustup](https://rustup.rs/) and [Stellar CLI](https://developers.stellar.org/docs/tools/cli) 30.1.0 with default features. `rust-toolchain.toml` pins Rust and the WASM targets. On Ubuntu 24.04, install the desktop build packages listed in [CI](.github/workflows/p0.yml).

```sh
git clone https://github.com/mittai17/ChivyxGurad.git
cd ChivyxGurad
bash scripts/local-demo.sh
```

The one-command local demo needs **no account, keys, or Testnet writes**. It builds the real Soroban fixtures and demonstrates:

- **Buggy V2** — increments by two instead of one; fails five of nine scenarios and returns exit `3`.
- **Corrected V2** — passes all nine scenarios and returns exit `0`.
- **Static interface check** — reports `COMPATIBLE` separately from behavioral results.

The script prints its artifact directory and a command to open the corrected comparison in Studio. First-time builds may download dependencies. No transaction is signed or broadcast.

To build or start each tool separately:

```sh
cargo build --locked -p chivyxgurad-cli
stellar contract build --locked
cargo run --locked -p chivyxgurad-studio
```

The debug CLI is `target/debug/chivyxgurad`; examples below alias it as `cli=target/debug/chivyxgurad`. Add `--json` for compact machine-readable output.

## CLI at a glance

| Command | What it does |
| --- | --- |
| `compare --from v1.wasm --to v2.wasm --out report.json` | Runs nine differential scenarios; returns `3` on regression and still writes the report. Scoped to the guarded-counter ABI. |
| `interface --from v1.wasm --to v2.wasm --out interface-report.json` | Static WASM metadata, export/spec and import compatibility check; never executes either binary. |
| `init` / `release prepare` | Snapshots live policy, verifies the deployed executable, runs tests and writes an unsigned release packet. |
| `release sign` / `verify --packet` | Each signer independently checks the manifest and adds one signature; offline verification checks evidence without claiming live ledger state. |
| `release upload` / `release execute` | Install the exact approved WASM and execute the guarded upgrade through journaled, interactively confirmed transactions. |
| `verify --packet --tx TX` | Read-only live reconciliation of transaction, receipt, event, policy and active executable. |
| `release export` / `release import` | Portable signed evidence packets for independent review. |
| `inventory`, `index-events`, `status`, `keys generate`, `completions` | Local inventory, confirmed event paging, status, disposable key generation and five-shell completion scripts. |

**Exit codes:** `0` acceptable/completed · `2` invalid input or local precondition failure · `3` failed comparison, rejected simulation/result, or unsupported operation · `4` Stellar CLI/RPC adapter failure · `5` incomplete evidence, pending/unconfirmed transaction, or draft/awaiting approvals. Always inspect `status` and `is_verified`: offline verification returning `0` means `Ready`, not ledger-verified.

## Review the published packet without keys

Download the [v0.1.0 evidence ZIP](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/ChivyxGurad-v0.1.0-Testnet-evidence.zip) and [SHA256SUMS](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/SHA256SUMS), then verify and unpack:

```sh
sha256sum --ignore-missing --check SHA256SUMS
unzip ChivyxGurad-v0.1.0-Testnet-evidence.zip -d full-orbit-evidence
```

From the repository root, import the packet and verify it locally:

```sh
evidence=/path/to/full-orbit-evidence/ChivyxGurad-testnet-evidence-z70ruowd
cargo build --locked -p chivyxgurad-cli --features dashboard
cli=target/debug/chivyxgurad
"$cli" release import --file "$evidence/release-packet.json" --out review-packet
"$cli" --json verify --packet review-packet
```

For this packet, offline verification reports `Executed`, `is_verified: false`, and exit `5`: the receipt is stored, but current ledger state was not checked. Inspect the same bytes in [Studio](#studio) or the [terminal dashboard](#terminal-dashboard):

```sh
cargo run --locked -p chivyxgurad-studio -- review-packet
"$cli" dashboard --packet review-packet
```

An optional live read-only replay needs only the public source address and transaction in the [Testnet record](docs/submission/testnet-scope.md#completed-evidence-and-independent-replay). No signer key is required. RPC limits, a Testnet reset, or a newer upgrade may prevent a live match; `live-replay.json` in the bundle is archived evidence, not a substitute for a current check.

## Studio

Studio is a read-only nine-area Dioxus 0.7.10 desktop/HTML evidence console:

**Command Center · Smart Contract Explorer · Contract Intelligence · Regression Findings · Quantum Security Center · Release Management · Policy & Authorization · Evidence Explorer · Transaction Explorer**

It includes a source bar for packet, report, interface, event and resource inputs, a `Ctrl/⌘ K` command palette, and keyboard-focus restoration. Start with no argument to enter a path in the UI, or open a packet directory or comparison report directly:

```sh
cargo run --locked -p chivyxgurad-studio -- release-packet
cargo run --locked -p chivyxgurad-studio -- report.json
```

Studio shows scenario results, manifest bindings, seven-check offline verification, resource metering, and imported event-index pages. It never invents security scores or verified badges. Standalone imported receipts are labeled `Imported receipt — unverified`, imported events `Indexed event`, and stored policy snapshots are clearly marked as snapshots rather than live chain state.

Studio passed **134 native AT-SPI/Xvfb UI checks with 0 failures** across all nine screens, five viewport sizes, and six packet states, plus hosted P0 CI. See [CI and QA](docs/ci.md) for coverage details. `Aerospace Intelligence` is intentionally not a Studio screen; Section 25 remains research-only in [space architecture](docs/space-architecture.md).

To export the public subset as a script-free static HTML page:

```sh
cargo run --locked -p chivyxgurad-studio -- --export-html report.json index.html
```

The [P1 workflow](.github/workflows/p1.yml) builds the demo and exports that page. GitHub Pages publication is optional and not enabled.

## Terminal dashboard

The optional Ratatui TUI reads local evidence only and never queries the ledger, signs, deploys, approves, or submits:

```sh
cargo build --locked -p chivyxgurad-cli --features dashboard
target/debug/chivyxgurad dashboard --packet release-packet
target/debug/chivyxgurad dashboard --report report.json --receipt receipt.json
```

Use `Tab` / `Shift+Tab` (or `Left` / `Right`) to switch **Verify**, **Comparison** and **Receipt** pages, `Up` / `Down`, `PageUp` / `PageDown`, `Home` / `End` to scroll, `r` to reload, and `q`, `Esc`, or `Ctrl+C` to exit. Standalone receipts are always labeled `IMPORTED RECEIPT — UNVERIFIED`; missing or malformed files fail closed. The dashboard requires a TTY, honors `NO_COLOR`, rejects `--json` with exit `2`, and shows a resize guard below 42×9 cells.

Shell completions are built by default for `bash`, `zsh`, `fish`, `elvish`, and `powershell`:

```sh
target/debug/chivyxgurad completions bash > ~/.local/share/bash-completion/completions/chivyxgurad
```

## Live Testnet release workflow

These steps assume an **owned, already deployed and initialized contract** with the intended policy. ChivyxGurad does not deploy or initialize contracts.

```sh
TARGET=C...owned-contract-id
SOURCE=your-stellar-cli-identity
EXPIRY=1234567   # reviewed future Testnet ledger sequence
scope=(--network testnet --target "$TARGET" --source "$SOURCE")
```

Live commands default to the SDF Testnet RPC. If unavailable, select the [Tatum public Testnet RPC](https://developers.stellar.org/docs/data/apis/rpc/providers) with `scope+=(--rpc-provider tatum)`. Verify network and protocol first; use one live command at a time and respect provider rate limits. Offline commands do not use this option.

Generate disposable signing keys **outside Git** in a private directory. Key files are written with mode `0600`:

```sh
keys=$(mktemp -d)
"$cli" keys generate --algorithm ed25519 --out "$keys"
"$cli" keys generate --algorithm ml-dsa-65 --out "$keys"
```

### 1. Prepare the release packet

```sh
"$cli" init "${scope[@]}" --out policy-public.json
"$cli" release prepare "${scope[@]}" \
  --candidate v2.wasm --expires-at-ledger "$EXPIRY" --out release-packet
```

`release prepare` fetches the deployed WASM by content hash, verifies its SHA-256 and version against live policy, runs the differential suite, and writes an unsigned packet with `manifest.json`, `manifest.bin`, `report.json`, `policy-public.json` and `candidate.wasm`. If testing fails it writes only `report.json` and returns `3`. Review the packet and the returned `manifest_sha256` before signing. Pass `--build-info path/to/build-info.json` in the [documented format](docs/interfaces.md) to bind canonical build metadata; this authenticates signer-supplied metadata but does not independently attest the builder.

### 2. Sign independently

```sh
"$cli" release sign "${scope[@]}" --packet release-packet \
  --key "$keys/classical.key" --manifest-sha256 "$DIGEST"
"$cli" release sign "${scope[@]}" --packet release-packet \
  --key "$keys/pq.key" --manifest-sha256 "$DIGEST"
"$cli" verify --packet release-packet
```

Each signer checks the reviewed manifest digest, independently replays the differential suite, verifies live policy and executable state, and refuses keys not authorized by the manifest. Offline `verify` returns `0` only for `Ready` evidence, not for drafts or pending submissions.

### 3. Install and execute the guarded upgrade

```sh
"$cli" release upload "${scope[@]}" --packet release-packet
"$cli" release execute "${scope[@]}" --packet release-packet
```

`release upload` builds an unsigned envelope, simulates it, signs with the configured identity, journals the hash in `upload.txt`, confirms the exact `TARGET` interactively, broadcasts, polls finality, and verifies the installed bytes equal `candidate.wasm`. If the content hash is already installed and no journal exists, it verifies the bytes and reports `already_installed: true` without submitting.

`release execute` verifies the packet and live state, simulates `approve_and_execute`, journals the hash in `submission.txt`, requires interactive confirmation, broadcasts, and on success checks the receipt, policy transition, release event, and active executable before writing `receipt.json`. Pending or unconfirmed transactions return `5`: preserve the journal and retry to resume polling instead of rebroadcasting.

### 4. Verify independently

```sh
"$cli" verify "${scope[@]}" --packet release-packet --tx "$TX"
```

Live verification is read-only: it polls the transaction, checks expiry, receipt, policy, matching release event and active executable, and requires `is_verified: true`. Use `--receipt-out release-packet/receipt.json` to write a receipt after reconciliation if the original submission timed out; existing files are not overwritten. Offline `verify --packet` checks signatures, digests, report, policy binding and local journal state but cannot confirm current ledger height or the active executable.

## Security model

> [!WARNING]
> This is unaudited Testnet software. Read [SECURITY.md](SECURITY.md), the [threat model](docs/threat-model.md), and [limitations](docs/limitations.md) before any live use.

- **Contract-level approval is not transaction authorization.** Hybrid signatures cover the Soroban release manifest. The outer Stellar transaction is still authorized separately by standard account keys.
- **A signature binds bytes, not test completeness.** The signed `report_hash` commits to the supplied differential report; it does not prove tests were exhaustive or that storage layout is compatible for arbitrary contracts.
- **Live verification requires current ledger state.** A stored receipt or policy snapshot is historical evidence. `is_verified: true` requires a confirmed transaction, matching receipt/event, current policy and matching active executable; a later upgrade may supersede earlier state.
- **The guard is only as strong as the deployed policy.** An authorized replacement of a self-upgrading fixture can remove future guard checks.
- **Keys stay local.** Key files use `0600` permissions outside Git and never appear in logs, packets or Studio state. Do not reuse Testnet demo keys or commit local journals.

## Status & limitations

**Verified today:** local differential demo, clean-checkout and hosted P0 CI, confirmed Testnet upgrade and receipt evidence, independent packet import/replay, 134-check native Studio QA, and strict workspace formatting, Clippy (`-D warnings`), docs (`-D warnings`), `no_std` protocol/contract builds and golden vectors.

**Current limitations and open product gaps:**

- **Experimental and unaudited** — Testnet-only; Mainnet is intentionally blocked; not production security infrastructure.
- **One reference ABI** — `compare` runs the guarded-counter scenario suite. Generic project-specific test suites require extending `crates/runner`.
- **Partial live governance CLI** — reviewer thresholds, standalone `release-gate` operations, key rotation and freeze/unfreeze exist as contract entrypoints and offline policy checks, but the live CLI remains scoped to the self-upgrade workflow with threshold `0`.
- **Manual deployment and initialization** — operators must deploy and initialize contracts with Stellar CLI before using the release workflow.
- **Raw dependency audit is not clean** — RustSec reports two inherited vulnerabilities and seven warnings at pinned transitive versions; documented exact-version exceptions exist in CI and [limitations](docs/limitations.md). Direct Ed25519 signing uses `ed25519-dalek 3.0.0`.
- **No production identity integration yet** — `BuildInfo` is a signed metadata commitment, not SEP-55/Sigstore attestation or SEP-58 reproducible-build verification; no OpenZeppelin `Upgradeable` adapter or MCP server is shipped.
- **Single-machine key custody** — local `0600` key files are suitable for Testnet demos, not production multi-party custody; hardware/air-gapped signing and recovery governance remain future work.
- **Optional hosting remains local** — the static Studio export and three-minute walkthrough are prepared locally; GitHub Pages is not enabled.
- **Aerospace module is research-only** — the Section 25 crates and `space-evidence-registry` demonstrate domain-separated evidence in the workspace but are non-operational and excluded from the core Testnet claim.

See the [limitations](docs/limitations.md) and [feature gap analysis](docs/research/FEATURE_GAP_ANALYSIS.md) for details.

## Documentation

| Document | Purpose |
| --- | --- |
| [Architecture](docs/architecture.md) | Workspace boundaries, data flow and crate responsibilities |
| [Interfaces](docs/interfaces.md) | Packet formats, verification checks, CLI/API contracts and build metadata |
| [Protocol](docs/protocol.md) | 340-byte `ReleaseManifestV1`, domain tags, hybrid signatures and wire format |
| [Testnet record](docs/testnet.md) | Confirmed transactions, state reads, simulations and reproducible hashes |
| [Review scope](docs/submission/testnet-scope.md) | Completed packet, independent replay and evidence boundaries |
| [Release flow](docs/submission/release-flow.md) | End-to-end maintainer and reviewer workflow |
| [Threat model](docs/threat-model.md) | Assets, trust assumptions, attacker capabilities and out-of-scope risks |
| [Limitations](docs/limitations.md) | Known constraints, advisories and unmet production requirements |
| [CI and QA](docs/ci.md) | Hosted checks, native Studio QA, smoke tests and expected results |
| [Handoffs](docs/p0-handoff.md) | Requirement-by-requirement local, Testnet and hosted evidence |
| [Submission notes](docs/submission/studio-candidate-notes.md) | Published follow-up changes, evidence and verification counts |
| [Hybrid architecture](docs/submission/hybrid-architecture.md) | Why both signatures are required and what they do not prove |
| [Security policy](SECURITY.md) | Reporting vulnerabilities and operational boundaries |
| [Contributing](CONTRIBUTING.md) | Development setup, checks and contribution workflow |
| [Third-party notices](THIRD_PARTY_NOTICES.md) | Licenses, dependencies and AI tooling disclosure |

## Community and contributing

Contributions are welcome under the [Apache-2.0](LICENSE) license. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and run the workspace checks locally:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
```

For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue. See [CHANGELOG.md](CHANGELOG.md) for release scope and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution.

## License

Project-owned source is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses and are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

<div align="center"><sub>Built for Stellar Soroban · Protocol 30 (CAP-87) · Testnet verified</sub></div>
