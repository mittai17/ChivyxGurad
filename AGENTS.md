# ChivyxGurad — Agent Engineering Guide

This repository implements **ChivyxGurad**, a post-quantum-ready release authorization and assurance platform for Stellar Soroban smart contracts, as specified in [ChivyxGurad_Master_Plan.md](ChivyxGurad_Master_Plan.md).

> **Naming convention:** The directory is `ChivyxGuard`; the product, CLI binary (`chivyxgurad`), and workspace crates (`chivyxgurad-*`) follow the Master Plan spelling `ChivyxGurad`. Do not rename `ChivyxGurad_Master_Plan.md` and do not modify it.

## 1. Non-Negotiable Rules (Master Plan Sections 14 & 16.4)

1. **No fake crypto, no mock auth for security proofs:** Negative authorization tests and Testnet end-to-end flows MUST exercise real Ed25519 + ML-DSA-65 signatures. Never use `mock_all_auths` to prove release-gate authorization.
2. **No fabricated data or fake success:** Never fabricate Testnet contract IDs, transaction hashes, test results, security scores, or telemetry. Pending or failed RPC/simulations must never report success.
3. **No private keys in Git, logs, or UI:** Keep private keys strictly in local files with restrictive permissions (`0600`). Never commit `*.key`, `local-keys/`, seeds, or passwords. Never expose secret key fields in `Debug`, `Display`, logs, SQLite, or Dioxus state.
4. **Fail closed:** Any parsing error, unknown network/target, expired proposal, stale sequence, wrong policy epoch, mismatched WASM hash, or invalid signature MUST fail closed.
5. **Preserve documentation integrity and attribution:** Retain third-party notices and citations; never copy external repository code without license compliance and attribution.
6. **P0 before P1/Section 25:** Do not expand into P1/Section 25 aerospace implementation until the P0 Stellar vertical slice is green.

## 2. Rust Quality Standards

All crates must follow `rust-best-practices` and pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Key rules:
- **Zero `unwrap()` in library or contract code.** Use `Result<T, E>` (with `thiserror` on host, `#[contracterror]` on Soroban) or `expect("explicit invariant")` only for impossible internal invariants.
- **No `bool` parameters in public APIs** — use explicit enums.
- **No `&String` or `&Vec<T>` in public function parameters** — accept `&str`, `&[T]`, or `impl AsRef<...>`.
- **No `#![deny(warnings)]` in source files** — lint policy lives in `[workspace.lints]` in root `Cargo.toml`.
- **`no_std` discipline:** `crates/protocol` and all `contracts/*` MUST compile under `no_std` (`default-features = false` for `protocol`). Never pull `std`, `tokio`, `serde_json`, or off-chain signing stacks into Soroban contract WASM targets.
- **Every `pub` item has `///` docs** with `# Errors` / `# Panics` sections where applicable.

## 3. Workspace Ownership & Crate Boundaries

| Path | Role | `no_std` | Responsibility |
|---|---|---|---|
| `crates/protocol` | Shared canonical protocol | Yes (`core`-only default) | 340-byte `ReleaseManifestV1`, `SpaceEvidenceManifestV1`, domain tags, `KeyId`, golden vectors |
| `crates/crypto` | Off-chain cryptography | No (`std`) | Ed25519 + ML-DSA-65 keygen/sign/verify, SHA-256, `zeroize` key containers |
| `crates/evidence` | Release packet & report I/O | No (`std`) | `ReleasePacket`, `DiffReport`, `InterfaceReport`, `ReceiptRecord`, bounded JSON/file serialization |
| `crates/runner` | Differential test engine | No (`std`) | Deterministic scenarios, read-only WASM inspection, and repeated-upgrade regression coverage through corrected V3 |
| `crates/stellar` | Stellar CLI / RPC adapter | No (`std`) | Simulation, fee estimation, Testnet submit, final status polling, ledger executable lookup |
| `crates/verifier` | Independent packet verifier | No (`std`) | Recompute hashes, verify hybrid signatures, and check policy and execution evidence -> `VerificationReport` |
| `contracts/guard-interface` | Shared Soroban policy module | Yes (`no_std`) | `#[contracttype]` policy/receipt, `#[contracterror]`, native Ed25519 + ML-DSA-65 verification |
| `contracts/demo-target` | Self-upgrading fixture | Yes (`no_std`) | V1 / buggy V2 / corrected V2 with persisted counter + `approve_and_execute` |
| `contracts/release-gate` | Standalone gate/registry | Yes (`no_std`) | Immutable gate/receipt registry boundary (P0 minimal / P1 full separation) |
| `apps/cli` | `chivyxgurad` CLI | No (`std`) | `status`, `init`, `keys`, `interface`, `compare`, `release`, `verify`, `inventory`, and `index-events` + JSON output |
| `apps/studio` | Dioxus UI | No (`std`) | Read-only comparison, release detail, verification & quantum posture screens |

## 4. Schema Change Policy

`crates/protocol` defines the canonical wire format (`ReleaseManifestV1`, 340 bytes) shared between host and Soroban contracts. Any change to field offsets, domain tags, or enum discriminants requires:
1. Updating `docs/protocol.md` and an ADR in `docs/decisions/`.
2. Updating golden test vectors in `fixtures/test-vectors/`.
3. Verifying cross-compatibility between `crates/protocol` and `contracts/guard-interface`.

## 5. Development workflow

- Start from the relevant P0 requirement in the Master Plan. Check [architecture](docs/architecture.md), [interfaces](docs/interfaces.md), and the owning crate's implementation and tests. Section 3 describes responsibilities, not completion status.
- Run `git status --short` before editing. Preserve unrelated changes and keep the patch focused on the requirement. Prefer extending working modules to replacing them.
- Run Cargo from the workspace root. [rust-toolchain.toml](rust-toolchain.toml) pins the development toolchain, components, and targets. Check setup with `rustup show active-toolchain` and `rustup target list --installed`.
- Check the pinned SDK source and official documentation before changing Soroban calls. Confirm Stellar CLI syntax with the installed version's `--help`. Keep shared dependency versions in the workspace manifest and review any lockfile changes.
- Update affected documentation alongside behavior. Record changes to trust assumptions in [the threat model](docs/threat-model.md) and remaining gaps in [known limitations](docs/limitations.md).

## 6. Local verification

Run focused tests during development and the four workspace checks in Section 2 before handing off Rust changes. Host tests alone cannot establish that a contract builds without the standard library.

```bash
cargo check --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none
stellar contract build --locked
cargo test --locked -p chivyxgurad-runner --test differential_runner
```

The [runner integration test](crates/runner/tests/differential_runner.rs) builds each demo WASM separately. The default build is V1. With multiple features enabled, `corrected-v3` takes precedence over `corrected-v2`, which takes precedence over `buggy-v2`. The repeated-upgrade test uses corrected V2 and V3 on the same contract instance.

| Changed area | Evidence to collect |
|---|---|
| Protocol or signing | Check exact bytes against [golden vectors](fixtures/test-vectors/README.md). Test malformed lengths, changed signed fields, and each invalid signature independently. |
| Guard or upgrade | Start with a valid signed proposal. Vary one condition per rejection test and check that executable, sequence, and receipt state remain unchanged. Check persisted counter state after a valid upgrade. |
| Runner | Run the same scenarios against all variants. Identify the specific regression in buggy V2 and confirm it clears in corrected V2. Distinguish execution errors from behavioral differences. |
| Evidence or verifier | Recompute hashes from the supplied bytes. Test altered artifacts, malformed or oversized inputs, and missing or inconsistent receipt evidence. |
| Stellar adapter, CLI or Studio | Check how simulation failure, pending submission, timeout, and final failure appear to users. Keep JSON, exit status, and UI consistent with the underlying result. |

## 7. Testnet and security boundaries

Follow [SECURITY.md](SECURITY.md). Use owned demo contracts and public read-only sources. Keep development free of paid services, new account requirements, Mainnet transactions, and real funds.

1. Before a sensitive operation, display the exact network and target and obtain human approval for that scope. For a new deployment, identify the submitting public account and WASM hash. Keep disposable Testnet keys outside the repository with mode `0600`. Never paste secrets into prompts or recordings.
2. Check the configured network, target, current executable, policy, and sequence against the proposal. Simulate before submission. Stop on failure or ambiguity.
3. Record the submitted transaction hash and poll for a final result. If polling times out, retain the hash and reconcile its status before retrying. A submission acknowledgment alone leaves execution unconfirmed.
4. Before claiming a verified upgrade, compare the ledger executable hash and receipt with the approved release and run independent packet verification. Record discrepancies explicitly.

Describe the assurance precisely. Hybrid signatures cover contract-level approval. Stellar transaction authorization is separate. The approved report hash binds the report bytes without proving the tests were exhaustive. An authorized replacement of the self-upgrading fixture can remove future guard checks.

## 8. Handoff

Track each requirement in an issue or checklist as **proposed**, **implemented**, **locally verified**, or **Testnet verified**. Use the Master Plan Section 16.5 handoff format.

- Identify the requirement, changed components, and security decisions.
- List commands and observed results, including failures, skips, and checks that could not run.
- Link reproducible evidence paths or observed public Testnet identifiers. Label local fixtures and simulations explicitly.
- Record deviations, unresolved risks, and the next smallest task. Review `git diff --check` and `git status --short` for unintended edits or generated files.

## 9. Phase checklist

Use the linked handoffs for evidence and per-requirement status. Local success does not close a live acceptance gate.

| Phase | Current status | Open gates |
|---|---|---|
| [P0](docs/p0-handoff.md) | Core workflow verified locally | Accepted and rejected upgrades on an owned Testnet target, final receipt verification, clean-checkout onboarding, hosted CI and demo video |
| [P1](docs/p1-handoff.md) | Contract, evidence, SDK and dashboard work verified locally | Live event index check and publication of the read-only dashboard |
| [P2](docs/p2-handoff.md) | Static-analysis slice and regression corpus verified locally; broader platform work proposed | See §6.3 of the Master Plan and the next task in the handoff |

An agent may perform local checks without publishing anything. Any Testnet submission or publication requires the operator's approved scope. Do not put secrets, fabricated IDs, or inferred deployment results in the checklist.
