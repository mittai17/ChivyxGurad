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
| `crates/evidence` | Release packet & report I/O | No (`std`) | `ReleasePacket`, `DiffReport`, `ReceiptRecord`, bounded JSON/file serialization |
| `crates/runner` | Differential test engine | No (`std`) | Deterministic scenario execution on V1 / buggy V2 / corrected V2 Soroban fixtures |
| `crates/stellar` | Stellar CLI / RPC adapter | No (`std`) | Simulation, fee estimation, Testnet submit, final status polling, ledger executable lookup |
| `crates/verifier` | Independent packet verifier | No (`std`) | Recompute hashes, verify hybrid signatures, check policy/receipt -> `VerificationStatus` |
| `contracts/guard-interface` | Shared Soroban policy module | Yes (`no_std`) | `#[contracttype]` policy/receipt, `#[contracterror]`, native Ed25519 + ML-DSA-65 verification |
| `contracts/demo-target` | Self-upgrading fixture | Yes (`no_std`) | V1 / buggy V2 / corrected V2 with persisted counter + `approve_and_execute` |
| `contracts/release-gate` | Standalone gate/registry | Yes (`no_std`) | Immutable gate/receipt registry boundary (P0 minimal / P1 full separation) |
| `apps/cli` | `chivyxgurad` CLI | No (`std`) | `init`, `keys`, `compare`, `release`, `verify`, `demo` commands + JSON output |
| `apps/studio` | Dioxus UI | No (`std`) | Read-only comparison, release detail, verification & quantum posture screens |

## 4. Schema Change Policy

`crates/protocol` defines the canonical wire format (`ReleaseManifestV1`, 340 bytes) shared between host and Soroban contracts. Any change to field offsets, domain tags, or enum discriminants requires:
1. Updating `docs/protocol.md` and an ADR in `docs/decisions/`.
2. Updating golden test vectors in `fixtures/test-vectors/`.
3. Verifying cross-compatibility between `crates/protocol` and `contracts/guard-interface`.
