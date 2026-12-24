# ChivyxGurad Architecture

## 1. Overview

ChivyxGurad links an exact Soroban candidate WASM binary and its differential test evidence to a canonical binary release manifest, requires hybrid **Ed25519 AND ML-DSA-65** signatures over that manifest, and enforces authorization inside a Soroban contract using Protocol 30 native ML-DSA-65 verification before applying an upgrade.

```mermaid
flowchart TD
    DEV[Developer / CI] --> BUILD[Build candidate WASM]
    BUILD --> RUNNER[crates/runner: Differential Test Engine]
    RUNNER --> EVID[crates/evidence: report.json + SHA-256]
    EVID --> PROTO[crates/protocol: 340B ReleaseManifestV1]
    PROTO --> CRYPTO[crates/crypto: Ed25519 + ML-DSA-65]
    CRYPTO --> PACK[Portable Release Packet]
    PACK --> STELLAR[crates/stellar: Simulate & Submit]
    STELLAR --> CONTRACT[contracts/demo-target + guard-interface]
    CONTRACT -->|Verify Ed25519 + ML-DSA-65 + Anti-Replay| UPGRADE[update_current_contract]
    UPGRADE --> RECEIPT[On-chain Receipt + Event]
    RECEIPT --> VERIFIER[crates/verifier: Independent Release Verification]
    PACK --> VERIFIER
    VERIFIER --> CLI[CLI: offline checks or live reconciliation]
    PACK --> UI[Studio: offline review]
    EVID --> UI
```

## 2. Workspace Layout & Crate Boundaries

The workspace separates `no_std` protocol/contract crates from `std` host tooling:

### 2.1 `no_std` Layer (Shared Wire Format + Soroban Contracts)
- **`crates/protocol`** (`#![no_std]`): Zero-allocation canonical binary encoder/decoder for `ReleaseManifestV1` (340 bytes) and `SpaceEvidenceManifestV1` (308 bytes), domain separation tags, key ID derivation helpers (pure byte layout), `OperationKind`, `EvidenceVerdict`, `SignerRole`, and `ProtocolError`. Supports optional `std` feature for host ergonomics.
- **`contracts/guard-interface`** (`#![no_std]`): Soroban contract library crate (`rlib`) providing `#[contracttype]` definitions (`PolicyConfig`, `ReleaseReceipt`), `#[contracterror]` (`GuardError`), `compute_ed25519_key_id`, `compute_mldsa65_key_id`, `decode_manifest`, `verify_hybrid_signatures`, `extract_contract_id`, and `verify_and_record_release(...)` calling `env.crypto().ed25519_verify` and `env.crypto().ml_dsa_65_verify`.
- **`contracts/demo-target`** (`#![no_std]`, `cdylib` + `rlib`): Self-upgrading guarded-counter fixture (V1, buggy V2, corrected V2 and corrected V3) holding a persisted counter (`DataKey::Counter`) and policy/version state (`DataKey::Policy`). It initializes once and applies an approved executable atomically.
- **`contracts/release-gate`** (`#![no_std]`, `cdylib` + `rlib`): Standalone non-upgradeable gate. It records release approvals separately from target code; a recorded approval is not proof of a target upgrade. The research evidence registry is a separate contract.

### 2.2 `std` Host Layer
- **`crates/crypto`**: Off-chain key generation, zeroized secret key storage (`zeroize`), FIPS 204 ML-DSA-65 pure-mode signing/verification, strict Ed25519 signing/verification, SHA-256 hashing, and `KeyId` computation (`SHA-256(domain || pubkey)`).
- **`crates/evidence`**: Portable release packet directory reader/writer (`manifest.bin`, `manifest.json`, `report.json`, `candidate.wasm`, `classical-signature.bin`, `pq-signature.bin`, `policy-public.json`, `receipt.json`, `build-info.json`) with bounded read limits, canonical `DiffReport`, and bounded `InterfaceReport` serialization.
- **`crates/runner`**: Deterministic differential test runner and read-only WASM inspector executing reproducible scenarios against isolated Soroban test environments for V1, buggy V2, and corrected V2 WASM/contract fixtures, producing `DiffReport` with `PASS`/`FAIL`/`SKIP`/`ERROR` statuses and static `InterfaceReport` comparisons.
- **`crates/stellar`**: Stellar Testnet adapter (wrapping `stellar` CLI / Soroban RPC) for simulation, fee/resource measurement, explicit submission, final transaction polling, and reading executable hashes and receipts. Initial contract deployment and initialization are separate operator tasks.
- **`crates/verifier`**: Independent read-only verifier recomputing artifact & report SHA-256 digests, verifying Ed25519 + ML-DSA-65 signatures against `policy-public.json` and canonical `manifest.bin`, checking policy epoch/sequence/expiry, and reconciling against on-chain `ReceiptRecord` -> unified `VerificationStatus` (Section 13.3).

### 2.3 Applications
- **`apps/cli`** (`chivyxgurad`): Developer & CI CLI with typed subcommands (`status`, `completions`, optional `dashboard`, `inventory`, `index-events`, `init`, `keys`, `interface`, `compare`, `release prepare|upload|sign|simulate|execute|export|import`, `verify`), JSON output flag, and distinct exit codes (`0` acceptable/completed, `2` invalid input/local precondition, `3` failed comparison/rejected result/incompatible interface, `4` Stellar adapter error, `5` incomplete evidence/unverified interface or unconfirmed execution). Shell completion is on by default; the optional Ratatui dashboard reads local evidence only, never queries the ledger, and never signs, deploys, approves, or submits.
- **`apps/studio`**: Read-only nine-area Dioxus evidence viewer for supplied local packets, reports, interface reports, event pages, and resource reports. Standalone receipts are labelled unverified and indexed events are distinct from verified releases. It has no network access and does not confirm live policy, ledger height or transaction finality.

## 3. Dependency Flow (Acyclic)

```text
crates/protocol (no_std)
 ├── contracts/guard-interface (no_std)
 │    ├── contracts/demo-target (no_std)
 │    └── contracts/release-gate (no_std)
 ├── crates/crypto
 │    ├── crates/evidence
 │    │    ├── crates/runner
 │    │    ├── crates/stellar
 │    │    └── crates/verifier
 │    │         ├── apps/cli
 │    │         └── apps/studio
```

No host crate depends on `apps/*`, and no contract depends on `crates/crypto`, `crates/evidence`, `crates/runner`, `crates/stellar`, or `crates/verifier`.

## 4. Trust Boundaries & Explicit Limitations

1. **Off-chain test truth:** Soroban verifies cryptographic signatures from pinned classical and PQ role keys over a manifest committing to `report_hash` and `new_wasm_hash`. The chain does **not** re-execute off-chain tests or prove their truthfulness.
2. **Self-upgrading P0 fixture limitation:** In P0, `contracts/demo-target` executes `update_current_contract(ContractExecutable::Wasm(...))`. If duly authorized keys sign a malicious V2 binary that strips out `guard-interface`, the chain cannot prevent future unguarded upgrades once that code is installed.
3. **Contract-level PQ boundary:** Protocol 30 ML-DSA-65 verification secures the contract-level release approval payload. Outer Stellar transaction envelope submission still relies on standard Stellar account/Ed25519 transaction authorization.
4. **Current versus historical verification:** Live CLI verification checks the final transaction, release event and receipt against the packet, and requires the live executable and policy to match that release. A later authorized upgrade can supersede a historical success. Studio imports local files; matching their contents does not confer live verification.

## 5. Extension Boundary for P1 & Section 25 (ChivyxGurad Space)

- **P1 Read-Only WASM Interface Check:** `crates/runner` inspects Soroban `contractenvmetav0`, exports, and `contractspecv0` signatures with bounded `wasmparser`/XDR parsing; `crates/evidence` serializes bounded `InterfaceReport` artifacts (`interface-report.json`). The CLI `interface` command reports `COMPATIBLE`, `INCOMPATIBLE`, or `UNVERIFIED` without executing either WASM. This is a static interface-preservation check, not a behavioral or security proof.
- **P1 policy lifecycle:** Shared on-chain checks enforce independent reviewer thresholds and operation-bound freeze, unfreeze and rotation. Both contract entrypoints persist the new epoch and receipt atomically. New code reads the historical policy map with an empty reviewer roster; the next accepted state mutation writes the expanded layout.
- **P1 offline evidence:** The verifier binds build metadata, reviewer attestations, and rotation replacement keys to their approval data. The CLI transports deterministic signed packets and indexes scoped confirmed events separately; indexed events do not produce verifier receipts. Studio can publish a filtered local snapshot without any live credentials.
- **Section 25 Aerospace Evidence:** `crates/protocol` reserves a separate domain tag `CHIVYXGURAD/SPACE-EVIDENCE/V1` and `SpaceEvidenceManifestV1` so future `crates/space-*` crates and `contracts/space-evidence-registry` reuse `crates/crypto`, `crates/verifier`, and `contracts/guard-interface` without any cross-domain replay risk against `ContractUpgrade` manifests.
