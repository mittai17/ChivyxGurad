# Stellar Capability Matrix (Protocol 30 & Ecosystem Alignment)

> **Purpose:** Maps Stellar / Soroban protocol and ecosystem capabilities (verified as of 2026-12-24) against ChivyxGurad's actual codebase state, distinguishing **Live (Testnet Verified)**, **Local / Experimental**, **Planned**, and **Unsupported**.

Read-only `getNetwork` checks reported Protocol 30 on both networks. The [official release timeline](https://developers.stellar.org/docs/networks/software-versions) dates Testnet activation to November 3 and Mainnet activation to November 23, 2026. [CAP-89](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0089.md) and [CAP-90](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0090.md) are draft authorization changes; [CAP-91](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0091.md) is a draft for keyed **Ed25519** envelope signatures, not classic-account ML-DSA. Do not use proposal dates as availability commitments.

---

## 1. Core Protocol & Cryptographic Capabilities

| Capability | Stellar Network Status (2026-12-24) | ChivyxGurad Status | Exact Workspace Evidence & Limits |
|---|---|---|---|
| **Protocol 30 ("Bell") CAP-87: `ml_dsa_65_verify`** | **Live on Mainnet & Testnet** (activated late Nov 2026) | **Live — Testnet Verified** | `contracts/guard-interface/src/lib.rs` calls `env.crypto().ml_dsa_65_verify` (pure FIPS 204, empty context `b""`, 1,952 B PK, 3,309 B sig). Verified on Testnet `demo-target` (`CAA7LW47...`, `CAYFFCT5...`) and `release-gate` (`CCH24WHX...`). Measured locally via `mldsa_resources` example: **2,553,272 CPU insns / 48,216 B mem**. |
| **Protocol 30 CAP-87: `ml_dsa_44_verify` & `ml_dsa_87_verify`** | **Live on Mainnet & Testnet** | **Benchmarked locally only; unsupported in release manifest** | Measured locally in `crates/runner/examples/mldsa_resources.rs` (`ML-DSA-44`: 1,588,854 CPU / 28,760 B; `ML-DSA-87`: 4,146,004 CPU / 80,984 B). `ReleaseManifestV1` (340 B) and `GuardInterface` pin `ML-DSA-65` exclusively. |
| **Native `ed25519_verify`** | **Live on Mainnet & Testnet** | **Live — Testnet Verified** | Used in hybrid AND policy (`contracts/guard-interface`) and independent reviewer attestations (`ReviewerAttestation`); strict verification (`verify_strict`) off-chain in `crates/crypto`. |
| **Native Soroban WASM Replacement (`update_current_contract`)** | **Live on Mainnet & Testnet** | **Live — Testnet Verified** | `contracts/demo-target` upgrades atomically via `env.deployer().update_current_contract(ContractExecutable::Wasm(...))`. Verified across V1 → `corrected-v2` → `corrected-v3` (`CAA7LW47...`) and fresh V1 → `corrected-v2` (`CAYFFCT5...`, tx `4ce27d28...`). |
| **Contract Events (`#[contractevent]`) & Storage TTL** | **Live on Mainnet & Testnet** | **Live — Testnet Verified** | Emits `PolicyInitialized`, `ReleaseExecuted`, `PolicyTransitioned`, `KeysRotated` (`demo-target`) and `GateInitialized`, `ReleaseRecorded` (`release-gate`); extends TTL (`TTL_BUMP_THRESHOLD` 30d / `TTL_BUMP_TO` 120d). |
| **Classic Account (`G...`) Native ML-DSA Signers** | **Unsupported** (SDF Quantum Preparedness Plan **Stage 2**, targeted Q1 2027) | **Unsupported (External Protocol Boundary)** | Outer Stellar transactions in ChivyxGurad use standard `G...` Ed25519 signatures via `stellar-cli`. Explicitly documented in `README.md`, `docs/threat-model.md`, and `docs/submission/judge-qa.md`. |
| **Protocol 25 ZK Primitives (`CAP-74` BN254, `CAP-75` Poseidon/Poseidon2)** | **Live on Mainnet & Testnet** | **Unsupported (Not Implemented)** | Not used in P0/P1. Potential P2 candidate for ZK-attested off-chain test execution proofs. |
| **Protocol 26 `CAP-77` Quorum Freeze** | **Live on Mainnet & Testnet** | **Unsupported (Not Used)** | ChivyxGurad implements application-level `freeze_policy` / `unfreeze_policy` inside its own contracts rather than validator-level ledger-key freezes. |
| **Protocol 30 `CAP-84` (`W...` Muxed Contracts) & `CAP-88` (ms timestamps)** | **Live on Mainnet & Testnet** | **Unsupported (Not Used)** | `extract_contract_id` strictly expects `ScAddress::Contract` (`C...`) IDs; expiry uses ledger sequence (`expires_at_ledger: u32`), not timestamps. |

---

## 2. Smart Accounts, Standards, & Ecosystem Tooling

| Capability / Standard | Ecosystem Status | ChivyxGurad Status | Exact Workspace Evidence & Gap |
|---|---|---|---|
| **OpenZeppelin Smart Accounts (`__check_auth` + PQ Signers)** | **Live in ecosystem** (`stellar-accounts`, Nido, Manatee, Crossmint) | **Planned (P2)** | ChivyxGurad gates `approve_and_execute` / `approve_execute_reviewed` and `release-gate` entrypoints directly rather than acting as an OpenZeppelin `__check_auth` context rule/signer plugin. |
| **OpenZeppelin `Upgradeable` / `UpgradeableMigratable` / `Upgrader`** | **Live in ecosystem** | **Unsupported (Custom ABI)** | `contracts/demo-target` implements its own self-upgrade ABI (`approve_and_execute`) and legacy 13-field policy decoding (`decode_stored_policy`) rather than deriving OpenZeppelin's `Upgradeable` traits. |
| **SEP-46 / `contractmetav0` & `contractspecv0` Inspection** | **Live standard** (`stellar-cli` / `wasmparser`) | **Live — Locally Verified** | `crates/runner/src/wasm_inspect.rs` parses `contractenvmetav0` (protocol version + pre-release marker), `contractspecv0` functions/types/events, and WASM imports/exports into `InterfaceReport` (`COMPATIBLE` / `INCOMPATIBLE` / `UNVERIFIED`). |
| **SEP-55 (GitHub Attestations Build Verification) & SEP-58 (Rebuild Metadata)** | **Drafts** ([SEP-55](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0055.md), [SEP-58](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0058.md)); CLI/Lab SEP-55 statement lookup is shipped, not cryptographic verification of the statement | **Partial (`BuildInfo` binding only)** | `release prepare --build-info` binds the supplied metadata into the signed manifest. ChivyxGurad does **not** verify GitHub Attestation signatures or independently run a SEP-58 rebuild. |
| **Soroban RPC (`getNetwork`, `simulateTransaction`, `sendTransaction`, `getTransaction`, `getEvents`)** | **Live on Testnet** (`soroban-sdk 30.1.0` / `stellar-cli 30.1.0`) | **Live — Testnet Verified** | `crates/stellar` wraps `stellar` CLI and `curl` JSON-RPC across `sdf` and `tatum` providers (`--rpc-provider tatum` with request pacing), pre-broadcast journal (`upload.txt`, `submission.txt`), finality polling, and `index-events` (20 events/page). Mainnet is intentionally blocked (`StellarNetwork` permits only `Testnet`, `Standalone`, `Futurenet`). |
| **AI Agent Infrastructure (`Raven MCP`, `Stellar Skills`, `x402`, `MPP`)** | **Live in ecosystem** | **Planned (P2 read-only MCP)** | No MCP server or `x402`/`MPP` payment channel exists in the workspace (`apps/cli` and `apps/studio` have no MCP endpoint). |

---

## 3. Summary of Live vs. Experimental vs. Planned vs. Unsupported

- **Live & Testnet-Verified:** Protocol 30 hybrid `Ed25519 + ML-DSA-65` authorization, atomic self-upgrade (`demo-target`), standalone reviewer-threshold recording (`release-gate`), two-step RPC simulation/journaling/polling, content-addressed WASM fetch/upload, `index-events`, and independent `verify --tx`.
- **Locally Verified / Experimental:** 9-scenario differential runner (`crates/runner`), static `interface` inspector (including P2 import type resolution & pre-release checks), `rotate_keys` / `freeze_policy` / `unfreeze_policy` contract entrypoints, `release export` / `import`, `inventory`, shell completions, optional Ratatui `dashboard`, 9-screen Dioxus `Studio` + `--export-html`, and Section 25 aerospace research (`crates/space-*` + `contracts/space-evidence-registry`).
- **Planned (P2 / Post-Hackathon):** CLI automation for `release-gate` / rotation / freeze / reviewer attestations, generic contract ABI test support, SEP-55/58 build attestation verification, OpenZeppelin `__check_auth` & `Upgradeable` integration, Stage 2 `G...` PQ tooling, read-only MCP server, and ZK test proofs.
- **Unsupported:** Mainnet execution (deliberately excluded), classic `G...` ML-DSA transaction envelopes (waiting on Stellar Stage 2), arbitrary/untrusted contract ABI scanning, and operational spacecraft control.
