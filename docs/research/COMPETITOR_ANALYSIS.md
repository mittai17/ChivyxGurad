# Competitor & Ecosystem Intelligence Analysis

> **Methodology:** Every external tool, library, wallet, and repository below is sourced from public documentation or verified search results as of 2026-12-24. Capabilities that could not be directly verified are marked as unverified/excluded rather than inferred.
> **Non-operational boundary:** Section 25 aerospace reference repositories (`OrbitGuard` variants) are analyzed separately from Stellar release tooling and are strictly non-operational context.

---

## 1. Stellar / Soroban Release, Security, & Post-Quantum Landscape

ChivyxGurad's documented distinction is the demonstrated workflow for one guarded Soroban upgrade: compare two compiled WASMs with deterministic scenarios, bind the candidate and report to one approval, require Ed25519 **and** native ML-DSA-65, then reconcile the recorded receipt and active executable. Individual mechanisms are not novel, and this non-exhaustive review cannot establish uniqueness.

### Public Full Orbit sample

The organizer's [Builds tab](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/build) is private. The individual public pages and author repositories below are not proof of organizer acceptance. No competitor binaries were run or independent chain checks performed.

| Project | Public evidence | Documented working scope and overlap |
|---|---|---|
| **Proofgate** | [BUIDL](https://dorahacks.io/build/55387) · [Rust/Soroban repository](https://github.com/Soro-merge/proofgate) · [author's Testnet evidence](https://github.com/Soro-merge/proofgate/blob/main/docs/evidence/testnet.md) | Closest overlap: exact-WASM approval, source-scan report and recomputable receipt. Its admin/attester quorum, review delay and CI tooling are distinct strengths. The cited gate does not document a mandatory hybrid Ed25519/ML-DSA-65 approval or scenario-level differential WASM execution. |
| **FleetSafe** | [Repository and author demo evidence](https://github.com/Terrakin99/fleetsafe); authors identify Full Orbit, BUIDL not independently confirmed | Soroban `ExternalRef` canary/prod tracks, live canary invariants, promotion receipts and fleet rollback. Addresses behavioral upgrade safety with a different deployment model rather than a portable hybrid packet for a self-upgrade. |
| **Grypt** | [BUIDL and linked materials](https://dorahacks.io/build/56208) | Smart-account administration with weighted PQ approvers and documented optional hybrid policy. Approval scope is account governance rather than differential testing and upgrade WASM identity. |
| **OrbitGate** | [BUIDL and linked materials](https://dorahacks.io/build/54464) | Documents native ML-DSA-65 spending mandates and owner rotation. Shows overlap in Soroban signature policy, not exact upgrade artifact approval. |

Adjacent public tools, not verified as entrants: [Soroban Upgrades](https://github.com/bielcarpi/soroban-upgrades) provides a read-only preflight and declared migration history, [SpecGuard](https://github.com/devgoestobar/SpecGuard) documents compatibility and CI checks, and [Stellar Contract Observatory](https://github.com/AyinkxLab/stellar-contract-platform) documents artifact-to-deployment checks with a fixture-backed default. None of those evidence sources establishes adoption or production fitness.

### 1.1 Category Comparison Matrix

| Project / Tool | Category | Primary Function | Upgrade Safety / Differential Exec | On-Chain PQ (`ML-DSA`) | Independent Packet / Receipt Verifier | Relationship to ChivyxGurad |
|---|---|---|---|---|---|---|
| **Stellar CLI (`stellar contract`)** (SDF, Apache-2.0) | Core CLI | Build, optimize, upload WASM, deploy, and invoke Soroban contracts | None (raw `upload` / `invoke`) | Host supports CAP-87; CLI does not orchestrate hybrid PQ release packets | None (`tx` / `info` primitives only) | **Foundational layer** — ChivyxGurad wraps `stellar` (`--build-only`, `tx simulate/sign/hash/send`, `contract upload --optimize=false`, `fetch`) |
| **OpenZeppelin Contracts for Stellar** (`Upgradeable`, `UpgradeableMigratable`, `Upgrader`) | Contract Library | Standardized Rust traits/macros for Soroban WASM replacement and atomic migrate-and-upgrade | Structural/storage layout discipline only; no automated differential test runner | Modular smart-account signers support PQ verifiers; `Upgradeable` macro itself does not mandate hybrid ML-DSA-65 manifests | None | **Complementary contract framework** — ChivyxGurad could integrate with OpenZeppelin `Upgrader` / `__check_auth` in P2 |
| **OpenZeppelin Smart Accounts + Nido / Manatee / Crossmint** | Smart-Account Wallets | End-user & institutional wallets using CAP-87 `ML-DSA` (`Nido`: passkey PRF + ML-DSA-65 dual-signing; `Manatee`: ML-DSA-44/65/87 with `manatee-wallet/v1`; `Crossmint`: WaaS PQ signers) | None (account/payment authorization, not contract upgrade assurance) | **Live** (`__check_auth` wallet signers via CAP-87 / Perch verifier) | Wallet/explorer transaction logs only | **Adjacent category** — They protect **user/enterprise account funds**; ChivyxGurad protects **contract code upgrades & governance releases** |
| **CoinFabrik Scout (`cargo-scout-audit`)** | Static Analysis Linter | Open-source static vulnerability scanner for Soroban Rust contracts (e.g., `unprotected-update-current-contract-wasm`, arithmetic/unwrap checks) | Static AST/MIR patterns only; does not execute differential V1-vs-V2 behavior | N/A | Lint report only | **Complementary upstream check** — Scout catches code smells before build; ChivyxGurad gates the compiled WASM upgrade |
| **Certora Sunbeam Prover** | Formal Verification | Mathematical verification of compiled Soroban WASM against Rust-embedded specifications | Proves formal invariants on single WASM; not a turnkey CLI release-packet gate | N/A | Formal proof report | **Complementary high-assurance layer** — Heavyweight formal verification vs lightweight deterministic differential suite + cryptographic release gate |
| **SEP-55 / SEP-58 & StellarExpert Validation Toolkit** | Build & Source Verification | Links deployed WASM hash to source repo/commit via GitHub Attestations (SEP-55) or deterministic rebuild metadata (SEP-58) | Verifies *what source built the WASM*; does not test upgrade behavior or gate execution | None | Explorer source-match badge | **Complementary provenance layer** — ChivyxGurad binds `BuildInfo` (`build_commitment`) today and plans SEP-55 attestation integration |
| **Stellar Agent Guard** (`stellar-agent-guard-contracts` / `-sdk`) | AI Agent Spend Firewall | On-chain `__check_auth` spend caps, allowlists, kill switches + pre-flight simulation for AI agent wallets (`x402`) | Pre-flight spend admissibility (`admissible`/`blocked`/`undetermined`), not contract WASM upgrades | Not centered on ML-DSA contract upgrade manifests | SDK pre-flight verdict | **Adjacent domain** — Protects autonomous AI agent spending; ChivyxGurad protects Soroban contract upgrades |
| **ChivyxGurad** (This Project) | Post-Quantum Release Assurance | Differential V1-vs-V2 Soroban execution + static WASM interface check + 340B `ReleaseManifestV1` + hybrid Ed25519 & ML-DSA-65 on-chain gate + independent verifier + read-only Studio/TUI | **Live** (9-scenario deterministic suite for `demo-target` ABI + static `interface` check) | **Live on Testnet** (native Protocol 30 `ml_dsa_65_verify` + `ed25519_verify`) | **Live** (7-check offline + Testnet `verify --tx` reconciliation) | **Target system** |

---

## 2. Detailed Competitive Positioning & Value Proposition

### 2.1 Why Existing Stellar Tools Leave a Gap

1. **Soroban mutability vs. upgrade assurance:** Unlike EVM proxy contracts, Soroban contracts upgrade natively via `env.deployer().update_current_contract(ContractExecutable::Wasm(...))`. As CoinFabrik Scout's `unprotected-update-current-contract-wasm` detector highlights, upgrade entrypoints are high-risk targets. Even when access control exists, a maintainer normally has no cryptographic link proving that the exact `.wasm` hash passed to `update_current_contract` is the same binary that passed differential behavioral tests against the currently deployed executable.
2. **Post-quantum transition gap:** With Protocol 30 ("Bell") and CAP-87 live on Stellar, wallets like **Nido**, **Manatee**, and **Crossmint** moved quickly to protect user accounts (`C...`). However, **contract upgrade governance**—the highest-impact admin operation on any protocol—still overwhelmingly relies on single classical Ed25519 keys or classical multisigs. ChivyxGurad demonstrates hybrid **Ed25519 AND ML-DSA-65** enforcement specifically for contract upgrades and policy transitions (`KeyRotation`, `PolicyFreeze`, `PolicyUnfreeze`).
3. **Verification vs. execution separation:** Explorers (Stellar Expert) and sandboxes (Stellar Lab) show transaction history and source verification (SEP-55/58), while `chivyxgurad verify --tx` and Studio/TUI enforce **fail-closed 7-check packet verification** (`manifest_decode`, `wasm_digest`, `report_digest`, `classical_signature`, `pq_signature`, `policy_binding`, `ledger_receipt`) that distinguishes offline `Ready` / `Executed` packets from live ledger-confirmed `Verified` state.

### 2.2 Honest Weaknesses vs. Ecosystem Alternatives

- **Narrow ABI scope today:** Unlike OpenZeppelin `Upgradeable` (generic macro for any contract) or Scout (scans arbitrary Soroban Rust repos), ChivyxGurad's differential runner (`crates/runner`) and live release CLI (`apps/cli`) are currently scoped to the guarded-counter ABI (`contracts/demo-target`).
- **Manual deployment/initialization:** ChivyxGurad intentionally does not automate initial contract deployment or first-call `initialize`, relying on `stellar-cli` for those operator-controlled steps.
- **Standalone gate execution boundary:** `contracts/release-gate` (`CCH24WHX...`) separates approval receipts from target contracts and supports reviewer thresholds (`initialize_with_reviewers`, `record_release_reviewed`), which is Testnet-verified, whereas the live CLI `release` workflow currently targets `demo-target` with `reviewer_threshold == 0`.

---

## 3. Section 25 Aerospace Reference Repositories (Research-Only Context)

Per `THIRD_PARTY_NOTICES.md` and `docs/space-architecture.md`, three external repositories were inspected strictly as **domain context and architectural inspiration** for ChivyxGurad's research-only Section 25 extension (`crates/space-*`, `contracts/space-evidence-registry`). **Zero external code, weights, datasets, or benchmarks were copied.**

| Repository | License | What Upstream Does (Verified) | How ChivyxGurad Space Relates (Original Rust) |
|---|---|---|---|
| **`Nishant7p/OrbitGuard`** (`github.com/Nishant7p/OrbitGuard`) | **MIT** | Satellite conjunction screening in Python/NumPy: 3-stage screening (altitude filter, padded coarse sieve, Lagrange/secant TCA root finding), NASA Foster-1992 Pc, U.S. TraCSS validation. | Inspired the 3-stage sieve + Foster/Chan/PcMax + dense 1s oracle design in `crates/conjunction`, `crates/collision-pc`, and `crates/credibility`—rewritten from scratch in Rust from NASA/ESA/CCSDS mathematical definitions. |
| **`nilabh-astrophysics/orbitguard`** (`github.com/nilabh-astrophysics/orbitguard`) | **No `LICENSE` file** | Repository combining satellite orbital/pass context with space-weather awareness. | High-level feature inspiration only for pairing `mako-sgp4` ground passes (`crates/ground-pass`) with offline NOAA SWPC & IGS IONEX parsing and an original transparent heuristic (`crates/space-weather`). Zero constants or code copied. |
| **`CelestiAI-Org/Orbitguard`** (`github.com/CelestiAI-Org/Orbitguard`) | **No `LICENSE` file** | ActInSpace hackathon AI system filtering false-positive collision warnings using a skip-connection LSTM over CDM update sequences. | High-level architectural inspiration for chronological `event_id`-grouped CDM sequences (`crates/risk-ai`), deterministic baselines (`PersistenceModel`, `RollingLinearTrend`), and an original pure-Rust `SkipConnectionLstm` evaluator with OOD abstention. Zero code, weights, or accuracy claims copied. |

**Strict separation:** These aerospace crates are **not operational, not flight-certified, and excluded from the Stellar P0/P1 release demo**. They demonstrate domain-separated reuse of ChivyxGurad's `no_std` protocol (`SpaceEvidenceManifestV1`, 308 bytes, `CHIVYXGURAD/SPACE-EVIDENCE/V1`) and hybrid Protocol 30 verification (`crates/space-evidence`, `contracts/space-evidence-registry`).
