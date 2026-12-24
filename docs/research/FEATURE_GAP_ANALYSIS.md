# Complete Project Audit & Feature Gap Analysis

> **Baseline audited:** Repository `ChivyxGuard` (`HEAD` `580158d`, 20 workspace crates, Rust `1.99.1`, `soroban-sdk 30.1.0`, `stellar-cli 30.1.0`).
> **Method:** Direct inspection of `Cargo.toml`, `crates/`, `contracts/`, `apps/`, `docs/`, and `.github/workflows/`.

---

## 1. Complete Workspace Inventory (20 Crates)

### 1.1 Core Stellar Release Assurance Layer (P0/P1/P2)

| Crate / App | Role | `no_std` | Current Verified Capabilities |
|---|---|---|---|
| `crates/protocol` | Canonical wire format | Yes (`core` default) | 340 B `ReleaseManifestV1`, 308 B `SpaceEvidenceManifestV1`, domain tags (`RELEASE_DOMAIN_V1`, `SPACE_EVIDENCE_DOMAIN_V1`, key-ID & rotation/review tags), `KeyId`, `OperationKind`, `EvidenceVerdict`, `SignerRole`, golden vectors. |
| `crates/crypto` | Off-chain cryptography | No | Ed25519 (`ed25519-dalek 3.0`, strict verify) + pure FIPS 204 ML-DSA-65 (`ml-dsa 0.1`, empty context `b""`), SHA-256, `zeroize` secret containers with redacted `Debug`, `0600` key file I/O. |
| `crates/evidence` | Packet & report I/O | No | Bounded directory-backed `ReleasePacket` (`candidate.wasm <= 2 MiB`, `report.json <= 4 MiB`, `manifest.bin == 340 B`, signatures `64 B` / `3,309 B`), `DiffReport`, `InterfaceReport`, `BuildInfo`, `PolicyPublic`, `PolicyAuthorization`, `ReceiptRecord`, `ReleaseStatus` taxonomy. |
| `crates/runner` | Differential & static engine | No | 9-scenario deterministic Soroban test execution (`SuiteSpec::default_demo_target`), seeded property-style storage-migration tests, read-only `wasm_inspect` (`contractenvmetav0`, `contractspecv0`, imports/exports, pre-release markers, resolved function import types), `mldsa_resources` metering example. |
| `crates/stellar` | Testnet / RPC adapter | No | `StellarNetwork` (`Testnet`, `Standalone`, `Futurenet` — blocks Mainnet), two-step build-simulate-sign-hash-journal-broadcast flow, finality polling, content-addressed WASM fetch, `index-events` (20 events/page). |
| `crates/verifier` | Independent verifier | No | 7-check verification (`manifest_decode`, `wasm_digest`, `report_digest`, `classical_signature`, `pq_signature`, `policy_binding`, `ledger_receipt`) producing `VerificationReport` (`is_verified: true` only with live ledger confirmation). |
| `contracts/guard-interface` | Shared Soroban guard | Yes | `PolicyConfig` (including legacy 13-field map decode), `ReleaseReceipt`, `GuardError` (`1..=16`), `ReviewerConfig` (up to 8 Ed25519 keys), `RotationKeys`, native `ed25519_verify` + `ml_dsa_65_verify`. |
| `contracts/demo-target` | Self-upgrading fixture | Yes | Variants `V1` (default), `buggy-v2`, `corrected-v2`, `corrected-v3`; persisted `Counter` + `Policy`; `approve_and_execute`, `approve_execute_reviewed`, `rotate_keys`, `freeze_policy`, `unfreeze_policy`; `25,430 B` WASM. |
| `contracts/release-gate` | Standalone gate/registry | Yes | Non-upgradeable policy & receipt registry (`initialize`, `initialize_with_reviewers`, `verify_and_record_release`, `record_release_reviewed`, `rotate_keys`, `freeze_policy`, `unfreeze_policy`), `sdk_consumer.rs` example; `22,903 B` WASM. |
| `apps/cli` (`chivyxgurad`) | Developer & CI CLI | No | `status`, `completions`, `dashboard` (optional `ratatui` TUI), `inventory`, `index-events`, `init`, `keys generate`, `interface`, `compare`, `release prepare\|sign\|upload\|simulate\|execute\|export\|import`, `verify`, `--json`, distinct exit codes (`0`/`2`/`3`/`4`/`5`). |
| `apps/studio` | Dioxus 0.7.10 UI | No | Read-only 9-screen desktop/HTML evidence viewer (**Command Center**, **Smart Contract Explorer**, **Contract Intelligence**, **Regression Findings**, **Quantum Security Center**, **Release Management**, **Policy & Authorization**, **Evidence Explorer**, **Transaction Explorer**), `Ctrl/Cmd+K` palette, `--export-html` static generator. |

### 1.2 Section 25 Aerospace Research Layer (Strictly Research-Only, Non-Operational)

- **8 Host Crates:** `space-data`, `conjunction`, `collision-pc`, `credibility`, `space-weather`, `ground-pass`, `risk-ai`, `space-evidence`.
- **1 Soroban Contract:** `contracts/space-evidence-registry` (`15,447 B` WASM, locally compiled & tested; **not** deployed to Testnet, rejects `ReleaseManifestV1` cross-domain payloads, enforces `SpaceEvidenceManifestV1` 308 B + Ed25519 + ML-DSA-65).
- **Status:** Included in the 20-crate workspace suite (locally verified), strictly excluded from operational spacecraft command, flight safety, Studio screens, and core Testnet demo claims.

---

## 2. Critical Feature & Readiness Gaps

### Gap 1: Submission & Operational Distribution Gates (Highest Priority Before Dec 29 Cutoff)
- **Public baseline verified:** [v0.1.0](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0) is published with checksum-verified artifacts. Hosted [P0](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691) passed at the release commit. Hosted P1 and Pages are separate and are not required for the CLI demo.
- **Candidate verification is separate:** The exact-tag local demo passed in a public clean clone. The published Studio follow-up passed its own exact-commit checks, 134-check native QA, and [hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) at `d40cd84`; the v0.1.0 result does not cover it.
- **Public evidence & optional media:** Public-safe fresh Testnet ZIP (`22d03436...`) is published with v0.1.0. The optional GitHub Pages static Studio export (`p1.yml`) and optional 3-minute demo video are prepared locally but not publicly hosted.
- **Studio UI visual consistency across remaining 8 screens:** `overview.rs` was upgraded first; the remaining 8 screens in `apps/studio/src/screens/` and native desktop QA across all screens/states are currently being audited and unified (tracked in swarm `#1` & `#2`).

### Gap 2: CLI-to-Contract Feature Asymmetry (P1 Contract Features vs. CLI Scope)
- **`release-gate` & reviewer threshold CLI gap:** Both `demo-target` and `release-gate` support `initialize_with_reviewers` (`ReviewerAttestation` up to 8 keys), `rotate_keys`, `freeze_policy`, and `unfreeze_policy` on-chain (`contracts/release-gate` tested on Testnet `CCH24WHX...`). However, `apps/cli/src/ledger.rs` (`validate_scope`) explicitly enforces `policy.reviewer_threshold == 0` and `gate_contract_id == target_contract_id`, leaving reviewer-threshold approvals, standalone gate workflows, key rotation, and freeze/unfreeze without live CLI `release` commands.
- **No `deploy` / `initialize` helper in CLI:** Operators must invoke `stellar contract deploy` and `stellar contract invoke -- initialize` manually (`docs/limitations.md`).

### Gap 3: Contract ABI & Differential Testing Generality
- **Single-ABI test runner:** `crates/runner` (`execute_demo_target_scenarios`) checks the 7 required exports of the guarded-counter fixture (`approve_and_execute`, `counter`, `increment`, `initialize`, `policy`, `release_receipt`, `version`). Arbitrary third-party Soroban contracts (DeFi pools, vaults, tokens) cannot run differential scenarios through `chivyxgurad compare` today.
- **Static `interface` vs. behavioral proof:** `chivyxgurad interface` validates exports, `contractenvmetav0`, `contractspecv0`, and WASM import types (`COMPATIBLE` / `INCOMPATIBLE` / `UNVERIFIED`), which works on any Soroban WASM, but cannot verify persistent storage layout compatibility or semantic behavior for arbitrary ABIs.

### Gap 4: Ecosystem Standard Integrations (SEP-55 / SEP-58 / OpenZeppelin / MCP)
- **`BuildInfo` vs. SEP-55 / SEP-58:** `release prepare --build-info` binds canonical `BuildInfo` JSON into `build_commitment`, which authenticates signer-supplied metadata rather than verifying GitHub Sigstore attestations (`SEP-55`) or running containerized deterministic rebuilds (`SEP-58`).
- **OpenZeppelin `__check_auth` & `Upgradeable` interoperability:** ChivyxGurad does not yet ship an adapter for OpenZeppelin `Upgradeable` / `UpgradeableMigratable` contracts or `stellar-accounts` `__check_auth` ML-DSA context rules.
- **No MCP interface:** Unlike Stellar's `Raven MCP` or agent-ready tools, ChivyxGurad exposes CLI JSON and Studio/TUI views, not a read-only Model Context Protocol server.

### Gap 5: Upstream Lockfile Advisories & Key Custody Ergonomics
- **Inherited `Cargo.lock` advisories:** `cargo audit` (RustSec db `6c06395c...`, 2026-12-23) reports 2 vulnerabilities (`RUSTSEC-2026-0620` `curve25519-dalek 4.1.3`, `RUSTSEC-2026-0387` `crypto-bigint 0.5.5`) and 7 warnings inside transitive `soroban-sdk 30.1.0` / Dioxus dependencies (`docs/limitations.md`). None are in `wasm32v1-none` contract builds, and direct Ed25519 host signing already uses `ed25519-dalek 3.0.0`, but the raw lockfile audit is not clean until upstream releases update.
- **Single-machine key custody in P0:** Local `0600` `.key` files are suitable for Testnet demos; production governance needs hardware/air-gapped offline signing UX and lost-key recovery/emergency governance design.
- **Studio offline-only boundary:** Studio has zero live RPC capability; live reconciliation requires CLI `verify --tx`. Aerospace Intelligence remains intentionally omitted from Studio (`README.md`).
