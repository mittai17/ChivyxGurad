# Feature Upgrade Plan & Prioritized Roadmap

> **Ordering rule (`AGENTS.md` §1.6):** Close P0/P1 submission, quality, and UX gates before expanding into P2 platform features or further Section 25 aerospace scope.

---

## Horizon 1: Pre-Cutoff Submission Readiness (Before 2026-12-29 20:00 UTC)

Focus: Maximize **Working product (30 pts)** and **Code quality (20 pts)** without invalidating existing Testnet WASM hashes (`demo-target` `c88d6f47...`, `release-gate` `b37e74d7...`, `space-evidence-registry` `7e5a21de...`).

**Decision:** Preserve the verified [v0.1.0 baseline](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0). Prioritize median maintainer effort: download, verify, inspect, and reproduce the same release. Studio's redesign and explicit offline labels are published on `main` after [hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) passed; do not wait for a profile migration, generic runner, or new Testnet writes. The `space-evidence-registry` hash refers to a local research build, not deployed Testnet evidence.

| Priority | Upgrade / Action | Target Area | Acceptance Gate |
|---|---|---|---|
| **H1-1** | **Unify Studio 9-screen UI & native desktop QA** | `apps/studio/src/screens/` | Consistent glassmorphic Web3 styling across all 9 screens, real data-only visualizations, `Ctrl+K` focus restoration, tampered/empty/unverified state honesty, zero Clippy/doc/test regressions. |
| **H1-2** | **CLI + Studio + Ratatui end-to-end QA** | `apps/cli`, `apps/studio` | Verified offline & Testnet packet replay across `chivyxgurad verify`, `chivyxgurad dashboard --packet`, and `chivyxgurad-studio`. |
| **H1-3** | **Full workspace verification gate** | Entire workspace | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace`, `cargo doc --workspace --no-deps`, `protocol` `wasm32v1-none` check, `stellar contract build --locked` (WASM hashes unchanged), `cargo audit` & secret scan. |
| **H1-4** | **Clean-checkout verification & GitHub publication** | Git remote + `.github/workflows/p0.yml`, `p1.yml` | Operator-approved push to `https://github.com/mittai17/ChivyxGurad`; green hosted CI run on exact public commit; verified clean-checkout reproduction of `bash scripts/local-demo.sh`. |
| **H1-5** | **Submission packaging & disclosures** | `README.md`, `docs/submission/*`, DoraHacks form | Confirm AI & prior-work disclosures (`disclosures.md`, `THIRD_PARTY_NOTICES.md`), attach inspectable Testnet IDs/tx hashes (`CAYFFCT5...` / `4ce27d28...`, `CAA7LW47...`, `CCH24WHX...`), and optionally publish static Studio snapshot (`p1.yml`) + 3-minute demo video (`demo-storyboard.md`). |

### Prioritized decisions

| Priority | User and problem | Dependencies and risk | Effort and acceptance | Rubric |
|---|---|---|---|---|
| **P0 — Read-only release walkthrough** | Reviewer needs an exact, reproducible version without credentials or accidental transactions. | Existing CLI/Studio/TUI, pinned Stellar CLI and Testnet read RPC; treat offline and recorded results separately. | Small, documentation and smoke checks. Check public ZIP, import offline, distinguish exit `5` from a live pass, view the same packet on both UIs. | Working product, code quality |
| **P1 — Native trust and review polish** | Maintainer needs to see both signature checks, local policy binding and pending finality at a glance. | Current Dioxus components only; preserve the loader/verifier contracts. Avoid relying on color or calling stored receipts live. | Small, UI plus acceptance tests at narrow and wide sizes, keyboard navigation, and independent native captures. | Working product, innovation |
| **P2 — Provenance or reusable preflight** | Maintainer wants reviewable build origin or a second contract ABI, beyond the counter fixture. | Draft build SEPs, trust decisions for artifact attestations, or safe explicit suite configuration. | Separate project after launch. Demo with an external Soroban maintainer, attest/pin the exact build, verify it independently, and reject mismatches. | Market fit, code quality |

---

## Horizon 2: Near-Term Product Upgrades (Post-Hackathon 30–90 Days)

Focus: Close the highest-leverage **Market fit (25 pts)** and **P1 operational** gaps identified in [FEATURE_GAP_ANALYSIS.md](FEATURE_GAP_ANALYSIS.md).

| Priority | Feature Upgrade | What Changes | Value / Impact |
|---|---|---|---|
| **H2-1** | **Full P1 CLI Policy & Standalone Gate Support** | Extend `apps/cli/src/ledger.rs` & `crates/stellar` to sign/submit `ReviewerAttestation` (`policy-authorization.json`), `rotate_keys`, `freeze_policy`, `unfreeze_policy`, and standalone `contracts/release-gate` (`record_release_reviewed`) flows. | Brings CLI parity with already-implemented on-chain governance features (`ReviewerConfig`, epoch rotation, emergency freeze). |
| **H2-2** | **Generic Soroban Contract Differential Runner (`SpecSuite`)** | Decouple `crates/runner` from the hardcoded 7-export guarded-counter ABI by supporting user-supplied Soroban test binaries or declarative JSON/Rust invariant scripts alongside `interface` checks. | Expands ChivyxGurad from a single fixture ABI to arbitrary Soroban protocols (DeFi, vaults, bridges, smart accounts). |
| **H2-3** | **SEP-55 & SEP-58 Build Provenance Verification** | Extend `crates/evidence` + `crates/verifier` (`BuildInfo`) to verify GitHub Artifact Attestations (`SEP-55` `contractmetav0` linkage) and optional deterministic container rebuild checks (`SEP-58`). | Upgrades `build_commitment` from "signer-asserted metadata" to independently verifiable source-to-WASM provenance. |
| **H2-4** | **GitHub Composite Action & Air-Gapped Signing UX** | Package `chivyxgurad interface` + `compare` + `release prepare` into a reusable GitHub Action; add offline QR/file signing bundle export/import for separated classical and ML-DSA-65 custodians. | Enables real multi-custodian CI/CD adoption without co-locating Ed25519 and ML-DSA-65 private keys on one host. |
| **H2-5** | **Studio Live Read-Only RPC Inspector (Opt-in)** | Add an explicit opt-in read-only Testnet RPC refresh mode (strictly zero signing/submission) to Studio's `Transaction Explorer` and `Command Center` while preserving offline mode as default. | Eliminates the need to run CLI `verify --tx` separately just to confirm current ledger state in Studio. |

---

## Horizon 3: Long-Term Platform & Ecosystem Extensions (P2)

1. **OpenZeppelin `Upgradeable` & `__check_auth` Adapter:** Provide a Soroban verifier/module integrating ChivyxGurad's 340-byte `ReleaseManifestV1` with OpenZeppelin `UpgradeableMigratable` (`Upgrader`) and `stellar-accounts` ML-DSA context rules.
2. **Stage 2 Classic-Account (`G...`) PQ Migration Tooling:** When Stellar activates Stage 2 of its Quantum Preparedness Plan (targeted Q1 2027), extend `crates/stellar` and `apps/cli` to attach/migrate ML-DSA signers on classic outer transaction accounts.
3. **Read-Only Model Context Protocol (`MCP`) Server:** Expose `verify_packet_offline`, `interface`, and `index-events` as a strictly read-only MCP tool so AI coding agents (alongside `Raven MCP` / `Stellar Skills`) can inspect release readiness without holding keys or broadcast authority.
4. **ZK-Attested Off-Chain Test Proofs (`CAP-74` BN254 / `CAP-75` Poseidon):** Explore succinct proofs binding deterministic test-runner execution traces to `report_hash` to reduce off-chain test-truth trust assumptions.
5. **Crypto-Agility (`ML-DSA-87` / `SLH-DSA`):** Add `format_version = 2` manifest support for NIST Category 5 (`ML-DSA-87`) or stateless hash-based fallback (`SLH-DSA`) if future Soroban host functions add them.

---

## Explicit Non-Goals (Out of Scope for Release Engineering)
- Mainnet execution without an independent third-party security audit and upstream resolution of `soroban-sdk` lockfile advisories.
- Operational spacecraft telemetry, flight-safety decisions, or collision-avoidance commanding (Section 25 `crates/space-*` and `contracts/space-evidence-registry` remain strictly non-operational research).
