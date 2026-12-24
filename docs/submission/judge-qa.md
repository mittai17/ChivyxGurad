# ChivyxGurad — Judge Q&A Reference

Grounded in [111 passing local workspace tests](phase-1-verification.md), local Studio/CLI QA, and the read-only [Stellar Testnet recheck](../testnet.md#read-only-acceptance-recheck).

### 1. Is this just a static scanner?
No. Differential tests and read-only WASM interface checks (`chivyxgurad compare`, `chivyxgurad interface`) inform human review, while the Soroban authorization gate (`contracts/demo-target` / `contracts/release-gate`) enforces hybrid **Ed25519 + ML-DSA-65** signatures over a 340-byte canonical `ReleaseManifestV1` binding the exact `new_wasm_hash`, `report_hash`, network ID, gate/target IDs, policy epoch, monotonic `release_seq`, and `expires_at_ledger`.

### 2. Why does this need Stellar and Protocol 30?
Stellar Protocol 30 (CAP-87) provides native host verification `env.crypto().ml_dsa_65_verify` alongside `ed25519_verify`, avoiding custom lattice arithmetic inside WASM. Soroban's `update_current_contract(ContractExecutable::Wasm(...))` ties signature verification directly to executable upgrades and emits inspectable ledger receipts (`4,986,340` metered CPU instructions for `demo-target` upgrade; `5,748,023` for `release-gate` reviewed recording).

### 3. Does this make Stellar or a `G...` account fully quantum-safe?
No. Protection is **contract-level** for the release authorization manifest under Protocol 30. Outer Stellar transaction submission and fee payment still use standard Stellar `G...` account Ed25519 signatures (Stage 2 classic-account PQ signers are a separate Stellar roadmap item).

### 4. Can the contract prove the off-chain tests were truthful or exhaustive?
No. On-chain verification proves that pinned classical and PQ signers approved a manifest committing to `report_hash` (`SHA-256(report.json)`). Reviewers must inspect or reproduce the runner (`chivyxgurad compare` / `chivyxgurad release sign` replays the suite before signing).

### 5. What if an authorized V2 binary removes the guard?
That is an explicit residual risk of self-upgrading contracts (`contracts/demo-target`). A duly authorized V2 binary that strips out `guard-interface` disables future gate enforcement. Code review and `contracts/release-gate` separation mitigate governance drift, but cannot constrain arbitrary replacement code once installed.

### 6. What if both signing keys are compromised?
The gate requires both signatures. The original Testnet simulations B and C report rejection when only one approval is valid; they were not broadcast or repeated in the recheck. If both keys are compromised, the gate cannot distinguish the attacker from legitimate signers. Production use requires operational key separation and hardware/offline custody.

### 7. Why ML-DSA-65 (NIST FIPS 204 Category 3)?
ML-DSA-65 (`1,952`-byte public key, `3,309`-byte signature) is natively supported by Protocol 30 and balanced in local Soroban host benchmarks (`2,553,272` CPU instructions / `48,216` memory bytes per native call vs `4,146,004` CPU / `80,984` B for ML-DSA-87).

### 8. What about the Section 25 aerospace extension (ChivyxGurad Space)?
ChivyxGurad Space is a **research-only** extension exploring verifiable scientific evidence commitments (`SpaceEvidenceManifestV1`, `CHIVYXGURAD/SPACE-EVIDENCE/V1`) for conjunction screening, pass quality, and temporal risk research. It is **not** flight-certified and must never command operational spacecraft or collision-avoidance maneuvers. Cryptographic verification of an aerospace report proves integrity and authorship, not scientific truth.

### 9. Was AI used?
Yes. AI assistance, including parallel agents, was used for implementation, review, verification and documentation under human direction. See the [third-party notices](../../THIRD_PARTY_NOTICES.md) and [submission checklist](submission-checklist.md) for attribution and the limits of the checks.

### 10. Can Studio or the terminal dashboard approve, sign, or deploy a release?
No. Studio is a nine-area read-only local evidence viewer with no network access; it labels standalone receipts `Imported receipt — unverified`, labels indexed events `Indexed event`, and excludes unmatched standalone evidence from the active release summary. The optional CLI `dashboard` feature (`cargo build -p chivyxgurad-cli --features dashboard`) reads local files only, never queries the ledger, and has no signing, deployment, key-rotation, or release-approval action. Both fail closed on missing/malformed evidence; small terminals get a resize guard and `NO_COLOR` removes color. Shell completion is a static script generator. Live release actions remain explicit interactive CLI operations with human approval.
