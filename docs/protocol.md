# ChivyxGurad Canonical Protocol & Cryptographic Specification (V1)

This document defines the exact wire format, domain separation tags, key identifiers, and signature rules shared between host crates (`crates/protocol`, `crates/crypto`, `crates/verifier`) and Soroban `no_std` contracts (`contracts/guard-interface`, `contracts/demo-target`, `contracts/release-gate`).

---

## 1. Domain Separation Tags

All domain separation tags are exact ASCII byte sequences (no trailing NUL byte):

| Constant | ASCII Value | Length (bytes) | Purpose |
|---|---|---:|---|
| `RELEASE_DOMAIN_V1` | `CHIVYXGURAD/RELEASE/V1` | 22 | Prefix of every `ReleaseManifestV1` signed payload |
| `SPACE_EVIDENCE_DOMAIN_V1` | `CHIVYXGURAD/SPACE-EVIDENCE/V1` | 29 | Prefix of every `SpaceEvidenceManifestV1` signed payload |
| `KEY_ID_ED25519_DOMAIN_V1` | `CHIVYXGURAD/KEY-ID/ED25519/V1` | 29 | Prefix for computing 32-byte Ed25519 `KeyId` |
| `KEY_ID_MLDSA65_DOMAIN_V1` | `CHIVYXGURAD/KEY-ID/ML-DSA-65/V1` | 31 | Prefix for computing 32-byte ML-DSA-65 `KeyId` |

### Key Identifier Derivation

```text
classical_key_id = SHA-256(b"CHIVYXGURAD/KEY-ID/ED25519/V1"   || ed25519_pubkey_32)     // 32 bytes
pq_key_id        = SHA-256(b"CHIVYXGURAD/KEY-ID/ML-DSA-65/V1" || mldsa65_pubkey_1952)   // 32 bytes
```

Pinning `classical_key_id` and `pq_key_id` inside the manifest binds both the algorithm and the exact public key bytes, preventing algorithm downgrade or key-substitution attacks.

---

## 2. Canonical Binary `ReleaseManifestV1` (Exact 340 Bytes)

- **Endianness:** Big-endian (network byte order) for all multi-byte unsigned integers (`u16`, `u32`, `u64`).
- **Layout:** Strictly fixed-width, zero padding, zero variable-length fields. Total length is **340 bytes** (`RELEASE_MANIFEST_V1_LEN = 340`).

| Offset | Size | Field | Type | Description / Validation |
|---:|---:|---|---|---|
| `0` | `22` | `domain_tag` | `[u8; 22]` | Must equal `b"CHIVYXGURAD/RELEASE/V1"` |
| `22` | `2` | `format_version` | `u16` | Must equal `1` |
| `24` | `1` | `operation` | `u8` | `1` = `ContractUpgrade`, `2` = `KeyRotation`, `3` = `PolicyFreeze`, `4` = `PolicyUnfreeze` |
| `25` | `32` | `network_id` | `[u8; 32]` | `SHA-256(network_passphrase)`, matching Soroban `env.ledger().network_id()` |
| `57` | `32` | `gate_contract_id` | `[u8; 32]` | Raw 32-byte Stellar Contract ID of the authorizing gate |
| `89` | `32` | `target_contract_id` | `[u8; 32]` | Raw 32-byte Stellar Contract ID of the target contract |
| `121` | `32` | `expected_prev_wasm_hash` | `[u8; 32]` | Expected SHA-256 of currently active WASM executable |
| `153` | `32` | `new_wasm_hash` | `[u8; 32]` | SHA-256 of exact candidate WASM bytes (`candidate.wasm`) |
| `185` | `4` | `target_version` | `u32` | Monotonic target contract version (must be `> current_version` for upgrade) |
| `189` | `32` | `report_hash` | `[u8; 32]` | SHA-256 of exact `report.json` bytes |
| `221` | `32` | `build_commitment` | `[u8; 32]` | SHA-256 of canonical `build-info.json` (or `[0u8; 32]` if omitted) |
| `253` | `1` | `verdict` | `u8` | `1` = `Passed`, `2` = `PassedWithWarnings`, `3` = `Failed`, `4` = `Incomplete` |
| `254` | `8` | `policy_epoch` | `u64` | Expected active policy epoch (`>= 1`) |
| `262` | `8` | `release_seq` | `u64` | Expected monotonic release sequence (`last_release_seq + 1`) |
| `270` | `4` | `expires_at_ledger` | `u32` | Inclusive expiry ledger sequence (`current_ledger <= expires_at_ledger`) |
| `274` | `32` | `classical_key_id` | `[u8; 32]` | Expected Ed25519 `KeyId` matching active policy |
| `306` | `32` | `pq_key_id` | `[u8; 32]` | Expected ML-DSA-65 `KeyId` matching active policy |
| `338` | `1` | `classical_role` | `u8` | `1` = `Maintainer`, `2` = `SecurityReviewer`, `3` = `Governance` |
| `339` | `1` | `pq_role` | `u8` | `1` = `Maintainer`, `2` = `SecurityReviewer`, `3` = `Governance` |

**Manifest Digest:**

```text
manifest_digest = SHA-256(manifest_bytes[0..340])
```

---

## 3. Hybrid Signature Format & Verification Rules

Both classical and post-quantum signatures sign the **exact 340-byte canonical `manifest.bin` payload** (NOT a pre-computed hash, except inside the signature algorithm's own internal hashing):

1. **Classical Signature (`classical-signature.bin`):**
   - Algorithm: **Ed25519** (RFC 8032).
   - Public key length: **32 bytes**.
   - Signature length: **64 bytes**.
   - Message signed: `manifest_bytes[0..340]`.
   - Off-chain verification: Strict Ed25519 verification (`verify_strict` in `ed25519-dalek`) rejecting malleable/non-canonical encodings and small-order keys.
   - On-chain verification: Soroban `env.crypto().ed25519_verify(&classical_pk, &manifest_bytes, &classical_sig)` (traps on invalid signature).

2. **Post-Quantum Signature (`pq-signature.bin`):**
   - Algorithm: **ML-DSA-65** (NIST FIPS 204, Security Category 3).
   - Public key length: **1,952 bytes**.
   - Signature length: **3,309 bytes**.
   - Mode & Context: **Pure ML-DSA (FIPS 204)** with **empty context `b""`** (0 bytes), because domain separation is already embedded at bytes `0..22` of `manifest_bytes`.
   - Message signed: `manifest_bytes[0..340]`.
   - On-chain verification: Soroban Protocol 30 native `ml_dsa_65_verify` (exact SDK method signature verified against pinned `soroban-sdk`).

3. **Policy Enforcement (MVP Hybrid AND):**
   - Both `classical_sig` AND `pq_sig` MUST verify over the exact same 340-byte `manifest_bytes`.
   - Both `classical_key_id` and `pq_key_id` MUST match the pinned active policy keys stored on-chain.
   - For `OperationKind::ContractUpgrade`, `verdict` MUST be `EvidenceVerdict::Passed` (`1`).

---

## 4. On-Chain Execution Algorithm (`approve_and_execute`)

1. Load `PolicyConfig` from instance/persistent storage; fail with `NotInitialized` if absent.
2. Reject with `PolicyFrozen` if `policy.frozen == true`.
3. Verify `manifest_bytes.len() == 340` and decode `ReleaseManifestV1` (fail closed on bad domain, version, or enum discriminant).
4. Verify `manifest.operation == OperationKind::ContractUpgrade`.
5. Verify `manifest.network_id == env.ledger().network_id().to_array()`.
6. Verify `manifest.gate_contract_id == policy.gate_contract_id` and `manifest.target_contract_id == policy.target_contract_id`.
7. Verify `manifest.policy_epoch == policy.policy_epoch`.
8. Verify `manifest.release_seq == policy.last_release_seq + 1`.
9. Verify `env.ledger().sequence() <= manifest.expires_at_ledger`.
10. Verify `manifest.expected_prev_wasm_hash == policy.current_wasm_hash` and `manifest.target_version > policy.current_version`.
11. Verify `manifest.verdict == EvidenceVerdict::Passed`.
12. Verify `manifest.classical_key_id == policy.classical_key_id` and `manifest.classical_role == policy.classical_role`.
13. Verify `manifest.pq_key_id == policy.pq_key_id` and `manifest.pq_role == policy.pq_role`.
14. Verify `classical_sig` (64 bytes) against `policy.classical_pubkey` (32 bytes) over `manifest_bytes`. (Traps on failure.)
15. Verify `pq_sig` (3,309 bytes) against `policy.pq_pubkey` (1,952 bytes) over `manifest_bytes`. (Traps on failure.)
16. Update stored state (`last_release_seq`, `current_wasm_hash`, `current_version`), store bounded `ReleaseReceipt` keyed by `release_seq`, and emit a contract event.
17. Execute `env.deployer().update_current_contract(ContractExecutable::Wasm(BytesN::from_array(&env, &manifest.new_wasm_hash)))`.

All state transitions in Soroban are atomic: if step 14, 15, or 17 traps or returns an error, all storage writes and events are rolled back by the Soroban host.

### P1 policy authorization

No manifest bytes, offsets, or discriminants change. Upgrades with a configured reviewer
threshold also require that many distinct pinned Ed25519 reviewers. Each reviewer signs
`b"CHIVYXGURAD/REVIEW-ATTESTATION/V1" || SHA-256(manifest.bin)`. A reviewer index selects
one pinned key. The classical approval key cannot appear in the roster.

Freeze, unfreeze, and rotation use the pre-transition epoch and next sequence, keep both
WASM digest fields equal to the current executable, preserve `target_version`, and require
zero `build_commitment`. Freeze and unfreeze require zero `report_hash`. Rotation puts
`SHA-256(b"CHIVYXGURAD/KEY-ROTATION/V1" || new_ed25519_pk || new_mldsa65_pk ||
new_classical_role_u32_be || new_pq_role_u32_be || next_policy_epoch_u64_be)` in `report_hash`.
Both currently pinned hybrid keys and the threshold authorize the transition. Successful
transitions advance the sequence and epoch; receipts refer to the authorizing epoch.

See [ADR 004](decisions/ADR-004-p1-policy-authorization.md) and the
[P1 domain vectors](../fixtures/test-vectors/policy_v1_golden.txt).

---

## 5. Reserved `SpaceEvidenceManifestV1` (Section 25.9, Exact 308 Bytes)

Defined in `crates/protocol` so P1 aerospace evidence packets never collide with contract upgrades:

| Offset | Size | Field | Type | Description |
|---:|---:|---|---|---|
| `0` | `29` | `domain_tag` | `[u8; 29]` | `b"CHIVYXGURAD/SPACE-EVIDENCE/V1"` |
| `29` | `2` | `format_version` | `u16` | `1` |
| `31` | `1` | `operation` | `u8` | `5` = `SpaceEvidence` |
| `32` | `32` | `network_id` | `[u8; 32]` | Stellar network ID |
| `64` | `32` | `registry_contract_id` | `[u8; 32]` | Space evidence registry contract ID |
| `96` | `32` | `record_id` | `[u8; 32]` | Pseudonymous record identifier digest |
| `128` | `32` | `report_hash` | `[u8; 32]` | SHA-256 of scientific evidence `report.json` |
| `160` | `32` | `dataset_hash` | `[u8; 32]` | SHA-256 of input dataset / snapshot |
| `192` | `32` | `model_config_hash` | `[u8; 32]` | SHA-256 of executable/model/method config |
| `224` | `8` | `policy_epoch` | `u64` | Active policy epoch |
| `232` | `8` | `evidence_seq` | `u64` | Monotonic publication sequence |
| `240` | `4` | `expires_at_ledger` | `u32` | Expiry ledger |
| `244` | `32` | `classical_key_id` | `[u8; 32]` | Ed25519 `KeyId` |
| `276` | `32` | `pq_key_id` | `[u8; 32]` | ML-DSA-65 `KeyId` |
