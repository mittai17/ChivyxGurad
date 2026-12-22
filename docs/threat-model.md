# ChivyxGurad Threat Model (P0)

## 1. Protected Assets

1. **Upgrade Authorization:** Only releases approved by both pinned Ed25519 and ML-DSA-65 keys may change the target contract executable.
2. **Key Policy State:** Pinned classical/PQ public keys, key IDs, roles, policy epoch, and release sequence stored on-chain.
3. **Artifact Identity:** Exact SHA-256 of candidate WASM bytes (`new_wasm_hash`) and test evidence (`report_hash`).
4. **Verification Integrity:** Independent verifiers must fail closed on tampered reports, signatures, or stale ledger evidence.

## 2. Trust Assumptions

- The initial contract deployment and one-time `initialize()` call are trusted and controlled by the maintainer.
- The Stellar Soroban host executes Protocol 30 native `ed25519_verify` and `ml_dsa_65_verify` faithfully.
- Classical (Ed25519) and post-quantum (ML-DSA-65) signing keys are stored and operated separately in production (disposable demo keys in P0).
- Reviewers inspect the test runner environment and differential report before signing; the chain does not verify off-chain test truthfulness.

## 3. Threat / Control Matrix

| Threat | Control | Verification |
|---|---|---|
| Classical key compromise | Dual-algorithm AND policy (Ed25519 + ML-DSA-65) | Classical-only upgrade rejected on-chain |
| PQ key compromise | Dual-algorithm AND policy | PQ-only upgrade rejected on-chain |
| Artifact substitution after review | Manifest binds exact `new_wasm_hash` (SHA-256) | Swapped WASM hash rejected by gate & verifier |
| Evidence tampering | Manifest binds exact `report_hash` (SHA-256) | Modified `report.json` fails verifier |
| Replay / stale proposal | Monotonic `release_seq`, `policy_epoch`, `expires_at_ledger` | Replayed, stale, or expired manifest rejected |
| Cross-chain / cross-contract replay | Domain tag + `network_id` + `gate_contract_id` + `target_contract_id` | Wrong network/gate/target rejected |
| Untrusted key injection | On-chain pinned `KeyId` + pubkey lookup; caller-supplied keys never trusted | Unknown signer rejected |
| Re-initialization takeover | One-time `initialize()` check | Second `initialize()` call rejected |
| Malformed / oversized input | Fixed 340-byte manifest decoder; bounded packet file size caps | Truncated/oversized manifests fail closed |
| Secret leakage | `zeroize` key wrappers, redacted `Debug`, `.gitignore` rules | Repository & output checks |
