# ChivyxGurad Threat Model (P0)

## 1. Protected Assets

1. **Upgrade Authorization:** Only releases approved by both pinned Ed25519 and ML-DSA-65 keys may change the target contract executable.
2. **Key Policy State:** Pinned classical/PQ public keys, key IDs, roles, policy epoch, and release sequence stored on-chain.
3. **Artifact Identity:** Exact SHA-256 of candidate WASM bytes (`new_wasm_hash`) and test evidence (`report_hash`).
4. **Verification Integrity:** Independent verifiers must fail closed on tampered reports, signatures, or stale ledger evidence.

## 2. Trust Assumptions

- The initial contract deployment and one-time `initialize()` call are trusted and controlled by the maintainer.
- The Stellar Soroban host executes Protocol 30 native `ed25519_verify` and `ml_dsa_65_verify` faithfully.
- Classical (Ed25519) and post-quantum (ML-DSA-65) signing keys are stored and operated separately in production (disposable local P0 keys outside Git).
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

## CLI trust boundaries

Offline review checks the supplied policy, not its provenance. An operator must independently identify the owned contract and review its initialized keys. Live signing and execution compare the packet policy to that contract and check the active executable. Review the decoded `manifest.bin`; `manifest.json` is informational. Keep the working directory private throughout signing and execution.

The CLI trusts the installed Stellar CLI, curl, TLS roots and configured Testnet RPC. It requires the matching transaction event in addition to the ledger receipt, since a successful unrelated transaction can share a ledger. The local submission and upload journals record hashes before broadcast and prevent duplicate submissions from the CLI, but they cannot establish finality and losing them loses the local retry guard. Live preparation, signing and execution re-fetch the deployed executable and policy; they still trust the installed Stellar CLI, curl, TLS roots, RPC endpoint and configured identity. The product CLI has no demo or local fixture defaults.

## P1 additions

- A nonzero reviewer threshold counts distinct pinned Ed25519 keys and excludes the classical release key. The chain can distinguish keys, not whether two keys belong to the same person or operator. Initialize the roster under controlled deployment.
- Freeze, unfreeze and rotation require the active hybrid keys plus the review threshold and invalidate older approvals by advancing the epoch. No recovery bypass exists if a required signer is lost. Non-upgrade operations must preserve the executable and version.
- Legacy policy maps with neither reviewer field represent the original zero-threshold configuration. Partially populated maps are invalid. Verification of offline snapshots depends on an independently trusted copy of the policy.
- A signed packet authenticates manifest bytes and committed artifacts, not every transport field or the truth of unsigned metadata. An imported receipt or indexed event is not enough to authorize an external upgrade or to claim independent ledger verification.
- The public static export does not include free-form report diagnostics, paths, local journals or signing material. Review the output before hosting it.
