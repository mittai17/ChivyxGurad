# ADR-003: Hybrid Ed25519 + ML-DSA-65 Signing and Key ID Binding

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** `@architect`

## Context

Master Plan Sections 4.2, 9.2, and 9.3 require dual-algorithm hybrid approval (one classical Ed25519 signature AND one post-quantum ML-DSA-65 signature) over the same canonical release message, verified natively on Soroban Protocol 30.

## Decision

1. **Both signatures sign the exact same 340-byte `ReleaseManifestV1` payload.**
2. **ML-DSA-65 uses NIST FIPS 204 pure mode with an empty context (`b""`)**, because unambiguous domain separation (`CHIVYXGURAD/RELEASE/V1` vs `CHIVYXGURAD/SPACE-EVIDENCE/V1`) is embedded at the start of the signed manifest itself.
3. **Ed25519 uses strict verification** off-chain (`verify_strict`) and native `env.crypto().ed25519_verify` on-chain.
4. **Key IDs (`[u8; 32]`) bind algorithm + public key bytes** via `SHA-256(KEY_ID_DOMAIN || pubkey_bytes)`, and the contract policy stores pinned `(KeyId, PubKey, Role)` tuples rather than trusting caller-supplied keys.

## Consequences

- **Positive:** Eliminates prehash/context mismatch risks across host and Soroban host functions; prevents algorithm downgrade and untrusted-key injection; keeps Ed25519 and ML-DSA signing decoupled across independent key files and operators.
- **Negative:** ML-DSA-65 public keys (1,952 bytes) and signatures (3,309 bytes) are significantly larger than Ed25519; Soroban transaction footprint and CPU cost must be benchmarked on Testnet.
