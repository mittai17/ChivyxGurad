# ChivyxGurad Test Vectors

This directory holds deterministic known-answer test vectors and golden canonical manifest fixtures shared between host crates (`crates/protocol`, `crates/crypto`, `crates/evidence`, `crates/verifier`) and Soroban contracts (`contracts/guard-interface`).

No private keys, seeds, or production secrets are permitted in this directory.

## Files

- `release_v1_golden.json` — Human-readable JSON view of the canonical V1 golden vector (network ID, contract IDs, digests, Ed25519 + ML-DSA-65 public keys and KeyIds, 340-byte manifest hex, manifest digest, and hybrid signatures).
- `golden_manifest.bin` — Exact 340-byte `ReleaseManifestV1` payload.
- `golden_ed25519_pk.bin` — 32-byte Ed25519 verifying key.
- `golden_mldsa65_pk.bin` — 1,952-byte FIPS 204 ML-DSA-65 verifying key.
- `golden_classical_sig.bin` — 64-byte Ed25519 signature over `golden_manifest.bin`.
- `golden_pq_sig.bin` — 3,309-byte FIPS 204 pure-mode ML-DSA-65 signature (empty context `b""`) over `golden_manifest.bin`.

## P1 policy domain vectors

`policy_v1_golden.txt` contains two lowercase hexadecimal lines. The first is the rotation
commitment over `golden_ed25519_pk.bin`, `golden_mldsa65_pk.bin`, role codes `1` and `2`, and
next epoch `2`. The second is the reviewer signing message constructed from
`golden_manifest.bin`. These supplement rather than replace the 340-byte manifest vectors.
