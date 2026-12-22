# ADR-001: Fixed-Width Canonical Binary Release Manifest (`ReleaseManifestV1`)

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** `@architect`

## Context

Both off-chain Rust host tools (`crates/crypto`, `crates/evidence`, `crates/verifier`) and on-chain Soroban `no_std` smart contracts (`contracts/guard-interface`, `contracts/demo-target`) must sign and verify the exact same release authorization payload. JSON canonicalization (JCS / RFC 8785) introduces parsing complexity and dynamic allocation overhead inside a `no_std` Soroban WASM contract, while custom variable-length TLV/XDR formats increase parser edge cases and gas costs.

## Decision

We adopt a **strictly fixed-width 340-byte big-endian binary format** (`ReleaseManifestV1`) defined in `crates/protocol` (`no_std`, zero heap allocation):
- Starts with a 22-byte ASCII domain tag (`CHIVYXGURAD/RELEASE/V1`) and `u16` format version (`1`).
- Represents all identifiers (`network_id`, `gate_contract_id`, `target_contract_id`, `classical_key_id`, `pq_key_id`) and commitments (`expected_prev_wasm_hash`, `new_wasm_hash`, `report_hash`, `build_commitment`) as fixed `[u8; 32]` SHA-256 digests or raw 32-byte Stellar contract hashes.
- JSON (`manifest.json`) is strictly a derived human-readable view; signatures and `manifest_digest` always cover the exact 340-byte `manifest.bin`.

## Consequences

- **Positive:** Bit-for-bit identical byte representation across `x86_64` host and `wasm32` Soroban targets; O(1) bounds-checked decoding (`len == 340`); no ambiguity from whitespace, Unicode normalization, or map ordering.
- **Negative:** Adding fields in future versions requires bumping `format_version` (e.g., `ReleaseManifestV2`) and maintaining explicit version dispatch. This is intentional and aligns with fail-closed crypto-agility.
