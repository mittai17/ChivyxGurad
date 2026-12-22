# ADR-002: Cargo Workspace Layout and `no_std` / `std` Split

- **Status:** Accepted
- **Date:** 2026-12-22
- **Deciders:** `@architect`

## Context

Master Plan Section 8.3 defines core host crates, Soroban `no_std` contracts, and two user-facing apps (`cli` and `studio`), plus future Section 25 aerospace extensions. Compiling host cryptography (`ed25519-dalek` signing, FIPS 204 ML-DSA keygen/signing, `serde_json`, `clap`, `tokio`) into Soroban WASM targets would break `no_std` or bloat contract binaries beyond Soroban limits. Conversely, duplicating manifest byte offsets between host and contract creates silent drift risk.

## Decision

1. **`crates/protocol` is `#![no_std]` by default** with zero required dependencies (`core`-only encoding/decoding over `&[u8]` / `&mut [u8; 340]`). Optional additive features `std` and `serde` are enabled only by host crates.
2. **`contracts/guard-interface` depends only on `soroban-sdk` and `chivyxgurad-protocol` (`default-features = false`)**, sharing the exact canonical manifest decoder and domain tags with the host.
3. **Host crates (`crypto`, `evidence`, `runner`, `stellar`, `verifier`)** own all `std` I/O, key files, JSON serialization, differential test orchestration, RPC calls, and verification reporting.
4. **`apps/cli` and `apps/studio`** remain thin presentation/orchestration layers over the library crates.

## Consequences

- **Positive:** Clean acyclic dependency graph, parallel implementation ownership across workers, zero divergence in wire encoding between off-chain signers and on-chain verifiers, and clean isolation for future `crates/space-*` additions.
- **Negative:** Requires keeping `crates/protocol` strictly free of `std` types in its default feature set.
