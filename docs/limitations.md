# Known Limitations & Honest Scope

1. **Experimental Prototype:** ChivyxGurad is an un-audited hackathon/research prototype. Do not use it on Stellar Mainnet or with real funds.
2. **Contract-Level PQ Scope:** Protocol 30 ML-DSA-65 protects the contract-level release approval payload (`ReleaseManifestV1`), not outer Stellar account transaction envelopes.
3. **Off-Chain Test Trust:** On-chain verification proves that pinned signers approved a manifest committing to `report_hash`. It does not re-run off-chain differential tests or prove that a test suite is exhaustive.
4. **Self-Upgrading P0 Fixture:** In P0, `contracts/demo-target` upgrades itself via `update_current_contract(ContractExecutable::Wasm(...))`. A duly authorized upgrade binary that removes `guard-interface` would disable future checks.
5. **Simulated Threat Demo:** The classical-only rejection test simulates a compromised classical key; it does not demonstrate breaking Ed25519 on quantum hardware.
6. **Aerospace Modules (Section 25):** Any Section 25 aerospace module is research-only and must never be used for operational spacecraft command, maneuver decisions, or flight safety.
7. **Transitive Dependency Advisories:** `cargo audit` against `soroban-sdk 30.1.0` / `ed25519-dalek 2.2.0` reports transitive advisories `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` via `soroban-env-host 30.0.1`) and `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` via `ed25519-dalek 2.2.0`). Keep versions aligned with `soroban-sdk 30.1.0` until upstream host releases patch them, and disclose in `THIRD_PARTY_NOTICES.md`.
