# Known Limitations & Honest Scope

1. **Experimental Prototype:** ChivyxGurad is an un-audited hackathon/research prototype. Do not use it on Stellar Mainnet or with real funds.
2. **Contract-Level PQ Scope:** Protocol 30 ML-DSA-65 protects the contract-level release approval payload (`ReleaseManifestV1`), not outer Stellar account transaction envelopes.
3. **Off-Chain Test Trust:** On-chain verification proves that pinned signers approved a manifest committing to `report_hash`. It does not re-run off-chain differential tests or prove that a test suite is exhaustive.
4. **Self-Upgrading P0 Fixture:** In P0, `contracts/demo-target` upgrades itself via `update_current_contract_wasm`. A duly authorized upgrade binary that removes `guard-interface` would disable future checks.
5. **Simulated Threat Demo:** The classical-only rejection test simulates a compromised classical key; it does not demonstrate breaking Ed25519 on quantum hardware.
6. **Aerospace Modules (Section 25):** Any Section 25 aerospace module is research-only and must never be used for operational spacecraft command, maneuver decisions, or flight safety.
