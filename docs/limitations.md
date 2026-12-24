# Known Limitations & Honest Scope

**Verification scope:** The [P0 handoff](p0-handoff.md) records local results. The [Testnet recheck](testnet.md#read-only-acceptance-recheck) corroborates the deployments, final transaction statuses and observed state; it did not rerun the original packet verification. Adapter tests use scripted CLI/RPC responses and compiled local Soroban fixtures. Hosted CI and a public video are not verified.

The live release CLI targets one self-upgrade interface: the guarded-counter fixture with no additional reviewer threshold. It does not deploy or initialize contracts, submit key rotations, freeze or unfreeze transactions, discover arbitrary contract ABIs, or provide a generic differential test framework. The operator must already own and control an initialized Testnet contract. Initialization is first-call-wins; do not assume an uninitialized contract is controlled. Offline checks cannot establish current ledger height or signer provenance.

1. **Experimental Prototype:** ChivyxGurad is an un-audited hackathon/research prototype. Do not use it on Stellar Mainnet or with real funds.
2. **Contract-Level PQ Scope:** Protocol 30 ML-DSA-65 protects the contract-level release approval payload (`ReleaseManifestV1`), not outer Stellar account transaction envelopes. Stellar transaction authorization remains separate.
3. **Off-Chain Test Trust:** On-chain verification proves that pinned signers approved a manifest committing to `report_hash`. It does not re-run off-chain differential tests or prove that a test suite is exhaustive. Manifest construction and signing replay the suite, but a compromised host can still produce dishonest evidence.
4. **Self-Upgrading P0 Fixture:** In P0, `contracts/demo-target` upgrades itself via `update_current_contract(ContractExecutable::Wasm(...))`. A duly authorized upgrade binary that removes `guard-interface` would disable future checks.
5. **Static Interface Checker Scope:** `interface` checks exports, protocol metadata, and Soroban function, type and event declarations. Changed baseline type/event declarations require manual review rather than being classified as compatible. The check does not execute the candidate, inspect persistent storage layout, prove semantic equivalence, or replace the differential suite and independent install-time checks.
6. **Simulated Threat Fixture:** The classical-only rejection test simulates a compromised classical key; it does not demonstrate breaking Ed25519 on quantum hardware.
7. **Recovery Requires Operator Action:** `release execute` refuses to overwrite `submission.txt` and `release upload` resumes polling from `upload.txt`, but neither automatically reconciles an ambiguous submission. If a journal is malformed, empty or conflicts with the ledger, stop and reconcile manually using `verify --tx`. Losing the journal loses the local duplicate-submission guard.
8. **Content-Addressed Installation:** Installing a WASM already present by content hash is a no-op handled without a transaction when no upload journal exists. An upload transaction installs exact approved bytes only; it does not approve or execute the upgrade. Those remain separate steps.
9. **Aerospace Modules (Section 25):** The aerospace packages are included in full workspace checks, but remain research-only and outside the supported hackathon demo. Aerospace Intelligence is not a functional Studio area. The research must never be used for operational spacecraft command, maneuver decisions, or flight safety.
10. **Dependency risk:** Two vulnerabilities and seven warnings remain in the lockfile. See [the dependency advisory inventory](#dependency-advisories).
11. **Policy lifecycle:** Rotation replaces both pinned hybrid keys and requires both old keys. There is no lost-key recovery, independent emergency override, or mutable reviewer roster. Offline policy operations require the pre-transition snapshot. Live reconciliation of P1 policy changes is not implemented; an unchanged executable cannot establish that a transition occurred.
12. **Build metadata and storage coverage:** A build commitment authenticates bytes supplied by the signer, not build origin or reproducibility. The migration suite covers the historical policy map and bounded counter states, not arbitrary storage types, archived entries or contract-specific migrations.
13. **Event index and read-only viewers:** Event pages trust the selected RPC's history and transaction status. They are not independent ledger proofs. Studio imports local files only, shows standalone receipts as `Imported receipt — unverified` and events as `Indexed event`, and excludes unmatched standalone evidence from the active release summary. The optional terminal dashboard also reads local files only and never queries the ledger. The static HTML page contains a public subset of local evidence and has no live refresh; the hosting workflow is provided but is not deployed.
14. **Historical releases:** `verify --tx` reconciles an installed release against the current executable, version, and policy sequence. It is not a historical verifier. A release superseded by a later upgrade can retain an independently observed successful transaction and receipt without being eligible for a current `Verified` result.

## Dependency advisories

The audit gate refreshed the official RustSec database and reported the following findings on 2026-12-23. The direct Ed25519 stack now uses `ed25519-dalek 3.0.0` and `curve25519-dalek 5.1.0`. The older copy remains in Soroban transitives. Neither listed vulnerability is in the `wasm32v1-none` contract dependency graph; that does not close risk in the local host ecosystem.

| Official advisory | Locked package | Remaining dependency path |
|---|---|---|
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | `curve25519-dalek 4.1.3` | `ed25519-dalek 2.2.0` through Soroban SDK/host |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | `crypto-bigint 0.5.5` | Soroban host's `elliptic-curve 0.13` dependency family |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | `chrono 0.4.46` | Optional `serde_with` dependency in the lockfile; not active in the audited builds |
| [RUSTSEC-2025-0057](https://rustsec.org/advisories/RUSTSEC-2025-0057.html) | `fxhash 0.2.1` | Wry Android selectors |
| [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html) | `rand 0.7.3` | Wry Android selectors code generation |
| [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) | `paste 1.0.15` | Soroban host, Wasmi and Studio image dependencies |
| [RUSTSEC-2024-0370](https://rustsec.org/advisories/RUSTSEC-2024-0370.html) | `proc-macro-error 1.0.4` | Linux GTK/GLib macros |
| [RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) | `glib 0.18.5` | Studio's Linux GTK stack |
| [RUSTSEC-2026-0717](https://rustsec.org/advisories/RUSTSEC-2026-0717.html) | `tao 0.34.8` | Dioxus Desktop windowing; `--export-html` does not open a native window |

Track compatible upstream Soroban and Dioxus releases. Do not force incompatible leaf versions into the lockfile. When updating, re-run the locked audit, hybrid signature interoperability, and Protocol 30 build checks.
