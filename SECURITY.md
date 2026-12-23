# Security Policy

## Experimental Status

**ChivyxGurad is an experimental research and hackathon prototype.** It has not undergone an independent professional security audit and must **not** be used on Stellar Mainnet, with real funds, or for operational spacecraft/aviation safety decisions.

## Scope & Security Boundaries

1. **Contract-level post-quantum verification:** Protocol 30 ML-DSA-65 verification protects contract-level release approval payloads. Outer Stellar transaction submission still uses standard Stellar transaction authorization.
2. **Off-chain test integrity:** On-chain verification proves that pinned classical (Ed25519) and post-quantum (ML-DSA-65) signers approved a manifest committing to specific `new_wasm_hash` and `report_hash` digests. It does **not** re-execute off-chain tests or prove test truthfulness on-chain.
3. **Self-upgrading fixture limitation (P0):** A duly authorized upgrade binary that replaces `contracts/demo-target` could omit future guard checks. Production architectures require governance separation, timelocks, and formal code review.
4. **Key handling:** Never commit private keys, seeds, or credentials to Git. Local demo keys must be disposable, Testnet-only, and stored outside the repository with `0600` permissions.
5. **Toolchain & transitive dependency mitigations:** Build all host and contract targets with the pinned stable Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml) (`1.99.1`), never nightly, so `curve25519-dalek 4.1.3` does not compile its `#[cfg(nightly)]`-gated AVX-512 backend (`RUSTSEC-2026-0620`). Do not invoke `soroban-env-host`'s `k256`/`p256` (`crypto-bigint 0.5.5`, `RUSTSEC-2026-0387`) stack with secret keys or `glib::VariantStrIter` (`glib 0.18.5`, `RUSTSEC-2024-0429`) in `apps/studio`, and run headless Studio exports via `--export-html` rather than launching desktop mode without an active Wayland/X11 `$DISPLAY` (`tao 0.34.8`, `RUSTSEC-2026-0717`). See [known limitations](docs/limitations.md) item 10 for full dependency paths and remaining upstream transitive advisories.

## Reporting a Vulnerability

Please report security issues privately to the repository maintainers rather than opening a public issue with exploit details against active deployments.
