# Security Policy

## Experimental Status

**ChivyxGurad is an experimental research and hackathon prototype.** It has not undergone an independent professional security audit and must **not** be used on Stellar Mainnet, with real funds, or for operational spacecraft/aviation safety decisions.

## Scope & Security Boundaries

1. **Contract-level post-quantum verification:** Protocol 30 ML-DSA-65 verification protects contract-level release approval payloads. Outer Stellar transaction submission still uses standard Stellar transaction authorization.
2. **Off-chain test integrity:** On-chain verification proves that pinned classical (Ed25519) and post-quantum (ML-DSA-65) signers approved a manifest committing to specific `new_wasm_hash` and `report_hash` digests. It does **not** re-execute off-chain tests or prove test truthfulness on-chain.
3. **Self-upgrading fixture limitation (P0):** A duly authorized upgrade binary that replaces `contracts/demo-target` could omit future guard checks. Production architectures require governance separation, timelocks, and formal code review.
4. **Key handling:** Never commit private keys, seeds, or credentials to Git. Local demo keys must be disposable, Testnet-only, and stored outside the repository with `0600` permissions.
5. **Toolchain and inherited advisories:** Use the pinned stable toolchain in [rust-toolchain.toml](rust-toolchain.toml). The direct Ed25519 dependency was upgraded, but the Soroban host ecosystem still resolves the two affected transitive versions. Do not treat a passing CI audit gate as a clean advisory report. Use Studio's `--export-html` for headless export rather than launching its native window. See [known limitations](docs/limitations.md#dependency-advisories) for affected paths and upstream follow-up.

## Reporting a Vulnerability

Use [GitHub private vulnerability reporting](https://github.com/mittai17/ChivyxGurad/security/advisories/new). Include the affected commit, environment, expected and observed behavior, and redacted evidence. Do not open a public issue with sensitive details, send credentials, or reproduce a finding against a live deployment.
