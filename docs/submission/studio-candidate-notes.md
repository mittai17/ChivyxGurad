# Studio follow-up — published on main

This is a follow-up to [v0.1.0](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0) published on `main`, not a retag. Contract, CLI, lockfile and workflow changes remain out of this follow-up. The newer Section 25 local research remains in its own workspace and is not brought into the public release by these notes.

## Changes for maintainers and reviewers

- Nine native Studio screens share midnight surfaces, restrained violet/cyan emphasis and evidence-first hierarchy.
- The Command Center shows separately labeled Ed25519 and ML-DSA-65 results. Both signatures and a passing policy-binding check are required for its offline authorization mark. Missing or rejected inputs are labeled, not rendered as live successes.
- The pipeline distinguishes imported hash, pending finality and verified outcome. Policy binding is not a new reviewer approval, and a stored policy snapshot is not current ledger state.
- The README adds a no-key workflow from the public release downloads to CLI, Studio and Ratatui.

## Repeatable evidence

The local workspace passed 157 default tests and 160 all-feature tests, all-feature Clippy with warnings denied, warning-free rustdoc, protocol `no_std` and the supported contract builds. A clean detached checkout of this candidate passed 116 default tests and 119 all-feature tests with the same formatting, Clippy, rustdoc, protocol, contract-build, local-demo and secret-scan checks; the higher workspace counts come from the local science modules that are not in the v0.1.0 base. The final Studio binary (`bafea78b7fba0d471e307f3c10862a6b8c0bca3990bd474167069785859b3a28`) passed **134 native AT-SPI/Xvfb checks with 0 failures** across all nine screens at five viewport sizes, six packet states, fast path entry, missing-path errors, filters, palette focus/scroll bounds, and keyboard navigation; that is local UI evidence, not live RPC verification. Stored policy snapshots and recorded bindings are labeled as such rather than as live chain state. The rebuilt V1 hash starts `c88d6f47` and the corrected V2 hash starts `8b639c1a`; both match the supported Testnet packet exactly.

Fresh public-archive import returned `Executed`, `is_verified: false` and exit `5` offline. A separate read-only Testnet replay returned `Verified`, `is_verified: true`, seven checks passed. Five Ratatui PTY checks passed on the same imported packet with a new dashboard-enabled build. Nothing was signed or sent. See [Testnet scope](testnet-scope.md#completed-evidence-and-independent-replay) and [hybrid architecture](hybrid-architecture.md).

The dependency audit still reports two vulnerabilities and seven warnings; see [limitations](../limitations.md). The [green hosted run](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691) covers v0.1.0, and the [hosted follow-up run](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) passed for commit `d40cd84`. Enabling Pages or submitting to DoraHacks requires separate operator action.
