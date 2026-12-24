# Workspace inventory — 2026-12-24

[Public v0.1.0](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0) and public `main` resolve to `be4f4db943929a99b1fcba26220f4309a586663c`; the local project starts from `580158d` and contains additional Studio and Section 25 work. [Hosted P0](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691) verified the public line, not the working tree. See [official event checks](HACKATHON_RESEARCH.md) and [prioritization](FEATURE_UPGRADE_PLAN.md).

| Member | Classification | Verified scope or limitation |
| --- | --- | --- |
| `protocol` | Implemented and verified | Canonical V1 codecs, golden vectors, `wasm32v1-none` no-std. |
| `crypto` | Implemented and verified | Established Ed25519 and ML-DSA-65 libraries interoperate with the guarded demo. No hardware or assisted key recovery. |
| `evidence` | Implemented and verified | Bounded packet, report, policy and receipt I/O. Build metadata commitment does not attest build origin. |
| `runner` | Implemented and verified | Nine deterministic guarded-counter scenarios, repeated upgrades and static interfaces; not a generic ABI runner. |
| `stellar` | Implemented and verified for scoped release | CLI/RPC simulation, submission, receipt, active executable and bounded event indexing; no turnkey deploy UI or supported Mainnet release workflow. |
| `verifier` | Implemented and verified for scoped release | Offline checks and fresh Testnet replay of one completed packet. RPC responses are trusted inputs; current-state verification is not historical-submission verification. |
| `guard-interface` | Implemented and verified | Native signature checks, scope, sequence/expiry and reviewer policy checked by the demo. |
| `demo-target` | Implemented and verified for the Testnet upgrade | Fixture V1, buggy V2, corrected V2/V3; additional governance entrypoints verified locally, not all live. Authorized replacement can change future checks. |
| `release-gate` | Implemented and verified for recorded approval | Standalone Testnet reviewed approval and local SDK consumer; approval does not mean external target execution. |
| `apps/cli` | Implemented and verified for scoped release | Import/export, comparison, interface, verify, inventory, events and read-only Ratatui. Live governance parity is partial; reviewed/standalone writes are not supported by the release workflow. |
| `apps/studio` | Implemented and verified on follow-up | Nine native screens and script-free limited HTML export; 134 native AT-SPI/Xvfb checks / 0 failures on the 2026-12-24 follow-up. Not an RPC client, signer or release executor. |
| `space-data` | Experimental, locally tested | Supported OCM/CDM JSON, TLE/OMM, covariance and time checks, column-oriented ephemeris. Not complete CCSDS ingestion. |
| `conjunction` | Experimental, locally tested | Three-stage screening, interpolation and synthetic oracle. No production catalog or validated scale claim. |
| `collision-pc` | Experimental, locally tested | Foster, Chan and explicitly labelled `PcMax` surrogate; no operational validity claim. |
| `credibility` | Experimental, locally tested | Synthetic completeness and reproducibility checks; independent scientific review remains open. |
| `space-weather` | Experimental, locally tested | Offline NOAA and IONEX, age and bounds and a pass-quality heuristic; no live feed service or calibrated RF guarantee. |
| `ground-pass` | Experimental, locally tested | SGP4 pass geometry and research annotations; no equipment control. |
| `risk-ai` | Experimental, locally tested | Chronological evaluation split, simpler baselines and skip-LSTM with abstention; not validated on external operational events. |
| `space-evidence` | Experimental, locally tested | Local signed packet commits to data and config, not scientific truth. |
| `space-evidence-registry` | Experimental, locally tested | Independent research domain and native signatures; no Testnet deployment established. Not in the supported release WASM bundle. |

The local locked workspace run passed 156 tests, and formatting, all-feature Clippy, warning-free docs and the supported Soroban builds passed. That count is separate from the published frozen source. The rebuilt V1 and corrected V2 hashes still match the [replayed Testnet packet](../submission/testnet-scope.md#completed-evidence-and-independent-replay). The raw dependency audit reported two vulnerabilities and seven warnings; [the limitations](../limitations.md) record the exact-version policy exceptions.

**Missing or roadmap:** generic behavioral suite input, live standalone/governance CLI reconciliation, independently validated SEP-55/58 integration, air-gapped signing workflow, agent permission integration, and an operational aerospace UI. Do not infer them from dependency support or from research fixtures.
