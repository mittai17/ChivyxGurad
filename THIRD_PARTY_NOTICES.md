# Dependency and AI disclosure

The workspace declares [Apache-2.0](LICENSE) for project-owned source. Dependencies retain their own licenses. Selected direct dependency metadata from Cargo for the Linux build:

| Components | License |
|---|---|
| Stellar Development Foundation `soroban-sdk`, `stellar-strkey`; external `stellar-cli` | Apache-2.0 |
| `ed25519-dalek` | BSD-3-Clause |
| RustCrypto `ml-dsa`, `sha2`, `zeroize`; `getrandom`, `hex` | Apache-2.0 OR MIT |
| `anyhow`, `clap`, `dioxus`, `serde`, `serde_json`, `thiserror`, `tempfile` | Apache-2.0 OR MIT |
| `mako-sgp4` (Mark Paral) | MIT |
| `wasmparser` 0.264 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

See [Cargo.lock](Cargo.lock) for resolved versions and `cargo metadata --locked --format-version 1` for package sources and license metadata. The runtime uses an external [curl](https://curl.se/docs/copyright.html) command for JSON-RPC. This inventory is not a redistribution license review. Preserve upstream notices when distributing dependencies. [Known limitations](docs/limitations.md) records inherited advisories RUSTSEC-2026-0387 and RUSTSEC-2026-0620 (and transitive warnings in `Cargo.lock`).

### Source publication and binary redistribution

The 2026-12-23 locked Cargo metadata review found license declarations for all 721 resolved third-party packages in the default-feature all-platform inventory. This is a metadata screen, not legal clearance for every artifact. The proposed source repository does not bundle Cargo dependencies or desktop system libraries.

- The Linux desktop dependency `option-ext 0.2.0` is MPL-2.0. The all-platform inventory also includes MPL-2.0 `cssparser 0.29.6`, `cssparser-macros 0.6.1`, `dtoa-short 0.3.5`, and `selectors 0.24.0`. Apache-2.0 can cover project-owned files without relicensing these dependencies. Before distributing an affected binary, retain the applicable notices and identify where to obtain the exact MPL-covered source; see [Mozilla's MPL FAQ, Q8 and Q13](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).
- The `r-efi` lockfile versions offer Apache-2.0 as an alternative to LGPL-2.1-or-later. Preserve notices and document the license choice in the artifact’s dependency inventory if included.
- Before publishing a binary or WASM, check the actual target, features, embedded assets, linked or bundled components and applicable notice/source obligations. Source publication also requires review of the project's rights to redistribute any third-party fixtures or other assets.

## Aerospace Research & Reference Attributions (Master Plan Section 25)

All aerospace modules in `crates/space-*` and `contracts/space-evidence-registry` are original Rust implementations built from published standards and mathematical definitions. External repositories were inspected strictly for domain context and design inspiration:

1. **`Nishant7p/OrbitGuard`** (`https://github.com/Nishant7p/OrbitGuard`, **MIT License**, Copyright (c) 2026 Nishant and contributors):
   - Referenced for the 3-stage conjunction screening architecture (altitude gate, padded coarse-grid sieve, root-finding TCA refinement), Foster 2D-Pc, Chan 1997 series cross-check, `PcMax` isotropic surrogate, and independent oracle validation methodology (`docs/ALGORITHMS.md`, `docs/VALIDATION.md`).
   - All Rust implementations are written from scratch; project-reported benchmarks belong solely to the upstream repository and are not claimed as ChivyxGurad metrics.
2. **`nilabh-astrophysics/orbitguard`** (`https://github.com/nilabh-astrophysics/orbitguard`, **no repository `LICENSE` file**):
   - Referenced strictly as high-level feature inspiration for combining TLE pass windows with NOAA SWPC space-weather context and future IONEX/TEC awareness.
   - **Zero code, configuration constants, or scoring thresholds were copied.** All pass geometry, NOAA/IONEX parsing, and transparent heuristic formulas in ChivyxGurad are original Rust code.
3. **`CelestiAI-Org/Orbitguard`** (`https://github.com/CelestiAI-Org/Orbitguard`, **no repository `LICENSE` file**):
   - Referenced strictly as architectural inspiration for chronological CDM sequence grouping and residual skip-connection temporal risk modeling.
   - **Zero code, model weights, datasets, or accuracy metrics were copied.** All sequence construction, baselines, and recurrent evaluation in ChivyxGurad are original Rust code.

Scientific & standards references: Foster & Estes (NASA JSC-25898, 1992), Chan (Aerospace Press, 1997/2008), Alarcón-Rodríguez et al. (ESA SP-486, 2002), Vallado et al. (AIAA 2006-6753 SGP4), CCSDS OCM/CDM/OMM conventions, NOAA SWPC JSON products, and IGS IONEX specifications.

## AI Tooling Disclosure

AI coding assistance was used across architecture, implementation, security auditing, Testnet execution, Studio UI, CI, and documentation. All builds, tests, static analyses, and live Testnet transactions were executed and verified directly against the pinned toolchain and Stellar Testnet Protocol 30. No external audit, operational readiness, or flight certification is claimed.
