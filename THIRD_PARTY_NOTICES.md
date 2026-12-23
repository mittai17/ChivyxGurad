# Dependency and AI disclosure

The workspace declares `Apache-2.0 OR MIT`. Dependencies retain their own licenses. Direct dependency metadata from Cargo for the Linux build:

| Components | License |
|---|---|
| Stellar Development Foundation `soroban-sdk`, `stellar-strkey`; external `stellar-cli` | Apache-2.0 |
| `ed25519-dalek` | BSD-3-Clause |
| RustCrypto `ml-dsa`, `sha2`, `zeroize`; `getrandom`, `hex` | Apache-2.0 OR MIT |
| `anyhow`, `chrono`, `clap`, `dioxus`, `serde`, `serde_json`, `thiserror` | Apache-2.0 OR MIT |
| `wasmparser` 0.264 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

See [Cargo.lock](Cargo.lock) for resolved versions and `cargo metadata --locked --format-version 1` for package sources and license metadata. The runtime uses an external [curl](https://curl.se/docs/copyright.html) command for JSON-RPC. This inventory is not a redistribution license review. Preserve upstream notices when distributing dependencies. [Known limitations](docs/limitations.md) records inherited advisories RUSTSEC-2026-0387 and RUSTSEC-2026-0620; no fresh advisory scan is claimed here.

OpenAI coding assistance in OpenCode was used for CLI and Studio integration, adapter and verifier changes, local tests, CI and documentation. The agent ran local checks; independent human review, organizer eligibility and publication approval are outstanding. No external audit or certification is claimed.
