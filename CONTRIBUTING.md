# Contributing to ChivyxGurad

Start with [How to run](README.md#how-to-run) and [the architecture](docs/architecture.md). This is an experimental Stellar Testnet project. The local demo needs no keys, network account, RPC access, or funds.

## Issues and pull requests

- For a behavior or build issue, give the exact commit, OS and architecture, Rust and Stellar CLI versions, command, and expected and observed results. Use public fixture paths and redact local settings, keys, and credentials.
- For a feature, describe the maintainer problem and how a reviewer can verify the proposed behavior. Keep the core Stellar workflow separate from aerospace research.
- Keep pull requests focused. Add tests for behavior changes; update affected docs, protocol vectors, and a decision record when changing the wire format. Preserve third-party attribution, explain AI-assisted changes where relevant, and do not include real signing material or unreleased evidence.
- Report sensitive security issues privately using [SECURITY.md](SECURITY.md), not a public issue.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo check --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none
stellar contract build --locked
bash scripts/local-demo.sh
```

See [CI](docs/ci.md) for desktop dependencies and toolchain pins. Use real hybrid signatures for authorization tests. Do not broadcast transactions to reproduce a local failure, and never use Mainnet or real funds for this project.
