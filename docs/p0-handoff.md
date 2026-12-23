# P0 handoff — 2026-12-22

## Phase / requirement

Statuses describe the evidence available here. A local Soroban host run or scripted transport is not a public Testnet deployment, and no owned contract ID, CLI identity or candidate WASM was supplied for live operations.

| Requirement | Status | Evidence or remaining work |
|---|---|---|
| P0-01 CLI | Locally verified | `apps/cli/tests/release.rs`: live-scoped prepare, expiry rejection, two signatures, offline verification, journal rejection and skipped upload; hosted CI run pending |
| P0-02 Versions | Locally verified | Three separately built fixture WASMs; measured version checks; live version/executable agreement tested with scripted transport |
| P0-03 Differential report | Locally verified | `cargo test --locked -p chivyxgurad-runner --test differential_runner`: 4 passed; buggy V2 regression detected, corrected V2 passes seven scenarios |
| P0-04 Manifest | Locally verified | `fixtures/test-vectors/`, protocol and guard tests; prepare/sign/verifier tests use real signatures |
| P0-05 Artifact integrity | Locally verified (live pending) | Candidate digest binding, tampered packet rejection, fetched WASM hash check, build/simulate/sign/hash/journal/send upload flow tested with scripted CLI/RPC; no Testnet upload |
| P0-06 Local signing | Locally verified | CLI integration test generates Ed25519 and ML-DSA-65 keys outside Git and signs the reviewed manifest digest |
| P0-07 Hybrid gate | Locally verified | Guard and demo-target tests cover missing/wrong Ed25519 and ML-DSA-65 signatures with real cryptography |
| P0-08 Replay protection | Locally verified | Guard tests cover sequence, policy epoch, expiry and unchanged state on rejection |
| P0-09 Upgrade | Locally verified | Runner executes the WASM upgrade in the local Soroban host; live `release execute` tested only with scripted transport |
| P0-10 Receipt | Locally verified (live pending) | Contract receipt/replay tests; CLI checks receipt, policy, release event and writes `receipt.json` only on confirmed success |
| P0-11 Verification | Implemented (live pending) | Offline signature/digest/journal verification tested; live reconciliation parsing tested with scripted RPC, not yet against Testnet |
| P0-12 Studio | Implemented | Dioxus check builds; empty path, report and packet handling implemented; no new visual/screenshot verification captured |
| P0-13 README and deployment proof | Implemented (proof pending) | README documents the owned-contract workflow, upload/execute, journals and exit codes; no Testnet IDs, tx hash or video |
| P0-14 Tests and CI | Locally verified (hosted pending) | 78 workspace tests pass (including new interface-report coverage); `.github/workflows/p0.yml` present; GitHub Actions has not run here |
| P0-15 Disclosure | Implemented | `THIRD_PARTY_NOTICES.md`; organizer confirmation pending |

## Implemented

- Removed the user-facing `demo` command and local sample-data defaults. The CLI operates from an owned Testnet target, Stellar CLI identity and supplied candidate WASM; local `compare` remains only as a two-file helper.
- Added live fetch based `release prepare`, independently replayed `release sign`, and `release upload` for exact approved WASM installation.
- Hardened live submission around a two-step flow: build unsigned envelope, RPC simulate, sign with named identity, compute hash, persist hash in the local journal, then broadcast. Recorder failure stops before broadcast; pending/failed outcomes never report success.
- Added installed-WASM equality checks and resume-from-journal behavior for upload; execute refuses to overwrite an existing submission journal.
- Generalized measured contract version checks and labels in the runner. Kept real Ed25519 + ML-DSA-65 signing/verification and fail-closed parsing.
- Updated README, architecture, interfaces, limitations and threat model to match the live workflow.

## Verification commands and observed results

Run from the repository root with the pinned toolchain (`rustup show active-toolchain`: Rust 1.99.1) and Stellar CLI 30.1.0.

* `cargo fmt --all -- --check`: passed.
* `cargo clippy --offline --locked --workspace --all-targets -- -D warnings`: passed.
* `cargo test --offline --locked --workspace`: 78 passed, 0 failed, 0 ignored (75 P0 tests plus 3 interface-report tests). Includes `apps/cli/tests/release.rs` (1), `crates/stellar` adapter tests (24), runner differential tests (4), verifier tests (11), and contract/protocol/crypto/evidence tests.
* `cargo check --offline --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none`: passed.
* `stellar contract build --locked`: built `chivyxgurad_demo_target.wasm` (14846 bytes optimized, hash `78337fd2979ecf3d311171d8d0f6fdf48458a58a359a2e050efc5486738112ba`) and `chivyxgurad_release_gate.wasm` (14103 bytes optimized, hash `ddeee112c77750a8b08a310a0463ab301605334e7a3b8f25e142f317ed4de363`).
* `cargo doc --offline --locked --workspace --no-deps`: passed.
* `git diff --check`: clean.

The local CLI integration test builds V1 and corrected-v2 fixtures with `stellar contract build`, runs the CLI against a scripted read-only `stellar` shell transport, generates real signing keys, prepares/signs/verifies a packet, rejects tampered candidate bytes, and exercises the already-installed upload path. Adapter tests inject scripted process/RPC responses; they are not live network results.

## Evidence path or transaction identifier

No Testnet contract ID, transaction hash, public deployment, video or hosted CI result is available. Local evidence is reproducible from the commands above; the integration test creates temporary keys and packets in a private temp directory. Local fixtures and scripted transport are explicitly labeled and must not be presented as Testnet proof.

## Known limitations / remaining work

See [limitations](limitations.md). The built-in suite targets the guarded-counter fixture ABI. Deployment and first initialization remain manual operations. Live fee extraction, event decoding, upload/receipt/execution and finality reconciliation still need verification on an owned Testnet contract with the installed CLI. No owned target, identity or candidate WASM was provided, so no such network action was performed.

## Security decisions

Live signing pins `manifest_sha256` and rechecks live policy, expiry, version and executable before adding a signature. `release upload` and `release execute` require interactive TTY confirmation of the exact target, recheck the packet and live state, and journal transaction hashes before broadcast. Testnet signing keys stay in local `0600` files outside Git; no private key is logged or stored in packets. Contract release signatures authorize the upgrade operation; outer Stellar transaction signing through the CLI identity is separate. The approved report hash binds report bytes without proving tests are exhaustive. An authorized self-upgrade can remove future guard checks.

## Next smallest task

Provide an owned, initialized Testnet contract ID, the matching Stellar CLI identity name and a compatible candidate WASM. First snapshot/compare the live policy and executable, then prepare and review a packet. Validate upload and execution only after explicit scope approval, recording the real transaction hashes and final ledger/receipt evidence. For hosted CI proof, run the existing workflow on a clean push. No Testnet identifier or proof should be claimed until observed.

## P0 recheck — 2026-12-23

The verifier library itself now requires a successful transaction with a matching target release event and manifest digest within the signed expiry. The CLI additionally checks the on-chain receipt and post-upgrade policy. A missing event, wrong target or digest, or execution after expiry cannot return `Verified`. These checks were exercised locally with scripted transaction observations; real Testnet acceptance and rejection remain open. See the current [P1 handoff](p1-handoff.md) for shared workspace check results.
