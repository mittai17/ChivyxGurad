# P0 handoff — 2026-12-22

## Phase / requirement

This handoff preserves the original local verification and the later Testnet evidence. Where the original run was local-only, see [the Testnet record and recheck](testnet.md) for current ledger evidence.

| Requirement | Status | Evidence or remaining work |
|---|---|---|
| P0-01 CLI | Locally verified | `apps/cli/tests/release.rs`: live-scoped prepare, expiry rejection, two signatures, offline verification, journal rejection and skipped upload; hosted CI run pending |
| P0-02 Versions | Locally verified | Three separately built fixture WASMs; measured version checks; live version/executable agreement tested with scripted transport |
| P0-03 Differential report | Locally verified | `cargo test --locked -p chivyxgurad-runner --test differential_runner`: 8 passed; buggy V2 fails five of nine scenarios, corrected V2 passes nine |
| P0-04 Manifest | Locally verified | `fixtures/test-vectors/`, protocol and guard tests; prepare/sign/verifier tests use real signatures |
| P0-05 Artifact integrity | Locally verified; Testnet uploads corroborated | Uploaded hashes were recomputed. Case E's unavailable hash was rejected in the original recorded simulation, not independently repeated. |
| P0-06 Local signing | Locally verified | Ed25519 and ML-DSA-65 interoperability passes. Original A/K packet bytes were not supplied for independent replay. |
| P0-07 Hybrid gate | Testnet upgrades corroborated | Cases A/K succeeded on-chain. Classical-only B, PQ-only C, and untrusted signer D are recorded simulation outcomes. |
| P0-08 Replay protection | Testnet expiry and replay failures corroborated | G2 and H were on-chain `FAILED`; wrong epoch I and tampered manifest F are recorded simulation outcomes. |
| P0-09 Upgrade | Testnet verified | `CAA7LW47...` upgraded V1 -> `corrected-v2` (Case A, ledger `6400030`) -> `corrected-v3` (Case K, ledger `6400065`) preserving persisted `counter` |
| P0-10 Receipt | Testnet verified | On-chain `ReleaseReceipt`s and events verified on Testnet `demo-target` (`seq=1,2`) and `release-gate` (`seq=1`) |
| P0-11 Verification | Locally verified; original live CLI results recorded | A/K originally reported `Verified`; the recheck confirmed ledger evidence but could not replay CLI verification without the original packets. |
| P0-12 Studio | Published Studio follow-up verified | Nine-area read-only Studio (Command Center, Smart Contract Explorer, Contract Intelligence, Regression Findings, Quantum Security Center, Release Management, Policy & Authorization, Evidence Explorer, Transaction Explorer); deterministic export and **134 native AT-SPI/Xvfb checks / 0 failures** on the 2026-12-24 follow-up covering five viewport sizes, six packet states, stored-snapshot label honesty, filters, palette focus/scroll bounds, and keyboard navigation. Live RPC views remain out of scope; Aerospace Intelligence is roadmap-only. |
| P0-13 README and deployment proof | Testnet verified (optional video not recorded) | Public contract IDs, transaction hashes and provenance are recorded in [testnet.md](testnet.md). |
| P0-14 Tests and CI | Clean candidate checkout and hosted CI verified | Clean follow-up checkout passed **116 default and 119 all-feature tests**, strict formatting/Clippy/rustdoc, protocol `no_std`, contract builds, one-command demo, secret scan, and [hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) at `d40cd84`. The full local workspace including research-only science crates passed 157 default and 160 all-feature tests. CLI dashboard PTY 34 checks remain green. |
| P0-15 Disclosure | Implemented | [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) updated with dependencies, advisories, and AI disclosure; organizer confirmation pending |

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

See [testnet.md](testnet.md) for the live Protocol 30 Testnet contract IDs (`CAA7LW47...`, `CCH24WHX...`), Cases A–K transaction hashes, ledger numbers, and resource measurements. For clean-checkout verification, see [ci.md](ci.md).

## Known limitations / remaining work

See [limitations](limitations.md). The built-in suite targets the guarded-counter fixture ABI. Deployment and first initialization remain manual operations. The Testnet record separates the network outcomes rechecked read-only from simulation-only and original CLI results that were not repeated.

## Security decisions

Live signing pins `manifest_sha256` and rechecks live policy, expiry, version and executable before adding a signature. `release upload` and `release execute` require interactive TTY confirmation of the exact target, recheck the packet and live state, and journal transaction hashes before broadcast. Testnet signing keys stay in local `0600` files outside Git; no private key is logged or stored in packets. Contract release signatures authorize the upgrade operation; outer Stellar transaction signing through the CLI identity is separate. The approved report hash binds report bytes without proving tests are exhaustive. An authorized self-upgrade can remove future guard checks.

## Final Studio/CLI local QA — 2026-12-23

**Superseded for Studio on 2026-12-24:** the redesigned Studio completed 134 native AT-SPI/Xvfb checks with 0 failures and published after hosted P0 CI passed; see [Studio follow-up notes](submission/studio-candidate-notes.md). The CLI dashboard PTY 34-check result below remains current. The original paragraph is preserved as historical local evidence only; no new Testnet transaction or deployment was performed.

* The [full workspace verification](submission/phase-1-verification.md) supersedes the earlier core-only run. `cargo test --offline --locked -p chivyxgurad-cli` (default): **2 passed**; with `--all-features`: **5 passed** (including three dashboard/evidence tests); `cargo check --offline --locked -p chivyxgurad-cli --no-default-features`: passed; `cargo test --offline --locked -p chivyxgurad-studio`: **7 passed**.
* Native Studio QA (`/tmp/opencode/chivyx-studio-qa2/qa.sh`, screenshot/A11y artifacts under `/tmp/opencode/chivyx-studio-qa2/run1/`): **44 checks, 0 failures**. Covered all nine screens with loaded local reports/interface/events/resources, findings filters, corrected-report reload, missing/malformed/incomplete errors, standalone receipt labelled `Imported receipt — unverified` plus unmatched `Indexed event` excluded from active release summary, command-palette search/no-match/Enter/Escape focus restoration, keyboard Tab, panel stacking in Smart Contract Explorer, and 1024×768 / 900×700 / 720×640 responsive views.
* CLI dashboard PTY (`/tmp/opencode/chivyx-cli-pty.py`, result `/tmp/opencode/chivyx-cli-pty-result.json`): **34 checks, 0 failures**. Covered three pages, tab/back-tab, scrolling, reload, `q`/`Ctrl+C`, alternate screen and cursor restoration, `NO_COLOR`, explicit report override, packet report fallback, absent receipt honesty, and resize guard. Completion scripts for bash/zsh/fish/elvish/powershell exit 0; `status` plain/JSON exit 0; `dashboard` without TTY and `--json dashboard` exit 2; incomplete packet `verify --json` exits 5 with `Incomplete`/`is_verified:false`.

## Next smallest task

Retain the public A/K evidence packets and simulation transcripts so an independent reviewer can replay the packet checks. A new Testnet deployment or submission requires explicit scope approval. Hosted CI requires an authorized GitHub remote and push.

## P0 recheck — 2026-12-23

The verifier library itself requires a successful transaction with a matching target release event and manifest digest within the signed expiry. The CLI additionally checks the on-chain receipt and post-upgrade policy. A missing event, wrong target or digest, or execution after expiry cannot return `Verified`. For the distinction between scripted local tests, final network evidence, and the original CLI results, see [testnet.md](testnet.md).
