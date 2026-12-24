# Phase 1 verification and go/no-go — 2026-12-23

**Go for local preparation. No-go for publication or submission.** P0-14 passes in the current working tree. This is not verification of a release commit, a clean checkout, or a fresh Testnet demonstration.

**Follow-up, 2026-12-23:** After adding an explicit Testnet RPC provider option and its routing test, `cargo test --offline --locked --workspace` passed **112 tests, 0 failed, 0 ignored**. `cargo fmt --all -- --check`, all-features workspace Clippy with `-D warnings`, and workspace rustdoc with `-D warnings` also passed. `TMPDIR=/tmp/opencode bash scripts/local-demo.sh` returned 0, with the expected buggy comparison rejection and passing corrected comparison and interface report. No exact public commit or hosted run is implied.

## What changed

The research registry’s reinitialization test constructed public-key arguments in a different Soroban `Env` from the client. It now constructs them in the fixture’s environment and still requires `AlreadyInitialized`. Signature and context cases were split from policy and field cases without removing rejection or unchanged-state assertions. `space-data` lint fixes kept its existing behavior. The research packages remain in the workspace and out of the supported demo. This work does not change the release protocol, signing scheme, or read-only Studio and terminal dashboard.

## Commands and observed results

Run from the repository root on Linux x86-64 with Rust `1.99.1`, Stellar CLI `30.1.0`, and both pinned WASM targets installed. These checks used a working tree based on `22ed916` with uncommitted changes. `Cargo.lock` SHA-256: `3211ffb3da80b8569f170bf886b7597a10035c719bbb06152233867cdc1e8e7c`.

| Command | Observed result |
|---|---|
| `cargo fmt --all -- --check` | Exit 0. |
| `git diff --check` | Exit 0 for the tracked diff. |
| `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | Exit 0. |
| `cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings` | Exit 0, including the optional dashboard. |
| `cargo test --offline --locked -p chivyxgurad-space-evidence-registry` | 4 passed, 0 failed. |
| `cargo test --offline --locked --workspace` | Exit 0: **111 passed, 0 failed, 0 ignored**, including doc tests and all research packages. Default features; not a workspace all-features test run. |
| `cargo test --offline --locked -p chivyxgurad-demo-target` and separate runs with `--features buggy-v2`, `--features corrected-v2`, and `--features corrected-v3` | Each run reported 6 passed, 0 failed. |
| `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --workspace --no-deps` | Exit 0. |
| `cargo check --offline --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none` | Exit 0. |
| `stellar contract build --locked` | Exit 0; all three deployable workspace contracts built locally. |
| `cargo audit` and `cargo audit --no-fetch --json` using `cargo-audit 0.23.0` | Two vulnerabilities and seven warnings; JSON scan exit 1. The P0 workflow’s JSON gate run locally against that output exited 0: only the two exact advisory/package/version tuples it documents were present. **Neither vulnerability is resolved.** `cargo audit --offline` is not supported by this version (exit 2); use `--no-fetch` for the cached database. |
| Deterministic filename, private-key header, and Stellar seed checks over `git ls-files -z --cached --others --exclude-standard` | No matches in 145 candidate files, with the known synthetic seed fixture excluded. |
| `gitleaks git --no-banner --redact` | Exit 0 using the system binary; 7 commits scanned. The CI-pinned binary was not verified in this run. |
| `gitleaks dir <candidate-source-snapshot> --no-banner --redact` | Exit 0 on the 145 candidate source files, including non-ignored untracked files. A separate unfiltered `gitleaks dir .` exited 1 with 47 matches, all in ignored `target/debug/deps/*.rmeta`. No generated artifacts were cleared for publication by the source scan. |

The RustSec database revision was `6c06395c4661f1b5e775137d274fe4a5b7bab578`. See [the advisory inventory](../limitations.md#dependency-advisories) for affected locked packages and upstream update requirements. The workflow gate tolerates those exact residual findings; it is not a security audit or evidence of an advisory-free build.

### Local evidence

The files below are under `target/wasm32v1-none/release/`. Hashes were checked with `sha256sum`. These are local builds, not claims about deployed bytes or independent clean builds.

| WASM | Bytes | SHA-256 |
|---|---:|---|
| `chivyxgurad_demo_target.wasm` (default V1) | 25,430 | `c88d6f477293c2affc6be3f0037cc739cfc52cf57940f9bbb72866b5bebad324` |
| `chivyxgurad_release_gate.wasm` | 22,903 | `b37e74d7a5e7cc778dbb89695b70f5b82f8ef2523eaef507551006533e00f740` |
| `chivyxgurad_space_evidence_registry.wasm` (research only) | 15,447 | `7e5a21de5060c9d1f8154dc8043e7c8065651c2b0eda238bc50cef087f74de6c` |

Temporary logs on the verification machine: `/tmp/opencode/full-test.log`, `/tmp/opencode/clippy-default.log`, `/tmp/opencode/full-clippy2.log`, `/tmp/opencode/full-doc.log`, `/tmp/opencode/chivyx-phase1-wasm.log`, and `/tmp/opencode/cargo-audit.json`. The earlier [local UI QA](../p0-handoff.md#final-studiocli-local-qa--2026-12-23) recorded 44 Studio checks and 34 terminal-dashboard checks, each with no failures. The [historical Testnet recheck](../testnet.md#read-only-acceptance-recheck) is separate. It did not recover the original A/K packets or missing simulation transcripts.

## Go / no-go

| Gate | Decision | What remains |
|---|---|---|
| 1. Repository verification | **Go locally** | Keep the residual advisories visible and rerun on the exact release commit. |
| 2. Reproducible Testnet evidence | **Verified** | The [fresh Testnet run](testnet-scope.md#completed-evidence-and-independent-replay) confirmed the hybrid upgrade and preserved counter. The complete export was independently imported and verified against the ledger. Classical-only and replay attempts were simulation-only; artifact tampering was rejected offline. Public bundle upload remains unapproved. |
| 3. Presentation | **Open** | Review public-safe screenshots and demo instructions against real evidence. Video and Pages are optional, not submission requirements. |
| 4. GitHub packaging | **No-go** | No remote is configured. Confirm source license and redistribution rights, choose an exact commit and repository, review source and artifacts for public sharing, and rerun clean-checkout and hosted CI. Publishing or pushing requires explicit approval. |
| 5. Submission | **No-go** | Public rules rechecked on 2026-12-23: Testnet qualifies, public open-source code and reproducible run instructions are required, only in-window work is scored, and video is optional. Confirm entrant eligibility, registration, prior-work scope and the actual AI disclosure. Review the signed-in form and official countdown; listed cutoff is **2026-12-29 20:00 UTC** (**2026-12-30 01:30 IST**). See the [official sources and checklist](submission-checklist.md#official-public-rules-checked-2026-12-23). |
| 6. Aerospace roadmap | **Research only** | Keep the [research roadmap](roadmap.md) separate from the Stellar demo. Passing workspace checks do not demonstrate scientific validity, flight certification or operational readiness. |

## Next decision

Review the exact source candidate and locally packaged Testnet evidence for `https://github.com/mittai17/ChivyxGurad`. The operator confirmed Apache-2.0 and the intended destination, but the final push and public evidence upload still require separate approval. The [publication handoff](publication.md) records the remaining source, eligibility, disclosure, and hosted checks.
