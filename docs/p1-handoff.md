# P1 handoff — 2026-12-23

## Phase / requirement

Master Plan §6.2, Stellar P1. Local implementation, with Testnet evidence for the independent reviewer threshold and the indexed events. See the [Testnet record](testnet.md) for the verified scope. P1 public Pages hosting remains optional and not enabled.

**Studio follow-up (2026-12-24):** [Hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) passed at `d40cd84` for the redesigned Studio, and the 2026-12-24 native QA recorded **134 checks / 0 failures**. See [Studio follow-up notes](submission/studio-candidate-notes.md); the earlier 44-check line below is historical.

## Implemented and evidence

| Requirement | Status | Evidence |
|---|---|---|
| Read-only WASM interface report | Locally verified | `interface` and runner/CLI tests. The corrected V2 comparison returned `COMPATIBLE`. |
| Integrate existing build metadata | Locally verified | `release prepare --build-info` binds canonical `BuildInfo` to the candidate; verifier rejects missing or modified signed metadata. This is not external builder attestation. |
| Storage migration and property generators | Locally verified | Three fixed counter states (0, 2, 8), including two legacy-layout scenarios, and a seeded 12-case generator against the real compiled WASMs. Corrected V2 passed all nine default scenarios; buggy V2 was rejected. |
| Cross-version repeated upgrade (§15.1) | Locally verified | One Soroban instance upgrades V1 → corrected V2 → corrected V3. Both hybrid approvals are real, a corrupt PQ signature is rejected on each hop, and counter state, caller authorization, and both receipts survive. |
| Independent reviewer threshold | Testnet verified | `release-gate` (`CCH24WHX...`) initialized with `threshold=1` (`7434cbd5...`) and verified `record_release_reviewed` (`d8f6cb8b...`, ledger `6400076`) |
| Authenticated key rotation/revocation | Locally verified | Both contracts support `rotate_keys`. Shared tests check signed replacement commitment, epoch advance, and revoked-key rejection. |
| Hybrid freeze/unfreeze | Locally verified | Dedicated entrypoints and real-signature tests on both contracts. Wrong-operation entrypoints reject without changing policy or receipts. |
| Cryptographic inventory | Locally verified | CLI `inventory`; the packet smoke test checks verified approvals without claiming ledger verification. |
| Resource comparison | Locally verified | `cargo run --offline --locked -p chivyxgurad-runner --example mldsa_resources`. See measurements below. |
| CLI JSON, exit codes, and Actions example | Locally verified for CLI and workflow commands; hosted run unverified | [.github/workflows/p1.yml](../.github/workflows/p1.yml) generates interface, behavioral, resource, and dashboard evidence. |
| Public read-only dashboard | Local export and nine-area Studio verified; hosted follow-up CI passed; Pages not enabled | Studio `--export-html` produced deterministic outputs; the 2026-12-24 follow-up native QA recorded **134 checks / 0 failures** across all nine areas, stored-snapshot labels, six packet states, palette focus/scroll bounds, and five responsive layouts. Optional CLI terminal dashboard PTY 34 checks / 0 failures; shell completion available by default. GitHub Pages publication remains unenabled pending separate operator approval. |
| Deterministic signed portable release packet | Locally verified | `release export` and `release import` verify, preserve, and round-trip existing approvals. Unexpected files and unresolved or failed submissions fail closed. |
| Ledger event indexing | Testnet verified | `chivyxgurad index-events` indexed 3 live events on `CAA7LW47...` (`6399966`, `6400030`, `6400065`) and 2 events on `CCH24WHX...` (`6399972`, `6400076`) |
| SDK integration example | Locally verified | [sdk_consumer.rs](../contracts/release-gate/tests/sdk_consumer.rs) checks current approval through a pinned gate and rejects an unrelated target. Approval is not execution. |

## Verification commands and observed results

- `cargo fmt --all -- --check`: passed.
- `cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`: passed.
- `cargo test --offline --locked --workspace`: 93 passed, 0 failed, 0 ignored.
- `cargo doc --offline --locked --workspace --no-deps`: passed.
- `cargo check --offline --locked -p chivyxgurad-protocol --no-default-features --target wasm32v1-none`: passed.
- `stellar contract build --locked`: both contracts built for `wasm32v1-none` with Stellar CLI 30.1.0.
- `git diff --check`: passed.
- Final Studio/CLI QA (2026-12-23, local): CLI all-features 5 tests passed; Studio 7 tests passed; native Studio QA 44 checks / 0 failures; CLI dashboard PTY 34 checks / 0 failures; completion scripts for five shells passed; dashboard rejects missing TTY / `--json` with exit 2. The later [full workspace run](submission/phase-1-verification.md) passed 111 tests, including the research-only registry. UI evidence paths are in [the P0 handoff](p0-handoff.md#final-studiocli-local-qa--2026-12-23).

Local comparison, resource report, static export and screenshots from this run:
`/tmp/opencode/chivyx-p1.tu7W7jmX/`. These are local files, not published artifacts.

| Native verification | Metered CPU instructions | Metered memory bytes |
|---|---:|---:|
| ML-DSA-44 | 1,588,854 | 28,760 |
| ML-DSA-65 | 2,553,272 | 48,216 |
| ML-DSA-87 | 4,146,004 | 80,984 |

One successful call per set on the local Linux x86-64 Soroban test host, SDK 30.1.0, Protocol 30, default budget, 340-byte message and empty context. The numbers exclude signing, WASM execution, network limits, and fees. ML-DSA-65 remains the only post-quantum option for release approvals.

## Security decisions and remaining limits

- The [340-byte manifest format](protocol.md) is unchanged. The [P1 domain vectors](../fixtures/test-vectors/policy_v1_golden.txt) are checked both natively and off-chain.
- Rotation requires both old keys plus the configured reviewer threshold; there is no lost-key recovery. Offline verification needs a trusted pre-transition policy and does not prove live policy-transition execution. The live release CLI is still scoped to zero-reviewer self-upgrades.
- Exported packets and dashboard snapshots are local evidence. A stored receipt or a confirmed RPC event alone is not an independent ledger proof. The public snapshot excludes free-form report text, paths and local journals.
See [testnet.md](testnet.md) for live Testnet `release-gate` (`CCH24WHX...`), `demo-target` (`CAA7LW47...`), and `index-events` identifiers. Hosted GitHub Actions and Pages URL await operator remote setup and push.

## Next smallest task

Running the P1 workflow remains optional; review its static output before separately approving Pages publication. Preserve the Testnet packets and original simulation evidence before retention expires; a new transaction requires explicit operator approval.
