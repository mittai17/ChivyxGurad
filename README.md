# ChivyxGurad

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
  <img src="docs/brand/logo-light.svg" width="320" alt="ChivyxGurad Registration Cut logo">
</picture>

**Test the upgrade. Approve the exact bytes. Verify what landed.**

ChivyxGurad is a Rust release tool for Stellar Soroban maintainers and reviewers. It compares the installed executable with an upgrade candidate and binds the exact WASM and test report to one contract, policy epoch, sequence, and expiry. The guarded counter requires both Ed25519 and ML-DSA-65 approvals over the same 340-byte manifest.

[Run the local demo](#how-to-run) · [Download v0.1.0](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0) · [Inspect the Testnet upgrade](#verified-testnet-release) · [Hosted v0.1.0 checks](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691)

![Native Dioxus Studio Command Center showing offline signature outcomes, recorded receipt and a pending live check](docs/images/studio-command-center.png)

*Native Studio development capture, cropped to remove the local path. An imported receipt is not fresh ledger verification.*

## Why this exists

A contract can keep its address and stored state while its code changes. A passing test run alone does not tell reviewers whether the artifact that passed is the artifact that landed. ChivyxGurad connects the test report, the exact artifact, a contract-enforced approval, and the resulting receipt.

Stellar Protocol 30 matters because Soroban can verify ML-DSA-65 natively alongside Ed25519. The demo requires both signatures at upgrade time. These are separate release keys, not a claim that the demo had two independent operators. The outer Stellar transaction still uses standard account authorization.

## Verified Testnet release

| Evidence | Observed result |
| --- | --- |
| [Guarded counter](https://stellar.expert/explorer/testnet/contract/CAYFFCT5QEI45UGEQLXPITCI232GSC3HPQFV7V57LM4JXSAINQ6B4NB3) | Stellar Testnet, Protocol 30 |
| [V1 → corrected V2 transaction](https://stellar.expert/explorer/testnet/tx/4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12) | Succeeded at ledger `6405595`; counter stayed `2` |
| [Completed packet and replay](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/ChivyxGurad-v0.1.0-Testnet-evidence.zip) | Separate import and live verification passed all seven checks using only public information |

Classical-only approval and replay were rejected in simulation. A modified candidate byte was rejected offline. None of those negative cases was broadcast. See the [run log](docs/submission/testnet-scope.md#completed-evidence-and-independent-replay) for the difference between captured evidence and a new live check.

## Architecture

```mermaid
flowchart LR
  A["Current and candidate WASMs"] --> B["Rust runner: comparison and report"]
  B --> C["Canonical release manifest"]
  D["Ed25519 approval"] --> E["Soroban: require both signatures"]
  F["ML-DSA-65 approval"] --> E
  C --> E
  E --> G["Executable update and receipt"]
  C --> H["Independent CLI verifier"]
  G --> H
  H --> I["Verification result"]
```

The [architecture guide](docs/architecture.md) maps the workspace crates. [Studio](#studio) and the [terminal dashboard](#shell-completions-and-read-only-terminal-dashboard) are read-only interfaces to supplied evidence.

This is an unaudited experimental prototype for Stellar Testnet only. Review [security boundaries](SECURITY.md), [limitations](docs/limitations.md) and the [threat model](docs/threat-model.md) before using it. Live operations require an **owned, initialized contract**, a Stellar CLI identity, and interactive approval. Never supply a secret key or seed phrase as a command-line argument.

## How to run

ChivyxGurad is for Soroban maintainers and reviewers who need to compare upgrade candidates and inspect release approvals. Start with the [local fixture demo](docs/submission/demo-storyboard.md#local-recording-commands) to see a rejected regression and a passing comparison without an account, keys, or Testnet writes.

Install [rustup](https://rustup.rs/) and [Stellar CLI](https://developers.stellar.org/docs/tools/cli) 30.1.0 with its default features. Build from the repository root. `rust-toolchain.toml` pins the Rust toolchain and WASM targets. On Ubuntu 24.04 the desktop build needs the packages listed in [CI](.github/workflows/p0.yml).

```sh
bash scripts/local-demo.sh
```

The script prints its artifact directory and a command to open the corrected comparison in Studio. First-time builds may download dependencies. To build or start each tool separately:

```sh
cargo build --locked -p chivyxgurad-cli
stellar contract build --locked
cargo run --locked -p chivyxgurad-studio
```

The CLI is `target/debug/chivyxgurad`; examples below alias it as `cli=target/debug/chivyxgurad`. Add `--json` for compact JSON output.

`compare` runs nine guarded-counter scenarios on two supplied WASM files, including upgrades from empty and populated legacy counter state. It writes a report; it does not execute a live release.

```sh
"$cli" compare --from v1.wasm --to v2.wasm --out report.json
```

A regression returns exit code `3` and still writes `report.json`. The built-in suite expects the guarded-counter contract interface (`version`, `counter`, `policy`, `release_receipt`, `increment`, `approve_and_execute`). It is not a generic test suite for arbitrary Soroban ABIs.

`interface` is a read-only static check of two WASM binaries. It validates both modules, compares Soroban protocol metadata, exports and `contractspecv0` function signatures, and writes `interface-report.json` without executing either binary.

```sh
"$cli" interface --from v1.wasm --to v2.wasm --out interface-report.json
```

A compatible interface returns `0`; a removed or changed export/function signature or a declared protocol mismatch returns `3`; and missing metadata, changed type/event declarations, new or changed host imports, or changed pre-release metadata return `5` when no known incompatibility takes precedence. All three write the report. Invalid or oversized WASM inputs fail with `2`. `COMPATIBLE` covers only the inspected static interface, not behavioral correctness or upgrade safety.

Exit codes: `0` completed and acceptable, `2` invalid input or local precondition failure, `3` failed comparison, unsupported simulation or rejected/failed result, `4` Stellar CLI/RPC adapter failure, `5` incomplete evidence, pending transaction, unconfirmed execution, or draft/awaiting approvals. Always inspect `status` and `is_verified` in JSON output; `0` on offline verification means `Ready`, not ledger-verified.

## Testnet release workflow

These steps use an existing owned contract that is already deployed and initialized with the intended pinned keys. Deployment, initialization and contract ownership are separate operations; ChivyxGurad does not deploy or initialize contracts. `release prepare` requires a live installed executable and policy, so the built-in guard fixture must first have been deployed and initialized.

Set the owned Testnet contract ID and the local Stellar CLI identity name:

```sh
TARGET=C...owned-contract-id
SOURCE=your-stellar-cli-identity
EXPIRY=1234567   # reviewed future Testnet ledger sequence
scope=(--network testnet --target "$TARGET" --source "$SOURCE")
```

Live release commands default to the SDF Testnet RPC. If that endpoint is unavailable, explicitly select the [documented Tatum public Testnet RPC](https://developers.stellar.org/docs/data/apis/rpc/providers) with `scope+=(--rpc-provider tatum)`. Verify the network and protocol first. The alternate path spaces requests; run only one live command at a time, respect provider rate limits, and reconcile any submission hash before retrying. Offline commands do not use this option.

Generate disposable signing keys in a private directory outside Git. Key files are written with mode `0600`; public keys and key IDs are printed for the contract's `initialize` call and policy.

```sh
keys=$(mktemp -d)
"$cli" keys generate --algorithm ed25519 --out "$keys"
"$cli" keys generate --algorithm ml-dsa-65 --out "$keys"
```

### 1. Snapshot live policy and prepare

`init` reads the contract's public policy, checks that the gate and target IDs match, and verifies the deployed executable hash matches the policy. It writes `policy-public.json` for review.

```sh
"$cli" init "${scope[@]}" --out policy-public.json
```

`release prepare` fetches the deployed WASM by its content hash, verifies its SHA-256 and version match the live policy, runs the differential suite against the supplied candidate, and writes an unsigned packet. It fails closed if the deployed policy, version, expiry or candidate integrity checks disagree. If comparison fails, it writes only `report.json` and returns `3`.

```sh
"$cli" release prepare "${scope[@]}" \
  --candidate v2.wasm --expires-at-ledger "$EXPIRY" --out release-packet
```

The JSON result includes `manifest_sha256`. Review the packet (`manifest.json`, `manifest.bin`, `report.json`, `policy-public.json`, `candidate.wasm`) and confirm the signer keys, roles, target/network IDs, expiry ledger, sequence and candidate digest.

If your build pipeline already produces a `build-info.json` in the [documented format](docs/interfaces.md), pass `--build-info path/to/build-info.json` to `release prepare`. The CLI checks the candidate digest and commits to the canonical JSON. This binds the metadata to the signed release; it does not independently attest who built the artifact.

### 2. Independent signing

Each signer runs `release sign` with their own key. The command checks the supplied `manifest_sha256` against the reviewed manifest, independently replays the differential suite and verifies the live policy and executable before adding one signature. It refuses keys not authorized by the manifest.

```sh
"$cli" release sign "${scope[@]}" --packet release-packet \
  --key "$keys/classical.key" --manifest-sha256 "$DIGEST"
"$cli" release sign "${scope[@]}" --packet release-packet \
  --key "$keys/pq.key" --manifest-sha256 "$DIGEST"
```

Check the packet offline. `verify` returns `0` only for `Ready` and meaningful evidence, not for a draft or pending submission. `is_verified` remains `false` until live reconciliation includes a confirmed transaction and matching active executable.

```sh
"$cli" verify --packet release-packet
```

### 3. Install the approved WASM

`release upload` installs the exact approved candidate bytes only after the packet is `Ready` and the live policy and executable still match. It uses `stellar contract upload --optimize=false` through a two-step flow: build an unsigned envelope, simulate it, sign it with the configured Stellar identity, compute and journal the transaction hash in `release-packet/upload.txt`, then send it. It requires a TTY and typing the exact `TARGET` before broadcast.

If the exact content hash is already installed and there is no upload journal, the command fetches and compares the installed bytes and reports `already_installed: true` without prompting or submitting. Simulation failure returns `3` with details and does not broadcast.

```sh
"$cli" release upload "${scope[@]}" --packet release-packet
```

The command polls the transaction to finality, rejects a failed transaction, then fetches the installed WASM by content hash and requires exact equality with `candidate.wasm`. A pending or unconfirmed transaction returns `5`; preserve `upload.txt` and retry the command to resume polling instead of rebroadcasting.

### 4. Execute the guarded upgrade

After the approved WASM is installed, `release execute` verifies the packet, live policy and current executable, simulates `approve_and_execute`, and requires interactive confirmation of the exact target. It journals the transaction hash in `release-packet/submission.txt` before broadcast and refuses to overwrite an existing journal. The command builds, simulates, signs, hashes and sends the transaction without a `stellar contract invoke` broadcast shortcut, then polls for finality.

```sh
"$cli" release execute "${scope[@]}" --packet release-packet
```

On confirmed success it checks the on-chain release receipt, policy transition, release event and active executable, writes `receipt.json`, and reports verification. A failed transaction returns `3`; a pending or unconfirmed transaction returns `5`. Preserve the journal and reconcile before retrying.

### 5. Live verification and recovery

To reconcile a submitted transaction independently, pass the transaction hash with the packet and scope:

```sh
"$cli" verify "${scope[@]}" --packet release-packet --tx "$TX"
```

Live verification does not submit transactions: it polls the transaction, checks the receipt, policy, matching release event, expiry ledger and active executable, and requires `is_verified: true`. It never treats an acknowledgment or pending RPC status as final. If the original command stopped after submission without writing a receipt, reconcile the journaled hash with `--receipt-out release-packet/receipt.json` to write a new local receipt after those checks pass. This does not overwrite an existing file. Offline verification with only `--packet` checks signatures, digests, report, policy binding and local journal state but cannot confirm current ledger height or active executable.

### Review the published Testnet release without keys

Download the [v0.1.0 evidence ZIP](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/ChivyxGurad-v0.1.0-Testnet-evidence.zip) and [SHA256SUMS](https://github.com/mittai17/ChivyxGurad/releases/download/v0.1.0/SHA256SUMS). In the download directory, check and unpack the archive:

```sh
sha256sum --ignore-missing --check SHA256SUMS
unzip ChivyxGurad-v0.1.0-Testnet-evidence.zip -d full-orbit-evidence
```

From the source repository root, set `evidence` to the extracted path and import into a new directory:

```sh
evidence=/path/to/full-orbit-evidence/ChivyxGurad-testnet-evidence-z70ruowd
cargo build --locked -p chivyxgurad-cli --features dashboard
cli=target/debug/chivyxgurad
"$cli" release import --file "$evidence/release-packet.json" --out review-packet
"$cli" --json verify --packet review-packet
```

Offline verification of this packet reports `Executed`, `is_verified: false`, and exit `5`: the receipt is stored, but current ledger state was not checked. To inspect those same bytes, run `cargo run --locked -p chivyxgurad-studio -- review-packet` or `"$cli" dashboard --packet review-packet`.

For an optional live read-only replay, use the public source address and transaction in [the Testnet record](docs/submission/testnet-scope.md#completed-evidence-and-independent-replay). No signer key is required. RPC limits, a Testnet reset, or a newer upgrade may prevent a live match; `live-replay.json` in the bundle is an archived result, not a substitute for a current check.

## Shell completions and read-only terminal dashboard

Shell completion is built by default. Print a script for `bash`, `zsh`, `fish`, `elvish`, or `powershell` to stdout; `--json` is rejected with exit `2`:

```sh
target/debug/chivyxgurad completions bash > ~/.local/share/bash-completion/completions/chivyxgurad
```

The optional terminal dashboard is enabled with the `dashboard` feature. It reads local evidence only and never queries the ledger, signs, deploys, approves, or submits:

```sh
cargo build --locked -p chivyxgurad-cli --features dashboard
target/debug/chivyxgurad dashboard --packet release-packet
target/debug/chivyxgurad dashboard --report report.json --receipt receipt.json
```

The **Verify**, **Comparison**, and **Receipt** pages load the supplied packet's `report.json` or `receipt.json` unless `--report` or `--receipt` overrides it. A standalone receipt is always labelled `IMPORTED RECEIPT — UNVERIFIED`; missing or malformed files fail closed on the page. Use `Tab` / `Shift+Tab` (or `Left` / `Right`) for pages, `Up` / `Down`, `PageUp` / `PageDown`, `Home` / `End` to scroll, `r` to reload, and `q`, `Esc`, or `Ctrl+C` to exit. It requires a TTY, rejects `--json` with exit `2`, honors `NO_COLOR`, and shows a resize guard below 42×9 cells.

## Studio

Studio is a read-only nine-area Dioxus 0.7.10 desktop/HTML evidence console: **Command Center**, **Smart Contract Explorer**, **Contract Intelligence**, **Regression Findings**, **Quantum Security Center** (sidebar **Quantum Security**), **Release Management**, **Policy & Authorization**, **Evidence Explorer**, and **Transaction Explorer**. It also provides a source bar for packet/report/interface/event/resource inputs, a `Ctrl/⌘ K` command palette, and keyboard-focus restoration. Start it with no argument to enter a path in the UI, or pass a packet directory or comparison `report.json`:

```sh
cargo run --locked -p chivyxgurad-studio -- release-packet
cargo run --locked -p chivyxgurad-studio -- report.json
```

It displays scenario results, manifest bindings, 7-check offline verification, resource metering, and imported event-index pages without invented security scores or fabricated verified badges. Standalone imported receipts are shown as `Imported receipt — unverified`, imported ledger events as `Indexed event`, and unmatched standalone evidence remains visible without being counted in the active release summary. A final native AT-SPI/Xvfb QA run recorded 134 checks with 0 failures across all nine screens at 1500×960, 1024×768, 900×700, 720×640, and 640×600, including six packet states, 65 ms path entry, a missing-path error, findings filters, palette navigation and focus restoration, and palette bounds after scrolling; this is local UI evidence only, not live RPC verification.

`Aerospace Intelligence` is not a functional Studio screen. The Section 25 work remains research-only and is documented in [space architecture](docs/space-architecture.md) and the [submission roadmap](docs/submission/roadmap.md).

To render the public subset as a script-free static HTML page:

```sh
cargo run --locked -p chivyxgurad-studio -- --export-html report.json index.html
```

The [P1 evidence workflow](.github/workflows/p1.yml) builds the demo and exports the page. A repository operator can enable GitHub Pages with Actions as the source and manually run the workflow with `publish` selected on the default branch. Review what will become public before publishing.

## Portable evidence, inventory, and event indexing

```sh
"$cli" --json release export --packet release-packet --out signed-packet.json
"$cli" --json release import --file signed-packet.json --out imported-packet
"$cli" --json inventory --packet imported-packet
cargo run --locked -p chivyxgurad-runner --example mldsa_resources
```

Export and import require valid offline signatures and artifact checks. Export preserves the existing signatures but blocks unresolved or failed submissions rather than silently dropping that state. The journal itself is not transported, and export never proves ledger execution. Inventory reports local algorithm support and packet evidence, not the readiness of a deployed account or validator.

For an independent review, ask the operator who ran the release to export the original packet. Inspect its report and build metadata before sharing. Do not edit the committed report or WASM bytes: that invalidates the signed commitments. Never share a key directory, local submission journal, or transaction-signing configuration.

```sh
"$cli" release import --file original-export.json --out review-packet
"$cli" --json verify --packet review-packet
```

Inspect the individual checks and `is_verified`. An imported receipt is not fresh ledger verification. Live `verify --tx` also requires the current executable and policy sequence to match the release. A superseded release can retain successful historical ledger evidence without passing current-state verification.

`index-events` reads one page of confirmed Testnet contract events. Give it `--network testnet --target "$TARGET" --start-ledger "$START_LEDGER" --out page-001.json`. Resume with `--previous page-001.json --out page-002.json` instead of `--start-ledger`. Keep the previous page if a request fails or an event's transaction is unconfirmed. Deduplicate archived pages by network and event ID. The RPC's retention window limits backfill; missing history is not silently skipped.

Reviewer thresholds, key rotation and freeze/unfreeze are available as contract entrypoints, with [offline policy authorization verification](docs/interfaces.md). The live release CLI remains scoped to the original self-upgrade path with no additional reviewer threshold. See the [Soroban SDK consumer example](contracts/release-gate/tests/sdk_consumer.rs) for reading a current approval from a pinned standalone gate. An approval receipt does not prove an external contract executed its upgrade.

## Status, Testnet Proof, and References

- **Stellar Testnet (Protocol 30, rechecked 2026-12-23):** Public RPC corroborated the V1 → corrected V2 → corrected V3 upgrades, counter state, standalone reviewer approval, indexed events, and on-chain failures for expiry and replay. [The Testnet record](docs/testnet.md) separates ledger evidence from the original CLI packet verification and simulation-only checks.
- **Fresh Testnet run:** The [V1 → corrected V2 upgrade](https://stellar.expert/explorer/testnet/tx/4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12) preserved counter `2`. A separate import of the [completed release packet](docs/submission/testnet-scope.md#completed-evidence-and-independent-replay) verified the transaction, receipt and active executable. Classical-only approval and replay were rejected in simulations, not broadcast. This run does not replace missing packets for the historical upgrades.
- **Public release verification:** [Hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691) and the exact-tag demo passed at v0.1.0. The Studio follow-up passed [hosted P0 CI](https://github.com/mittai17/ChivyxGurad/actions/runs/51663145031) at `d40cd84`; the raw dependency audit remains non-clean. See the [Studio follow-up notes](docs/submission/studio-candidate-notes.md) and [hybrid architecture](docs/submission/hybrid-architecture.md).
- **ChivyxGurad Space (Section 25):** Scaffolded research-only aerospace architecture in [space architecture](docs/space-architecture.md) (not operational or flight-certified).

See the [P0 handoff](docs/p0-handoff.md), [P1 handoff](docs/p1-handoff.md), [P2 handoff](docs/p2-handoff.md), [Testnet record](docs/testnet.md), [limitations](docs/limitations.md), [architecture](docs/architecture.md), [interfaces](docs/interfaces.md), [wire format](docs/protocol.md), [submission docs](docs/submission/submission-checklist.md), and [third-party notices](THIRD_PARTY_NOTICES.md).

## License

Project-owned source is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses; see [Third-Party Notices](THIRD_PARTY_NOTICES.md).

For contribution and issue guidance, see [CONTRIBUTING.md](CONTRIBUTING.md). See [CHANGELOG.md](CHANGELOG.md) for release scope.
