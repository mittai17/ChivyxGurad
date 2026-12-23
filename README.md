# ChivyxGurad

ChivyxGurad authorizes and verifies Soroban contract upgrades. It fetches the executable currently deployed on an owned Stellar Testnet contract, compares it against a candidate WASM with a real Soroban differential suite, and builds a 340-byte `ReleaseManifestV1`. Two independent signers approve that exact manifest with Ed25519 **and** ML-DSA-65. The CLI then supports installing the approved WASM, executing the guarded self-upgrade, and checking the resulting ledger state and receipt.

This is an unaudited experimental prototype for Stellar Testnet only. Review [security boundaries](SECURITY.md), [limitations](docs/limitations.md) and the [threat model](docs/threat-model.md) before using it. Live operations require an **owned, initialized contract**, a Stellar CLI identity, and interactive approval. Never supply a secret key or seed phrase as a command-line argument.

## Build and local tools

Install [rustup](https://rustup.rs/) and [Stellar CLI](https://developers.stellar.org/docs/tools/cli) 30.1.0 with its default features. Build from the repository root. `rust-toolchain.toml` pins the Rust toolchain and WASM targets. On Ubuntu 24.04 the desktop build needs the packages listed in [CI](.github/workflows/p0.yml).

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

Live verification is read-only: it polls the transaction, checks the receipt, policy, matching release event, expiry ledger and active executable, and requires `is_verified: true`. It never treats an acknowledgment or pending RPC status as final. Offline verification with only `--packet` checks signatures, digests, report, policy binding and local journal state but cannot confirm current ledger height or active executable.

## Studio

Studio is read-only. Start it with no argument to enter a path in the UI, or pass a packet directory or comparison `report.json`:

```sh
cargo run --locked -p chivyxgurad-studio -- release-packet
cargo run --locked -p chivyxgurad-studio -- report.json
```

It shows scenario results and offline packet checks. It does not connect to the network, does not confirm live policy or transaction finality, and rejects arbitrary paths that fail bounded loading.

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

`index-events` reads one page of confirmed Testnet contract events. Give it `--network testnet --target "$TARGET" --start-ledger "$START_LEDGER" --out page-001.json`. Resume with `--previous page-001.json --out page-002.json` instead of `--start-ledger`. Keep the previous page if a request fails or an event's transaction is unconfirmed. Deduplicate archived pages by network and event ID. The RPC's retention window limits backfill; missing history is not silently skipped.

Reviewer thresholds, key rotation and freeze/unfreeze are available as contract entrypoints, with [offline policy authorization verification](docs/interfaces.md). The live release CLI remains scoped to the original self-upgrade path with no additional reviewer threshold. See the [Soroban SDK consumer example](contracts/release-gate/tests/sdk_consumer.rs) for reading a current approval from a pinned standalone gate. An approval receipt does not prove an external contract executed its upgrade.

## Status and references

No owned Testnet deployment, transaction hash, hosted Pages deployment, public video, or hosted CI result is claimed. See the [P0 handoff](docs/p0-handoff.md), [P1 handoff](docs/p1-handoff.md), [P2 handoff](docs/p2-handoff.md), [limitations](docs/limitations.md), [architecture](docs/architecture.md), [interfaces](docs/interfaces.md), [wire format](docs/protocol.md) and [third-party notices](THIRD_PARTY_NOTICES.md).
