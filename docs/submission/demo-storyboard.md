# ChivyxGurad — three-minute demo draft

Optional video; not recorded or published. Prebuild the local fixture variants, keep shell identities and config off-screen, and label each shot **Local fixture**, **Historical Testnet**, or **Read-only recheck, 2026-12-23** as appropriate. No signing, deployment or transaction submission during recording.

## Narration and shots

| Time | What to show | Say |
|---|---|---|
| `0:00–0:20` | Owned Testnet `demo-target`; show its historical V1 and counter `2` before the first upgrade. | “A Soroban upgrade can change the code without replacing the contract or its stored state. How can a maintainer tell that the binary they reviewed is the one their contract will accept? This guarded counter is our test case.” |
| `0:20–0:45` | Local `buggy-v2` comparison report; zoom in on the wrong counter delta. | “First we run the same scenarios against V1 and a deliberately buggy candidate. The candidate increments by two instead of one. Five of nine scenarios fail, so the CLI rejects this comparison while still writing the report.” |
| `0:45–1:10` | Corrected report: `9/9`; interface report: `COMPATIBLE`; exact local file digests. | “The corrected version passes all nine fixture scenarios. The interface check also passes, but that's a separate static check. For release approval, we bind the exact candidate WASM and report bytes, the target and network, and a policy epoch, sequence and expiry into one 340-byte manifest.” |
| `1:10–1:40` | [Authorization diagram](release-flow.md), then G and H final `FAILED` results. Show B/C only as labeled historical simulations if transcripts are available. | “Both a pinned Ed25519 key and a pinned ML-DSA-65 key approve the same bytes. Stellar Protocol 30 verifies both inside Soroban. Our original single-signature negative tests were simulations; the expiry and replay cases shown here were separate transactions that reached the ledger and failed.” |
| `1:40–2:10` | Historical A and K `SUCCESS`, full hashes from [Testnet record](../testnet.md#2-recorded-cases-ak), and ledger/receipt rows. | “The first approved upgrade moved this instance from V1 to V2 and preserved counter two. After a legitimate increment, the second upgrade preserved counter three while installing V3. The read-only recheck matched the transactions and receipts and found V3 with counter four after a later increment.” |
| `2:10–2:40` | Show K's receipt, release event and V3 hash from the recheck. If no original K packet or matching active scope, show the evidence gap, not a current `Verified` badge. | “The ledger record and the original signed packet are different evidence. The read-only recheck did not replay the original packet verification. The live verifier also checks the current executable and policy, so earlier release A is historical, not the current release.” |
| `2:40–3:00` | [Trust boundaries](release-flow.md#what-this-does-not-prove), then CLI and doc links. | “This is for Soroban maintainers and reviewers. The contract checks who approved what; it does not prove the tests were complete or make Stellar transaction signing quantum-safe. This is an unaudited Testnet prototype, not a production security guarantee.” |

## Local recording commands

Run from the repository root with the pinned Rust toolchain and Stellar CLI `30.1.0`. These commands build and compare local fixtures; they need no Stellar identity, signing keys or chain access. A fresh checkout may need to download build dependencies. Use an operator-approved temporary directory for output.

```bash
set -eu
out=$(mktemp -d)
cli=target/debug/chivyxgurad
wasm=chivyxgurad_demo_target.wasm

cargo build --locked -p chivyxgurad-cli
stellar contract build --locked --package chivyxgurad-demo-target --out-dir "$out/v1"
stellar contract build --locked --package chivyxgurad-demo-target \
  --features buggy-v2 --out-dir "$out/buggy"
stellar contract build --locked --package chivyxgurad-demo-target \
  --features corrected-v2 --out-dir "$out/corrected"

buggy_status=0
"$cli" compare --from "$out/v1/$wasm" --to "$out/buggy/$wasm" \
  --out "$out/buggy-report.json" || buggy_status=$?
test "$buggy_status" -eq 3
"$cli" compare --from "$out/v1/$wasm" --to "$out/corrected/$wasm" \
  --out "$out/corrected-report.json"
"$cli" interface --from "$out/v1/$wasm" --to "$out/corrected/$wasm" \
  --out "$out/interface-report.json"
sha256sum "$out/corrected/$wasm" "$out/corrected-report.json"
```

Local rehearsal on 2026-12-23 (Rust `1.99.1`, Stellar CLI `30.1.0`, cached dependencies): buggy comparison exit `3` with five failures; corrected comparison exit `0` with nine passes; corrected interface exit `0`, `COMPATIBLE`. The report hash is for **this local report**, which includes a generation time. A matching local WASM digest does not recover the original signed report or packet. Optionally render the rehearsal report in offline Studio with `cargo run --locked -p chivyxgurad-studio -- "$out/buggy-report.json"`; Studio does not query the ledger. For an optional quick review shot, open **Command Center**, **Contract Intelligence**, and **Regression Findings** (toggle **Fail / Error** to **Passed**), then show **Evidence Explorer**; or enable the terminal dashboard with `cargo build --locked -p chivyxgurad-cli --features dashboard` and run `target/debug/chivyxgurad dashboard --report "$out/corrected-report.json"`. Label both as local evidence only: the dashboard never queries the ledger and Studio labels imported receipts unverified.

## Optional K reconciliation, read-only

Default to the dated [Testnet read-only recheck](../testnet.md#read-only-acceptance-recheck). Only if the operator recovers the exact original K packet and report bytes, supplies an existing Testnet source, and confirms that V3's exact active policy, executable, version and sequence still match K, can the CLI attempt a fresh reconciliation. Testnet resets or RPC retention can remove needed evidence. Keep the source identity and local paths out of the recording.

```bash
# PACKET and SOURCE are supplied locally by the operator; do not set shell tracing.
target/debug/chivyxgurad --json verify \
  --network testnet \
  --target CAA7LW47CFQZA4GD2WFJZ2RF366LAJA3O2ECSFGC5VGDDXKSX7XBWDJA \
  --source "$SOURCE" --packet "$PACKET" \
  --tx 85ef09fd63baf9016b8d83b9bea476d9c96550b3b05bf5bc5962d961cc98ffbc
```

Show only the actual result; require `is_verified: true` to say “verified.” An offline `Ready` result is not ledger verification. Do not try to replay A as current after K, substitute receipts for packet bytes, or imply this read-only command sends a transaction.
