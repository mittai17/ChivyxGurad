# Stellar Testnet Deployment & Verification Record (Protocol 30)

This document records verified live Stellar Testnet evidence collected on **2026-12-23** against **Protocol 30** (`stellar-cli 30.1.0`, `soroban-sdk 30.1.0`, RPC `https://soroban-testnet.stellar.org`, network passphrase `"Test SDF Network ; September 2015"`).

> **Safety & Key Hygiene:** All keys used in this run are disposable Testnet-only identities stored outside the repository with `0600` permissions. No private keys, seeds, or credentials are recorded here or committed to Git.

---

## 1. Deployed Contracts & Public Identifiers

- **Submitting public account:** `GBHQGFRFO47YKDOORVPM2TEBZ5C575E27GWGK7LAKY2VCQAP4LNOFZU2` (disposable Friendbot-funded Testnet account)
- **Primary Ed25519 KeyId:** `f749c2cbb76e8bf9859e494a2694b7a76b1b3bdee7fc6ef2d1829f26a5f25b4f`
- **Primary ML-DSA-65 KeyId:** `21feafe40e2e730ca1db3ce9b3f8177b40fa90649c5c04ddc62f36671a3d8d08`
- **Independent Reviewer Ed25519 KeyId (`release-gate`):** `140cf5eef3cc9c0ad55775def5586f25aaefbb28400d613cdfc987f8fd379357`

### `demo-target` (`CAA7LW47CFQZA4GD2WFJZ2RF366LAJA3O2ECSFGC5VGDDXKSX7XBWDJA`)
- V1 WASM SHA-256 (`25,430` B): `c88d6f477293c2affc6be3f0037cc739cfc52cf57940f9bbb72866b5bebad324`
  - Upload tx: `f750f382f080344c188eefdc4518c920820d5cd304bab20fcc73679bdaeb01a4`
  - Deploy tx: `a76b87e08ae88d3bc6af9f323ca359fe4dc23aa42030630f67df981820e4085b`
  - `initialize` tx: `a20b7bc970d684c623fbbbbb5814e7d8cd0c3615f5da3133761debbfa5ed0d83` (`PolicyInitialized`)
  - Pre-upgrade `increment` calls (`1` -> `2`): `f549d8209a454da6c3354e8a5d99a5ba7ee4f25e648b3b51acb5bf31bff480ac`, `932afa687381a8bafdcc22e14a143f5ef27afc7b76fdf3c59d30d509ae6b00e7`
- `corrected-v2` WASM SHA-256 (`25,430` B): `8b639c1acae1b7f3018be1cacd8c024d63d185f91a0ec77f127a5db2b6279c92` (upload tx: `a6c65bff...`, ledger `6399987`)
- `corrected-v3` WASM SHA-256 (`25,430` B): `33563a5f3a64d0e16a81b7d668d146922498e8f87924a963c21b79490ecb25c4` (upload tx: `da2122f7...`, ledger `6400055`)

### `release-gate` (`CCH24WHXRDZ324T7GWKO4KZEGS4P34ZKRHTPMXMEGLYBYXQZ2UWCXH7U`)
- WASM SHA-256 (`22,903` B): `b37e74d7a5e7cc778dbb89695b70f5b82f8ef2523eaef507551006533e00f740`
  - Upload tx: `a29620b4134ecd6c868172218908496ed19d18b4a8e9401bc14ac0a23b1246ed`
  - Deploy tx: `484c3d36bf335d649a5d912c7d3cbd7b2b0fd62623add8d57e54608230732ca6`
  - `initialize_with_reviewers` tx: `7434cbd5b8e183bb22de57ec774765c081dd650a65a6bb3eef91a9098b072637` (`GateInitialized`, threshold `1`)
  - `record_release_reviewed` tx: `d8f6cb8b563f69233b8c4f4807b1d9f8b5cb72ebc835da64c37e76d80e2d80f8` (`SUCCESS`, ledger `6400076`, `fee_charged=1060685`, `instructions=5748023`, `write_bytes=3236`)

---

## 2. Recorded Cases (A–K)

The table preserves the original run. See the [read-only recheck](#read-only-acceptance-recheck) for independently corroborated outcomes.

| Case | Description | Mode & Observed Result | Identifier / Ledger / Resources |
|---|---|---|---|
| **A** | Valid hybrid V1 -> `corrected-v2` (`release_seq=1`) | Live `SUCCESS`, `chivyxgurad verify --tx` -> `Verified` (`is_verified=true`, 7/7) | Tx `71bddecc35c7be83059b86c00c6849dd1eb2d1af270d43d0712b59f37f081e44`, ledger `6400030`, `fee_charged=1052806`, `instructions=4986340`, `write_bytes=3236` |
| **B** | Classical-only (corrupted ML-DSA-65 sig) | Offline `Rejected` (exit 3); Testnet sim rejected `Error(Crypto, InvalidInput): [failed verification, ML_DSA_65]` | Pre-flight sim rejection; state unchanged |
| **C** | PQ-only (corrupted Ed25519 sig) | Offline `Rejected` (exit 3); Testnet sim rejected `Error(Crypto, InvalidInput): failed ED25519 verification` | Pre-flight sim rejection; state unchanged |
| **D** | Untrusted signer (`keys-untrusted`) | CLI `release sign` refused (exit 2); Testnet sim rejected (`SignerMismatch` #13 / `Error(Crypto, InvalidInput)`) | Pre-flight sim rejection; state unchanged |
| **E** | Tampered WASM hash | Altered `candidate.wasm` offline rejected (exit 3); simulation rejected an unavailable hash with `Error(Storage, MissingValue)`. This simulation does not prove rejection of a different, already-installed WASM. | Pre-flight sim rejection; state unchanged per original record |
| **F** | Tampered manifest (original sigs) | Offline `Rejected` (exit 3); Testnet sim rejected `Error(Crypto, InvalidInput)` | Pre-flight sim rejection; state unchanged |
| **G** | Expired authorization (`expires_at_ledger`) | Sim rejected (`ExpiredProposal` #10) AND pre-simulated envelope broadcast post-expiry -> **on-chain `FAILED`** (`Error(Contract, #10)`) | On-chain `FAILED` tx `3c7d955cbf989a6f08f31c58aa1db85106268355990f07927143a2bceafa3035`, ledger `6400019`, `fee_charged=15227` |
| **H** | Replay of `release_seq=1` post-Case-A | Sim rejected (`StaleSequence` #9) AND pre-built envelope broadcast post-Case-A -> **on-chain `FAILED`** (`Error(Contract, #9)`) | On-chain `FAILED` tx `09549b7a71fd947c66f3266a4f049c0b91042f5c41a64ae316e2b096d73c21eb`, ledger `6400037`, `fee_charged=15227` |
| **I** | Wrong policy epoch (`2` vs `1`) | Testnet sim rejected `Error(Contract, #8)` (`PolicyEpochMismatch`) | Pre-flight sim rejection; state unchanged |
| **J** | Post-V2 state, receipt, & `increment` | `version()=2`, `counter()=2` preserved, `release_receipt(1)` verified, `increment` -> `3`; `buggy-v2` blocked (exit 3, 5 FAIL) | `increment` tx `6fa964ca7c8a36b351b72a651e700e3ed3609db69fd90935f8c549b2c67f8284` (`SUCCESS`) |
| **K** | Subsequent upgrade `corrected-v2` -> `corrected-v3` (`release_seq=2`) | Live `SUCCESS`, `chivyxgurad verify --tx` -> `Verified` (`is_verified=true`, 7/7), `version()=3`, `counter()=3` preserved, post-V3 `increment` (`dca5dec1...`) -> `4` | Tx `85ef09fd63baf9016b8d83b9bea476d9c96550b3b05bf5bc5962d961cc98ffbc`, ledger `6400065`, `fee_charged=1059939`, `instructions=4986340`, `write_bytes=3236` |

## 3. Independent Read-Only Verification

Confirmed independently after execution:
- `stellar contract info hash` on `CAA7LW47...` returned `33563a5f3a64d0e16a81b7d668d146922498e8f87924a963c21b79490ecb25c4` (`corrected-v3`).
- `chivyxgurad index-events` indexed 3 events on `demo-target` (`6399966`, `6400030`, `6400065`) and 2 events on `release-gate` (`6399972`, `6400076`).
- `chivyxgurad inventory` reported `Ed25519` and `ML-DSA-65` as `verified` on the confirmed packets.
- Testnet state is ephemeral and subject to network resets; redeploy from the `--locked` build instructions in [README.md](../README.md) if a reset occurs.

### Read-only acceptance recheck

The official Testnet RPC reported the Testnet passphrase, Protocol 30, RPC 30.0.1,
and a healthy ledger at `6400504` (oldest retained `6279545`). The recheck independently
retrieved the final statuses and state evidence for A, G (broadcast), H (broadcast),
J (ledger portion), and K, and the standalone reviewer approval. It recomputed the
four uploaded WASM hashes and matched the execution events and receipts to the signed
manifest digests for A and K. The live demo instance had V3 and counter `4`.

B–F and I, and the preflight portions of G/H, remain recorded simulation or offline
results; they were not independently repeated. The original CLI packet checks for
A/K were not rerun in this recheck because the corresponding portable packets and
report bytes were not supplied. A followed-up standalone gate approval is not an upgrade.
No transaction, signing, or deployment was performed during the recheck.
