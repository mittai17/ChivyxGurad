# ChivyxGurad Crate Interface Contracts (P0)

All downstream workers must adhere to these crate boundaries and public API contracts (aligned with `rust-best-practices`).

---

## 1. `crates/protocol` (`chivyxgurad-protocol`, `#![no_std]`)

Zero mandatory dependencies (`core` only). Optional additive feature: `std`.

### Constants & Domain Tags
- `pub const RELEASE_DOMAIN_V1: &[u8; 22] = b"CHIVYXGURAD/RELEASE/V1";`
- `pub const SPACE_EVIDENCE_DOMAIN_V1: &[u8; 29] = b"CHIVYXGURAD/SPACE-EVIDENCE/V1";`
- `pub const KEY_ID_ED25519_DOMAIN_V1: &[u8; 29] = b"CHIVYXGURAD/KEY-ID/ED25519/V1";`
- `pub const KEY_ID_MLDSA65_DOMAIN_V1: &[u8; 31] = b"CHIVYXGURAD/KEY-ID/ML-DSA-65/V1";`
- `pub const RELEASE_MANIFEST_V1_LEN: usize = 340;`
- `pub const SPACE_EVIDENCE_MANIFEST_V1_LEN: usize = 308;`
- `pub const ED25519_PUBKEY_LEN: usize = 32;`
- `pub const ED25519_SIG_LEN: usize = 64;`
- `pub const MLDSA65_PUBKEY_LEN: usize = 1952;`
- `pub const MLDSA65_SIG_LEN: usize = 3309;`

### Core Types
- `#[repr(transparent)] pub struct Digest32(pub [u8; 32]);` (`Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `AsRef<[u8]>`, `From<[u8; 32]>`)
- `#[repr(transparent)] pub struct KeyId(pub [u8; 32]);`
- `#[repr(transparent)] pub struct ContractId32(pub [u8; 32]);`
- `#[repr(transparent)] pub struct NetworkId32(pub [u8; 32]);`
- `#[repr(u8)] #[non_exhaustive] pub enum OperationKind { ContractUpgrade = 1, KeyRotation = 2, PolicyFreeze = 3, PolicyUnfreeze = 4, SpaceEvidence = 5 }`
- `#[repr(u8)] #[non_exhaustive] pub enum EvidenceVerdict { Passed = 1, PassedWithWarnings = 2, Failed = 3, Incomplete = 4 }`
- `#[repr(u8)] #[non_exhaustive] pub enum SignerRole { Maintainer = 1, SecurityReviewer = 2, Governance = 3 }`
- `#[repr(u8)] #[non_exhaustive] pub enum SignatureAlgorithm { Ed25519 = 1, MlDsa65 = 2 }`
- `pub struct ReleaseManifestV1 { ... }`
  - `pub fn encode_bytes(&self) -> [u8; RELEASE_MANIFEST_V1_LEN]`
  - `pub fn decode_bytes(bytes: &[u8]) -> Result<Self, ProtocolError>`
- `pub struct SpaceEvidenceManifestV1 { ... }`
  - `pub fn encode_bytes(&self) -> [u8; SPACE_EVIDENCE_MANIFEST_V1_LEN]`
  - `pub fn decode_bytes(bytes: &[u8]) -> Result<Self, ProtocolError>`
- `pub enum ProtocolError { InvalidLength { expected: usize, actual: usize }, InvalidDomain, UnsupportedFormatVersion(u16), InvalidOperation(u8), InvalidVerdict(u8), InvalidRole(u8), InvalidAlgorithm(u8) }` (`Display`, and `core::error::Error` if MSRV >= 1.81)

---

## 2. `crates/crypto` (`chivyxgurad-crypto`, `std`)

Owns key generation, zeroized secret key storage, SHA-256 digests, KeyId derivation, Ed25519 + ML-DSA-65 signing and strict verification.

- `pub fn sha256(data: &[u8]) -> Digest32`
- `pub fn compute_network_id(passphrase: &str) -> NetworkId32`
- `pub fn compute_ed25519_key_id(pubkey: &[u8; 32]) -> KeyId`
- `pub fn compute_mldsa65_key_id(pubkey: &[u8; 1952]) -> KeyId`
- `pub struct Ed25519SigningKey` (zeroized on drop, custom `Debug` redacting secret bytes, no `Clone`)
  - `pub fn generate() -> Self`
  - `pub fn from_seed_bytes(seed: [u8; 32]) -> Self`
  - `pub fn verifying_key_bytes(&self) -> [u8; 32]`
  - `pub fn key_id(&self) -> KeyId`
  - `pub fn sign(&self, message: &[u8]) -> [u8; 64]`
- `pub struct MlDsa65SigningKey` (zeroized on drop, custom `Debug` redacting secret bytes, no `Clone`)
  - `pub fn generate() -> Self`
  - `pub fn verifying_key_bytes(&self) -> [u8; 1952]`
  - `pub fn key_id(&self) -> KeyId`
  - `pub fn sign(&self, message: &[u8]) -> Result<[u8; 3309], CryptoError>` (uses FIPS 204 pure mode, empty context `b""`)
- `pub fn verify_ed25519_strict(pubkey: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError>`
- `pub fn verify_mldsa65(pubkey: &[u8; 1952], message: &[u8], signature: &[u8; 3309]) -> Result<(), CryptoError>`
- Key file I/O (`save_key_file`, `load_key_file`) setting `0600` permissions on Unix and never logging secrets.

---

## 3. `crates/evidence` (`chivyxgurad-evidence`, `std`)

Owns portable release packet serialization, `DiffReport`, `BuildInfo`, `PolicyPublic`, and `ReceiptRecord` with bounded read caps.

- `DiffReport`, `ScenarioResult`, `ScenarioStatus { Pass, Fail, Skip, Error }`
- `InterfaceReport` (`schema_version`, baseline/candidate digests and sizes, protocol versions, added/removed/changed exports and spec functions, `InterfaceCompatibility { Compatible, Incompatible, Unverified }`), bounded canonical JSON via `to_canonical_json` / `from_json_bytes` (`<= 4 MiB`)
- `PolicyPublic` (public key hex/bytes, `KeyId`, `SignerRole`, `policy_epoch`, `gate_contract_id`, `target_contract_id`, `network_id`)
- `ReceiptRecord` (network, tx_hash, ledger, status, `manifest_digest`, `new_wasm_hash`, `release_seq`, `policy_epoch`)
- `BuildInfo` (git commit, rustc version, cargo lock digest, artifact sha256)
- `ReleasePacket` (directory-backed loader/writer enforcing max file sizes, e.g., `candidate.wasm <= 2 MiB`, `report.json <= 4 MiB`, `manifest.bin == 340 B`, `classical-signature.bin == 64 B`, `pq-signature.bin == 3309 B`)
- `ReleaseStatus` enum matching Master Plan Section 13.3 (`Draft`, `TestsFailed`, `AwaitingApprovals`, `Ready`, `Submitted`, `Rejected`, `Executed`, `Verified`, `Incomplete`, `Superseded`)

---

## 4. `crates/runner` (`chivyxgurad-runner`, `std`)

Owns deterministic contract differential scenario execution on V1, buggy V2, and corrected V2 fixtures using real Soroban local test environment (no mocked gate auth for security proofs).

- `ScenarioSpec`, `SuiteSpec`, `RunnerConfig`
- `pub fn inspect_wasm(wasm_bytes: &[u8]) -> Result<WasmMetadataSummary, RunnerError>`
- `pub fn compare_wasms(baseline_wasm: &[u8], candidate_wasm: &[u8]) -> Result<WasmComparison, RunnerError>` and `WasmComparison::to_interface_report(&self) -> InterfaceReport` (static compatibility check; never executes WASM)
- `pub fn run_differential_suite(config: &RunnerConfig) -> Result<DiffReport, RunnerError>`
- Produces deterministic scenario comparisons (return values, errors, persisted counter state, events) and computes exact `report_hash`.

---

## 5. `crates/stellar` (`chivyxgurad-stellar`, `std`)

Owns Stellar Testnet / Local RPC & `stellar` CLI adapter, simulation, explicit transaction submission, status polling, and observed executable inspection.

- `StellarNetwork { Testnet, Standalone, Futurenet }` (no silent fallback to Mainnet)
- `SimulationResult` (cpu_insns, mem_bytes, min_fee_stroops, expected_success, raw_error)
- `TxOutcome` (tx_hash, ledger, final_status, events, observed_wasm_hash)
- Explicit dry-run / simulate before execute; never reports pending/failed tx as success.

---

## 6. `crates/verifier` (`chivyxgurad-verifier`, `std`)

Independent read-only release packet & ledger verifier.

- `VerificationReport` containing individual check results (`manifest_decode`, `wasm_digest`, `report_digest`, `classical_signature`, `pq_signature`, `policy_binding`, `ledger_receipt`) and overall `ReleaseStatus`
- `pub fn verify_packet_offline(packet_dir: &Path) -> Result<VerificationReport, VerifierError>`
- `pub fn verify_packet_with_receipt(packet_dir: &Path, observed: Option<&TxOutcome>) -> Result<VerificationReport, VerifierError>`

---

## 7. `contracts/guard-interface` (`no_std`)

Soroban contract library crate (`rlib`) providing:
- `#[contracttype] pub struct PolicyConfig { ... }`
- `#[contracttype] pub struct ReleaseReceipt { ... }`
- `#[contracterror] pub enum GuardError { ... }`
- `pub fn compute_ed25519_key_id(env: &Env, pubkey: &BytesN<32>) -> BytesN<32>`
- `pub fn compute_mldsa65_key_id(env: &Env, pubkey: &BytesN<1952>) -> BytesN<32>`
- `pub fn decode_manifest(manifest_bytes: &Bytes) -> Result<ReleaseManifestV1, GuardError>`
- `pub fn verify_hybrid_signatures(env: &Env, policy: &PolicyConfig, manifest_bytes: &Bytes, classical_sig: &BytesN<64>, pq_sig: &BytesN<3309>)`
- Planned for `soroban-contracts` implementation:
  - `pub fn extract_contract_id(env: &Env, addr: &Address) -> Result<[u8; 32], GuardError>`
  - `pub fn verify_and_record_release(env: &Env, policy: &mut PolicyConfig, manifest_bytes: &Bytes, classical_sig: &BytesN<64>, pq_sig: &BytesN<3309>) -> Result<ReleaseManifestV1, GuardError>`

---

## 8. `contracts/demo-target` (`no_std`) & `contracts/release-gate` (`no_std`)

- `contracts/demo-target` (default V1, `buggy-v2`, `corrected-v2`, and the repeated-upgrade fixture `corrected-v3`; if multiple features are enabled, corrected V3 takes precedence over corrected V2, then buggy V2):
  - `initialize(env, admin_ed25519, admin_mldsa65, initial_wasm_hash, initial_version)`
  - `increment(env, caller) -> u64` (`buggy-v2` intentionally breaks access control or counter invariant for differential test detection)
  - `version(env) -> u32`, `counter(env) -> u64`, `policy(env) -> Result<PolicyConfig, GuardError>`, `release_receipt(env, seq: u64) -> Option<ReleaseReceipt>`
  - `approve_and_execute(env, manifest: Bytes, classical_sig: BytesN<64>, pq_sig: BytesN<3309>) -> Result<(), GuardError>` (upgrades via `env.deployer().update_current_contract(ContractExecutable::Wasm(...))`)
- `contracts/release-gate`:
  - Standalone immutable policy & receipt registry contract (`initialize`, `policy(env) -> Result<PolicyConfig, GuardError>`, `verify_and_record_release`, `release_receipt`), establishing the P1 separation boundary.

## 9. Applications and transaction evidence

See the [CLI commands and exit codes](../README.md). There is no demo subcommand or built-in sample scope. All live commands require `--network testnet`, the owned `--target` contract ID and the Stellar CLI identity `--source`.

- `init` queries the contract policy and executable hash, validates matching gate/target IDs and writes `policy-public.json`.
- `interface` is a local read-only static check of two supplied WASMs. It returns `0`, `3`, or `5` for `COMPATIBLE`, `INCOMPATIBLE`, or `UNVERIFIED`. The bounded report compares exports, protocol metadata, and `contractspecv0` function signatures. Changed or missing baseline type/event declarations are listed in `unverified_spec_types` and block a compatibility claim. Even a documentation change within a declaration can require review. It does not execute either WASM or prove behavior.
- `release prepare` takes the live scope, candidate WASM, expiry ledger and output directory. It fetches the deployed WASM by content hash, verifies its SHA-256 and version against the live policy, runs the differential suite and writes a draft packet only for a passing comparison. A failing comparison writes `report.json` and returns `3`.
- `release sign` requires the live scope, packet directory, private key file and reviewed `manifest_sha256`. It verifies the digest, live policy/executable and independently replays the comparison before writing one hybrid signature.
- `release upload` verifies a `Ready` packet and live policy, then installs the exact candidate bytes with `stellar contract upload --optimize=false`. With an existing upload journal it only resumes polling. With no journal it checks whether the content-addressed WASM is already installed and compares fetched bytes; otherwise it simulates the build-only installation envelope, requires interactive target confirmation, journals the hash in `upload.txt`, signs, broadcasts, polls finality and refetches the installed WASM for exact equality.
- `release simulate` and `release execute` verify the packet and live policy, simulate `approve_and_execute` (falling back to build-only plus RPC `simulateTransaction` if CLI output omits cost), require interactive approval, journal the hash in `submission.txt` before broadcast, then verify the receipt, policy transition, matching release event, expiry and observed executable.
- `verify` is offline with `--packet` alone. With all of `--network testnet --target --source --tx`, it is a read-only live reconciliation of transaction finality, receipt, policy, event and executable hash.

`StellarClient::simulate_upload`, `submit_upload`, `simulate_approve_and_execute` and `submit_approve_and_execute` use a two-step flow: `stellar ... --build-only` produces an unsigned envelope, `stellar tx simulate` assembles fees, `stellar tx sign` signs with the named identity, `stellar tx hash` computes the hash, the caller records it, and `stellar tx send` broadcasts. A recorder failure prevents broadcast. Tests cover argument construction, digest parsing, recorded-before-send ordering, skipped broadcast on journal failure, failed post-broadcast CLI exit, pending outcomes, fetch-to-new-file rejection and `--optimize=false` upload.

`StellarClient::latest_ledger` checks the ledger sequence. The CLI uses `submission.txt` to prevent repeat broadcasts from the same packet and `upload.txt` to resume installation polling. A hash alone means unconfirmed, a later `FAILED` line means rejection, and an empty or malformed journal requires manual reconciliation. `receipt.json` is written only after successful execution checks. Live `verify` is read-only.

`getTransaction` supplies status and ledger. The CLI decodes transaction events, and RPC `simulateTransaction` supplies the fee when `--cost` alone is insufficient. Studio uses `verify_packet_offline` and reads the comparison reports locally; it has no network access and does not confirm live policy or finality.

## 10. P1 policy and portable evidence

- Both contracts accept `initialize_with_reviewers(..., ReviewerConfig { pubkeys, threshold })`. The maximum is eight ordered, distinct Ed25519 reviewer keys, none equal to the classical release key. Legacy `initialize` configures zero additional reviewers.
- `approve_execute_reviewed` (demo target) and `record_release_reviewed` (standalone gate) accept the manifest, hybrid signatures and `Vec<ReviewerAttestation>`. `freeze_policy` and `unfreeze_policy` require corresponding signed operations. `rotate_keys` also accepts `RotationKeys` with the replacement public keys and roles. Gate receipts record approvals, not external execution.
- `policy-public.json` adds `reviewer_pubkeys` (an array of arrays of 32 byte values) and `reviewer_threshold` (an integer). `policy-authorization.json` is optional for a zero-threshold upgrade; otherwise it contains `schema_version: 1`, `reviewers` entries of `{ "reviewer_index": 0, "signature_hex": "…" }`, and `replacement_keys` (required only for rotation, otherwise `null`). A replacement has hex `classical_pubkey` and `pq_pubkey`, and `classical_role` and `pq_role` using the same role names as the policy. Non-upgrade operations require the pre-transition policy and no differential report.
- `release prepare --build-info FILE` consumes the existing `BuildInfo` schema: `schema_version: 1`, `git_commit`, `rustc_version`, optional `stellar_cli_version`, hex `cargo_lock_digest`, hex `artifact_sha256`, `target_triple: "wasm32v1-none"`, and `profile`. A signed nonzero commitment must match the exact canonical file and WASM digest. This is metadata binding, not an independent source or builder attestation.
- `release export` / `release import` transport only allowlisted public evidence: compact JSON `{"version":1,"files":{…}}` with lexicographically sorted filenames and lowercase hex file bytes. The original hybrid signatures remain unchanged. Export rejects unresolved or failed submissions. Import rechecks artifacts and signatures before writing a new directory. Journals and the derived `manifest.json` view are not transported; local exit `0` does not establish ledger finality.
- `index-events` uses no signer identity. It stores one page of up to 20 events from the selected Testnet contract after confirming each unique event transaction in the matching ledger. Advance using the previous stored page, not a cursor from an incomplete request. Transport retries and finalization retries are bounded; a retention error is surfaced rather than skipped. The feed includes contract events, not just upgrades.
- `inventory` distinguishes supported application algorithms, configured and verified local packet approvals, algorithms not supported by this gate, and unknown deployment posture. `--export-html` in Studio produces a public offline snapshot; the manual [P1 workflow](../.github/workflows/p1.yml) can optionally publish the locally generated demo to GitHub Pages.

## 11. P2 static-analysis extension

The existing `interface` JSON report optionally includes `baseline_pre_release`,
`candidate_pre_release`, and sorted, deduplicated `added_imports` / `removed_imports`
arrays of `{ "module": "...", "name": "..." }`. Old reports without the fields still parse.
`changed_import_types` lists retained imports whose resolved declarations changed;
`unverified_import_types` lists declarations the inspector cannot fully compare. Function types
are resolved through the validated module rather than compared by module-local type index.
A missing or differing pre-release marker, new import, or changed or unverified import type
prevents an otherwise `COMPATIBLE` result and returns `UNVERIFIED` (`5`). A known incompatibility,
such as a removed export, takes precedence (`3`). Removed imports alone do not block
compatibility. This is not a test of host linkage or behavior, and does not change the
differential-suite verdict or release authorization.
