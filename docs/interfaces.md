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
- `PolicyPublic` (public key hex/bytes, `KeyId`, `SignerRole`, `policy_epoch`, `gate_contract_id`, `target_contract_id`, `network_id`)
- `ReceiptRecord` (network, tx_hash, ledger, status, `manifest_digest`, `new_wasm_hash`, `release_seq`, `policy_epoch`)
- `BuildInfo` (git commit, rustc version, cargo lock digest, artifact sha256)
- `ReleasePacket` (directory-backed loader/writer enforcing max file sizes, e.g., `candidate.wasm <= 2 MiB`, `report.json <= 4 MiB`, `manifest.bin == 340 B`, `classical-signature.bin == 64 B`, `pq-signature.bin == 3309 B`)
- `ReleaseStatus` enum matching Master Plan Section 13.3 (`Draft`, `TestsFailed`, `AwaitingApprovals`, `Ready`, `Submitted`, `Rejected`, `Executed`, `Verified`, `Incomplete`, `Superseded`)

---

## 4. `crates/runner` (`chivyxgurad-runner`, `std`)

Owns deterministic contract differential scenario execution on V1, buggy V2, and corrected V2 fixtures using real Soroban local test environment (no mocked gate auth for security proofs).

- `ScenarioSpec`, `SuiteSpec`, `RunnerConfig`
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

- `contracts/demo-target` (built in V1, `buggy-v2`, and `corrected-v2` variants via Cargo features; if both `--all-features` are enabled, `corrected-v2` takes precedence over `buggy-v2` so workspace `--all-features` builds remain conflict-free):
  - `initialize(env, admin_ed25519, admin_mldsa65, initial_wasm_hash, initial_version)`
  - `increment(env, caller) -> u64` (`buggy-v2` intentionally breaks access control or counter invariant for differential test detection)
  - `version(env) -> u32`, `counter(env) -> u64`, `policy(env) -> Result<PolicyConfig, GuardError>`, `release_receipt(env, seq: u64) -> Option<ReleaseReceipt>`
  - `approve_and_execute(env, manifest: Bytes, classical_sig: BytesN<64>, pq_sig: BytesN<3309>) -> Result<(), GuardError>` (upgrades via `env.deployer().update_current_contract(ContractExecutable::Wasm(...))`)
- `contracts/release-gate`:
  - Standalone immutable policy & receipt registry contract (`initialize`, `policy(env) -> Result<PolicyConfig, GuardError>`, `verify_and_record_release`, `release_receipt`), establishing the P1 separation boundary.
