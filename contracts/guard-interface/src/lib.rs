//! Shared `no_std` Soroban hybrid policy types, errors, and Protocol 30 ML-DSA-65 verification helpers.

#![no_std]

use chivyxgurad_protocol::{
    KEY_ID_ED25519_DOMAIN_V1, KEY_ID_MLDSA65_DOMAIN_V1, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN,
    RELEASE_MANIFEST_V1_LEN, ReleaseManifestV1,
};
use soroban_sdk::{Bytes, BytesN, Env, contracterror, contracttype};

/// Errors returned by the hybrid release authorization guard.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
#[expect(
    clippy::exhaustive_enums,
    reason = "Soroban #[contracterror] requires a closed #[repr(u32)] discriminant set"
)]
pub enum GuardError {
    /// Contract policy has not been initialized.
    NotInitialized = 1,
    /// Contract policy is already initialized.
    AlreadyInitialized = 2,
    /// Release policy is currently frozen.
    PolicyFrozen = 3,
    /// Canonical release manifest failed decoding or domain validation.
    InvalidManifest = 4,
    /// Manifest operation is not permitted on this entry point.
    UnsupportedOperation = 5,
    /// Manifest network ID does not match the current ledger network ID.
    NetworkMismatch = 6,
    /// Manifest gate or target contract ID does not match configured policy.
    TargetMismatch = 7,
    /// Manifest policy epoch does not match current active policy epoch.
    PolicyEpochMismatch = 8,
    /// Manifest release sequence is stale or non-monotonic.
    StaleSequence = 9,
    /// Manifest authorization has expired at the current ledger sequence.
    ExpiredProposal = 10,
    /// Manifest expected previous WASM hash or target version does not match current state.
    StateMismatch = 11,
    /// Manifest evidence verdict does not permit release execution.
    InvalidVerdict = 12,
    /// Signer key ID or role does not match pinned policy keys.
    SignerMismatch = 13,
}

/// On-chain pinned hybrid authorization policy and upgrade state.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfig {
    /// Raw 32-byte gate contract ID.
    pub gate_contract_id: BytesN<32>,
    /// Raw 32-byte target contract ID.
    pub target_contract_id: BytesN<32>,
    /// Pinned Ed25519 verifying key (32 bytes).
    pub classical_pubkey: BytesN<32>,
    /// Pinned Ed25519 key identifier.
    pub classical_key_id: BytesN<32>,
    /// Pinned classical signer role code.
    pub classical_role: u32,
    /// Pinned ML-DSA-65 verifying key (1,952 bytes).
    pub pq_pubkey: BytesN<MLDSA65_PUBKEY_LEN>,
    /// Pinned ML-DSA-65 key identifier.
    pub pq_key_id: BytesN<32>,
    /// Pinned post-quantum signer role code.
    pub pq_role: u32,
    /// Monotonic policy epoch (`>= 1`).
    pub policy_epoch: u64,
    /// Last executed release sequence (`0` before first upgrade).
    pub last_release_seq: u64,
    /// Currently active contract WASM SHA-256 digest.
    pub current_wasm_hash: BytesN<32>,
    /// Currently active contract version.
    pub current_version: u32,
    /// Whether releases are currently frozen.
    pub frozen: bool,
}

/// Bounded on-chain receipt emitted and stored for an authorized release.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseReceipt {
    /// Monotonic release sequence.
    pub release_seq: u64,
    /// Policy epoch under which this release was authorized.
    pub policy_epoch: u64,
    /// SHA-256 digest of the canonical 340-byte release manifest.
    pub manifest_digest: BytesN<32>,
    /// SHA-256 digest of the approved candidate WASM executable.
    pub new_wasm_hash: BytesN<32>,
    /// SHA-256 digest of the committed test report bytes.
    pub report_hash: BytesN<32>,
    /// Target version activated by this release.
    pub target_version: u32,
    /// Ledger sequence at which execution completed.
    pub executed_at_ledger: u32,
}

/// Computes the domain-separated 32-byte key ID for an Ed25519 public key inside Soroban.
pub fn compute_ed25519_key_id(env: &Env, pubkey: &BytesN<32>) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, KEY_ID_ED25519_DOMAIN_V1);
    preimage.append(&Bytes::from_slice(env, &pubkey.to_array()));
    env.crypto().sha256(&preimage).into()
}

/// Computes the domain-separated 32-byte key ID for an ML-DSA-65 public key inside Soroban.
pub fn compute_mldsa65_key_id(env: &Env, pubkey: &BytesN<MLDSA65_PUBKEY_LEN>) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, KEY_ID_MLDSA65_DOMAIN_V1);
    preimage.append(&Bytes::from_slice(env, &pubkey.to_array()));
    env.crypto().sha256(&preimage).into()
}

const RELEASE_MANIFEST_V1_LEN_U32: u32 = 340;
const _: () = assert!(
    RELEASE_MANIFEST_V1_LEN == 340,
    "ReleaseManifestV1 wire length must stay 340 bytes"
);

/// Decodes a canonical 340-byte release manifest from Soroban [`Bytes`].
///
/// # Errors
///
/// Returns [`GuardError::InvalidManifest`] if `manifest_bytes` is not exactly 340 bytes
/// or fails protocol validation.
pub fn decode_manifest(manifest_bytes: &Bytes) -> Result<ReleaseManifestV1, GuardError> {
    if manifest_bytes.len() != RELEASE_MANIFEST_V1_LEN_U32 {
        return Err(GuardError::InvalidManifest);
    }
    let mut buf = [0_u8; RELEASE_MANIFEST_V1_LEN];
    manifest_bytes.copy_into_slice(&mut buf);
    ReleaseManifestV1::decode_bytes(&buf).map_err(|_| GuardError::InvalidManifest)
}

/// Verifies both Ed25519 and Protocol 30 native ML-DSA-65 signatures over `manifest_bytes`.
///
/// Note: Soroban host crypto verification traps if either signature is invalid.
pub fn verify_hybrid_signatures(
    env: &Env,
    policy: &PolicyConfig,
    manifest_bytes: &Bytes,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
) {
    env.crypto()
        .ed25519_verify(&policy.classical_pubkey, manifest_bytes, classical_sig);
    let empty_ctx = Bytes::new(env);
    env.crypto()
        .ml_dsa_65_verify(&policy.pq_pubkey, manifest_bytes, pq_sig, &empty_ctx);
}
