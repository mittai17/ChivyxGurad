//! Shared `no_std` Soroban hybrid policy types, errors, and Protocol 30 ML-DSA-65 verification helpers.

#![no_std]

use chivyxgurad_protocol::{
    Digest32, EvidenceVerdict, KEY_ID_ED25519_DOMAIN_V1, KEY_ID_MLDSA65_DOMAIN_V1,
    KEY_ROTATION_COMMITMENT_DOMAIN_V1, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, OperationKind,
    RELEASE_MANIFEST_V1_LEN, REVIEW_ATTESTATION_DOMAIN_V1, ReleaseManifestV1, SignerRole,
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, Map, Symbol, TryFromVal, Val, Vec, contracterror,
    contracttype, xdr::ToXdr,
};

/// Ledger count in one day (~5 seconds per ledger).
pub const DAY_IN_LEDGERS: u32 = 17_280;

/// Instance and persistent storage TTL extension threshold (30 days).
pub const TTL_BUMP_THRESHOLD: u32 = 30 * DAY_IN_LEDGERS;

/// Instance and persistent storage TTL extension target (120 days).
pub const TTL_BUMP_TO: u32 = 120 * DAY_IN_LEDGERS;

/// Maximum number of pinned independent reviewer keys supported by a policy.
pub const MAX_REVIEWERS: usize = 8;

/// Initial independent reviewer policy passed to the contract initializer.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewerConfig {
    /// Pinned Ed25519 reviewer keys in index order.
    pub pubkeys: Vec<BytesN<32>>,
    /// Number of distinct approvals required.
    pub threshold: u32,
}

/// Proposed replacement hybrid signer set for an authenticated rotation.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationKeys {
    /// Replacement Ed25519 public key.
    pub classical_pubkey: BytesN<32>,
    /// Replacement ML-DSA-65 public key.
    pub pq_pubkey: BytesN<MLDSA65_PUBKEY_LEN>,
    /// New classical signer role code.
    pub classical_role: u32,
    /// New post-quantum signer role code.
    pub pq_role: u32,
}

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
    /// Key rotation commitment, replacement keys, roles, or epoch are invalid.
    InvalidRotation = 14,
    /// Freeze or unfreeze transition is invalid for the current policy state.
    InvalidPolicyTransition = 15,
    /// Independent reviewer configuration or threshold attestations are invalid.
    InvalidReviewerAttestation = 16,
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
    /// Pinned independent reviewer Ed25519 public keys (bounded by [`MAX_REVIEWERS`]).
    pub reviewer_pubkeys: Vec<BytesN<32>>,
    /// Minimum number of distinct independent reviewer attestations required (`0` disables).
    pub reviewer_threshold: u32,
}

/// Decodes current or pre-reviewer Policy storage without changing any hybrid policy fields.
///
/// An exact legacy layout has no reviewer keys or threshold; it defaults to an empty reviewer
/// policy and is rewritten in the current layout only on the next accepted policy mutation.
///
/// # Errors
///
/// Returns [`GuardError::StateMismatch`] on an invalid or partially populated policy map.
pub fn decode_stored_policy(env: &Env, raw: &Val) -> Result<PolicyConfig, GuardError> {
    let mut map =
        Map::<Symbol, Val>::try_from_val(env, raw).map_err(|_| GuardError::StateMismatch)?;
    let keys = Symbol::new(env, "reviewer_pubkeys");
    let threshold = Symbol::new(env, "reviewer_threshold");
    if map.len() == 13 && !map.contains_key(keys.clone()) && !map.contains_key(threshold.clone()) {
        map.set(keys, Vec::<BytesN<32>>::new(env).into_val(env));
        map.set(threshold, 0_u32.into_val(env));
    }
    let mapped: Val = map.into_val(env);
    PolicyConfig::try_from_val(env, &mapped).map_err(|_| GuardError::StateMismatch)
}

/// One independent reviewer Ed25519 attestation over a manifest digest.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewerAttestation {
    /// Zero-based index into [`PolicyConfig::reviewer_pubkeys`].
    pub reviewer_index: u32,
    /// Ed25519 signature over the domain-separated reviewer attestation message.
    pub signature: BytesN<64>,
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

/// Computes the P1 key-rotation commitment binding replacement keys, roles, and new epoch.
pub fn compute_key_rotation_commitment(
    env: &Env,
    new_classical_pubkey: &BytesN<32>,
    new_pq_pubkey: &BytesN<MLDSA65_PUBKEY_LEN>,
    new_classical_role: u32,
    new_pq_role: u32,
    new_policy_epoch: u64,
) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, KEY_ROTATION_COMMITMENT_DOMAIN_V1);
    preimage.append(&Bytes::from_slice(env, &new_classical_pubkey.to_array()));
    preimage.append(&Bytes::from_slice(env, &new_pq_pubkey.to_array()));
    preimage.append(&Bytes::from_slice(env, &new_classical_role.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &new_pq_role.to_be_bytes()));
    preimage.append(&Bytes::from_slice(env, &new_policy_epoch.to_be_bytes()));
    env.crypto().sha256(&preimage).into()
}

/// Computes the domain-separated reviewer attestation message over a manifest digest.
pub fn compute_reviewer_attestation_message(env: &Env, manifest_digest: &BytesN<32>) -> Bytes {
    let mut message = Bytes::from_slice(env, REVIEW_ATTESTATION_DOMAIN_V1);
    message.append(&Bytes::from_slice(env, &manifest_digest.to_array()));
    message
}

/// Validates a reviewer key count and threshold configuration.
///
/// # Errors
///
/// Returns [`GuardError::InvalidReviewerAttestation`] if the key count exceeds
/// [`MAX_REVIEWERS`] or a nonzero threshold exceeds the available reviewer key count.
pub fn validate_reviewer_config(reviewer_count: u32, threshold: u32) -> Result<(), GuardError> {
    if usize::try_from(reviewer_count).map_or(true, |count| count > MAX_REVIEWERS)
        || threshold > reviewer_count
    {
        return Err(GuardError::InvalidReviewerAttestation);
    }
    Ok(())
}

/// Validates bounded, distinct independent reviewer public keys and threshold.
///
/// # Errors
///
/// Returns [`GuardError::InvalidReviewerAttestation`] if the count/threshold is invalid
/// or a reviewer key repeats another reviewer key or the classical approval key.
pub fn validate_reviewer_pubkeys(
    reviewer_pubkeys: &Vec<BytesN<32>>,
    threshold: u32,
    classical_pubkey: &BytesN<32>,
) -> Result<(), GuardError> {
    validate_reviewer_config(reviewer_pubkeys.len(), threshold)?;
    let len = reviewer_pubkeys.len();
    for i in 0..len {
        let left = reviewer_pubkeys
            .get(i)
            .ok_or(GuardError::InvalidReviewerAttestation)?;
        if &left == classical_pubkey {
            return Err(GuardError::InvalidReviewerAttestation);
        }
        for j in (i + 1)..len {
            let right = reviewer_pubkeys
                .get(j)
                .ok_or(GuardError::InvalidReviewerAttestation)?;
            if left == right {
                return Err(GuardError::InvalidReviewerAttestation);
            }
        }
    }
    Ok(())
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

/// Exact XDR length of `ScVal::Address(ScAddress::Contract(ContractId(Hash)))`.
const CONTRACT_ADDRESS_XDR_LEN: u32 = 40;
/// Big-endian XDR prefix for `ScValType::Address` (18) + `ScAddressType::Contract` (1).
const CONTRACT_ADDRESS_XDR_PREFIX: [u8; 8] = [0, 0, 0, 18, 0, 0, 0, 1];

/// Extracts the raw 32-byte contract ID from a Soroban contract [`Address`].
///
/// # Errors
///
/// Returns [`GuardError::TargetMismatch`] if `addr` is not a Stellar contract (`C...`) address.
pub fn extract_contract_id(env: &Env, addr: &Address) -> Result<[u8; 32], GuardError> {
    let xdr = addr.to_xdr(env);
    if xdr.len() != CONTRACT_ADDRESS_XDR_LEN {
        return Err(GuardError::TargetMismatch);
    }
    let mut buf = [0_u8; 40];
    xdr.copy_into_slice(&mut buf);
    if buf[0..8] != CONTRACT_ADDRESS_XDR_PREFIX {
        return Err(GuardError::TargetMismatch);
    }
    let mut contract_id = [0_u8; 32];
    contract_id.copy_from_slice(&buf[8..40]);
    Ok(contract_id)
}

/// Verifies both Ed25519 and Protocol 30 native ML-DSA-65 signatures over `manifest_bytes`.
///
/// # Panics
///
/// Traps in the Soroban host if either the Ed25519 or ML-DSA-65 signature is invalid
/// or malformed.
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

/// Verifies configured independent reviewer threshold attestations over the manifest digest.
///
/// # Errors
///
/// Returns [`GuardError::InvalidReviewerAttestation`] if the configured threshold is invalid,
/// attesting indices are out of range or duplicated, or fewer than `reviewer_threshold`
/// distinct valid attestations are supplied.
///
/// # Panics
///
/// Traps in the Soroban host if an Ed25519 reviewer signature is invalid.
pub fn verify_reviewer_attestations(
    env: &Env,
    policy: &PolicyConfig,
    manifest_bytes: &Bytes,
    attestations: &Vec<ReviewerAttestation>,
) -> Result<(), GuardError> {
    validate_reviewer_pubkeys(
        &policy.reviewer_pubkeys,
        policy.reviewer_threshold,
        &policy.classical_pubkey,
    )?;
    let reviewer_count = policy.reviewer_pubkeys.len();
    if attestations.len() > reviewer_count {
        return Err(GuardError::InvalidReviewerAttestation);
    }
    if policy.reviewer_threshold == 0 && attestations.is_empty() {
        return Ok(());
    }
    let manifest_digest: BytesN<32> = env.crypto().sha256(manifest_bytes).into();
    let message = compute_reviewer_attestation_message(env, &manifest_digest);
    let mut seen = [false; MAX_REVIEWERS];
    let mut valid: u32 = 0;
    for attestation in attestations.iter() {
        let index = attestation.reviewer_index;
        if index >= reviewer_count {
            return Err(GuardError::InvalidReviewerAttestation);
        }
        let slot = usize::try_from(index).map_err(|_| GuardError::InvalidReviewerAttestation)?;
        let seen_slot = seen
            .get_mut(slot)
            .ok_or(GuardError::InvalidReviewerAttestation)?;
        if *seen_slot {
            return Err(GuardError::InvalidReviewerAttestation);
        }
        *seen_slot = true;
        let pubkey = policy
            .reviewer_pubkeys
            .get(index)
            .ok_or(GuardError::InvalidReviewerAttestation)?;
        env.crypto()
            .ed25519_verify(&pubkey, &message, &attestation.signature);
        valid = valid
            .checked_add(1)
            .ok_or(GuardError::InvalidReviewerAttestation)?;
    }
    if valid < policy.reviewer_threshold {
        return Err(GuardError::InvalidReviewerAttestation);
    }
    Ok(())
}

fn verify_common_fields(
    env: &Env,
    policy: &PolicyConfig,
    manifest: &ReleaseManifestV1,
) -> Result<(), GuardError> {
    if manifest.network_id.as_bytes() != &env.ledger().network_id().to_array() {
        return Err(GuardError::NetworkMismatch);
    }
    if manifest.gate_contract_id.as_bytes() != &policy.gate_contract_id.to_array()
        || manifest.target_contract_id.as_bytes() != &policy.target_contract_id.to_array()
    {
        return Err(GuardError::TargetMismatch);
    }
    if policy.policy_epoch == 0 || manifest.policy_epoch != policy.policy_epoch {
        return Err(GuardError::PolicyEpochMismatch);
    }
    let Some(expected_seq) = policy.last_release_seq.checked_add(1) else {
        return Err(GuardError::StaleSequence);
    };
    if manifest.release_seq != expected_seq {
        return Err(GuardError::StaleSequence);
    }
    if manifest.expires_at_ledger < env.ledger().sequence() {
        return Err(GuardError::ExpiredProposal);
    }
    if manifest.verdict != EvidenceVerdict::Passed {
        return Err(GuardError::InvalidVerdict);
    }
    Ok(())
}

fn verify_signer_binding_and_signatures(
    env: &Env,
    policy: &PolicyConfig,
    manifest_bytes: &Bytes,
    manifest: &ReleaseManifestV1,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
    reviewer_attestations: &Vec<ReviewerAttestation>,
) -> Result<(), GuardError> {
    let derived_classical_id = compute_ed25519_key_id(env, &policy.classical_pubkey);
    let derived_pq_id = compute_mldsa65_key_id(env, &policy.pq_pubkey);
    if derived_classical_id != policy.classical_key_id
        || derived_pq_id != policy.pq_key_id
        || manifest.classical_key_id.as_bytes() != &policy.classical_key_id.to_array()
        || u32::from(manifest.classical_role.to_u8()) != policy.classical_role
        || manifest.pq_key_id.as_bytes() != &policy.pq_key_id.to_array()
        || u32::from(manifest.pq_role.to_u8()) != policy.pq_role
    {
        return Err(GuardError::SignerMismatch);
    }
    verify_hybrid_signatures(env, policy, manifest_bytes, classical_sig, pq_sig);
    verify_reviewer_attestations(env, policy, manifest_bytes, reviewer_attestations)
}

fn decode_authorized_manifest(
    env: &Env,
    policy: &PolicyConfig,
    manifest_bytes: &Bytes,
) -> Result<ReleaseManifestV1, GuardError> {
    if policy.frozen {
        match decode_manifest(manifest_bytes) {
            Ok(manifest) if manifest.operation == OperationKind::PolicyUnfreeze => {}
            _ => return Err(GuardError::PolicyFrozen),
        }
    }
    let manifest = decode_manifest(manifest_bytes)?;
    if !matches!(
        manifest.operation,
        OperationKind::ContractUpgrade
            | OperationKind::KeyRotation
            | OperationKind::PolicyFreeze
            | OperationKind::PolicyUnfreeze
    ) {
        return Err(GuardError::UnsupportedOperation);
    }
    verify_common_fields(env, policy, &manifest)?;
    Ok(manifest)
}

fn verify_unchanged_executable_state(
    policy: &PolicyConfig,
    manifest: &ReleaseManifestV1,
) -> Result<(), GuardError> {
    if manifest.expected_prev_wasm_hash.as_bytes() != &policy.current_wasm_hash.to_array()
        || manifest.new_wasm_hash.as_bytes() != &policy.current_wasm_hash.to_array()
        || manifest.target_version != policy.current_version
    {
        return Err(GuardError::StateMismatch);
    }
    Ok(())
}

/// Validates every fail-closed P0 release policy check and hybrid signature, and advances
/// `policy` state in place for an authorized upgrade, freeze, or unfreeze.
///
/// This wrapper uses an empty reviewer attestation vector; policies with a nonzero reviewer
/// threshold require [`verify_and_record_release_with_attestations`].
///
/// # Errors
///
/// Returns a [`GuardError`] if the policy is frozen, manifest decoding fails, any
/// binding/state/sequence/epoch/expiry/verdict/signer/reviewer check fails, or the operation
/// is unsupported. Entrypoints dedicated to one operation must check the returned operation
/// before persisting changes or performing side effects.
///
/// # Panics
///
/// Traps in the Soroban host if either the Ed25519 or ML-DSA-65 signature fails
/// cryptographic verification.
pub fn verify_and_record_release(
    env: &Env,
    policy: &mut PolicyConfig,
    manifest_bytes: &Bytes,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
) -> Result<ReleaseManifestV1, GuardError> {
    let attestations = Vec::new(env);
    verify_and_record_release_with_attestations(
        env,
        policy,
        manifest_bytes,
        classical_sig,
        pq_sig,
        &attestations,
    )
}

/// Validates release, freeze, or unfreeze authorization with optional independent reviewer
/// attestations and advances `policy` state in place.
///
/// Key rotation is handled by [`verify_and_record_key_rotation`].
///
/// # Errors
///
/// Returns a [`GuardError`] for any failed fail-closed policy, state, verdict, signer, or
/// reviewer threshold check.
///
/// # Panics
///
/// Traps in the Soroban host if a hybrid or reviewer signature fails verification.
pub fn verify_and_record_release_with_attestations(
    env: &Env,
    policy: &mut PolicyConfig,
    manifest_bytes: &Bytes,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
    reviewer_attestations: &Vec<ReviewerAttestation>,
) -> Result<ReleaseManifestV1, GuardError> {
    let manifest = decode_authorized_manifest(env, policy, manifest_bytes)?;

    match manifest.operation {
        OperationKind::ContractUpgrade => {
            if manifest.expected_prev_wasm_hash.as_bytes() != &policy.current_wasm_hash.to_array()
                || manifest.target_version <= policy.current_version
            {
                return Err(GuardError::StateMismatch);
            }
            verify_signer_binding_and_signatures(
                env,
                policy,
                manifest_bytes,
                &manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
            )?;
            policy.last_release_seq = manifest.release_seq;
            policy.current_wasm_hash = BytesN::from_array(env, manifest.new_wasm_hash.as_bytes());
            policy.current_version = manifest.target_version;
        }
        OperationKind::PolicyFreeze => {
            if policy.frozen {
                return Err(GuardError::InvalidPolicyTransition);
            }
            verify_unchanged_executable_state(policy, &manifest)?;
            if manifest.report_hash != Digest32::zero()
                || manifest.build_commitment != Digest32::zero()
            {
                return Err(GuardError::InvalidPolicyTransition);
            }
            verify_signer_binding_and_signatures(
                env,
                policy,
                manifest_bytes,
                &manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
            )?;
            let next_epoch = policy
                .policy_epoch
                .checked_add(1)
                .ok_or(GuardError::InvalidPolicyTransition)?;
            policy.last_release_seq = manifest.release_seq;
            policy.policy_epoch = next_epoch;
            policy.frozen = true;
        }
        OperationKind::PolicyUnfreeze => {
            if !policy.frozen {
                return Err(GuardError::InvalidPolicyTransition);
            }
            verify_unchanged_executable_state(policy, &manifest)?;
            if manifest.report_hash != Digest32::zero()
                || manifest.build_commitment != Digest32::zero()
            {
                return Err(GuardError::InvalidPolicyTransition);
            }
            verify_signer_binding_and_signatures(
                env,
                policy,
                manifest_bytes,
                &manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
            )?;
            let next_epoch = policy
                .policy_epoch
                .checked_add(1)
                .ok_or(GuardError::InvalidPolicyTransition)?;
            policy.last_release_seq = manifest.release_seq;
            policy.policy_epoch = next_epoch;
            policy.frozen = false;
        }
        OperationKind::KeyRotation | OperationKind::SpaceEvidence | _ => {
            return Err(GuardError::UnsupportedOperation);
        }
    }
    Ok(manifest)
}

/// Validates an authenticated key rotation/revocation, increments `policy_epoch`, and replaces
/// pinned hybrid keys and roles in `policy`.
///
/// The manifest must be signed by the current pinned hybrid keys (plus reviewer threshold
/// attestations if configured), commit to the replacement keys through
/// `manifest.report_hash == compute_key_rotation_commitment(...)`, keep the executable hash and
/// version unchanged, and advance `release_seq`. Both replacement keys must differ from the old
/// keys, preventing replayed old approvals after rotation.
///
/// # Errors
///
/// Returns [`GuardError::UnsupportedOperation`] if `manifest.operation` is not
/// [`OperationKind::KeyRotation`], [`GuardError::InvalidRotation`] for invalid replacement
/// keys/roles/epoch or commitment, or any policy/signer error from fail-closed checks.
///
/// # Panics
///
/// Traps in the Soroban host if a hybrid or reviewer signature fails verification.
#[expect(
    clippy::too_many_arguments,
    reason = "key rotation requires old signatures, reviewer attestations, and replacement key policy fields"
)]
pub fn verify_and_record_key_rotation(
    env: &Env,
    policy: &mut PolicyConfig,
    manifest_bytes: &Bytes,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
    reviewer_attestations: &Vec<ReviewerAttestation>,
    new_classical_pubkey: &BytesN<32>,
    new_pq_pubkey: &BytesN<MLDSA65_PUBKEY_LEN>,
    new_classical_role: u32,
    new_pq_role: u32,
) -> Result<ReleaseManifestV1, GuardError> {
    let manifest = decode_authorized_manifest(env, policy, manifest_bytes)?;
    if manifest.operation != OperationKind::KeyRotation {
        return Err(GuardError::UnsupportedOperation);
    }
    verify_unchanged_executable_state(policy, &manifest)?;
    if manifest.build_commitment != Digest32::zero()
        || role_is_invalid(new_classical_role)
        || role_is_invalid(new_pq_role)
    {
        return Err(GuardError::InvalidRotation);
    }
    validate_reviewer_pubkeys(
        &policy.reviewer_pubkeys,
        policy.reviewer_threshold,
        new_classical_pubkey,
    )?;
    let new_classical_key_id = compute_ed25519_key_id(env, new_classical_pubkey);
    let new_pq_key_id = compute_mldsa65_key_id(env, new_pq_pubkey);
    if new_classical_key_id == policy.classical_key_id || new_pq_key_id == policy.pq_key_id {
        return Err(GuardError::InvalidRotation);
    }
    let new_policy_epoch = policy
        .policy_epoch
        .checked_add(1)
        .ok_or(GuardError::InvalidRotation)?;
    let expected_commitment = compute_key_rotation_commitment(
        env,
        new_classical_pubkey,
        new_pq_pubkey,
        new_classical_role,
        new_pq_role,
        new_policy_epoch,
    );
    if manifest.report_hash.as_bytes() != &expected_commitment.to_array() {
        return Err(GuardError::InvalidRotation);
    }

    verify_signer_binding_and_signatures(
        env,
        policy,
        manifest_bytes,
        &manifest,
        classical_sig,
        pq_sig,
        reviewer_attestations,
    )?;

    policy.classical_pubkey = new_classical_pubkey.clone();
    policy.classical_key_id = new_classical_key_id;
    policy.classical_role = new_classical_role;
    policy.pq_pubkey = new_pq_pubkey.clone();
    policy.pq_key_id = new_pq_key_id;
    policy.pq_role = new_pq_role;
    policy.policy_epoch = new_policy_epoch;
    policy.last_release_seq = manifest.release_seq;
    Ok(manifest)
}

fn role_is_invalid(role_code: u32) -> bool {
    let Ok(role_byte) = u8::try_from(role_code) else {
        return true;
    };
    SignerRole::try_from(role_byte).is_err()
}

/// Constructs a bounded [`ReleaseReceipt`] from a verified canonical manifest.
pub fn build_release_receipt(
    env: &Env,
    manifest_bytes: &Bytes,
    manifest: &ReleaseManifestV1,
) -> ReleaseReceipt {
    ReleaseReceipt {
        release_seq: manifest.release_seq,
        policy_epoch: manifest.policy_epoch,
        manifest_digest: env.crypto().sha256(manifest_bytes).into(),
        new_wasm_hash: BytesN::from_array(env, manifest.new_wasm_hash.as_bytes()),
        report_hash: BytesN::from_array(env, manifest.report_hash.as_bytes()),
        target_version: manifest.target_version,
        executed_at_ledger: env.ledger().sequence(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chivyxgurad_protocol::{
        ContractId32, Digest32, KeyId, NetworkId32, RELEASE_DOMAIN_V1, SignerRole,
    };
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use ml_dsa::{Keypair as _, MlDsa65, SigningKey as MlSigningKey, signature::Signer as _};
    use sha2::{Digest, Sha256};
    use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger as _};

    fn test_env() -> Env {
        Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }

    struct TestFixture {
        env: Env,
        ed_sk: EdSigningKey,
        ml_sk: MlSigningKey<MlDsa65>,
        policy: PolicyConfig,
        manifest: ReleaseManifestV1,
    }

    fn deterministic_fixture() -> TestFixture {
        let env = test_env();
        env.ledger().set_sequence_number(100);

        let ed_seed = [0x17_u8; 32];
        let ed_signing = EdSigningKey::from_bytes(&ed_seed);
        let ed_pk_bytes = ed_signing.verifying_key().to_bytes();

        let ml_seed: ml_dsa::Seed = [0x29_u8; 32].into();
        let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = ml_signing.verifying_key().encode().into();

        let ed_pubkey = BytesN::from_array(&env, &ed_pk_bytes);
        let ml_pubkey = BytesN::from_array(&env, &ml_pk_bytes);
        let classical_key_id = compute_ed25519_key_id(&env, &ed_pubkey);
        let pq_key_id = compute_mldsa65_key_id(&env, &ml_pubkey);

        let gate_addr = Address::generate(&env);
        let target_addr = Address::generate(&env);
        let gate_id = extract_contract_id(&env, &gate_addr).expect("contract address");
        let target_id = extract_contract_id(&env, &target_addr).expect("contract address");

        let prev_wasm = [0xAA_u8; 32];
        let new_wasm = [0xBB_u8; 32];

        let policy = PolicyConfig {
            gate_contract_id: BytesN::from_array(&env, &gate_id),
            target_contract_id: BytesN::from_array(&env, &target_id),
            classical_pubkey: ed_pubkey,
            classical_key_id: classical_key_id.clone(),
            classical_role: u32::from(SignerRole::Maintainer.to_u8()),
            pq_pubkey: ml_pubkey,
            pq_key_id: pq_key_id.clone(),
            pq_role: u32::from(SignerRole::SecurityReviewer.to_u8()),
            policy_epoch: 1,
            last_release_seq: 0,
            current_wasm_hash: BytesN::from_array(&env, &prev_wasm),
            current_version: 1,
            frozen: false,
            reviewer_pubkeys: Vec::new(&env),
            reviewer_threshold: 0,
        };

        let manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: NetworkId32(env.ledger().network_id().to_array()),
            gate_contract_id: ContractId32(gate_id),
            target_contract_id: ContractId32(target_id),
            expected_prev_wasm_hash: Digest32(prev_wasm),
            new_wasm_hash: Digest32(new_wasm),
            target_version: 2,
            report_hash: Digest32([0xCC; 32]),
            build_commitment: Digest32([0xDD; 32]),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 500,
            classical_key_id: KeyId(classical_key_id.to_array()),
            pq_key_id: KeyId(pq_key_id.to_array()),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };

        TestFixture {
            env,
            ed_sk: ed_signing,
            ml_sk: ml_signing,
            policy,
            manifest,
        }
    }

    fn sign_manifest(
        fixture: &TestFixture,
        manifest: &ReleaseManifestV1,
    ) -> (Bytes, BytesN<64>, BytesN<MLDSA65_SIG_LEN>) {
        let raw = manifest.encode_bytes();
        let ed_sig = fixture.ed_sk.sign(&raw).to_bytes();
        let ml_sig: [u8; MLDSA65_SIG_LEN] = fixture.ml_sk.sign(&raw).encode().into();
        (
            Bytes::from_slice(&fixture.env, &raw),
            BytesN::from_array(&fixture.env, &ed_sig),
            BytesN::from_array(&fixture.env, &ml_sig),
        )
    }

    #[test]
    fn key_id_matches_offchain_sha256_domain_separation() {
        let fixture = deterministic_fixture();
        let mut ed_hasher = Sha256::new();
        ed_hasher.update(KEY_ID_ED25519_DOMAIN_V1);
        ed_hasher.update(fixture.ed_sk.verifying_key().to_bytes());
        let expected_ed: [u8; 32] = ed_hasher.finalize().into();
        assert_eq!(
            fixture.policy.classical_key_id.to_array(),
            expected_ed,
            "Ed25519 KeyId must match SHA-256(domain || pubkey)"
        );

        let mut ml_hasher = Sha256::new();
        ml_hasher.update(KEY_ID_MLDSA65_DOMAIN_V1);
        ml_hasher.update(fixture.policy.pq_pubkey.to_array());
        let expected_ml: [u8; 32] = ml_hasher.finalize().into();
        assert_eq!(
            fixture.policy.pq_key_id.to_array(),
            expected_ml,
            "ML-DSA-65 KeyId must match SHA-256(domain || pubkey)"
        );
    }

    #[test]
    fn extract_contract_id_rejects_account_address() {
        let env = test_env();
        let account = Address::from_str(
            &env,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        );
        assert_eq!(
            extract_contract_id(&env, &account),
            Err(GuardError::TargetMismatch),
            "classic account address must not be treated as contract ID"
        );
    }

    #[test]
    fn valid_hybrid_release_succeeds_and_advances_policy() {
        let mut fixture = deterministic_fixture();
        let (manifest_bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);

        let decoded = verify_and_record_release(
            &fixture.env,
            &mut fixture.policy,
            &manifest_bytes,
            &ed_sig,
            &ml_sig,
        )
        .expect("valid hybrid release must pass");

        assert_eq!(decoded, fixture.manifest);
        assert_eq!(fixture.policy.last_release_seq, 1);
        assert_eq!(fixture.policy.current_version, 2);
        assert_eq!(
            fixture.policy.current_wasm_hash.to_array(),
            *fixture.manifest.new_wasm_hash.as_bytes()
        );

        let receipt = build_release_receipt(&fixture.env, &manifest_bytes, &decoded);
        assert_eq!(receipt.release_seq, 1);
        assert_eq!(receipt.executed_at_ledger, 100);
        assert_eq!(receipt.target_version, 2);
    }

    #[test]
    fn reject_invalid_manifest_length_and_domain() {
        let mut fixture = deterministic_fixture();
        let (manifest_bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);

        let short = manifest_bytes.slice(0..339);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &short, &ed_sig, &ml_sig),
            Err(GuardError::InvalidManifest)
        );

        let mut bad_domain = fixture.manifest.encode_bytes();
        assert_eq!(&bad_domain[0..22], RELEASE_DOMAIN_V1);
        bad_domain[0] = b'Z';
        let bad_bytes = Bytes::from_slice(&fixture.env, &bad_domain);
        assert_eq!(
            verify_and_record_release(
                &fixture.env,
                &mut fixture.policy,
                &bad_bytes,
                &ed_sig,
                &ml_sig
            ),
            Err(GuardError::InvalidManifest)
        );
    }

    #[test]
    fn reject_frozen_policy_and_wrong_operation() {
        let mut fixture = deterministic_fixture();
        let (manifest_bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);

        fixture.policy.frozen = true;
        assert_eq!(
            verify_and_record_release(
                &fixture.env,
                &mut fixture.policy,
                &manifest_bytes,
                &ed_sig,
                &ml_sig
            ),
            Err(GuardError::PolicyFrozen)
        );
        fixture.policy.frozen = false;

        let mut key_rot = fixture.manifest;
        key_rot.operation = OperationKind::KeyRotation;
        let (rot_bytes, rot_ed, rot_ml) = sign_manifest(&fixture, &key_rot);
        assert_eq!(
            verify_and_record_release(
                &fixture.env,
                &mut fixture.policy,
                &rot_bytes,
                &rot_ed,
                &rot_ml
            ),
            Err(GuardError::UnsupportedOperation)
        );
    }

    #[test]
    fn reject_network_target_epoch_seq_expiry_state_verdict_signer() {
        let mut fixture = deterministic_fixture();

        // Wrong network ID
        let mut bad_net = fixture.manifest;
        bad_net.network_id = NetworkId32([0x01; 32]);
        let (b, es, ms) = sign_manifest(&fixture, &bad_net);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::NetworkMismatch)
        );

        // Wrong target contract ID
        let mut bad_target = fixture.manifest;
        bad_target.target_contract_id = ContractId32([0x02; 32]);
        let (b, es, ms) = sign_manifest(&fixture, &bad_target);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::TargetMismatch)
        );

        // Wrong gate contract ID
        let mut bad_gate = fixture.manifest;
        bad_gate.gate_contract_id = ContractId32([0x03; 32]);
        let (b, es, ms) = sign_manifest(&fixture, &bad_gate);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::TargetMismatch)
        );

        // Wrong policy epoch
        let mut bad_epoch = fixture.manifest;
        bad_epoch.policy_epoch = 2;
        let (b, es, ms) = sign_manifest(&fixture, &bad_epoch);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::PolicyEpochMismatch)
        );

        // Stale / skipped release sequence
        let mut bad_seq = fixture.manifest;
        bad_seq.release_seq = 2;
        let (b, es, ms) = sign_manifest(&fixture, &bad_seq);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::StaleSequence)
        );

        // Expired proposal
        let mut expired = fixture.manifest;
        expired.expires_at_ledger = 99;
        let (b, es, ms) = sign_manifest(&fixture, &expired);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::ExpiredProposal)
        );

        // Wrong previous WASM hash
        let mut bad_prev = fixture.manifest;
        bad_prev.expected_prev_wasm_hash = Digest32([0xEE; 32]);
        let (b, es, ms) = sign_manifest(&fixture, &bad_prev);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::StateMismatch)
        );

        // Non-increasing target version
        let mut bad_ver = fixture.manifest;
        bad_ver.target_version = 1;
        let (b, es, ms) = sign_manifest(&fixture, &bad_ver);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::StateMismatch)
        );

        // Non-Passed verdicts fail closed
        for verdict in [
            EvidenceVerdict::PassedWithWarnings,
            EvidenceVerdict::Failed,
            EvidenceVerdict::Incomplete,
        ] {
            let mut bad_verdict = fixture.manifest;
            bad_verdict.verdict = verdict;
            let (b, es, ms) = sign_manifest(&fixture, &bad_verdict);
            assert_eq!(
                verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
                Err(GuardError::InvalidVerdict)
            );
        }

        // Wrong signer KeyId / role
        let mut bad_signer = fixture.manifest;
        bad_signer.pq_role = SignerRole::Governance;
        let (b, es, ms) = sign_manifest(&fixture, &bad_signer);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &b, &es, &ms),
            Err(GuardError::SignerMismatch)
        );
    }

    #[test]
    #[should_panic(expected = "Error(Crypto, InvalidInput)")]
    fn bad_ed25519_signature_traps_fail_closed() {
        let mut fixture = deterministic_fixture();
        let (manifest_bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);
        let mut corrupted = ed_sig.to_array();
        corrupted[0] ^= 0xFF;
        let bad_ed = BytesN::from_array(&fixture.env, &corrupted);
        let _ = verify_and_record_release(
            &fixture.env,
            &mut fixture.policy,
            &manifest_bytes,
            &bad_ed,
            &ml_sig,
        );
    }

    #[test]
    #[should_panic(expected = "Error(Crypto, InvalidInput)")]
    fn bad_mldsa65_signature_traps_fail_closed() {
        let mut fixture = deterministic_fixture();
        let (manifest_bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);
        let mut corrupted = ml_sig.to_array();
        corrupted[0] ^= 0xFF;
        let bad_ml = BytesN::from_array(&fixture.env, &corrupted);
        let _ = verify_and_record_release(
            &fixture.env,
            &mut fixture.policy,
            &manifest_bytes,
            &ed_sig,
            &bad_ml,
        );
    }

    #[test]
    #[should_panic(expected = "Error(Crypto, InvalidInput)")]
    fn mldsa65_non_empty_context_signature_traps_fail_closed() {
        let mut fixture = deterministic_fixture();
        let raw = fixture.manifest.encode_bytes();
        let ed_sig = BytesN::from_array(&fixture.env, &fixture.ed_sk.sign(&raw).to_bytes());
        let wrong_ctx_sig: [u8; MLDSA65_SIG_LEN] = fixture
            .ml_sk
            .expanded_key()
            .sign_deterministic(&raw, b"wrong-context")
            .expect("deterministic signing with context")
            .encode()
            .into();
        let bad_ml = BytesN::from_array(&fixture.env, &wrong_ctx_sig);
        let manifest_bytes = Bytes::from_slice(&fixture.env, &raw);
        let _ = verify_and_record_release(
            &fixture.env,
            &mut fixture.policy,
            &manifest_bytes,
            &ed_sig,
            &bad_ml,
        );
    }

    fn sign_with_reviewer(
        env: &Env,
        key: &EdSigningKey,
        manifest: &ReleaseManifestV1,
    ) -> ReviewerAttestation {
        let raw = manifest.encode_bytes();
        let digest: [u8; 32] = Sha256::digest(raw).into();
        let mut message = [0_u8; 33 + 32];
        message[..33].copy_from_slice(REVIEW_ATTESTATION_DOMAIN_V1);
        message[33..].copy_from_slice(&digest);
        let sig = key.sign(&message).to_bytes();
        ReviewerAttestation {
            reviewer_index: 0,
            signature: BytesN::from_array(env, &sig),
        }
    }

    #[test]
    fn freeze_and_unfreeze_under_hybrid_control_increment_epoch() {
        let mut fixture = deterministic_fixture();
        let prev_wasm = fixture.policy.current_wasm_hash.to_array();
        let freeze = ReleaseManifestV1 {
            operation: OperationKind::PolicyFreeze,
            expected_prev_wasm_hash: Digest32(prev_wasm),
            new_wasm_hash: Digest32(prev_wasm),
            target_version: 1,
            report_hash: Digest32::zero(),
            build_commitment: Digest32::zero(),
            ..fixture.manifest
        };
        let (bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &freeze);
        let decoded =
            verify_and_record_release(&fixture.env, &mut fixture.policy, &bytes, &ed_sig, &ml_sig)
                .expect("hybrid-signed freeze must pass");
        assert_eq!(decoded, freeze);
        assert!(fixture.policy.frozen);
        assert_eq!(fixture.policy.policy_epoch, 2);
        assert_eq!(fixture.policy.last_release_seq, 1);

        // An upgrade while frozen fails closed with PolicyFrozen.
        let upgrade = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            policy_epoch: 2,
            release_seq: 2,
            ..fixture.manifest
        };
        let (u_bytes, u_ed, u_ml) = sign_manifest(&fixture, &upgrade);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &u_bytes, &u_ed, &u_ml),
            Err(GuardError::PolicyFrozen)
        );

        let unfreeze = ReleaseManifestV1 {
            operation: OperationKind::PolicyUnfreeze,
            policy_epoch: 2,
            release_seq: 2,
            expires_at_ledger: 500,
            ..freeze
        };
        let (x_bytes, x_ed, x_ml) = sign_manifest(&fixture, &unfreeze);
        verify_and_record_release(&fixture.env, &mut fixture.policy, &x_bytes, &x_ed, &x_ml)
            .expect("hybrid-signed unfreeze must pass while frozen");
        assert!(!fixture.policy.frozen);
        assert_eq!(fixture.policy.policy_epoch, 3);
        assert_eq!(fixture.policy.last_release_seq, 2);

        // Unfreeze while not frozen fails closed and leaves state unchanged.
        let again = ReleaseManifestV1 {
            policy_epoch: 3,
            release_seq: 3,
            expires_at_ledger: 500,
            ..unfreeze
        };
        let (a_bytes, a_ed, a_ml) = sign_manifest(&fixture, &again);
        assert_eq!(
            verify_and_record_release(&fixture.env, &mut fixture.policy, &a_bytes, &a_ed, &a_ml),
            Err(GuardError::InvalidPolicyTransition)
        );
        assert!(!fixture.policy.frozen);
        assert_eq!(fixture.policy.policy_epoch, 3);
    }

    #[test]
    fn authenticated_key_rotation_increments_epoch_and_revokes_old_keys() {
        let mut fixture = deterministic_fixture();
        let old_ed = fixture.policy.classical_key_id.clone();
        let old_pq = fixture.policy.pq_key_id.clone();

        let classical_signer = EdSigningKey::from_bytes(&[0x71_u8; 32]);
        let new_ed_pk =
            BytesN::from_array(&fixture.env, &classical_signer.verifying_key().to_bytes());
        let quantum_signer = MlSigningKey::<MlDsa65>::from_seed(&[0x92_u8; 32].into());
        let new_ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] =
            quantum_signer.verifying_key().encode().into();
        let new_ml_pk = BytesN::from_array(&fixture.env, &new_ml_pk_bytes);

        let next_epoch = fixture.policy.policy_epoch + 1;
        let commitment = compute_key_rotation_commitment(
            &fixture.env,
            &new_ed_pk,
            &new_ml_pk,
            u32::from(SignerRole::Maintainer.to_u8()),
            u32::from(SignerRole::SecurityReviewer.to_u8()),
            next_epoch,
        );
        let rotation = ReleaseManifestV1 {
            operation: OperationKind::KeyRotation,
            expected_prev_wasm_hash: Digest32(fixture.policy.current_wasm_hash.to_array()),
            new_wasm_hash: Digest32(fixture.policy.current_wasm_hash.to_array()),
            target_version: fixture.policy.current_version,
            report_hash: Digest32(commitment.to_array()),
            build_commitment: Digest32::zero(),
            ..fixture.manifest
        };
        let (bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &rotation);
        let empty_attestations = Vec::new(&fixture.env);

        // Wrong commitment fails closed with state unchanged.
        let mut bad_rotation = rotation;
        bad_rotation.report_hash = Digest32([0xEE; 32]);
        let (b_bytes, b_ed, b_ml) = sign_manifest(&fixture, &bad_rotation);
        assert_eq!(
            verify_and_record_key_rotation(
                &fixture.env,
                &mut fixture.policy,
                &b_bytes,
                &b_ed,
                &b_ml,
                &empty_attestations,
                &new_ed_pk,
                &new_ml_pk,
                1,
                2,
            ),
            Err(GuardError::InvalidRotation)
        );
        assert_eq!(fixture.policy.classical_key_id, old_ed);

        verify_and_record_key_rotation(
            &fixture.env,
            &mut fixture.policy,
            &bytes,
            &ed_sig,
            &ml_sig,
            &empty_attestations,
            &new_ed_pk,
            &new_ml_pk,
            1,
            2,
        )
        .expect("authenticated rotation must pass");
        assert_eq!(fixture.policy.policy_epoch, next_epoch);
        assert_eq!(fixture.policy.last_release_seq, 1);
        let expected_new_ed_id = compute_ed25519_key_id(&fixture.env, &new_ed_pk);
        let expected_new_pq_id = compute_mldsa65_key_id(&fixture.env, &new_ml_pk);
        assert_ne!(fixture.policy.classical_key_id, old_ed);
        assert_ne!(fixture.policy.pq_key_id, old_pq);
        assert_eq!(fixture.policy.classical_key_id, expected_new_ed_id);
        assert_eq!(fixture.policy.pq_key_id, expected_new_pq_id);

        // Replayed old-epoch approval with old keys is rejected.
        let replay =
            verify_and_record_release(&fixture.env, &mut fixture.policy, &bytes, &ed_sig, &ml_sig);
        assert_eq!(replay, Err(GuardError::PolicyEpochMismatch));

        // Rotating both keys onto themselves is rejected.
        let mut self_rotation = rotation;
        let new_epoch = fixture.policy.policy_epoch + 1;
        let self_commitment =
            compute_key_rotation_commitment(&fixture.env, &new_ed_pk, &new_ml_pk, 1, 2, new_epoch);
        self_rotation.policy_epoch = fixture.policy.policy_epoch;
        self_rotation.release_seq = 2;
        self_rotation.report_hash = Digest32(self_commitment.to_array());
        let raw = self_rotation.encode_bytes();
        let self_ed = BytesN::from_array(&fixture.env, &classical_signer.sign(&raw).to_bytes());
        let self_ml: [u8; MLDSA65_SIG_LEN] = quantum_signer.sign(&raw).encode().into();
        let self_ml = BytesN::from_array(&fixture.env, &self_ml);
        let self_bytes = Bytes::from_slice(&fixture.env, &raw);
        assert_eq!(
            verify_and_record_key_rotation(
                &fixture.env,
                &mut fixture.policy,
                &self_bytes,
                &self_ed,
                &self_ml,
                &empty_attestations,
                &new_ed_pk,
                &new_ml_pk,
                1,
                2,
            ),
            Err(GuardError::InvalidRotation)
        );
    }

    #[test]
    fn reviewer_threshold_requires_distinct_independent_attestations() {
        let mut fixture = deterministic_fixture();
        let reviewer_a = EdSigningKey::from_bytes(&[0xA1_u8; 32]);
        let reviewer_b = EdSigningKey::from_bytes(&[0xB2_u8; 32]);
        fixture
            .policy
            .reviewer_pubkeys
            .push_back(BytesN::from_array(
                &fixture.env,
                &reviewer_a.verifying_key().to_bytes(),
            ));
        fixture
            .policy
            .reviewer_pubkeys
            .push_back(BytesN::from_array(
                &fixture.env,
                &reviewer_b.verifying_key().to_bytes(),
            ));
        fixture.policy.reviewer_threshold = 2;

        let (bytes, ed_sig, ml_sig) = sign_manifest(&fixture, &fixture.manifest);
        let none = Vec::new(&fixture.env);
        assert_eq!(
            verify_and_record_release_with_attestations(
                &fixture.env,
                &mut fixture.policy,
                &bytes,
                &ed_sig,
                &ml_sig,
                &none,
            ),
            Err(GuardError::InvalidReviewerAttestation)
        );

        let one = sign_with_reviewer(&fixture.env, &reviewer_a, &fixture.manifest);
        let mut only_one = Vec::new(&fixture.env);
        only_one.push_back(one.clone());
        assert_eq!(
            verify_and_record_release_with_attestations(
                &fixture.env,
                &mut fixture.policy,
                &bytes,
                &ed_sig,
                &ml_sig,
                &only_one,
            ),
            Err(GuardError::InvalidReviewerAttestation)
        );

        // Duplicate reviewer key configuration is rejected.
        let dup = fixture.policy.reviewer_pubkeys.get(0).expect("first key");
        let mut duplicated = Vec::new(&fixture.env);
        duplicated.push_back(dup.clone());
        duplicated.push_back(dup);
        assert_eq!(
            validate_reviewer_pubkeys(&duplicated, 1, &fixture.policy.classical_pubkey),
            Err(GuardError::InvalidReviewerAttestation)
        );

        // Duplicate index never counts twice even with two signatures.
        let mut duplicated = Vec::new(&fixture.env);
        duplicated.push_back(one.clone());
        duplicated.push_back(one);
        assert_eq!(
            verify_and_record_release_with_attestations(
                &fixture.env,
                &mut fixture.policy,
                &bytes,
                &ed_sig,
                &ml_sig,
                &duplicated,
            ),
            Err(GuardError::InvalidReviewerAttestation)
        );

        let second_a = sign_with_reviewer(&fixture.env, &reviewer_b, &fixture.manifest);
        let second_b = ReviewerAttestation {
            reviewer_index: 1,
            signature: second_a.signature,
        };
        let first = sign_with_reviewer(&fixture.env, &reviewer_a, &fixture.manifest);
        let mut threshold_met = Vec::new(&fixture.env);
        threshold_met.push_back(first);
        threshold_met.push_back(second_b);
        verify_and_record_release_with_attestations(
            &fixture.env,
            &mut fixture.policy,
            &bytes,
            &ed_sig,
            &ml_sig,
            &threshold_met,
        )
        .expect("two distinct reviewer attestations must satisfy threshold 2");
        assert_eq!(fixture.policy.last_release_seq, 1);
    }
    #[test]
    fn policy_domain_vectors_match_offchain_fixture() {
        let env = test_env();
        let mut expected =
            include_str!("../../../fixtures/test-vectors/policy_v1_golden.txt").lines();
        let ed = BytesN::from_array(
            &env,
            include_bytes!("../../../fixtures/test-vectors/golden_ed25519_pk.bin"),
        );
        let pq = BytesN::from_array(
            &env,
            include_bytes!("../../../fixtures/test-vectors/golden_mldsa65_pk.bin"),
        );
        let manifest = Bytes::from_slice(
            &env,
            include_bytes!("../../../fixtures/test-vectors/golden_manifest.bin"),
        );
        let commitment = compute_key_rotation_commitment(&env, &ed, &pq, 1, 2, 2);
        let digest = env.crypto().sha256(&manifest).into();
        let mut review_message = [0_u8; 65];
        compute_reviewer_attestation_message(&env, &digest).copy_into_slice(&mut review_message);
        for bytes in [commitment.to_array().as_slice(), review_message.as_slice()] {
            let line = expected.next().expect("golden hex line");
            let alphabet = b"0123456789abcdef";
            assert!(
                bytes
                    .iter()
                    .flat_map(|byte| [
                        alphabet[usize::from(byte >> 4)],
                        alphabet[usize::from(byte & 15)],
                    ])
                    .eq(line.bytes()),
                "native policy domain bytes differ from the golden vector"
            );
        }
    }
}
