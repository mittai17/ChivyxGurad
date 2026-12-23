//! Self-upgrading Soroban demo fixture enforcing hybrid Ed25519 + ML-DSA-65 release authorization.

#![no_std]

use chivyxgurad_guard_interface::{
    GuardError, PolicyConfig, ReleaseReceipt, ReviewerAttestation, TTL_BUMP_THRESHOLD, TTL_BUMP_TO,
    build_release_receipt, compute_ed25519_key_id, compute_mldsa65_key_id, extract_contract_id,
    validate_reviewer_pubkeys, verify_and_record_key_rotation,
    verify_and_record_release_with_attestations,
};
use chivyxgurad_protocol::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, SignerRole};
use soroban_sdk::{
    Address, Bytes, BytesN, ContractExecutable, Env, Vec, contract, contractevent, contractimpl,
    contracttype,
};

/// Storage keys for [`DemoTargetContract`].
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DataKey {
    /// Persisted policy configuration.
    Policy,
    /// Persisted application counter (must survive safe upgrades).
    Counter,
    /// Release receipt keyed by `release_seq`.
    Receipt(u64),
}

#[expect(
    missing_docs,
    reason = "soroban_sdk #[contract], #[contractevent], and #[contractimpl] generate undocumented items"
)]
mod contract_entrypoint {
    use chivyxgurad_guard_interface::{ReviewerConfig, RotationKeys, decode_stored_policy};

    use super::{
        Address, Bytes, BytesN, ContractExecutable, DataKey, Env, GuardError, MLDSA65_PUBKEY_LEN,
        MLDSA65_SIG_LEN, PolicyConfig, ReleaseReceipt, ReviewerAttestation, SignerRole,
        TTL_BUMP_THRESHOLD, TTL_BUMP_TO, Vec, build_release_receipt, compute_ed25519_key_id,
        compute_mldsa65_key_id, contract, contractevent, contractimpl, extract_contract_id,
        validate_reviewer_pubkeys, verify_and_record_key_rotation,
        verify_and_record_release_with_attestations,
    };

    /// Event emitted when the contract policy is initialized.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct PolicyInitialized {
        /// Initialized contract version.
        pub initial_version: u32,
        /// Initial WASM hash recorded in policy.
        pub initial_wasm_hash: BytesN<32>,
        /// Pinned Ed25519 key identifier.
        pub classical_key_id: BytesN<32>,
        /// Pinned ML-DSA-65 key identifier.
        pub pq_key_id: BytesN<32>,
    }

    /// Event emitted when a hybrid-signed upgrade is authorized and executed.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ReleaseExecuted {
        /// Monotonic release sequence.
        #[topic]
        pub release_seq: u64,
        /// Active policy epoch.
        pub policy_epoch: u64,
        /// Target contract version activated.
        pub target_version: u32,
        /// Approved candidate WASM SHA-256 digest.
        pub new_wasm_hash: BytesN<32>,
        /// SHA-256 digest of the canonical 340-byte manifest.
        pub manifest_digest: BytesN<32>,
    }

    /// Event emitted when the hybrid policy is frozen or unfrozen.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct PolicyTransitioned {
        /// Monotonic release sequence.
        #[topic]
        pub release_seq: u64,
        /// Active policy epoch after the transition.
        pub policy_epoch: u64,
        /// `3` for freeze, `4` for unfreeze.
        pub operation_code: u32,
        /// Freeze state after the transition.
        pub frozen: bool,
    }

    /// Event emitted when authenticated hybrid key rotation replaces pinned keys.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct KeysRotated {
        /// Monotonic release sequence.
        #[topic]
        pub release_seq: u64,
        /// Active policy epoch after rotation.
        pub policy_epoch: u64,
        /// Replacement Ed25519 key identifier.
        pub classical_key_id: BytesN<32>,
        /// Replacement ML-DSA-65 key identifier.
        pub pq_key_id: BytesN<32>,
    }

    /// Self-upgrading Soroban fixture contract for ChivyxGurad P0/P1 demonstrations.
    #[contract]
    #[derive(Debug)]
    pub struct DemoTargetContract;

    #[contractimpl]
    impl DemoTargetContract {
        /// Initializes the one-time hybrid release policy with no reviewer threshold.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::AlreadyInitialized`] if the policy is already set, or
        /// [`GuardError::TargetMismatch`] if the current address cannot be decoded as a
        /// contract ID.
        pub fn initialize(
            env: &Env,
            admin_ed25519: BytesN<32>,
            admin_mldsa65: BytesN<MLDSA65_PUBKEY_LEN>,
            initial_wasm_hash: BytesN<32>,
            initial_version: u32,
        ) -> Result<(), GuardError> {
            Self::initialize_with_reviewers(
                env,
                admin_ed25519,
                admin_mldsa65,
                initial_wasm_hash,
                initial_version,
                ReviewerConfig {
                    pubkeys: Vec::new(env),
                    threshold: 0,
                },
            )
        }

        /// Initializes the one-time hybrid release policy with independent reviewer keys.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::AlreadyInitialized`], [`GuardError::TargetMismatch`], or
        /// [`GuardError::InvalidReviewerAttestation`] for invalid reviewer configuration.
        pub fn initialize_with_reviewers(
            env: &Env,
            admin_ed25519: BytesN<32>,
            admin_mldsa65: BytesN<MLDSA65_PUBKEY_LEN>,
            initial_wasm_hash: BytesN<32>,
            initial_version: u32,
            reviewers: ReviewerConfig,
        ) -> Result<(), GuardError> {
            if env.storage().instance().has(&DataKey::Policy) {
                return Err(GuardError::AlreadyInitialized);
            }
            validate_reviewer_pubkeys(&reviewers.pubkeys, reviewers.threshold, &admin_ed25519)?;

            let self_id = extract_contract_id(env, &env.current_contract_address())?;
            let self_bytes = BytesN::from_array(env, &self_id);
            let classical_key_id = compute_ed25519_key_id(env, &admin_ed25519);
            let pq_key_id = compute_mldsa65_key_id(env, &admin_mldsa65);

            let policy = PolicyConfig {
                gate_contract_id: self_bytes.clone(),
                target_contract_id: self_bytes,
                classical_pubkey: admin_ed25519,
                classical_key_id: classical_key_id.clone(),
                classical_role: u32::from(SignerRole::Maintainer.to_u8()),
                pq_pubkey: admin_mldsa65,
                pq_key_id: pq_key_id.clone(),
                pq_role: u32::from(SignerRole::SecurityReviewer.to_u8()),
                policy_epoch: 1,
                last_release_seq: 0,
                current_wasm_hash: initial_wasm_hash.clone(),
                current_version: initial_version,
                frozen: false,
                reviewer_pubkeys: reviewers.pubkeys,
                reviewer_threshold: reviewers.threshold,
            };

            env.storage().instance().set(&DataKey::Policy, &policy);
            if !env.storage().instance().has(&DataKey::Counter) {
                env.storage().instance().set(&DataKey::Counter, &0_u64);
            }
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            PolicyInitialized {
                initial_version,
                initial_wasm_hash,
                classical_key_id,
                pq_key_id,
            }
            .publish(env);

            Ok(())
        }

        /// Increments the persisted counter by 1 for an authenticated `caller`.
        ///
        /// Under the `buggy-v2` feature (without `corrected-v2`), this intentionally omits
        /// `caller.require_auth()` and increments by 2 to provide a deterministic differential
        /// testing regression.
        ///
        /// # Panics
        ///
        /// Panics if `caller` fails authorization (V1 / `corrected-v2`) or the counter
        /// overflows `u64::MAX`.
        pub fn increment(env: &Env, caller: &Address) -> u64 {
            #[cfg(all(
                feature = "buggy-v2",
                not(any(feature = "corrected-v2", feature = "corrected-v3"))
            ))]
            {
                let _ = caller;
                let current: u64 = env.storage().instance().get(&DataKey::Counter).unwrap_or(0);
                let next = current.checked_add(2).expect("counter overflow");
                env.storage().instance().set(&DataKey::Counter, &next);
                env.storage()
                    .instance()
                    .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);
                next
            }
            #[cfg(not(all(
                feature = "buggy-v2",
                not(any(feature = "corrected-v2", feature = "corrected-v3"))
            )))]
            {
                caller.require_auth();
                let current: u64 = env.storage().instance().get(&DataKey::Counter).unwrap_or(0);
                let next = current.checked_add(1).expect("counter overflow");
                env.storage().instance().set(&DataKey::Counter, &next);
                env.storage()
                    .instance()
                    .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);
                next
            }
        }

        /// Returns the compiled contract fixture version.
        pub fn version(_env: &Env) -> u32 {
            if cfg!(feature = "corrected-v3") {
                3
            } else if cfg!(any(feature = "corrected-v2", feature = "buggy-v2")) {
                2
            } else {
                1
            }
        }

        /// Returns the currently persisted counter value.
        pub fn counter(env: &Env) -> u64 {
            env.storage().instance().get(&DataKey::Counter).unwrap_or(0)
        }

        /// Returns the configured [`PolicyConfig`], or [`GuardError::NotInitialized`].
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] if the contract has not been initialized.
        pub fn policy(env: &Env) -> Result<PolicyConfig, GuardError> {
            let raw = env
                .storage()
                .instance()
                .get(&DataKey::Policy)
                .ok_or(GuardError::NotInitialized)?;
            decode_stored_policy(env, &raw)
        }

        /// Returns a stored [`ReleaseReceipt`] for `release_seq`, if recorded.
        pub fn release_receipt(env: &Env, release_seq: u64) -> Option<ReleaseReceipt> {
            env.storage()
                .persistent()
                .get(&DataKey::Receipt(release_seq))
        }

        /// Verifies hybrid Ed25519 + ML-DSA-65 release authorization, records the release
        /// receipt, updates policy state, and upgrades this contract's WASM executable.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] if the contract has not been initialized, or
        /// any [`GuardError`] from manifest decoding or fail-closed policy checks.
        ///
        /// # Panics
        ///
        /// Traps if either cryptographic signature fails verification or the target WASM hash
        /// has not been uploaded to the ledger.
        pub fn approve_and_execute(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
        ) -> Result<(), GuardError> {
            Self::approve_execute_reviewed(env, manifest, classical_sig, pq_sig, &Vec::new(env))
        }

        /// Verifies hybrid release authorization plus reviewer attestations, records the release
        /// receipt, updates policy state, and upgrades this contract's WASM executable.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] if the contract has not been initialized, or
        /// any [`GuardError`] from manifest decoding, fail-closed policy, or reviewer checks.
        ///
        /// # Panics
        ///
        /// Traps if any cryptographic signature fails verification or the target WASM hash
        /// has not been uploaded to the ledger.
        pub fn approve_execute_reviewed(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
            reviewer_attestations: &Vec<ReviewerAttestation>,
        ) -> Result<(), GuardError> {
            let mut policy = Self::policy(env)?;

            let decoded = verify_and_record_release_with_attestations(
                env,
                &mut policy,
                manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
            )?;
            if decoded.operation != chivyxgurad_protocol::OperationKind::ContractUpgrade {
                return Err(GuardError::UnsupportedOperation);
            }
            let receipt = build_release_receipt(env, manifest, &decoded);

            env.storage().instance().set(&DataKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            let receipt_key = DataKey::Receipt(decoded.release_seq);
            env.storage().persistent().set(&receipt_key, &receipt);
            env.storage()
                .persistent()
                .extend_ttl(&receipt_key, TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            ReleaseExecuted {
                release_seq: receipt.release_seq,
                policy_epoch: receipt.policy_epoch,
                target_version: receipt.target_version,
                new_wasm_hash: receipt.new_wasm_hash.clone(),
                manifest_digest: receipt.manifest_digest,
            }
            .publish(env);

            env.deployer()
                .update_current_contract(ContractExecutable::Wasm(receipt.new_wasm_hash));

            Ok(())
        }

        /// Authenticates a key rotation with the current hybrid keys and reviewer threshold,
        /// records a receipt, increments the policy epoch, and replaces pinned keys/roles.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`], [`GuardError::InvalidRotation`], or any
        /// fail-closed verification error. On error, policy state is unchanged.
        ///
        /// # Panics
        ///
        /// Traps if any signature fails cryptographic verification.
        pub fn rotate_keys(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
            reviewer_attestations: &Vec<ReviewerAttestation>,
            replacement: &RotationKeys,
        ) -> Result<(), GuardError> {
            let mut policy = Self::policy(env)?;
            let decoded = verify_and_record_key_rotation(
                env,
                &mut policy,
                manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
                &replacement.classical_pubkey,
                &replacement.pq_pubkey,
                replacement.classical_role,
                replacement.pq_role,
            )?;
            let receipt = build_release_receipt(env, manifest, &decoded);
            env.storage().instance().set(&DataKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);
            let receipt_key = DataKey::Receipt(decoded.release_seq);
            env.storage().persistent().set(&receipt_key, &receipt);
            env.storage()
                .persistent()
                .extend_ttl(&receipt_key, TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            KeysRotated {
                release_seq: decoded.release_seq,
                policy_epoch: policy.policy_epoch,
                classical_key_id: policy.classical_key_id.clone(),
                pq_key_id: policy.pq_key_id.clone(),
            }
            .publish(env);
            Ok(())
        }

        /// Freezes releases under authenticated hybrid control and increments the policy epoch.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::InvalidPolicyTransition`] or any fail-closed verification error.
        ///
        /// # Panics
        ///
        /// Traps if any signature fails cryptographic verification.
        pub fn freeze_policy(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
            reviewer_attestations: &Vec<ReviewerAttestation>,
        ) -> Result<(), GuardError> {
            Self::transition_freeze(
                env,
                manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
                chivyxgurad_protocol::OperationKind::PolicyFreeze,
            )
        }

        /// Unfreezes releases under authenticated hybrid control and increments the policy epoch.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::InvalidPolicyTransition`], [`GuardError::PolicyFrozen`] for
        /// malformed frozen state, or any fail-closed verification error.
        ///
        /// # Panics
        ///
        /// Traps if any signature fails cryptographic verification.
        pub fn unfreeze_policy(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
            reviewer_attestations: &Vec<ReviewerAttestation>,
        ) -> Result<(), GuardError> {
            Self::transition_freeze(
                env,
                manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
                chivyxgurad_protocol::OperationKind::PolicyUnfreeze,
            )
        }

        fn transition_freeze(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
            reviewer_attestations: &Vec<ReviewerAttestation>,
            operation: chivyxgurad_protocol::OperationKind,
        ) -> Result<(), GuardError> {
            let mut policy = Self::policy(env)?;
            let decoded = verify_and_record_release_with_attestations(
                env,
                &mut policy,
                manifest,
                classical_sig,
                pq_sig,
                reviewer_attestations,
            )?;
            if decoded.operation != operation {
                return Err(GuardError::UnsupportedOperation);
            }
            let receipt = build_release_receipt(env, manifest, &decoded);
            env.storage().instance().set(&DataKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);
            let receipt_key = DataKey::Receipt(decoded.release_seq);
            env.storage().persistent().set(&receipt_key, &receipt);
            env.storage()
                .persistent()
                .extend_ttl(&receipt_key, TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            PolicyTransitioned {
                release_seq: decoded.release_seq,
                policy_epoch: policy.policy_epoch,
                operation_code: u32::from(decoded.operation.to_u8()),
                frozen: policy.frozen,
            }
            .publish(env);
            Ok(())
        }
    }
}

pub use contract_entrypoint::{
    DemoTargetContract, DemoTargetContractClient, KeysRotated, PolicyInitialized,
    PolicyTransitioned, ReleaseExecuted,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chivyxgurad_guard_interface::extract_contract_id;
    use chivyxgurad_protocol::{
        ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind,
        ReleaseManifestV1,
    };
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use ml_dsa::{Keypair as _, MlDsa65, SigningKey as MlSigningKey, signature::Signer as _};
    use sha2::{Digest, Sha256};
    use soroban_sdk::{
        Executable,
        testutils::{Address as _, EnvTestConfig, Ledger as _},
    };

    fn test_env() -> Env {
        Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }

    /// Minimal valid Protocol 30 Soroban WASM module carrying only the `contractenvmetav0`
    /// custom section (`protocol = 30`, `pre_release = 0`), allowing real `upload_contract_wasm`
    /// and `update_current_contract` tests without external pre-built `.wasm` files.
    const MINIMAL_PROTOCOL_30_WASM: [u8; 40] = [
        0x00, 0x61, 0x73, 0x6d, // \0asm
        0x01, 0x00, 0x00, 0x00, // version 1
        0x00, 0x1e, // custom section (id=0), size=30
        0x11, // name len = 17
        b'c', b'o', b'n', b't', b'r', b'a', b'c', b't', b'e', b'n', b'v', b'm', b'e', b't', b'a',
        b'v', b'0', // "contractenvmetav0"
        0x00, 0x00, 0x00, 0x00, // ScEnvMetaKindInterfaceVersion
        0x00, 0x00, 0x00, 0x1e, // protocol = 30
        0x00, 0x00, 0x00, 0x00, // pre_release = 0
    ];

    struct TargetFixture<'a> {
        env: Env,
        contract_id: Address,
        client: DemoTargetContractClient<'a>,
        ed_sk: EdSigningKey,
        ml_sk: MlSigningKey<MlDsa65>,
        initial_wasm_hash: BytesN<32>,
        uploaded_v2_hash: BytesN<32>,
    }

    fn setup_initialized_target() -> TargetFixture<'static> {
        let env = test_env();
        env.ledger().set_sequence_number(100);

        let contract_id = env.register(DemoTargetContract, ());
        let client = DemoTargetContractClient::new(&env, &contract_id);

        let ed_signing = EdSigningKey::from_bytes(&[0x31_u8; 32]);
        let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&[0x42_u8; 32].into());

        let ed_pubkey = BytesN::from_array(&env, &ed_signing.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = ml_signing.verifying_key().encode().into();
        let ml_pubkey = BytesN::from_array(&env, &ml_pk_bytes);

        let initial_wasm_hash = BytesN::from_array(&env, &[0x11_u8; 32]);
        let uploaded_v2_hash = env
            .deployer()
            .upload_contract_wasm(Bytes::from_slice(&env, &MINIMAL_PROTOCOL_30_WASM));

        client.initialize(&ed_pubkey, &ml_pubkey, &initial_wasm_hash, &1_u32);

        TargetFixture {
            env,
            contract_id,
            client,
            ed_sk: ed_signing,
            ml_sk: ml_signing,
            initial_wasm_hash,
            uploaded_v2_hash,
        }
    }

    fn build_manifest(fixture: &TargetFixture<'_>) -> ReleaseManifestV1 {
        let cid = extract_contract_id(&fixture.env, &fixture.contract_id).expect("contract ID");
        let ed_pk = BytesN::from_array(&fixture.env, &fixture.ed_sk.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = fixture.ml_sk.verifying_key().encode().into();
        let ml_pk = BytesN::from_array(&fixture.env, &ml_pk_bytes);

        ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: NetworkId32(fixture.env.ledger().network_id().to_array()),
            gate_contract_id: ContractId32(cid),
            target_contract_id: ContractId32(cid),
            expected_prev_wasm_hash: Digest32(fixture.initial_wasm_hash.to_array()),
            new_wasm_hash: Digest32(fixture.uploaded_v2_hash.to_array()),
            target_version: 2,
            report_hash: Digest32([0x55; 32]),
            build_commitment: Digest32([0x66; 32]),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 500,
            classical_key_id: KeyId(compute_ed25519_key_id(&fixture.env, &ed_pk).to_array()),
            pq_key_id: KeyId(compute_mldsa65_key_id(&fixture.env, &ml_pk).to_array()),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        }
    }

    fn sign(
        fixture: &TargetFixture<'_>,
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
    fn reinitialization_is_rejected() {
        let fixture = setup_initialized_target();
        let ed_pk = BytesN::from_array(&fixture.env, &fixture.ed_sk.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = fixture.ml_sk.verifying_key().encode().into();
        let ml_pk = BytesN::from_array(&fixture.env, &ml_pk_bytes);

        let err = fixture
            .client
            .try_initialize(&ed_pk, &ml_pk, &fixture.initial_wasm_hash, &1_u32)
            .expect_err("second initialize must fail");
        assert_eq!(err, Ok(GuardError::AlreadyInitialized));
    }

    #[test]
    fn uninitialized_approve_and_policy_fail_closed() {
        let env = test_env();
        let contract_id = env.register(DemoTargetContract, ());
        let client = DemoTargetContractClient::new(&env, &contract_id);

        assert_eq!(client.try_policy(), Err(Ok(GuardError::NotInitialized)));
        let dummy_manifest = Bytes::from_slice(&env, &[0_u8; 340]);
        let dummy_ed = BytesN::from_array(&env, &[0_u8; 64]);
        let dummy_pq = BytesN::from_array(&env, &[0_u8; MLDSA65_SIG_LEN]);
        assert_eq!(
            client.try_approve_and_execute(&dummy_manifest, &dummy_ed, &dummy_pq),
            Err(Ok(GuardError::NotInitialized))
        );
    }

    #[test]
    fn upgrade_and_freeze_entrypoints_do_not_exchange_signed_operations() {
        let fixture = setup_initialized_target();
        let initial = fixture.client.policy();
        let old_executable = fixture.contract_id.executable();
        let reviewers = Vec::new(&fixture.env);
        let upgrade = build_manifest(&fixture);
        let (bytes, ed, pq) = sign(&fixture, &upgrade);
        assert_eq!(
            fixture
                .client
                .try_unfreeze_policy(&bytes, &ed, &pq, &reviewers),
            Err(Ok(GuardError::UnsupportedOperation))
        );
        let freeze = ReleaseManifestV1 {
            operation: OperationKind::PolicyFreeze,
            new_wasm_hash: upgrade.expected_prev_wasm_hash,
            target_version: initial.current_version,
            report_hash: Digest32::zero(),
            build_commitment: Digest32::zero(),
            ..upgrade
        };
        let (bytes, ed, pq) = sign(&fixture, &freeze);
        assert_eq!(
            fixture.client.try_approve_and_execute(&bytes, &ed, &pq),
            Err(Ok(GuardError::UnsupportedOperation))
        );
        assert_eq!(fixture.client.policy(), initial);
        assert_eq!(fixture.client.release_receipt(&1), None);
        fixture.client.freeze_policy(&bytes, &ed, &pq, &reviewers);
        let frozen = fixture.client.policy();
        assert!(frozen.frozen, "valid hybrid freeze did not take effect");
        assert_eq!(frozen.policy_epoch, 2);
        let unfreeze = ReleaseManifestV1 {
            operation: OperationKind::PolicyUnfreeze,
            release_seq: 2,
            policy_epoch: 2,
            ..freeze
        };
        let (bytes, ed, pq) = sign(&fixture, &unfreeze);
        fixture.client.unfreeze_policy(&bytes, &ed, &pq, &reviewers);
        let resumed = fixture.client.policy();
        assert!(!resumed.frozen, "valid hybrid unfreeze did not take effect");
        assert_eq!(resumed.policy_epoch, 3);
        assert_eq!(resumed.last_release_seq, 2);
        assert_eq!(resumed.current_wasm_hash, initial.current_wasm_hash);
        assert_eq!(resumed.current_version, initial.current_version);
        assert_eq!(fixture.contract_id.executable(), old_executable);
    }

    #[test]
    fn approve_and_execute_succeeds_with_real_hybrid_signatures_and_preserves_counter() {
        let fixture = setup_initialized_target();

        let caller = Address::generate(&fixture.env);
        // Simulate caller auth for increment only (never for approve_and_execute).
        #[cfg(not(all(
            feature = "buggy-v2",
            not(any(feature = "corrected-v2", feature = "corrected-v3"))
        )))]
        {
            fixture.env.mock_all_auths();
            assert_eq!(fixture.client.increment(&caller), 1);
            assert_eq!(fixture.client.increment(&caller), 2);
            fixture.env.set_auths(&[]);
        }
        #[cfg(all(
            feature = "buggy-v2",
            not(any(feature = "corrected-v2", feature = "corrected-v3"))
        ))]
        {
            let _ = fixture.client.increment(&caller);
        }
        let counter_before = fixture.client.counter();

        let manifest = build_manifest(&fixture);
        let (manifest_bytes, ed_sig, ml_sig) = sign(&fixture, &manifest);

        // Execute WITHOUT any mock_all_auths: relies strictly on real Ed25519 + ML-DSA-65!
        fixture
            .client
            .approve_and_execute(&manifest_bytes, &ed_sig, &ml_sig);

        assert_eq!(
            fixture.contract_id.executable(),
            Some(Executable::Wasm(fixture.uploaded_v2_hash.clone())),
            "contract executable must be updated to exact approved WASM hash"
        );

        // Inspect persisted contract storage directly because MINIMAL_PROTOCOL_30_WASM
        // is a minimal valid WASM blob without exported contract entrypoints.
        fixture.env.as_contract(&fixture.contract_id, || {
            assert_eq!(DemoTargetContract::counter(&fixture.env), counter_before);
            let updated_policy =
                DemoTargetContract::policy(&fixture.env).expect("policy remains readable");
            assert_eq!(updated_policy.last_release_seq, 1);
            assert_eq!(updated_policy.current_version, 2);
            assert_eq!(updated_policy.current_wasm_hash, fixture.uploaded_v2_hash);

            let receipt = DemoTargetContract::release_receipt(&fixture.env, 1)
                .expect("release receipt recorded");
            assert_eq!(receipt.new_wasm_hash, fixture.uploaded_v2_hash);
            let expected_digest: [u8; 32] = Sha256::digest(manifest.encode_bytes()).into();
            assert_eq!(receipt.manifest_digest.to_array(), expected_digest);

            // Replay of seq=1 must fail closed with StaleSequence even against updated state
            let replay = DemoTargetContract::approve_and_execute(
                &fixture.env,
                &manifest_bytes,
                &ed_sig,
                &ml_sig,
            );
            assert_eq!(replay, Err(GuardError::StaleSequence));
        });
    }

    #[test]
    fn negative_cases_fail_closed_with_unchanged_state() {
        let fixture = setup_initialized_target();
        let initial_policy = fixture.client.policy();

        // Wrong target contract ID
        let mut bad_target = build_manifest(&fixture);
        bad_target.target_contract_id = ContractId32([0x99; 32]);
        let (b, es, ms) = sign(&fixture, &bad_target);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::TargetMismatch))
        );

        // Wrong network ID
        let mut bad_net = build_manifest(&fixture);
        bad_net.network_id = NetworkId32([0x88; 32]);
        let (b, es, ms) = sign(&fixture, &bad_net);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::NetworkMismatch))
        );

        // Wrong previous WASM hash
        let mut bad_prev = build_manifest(&fixture);
        bad_prev.expected_prev_wasm_hash = Digest32([0x77; 32]);
        let (b, es, ms) = sign(&fixture, &bad_prev);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::StateMismatch))
        );

        // Expired proposal
        let mut expired = build_manifest(&fixture);
        expired.expires_at_ledger = 99;
        let (b, es, ms) = sign(&fixture, &expired);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::ExpiredProposal))
        );

        // Wrong policy epoch
        let mut bad_epoch = build_manifest(&fixture);
        bad_epoch.policy_epoch = 9;
        let (b, es, ms) = sign(&fixture, &bad_epoch);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::PolicyEpochMismatch))
        );

        // Failed verdict
        let mut failed_verdict = build_manifest(&fixture);
        failed_verdict.verdict = EvidenceVerdict::Failed;
        let (b, es, ms) = sign(&fixture, &failed_verdict);
        assert_eq!(
            fixture.client.try_approve_and_execute(&b, &es, &ms),
            Err(Ok(GuardError::InvalidVerdict))
        );

        // Bad PQ signature (classical valid, PQ corrupted) -> host traps and rolls back
        let valid_manifest = build_manifest(&fixture);
        let (vb, ves, vms) = sign(&fixture, &valid_manifest);
        let mut bad_pq_bytes = vms.to_array();
        bad_pq_bytes[0] ^= 0xAA;
        let bad_pq = BytesN::from_array(&fixture.env, &bad_pq_bytes);
        assert!(
            fixture
                .client
                .try_approve_and_execute(&vb, &ves, &bad_pq)
                .is_err()
        );

        // Bad Ed25519 signature (PQ valid, Ed25519 corrupted) -> host traps and rolls back
        let mut bad_ed_bytes = ves.to_array();
        bad_ed_bytes[0] ^= 0xAA;
        let bad_ed = BytesN::from_array(&fixture.env, &bad_ed_bytes);
        assert!(
            fixture
                .client
                .try_approve_and_execute(&vb, &bad_ed, &vms)
                .is_err()
        );

        // Changed candidate WASM hash after signing -> manifest/signature mismatch traps
        let mut tampered_manifest = valid_manifest;
        tampered_manifest.new_wasm_hash = Digest32([0xFE; 32]);
        let tampered_bytes = Bytes::from_slice(&fixture.env, &tampered_manifest.encode_bytes());
        assert!(
            fixture
                .client
                .try_approve_and_execute(&tampered_bytes, &ves, &vms)
                .is_err()
        );

        assert_eq!(fixture.client.policy(), initial_policy);
        assert_eq!(fixture.client.release_receipt(&1), None);
    }

    #[test]
    fn variant_increment_and_version_behavior_matches_feature_matrix() {
        let env = test_env();
        let contract_id = env.register(DemoTargetContract, ());
        let client = DemoTargetContractClient::new(&env, &contract_id);
        let caller = Address::generate(&env);

        #[cfg(all(
            feature = "buggy-v2",
            not(any(feature = "corrected-v2", feature = "corrected-v3"))
        ))]
        {
            assert_eq!(client.version(), 2);
            // Regression: buggy-v2 omits caller.require_auth() and increments by 2.
            assert_eq!(client.increment(&caller), 2);
            assert_eq!(client.counter(), 2);
        }

        #[cfg(not(all(
            feature = "buggy-v2",
            not(any(feature = "corrected-v2", feature = "corrected-v3"))
        )))]
        {
            let expected_version = if cfg!(feature = "corrected-v3") {
                3
            } else if cfg!(feature = "corrected-v2") {
                2
            } else {
                1
            };
            assert_eq!(client.version(), expected_version);

            // Without caller auth, increment must fail closed.
            assert!(client.try_increment(&caller).is_err());
            assert_eq!(client.counter(), 0);

            env.mock_all_auths();
            assert_eq!(client.increment(&caller), 1);
            assert_eq!(client.counter(), 1);
        }
    }
}
