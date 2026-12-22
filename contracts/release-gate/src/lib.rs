//! Standalone immutable Soroban release policy gate and receipt registry.

#![no_std]

use chivyxgurad_guard_interface::{
    GuardError, PolicyConfig, ReleaseReceipt, TTL_BUMP_THRESHOLD, TTL_BUMP_TO,
    build_release_receipt, compute_ed25519_key_id, compute_mldsa65_key_id, extract_contract_id,
    verify_and_record_release,
};
use chivyxgurad_protocol::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, SignerRole};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, contract, contractevent, contractimpl, contracttype,
};

/// Storage keys for [`ReleaseGateContract`].
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum GateDataKey {
    /// Persisted policy configuration.
    Policy,
    /// Release receipt keyed by `release_seq`.
    Receipt(u64),
}

#[expect(
    missing_docs,
    reason = "soroban_sdk #[contract], #[contractevent], and #[contractimpl] generate undocumented items"
)]
mod contract_entrypoint {
    use super::{
        Address, Bytes, BytesN, Env, GateDataKey, GuardError, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN,
        PolicyConfig, ReleaseReceipt, SignerRole, TTL_BUMP_THRESHOLD, TTL_BUMP_TO,
        build_release_receipt, compute_ed25519_key_id, compute_mldsa65_key_id, contract,
        contractevent, contractimpl, extract_contract_id, verify_and_record_release,
    };

    /// Event emitted when the standalone release gate policy is initialized.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct GateInitialized {
        /// Target contract bound by this gate.
        #[topic]
        pub target_contract: Address,
        /// Initial target version recorded in policy.
        pub initial_version: u32,
        /// Pinned Ed25519 key identifier.
        pub classical_key_id: BytesN<32>,
        /// Pinned ML-DSA-65 key identifier.
        pub pq_key_id: BytesN<32>,
    }

    /// Event emitted when the gate verifies hybrid signatures and records a release receipt.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ReleaseRecorded {
        /// Monotonic release sequence.
        #[topic]
        pub release_seq: u64,
        /// Active policy epoch.
        pub policy_epoch: u64,
        /// Target contract version approved.
        pub target_version: u32,
        /// Approved candidate WASM SHA-256 digest.
        pub new_wasm_hash: BytesN<32>,
        /// SHA-256 digest of the canonical 340-byte manifest.
        pub manifest_digest: BytesN<32>,
    }

    /// Standalone immutable release policy gate and receipt registry.
    #[contract]
    #[derive(Debug)]
    pub struct ReleaseGateContract;

    #[contractimpl]
    impl ReleaseGateContract {
        /// Initializes the one-time immutable gate policy bound to `target_contract`.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::AlreadyInitialized`] if the gate is already initialized, or
        /// [`GuardError::TargetMismatch`] if `target_contract` is not a contract (`C...`)
        /// address.
        pub fn initialize(
            env: &Env,
            target_contract: Address,
            admin_ed25519: BytesN<32>,
            admin_mldsa65: BytesN<MLDSA65_PUBKEY_LEN>,
            initial_wasm_hash: BytesN<32>,
            initial_version: u32,
        ) -> Result<(), GuardError> {
            if env.storage().instance().has(&GateDataKey::Policy) {
                return Err(GuardError::AlreadyInitialized);
            }

            let gate_id = extract_contract_id(env, &env.current_contract_address())?;
            let target_id = extract_contract_id(env, &target_contract)?;
            let classical_key_id = compute_ed25519_key_id(env, &admin_ed25519);
            let pq_key_id = compute_mldsa65_key_id(env, &admin_mldsa65);

            let policy = PolicyConfig {
                gate_contract_id: BytesN::from_array(env, &gate_id),
                target_contract_id: BytesN::from_array(env, &target_id),
                classical_pubkey: admin_ed25519,
                classical_key_id: classical_key_id.clone(),
                classical_role: u32::from(SignerRole::Maintainer.to_u8()),
                pq_pubkey: admin_mldsa65,
                pq_key_id: pq_key_id.clone(),
                pq_role: u32::from(SignerRole::SecurityReviewer.to_u8()),
                policy_epoch: 1,
                last_release_seq: 0,
                current_wasm_hash: initial_wasm_hash,
                current_version: initial_version,
                frozen: false,
            };

            env.storage().instance().set(&GateDataKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            GateInitialized {
                target_contract,
                initial_version,
                classical_key_id,
                pq_key_id,
            }
            .publish(env);

            Ok(())
        }

        /// Returns the configured [`PolicyConfig`], or [`GuardError::NotInitialized`].
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] if the gate has not been initialized.
        pub fn policy(env: &Env) -> Result<PolicyConfig, GuardError> {
            env.storage()
                .instance()
                .get(&GateDataKey::Policy)
                .ok_or(GuardError::NotInitialized)
        }

        /// Verifies hybrid Ed25519 + ML-DSA-65 authorization over `manifest`, advances
        /// the gate policy state, and stores a bounded [`ReleaseReceipt`].
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] if the gate is not initialized, or any
        /// [`GuardError`] from manifest decoding or fail-closed policy checks.
        ///
        /// # Panics
        ///
        /// Traps in the Soroban host if either cryptographic signature fails verification.
        pub fn verify_and_record_release(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
        ) -> Result<ReleaseReceipt, GuardError> {
            let mut policy: PolicyConfig = env
                .storage()
                .instance()
                .get(&GateDataKey::Policy)
                .ok_or(GuardError::NotInitialized)?;

            let decoded =
                verify_and_record_release(env, &mut policy, manifest, classical_sig, pq_sig)?;
            let receipt = build_release_receipt(env, manifest, &decoded);

            env.storage().instance().set(&GateDataKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            let receipt_key = GateDataKey::Receipt(decoded.release_seq);
            env.storage().persistent().set(&receipt_key, &receipt);
            env.storage()
                .persistent()
                .extend_ttl(&receipt_key, TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            ReleaseRecorded {
                release_seq: receipt.release_seq,
                policy_epoch: receipt.policy_epoch,
                target_version: receipt.target_version,
                new_wasm_hash: receipt.new_wasm_hash.clone(),
                manifest_digest: receipt.manifest_digest.clone(),
            }
            .publish(env);

            Ok(receipt)
        }

        /// Returns a stored [`ReleaseReceipt`] for `release_seq`, if recorded.
        pub fn release_receipt(env: &Env, release_seq: u64) -> Option<ReleaseReceipt> {
            env.storage()
                .persistent()
                .get(&GateDataKey::Receipt(release_seq))
        }
    }
}

pub use contract_entrypoint::{
    GateInitialized, ReleaseGateContract, ReleaseGateContractClient, ReleaseRecorded,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chivyxgurad_protocol::{
        ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind,
        ReleaseManifestV1,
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

    struct GateFixture<'a> {
        env: Env,
        gate_addr: Address,
        target_addr: Address,
        client: ReleaseGateContractClient<'a>,
        ed_sk: EdSigningKey,
        ml_sk: MlSigningKey<MlDsa65>,
        initial_wasm: BytesN<32>,
    }

    fn setup_gate() -> GateFixture<'static> {
        let env = test_env();
        env.ledger().set_sequence_number(200);

        let gate_addr = env.register(ReleaseGateContract, ());
        let target_addr = Address::generate(&env);
        let client = ReleaseGateContractClient::new(&env, &gate_addr);

        let ed_signing = EdSigningKey::from_bytes(&[0x51_u8; 32]);
        let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&[0x63_u8; 32].into());

        let ed_pubkey = BytesN::from_array(&env, &ed_signing.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = ml_signing.verifying_key().encode().into();
        let ml_pubkey = BytesN::from_array(&env, &ml_pk_bytes);
        let initial_wasm = BytesN::from_array(&env, &[0x12_u8; 32]);

        client.initialize(&target_addr, &ed_pubkey, &ml_pubkey, &initial_wasm, &1_u32);

        GateFixture {
            env,
            gate_addr,
            target_addr,
            client,
            ed_sk: ed_signing,
            ml_sk: ml_signing,
            initial_wasm,
        }
    }

    fn build_manifest(fixture: &GateFixture<'_>, seq: u64, version: u32) -> ReleaseManifestV1 {
        let gate_id = extract_contract_id(&fixture.env, &fixture.gate_addr).expect("gate ID");
        let target_id = extract_contract_id(&fixture.env, &fixture.target_addr).expect("target ID");
        let ed_pk = BytesN::from_array(&fixture.env, &fixture.ed_sk.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = fixture.ml_sk.verifying_key().encode().into();
        let ml_pk = BytesN::from_array(&fixture.env, &ml_pk_bytes);

        ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: NetworkId32(fixture.env.ledger().network_id().to_array()),
            gate_contract_id: ContractId32(gate_id),
            target_contract_id: ContractId32(target_id),
            expected_prev_wasm_hash: Digest32(fixture.initial_wasm.to_array()),
            new_wasm_hash: Digest32([0x34; 32]),
            target_version: version,
            report_hash: Digest32([0x56; 32]),
            build_commitment: Digest32([0x78; 32]),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: seq,
            expires_at_ledger: 500,
            classical_key_id: KeyId(compute_ed25519_key_id(&fixture.env, &ed_pk).to_array()),
            pq_key_id: KeyId(compute_mldsa65_key_id(&fixture.env, &ml_pk).to_array()),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        }
    }

    fn sign(
        fixture: &GateFixture<'_>,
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
    fn uninitialized_gate_fails_closed() {
        let env = test_env();
        let gate_addr = env.register(ReleaseGateContract, ());
        let client = ReleaseGateContractClient::new(&env, &gate_addr);

        assert_eq!(client.try_policy(), Err(Ok(GuardError::NotInitialized)));
        let dummy_manifest = Bytes::from_slice(&env, &[0_u8; 340]);
        let dummy_ed = BytesN::from_array(&env, &[0_u8; 64]);
        let dummy_pq = BytesN::from_array(&env, &[0_u8; MLDSA65_SIG_LEN]);
        assert_eq!(
            client.try_verify_and_record_release(&dummy_manifest, &dummy_ed, &dummy_pq),
            Err(Ok(GuardError::NotInitialized))
        );
    }

    #[test]
    fn reject_non_contract_target_and_reinitialization() {
        let env = test_env();
        let gate_addr = env.register(ReleaseGateContract, ());
        let client = ReleaseGateContractClient::new(&env, &gate_addr);
        let account = Address::from_str(
            &env,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        );
        let ed_pk = BytesN::from_array(&env, &[0x01; 32]);
        let ml_pk = BytesN::from_array(&env, &[0x02; MLDSA65_PUBKEY_LEN]);
        let init_wasm = BytesN::from_array(&env, &[0x03; 32]);

        assert_eq!(
            client.try_initialize(&account, &ed_pk, &ml_pk, &init_wasm, &1),
            Err(Ok(GuardError::TargetMismatch))
        );

        let fixture = setup_gate();
        let ed_pk2 = BytesN::from_array(&fixture.env, &[0x01; 32]);
        let ml_pk2 = BytesN::from_array(&fixture.env, &[0x02; MLDSA65_PUBKEY_LEN]);
        assert_eq!(
            fixture.client.try_initialize(
                &fixture.target_addr,
                &ed_pk2,
                &ml_pk2,
                &fixture.initial_wasm,
                &1
            ),
            Err(Ok(GuardError::AlreadyInitialized))
        );
    }

    #[test]
    fn verify_and_record_release_persists_receipt_and_rejects_replay() {
        let fixture = setup_gate();
        let manifest = build_manifest(&fixture, 1, 2);
        let (bytes, ed_sig, ml_sig) = sign(&fixture, &manifest);

        let receipt = fixture
            .client
            .verify_and_record_release(&bytes, &ed_sig, &ml_sig);
        assert_eq!(receipt.release_seq, 1);
        assert_eq!(receipt.target_version, 2);
        assert_eq!(receipt.executed_at_ledger, 200);
        let expected_digest: [u8; 32] = Sha256::digest(manifest.encode_bytes()).into();
        assert_eq!(receipt.manifest_digest.to_array(), expected_digest);

        assert_eq!(fixture.client.release_receipt(&1), Some(receipt));
        assert_eq!(fixture.client.policy().last_release_seq, 1);

        // Replay must fail closed
        assert_eq!(
            fixture
                .client
                .try_verify_and_record_release(&bytes, &ed_sig, &ml_sig),
            Err(Ok(GuardError::StaleSequence))
        );
    }

    #[test]
    fn verify_and_record_rejects_bad_signatures_and_bad_bindings() {
        let fixture = setup_gate();
        let initial_policy = fixture.client.policy();

        let mut wrong_gate = build_manifest(&fixture, 1, 2);
        wrong_gate.gate_contract_id = ContractId32([0x44; 32]);
        let (b, es, ms) = sign(&fixture, &wrong_gate);
        assert_eq!(
            fixture.client.try_verify_and_record_release(&b, &es, &ms),
            Err(Ok(GuardError::TargetMismatch))
        );

        let valid = build_manifest(&fixture, 1, 2);
        let (vb, ves, vms) = sign(&fixture, &valid);
        let mut bad_pq = vms.to_array();
        bad_pq[10] ^= 0x55;
        assert!(
            fixture
                .client
                .try_verify_and_record_release(
                    &vb,
                    &ves,
                    &BytesN::from_array(&fixture.env, &bad_pq)
                )
                .is_err()
        );

        assert_eq!(fixture.client.policy(), initial_policy);
        assert_eq!(fixture.client.release_receipt(&1), None);
    }
}
