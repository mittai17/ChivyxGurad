//! Soroban `no_std` registry enforcing Ed25519 + ML-DSA-65 over `SpaceEvidenceManifestV1`.

#![no_std]

use chivyxgurad_guard_interface::{
    GuardError, PolicyConfig, TTL_BUMP_THRESHOLD, TTL_BUMP_TO, compute_ed25519_key_id,
    compute_mldsa65_key_id, decode_stored_policy, extract_contract_id, verify_hybrid_signatures,
};
use chivyxgurad_protocol::{
    Digest32, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, OperationKind, SPACE_EVIDENCE_MANIFEST_V1_LEN,
    SignerRole, SpaceEvidenceManifestV1,
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, Vec, contract, contractevent, contractimpl, contracttype,
};

const SPACE_EVIDENCE_MANIFEST_V1_LEN_U32: u32 = 308;
const _: () = assert!(
    SPACE_EVIDENCE_MANIFEST_V1_LEN == 308,
    "SpaceEvidenceManifestV1 wire length must stay 308 bytes"
);

/// Storage keys for [`SpaceEvidenceRegistryContract`].
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SpaceRegistryKey {
    /// Persisted hybrid signer policy configuration.
    Policy,
    /// Stored space evidence commitment keyed by `evidence_seq`.
    Evidence(u64),
}

/// Bounded on-chain receipt stored for a hybrid-authorized aerospace evidence commitment.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceEvidenceReceipt {
    /// Monotonic evidence publication sequence (`>= 1`).
    pub evidence_seq: u64,
    /// Policy epoch under which this commitment was verified.
    pub policy_epoch: u64,
    /// SHA-256 digest of the canonical 308-byte `SpaceEvidenceManifestV1`.
    pub manifest_digest: BytesN<32>,
    /// Pseudonymous record identifier digest from the manifest.
    pub record_id: BytesN<32>,
    /// SHA-256 digest of the off-chain `SpaceEvidenceReport` JSON bytes.
    pub report_hash: BytesN<32>,
    /// SHA-256 digest of the input aerospace dataset snapshot.
    pub dataset_hash: BytesN<32>,
    /// SHA-256 digest binding the model and algorithm configuration.
    pub model_config_hash: BytesN<32>,
    /// Ledger sequence at which this receipt was recorded.
    pub recorded_at_ledger: u32,
}

/// Decodes a canonical 308-byte [`SpaceEvidenceManifestV1`] from Soroban [`Bytes`].
///
/// # Errors
///
/// Returns [`GuardError::InvalidManifest`] if `manifest_bytes` is not exactly 308 bytes,
/// fails `CHIVYXGURAD/SPACE-EVIDENCE/V1` domain validation, or has an invalid version.
/// Returns [`GuardError::UnsupportedOperation`] if the operation byte is not
/// [`OperationKind::SpaceEvidence`].
pub fn decode_space_manifest(
    manifest_bytes: &Bytes,
) -> Result<SpaceEvidenceManifestV1, GuardError> {
    if manifest_bytes.len() != SPACE_EVIDENCE_MANIFEST_V1_LEN_U32 {
        return Err(GuardError::InvalidManifest);
    }
    let mut buf = [0_u8; SPACE_EVIDENCE_MANIFEST_V1_LEN];
    manifest_bytes.copy_into_slice(&mut buf);
    // Reject non-SpaceEvidence operation bytes with UnsupportedOperation when domain matches.
    if &buf[0..29] == chivyxgurad_protocol::SPACE_EVIDENCE_DOMAIN_V1
        && buf[31] != OperationKind::SpaceEvidence.to_u8()
    {
        return Err(GuardError::UnsupportedOperation);
    }
    SpaceEvidenceManifestV1::decode_bytes(&buf).map_err(|_| GuardError::InvalidManifest)
}

#[expect(
    missing_docs,
    reason = "soroban_sdk #[contract], #[contractevent], and #[contractimpl] generate undocumented client/args items"
)]
mod contract_entrypoint {
    use super::{
        Address, Bytes, BytesN, Digest32, Env, GuardError, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN,
        PolicyConfig, SignerRole, SpaceEvidenceManifestV1, SpaceEvidenceReceipt, SpaceRegistryKey,
        TTL_BUMP_THRESHOLD, TTL_BUMP_TO, Vec, compute_ed25519_key_id, compute_mldsa65_key_id,
        contract, contractevent, contractimpl, decode_space_manifest, decode_stored_policy,
        extract_contract_id, verify_hybrid_signatures,
    };

    /// Event emitted when the space-evidence registry policy is initialized.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct RegistryInitialized {
        /// Space evidence registry contract address.
        #[topic]
        pub registry_contract: Address,
        /// Bound target or gate contract address recorded in policy.
        pub target_contract: Address,
        /// Pinned Ed25519 key identifier.
        pub classical_key_id: BytesN<32>,
        /// Pinned ML-DSA-65 key identifier.
        pub pq_key_id: BytesN<32>,
    }

    /// Event emitted when hybrid-signed aerospace evidence is verified and recorded.
    #[contractevent]
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct EvidenceRecorded {
        /// Monotonic evidence publication sequence.
        #[topic]
        pub evidence_seq: u64,
        /// Active policy epoch.
        pub policy_epoch: u64,
        /// Pseudonymous record identifier digest.
        pub record_id: BytesN<32>,
        /// SHA-256 digest of the off-chain scientific report bytes.
        pub report_hash: BytesN<32>,
        /// SHA-256 digest of the input dataset snapshot.
        pub dataset_hash: BytesN<32>,
        /// SHA-256 digest of the model and algorithm configuration.
        pub model_config_hash: BytesN<32>,
        /// SHA-256 digest of the canonical 308-byte manifest.
        pub manifest_digest: BytesN<32>,
    }

    /// Standalone registry for `SpaceEvidenceManifestV1` commitments (never authorizes upgrades).
    #[contract]
    #[derive(Debug)]
    pub struct SpaceEvidenceRegistryContract;

    #[contractimpl]
    impl SpaceEvidenceRegistryContract {
        /// Initializes the one-time hybrid signer policy for aerospace evidence publication.
        ///
        /// `target_contract` binds the registry policy to an explicit `C...` target or gate
        /// contract address (or the registry's own contract address).
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::AlreadyInitialized`] if the registry is already initialized, or
        /// [`GuardError::TargetMismatch`] if `target_contract` is not a contract (`C...`) address.
        pub fn initialize(
            env: &Env,
            target_contract: Address,
            admin_ed25519: BytesN<32>,
            admin_mldsa65: BytesN<MLDSA65_PUBKEY_LEN>,
        ) -> Result<(), GuardError> {
            if env.storage().instance().has(&SpaceRegistryKey::Policy) {
                return Err(GuardError::AlreadyInitialized);
            }

            let registry_addr = env.current_contract_address();
            let registry_id = extract_contract_id(env, &registry_addr)?;
            let target_id = extract_contract_id(env, &target_contract)?;
            let classical_key_id = compute_ed25519_key_id(env, &admin_ed25519);
            let pq_key_id = compute_mldsa65_key_id(env, &admin_mldsa65);

            let policy = PolicyConfig {
                gate_contract_id: BytesN::from_array(env, &registry_id),
                target_contract_id: BytesN::from_array(env, &target_id),
                classical_pubkey: admin_ed25519,
                classical_key_id: classical_key_id.clone(),
                classical_role: u32::from(SignerRole::Maintainer.to_u8()),
                pq_pubkey: admin_mldsa65,
                pq_key_id: pq_key_id.clone(),
                pq_role: u32::from(SignerRole::SecurityReviewer.to_u8()),
                policy_epoch: 1,
                last_release_seq: 0,
                current_wasm_hash: BytesN::from_array(env, &[0_u8; 32]),
                current_version: 1,
                frozen: false,
                reviewer_pubkeys: Vec::new(env),
                reviewer_threshold: 0,
            };

            env.storage()
                .instance()
                .set(&SpaceRegistryKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            RegistryInitialized {
                registry_contract: registry_addr,
                target_contract,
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
        /// Returns [`GuardError::NotInitialized`] if the registry has not been initialized.
        pub fn policy(env: &Env) -> Result<PolicyConfig, GuardError> {
            let raw = env
                .storage()
                .instance()
                .get(&SpaceRegistryKey::Policy)
                .ok_or(GuardError::NotInitialized)?;
            decode_stored_policy(env, &raw)
        }

        /// Verifies a 308-byte `SpaceEvidenceManifestV1` with Ed25519 + Protocol 30 ML-DSA-65
        /// (`b""` context), enforces fail-closed policy checks, and stores a bounded receipt.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`], [`GuardError::PolicyFrozen`],
        /// [`GuardError::InvalidManifest`], [`GuardError::UnsupportedOperation`],
        /// [`GuardError::NetworkMismatch`], [`GuardError::TargetMismatch`],
        /// [`GuardError::PolicyEpochMismatch`], [`GuardError::StaleSequence`],
        /// [`GuardError::ExpiredProposal`], or [`GuardError::SignerMismatch`].
        ///
        /// # Panics
        ///
        /// Traps in the Soroban host if either the Ed25519 or ML-DSA-65 signature fails
        /// cryptographic verification.
        pub fn record_evidence(
            env: &Env,
            manifest: &Bytes,
            classical_sig: &BytesN<64>,
            pq_sig: &BytesN<MLDSA65_SIG_LEN>,
        ) -> Result<SpaceEvidenceReceipt, GuardError> {
            let mut policy = Self::policy(env)?;
            if policy.frozen {
                return Err(GuardError::PolicyFrozen);
            }

            let decoded = decode_space_manifest(manifest)?;
            verify_space_manifest_policy(env, &policy, &decoded)?;
            verify_hybrid_signatures(env, &policy, manifest, classical_sig, pq_sig);

            policy.last_release_seq = decoded.evidence_seq;
            env.storage()
                .instance()
                .set(&SpaceRegistryKey::Policy, &policy);
            env.storage()
                .instance()
                .extend_ttl(TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            let receipt = SpaceEvidenceReceipt {
                evidence_seq: decoded.evidence_seq,
                policy_epoch: decoded.policy_epoch,
                manifest_digest: env.crypto().sha256(manifest).into(),
                record_id: BytesN::from_array(env, decoded.record_id.as_bytes()),
                report_hash: BytesN::from_array(env, decoded.report_hash.as_bytes()),
                dataset_hash: BytesN::from_array(env, decoded.dataset_hash.as_bytes()),
                model_config_hash: BytesN::from_array(env, decoded.model_config_hash.as_bytes()),
                recorded_at_ledger: env.ledger().sequence(),
            };

            let key = SpaceRegistryKey::Evidence(decoded.evidence_seq);
            env.storage().persistent().set(&key, &receipt);
            env.storage()
                .persistent()
                .extend_ttl(&key, TTL_BUMP_THRESHOLD, TTL_BUMP_TO);

            EvidenceRecorded {
                evidence_seq: receipt.evidence_seq,
                policy_epoch: receipt.policy_epoch,
                record_id: receipt.record_id.clone(),
                report_hash: receipt.report_hash.clone(),
                dataset_hash: receipt.dataset_hash.clone(),
                model_config_hash: receipt.model_config_hash.clone(),
                manifest_digest: receipt.manifest_digest.clone(),
            }
            .publish(env);

            Ok(receipt)
        }

        /// Returns a stored [`SpaceEvidenceReceipt`] for `evidence_seq`, if recorded.
        pub fn evidence_receipt(env: &Env, evidence_seq: u64) -> Option<SpaceEvidenceReceipt> {
            env.storage()
                .persistent()
                .get(&SpaceRegistryKey::Evidence(evidence_seq))
        }
    }

    fn verify_space_manifest_policy(
        env: &Env,
        policy: &PolicyConfig,
        manifest: &SpaceEvidenceManifestV1,
    ) -> Result<(), GuardError> {
        if manifest.network_id.as_bytes() != &env.ledger().network_id().to_array() {
            return Err(GuardError::NetworkMismatch);
        }

        let current_registry_id = extract_contract_id(env, &env.current_contract_address())?;
        if manifest.registry_contract_id.as_bytes() != &current_registry_id
            || manifest.registry_contract_id.as_bytes() != &policy.gate_contract_id.to_array()
        {
            return Err(GuardError::TargetMismatch);
        }

        if manifest.record_id == Digest32::zero()
            || manifest.report_hash == Digest32::zero()
            || manifest.dataset_hash == Digest32::zero()
            || manifest.model_config_hash == Digest32::zero()
        {
            return Err(GuardError::InvalidManifest);
        }

        if policy.policy_epoch == 0 || manifest.policy_epoch != policy.policy_epoch {
            return Err(GuardError::PolicyEpochMismatch);
        }

        let Some(expected_seq) = policy.last_release_seq.checked_add(1) else {
            return Err(GuardError::StaleSequence);
        };
        if manifest.evidence_seq != expected_seq {
            return Err(GuardError::StaleSequence);
        }

        if manifest.expires_at_ledger < env.ledger().sequence() {
            return Err(GuardError::ExpiredProposal);
        }

        let derived_classical_id = compute_ed25519_key_id(env, &policy.classical_pubkey);
        let derived_pq_id = compute_mldsa65_key_id(env, &policy.pq_pubkey);
        if derived_classical_id != policy.classical_key_id
            || derived_pq_id != policy.pq_key_id
            || manifest.classical_key_id.as_bytes() != &policy.classical_key_id.to_array()
            || manifest.pq_key_id.as_bytes() != &policy.pq_key_id.to_array()
        {
            return Err(GuardError::SignerMismatch);
        }

        Ok(())
    }
}

pub use contract_entrypoint::{
    EvidenceRecorded, RegistryInitialized, SpaceEvidenceRegistryContract,
    SpaceEvidenceRegistryContractClient,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chivyxgurad_guard_interface::decode_manifest;
    use chivyxgurad_protocol::{
        ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind,
        ReleaseManifestV1, SignerRole,
    };
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use ml_dsa::{Keypair as _, MlDsa65, SigningKey as MlSigningKey};
    use sha2::{Digest, Sha256};
    use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger as _};

    fn test_env() -> Env {
        Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }

    struct RegistryFixture<'a> {
        env: Env,
        registry_addr: Address,
        target_addr: Address,
        client: SpaceEvidenceRegistryContractClient<'a>,
        ed_sk: EdSigningKey,
        ml_sk: MlSigningKey<MlDsa65>,
    }

    fn setup_registry() -> RegistryFixture<'static> {
        let env = test_env();
        env.ledger().set_sequence_number(250);

        let registry_addr = env.register(SpaceEvidenceRegistryContract, ());
        let target_addr = Address::generate(&env);
        let client = SpaceEvidenceRegistryContractClient::new(&env, &registry_addr);

        let ed_signing = EdSigningKey::from_bytes(&[0x42_u8; 32]);
        let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&[0x73_u8; 32].into());

        let ed_pubkey = BytesN::from_array(&env, &ed_signing.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = ml_signing.verifying_key().encode().into();
        let ml_pubkey = BytesN::from_array(&env, &ml_pk_bytes);

        client.initialize(&target_addr, &ed_pubkey, &ml_pubkey);

        RegistryFixture {
            env,
            registry_addr,
            target_addr,
            client,
            ed_sk: ed_signing,
            ml_sk: ml_signing,
        }
    }

    fn build_space_manifest(fixture: &RegistryFixture<'_>, seq: u64) -> SpaceEvidenceManifestV1 {
        let registry_id =
            extract_contract_id(&fixture.env, &fixture.registry_addr).expect("registry ID");
        let ed_pk = BytesN::from_array(&fixture.env, &fixture.ed_sk.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = fixture.ml_sk.verifying_key().encode().into();
        let ml_pk = BytesN::from_array(&fixture.env, &ml_pk_bytes);

        SpaceEvidenceManifestV1 {
            network_id: NetworkId32(fixture.env.ledger().network_id().to_array()),
            registry_contract_id: ContractId32(registry_id),
            record_id: Digest32(Sha256::digest(b"space-record-001").into()),
            report_hash: Digest32(Sha256::digest(b"space-report-json-v1").into()),
            dataset_hash: Digest32(Sha256::digest(b"space-dataset-v1").into()),
            model_config_hash: Digest32(Sha256::digest(b"space-model-config-v1").into()),
            policy_epoch: 1,
            evidence_seq: seq,
            expires_at_ledger: 500,
            classical_key_id: KeyId(compute_ed25519_key_id(&fixture.env, &ed_pk).to_array()),
            pq_key_id: KeyId(compute_mldsa65_key_id(&fixture.env, &ml_pk).to_array()),
        }
    }

    fn sign_raw(
        fixture: &RegistryFixture<'_>,
        raw: &[u8],
    ) -> (Bytes, BytesN<64>, BytesN<MLDSA65_SIG_LEN>) {
        let ed_sig = fixture.ed_sk.sign(raw).to_bytes();
        let ml_sig: [u8; MLDSA65_SIG_LEN] = fixture.ml_sk.sign(raw).encode().into();
        (
            Bytes::from_slice(&fixture.env, raw),
            BytesN::from_array(&fixture.env, &ed_sig),
            BytesN::from_array(&fixture.env, &ml_sig),
        )
    }

    #[test]
    fn uninitialized_registry_and_bad_init_fail_closed() {
        let env = test_env();
        let registry_addr = env.register(SpaceEvidenceRegistryContract, ());
        let client = SpaceEvidenceRegistryContractClient::new(&env, &registry_addr);

        assert_eq!(
            client.try_policy(),
            Err(Ok(GuardError::NotInitialized)),
            "uninitialized registry policy query must fail"
        );

        let dummy_manifest = Bytes::from_slice(&env, &[0_u8; 308]);
        let dummy_ed = BytesN::from_array(&env, &[0_u8; 64]);
        let dummy_pq = BytesN::from_array(&env, &[0_u8; MLDSA65_SIG_LEN]);
        assert_eq!(
            client.try_record_evidence(&dummy_manifest, &dummy_ed, &dummy_pq),
            Err(Ok(GuardError::NotInitialized)),
            "uninitialized registry record_evidence must fail"
        );

        let account = Address::from_str(
            &env,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        );
        let ed_pk = BytesN::from_array(&env, &[0x01; 32]);
        let ml_pk = BytesN::from_array(&env, &[0x02; MLDSA65_PUBKEY_LEN]);
        assert_eq!(
            client.try_initialize(&account, &ed_pk, &ml_pk),
            Err(Ok(GuardError::TargetMismatch)),
            "classic account address must not be accepted as bound contract"
        );

        let fixture = setup_registry();
        let fixture_ed_pk = BytesN::from_array(&fixture.env, &[0x01; 32]);
        let fixture_ml_pk = BytesN::from_array(&fixture.env, &[0x02; MLDSA65_PUBKEY_LEN]);
        assert_eq!(
            fixture
                .client
                .try_initialize(&fixture.target_addr, &fixture_ed_pk, &fixture_ml_pk),
            Err(Ok(GuardError::AlreadyInitialized)),
            "reinitialization must fail closed"
        );
    }

    #[test]
    fn valid_hybrid_space_evidence_records_receipt_and_rejects_replay() {
        let fixture = setup_registry();
        let manifest = build_space_manifest(&fixture, 1);
        let raw = manifest.encode_bytes();
        let (bytes, ed_sig, ml_sig) = sign_raw(&fixture, &raw);

        let receipt = fixture.client.record_evidence(&bytes, &ed_sig, &ml_sig);
        assert_eq!(receipt.evidence_seq, 1, "evidence sequence should be 1");
        assert_eq!(receipt.policy_epoch, 1, "policy epoch should be 1");
        assert_eq!(
            receipt.recorded_at_ledger, 250,
            "recorded_at_ledger must match current ledger"
        );
        let expected_digest: [u8; 32] = Sha256::digest(raw).into();
        assert_eq!(
            receipt.manifest_digest.to_array(),
            expected_digest,
            "receipt manifest digest must match SHA-256 of 308-byte manifest"
        );
        assert_eq!(
            receipt.report_hash.to_array(),
            *manifest.report_hash.as_bytes(),
            "receipt report_hash must match manifest"
        );
        assert_eq!(
            receipt.dataset_hash.to_array(),
            *manifest.dataset_hash.as_bytes(),
            "receipt dataset_hash must match manifest"
        );
        assert_eq!(
            receipt.model_config_hash.to_array(),
            *manifest.model_config_hash.as_bytes(),
            "receipt model_config_hash must match manifest"
        );

        assert_eq!(
            fixture.client.evidence_receipt(&1),
            Some(receipt),
            "stored persistent receipt must match returned receipt"
        );
        assert_eq!(
            fixture.client.policy().last_release_seq,
            1,
            "policy sequence must advance to 1"
        );

        assert_eq!(
            fixture.client.try_record_evidence(&bytes, &ed_sig, &ml_sig),
            Err(Ok(GuardError::StaleSequence)),
            "replaying recorded evidence must fail closed with StaleSequence"
        );
    }

    #[test]
    fn tampered_report_data_policy_and_signatures_fail_closed() {
        let fixture = setup_registry();
        let initial_policy = fixture.client.policy();

        // Wrong network ID
        let mut bad_net = build_space_manifest(&fixture, 1);
        bad_net.network_id = NetworkId32([0x09; 32]);
        let (b, es, ms) = sign_raw(&fixture, &bad_net.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::NetworkMismatch)),
            "mismatched network ID must fail"
        );

        // Wrong registry contract ID
        let mut bad_reg = build_space_manifest(&fixture, 1);
        bad_reg.registry_contract_id = ContractId32([0x0A; 32]);
        let (b, es, ms) = sign_raw(&fixture, &bad_reg.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::TargetMismatch)),
            "mismatched registry contract ID must fail"
        );

        // Wrong policy epoch
        let mut bad_epoch = build_space_manifest(&fixture, 1);
        bad_epoch.policy_epoch = 2;
        let (b, es, ms) = sign_raw(&fixture, &bad_epoch.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::PolicyEpochMismatch)),
            "wrong policy epoch must fail"
        );

        // Skipped sequence
        let bad_seq = build_space_manifest(&fixture, 2);
        let (b, es, ms) = sign_raw(&fixture, &bad_seq.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::StaleSequence)),
            "skipped evidence sequence must fail"
        );

        // Expired proposal
        let mut expired = build_space_manifest(&fixture, 1);
        expired.expires_at_ledger = 249;
        let (b, es, ms) = sign_raw(&fixture, &expired.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::ExpiredProposal)),
            "expired evidence proposal must fail"
        );

        // Wrong signer key ID
        let mut bad_signer = build_space_manifest(&fixture, 1);
        bad_signer.pq_key_id = KeyId([0xEE; 32]);
        let (b, es, ms) = sign_raw(&fixture, &bad_signer.encode_bytes());
        assert_eq!(
            fixture.client.try_record_evidence(&b, &es, &ms),
            Err(Ok(GuardError::SignerMismatch)),
            "mismatched key ID must fail"
        );

        assert_eq!(
            fixture.client.policy(),
            initial_policy,
            "failed submissions must not mutate policy state"
        );
        assert_eq!(
            fixture.client.evidence_receipt(&1),
            None,
            "failed submissions must not persist receipts"
        );
    }

    #[test]
    fn tampered_signatures_and_context_fail_closed() {
        let fixture = setup_registry();
        let initial_policy = fixture.client.policy();
        let valid = build_space_manifest(&fixture, 1);

        // Tampered report_hash in signed bytes without re-signing -> signature trap
        let mut raw = valid.encode_bytes();
        let (vb, ves, vms) = sign_raw(&fixture, &raw);
        raw[128] ^= 0x01; // flip 1 bit in report_hash
        let tampered_report_bytes = Bytes::from_slice(&fixture.env, &raw);
        assert!(
            fixture
                .client
                .try_record_evidence(&tampered_report_bytes, &ves, &vms)
                .is_err(),
            "tampered report hash must fail signature verification"
        );

        // Tampered dataset_hash in signed bytes without re-signing -> signature trap
        let mut raw_ds = valid.encode_bytes();
        raw_ds[160] ^= 0x01; // flip 1 bit in dataset_hash
        let tampered_ds_bytes = Bytes::from_slice(&fixture.env, &raw_ds);
        assert!(
            fixture
                .client
                .try_record_evidence(&tampered_ds_bytes, &ves, &vms)
                .is_err(),
            "tampered dataset hash must fail signature verification"
        );

        // Bad Ed25519 signature -> fails closed
        let mut bad_ed = ves.to_array();
        bad_ed[0] ^= 0xFF;
        assert!(
            fixture
                .client
                .try_record_evidence(&vb, &BytesN::from_array(&fixture.env, &bad_ed), &vms)
                .is_err(),
            "invalid Ed25519 signature must fail closed"
        );

        // Bad ML-DSA-65 signature -> fails closed
        let mut bad_pq = vms.to_array();
        bad_pq[0] ^= 0xFF;
        assert!(
            fixture
                .client
                .try_record_evidence(&vb, &ves, &BytesN::from_array(&fixture.env, &bad_pq))
                .is_err(),
            "invalid ML-DSA-65 signature must fail closed"
        );

        // Non-empty ML-DSA-65 context -> fails closed
        let raw_valid = valid.encode_bytes();
        let wrong_ctx_sig: [u8; MLDSA65_SIG_LEN] = fixture
            .ml_sk
            .expanded_key()
            .sign_deterministic(&raw_valid, b"non-empty-context")
            .expect("deterministic sign with non-empty context")
            .encode()
            .into();
        assert!(
            fixture
                .client
                .try_record_evidence(&vb, &ves, &BytesN::from_array(&fixture.env, &wrong_ctx_sig))
                .is_err(),
            "non-empty ML-DSA-65 context signature must fail closed"
        );

        assert_eq!(
            fixture.client.policy(),
            initial_policy,
            "failed submissions must not mutate policy state"
        );
        assert_eq!(
            fixture.client.evidence_receipt(&1),
            None,
            "failed submissions must not persist receipts"
        );
    }

    #[test]
    fn cross_operation_domain_separation_is_strictly_enforced() {
        let fixture = setup_registry();
        let registry_id =
            extract_contract_id(&fixture.env, &fixture.registry_addr).expect("registry ID");
        let ed_pk = BytesN::from_array(&fixture.env, &fixture.ed_sk.verifying_key().to_bytes());
        let ml_pk_bytes: [u8; MLDSA65_PUBKEY_LEN] = fixture.ml_sk.verifying_key().encode().into();
        let ml_pk = BytesN::from_array(&fixture.env, &ml_pk_bytes);

        // 1. Passing a valid signed ReleaseManifestV1 (ContractUpgrade) into record_evidence fails closed.
        let release_manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: NetworkId32(fixture.env.ledger().network_id().to_array()),
            gate_contract_id: ContractId32(registry_id),
            target_contract_id: ContractId32(registry_id),
            expected_prev_wasm_hash: Digest32([0x11; 32]),
            new_wasm_hash: Digest32([0x22; 32]),
            target_version: 2,
            report_hash: Digest32([0x33; 32]),
            build_commitment: Digest32([0x44; 32]),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 500,
            classical_key_id: KeyId(compute_ed25519_key_id(&fixture.env, &ed_pk).to_array()),
            pq_key_id: KeyId(compute_mldsa65_key_id(&fixture.env, &ml_pk).to_array()),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };
        let (rel_bytes, rel_ed, rel_pq) = sign_raw(&fixture, &release_manifest.encode_bytes());
        assert_eq!(
            fixture
                .client
                .try_record_evidence(&rel_bytes, &rel_ed, &rel_pq),
            Err(Ok(GuardError::InvalidManifest)),
            "ContractUpgrade ReleaseManifestV1 must be rejected by record_evidence"
        );

        // 2. Passing a 308-byte SpaceEvidence payload with a non-SpaceEvidence op byte fails closed.
        let space_manifest = build_space_manifest(&fixture, 1);
        let mut forged_op_raw = space_manifest.encode_bytes();
        forged_op_raw[31] = OperationKind::ContractUpgrade.to_u8();
        let (forged_bytes, forged_ed, forged_pq) = sign_raw(&fixture, &forged_op_raw);
        assert_eq!(
            fixture
                .client
                .try_record_evidence(&forged_bytes, &forged_ed, &forged_pq),
            Err(Ok(GuardError::UnsupportedOperation)),
            "SpaceEvidence payload with ContractUpgrade op byte must be rejected"
        );

        // 3. Passing a valid SpaceEvidenceManifestV1 into guard-interface::decode_manifest fails closed.
        let (space_bytes, _, _) = sign_raw(&fixture, &space_manifest.encode_bytes());
        assert_eq!(
            decode_manifest(&space_bytes),
            Err(GuardError::InvalidManifest),
            "SpaceEvidenceManifestV1 must be rejected by guard-interface::decode_manifest"
        );
    }
}
