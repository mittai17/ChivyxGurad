//! Soroban SDK example: an external contract looks up an approval on its pinned gate.

#![expect(
    missing_docs,
    reason = "Soroban generates undocumented client and argument methods"
)]

use chivyxgurad_guard_interface::{
    GuardError, PolicyConfig, ReleaseReceipt, ReviewerAttestation, ReviewerConfig,
    compute_reviewer_attestation_message, extract_contract_id,
};
use chivyxgurad_protocol::{
    ContractId32, Digest32, EvidenceVerdict, KeyId, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN,
    NetworkId32, OperationKind, ReleaseManifestV1, SignerRole,
};
use chivyxgurad_release_gate::{ReleaseGateContract, ReleaseGateContractClient};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use ml_dsa::{Keypair as _, MlDsa65, SigningKey as MlSigningKey, signature::Signer as _};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, Symbol, contract, contractclient, contractimpl,
    testutils::EnvTestConfig,
};

// A downstream WASM can use this narrow interface instead of linking the gate implementation.
#[contractclient(name = "GateReader")]
#[expect(dead_code, reason = "the SDK uses the trait to generate GateReader")]
trait GateRead {
    fn policy(env: &Env) -> Result<PolicyConfig, GuardError>;
    fn release_receipt(env: &Env, release_seq: u64) -> Option<ReleaseReceipt>;
}

#[contract]
#[derive(Debug)]
/// Example external approval consumer.
pub struct ApprovalConsumer;

#[contractimpl]
impl ApprovalConsumer {
    /// Pins the trusted release gate.
    pub fn __constructor(env: &Env, gate: &Address) {
        env.storage()
            .instance()
            .set(&Symbol::new(env, "gate"), gate);
    }

    /// Reports the gate's current approval without installing or upgrading WASM.
    ///
    /// # Errors
    ///
    /// Rejects a missing gate, incorrect target, stale approval, or missing or mismatched receipt.
    pub fn approved(env: &Env, raw_manifest: &Bytes) -> Result<ReleaseReceipt, GuardError> {
        let gate: Address = env
            .storage()
            .instance()
            .get(&Symbol::new(env, "gate"))
            .ok_or(GuardError::NotInitialized)?;
        let client = GateReader::new(env, &gate);
        let manifest = chivyxgurad_guard_interface::decode_manifest(raw_manifest)?;
        let target_id = extract_contract_id(env, &env.current_contract_address())?;
        let gate_id = extract_contract_id(env, &gate)?;
        let policy = client.policy();
        if manifest.operation != OperationKind::ContractUpgrade
            || manifest.target_contract_id.0 != target_id
            || manifest.gate_contract_id.0 != gate_id
            || policy.target_contract_id.to_array() != target_id
            || policy.frozen
            || policy.policy_epoch != manifest.policy_epoch
            || policy.last_release_seq != manifest.release_seq
            || env.ledger().sequence() > manifest.expires_at_ledger
        {
            return Err(GuardError::StateMismatch);
        }
        let receipt = client
            .release_receipt(&manifest.release_seq)
            .ok_or(GuardError::StateMismatch)?;
        let digest: BytesN<32> = env.crypto().sha256(raw_manifest).into();
        if receipt.manifest_digest != digest {
            return Err(GuardError::StateMismatch);
        }
        Ok(receipt)
    }
}

#[test]
fn external_contract_checks_current_approval_on_pinned_gate() {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let gate = env.register(ReleaseGateContract, ());
    let target = env.register(ApprovalConsumer, (&gate,));
    let other = env.register(ApprovalConsumer, (&gate,));
    let gate_client = ReleaseGateContractClient::new(&env, &gate);
    let consumer = ApprovalConsumerClient::new(&env, &target);
    let unrelated = ApprovalConsumerClient::new(&env, &other);
    let classical = EdSigningKey::from_bytes(&[0x53; 32]);
    let post_quantum = MlSigningKey::<MlDsa65>::from_seed(&[0x64; 32].into());
    let reviewer = EdSigningKey::from_bytes(&[0x75; 32]);
    let public_key: [u8; MLDSA65_PUBKEY_LEN] = post_quantum.verifying_key().encode().into();
    gate_client.initialize_with_reviewers(
        &target,
        &BytesN::from_array(&env, &classical.verifying_key().to_bytes()),
        &BytesN::from_array(&env, &public_key),
        &BytesN::from_array(&env, &[0x21; 32]),
        &1,
        &ReviewerConfig {
            pubkeys: soroban_sdk::vec![
                &env,
                BytesN::from_array(&env, &reviewer.verifying_key().to_bytes())
            ],
            threshold: 1,
        },
    );
    let policy = gate_client.policy();
    let manifest = ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id: NetworkId32(env.ledger().network_id().to_array()),
        gate_contract_id: ContractId32(policy.gate_contract_id.to_array()),
        target_contract_id: ContractId32(policy.target_contract_id.to_array()),
        expected_prev_wasm_hash: Digest32(policy.current_wasm_hash.to_array()),
        new_wasm_hash: Digest32([0x32; 32]),
        target_version: 2,
        report_hash: Digest32([0x43; 32]),
        build_commitment: Digest32::zero(),
        verdict: EvidenceVerdict::Passed,
        policy_epoch: 1,
        release_seq: 1,
        expires_at_ledger: env.ledger().sequence() + 10,
        classical_key_id: KeyId(policy.classical_key_id.to_array()),
        pq_key_id: KeyId(policy.pq_key_id.to_array()),
        classical_role: SignerRole::Maintainer,
        pq_role: SignerRole::SecurityReviewer,
    }
    .encode_bytes();
    let bytes = Bytes::from_slice(&env, &manifest);
    assert_eq!(
        consumer.try_approved(&bytes),
        Err(Ok(GuardError::StateMismatch))
    );
    let pq_sig: [u8; MLDSA65_SIG_LEN] = post_quantum.sign(&manifest).encode().into();
    let ed_sig = BytesN::from_array(&env, &classical.sign(&manifest).to_bytes());
    let pq_sig = BytesN::from_array(&env, &pq_sig);
    assert_eq!(
        gate_client.try_verify_and_record_release(&bytes, &ed_sig, &pq_sig),
        Err(Ok(GuardError::InvalidReviewerAttestation))
    );
    assert_eq!(gate_client.release_receipt(&1), None);
    let digest = env.crypto().sha256(&bytes).into();
    let message = compute_reviewer_attestation_message(&env, &digest);
    let mut reviewer_message = [0_u8; 65];
    message.copy_into_slice(&mut reviewer_message);
    let receipt = gate_client.record_release_reviewed(
        &bytes,
        &ed_sig,
        &pq_sig,
        &soroban_sdk::vec![
            &env,
            ReviewerAttestation {
                reviewer_index: 0,
                signature: BytesN::from_array(&env, &reviewer.sign(&reviewer_message).to_bytes()),
            }
        ],
    );
    assert_eq!(consumer.approved(&bytes), receipt);
    assert_eq!(
        unrelated.try_approved(&bytes),
        Err(Ok(GuardError::StateMismatch))
    );
}
