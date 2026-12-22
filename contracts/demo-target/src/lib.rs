//! Self-upgrading Soroban demo fixture enforcing hybrid Ed25519 + ML-DSA-65 release authorization.

#![no_std]

use chivyxgurad_guard_interface::{GuardError, PolicyConfig, ReleaseReceipt};
use soroban_sdk::{Bytes, BytesN, Env, contract, contractimpl, contracttype};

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
    reason = "soroban_sdk #[contract] and #[contractimpl] generate undocumented client/args items"
)]
mod contract_entrypoint {
    use super::{
        Bytes, BytesN, DataKey, Env, GuardError, PolicyConfig, ReleaseReceipt, contract,
        contractimpl,
    };

    /// Self-upgrading Soroban fixture contract for ChivyxGurad P0 demonstrations.
    #[contract]
    #[derive(Debug)]
    pub struct DemoTargetContract;

    #[contractimpl]
    impl DemoTargetContract {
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
            env.storage()
                .instance()
                .get(&DataKey::Policy)
                .ok_or(GuardError::NotInitialized)
        }

        /// Returns a stored [`ReleaseReceipt`] for `release_seq`, if recorded.
        pub fn release_receipt(env: &Env, release_seq: u64) -> Option<ReleaseReceipt> {
            env.storage()
                .persistent()
                .get(&DataKey::Receipt(release_seq))
        }

        /// Placeholder authorization entry point to be completed by the Soroban contract worker.
        ///
        /// # Errors
        ///
        /// Returns [`GuardError::NotInitialized`] until full verification & upgrade logic is wired.
        pub fn approve_and_execute(
            _env: &Env,
            manifest: Bytes,
            classical_sig: BytesN<64>,
            pq_sig: BytesN<3309>,
        ) -> Result<(), GuardError> {
            let _ = (manifest, classical_sig, pq_sig);
            Err(GuardError::NotInitialized)
        }
    }
}

pub use contract_entrypoint::{DemoTargetContract, DemoTargetContractClient};
