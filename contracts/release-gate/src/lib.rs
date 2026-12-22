//! Standalone immutable Soroban release policy gate and receipt registry.

#![no_std]

use chivyxgurad_guard_interface::{GuardError, PolicyConfig, ReleaseReceipt};
use soroban_sdk::{Env, contract, contractimpl, contracttype};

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
    reason = "soroban_sdk #[contract] and #[contractimpl] generate undocumented client/args items"
)]
mod contract_entrypoint {
    use super::{
        Env, GateDataKey, GuardError, PolicyConfig, ReleaseReceipt, contract, contractimpl,
    };

    /// Standalone immutable release policy gate and receipt registry.
    #[contract]
    #[derive(Debug)]
    pub struct ReleaseGateContract;

    #[contractimpl]
    impl ReleaseGateContract {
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

        /// Returns a stored [`ReleaseReceipt`] for `release_seq`, if recorded.
        pub fn release_receipt(env: &Env, release_seq: u64) -> Option<ReleaseReceipt> {
            env.storage()
                .persistent()
                .get(&GateDataKey::Receipt(release_seq))
        }
    }
}

pub use contract_entrypoint::{ReleaseGateContract, ReleaseGateContractClient};
