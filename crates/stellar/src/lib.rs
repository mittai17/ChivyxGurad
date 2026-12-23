//! Stellar CLI and Soroban RPC adapter for simulation, submission, and receipt lookup.

pub mod client;
pub mod error;
pub mod event_index;
pub mod network;
pub mod runner;
pub mod types;

pub use client::StellarClient;
pub use error::StellarError;
pub use network::{NetworkConfig, SourceAccount, StellarNetwork};
pub use runner::{CommandOutput, CommandRunner, CommandSpec, ProcessCommandRunner};
pub use types::{
    ContractPolicy, ContractReleaseReceipt, DeployOptions, InvokeOptions, SimulationResult,
    TxFinalStatus, TxOutcome, WasmSource,
};
