//! Stellar CLI and Soroban RPC adapter for simulation, submission, and receipt lookup.

use thiserror::Error;

/// Supported Stellar target networks (no silent fallback to Mainnet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StellarNetwork {
    /// Stellar public Testnet.
    Testnet,
    /// Local standalone development network.
    Standalone,
    /// Stellar Futurenet.
    Futurenet,
}

/// Error returned by Stellar CLI or RPC operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StellarError {
    /// Unsupported or unknown network identifier.
    #[error("unsupported network: {0}")]
    UnsupportedNetwork(String),
}
