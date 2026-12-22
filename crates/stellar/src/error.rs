//! Error types for the Stellar CLI and Soroban RPC adapter.

use thiserror::Error;

/// Error returned by Stellar CLI or RPC operations.
///
/// Every failure mode fails closed; pending, timed-out, malformed, or unknown
/// responses are never coerced into success.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StellarError {
    /// Unsupported or unknown network identifier (Mainnet is explicitly rejected).
    #[error("unsupported network: {0}")]
    UnsupportedNetwork(String),

    /// Invalid RPC URL or mismatched network passphrase.
    #[error("invalid network configuration: {0}")]
    InvalidNetworkConfig(String),

    /// Invalid source account identity (e.g. empty, flag-like, or secret material).
    #[error("invalid source account identity: {0}")]
    InvalidSourceAccount(String),

    /// Secret key or mnemonic seed phrase was supplied where only a CLI identity name is allowed.
    #[error("secret key or seed phrase rejected; pass a stellar CLI identity name only")]
    RejectedSecretInput,

    /// Invalid contract ID, transaction hash, WASM path, or invocation argument.
    #[error("invalid input argument: {0}")]
    InvalidInput(String),

    /// Spawning or communicating with the `stellar` CLI process failed.
    #[error("failed to execute stellar CLI `{program}`: {source}")]
    ProcessIo {
        /// Program name or path that failed.
        program: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The `stellar` CLI process exceeded the configured wall-clock timeout.
    #[error("stellar CLI command `{command}` timed out after {timeout_secs}s")]
    CommandTimeout {
        /// Subcommand that timed out.
        command: String,
        /// Timeout duration in seconds.
        timeout_secs: u64,
    },

    /// The `stellar` CLI exited with a non-zero status or reported an RPC/CLI error.
    #[error("stellar CLI command `{command}` failed (exit {exit_code:?}): {message}")]
    CliFailed {
        /// Subcommand that failed.
        command: String,
        /// Process exit code, if available.
        exit_code: Option<i32>,
        /// Sanitized error output.
        message: String,
    },

    /// CLI output could not be decoded as valid UTF-8 or expected JSON/hex format.
    #[error("unexpected stellar CLI output for `{context}`: {details}")]
    UnexpectedOutput {
        /// Operation or field being parsed.
        context: String,
        /// Parse failure details.
        details: String,
    },

    /// Submitted transaction did not yield an observable transaction hash.
    #[error("submitted transaction succeeded or exited without a verifiable transaction hash")]
    MissingTransactionHash,

    /// Transaction is not yet finalized on the ledger (`NOT_FOUND` or `PENDING`).
    #[error("transaction {tx_hash} is not finalized on ledger yet (pending/not found)")]
    TransactionPending {
        /// 64-character hex transaction hash.
        tx_hash: String,
    },

    /// Transaction polling exhausted retry budget without reaching a final ledger state.
    #[error(
        "timed out waiting for final status of transaction {tx_hash} after {attempts} attempts"
    )]
    TransactionTimeout {
        /// 64-character hex transaction hash.
        tx_hash: String,
        /// Number of polling attempts made.
        attempts: u32,
    },

    /// JSON parsing error when decoding CLI/RPC responses.
    #[error("json parse error in `{context}`: {source}")]
    Json {
        /// Context where JSON decoding failed.
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// Hex decoding error when parsing hashes or contract byte buffers.
    #[error("hex decode error in `{context}`: {source}")]
    Hex {
        /// Context where hex decoding failed.
        context: String,
        /// Underlying `hex` error.
        #[source]
        source: hex::FromHexError,
    },
}
