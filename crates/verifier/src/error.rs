//! Error types returned by the independent release packet verifier.

use thiserror::Error;

/// Error returned when the independent verifier cannot safely inspect a release packet.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifierError {
    /// Underlying filesystem I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Evidence bounds or unsafe file-type failure (such as symlinks or oversized files).
    #[error("evidence error: {0}")]
    Evidence(#[from] chivyxgurad_evidence::EvidenceError),
    /// Packet root path is missing, inaccessible, or not a directory.
    #[error("invalid packet directory `{path}`: {reason}")]
    InvalidPacketDirectory {
        /// Path passed to the verifier.
        path: String,
        /// Human-readable reason the directory could not be inspected.
        reason: String,
    },
}
