//! Independent read-only release packet and ledger receipt verifier.

use chivyxgurad_evidence::ReleaseStatus;
use thiserror::Error;

/// Error returned by the independent packet verifier.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifierError {
    /// Evidence parsing or I/O failure.
    #[error("evidence error: {0}")]
    Evidence(#[from] chivyxgurad_evidence::EvidenceError),
}

/// Outcome of an independent verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    /// Resulting release verification status.
    pub status: ReleaseStatus,
}
