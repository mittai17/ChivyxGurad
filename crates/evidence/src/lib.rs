//! Portable release packet serialization, differential reports, and receipt records.

use chivyxgurad_protocol::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when reading or validating release evidence files.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Underlying I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Unified release lifecycle status aligned with Master Plan Section 13.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ReleaseStatus {
    /// Unsigned manifest.
    Draft,
    /// Observed differential test failures.
    TestsFailed,
    /// Missing one or more required hybrid signatures.
    AwaitingApprovals,
    /// Signatures and local checks pass; not yet executed on-chain.
    Ready,
    /// Transaction submitted; final status not yet confirmed.
    Submitted,
    /// Rejected by policy or on-chain verification.
    Rejected,
    /// Confirmed executed on-chain.
    Executed,
    /// Independently verified against packet and ledger receipt.
    Verified,
    /// Unavailable packet, unsupported policy, or stale evidence.
    Incomplete,
    /// Historical release no longer matching observed active executable.
    Superseded,
}

/// Minimal placeholder metadata for a differential test run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    /// SHA-256 of the exact `report.json` bytes.
    pub report_digest: [u8; 32],
}

impl From<Digest32> for ReportSummary {
    fn from(digest: Digest32) -> Self {
        Self {
            report_digest: digest.0,
        }
    }
}
