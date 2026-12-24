//! Foster 2D-Pc, Chan 1997 series, and `PcMax` surrogate collision probability methods.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when validating covariance or encounter-plane inputs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CollisionPcError {
    /// Invalid encounter geometry, radius, or covariance matrix.
    #[error("invalid collision probability input: {0}")]
    InvalidInput(String),
}

/// Explicit availability status for conditional 2D collision probability (`Pc`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PcStatus {
    /// Conditional 2D-Pc computed under documented Gaussian encounter assumptions.
    Available {
        /// Foster 2D-Pc estimate.
        foster_pc: f64,
        /// Chan 1997 Rician series cross-check estimate.
        chan_pc: Option<f64>,
    },
    /// Covariance missing, non-positive-definite, or short-encounter assumptions violated.
    Unavailable {
        /// Human-readable reason why 2D-Pc was withheld.
        reason: String,
    },
}
