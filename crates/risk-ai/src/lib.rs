//! Chronological CDM temporal sequences, deterministic baselines, and skip-connection LSTM evaluation.

use chivyxgurad_space_data::SpaceDataError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by the CDM temporal risk forecasting module.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RiskAiError {
    /// Underlying space data error.
    #[error("space data error: {0}")]
    SpaceData(#[from] SpaceDataError),
    /// Non-chronological timestamps, data leakage, or invalid sequence shape.
    #[error("invalid temporal sequence: {0}")]
    InvalidSequence(String),
}

/// Advisory trend classification (never an operational maneuver order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RiskTrend {
    /// Estimated collision risk metric is increasing across recent updates.
    Escalating,
    /// Estimated collision risk metric is stable within tolerance.
    Stable,
    /// Estimated collision risk metric is decreasing across recent updates.
    Resolving,
    /// Input sequence is out-of-distribution or sparse; model abstains.
    AbstainUncertain,
}
