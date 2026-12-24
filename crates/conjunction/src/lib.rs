//! Conservative 3-stage conjunction screening sieve and TCA refinement engine.

use chivyxgurad_space_data::SpaceDataError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by the conjunction screening engine.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConjunctionError {
    /// Input ephemeris validation error.
    #[error("space data error: {0}")]
    SpaceData(#[from] SpaceDataError),
    /// Incompatible frames, epochs, or screening parameters.
    #[error("invalid screening configuration: {0}")]
    InvalidConfig(String),
}

/// Coverage status reported alongside conjunction screening results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CoverageStatus {
    /// Full requested window covered without gaps.
    Complete,
    /// One or more ephemeris gaps or boundary truncations occurred.
    IncompleteGap,
}
