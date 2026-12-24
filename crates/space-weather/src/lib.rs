//! NOAA SWPC space weather snapshots, IONEX TEC grid parser, and pass-quality heuristic.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing or validating space weather or IONEX snapshots.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SpaceWeatherError {
    /// Malformed or unsupported snapshot format.
    #[error("invalid space weather input: {0}")]
    InvalidInput(String),
}

/// Explicit ionospheric Total Electron Content (TEC) availability state.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TecAvailability {
    /// Interpolated TEC value in TECU (`10^16 electrons/m^2`).
    Available(f64),
    /// No IONEX coverage or missing/unparseable grid cell (never substituted with zero).
    Unknown,
    /// Snapshot epoch exceeds freshness threshold.
    Stale,
    /// Target coordinates or time lie outside the grid bounds.
    OutOfCoverage,
}
