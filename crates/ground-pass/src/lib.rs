//! SGP4 pass window geometry and space-weather-assisted ground-station pass records.

use chivyxgurad_space_data::SpaceDataError;
use chivyxgurad_space_weather::SpaceWeatherError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by SGP4 pass-window prediction.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GroundPassError {
    /// Space data parsing error.
    #[error("space data error: {0}")]
    SpaceData(#[from] SpaceDataError),
    /// Space weather parsing error.
    #[error("space weather error: {0}")]
    SpaceWeather(#[from] SpaceWeatherError),
    /// Propagation or station geometry error.
    #[error("ground pass error: {0}")]
    Propagation(String),
}

/// Research ground-station geodetic coordinates (non-operational fixtures).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundStation {
    /// Station identifier.
    pub id: String,
    /// Geodetic latitude in degrees (`[-90, 90]`).
    pub latitude_deg: f64,
    /// Geodetic longitude in degrees (`[-180, 180]`).
    pub longitude_deg: f64,
    /// Altitude above WGS-84 ellipsoid in meters.
    pub altitude_m: f64,
    /// Minimum elevation mask in degrees.
    pub min_elevation_deg: f64,
}
