//! Canonical aerospace domain types and bounded CCSDS OCM/CDM/TLE/OMM parsers.
//!
//! All modules in this crate are research-only decision-support primitives and
//! fail closed on malformed inputs, incompatible reference frames, mixed units,
//! non-monotonic epochs, invalid covariances, or stale data.

pub mod parsers;
pub mod time;
pub mod types;

pub use parsers::{
    MAX_SPACE_INPUT_BYTES, parse_cdm_json, parse_ocm_json, parse_omm_json, parse_tle,
};
pub use time::{datetime_to_unix_s, parse_iso8601_utc_unix_s, validate_freshness};
pub use types::{
    CdmMessage, CdmObjectMetadata, Covariance6x6, DataQualityFlag, Ephemeris, EphemerisBatch,
    EphemerisSample, FreshnessPolicy, FreshnessStatus, GpElementRecord, ProvenanceRecord,
    ReferenceFrame, StateVector, TimeScale,
};

use thiserror::Error;

/// Error returned when parsing or validating aerospace ephemeris, CDM, or element inputs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SpaceDataError {
    /// Input violates frame, unit, monotonicity, freshness, or covariance validity checks.
    #[error("invalid aerospace input: {0}")]
    InvalidInput(String),
    /// Input fails freshness or epoch validity policy.
    #[error("stale or future aerospace input: {0}")]
    StaleOrFutureInput(String),
    /// Underlying SGP4 element parsing or propagation error.
    #[error("sgp4 error: {0}")]
    Sgp4(String),
}
