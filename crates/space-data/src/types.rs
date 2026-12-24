//! Canonical aerospace domain types, covariance validators, and batched ephemeris buffers.

use crate::SpaceDataError;
use chivyxgurad_protocol::Digest32;
use mako_sgp4::{Sgp4, sgp4_prop_delta};
use serde::{Deserialize, Serialize};

/// Relative tolerance for symmetric covariance matrix checks.
const SYMMETRY_REL_TOL: f64 = 1e-10;
/// Pivot tolerance below which a covariance matrix is considered indefinite or singular.
const PSD_EIGEN_TOL: f64 = -1e-12;
/// Pivot threshold for strict positive-definiteness in Cholesky decomposition.
const PD_PIVOT_TOL: f64 = 1e-18;

/// Supported orbital reference frames (incompatible frames must not be mixed silently).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ReferenceFrame {
    /// True Equator, Mean Equinox of date (SGP4 native frame).
    Teme,
    /// Geocentric Celestial Reference Frame.
    Gcrf,
    /// International Terrestrial Reference Frame.
    Itrf,
}

/// Supported time scales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TimeScale {
    /// Coordinated Universal Time.
    Utc,
    /// International Atomic Time.
    Tai,
    /// Terrestrial Time.
    Tt,
}

/// Explicit quality flags carried alongside ingested aerospace records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DataQualityFlag {
    /// Record passed structural, unit, frame, and freshness checks.
    Nominal,
    /// State was interpolated between ephemeris nodes.
    Interpolated,
    /// Record has no attached position/velocity covariance.
    MissingCovariance,
    /// Derived from TLE/OMM mean elements (no individual position covariance).
    TleMeanElementsOnly,
    /// Data age exceeded the configured freshness window.
    StaleSource,
    /// Timestamp lies ahead of the evaluation clock.
    FutureTimestamp,
}

/// Explicit freshness state of an ingested aerospace source artifact.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FreshnessStatus {
    /// Issued within the allowed maximum age.
    Fresh {
        /// Age of the source artifact in seconds.
        age_s: f64,
    },
    /// Issued before the allowed maximum age cutoff.
    Stale {
        /// Observed age in seconds.
        age_s: f64,
        /// Configured maximum age in seconds.
        max_age_s: f64,
    },
    /// Issued timestamp exceeds the evaluation clock.
    FutureTimestamp {
        /// Future lead time in seconds.
        lead_s: f64,
    },
    /// Epoch could not be determined.
    UnknownEpoch,
}

/// Policy controlling how ingestion handles stale or future source timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum FreshnessPolicy {
    /// Fail closed with [`SpaceDataError::StaleOrFutureInput`] if stale or future.
    Strict {
        /// Evaluation wall-clock time in Unix seconds.
        now_unix_s: f64,
        /// Maximum acceptable source age in seconds.
        max_age_s: f64,
    },
    /// Record the [`FreshnessStatus`] inside [`ProvenanceRecord`] without aborting parse.
    Inspect {
        /// Evaluation wall-clock time in Unix seconds.
        now_unix_s: f64,
        /// Maximum acceptable source age in seconds.
        max_age_s: f64,
    },
}

/// Provenance and freshness metadata attached to every ingested aerospace record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    /// Originating provider or fixture label.
    pub source_name: String,
    /// Declared format and version string (e.g. `"CCSDS_OCM_3.0"`, `"TLE"`).
    pub format_version: String,
    /// Issue or reference epoch in Unix seconds.
    pub issued_at_unix_s: f64,
    /// Evaluation timestamp used during ingestion in Unix seconds.
    pub ingested_at_unix_s: f64,
    /// Exact SHA-256 digest of the raw input bytes.
    pub input_sha256: [u8; 32],
    /// Evaluated freshness classification.
    pub freshness: FreshnessStatus,
    /// Explicit quality annotations (e.g., TLE mean-elements-only, stale source).
    pub quality_flags: Vec<DataQualityFlag>,
}

impl ProvenanceRecord {
    /// Returns the input commitment as a [`Digest32`].
    pub const fn input_digest(&self) -> Digest32 {
        Digest32(self.input_sha256)
    }
}

/// Single inertial or terrestrial Cartesian state vector in kilometers and km/s.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StateVector {
    /// Epoch in Unix seconds under `time_scale`.
    pub epoch_unix_s: f64,
    /// Position `[x, y, z]` in kilometers.
    pub position_km: [f64; 3],
    /// Velocity `[vx, vy, vz]` in kilometers per second.
    pub velocity_km_s: [f64; 3],
    /// Reference frame.
    pub frame: ReferenceFrame,
    /// Time scale.
    pub time_scale: TimeScale,
}

/// Validated symmetric positive-semidefinite 6x6 state covariance matrix (`km^2`, `km^2/s`, `km^2/s^2`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Covariance6x6 {
    matrix: [[f64; 6]; 6],
}

impl Covariance6x6 {
    /// Validates and constructs a symmetric positive-semidefinite 6x6 covariance matrix.
    ///
    /// Tiny floating-point asymmetry within `1e-10` relative tolerance is symmetrized;
    /// larger asymmetry, non-finite elements, or negative eigenvalues fail closed.
    ///
    /// # Errors
    /// Returns [`SpaceDataError::InvalidInput`] if any entry is non-finite, asymmetric beyond
    /// tolerance, or if the matrix fails a Cholesky positive-semidefinite check.
    pub fn try_new(matrix: [[f64; 6]; 6]) -> Result<Self, SpaceDataError> {
        let sym = symmetrize_6x6(&matrix)?;
        if !is_ldlt_psd_6x6(&sym) {
            return Err(SpaceDataError::InvalidInput(
                "6x6 covariance matrix is not positive-semidefinite".to_owned(),
            ));
        }
        Ok(Self { matrix: sym })
    }

    /// Validates that the 6x6 covariance matrix is strictly positive-definite.
    ///
    /// # Errors
    /// Returns [`SpaceDataError::InvalidInput`] if any Cholesky pivot is non-positive.
    pub fn validate_positive_definite(&self) -> Result<(), SpaceDataError> {
        if !is_cholesky_pd_6x6(&self.matrix) {
            return Err(SpaceDataError::InvalidInput(
                "6x6 covariance matrix is singular or not strictly positive-definite".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the underlying validated 6x6 matrix.
    pub const fn matrix(&self) -> &[[f64; 6]; 6] {
        &self.matrix
    }

    /// Extracts the upper-left 3x3 position covariance submatrix (`km^2`).
    pub const fn position_3x3(&self) -> [[f64; 3]; 3] {
        [
            [self.matrix[0][0], self.matrix[0][1], self.matrix[0][2]],
            [self.matrix[1][0], self.matrix[1][1], self.matrix[1][2]],
            [self.matrix[2][0], self.matrix[2][1], self.matrix[2][2]],
        ]
    }
}

fn symmetrize_6x6(matrix: &[[f64; 6]; 6]) -> Result<[[f64; 6]; 6], SpaceDataError> {
    let mut out = [[0.0_f64; 6]; 6];
    for i in 0..6 {
        for j in i..6 {
            let a = matrix[i][j];
            let b = matrix[j][i];
            if !a.is_finite() || !b.is_finite() {
                return Err(SpaceDataError::InvalidInput(format!(
                    "non-finite covariance entry at ({i}, {j})"
                )));
            }
            let scale = a.abs().max(b.abs()).max(1.0);
            if (a - b).abs() > SYMMETRY_REL_TOL * scale {
                return Err(SpaceDataError::InvalidInput(format!(
                    "asymmetric 6x6 covariance entry at ({i}, {j}): {a} vs {b}"
                )));
            }
            let avg = f64::midpoint(a, b);
            out[i][j] = avg;
            out[j][i] = avg;
        }
    }
    Ok(out)
}

fn is_ldlt_psd_6x6(m: &[[f64; 6]; 6]) -> bool {
    let mut l = [[0.0_f64; 6]; 6];
    let mut d = [0.0_f64; 6];
    let scale = m
        .iter()
        .enumerate()
        .map(|(i, row)| row[i].abs())
        .fold(1.0_f64, f64::max);

    for i in 0..6 {
        l[i][i] = 1.0;
        let mut sum = 0.0;
        for k in 0..i {
            sum += l[i][k] * l[i][k] * d[k];
        }
        let diag = m[i][i] - sum;
        if !diag.is_finite() || diag < PSD_EIGEN_TOL * scale {
            return false;
        }
        d[i] = diag.max(0.0);
        if d[i] == 0.0 {
            for j in (i + 1)..6 {
                let mut off_sum = 0.0;
                for k in 0..i {
                    off_sum += l[j][k] * l[i][k] * d[k];
                }
                if (m[j][i] - off_sum).abs() > 1e-10 * scale {
                    return false;
                }
            }
            continue;
        }
        for j in (i + 1)..6 {
            let mut off_sum = 0.0;
            for k in 0..i {
                off_sum += l[j][k] * l[i][k] * d[k];
            }
            l[j][i] = (m[j][i] - off_sum) / d[i];
        }
    }
    true
}

fn is_cholesky_pd_6x6(m: &[[f64; 6]; 6]) -> bool {
    let mut l = [[0.0_f64; 6]; 6];
    for i in 0..6 {
        for j in 0..=i {
            let mut sum = 0.0;
            for (left, right) in l[i][..j].iter().zip(&l[j][..j]) {
                sum += left * right;
            }
            if i == j {
                let val = m[i][i] - sum;
                if !val.is_finite() || val <= PD_PIVOT_TOL {
                    return false;
                }
                l[i][j] = val.sqrt();
            } else {
                l[i][j] = (m[i][j] - sum) / l[j][j];
            }
        }
    }
    true
}

/// Single time-ordered ephemeris sample (`km`, `km/s`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EphemerisSample {
    /// Sample epoch in Unix seconds.
    pub epoch_unix_s: f64,
    /// Position `[x, y, z]` in kilometers.
    pub position_km: [f64; 3],
    /// Velocity `[vx, vy, vz]` in kilometers per second.
    pub velocity_km_s: [f64; 3],
    /// Optional validated 6x6 covariance at this epoch.
    pub covariance: Option<Covariance6x6>,
}

/// Validated time-ordered ephemeris for a single space object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ephemeris {
    /// Pseudonymous or catalog object identifier.
    pub object_id: String,
    /// Reference frame for all samples.
    pub frame: ReferenceFrame,
    /// Time scale for all sample epochs.
    pub time_scale: TimeScale,
    /// Strictly monotonically increasing state samples.
    pub samples: Vec<EphemerisSample>,
    /// Source provenance and freshness metadata.
    pub provenance: ProvenanceRecord,
}

impl Ephemeris {
    /// Validates and constructs an [`Ephemeris`] from pre-validated samples.
    ///
    /// # Errors
    /// Returns [`SpaceDataError::InvalidInput`] if `object_id` is blank, `samples` is empty,
    /// any coordinate is non-finite, or epochs are not strictly increasing.
    pub fn try_new(
        object_id: String,
        frame: ReferenceFrame,
        time_scale: TimeScale,
        samples: Vec<EphemerisSample>,
        provenance: ProvenanceRecord,
    ) -> Result<Self, SpaceDataError> {
        if object_id.trim().is_empty() {
            return Err(SpaceDataError::InvalidInput(
                "ephemeris object_id cannot be empty".to_owned(),
            ));
        }
        if samples.is_empty() {
            return Err(SpaceDataError::InvalidInput(format!(
                "ephemeris for '{object_id}' contains no samples"
            )));
        }

        let mut prev_epoch: Option<f64> = None;
        for (idx, sample) in samples.iter().enumerate() {
            if !sample.epoch_unix_s.is_finite()
                || !sample.position_km.iter().all(|v| v.is_finite())
                || !sample.velocity_km_s.iter().all(|v| v.is_finite())
            {
                return Err(SpaceDataError::InvalidInput(format!(
                    "non-finite state values in '{object_id}' at sample {idx}"
                )));
            }
            if let Some(prev) = prev_epoch
                && sample.epoch_unix_s <= prev
            {
                return Err(SpaceDataError::InvalidInput(format!(
                    "non-monotonic epoch in '{object_id}' at sample {idx}: {} <= {}",
                    sample.epoch_unix_s, prev
                )));
            }
            prev_epoch = Some(sample.epoch_unix_s);
        }

        Ok(Self {
            object_id,
            frame,
            time_scale,
            samples,
            provenance,
        })
    }
}

/// Contiguous columnar ephemeris buffers for batched conjunction screening.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EphemerisBatch {
    /// Shared reference frame across all batched objects.
    pub frame: ReferenceFrame,
    /// Shared time scale across all batched objects.
    pub time_scale: TimeScale,
    /// Object identifiers aligned with `object_ranges`.
    pub object_ids: Vec<String>,
    /// Start/end index slices `[start, end)` into the contiguous columnar arrays per object.
    pub object_ranges: Vec<(usize, usize)>,
    /// Sample epochs in Unix seconds.
    pub epochs_s: Vec<f64>,
    /// X position column in km.
    pub px: Vec<f64>,
    /// Y position column in km.
    pub py: Vec<f64>,
    /// Z position column in km.
    pub pz: Vec<f64>,
    /// X velocity column in km/s.
    pub vx: Vec<f64>,
    /// Y velocity column in km/s.
    pub vy: Vec<f64>,
    /// Z velocity column in km/s.
    pub vz: Vec<f64>,
}

impl EphemerisBatch {
    /// Packs validated [`Ephemeris`] objects into contiguous columnar arrays.
    ///
    /// # Errors
    /// Returns [`SpaceDataError::InvalidInput`] if `ephemerides` is empty, contains duplicate
    /// object IDs, or mixes incompatible [`ReferenceFrame`] / [`TimeScale`] values.
    pub fn from_ephemerides(ephemerides: &[Ephemeris]) -> Result<Self, SpaceDataError> {
        let first = ephemerides.first().ok_or_else(|| {
            SpaceDataError::InvalidInput("cannot create EphemerisBatch from empty slice".to_owned())
        })?;
        let frame = first.frame;
        let time_scale = first.time_scale;

        let total_samples: usize = ephemerides.iter().map(|e| e.samples.len()).sum();
        let mut object_ids = Vec::with_capacity(ephemerides.len());
        let mut object_ranges = Vec::with_capacity(ephemerides.len());
        let mut epochs_s = Vec::with_capacity(total_samples);
        let mut px = Vec::with_capacity(total_samples);
        let mut py = Vec::with_capacity(total_samples);
        let mut pz = Vec::with_capacity(total_samples);
        let mut vx = Vec::with_capacity(total_samples);
        let mut vy = Vec::with_capacity(total_samples);
        let mut vz = Vec::with_capacity(total_samples);

        for eph in ephemerides {
            if eph.frame != frame || eph.time_scale != time_scale {
                return Err(SpaceDataError::InvalidInput(format!(
                    "incompatible frame/time_scale for '{}': expected {:?}/{:?}, got {:?}/{:?}",
                    eph.object_id, frame, time_scale, eph.frame, eph.time_scale
                )));
            }
            if object_ids.iter().any(|id| id == &eph.object_id) {
                return Err(SpaceDataError::InvalidInput(format!(
                    "duplicate object_id '{}' in EphemerisBatch",
                    eph.object_id
                )));
            }
            let start = epochs_s.len();
            for s in &eph.samples {
                epochs_s.push(s.epoch_unix_s);
                px.push(s.position_km[0]);
                py.push(s.position_km[1]);
                pz.push(s.position_km[2]);
                vx.push(s.velocity_km_s[0]);
                vy.push(s.velocity_km_s[1]);
                vz.push(s.velocity_km_s[2]);
            }
            let end = epochs_s.len();
            object_ids.push(eph.object_id.clone());
            object_ranges.push((start, end));
        }

        Ok(Self {
            frame,
            time_scale,
            object_ids,
            object_ranges,
            epochs_s,
            px,
            py,
            pz,
            vx,
            vy,
            vz,
        })
    }

    /// Returns the number of objects in the batch.
    pub const fn object_count(&self) -> usize {
        self.object_ids.len()
    }
}

/// Object-specific metadata and state inside a parsed CCSDS CDM message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CdmObjectMetadata {
    /// Object designator (e.g. `"OBJECT1"`, `"25544"`).
    pub object_designator: String,
    /// Object name.
    pub object_name: String,
    /// Reference frame for the state vector.
    pub frame: ReferenceFrame,
    /// State position at TCA in kilometers.
    pub position_km: [f64; 3],
    /// State velocity at TCA in kilometers per second.
    pub velocity_km_s: [f64; 3],
    /// Optional validated 6x6 covariance in the declared frame.
    pub covariance: Option<Covariance6x6>,
    /// Optional hard-body radius contribution in meters.
    pub hard_body_radius_m: Option<f64>,
}

/// Validated CCSDS Conjunction Data Message (CDM) representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CdmMessage {
    /// Declared CCSDS CDM version.
    pub ccsds_cdm_vers: String,
    /// Unique message identifier.
    pub message_id: String,
    /// Conjunction event grouping identifier.
    pub event_id: String,
    /// Message creation epoch in Unix seconds.
    pub creation_unix_s: f64,
    /// Time of closest approach in Unix seconds.
    pub tca_unix_s: f64,
    /// Reported miss distance in kilometers.
    pub miss_distance_km: f64,
    /// Reported relative speed in kilometers per second.
    pub relative_speed_km_s: f64,
    /// Optional reported collision probability (`[0.0, 1.0]`).
    pub collision_probability: Option<f64>,
    /// Primary object record.
    pub object1: CdmObjectMetadata,
    /// Secondary object record.
    pub object2: CdmObjectMetadata,
    /// Provenance and freshness validation metadata.
    pub provenance: ProvenanceRecord,
}

/// General Perturbation (TLE/OMM) orbital element record backed by `mako-sgp4`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpElementRecord {
    /// NORAD catalog number.
    pub catalog_number: i32,
    /// Common object name.
    pub object_name: String,
    /// International designator.
    pub international_designator: String,
    /// Element epoch in UTC Unix seconds.
    pub epoch_unix_s: f64,
    /// Orbital inclination in degrees.
    pub inclination_deg: f64,
    /// Right ascension of ascending node in degrees.
    pub raan_deg: f64,
    /// Orbital eccentricity.
    pub eccentricity: f64,
    /// Argument of perigee in degrees.
    pub arg_perigee_deg: f64,
    /// Mean anomaly in degrees.
    pub mean_anomaly_deg: f64,
    /// Mean motion in revolutions per day.
    pub mean_motion_rev_day: f64,
    /// B* drag term in inverse Earth radii.
    pub bstar: f64,
    /// Provenance and freshness validation metadata.
    pub provenance: ProvenanceRecord,
    #[serde(skip)]
    pub(crate) sgp4: Option<Sgp4>,
}

impl GpElementRecord {
    /// Propagates the parsed TLE/OMM element set across `[start_offset_s, end_offset_s]`
    /// relative to element epoch using `mako-sgp4` (`TEME` / `UTC`).
    ///
    /// Note: TLE/OMM mean elements do not carry individual position covariance; resulting
    /// samples have `covariance: None` and preserve `DataQualityFlag::TleMeanElementsOnly`.
    ///
    /// # Errors
    /// Returns [`SpaceDataError::InvalidInput`] if step/window arguments are invalid or the
    /// underlying SGP4 state is unavailable (e.g., deserialized from JSON without `Sgp4`),
    /// and [`SpaceDataError::Sgp4`] if SGP4 propagation fails.
    pub fn propagate_teme_ephemeris(
        &self,
        start_offset_s: f64,
        end_offset_s: f64,
        step_s: f64,
    ) -> Result<Ephemeris, SpaceDataError> {
        let sgp4 = self.sgp4.as_ref().ok_or_else(|| {
            SpaceDataError::InvalidInput(
                "SGP4 propagator state unavailable; re-ingest TLE or OMM source".to_owned(),
            )
        })?;
        if !start_offset_s.is_finite()
            || !end_offset_s.is_finite()
            || !step_s.is_finite()
            || step_s <= 0.0
            || end_offset_s <= start_offset_s
        {
            return Err(SpaceDataError::InvalidInput(
                "propagation window requires finite start < end and step_s > 0".to_owned(),
            ));
        }

        let span = end_offset_s - start_offset_s;
        let max_steps = 200_000_usize;
        let steps_f = (span / step_s).floor();
        if !steps_f.is_finite() || steps_f < 0.0 {
            return Err(SpaceDataError::InvalidInput(
                "invalid propagation step count".to_owned(),
            ));
        }
        let step_count_str = format!("{steps_f:.0}");
        let step_count = step_count_str.parse::<usize>().map_err(|err| {
            SpaceDataError::InvalidInput(format!("step count conversion failed: {err}"))
        })?;
        if step_count > max_steps {
            return Err(SpaceDataError::InvalidInput(format!(
                "propagation exceeds max_steps ({max_steps})"
            )));
        }

        let mut samples = Vec::with_capacity(step_count + 2);
        for i in 0..=step_count {
            let i_f64 = u32::try_from(i)
                .map(f64::from)
                .map_err(|_| SpaceDataError::InvalidInput("step index overflow".to_owned()))?;
            let offset_s = (start_offset_s + i_f64 * step_s).min(end_offset_s);
            let sv = sgp4_prop_delta(sgp4, offset_s / 60.0)
                .map_err(|err| SpaceDataError::Sgp4(format!("sgp4 propagation error: {err:?}")))?;
            samples.push(EphemerisSample {
                epoch_unix_s: self.epoch_unix_s + offset_s,
                position_km: sv.position_km,
                velocity_km_s: sv.velocity_km_per_s,
                covariance: None,
            });
        }

        if let Some(last) = samples.last()
            && end_offset_s - (last.epoch_unix_s - self.epoch_unix_s) > 1e-6
        {
            let sv = sgp4_prop_delta(sgp4, end_offset_s / 60.0)
                .map_err(|err| SpaceDataError::Sgp4(format!("sgp4 propagation error: {err:?}")))?;
            samples.push(EphemerisSample {
                epoch_unix_s: self.epoch_unix_s + end_offset_s,
                position_km: sv.position_km,
                velocity_km_s: sv.velocity_km_per_s,
                covariance: None,
            });
        }

        let object_id = if self.object_name.trim().is_empty() {
            format!("NORAD-{}", self.catalog_number)
        } else {
            format!("{} ({})", self.object_name.trim(), self.catalog_number)
        };

        Ephemeris::try_new(
            object_id,
            ReferenceFrame::Teme,
            TimeScale::Utc,
            samples,
            self.provenance.clone(),
        )
    }
}
