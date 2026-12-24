//! Bounded fail-closed parsers for CCSDS OCM JSON, CDM JSON, TLE, and OMM JSON.

use crate::SpaceDataError;
use crate::time::{parse_iso8601_utc_unix_s, validate_freshness};
use crate::types::{
    CdmMessage, CdmObjectMetadata, Covariance6x6, DataQualityFlag, Ephemeris, EphemerisSample,
    FreshnessPolicy, FreshnessStatus, GpElementRecord, ProvenanceRecord, ReferenceFrame, TimeScale,
};
use chivyxgurad_crypto::sha256;
use mako_sgp4::{Sgp4, from_omm_json_string, from_tle_string};
use serde::Deserialize;

/// Maximum input payload accepted by space-data parsers (16 MiB).
pub const MAX_SPACE_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Supported CCSDS OCM version string.
const SUPPORTED_OCM_VERS: &str = "3.0";
/// Supported CCSDS CDM version string.
const SUPPORTED_CDM_VERS: &str = "1.0";
/// Julian date of Unix epoch.
const UNIX_EPOCH_JD: f64 = 2_440_587.5;
/// Seconds per Julian day.
const SECONDS_PER_DAY: f64 = 86_400.0;

#[derive(Debug, Deserialize)]
struct RawOcmJson {
    ccsds_ocm_vers: String,
    creation_date: String,
    object_id: String,
    ref_frame: String,
    time_system: String,
    position_units: String,
    velocity_units: String,
    states: Vec<RawOcmState>,
}

#[derive(Debug, Deserialize)]
struct RawOcmState {
    epoch: String,
    position: [f64; 3],
    velocity: [f64; 3],
    covariance_6x6: Option<[[f64; 6]; 6]>,
}

#[derive(Debug, Deserialize)]
struct RawCdmJson {
    ccsds_cdm_vers: String,
    message_id: String,
    event_id: String,
    creation_date: String,
    tca: String,
    miss_distance_km: f64,
    relative_speed_km_s: f64,
    collision_probability: Option<f64>,
    object1: RawCdmObject,
    object2: RawCdmObject,
}

#[derive(Debug, Deserialize)]
struct RawCdmObject {
    object_designator: String,
    object_name: String,
    ref_frame: String,
    position_units: String,
    velocity_units: String,
    position: [f64; 3],
    velocity: [f64; 3],
    covariance_6x6: Option<[[f64; 6]; 6]>,
    hard_body_radius_m: Option<f64>,
}

fn check_input_size(input: &str, label: &str) -> Result<(), SpaceDataError> {
    if input.trim().is_empty() {
        return Err(SpaceDataError::InvalidInput(format!(
            "{label} input is empty"
        )));
    }
    if input.len() > MAX_SPACE_INPUT_BYTES {
        return Err(SpaceDataError::InvalidInput(format!(
            "{label} input ({} bytes) exceeds limit ({MAX_SPACE_INPUT_BYTES} bytes)",
            input.len()
        )));
    }
    Ok(())
}

fn parse_frame(raw: &str) -> Result<ReferenceFrame, SpaceDataError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TEME" => Ok(ReferenceFrame::Teme),
        "GCRF" => Ok(ReferenceFrame::Gcrf),
        "ITRF" => Ok(ReferenceFrame::Itrf),
        other => Err(SpaceDataError::InvalidInput(format!(
            "unsupported reference frame '{other}' (supported: TEME, GCRF, ITRF)"
        ))),
    }
}

fn parse_time_scale(raw: &str) -> Result<TimeScale, SpaceDataError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "UTC" => Ok(TimeScale::Utc),
        "TAI" => Ok(TimeScale::Tai),
        "TT" => Ok(TimeScale::Tt),
        other => Err(SpaceDataError::InvalidInput(format!(
            "unsupported time scale '{other}' (supported: UTC, TAI, TT)"
        ))),
    }
}

fn position_scale_to_km(units: &str) -> Result<f64, SpaceDataError> {
    match units.trim().to_ascii_lowercase().as_str() {
        "km" => Ok(1.0),
        "m" => Ok(1e-3),
        other => Err(SpaceDataError::InvalidInput(format!(
            "unsupported position units '{other}' (supported: km, m)"
        ))),
    }
}

fn velocity_scale_to_km_s(units: &str) -> Result<f64, SpaceDataError> {
    match units.trim().to_ascii_lowercase().as_str() {
        "km/s" => Ok(1.0),
        "m/s" => Ok(1e-3),
        other => Err(SpaceDataError::InvalidInput(format!(
            "unsupported velocity units '{other}' (supported: km/s, m/s)"
        ))),
    }
}

fn policy_now_unix_s(policy: &FreshnessPolicy) -> f64 {
    match *policy {
        FreshnessPolicy::Strict { now_unix_s, .. }
        | FreshnessPolicy::Inspect { now_unix_s, .. } => now_unix_s,
    }
}

fn quality_flags_for_freshness(
    freshness: FreshnessStatus,
    base: Vec<DataQualityFlag>,
) -> Vec<DataQualityFlag> {
    let mut flags = base;
    match freshness {
        FreshnessStatus::Fresh { .. } => {}
        FreshnessStatus::Stale { .. } | FreshnessStatus::UnknownEpoch => {
            flags.push(DataQualityFlag::StaleSource);
        }
        FreshnessStatus::FutureTimestamp { .. } => {
            flags.push(DataQualityFlag::FutureTimestamp);
        }
    }
    flags
}

/// Parses and validates a CCSDS OCM JSON payload into a time-ordered [`Ephemeris`].
///
/// Enforces supported version (`"3.0"`), explicit reference frame, explicit time scale,
/// homogeneous length/velocity units, strictly monotonic UTC epochs, optional validated 6x6
/// covariance, and [`FreshnessPolicy`].
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] on schema, unit, frame, monotonicity, or
/// covariance errors, and [`SpaceDataError::StaleOrFutureInput`] under strict freshness failure.
pub fn parse_ocm_json(input: &str, policy: &FreshnessPolicy) -> Result<Ephemeris, SpaceDataError> {
    check_input_size(input, "OCM JSON")?;
    let raw: RawOcmJson = serde_json::from_str(input)
        .map_err(|err| SpaceDataError::InvalidInput(format!("malformed OCM JSON: {err}")))?;

    if raw.ccsds_ocm_vers.trim() != SUPPORTED_OCM_VERS {
        return Err(SpaceDataError::InvalidInput(format!(
            "unsupported CCSDS OCM version '{}' (expected '{SUPPORTED_OCM_VERS}')",
            raw.ccsds_ocm_vers
        )));
    }
    let frame = parse_frame(&raw.ref_frame)?;
    let time_scale = parse_time_scale(&raw.time_system)?;
    let pos_scale = position_scale_to_km(&raw.position_units)?;
    let vel_scale = velocity_scale_to_km_s(&raw.velocity_units)?;

    let creation_unix_s = parse_iso8601_utc_unix_s(&raw.creation_date)?;
    let freshness = validate_freshness(creation_unix_s, policy)?;

    let mut samples = Vec::with_capacity(raw.states.len());
    let mut missing_cov = false;
    for s in raw.states {
        let epoch_unix_s = parse_iso8601_utc_unix_s(&s.epoch)?;
        let covariance = if let Some(mat) = s.covariance_6x6 {
            Some(Covariance6x6::try_new(mat)?)
        } else {
            missing_cov = true;
            None
        };
        samples.push(EphemerisSample {
            epoch_unix_s,
            position_km: [
                s.position[0] * pos_scale,
                s.position[1] * pos_scale,
                s.position[2] * pos_scale,
            ],
            velocity_km_s: [
                s.velocity[0] * vel_scale,
                s.velocity[1] * vel_scale,
                s.velocity[2] * vel_scale,
            ],
            covariance,
        });
    }

    let mut base_flags = vec![DataQualityFlag::Nominal];
    if missing_cov {
        base_flags.push(DataQualityFlag::MissingCovariance);
    }

    let provenance = ProvenanceRecord {
        source_name: "CCSDS_OCM_JSON".to_owned(),
        format_version: format!("CCSDS_OCM_{}", raw.ccsds_ocm_vers.trim()),
        issued_at_unix_s: creation_unix_s,
        ingested_at_unix_s: policy_now_unix_s(policy),
        input_sha256: sha256(input.as_bytes()).0,
        freshness,
        quality_flags: quality_flags_for_freshness(freshness, base_flags),
    };

    Ephemeris::try_new(raw.object_id, frame, time_scale, samples, provenance)
}

/// Parses and validates a CCSDS CDM JSON payload into a [`CdmMessage`].
///
/// Validates version (`"1.0"`), finite non-negative miss distance and relative speed,
/// matching reference frames between `object1` and `object2`, optional covariances, and freshness.
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] on schema, unit, frame mismatch, or covariance errors,
/// and [`SpaceDataError::StaleOrFutureInput`] under strict freshness failure.
pub fn parse_cdm_json(input: &str, policy: &FreshnessPolicy) -> Result<CdmMessage, SpaceDataError> {
    check_input_size(input, "CDM JSON")?;
    let raw: RawCdmJson = serde_json::from_str(input)
        .map_err(|err| SpaceDataError::InvalidInput(format!("malformed CDM JSON: {err}")))?;

    if raw.ccsds_cdm_vers.trim() != SUPPORTED_CDM_VERS {
        return Err(SpaceDataError::InvalidInput(format!(
            "unsupported CCSDS CDM version '{}' (expected '{SUPPORTED_CDM_VERS}')",
            raw.ccsds_cdm_vers
        )));
    }
    if raw.message_id.trim().is_empty() || raw.event_id.trim().is_empty() {
        return Err(SpaceDataError::InvalidInput(
            "CDM message_id and event_id must be non-empty".to_owned(),
        ));
    }
    if !raw.miss_distance_km.is_finite()
        || raw.miss_distance_km < 0.0
        || !raw.relative_speed_km_s.is_finite()
        || raw.relative_speed_km_s < 0.0
    {
        return Err(SpaceDataError::InvalidInput(
            "CDM miss_distance_km and relative_speed_km_s must be finite and non-negative"
                .to_owned(),
        ));
    }
    if let Some(pc) = raw.collision_probability
        && (!pc.is_finite() || !(0.0..=1.0).contains(&pc))
    {
        return Err(SpaceDataError::InvalidInput(format!(
            "CDM collision_probability {pc} must be finite and in [0, 1]"
        )));
    }

    let creation_unix_s = parse_iso8601_utc_unix_s(&raw.creation_date)?;
    let tca_unix_s = parse_iso8601_utc_unix_s(&raw.tca)?;
    let freshness = validate_freshness(creation_unix_s, policy)?;

    let object1 = parse_cdm_object(raw.object1, "object1")?;
    let object2 = parse_cdm_object(raw.object2, "object2")?;
    if object1.frame != object2.frame {
        return Err(SpaceDataError::InvalidInput(format!(
            "CDM object frames do not match: {:?} vs {:?}",
            object1.frame, object2.frame
        )));
    }

    let mut base_flags = vec![DataQualityFlag::Nominal];
    if object1.covariance.is_none() || object2.covariance.is_none() {
        base_flags.push(DataQualityFlag::MissingCovariance);
    }

    let provenance = ProvenanceRecord {
        source_name: "CCSDS_CDM_JSON".to_owned(),
        format_version: format!("CCSDS_CDM_{}", raw.ccsds_cdm_vers.trim()),
        issued_at_unix_s: creation_unix_s,
        ingested_at_unix_s: policy_now_unix_s(policy),
        input_sha256: sha256(input.as_bytes()).0,
        freshness,
        quality_flags: quality_flags_for_freshness(freshness, base_flags),
    };

    Ok(CdmMessage {
        ccsds_cdm_vers: raw.ccsds_cdm_vers,
        message_id: raw.message_id,
        event_id: raw.event_id,
        creation_unix_s,
        tca_unix_s,
        miss_distance_km: raw.miss_distance_km,
        relative_speed_km_s: raw.relative_speed_km_s,
        collision_probability: raw.collision_probability,
        object1,
        object2,
        provenance,
    })
}

fn parse_cdm_object(raw: RawCdmObject, label: &str) -> Result<CdmObjectMetadata, SpaceDataError> {
    if raw.object_designator.trim().is_empty() || raw.object_name.trim().is_empty() {
        return Err(SpaceDataError::InvalidInput(format!(
            "CDM {label} designator and name must be non-empty"
        )));
    }
    let frame = parse_frame(&raw.ref_frame)?;
    let pos_scale = position_scale_to_km(&raw.position_units)?;
    let vel_scale = velocity_scale_to_km_s(&raw.velocity_units)?;
    if !raw.position.iter().all(|v| v.is_finite()) || !raw.velocity.iter().all(|v| v.is_finite()) {
        return Err(SpaceDataError::InvalidInput(format!(
            "CDM {label} contains non-finite state vector entries"
        )));
    }
    if let Some(radius) = raw.hard_body_radius_m
        && (!radius.is_finite() || radius <= 0.0)
    {
        return Err(SpaceDataError::InvalidInput(format!(
            "CDM {label} hard_body_radius_m must be finite and positive"
        )));
    }
    let covariance = match raw.covariance_6x6 {
        Some(mat) => Some(Covariance6x6::try_new(mat)?),
        None => None,
    };

    Ok(CdmObjectMetadata {
        object_designator: raw.object_designator,
        object_name: raw.object_name,
        frame,
        position_km: [
            raw.position[0] * pos_scale,
            raw.position[1] * pos_scale,
            raw.position[2] * pos_scale,
        ],
        velocity_km_s: [
            raw.velocity[0] * vel_scale,
            raw.velocity[1] * vel_scale,
            raw.velocity[2] * vel_scale,
        ],
        covariance,
        hard_body_radius_m: raw.hard_body_radius_m,
    })
}

/// Parses one or more Two-Line Element (TLE) sets using `mako-sgp4`.
///
/// Rejects checksum failures (`Some(false)`) and enforces [`FreshnessPolicy`] against each
/// element set's epoch. Records `TleMeanElementsOnly` and `MissingCovariance` in provenance.
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] on empty input or bad checksums,
/// [`SpaceDataError::Sgp4`] if `mako-sgp4` fails to parse/initialize, and
/// [`SpaceDataError::StaleOrFutureInput`] under strict freshness failure.
pub fn parse_tle(
    tle_text: &str,
    policy: &FreshnessPolicy,
) -> Result<Vec<GpElementRecord>, SpaceDataError> {
    check_input_size(tle_text, "TLE")?;
    let sgp4_list = from_tle_string(tle_text)
        .map_err(|err| SpaceDataError::Sgp4(format!("failed to parse TLE: {err:?}")))?;
    if sgp4_list.is_empty() {
        return Err(SpaceDataError::InvalidInput(
            "no TLE records parsed from input".to_owned(),
        ));
    }

    let digest = sha256(tle_text.as_bytes()).0;
    let mut records = Vec::with_capacity(sgp4_list.len());
    for sgp4 in sgp4_list {
        if sgp4.gp.tle_checksum_valid == Some(false) {
            return Err(SpaceDataError::InvalidInput(format!(
                "TLE checksum mismatch for NORAD {}",
                sgp4.gp.satellite_catalog_number
            )));
        }
        records.push(build_gp_record(sgp4, "TLE", "NORAD_TLE", digest, policy)?);
    }
    Ok(records)
}

/// Parses one or more CCSDS Orbit Mean-Elements Messages (OMM JSON) using `mako-sgp4`.
///
/// Validates element finiteness, eccentricity bounds, mean motion positivity, and
/// [`FreshnessPolicy`]. Records `TleMeanElementsOnly` and `MissingCovariance` in provenance.
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] on malformed or non-physical elements,
/// [`SpaceDataError::Sgp4`] if `mako-sgp4` fails to parse OMM JSON, and
/// [`SpaceDataError::StaleOrFutureInput`] under strict freshness failure.
pub fn parse_omm_json(
    omm_json: &str,
    policy: &FreshnessPolicy,
) -> Result<Vec<GpElementRecord>, SpaceDataError> {
    check_input_size(omm_json, "OMM JSON")?;
    let sgp4_list = from_omm_json_string(omm_json)
        .map_err(|err| SpaceDataError::Sgp4(format!("failed to parse OMM JSON: {err:?}")))?;
    if sgp4_list.is_empty() {
        return Err(SpaceDataError::InvalidInput(
            "no OMM records parsed from input".to_owned(),
        ));
    }

    let digest = sha256(omm_json.as_bytes()).0;
    let mut records = Vec::with_capacity(sgp4_list.len());
    for sgp4 in sgp4_list {
        records.push(build_gp_record(
            sgp4,
            "CCSDS_OMM_JSON",
            "CCSDS_OMM_JSON",
            digest,
            policy,
        )?);
    }
    Ok(records)
}

fn build_gp_record(
    sgp4: Sgp4,
    source_name: &str,
    format_version: &str,
    input_sha256: [u8; 32],
    policy: &FreshnessPolicy,
) -> Result<GpElementRecord, SpaceDataError> {
    let gp = &sgp4.gp;
    if !gp.eccentricity.is_finite()
        || gp.eccentricity < 0.0
        || gp.eccentricity >= 1.0
        || !gp.mean_motion_rev_per_day.is_finite()
        || gp.mean_motion_rev_per_day <= 0.0
    {
        return Err(SpaceDataError::InvalidInput(format!(
            "non-physical orbital elements for NORAD {}",
            gp.satellite_catalog_number
        )));
    }

    let epoch_unix_s = ((sgp4.jd0 - UNIX_EPOCH_JD) + sgp4.jdfrac0) * SECONDS_PER_DAY;
    if !epoch_unix_s.is_finite() {
        return Err(SpaceDataError::InvalidInput(
            "GP element epoch is non-finite".to_owned(),
        ));
    }

    let freshness = validate_freshness(epoch_unix_s, policy)?;
    let provenance = ProvenanceRecord {
        source_name: source_name.to_owned(),
        format_version: format_version.to_owned(),
        issued_at_unix_s: epoch_unix_s,
        ingested_at_unix_s: policy_now_unix_s(policy),
        input_sha256,
        freshness,
        quality_flags: quality_flags_for_freshness(
            freshness,
            vec![
                DataQualityFlag::TleMeanElementsOnly,
                DataQualityFlag::MissingCovariance,
            ],
        ),
    };

    Ok(GpElementRecord {
        catalog_number: gp.satellite_catalog_number,
        object_name: gp.common_name.clone(),
        international_designator: gp.international_designator.clone(),
        epoch_unix_s,
        inclination_deg: gp.inclination_deg,
        raan_deg: gp.right_ascension_of_ascending_node_deg,
        eccentricity: gp.eccentricity,
        arg_perigee_deg: gp.argument_of_perigee_deg,
        mean_anomaly_deg: gp.mean_anomaly_deg,
        mean_motion_rev_day: gp.mean_motion_rev_per_day,
        bstar: gp.bstar,
        provenance,
        sgp4: Some(sgp4),
    })
}
