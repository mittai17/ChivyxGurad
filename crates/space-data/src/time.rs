//! Date/time parsing and freshness validation helpers using `mako-sgp4` UTC/Julian math.

use crate::SpaceDataError;
use crate::types::{FreshnessPolicy, FreshnessStatus};
use mako_sgp4::time::{DateTime, Timezone, utc2jday, validate_datetime};

/// Julian date of the Unix epoch (`1970-01-01T00:00:00Z`).
const UNIX_EPOCH_JD: f64 = 2_440_587.5;
/// Seconds per Julian day.
const SECONDS_PER_DAY: f64 = 86_400.0;

/// Converts a `mako_sgp4::DateTime` in UTC into Unix epoch seconds.
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] if the datetime is not UTC, invalid,
/// or earlier than the Gregorian calendar cutoff supported by `mako-sgp4`.
pub fn datetime_to_unix_s(dt: &DateTime) -> Result<f64, SpaceDataError> {
    if dt.timezone != Timezone::UTC {
        return Err(SpaceDataError::InvalidInput(
            "only UTC datetimes are supported".to_owned(),
        ));
    }
    validate_datetime(dt).map_err(|err| {
        SpaceDataError::InvalidInput(format!("invalid datetime components: {err:?}"))
    })?;
    let (jd0, jdfrac) = utc2jday(dt).map_err(|err| {
        SpaceDataError::InvalidInput(format!("failed Julian conversion: {err:?}"))
    })?;
    let unix_s = ((jd0 - UNIX_EPOCH_JD) + jdfrac) * SECONDS_PER_DAY;
    if !unix_s.is_finite() {
        return Err(SpaceDataError::InvalidInput(
            "converted unix timestamp is non-finite".to_owned(),
        ));
    }
    Ok(unix_s)
}

/// Parses a strict subset of ISO-8601 UTC strings (`YYYY-MM-DDTHH:MM:SS[.frac][Z]`) into Unix seconds.
///
/// Rejects non-UTC timezone offsets such as `+05:30` or `-04:00` so time-zone assumptions
/// are never guessed silently.
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] if the timestamp is malformed or non-UTC.
pub fn parse_iso8601_utc_unix_s(raw: &str) -> Result<f64, SpaceDataError> {
    let trimmed = raw.trim();
    let without_z = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    let (date_part, time_part) = without_z.split_once('T').ok_or_else(|| {
        SpaceDataError::InvalidInput(format!(
            "expected ISO-8601 'YYYY-MM-DDTHH:MM:SSZ', got '{raw}'"
        ))
    })?;

    if time_part.contains('+') || time_part.contains('-') {
        return Err(SpaceDataError::InvalidInput(format!(
            "non-UTC timezone offset is unsupported in '{raw}'"
        )));
    }

    let mut date_fields = date_part.split('-');
    let year: i32 = parse_fixed_int(date_fields.next(), 4, "year", raw)?;
    let month: i32 = parse_fixed_int(date_fields.next(), 2, "month", raw)?;
    let day: i32 = parse_fixed_int(date_fields.next(), 2, "day", raw)?;
    if date_fields.next().is_some() {
        return Err(SpaceDataError::InvalidInput(format!(
            "trailing date fields in '{raw}'"
        )));
    }

    let mut time_fields = time_part.split(':');
    let hour: i32 = parse_fixed_int(time_fields.next(), 2, "hour", raw)?;
    let minute: i32 = parse_fixed_int(time_fields.next(), 2, "minute", raw)?;
    let sec_str = time_fields.next().ok_or_else(|| {
        SpaceDataError::InvalidInput(format!("missing seconds in timestamp '{raw}'"))
    })?;
    if time_fields.next().is_some() {
        return Err(SpaceDataError::InvalidInput(format!(
            "trailing time fields in '{raw}'"
        )));
    }
    let second: f64 = sec_str.parse().map_err(|err| {
        SpaceDataError::InvalidInput(format!("invalid seconds in '{raw}': {err}"))
    })?;
    if !second.is_finite() || second < 0.0 || second >= 61.0 {
        return Err(SpaceDataError::InvalidInput(format!(
            "seconds out of range in '{raw}'"
        )));
    }

    let dt = DateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        timezone: Timezone::UTC,
    };
    datetime_to_unix_s(&dt)
}

fn parse_fixed_int(
    segment: Option<&str>,
    expected_len: usize,
    label: &str,
    full: &str,
) -> Result<i32, SpaceDataError> {
    let s = segment.ok_or_else(|| {
        SpaceDataError::InvalidInput(format!("missing {label} in timestamp '{full}'"))
    })?;
    if s.len() != expected_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SpaceDataError::InvalidInput(format!(
            "invalid {label} '{s}' in timestamp '{full}'"
        )));
    }
    s.parse::<i32>().map_err(|err| {
        SpaceDataError::InvalidInput(format!("cannot parse {label} in '{full}': {err}"))
    })
}

/// Evaluates data freshness against a [`FreshnessPolicy`].
///
/// Under [`FreshnessPolicy::Strict`], stale or future timestamps fail closed with
/// [`SpaceDataError::StaleOrFutureInput`].
///
/// # Errors
/// Returns [`SpaceDataError::InvalidInput`] on non-finite timestamps or non-positive `max_age_s`,
/// and [`SpaceDataError::StaleOrFutureInput`] when strict policy rejects stale/future data.
pub fn validate_freshness(
    issued_at_unix_s: f64,
    policy: &FreshnessPolicy,
) -> Result<FreshnessStatus, SpaceDataError> {
    let (now_unix_s, max_age_s, strict) = match *policy {
        FreshnessPolicy::Strict {
            now_unix_s,
            max_age_s,
        } => (now_unix_s, max_age_s, true),
        FreshnessPolicy::Inspect {
            now_unix_s,
            max_age_s,
        } => (now_unix_s, max_age_s, false),
    };

    if !issued_at_unix_s.is_finite() || !now_unix_s.is_finite() || !max_age_s.is_finite() {
        return Err(SpaceDataError::InvalidInput(
            "freshness timestamps and max_age_s must be finite".to_owned(),
        ));
    }
    if max_age_s <= 0.0 {
        return Err(SpaceDataError::InvalidInput(
            "max_age_s must be strictly positive".to_owned(),
        ));
    }

    let age_s = now_unix_s - issued_at_unix_s;
    let status = if age_s < 0.0 {
        FreshnessStatus::FutureTimestamp { lead_s: -age_s }
    } else if age_s > max_age_s {
        FreshnessStatus::Stale { age_s, max_age_s }
    } else {
        FreshnessStatus::Fresh { age_s }
    };

    if strict {
        match status {
            FreshnessStatus::Fresh { .. } => Ok(status),
            FreshnessStatus::Stale { age_s, max_age_s } => Err(SpaceDataError::StaleOrFutureInput(
                format!("input age {age_s:.3} s exceeds max_age_s {max_age_s:.3} s"),
            )),
            FreshnessStatus::FutureTimestamp { lead_s } => Err(SpaceDataError::StaleOrFutureInput(
                format!("input timestamp is {lead_s:.3} s in the future"),
            )),
            FreshnessStatus::UnknownEpoch => Err(SpaceDataError::StaleOrFutureInput(
                "input epoch is unknown".to_owned(),
            )),
        }
    } else {
        Ok(status)
    }
}
