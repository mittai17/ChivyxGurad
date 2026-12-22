//! Differential test report structures and deterministic JSON hashing.

use std::collections::BTreeMap;

use chivyxgurad_crypto::sha256;
use chivyxgurad_protocol::{Digest32, EvidenceVerdict};
use serde::{Deserialize, Serialize};

use crate::serde_helpers::{hex32, serialize_canonical_json, verdict_serde};
use crate::{EvidenceError, MAX_REPORT_BYTES};

/// Current supported JSON schema version for [`DiffReport`].
pub const DIFF_REPORT_SCHEMA_VERSION: u16 = 1;

/// Execution outcome for an individual differential test scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ScenarioStatus {
    /// Scenario met its documented expectation.
    Pass,
    /// Scenario observed a regression or violated invariant.
    Fail,
    /// Scenario was explicitly skipped (recorded in report coverage).
    Skip,
    /// Scenario execution errored or could not complete; never treated as pass.
    Error,
}

/// Deterministic outcome record for a single differential test scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioResult {
    /// Stable scenario identifier.
    pub id: String,
    /// Human-readable description of scenario inputs and invariants.
    pub description: String,
    /// Documented expected outcome.
    pub expected: String,
    /// Observed outcome on the baseline (V1) fixture.
    pub actual_baseline: String,
    /// Observed outcome on the candidate (V2) fixture.
    pub actual_candidate: String,
    /// Final scenario classification.
    pub status: ScenarioStatus,
    /// Optional diagnostic message when status is `Fail`, `Skip`, or `Error`.
    pub detail: Option<String>,
}

/// Deterministic differential test report (`report.json`) committed by `ReleaseManifestV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Schema version (must equal [`DIFF_REPORT_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Version of `chivyxgurad-runner` that produced this report.
    pub runner_version: String,
    /// Differential suite identifier.
    pub suite_name: String,
    /// SHA-256 digest of the deterministic test suite definition.
    #[serde(with = "hex32")]
    pub suite_hash: [u8; 32],
    /// SHA-256 digest of the baseline (V1) contract WASM artifact.
    #[serde(with = "hex32")]
    pub baseline_wasm_hash: [u8; 32],
    /// SHA-256 digest of the candidate (V2) contract WASM artifact.
    #[serde(with = "hex32")]
    pub candidate_wasm_hash: [u8; 32],
    /// Human-readable baseline label.
    pub baseline_label: String,
    /// Human-readable candidate label.
    pub candidate_label: String,
    /// Overall verdict derived from scenario results.
    #[serde(with = "verdict_serde")]
    pub verdict: EvidenceVerdict,
    /// Ordered list of executed scenario outcomes.
    pub scenarios: Vec<ScenarioResult>,
    /// Explicitly documented skipped checks.
    pub skipped_checks: Vec<String>,
    /// Deterministic ordered environment metadata (`rustc`, `soroban-sdk`, OS, etc.).
    pub environment: BTreeMap<String, String>,
    /// UTC timestamp string recorded by the runner.
    pub generated_at_utc: String,
}

impl DiffReport {
    /// Serializes the report into deterministic canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] if serialization fails, or [`EvidenceError::FileTooLarge`]
    /// if the serialized report exceeds [`MAX_REPORT_BYTES`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        let bytes = serialize_canonical_json(self)?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(EvidenceError::FileTooLarge {
                path: "report.json".to_owned(),
                max_bytes: MAX_REPORT_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(bytes)
    }

    /// Computes the exact SHA-256 commitment (`report_hash`) over [`Self::to_canonical_json`].
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if canonical serialization fails or exceeds size limits.
    pub fn compute_report_hash(&self) -> Result<Digest32, EvidenceError> {
        let bytes = self.to_canonical_json()?;
        Ok(sha256(&bytes))
    }

    /// Parses a [`DiffReport`] from raw `report.json` bytes, failing closed on oversized inputs
    /// or unsupported schema versions.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if `bytes.len() > MAX_REPORT_BYTES`, JSON parsing fails, or
    /// `schema_version != DIFF_REPORT_SCHEMA_VERSION`.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(EvidenceError::FileTooLarge {
                path: "report.json".to_owned(),
                max_bytes: MAX_REPORT_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        let report: Self = serde_json::from_slice(bytes)?;
        if report.schema_version != DIFF_REPORT_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "DiffReport",
                version: report.schema_version,
            });
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> DiffReport {
        let mut env = BTreeMap::new();
        env.insert("target".to_owned(), "wasm32v1-none".to_owned());
        env.insert("rustc".to_owned(), "1.99.1".to_owned());

        DiffReport {
            schema_version: DIFF_REPORT_SCHEMA_VERSION,
            runner_version: "0.1.0".to_owned(),
            suite_name: "demo-target-v1-to-v2".to_owned(),
            suite_hash: [0x11; 32],
            baseline_wasm_hash: [0x22; 32],
            candidate_wasm_hash: [0x33; 32],
            baseline_label: "v1".to_owned(),
            candidate_label: "corrected-v2".to_owned(),
            verdict: EvidenceVerdict::Passed,
            scenarios: vec![ScenarioResult {
                id: "counter_preserves_state".to_owned(),
                description: "Verify persisted counter survives upgrade".to_owned(),
                expected: "counter increments by 1".to_owned(),
                actual_baseline: "counter=1".to_owned(),
                actual_candidate: "counter=2".to_owned(),
                status: ScenarioStatus::Pass,
                detail: None,
            }],
            skipped_checks: Vec::new(),
            environment: env,
            generated_at_utc: "2026-12-22T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn canonical_json_and_report_hash_are_deterministic() {
        let r1 = sample_report();
        let mut r2 = sample_report();
        // Insert environment keys in reverse order to verify BTreeMap canonical ordering.
        r2.environment.clear();
        r2.environment
            .insert("rustc".to_owned(), "1.99.1".to_owned());
        r2.environment
            .insert("target".to_owned(), "wasm32v1-none".to_owned());

        let j1 = r1.to_canonical_json().expect("serialize r1");
        let j2 = r2.to_canonical_json().expect("serialize r2");
        assert_eq!(j1, j2);
        assert_eq!(
            r1.compute_report_hash().expect("hash r1"),
            r2.compute_report_hash().expect("hash r2")
        );

        let decoded = DiffReport::from_json_bytes(&j1).expect("decode report");
        assert_eq!(decoded, r1);
    }

    #[test]
    fn rejects_unsupported_schema_version_and_oversized_bytes() {
        let mut r = sample_report();
        r.schema_version = 99;
        let bytes = r.to_canonical_json().expect("serialize");
        assert!(matches!(
            DiffReport::from_json_bytes(&bytes),
            Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "DiffReport",
                version: 99
            })
        ));

        let oversized = vec![b' '; MAX_REPORT_BYTES + 1];
        assert!(matches!(
            DiffReport::from_json_bytes(&oversized),
            Err(EvidenceError::FileTooLarge { .. })
        ));
    }
}
