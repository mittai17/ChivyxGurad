//! Deterministic read-only WASM interface compatibility reports.

use crate::serde_helpers::{hex32, serialize_canonical_json};
use crate::{EvidenceError, MAX_REPORT_BYTES};
use serde::{Deserialize, Serialize};

/// Current supported schema version for [`InterfaceReport`].
pub const INTERFACE_REPORT_SCHEMA_VERSION: u16 = 1;

/// Compatibility classification derived from static WASM interface inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum InterfaceCompatibility {
    /// Both WASMs target the same protocol and preserve all baseline exports/spec signatures.
    Compatible,
    /// The candidate removes or changes a baseline interface element, or targets another protocol.
    Incompatible,
    /// Missing metadata or changes requiring review prevent a compatibility claim.
    Unverified,
}

/// A WASM import identified by its module and symbol names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InterfaceImport {
    /// WASM import module namespace.
    pub module: String,
    /// Name of the imported symbol.
    pub name: String,
}

/// A shared import name whose resolved type descriptions differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportTypeChange {
    /// Import identified by module and name.
    pub import: InterfaceImport,
    /// Sorted baseline type descriptions.
    pub baseline_types: Vec<String>,
    /// Sorted candidate type descriptions.
    pub candidate_types: Vec<String>,
}

/// Static read-only comparison of a baseline and candidate Soroban WASM interface.
///
/// This report observes exports, Soroban `contractspecv0` signatures, protocol metadata, and
/// exact byte digests without executing either binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceReport {
    /// Schema version (must equal [`INTERFACE_REPORT_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// SHA-256 digest of the baseline WASM bytes.
    #[serde(with = "hex32")]
    pub baseline_sha256: [u8; 32],
    /// SHA-256 digest of the candidate WASM bytes.
    #[serde(with = "hex32")]
    pub candidate_sha256: [u8; 32],
    /// Baseline WASM size in bytes.
    pub baseline_size_bytes: u64,
    /// Candidate WASM size in bytes.
    pub candidate_size_bytes: u64,
    /// Signed size difference (`candidate - baseline`).
    pub size_delta_bytes: i64,
    /// Soroban protocol version from baseline `contractenvmetav0`, if present.
    pub baseline_protocol_version: Option<u32>,
    /// Soroban protocol version from candidate `contractenvmetav0`, if present.
    pub candidate_protocol_version: Option<u32>,
    /// Soroban pre-release version declared by the baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_pre_release: Option<u32>,
    /// Soroban pre-release version declared by the candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_pre_release: Option<u32>,
    /// Import names used by the candidate but not by the baseline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_imports: Vec<InterfaceImport>,
    /// Import names used by the baseline but not by the candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_imports: Vec<InterfaceImport>,
    /// Retained imports with changed resolved types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_import_types: Vec<ImportTypeChange>,
    /// Candidate or retained baseline imports whose types could not be fully compared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_import_types: Vec<InterfaceImport>,
    /// Export names added in the candidate.
    pub added_exports: Vec<String>,
    /// Export names removed from the candidate.
    pub removed_exports: Vec<String>,
    /// Export names whose export kind changed in the candidate.
    pub changed_exports: Vec<String>,
    /// Soroban spec functions added in the candidate.
    pub added_spec_functions: Vec<String>,
    /// Soroban spec functions removed from the candidate.
    pub removed_spec_functions: Vec<String>,
    /// Soroban spec functions whose parameter or return signatures changed.
    pub changed_spec_functions: Vec<String>,
    /// Baseline data-type or event declarations that changed or are missing in the candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_spec_types: Vec<String>,
    /// Overall static interface compatibility classification.
    pub compatibility: InterfaceCompatibility,
}

impl InterfaceReport {
    /// Serializes this report into deterministic canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] if serialization fails, or [`EvidenceError::FileTooLarge`]
    /// if the serialized report exceeds [`MAX_REPORT_BYTES`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        let bytes = serialize_canonical_json(self)?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(EvidenceError::FileTooLarge {
                path: "interface-report.json".to_owned(),
                max_bytes: MAX_REPORT_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(bytes)
    }

    /// Parses an [`InterfaceReport`] from JSON bytes with strict size and schema checks.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::FileTooLarge`] when `bytes` exceed [`MAX_REPORT_BYTES`],
    /// [`EvidenceError::Json`] when JSON is malformed, or
    /// [`EvidenceError::UnsupportedSchemaVersion`] for another schema version.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(EvidenceError::FileTooLarge {
                path: "interface-report.json".to_owned(),
                max_bytes: MAX_REPORT_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        let parsed: Self = serde_json::from_slice(bytes)?;
        if parsed.schema_version != INTERFACE_REPORT_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "InterfaceReport",
                version: parsed.schema_version,
            });
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> InterfaceReport {
        InterfaceReport {
            schema_version: INTERFACE_REPORT_SCHEMA_VERSION,
            baseline_sha256: [0x11; 32],
            candidate_sha256: [0x22; 32],
            baseline_size_bytes: 100,
            candidate_size_bytes: 120,
            size_delta_bytes: 20,
            baseline_protocol_version: Some(30),
            candidate_protocol_version: Some(30),
            baseline_pre_release: None,
            candidate_pre_release: None,
            added_imports: Vec::new(),
            removed_imports: Vec::new(),
            changed_import_types: Vec::new(),
            unverified_import_types: Vec::new(),
            added_exports: vec!["new_entry".to_owned()],
            removed_exports: Vec::new(),
            changed_exports: Vec::new(),
            added_spec_functions: Vec::new(),
            removed_spec_functions: Vec::new(),
            changed_spec_functions: Vec::new(),
            unverified_spec_types: Vec::new(),
            compatibility: InterfaceCompatibility::Compatible,
        }
    }

    #[test]
    fn canonical_json_round_trips_deterministically() {
        let report = sample_report();
        let bytes = report.to_canonical_json().expect("serialize report");
        assert_eq!(
            InterfaceReport::from_json_bytes(&bytes).expect("parse report"),
            report
        );
        assert_eq!(bytes, report.to_canonical_json().expect("reserialize"));
        assert!(bytes.ends_with(b"\n"));
    }

    #[test]
    fn parsing_rejects_bad_schema_and_oversized_input() {
        let mut report = sample_report();
        report.schema_version = 2;
        let bytes = report.to_canonical_json().expect("serialize report");
        assert!(matches!(
            InterfaceReport::from_json_bytes(&bytes),
            Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "InterfaceReport",
                version: 2
            })
        ));

        let oversized = vec![b' '; MAX_REPORT_BYTES + 1];
        assert!(matches!(
            InterfaceReport::from_json_bytes(&oversized),
            Err(EvidenceError::FileTooLarge { .. })
        ));

        assert!(matches!(
            InterfaceReport::from_json_bytes(b"{not-json"),
            Err(EvidenceError::Json(_))
        ));
    }
}
