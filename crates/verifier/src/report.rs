//! Structured verification check results and overall release verification report.

use core::fmt;

use chivyxgurad_evidence::{ManifestView, ReleaseStatus};

/// Outcome of an individual verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckStatus {
    /// Check executed and all invariants passed.
    Pass,
    /// Check failed due to tampering, mismatch, or invalid cryptographic/policy data.
    Fail,
    /// Required artifact or live ledger observation was absent, so the check could not run.
    NotChecked,
}

impl CheckStatus {
    /// Returns `true` if the check passed.
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Returns `true` if the check failed.
    pub const fn is_fail(self) -> bool {
        matches!(self, Self::Fail)
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match *self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotChecked => "NOT_CHECKED",
        };
        f.write_str(label)
    }
}

/// Result of a single named verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Stable check identifier (for example, `"manifest_decode"`).
    pub name: String,
    /// Check outcome (`Pass`, `Fail`, or `NotChecked`).
    pub status: CheckStatus,
    /// Human-readable description of what passed, failed, or was skipped.
    pub detail: String,
}

impl CheckResult {
    /// Constructs a passing [`CheckResult`].
    pub fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Pass,
            detail: detail.into(),
        }
    }

    /// Constructs a failing [`CheckResult`].
    pub fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Fail,
            detail: detail.into(),
        }
    }

    /// Constructs a [`CheckResult`] marked [`CheckStatus::NotChecked`].
    pub fn not_checked(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::NotChecked,
            detail: detail.into(),
        }
    }
}

/// Complete independent verification report for a release packet and optional ledger receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    /// Canonical 340-byte `manifest.bin` decoding check.
    pub manifest_decode: CheckResult,
    /// Candidate WASM SHA-256 digest check against `manifest.new_wasm_hash`.
    pub wasm_digest: CheckResult,
    /// Differential test report raw and canonical SHA-256 check against `manifest.report_hash`.
    pub report_digest: CheckResult,
    /// Strict Ed25519 signature check over the canonical 340-byte manifest.
    pub classical_signature: CheckResult,
    /// Pure FIPS 204 ML-DSA-65 signature check (empty context `b""`) over the manifest.
    pub pq_signature: CheckResult,
    /// Binding check across manifest fields, key IDs, roles, and `policy-public.json`.
    pub policy_binding: CheckResult,
    /// Final transaction, matching execution event, and observed contract executable check.
    pub ledger_receipt: CheckResult,
    /// Overall release lifecycle status aligned with Master Plan Section 13.3.
    pub overall_status: ReleaseStatus,
    /// Decoded human-readable manifest view, if `manifest.bin` decoded cleanly.
    pub manifest: Option<ManifestView>,
    /// `true` only when all seven checks passed (including live `TxOutcome` verification).
    pub is_verified: bool,
}

impl VerificationReport {
    /// Returns references to all seven verification checks in canonical order.
    pub fn checks(&self) -> [&CheckResult; 7] {
        [
            &self.manifest_decode,
            &self.wasm_digest,
            &self.report_digest,
            &self.classical_signature,
            &self.pq_signature,
            &self.policy_binding,
            &self.ledger_receipt,
        ]
    }
}
