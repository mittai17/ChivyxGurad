//! Deterministic differential test engine for Soroban contract upgrade candidates.

pub mod soroban_exec;
pub mod spec;
pub mod wasm_inspect;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chivyxgurad_evidence::report::DIFF_REPORT_SCHEMA_VERSION;
use chivyxgurad_evidence::{DiffReport, EvidenceError};
use thiserror::Error;

pub use crate::soroban_exec::execute_demo_target_scenarios;
pub use crate::spec::{
    DEFAULT_SUITE_NAME, EXPECTED_SOROBAN_PROTOCOL_VERSION, ScenarioKind, ScenarioRequirement,
    ScenarioSpec, SuiteSpec,
};
pub use crate::wasm_inspect::{
    ContractFunctionSummary, ContractParamSummary, ProtocolAlignment, WasmComparison,
    WasmExportKind, WasmImport, WasmMetadataSummary, compare_wasms, inspect_wasm,
    read_wasm_bounded,
};

/// Default deterministic UTC timestamp recorded when no explicit timestamp is configured.
pub const DEFAULT_GENERATED_AT_UTC: &str = "2026-12-22T00:00:00Z";

/// Error returned by the differential test runner.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RunnerError {
    /// Underlying I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Evidence serialization, hashing, or bounded file read error.
    #[error("evidence error: {0}")]
    Evidence(#[from] EvidenceError),
    /// Ephemeral cryptographic key generation or signing error.
    #[error("crypto error: {0}")]
    Crypto(#[from] chivyxgurad_crypto::CryptoError),
    /// Required WASM artifact path was missing.
    #[error("missing WASM artifact: {path}")]
    MissingArtifact {
        /// Path that was not found.
        path: String,
    },
    /// WASM artifact exceeded the maximum allowed size (`2 MiB`).
    #[error("WASM artifact {path} exceeds {max_bytes} bytes (observed {actual_bytes} bytes)")]
    WasmTooLarge {
        /// Artifact path or label.
        path: String,
        /// Configured upper bound in bytes.
        max_bytes: usize,
        /// Observed byte length.
        actual_bytes: u64,
    },
    /// WASM binary failed structural or Soroban custom-section validation.
    #[error("invalid {label} WASM binary: {detail}")]
    InvalidWasm {
        /// Logical role (`baseline`, `candidate`, or section name).
        label: String,
        /// Validation failure detail.
        detail: String,
    },
    /// Invalid runner configuration or suite input.
    #[error("invalid runner configuration: {0}")]
    InvalidInput(String),
    /// Scenario execution failed unexpectedly.
    #[error("scenario execution error: {0}")]
    Execution(String),
}

/// Configuration for executing a deterministic differential test suite between two Soroban WASMs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    /// Path to the baseline (V1) compiled Soroban `.wasm` binary.
    pub baseline_wasm_path: PathBuf,
    /// Path to the candidate (V2) compiled Soroban `.wasm` binary.
    pub candidate_wasm_path: PathBuf,
    /// Human-readable label for the baseline artifact (e.g. `"v1"`).
    pub baseline_label: String,
    /// Human-readable label for the candidate artifact (e.g. `"corrected-v2"`).
    pub candidate_label: String,
    /// Differential suite specification to run.
    pub suite: SuiteSpec,
    /// Deterministic UTC timestamp recorded in [`DiffReport::generated_at_utc`].
    pub generated_at_utc: String,
}

impl RunnerConfig {
    /// Creates a [`RunnerConfig`] with the default `demo-target` suite and `"v1"` / `"v2"` labels.
    #[must_use]
    pub fn new(
        baseline_wasm_path: impl AsRef<Path>,
        candidate_wasm_path: impl AsRef<Path>,
    ) -> Self {
        Self {
            baseline_wasm_path: baseline_wasm_path.as_ref().to_path_buf(),
            candidate_wasm_path: candidate_wasm_path.as_ref().to_path_buf(),
            baseline_label: "baseline".to_owned(),
            candidate_label: "candidate".to_owned(),
            suite: SuiteSpec::default_demo_target(),
            generated_at_utc: DEFAULT_GENERATED_AT_UTC.to_owned(),
        }
    }

    /// Sets human-readable baseline and candidate labels.
    #[must_use]
    pub fn with_labels(
        mut self,
        baseline_label: impl Into<String>,
        candidate_label: impl Into<String>,
    ) -> Self {
        self.baseline_label = baseline_label.into();
        self.candidate_label = candidate_label.into();
        self
    }

    /// Replaces the differential test [`SuiteSpec`].
    #[must_use]
    pub fn with_suite(mut self, suite: SuiteSpec) -> Self {
        self.suite = suite;
        self
    }

    /// Sets the `generated_at_utc` timestamp recorded in the resulting [`DiffReport`].
    #[must_use]
    pub fn with_generated_at_utc(mut self, generated_at_utc: impl Into<String>) -> Self {
        self.generated_at_utc = generated_at_utc.into();
        self
    }
}

/// Loads `baseline_wasm_path` and `candidate_wasm_path` with bounded reads (`<= 2 MiB`) and
/// executes the configured deterministic differential test suite.
///
/// # Errors
///
/// Returns [`RunnerError`] if reading or validating either WASM fails, configuration fields are
/// empty, or scenario execution fails to complete.
pub fn run_differential_suite(config: &RunnerConfig) -> Result<DiffReport, RunnerError> {
    let baseline_wasm = read_wasm_bounded(&config.baseline_wasm_path)?;
    let candidate_wasm = read_wasm_bounded(&config.candidate_wasm_path)?;
    run_differential_suite_bytes(config, &baseline_wasm, &candidate_wasm)
}

/// Executes the configured differential test suite directly over in-memory WASM byte slices.
///
/// # Errors
///
/// Returns [`RunnerError`] if configuration fields are invalid, WASM validation fails, or
/// scenario execution encounters an internal error.
pub fn run_differential_suite_bytes(
    config: &RunnerConfig,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> Result<DiffReport, RunnerError> {
    if config.baseline_label.trim().is_empty() || config.candidate_label.trim().is_empty() {
        return Err(RunnerError::InvalidInput(
            "baseline_label and candidate_label must be non-empty".to_owned(),
        ));
    }
    if config.suite.name.trim().is_empty() {
        return Err(RunnerError::InvalidInput(
            "suite.name must be non-empty".to_owned(),
        ));
    }
    if config.generated_at_utc.trim().is_empty() {
        return Err(RunnerError::InvalidInput(
            "generated_at_utc must be non-empty".to_owned(),
        ));
    }

    let (comparison, scenarios) =
        execute_demo_target_scenarios(&config.suite, baseline_wasm, candidate_wasm)?;
    let verdict = soroban_exec::derive_verdict(&config.suite.scenarios, &scenarios);

    let mut environment = BTreeMap::new();
    environment.insert(
        "baseline_bytes".to_owned(),
        comparison.baseline.size_bytes.to_string(),
    );
    environment.insert(
        "candidate_bytes".to_owned(),
        comparison.candidate.size_bytes.to_string(),
    );
    environment.insert(
        "baseline_protocol".to_owned(),
        comparison
            .baseline
            .protocol_version
            .map_or_else(|| "none".to_owned(), |v| v.to_string()),
    );
    environment.insert(
        "candidate_protocol".to_owned(),
        comparison
            .candidate
            .protocol_version
            .map_or_else(|| "none".to_owned(), |v| v.to_string()),
    );
    environment.insert("runner_crate".to_owned(), env!("CARGO_PKG_NAME").to_owned());
    environment.insert(
        "soroban_sdk_protocol".to_owned(),
        EXPECTED_SOROBAN_PROTOCOL_VERSION.to_string(),
    );

    Ok(DiffReport {
        schema_version: DIFF_REPORT_SCHEMA_VERSION,
        runner_version: env!("CARGO_PKG_VERSION").to_owned(),
        suite_name: config.suite.name.clone(),
        suite_hash: config.suite.compute_suite_hash().0,
        baseline_wasm_hash: comparison.baseline.sha256.0,
        candidate_wasm_hash: comparison.candidate.sha256.0,
        baseline_label: config.baseline_label.clone(),
        candidate_label: config.candidate_label.clone(),
        verdict,
        scenarios,
        skipped_checks: Vec::new(),
        environment,
        generated_at_utc: config.generated_at_utc.clone(),
    })
}
