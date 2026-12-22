//! Deterministic differential test engine for Soroban contract upgrade candidates.

use thiserror::Error;

/// Error returned by the differential test runner.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RunnerError {
    /// Scenario execution failed unexpectedly.
    #[error("scenario execution error: {0}")]
    Execution(String),
}

/// Placeholder runner configuration for P0 workspace bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerConfig {
    /// Optional fixture label.
    pub fixture_name: String,
}
