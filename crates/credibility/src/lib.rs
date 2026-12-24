//! Independent dense oracle harness and probability validation suite.

use chivyxgurad_conjunction::ConjunctionError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by the credibility validation harness.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CredibilityError {
    /// Underlying conjunction engine error.
    #[error("conjunction error: {0}")]
    Conjunction(#[from] ConjunctionError),
    /// Invalid reference scene or matching tolerance.
    #[error("invalid credibility harness input: {0}")]
    InvalidInput(String),
}

/// Measured completeness and precision metrics against an independent oracle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredibilityMetrics {
    /// True positives matched within tolerance.
    pub true_positives: usize,
    /// False positives not present in oracle answer key.
    pub false_positives: usize,
    /// Missed true conjunctions.
    pub false_negatives: usize,
    /// Recall (`TP / (TP + FN)`), or `None` when denominator is zero.
    pub recall: Option<f64>,
    /// Precision (`TP / (TP + FP)`), or `None` when denominator is zero.
    pub precision: Option<f64>,
}
