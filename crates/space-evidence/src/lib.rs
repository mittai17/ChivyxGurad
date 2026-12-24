//! Post-quantum signed aerospace evidence packets and independent verification.

use chivyxgurad_crypto::CryptoError;
use chivyxgurad_evidence::EvidenceError;
use chivyxgurad_protocol::ProtocolError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when creating or verifying a portable aerospace evidence packet.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SpaceEvidenceError {
    /// Protocol decoding failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Cryptographic verification failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// Bounded file I/O or JSON error.
    #[error("evidence error: {0}")]
    Evidence(#[from] EvidenceError),
}

/// Explicit distinction between cryptographic authenticity and scientific validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationScope {
    /// True only when hybrid signatures, digests, and policy bindings verify.
    pub cryptographically_verified: bool,
    /// Reflects whether independent scientific oracle validation was attached and passed.
    pub scientifically_validated: bool,
}
