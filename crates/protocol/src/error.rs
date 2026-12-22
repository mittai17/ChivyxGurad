//! Protocol decoding and validation error types.

use core::fmt;

/// Error returned when decoding or validating canonical ChivyxGurad protocol bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Input slice length did not match the exact fixed manifest length.
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Domain separation prefix did not match the expected protocol tag.
    InvalidDomain,
    /// Format version is not supported by this decoder.
    UnsupportedFormatVersion(u16),
    /// Operation byte does not map to a valid [`crate::OperationKind`].
    InvalidOperation(u8),
    /// Verdict byte does not map to a valid [`crate::EvidenceVerdict`].
    InvalidVerdict(u8),
    /// Role byte does not map to a valid [`crate::SignerRole`].
    InvalidRole(u8),
    /// Algorithm byte does not map to a valid [`crate::SignatureAlgorithm`].
    InvalidAlgorithm(u8),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid manifest length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidDomain => f.write_str("invalid protocol domain tag"),
            Self::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported manifest format version: {v}")
            }
            Self::InvalidOperation(op) => write!(f, "invalid operation code: {op}"),
            Self::InvalidVerdict(v) => write!(f, "invalid evidence verdict code: {v}"),
            Self::InvalidRole(r) => write!(f, "invalid signer role code: {r}"),
            Self::InvalidAlgorithm(a) => write!(f, "invalid signature algorithm code: {a}"),
        }
    }
}

impl core::error::Error for ProtocolError {}
