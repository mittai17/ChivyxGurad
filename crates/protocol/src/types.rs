//! Strongly typed identifiers and enum discriminants for ChivyxGurad manifests.

use crate::error::ProtocolError;

/// A 32-byte SHA-256 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Digest32(pub [u8; 32]);

impl Digest32 {
    /// Returns the all-zero digest sentinel (used only where explicitly documented).
    pub const fn zero() -> Self {
        Self([0_u8; 32])
    }

    /// Returns the underlying 32-byte array.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for Digest32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for Digest32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// A 32-byte domain-separated public key identifier (`SHA-256(KEY_ID_DOMAIN || pubkey)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct KeyId(pub [u8; 32]);

impl KeyId {
    /// Returns the underlying 32-byte array.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for KeyId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for KeyId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Raw 32-byte Stellar contract hash extracted from a `C...` StrKey address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct ContractId32(pub [u8; 32]);

impl ContractId32 {
    /// Returns the underlying 32-byte array.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for ContractId32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for ContractId32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// 32-byte Stellar network identifier (`SHA-256(network_passphrase)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct NetworkId32(pub [u8; 32]);

impl NetworkId32 {
    /// Returns the underlying 32-byte array.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AsRef<[u8]> for NetworkId32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 32]> for NetworkId32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Explicit operation type authorized by a signed manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum OperationKind {
    /// Authorize upgrading a Soroban contract to an exact candidate WASM hash.
    ContractUpgrade = 1,
    /// Authorize rotating pinned classical/PQ keys and incrementing `policy_epoch`.
    KeyRotation = 2,
    /// Authorize freezing future releases on a policy gate.
    PolicyFreeze = 3,
    /// Authorize unfreezing releases on a policy gate.
    PolicyUnfreeze = 4,
    /// Authorize publishing a Section 25 aerospace evidence commitment.
    SpaceEvidence = 5,
}

impl OperationKind {
    /// Encodes the discriminant as a single wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::ContractUpgrade => 1,
            Self::KeyRotation => 2,
            Self::PolicyFreeze => 3,
            Self::PolicyUnfreeze => 4,
            Self::SpaceEvidence => 5,
        }
    }
}

impl TryFrom<u8> for OperationKind {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::ContractUpgrade),
            2 => Ok(Self::KeyRotation),
            3 => Ok(Self::PolicyFreeze),
            4 => Ok(Self::PolicyUnfreeze),
            5 => Ok(Self::SpaceEvidence),
            other => Err(ProtocolError::InvalidOperation(other)),
        }
    }
}

/// Evidence verdict recorded by signers in a release manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum EvidenceVerdict {
    /// All required scenarios passed with no regressions.
    Passed = 1,
    /// Required scenarios passed with documented non-blocking warnings.
    PassedWithWarnings = 2,
    /// One or more scenarios failed; must not authorize an upgrade.
    Failed = 3,
    /// Required evidence or checks were missing or errored; must fail closed.
    Incomplete = 4,
}

impl EvidenceVerdict {
    /// Encodes the discriminant as a single wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Passed => 1,
            Self::PassedWithWarnings => 2,
            Self::Failed => 3,
            Self::Incomplete => 4,
        }
    }
}

impl TryFrom<u8> for EvidenceVerdict {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Passed),
            2 => Ok(Self::PassedWithWarnings),
            3 => Ok(Self::Failed),
            4 => Ok(Self::Incomplete),
            other => Err(ProtocolError::InvalidVerdict(other)),
        }
    }
}

/// Organizational role assigned to an authorized signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum SignerRole {
    /// Contract maintainer responsible for release artifact selection.
    Maintainer = 1,
    /// Security reviewer attesting to differential test and diff review.
    SecurityReviewer = 2,
    /// Protocol governance signer.
    Governance = 3,
}

impl SignerRole {
    /// Encodes the discriminant as a single wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Maintainer => 1,
            Self::SecurityReviewer => 2,
            Self::Governance => 3,
        }
    }
}

impl TryFrom<u8> for SignerRole {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Maintainer),
            2 => Ok(Self::SecurityReviewer),
            3 => Ok(Self::Governance),
            other => Err(ProtocolError::InvalidRole(other)),
        }
    }
}

/// Supported signature algorithms in ChivyxGurad V1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// Classical Ed25519 (RFC 8032).
    Ed25519 = 1,
    /// Post-quantum ML-DSA-65 (NIST FIPS 204, Security Category 3).
    MlDsa65 = 2,
}

impl SignatureAlgorithm {
    /// Encodes the discriminant as a single wire byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::MlDsa65 => 2,
        }
    }
}

impl TryFrom<u8> for SignatureAlgorithm {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::MlDsa65),
            other => Err(ProtocolError::InvalidAlgorithm(other)),
        }
    }
}
