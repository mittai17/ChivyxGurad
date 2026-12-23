//! Domain separation tags, wire version numbers, and cryptographic size constants.

/// Exact domain separation prefix for `ReleaseManifestV1` payloads (22 bytes).
pub const RELEASE_DOMAIN_V1: &[u8; 22] = b"CHIVYXGURAD/RELEASE/V1";

/// Exact domain separation prefix for `SpaceEvidenceManifestV1` payloads (29 bytes).
pub const SPACE_EVIDENCE_DOMAIN_V1: &[u8; 29] = b"CHIVYXGURAD/SPACE-EVIDENCE/V1";

/// Domain prefix for P1 key-rotation commitment preimages (27 bytes).
pub const KEY_ROTATION_COMMITMENT_DOMAIN_V1: &[u8; 27] = b"CHIVYXGURAD/KEY-ROTATION/V1";

/// Domain prefix for P1 independent reviewer attestation messages (33 bytes).
pub const REVIEW_ATTESTATION_DOMAIN_V1: &[u8; 33] = b"CHIVYXGURAD/REVIEW-ATTESTATION/V1";

/// Domain prefix used when deriving a 32-byte Ed25519 [`crate::KeyId`].
pub const KEY_ID_ED25519_DOMAIN_V1: &[u8; 29] = b"CHIVYXGURAD/KEY-ID/ED25519/V1";

/// Domain prefix used when deriving a 32-byte ML-DSA-65 [`crate::KeyId`].
pub const KEY_ID_MLDSA65_DOMAIN_V1: &[u8; 31] = b"CHIVYXGURAD/KEY-ID/ML-DSA-65/V1";

/// Wire format version for [`crate::ReleaseManifestV1`].
pub const RELEASE_MANIFEST_VERSION_V1: u16 = 1;

/// Wire format version for [`crate::SpaceEvidenceManifestV1`].
pub const SPACE_EVIDENCE_VERSION_V1: u16 = 1;

/// Exact encoded byte length of [`crate::ReleaseManifestV1`].
pub const RELEASE_MANIFEST_V1_LEN: usize = 340;

/// Exact encoded byte length of [`crate::SpaceEvidenceManifestV1`].
pub const SPACE_EVIDENCE_MANIFEST_V1_LEN: usize = 308;

/// Raw Ed25519 public key length in bytes.
pub const ED25519_PUBKEY_LEN: usize = 32;

/// Raw Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// Raw FIPS 204 ML-DSA-65 public key length in bytes.
pub const MLDSA65_PUBKEY_LEN: usize = 1952;

/// Raw FIPS 204 ML-DSA-65 signature length in bytes.
pub const MLDSA65_SIG_LEN: usize = 3309;
