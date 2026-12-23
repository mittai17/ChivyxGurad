//! Public policy, receipt, build metadata, and human-readable manifest JSON views.

use chivyxgurad_crypto::{compute_ed25519_key_id, compute_mldsa65_key_id, sha256};
use chivyxgurad_protocol::{
    Digest32, EvidenceVerdict, MLDSA65_PUBKEY_LEN, OperationKind, RELEASE_MANIFEST_VERSION_V1,
    ReleaseManifestV1, SignerRole,
};
use serde::{Deserialize, Serialize};

use crate::serde_helpers::{
    hex_mldsa65_pk, hex32, operation_serde, opt_hex32, role_serde, serialize_canonical_json,
    verdict_serde,
};
use crate::{EvidenceError, MAX_JSON_METADATA_BYTES, ReleaseStatus};

/// Current supported schema version for metadata JSON files.
pub const METADATA_SCHEMA_VERSION: u16 = 1;

/// Maximum independent reviewer keys supported by the release gate.
pub const MAX_POLICY_REVIEWERS: usize = 8;

/// Public hybrid signer and gate policy metadata (`policy-public.json`).
///
/// Contains strictly public keys, key IDs, roles, and contract identifiers — never secret keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPublic {
    /// Schema version (must equal [`METADATA_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Stellar network identifier (`SHA-256(network_passphrase)`).
    #[serde(with = "hex32")]
    pub network_id: [u8; 32],
    /// Optional human-readable Stellar network passphrase.
    pub network_passphrase: Option<String>,
    /// Raw 32-byte gate contract ID.
    #[serde(with = "hex32")]
    pub gate_contract_id: [u8; 32],
    /// Optional `C...` StrKey address for the gate contract.
    pub gate_contract_strkey: Option<String>,
    /// Raw 32-byte target contract ID.
    #[serde(with = "hex32")]
    pub target_contract_id: [u8; 32],
    /// Optional `C...` StrKey address for the target contract.
    pub target_contract_strkey: Option<String>,
    /// Pinned 32-byte Ed25519 public key.
    #[serde(with = "hex32")]
    pub classical_pubkey: [u8; 32],
    /// Pinned 32-byte Ed25519 [`chivyxgurad_protocol::KeyId`].
    #[serde(with = "hex32")]
    pub classical_key_id: [u8; 32],
    /// Pinned role for the classical key.
    #[serde(with = "role_serde")]
    pub classical_role: SignerRole,
    /// Pinned 1,952-byte ML-DSA-65 public key.
    #[serde(with = "hex_mldsa65_pk")]
    pub pq_pubkey: [u8; MLDSA65_PUBKEY_LEN],
    /// Pinned 32-byte ML-DSA-65 [`chivyxgurad_protocol::KeyId`].
    #[serde(with = "hex32")]
    pub pq_key_id: [u8; 32],
    /// Pinned role for the post-quantum key.
    #[serde(with = "role_serde")]
    pub pq_role: SignerRole,
    /// Active monotonic policy epoch (`>= 1`).
    pub policy_epoch: u64,
    /// Last executed release sequence (`0` before first upgrade).
    pub last_release_seq: u64,
    /// Currently active contract WASM SHA-256 digest.
    #[serde(with = "hex32")]
    pub current_wasm_hash: [u8; 32],
    /// Currently active contract version.
    pub current_version: u32,
    /// Whether policy releases are currently frozen.
    pub frozen: bool,
    /// Ordered independent Ed25519 review keys. Empty in legacy snapshots.
    #[serde(default)]
    pub reviewer_pubkeys: Vec<[u8; 32]>,
    /// Minimum number of distinct reviewer signatures.
    #[serde(default)]
    pub reviewer_threshold: u32,
}

impl PolicyPublic {
    /// Verifies hybrid key IDs and the bounded, independent reviewer roster.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::InvalidBinding`] if an ID or reviewer configuration is invalid.
    pub fn validate_key_ids(&self) -> Result<(), EvidenceError> {
        let expected_classical = compute_ed25519_key_id(&self.classical_pubkey);
        if expected_classical.0 != self.classical_key_id {
            return Err(EvidenceError::InvalidBinding {
                detail: "classical_key_id does not match classical_pubkey".to_owned(),
            });
        }
        let expected_pq = compute_mldsa65_key_id(&self.pq_pubkey);
        if expected_pq.0 != self.pq_key_id {
            return Err(EvidenceError::InvalidBinding {
                detail: "pq_key_id does not match pq_pubkey".to_owned(),
            });
        }
        if self.reviewer_pubkeys.len() > MAX_POLICY_REVIEWERS
            || usize::try_from(self.reviewer_threshold)
                .map_or(true, |threshold| threshold > self.reviewer_pubkeys.len())
            || self.reviewer_pubkeys.iter().enumerate().any(|(i, key)| {
                key == &self.classical_pubkey || self.reviewer_pubkeys[..i].contains(key)
            })
        {
            return Err(EvidenceError::InvalidBinding {
                detail: "invalid or non-independent reviewer policy".into(),
            });
        }
        Ok(())
    }

    /// Serializes [`PolicyPublic`] into canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] or [`EvidenceError::FileTooLarge`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        serialize_bounded_metadata(self, "policy-public.json")
    }

    /// Parses [`PolicyPublic`] from JSON bytes, enforcing size and schema-version bounds.
    ///
    /// # Errors
    ///
    /// Rejects oversized or invalid JSON, incorrect schema version, and partial reviewer policy.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let parsed: Self = parse_bounded_metadata(bytes, "policy-public.json")?;
        if parsed.schema_version != METADATA_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "PolicyPublic",
                version: parsed.schema_version,
            });
        }
        let raw: serde_json::Value = serde_json::from_slice(bytes)?;
        if raw.get("reviewer_pubkeys").is_some() != raw.get("reviewer_threshold").is_some() {
            return Err(EvidenceError::InvalidBinding {
                detail: "partial reviewer policy fields".into(),
            });
        }
        Ok(parsed)
    }
}

/// Additional public approval evidence for reviewer thresholds and key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuthorization {
    /// Evidence schema version.
    pub schema_version: u16,
    /// Independent Ed25519 approvals over the domain-separated manifest digest.
    pub reviewers: Vec<ReviewerApproval>,
    /// Required only for key rotation.
    pub replacement_keys: Option<ReplacementKeys>,
}

impl PolicyAuthorization {
    /// Parses bounded P1 authorization evidence.
    ///
    /// # Errors
    ///
    /// Rejects malformed, oversized, unsupported, or excessive reviewer entries.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let value: Self = parse_bounded_metadata(bytes, "policy-authorization.json")?;
        if value.schema_version != METADATA_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "PolicyAuthorization",
                version: value.schema_version,
            });
        }
        if value.reviewers.len() > MAX_POLICY_REVIEWERS {
            return Err(EvidenceError::InvalidBinding {
                detail: "too many reviewer approvals".into(),
            });
        }
        Ok(value)
    }

    /// Serializes P1 authorization evidence as bounded canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] on serialization or invalid data.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        let bytes = serialize_bounded_metadata(self, "policy-authorization.json")?;
        Self::from_json_bytes(&bytes)?;
        Ok(bytes)
    }
}

/// One publicly verifiable independent review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerApproval {
    /// Zero-based index into the policy's ordered reviewer keys.
    pub reviewer_index: u32,
    /// A 64-byte Ed25519 signature encoded in hexadecimal.
    pub signature_hex: String,
}

/// New hybrid public keys and roles committed to by a key rotation manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplacementKeys {
    /// Replacement Ed25519 public key.
    #[serde(with = "hex32")]
    pub classical_pubkey: [u8; 32],
    /// Replacement ML-DSA-65 public key.
    #[serde(with = "hex_mldsa65_pk")]
    pub pq_pubkey: [u8; MLDSA65_PUBKEY_LEN],
    /// Replacement classical signing role.
    #[serde(with = "role_serde")]
    pub classical_role: SignerRole,
    /// Replacement post-quantum signing role.
    #[serde(with = "role_serde")]
    pub pq_role: SignerRole,
}

/// On-chain release execution receipt (`receipt.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptRecord {
    /// Schema version (must equal [`METADATA_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Network label (`testnet`, `standalone`, `futurenet`).
    pub network: String,
    /// Stellar network identifier (`SHA-256(network_passphrase)`).
    #[serde(with = "hex32")]
    pub network_id: [u8; 32],
    /// Submitted Stellar transaction hash.
    pub tx_hash: String,
    /// Final ledger sequence where the transaction settled.
    pub ledger: u32,
    /// Observed release status.
    pub status: ReleaseStatus,
    /// SHA-256 digest of the canonical 340-byte `manifest.bin`.
    #[serde(with = "hex32")]
    pub manifest_digest: [u8; 32],
    /// Approved candidate WASM SHA-256 digest.
    #[serde(with = "hex32")]
    pub new_wasm_hash: [u8; 32],
    /// Committed differential test report SHA-256 digest.
    #[serde(with = "hex32")]
    pub report_hash: [u8; 32],
    /// Executed release sequence.
    pub release_seq: u64,
    /// Active policy epoch at execution time.
    pub policy_epoch: u64,
    /// Target version activated by this release.
    pub target_version: u32,
    /// Observed active contract WASM hash fetched after execution, if checked.
    #[serde(with = "opt_hex32")]
    pub observed_wasm_hash: Option<[u8; 32]>,
}

impl ReceiptRecord {
    /// Serializes [`ReceiptRecord`] into canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] or [`EvidenceError::FileTooLarge`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        serialize_bounded_metadata(self, "receipt.json")
    }

    /// Parses [`ReceiptRecord`] from JSON bytes, enforcing size and schema-version bounds.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if `bytes` is oversized, invalid JSON, or wrong schema version.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let parsed: Self = parse_bounded_metadata(bytes, "receipt.json")?;
        if parsed.schema_version != METADATA_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "ReceiptRecord",
                version: parsed.schema_version,
            });
        }
        Ok(parsed)
    }
}

/// Deterministic source and toolchain provenance record (`build-info.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    /// Schema version (must equal [`METADATA_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Git commit SHA used to build the candidate artifact.
    pub git_commit: String,
    /// Rust compiler version string (`rustc --version`).
    pub rustc_version: String,
    /// Optional Stellar CLI version string (`stellar --version`).
    pub stellar_cli_version: Option<String>,
    /// SHA-256 digest of `Cargo.lock`.
    #[serde(with = "hex32")]
    pub cargo_lock_digest: [u8; 32],
    /// SHA-256 digest of the built `candidate.wasm`.
    #[serde(with = "hex32")]
    pub artifact_sha256: [u8; 32],
    /// Compilation target triple (e.g., `wasm32v1-none`).
    pub target_triple: String,
    /// Cargo build profile (e.g., `release`).
    pub profile: String,
}

impl BuildInfo {
    /// Serializes [`BuildInfo`] into canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] or [`EvidenceError::FileTooLarge`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        serialize_bounded_metadata(self, "build-info.json")
    }

    /// Computes the SHA-256 `build_commitment` over [`Self::to_canonical_json`].
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if serialization fails or exceeds size limits.
    pub fn compute_commitment(&self) -> Result<Digest32, EvidenceError> {
        Ok(sha256(&self.to_canonical_json()?))
    }

    /// Parses [`BuildInfo`] from JSON bytes, enforcing size and schema-version bounds.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if `bytes` is oversized, invalid JSON, or wrong schema version.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let parsed: Self = parse_bounded_metadata(bytes, "build-info.json")?;
        if parsed.schema_version != METADATA_SCHEMA_VERSION {
            return Err(EvidenceError::UnsupportedSchemaVersion {
                kind: "BuildInfo",
                version: parsed.schema_version,
            });
        }
        Ok(parsed)
    }
}

/// Human-readable JSON view (`manifest.json`) corresponding to canonical 340-byte `manifest.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestView {
    /// Wire format version (must equal [`RELEASE_MANIFEST_VERSION_V1`]).
    pub format_version: u16,
    /// Authorized operation kind.
    #[serde(with = "operation_serde")]
    pub operation: OperationKind,
    /// Stellar network identifier.
    #[serde(with = "hex32")]
    pub network_id: [u8; 32],
    /// Authorizing policy gate contract ID.
    #[serde(with = "hex32")]
    pub gate_contract_id: [u8; 32],
    /// Target contract ID.
    #[serde(with = "hex32")]
    pub target_contract_id: [u8; 32],
    /// Expected active WASM SHA-256 before upgrade.
    #[serde(with = "hex32")]
    pub expected_prev_wasm_hash: [u8; 32],
    /// Candidate WASM SHA-256.
    #[serde(with = "hex32")]
    pub new_wasm_hash: [u8; 32],
    /// Monotonic target contract version.
    pub target_version: u32,
    /// Committed `report.json` SHA-256.
    #[serde(with = "hex32")]
    pub report_hash: [u8; 32],
    /// Committed `build-info.json` SHA-256 (or all zeroes if omitted).
    #[serde(with = "hex32")]
    pub build_commitment: [u8; 32],
    /// Signer-attested evidence verdict.
    #[serde(with = "verdict_serde")]
    pub verdict: EvidenceVerdict,
    /// Expected active policy epoch.
    pub policy_epoch: u64,
    /// Monotonic release sequence.
    pub release_seq: u64,
    /// Inclusive expiration ledger sequence.
    pub expires_at_ledger: u32,
    /// Expected Ed25519 key identifier.
    #[serde(with = "hex32")]
    pub classical_key_id: [u8; 32],
    /// Expected ML-DSA-65 key identifier.
    #[serde(with = "hex32")]
    pub pq_key_id: [u8; 32],
    /// Classical signer role.
    #[serde(with = "role_serde")]
    pub classical_role: SignerRole,
    /// Post-quantum signer role.
    #[serde(with = "role_serde")]
    pub pq_role: SignerRole,
    /// Computed SHA-256 digest of the canonical 340-byte `manifest.bin`.
    #[serde(with = "hex32")]
    pub manifest_digest: [u8; 32],
}

impl ManifestView {
    /// Builds a [`ManifestView`] from a canonical [`ReleaseManifestV1`].
    pub fn from_manifest(manifest: &ReleaseManifestV1) -> Self {
        let raw = manifest.encode_bytes();
        let digest = sha256(&raw);
        Self {
            format_version: RELEASE_MANIFEST_VERSION_V1,
            operation: manifest.operation,
            network_id: manifest.network_id.0,
            gate_contract_id: manifest.gate_contract_id.0,
            target_contract_id: manifest.target_contract_id.0,
            expected_prev_wasm_hash: manifest.expected_prev_wasm_hash.0,
            new_wasm_hash: manifest.new_wasm_hash.0,
            target_version: manifest.target_version,
            report_hash: manifest.report_hash.0,
            build_commitment: manifest.build_commitment.0,
            verdict: manifest.verdict,
            policy_epoch: manifest.policy_epoch,
            release_seq: manifest.release_seq,
            expires_at_ledger: manifest.expires_at_ledger,
            classical_key_id: manifest.classical_key_id.0,
            pq_key_id: manifest.pq_key_id.0,
            classical_role: manifest.classical_role,
            pq_role: manifest.pq_role,
            manifest_digest: digest.0,
        }
    }

    /// Serializes [`ManifestView`] into canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::Json`] or [`EvidenceError::FileTooLarge`].
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, EvidenceError> {
        serialize_bounded_metadata(self, "manifest.json")
    }
}

fn serialize_bounded_metadata<T: Serialize>(
    value: &T,
    name: &'static str,
) -> Result<Vec<u8>, EvidenceError> {
    let bytes = serialize_canonical_json(value)?;
    if bytes.len() > MAX_JSON_METADATA_BYTES {
        return Err(EvidenceError::FileTooLarge {
            path: name.to_owned(),
            max_bytes: MAX_JSON_METADATA_BYTES,
            actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        });
    }
    Ok(bytes)
}

fn parse_bounded_metadata<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    name: &'static str,
) -> Result<T, EvidenceError> {
    if bytes.len() > MAX_JSON_METADATA_BYTES {
        return Err(EvidenceError::FileTooLarge {
            path: name.to_owned(),
            max_bytes: MAX_JSON_METADATA_BYTES,
            actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        });
    }
    Ok(serde_json::from_slice(bytes)?)
}
