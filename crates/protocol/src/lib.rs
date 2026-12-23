//! Canonical `no_std` binary wire protocol and domain constants for ChivyxGurad.
//!
//! This crate defines the exact fixed-width byte representations shared between
//! off-chain Rust tooling and on-chain Soroban `no_std` contracts.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod domain;
pub mod error;
pub mod manifest;
pub mod types;

pub use domain::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ID_ED25519_DOMAIN_V1, KEY_ID_MLDSA65_DOMAIN_V1,
    KEY_ROTATION_COMMITMENT_DOMAIN_V1, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, RELEASE_DOMAIN_V1,
    RELEASE_MANIFEST_V1_LEN, RELEASE_MANIFEST_VERSION_V1, REVIEW_ATTESTATION_DOMAIN_V1,
    SPACE_EVIDENCE_DOMAIN_V1, SPACE_EVIDENCE_MANIFEST_V1_LEN, SPACE_EVIDENCE_VERSION_V1,
};
pub use error::ProtocolError;
pub use manifest::{ReleaseManifestV1, SpaceEvidenceManifestV1};
pub use types::{
    ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind, SignatureAlgorithm,
    SignerRole,
};
