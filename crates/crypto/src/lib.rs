//! Off-chain Ed25519 + ML-DSA-65 hybrid signing, verification, and zeroized key management.

pub mod ed25519;
pub mod keyfile;
pub mod mldsa;

use chivyxgurad_protocol::{
    Digest32, KEY_ID_ED25519_DOMAIN_V1, KEY_ID_MLDSA65_DOMAIN_V1,
    KEY_ROTATION_COMMITMENT_DOMAIN_V1, KeyId, MLDSA65_PUBKEY_LEN, NetworkId32,
    REVIEW_ATTESTATION_DOMAIN_V1, SignerRole,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use crate::ed25519::{Ed25519SigningKey, verify_ed25519_strict};
pub use crate::keyfile::{
    LoadedSigningKey, load_ed25519_key_file, load_key_file, load_mldsa65_key_file,
    save_ed25519_key_file, save_key_file, save_mldsa65_key_file,
};
pub use crate::mldsa::{MlDsa65SigningKey, verify_mldsa65};

/// Error returned by off-chain cryptographic operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// OS cryptographic random number generator failed.
    #[error("random number generator failure: {0}")]
    Rng(String),
    /// Public key bytes are malformed or represent an invalid point.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// Signature decoding or verification failed.
    #[error("signature verification failed")]
    InvalidSignature,
    /// ML-DSA-65 signing failed.
    #[error("ml-dsa-65 signing failed")]
    SigningFailed,
    /// Key file I/O error.
    #[error("key file i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Key file permissions are too permissive or invalid.
    #[error("insecure key file permissions: {detail}")]
    InsecurePermissions {
        /// Human-readable reason permissions were rejected.
        detail: String,
    },
    /// Key file format, magic header, checksum, or algorithm tag is invalid.
    #[error("invalid key file format: {detail}")]
    InvalidKeyFile {
        /// Non-secret format error description.
        detail: String,
    },
    /// Key file algorithm does not match the requested key type.
    #[error("key algorithm mismatch: expected {expected}, found {found}")]
    AlgorithmMismatch {
        /// Expected algorithm label.
        expected: &'static str,
        /// Observed algorithm label.
        found: &'static str,
    },
}

/// Computes the SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    Digest32(hasher.finalize().into())
}

/// Computes the 32-byte Stellar network identifier (`SHA-256(network_passphrase)`).
pub fn compute_network_id(passphrase: &str) -> NetworkId32 {
    NetworkId32(sha256(passphrase.as_bytes()).0)
}

/// Computes the P1 key-rotation commitment binding new public keys, roles, and epoch.
///
/// The commitment layout is domain-separated and big-endian:
/// `KEY_ROTATION_COMMITMENT_DOMAIN_V1 || new_ed25519 || new_ml_dsa_65 ||
/// new_classical_role (u32 BE) || new_pq_role (u32 BE) || new_policy_epoch (u64 BE)`.
pub fn compute_key_rotation_commitment(
    new_classical_pubkey: &[u8; 32],
    new_pq_pubkey: &[u8; MLDSA65_PUBKEY_LEN],
    new_classical_role: SignerRole,
    new_pq_role: SignerRole,
    new_policy_epoch: u64,
) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ROTATION_COMMITMENT_DOMAIN_V1);
    hasher.update(new_classical_pubkey);
    hasher.update(new_pq_pubkey);
    hasher.update(u32::from(new_classical_role.to_u8()).to_be_bytes());
    hasher.update(u32::from(new_pq_role.to_u8()).to_be_bytes());
    hasher.update(new_policy_epoch.to_be_bytes());
    Digest32(hasher.finalize().into())
}

/// Computes the domain-separated message signed by independent reviewer keys.
///
/// The signed message is `REVIEW_ATTESTATION_DOMAIN_V1 || SHA-256(manifest_bytes)`.
pub fn compute_reviewer_attestation_message(manifest_bytes: &[u8]) -> [u8; 65] {
    let digest = sha256(manifest_bytes);
    let mut message = [0_u8; 65];
    message[..33].copy_from_slice(REVIEW_ATTESTATION_DOMAIN_V1);
    message[33..].copy_from_slice(&digest.0);
    message
}

/// Derives a domain-separated [`KeyId`] for a 32-byte Ed25519 public key.
pub fn compute_ed25519_key_id(pubkey: &[u8; 32]) -> KeyId {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_ED25519_DOMAIN_V1);
    hasher.update(pubkey);
    KeyId(hasher.finalize().into())
}

/// Derives a domain-separated [`KeyId`] for a 1,952-byte ML-DSA-65 public key.
pub fn compute_mldsa65_key_id(pubkey: &[u8; MLDSA65_PUBKEY_LEN]) -> KeyId {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_MLDSA65_DOMAIN_V1);
    hasher.update(pubkey);
    KeyId(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_id_matches_stellar_testnet_hash() {
        let id = compute_network_id("Test SDF Network ; September 2015");
        assert_eq!(
            hex::encode(id.0),
            "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472"
        );
    }

    #[test]
    fn key_ids_are_domain_separated() {
        let ed_pk = [0x11_u8; 32];
        let pq_pk = [0x22_u8; MLDSA65_PUBKEY_LEN];

        let ed_id = compute_ed25519_key_id(&ed_pk);
        let pq_id = compute_mldsa65_key_id(&pq_pk);

        assert_ne!(ed_id.0, sha256(&ed_pk).0);
        assert_ne!(pq_id.0, sha256(&pq_pk).0);
        assert_ne!(ed_id, pq_id);
    }

    #[test]
    fn p1_rotation_commitment_and_reviewer_message_are_domain_separated() {
        let ed = [0x11_u8; 32];
        let pq = [0x22_u8; MLDSA65_PUBKEY_LEN];
        let a = compute_key_rotation_commitment(
            &ed,
            &pq,
            SignerRole::Maintainer,
            SignerRole::SecurityReviewer,
            2,
        );
        let b = compute_key_rotation_commitment(
            &ed,
            &pq,
            SignerRole::Maintainer,
            SignerRole::SecurityReviewer,
            3,
        );
        assert_ne!(a, b, "epoch must be bound into the rotation commitment");
        let mut pq2 = pq;
        pq2[0] ^= 1;
        assert_ne!(
            a,
            compute_key_rotation_commitment(
                &ed,
                &pq2,
                SignerRole::Maintainer,
                SignerRole::SecurityReviewer,
                2,
            ),
            "new PQ public key must be bound into the rotation commitment"
        );

        let message = compute_reviewer_attestation_message(&[0xAA; 340]);
        assert_eq!(&message[..33], REVIEW_ATTESTATION_DOMAIN_V1);
        assert_ne!(
            message,
            compute_reviewer_attestation_message(&[0xAB; 340]),
            "manifest digest must be bound into reviewer attestation"
        );
    }
}
