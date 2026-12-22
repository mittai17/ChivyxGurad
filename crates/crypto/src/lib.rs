//! Off-chain Ed25519 + ML-DSA-65 hybrid signing, verification, and zeroized key management.

use chivyxgurad_protocol::{Digest32, KeyId};
use thiserror::Error;

/// Error returned by off-chain cryptographic operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// Signature verification failed.
    #[error("signature verification failed")]
    InvalidSignature,
}

/// Computes the SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> Digest32 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    Digest32(hasher.finalize().into())
}

/// Derives a domain-separated [`KeyId`] for a 32-byte Ed25519 public key.
pub fn compute_ed25519_key_id(pubkey: &[u8; 32]) -> KeyId {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(chivyxgurad_protocol::KEY_ID_ED25519_DOMAIN_V1);
    hasher.update(pubkey);
    KeyId(hasher.finalize().into())
}
