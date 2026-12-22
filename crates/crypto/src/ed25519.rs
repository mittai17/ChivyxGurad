//! Classical Ed25519 signing and strict verification.

use core::fmt;

use chivyxgurad_protocol::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KeyId};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, compute_ed25519_key_id};

/// Zeroized Ed25519 signing key with secret-redacted [`fmt::Debug`] and no [`Clone`].
#[derive(ZeroizeOnDrop)]
pub struct Ed25519SigningKey {
    inner: SigningKey,
}

impl Ed25519SigningKey {
    /// Generates a new Ed25519 signing key using the OS cryptographic RNG.
    ///
    /// # Panics
    ///
    /// Panics if the OS cryptographic random number generator fails. Use
    /// [`Self::try_generate`] when fallible error handling is desired.
    pub fn generate() -> Self {
        Self::try_generate().expect("OS cryptographic RNG must be available")
    }

    /// Generates a new Ed25519 signing key using the OS cryptographic RNG.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Rng`] if `getrandom` fails.
    pub fn try_generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|e| CryptoError::Rng(e.to_string()))?;
        Ok(Self::from_seed_ref(&seed))
    }

    /// Constructs an Ed25519 signing key from a 32-byte seed, wiping the local seed copy.
    pub fn from_seed_bytes(mut seed: [u8; 32]) -> Self {
        let key = Self::from_seed_ref(&seed);
        seed.zeroize();
        key
    }

    /// Constructs an Ed25519 signing key by borrowing a 32-byte seed slice.
    pub(crate) fn from_seed_ref(seed: &[u8; 32]) -> Self {
        Self {
            inner: SigningKey::from_bytes(seed),
        }
    }

    /// Returns the 32-byte compressed Edwards-y verifying key.
    pub fn verifying_key_bytes(&self) -> [u8; ED25519_PUBKEY_LEN] {
        self.inner.verifying_key().to_bytes()
    }

    /// Returns the domain-separated [`KeyId`] for this key's public key.
    pub fn key_id(&self) -> KeyId {
        compute_ed25519_key_id(&self.verifying_key_bytes())
    }

    /// Signs `message` using RFC 8032 Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.inner.sign(message).to_bytes()
    }

    /// Borrows the raw 32-byte seed for internal key-file serialization.
    pub(crate) fn as_seed_bytes(&self) -> &[u8; 32] {
        self.inner.as_bytes()
    }
}

impl Zeroize for Ed25519SigningKey {
    fn zeroize(&mut self) {
        // Assigning an all-zero key drops the previous `SigningKey` and runs its `ZeroizeOnDrop`.
        self.inner = SigningKey::from_bytes(&[0_u8; 32]);
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("key_id", &self.key_id())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Verifies an Ed25519 signature strictly, rejecting malleable and small-order encodings.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidPublicKey`] if `pubkey` fails point decompression, or
/// [`CryptoError::InvalidSignature`] if `verify_strict` fails.
pub fn verify_ed25519_strict(
    pubkey: &[u8; ED25519_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;

    #[test]
    fn sign_and_verify_strict_roundtrip() {
        let seed = sha256(b"chivyxgurad-test-ed25519-roundtrip").0;
        let sk = Ed25519SigningKey::from_seed_bytes(seed);
        let pk = sk.verifying_key_bytes();
        let msg = b"CHIVYXGURAD/RELEASE/V1-test-payload";

        let sig = sk.sign(msg);
        assert!(verify_ed25519_strict(&pk, msg, &sig).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_ed25519_strict(&pk, msg, &bad_sig).is_err());

        assert!(verify_ed25519_strict(&pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn debug_redacts_secret_bytes() {
        let seed = [0xA5_u8; 32];
        let sk = Ed25519SigningKey::from_seed_bytes(seed);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("165"));
        assert!(!dbg.contains("a5a5"));
    }

    #[test]
    fn rejects_malleable_s_component() {
        let seed = sha256(b"chivyxgurad-test-ed25519-malleable").0;
        let sk = Ed25519SigningKey::from_seed_bytes(seed);
        let pk = sk.verifying_key_bytes();
        let msg = b"test";
        let mut sig = sk.sign(msg);
        // Set high bit of S (non-canonical scalar >= L / out of range) to ensure strict rejection.
        sig[63] |= 0x80;
        assert!(verify_ed25519_strict(&pk, msg, &sig).is_err());
    }
}
