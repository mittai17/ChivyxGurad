//! Post-quantum FIPS 204 ML-DSA-65 pure-mode signing and verification.

use core::fmt;

use chivyxgurad_protocol::{KeyId, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, compute_mldsa65_key_id};

/// Zeroized FIPS 204 ML-DSA-65 signing key with secret-redacted [`fmt::Debug`] and no [`Clone`].
#[derive(ZeroizeOnDrop)]
pub struct MlDsa65SigningKey {
    inner: SigningKey<MlDsa65>,
}

impl MlDsa65SigningKey {
    /// Generates a new ML-DSA-65 signing key using the OS cryptographic RNG.
    ///
    /// # Panics
    ///
    /// Panics if the OS cryptographic random number generator fails. Use
    /// [`Self::try_generate`] when fallible error handling is desired.
    pub fn generate() -> Self {
        Self::try_generate().expect("OS cryptographic RNG must be available")
    }

    /// Generates a new ML-DSA-65 signing key using the OS cryptographic RNG.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Rng`] if `getrandom` fails.
    pub fn try_generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|e| CryptoError::Rng(e.to_string()))?;
        Ok(Self::from_seed_ref(&seed))
    }

    /// Constructs an ML-DSA-65 signing key from a 32-byte FIPS 204 seed, wiping the local copy.
    pub fn from_seed_bytes(mut seed: [u8; 32]) -> Self {
        let key = Self::from_seed_ref(&seed);
        seed.zeroize();
        key
    }

    /// Constructs an ML-DSA-65 signing key by borrowing a 32-byte seed.
    pub(crate) fn from_seed_ref(seed: &[u8; 32]) -> Self {
        let seed_arr = Seed::from(*seed);
        Self {
            inner: SigningKey::<MlDsa65>::from_seed(&seed_arr),
        }
    }

    /// Returns the 1,952-byte FIPS 204 encoded verifying key.
    pub fn verifying_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        let vk: &VerifyingKey<MlDsa65> = self.inner.as_ref();
        let encoded = vk.encode();
        let mut out = [0_u8; MLDSA65_PUBKEY_LEN];
        out.copy_from_slice(encoded.as_slice());
        out
    }

    /// Returns the domain-separated [`KeyId`] for this key's public key.
    pub fn key_id(&self) -> KeyId {
        compute_mldsa65_key_id(&self.verifying_key_bytes())
    }

    /// Signs `message` using FIPS 204 ML-DSA-65 pure mode with empty context `b""`.
    ///
    /// Matches Soroban Protocol 30 `env.crypto().ml_dsa_65_verify(..., &empty_ctx)`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::SigningFailed`] if rejection sampling fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], CryptoError> {
        let sig = self
            .inner
            .expanded_key()
            .sign_deterministic(message, b"")
            .map_err(|_| CryptoError::SigningFailed)?;
        let encoded = sig.encode();
        let mut out = [0_u8; MLDSA65_SIG_LEN];
        out.copy_from_slice(encoded.as_slice());
        Ok(out)
    }

    /// Borrows the raw 32-byte seed for internal key-file serialization.
    pub(crate) fn as_seed_bytes(&self) -> &[u8; 32] {
        self.inner.as_seed().as_ref()
    }
}

impl Zeroize for MlDsa65SigningKey {
    fn zeroize(&mut self) {
        // Assigning a zero-seed key drops the previous `SigningKey` and runs its `ZeroizeOnDrop`.
        self.inner = SigningKey::<MlDsa65>::from_seed(&Seed::default());
    }
}

impl fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa65SigningKey")
            .field("key_id", &self.key_id())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Verifies an ML-DSA-65 signature using FIPS 204 pure mode and empty context `b""`.
///
/// Matches Soroban Protocol 30 `env.crypto().ml_dsa_65_verify(pk, msg, sig, b"")`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSignature`] if signature decoding or verification fails.
pub fn verify_mldsa65(
    pubkey: &[u8; MLDSA65_PUBKEY_LEN],
    message: &[u8],
    signature: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), CryptoError> {
    let enc_vk: &EncodedVerifyingKey<MlDsa65> = pubkey
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let vk = VerifyingKey::<MlDsa65>::decode(enc_vk);

    let enc_sig: &EncodedSignature<MlDsa65> = signature
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::<MlDsa65>::decode(enc_sig).ok_or(CryptoError::InvalidSignature)?;

    if vk.verify_with_context(message, b"", &sig) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;

    #[test]
    fn sign_and_verify_pure_mode_roundtrip() {
        let seed = sha256(b"chivyxgurad-test-mldsa65-roundtrip").0;
        let sk = MlDsa65SigningKey::from_seed_bytes(seed);
        let pk = sk.verifying_key_bytes();
        let msg = b"CHIVYXGURAD/RELEASE/V1-pq-test-payload";

        let sig = sk.sign(msg).expect("ML-DSA-65 deterministic sign succeeds");
        assert!(verify_mldsa65(&pk, msg, &sig).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xFF;
        assert!(verify_mldsa65(&pk, msg, &bad_sig).is_err());

        assert!(verify_mldsa65(&pk, b"wrong-message", &sig).is_err());

        let alt_key =
            MlDsa65SigningKey::from_seed_bytes(sha256(b"chivyxgurad-test-mldsa65-other").0);
        let alt_pubkey = alt_key.verifying_key_bytes();
        assert!(verify_mldsa65(&alt_pubkey, msg, &sig).is_err());
    }

    #[test]
    fn debug_redacts_secret_bytes() {
        let seed = [0x5A_u8; 32];
        let sk = MlDsa65SigningKey::from_seed_bytes(seed);
        let dbg = format!("{sk:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("90, 90"));
    }
}
