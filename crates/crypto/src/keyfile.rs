//! Restrictive (`0600`) local key file persistence with zeroized buffers.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use chivyxgurad_protocol::{KeyId, SignatureAlgorithm};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Ed25519SigningKey, MlDsa65SigningKey, sha256};

const KEY_FILE_MAGIC: &[u8; 19] = b"CHIVYXGURAD/KEY/V1\n";
const KEY_FILE_BODY_LEN: usize = 19 + 1 + 32 + 32; // magic(19) + alg(1) + key_id(32) + seed(32) = 84
const KEY_FILE_LEN: usize = KEY_FILE_BODY_LEN + 32; // + SHA-256 integrity digest(32) = 116
const KEY_FILE_LEN_U64: u64 = 116;
const _: () = assert!(KEY_FILE_LEN == 116, "key file length must stay 116 bytes");

/// Disjoint signing key container returned by [`load_key_file`].
#[derive(Debug, Zeroize)]
#[non_exhaustive]
pub enum LoadedSigningKey {
    /// Classical Ed25519 signing key.
    Ed25519(Ed25519SigningKey),
    /// Post-quantum ML-DSA-65 signing key.
    MlDsa65(MlDsa65SigningKey),
}

// Both variants wrap `ZeroizeOnDrop` signing keys; omitting an outer `Drop` impl
// allows callers to move the matched key out without copying secret bytes.
impl ZeroizeOnDrop for LoadedSigningKey {}

impl LoadedSigningKey {
    /// Returns the algorithm of the loaded signing key.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
        }
    }

    /// Returns the domain-separated [`KeyId`] of the loaded signing key.
    pub fn key_id(&self) -> KeyId {
        match self {
            Self::Ed25519(k) => k.key_id(),
            Self::MlDsa65(k) => k.key_id(),
        }
    }
}

/// Saves an [`Ed25519SigningKey`] to `path` with `0600` permissions on Unix.
///
/// Fails closed if the target path already exists or cannot be secured.
///
/// # Errors
///
/// Returns [`CryptoError::Io`] or [`CryptoError::InsecurePermissions`] on failure.
pub fn save_ed25519_key_file(
    path: impl AsRef<Path>,
    key: &Ed25519SigningKey,
) -> Result<(), CryptoError> {
    write_key_file_inner(
        path.as_ref(),
        SignatureAlgorithm::Ed25519,
        key.key_id(),
        key.as_seed_bytes(),
    )
}

/// Saves an [`MlDsa65SigningKey`] to `path` with `0600` permissions on Unix.
///
/// Fails closed if the target path already exists or cannot be secured.
///
/// # Errors
///
/// Returns [`CryptoError::Io`] or [`CryptoError::InsecurePermissions`] on failure.
pub fn save_mldsa65_key_file(
    path: impl AsRef<Path>,
    key: &MlDsa65SigningKey,
) -> Result<(), CryptoError> {
    write_key_file_inner(
        path.as_ref(),
        SignatureAlgorithm::MlDsa65,
        key.key_id(),
        key.as_seed_bytes(),
    )
}

/// Saves a [`LoadedSigningKey`] to `path` with `0600` permissions on Unix.
///
/// # Errors
///
/// Returns [`CryptoError::Io`] or [`CryptoError::InsecurePermissions`] on failure.
pub fn save_key_file(path: impl AsRef<Path>, key: &LoadedSigningKey) -> Result<(), CryptoError> {
    match key {
        LoadedSigningKey::Ed25519(k) => save_ed25519_key_file(path, k),
        LoadedSigningKey::MlDsa65(k) => save_mldsa65_key_file(path, k),
    }
}

/// Loads an [`Ed25519SigningKey`] from `path`, failing closed on bad permissions or algorithm mismatch.
///
/// # Errors
///
/// Returns [`CryptoError`] if the file does not exist, has insecure permissions, is malformed,
/// or holds a non-Ed25519 key.
pub fn load_ed25519_key_file(path: impl AsRef<Path>) -> Result<Ed25519SigningKey, CryptoError> {
    match load_key_file(path)? {
        LoadedSigningKey::Ed25519(key) => Ok(key),
        LoadedSigningKey::MlDsa65(_) => Err(CryptoError::AlgorithmMismatch {
            expected: "ed25519",
            found: "ml-dsa-65",
        }),
    }
}

/// Loads an [`MlDsa65SigningKey`] from `path`, failing closed on bad permissions or algorithm mismatch.
///
/// # Errors
///
/// Returns [`CryptoError`] if the file does not exist, has insecure permissions, is malformed,
/// or holds a non-ML-DSA-65 key.
pub fn load_mldsa65_key_file(path: impl AsRef<Path>) -> Result<MlDsa65SigningKey, CryptoError> {
    match load_key_file(path)? {
        LoadedSigningKey::MlDsa65(key) => Ok(key),
        LoadedSigningKey::Ed25519(_) => Err(CryptoError::AlgorithmMismatch {
            expected: "ml-dsa-65",
            found: "ed25519",
        }),
    }
}

/// Loads any supported signing key from `path` after enforcing strict permission and format checks.
///
/// # Errors
///
/// Returns [`CryptoError`] if the file is a symlink, has group/other permissions on Unix,
/// has an invalid length/header/checksum, or fails key ID verification.
pub fn load_key_file(path: impl AsRef<Path>) -> Result<LoadedSigningKey, CryptoError> {
    let path = path.as_ref();

    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(CryptoError::InsecurePermissions {
            detail: "key file must not be a symlink".to_owned(),
        });
    }

    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CryptoError::InvalidKeyFile {
            detail: "key path is not a regular file".to_owned(),
        });
    }

    #[cfg(unix)]
    enforce_unix_private_mode(&meta)?;

    if meta.len() != KEY_FILE_LEN_U64 {
        return Err(CryptoError::InvalidKeyFile {
            detail: format!("unexpected length {}, expected {KEY_FILE_LEN}", meta.len()),
        });
    }

    let mut buf = Zeroizing::new([0_u8; KEY_FILE_LEN]);
    file.read_exact(buf.as_mut())?;

    // Reject trailing data if the file grew between metadata() and read_exact().
    let mut extra = [0_u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(CryptoError::InvalidKeyFile {
            detail: "key file contains trailing bytes".to_owned(),
        });
    }

    if &buf[0..19] != KEY_FILE_MAGIC {
        return Err(CryptoError::InvalidKeyFile {
            detail: "invalid key file magic header".to_owned(),
        });
    }

    let expected_digest = sha256(&buf[0..KEY_FILE_BODY_LEN]);
    let mut stored_digest = [0_u8; 32];
    stored_digest.copy_from_slice(&buf[KEY_FILE_BODY_LEN..KEY_FILE_LEN]);
    if !ct_eq_32(&expected_digest.0, &stored_digest) {
        return Err(CryptoError::InvalidKeyFile {
            detail: "key file integrity checksum mismatch".to_owned(),
        });
    }

    let algorithm =
        SignatureAlgorithm::try_from(buf[19]).map_err(|_| CryptoError::InvalidKeyFile {
            detail: format!("unsupported algorithm tag {}", buf[19]),
        })?;

    let mut stored_key_id = [0_u8; 32];
    stored_key_id.copy_from_slice(&buf[20..52]);
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(&buf[52..84]);

    let loaded = match algorithm {
        SignatureAlgorithm::Ed25519 => {
            let key = Ed25519SigningKey::from_seed_ref(&seed);
            if !ct_eq_32(&key.key_id().0, &stored_key_id) {
                return Err(CryptoError::InvalidKeyFile {
                    detail: "stored Ed25519 key_id does not match derived key".to_owned(),
                });
            }
            LoadedSigningKey::Ed25519(key)
        }
        SignatureAlgorithm::MlDsa65 => {
            let key = MlDsa65SigningKey::from_seed_ref(&seed);
            if !ct_eq_32(&key.key_id().0, &stored_key_id) {
                return Err(CryptoError::InvalidKeyFile {
                    detail: "stored ML-DSA-65 key_id does not match derived key".to_owned(),
                });
            }
            LoadedSigningKey::MlDsa65(key)
        }
        _ => {
            return Err(CryptoError::InvalidKeyFile {
                detail: "unknown signature algorithm".to_owned(),
            });
        }
    };

    Ok(loaded)
}

fn write_key_file_inner(
    path: &Path,
    algorithm: SignatureAlgorithm,
    key_id: KeyId,
    seed: &[u8; 32],
) -> Result<(), CryptoError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut buf = Zeroizing::new([0_u8; KEY_FILE_LEN]);
    buf[0..19].copy_from_slice(KEY_FILE_MAGIC);
    buf[19] = algorithm.to_u8();
    buf[20..52].copy_from_slice(key_id.as_bytes());
    buf[52..84].copy_from_slice(seed);

    let digest = sha256(&buf[0..KEY_FILE_BODY_LEN]);
    buf[KEY_FILE_BODY_LEN..KEY_FILE_LEN].copy_from_slice(digest.as_bytes());

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let meta = file.metadata()?;
        enforce_unix_private_mode(&meta)?;
    }

    file.write_all(buf.as_ref())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn enforce_unix_private_mode(meta: &fs::Metadata) -> Result<(), CryptoError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(CryptoError::InsecurePermissions {
            detail: format!("mode {mode:04o} grants group/other access; expected 0600"),
        });
    }
    Ok(())
}

fn ct_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "chivyxgurad-crypto-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn save_and_load_ed25519_and_mldsa65_roundtrip() {
        let dir = unique_temp_path("roundtrip");
        let ed_path = dir.join("ed25519.key");
        let pq_path = dir.join("mldsa65.key");

        let ed = Ed25519SigningKey::from_seed_bytes(sha256(b"test-ed-keyfile").0);
        let pq = MlDsa65SigningKey::from_seed_bytes(sha256(b"test-pq-keyfile").0);

        save_ed25519_key_file(&ed_path, &ed).expect("save ed25519");
        save_mldsa65_key_file(&pq_path, &pq).expect("save mldsa65");

        // Refuses overwrite on existing file.
        assert!(save_ed25519_key_file(&ed_path, &ed).is_err());

        let loaded_ed = load_ed25519_key_file(&ed_path).expect("load ed25519");
        assert_eq!(loaded_ed.verifying_key_bytes(), ed.verifying_key_bytes());
        assert_eq!(loaded_ed.key_id(), ed.key_id());

        let loaded_pq = load_mldsa65_key_file(&pq_path).expect("load mldsa65");
        assert_eq!(loaded_pq.verifying_key_bytes(), pq.verifying_key_bytes());
        assert_eq!(loaded_pq.key_id(), pq.key_id());

        // Cross-algorithm load fails closed.
        assert!(matches!(
            load_mldsa65_key_file(&ed_path),
            Err(CryptoError::AlgorithmMismatch { .. })
        ));
        assert!(matches!(
            load_ed25519_key_file(&pq_path),
            Err(CryptoError::AlgorithmMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_permissive_unix_permissions_and_corrupt_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_path("perms");
        let ed_path = dir.join("ed25519.key");
        let ed = Ed25519SigningKey::from_seed_bytes(sha256(b"test-ed-perms").0);
        save_ed25519_key_file(&ed_path, &ed).expect("save ed25519");

        let mode = fs::metadata(&ed_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        fs::set_permissions(&ed_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            load_ed25519_key_file(&ed_path),
            Err(CryptoError::InsecurePermissions { .. })
        ));

        fs::set_permissions(&ed_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let mut bytes = fs::read(&ed_path).expect("read bytes");
        bytes[55] ^= 0x01; // corrupt seed without updating digest
        fs::write(&ed_path, &bytes).expect("write corrupt bytes");
        assert!(matches!(
            load_ed25519_key_file(&ed_path),
            Err(CryptoError::InvalidKeyFile { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
