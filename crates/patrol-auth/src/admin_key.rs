//! Ephemeral admin key (32 CSPRNG bytes, 0600 in the state dir) and admin proof fingerprinting.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::AuthError;

pub const ADMIN_KEY_FILENAME: &str = "admin.key";
pub const ADMIN_KEY_HEADER: &str = "x-patrol-admin-key";
pub const ADMIN_KEY_BYTES: usize = 32;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64"
    ))
))]
compile_error!("unsupported Linux architecture for O_NOFOLLOW");
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("unsupported target OS for admin.key");

/// Decode exactly one `X-Patrol-Admin-Key: <64 hex>` header value into zeroized 32-byte key
/// material. Duplicates, wrong length or non-hex are rejected with a generic `Forbidden`; the
/// bytes are never logged or exposed and are wiped on drop.
pub fn decode_admin_key_hex(
    values: &[&str],
) -> Result<Zeroizing<[u8; ADMIN_KEY_BYTES]>, AuthError> {
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let value = values[0];
    if value.len() != ADMIN_KEY_BYTES * 2 || !value.bytes().all(|byte: u8| byte.is_ascii_hexdigit())
    {
        return Err(AuthError::Forbidden);
    }
    let decoded = hex::decode(value).map_err(|_| AuthError::Forbidden)?;
    let mut bytes = [0u8; ADMIN_KEY_BYTES];
    if decoded.len() != ADMIN_KEY_BYTES {
        return Err(AuthError::Forbidden);
    }
    bytes.copy_from_slice(&decoded);
    Ok(Zeroizing::new(bytes))
}

pub(crate) fn admin_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(ADMIN_KEY_FILENAME)
}

/// In-memory admin key. Bytes are never shown in Debug/Display/errors and are zeroized on drop.
pub struct AdminKey {
    bytes: [u8; ADMIN_KEY_BYTES],
}

impl fmt::Debug for AdminKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminKey(<redacted>)")
    }
}

impl AdminKey {
    fn wipe(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for AdminKey {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn validate_state_dir_metadata(path: &Path) -> Result<u32, AuthError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| AuthError::Validation("state dir unavailable".to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AuthError::Validation("state dir invalid".to_string()));
    }
    Ok(meta.uid())
}

impl AdminKey {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let digest = Sha256::digest(self.bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Constant-time comparison against a presented 32-byte admin key.
    pub fn verify_candidate(&self, candidate: &[u8]) -> bool {
        if candidate.len() != ADMIN_KEY_BYTES {
            return false;
        }
        bool::from(self.bytes.ct_eq(candidate))
    }

    /// Generate a fresh 32-byte key in `state_dir/admin.key` (0600, new inode, nlink=1) replacing
    /// any previous key atomically. Called on daemon start, invalidating proofs from prior starts.
    pub fn generate_in_state_dir(state_dir: &Path) -> Result<Self, AuthError> {
        let dir_uid = validate_state_dir_metadata(state_dir)?;
        let mut bytes = [0u8; ADMIN_KEY_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| {
            bytes.zeroize();
            AuthError::Crypto
        })?;
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| {
            bytes.zeroize();
            AuthError::Crypto
        })?;
        let tmp_path = state_dir.join(format!(
            ".admin-key-tmp-{}-{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let result = (|| -> Result<(), AuthError> {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|_| AuthError::Validation("cannot create admin key temp".to_string()))?;
            file.write_all(&bytes)
                .map_err(|_| AuthError::Validation("cannot write admin key".to_string()))?;
            file.sync_all()
                .map_err(|_| AuthError::Validation("cannot sync admin key".to_string()))?;
            let meta = file
                .metadata()
                .map_err(|_| AuthError::Validation("admin key metadata error".to_string()))?;
            if !meta.is_file()
                || meta.permissions().mode() & 0o777 != 0o600
                || meta.nlink() != 1
                || meta.uid() != dir_uid
                || meta.len() != ADMIN_KEY_BYTES as u64
            {
                return Err(AuthError::Validation(
                    "admin key metadata invalid".to_string(),
                ));
            }
            drop(file);
            let final_path = admin_key_path(state_dir);
            fs::rename(&tmp_path, &final_path)
                .map_err(|_| AuthError::Validation("cannot publish admin key".to_string()))?;
            if let Ok(dir) = fs::File::open(state_dir) {
                let _ = dir.sync_all();
            }
            Self::validate_published(&final_path, dir_uid)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
            bytes.zeroize();
        }
        result?;
        let key = Self { bytes };
        bytes.zeroize();
        Ok(key)
    }

    fn validate_published(path: &Path, dir_uid: u32) -> Result<(), AuthError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|_| AuthError::Validation("admin key missing".to_string()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AuthError::Validation(
                "admin key not a regular file".to_string(),
            ));
        }
        if meta.permissions().mode() & 0o777 != 0o600 {
            return Err(AuthError::Validation(
                "admin key permissions invalid".to_string(),
            ));
        }
        if meta.nlink() != 1 {
            return Err(AuthError::Validation(
                "admin key must not be hard linked".to_string(),
            ));
        }
        if meta.uid() != dir_uid {
            return Err(AuthError::Validation("admin key owner invalid".to_string()));
        }
        if meta.len() != ADMIN_KEY_BYTES as u64 {
            return Err(AuthError::Validation(
                "admin key length invalid".to_string(),
            ));
        }
        Ok(())
    }

    /// Load `state_dir/admin.key`, rejecting symlinks, loose modes, hardlinks, wrong owner/length.
    pub fn load_from_state_dir(state_dir: &Path) -> Result<Self, AuthError> {
        let dir_uid = validate_state_dir_metadata(state_dir)?;
        let path = admin_key_path(state_dir);
        let before = fs::symlink_metadata(&path)
            .map_err(|_| AuthError::Validation("admin key missing".to_string()))?;
        Self::validate_published(&path, dir_uid)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&path)
            .map_err(|_| AuthError::Validation("cannot open admin key".to_string()))?;
        let after = file
            .metadata()
            .map_err(|_| AuthError::Validation("admin key metadata error".to_string()))?;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(AuthError::Validation(
                "admin key changed while opening".to_string(),
            ));
        }
        let mut bytes = [0u8; ADMIN_KEY_BYTES];
        let mut extra = [0u8; 1];
        file.read_exact(&mut bytes)
            .map_err(|_| AuthError::Validation("admin key unreadable".to_string()))?;
        if file.read(&mut extra).unwrap_or(0) != 0 {
            bytes.zeroize();
            return Err(AuthError::Validation(
                "admin key length invalid".to_string(),
            ));
        }
        let key = Self { bytes };
        bytes.zeroize();
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofollow_constant_matches_target_platform() {
        #[cfg(target_os = "macos")]
        assert_eq!(O_NOFOLLOW, 0x0100);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ))]
        assert_eq!(O_NOFOLLOW, 0o400000);
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        assert_eq!(O_NOFOLLOW, 0x8000);
    }

    #[test]
    fn wipe_zeroizes_admin_key_bytes() {
        let mut key = AdminKey {
            bytes: [0x5a; ADMIN_KEY_BYTES],
        };
        assert!(key.verify_candidate(&[0x5a; ADMIN_KEY_BYTES]));
        key.wipe();
        assert!(key.bytes.iter().all(|byte| *byte == 0));
        assert!(!key.verify_candidate(&[0x5a; ADMIN_KEY_BYTES]));
    }
}
