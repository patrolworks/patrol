//! Strict secret-file reader shared by `trace_export.key` and the receiver bearer token file:
//! regular file, not a symlink (checked with `lstat` and opened with `O_NOFOLLOW`), mode `0600`,
//! owned by the expected uid, a single hard link, bounded size, and the same inode before and
//! after open. Errors are static (never paths, bytes or I/O details).

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use zeroize::Zeroizing;

use crate::blind_key::O_NOFOLLOW;

/// Safe secret-file error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFileError {
    Missing,
    Symlink,
    NotRegular,
    Permissions,
    Owner,
    HardLink,
    Length,
    Changed,
    Unreadable,
}

impl SecretFileError {
    pub const fn as_str(self) -> &'static str {
        match self {
            SecretFileError::Missing => "missing",
            SecretFileError::Symlink => "symlink",
            SecretFileError::NotRegular => "not_regular",
            SecretFileError::Permissions => "permissions",
            SecretFileError::Owner => "owner",
            SecretFileError::HardLink => "hard_link",
            SecretFileError::Length => "length",
            SecretFileError::Changed => "changed",
            SecretFileError::Unreadable => "unreadable",
        }
    }
}

fn validate(meta: &fs::Metadata, uid: u32, max_len: u64) -> Result<(), SecretFileError> {
    if meta.file_type().is_symlink() {
        return Err(SecretFileError::Symlink);
    }
    if !meta.is_file() {
        return Err(SecretFileError::NotRegular);
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        return Err(SecretFileError::Permissions);
    }
    if meta.uid() != uid {
        return Err(SecretFileError::Owner);
    }
    if meta.nlink() != 1 {
        return Err(SecretFileError::HardLink);
    }
    if meta.len() == 0 || meta.len() > max_len {
        return Err(SecretFileError::Length);
    }
    Ok(())
}

/// Read a protected secret file of at most `max_len` bytes into zeroizing memory.
pub fn read_secret(
    path: &Path,
    uid: u32,
    max_len: u64,
) -> Result<Zeroizing<Vec<u8>>, SecretFileError> {
    let before = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(SecretFileError::Missing)
        }
        Err(_) => return Err(SecretFileError::Unreadable),
    };
    validate(&before, uid, max_len)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| SecretFileError::Unreadable)?;
    let after = file.metadata().map_err(|_| SecretFileError::Unreadable)?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(SecretFileError::Changed);
    }
    validate(&after, uid, max_len)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(after.len() as usize));
    file.take(max_len + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SecretFileError::Unreadable)?;
    if bytes.is_empty() || bytes.len() as u64 > max_len || bytes.len() as u64 != after.len() {
        return Err(SecretFileError::Length);
    }
    Ok(bytes)
}
