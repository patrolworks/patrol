//! `trace_export.key`: 32 random bytes (CSPRNG), `0600`, owner-only, single link, in the state
//! directory. It is separate from `blind.key` and `admin.key` (never derived from or reused for
//! them). The daemon only ever *loads* it: absence, corruption or wrong ownership disables export
//! (fail-closed) and is never repaired by generating a key silently. `patrol init` creates it for
//! a new state; `patrol trace-key rotate` is the only explicit replacement.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use super::secret_file::{read_secret, SecretFileError};
use crate::blind_key::O_NOFOLLOW;

/// File name of the export key inside the state directory.
pub const TRACE_KEY_FILENAME: &str = "trace_export.key";
/// Key length in bytes.
pub const TRACE_KEY_BYTES: usize = patrol_engine::trace_ids::TRACE_KEY_BYTES;

static ROTATE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Safe key error (static text; never key bytes or paths).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceKeyError {
    StateDir,
    Missing,
    Invalid(SecretFileError),
    Corrupt,
    Exists,
    Create,
    Crypto,
}

impl TraceKeyError {
    /// Stable reason label (used by `doctor` and trace stats).
    pub fn reason(self) -> &'static str {
        match self {
            TraceKeyError::StateDir => "state_dir_invalid",
            TraceKeyError::Missing => "missing",
            TraceKeyError::Invalid(inner) => inner.as_str(),
            TraceKeyError::Corrupt => "corrupt",
            TraceKeyError::Exists => "exists",
            TraceKeyError::Create => "create_failed",
            TraceKeyError::Crypto => "crypto",
        }
    }
}

impl std::fmt::Display for TraceKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "trace export key {}", self.reason())
    }
}

impl std::error::Error for TraceKeyError {}

/// Loaded export key (zeroized on drop; no `Debug` of bytes).
pub struct TraceKey {
    bytes: Zeroizing<[u8; TRACE_KEY_BYTES]>,
}

impl std::fmt::Debug for TraceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TraceKey(..)")
    }
}

/// Key state reported without secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceKeyStatus {
    /// Valid key with its public one-way fingerprint (`t1:<16hex>`).
    Ok(String),
    Absent,
    Invalid(&'static str),
}

fn validate_state_dir(state_dir: &Path, uid: u32) -> Result<(), TraceKeyError> {
    let meta = fs::symlink_metadata(state_dir).map_err(|_| TraceKeyError::StateDir)?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != uid
        || meta.permissions().mode() & 0o777 != 0o700
    {
        return Err(TraceKeyError::StateDir);
    }
    Ok(())
}

impl TraceKey {
    /// Strict loader: never creates or repairs.
    pub fn load(state_dir: &Path, uid: u32) -> Result<Self, TraceKeyError> {
        validate_state_dir(state_dir, uid)?;
        let raw = match read_secret(
            &state_dir.join(TRACE_KEY_FILENAME),
            uid,
            TRACE_KEY_BYTES as u64,
        ) {
            Ok(raw) => raw,
            Err(SecretFileError::Missing) => return Err(TraceKeyError::Missing),
            Err(error) => return Err(TraceKeyError::Invalid(error)),
        };
        if raw.len() != TRACE_KEY_BYTES {
            return Err(TraceKeyError::Invalid(SecretFileError::Length));
        }
        if raw.iter().all(|byte| *byte == 0) {
            return Err(TraceKeyError::Corrupt);
        }
        let mut bytes = Zeroizing::new([0u8; TRACE_KEY_BYTES]);
        bytes.copy_from_slice(&raw);
        Ok(Self { bytes })
    }

    /// Key bytes for HMAC derivation only.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..]
    }

    #[doc(hidden)]
    pub fn for_test_bytes(bytes: [u8; TRACE_KEY_BYTES]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Public one-way fingerprint (`t1:<16hex>`).
    pub fn key_id(&self) -> String {
        patrol_engine::trace_ids::key_id(self.bytes()).unwrap_or_else(|_| "t1:invalid".into())
    }

    /// Report the key state without secrets (doctor).
    pub fn status(state_dir: &Path, uid: u32) -> TraceKeyStatus {
        match Self::load(state_dir, uid) {
            Ok(key) => TraceKeyStatus::Ok(key.key_id()),
            Err(TraceKeyError::Missing) => TraceKeyStatus::Absent,
            Err(error) => TraceKeyStatus::Invalid(error.reason()),
        }
    }

    /// Create the key once (`O_CREAT|O_EXCL`, `0600`, fsync file and directory). Refuses when a
    /// key (valid or not) already exists: replacement is only `rotate`.
    pub fn create_new(state_dir: &Path, uid: u32) -> Result<Self, TraceKeyError> {
        validate_state_dir(state_dir, uid)?;
        let path = state_dir.join(TRACE_KEY_FILENAME);
        if fs::symlink_metadata(&path).is_ok() {
            return Err(TraceKeyError::Exists);
        }
        write_new_key(&path)?;
        sync_dir(state_dir)?;
        Self::load(state_dir, uid)
    }

    /// Explicit rotation: a fresh random key atomically replaces any previous file (valid,
    /// corrupt or absent). New `card_ref`/`run_id`/`id` values follow; nothing already exported
    /// is reclassified.
    pub fn rotate(state_dir: &Path, uid: u32) -> Result<Self, TraceKeyError> {
        validate_state_dir(state_dir, uid)?;
        let path = state_dir.join(TRACE_KEY_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.is_dir() {
                return Err(TraceKeyError::Invalid(SecretFileError::NotRegular));
            }
        }
        let counter = ROTATE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = state_dir.join(format!(
            ".{TRACE_KEY_FILENAME}.tmp-{}-{counter}",
            std::process::id()
        ));
        if let Err(error) = write_new_key(&temp) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        if fs::rename(&temp, &path).is_err() {
            let _ = fs::remove_file(&temp);
            return Err(TraceKeyError::Create);
        }
        sync_dir(state_dir)?;
        Self::load(state_dir, uid)
    }
}

fn write_new_key(path: &Path) -> Result<(), TraceKeyError> {
    let mut bytes = Zeroizing::new([0u8; TRACE_KEY_BYTES]);
    getrandom::fill(&mut bytes[..]).map_err(|_| TraceKeyError::Crypto)?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(TraceKeyError::Crypto);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                TraceKeyError::Exists
            } else {
                TraceKeyError::Create
            }
        })?;
    file.write_all(&bytes[..])
        .map_err(|_| TraceKeyError::Create)?;
    file.sync_all().map_err(|_| TraceKeyError::Create)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), TraceKeyError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| TraceKeyError::Create)
}
