//! State-directory, ownership, managed-file and instance-lock validation.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{StoreConfig, StoreError};

pub(crate) const DB_FILENAME: &str = "patrol.db";
pub(crate) const WAL_FILENAME: &str = "patrol.db-wal";
pub(crate) const SHM_FILENAME: &str = "patrol.db-shm";
pub(crate) const LOCK_FILENAME: &str = "patrol.lock";
pub(crate) const BACKUPS_DIRNAME: &str = "backups";
pub(crate) const OWNER_PROBE_PREFIX: &str = ".patrol-owner-probe-";
pub(crate) const RESTORE_STAGING_PREFIX: &str = ".patrol-restore-staging-";
pub const RESTORE_PENDING_FILENAME: &str = ".patrol-restore-pending";
pub(crate) const BUNDLE_STAGING_PREFIX: &str = ".patrol-restore-bundle-";
const BACKUP_FILE_PREFIX: &str = "patrol-before-";

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct PreparedDirectory {
    pub path: PathBuf,
    pub uid: u32,
}

pub(crate) struct InstanceLock {
    _file: File,
}

fn map_io(error: io::Error) -> StoreError {
    StoreError::Io(error)
}

pub(crate) fn resolve_absolute(raw: &Path) -> Result<PathBuf, StoreError> {
    if raw.as_os_str().is_empty() {
        return Err(StoreError::InvalidConfig(
            "state_dir must not be empty".to_string(),
        ));
    }
    if raw.is_absolute() {
        Ok(raw.to_path_buf())
    } else {
        let current = std::env::current_dir().map_err(map_io)?;
        Ok(current.join(raw))
    }
}

fn validate_directory_metadata(meta: &Metadata) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::StateDirSymlink);
    }
    if !meta.is_dir() {
        return Err(StoreError::StateDirNotDirectory);
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(StoreError::StateDirPermissions { mode });
    }
    Ok(())
}

fn cleanup_stale_probes(dir: &Path, dir_uid: u32) -> Result<(), StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(map_io(error)),
    };
    for entry in entries {
        let entry = entry.map_err(map_io)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(OWNER_PROBE_PREFIX) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
        };
        if meta.file_type().is_symlink() {
            return Err(StoreError::ManagedFileSymlink);
        }
        if !meta.is_file() {
            return Err(StoreError::ManagedFileNotFile);
        }
        if meta.uid() == dir_uid {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(map_io(error)),
            }
        }
    }
    Ok(())
}

/// Create a fresh 0600 owner probe file with `create_new`; the caller removes it after comparing
/// its owner uid with the directory and managed files.
pub(crate) fn create_owner_probe(dir: &Path) -> Result<(PathBuf, File), StoreError> {
    let counter = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = format!("{OWNER_PROBE_PREFIX}{}-{}", std::process::id(), counter);
    let path = dir.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(map_io)?;
    let meta = file.metadata().map_err(map_io)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(StoreError::ManagedFilePermissions { mode });
    }
    Ok((path, file))
}

pub(crate) fn prepare_state_dir(config: &StoreConfig) -> Result<PreparedDirectory, StoreError> {
    let raw = resolve_absolute(&config.state_dir)?;
    match fs::symlink_metadata(&raw) {
        Ok(meta) => validate_directory_metadata(&meta)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&raw) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(map_io(error)),
            }
        }
        Err(error) => return Err(map_io(error)),
    }
    let dir_meta = fs::symlink_metadata(&raw).map_err(map_io)?;
    validate_directory_metadata(&dir_meta)?;
    let dir_uid = dir_meta.uid();
    if let Some(expected) = config.expected_uid {
        if dir_uid != expected {
            return Err(StoreError::ExpectedUidMismatch {
                expected,
                actual: dir_uid,
            });
        }
    }
    cleanup_stale_probes(&raw, dir_uid)?;
    let (probe_path, probe_file) = create_owner_probe(&raw)?;
    let probe_meta = match probe_file.metadata() {
        Ok(meta) => meta,
        Err(error) => {
            drop(probe_file);
            let _ = fs::remove_file(&probe_path);
            return Err(map_io(error));
        }
    };
    let probe_uid = probe_meta.uid();
    let probe_mode = probe_meta.permissions().mode() & 0o777;
    drop(probe_file);
    let _ = fs::remove_file(&probe_path);
    if probe_mode != 0o600 {
        return Err(StoreError::ManagedFilePermissions { mode: probe_mode });
    }
    if probe_uid != dir_uid {
        return Err(StoreError::StateDirOwner {
            expected: dir_uid,
            actual: probe_uid,
        });
    }
    let path = fs::canonicalize(&raw).map_err(map_io)?;
    Ok(PreparedDirectory {
        path,
        uid: probe_uid,
    })
}

fn validate_managed_metadata(meta: &Metadata, uid: u32) -> Result<(), StoreError> {
    if meta.file_type().is_symlink() {
        return Err(StoreError::ManagedFileSymlink);
    }
    if !meta.is_file() {
        return Err(StoreError::ManagedFileNotFile);
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(StoreError::ManagedFilePermissions { mode });
    }
    if meta.uid() != uid {
        return Err(StoreError::ManagedFileOwner {
            expected: uid,
            actual: meta.uid(),
        });
    }
    if meta.nlink() != 1 {
        return Err(StoreError::ManagedFileHardlink {
            links: meta.nlink(),
        });
    }
    Ok(())
}

/// Validate an existing managed file without following symlinks or fixing permissions.
pub(crate) fn validate_managed_file(path: &Path, uid: u32) -> Result<Option<Metadata>, StoreError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(map_io(error)),
        Ok(meta) => {
            validate_managed_metadata(&meta, uid)?;
            Ok(Some(meta))
        }
    }
}

fn validate_existing_or_absent(path: &Path, uid: u32) -> Result<Option<Metadata>, StoreError> {
    validate_managed_file(path, uid)
}

fn validate_backups_dir(state_dir: &Path, uid: u32) -> Result<(), StoreError> {
    let path = state_dir.join(BACKUPS_DIRNAME);
    let meta = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(map_io(error)),
        Ok(meta) => meta,
    };
    if meta.file_type().is_symlink() {
        return Err(StoreError::ManagedFileSymlink);
    }
    if !meta.is_dir() {
        return Err(StoreError::ManagedFileNotFile);
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(StoreError::ManagedFilePermissions { mode });
    }
    if meta.uid() != uid {
        return Err(StoreError::ManagedFileOwner {
            expected: uid,
            actual: meta.uid(),
        });
    }
    for entry in fs::read_dir(&path).map_err(map_io)? {
        let entry = entry.map_err(map_io)?;
        validate_managed_file(&entry.path(), uid)?;
    }
    Ok(())
}

pub(crate) fn ensure_backups_dir(state_dir: &Path, uid: u32) -> Result<PathBuf, StoreError> {
    validate_backups_dir(state_dir, uid)?;
    let path = state_dir.join(BACKUPS_DIRNAME);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(map_io(error)),
            }
        }
        Err(error) => return Err(map_io(error)),
    }
    validate_backups_dir(state_dir, uid)?;
    Ok(path)
}

/// Validate the fixed database file, optional sidecars and backups directory before acquiring the
/// instance lock. Does not create or mutate the database.
pub(crate) fn validate_database_files(prepared: &PreparedDirectory) -> Result<(), StoreError> {
    let uid = prepared.uid;
    let state_dir = &prepared.path;
    let db_path = state_dir.join(DB_FILENAME);
    let wal_path = state_dir.join(WAL_FILENAME);
    let shm_path = state_dir.join(SHM_FILENAME);

    let db_meta = validate_existing_or_absent(&db_path, uid)?;
    let wal_meta = validate_existing_or_absent(&wal_path, uid)?;
    let shm_meta = validate_existing_or_absent(&shm_path, uid)?;
    if db_meta.is_none() && (wal_meta.is_some() || shm_meta.is_some()) {
        return Err(StoreError::SidecarWithoutDatabase);
    }
    validate_backups_dir(state_dir, uid)?;
    Ok(())
}

/// Under the instance lock, revalidate and create the fixed database file 0600 before SQLite opens
/// it when the store is fresh.
pub(crate) fn ensure_database_file(prepared: &PreparedDirectory) -> Result<(), StoreError> {
    validate_database_files(prepared)?;
    let uid = prepared.uid;
    let db_path = prepared.path.join(DB_FILENAME);
    if validate_existing_or_absent(&db_path, uid)?.is_none() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .map_err(map_io)?;
        let meta = file.metadata().map_err(map_io)?;
        validate_managed_metadata(&meta, uid)?;
    }
    Ok(())
}

pub(crate) fn database_path(state_dir: &Path) -> PathBuf {
    state_dir.join(DB_FILENAME)
}

pub(crate) fn lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LOCK_FILENAME)
}

pub(crate) fn wal_path(state_dir: &Path) -> PathBuf {
    state_dir.join(WAL_FILENAME)
}

pub(crate) fn shm_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SHM_FILENAME)
}

pub(crate) fn verify_lock_identity(
    before: &Metadata,
    after: &Metadata,
    uid: u32,
) -> Result<(), StoreError> {
    if after.dev() != before.dev() || after.ino() != before.ino() {
        return Err(StoreError::ManagedFileChanged);
    }
    validate_managed_metadata(after, uid)
}

/// Acquire the exclusive non-blocking lock on `patrol.lock`; the lock file is never removed.
pub(crate) fn acquire_instance_lock(
    state_dir: &Path,
    uid: u32,
) -> Result<InstanceLock, StoreError> {
    acquire_instance_lock_with_hook(state_dir, uid, |_| Ok(()))
}

/// Same as [`acquire_instance_lock`], with an internal hook run after validating an existing lock
/// file and before opening it. Production passes a no-op; tests use it to exercise the
/// `verify_lock_identity` TOCTOU comparison deterministically.
pub(crate) fn acquire_instance_lock_with_hook<F>(
    state_dir: &Path,
    uid: u32,
    mut after_validate_existing: F,
) -> Result<InstanceLock, StoreError>
where
    F: FnMut(&Path) -> Result<(), StoreError>,
{
    let path = lock_path(state_dir);
    loop {
        match validate_managed_file(&path, uid)? {
            Some(before) => {
                after_validate_existing(&path)?;
                let file = match OpenOptions::new().read(true).write(true).open(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(map_io(error)),
                };
                let after = file.metadata().map_err(map_io)?;
                verify_lock_identity(&before, &after, uid)?;
                return match file.try_lock() {
                    Ok(()) => Ok(InstanceLock { _file: file }),
                    Err(TryLockError::WouldBlock) => Err(StoreError::Locked),
                    Err(TryLockError::Error(error)) => Err(map_io(error)),
                };
            }
            None => {
                let file = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(map_io(error)),
                };
                let meta = file.metadata().map_err(map_io)?;
                validate_managed_metadata(&meta, uid)?;
                return match file.try_lock() {
                    Ok(()) => Ok(InstanceLock { _file: file }),
                    Err(TryLockError::WouldBlock) => Err(StoreError::Locked),
                    Err(TryLockError::Error(error)) => Err(map_io(error)),
                };
            }
        }
    }
}

/// Validate sidecar security without modifying modes (used before writer jobs).
pub(crate) fn validate_sidecars_security(state_dir: &Path, uid: u32) -> Result<(), StoreError> {
    for path in [wal_path(state_dir), shm_path(state_dir)] {
        let meta = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
            Ok(meta) => meta,
        };
        if meta.file_type().is_symlink() {
            return Err(StoreError::ManagedFileSymlink);
        }
        if !meta.is_file() {
            return Err(StoreError::ManagedFileNotFile);
        }
        if meta.uid() != uid {
            return Err(StoreError::ManagedFileOwner {
                expected: uid,
                actual: meta.uid(),
            });
        }
        if meta.nlink() != 1 {
            return Err(StoreError::ManagedFileHardlink {
                links: meta.nlink(),
            });
        }
    }
    Ok(())
}

/// After SQLite creates/uses WAL sidecars, pin their mode to 0600. Pre-existing loose files are
/// rejected before opening; this only reinforces modes for files generated under the process umask.
pub(crate) fn secure_sidecars(state_dir: &Path, uid: u32) -> Result<(), StoreError> {
    validate_sidecars_security(state_dir, uid)?;
    for path in [wal_path(state_dir), shm_path(state_dir)] {
        let meta = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(map_io(error)),
            Ok(meta) => meta,
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(map_io)?;
            let after = fs::symlink_metadata(&path).map_err(map_io)?;
            let mode = after.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(StoreError::ManagedFilePermissions { mode });
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_backup_source(path: &Path) -> Result<Metadata, StoreError> {
    let meta = fs::symlink_metadata(path).map_err(map_io)?;
    if meta.file_type().is_symlink() {
        return Err(StoreError::ManagedFileSymlink);
    }
    if !meta.is_file() {
        return Err(StoreError::ManagedFileNotFile);
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(StoreError::ManagedFilePermissions { mode });
    }
    if meta.nlink() != 1 {
        return Err(StoreError::ManagedFileHardlink {
            links: meta.nlink(),
        });
    }
    Ok(meta)
}

pub(crate) fn backup_filename(from_version: i64, to_version: i64) -> String {
    let counter = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "{BACKUP_FILE_PREFIX}v{from_version}-to-v{to_version}-{}-{counter}.db",
        std::process::id()
    )
}

pub(crate) fn validate_backup_destination(path: &Path, uid: u32) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        if parent.as_os_str().is_empty() {
            return Err(StoreError::InvalidConfig(
                "backup destination must have a parent directory".to_string(),
            ));
        }
        let parent_meta = fs::symlink_metadata(parent).map_err(map_io)?;
        if parent_meta.file_type().is_symlink() {
            return Err(StoreError::ManagedFileSymlink);
        }
        if !parent_meta.is_dir() {
            return Err(StoreError::StateDirNotDirectory);
        }
    }
    if let Some(meta) = validate_managed_file(path, uid)? {
        let _ = meta;
        return Err(StoreError::BackupDestinationExists);
    }
    Ok(())
}

pub(crate) fn create_private_file(path: &Path) -> Result<File, StoreError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(map_io)
}
