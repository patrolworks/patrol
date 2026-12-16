//! SQLite Backup API integration: automatic/manual backups and offline restore.

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{params, Connection, OpenFlags};

use crate::error::map_sqlite;
use crate::security::{self, resolve_absolute, RESTORE_STAGING_PREFIX};
use crate::StoreError;

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Report returned after a successful restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    pub database_path: PathBuf,
    pub revoked_sessions: usize,
    pub revoked_tokens: usize,
}

fn cleanup_file_and_sidecars(path: &Path) {
    let _ = fs::remove_file(path);
    let name = match path.file_name().and_then(|name| name.to_str()) {
        Some(name) => name,
        None => return,
    };
    if let Some(parent) = path.parent() {
        let _ = fs::remove_file(parent.join(format!("{name}-wal")));
        let _ = fs::remove_file(parent.join(format!("{name}-shm")));
        let _ = fs::remove_file(parent.join(format!("{name}-journal")));
    }
}

fn run_backup_step(src: &Connection, dest: &mut Connection) -> Result<(), StoreError> {
    let backup = Backup::new(src, dest).map_err(map_sqlite)?;
    loop {
        match backup.step(100).map_err(map_sqlite)? {
            StepResult::Done => break,
            StepResult::More => continue,
            StepResult::Busy | StepResult::Locked | _ => return Err(StoreError::BackupBusy),
        }
    }
    drop(backup);
    Ok(())
}

fn invalid_restore(error: StoreError) -> StoreError {
    match error {
        StoreError::IntegrityCheckFailed(message)
        | StoreError::Corrupt(message)
        | StoreError::Database(message)
        | StoreError::Constraint(message)
        | StoreError::BackupFailed(message) => StoreError::RestoreInvalidBackup(message),
        StoreError::BackupBusy => StoreError::RestoreInvalidBackup("backup is busy".to_string()),
        other => other,
    }
}

pub(crate) fn integrity_check(conn: &Connection) -> Result<(), StoreError> {
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    if result != "ok" {
        return Err(StoreError::IntegrityCheckFailed(result));
    }
    Ok(())
}

pub(crate) fn check_foreign_keys(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(map_sqlite)?;
    let mut rows = stmt.query([]).map_err(map_sqlite)?;
    if rows.next().map_err(map_sqlite)?.is_some() {
        return Err(StoreError::BackupFailed(
            "foreign_key_check reported violations".to_string(),
        ));
    }
    Ok(())
}

/// Copy a live database through the SQLite Backup API into a fresh 0600 destination file.
pub(crate) fn backup_connection_to(
    src: &Connection,
    destination: &Path,
    uid: u32,
) -> Result<(), StoreError> {
    security::validate_backup_destination(destination, uid)?;
    let file = security::create_private_file(destination)?;
    drop(file);
    let result = (|| -> Result<(), StoreError> {
        let mut dest = Connection::open_with_flags(
            destination,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_sqlite)?;
        run_backup_step(src, &mut dest)?;
        integrity_check(&dest)?;
        drop(dest);
        let meta = fs::symlink_metadata(destination).map_err(StoreError::Io)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(destination, fs::Permissions::from_mode(0o600))
                .map_err(StoreError::Io)?;
        }
        let links = meta.nlink();
        if links != 1 {
            return Err(StoreError::ManagedFileHardlink { links });
        }
        Ok(())
    })();
    if result.is_err() {
        cleanup_file_and_sidecars(destination);
    }
    result
}

pub(crate) fn automatic_backup(
    src: &Connection,
    state_dir: &Path,
    uid: u32,
    from_version: i64,
    to_version: i64,
) -> Result<PathBuf, StoreError> {
    let backups = security::ensure_backups_dir(state_dir, uid)?;
    let destination = backups.join(security::backup_filename(from_version, to_version));
    backup_connection_to(src, &destination, uid)?;
    Ok(destination)
}

/// Restore a 0600 backup database into a new or empty state directory.
///
/// The destination is refused without mutation if any entry already exists (including legacy
/// `-wal`/`-shm` sidecars). Restore runs on a private staging copy, validates integrity, revokes
/// every session and token in a committed transaction, and only then atomically publishes
/// `patrol.db`. Failures leave the destination without a published database.
pub fn restore_backup(
    backup_file: &Path,
    target_state_dir: &Path,
    now: i64,
) -> Result<RestoreReport, StoreError> {
    security::validate_backup_source(backup_file)?;
    let target_raw = resolve_absolute(target_state_dir)?;
    // Refuse occupied destinations before any probe/lock mutation; existing DB/sidecars stay intact.
    match fs::symlink_metadata(&target_raw) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StoreError::StateDirSymlink);
            }
            if !meta.is_dir() {
                return Err(StoreError::StateDirNotDirectory);
            }
            let mut entries = fs::read_dir(&target_raw).map_err(StoreError::Io)?;
            if entries.next().is_some() {
                return Err(StoreError::RestoreDestinationNotEmpty);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::Io(error)),
    }

    let source = Connection::open_with_flags(
        backup_file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| invalid_restore(map_sqlite(error)))?;
    integrity_check(&source).map_err(invalid_restore)?;

    let mut config = crate::StoreConfig::new(&target_raw);
    config.expected_uid = None;
    let prepared = security::prepare_state_dir(&config)?;
    let target_dir = prepared.path.clone();
    let uid = prepared.uid;

    // Acquire the lock before touching the database.
    let _lock = security::acquire_instance_lock(&target_dir, uid)?;
    let db_path = target_dir.join(security::DB_FILENAME);
    if fs::symlink_metadata(&db_path).is_ok()
        || fs::symlink_metadata(security::wal_path(&target_dir)).is_ok()
        || fs::symlink_metadata(security::shm_path(&target_dir)).is_ok()
    {
        return Err(StoreError::RestoreDestinationNotEmpty);
    }

    let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging = target_dir.join(format!(
        "{RESTORE_STAGING_PREFIX}{}-{counter}.db",
        std::process::id()
    ));
    let staging_file = security::create_private_file(&staging)?;
    drop(staging_file);

    let result = (|| -> Result<RestoreReport, StoreError> {
        let mut staging_conn = Connection::open_with_flags(
            &staging,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_sqlite)?;
        run_backup_step(&source, &mut staging_conn)?;
        integrity_check(&staging_conn).map_err(invalid_restore)?;
        check_foreign_keys(&staging_conn).map_err(invalid_restore)?;

        staging_conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(map_sqlite)?;
        let revocations = (|| -> Result<(usize, usize), StoreError> {
            let sessions = staging_conn
                .execute("UPDATE sessions SET revoked_at = ?1", params![now])
                .map_err(map_sqlite)?;
            let tokens = staging_conn
                .execute("UPDATE tokens SET revoked_at = ?1", params![now])
                .map_err(map_sqlite)?;
            Ok((sessions, tokens))
        })();
        let (revoked_sessions, revoked_tokens) = match revocations {
            Ok(counts) => {
                staging_conn.execute_batch("COMMIT").map_err(map_sqlite)?;
                counts
            }
            Err(error) => {
                let _ = staging_conn.execute_batch("ROLLBACK");
                return Err(invalid_restore(error));
            }
        };
        drop(staging_conn);

        let meta = fs::symlink_metadata(&staging).map_err(StoreError::Io)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o600))
                .map_err(StoreError::Io)?;
        }
        if fs::symlink_metadata(&db_path).is_ok() {
            return Err(StoreError::RestoreDestinationNotEmpty);
        }
        fs::rename(&staging, &db_path).map_err(StoreError::Io)?;
        if let Ok(file) = File::open(&db_path) {
            let _ = file.sync_all();
        }
        Ok(RestoreReport {
            database_path: db_path.clone(),
            revoked_sessions,
            revoked_tokens,
        })
    })();

    drop(source);
    if result.is_err() {
        cleanup_file_and_sidecars(&staging);
    }
    result
}
