//! SQLite Backup API integration: automatic/manual backups and offline restore.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{params, Connection, OpenFlags};

use crate::error::map_sqlite;
use crate::migrations::{self, EMPTY_RESTORE_HISTORY};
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

/// Test hook phases inside restore. Production calls restore with a no-op hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestorePhase {
    AfterLock,
    AfterRevocationCommit,
    BeforeRename,
    AfterRename,
    AfterDatabaseSync,
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn sidecar_suffixes() -> [&'static str; 3] {
    ["-wal", "-shm", "-journal"]
}

fn cleanup_file_and_sidecars(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in sidecar_suffixes() {
        let _ = fs::remove_file(with_suffix(path, suffix));
    }
}

fn any_sidecar_exists(path: &Path) -> bool {
    sidecar_suffixes()
        .iter()
        .any(|suffix| fs::symlink_metadata(with_suffix(path, suffix)).is_ok())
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
        error @ (StoreError::IntegrityCheckFailed(_)
        | StoreError::Corrupt(_)
        | StoreError::Database(_)
        | StoreError::Constraint(_)
        | StoreError::BackupFailed(_)
        | StoreError::MigrationChecksumMismatch { .. }
        | StoreError::MigrationFuture { .. }
        | StoreError::MigrationGap { .. }
        | StoreError::MigrationHistoryMissing
        | StoreError::MigrationHistoryCorrupt(_)
        | StoreError::MigrationFailed { .. }
        | StoreError::MigrationForeignKeyViolation { .. }) => {
            StoreError::RestoreInvalidBackup(error.to_string())
        }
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
/// The destination is converted to journal_mode=DELETE and closed with error handling so the
/// backup artifact is standalone (no `-wal`/`-shm` sidecars).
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
        let mode: String = dest
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .map_err(map_sqlite)?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(StoreError::BackupFailed(
                "backup destination did not leave WAL mode".to_string(),
            ));
        }
        dest.close().map_err(|(_conn, error)| map_sqlite(error))?;
        if any_sidecar_exists(destination) {
            return Err(StoreError::BackupFailed(
                "backup destination left SQLite sidecars".to_string(),
            ));
        }
        let meta = fs::symlink_metadata(destination).map_err(StoreError::Io)?;
        if meta.uid() != uid {
            return Err(StoreError::ManagedFileOwner {
                expected: uid,
                actual: meta.uid(),
            });
        }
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

fn target_has_only_valid_lockfile(target_raw: &Path) -> Result<bool, StoreError> {
    let dir_meta = fs::symlink_metadata(target_raw).map_err(StoreError::Io)?;
    let entries: Vec<_> = fs::read_dir(target_raw)
        .map_err(StoreError::Io)?
        .collect::<Result<Vec<_>, io::Error>>()
        .map_err(StoreError::Io)?;
    if entries.is_empty() {
        return Ok(true);
    }
    if entries.len() != 1 || entries[0].file_name() != OsStr::new(security::LOCK_FILENAME) {
        return Ok(false);
    }
    let lock_path = target_raw.join(security::LOCK_FILENAME);
    security::validate_managed_file(&lock_path, dir_meta.uid())?;
    Ok(true)
}

fn copy_backup_to_staging(backup_file: &Path, staging: &Path) -> Result<(), StoreError> {
    let mut source = File::open(backup_file).map_err(StoreError::Io)?;
    let mut staging_file = security::create_private_file(staging)?;
    io::copy(&mut source, &mut staging_file).map_err(StoreError::Io)?;
    staging_file.sync_all().map_err(StoreError::Io)?;
    Ok(())
}

fn validate_staging_database(conn: &Connection) -> Result<(), StoreError> {
    integrity_check(conn).map_err(invalid_restore)?;
    let (has_history, applied, _) =
        migrations::validate_history(conn, migrations::EMBEDDED_MIGRATIONS)
            .map_err(invalid_restore)?;
    if !has_history || applied.is_empty() {
        return Err(StoreError::RestoreInvalidBackup(
            EMPTY_RESTORE_HISTORY.to_string(),
        ));
    }
    check_foreign_keys(conn).map_err(invalid_restore)?;
    Ok(())
}

fn checkpoint_and_close_staging(conn: Connection) -> Result<(), StoreError> {
    let (busy, _log, _checkpointed): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
    if busy != 0 {
        return Err(StoreError::RestoreFailed(
            "staging WAL checkpoint is busy".to_string(),
        ));
    }
    let mode: String = conn
        .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(StoreError::RestoreFailed(format!(
            "staging journal_mode did not leave WAL (got {mode})"
        )));
    }
    conn.close()
        .map_err(|(_conn, error)| invalid_restore(map_sqlite(error)))?;
    Ok(())
}

pub(crate) fn restore_backup_with_hook<F>(
    backup_file: &Path,
    target_state_dir: &Path,
    now: i64,
    mut hook: F,
) -> Result<RestoreReport, StoreError>
where
    F: FnMut(RestorePhase, &Path, &Path) -> Result<(), StoreError>,
{
    security::validate_backup_source(backup_file)?;
    if any_sidecar_exists(backup_file) {
        return Err(StoreError::RestoreInvalidBackup(
            "backup has SQLite sidecars".to_string(),
        ));
    }
    let target_raw = resolve_absolute(target_state_dir)?;
    match fs::symlink_metadata(&target_raw) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StoreError::StateDirSymlink);
            }
            if !meta.is_dir() {
                return Err(StoreError::StateDirNotDirectory);
            }
            if !target_has_only_valid_lockfile(&target_raw)? {
                return Err(StoreError::RestoreDestinationNotEmpty);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::Io(error)),
    }

    let mut config = crate::StoreConfig::new(&target_raw);
    config.expected_uid = None;
    let prepared = security::prepare_state_dir(&config)?;
    let target_dir = prepared.path.clone();
    let uid = prepared.uid;

    // Acquire the lock before touching the database.
    let _lock = security::acquire_instance_lock(&target_dir, uid)?;
    let db_path = target_dir.join(security::DB_FILENAME);
    let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging = target_dir.join(format!(
        "{RESTORE_STAGING_PREFIX}{}-{counter}.db",
        std::process::id()
    ));

    hook(RestorePhase::AfterLock, &target_dir, &staging)?;
    if fs::symlink_metadata(&db_path).is_ok()
        || fs::symlink_metadata(security::wal_path(&target_dir)).is_ok()
        || fs::symlink_metadata(security::shm_path(&target_dir)).is_ok()
    {
        return Err(StoreError::RestoreDestinationNotEmpty);
    }

    if let Err(error) = copy_backup_to_staging(backup_file, &staging) {
        cleanup_file_and_sidecars(&staging);
        return Err(error);
    }
    let result = (|| -> Result<RestoreReport, StoreError> {
        let staging_conn = Connection::open_with_flags(
            &staging,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
        staging_conn
            .busy_timeout(Duration::ZERO)
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        validate_staging_database(&staging_conn)?;

        staging_conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        let revocations = (|| -> Result<(usize, usize), StoreError> {
            let sessions = staging_conn
                .execute(
                    "UPDATE sessions SET revoked_at = ?1 WHERE revoked_at IS NULL",
                    params![now],
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let tokens = staging_conn
                .execute(
                    "UPDATE tokens SET revoked_at = ?1 WHERE revoked_at IS NULL",
                    params![now],
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            Ok((sessions, tokens))
        })();
        let (revoked_sessions, revoked_tokens) = match revocations {
            Ok(counts) => {
                staging_conn
                    .execute_batch("COMMIT")
                    .map_err(|error| invalid_restore(map_sqlite(error)))?;
                counts
            }
            Err(error) => {
                let _ = staging_conn.execute_batch("ROLLBACK");
                return Err(error);
            }
        };

        hook(RestorePhase::AfterRevocationCommit, &target_dir, &staging)?;
        checkpoint_and_close_staging(staging_conn)?;
        if any_sidecar_exists(&staging) {
            return Err(StoreError::RestoreFailed(
                "staging sidecar remained after checkpoint".to_string(),
            ));
        }
        File::open(&staging)
            .map_err(StoreError::Io)?
            .sync_all()
            .map_err(StoreError::Io)?;

        hook(RestorePhase::BeforeRename, &target_dir, &staging)?;
        if any_sidecar_exists(&staging) {
            return Err(StoreError::RestoreFailed(
                "staging sidecar remained before publish".to_string(),
            ));
        }
        if fs::symlink_metadata(&db_path).is_ok()
            || fs::symlink_metadata(security::wal_path(&target_dir)).is_ok()
            || fs::symlink_metadata(security::shm_path(&target_dir)).is_ok()
        {
            return Err(StoreError::RestoreDestinationNotEmpty);
        }
        fs::rename(&staging, &db_path).map_err(StoreError::Io)?;
        hook(RestorePhase::AfterRename, &target_dir, &staging)?;
        File::open(&db_path)
            .map_err(StoreError::Io)?
            .sync_all()
            .map_err(StoreError::Io)?;
        hook(RestorePhase::AfterDatabaseSync, &target_dir, &staging)?;
        File::open(&target_dir)
            .map_err(StoreError::Io)?
            .sync_all()
            .map_err(StoreError::Io)?;
        Ok(RestoreReport {
            database_path: db_path,
            revoked_sessions,
            revoked_tokens,
        })
    })();

    if result.is_err() {
        cleanup_file_and_sidecars(&staging);
    }
    result
}

/// Restore a 0600 autonomous backup database into a new or empty state directory.
///
/// The source must be a standalone backup produced by [`crate::Store::backup_to`]: any adjacent
/// SQLite sidecar (`-wal`, `-shm`, `-journal`) is rejected as [`StoreError::RestoreInvalidBackup`]
/// before touching the destination, because copying only the main database bytes would silently
/// drop commits still in a WAL. The destination is refused without mutation if any entry exists,
/// except a valid lockfile left by an earlier failed restore (so retrying the same destination is
/// safe). The backup bytes are copied to a private staging file without touching the source
/// directory; staging validation checks integrity, migration history and foreign keys, revokes
/// active sessions/tokens in a committed transaction (`WHERE revoked_at IS NULL`), checkpoints WAL
/// with busy=0, converts to journal_mode=DELETE, closes with error handling, rejects leftover
/// sidecars, calls `sync_all` on the published database and fsyncs the directory only after
/// atomically renaming staging. Restore validates the file checksum history but does not yet
/// compare `sqlite_master` audit triggers against the frozen migration content; that hardening is
/// tracked as future debt for a later migration/reinforcement card.
pub fn restore_backup(
    backup_file: &Path,
    target_state_dir: &Path,
    now: i64,
) -> Result<RestoreReport, StoreError> {
    restore_backup_with_hook(backup_file, target_state_dir, now, |_, _, _| Ok(()))
}
