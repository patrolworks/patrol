//! SQLite Backup API integration: automatic/manual backups and offline restore.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{params, Connection, OpenFlags};

use crate::error::map_sqlite;
use crate::migrations::{self, EMPTY_RESTORE_HISTORY};
use crate::security::{
    self, resolve_absolute, validate_backup_source, BUNDLE_STAGING_PREFIX, RESTORE_STAGING_PREFIX,
};
use crate::StoreError;

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Report returned after a successful restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    pub database_path: PathBuf,
    pub revoked_sessions: usize,
    pub revoked_tokens: usize,
    pub quarantined_outbox: usize,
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
    validate_restore_triggers(conn).map_err(invalid_restore)?;
    Ok(())
}

fn validate_restore_triggers(conn: &Connection) -> Result<(), StoreError> {
    let required = [
        "artifacts_no_update",
        "artifacts_no_delete",
        "audit_log_no_update",
        "audit_log_no_delete",
        "cards_identity_immutable",
    ];
    for name in required {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name=?1",
                params![name],
                |row| row.get(0),
            )
            .map_err(map_sqlite)?;
        if exists != 1 {
            return Err(StoreError::RestoreInvalidBackup(format!(
                "required trigger missing: {name}"
            )));
        }
    }
    Ok(())
}

fn requires_bundle(conn: &Connection) -> Result<bool, StoreError> {
    let strict: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE effect_type='spec-effect-v2')",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    let snapshots: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM artifacts WHERE kind IN ('spec-snapshot-v1','spec-candidate-v1','effect-origin-v2','effect-window-v2'))",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    Ok(strict != 0 || snapshots != 0)
}

fn audit_id(material: &str) -> String {
    format!(
        "aud_{}",
        &crate::write::sha256_hex(material.as_bytes())[..32]
    )
}

fn insert_global_quarantine_audit(conn: &Connection, now: i64) -> Result<(), StoreError> {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
        .map_err(map_sqlite)?;
    let id = audit_id(&format!("patrol-restore-quarantine:v1:{now}:{count}"));
    conn.execute(
        "INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES (?1,'system','system',NULL,'effect.restore.quarantine','installation','patrol',NULL,NULL,NULL,'quarantined','policy_v1','system',?2)",
        params![id, now],
    )
    .map_err(map_sqlite)?;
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
        if requires_bundle(&staging_conn).map_err(invalid_restore)? {
            return Err(StoreError::RestoreInvalidBackup(
                "requires bundle restore".to_string(),
            ));
        }
        migrations::migrate_staging_to_latest(&staging_conn, now).map_err(invalid_restore)?;
        migrations::validate_stream_epoch(&staging_conn).map_err(invalid_restore)?;

        staging_conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        let revocations = (|| -> Result<(usize, usize), StoreError> {
            migrations::rotate_stream_epoch(&staging_conn).map_err(invalid_restore)?;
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
            insert_global_quarantine_audit(&staging_conn, now).map_err(invalid_restore)?;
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
            quarantined_outbox: 0,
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

// ---------------- R2.1.3 offline bundle backup/restore ----------------

/// Current bundle format written by `backup_bundle` (R6.3.2: adds the optional
/// `trace_export.key`). Restore accepts this format and the previous `patrol-bundle-v2`.
const BUNDLE_FORMAT: &str = "patrol-bundle-v3";
/// File name of the separate trace export key inside the state dir and the bundle.
pub const TRACE_KEY_FILENAME: &str = "trace_export.key";
const BUNDLE_SCHEMA_VERSION: i64 = 1;
const MAX_BUNDLE_EVIDENCE: usize = 4096;
const MAX_BUNDLE_EVIDENCE_BYTES: u64 = 64 * 1024;
const MAX_BUNDLE_DB_BYTES: u64 = 256 * 1024 * 1024;

/// Sanitized report for an offline bundle backup (counts only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleBackupReport {
    pub schema_version: i64,
    pub files: usize,
    pub evidence: usize,
    pub database_bytes: u64,
}

/// Offline bundle restore input validated by the CLI manifest layer.
#[derive(Clone, Debug)]
pub struct BundleRestoreInput {
    pub database_file: PathBuf,
    pub key_file: PathBuf,
    pub key_fingerprint: String,
    pub key_id: String,
    pub evidence_files: Vec<(PathBuf, String)>,
    /// R6.3.2: `trace_export.key` from a v3 bundle (`None` for v2 or a v3 bundle without it:
    /// export stays disabled until an explicit rotation; no key is ever generated here).
    pub trace_key_file: Option<PathBuf>,
}

/// Crash-phase hooks for deterministic bundle restore tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleRestorePhase {
    AfterLock,
    BeforeInstall,
    AfterKeyInstall,
    AfterEvidenceInstall,
    BeforeRename,
    AfterRename,
    AfterDatabaseSync,
}

fn extract_json_string(content: &[u8], field: &str) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    for marker in [format!("\"{field}\":\""), format!("\"{field}\": \"")] {
        if let Some(start) = text.find(&marker) {
            let rest = &text[start + marker.len()..];
            let end = rest.find('"')?;
            let value = &rest[..end];
            if value.bytes().any(|b| b.is_ascii_control()) {
                return None;
            }
            return Some(value.to_string());
        }
    }
    None
}

fn validate_database_key_binding(
    conn: &Connection,
    key_fingerprint: &str,
    key_id: &str,
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("SELECT content FROM artifacts WHERE kind='spec-snapshot-v1'")
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite)?;
    for row in rows {
        let content = row.map_err(map_sqlite)?;
        let kid = extract_json_string(&content, "kid");
        let fp = extract_json_string(&content, "fingerprint");
        if kid.as_deref() != Some(key_id) || fp.as_deref() != Some(key_fingerprint) {
            return Err(StoreError::RestoreInvalidBackup(
                "snapshot blind key mismatch".to_string(),
            ));
        }
    }
    let mut origins = conn
        .prepare("SELECT content FROM artifacts WHERE kind='effect-origin-v2'")
        .map_err(map_sqlite)?;
    let rows = origins
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite)?;
    for row in rows {
        let content = row.map_err(map_sqlite)?;
        let origin = crate::effect::decode_origin(&content)
            .map_err(|_| StoreError::RestoreInvalidBackup("origin artifact invalid".to_string()))?;
        if origin.kid != key_id || origin.key_version != "v1" {
            return Err(StoreError::RestoreInvalidBackup(
                "origin blind key mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_bundle_key_binding(
    conn: &Connection,
    key_fingerprint: &str,
    key_id: &str,
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("SELECT content FROM artifacts WHERE kind='spec-snapshot-v1'")
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite)?;
    for row in rows {
        let content = row.map_err(map_sqlite)?;
        let kid = extract_json_string(&content, "kid");
        let fp = extract_json_string(&content, "fingerprint");
        if kid.as_deref() != Some(key_id) || fp.as_deref() != Some(key_fingerprint) {
            return Err(StoreError::RestoreInvalidBackup(
                "snapshot blind key mismatch".to_string(),
            ));
        }
    }
    let mut origins = conn
        .prepare("SELECT content FROM artifacts WHERE kind='effect-origin-v2'")
        .map_err(map_sqlite)?;
    let rows = origins
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(map_sqlite)?;
    for row in rows {
        let content = row.map_err(map_sqlite)?;
        let origin = crate::effect::decode_origin(&content)
            .map_err(|_| StoreError::RestoreInvalidBackup("origin artifact invalid".to_string()))?;
        if origin.kid != key_id || origin.key_version != "v1" {
            return Err(StoreError::RestoreInvalidBackup(
                "origin blind key mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

fn read_bounded_regular(path: &Path, uid: u32, limit: u64) -> Result<Vec<u8>, StoreError> {
    let before = fs::symlink_metadata(path).map_err(StoreError::Io)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.permissions().mode() & 0o777 != 0o600
        || before.uid() != uid
        || before.nlink() != 1
        || before.len() > limit
    {
        return Err(StoreError::BackupFailed(
            "protected file metadata invalid".to_string(),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_BACKUP)
        .open(path)
        .map_err(StoreError::Io)?;
    let after = file.metadata().map_err(StoreError::Io)?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || after.nlink() != 1
        || after.permissions().mode() & 0o777 != 0o600
        || after.uid() != uid
    {
        return Err(StoreError::BackupFailed(
            "protected file changed while opening".to_string(),
        ));
    }
    let mut bytes = Vec::new();
    Read::take(&mut file, limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(StoreError::Io)?;
    if bytes.len() as u64 > limit {
        return Err(StoreError::BackupFailed(
            "protected file exceeds size cap".to_string(),
        ));
    }
    Ok(bytes)
}

#[cfg(target_os = "macos")]
const O_NOFOLLOW_BACKUP: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW_BACKUP: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_BACKUP: i32 = 0x8000;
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
compile_error!("unsupported Linux architecture for backup O_NOFOLLOW");

fn write_new_0600(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_BACKUP)
        .open(path)
        .map_err(StoreError::Io)?;
    file.write_all(bytes).map_err(StoreError::Io)?;
    file.sync_all().map_err(StoreError::Io)?;
    let meta = file.metadata().map_err(StoreError::Io)?;
    if meta.permissions().mode() & 0o777 != 0o600 || meta.nlink() != 1 || !meta.is_file() {
        return Err(StoreError::BackupFailed(
            "new file metadata invalid".to_string(),
        ));
    }
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), StoreError> {
    File::open(path)
        .map_err(StoreError::Io)?
        .sync_all()
        .map_err(StoreError::Io)
}

fn validate_dir_0700(path: &Path, uid: u32, label: &str) -> Result<(), StoreError> {
    let meta = fs::symlink_metadata(path).map_err(StoreError::Io)?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.permissions().mode() & 0o777 != 0o700
        || meta.uid() != uid
    {
        return Err(StoreError::RestoreFailed(format!(
            "{label} directory invalid"
        )));
    }
    Ok(())
}

impl crate::Store {
    /// Offline bundle backup. The store holds `patrol.lock`; destination must be new, explicit,
    /// protected and outside the source state directory. Files are staged 0700/0600, fsynced and
    /// published atomically create-only; errors remove only this staging directory.
    pub fn backup_bundle(
        &self,
        destination: &Path,
        now: i64,
        key_bytes: &[u8],
        key_fingerprint: &str,
        key_id: &str,
        trace_key: Option<&[u8]>,
    ) -> Result<BundleBackupReport, StoreError> {
        if key_bytes.len() != 32 || key_bytes.iter().all(|b| *b == 0) {
            return Err(StoreError::BackupFailed("blind key invalid".to_string()));
        }
        if let Some(trace) = trace_key {
            if trace.len() != 32 || trace.iter().all(|b| *b == 0) || trace == key_bytes {
                return Err(StoreError::BackupFailed(
                    "trace export key invalid".to_string(),
                ));
            }
        }
        if key_fingerprint.len() != 16
            || !key_fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || key_id != format!("v1:{key_fingerprint}")
        {
            return Err(StoreError::BackupFailed("blind key id invalid".to_string()));
        }
        let state_dir = self.state_dir().to_path_buf();
        let uid = self.uid();
        let destination_abs = resolve_absolute(destination)?;
        let Some(file_name) = destination_abs.file_name() else {
            return Err(StoreError::InvalidConfig(
                "bundle destination requires a file name".to_string(),
            ));
        };
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            return Err(StoreError::InvalidConfig(
                "bundle destination invalid".to_string(),
            ));
        }
        let parent = destination_abs
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                StoreError::InvalidConfig("bundle destination requires a parent".to_string())
            })?;
        let parent_meta = fs::symlink_metadata(parent).map_err(StoreError::Io)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(StoreError::StateDirNotDirectory);
        }
        let canonical_state = fs::canonicalize(&state_dir).map_err(StoreError::Io)?;
        let canonical_parent = fs::canonicalize(parent).map_err(StoreError::Io)?;
        if canonical_parent.starts_with(&canonical_state) || canonical_parent == canonical_state {
            return Err(StoreError::BackupFailed(
                "destination must be outside the state directory".to_string(),
            ));
        }
        match fs::symlink_metadata(&destination_abs) {
            Ok(_) => return Err(StoreError::BackupDestinationExists),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::Io(error)),
        }
        security::validate_backup_destination(&destination_abs, uid)?;

        let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let staging = parent.join(format!(
            ".patrol-bundle-{}-{counter}.tmp",
            std::process::id()
        ));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(&staging).map_err(StoreError::Io)?;
        let result = (|| -> Result<BundleBackupReport, StoreError> {
            validate_dir_0700(&staging, uid, "bundle staging")?;
            let staging_db = staging.join("patrol.db");
            let key_fp_owned = key_fingerprint.to_string();
            let key_id_owned = key_id.to_string();
            let snapshot = self.run_writer({
                let staging_db = staging_db.clone();
                move |conn| {
                    validate_database_key_binding(conn, &key_fp_owned, &key_id_owned).map_err(
                        |_| StoreError::BackupFailed("blind key incompatible".to_string()),
                    )?;
                    let schema_version: i64 = conn
                        .query_row(
                            "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
                            [],
                            |row| row.get(0),
                        )
                        .map_err(map_sqlite)?;
                    if schema_version >= 2 {
                        migrations::validate_stream_epoch(conn).map_err(|_| {
                            StoreError::BackupFailed("stream_epoch invalid".to_string())
                        })?;
                    }
                    let mut stmt = conn
                        .prepare(
                            "SELECT dispatch_key, effect_type FROM outbox ORDER BY dispatch_key",
                        )
                        .map_err(map_sqlite)?;
                    let rows = stmt
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                        })
                        .map_err(map_sqlite)?;
                    let mut rows_out = Vec::new();
                    for row in rows {
                        rows_out.push(row.map_err(map_sqlite)?);
                    }
                    backup_connection_to(conn, &staging_db, uid)?;
                    Ok((schema_version, rows_out))
                }
            })?;
            let (schema_version, rows) = snapshot;
            write_new_0600(&staging.join("blind.key"), key_bytes)?;
            if let Some(trace) = trace_key {
                write_new_0600(&staging.join(TRACE_KEY_FILENAME), trace)?;
            }
            let evidence_dir = staging.join("evidence");
            let mut eb = DirBuilder::new();
            eb.mode(0o700);
            eb.create(&evidence_dir).map_err(StoreError::Io)?;
            validate_dir_0700(&evidence_dir, uid, "evidence staging")?;

            let source_effects = state_dir.join("fake-effects");
            let effects_exists = match fs::symlink_metadata(&source_effects) {
                Ok(meta) => {
                    if meta.file_type().is_symlink()
                        || !meta.is_dir()
                        || meta.permissions().mode() & 0o777 != 0o700
                        || meta.uid() != uid
                    {
                        return Err(StoreError::BackupFailed(
                            "evidence directory invalid".to_string(),
                        ));
                    }
                    true
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(StoreError::Io(error)),
            };
            let mut unique_keys: BTreeMap<String, (String, bool)> = BTreeMap::new();
            for (dk, effect_type) in &rows {
                let name = crate::write::sha256_hex(dk.as_bytes());
                let strict = effect_type == crate::effect::EFFECT_STRICT_V2;
                let entry = unique_keys
                    .entry(name)
                    .or_insert_with(|| (effect_type.clone(), strict));
                if entry.0 != *effect_type {
                    return Err(StoreError::BackupFailed(
                        "effect type mismatch for evidence".to_string(),
                    ));
                }
            }
            if unique_keys.len() > MAX_BUNDLE_EVIDENCE {
                return Err(StoreError::BackupFailed(
                    "evidence count exceeds bundle cap".to_string(),
                ));
            }
            let mut evidence_entries: Vec<String> = Vec::new();
            let mut refs_present: BTreeMap<String, bool> = BTreeMap::new();
            for (name, (effect_type, strict)) in &unique_keys {
                let mut present = false;
                if effects_exists {
                    let final_path = source_effects.join(name);
                    match fs::symlink_metadata(&final_path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink()
                                || !meta.is_file()
                                || meta.permissions().mode() & 0o777 != 0o600
                                || meta.uid() != uid
                                || meta.nlink() != 1
                                || meta.len() == 0
                                || meta.len() > MAX_BUNDLE_EVIDENCE_BYTES
                            {
                                return Err(StoreError::BackupFailed(
                                    "invalid witness evidence".to_string(),
                                ));
                            }
                            let bytes =
                                read_bounded_regular(&final_path, uid, MAX_BUNDLE_EVIDENCE_BYTES)
                                    .map_err(|_| {
                                    StoreError::BackupFailed(
                                        "witness evidence unreadable".to_string(),
                                    )
                                })?;
                            if *strict {
                                let decoded =
                                    crate::effect::decode_ledger(&bytes).map_err(|_| {
                                        StoreError::BackupFailed("v2 ledger invalid".to_string())
                                    })?;
                                if crate::write::sha256_hex(decoded.dispatch_key.as_bytes())
                                    != *name
                                {
                                    return Err(StoreError::BackupFailed(
                                        "v2 ledger key mismatch".to_string(),
                                    ));
                                }
                            } else if (effect_type == "spec-fake-v1" || effect_type == "fake")
                                && !bytes.windows(23).any(|w| w == b"patrol-fake-effect-v1")
                            {
                                return Err(StoreError::BackupFailed(
                                    "legacy witness invalid".to_string(),
                                ));
                            }
                            present = true;
                            let digest = crate::write::sha256_hex(&bytes);
                            let staging_path = evidence_dir.join(name);
                            write_new_0600(&staging_path, &bytes)?;
                            evidence_entries.push(format!(
                                "{{\"file\":\"evidence/{name}\",\"sha256\":\"{digest}\",\"size\":{}}}",
                                bytes.len()
                            ));
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(StoreError::Io(error)),
                    }
                }
                refs_present.insert(name.clone(), present);
            }
            sync_dir(&evidence_dir)?;
            sync_dir(&staging)?;
            let db_bytes = fs::read(&staging_db).map_err(StoreError::Io)?;
            if db_bytes.len() as u64 > MAX_BUNDLE_DB_BYTES {
                return Err(StoreError::BackupFailed(
                    "bundle database exceeds cap".to_string(),
                ));
            }
            let db_sha = crate::write::sha256_hex(&db_bytes);
            let key_sha = crate::write::sha256_hex(key_bytes);
            let mut refs_entries = Vec::new();
            for (name, present) in &refs_present {
                refs_entries.push(format!("{{\"ref\":\"{name}\",\"present\":{present}}}"));
            }
            let trace_entry = match trace_key {
                Some(trace) => format!(
                    "{{\"file\":\"{TRACE_KEY_FILENAME}\",\"sha256\":\"{}\",\"size\":{}}}",
                    crate::write::sha256_hex(trace),
                    trace.len()
                ),
                None => "null".to_string(),
            };
            let manifest = format!(
                "{{\"format\":\"{BUNDLE_FORMAT}\",\"schema_version\":{BUNDLE_SCHEMA_VERSION},\"database\":{{\"file\":\"patrol.db\",\"sha256\":\"{db_sha}\",\"size\":{},\"schema_version\":{schema_version}}},\"key\":{{\"file\":\"blind.key\",\"sha256\":\"{key_sha}\",\"size\":{},\"kid\":\"{key_id}\",\"fingerprint\":\"{key_fingerprint}\"}},\"trace_key\":{trace_entry},\"evidence\":[{}],\"refs\":[{}]}}",
                db_bytes.len(),
                key_bytes.len(),
                evidence_entries.join(","),
                refs_entries.join(",")
            );
            write_new_0600(&staging.join("manifest.json"), manifest.as_bytes())?;
            sync_dir(&staging)?;
            if fs::symlink_metadata(&destination_abs).is_ok() {
                return Err(StoreError::BackupDestinationExists);
            }
            fs::rename(&staging, &destination_abs).map_err(StoreError::Io)?;
            sync_dir(parent)?;
            let evidence_count = evidence_entries.len();
            let files = 3 + usize::from(trace_key.is_some()) + evidence_count;
            let report = BundleBackupReport {
                schema_version,
                files,
                evidence: evidence_count,
                database_bytes: db_bytes.len() as u64,
            };
            Ok(report)
        })();
        match result {
            Ok(report) => {
                let audit = crate::model::AuditRecord::new(
                    audit_id(&format!("effect.backup\0{now}\0{}", report.files)),
                    "effect.backup",
                    "installation",
                    "ok",
                );
                let mut audit = audit;
                audit.target_id = Some("backup".to_string());
                self.record_audit_event(
                    crate::model::ActorContext::new(
                        "system",
                        crate::model::ActorKind::System,
                        crate::model::Origin::System,
                    ),
                    now,
                    &audit,
                )?;
                Ok(report)
            }
            Err(error) => {
                let _ = fs::remove_dir_all(&staging);
                Err(error)
            }
        }
    }
}

fn validate_effect_links(conn: &Connection) -> Result<(), StoreError> {
    let invalid: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM outbox o LEFT JOIN executions x ON x.dispatch_key = o.dispatch_key LEFT JOIN cards c ON c.id = x.card_id WHERE o.effect_type IN ('spec-effect-v2','spec-fake-v1') AND (x.id IS NULL OR c.id IS NULL)",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite)?;
    if invalid != 0 {
        return Err(StoreError::RestoreInvalidBackup(
            "outbox execution/card link invalid".to_string(),
        ));
    }
    let mut stmt = conn
        .prepare("SELECT o.dispatch_key, x.id FROM outbox o JOIN executions x ON x.dispatch_key = o.dispatch_key WHERE o.effect_type='spec-effect-v2'")
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(map_sqlite)?;
    for row in rows {
        let (dk, exec_id) = row.map_err(map_sqlite)?;
        let origins: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM artifacts WHERE execution_id=?1 AND kind='effect-origin-v2'",
                params![exec_id],
                |row| row.get(0),
            )
            .map_err(map_sqlite)?;
        let windows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM artifacts WHERE execution_id=?1 AND kind='effect-window-v2'",
                params![exec_id],
                |row| row.get(0),
            )
            .map_err(map_sqlite)?;
        if origins != 1 || windows > 1 {
            return Err(StoreError::RestoreInvalidBackup(
                "strict effect marker binding invalid".to_string(),
            ));
        }
        let _ = dk;
    }
    Ok(())
}

fn quarantine_staging_conn(
    conn: &Connection,
    now: i64,
) -> Result<(usize, usize, usize), StoreError> {
    validate_effect_links(conn).map_err(invalid_restore)?;
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
    let outcome = (|| -> Result<(usize, usize, usize), StoreError> {
        migrations::rotate_stream_epoch(conn).map_err(invalid_restore)?;
        let sessions = conn
            .execute(
                "UPDATE sessions SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![now],
            )
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        let tokens = conn
            .execute(
                "UPDATE tokens SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![now],
            )
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        insert_global_quarantine_audit(conn, now).map_err(invalid_restore)?;
        let affected: Vec<(String, String, String, String, String, String)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT o.id, o.dispatch_key, o.effect_type, o.status, x.id, x.card_id FROM outbox o JOIN executions x ON x.dispatch_key = o.dispatch_key WHERE o.effect_type IN ('spec-effect-v2','spec-fake-v1') AND o.status IN ('pending','claimed','uncertain') ORDER BY o.id",
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                })
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|error| invalid_restore(map_sqlite(error)))?);
            }
            out
        };
        let mut affected_cards: HashSet<String> = HashSet::new();
        let mut seq = 0usize;
        let mut quarantined = 0usize;
        for (outbox_id, dispatch_key, effect_type, _status, execution_id, card_id) in &affected {
            let changed = conn
                .execute(
                    "UPDATE outbox SET status='uncertain', result='restore_quarantined', updated_at=?1 WHERE id=?2 AND status IN ('pending','claimed','uncertain')",
                    params![now, outbox_id],
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            if changed != 1 {
                continue;
            }
            quarantined += 1;
            conn.execute(
                "UPDATE executions SET state='uncertain', result_status='restore_quarantined', updated_at=?1 WHERE id=?2 AND state NOT IN ('accepted','failed','cancelled','uncertain')",
                params![now, execution_id],
            )
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
            affected_cards.insert(card_id.clone());
            let audit = audit_id(&format!(
                "patrol-restore-quarantine:v1:outbox:{outbox_id}:{now}:{seq}"
            ));
            conn.execute(
                "INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES (?1,'system','system',NULL,'effect.restore.quarantine','outbox',?2,NULL,NULL,NULL,'uncertain','restore_quarantined','system',?3)",
                params![audit, outbox_id, now],
            )
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let problem_id = format!(
                "prob_{}",
                &crate::write::sha256_hex(
                    format!("restore-quarantine\0{outbox_id}\0{now}").as_bytes()
                )[..32]
            );
            conn.execute(
                "INSERT OR IGNORE INTO problems (id, card_id, execution_id, kind, signature, summary, payload, created_at) VALUES (?1,?2,?3,'blocked','effect:restore_quarantine','blocked','{}',?4)",
                params![problem_id, card_id, execution_id, now],
            )
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
            seq += 1;
            let _ = (&dispatch_key, &effect_type);
        }
        // Also quarantine non-terminal executed spec-effect-v2/.2 rows whose outbox was done, and
        // block their cards if still active.
        let extra_cards: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT DISTINCT x.card_id FROM executions x JOIN outbox o ON o.dispatch_key = x.dispatch_key WHERE o.effect_type IN ('spec-effect-v2','spec-fake-v1') AND x.state NOT IN ('accepted','failed','cancelled','uncertain')")
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|error| invalid_restore(map_sqlite(error)))?);
            }
            out
        };
        for card in extra_cards {
            affected_cards.insert(card);
        }
        conn.execute(
            "UPDATE executions SET state='uncertain', result_status='restore_quarantined', updated_at=?1 WHERE state NOT IN ('accepted','failed','cancelled','uncertain') AND dispatch_key IN (SELECT dispatch_key FROM outbox WHERE effect_type IN ('spec-effect-v2','spec-fake-v1'))",
            params![now],
        )
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
        for card_id in affected_cards {
            let changed = conn
                .execute(
                    "UPDATE cards SET state='blocked', version=version+1, updated_at=?1 WHERE id=?2 AND state NOT IN ('stopped','done','discarded','awaiting-approval','blocked')",
                    params![now, card_id],
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            if changed == 1 {
                let (version, repo, workflow): (i64, String, Option<String>) = conn
                    .query_row(
                        "SELECT version, repo, workflow FROM cards WHERE id=?1",
                        params![card_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .map_err(|error| invalid_restore(map_sqlite(error)))?;
                let cursor_id = crate::rand::random_16().map_err(invalid_restore)?;
                let visibility = if workflow.as_deref() == Some("spec-multi-v1") {
                    "blind_public"
                } else {
                    "public"
                };
                conn.execute(
                    "INSERT INTO card_events (card_id, version, cursor_id, visibility, kind, repo, created_at) VALUES (?1,?2,?3,?4,'state_transition',?5,?6)",
                    params![card_id, version, cursor_id.as_slice(), visibility, repo, now],
                )
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            }
        }
        Ok((sessions, tokens, quarantined))
    })();
    match outcome {
        Ok(counts) => {
            conn.execute_batch("COMMIT")
                .map_err(|error| invalid_restore(map_sqlite(error)))?;
            Ok(counts)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn validate_done_strict_evidence(
    conn: &Connection,
    input: &BundleRestoreInput,
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("SELECT dispatch_key, result FROM outbox WHERE effect_type='spec-effect-v2' AND status='done'")
        .map_err(map_sqlite)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(map_sqlite)?;
    for row in rows {
        let (dispatch_key, result) = row.map_err(map_sqlite)?;
        if result.as_deref() == Some("cancelled_before_publish") {
            continue;
        }
        let name = crate::write::sha256_hex(dispatch_key.as_bytes());
        let Some((path, _)) = input
            .evidence_files
            .iter()
            .find(|(_, file_name)| file_name == &name)
        else {
            return Err(StoreError::RestoreInvalidBackup(
                "done strict effect ledger missing".to_string(),
            ));
        };
        let bytes = read_bounded_regular(
            path,
            fs::symlink_metadata(path).map_err(StoreError::Io)?.uid(),
            MAX_BUNDLE_EVIDENCE_BYTES,
        )
        .map_err(|_| {
            StoreError::RestoreInvalidBackup("done strict ledger unreadable".to_string())
        })?;
        let decoded = crate::effect::decode_ledger(&bytes).map_err(|_| {
            StoreError::RestoreInvalidBackup("done strict ledger invalid".to_string())
        })?;
        if decoded.dispatch_key != dispatch_key
            || crate::effect::validate_ledger_for_db(conn, &dispatch_key, &bytes).is_err()
        {
            return Err(StoreError::RestoreInvalidBackup(
                "done strict ledger mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

/// Restore an offline bundle under target lock, installing key/evidence before the DB rename and
/// quarantining restored strict/.2 effect state. `restore_bundle` is the production no-hook entry.
pub fn restore_bundle_with_hook<F>(
    input: &BundleRestoreInput,
    target_state_dir: &Path,
    now: i64,
    mut hook: F,
) -> Result<RestoreReport, StoreError>
where
    F: FnMut(BundleRestorePhase, &Path, &Path) -> Result<(), StoreError>,
{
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
    let _lock = security::acquire_instance_lock(&target_dir, uid)?;
    let db_path = target_dir.join(security::DB_FILENAME);
    hook(BundleRestorePhase::AfterLock, &target_dir, &target_dir)?;
    if fs::symlink_metadata(&db_path).is_ok()
        || fs::symlink_metadata(security::wal_path(&target_dir)).is_ok()
        || fs::symlink_metadata(security::shm_path(&target_dir)).is_ok()
        || fs::symlink_metadata(target_dir.join(security::RESTORE_PENDING_FILENAME)).is_ok()
        || fs::symlink_metadata(target_dir.join(crate::effect::EFFECTS_DIRNAME)).is_ok()
        || fs::symlink_metadata(target_dir.join("blind.key")).is_ok()
        || fs::symlink_metadata(target_dir.join(TRACE_KEY_FILENAME)).is_ok()
    {
        return Err(StoreError::RestoreDestinationNotEmpty);
    }
    for (path, _) in &input.evidence_files {
        let meta = validate_backup_source(path)?;
        if meta.uid() != uid || meta.len() > MAX_BUNDLE_EVIDENCE_BYTES || meta.len() == 0 {
            return Err(StoreError::RestoreInvalidBackup(
                "evidence file metadata invalid".to_string(),
            ));
        }
    }
    for (path, name) in &input.evidence_files {
        if name.len() != 64
            || !name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || path.is_dir()
        {
            return Err(StoreError::RestoreInvalidBackup(
                "evidence name invalid".to_string(),
            ));
        }
    }
    let db_meta = validate_backup_source(&input.database_file)?;
    let key_meta = validate_backup_source(&input.key_file)?;
    if db_meta.uid() != uid
        || key_meta.uid() != uid
        || key_meta.len() != 32
        || db_meta.len() > MAX_BUNDLE_DB_BYTES
    {
        return Err(StoreError::RestoreInvalidBackup(
            "bundle source metadata invalid".to_string(),
        ));
    }
    let counter = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging = target_dir.join(format!(
        "{BUNDLE_STAGING_PREFIX}{}-{counter}",
        std::process::id()
    ));
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    builder.create(&staging).map_err(StoreError::Io)?;
    let staging_db = staging.join("patrol.db");
    let mut marker_created = false;
    let result = (|| -> Result<RestoreReport, StoreError> {
        validate_dir_0700(&staging, uid, "restore staging")?;
        copy_backup_to_staging(&input.database_file, &staging_db)?;
        let staging_conn = Connection::open_with_flags(
            &staging_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| invalid_restore(map_sqlite(error)))?;
        staging_conn
            .busy_timeout(Duration::ZERO)
            .map_err(|error| invalid_restore(map_sqlite(error)))?;
        validate_staging_database(&staging_conn)?;
        migrations::migrate_staging_to_latest(&staging_conn, now).map_err(invalid_restore)?;
        migrations::validate_stream_epoch(&staging_conn).map_err(invalid_restore)?;
        validate_bundle_key_binding(&staging_conn, &input.key_fingerprint, &input.key_id)?;
        validate_done_strict_evidence(&staging_conn, input)?;
        let (revoked_sessions, revoked_tokens, quarantined_outbox) =
            quarantine_staging_conn(&staging_conn, now)?;
        checkpoint_and_close_staging(staging_conn)?;
        if any_sidecar_exists(&staging_db) {
            return Err(StoreError::RestoreFailed(
                "staging sidecar remained after checkpoint".to_string(),
            ));
        }
        File::open(&staging_db)
            .map_err(StoreError::Io)?
            .sync_all()
            .map_err(StoreError::Io)?;
        hook(BundleRestorePhase::BeforeInstall, &target_dir, &staging)?;
        // Pending marker refuses empty boot if we crash after installing key/evidence but before
        // publishing the database.
        write_new_0600(&target_dir.join(security::RESTORE_PENDING_FILENAME), b"v1")?;
        marker_created = true;
        sync_dir(&target_dir)?;
        let mut key_bytes = read_bounded_regular(&input.key_file, uid, 32)?;
        if key_bytes.len() != 32 || key_bytes.iter().all(|b| *b == 0) {
            key_bytes.fill(0);
            return Err(StoreError::RestoreInvalidBackup(
                "blind key length invalid".to_string(),
            ));
        }
        let key_write = write_new_0600(&target_dir.join("blind.key"), &key_bytes);
        if let Err(error) = key_write {
            key_bytes.fill(0);
            return Err(error);
        }
        if let Some(trace_path) = &input.trace_key_file {
            // R6.3.2: install the separate export key inside the same pending-marker window.
            let trace_result = read_bounded_regular(trace_path, uid, 32);
            let mut trace_bytes = match trace_result {
                Ok(bytes) => bytes,
                Err(error) => {
                    key_bytes.fill(0);
                    return Err(error);
                }
            };
            let invalid = trace_bytes.len() != 32
                || trace_bytes.iter().all(|b| *b == 0)
                || trace_bytes == key_bytes;
            let trace_write = if invalid {
                Err(StoreError::RestoreInvalidBackup(
                    "trace export key invalid".to_string(),
                ))
            } else {
                write_new_0600(&target_dir.join(TRACE_KEY_FILENAME), &trace_bytes)
            };
            trace_bytes.fill(0);
            if let Err(error) = trace_write {
                key_bytes.fill(0);
                return Err(error);
            }
        }
        key_bytes.fill(0);
        sync_dir(&target_dir)?;
        hook(BundleRestorePhase::AfterKeyInstall, &target_dir, &staging)?;
        let effects_dir = target_dir.join(crate::effect::EFFECTS_DIRNAME);
        let mut eb = DirBuilder::new();
        eb.mode(0o700);
        eb.create(&effects_dir).map_err(StoreError::Io)?;
        validate_dir_0700(&effects_dir, uid, "effects install")?;
        sync_dir(&target_dir)?;
        for (idx, (source, name)) in input.evidence_files.iter().enumerate() {
            let temp = effects_dir.join(format!(
                ".tmp-restore-{}-{}-{idx}",
                std::process::id(),
                counter
            ));
            let mut src = File::open(source).map_err(StoreError::Io)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW_BACKUP)
                .open(&temp)
                .map_err(StoreError::Io)?;
            io::copy(&mut src, &mut file).map_err(StoreError::Io)?;
            file.sync_all().map_err(StoreError::Io)?;
            drop(file);
            let final_path = effects_dir.join(name);
            if fs::symlink_metadata(&final_path).is_ok() {
                return Err(StoreError::RestoreDestinationNotEmpty);
            }
            fs::hard_link(&temp, &final_path).map_err(StoreError::Io)?;
            fs::remove_file(&temp).map_err(StoreError::Io)?;
            let meta = fs::symlink_metadata(&final_path).map_err(StoreError::Io)?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.permissions().mode() & 0o777 != 0o600
                || meta.uid() != uid
                || meta.nlink() != 1
            {
                return Err(StoreError::RestoreFailed(
                    "installed evidence metadata invalid".to_string(),
                ));
            }
        }
        sync_dir(&effects_dir)?;
        sync_dir(&target_dir)?;
        hook(
            BundleRestorePhase::AfterEvidenceInstall,
            &target_dir,
            &staging,
        )?;
        for suffix_path in [
            db_path.clone(),
            security::wal_path(&target_dir),
            security::shm_path(&target_dir),
        ] {
            if fs::symlink_metadata(&suffix_path).is_ok() {
                return Err(StoreError::RestoreDestinationNotEmpty);
            }
        }
        hook(BundleRestorePhase::BeforeRename, &target_dir, &staging)?;
        if any_sidecar_exists(&staging_db) {
            return Err(StoreError::RestoreFailed(
                "staging sidecar remained before publish".to_string(),
            ));
        }
        fs::rename(&staging_db, &db_path).map_err(StoreError::Io)?;
        hook(BundleRestorePhase::AfterRename, &target_dir, &staging)?;
        File::open(&db_path)
            .map_err(StoreError::Io)?
            .sync_all()
            .map_err(StoreError::Io)?;
        hook(BundleRestorePhase::AfterDatabaseSync, &target_dir, &staging)?;
        sync_dir(&target_dir)?;
        fs::remove_file(target_dir.join(security::RESTORE_PENDING_FILENAME))
            .map_err(StoreError::Io)?;
        sync_dir(&target_dir)?;
        if staging.exists() {
            fs::remove_dir_all(&staging).map_err(StoreError::Io)?;
        }
        sync_dir(&target_dir)?;
        Ok(RestoreReport {
            database_path: db_path,
            revoked_sessions,
            revoked_tokens,
            quarantined_outbox,
        })
    })();
    if result.is_err() && !marker_created {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

/// Production bundle restore entry (no hooks).
pub fn restore_bundle(
    input: &BundleRestoreInput,
    target_state_dir: &Path,
    now: i64,
) -> Result<RestoreReport, StoreError> {
    restore_bundle_with_hook(input, target_state_dir, now, |_, _, _| Ok(()))
}
