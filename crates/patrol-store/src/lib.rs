//! Patrol SQLite storage runtime: state-directory security, single-writer WAL runtime, embedded
//! migrations, automatic backups and offline restore. Domain/auth typed APIs arrive in R1.4.2.
#![forbid(unsafe_code)]

mod backup;
pub mod effect;
mod error;
mod inspect;
mod migrations;
mod model;
mod public_capture;
mod rand;
mod read;
mod security;
mod sqlite;
mod write;

#[cfg(test)]
mod api_tests;
#[cfg(test)]
mod tests;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;

pub use backup::{
    restore_backup, restore_bundle, restore_bundle_with_hook, BundleBackupReport,
    BundleRestoreInput, BundleRestorePhase, RestoreReport, TRACE_KEY_FILENAME,
};
pub use error::StoreError;
pub use inspect::{inspect_state, StateInspection, BLIND_KEY_MARKER_ACTIONS};
pub use model::*;
pub use public_capture::{PublicCardMetrics, PublicEventCapture, SpecRoundPhase, SPEC_WORKFLOW};
pub use security::RESTORE_PENDING_FILENAME;
pub use write::{sha256_hex, WriteTxn};

use migrations::{apply_migrations, Migration, EMBEDDED_MIGRATIONS};
use security::InstanceLock;
use sqlite::WriterHandle;

/// Maximum opaque artifact payload size in bytes (1 MiB), enforced by `artifacts.content`.
pub const MAX_ARTIFACT_BYTES: i64 = 1_048_576;
/// Maximum audit `reason` text size in UTF-8 bytes, enforced by `audit_log.reason`.
pub const MAX_AUDIT_REASON_BYTES: i64 = 500;
/// Default SQLite busy timeout applied to writer and readers (milliseconds).
pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 2000;
/// Default small reader cap for one `Store`.
pub const DEFAULT_MAX_READERS: usize = 4;
/// Minimum interval between session/token touch writes (milliseconds).
pub const TOUCH_INTERVAL_MS: i64 = 60_000;

/// Store runtime configuration. The state directory is the only filesystem path accepted; the
/// database, lock file, WAL sidecars and backups live at fixed names inside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    pub state_dir: PathBuf,
    pub busy_timeout_ms: u64,
    pub max_readers: usize,
    pub expected_uid: Option<u32>,
}

impl StoreConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
            max_readers: DEFAULT_MAX_READERS,
            expected_uid: None,
        }
    }
}

/// Opened store with an exclusive instance lock and a dedicated single writer thread.
pub struct Store {
    state_dir: PathBuf,
    db_path: PathBuf,
    uid: u32,
    busy_timeout_ms: u64,
    max_readers: usize,
    active_readers: AtomicUsize,
    writer: Option<WriterHandle>,
    public_tap: std::sync::Arc<public_capture::PublicTap>,
    _lock: InstanceLock,
}

impl Store {
    /// Open or create the store, validate state-dir/file security, acquire the instance lock before
    /// opening SQLite, configure WAL/pragmas, and apply embedded migrations (with automatic backup
    /// before upgrading an existing database). `now` is the caller-injected epoch milliseconds UTC
    /// timestamp stored in `schema_migrations.applied_at`.
    pub fn open(config: StoreConfig, now: i64) -> Result<Self, StoreError> {
        Self::open_with_migrations(config, now, EMBEDDED_MIGRATIONS)
    }

    pub(crate) fn open_with_migrations(
        config: StoreConfig,
        now: i64,
        migrations_slice: &[Migration],
    ) -> Result<Self, StoreError> {
        if config.max_readers == 0 {
            return Err(StoreError::InvalidConfig(
                "max_readers must be at least 1".to_string(),
            ));
        }
        if config.busy_timeout_ms > i64::from(i32::MAX) as u64 {
            return Err(StoreError::InvalidConfig(
                "busy_timeout_ms exceeds SQLite limit".to_string(),
            ));
        }
        let prepared = security::prepare_state_dir(&config)?;
        security::validate_database_files(&prepared)?;
        let uid = prepared.uid;
        let state_dir = prepared.path.clone();

        // Acquire the lock before opening, creating or migrating the database.
        let lock = security::acquire_instance_lock(&state_dir, uid)?;
        // A bundle restore installs key/evidence before publishing the DB and keeps this marker
        // until the final rename/fsync; a marker without a DB must refuse boot instead of
        // initializing an empty state with partial restored files.
        let marker_path = state_dir.join(RESTORE_PENDING_FILENAME);
        let marker_present = match std::fs::symlink_metadata(&marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || !meta.is_file()
                    || meta.permissions().mode() & 0o777 != 0o600
                    || meta.uid() != uid
                    || meta.nlink() != 1
                {
                    return Err(StoreError::RestoreFailed(
                        "restore pending marker invalid".to_string(),
                    ));
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => {
                return Err(StoreError::RestoreFailed(
                    "restore pending marker unreadable".to_string(),
                ))
            }
        };
        let db_marker_path = security::database_path(&state_dir);
        if marker_present && std::fs::symlink_metadata(&db_marker_path).is_err() {
            return Err(StoreError::RestoreFailed(
                "incomplete restore staging refuses empty boot".to_string(),
            ));
        }
        security::ensure_database_file(&prepared)?;

        let db_path = security::database_path(&state_dir);
        let mut conn = sqlite::open_writer_connection_raw(&db_path)?;
        // Validate history before changing journal mode or any schema state.
        migrations::validate_history(&conn, migrations_slice)?;
        sqlite::configure_writer(&mut conn, config.busy_timeout_ms)?;
        security::secure_sidecars(&state_dir, uid)?;
        apply_migrations(&conn, &state_dir, uid, now, migrations_slice)?;
        if migrations_slice.iter().any(|migration| {
            migration.version >= 2 && migration.sql.contains("CREATE TABLE stream_epoch")
        }) {
            migrations::validate_stream_epoch(&conn)
                .map_err(|_| StoreError::Corrupt("stream_epoch missing or invalid".to_string()))?;
        }
        security::secure_sidecars(&state_dir, uid)?;
        if marker_present {
            std::fs::remove_file(&marker_path).map_err(StoreError::Io)?;
            std::fs::File::open(&state_dir)
                .map_err(StoreError::Io)?
                .sync_all()
                .map_err(StoreError::Io)?;
        }
        let writer = WriterHandle::start(conn, state_dir.clone(), uid)?;
        Ok(Self {
            state_dir,
            db_path,
            uid,
            busy_timeout_ms: config.busy_timeout_ms,
            max_readers: config.max_readers,
            active_readers: AtomicUsize::new(0),
            writer: Some(writer),
            public_tap: std::sync::Arc::new(public_capture::PublicTap::default()),
            _lock: lock,
        })
    }

    /// Install the R6.3.2 post-commit public event tap (bounded channel). Only rows with
    /// `visibility='public'` are materialized, in the same transaction, and handed off with a
    /// non-blocking `try_send` after `COMMIT`; a full or closed channel drops the batch and counts
    /// it in [`Store::public_tap_dropped`]. Without a tap nothing is materialized.
    pub fn install_public_event_tap(
        &self,
        sender: std::sync::mpsc::SyncSender<Vec<PublicEventCapture>>,
    ) {
        self.public_tap.install(sender);
    }

    /// Remove the post-commit tap (no further captures are materialized).
    pub fn remove_public_event_tap(&self) {
        self.public_tap.remove();
    }

    /// Public events dropped at the post-commit hand-off (channel full or closed).
    pub fn public_tap_dropped(&self) -> u64 {
        self.public_tap.dropped()
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn database_path(&self) -> &Path {
        &self.db_path
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub(crate) fn run_writer<T, F>(&self, task: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let writer = self.writer.as_ref().ok_or(StoreError::WriterClosed)?;
        writer.call(task)
    }

    /// Run a WAL checkpoint on the writer connection (`TRUNCATE`).
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.run_writer(|conn| {
            let (busy, _log, _checkpointed): (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(error::map_sqlite)?;
            if busy != 0 {
                return Err(StoreError::Busy);
            }
            Ok(())
        })
    }

    /// Write a standalone 0600 backup through the SQLite Online Backup API, including commits
    /// still present in the source WAL, then validate `PRAGMA integrity_check`.
    pub fn backup_to(&self, destination: &Path) -> Result<(), StoreError> {
        let destination = destination.to_path_buf();
        let uid = self.uid;
        self.run_writer(move |conn| {
            let schema_version: i64 = conn
                .query_row(
                    "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
                    [],
                    |row| row.get(0),
                )
                .map_err(error::map_sqlite)?;
            if schema_version >= 2 {
                migrations::validate_stream_epoch(conn)
                    .map_err(|_| StoreError::BackupFailed("stream_epoch invalid".to_string()))?;
            }
            backup::backup_connection_to(conn, &destination, uid)
        })
    }

    /// Open a read-only (`SQLITE_OPEN_READ_ONLY`, `query_only=ON`) reader honoring the configured
    /// small reader cap. Readers use short `BEGIN DEFERRED` read transactions; the writer performs
    /// checkpoints.
    pub fn read_view(&self) -> Result<ReadView<'_>, StoreError> {
        self.reader()
    }

    pub fn reader(&self) -> Result<Reader<'_>, StoreError> {
        let mut current = self.active_readers.load(Ordering::SeqCst);
        loop {
            if current >= self.max_readers {
                return Err(StoreError::ReaderLimit {
                    max: self.max_readers,
                });
            }
            match self.active_readers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        match sqlite::open_reader_connection(&self.db_path, self.busy_timeout_ms) {
            Ok(conn) => Ok(Reader {
                conn,
                active: &self.active_readers,
            }),
            Err(error) => {
                self.active_readers.fetch_sub(1, Ordering::SeqCst);
                Err(error)
            }
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if let Some(mut writer) = self.writer.take() {
            writer.shutdown();
        }
        // `_lock` drops after the writer thread is joined and its connection is closed.
    }
}

/// Opaque read-only reader connection. No raw `Connection` or `Transaction` is exposed; each
/// typed `ReadView` method opens and closes its own short read transaction.
pub struct Reader<'a> {
    conn: Connection,
    active: &'a AtomicUsize,
}

impl Reader<'_> {
    pub fn query_only_enabled(&self) -> Result<bool, StoreError> {
        let value: i64 = self
            .conn
            .query_row("PRAGMA query_only", [], |row| row.get(0))
            .map_err(error::map_sqlite)?;
        Ok(value == 1)
    }
}

/// Typed read-only view (alias of the opaque `Reader`). Each read method runs its own short
/// `BEGIN DEFERRED` transaction; this is not a multi-call snapshot across separate method calls.
pub type ReadView<'a> = Reader<'a>;

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}
