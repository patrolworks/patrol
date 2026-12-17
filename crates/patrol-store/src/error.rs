//! Typed store errors. No variant stores credentials, hash values, tokens, or SQL parameters.

use std::fmt;

/// Public store error type. SQLite/IO errors are mapped into typed variants so callers can match
/// lock, busy, migration, backup, restore and constraint failures.
#[derive(Debug)]
pub enum StoreError {
    Locked,
    Busy,
    StateDirSymlink,
    StateDirNotDirectory,
    StateDirPermissions { mode: u32 },
    StateDirOwner { expected: u32, actual: u32 },
    ExpectedUidMismatch { expected: u32, actual: u32 },
    ManagedFileSymlink,
    ManagedFileNotFile,
    ManagedFilePermissions { mode: u32 },
    ManagedFileOwner { expected: u32, actual: u32 },
    ManagedFileHardlink { links: u64 },
    ManagedFileChanged,
    SidecarWithoutDatabase,
    InvalidConfig(String),
    MigrationChecksumMismatch { version: i64 },
    MigrationFuture { version: i64, supported: i64 },
    MigrationGap { expected: i64, found: i64 },
    MigrationHistoryMissing,
    MigrationHistoryCorrupt(String),
    MigrationFailed { version: i64, message: String },
    MigrationForeignKeyViolation { version: i64, count: usize },
    BackupFailed(String),
    BackupBusy,
    BackupDestinationExists,
    RestoreDestinationNotEmpty,
    RestoreInvalidBackup(String),
    RestoreFailed(String),
    IntegrityCheckFailed(String),
    ReaderLimit { max: usize },
    WriterPanic,
    WriterTransactionOpen,
    WriterClosed,
    TransactionFailed,
    Denied(String),
    Conflict(String),
    NotFound(String),
    Validation(String),
    StaleClaim,
    Constraint(String),
    Corrupt(String),
    Database(String),
    Io(std::io::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Locked => write!(f, "store lock is held by another writer"),
            StoreError::Busy => write!(f, "store writer is busy"),
            StoreError::StateDirSymlink => write!(f, "state directory must not be a symlink"),
            StoreError::StateDirNotDirectory => write!(f, "state path is not a directory"),
            StoreError::StateDirPermissions { mode } => {
                write!(
                    f,
                    "state directory permissions must be 0700 (found {mode:04o})"
                )
            }
            StoreError::StateDirOwner { expected, actual } => {
                write!(
                    f,
                    "state directory owner mismatch (expected {expected}, found {actual})"
                )
            }
            StoreError::ExpectedUidMismatch { expected, actual } => {
                write!(
                    f,
                    "state directory uid mismatch (expected {expected}, found {actual})"
                )
            }
            StoreError::ManagedFileSymlink => write!(f, "managed file must not be a symlink"),
            StoreError::ManagedFileNotFile => write!(f, "managed path must be a regular file"),
            StoreError::ManagedFilePermissions { mode } => {
                write!(
                    f,
                    "managed file permissions must be 0600 (found {mode:04o})"
                )
            }
            StoreError::ManagedFileOwner { expected, actual } => {
                write!(
                    f,
                    "managed file owner mismatch (expected {expected}, found {actual})"
                )
            }
            StoreError::ManagedFileHardlink { links } => {
                write!(f, "managed file must not be hard linked (links {links})")
            }
            StoreError::ManagedFileChanged => write!(f, "managed file changed while opening"),
            StoreError::SidecarWithoutDatabase => {
                write!(f, "database sidecar exists without the database file")
            }
            StoreError::InvalidConfig(message) => {
                write!(f, "invalid store configuration: {message}")
            }
            StoreError::MigrationChecksumMismatch { version } => {
                write!(
                    f,
                    "migration {version} checksum does not match the embedded file"
                )
            }
            StoreError::MigrationFuture { version, supported } => {
                write!(
                    f,
                    "database migration {version} is newer than supported {supported}"
                )
            }
            StoreError::MigrationGap { expected, found } => {
                write!(
                    f,
                    "database migration history has a gap (expected {expected}, found {found})"
                )
            }
            StoreError::MigrationHistoryMissing => {
                write!(f, "database has user tables without schema_migrations")
            }
            StoreError::MigrationHistoryCorrupt(message) => {
                write!(f, "schema_migrations is corrupt: {message}")
            }
            StoreError::MigrationFailed { version, message } => {
                write!(f, "migration {version} failed: {message}")
            }
            StoreError::MigrationForeignKeyViolation { version, count } => {
                write!(
                    f,
                    "migration {version} failed foreign_key_check with {count} violation(s)"
                )
            }
            StoreError::BackupFailed(message) => write!(f, "backup failed: {message}"),
            StoreError::BackupBusy => write!(f, "backup source is busy"),
            StoreError::BackupDestinationExists => write!(f, "backup destination already exists"),
            StoreError::RestoreDestinationNotEmpty => {
                write!(f, "restore destination must be new or empty")
            }
            StoreError::RestoreInvalidBackup(message) => {
                write!(f, "restore backup is invalid: {message}")
            }
            StoreError::RestoreFailed(message) => write!(f, "restore failed: {message}"),
            StoreError::IntegrityCheckFailed(message) => {
                write!(f, "SQLite integrity_check failed: {message}")
            }
            StoreError::ReaderLimit { max } => write!(f, "reader limit reached ({max})"),
            StoreError::WriterPanic => write!(f, "writer transaction panicked and was rolled back"),
            StoreError::WriterTransactionOpen => {
                write!(
                    f,
                    "writer job returned with an open transaction; rolled back"
                )
            }
            StoreError::WriterClosed => write!(f, "writer thread is closed"),
            StoreError::TransactionFailed => {
                write!(f, "write transaction has failed and cannot commit")
            }
            StoreError::Denied(message) => write!(f, "denied: {message}"),
            StoreError::Conflict(message) => write!(f, "conflict: {message}"),
            StoreError::NotFound(message) => write!(f, "not found: {message}"),
            StoreError::Validation(message) => write!(f, "validation failed: {message}"),
            StoreError::StaleClaim => write!(f, "outbox claim is stale or expired"),
            StoreError::Constraint(message) => write!(f, "constraint failed: {message}"),
            StoreError::Corrupt(message) => write!(f, "database is corrupt: {message}"),
            StoreError::Database(message) => write!(f, "database error: {message}"),
            StoreError::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        StoreError::Io(error)
    }
}

pub(crate) fn map_sqlite(error: rusqlite::Error) -> StoreError {
    if let Some(code) = error.sqlite_error_code() {
        match code {
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                return StoreError::Busy;
            }
            rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase => {
                return StoreError::Corrupt(error.to_string());
            }
            rusqlite::ErrorCode::ConstraintViolation => {
                return StoreError::Constraint(error.to_string());
            }
            _ => {}
        }
    }
    StoreError::Database(error.to_string())
}
