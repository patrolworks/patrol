//! Typed authentication errors. No variant stores passwords, hashes, tokens, CSRF values or admin keys.

use std::fmt;

use patrol_store::StoreError;

/// Public authentication error. `Forbidden` maps to HTTP 403 in R1.6; `InvalidCredentials` is the
/// single generic response for login failures (missing/disabled user, wrong password, bad token).
#[derive(Debug)]
pub enum AuthError {
    InvalidCredentials,
    Throttled { retry_after_ms: i64 },
    Forbidden,
    Validation(String),
    Crypto,
    Store(StoreError),
}

impl AuthError {
    /// Suggested HTTP status for R1.6 mapping. Never includes response secrets.
    pub fn status_code(&self) -> u16 {
        match self {
            AuthError::InvalidCredentials => 401,
            AuthError::Throttled { .. } => 429,
            AuthError::Forbidden => 403,
            AuthError::Validation(_) => 400,
            AuthError::Crypto => 500,
            AuthError::Store(error) => match error {
                StoreError::NotFound(_) => 404,
                StoreError::Validation(_) => 400,
                StoreError::Conflict(_)
                | StoreError::BackupDestinationExists
                | StoreError::RestoreDestinationNotEmpty
                | StoreError::StaleClaim => 409,
                StoreError::Denied(_) => 403,
                StoreError::Locked
                | StoreError::Busy
                | StoreError::BackupBusy
                | StoreError::ReaderLimit { .. }
                | StoreError::WriterClosed => 503,
                StoreError::StateDirSymlink
                | StoreError::StateDirNotDirectory
                | StoreError::StateDirPermissions { .. }
                | StoreError::StateDirOwner { .. }
                | StoreError::ExpectedUidMismatch { .. }
                | StoreError::ManagedFileSymlink
                | StoreError::ManagedFileNotFile
                | StoreError::ManagedFilePermissions { .. }
                | StoreError::ManagedFileOwner { .. }
                | StoreError::ManagedFileHardlink { .. }
                | StoreError::ManagedFileChanged
                | StoreError::SidecarWithoutDatabase
                | StoreError::InvalidConfig(_)
                | StoreError::MigrationChecksumMismatch { .. }
                | StoreError::MigrationFuture { .. }
                | StoreError::MigrationGap { .. }
                | StoreError::MigrationHistoryMissing
                | StoreError::MigrationHistoryCorrupt(_)
                | StoreError::MigrationFailed { .. }
                | StoreError::MigrationForeignKeyViolation { .. }
                | StoreError::BackupFailed(_)
                | StoreError::RestoreInvalidBackup(_)
                | StoreError::RestoreFailed(_)
                | StoreError::IntegrityCheckFailed(_)
                | StoreError::WriterPanic
                | StoreError::WriterTransactionOpen
                | StoreError::TransactionFailed
                | StoreError::Constraint(_)
                | StoreError::Corrupt(_)
                | StoreError::Database(_)
                | StoreError::Io(_) => 500,
            },
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::InvalidCredentials => write!(f, "invalid credentials"),
            AuthError::Throttled { retry_after_ms } => {
                write!(f, "too many attempts (retry after {retry_after_ms} ms)")
            }
            AuthError::Forbidden => write!(f, "forbidden"),
            AuthError::Validation(message) => write!(f, "validation failed: {message}"),
            AuthError::Crypto => write!(f, "crypto operation failed"),
            AuthError::Store(error) => write!(f, "store error: {error}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<StoreError> for AuthError {
    fn from(error: StoreError) -> Self {
        AuthError::Store(error)
    }
}
