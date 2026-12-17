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
            AuthError::Crypto | AuthError::Store(_) => 500,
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
