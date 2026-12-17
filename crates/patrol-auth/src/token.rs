//! Opaque token generation/format helpers, expiry/idle predicates and loopback session cookie.

use sha2::{Digest, Sha256};

use crate::error::AuthError;
use crate::secret::SecretString;

pub const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
pub const SESSION_IDLE_TIMEOUT_MS: i64 = 60 * 60 * 1000;
pub const MAX_SESSIONS_PER_USER: usize = 10;
pub const PAT_PREFIX: &str = "patrol_pat_";
/// Default PAT lifetime (90 days) when `NewPat.expires_at` is `None`.
pub const PAT_DEFAULT_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;
/// Maximum PAT lifetime accepted by `create_pat` (90 days); longer explicit expirations are invalid.
pub const PAT_MAX_TTL_MS: i64 = PAT_DEFAULT_TTL_MS;

pub fn random_hex_bytes(bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| AuthError::Crypto)?;
    Ok(hex::encode(buffer))
}

pub(crate) fn new_opaque_id(prefix: &str) -> Result<String, AuthError> {
    Ok(format!("{prefix}_{}", random_hex_bytes(16)?))
}

pub fn generate_session_token() -> Result<SecretString, AuthError> {
    Ok(SecretString::new(random_hex_bytes(32)?))
}

pub fn generate_pat_token() -> Result<SecretString, AuthError> {
    Ok(SecretString::new(format!(
        "{PAT_PREFIX}{}",
        random_hex_bytes(32)?
    )))
}

pub fn hash_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex::encode(digest)
}

fn is_lower_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_session_token(raw_token: &str) -> bool {
    is_lower_hex64(raw_token)
}

pub fn is_valid_pat(raw_token: &str) -> bool {
    raw_token
        .strip_prefix(PAT_PREFIX)
        .is_some_and(is_lower_hex64)
}

pub fn session_cookie_name(port: u16) -> String {
    format!("patrol_session_{port}")
}

/// Build the host-only loopback session cookie. `Secure` is omitted for HTTP loopback and included
/// when `secure` is true (TLS). No `Domain` attribute is ever emitted.
pub fn session_cookie_header(
    port: u16,
    raw_session_token: &str,
    secure: bool,
) -> Result<String, AuthError> {
    if raw_session_token.is_empty()
        || raw_session_token.bytes().any(|byte| {
            byte.is_ascii_control() || byte.is_ascii_whitespace() || byte == b';' || byte == b','
        })
    {
        return Err(AuthError::Validation("invalid cookie value".to_string()));
    }
    let mut header = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict",
        session_cookie_name(port),
        raw_session_token
    );
    if secure {
        header.push_str("; Secure");
    }
    Ok(header)
}

/// Session idle timeout: exactly 60 minutes since last activity expires; backwards clock does not
/// expire or regress the timestamp.
pub fn session_idle_expired(created_at: i64, last_seen_at: Option<i64>, now: i64) -> bool {
    let last_activity = last_seen_at.unwrap_or(created_at);
    now.saturating_sub(last_activity) >= SESSION_IDLE_TIMEOUT_MS
}

pub fn token_expiry_expired(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_some_and(|deadline| now >= deadline)
}
