//! Host/Origin/Content-Type validators and CSRF derivation for loopback HTTP.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::AuthError;

/// A canonical loopback Host authority that has passed [`ValidatedHost::parse`]. Fields are
/// private so services requiring a Host for CSRF binding cannot receive an arbitrary string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedHost(String);

impl ValidatedHost {
    /// Parse exactly `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`.
    pub fn parse(value: &str, port: u16) -> Result<Self, AuthError> {
        let candidate_ipv4 = format!("127.0.0.1:{port}");
        let candidate_localhost = format!("localhost:{port}");
        let candidate_ipv6 = format!("[::1]:{port}");
        if value == candidate_ipv4 || value == candidate_localhost || value == candidate_ipv6 {
            Ok(Self(value.to_string()))
        } else {
            Err(AuthError::Forbidden)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ValidatedHost {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validate the Host header values: exactly one canonical loopback authority at the daemon port.
pub fn validate_host(values: &[&str], port: u16) -> Result<ValidatedHost, AuthError> {
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    ValidatedHost::parse(values[0], port)
}

fn expected_origin(host: &str) -> String {
    format!("http://{host}")
}

/// Required exact Origin for login and web mutations.
pub fn validate_origin_required(host: &str, values: &[&str]) -> Result<String, AuthError> {
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let expected = expected_origin(host);
    if values[0] == expected {
        Ok(expected)
    } else {
        Err(AuthError::Forbidden)
    }
}

/// SSE GET: Origin may be absent if the browser omits it, but present values must match exactly.
pub fn validate_origin_optional_sse(
    host: &str,
    values: &[&str],
) -> Result<Option<String>, AuthError> {
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let expected = expected_origin(host);
    if values[0] == expected {
        Ok(Some(expected))
    } else {
        Err(AuthError::Forbidden)
    }
}

/// Login requires exactly one JSON Content-Type header.
pub fn validate_content_type_json(values: &[&str]) -> Result<(), AuthError> {
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let media_type = values[0].split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(AuthError::Forbidden)
    }
}

/// Reject CORS preflight requests.
pub fn reject_preflight(method: &str) -> Result<(), AuthError> {
    if method.eq_ignore_ascii_case("OPTIONS") {
        Err(AuthError::Forbidden)
    } else {
        Ok(())
    }
}

/// Login headers: Host canonical, exact Origin matching Host, JSON Content-Type.
pub fn validate_login_headers(
    host_values: &[&str],
    origin_values: &[&str],
    content_type_values: &[&str],
    port: u16,
) -> Result<(ValidatedHost, String), AuthError> {
    let host = validate_host(host_values, port)?;
    let origin = validate_origin_required(host.as_str(), origin_values)?;
    validate_content_type_json(content_type_values)?;
    Ok((host, origin))
}

/// Web mutation headers: Host canonical + exact Origin matching Host.
pub fn validate_mutation_headers(
    host_values: &[&str],
    origin_values: &[&str],
    port: u16,
) -> Result<(ValidatedHost, String), AuthError> {
    let host = validate_host(host_values, port)?;
    let origin = validate_origin_required(host.as_str(), origin_values)?;
    Ok((host, origin))
}

/// SSE GET headers: Host canonical + optional Origin (absent ok, divergent/null rejected).
pub fn validate_sse_headers(
    host_values: &[&str],
    origin_values: &[&str],
    port: u16,
) -> Result<ValidatedHost, AuthError> {
    let host = validate_host(host_values, port)?;
    let _ = validate_origin_optional_sse(host.as_str(), origin_values)?;
    Ok(host)
}

/// CLI bearer headers: Host canonical + JSON Content-Type, with any Origin or Cookie header
/// rejected (Origin absent only). The caller must also reject Cookie+Bearer mixing.
pub fn validate_cli_bearer_headers(
    host_values: &[&str],
    origin_values: &[&str],
    content_type_values: &[&str],
    cookie_values: &[&str],
    port: u16,
) -> Result<ValidatedHost, AuthError> {
    let host = validate_host(host_values, port)?;
    if !origin_values.is_empty() || !cookie_values.is_empty() {
        return Err(AuthError::Forbidden);
    }
    validate_content_type_json(content_type_values)?;
    Ok(host)
}

/// CLI login headers: Host canonical + JSON Content-Type + exactly one `X-Patrol-Client: cli`;
/// any Origin, Cookie or Authorization header is rejected.
pub fn validate_cli_login_headers(
    host_values: &[&str],
    origin_values: &[&str],
    content_type_values: &[&str],
    client_values: &[&str],
    cookie_values: &[&str],
    authorization_values: &[&str],
    port: u16,
) -> Result<ValidatedHost, AuthError> {
    let host = validate_host(host_values, port)?;
    if !origin_values.is_empty() || !cookie_values.is_empty() || !authorization_values.is_empty() {
        return Err(AuthError::Forbidden);
    }
    validate_content_type_json(content_type_values)?;
    if client_values != ["cli"] {
        return Err(AuthError::Forbidden);
    }
    Ok(host)
}

/// Derive the per-session CSRF token: lowercase hex of
/// SHA-256("patrol-csrf-v1\0" || host || "\0" || raw_session_token), 32 bytes.
pub fn csrf_token(host: &ValidatedHost, raw_session_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"patrol-csrf-v1\0");
    hasher.update(host.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_session_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time CSRF verification; exactly one non-empty header value is required.
pub fn verify_csrf(
    host: &ValidatedHost,
    raw_session_token: &str,
    presented_values: &[&str],
) -> Result<(), AuthError> {
    if presented_values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let presented = presented_values[0];
    if presented.is_empty() {
        return Err(AuthError::Forbidden);
    }
    let expected_hex = csrf_token(host, raw_session_token);
    let Ok(expected_bytes) = hex::decode(expected_hex) else {
        return Err(AuthError::Forbidden);
    };
    let Ok(presented_bytes) = hex::decode(presented) else {
        return Err(AuthError::Forbidden);
    };
    if expected_bytes.len() != 32 || presented_bytes.len() != 32 {
        return Err(AuthError::Forbidden);
    }
    let expected: [u8; 32] = expected_bytes.try_into().map_err(|_| AuthError::Crypto)?;
    let presented: [u8; 32] = presented_bytes.try_into().map_err(|_| AuthError::Crypto)?;
    if bool::from(expected.ct_eq(&presented)) {
        Ok(())
    } else {
        Err(AuthError::Forbidden)
    }
}
