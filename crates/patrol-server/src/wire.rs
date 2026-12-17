//! Pure header/cookie/query parsing helpers over hyper's `HeaderMap`.

use hyper::HeaderMap;
use patrol_auth::{session_cookie_name, AuthError, ValidatedHost};

/// Collect all values for a header name as UTF-8 strings; non-UTF-8 header bytes are rejected.
pub(crate) fn header_values(headers: &HeaderMap, name: &str) -> Result<Vec<String>, AuthError> {
    let mut values = Vec::new();
    for value in headers.get_all(name) {
        let text = value.to_str().map_err(|_| AuthError::Forbidden)?;
        values.push(text.to_string());
    }
    Ok(values)
}

pub(crate) fn as_strs(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}

/// Parse exactly one `Authorization: Bearer <token>` value. Missing/duplicate/malformed values
/// are rejected; the token is returned owned and never logged.
pub(crate) fn parse_bearer(values: &[String]) -> Result<String, AuthError> {
    if values.len() != 1 {
        return Err(AuthError::Forbidden);
    }
    let value = &values[0];
    let Some(token) = value.strip_prefix("Bearer ") else {
        return Err(AuthError::InvalidCredentials);
    };
    if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(token.to_string())
}

/// Extract the daemon-port session cookie value from Cookie headers. Multiple Cookie headers or
/// duplicate session cookies are rejected; unrelated cookies are ignored.
pub(crate) fn extract_session_cookie(
    cookie_values: &[String],
    port: u16,
) -> Result<Option<String>, AuthError> {
    if cookie_values.len() > 1 {
        return Err(AuthError::Forbidden);
    }
    let Some(header) = cookie_values.first() else {
        return Ok(None);
    };
    let wanted = session_cookie_name(port);
    let mut found: Option<String> = None;
    for piece in header.split(';') {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let Some((name, value)) = piece.split_once('=') else {
            continue;
        };
        if name.trim() == wanted {
            if found.is_some() {
                return Err(AuthError::Forbidden);
            }
            let value = value.trim();
            if value.is_empty() {
                return Err(AuthError::Forbidden);
            }
            found = Some(value.to_string());
        }
    }
    Ok(found)
}

/// Collect CSRF header values from `X-Patrol-CSRF` and `X-CSRF-Token` (exactly one total value
/// is later required by `verify_csrf`).
pub(crate) fn csrf_values(headers: &HeaderMap) -> Result<Vec<String>, AuthError> {
    let mut values = header_values(headers, "x-patrol-csrf")?;
    values.extend(header_values(headers, "x-csrf-token")?);
    Ok(values)
}

/// Validate Host header values and return the canonical validated host.
pub(crate) fn validated_host(headers: &HeaderMap, port: u16) -> Result<ValidatedHost, AuthError> {
    let hosts = header_values(headers, "host")?;
    let host_refs = as_strs(&hosts);
    patrol_auth::validate_host(&host_refs, port)
}

/// Percent-decode one query/path component (application/x-www-form-urlencoded `+` as space only
/// for query values; path components keep `+` literal).
pub(crate) fn percent_decode(text: &str, plus_as_space: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[index + 1])?;
                let lo = hex_val(bytes[index + 2])?;
                out.push((hi << 4) | lo);
                index += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse query parameters into `(decoded name, decoded value)` pairs; malformed percent escapes
/// return `None`.
pub(crate) fn parse_query(query: Option<&str>) -> Option<Vec<(String, String)>> {
    let Some(query) = query else {
        return Some(Vec::new());
    };
    if query.is_empty() {
        return Some(Vec::new());
    }
    let mut pairs = Vec::new();
    for piece in query.split('&') {
        let (raw_name, raw_value) = piece.split_once('=').unwrap_or((piece, ""));
        let name = percent_decode(raw_name, true)?;
        let value = percent_decode(raw_value, true)?;
        pairs.push((name, value));
    }
    Some(pairs)
}

pub(crate) fn query_value<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}
