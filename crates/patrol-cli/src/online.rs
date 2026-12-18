//! Online `patrol` commands: strict literal-loopback HTTP client, CLI login/PAT publication and
//! add/show/board. This module intentionally has no storage/SQLite dependency and never accepts a
//! state directory; it only talks HTTP to an explicit `--url` using `--token-file` credentials.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

use crate::{CliContext, CliError};

/// Maximum response body accepted from the loopback daemon (1 MiB).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Client request budget; must remain larger than the server admission timeout so an admission
/// timeout 503 + Retry-After is actually readable by the CLI instead of a client-side timeout.
pub const ONLINE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed strict loopback target: only `http://127.0.0.1:<port>` or `http://[::1]:<port>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineTarget {
    pub base_url: String,
    pub host: String,
    pub port: u16,
    pub ipv6: bool,
}

impl OnlineTarget {
    pub fn host_name(&self) -> &str {
        if self.ipv6 {
            "[::1]"
        } else {
            "127.0.0.1"
        }
    }
}

fn invalid_url() -> CliError {
    CliError::Failed(
        "invalid --url: expected literal loopback http://127.0.0.1:<port> or http://[::1]:<port>"
            .to_string(),
    )
}

fn parse_port(text: &str) -> Result<u16, CliError> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(invalid_url());
    }
    let port: u16 = text.parse().map_err(|_| invalid_url())?;
    if port == 0 {
        return Err(invalid_url());
    }
    Ok(port)
}

/// Normalize a JSON decimal/exponent token into canonical base-10 digits + exponent
/// (sign, digits without leading/trailing zeros, exponent), treating all zero forms equally.
/// Exponent arithmetic is checked and extreme exponents are rejected without panicking.
fn canonical_decimal_parts(token: &str) -> Option<(bool, String, i32)> {
    let (negative, rest) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let (mantissa, exponent_part) = match rest.find(['e', 'E']) {
        Some(index) => (&rest[..index], Some(&rest[index + 1..])),
        None => (rest, None),
    };
    let mut exponent: i32 = match exponent_part {
        Some(text) => text.parse().ok()?,
        None => 0,
    };
    let (integer_part, fraction_part) = match mantissa.split_once('.') {
        Some((integer, fraction)) => (integer, fraction),
        None => (mantissa, ""),
    };
    if integer_part.is_empty() && fraction_part.is_empty() {
        return None;
    }
    let digits = format!("{integer_part}{fraction_part}");
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    exponent = exponent.checked_sub(i32::try_from(fraction_part.len()).ok()?)?;
    if !(-10_000..=10_000).contains(&exponent) {
        return None;
    }
    let mut trimmed = digits.trim_start_matches('0').to_string();
    if trimmed.is_empty() {
        return Some((false, String::new(), 0));
    }
    while trimmed.ends_with('0') {
        trimmed.pop();
        exponent = exponent.checked_add(1)?;
    }
    Some((negative, trimmed, exponent))
}

/// A decimal/exponent literal is accepted only when its exact decimal value matches the f64
/// rendered with the same number of significant digits (`format!("{:.*e}", n-1, value)`), which
/// accepts tie/rounded shortest forms such as 811212085039910.2 and 2.9802322387695312e-08 while
/// rejecting real precision loss such as 9007199254740993.0 or 0.1234567890123456789.
fn decimal_token_is_exact(token: &str, value: f64) -> bool {
    let Some(token_parts) = canonical_decimal_parts(token) else {
        return false;
    };
    if token_parts.1.is_empty() {
        return value == 0.0;
    }
    let significant_digits = token_parts.1.len();
    if significant_digits > 64 {
        return false;
    }
    let rendered = format!("{:.*e}", significant_digits - 1, value);
    if canonical_decimal_parts(&rendered).is_some_and(|parts| parts == token_parts) {
        return true;
    }
    // Also accept the shortest canonical Rust f64 rendering (covers rare exact power-of-two
    // shortest forms such as 7.120236347223045e-307) while still rejecting real loss.
    canonical_decimal_parts(&value.to_string()).is_some_and(|parts| parts == token_parts)
}

/// Reject raw JSON integer tokens outside i64/u64 and non-finite decimal/exponent numbers so the
/// CLI never silently loses precision before sending a payload to the daemon.
fn validate_json_numbers(input: &str) -> Result<(), ()> {
    let bytes = input.as_bytes();
    let mut index = 0usize;
    let mut in_string = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            while index < bytes.len()
                && matches!(bytes[index], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                index += 1;
            }
            let token = std::str::from_utf8(&bytes[start..index]).map_err(|_| ())?;
            if token.contains(['.', 'e', 'E']) {
                match token.parse::<f64>() {
                    Ok(value) if value.is_finite() && decimal_token_is_exact(token, value) => {}
                    _ => return Err(()),
                }
            } else if token.starts_with('-') {
                if token.parse::<i64>().is_err() {
                    return Err(());
                }
            } else if token.parse::<u64>().is_err() {
                return Err(());
            }
            continue;
        }
        index += 1;
    }
    Ok(())
}

/// Strictly parse the online `--url`: literal IPv4 `127.0.0.1` or IPv6 `[::1]`, explicit port,
/// exact `http://` scheme, no path/query/fragment/userinfo/DNS/localhost/trailing slash.
pub fn parse_loopback_url(text: &str) -> Result<OnlineTarget, CliError> {
    if text
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
        || !text.starts_with("http://")
    {
        return Err(invalid_url());
    }
    let rest = &text["http://".len()..];
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains('\\')
    {
        return Err(invalid_url());
    }
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((host, port_text)) = after_bracket.split_once("]:") else {
            return Err(invalid_url());
        };
        if host != "::1" || port_text.contains(':') {
            return Err(invalid_url());
        }
        let port = parse_port(port_text)?;
        Ok(OnlineTarget {
            base_url: format!("http://[::1]:{port}"),
            host: format!("[::1]:{port}"),
            port,
            ipv6: true,
        })
    } else {
        let Some((host, port_text)) = rest.split_once(':') else {
            return Err(invalid_url());
        };
        if host != "127.0.0.1" || port_text.contains(':') {
            return Err(invalid_url());
        }
        let port = parse_port(port_text)?;
        Ok(OnlineTarget {
            base_url: format!("http://127.0.0.1:{port}"),
            host: format!("127.0.0.1:{port}"),
            port,
            ipv6: false,
        })
    }
}

fn build_agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(ONLINE_REQUEST_TIMEOUT))
        .timeout_connect(Some(Duration::from_secs(3)))
        .build();
    ureq::Agent::new_with_config(config)
}

enum HttpFailure {
    Transport,
    ResponseTooLarge,
}

struct HttpResponse {
    status: u16,
    body: String,
}

fn send_request(
    agent: &ureq::Agent,
    method: &str,
    target: &OnlineTarget,
    path_query: &str,
    headers: &[(&str, String)],
    body: Option<&str>,
) -> Result<HttpResponse, HttpFailure> {
    let url = format!("{}{}", target.base_url, path_query);
    let result = match method {
        "GET" => {
            let mut builder = agent.get(&url);
            for (name, value) in headers {
                builder = builder.header(*name, value);
            }
            builder.call()
        }
        "POST" => {
            let mut builder = agent.post(&url);
            for (name, value) in headers {
                builder = builder.header(*name, value);
            }
            builder.send(body.unwrap_or(""))
        }
        _ => return Err(HttpFailure::Transport),
    };
    let mut response = match result {
        Ok(response) => response,
        Err(_) => return Err(HttpFailure::Transport),
    };
    let status = response.status().as_u16();
    // Never follow redirects: any 3xx is a terminal HTTP error response. Enforce the response
    // cap while reading so an oversize body cannot be silently truncated into an empty success.
    let body = match response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES as u64)
        .read_to_string()
    {
        Ok(body) => body,
        Err(ureq::Error::BodyExceedsLimit(_)) => return Err(HttpFailure::ResponseTooLarge),
        Err(_) => return Err(HttpFailure::Transport),
    };
    // `http_status_as_error(false)` returns all status codes as Ok responses.
    Ok(HttpResponse { status, body })
}

fn parse_error_code(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    let code = value.get("error")?.get("code")?.as_str()?;
    if code.is_empty() || code.len() > 64 || code.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    Some(code.to_string())
}

fn response_error(response: &HttpResponse) -> CliError {
    let status = response.status;
    let parsed: Option<Value> = serde_json::from_str(&response.body).ok();
    let code = parse_error_code(&response.body).unwrap_or_else(|| "error".to_string());
    if status == 409 {
        if let Some(card) = parsed.as_ref().and_then(|value| value.get("card")) {
            let id = card.get("id").and_then(Value::as_str).unwrap_or("?");
            let version = card.get("version").and_then(Value::as_i64);
            let state = card.get("state").and_then(Value::as_str).unwrap_or("?");
            let stage = card.get("stage").and_then(Value::as_str).unwrap_or("none");
            let version_text = version.map_or_else(|| "?".to_string(), |v| v.to_string());
            return CliError::Failed(format!(
                "conflict ({code}): card={id} version={version_text} state={state} stage={stage}"
            ));
        }
        return CliError::Failed(format!("conflict ({code})"));
    }
    if (300..400).contains(&status) {
        return CliError::Failed(format!(
            "daemon rejected request with unexpected redirect (HTTP {status})"
        ));
    }
    CliError::Failed(format!("daemon returned HTTP {status} ({code})"))
}

fn expect_success(result: Result<HttpResponse, HttpFailure>) -> Result<String, CliError> {
    match result {
        Err(HttpFailure::Transport) => Err(CliError::Failed(
            "daemon request failed (connection error)".to_string(),
        )),
        Err(HttpFailure::ResponseTooLarge) => Err(CliError::Failed(
            "daemon response exceeds maximum size".to_string(),
        )),
        Ok(response) if (200..300).contains(&response.status) => Ok(response.body),
        Ok(response) => Err(response_error(&response)),
    }
}

fn zeroize_string(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    let _ = bytes;
}

/// Escape control/C1, line-separator, bidi and zero-width/invisible characters as JSON
/// `\uXXXX` escapes in online JSON outputs, preserving valid JSON while never printing raw
/// dangerous characters (extends the R1.5.3 token-list escaping rule to all online outputs).
fn sanitize_json_output(text: &str) -> String {
    let unsafe_char = |ch: char| {
        let code = ch as u32;
        ch.is_control()
            || matches!(
                code,
                0x00AD
                    | 0x061C
                    | 0x180E
                    | 0x200B..=0x200F
                    | 0x2028..=0x202E
                    | 0x2060..=0x206F
                    | 0xFEFF
                    | 0xFFF9..=0xFFFB
                    | 0xE0000..=0xE007F
            )
    };
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if unsafe_char(ch) {
            let code = ch as u32;
            if code <= 0xFFFF {
                out.push_str(&format!("\\u{code:04x}"));
            } else {
                let mut buffer = [0u16; 2];
                for unit in ch.encode_utf16(&mut buffer) {
                    out.push_str(&format!("\\u{:04x}", *unit));
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn write_json_line(out: &mut dyn std::io::Write, body: &str) -> Result<(), CliError> {
    write_line(out, &sanitize_json_output(body))
}

fn bearer_headers(target: &OnlineTarget, raw_token: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Host", target.host.clone()),
        ("Content-Type", "application/json".to_string()),
        ("Authorization", format!("Bearer {raw_token}")),
    ]
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn require_non_empty(name: &str, value: &str) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(CliError::Failed(format!("{name} must not be empty")));
    }
    Ok(())
}

fn write_line(out: &mut dyn std::io::Write, line: &str) -> Result<(), CliError> {
    writeln!(out, "{line}").map_err(|_| CliError::Failed("cannot write output".to_string()))
}

fn flush_out(out: &mut dyn std::io::Write) -> Result<(), CliError> {
    out.flush()
        .map_err(|_| CliError::Failed("cannot write output".to_string()))
}

/// Read and validate the future admin-key file (32 raw bytes, 0600 regular single-link owned by
/// the current uid) and return the 64-hex header representation. The key is never printed.
pub fn read_admin_key_file_hex(path: &Path, expected_uid: u32) -> Result<String, CliError> {
    read_admin_key_file_hex_with_hook(path, expected_uid, || {})
}

fn read_admin_key_file_hex_with_hook<F: FnOnce()>(
    path: &Path,
    expected_uid: u32,
    before_open: F,
) -> Result<String, CliError> {
    let before = fs::symlink_metadata(path)
        .map_err(|_| CliError::Failed("admin key file unavailable".to_string()))?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(CliError::Failed(
            "admin key file must be a regular file".to_string(),
        ));
    }
    if before.nlink() != 1 {
        return Err(CliError::Failed(
            "admin key file must not be hard linked".to_string(),
        ));
    }
    if before.uid() != expected_uid {
        return Err(CliError::Failed(
            "admin key file owner mismatch".to_string(),
        ));
    }
    if before.permissions().mode() & 0o777 != 0o600 {
        return Err(CliError::Failed(
            "admin key file permissions must be 0600".to_string(),
        ));
    }
    if before.len() != 32 {
        return Err(CliError::Failed(
            "admin key file must contain 32 bytes".to_string(),
        ));
    }
    before_open();
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(offline::O_NOFOLLOW)
        .open(path)
        .map_err(|_| CliError::Failed("admin key file unreadable".to_string()))?;
    let after = file
        .metadata()
        .map_err(|_| CliError::Failed("admin key file metadata unavailable".to_string()))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_file()
        || after.nlink() != 1
        || after.uid() != expected_uid
        || after.permissions().mode() & 0o777 != 0o600
        || after.len() != 32
    {
        return Err(CliError::Failed(
            "admin key file changed while opening".to_string(),
        ));
    }
    let mut bytes = [0u8; 32];
    file.read_exact(&mut bytes)
        .map_err(|_| CliError::Failed("admin key file unreadable".to_string()))?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        return Err(CliError::Failed(
            "admin key file must contain 32 bytes".to_string(),
        ));
    }
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    bytes.fill(0);
    Ok(out)
}
#[cfg(test)]
mod admin_key_file_tests {
    use super::*;
    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "patrol-online-{label}-{}-{}",
                std::process::id(),
                patrol_auth::random_hex_bytes(4).unwrap()
            ));
            let _ = fs::remove_dir_all(&path);
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn uid(&self) -> u32 {
            fs::symlink_metadata(&self.0).unwrap().uid()
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn admin_key_file_rejects_toctou_swap_and_symlink_without_path_or_secret_in_error() {
        let dir = TempDir::new("admin-key-toctou");
        let uid = dir.uid();
        let path = dir.0.join("admin.key");
        let replacement = dir.0.join("replacement.key");
        let original: Vec<u8> = (0u8..32).collect();
        let swapped: Vec<u8> = (32u8..64).collect();
        fs::write(&path, &original).unwrap();
        fs::write(&replacement, &swapped).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&replacement, Permissions::from_mode(0o600)).unwrap();
        let error = read_admin_key_file_hex_with_hook(&path, uid, || {
            fs::rename(&replacement, &path).unwrap();
        })
        .expect_err("swap between lstat and open must fail");
        let message = error.to_string();
        assert!(message.contains("changed while opening"), "{message}");
        assert!(!message.contains(dir.0.to_str().unwrap()));
        assert!(!message.contains("admin.key"));
        let hex = original
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(!message.contains(&hex));
        fs::remove_file(&path).unwrap();
        fs::write(&path, &original).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let moved = dir.0.join("moved.key");
        let error = read_admin_key_file_hex_with_hook(&path, uid, || {
            fs::rename(&path, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &path).unwrap();
        })
        .expect_err("symlink swap after lstat must be refused by O_NOFOLLOW");
        assert!(!error.to_string().contains(dir.0.to_str().unwrap()));
        assert!(!error.to_string().contains("moved.key"));
        fs::remove_file(&path).unwrap();
        let link = dir.0.join("admin-link");
        std::os::unix::fs::symlink(&moved, &link).unwrap();
        let error = read_admin_key_file_hex(&link, uid).expect_err("symlink must fail");
        assert!(!error.to_string().contains(dir.0.to_str().unwrap()));
        assert!(!error.to_string().contains("admin-link"));
    }
}

fn compensate_revoke(agent: &ureq::Agent, target: &OnlineTarget, raw_token: &str) -> bool {
    let headers = bearer_headers(target, raw_token);
    matches!(
        send_request(agent, "POST", target, "/api/auth/logout", &headers, Some("{}")),
        Ok(response) if (200..300).contains(&response.status)
    )
}

/// `patrol login`: prompt password from TTY (no echo, never argv/env/log/error), call
/// `POST /api/auth/cli/login`, publish the 90-day PAT atomically with the R1.5.3 0600 helper and
/// print it once. If local publication fails after issuance, revoke the newly issued PAT through
/// authenticated `POST /api/auth/logout` using its Bearer token and never print the token.
pub fn login(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    username: &str,
    token_file: &Path,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    require_non_empty("username", username)?;
    offline::require_tty(ctx.tty)?;
    offline::validate_online_token_destination(token_file)?;
    let password = (ctx.prompt)("Password: ")?;
    if password.is_empty() {
        return Err(CliError::Failed("password must not be empty".to_string()));
    }
    let body = json!({"username": username, "password": password}).to_string();
    zeroize_string(password);
    let agent = build_agent();
    let headers = vec![
        ("Host", target.host.clone()),
        ("Content-Type", "application/json".to_string()),
        ("X-Patrol-Client", "cli".to_string()),
    ];
    let result = send_request(
        &agent,
        "POST",
        target,
        "/api/auth/cli/login",
        &headers,
        Some(&body),
    );
    zeroize_string(body);
    let response_body = expect_success(result)?;
    let parsed: Value = serde_json::from_str(&response_body)
        .map_err(|_| CliError::Failed("daemon returned an invalid login response".to_string()))?;
    let raw_token = parsed
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| patrol_auth::is_valid_pat(token))
        .ok_or_else(|| CliError::Failed("daemon returned an invalid login response".to_string()))?
        .to_string();
    let token_id = parsed
        .get("token_id")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string();
    let expires_at = parsed
        .get("expires_at")
        .and_then(Value::as_i64)
        .map_or_else(|| "?".to_string(), |value| value.to_string());
    let publish = (|| -> Result<(), CliError> {
        let writer = offline::TokenFileWrite::prepare(None, token_file, &raw_token, ctx.euid)?;
        writer.commit()
    })();
    if let Err(error) = publish {
        let revoked = compensate_revoke(&agent, target, &raw_token);
        zeroize_string(raw_token);
        let message = match error {
            CliError::Failed(message) => message,
            CliError::Usage(message) => message,
        };
        let suffix = if revoked {
            "issued token was revoked"
        } else {
            "issued token could not be revoked"
        };
        return Err(CliError::Failed(format!("{message}; {suffix}")));
    }
    write_line(ctx.out, &format!("token-id: {token_id}"))?;
    write_line(ctx.out, &format!("expires-at: {expires_at}"))?;
    write_line(ctx.out, &raw_token)?;
    flush_out(ctx.out)?;
    zeroize_string(raw_token);
    Ok(())
}

fn send_bearer(
    agent: &ureq::Agent,
    method: &str,
    target: &OnlineTarget,
    path_query: &str,
    raw_token: &str,
    body: Option<&str>,
    retry_transport_once: bool,
) -> Result<String, CliError> {
    let headers = bearer_headers(target, raw_token);
    let mut attempt = 0;
    loop {
        let result = send_request(agent, method, target, path_query, &headers, body);
        match result {
            Err(HttpFailure::Transport) if retry_transport_once && attempt == 0 => {
                attempt += 1;
                continue;
            }
            other => return expect_success(other),
        }
    }
}

/// `patrol add`: POST `/api/cards` with Bearer PAT. `request_id` is preserved across the single
/// transport retry so a lost response replays the recorded result without duplicating the card.
#[allow(clippy::too_many_arguments)]
pub fn add(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    repo: &str,
    key: &str,
    title: &str,
    kind: &str,
    parent_id: Option<&str>,
    payload: Option<&str>,
    workflow: Option<&str>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    require_non_empty("repo", repo)?;
    require_non_empty("key", key)?;
    require_non_empty("title", title)?;
    if kind != "wave" && kind != "card" {
        return Err(CliError::Usage("--kind must be wave or card".to_string()));
    }
    let request_id = match request_id {
        Some(value) => {
            require_non_empty("request-id", value)?;
            value.to_string()
        }
        None => format!(
            "cli_{}",
            patrol_auth::random_hex_bytes(16).map_err(map_auth_error)?
        ),
    };
    let payload_value = match payload {
        Some(raw) => {
            if validate_json_numbers(raw).is_err() {
                return Err(CliError::Failed(
                    "--payload contains a number that cannot be represented without precision loss"
                        .to_string(),
                ));
            }
            serde_json::from_str::<Value>(raw)
                .map_err(|_| CliError::Failed("--payload must be valid JSON".to_string()))?
        }
        None => Value::Object(serde_json::Map::new()),
    };
    let mut fields = serde_json::Map::new();
    fields.insert("request_id".to_string(), Value::String(request_id.clone()));
    fields.insert("repo".to_string(), Value::String(repo.to_string()));
    fields.insert("key".to_string(), Value::String(key.to_string()));
    fields.insert("title".to_string(), Value::String(title.to_string()));
    fields.insert("kind".to_string(), Value::String(kind.to_string()));
    if let Some(parent_id) = parent_id {
        fields.insert(
            "parent_id".to_string(),
            Value::String(parent_id.to_string()),
        );
    }
    if payload.is_some() {
        fields.insert("payload".to_string(), payload_value);
    }
    if let Some(workflow) = workflow {
        fields.insert("workflow".to_string(), Value::String(workflow.to_string()));
    }
    let body = Value::Object(fields).to_string();
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let result = send_bearer(
        &agent,
        "POST",
        target,
        "/api/cards",
        &raw_token,
        Some(&body),
        true,
    );
    zeroize_string(raw_token);
    let body = match result {
        Ok(body) => body,
        Err(error) => {
            let message = match error {
                CliError::Failed(message) | CliError::Usage(message) => message,
            };
            return Err(CliError::Failed(format!(
                "{message} (request_id={request_id})"
            )));
        }
    };
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

/// `patrol show --id <CARD_ID>`: GET `/api/cards/{id}` with Bearer PAT.
pub fn show(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    require_non_empty("card-id", card_id)?;
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let path = format!("/api/cards/{}", percent_encode(card_id));
    let result = send_bearer(&agent, "GET", target, &path, &raw_token, None, false);
    zeroize_string(raw_token);
    let body = result?;
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

/// `patrol board --repo <REPO> [--limit <N>]`: GET `/api/board` with Bearer PAT.
pub fn board(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    repo: &str,
    limit: Option<usize>,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    require_non_empty("repo", repo)?;
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let mut path = format!("/api/board?repo={}", percent_encode(repo));
    if let Some(limit) = limit {
        path.push_str(&format!("&limit={limit}"));
    }
    let result = send_bearer(&agent, "GET", target, &path, &raw_token, None, false);
    zeroize_string(raw_token);
    let body = result?;
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

fn send_card_command(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    suffix: &str,
    body: serde_json::Value,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    require_non_empty("card-id", card_id)?;
    let request_id = match request_id {
        Some(value) => {
            require_non_empty("request-id", value)?;
            value.to_string()
        }
        None => format!(
            "cli_{}",
            patrol_auth::random_hex_bytes(16).map_err(map_auth_error)?
        ),
    };
    let mut body = body;
    if let Some(object) = body.as_object_mut() {
        object.insert("request_id".to_string(), Value::String(request_id.clone()));
    }
    let body_text = body.to_string();
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let path = format!("/api/cards/{}{suffix}", percent_encode(card_id));
    let result = send_bearer(
        &agent,
        "POST",
        target,
        &path,
        &raw_token,
        Some(&body_text),
        true,
    );
    zeroize_string(raw_token);
    let body = match result {
        Ok(body) => body,
        Err(error) => {
            let message = match error {
                CliError::Failed(message) | CliError::Usage(message) => message,
            };
            return Err(CliError::Failed(format!(
                "{message} (request_id={request_id})"
            )));
        }
    };
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

/// `patrol start`: POST `/api/cards/{id}/start` with Bearer PAT and expected_version.
pub fn start(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    expected_version: i64,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    if expected_version < 0 {
        return Err(CliError::Usage(
            "--expected-version must be non-negative".to_string(),
        ));
    }
    send_card_command(
        ctx,
        target,
        token_file,
        card_id,
        "/start",
        json!({"expected_version": expected_version}),
        request_id,
    )
}

/// `patrol stop`: POST `/api/cards/{id}/stop` with Bearer PAT and expected_version.
#[allow(clippy::too_many_arguments)]
pub fn stop(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    expected_version: i64,
    execution_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    if expected_version < 0 {
        return Err(CliError::Usage(
            "--expected-version must be non-negative".to_string(),
        ));
    }
    let mut body = json!({"expected_version": expected_version});
    if let Some(execution_id) = execution_id {
        if let Some(object) = body.as_object_mut() {
            object.insert(
                "execution_id".to_string(),
                Value::String(execution_id.to_string()),
            );
        }
    }
    send_card_command(ctx, target, token_file, card_id, "/stop", body, request_id)
}

/// `patrol retry`: POST `/api/cards/{id}/retry` with Bearer PAT and expected_version.
pub fn retry(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    expected_version: i64,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    if expected_version < 0 {
        return Err(CliError::Usage(
            "--expected-version must be non-negative".to_string(),
        ));
    }
    send_card_command(
        ctx,
        target,
        token_file,
        card_id,
        "/retry",
        json!({"expected_version": expected_version}),
        request_id,
    )
}

/// `patrol approve`: POST `/api/cards/{id}/approve` with selection id + digest.
#[allow(clippy::too_many_arguments)]
pub fn approve(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    expected_version: i64,
    selection_id: &str,
    digest: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    if expected_version < 0 {
        return Err(CliError::Usage(
            "--expected-version must be non-negative".to_string(),
        ));
    }
    require_non_empty("selection-id", selection_id)?;
    require_non_empty("digest", digest)?;
    send_card_command(
        ctx,
        target,
        token_file,
        card_id,
        "/approve",
        json!({
            "expected_version": expected_version,
            "selection_id": selection_id,
            "digest": digest,
        }),
        request_id,
    )
}

fn map_auth_error(error: patrol_auth::AuthError) -> CliError {
    match error {
        patrol_auth::AuthError::Crypto => {
            CliError::Failed("cryptographic operation failed".to_string())
        }
        _ => CliError::Failed("authentication operation failed".to_string()),
    }
}

// ---------------- admin online commands (AdminUsers/AdminTokens/AdminSessions) ----------------

#[allow(clippy::too_many_arguments)]
fn send_admin(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    method: &str,
    path_query: &str,
    body: Option<&str>,
    retry_transport_once: bool,
) -> Result<String, CliError> {
    offline::ensure_not_root(ctx.euid)?;
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let admin_key = match read_admin_key_file_hex(admin_key_file, ctx.euid) {
        Ok(key) => key,
        Err(error) => {
            let mut raw = raw_token.into_bytes();
            raw.fill(0);
            return Err(error);
        }
    };
    let mut headers = vec![
        ("Host", target.host.clone()),
        ("Content-Type", "application/json".to_string()),
        ("Authorization", format!("Bearer {raw_token}")),
        ("X-Patrol-Admin-Key", admin_key),
    ];
    let agent = build_agent();
    let mut attempt = 0;
    let result = loop {
        let current = send_request(&agent, method, target, path_query, &headers, body);
        match current {
            Err(HttpFailure::Transport) if retry_transport_once && attempt == 0 => {
                attempt += 1;
                continue;
            }
            other => break other,
        }
    };
    for (_, value) in &mut headers {
        zeroize_string(std::mem::take(value));
    }
    let mut raw_bytes = raw_token.into_bytes();
    raw_bytes.fill(0);
    expect_success(result)
}

fn admin_request_id(request_id: Option<&str>) -> Result<String, CliError> {
    match request_id {
        Some(value) => {
            require_non_empty("request-id", value)?;
            Ok(value.to_string())
        }
        None => Ok(format!(
            "cli_{}",
            patrol_auth::random_hex_bytes(16).map_err(map_auth_error)?
        )),
    }
}

fn admin_mutation_body(request_id: &str, fields: serde_json::Map<String, Value>) -> String {
    let mut object = fields;
    object.insert(
        "request_id".to_string(),
        Value::String(request_id.to_string()),
    );
    Value::Object(object).to_string()
}

fn admin_output(
    ctx: &mut CliContext<'_>,
    result: Result<String, CliError>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    let body = match result {
        Ok(body) => body,
        Err(error) => {
            let message = match error {
                CliError::Failed(message) | CliError::Usage(message) => message,
            };
            return match request_id {
                Some(request_id) => Err(CliError::Failed(format!(
                    "{message} (request_id={request_id})"
                ))),
                None => Err(CliError::Failed(message)),
            };
        }
    };
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

#[allow(clippy::too_many_arguments)]
pub fn admin_user_create(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    username: &str,
    role: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("username", username)?;
    if !matches!(role, "admin" | "operator" | "viewer") {
        return Err(CliError::Usage(
            "--role must be admin, operator or viewer".to_string(),
        ));
    }
    let request_id = admin_request_id(request_id)?;
    offline::require_tty(ctx.tty)?;
    let password = offline::prompt_passwords(ctx, "New user password: ", "Confirm password: ")?;
    let mut fields = serde_json::Map::new();
    fields.insert("username".to_string(), Value::String(username.to_string()));
    fields.insert("role".to_string(), Value::String(role.to_string()));
    fields.insert("password".to_string(), Value::String(password.clone()));
    let body = admin_mutation_body(&request_id, fields);
    zeroize_string(password);
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        "/api/admin/users",
        Some(&body),
        true,
    );
    zeroize_string(body);
    admin_output(ctx, result, Some(&request_id))
}

pub fn admin_user_list(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
) -> Result<(), CliError> {
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "GET",
        "/api/admin/users",
        None,
        true,
    );
    admin_output(ctx, result, None)
}

#[allow(clippy::too_many_arguments)]
pub fn admin_user_role(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: &str,
    role: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("user-id", user_id)?;
    if !matches!(role, "admin" | "operator" | "viewer") {
        return Err(CliError::Usage(
            "--role must be admin, operator or viewer".to_string(),
        ));
    }
    let request_id = admin_request_id(request_id)?;
    let mut fields = serde_json::Map::new();
    fields.insert("role".to_string(), Value::String(role.to_string()));
    let body = admin_mutation_body(&request_id, fields);
    let path = format!("/api/admin/user/{}/role", percent_encode(user_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

/// A token-create retry/replay returns stored metadata with `"token": null`. Never look like a
/// silent success: fail with the token_id so the operator can revoke it and create a new token.
fn validate_created_token_response(body: &str) -> Result<(), CliError> {
    let parsed: Value = serde_json::from_str(body)
        .map_err(|_| CliError::Failed("admin token response was not valid JSON".to_string()))?;
    if parsed
        .get("token")
        .and_then(Value::as_str)
        .is_some_and(|token| !token.is_empty())
    {
        return Ok(());
    }
    let token_id = parsed
        .get("token_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    Err(CliError::Failed(format!(
        "admin token was already issued and the raw token is unavailable (token_id={token_id}); revoke it with `patrol admin token revoke --token-id {token_id}` and create a new token"
    )))
}

#[allow(clippy::too_many_arguments)]
pub fn admin_user_disable(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("user-id", user_id)?;
    let request_id = admin_request_id(request_id)?;
    let body = admin_mutation_body(&request_id, serde_json::Map::new());
    let path = format!("/api/admin/user/{}/disable", percent_encode(user_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

#[allow(clippy::too_many_arguments)]
pub fn admin_user_revoke_sessions(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("user-id", user_id)?;
    let request_id = admin_request_id(request_id)?;
    let body = admin_mutation_body(&request_id, serde_json::Map::new());
    let path = format!(
        "/api/admin/user/{}/sessions/revoke",
        percent_encode(user_id)
    );
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

#[allow(clippy::too_many_arguments)]
pub fn admin_user_revoke_tokens(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("user-id", user_id)?;
    let request_id = admin_request_id(request_id)?;
    let body = admin_mutation_body(&request_id, serde_json::Map::new());
    let path = format!("/api/admin/user/{}/tokens/revoke", percent_encode(user_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

pub fn admin_session_list(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: Option<&str>,
) -> Result<(), CliError> {
    let mut path = "/api/admin/sessions".to_string();
    if let Some(user_id) = user_id {
        require_non_empty("user-id", user_id)?;
        path.push_str(&format!("?user_id={}", percent_encode(user_id)));
    }
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "GET",
        &path,
        None,
        true,
    );
    admin_output(ctx, result, None)
}

#[allow(clippy::too_many_arguments)]
pub fn admin_session_revoke(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    session_id: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("session-id", session_id)?;
    let request_id = admin_request_id(request_id)?;
    let body = admin_mutation_body(&request_id, serde_json::Map::new());
    let path = format!("/api/admin/sessions/{}/revoke", percent_encode(session_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

#[allow(clippy::too_many_arguments)]
pub fn admin_token_create(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: &str,
    label: &str,
    expires_at: Option<i64>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("user-id", user_id)?;
    require_non_empty("label", label)?;
    let request_id = admin_request_id(request_id)?;
    let mut fields = serde_json::Map::new();
    fields.insert("label".to_string(), Value::String(label.to_string()));
    if let Some(expires_at) = expires_at {
        fields.insert("expires_at".to_string(), Value::from(expires_at));
    }
    let body = admin_mutation_body(&request_id, fields);
    let path = format!("/api/admin/user/{}/tokens", percent_encode(user_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    let result = match result {
        Ok(body) => validate_created_token_response(&body).map(|()| body),
        Err(error) => Err(error),
    };
    admin_output(ctx, result, Some(&request_id))
}

pub fn admin_token_list(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    user_id: Option<&str>,
) -> Result<(), CliError> {
    let mut path = "/api/admin/tokens".to_string();
    if let Some(user_id) = user_id {
        require_non_empty("user-id", user_id)?;
        path.push_str(&format!("?user_id={}", percent_encode(user_id)));
    }
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "GET",
        &path,
        None,
        true,
    );
    admin_output(ctx, result, None)
}

#[allow(clippy::too_many_arguments)]
pub fn admin_token_revoke(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    token_id: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("token-id", token_id)?;
    let request_id = admin_request_id(request_id)?;
    let body = admin_mutation_body(&request_id, serde_json::Map::new());
    let path = format!("/api/admin/tokens/{}/revoke", percent_encode(token_id));
    let result = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    );
    admin_output(ctx, result, Some(&request_id))
}

use crate::offline;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_uses_online_request_timeout_constant() {
        assert_eq!(ONLINE_REQUEST_TIMEOUT, Duration::from_secs(10));
        let agent = build_agent();
        assert_eq!(
            agent.config().timeouts().global,
            Some(ONLINE_REQUEST_TIMEOUT),
            "agent must use ONLINE_REQUEST_TIMEOUT, not a hardcoded/disabled timeout"
        );
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(agent.config().proxy().is_none());
    }

    #[test]
    fn canonical_decimal_parser_handles_exponents_ties_and_deterministic_fuzz() {
        for invalid in [
            "0.0e-2147483648",
            "1.5e-2147483648",
            "0e-2147483648",
            "1.5e2147483647",
            "0.0e2147483647",
            "0e2147483647",
            "1.5e-2147483647",
            "1.5e2147483646",
        ] {
            let body = format!("{{\"v\":{invalid}}}");
            assert!(
                validate_json_numbers(&body).is_err(),
                "{invalid} must be rejected without panic/wrap"
            );
        }
        assert!(canonical_decimal_parts("0.0e-2147483648").is_none());
        assert!(canonical_decimal_parts("0").is_some());
        for (token, expected) in [
            ("811212085039910.2", true),
            ("2.9802322387695312e-08", true),
            ("2.98023223876953125e-08", true),
            ("7.120236347223045e-307", true),
            ("9007199254740993.0", false),
            ("0.1234567890123456789", false),
            ("1.10", true),
            ("1.50", true),
            ("0.1", true),
            ("-1.5e3", true),
            ("1e-7", true),
            ("-0.0", true),
            ("0e3", true),
        ] {
            let value: f64 = token.parse().unwrap();
            assert_eq!(decimal_token_is_exact(token, value), expected, "{token}");
        }
        let tiny = f64::from_bits(1);
        let over_cap = format!("{:.70e}", tiny);
        assert!(
            canonical_decimal_parts(&over_cap).is_some_and(|parts| parts.1.len() > 64),
            "expected >64 significant digits: {over_cap}"
        );
        assert!(
            !decimal_token_is_exact(&over_cap, tiny),
            "65+ significant digits must be rejected: {over_cap}"
        );
        assert!(validate_json_numbers(&format!("{{\"v\":{over_cap}}}")).is_err());
        let mut state = 0xD1B5_4A32_D192_ED03_u64;
        let mut checked = 0usize;
        for _ in 0..300 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let value = f64::from_bits(state);
            if !value.is_finite() {
                continue;
            }
            let token = format!("{:.16e}", value);
            let body = format!("{{\"v\":{token}}}");
            assert!(validate_json_numbers(&body).is_ok(), "{token}");
            checked += 1;
        }
        assert!(checked > 250, "checked={checked}");
    }

    #[test]
    fn strict_json_number_validation_rejects_lossy_tokens() {
        for valid in [
            r#"{"a":1,"b":-2,"c":18446744073709551615,"d":-9223372036854775808}"#,
            r#"{"a":1.10,"b":1.50,"c":0.0001,"d":-1.5e3}"#,
            r#"{"a":811212085039910.2,"b":2.9802322387695312e-08}"#,
            r#"{"$serde_json::private::Number":"7"}"#,
            r#"{"s":"123456789012345678901234567890"}"#,
        ] {
            assert!(validate_json_numbers(valid).is_ok(), "{valid}");
        }
        for invalid in [
            r#"{"a":123456789012345678901234567890}"#,
            r#"{"a":-123456789012345678901234567890}"#,
            r#"{"a":1e400}"#,
            r#"{"a":-1e400}"#,
            r#"{"a":18446744073709551616}"#,
            r#"{"a":-9223372036854775809}"#,
            r#"{"a":1e-400}"#,
            r#"{"a":9007199254740993.0}"#,
            r#"{"a":0.1234567890123456789}"#,
            r#"{"a":0.0e-2147483648}"#,
            r#"{"a":1.5e-2147483648}"#,
            r#"{"a":0e-2147483648}"#,
            r#"{"a":1.5e2147483647}"#,
            r#"{"a":0e2147483647}"#,
        ] {
            assert!(validate_json_numbers(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn json_sanitizer_escapes_new_control_and_format_ranges() {
        let evil = "\u{061c}\u{00ad}\u{180e}\u{fff9}\u{e0041}";
        let escaped = sanitize_json_output(&format!("{{\"v\":\"{evil}\"}}"));
        for needle in ["\\u061c", "\\u00ad", "\\u180e", "\\ufff9", "\\udb40\\udc41"] {
            assert!(escaped.contains(needle), "{needle} missing in {escaped}");
        }
        let decoded: Value = serde_json::from_str(&escaped).expect("valid JSON");
        assert_eq!(decoded["v"], evil);
    }
}

// ---------------- R2.1.2 Spec commands ----------------

fn spec_get(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    path_query: &str,
) -> Result<(), CliError> {
    offline::ensure_not_root(ctx.euid)?;
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let result = send_bearer(&agent, "GET", target, path_query, &raw_token, None, true);
    zeroize_string(raw_token);
    let body = result?;
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

#[allow(clippy::too_many_arguments)]
pub fn start_with_token(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    token: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("expected-version-token", token)?;
    send_card_command_token(
        ctx,
        target,
        token_file,
        card_id,
        "/start",
        json!({"expected_version_token": token}),
        request_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_card_command_token(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    suffix: &str,
    mut body: Value,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("card-id", card_id)?;
    let request_id = match request_id {
        Some(value) => {
            require_non_empty("request-id", value)?;
            value.to_string()
        }
        None => format!(
            "cli_{}",
            patrol_auth::random_hex_bytes(16).map_err(map_auth_error)?
        ),
    };
    if let Some(object) = body.as_object_mut() {
        object.insert("request_id".to_string(), Value::String(request_id.clone()));
    }
    let body_text = body.to_string();
    let raw_token = offline::read_pat_file(token_file, ctx.euid)?;
    let agent = build_agent();
    let path = format!("/api/cards/{}{suffix}", percent_encode(card_id));
    let result = send_bearer(
        &agent,
        "POST",
        target,
        &path,
        &raw_token,
        Some(&body_text),
        true,
    );
    zeroize_string(raw_token);
    let body = match result {
        Ok(body) => body,
        Err(error) => {
            let message = match error {
                CliError::Failed(message) | CliError::Usage(message) => message,
            };
            return Err(CliError::Failed(format!(
                "{message} (request_id={request_id})"
            )));
        }
    };
    write_json_line(ctx.out, &body)?;
    flush_out(ctx.out)
}

#[allow(clippy::too_many_arguments)]
pub fn retry_with_token(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    token: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("expected-version-token", token)?;
    send_card_command_token(
        ctx,
        target,
        token_file,
        card_id,
        "/retry",
        json!({"expected_version_token": token}),
        request_id,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stop_with_token(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    token: &str,
    execution_id: Option<&str>,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("expected-version-token", token)?;
    let mut body = json!({"expected_version_token": token});
    if let Some(execution_id) = execution_id {
        if let Some(object) = body.as_object_mut() {
            object.insert(
                "execution_id".to_string(),
                Value::String(execution_id.to_string()),
            );
        }
    }
    send_card_command_token(ctx, target, token_file, card_id, "/stop", body, request_id)
}

#[allow(clippy::too_many_arguments)]
pub fn approve_with_token(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    token: &str,
    selection_id: &str,
    digest: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("expected-version-token", token)?;
    require_non_empty("selection-id", selection_id)?;
    require_non_empty("digest", digest)?;
    send_card_command_token(
        ctx,
        target,
        token_file,
        card_id,
        "/approve",
        json!({"expected_version_token": token, "selection_id": selection_id, "digest": digest}),
        request_id,
    )
}

pub fn review(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    candidate: Option<&str>,
    review: Option<&str>,
) -> Result<(), CliError> {
    let mut query = String::new();
    if let (Some(candidate), Some(review)) = (candidate, review) {
        require_non_empty("candidate", candidate)?;
        require_non_empty("review", review)?;
        query = format!(
            "?candidate={}&review={}",
            percent_encode(candidate),
            percent_encode(review)
        );
    } else if candidate.is_some() || review.is_some() {
        return Err(CliError::Usage(
            "review requires both --candidate and --review".to_string(),
        ));
    }
    spec_get(
        ctx,
        target,
        token_file,
        &format!("/api/cards/{}/review{}", percent_encode(card_id), query),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn score(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    token: Option<&str>,
    candidate: &str,
    review_id: &str,
    rubric_digest: &str,
    file: &Path,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("candidate", candidate)?;
    require_non_empty("review", review_id)?;
    require_non_empty("rubric-digest", rubric_digest)?;
    let bytes =
        fs::read(file).map_err(|_| CliError::Failed("cannot read score file".to_string()))?;
    if bytes.len() > 64 * 1024 {
        return Err(CliError::Failed("score file exceeds 64 KiB".to_string()));
    }
    let score_result: Value = serde_json::from_slice(&bytes)
        .map_err(|_| CliError::Failed("invalid score JSON".to_string()))?;
    if !score_result.is_object() {
        return Err(CliError::Failed("score JSON must be an object".to_string()));
    }
    let mut body = json!({
        "candidate_id": candidate,
        "review_id": review_id,
        "rubric_digest": rubric_digest,
        "score_result": score_result,
    });
    if let Some(token) = token {
        require_non_empty("expected-version-token", token)?;
        body["expected_version_token"] = Value::String(token.to_string());
    } else {
        return Err(CliError::Usage(
            "score requires --expected-version-token".to_string(),
        ));
    }
    send_card_command_token(
        ctx,
        target,
        token_file,
        card_id,
        "/review/score",
        body,
        request_id,
    )
}

pub fn problems(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> Result<(), CliError> {
    let query = pagination_query(limit, offset)?;
    spec_get(
        ctx,
        target,
        token_file,
        &format!("/api/cards/{}/problems{}", percent_encode(card_id), query),
    )
}

pub fn stats(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
) -> Result<(), CliError> {
    spec_get(
        ctx,
        target,
        token_file,
        &format!("/api/cards/{}/stats", percent_encode(card_id)),
    )
}

pub fn audit(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    card_id: &str,
    limit: Option<&str>,
    offset: Option<&str>,
) -> Result<(), CliError> {
    let query = pagination_query(limit, offset)?;
    spec_get(
        ctx,
        target,
        token_file,
        &format!("/api/cards/{}/audit{}", percent_encode(card_id), query),
    )
}

fn pagination_query(limit: Option<&str>, offset: Option<&str>) -> Result<String, CliError> {
    let mut parts = Vec::new();
    if let Some(limit) = limit {
        let value: usize = limit
            .parse()
            .map_err(|_| CliError::Usage("invalid --limit".to_string()))?;
        if !(1..=100).contains(&value) {
            return Err(CliError::Usage("--limit must be 1..=100".to_string()));
        }
        parts.push(format!("limit={value}"));
    }
    if let Some(offset) = offset {
        let value: usize = offset
            .parse()
            .map_err(|_| CliError::Usage("invalid --offset".to_string()))?;
        if value > 10_000 {
            return Err(CliError::Usage("--offset must be <= 10000".to_string()));
        }
        parts.push(format!("offset={value}"));
    }
    Ok(if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    })
}

#[allow(clippy::too_many_arguments)]
pub fn admin_quota(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    card_id: &str,
    action: &str,
    token: Option<&str>,
    version: Option<&str>,
    candidate: Option<&str>,
    review: Option<&str>,
    until_ms: Option<&str>,
    reason: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    if !matches!(action, "hold" | "release" | "close" | "fallback") {
        return Err(CliError::Usage(
            "quota action must be hold|release|close|fallback".to_string(),
        ));
    }
    let request_id = admin_request_id(request_id)?;
    let mut fields = serde_json::Map::new();
    fields.insert("action".to_string(), Value::String(action.to_string()));
    fields.insert("reason".to_string(), Value::String(reason.to_string()));
    if let Some(token) = token {
        fields.insert(
            "expected_version_token".to_string(),
            Value::String(token.to_string()),
        );
    } else if let Some(version) = version {
        let parsed: i64 = version
            .parse()
            .map_err(|_| CliError::Usage("invalid --expected-version".to_string()))?;
        if parsed < 0 {
            return Err(CliError::Usage(
                "--expected-version must be non-negative".to_string(),
            ));
        }
        fields.insert("expected_version".to_string(), json!(parsed));
    } else {
        return Err(CliError::Usage(
            "quota requires --expected-version-token or --expected-version".to_string(),
        ));
    }
    if let Some(candidate) = candidate {
        fields.insert(
            "candidate_id".to_string(),
            Value::String(candidate.to_string()),
        );
    }
    if let Some(review) = review {
        fields.insert("review_id".to_string(), Value::String(review.to_string()));
    }
    if let Some(until) = until_ms {
        let parsed: i64 = until
            .parse()
            .map_err(|_| CliError::Usage("invalid --until-ms".to_string()))?;
        fields.insert("until_ms".to_string(), json!(parsed));
    }
    let body = admin_mutation_body(&request_id, fields);
    let path = format!("/api/admin/cards/{}/quota", percent_encode(card_id));
    let response = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    )?;
    let parsed: Value = serde_json::from_str(&response)
        .map_err(|_| CliError::Failed("invalid JSON response".to_string()))?;
    write_json_line(ctx.out, &parsed.to_string())?;
    flush_out(ctx.out)
}

pub fn admin_outbox_show(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    card_id: &str,
) -> Result<(), CliError> {
    require_non_empty("card-id", card_id)?;
    let path = format!("/api/admin/cards/{}/outbox", percent_encode(card_id));
    let response = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "GET",
        &path,
        None,
        false,
    )?;
    let parsed: Value = serde_json::from_str(&response)
        .map_err(|_| CliError::Failed("invalid JSON response".to_string()))?;
    write_json_line(ctx.out, &parsed.to_string())?;
    flush_out(ctx.out)
}

#[allow(clippy::too_many_arguments)]
pub fn admin_outbox_resolve(
    ctx: &mut CliContext<'_>,
    target: &OnlineTarget,
    token_file: &Path,
    admin_key_file: &Path,
    card_id: &str,
    token: Option<&str>,
    version: Option<&str>,
    effect_ref: Option<&str>,
    resolution: &str,
    reason: &str,
    request_id: Option<&str>,
) -> Result<(), CliError> {
    require_non_empty("card-id", card_id)?;
    if !matches!(resolution, "done" | "retry") {
        return Err(CliError::Usage("resolution must be done|retry".to_string()));
    }
    require_non_empty("reason", reason)?;
    let request_id = admin_request_id(request_id)?;
    let mut fields = serde_json::Map::new();
    fields.insert(
        "expected_state".to_string(),
        Value::String("uncertain".to_string()),
    );
    fields.insert(
        "resolution".to_string(),
        Value::String(resolution.to_string()),
    );
    fields.insert("reason".to_string(), Value::String(reason.to_string()));
    if let Some(token) = token {
        require_non_empty("expected-version-token", token)?;
        fields.insert(
            "expected_version_token".to_string(),
            Value::String(token.to_string()),
        );
    } else if let Some(version) = version {
        let parsed: i64 = version
            .parse()
            .map_err(|_| CliError::Usage("invalid --expected-version".to_string()))?;
        if parsed < 0 {
            return Err(CliError::Usage(
                "--expected-version must be non-negative".to_string(),
            ));
        }
        fields.insert("expected_version".to_string(), json!(parsed));
    } else {
        return Err(CliError::Usage(
            "resolve requires --expected-version-token or --expected-version".to_string(),
        ));
    }
    if let Some(effect_ref) = effect_ref {
        require_non_empty("effect-ref", effect_ref)?;
        fields.insert(
            "effect_ref".to_string(),
            Value::String(effect_ref.to_string()),
        );
    }
    let body = admin_mutation_body(&request_id, fields);
    let path = format!(
        "/api/admin/cards/{}/outbox/resolve",
        percent_encode(card_id)
    );
    let response = send_admin(
        ctx,
        target,
        token_file,
        admin_key_file,
        "POST",
        &path,
        Some(&body),
        true,
    )?;
    let parsed: Value = serde_json::from_str(&response)
        .map_err(|_| CliError::Failed("invalid JSON response".to_string()))?;
    write_json_line(ctx.out, &parsed.to_string())?;
    flush_out(ctx.out)
}
