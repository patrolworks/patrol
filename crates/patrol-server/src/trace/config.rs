//! Explicit local trace export configuration: `<state-dir>/trace_export.json` (`0600`,
//! owner-only, single link, at most 16 KiB, closed JSON shape). Absent file = export
//! `unconfigured` (no tap, no attempts). Any invalid value is fail-closed: the daemon refuses to
//! start with a static error instead of guessing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::secret_file::{read_secret, SecretFileError};

/// Config file name inside the state directory.
pub const TRACE_CONFIG_FILENAME: &str = "trace_export.json";
const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const MAX_TOKEN_BYTES: u64 = 4096;
/// Hard caps (configurable only downwards).
pub const MAX_QUEUE_EVENTS: usize = 256;
pub const MAX_QUEUE_BYTES: usize = 256 * 1024;
pub const MAX_PAIRS: usize = 16;

/// Static configuration error (never echoes values, paths or tokens).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceConfigError {
    File(SecretFileError),
    Json,
    Endpoint,
    Pairs,
    Slug,
    Repo,
    Limits,
    Required,
    TokenPath,
    Token(SecretFileError),
    TokenFormat,
}

impl TraceConfigError {
    pub fn reason(self) -> &'static str {
        match self {
            TraceConfigError::File(_) => "config_file_invalid",
            TraceConfigError::Json => "config_json_invalid",
            TraceConfigError::Endpoint => "endpoint_invalid",
            TraceConfigError::Pairs => "pairs_invalid",
            TraceConfigError::Slug => "slug_invalid",
            TraceConfigError::Repo => "repo_invalid",
            TraceConfigError::Limits => "limits_invalid",
            TraceConfigError::Required => "required_without_enabled",
            TraceConfigError::TokenPath => "token_path_invalid",
            TraceConfigError::Token(_) => "token_file_invalid",
            TraceConfigError::TokenFormat => "token_format_invalid",
        }
    }
}

impl std::fmt::Display for TraceConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "trace export config invalid: {}", self.reason())
    }
}

impl std::error::Error for TraceConfigError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPair {
    repo: String,
    project: String,
    repository: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    enabled: bool,
    #[serde(default)]
    required: bool,
    endpoint: String,
    token_file: String,
    allowed_pairs: Vec<RawPair>,
    #[serde(default)]
    queue_max_events: Option<usize>,
    #[serde(default)]
    queue_max_bytes: Option<usize>,
    #[serde(default)]
    request_timeout_ms: Option<u64>,
    #[serde(default)]
    max_attempts: Option<u32>,
    #[serde(default)]
    backoff_base_ms: Option<u64>,
    #[serde(default)]
    preflight_ttl_ms: Option<u64>,
    #[serde(default)]
    shutdown_drain_ms: Option<u64>,
}

/// Patrol repo → receiver `(project, repository)` mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracePair {
    pub repo: String,
    pub project: String,
    pub repository: String,
}

/// Validated configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct TraceConfig {
    pub enabled: bool,
    pub required: bool,
    pub endpoint: SocketAddr,
    pub token_file: PathBuf,
    pub pairs: Vec<TracePair>,
    pub queue_max_events: usize,
    pub queue_max_bytes: usize,
    pub request_timeout: Duration,
    pub max_attempts: u32,
    pub backoff_base: Duration,
    pub preflight_ttl: Duration,
    pub shutdown_drain: Duration,
}

impl std::fmt::Debug for TraceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraceConfig")
            .field("enabled", &self.enabled)
            .field("required", &self.required)
            .field("endpoint", &self.endpoint)
            .field("pairs", &self.pairs.len())
            .finish_non_exhaustive()
    }
}

impl TraceConfig {
    pub fn pair_for_repo(&self, repo: &str) -> Option<&TracePair> {
        self.pairs.iter().find(|pair| pair.repo == repo)
    }

    /// Canonical `Host` header value for the loopback endpoint.
    pub fn host_header(&self) -> String {
        host_header(self.endpoint)
    }
}

pub(crate) fn host_header(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("[{ip}]:{}", addr.port()),
    }
}

/// Receiver slug rule: 1..=64 bytes, `[a-z0-9][a-z0-9._-]*`.
pub fn valid_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Parse a literal loopback endpoint: exactly `http://127.0.0.1:<port>` or `http://[::1]:<port>`
/// (explicit port 1..=65535, optional single trailing `/`). No hostnames/DNS, TLS, userinfo,
/// path, query or fragment.
pub fn parse_endpoint(text: &str) -> Result<SocketAddr, TraceConfigError> {
    let rest = text
        .strip_prefix("http://")
        .ok_or(TraceConfigError::Endpoint)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (ip, port_text) = if let Some(after) = rest.strip_prefix("127.0.0.1:") {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), after)
    } else if let Some(after) = rest.strip_prefix("[::1]:") {
        (IpAddr::V6(Ipv6Addr::LOCALHOST), after)
    } else {
        return Err(TraceConfigError::Endpoint);
    };
    if port_text.is_empty()
        || port_text.len() > 5
        || !port_text.bytes().all(|b| b.is_ascii_digit())
        || port_text.starts_with('0')
    {
        return Err(TraceConfigError::Endpoint);
    }
    let port: u16 = port_text.parse().map_err(|_| TraceConfigError::Endpoint)?;
    if port == 0 {
        return Err(TraceConfigError::Endpoint);
    }
    Ok(SocketAddr::new(ip, port))
}

fn bounded<T: PartialOrd + Copy>(
    value: Option<T>,
    default: T,
    min: T,
    max: T,
) -> Result<T, TraceConfigError> {
    let value = value.unwrap_or(default);
    if value < min || value > max {
        return Err(TraceConfigError::Limits);
    }
    Ok(value)
}

/// Parse and validate config bytes (no filesystem access besides nothing; token loaded later).
pub fn parse_config(bytes: &[u8]) -> Result<TraceConfig, TraceConfigError> {
    let raw: RawConfig = serde_json::from_slice(bytes).map_err(|_| TraceConfigError::Json)?;
    if raw.required && !raw.enabled {
        return Err(TraceConfigError::Required);
    }
    let endpoint = parse_endpoint(&raw.endpoint)?;
    let token_file = PathBuf::from(&raw.token_file);
    if !token_file.is_absolute()
        || raw.token_file.contains('\0')
        || token_file
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(TraceConfigError::TokenPath);
    }
    if raw.allowed_pairs.is_empty() || raw.allowed_pairs.len() > MAX_PAIRS {
        return Err(TraceConfigError::Pairs);
    }
    let mut pairs: Vec<TracePair> = Vec::with_capacity(raw.allowed_pairs.len());
    for pair in raw.allowed_pairs {
        if pair.repo.trim().is_empty()
            || pair.repo.len() > 256
            || pair.repo.chars().any(char::is_control)
        {
            return Err(TraceConfigError::Repo);
        }
        if !valid_slug(&pair.project) || !valid_slug(&pair.repository) {
            return Err(TraceConfigError::Slug);
        }
        if pairs.iter().any(|existing| existing.repo == pair.repo) {
            return Err(TraceConfigError::Pairs);
        }
        pairs.push(TracePair {
            repo: pair.repo,
            project: pair.project,
            repository: pair.repository,
        });
    }
    Ok(TraceConfig {
        enabled: raw.enabled,
        required: raw.required,
        endpoint,
        token_file,
        pairs,
        queue_max_events: bounded(raw.queue_max_events, MAX_QUEUE_EVENTS, 1, MAX_QUEUE_EVENTS)?,
        queue_max_bytes: bounded(raw.queue_max_bytes, MAX_QUEUE_BYTES, 256, MAX_QUEUE_BYTES)?,
        request_timeout: Duration::from_millis(bounded(raw.request_timeout_ms, 2000, 50, 10_000)?),
        max_attempts: bounded(raw.max_attempts, 3, 1, 5)?,
        backoff_base: Duration::from_millis(bounded(raw.backoff_base_ms, 100, 1, 5_000)?),
        preflight_ttl: Duration::from_millis(bounded(
            raw.preflight_ttl_ms,
            30_000,
            1_000,
            300_000,
        )?),
        shutdown_drain: Duration::from_millis(bounded(raw.shutdown_drain_ms, 1_000, 0, 5_000)?),
    })
}

/// Load `<state-dir>/trace_export.json`; `Ok(None)` when absent (unconfigured).
pub fn load_config(state_dir: &Path, uid: u32) -> Result<Option<TraceConfig>, TraceConfigError> {
    match read_secret(
        &state_dir.join(TRACE_CONFIG_FILENAME),
        uid,
        MAX_CONFIG_BYTES,
    ) {
        Ok(bytes) => parse_config(&bytes).map(Some),
        Err(SecretFileError::Missing) => Ok(None),
        Err(error) => Err(TraceConfigError::File(error)),
    }
}

/// Bearer token loaded from its protected file; zeroized on drop; never printed.
pub struct BearerToken(Zeroizing<String>);

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(..)")
    }
}

impl BearerToken {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    #[doc(hidden)]
    pub fn for_test(value: &str) -> Self {
        Self(Zeroizing::new(value.to_string()))
    }

    /// Load from a `0600` owner-only single-link file; one trailing newline is allowed; the token
    /// must be 1..=512 visible ASCII characters (no spaces/control bytes).
    pub fn load(path: &Path, uid: u32) -> Result<Self, TraceConfigError> {
        let raw = read_secret(path, uid, MAX_TOKEN_BYTES).map_err(TraceConfigError::Token)?;
        let mut text: &[u8] = &raw;
        if let Some(stripped) = text.strip_suffix(b"\n") {
            text = stripped;
        }
        if text.is_empty() || text.len() > 512 || !text.iter().all(|b| b.is_ascii_graphic()) {
            return Err(TraceConfigError::TokenFormat);
        }
        let value = std::str::from_utf8(text).map_err(|_| TraceConfigError::TokenFormat)?;
        Ok(Self(Zeroizing::new(value.to_string())))
    }
}
