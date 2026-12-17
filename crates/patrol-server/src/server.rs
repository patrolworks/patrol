//! Tokio/hyper edge: startup order, loopback listener, limits/timers and graceful shutdown.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use patrol_auth::{AdminKey, AuthService};
use patrol_store::{Store, StoreConfig, StoreError, DEFAULT_MAX_READERS};

use crate::api::{handle_sync, ApiResponse, WireRequest};

/// Maximum request body accepted on any route (64 KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum number of request headers accepted.
pub const MAX_HEADERS: usize = 64;
/// Maximum aggregate request header bytes accepted.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Default timeout for reading complete request headers.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Default timeout for reading a complete request body.
pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum lifetime of one HTTP connection (bounds response writes to slow clients).
pub const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum rows returned by `GET /api/board`.
pub const MAX_BOARD_LIMIT: usize = 100;
/// Maximum simultaneous HTTP connections accepted. Connections above the limit are accepted and
/// closed immediately without spawning request work; permits are released when connections end.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 128;
/// Default bounded wait for an admission slot before returning 503 with `Retry-After`.
/// Must stay below both `DEFAULT_CONNECTION_TIMEOUT` (after header/body reads) and the CLI's
/// 10-second request budget so the 503 + Retry-After response reaches the client.
pub const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);

/// Loopback bind family; non-loopback addresses are unrepresentable by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindAddr {
    LoopbackV4,
    LoopbackV6,
}

impl BindAddr {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "127.0.0.1" => Some(BindAddr::LoopbackV4),
            "::1" | "[::1]" => Some(BindAddr::LoopbackV6),
            _ => None,
        }
    }

    fn ip(self) -> IpAddr {
        match self {
            BindAddr::LoopbackV4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            BindAddr::LoopbackV6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    }
}

/// Server configuration. `euid` is supplied by the caller (the binary uses `geteuid`) so tests
/// can exercise root refusal without privileges or side effects.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub state_dir: PathBuf,
    pub port: u16,
    pub bind: BindAddr,
    pub euid: u32,
    pub header_read_timeout: Duration,
    pub body_timeout: Duration,
    pub connection_timeout: Duration,
    /// Maximum concurrent store/auth jobs admitted before `spawn_blocking`; also the
    /// `StoreConfig.max_readers` cap so normal operations never hit `ReaderLimit`.
    pub max_readers: usize,
    /// Maximum simultaneous accepted connections (excess connections are closed unserved).
    pub max_connections: usize,
    /// Bounded wait for an admission slot; exceeding it returns 503 + Retry-After.
    pub admission_timeout: Duration,
}

impl ServerConfig {
    pub fn new(state_dir: impl Into<PathBuf>, port: u16) -> Self {
        Self {
            state_dir: state_dir.into(),
            port,
            bind: BindAddr::LoopbackV4,
            euid: rustix::process::geteuid().as_raw(),
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            body_timeout: DEFAULT_BODY_TIMEOUT,
            connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
            max_readers: DEFAULT_MAX_READERS,
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            admission_timeout: DEFAULT_ADMISSION_TIMEOUT,
        }
    }
}

#[derive(Debug)]
pub enum ServerError {
    RootRefused,
    Store(StoreError),
    Bind(std::io::Error),
    AdminKey,
    Auth,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::RootRefused => write!(f, "patrol-server refuses to run as root"),
            ServerError::Store(StoreError::Locked) => {
                write!(f, "state directory is locked by another daemon")
            }
            ServerError::Store(_) => write!(f, "store initialization failed"),
            ServerError::Bind(_) => write!(f, "cannot bind loopback HTTP listener"),
            ServerError::AdminKey => write!(f, "admin key initialization failed"),
            ServerError::Auth => write!(f, "authentication service initialization failed"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<StoreError> for ServerError {
    fn from(error: StoreError) -> Self {
        ServerError::Store(error)
    }
}

pub fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) struct AppState {
    pub store: Arc<Store>,
    pub auth: Arc<AuthService>,
    pub port: u16,
    pub body_timeout: Duration,
    pub connection_timeout: Duration,
    pub header_read_timeout: Duration,
    pub job_semaphore: Arc<Semaphore>,
    pub admission_timeout: Duration,
}

/// Running daemon handle. `shutdown` stops accepting, drains connections and releases
/// `patrol.lock` when the server task (and its `Arc<AppState>`) drops.
pub struct RunningServer {
    local_addr: SocketAddr,
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
}

impl RunningServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Canonical literal loopback URL accepted by the online CLI.
    pub fn url(&self) -> String {
        match self.local_addr.ip() {
            IpAddr::V4(ip) => format!("http://{ip}:{}", self.port),
            IpAddr::V6(ip) => format!("http://[{ip}]:{}", self.port),
        }
    }

    /// Stop accepting, let in-flight requests finish, close connections and release the store
    /// lock. Consumes the handle so callers can await lock release deterministically.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

/// Start the daemon following the fixed startup order:
/// root refusal (before any side effect) -> `Store::open` (lock) -> loopback bind ->
/// fresh `AdminKey::generate_in_state_dir` -> `AuthService::new` -> serve.
pub async fn start(config: ServerConfig) -> Result<RunningServer, ServerError> {
    if config.euid == 0 {
        return Err(ServerError::RootRefused);
    }
    let now = system_now_ms();
    let mut store_config = StoreConfig::new(&config.state_dir);
    store_config.max_readers = config.max_readers;
    let store = Store::open(store_config, now)?;
    let listener = TcpListener::bind(SocketAddr::new(config.bind.ip(), config.port))
        .await
        .map_err(ServerError::Bind)?;
    let local_addr = listener.local_addr().map_err(ServerError::Bind)?;
    if !local_addr.ip().is_loopback() {
        return Err(ServerError::Bind(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "non-loopback listener",
        )));
    }
    let port = local_addr.port();
    let admin_key =
        AdminKey::generate_in_state_dir(store.state_dir()).map_err(|_| ServerError::AdminKey)?;
    let auth = AuthService::new(admin_key).map_err(|_| ServerError::Auth)?;
    let state = Arc::new(AppState {
        store: Arc::new(store),
        auth: Arc::new(auth),
        port,
        body_timeout: config.body_timeout,
        connection_timeout: config.connection_timeout,
        header_read_timeout: config.header_read_timeout,
        job_semaphore: Arc::new(Semaphore::new(config.max_readers)),
        admission_timeout: config.admission_timeout,
    });
    let connection_semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join = tokio::spawn(accept_loop(
        listener,
        state,
        shutdown_rx,
        connection_semaphore,
    ));
    Ok(RunningServer {
        local_addr,
        port,
        shutdown_tx,
        join: Some(join),
    })
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
    connection_semaphore: Arc<Semaphore>,
) {
    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        match connection_semaphore.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let state = state.clone();
                                let shutdown = shutdown_rx.clone();
                                connections.spawn(async move {
                                    let _connection_permit = permit;
                                    serve_connection(stream, state, shutdown).await;
                                });
                            }
                            Err(_) => {
                                // Above the documented connection limit: close immediately
                                // without spawning work; the permit is released when a live
                                // connection ends.
                                drop(stream);
                            }
                        }
                    }
                    Err(_) => {
                        // Transient accept error: yield instead of spinning.
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
    }
    drop(listener);
    let drain = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(4), drain).await;
    connections.abort_all();
    drop(state);
}

async fn serve_connection(
    stream: TcpStream,
    state: Arc<AppState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let io = TokioIo::new(stream);
    let service_state = state.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let state = service_state.clone();
        async move { Ok::<_, std::convert::Infallible>(handle_http(state, request).await) }
    });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Some(state.header_read_timeout))
        .max_headers(MAX_HEADERS)
        .max_header_size(MAX_HEADER_BYTES)
        .max_buf_size(32 * 1024);
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);
    let connection_deadline = tokio::time::sleep(state.connection_timeout);
    tokio::pin!(connection_deadline);
    loop {
        if *shutdown.borrow() {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
            return;
        }
        tokio::select! {
            result = conn.as_mut() => {
                let _ = result;
                return;
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                    return;
                }
            }
            _ = &mut connection_deadline => {
                // Slow/stalled client (including a peer that stops reading the response): drop.
                return;
            }
        }
    }
}

/// Serve one hyper request through the bounded body reader and blocking dispatcher.
pub(crate) async fn handle_http(
    state: Arc<AppState>,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    // Reject oversized header blocks/quantities before touching routing/auth.
    let header_count = request.headers().len();
    let header_bytes: usize = request
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if header_count > MAX_HEADERS || header_bytes > MAX_HEADER_BYTES {
        return to_hyper_response(api_error_response(
            431,
            "headers_too_large",
            "request headers exceed limits",
            None,
        ));
    }
    let (parts, body) = request.into_parts();
    let limited = Limited::new(body, MAX_BODY_BYTES);
    let collected = tokio::time::timeout(state.body_timeout, limited.collect()).await;
    let body_bytes = match collected {
        Err(_) => {
            return to_hyper_response(api_error_response(
                408,
                "timeout",
                "request body timed out",
                Some(("connection", "close".to_string())),
            ));
        }
        Ok(Err(_)) => {
            return to_hyper_response(api_error_response(
                413,
                "payload_too_large",
                "request body exceeds limit",
                Some(("connection", "close".to_string())),
            ));
        }
        Ok(Ok(collected)) => collected.to_bytes(),
    };
    let wire = WireRequest {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().map(str::to_string),
        headers: parts.headers,
        body: body_bytes.to_vec(),
    };
    // Admission semaphore before spawn_blocking for every route that can touch the store/auth
    // service (all except stateless health). Permits equal StoreConfig.max_readers so normal
    // operations never exhaust readers; waiting is bounded and mapped to 503 + Retry-After.
    let is_stateless_health = wire.method == "GET" && wire.path == "/api/health";
    let admission_permit = if is_stateless_health {
        None
    } else {
        let semaphore = state.job_semaphore.clone();
        match tokio::time::timeout(state.admission_timeout, semaphore.acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            Ok(Err(_)) => {
                return to_hyper_response(api_error_response(
                    503,
                    "unavailable",
                    "service unavailable",
                    Some(("retry-after", "1".to_string())),
                ));
            }
            Err(_) => {
                return to_hyper_response(api_error_response(
                    503,
                    "unavailable",
                    "server admission queue timed out",
                    Some(("retry-after", "1".to_string())),
                ));
            }
        }
    };
    let now = system_now_ms();
    let blocking_state = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _admission_permit = admission_permit;
        handle_sync(&blocking_state, wire, now)
    })
    .await;
    match result {
        Ok(response) => to_hyper_response(response),
        Err(_) => to_hyper_response(api_error_response(500, "internal", "internal error", None)),
    }
}

pub(crate) fn to_hyper_response(response: ApiResponse) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff");
    for (name, value) in &response.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(
                    b"{\"error\":{\"code\":\"internal\",\"message\":\"internal error\"}}",
                )))
                .expect("static response")
        })
}

pub(crate) fn api_error_response(
    status: u16,
    code: &str,
    message: &str,
    extra_header: Option<(&str, String)>,
) -> ApiResponse {
    let body = serde_json::json!({"error": {"code": code, "message": message}}).to_string();
    let headers = extra_header
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
    ApiResponse {
        status,
        headers,
        body,
    }
}
