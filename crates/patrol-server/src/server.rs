//! Tokio/hyper edge: startup order, loopback listener, limits/timers and graceful shutdown.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use patrol_auth::{AdminKey, AuthService};
use patrol_store::{Store, StoreConfig, StoreError, DEFAULT_MAX_READERS};

use crate::api::{handle_sync, ApiResponse, WireRequest};
use crate::blind_key::{
    record_lifecycle_marker, BlindKey, BlindKeyError, BLIND_KEY_ACTION_CREATE,
    BLIND_KEY_ACTION_MIGRATE_R1,
};
use crate::engine_core::{EngineCore, EngineError};
use crate::events::EventHub;
use crate::hooks::{EngineHooks, NoopHooks};
use crate::ports::SystemClock;
use crate::sse;
use crate::witness::WitnessError;
use patrol_engine::clock::Clock;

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
#[derive(Clone)]
pub struct ServerConfig {
    pub state_dir: PathBuf,
    pub port: u16,
    pub bind: BindAddr,
    pub euid: u32,
    pub header_read_timeout: Duration,
    pub body_timeout: Duration,
    pub connection_timeout: Duration,
    /// Maximum concurrent store/auth jobs admitted before `spawn_blocking`; also the
    /// request reader cap; the store gets one extra reader slot for the background engine
    /// worker so normal operations never hit `ReaderLimit`.
    pub max_readers: usize,
    /// Maximum simultaneous accepted connections (excess connections are closed unserved).
    pub max_connections: usize,
    /// Bounded wait for an admission slot; exceeding it returns 503 + Retry-After.
    pub admission_timeout: Duration,
    /// Deterministic test hooks (no-op in production; no environment failpoints).
    pub hooks: Arc<dyn EngineHooks>,
    /// Short claim lease for the fake engine outbox.
    pub engine_lease_ms: i64,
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
            hooks: Arc::new(NoopHooks),
            engine_lease_ms: crate::engine_core::ENGINE_LEASE_MS,
        }
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("state_dir", &self.state_dir)
            .field("port", &self.port)
            .field("bind", &self.bind)
            .field("euid", &self.euid)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("body_timeout", &self.body_timeout)
            .field("connection_timeout", &self.connection_timeout)
            .field("max_readers", &self.max_readers)
            .field("max_connections", &self.max_connections)
            .field("admission_timeout", &self.admission_timeout)
            .field("engine_lease_ms", &self.engine_lease_ms)
            .field("hooks", &"<hooks>")
            .finish()
    }
}

#[derive(Debug)]
pub enum ServerError {
    RootRefused,
    Store(StoreError),
    Bind(std::io::Error),
    AdminKey,
    BlindKey,
    Auth,
    Engine(EngineError),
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
            ServerError::BlindKey => write!(f, "blind key initialization failed; fail-closed"),
            ServerError::Auth => write!(f, "authentication service initialization failed"),
            ServerError::Engine(error) => match error {
                EngineError::Witness(WitnessError::InvalidTemporary) => write!(
                    f,
                    "engine recovery failed: fake-effects has an invalid .tmp entry (directory/symlink/wrong owner); fail-closed until removed"
                ),
                EngineError::Witness(WitnessError::InvalidDirectory) => write!(
                    f,
                    "engine recovery failed: fake-effects directory invalid (must be 0700 non-symlink owned by this user); fail-closed"
                ),
                EngineError::Witness(_) => write!(
                    f,
                    "engine recovery failed: witness error in fake-effects; fail-closed"
                ),
                EngineError::Store(_) => write!(f, "engine recovery failed: store error"),
                EngineError::Invalid(_) => write!(f, "engine recovery failed: invalid engine state"),
            },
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
    pub engine: Arc<EngineCore>,
    pub worker: Arc<WorkerControl>,
    #[allow(dead_code)]
    pub(crate) blind_key: Option<Arc<BlindKey>>,
    pub events: Arc<EventHub>,
    pub sse_semaphore: Arc<Semaphore>,
    pub sse_users: Arc<sse::SseUserLimits>,
}

#[derive(Default)]
struct WorkerState {
    stop: bool,
    wake: bool,
}

pub(crate) struct WorkerControl {
    state: Mutex<WorkerState>,
    condvar: Condvar,
}

impl WorkerControl {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(WorkerState::default()),
            condvar: Condvar::new(),
        }
    }

    pub(crate) fn notify(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.wake = true;
        self.condvar.notify_all();
    }

    fn stop(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stop = true;
        self.condvar.notify_all();
    }

    fn stop_requested(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stop
    }

    fn wait(&self, timeout: Duration) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state.wake && !state.stop {
            let (next, _) = self
                .condvar
                .wait_timeout(state, timeout)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        let notified = state.wake;
        state.wake = false;
        notified
    }
}

/// Running daemon handle. `shutdown` stops accepting, drains connections and releases
/// `patrol.lock` when the server task (and its `Arc<AppState>`) drops.
pub struct RunningServer {
    local_addr: SocketAddr,
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
    worker: Option<ThreadJoinHandle<()>>,
    worker_control: Option<Arc<WorkerControl>>,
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
        if let Some(control) = self.worker_control.take() {
            control.stop();
        }
        if let Some(mut join) = self.join.take() {
            if tokio::time::timeout(Duration::from_secs(30), &mut join)
                .await
                .is_err()
            {
                join.abort();
                let _ = join.await;
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = worker.join();
            })
            .await;
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(control) = self.worker_control.take() {
            control.stop();
        }
        if let Some(join) = self.join.take() {
            join.abort();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Load the strict `blind.key`; only when it is absent on a state directory with no blind
/// lifecycle marker and no execution state may the serve create/migrate it once (recording an
/// audited marker so any later deletion is fail-closed instead of regenerated).
fn initialize_blind_key(store: &Store, euid: u32, now: i64) -> Result<BlindKey, ServerError> {
    match BlindKey::load_from_state_dir(store.state_dir(), euid) {
        Ok(key) => {
            // n8: crash between key creation and marker can leave a valid key without marker;
            // record the marker once under the same store lock before accepting executions.
            let info = patrol_store::inspect_state(store.state_dir())
                .map_err(|_| ServerError::BlindKey)?;
            if !info.blind_key_marker {
                let action = if info.persisted_state {
                    BLIND_KEY_ACTION_MIGRATE_R1
                } else {
                    BLIND_KEY_ACTION_CREATE
                };
                record_lifecycle_marker(store, action, now).map_err(|_| ServerError::BlindKey)?;
            }
            Ok(key)
        }
        Err(BlindKeyError::Missing) => {
            let info = patrol_store::inspect_state(store.state_dir())
                .map_err(|_| ServerError::BlindKey)?;
            if info.requires_blind_key() {
                return Err(ServerError::BlindKey);
            }
            let key = BlindKey::ensure_in_state_dir(store.state_dir(), euid)
                .map_err(|_| ServerError::BlindKey)?;
            let action = if info.persisted_state {
                BLIND_KEY_ACTION_MIGRATE_R1
            } else {
                BLIND_KEY_ACTION_CREATE
            };
            record_lifecycle_marker(store, action, now).map_err(|_| ServerError::BlindKey)?;
            Ok(key)
        }
        Err(_) => Err(ServerError::BlindKey),
    }
}

/// Start the daemon following the fixed startup order:
/// root refusal (before any side effect) -> `Store::open` (lock) -> loopback bind ->
/// `BlindKey::ensure_in_state_dir` (once, fail-closed) -> fresh `AdminKey::generate_in_state_dir` ->
/// `AuthService::new` -> serve.
pub async fn start(config: ServerConfig) -> Result<RunningServer, ServerError> {
    if config.euid == 0 {
        return Err(ServerError::RootRefused);
    }
    let now = SystemClock.now_ms();
    let mut store_config = StoreConfig::new(&config.state_dir);
    // One extra reader slot is reserved for the engine worker's periodic recovery reads so the
    // HTTP admission permits (`config.max_readers`) cannot be starved into `ReaderLimit`.
    store_config.max_readers = config.max_readers.saturating_add(1);
    let store = Arc::new(Store::open(store_config, now)?);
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
    let blind_key = Arc::new(initialize_blind_key(&store, config.euid, now)?);
    let admin_key =
        AdminKey::generate_in_state_dir(store.state_dir()).map_err(|_| ServerError::AdminKey)?;
    let auth = AuthService::new(admin_key).map_err(|_| ServerError::Auth)?;
    let events = Arc::new(EventHub::new());
    let engine = Arc::new(
        EngineCore::new_with_instance(
            Arc::clone(&store),
            config.euid,
            Arc::clone(&config.hooks),
            config.engine_lease_ms,
        )
        .map_err(ServerError::Engine)?
        .with_events(Arc::clone(&events))
        .with_blind_key(Arc::clone(&blind_key)),
    );
    // Boot recovery runs under patrol.lock after admin/auth initialization and before worker or
    // HTTP acceptance; it cleans `.tmp-*` before classifying finals.
    engine.recover_on_boot(now).map_err(ServerError::Engine)?;
    let worker_control = Arc::new(WorkerControl::new());
    let worker_engine = Arc::clone(&engine);
    let worker_signal = Arc::clone(&worker_control);
    let worker = std::thread::Builder::new()
        .name("patrol-engine-worker".to_string())
        .spawn(move || worker_loop(worker_engine, worker_signal))
        .map_err(|_| {
            ServerError::Engine(EngineError::Invalid("worker spawn failed".to_string()))
        })?;
    let state = Arc::new(AppState {
        store: Arc::clone(&store),
        auth: Arc::new(auth),
        port,
        body_timeout: config.body_timeout,
        connection_timeout: config.connection_timeout,
        header_read_timeout: config.header_read_timeout,
        job_semaphore: Arc::new(Semaphore::new(config.max_readers)),
        admission_timeout: config.admission_timeout,
        engine,
        worker: Arc::clone(&worker_control),
        blind_key: Some(Arc::clone(&blind_key)),
        events,
        sse_semaphore: Arc::new(Semaphore::new(sse::MAX_CONCURRENT_SSE_CONNECTIONS)),
        sse_users: Arc::new(sse::SseUserLimits::new()),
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
        worker: Some(worker),
        worker_control: Some(worker_control),
    })
}

fn worker_loop(engine: Arc<EngineCore>, control: Arc<WorkerControl>) {
    let clock = SystemClock;
    loop {
        if control.stop_requested() {
            break;
        }
        loop {
            if control.stop_requested() {
                return;
            }
            let now = clock.now_ms();
            match engine.process_next(now) {
                Ok(crate::engine_core::ProcessOutcome::Idle)
                | Ok(crate::engine_core::ProcessOutcome::Stopped)
                | Ok(crate::engine_core::ProcessOutcome::Aborted)
                | Err(_) => break,
                Ok(_) => {}
            }
        }
        if control.stop_requested() {
            break;
        }
        let _ = engine.reconcile_periodic(clock.now_ms());
        let _ = control.wait(Duration::from_millis(50));
    }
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
    let service_shutdown = shutdown.clone();
    let sse_active = Arc::new(AtomicBool::new(false));
    let service_sse_active = Arc::clone(&sse_active);
    let (sse_ended_tx, mut sse_ended_rx) = watch::channel(false);
    let service_sse_ended = sse_ended_tx.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let state = service_state.clone();
        let shutdown = service_shutdown.clone();
        let sse_active = Arc::clone(&service_sse_active);
        let sse_ended = service_sse_ended.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_http(state, request, shutdown, sse_active, sse_ended).await,
            )
        }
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
    let connection_timeout = state.connection_timeout;
    let deadline_sse_active = Arc::clone(&sse_active);
    let connection_deadline = async move {
        tokio::time::sleep(connection_timeout).await;
        if deadline_sse_active.load(Ordering::SeqCst) {
            // SSE streams are long-lived; shutdown/revocation/body drop close them, not the
            // ordinary HTTP connection deadline.
            std::future::pending::<()>().await;
        }
    };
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
            _ = async {
                loop {
                    if *sse_ended_rx.borrow() {
                        break;
                    }
                    if sse_ended_rx.changed().await.is_err() {
                        break;
                    }
                }
            } => {
                // The SSE stream ended (queue full/Lagged/logout/revocation/expiry/shutdown).
                // Give hyper a short bounded window to flush/close; if the client stopped
                // reading and the socket write is blocked, drop the connection/body here so the
                // connection slot and held SSE slot are released promptly.
                let _ = tokio::time::timeout(sse::SSE_FLUSH_TIMEOUT, conn.as_mut()).await;
                return;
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
    shutdown: watch::Receiver<bool>,
    sse_active: Arc<AtomicBool>,
    sse_ended: watch::Sender<bool>,
) -> Response<sse::HttpResponseBody> {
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
    if wire.method == "GET" && wire.path == "/api/events" {
        return sse::handle_sse(state, wire, shutdown, sse_active, sse_ended).await;
    }
    // Admission semaphore before spawn_blocking for every route that can touch the store/auth
    // service (all except stateless health). Permits equal the server's `max_readers`; the store
    // adds one extra reader for the background engine worker, so normal operations never exhaust
    // readers; waiting is bounded and mapped to 503 + Retry-After.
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

pub(crate) fn to_hyper_response(response: ApiResponse) -> Response<sse::HttpResponseBody> {
    sse::json_response(response)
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
