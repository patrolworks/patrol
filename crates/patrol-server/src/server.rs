//! Tokio/hyper edge: startup order, loopback listener, limits/timers and graceful shutdown.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
/// Default grace period a graceful shutdown may take before it reports `Pending`. The store
/// lock is only claimed released when every admitted job finished inside this bound.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// Bounded window for hyper to flush an already closed connection during shutdown.
const CONNECTION_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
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

/// Result of a shutdown attempt. Only `Graceful` means every admitted job finished and the
/// `patrol.lock`/store handle was released before the call returned; `Pending`/`Failed` are
/// honest "the lock may still be held" outcomes and the caller must not claim otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// All admitted work finished inside the grace period and the store handle was dropped.
    Graceful,
    /// Admitted work (a blocking job, SSE stream or worker step) is still alive.
    Pending,
    /// The accept task had to be aborted; its state drop could not be awaited.
    Failed,
}

impl ShutdownOutcome {
    pub fn is_graceful(self) -> bool {
        matches!(self, ShutdownOutcome::Graceful)
    }
}

/// Atomic admission gate plus an in-flight counter. `close` refuses new work; `enter` admits
/// work and returns a guard whose drop decrements the counter; `wait_idle` waits for zero.
pub(crate) struct ShutdownGate {
    closed: AtomicBool,
    active: AtomicUsize,
    idle: watch::Sender<usize>,
}

impl ShutdownGate {
    #[cfg(test)]
    pub(crate) fn test_gate() -> Arc<Self> {
        Self::new()
    }

    fn new() -> Arc<Self> {
        let (idle, _receiver) = watch::channel(0usize);
        Arc::new(Self {
            closed: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            idle,
        })
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Admit one unit of work, or `None` when admission is already closed. The increment happens
    /// before the check so a concurrent `close`/`wait_idle` either sees the work or refuses it.
    pub(crate) fn enter(self: &Arc<Self>) -> Option<ActiveGuard> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.idle.send_replace(active);
        if self.is_closed() {
            self.leave();
            return None;
        }
        Some(ActiveGuard {
            gate: Arc::clone(self),
        })
    }

    fn leave(&self) {
        let previous = self.active.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "shutdown gate counter underflow");
        self.idle.send_replace(previous.saturating_sub(1));
    }

    pub(crate) async fn wait_idle(&self) {
        let mut receiver = self.idle.subscribe();
        loop {
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }
}

pub(crate) struct ActiveGuard {
    gate: Arc<ShutdownGate>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.gate.leave();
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
    /// Grace period `shutdown` waits for admitted work before reporting `Pending`.
    pub shutdown_grace: Duration,
    /// Deterministic test hook invoked inside each blocking store job after admission, before the
    /// request is dispatched. `None` in production; never derived from the environment.
    #[doc(hidden)]
    pub store_job_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Deterministic test hook invoked at the start of a live SSE stream task (None in production).
    #[doc(hidden)]
    pub sse_stream_hook: Option<Arc<dyn Fn() + Send + Sync>>,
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
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            store_job_hook: None,
            sse_stream_hook: None,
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
            .field("shutdown_grace", &self.shutdown_grace)
            .field("store_job_hook", &self.store_job_hook.is_some())
            .field("sse_stream_hook", &self.sse_stream_hook.is_some())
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
    /// `trace_export.json` (or its token file) is present but invalid: fail-closed.
    TraceConfig(crate::trace::TraceConfigError),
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
            ServerError::TraceConfig(error) => write!(f, "{error}; fail-closed"),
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
    /// Admission gate closed at shutdown; every unit of work holding a store handle is counted.
    pub shutdown: Arc<ShutdownGate>,
    /// Number of HTTP admission permits (the semaphore above) used as a release oracle.
    pub max_readers: usize,
    /// Deterministic test hook (see `ServerConfig::store_job_hook`).
    pub store_job_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    pub sse_stream_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    /// R6.3.2 trace exporter runtime (unconfigured when `trace_export.json` is absent).
    pub trace: Arc<crate::trace::TraceRuntime>,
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
    join: Option<JoinHandle<ShutdownReport>>,
    worker: Option<ThreadJoinHandle<()>>,
    worker_control: Option<Arc<WorkerControl>>,
    gate: Option<Arc<ShutdownGate>>,
    trace: Option<Arc<crate::trace::TraceRuntime>>,
    shutdown_grace: Duration,
    shutdown_done: bool,
}

/// What the accept task observed while draining; only all-true may produce `Graceful`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ShutdownReport {
    pub connections_closed: bool,
    pub jobs_idle: bool,
    pub permits_released: bool,
    pub state_unique: bool,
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

    /// Stop accepting, close connections, wait for every admitted job and the engine worker,
    /// and only then release the store handle. Consumes the handle so a caller can rely on the
    /// returned outcome: `Graceful` means `patrol.lock` is free when this future resolves;
    /// `Pending`/`Failed` say honestly that admitted work is still alive.
    pub async fn shutdown(self) -> ShutdownOutcome {
        let grace = self.shutdown_grace;
        self.shutdown_with_grace(grace).await
    }

    /// Same contract as [`RunningServer::shutdown`] with an explicit grace period.
    pub async fn shutdown_with_grace(mut self, grace: Duration) -> ShutdownOutcome {
        let deadline = tokio::time::Instant::now() + grace;
        self.shutdown_done = true;
        // Close admission before anything else so no new work can enter while draining.
        if let Some(gate) = self.gate.take() {
            gate.close();
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(control) = self.worker_control.take() {
            control.stop();
        }
        // R6.3.2: stop the trace exporter (bounded drain, then drop the rest) in parallel with
        // the drain below; it holds no store handle, so it never delays the lock release.
        let trace = self.trace.take();
        let trace_deadline = std::time::Instant::now() + grace;
        let trace_join = tokio::task::spawn_blocking(move || match trace {
            Some(trace) => trace.shutdown(trace_deadline),
            None => true,
        });
        // The worker holds an `Arc<Store>` through the engine; join it without blocking the
        // runtime and without an unbounded wait.
        let worker = self.worker.take();
        let worker_join = tokio::task::spawn_blocking(move || match worker {
            Some(worker) => worker.join().is_ok(),
            None => true,
        });
        let mut outcome = ShutdownOutcome::Graceful;
        let mut report = ShutdownReport::default();
        if let Some(mut join) = self.join.take() {
            match tokio::time::timeout_at(deadline, &mut join).await {
                Ok(Ok(seen)) => report = seen,
                Ok(Err(_)) => outcome = ShutdownOutcome::Failed,
                Err(_) => {
                    // The accept task is still draining after the grace: abort it and stop
                    // claiming a graceful shutdown.
                    join.abort();
                    let _ = join.await;
                    outcome = ShutdownOutcome::Pending;
                }
            }
        } else {
            outcome = ShutdownOutcome::Failed;
        }
        match tokio::time::timeout_at(deadline, worker_join).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => outcome = ShutdownOutcome::Failed,
            Ok(Err(_)) | Err(_) => {
                if outcome == ShutdownOutcome::Graceful {
                    outcome = ShutdownOutcome::Pending;
                }
            }
        }
        match tokio::time::timeout_at(deadline, trace_join).await {
            Ok(Ok(true)) => {}
            _ => {
                if outcome == ShutdownOutcome::Graceful {
                    outcome = ShutdownOutcome::Pending;
                }
            }
        }
        if !(report.connections_closed
            && report.jobs_idle
            && report.permits_released
            && report.state_unique)
            && outcome == ShutdownOutcome::Graceful
        {
            outcome = ShutdownOutcome::Pending;
        }
        outcome
    }
}

impl Drop for RunningServer {
    /// Best-effort cleanup when a caller drops the handle without awaiting `shutdown`. It never
    /// claims a graceful shutdown: the accept task is aborted, the worker is joined through a
    /// watchdog thread for at most `DEFAULT_SHUTDOWN_GRACE`, and a worker that outlives that
    /// bound is left to process exit (its `patrol.lock` is released by the OS). Code that needs
    /// the lock released deterministically must await `shutdown`/`shutdown_with_grace`.
    fn drop(&mut self) {
        if self.shutdown_done {
            return;
        }
        if let Some(gate) = self.gate.take() {
            gate.close();
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(control) = self.worker_control.take() {
            control.stop();
        }
        if let Some(join) = self.join.take() {
            join.abort();
        }
        if let Some(trace) = self.trace.take() {
            let _ = trace.shutdown(std::time::Instant::now() + Duration::from_millis(200));
        }
        if let Some(worker) = self.worker.take() {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let watchdog = std::thread::Builder::new()
                .name("patrol-worker-join".to_string())
                .spawn(move || {
                    let _ = worker.join();
                    let _ = done_tx.send(());
                });
            if watchdog.is_ok() {
                let _ = done_rx.recv_timeout(DEFAULT_SHUTDOWN_GRACE);
            }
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
    if config.max_readers == 0 {
        return Err(ServerError::Store(StoreError::InvalidConfig(
            "max_readers must be at least 1".to_string(),
        )));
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
    // R6.3.2: load trace config/key before any worker or HTTP acceptance; invalid config is
    // fail-closed, a missing key only disables export (never regenerated here).
    let trace = Arc::new(
        crate::trace::TraceRuntime::start(&store, config.euid).map_err(ServerError::TraceConfig)?,
    );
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
        shutdown: ShutdownGate::new(),
        max_readers: config.max_readers,
        store_job_hook: config.store_job_hook.clone(),
        sse_stream_hook: config.sse_stream_hook.clone(),
        trace: Arc::clone(&trace),
    });
    let connection_semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let gate = Arc::clone(&state.shutdown);
    let join = tokio::spawn(accept_loop(
        listener,
        state,
        shutdown_rx,
        connection_semaphore,
        config.shutdown_grace,
    ));
    Ok(RunningServer {
        local_addr,
        port,
        shutdown_tx,
        join: Some(join),
        worker: Some(worker),
        worker_control: Some(worker_control),
        gate: Some(gate),
        trace: Some(trace),
        shutdown_grace: config.shutdown_grace,
        shutdown_done: false,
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
    grace: Duration,
) -> ShutdownReport {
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
    // 1) Admission was already closed atomically by `RunningServer::shutdown*`/`Drop` before
    //    the shutdown watch signal was sent; drop the listener before draining connections.
    drop(listener);
    let deadline = tokio::time::Instant::now() + grace;
    // 2) Let active connections finish their graceful flush; then abort the stragglers and
    //    await them so no connection task survives this block (abort alone does not join).
    let mut report = ShutdownReport::default();
    let drain = async { while connections.join_next().await.is_some() {} };
    report.connections_closed = tokio::time::timeout_at(
        deadline.min(tokio::time::Instant::now() + CONNECTION_FLUSH_TIMEOUT),
        drain,
    )
    .await
    .is_ok();
    if !report.connections_closed {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        report.connections_closed = true;
    }
    // 3) Wait for every admitted blocking job and tracked background task to finish. The gate
    //    counter only reaches zero after each job dropped its `Arc<AppState>`.
    report.jobs_idle = tokio::time::timeout_at(deadline, state.shutdown.wait_idle())
        .await
        .is_ok();
    // 4) Secondary oracle: all admission permits free means no blocking job holds the store.
    //    `acquire_many` never blocks new admissions here because admission is closed.
    let permits = state.max_readers as u32;
    report.permits_released = match tokio::time::timeout_at(
        deadline,
        state.job_semaphore.clone().acquire_many_owned(permits),
    )
    .await
    {
        Ok(Ok(permit)) => {
            drop(permit);
            true
        }
        _ => false,
    };
    // 5) The gate/permits can only be zero/free once every admitted job and SSE guard finished
    //    dropping its Arc<AppState>. Assert that with the non-polling strong-count oracle; any
    //    other strong reference (for example a drop-order bug) keeps the outcome honest/Pending.
    report.state_unique = Arc::strong_count(&state) == 1;
    // 6) Drop the accept task's own state handle last: with no jobs, connections or workers
    //    left, this is the drop that releases the store/patrol.lock.
    drop(state);
    report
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
    // Admission belongs before the closure is even queued: count the job (every route including
    // stateless health) before cloning AppState into spawn_blocking, so a queued-but-not-started
    // or refused job can never leave an uncounted Arc<AppState>/Store clone.
    let Some(tracked) = state.shutdown.enter() else {
        return to_hyper_response(api_error_response(
            503,
            "shutting_down",
            "server is shutting down",
            Some(("retry-after", "1".to_string())),
        ));
    };
    let blocking_state = state.clone();
    let hook = state.store_job_hook.clone();
    let result = tokio::task::spawn_blocking(move || {
        if let Some(hook) = hook {
            hook();
        }
        let response = handle_sync(&blocking_state, wire, now);
        // Explicit guard/Store drop order: Store clone first, then admission permit, then the
        // shutdown gate guard (the gate reaches zero only after the Store handle is gone).
        drop(blocking_state);
        drop(admission_permit);
        drop(tracked);
        response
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
