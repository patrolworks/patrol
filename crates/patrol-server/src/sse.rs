//! Minimal SSE stream for `GET /api/events`: authenticated web session cookie + canonical Host,
//! Origin optional (absent ok, present must match exactly), live events `{card_id, version}` only
//! (no cursor/replay/Last-Event-ID), bounded concurrent connections, bounded channel for slow
//! clients, read-only revalidation on tick and before forwarding an event (no session touch),
//! and prompt close on logout/revocation/disable/role change/expiry/shutdown.

use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use tokio::sync::{broadcast, mpsc, watch, OwnedSemaphorePermit};

use patrol_auth::{AuthError, SecretString, UserRole};

use crate::api::{map_auth_error, ApiResponse};
use crate::events::CardEvent;
use crate::server::AppState;
use crate::wire::{as_strs, extract_session_cookie, header_values};

/// Maximum simultaneous SSE streams. Excess `GET /api/events` requests are rejected with 503
/// `unavailable` + `Retry-After: 1` before touching auth/store work; closing a stream releases
/// its slot for recovery.
pub const MAX_CONCURRENT_SSE_CONNECTIONS: usize = 8;
/// Per-user SSE stream cap so one account (even a viewer) cannot occupy every global SSE slot
/// and 503 other users. Keeps at least half of the global capacity available to other sessions.
pub const MAX_CONCURRENT_SSE_PER_USER: usize = 4;
/// Bounded per-connection outbound SSE frame queue (slow clients are closed, never block).
pub const SSE_CHANNEL_CAPACITY: usize = 16;
/// Periodic read-only revalidation interval (closes on logout/revocation/disable/role change/
/// expiry even without a card event; does not touch the session).
pub const SSE_REVALIDATION_INTERVAL: Duration = Duration::from_millis(200);
/// Periodic SSE comment heartbeat; also detects dropped clients when idle.
pub const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// After an SSE stream ends, hyper gets at most this long to flush/close before the daemon
/// drops the connection/socket (a client that stopped reading can never pin a connection slot
/// or the SSE slot indefinitely).
pub const SSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Per-user active SSE stream counts; guards release on response body drop.
pub(crate) struct SseUserLimits {
    counts: Mutex<HashMap<String, usize>>,
}

impl SseUserLimits {
    pub(crate) fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, user_id: &str) -> Option<SseUserGuard> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = counts.get(user_id).copied().unwrap_or(0);
        if current >= MAX_CONCURRENT_SSE_PER_USER {
            return None;
        }
        counts.insert(user_id.to_string(), current + 1);
        Some(SseUserGuard {
            limits: Arc::clone(self),
            user_id: user_id.to_string(),
        })
    }
}

pub(crate) struct SseUserGuard {
    limits: Arc<SseUserLimits>,
    user_id: String,
}

impl Drop for SseUserGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limits
            .counts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = counts.get_mut(&self.user_id) {
            *current = current.saturating_sub(1);
            if *current == 0 {
                counts.remove(&self.user_id);
            }
        }
    }
}

/// Authenticated SSE session snapshot used for read-only revalidation (raw token zeroizes).
pub(crate) struct SseSession {
    raw_token: SecretString,
    user_id: String,
    role: UserRole,
}

impl SseSession {
    fn user_id(&self) -> &str {
        &self.user_id
    }

    fn role(&self) -> UserRole {
        self.role
    }

    fn raw_token(&self) -> &str {
        self.raw_token.expose()
    }
}

/// Synchronous initial SSE authentication (runs inside spawn_blocking with a job admission
/// permit): Host canonical; Origin absent or exact; no Authorization/Admin-Key/cookie mixing;
/// only the web session cookie; `authenticate_session` is allowed only here on connect.
pub(crate) fn authenticate_initial(
    state: &AppState,
    headers: &hyper::HeaderMap,
    now: i64,
) -> Result<SseSession, ApiResponse> {
    let hosts = header_values(headers, "host").map_err(map_auth_error)?;
    let origins = header_values(headers, "origin").map_err(map_auth_error)?;
    let cookies = header_values(headers, "cookie").map_err(map_auth_error)?;
    let auths = header_values(headers, "authorization").map_err(map_auth_error)?;
    let admin_keys =
        header_values(headers, patrol_auth::ADMIN_KEY_HEADER).map_err(map_auth_error)?;
    if !auths.is_empty() || !admin_keys.is_empty() {
        return Err(map_auth_error(AuthError::Forbidden));
    }
    let host_refs = as_strs(&hosts);
    let origin_refs = as_strs(&origins);
    patrol_auth::validate_sse_headers(&host_refs, &origin_refs, state.port)
        .map_err(map_auth_error)?;
    let Some(raw_session) = extract_session_cookie(&cookies, state.port).map_err(map_auth_error)?
    else {
        return Err(map_auth_error(AuthError::InvalidCredentials));
    };
    let (user_id, role) = state
        .auth
        .authenticate_sse_session(&state.store, &raw_session, now)
        .map_err(map_auth_error)?;
    Ok(SseSession {
        raw_token: SecretString::new(raw_session),
        user_id,
        role,
    })
}

async fn revalidate_async(state: Arc<AppState>, session: &SseSession) -> bool {
    let Ok(Ok(permit)) = tokio::time::timeout(
        state.admission_timeout,
        state.job_semaphore.clone().acquire_owned(),
    )
    .await
    else {
        return false;
    };
    let raw = SecretString::new(session.raw_token().to_string());
    let user_id = session.user_id().to_string();
    let role = session.role();
    let store = Arc::clone(&state.store);
    let auth = Arc::clone(&state.auth);
    let now = crate::server::system_now_ms();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth.revalidate_sse_session(&store, raw.expose(), &user_id, role, now)
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

fn event_frame(event: &CardEvent) -> Option<Frame<Bytes>> {
    let json = serde_json::to_string(event).ok()?;
    Some(Frame::data(Bytes::from(format!("data: {json}\n\n"))))
}

fn projected_event_frame(state: &AppState, event: &CardEvent) -> Option<Frame<Bytes>> {
    if !event.spec_vertical {
        return event_frame(event);
    }
    if let Some(key) = state.blind_key.as_deref() {
        if let Ok(projection) = crate::spec::project_event_for_store(&state.store, event, key) {
            let json = serde_json::to_string(&projection).ok()?;
            return Some(Frame::data(Bytes::from(format!("data: {json}\n\n"))));
        }
    }
    event_frame(event)
}

async fn run_stream(
    state: Arc<AppState>,
    session: SseSession,
    mut events: broadcast::Receiver<CardEvent>,
    shutdown: watch::Receiver<bool>,
    tx: mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    mut disconnect: tokio::sync::oneshot::Receiver<()>,
) {
    // Initial comment flushes response headers immediately; it is not a data event.
    if tx
        .try_send(Ok(Frame::data(Bytes::from_static(b": connected\n\n"))))
        .is_err()
    {
        return;
    }
    let mut revalidate = tokio::time::interval(SSE_REVALIDATION_INTERVAL);
    revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revalidate.tick().await;
    let mut heartbeat = tokio::time::interval(SSE_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    heartbeat.tick().await;
    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            biased;
            // No separate `shutdown.changed()` branch: shutdown is observed by the top-of-loop
            // check within the 200ms revalidation tick and by serve_connection closing the
            // connection/body (disconnect signal); the select branch was redundant.
            _ = &mut disconnect => return,
            _ = revalidate.tick() => {
                if !revalidate_async(Arc::clone(&state), &session).await {
                    return;
                }
            }
            _ = heartbeat.tick() => {
                if tx.try_send(Ok(Frame::data(Bytes::from_static(b": keepalive\n\n")))).is_err() {
                    return;
                }
            }
            received = events.recv() => {
                match received {
                    Ok(event) => {
                        // Revalidate on event before forwarding: revoked/role-changed sessions
                        // never receive another event; read-only check does not refresh idle.
                        if !revalidate_async(Arc::clone(&state), &session).await {
                            return;
                        }
                        let Some(frame) = projected_event_frame(&state, &event) else {
                            return;
                        };
                        if tx.try_send(Ok(frame)).is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Slow client missed events and this stream has no replay: revalidate
                        // and close rather than reporting stale state.
                        return;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
}

/// Streaming body wrapper over the bounded frame channel with a disconnect signal on drop.
pub(crate) struct SseBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
    disconnect: Option<tokio::sync::oneshot::Sender<()>>,
    /// Held until the response body is actually dropped (connection closed or stream body
    /// finished), so a slow/stopped client cannot free the SSE slot while still pinning a
    /// connection slot through a blocked socket write.
    _sse_permit: OwnedSemaphorePermit,
    /// Released with the body so per-user accounting matches the global SSE slot lifetime.
    _user_guard: SseUserGuard,
}

impl SseBody {
    pub(crate) fn new(
        rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
        disconnect: tokio::sync::oneshot::Sender<()>,
        sse_permit: OwnedSemaphorePermit,
        user_guard: SseUserGuard,
    ) -> Self {
        Self {
            rx,
            disconnect: Some(disconnect),
            _sse_permit: sse_permit,
            _user_guard: user_guard,
        }
    }
}

impl Drop for SseBody {
    fn drop(&mut self) {
        if let Some(signal) = self.disconnect.take() {
            let _ = signal.send(());
        }
    }
}

impl Body for SseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

pub(crate) type HttpResponseBody = BoxBody<Bytes, Infallible>;

pub(crate) fn json_response(response: ApiResponse) -> hyper::Response<HttpResponseBody> {
    let status = hyper::StatusCode::from_u16(response.status)
        .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff");
    for (name, value) in &response.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(Full::new(Bytes::from(response.body)).boxed())
        .unwrap_or_else(|_| {
            hyper::Response::builder()
                .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "application/json")
                .body(
                    Full::new(Bytes::from_static(
                        b"{\"error\":{\"code\":\"internal\",\"message\":\"internal error\"}}",
                    ))
                    .boxed(),
                )
                .expect("static response")
        })
}

/// Signals the connection task when the stream task ends (including queue-full/Lagged/logout/
/// revocation/expiry/shutdown/normal close) via Drop so the connection can flush briefly and
/// then be forcibly dropped instead of leaving hyper blocked on a non-reading client forever.
struct StreamEndSignal(Option<watch::Sender<bool>>);

impl Drop for StreamEndSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(true);
        }
    }
}

/// Handle `GET /api/events`: acquire SSE slot first (no work on excess), then initial auth under
/// admission, subscribe to the live hub, spawn the bounded streaming task and return SSE headers.
pub(crate) async fn handle_sse(
    state: Arc<AppState>,
    wire: crate::api::WireRequest,
    shutdown: watch::Receiver<bool>,
    sse_active: Arc<AtomicBool>,
    sse_ended: watch::Sender<bool>,
) -> hyper::Response<HttpResponseBody> {
    let sse_permit = match state.sse_semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return json_response(crate::server::api_error_response(
                503,
                "unavailable",
                "SSE connection limit reached",
                Some(("retry-after", "1".to_string())),
            ));
        }
    };
    if *shutdown.borrow() {
        drop(sse_permit);
        return json_response(crate::server::api_error_response(
            503,
            "unavailable",
            "server shutting down",
            Some(("retry-after", "1".to_string())),
        ));
    }
    let admission = match tokio::time::timeout(
        state.admission_timeout,
        state.job_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            drop(sse_permit);
            return json_response(crate::server::api_error_response(
                503,
                "unavailable",
                "service unavailable",
                Some(("retry-after", "1".to_string())),
            ));
        }
        Err(_) => {
            drop(sse_permit);
            return json_response(crate::server::api_error_response(
                503,
                "unavailable",
                "server admission queue timed out",
                Some(("retry-after", "1".to_string())),
            ));
        }
    };
    let now = crate::server::system_now_ms();
    let auth_state = Arc::clone(&state);
    let headers = wire.headers;
    let auth_result = tokio::task::spawn_blocking(move || {
        let _admission = admission;
        authenticate_initial(&auth_state, &headers, now)
    })
    .await;
    let session = match auth_result {
        Ok(Ok(session)) => session,
        Ok(Err(response)) => return json_response(response),
        Err(_) => {
            return json_response(crate::server::api_error_response(
                500,
                "internal",
                "internal error",
                None,
            ));
        }
    };
    let user_guard = match state.sse_users.try_acquire(session.user_id()) {
        Some(guard) => guard,
        None => {
            drop(sse_permit);
            return json_response(crate::server::api_error_response(
                503,
                "unavailable",
                "SSE per-user connection limit reached",
                Some(("retry-after", "1".to_string())),
            ));
        }
    };
    let events = state.events.subscribe();
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
    let (disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ended = StreamEndSignal(Some(sse_ended));
        run_stream(
            Arc::clone(&state),
            session,
            events,
            shutdown.clone(),
            tx,
            disconnect_rx,
        )
        .await;
    });
    sse_active.store(true, Ordering::SeqCst);
    let body = SseBody::new(rx, disconnect_tx, sse_permit, user_guard).boxed();
    hyper::Response::builder()
        .status(hyper::StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("connection", "close")
        .body(body)
        .unwrap_or_else(|_| {
            hyper::Response::builder()
                .status(hyper::StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "application/json")
                .body(
                    Full::new(Bytes::from_static(
                        b"{\"error\":{\"code\":\"internal\",\"message\":\"internal error\"}}",
                    ))
                    .boxed(),
                )
                .expect("static response")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_core::EngineCore;
    use crate::events::EventHub;
    use crate::hooks::NoopHooks;
    use crate::server::{system_now_ms, WorkerControl};
    use patrol_auth::{hash_password, AdminKey, AuthService, UserRole};
    use patrol_store::{
        ActorContext, ActorKind as StoreActorKind, AuditRecord, NewFirstAdmin, Origin, Store,
        StoreConfig,
    };
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::{mpsc, watch};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempState {
        root: PathBuf,
    }

    impl TempState {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "patrol-sse-unit-{label}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&root);
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn test_app_state(root: &Path, now: i64) -> (Arc<AppState>, String, String) {
        let state_dir = root.join("state");
        let store = Arc::new(Store::open(StoreConfig::new(&state_dir), now).unwrap());
        let phc = hash_password("admin-password-123").unwrap();
        store
            .write(
                ActorContext::new("system", StoreActorKind::System, Origin::System),
                now,
                move |txn| {
                    txn.create_first_admin(
                        &AuditRecord::new(
                            "aud-sse-unit-admin",
                            "bootstrap.first_admin",
                            "user",
                            "ok",
                        ),
                        NewFirstAdmin {
                            id: "u-admin".to_string(),
                            username: "admin".to_string(),
                            password_hash: phc,
                        },
                    )
                },
            )
            .unwrap();
        let key = AdminKey::generate_in_state_dir(&state_dir).unwrap();
        let auth = Arc::new(AuthService::new(key).unwrap());
        let login = auth
            .login_web(&store, "admin", "admin-password-123", 8088, now)
            .unwrap();
        let raw_session = login.raw_token().expose().to_string();
        let session_id = login.session().id.clone();
        let events = Arc::new(EventHub::new());
        let uid = std::fs::symlink_metadata(&state_dir).unwrap().uid();
        let engine = Arc::new(
            EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 5_000)
                .unwrap()
                .with_events(Arc::clone(&events)),
        );
        let state = Arc::new(AppState {
            store,
            auth,
            port: 8088,
            body_timeout: Duration::from_secs(1),
            connection_timeout: Duration::from_secs(1),
            header_read_timeout: Duration::from_secs(1),
            job_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            admission_timeout: Duration::from_millis(500),
            engine,
            worker: Arc::new(WorkerControl::new()),
            blind_key: None,
            events,
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SSE_CONNECTIONS)),
            sse_users: Arc::new(SseUserLimits::new()),
        });
        (state, raw_session, session_id)
    }

    async fn run_event_check(
        state: Arc<AppState>,
        raw_session: String,
        receiver: broadcast::Receiver<CardEvent>,
    ) -> Vec<Vec<u8>> {
        let session = SseSession {
            raw_token: SecretString::new(raw_session),
            user_id: "u-admin".to_string(),
            role: UserRole::Admin,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
        let (_disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
        run_stream(state, session, receiver, shutdown_rx, tx, disconnect_rx).await;
        drop(shutdown_tx);
        let mut frames = Vec::new();
        while let Ok(Ok(frame)) = rx.try_recv() {
            if let Ok(data) = frame.into_data() {
                frames.push(data.to_vec());
            }
        }
        frames
    }

    #[test]
    fn lagged_broadcast_closes_stream_without_forwarding_after_lag() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let now = system_now_ms();
            let temp = TempState::new("lagged");
            let (state, raw_session, _session_id) = test_app_state(&temp.root, now);
            let receiver = state.events.subscribe();
            for index in 0..(crate::events::CARD_EVENT_BUFFER + 1) {
                state
                    .events
                    .publish(CardEvent::new(format!("card_lagged_{index}"), index as i64));
            }
            // Receiver is already lagged (>64 events queued); run_stream must close, not replay.
            let frames = run_event_check(Arc::clone(&state), raw_session, receiver).await;
            assert_eq!(frames, vec![b": connected\n\n".to_vec()]);
        });
    }

    #[test]
    fn revalidation_before_forwarding_closes_revoked_session_without_sending_event() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let now = system_now_ms();
            let temp = TempState::new("pre-send-revalidate");
            let (state, raw_session, session_id) = test_app_state(&temp.root, now);
            state
                .store
                .write(
                    ActorContext::new("system", StoreActorKind::System, Origin::System),
                    now + 1,
                    move |txn| {
                        txn.revoke_session(
                            &AuditRecord::new(
                                "aud-sse-unit-revoke",
                                "test.revoke",
                                "session",
                                "ok",
                            ),
                            &session_id,
                        )
                    },
                )
                .unwrap();
            let receiver = state.events.subscribe();
            state
                .events
                .publish(CardEvent::new("card_revoked_event", 7));
            let frames = run_event_check(Arc::clone(&state), raw_session, receiver).await;
            assert_eq!(
                frames,
                vec![b": connected\n\n".to_vec()],
                "revoked session must be revalidated before any event is forwarded"
            );
        });
    }
}
