//! Durable cursor-authenticated SSE (`GET /api/events`), JSON validate/head
//! (`GET /api/events/head`) and shared streaming auth limits.
//!
//! The source of truth is `card_events` (DB sequence order); the in-memory `EventHub` is only a
//! wake signal plus a bounded safety poll. Cursors are opaque `v1.epoch.cursor_id.MAC` tokens
//! signed with `blind.key` (never `admin.key`), bound to explicit global/repo scope, with a
//! sentinel head=0 token. During a blind window payloads always emit `{card_id, changed:true}`
//! without version/seq/candidate; outside blind the R1 `{card_id, version}` shape plus `id:` is
//! kept (reprojected at send time). Auth remains cookie-only web session + Read with canonical
//! Host + optional exact Origin, read-only revalidation every 200ms, and bounded caps.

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
use patrol_store::CardEventRecord;

use crate::api::{map_auth_error, ApiResponse, WireRequest};
use crate::blind_key::BlindKey;
use crate::cursor::{self, CursorError, EventScope};
use crate::events::CardEvent;
use crate::server::AppState;
use crate::wire::{as_strs, extract_session_cookie, header_values, parse_query};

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
/// Bounded DB replay page size per read.
pub const SSE_PAGE_LIMIT: usize = 128;
/// Safety poll for commits whose wake was lost; wake is only a signal.
pub const SSE_SAFETY_POLL: Duration = Duration::from_millis(50);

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

/// Synchronous initial SSE/head auth: Host canonical; Origin absent or exact; no
/// Authorization/Admin-Key/cookie mixing; only the web session cookie; Read role.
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
    if state.shutdown.is_closed() {
        return false;
    }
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
        let valid = auth
            .revalidate_sse_session(&store, raw.expose(), &user_id, role, now)
            .is_ok();
        // Release the store handle while the permit is still held: a free permit proves the
        // store clone is gone.
        drop(store);
        valid
    })
    .await
    .unwrap_or(false)
}

fn error_response(status: u16, code: &str, message: &str) -> ApiResponse {
    crate::server::api_error_response(status, code, message, None)
}

fn cursor_error_response(error: CursorError) -> ApiResponse {
    let status = error.status_code();
    let code = error.code();
    error_response(status, code, code)
}

fn parse_sse_query(query: Option<&str>) -> Result<(EventScope, Option<String>), ApiResponse> {
    let Some(pairs) = parse_query(query) else {
        return Err(error_response(400, "validation", "invalid query string"));
    };
    let mut repo: Option<String> = None;
    let mut cursor: Option<String> = None;
    for (name, value) in pairs {
        match name.as_str() {
            "repo" => {
                if repo.is_some() {
                    return Err(error_response(
                        400,
                        "validation",
                        "duplicate repo parameter",
                    ));
                }
                repo = Some(value);
            }
            "cursor" => {
                if cursor.is_some() {
                    return Err(error_response(
                        400,
                        "validation",
                        "duplicate cursor parameter",
                    ));
                }
                cursor = Some(value);
            }
            _ => return Err(error_response(400, "validation", "unknown query parameter")),
        }
    }
    let scope = EventScope::parse(repo.as_deref()).map_err(cursor_error_response)?;
    Ok((scope, cursor))
}

/// Last-Event-ID has precedence over the initial query cursor (native EventSource reconnect keeps
/// an old query URL); the query may only be used when the header is absent.
fn effective_cursor(
    headers: &hyper::HeaderMap,
    query_cursor: Option<String>,
) -> Result<Option<String>, ApiResponse> {
    let values = header_values(headers, "last-event-id").map_err(map_auth_error)?;
    if values.len() > 1 {
        return Err(error_response(400, "validation", "duplicate Last-Event-ID"));
    }
    if let Some(value) = values.first() {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(error_response(400, "invalid_cursor", "invalid_cursor"));
        }
        return Ok(Some(trimmed.to_string()));
    }
    if let Some(cursor) = query_cursor {
        if cursor.is_empty() {
            return Err(error_response(400, "invalid_cursor", "invalid_cursor"));
        }
        return Ok(Some(cursor));
    }
    Ok(None)
}

fn key_for_sse(state: &AppState) -> Result<&Arc<BlindKey>, ApiResponse> {
    state
        .blind_key
        .as_ref()
        .ok_or_else(|| error_response(503, "unavailable", "unavailable"))
}

struct SseInitial {
    session: SseSession,
    scope: EventScope,
    start_seq: i64,
    epoch: [u8; 16],
}

fn prepare_initial(
    state: &AppState,
    headers: &hyper::HeaderMap,
    query: Option<&str>,
    now: i64,
) -> Result<SseInitial, ApiResponse> {
    let session = authenticate_initial(state, headers, now)?;
    let (scope, query_cursor) = parse_sse_query(query)?;
    let cursor_token = effective_cursor(headers, query_cursor)?;
    let key = key_for_sse(state)?;
    let read = state
        .store
        .read_view()
        .map_err(|_| error_response(503, "unavailable", "unavailable"))?;
    let epoch = read
        .stream_epoch()
        .map_err(|_| error_response(503, "unavailable", "unavailable"))?;
    let start_seq = match cursor_token {
        Some(token) => {
            cursor::validate_cursor(&read, key.as_ref(), &scope, &token)
                .map_err(cursor_error_response)?
                .seq
        }
        None => read
            .event_head(scope.repo())
            .map_err(|_| error_response(503, "unavailable", "unavailable"))?
            .map(|record| record.seq)
            .unwrap_or(0),
    };
    Ok(SseInitial {
        session,
        scope,
        start_seq,
        epoch,
    })
}

async fn load_event_page(
    state: &Arc<AppState>,
    scope: EventScope,
    after_seq: i64,
) -> Option<Vec<CardEventRecord>> {
    if state.shutdown.is_closed() {
        return None;
    }
    let permit = tokio::time::timeout(
        state.admission_timeout,
        state.job_semaphore.clone().acquire_owned(),
    )
    .await
    .ok()?
    .ok()?;
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let page = store.read_view().ok().and_then(|read| {
            read.events_after(after_seq, scope.repo(), SSE_PAGE_LIMIT)
                .ok()
        });
        drop(store);
        page
    })
    .await
    .ok()?
}

async fn project_event(
    state: &Arc<AppState>,
    key: Arc<BlindKey>,
    row: CardEventRecord,
) -> Option<serde_json::Value> {
    if state.shutdown.is_closed() {
        return None;
    }
    let permit = tokio::time::timeout(
        state.admission_timeout,
        state.job_semaphore.clone().acquire_owned(),
    )
    .await
    .ok()?
    .ok()?;
    let store = Arc::clone(&state.store);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let read = store.read_view().ok()?;
        let card = read.card_by_id(&row.card_id).ok()??;
        let blind = if card.workflow.as_deref() == Some(crate::spec::SPEC_WORKFLOW) {
            match crate::spec::load_context(&read, &card, key.as_ref()) {
                Ok(context) => context.phase.is_blind(),
                Err(_) => true,
            }
        } else {
            false
        };
        let projection = if blind {
            serde_json::json!({"card_id": row.card_id, "changed": true})
        } else {
            serde_json::json!({"card_id": row.card_id, "version": row.version})
        };
        drop(read);
        drop(store);
        Some(projection)
    })
    .await
    .ok()?
}

#[allow(clippy::too_many_arguments)]
async fn run_stream(
    state: Arc<AppState>,
    session: SseSession,
    scope: EventScope,
    start_seq: i64,
    epoch: [u8; 16],
    mut events: broadcast::Receiver<CardEvent>,
    shutdown: watch::Receiver<bool>,
    tx: mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    mut disconnect: tokio::sync::oneshot::Receiver<()>,
    cancelled: Arc<AtomicBool>,
) {
    if tx
        .try_send(Ok(Frame::data(Bytes::from_static(b": connected\n\n"))))
        .is_err()
    {
        cancelled.store(true, Ordering::SeqCst);
        return;
    }
    if let Some(hook) = &state.sse_stream_hook {
        hook();
    }
    let mut revalidate = tokio::time::interval(SSE_REVALIDATION_INTERVAL);
    revalidate.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revalidate.tick().await;
    let mut heartbeat = tokio::time::interval(SSE_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    heartbeat.tick().await;
    let mut safety = tokio::time::interval(SSE_SAFETY_POLL);
    safety.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    safety.tick().await;
    let key = match state.blind_key.clone() {
        Some(key) => key,
        None => {
            cancelled.store(true, Ordering::SeqCst);
            return;
        }
    };
    let mut last_seq = start_seq;
    loop {
        if *shutdown.borrow() || cancelled.load(Ordering::SeqCst) {
            cancelled.store(true, Ordering::SeqCst);
            return;
        }
        // Drain everything committed after last_seq in bounded pages, revalidating before each
        // page/frame so a revoked session never receives another authorized frame.
        loop {
            if !revalidate_async(Arc::clone(&state), &session).await {
                cancelled.store(true, Ordering::SeqCst);
                return;
            }
            let Some(page) = load_event_page(&state, scope.clone(), last_seq).await else {
                cancelled.store(true, Ordering::SeqCst);
                return;
            };
            if page.is_empty() {
                break;
            }
            for row in page {
                if *shutdown.borrow() || cancelled.load(Ordering::SeqCst) {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                }
                if !revalidate_async(Arc::clone(&state), &session).await {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                }
                let Some(projection) = project_event(&state, Arc::clone(&key), row.clone()).await
                else {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                };
                let token = match key.sse_cursor_token(&epoch, &scope.material(), &row.cursor_id) {
                    Ok(token) => token,
                    Err(_) => {
                        cancelled.store(true, Ordering::SeqCst);
                        return;
                    }
                };
                let frame = format!("id: {token}\ndata: {projection}\n\n");
                if tx.try_send(Ok(Frame::data(Bytes::from(frame)))).is_err() {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                }
                last_seq = row.seq;
                tokio::task::yield_now().await;
            }
        }
        tokio::select! {
            biased;
            _ = &mut disconnect => {
                cancelled.store(true, Ordering::SeqCst);
                return;
            }
            _ = revalidate.tick() => {
                if !revalidate_async(Arc::clone(&state), &session).await {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                }
            }
            _ = heartbeat.tick() => {
                if tx.try_send(Ok(Frame::data(Bytes::from_static(b": keepalive\n\n")))).is_err() {
                    cancelled.store(true, Ordering::SeqCst);
                    return;
                }
            }
            _ = safety.tick() => {}
            received = events.recv() => {
                // Wake/lag are only signals to reconsult the durable event log; never close or
                // forward stale in-memory payloads on lag.
                let _ = received;
            }
        }
    }
}

/// Streaming body wrapper over the bounded frame channel with a disconnect signal on drop.
pub(crate) struct SseBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
    disconnect: Option<tokio::sync::oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
    _sse_permit: OwnedSemaphorePermit,
    _user_guard: SseUserGuard,
}

impl SseBody {
    pub(crate) fn new(
        rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
        disconnect: tokio::sync::oneshot::Sender<()>,
        sse_permit: OwnedSemaphorePermit,
        user_guard: SseUserGuard,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            rx,
            disconnect: Some(disconnect),
            cancelled,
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
        if self.cancelled.load(Ordering::SeqCst) {
            return Poll::Ready(None);
        }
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

struct StreamEndSignal(Option<watch::Sender<bool>>);

impl Drop for StreamEndSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(true);
        }
    }
}

/// Handle `GET /api/events`: acquire SSE slot first (no work on excess), then initial
/// auth+query+cursor validation under admission (errors 400/401/403/410/503 before SSE headers),
/// subscribe wake before reading head, spawn the durable replay/live stream.
pub(crate) async fn handle_sse(
    state: Arc<AppState>,
    wire: WireRequest,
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
    if *shutdown.borrow() || state.shutdown.is_closed() {
        drop(sse_permit);
        return json_response(crate::server::api_error_response(
            503,
            "shutting_down",
            "server is shutting down",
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
    // Subscribe wake BEFORE reading head/cursor from durable storage.
    let events = state.events.subscribe();
    let now = crate::server::system_now_ms();
    let auth_state = Arc::clone(&state);
    let headers = wire.headers;
    let query = wire.query;
    let initial = tokio::task::spawn_blocking(move || {
        let _admission = admission;
        let prepared = prepare_initial(&auth_state, &headers, query.as_deref(), now);
        drop(auth_state);
        prepared
    })
    .await;
    let initial = match initial {
        Ok(Ok(initial)) => initial,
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
    let user_guard = match state.sse_users.try_acquire(initial.session.user_id()) {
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
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
    let (disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_task = Arc::clone(&cancelled);
    // The stream outlives this handler; admit it through the shutdown gate so a shutdown waits
    // for it (and its store handles) instead of aborting it unobserved.
    let Some(tracked) = state.shutdown.enter() else {
        drop(sse_permit);
        return json_response(crate::server::api_error_response(
            503,
            "shutting_down",
            "server is shutting down",
            Some(("retry-after", "1".to_string())),
        ));
    };
    tokio::spawn(async move {
        let _tracked = tracked;
        let _ended = StreamEndSignal(Some(sse_ended));
        // Move the AppState handle into run_stream; it is dropped when run_stream finishes,
        // strictly before the local `_tracked` guard drops. Locals drop before captured values,
        // so capturing state here would release the gate while the Arc was still alive.
        run_stream(
            state,
            initial.session,
            initial.scope,
            initial.start_seq,
            initial.epoch,
            events,
            shutdown.clone(),
            tx,
            disconnect_rx,
            cancelled_task,
        )
        .await;
    });
    sse_active.store(true, Ordering::SeqCst);
    let body = SseBody::new(rx, disconnect_tx, sse_permit, user_guard, cancelled).boxed();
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

/// `GET /api/events/head?cursor=...&repo=...`: cookie Read, same Host/Origin/scope validation as
/// SSE; returns only `{requires_resnapshot: bool, cursor: <opaque head token>}` with no
/// seq/version/head-count/repo identity numbers. Invalid/ahead/scope-conflict cursors return
/// 400 `invalid_cursor` and epoch mismatch returns 410 `cursor_expired` (same statuses as SSE),
/// so the client resnapshots atomically; valid cursors return 200 with requires_resnapshot=false.
pub(crate) fn handle_head_sync(state: &AppState, request: &WireRequest, now: i64) -> ApiResponse {
    let _session = match authenticate_initial(state, &request.headers, now) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let (scope, cursor_token) = match parse_sse_query(request.query.as_deref()) {
        Ok((scope, cursor)) => (scope, cursor),
        Err(response) => return response,
    };
    let key = match key_for_sse(state) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let Ok(read) = state.store.read_view() else {
        return error_response(503, "unavailable", "unavailable");
    };
    if let Some(token) = cursor_token {
        if let Err(error) = cursor::validate_cursor(&read, key.as_ref(), &scope, &token) {
            return cursor_error_response(error);
        }
    }
    let head = match cursor::head_token(&read, key.as_ref(), &scope) {
        Ok(token) => token,
        Err(_) => return error_response(503, "unavailable", "unavailable"),
    };
    ApiResponse::json(
        200,
        serde_json::json!({
            "requires_resnapshot": false,
            "cursor": head,
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_core::EngineCore;
    use crate::events::EventHub;
    use crate::hooks::NoopHooks;
    use crate::server::{system_now_ms, WorkerControl};
    use patrol_auth::{hash_password, AdminKey, AuthService};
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
        let blind_key = Arc::new(BlindKey::ensure_in_state_dir(&state_dir, uid).unwrap());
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
            blind_key: Some(blind_key),
            events,
            sse_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SSE_CONNECTIONS)),
            sse_users: Arc::new(SseUserLimits::new()),
            shutdown: crate::server::ShutdownGate::test_gate(),
            max_readers: 4,
            store_job_hook: None,
            sse_stream_hook: None,
            trace: Arc::new(crate::trace::TraceRuntime::unconfigured()),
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
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(run_stream(
            Arc::clone(&state),
            session,
            EventScope::Global,
            0,
            [1u8; 16],
            receiver,
            shutdown_rx,
            tx,
            disconnect_rx,
            cancelled,
        ));
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let mut frames = Vec::new();
        while let Ok(Ok(frame)) = rx.try_recv() {
            if let Ok(data) = frame.into_data() {
                frames.push(data.to_vec());
            }
        }
        frames
    }

    #[test]
    fn revoked_session_is_revalidated_before_any_replayed_or_live_frame() {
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
            let frames = run_event_check(Arc::clone(&state), raw_session, receiver).await;
            assert_eq!(
                frames,
                vec![b": connected\n\n".to_vec()],
                "revoked session must be revalidated before any replay/live frame"
            );
        });
    }

    #[test]
    fn delayed_wake_or_lag_still_uses_durable_cursor_page() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let now = system_now_ms();
            let temp = TempState::new("durable-lag");
            let (state, raw_session, _session_id) = test_app_state(&temp.root, now);
            let receiver = state.events.subscribe();
            // Flood more broadcasts than hub capacity without committing DB rows; lag is only a
            // wake signal and the stream still polls durable events from seq=0.
            for index in 0..(crate::events::CARD_EVENT_BUFFER + 8) {
                state
                    .events
                    .publish(CardEvent::new(format!("card_lag_{index}"), index as i64));
            }
            let frames = run_event_check(Arc::clone(&state), raw_session, receiver).await;
            // It waits in durable poll after the initial comment instead of closing on lag.
            assert_eq!(frames, vec![b": connected\n\n".to_vec()]);
        });
    }

    #[test]
    fn commit_without_wake_is_delivered_by_bounded_safety_poll() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let now = system_now_ms();
            let temp = TempState::new("lost-wake");
            let (state, raw_session, _session_id) = test_app_state(&temp.root, now);
            let epoch = state.store.read_view().unwrap().stream_epoch().unwrap();
            let receiver = state.events.subscribe();
            let session = SseSession {
                raw_token: SecretString::new(raw_session),
                user_id: "u-admin".to_string(),
                role: UserRole::Admin,
            };
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (tx, mut rx) =
                mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
            let (_disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let task = tokio::spawn(run_stream(
                Arc::clone(&state),
                session,
                EventScope::Global,
                0,
                epoch,
                receiver,
                shutdown_rx,
                tx,
                disconnect_rx,
                cancelled,
            ));
            tokio::time::sleep(Duration::from_millis(80)).await;
            // Commit directly in the store without publishing any in-memory wake.
            use patrol_store::{CardKind, NewCard};
            let store = Arc::clone(&state.store);
            let card_id = "card_lost_wake".to_string();
            let card_id_for_write = card_id.clone();
            store
                .write(
                    ActorContext::new("system", StoreActorKind::System, Origin::System),
                    now + 1,
                    move |txn| {
                        let audit = AuditRecord::new("aud-lost-wake", "card.create", "card", "ok");
                        let mut card =
                            NewCard::new(card_id_for_write, "repo-wake", "WAKE1", CardKind::Card);
                        card.title = "Wake".to_string();
                        card.version = 0;
                        txn.create_card(&audit, card)
                    },
                )
                .unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut saw_event = false;
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(frame))) =
                    tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                {
                    if let Ok(data) = frame.into_data() {
                        let text = String::from_utf8_lossy(&data);
                        if text.contains("data:") && text.contains(&card_id) {
                            saw_event = true;
                            break;
                        }
                    }
                }
            }
            assert!(
                saw_event,
                "durable commit without wake must arrive through bounded safety poll"
            );
            let _ = shutdown_tx.send(true);
            let _ = task.await;
        });
    }

    #[test]
    fn cancelled_stream_body_drops_pending_frames() {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
        tx.try_send(Ok(Frame::data(Bytes::from_static(
            b"id: stale\ndata: {\"card_id\":\"leak\",\"version\":1}\n\n",
        ))))
        .unwrap();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let limits = Arc::new(SseUserLimits::new());
        let guard = limits.try_acquire("u-admin").unwrap();
        let (disconnect_tx, _disconnect_rx) = tokio::sync::oneshot::channel();
        let mut body = SseBody::new(
            rx,
            disconnect_tx,
            permit,
            guard,
            Arc::new(AtomicBool::new(true)),
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let polled = Pin::new(&mut body).poll_frame(&mut cx);
        assert!(
            matches!(polled, Poll::Ready(None)),
            "cancelled body must terminate and drop queued frames, got {polled:?}"
        );
    }

    #[test]
    fn full_queue_closes_stream_and_resumes_from_last_processed_cursor() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let now = system_now_ms();
            let temp = TempState::new("queue-full-resume");
            let (state, raw_session, _session_id) = test_app_state(&temp.root, now);
            let epoch = state.store.read_view().unwrap().stream_epoch().unwrap();
            // Commit 4 durable public events directly (no in-memory wake).
            use patrol_store::{CardKind, NewCard};
            let store = Arc::clone(&state.store);
            let card_ids: Vec<String> = (0..4).map(|i| format!("card_qfull_{i}")).collect();
            let card_ids_write = card_ids.clone();
            store
                .write(
                    ActorContext::new("system", StoreActorKind::System, Origin::System),
                    now + 1,
                    move |txn| {
                        for (i, card_id) in card_ids_write.into_iter().enumerate() {
                            let audit = AuditRecord::new(
                                format!("aud-qfull-{i}"),
                                "card.create",
                                "card",
                                "ok",
                            );
                            let mut card = NewCard::new(
                                card_id,
                                "repo-qfull",
                                format!("QF{i}"),
                                CardKind::Card,
                            );
                            card.title = "Q".to_string();
                            card.version = 0;
                            txn.create_card(&audit, card)?;
                        }
                        Ok(())
                    },
                )
                .unwrap();
            let rows = state
                .store
                .read_view()
                .unwrap()
                .events_after(0, Some("repo-qfull"), 10)
                .unwrap();
            assert_eq!(rows.len(), 4);

            let make_session = || SseSession {
                raw_token: SecretString::new(raw_session.clone()),
                user_id: "u-admin".to_string(),
                role: UserRole::Admin,
            };
            // Capacity 2: the connected comment + first event fill the queue; the second event
            // hits try_send Err and cancels/closes the stream deterministically.
            let receiver = state.events.subscribe();
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (tx, mut rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
            let (_disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let task = tokio::spawn(run_stream(
                Arc::clone(&state),
                make_session(),
                EventScope::Repo("repo-qfull".to_string()),
                0,
                epoch,
                receiver,
                shutdown_rx,
                tx,
                disconnect_rx,
                Arc::clone(&cancelled),
            ));
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .expect("full-queue stream must terminate")
                .expect("task join");
            assert!(cancelled.load(Ordering::SeqCst));
            let mut first_frames = Vec::new();
            while let Ok(Ok(frame)) = rx.try_recv() {
                if let Ok(data) = frame.into_data() {
                    let text = String::from_utf8_lossy(&data).to_string();
                    if text.starts_with("id: ") {
                        first_frames.push(text);
                    }
                }
            }
            assert_eq!(
                first_frames.len(),
                1,
                "only first event was delivered before queue full"
            );
            assert!(first_frames[0].contains("card_qfull_0"));
            let last_processed_seq = rows[0].seq;
            // A new stream resuming from the last processed durable seq delivers all remaining
            // events exactly once (no gap/duplicate).
            let receiver2 = state.events.subscribe();
            let (shutdown2, shutdown_rx2) = watch::channel(false);
            let (tx2, mut rx2) =
                mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
            let (_disconnect2, disconnect_rx2) = tokio::sync::oneshot::channel();
            let cancelled2 = Arc::new(AtomicBool::new(false));
            let task2 = tokio::spawn(run_stream(
                Arc::clone(&state),
                make_session(),
                EventScope::Repo("repo-qfull".to_string()),
                last_processed_seq,
                epoch,
                receiver2,
                shutdown_rx2,
                tx2,
                disconnect_rx2,
                cancelled2,
            ));
            let mut resumed = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while resumed.len() < 3 && tokio::time::Instant::now() < deadline {
                if let Ok(Some(Ok(frame))) =
                    tokio::time::timeout(Duration::from_millis(200), rx2.recv()).await
                {
                    if let Ok(data) = frame.into_data() {
                        let text = String::from_utf8_lossy(&data).to_string();
                        if text.starts_with("id: ") {
                            resumed.push(text);
                        }
                    }
                }
            }
            let _ = shutdown_tx.send(true);
            let _ = shutdown2.send(true);
            let _ = task2.await;
            assert_eq!(resumed.len(), 3);
            for (offset, card_id) in card_ids.iter().skip(1).enumerate() {
                assert!(
                    resumed[offset].contains(card_id),
                    "resumed frame {offset} missing {card_id}: {}",
                    resumed[offset]
                );
            }
            let unique_ids: std::collections::BTreeSet<String> = first_frames
                .iter()
                .chain(resumed.iter())
                .filter_map(|frame| frame.lines().next().map(str::to_string))
                .collect();
            assert_eq!(unique_ids.len(), 4, "each durable event delivered once");
        });
    }
}
