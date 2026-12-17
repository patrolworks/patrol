//! Minimal SSE stream for `GET /api/events`: authenticated web session cookie + canonical Host,
//! Origin optional (absent ok, present must match exactly), live events `{card_id, version}` only
//! (no cursor/replay/Last-Event-ID), bounded concurrent connections, bounded channel for slow
//! clients, read-only revalidation on tick and before forwarding an event (no session touch),
//! and prompt close on logout/revocation/disable/role change/expiry/shutdown.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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
/// Bounded per-connection outbound SSE frame queue (slow clients are closed, never block).
pub const SSE_CHANNEL_CAPACITY: usize = 16;
/// Periodic read-only revalidation interval (closes on logout/revocation/disable/role change/
/// expiry even without a card event; does not touch the session).
pub const SSE_REVALIDATION_INTERVAL: Duration = Duration::from_millis(200);
/// Periodic SSE comment heartbeat; also detects dropped clients when idle.
pub const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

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

async fn run_stream(
    state: Arc<AppState>,
    session: SseSession,
    mut events: broadcast::Receiver<CardEvent>,
    mut shutdown: watch::Receiver<bool>,
    tx: mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    mut disconnect: tokio::sync::oneshot::Receiver<()>,
    _sse_permit: OwnedSemaphorePermit,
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
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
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
                        let Some(frame) = event_frame(&event) else {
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
}

impl SseBody {
    pub(crate) fn new(
        rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
        disconnect: tokio::sync::oneshot::Sender<()>,
    ) -> Self {
        Self {
            rx,
            disconnect: Some(disconnect),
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

/// Handle `GET /api/events`: acquire SSE slot first (no work on excess), then initial auth under
/// admission, subscribe to the live hub, spawn the bounded streaming task and return SSE headers.
pub(crate) async fn handle_sse(
    state: Arc<AppState>,
    wire: crate::api::WireRequest,
    shutdown: watch::Receiver<bool>,
    sse_active: Arc<AtomicBool>,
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
    let events = state.events.subscribe();
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_CAPACITY);
    let (disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(run_stream(
        Arc::clone(&state),
        session,
        events,
        shutdown.clone(),
        tx,
        disconnect_rx,
        sse_permit,
    ));
    sse_active.store(true, Ordering::SeqCst);
    let body = SseBody::new(rx, disconnect_tx).boxed();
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
