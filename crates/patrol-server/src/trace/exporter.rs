//! Bounded in-memory exporter: intake thread (store tap → frozen DTO → bounded queue) and sender
//! thread (one event per `POST /v1/trace`, bounded retry with jittered backoff). No durable
//! outbox/spool: a restart or crash loses whatever is queued (declared, never re-scanned). The
//! exporter never exports its own counters/errors (no recursion) and holds no store handle.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use patrol_store::PublicEventCapture;
use serde_json::Value;

use super::client::{self, ClientError};
use super::config::{BearerToken, TraceConfig};
use super::dto::{self, FrozenEvent, SkipReason};
use super::key::TraceKey;

/// Largest single frozen event accepted into the queue.
pub const MAX_EVENT_BYTES: usize = 8 * 1024;

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// Local exporter counters (counts only; no values, ids, config or token).
        #[derive(Default)]
        pub struct TraceCounters { $(pub $name: AtomicU64,)* }

        impl TraceCounters {
            /// Stable `(name, value)` snapshot.
            pub fn snapshot(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name.load(Ordering::Relaxed)),)*]
            }
        }
    };
}

counters!(
    accepted,
    replayed_duplicate,
    rejected_conflict,
    rejected_permanent,
    retry,
    dropped_queue_full,
    dropped_oversize,
    disabled,
    degraded,
    skipped_no_round,
    skipped_unmapped_repo,
    skipped_derivation,
    dropped_shutdown,
    retry_timeout,
    retry_network,
    retry_status,
    permanent_auth,
    permanent_redirect,
    permanent_status,
    permanent_malformed,
    admission_refused,
);

impl TraceCounters {
    pub(crate) fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self, name: &str) -> u64 {
        self.snapshot()
            .into_iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v)
            .unwrap_or(0)
    }
}

/// Outcome of one HTTP attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Accepted,
    Duplicate,
    Conflict,
    /// 401/403 or redirect: configuration/token problem; latch and discard until restart.
    PermanentAuth,
    PermanentRedirect,
    /// Other non-retryable status (generic 400, 404, 413, ...).
    PermanentStatus,
    /// 200 with an unexpected body (never counted as accepted or duplicate).
    PermanentMalformed,
    RetryTimeout,
    RetryNetwork,
    RetryStatus,
}

fn parse_json(body: &[u8]) -> Option<Value> {
    serde_json::from_slice(body).ok()
}

/// Classify a receiver response per the receiver `/v1/trace` contract.
pub fn classify(result: Result<client::Response, ClientError>) -> SendOutcome {
    let response = match result {
        Ok(response) => response,
        Err(ClientError::Timeout) => return SendOutcome::RetryTimeout,
        Err(ClientError::Network) => return SendOutcome::RetryNetwork,
        Err(ClientError::Malformed) | Err(ClientError::Oversize) => {
            return SendOutcome::RetryNetwork
        }
    };
    match response.status {
        200 => {
            let Some(value) = parse_json(&response.body) else {
                return SendOutcome::PermanentMalformed;
            };
            let accepted = value.get("accepted").and_then(Value::as_u64);
            let duplicates = value.get("duplicates").and_then(Value::as_u64);
            match (accepted, duplicates) {
                (Some(1), Some(0)) => SendOutcome::Accepted,
                (Some(0), Some(1)) => SendOutcome::Duplicate,
                _ => SendOutcome::PermanentMalformed,
            }
        }
        400 => {
            let typed_conflict = parse_json(&response.body)
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(Value::as_str)
                        .map(|code| code == "conflict")
                })
                .unwrap_or(false);
            if typed_conflict {
                SendOutcome::Conflict
            } else {
                SendOutcome::PermanentStatus
            }
        }
        401 | 403 => SendOutcome::PermanentAuth,
        300..=399 => SendOutcome::PermanentRedirect,
        429 | 500..=599 => SendOutcome::RetryStatus,
        _ => SendOutcome::PermanentStatus,
    }
}

#[derive(Default)]
struct Queue {
    items: VecDeque<FrozenEvent>,
    bytes: usize,
}

/// Exporter mode for stats/admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Active,
    Degraded(&'static str),
}

pub(crate) struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    stop: AtomicBool,
    drain_deadline: Mutex<Option<Instant>>,
    auth_latched: AtomicBool,
    mode: Mutex<Mode>,
    pub(crate) counters: Arc<TraceCounters>,
    max_events: usize,
    max_bytes: usize,
}

impl Shared {
    pub(crate) fn mode(&self) -> Mode {
        self.mode
            .lock()
            .map(|m| *m)
            .unwrap_or(Mode::Degraded("poisoned"))
    }

    fn set_mode(&self, mode: Mode) {
        if let Ok(mut guard) = self.mode.lock() {
            *guard = mode;
        }
    }

    pub(crate) fn queue_len(&self) -> (usize, usize) {
        self.queue
            .lock()
            .map(|q| (q.items.len(), q.bytes))
            .unwrap_or((0, 0))
    }

    /// Enqueue with hard caps; never blocks.
    pub(crate) fn enqueue(&self, event: FrozenEvent) {
        if event.bytes.len() > MAX_EVENT_BYTES || event.bytes.len() > self.max_bytes {
            TraceCounters::inc(&self.counters.dropped_oversize);
            return;
        }
        let Ok(mut queue) = self.queue.lock() else {
            return;
        };
        if queue.items.len() >= self.max_events || queue.bytes + event.bytes.len() > self.max_bytes
        {
            TraceCounters::inc(&self.counters.dropped_queue_full);
            return;
        }
        queue.bytes += event.bytes.len();
        queue.items.push_back(event);
        drop(queue);
        self.wake.notify_all();
    }
}

/// Running exporter (two threads).
pub struct Exporter {
    pub(crate) shared: Arc<Shared>,
    intake: Option<JoinHandle<()>>,
    sender: Option<JoinHandle<()>>,
    drain: Duration,
}

/// Sender parameters (copied from config).
#[derive(Clone)]
struct SendParams {
    addr: std::net::SocketAddr,
    timeout: Duration,
    max_attempts: u32,
    backoff_base: Duration,
}

impl Exporter {
    /// Start intake + sender threads. `rx` is the store tap receiver.
    pub fn start(
        config: &TraceConfig,
        key: Arc<TraceKey>,
        token: Arc<BearerToken>,
        counters: Arc<TraceCounters>,
        rx: Receiver<Vec<PublicEventCapture>>,
    ) -> std::io::Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            drain_deadline: Mutex::new(None),
            auth_latched: AtomicBool::new(false),
            mode: Mutex::new(Mode::Active),
            counters,
            max_events: config.queue_max_events,
            max_bytes: config.queue_max_bytes,
        });
        let pairs = config.pairs.clone();
        let intake_shared = Arc::clone(&shared);
        let intake = std::thread::Builder::new()
            .name("patrol-trace-intake".to_string())
            .spawn(move || intake_loop(intake_shared, key, pairs, rx))?;
        let params = SendParams {
            addr: config.endpoint,
            timeout: config.request_timeout,
            max_attempts: config.max_attempts,
            backoff_base: config.backoff_base,
        };
        let sender_shared = Arc::clone(&shared);
        let sender = match std::thread::Builder::new()
            .name("patrol-trace-sender".to_string())
            .spawn(move || sender_loop(sender_shared, token, params))
        {
            Ok(handle) => handle,
            Err(error) => {
                shared.stop.store(true, Ordering::SeqCst);
                let _ = intake.join();
                return Err(error);
            }
        };
        Ok(Self {
            shared,
            intake: Some(intake),
            sender: Some(sender),
            drain: config.shutdown_drain,
        })
    }

    /// Stop: no new intake; the sender drains the queue only until `min(drain, deadline)` and
    /// drops the rest (`dropped_shutdown`). Returns `true` when both threads joined in time.
    pub fn stop(&mut self, deadline: Instant) -> bool {
        let drain_until = std::cmp::min(Instant::now() + self.drain, deadline);
        if let Ok(mut guard) = self.shared.drain_deadline.lock() {
            *guard = Some(drain_until);
        }
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.wake.notify_all();
        let mut joined = true;
        for handle in [self.intake.take(), self.sender.take()]
            .into_iter()
            .flatten()
        {
            joined &= join_until(handle, deadline);
        }
        joined
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        if self.intake.is_some() || self.sender.is_some() {
            let _ = self.stop(Instant::now() + Duration::from_millis(200));
        }
    }
}

fn join_until(handle: JoinHandle<()>, deadline: Instant) -> bool {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            // Detached: the thread holds no store handle and exits at its next deadline check.
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    handle.join().is_ok()
}

fn intake_loop(
    shared: Arc<Shared>,
    key: Arc<TraceKey>,
    pairs: Vec<super::config::TracePair>,
    rx: Receiver<Vec<PublicEventCapture>>,
) {
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(batch) => {
                for capture in batch {
                    match dto::build(&key, &pairs, &capture) {
                        Ok(events) => {
                            for event in events {
                                shared.enqueue(event);
                            }
                        }
                        Err(SkipReason::NoRound) => {
                            TraceCounters::inc(&shared.counters.skipped_no_round)
                        }
                        Err(SkipReason::UnmappedRepo) => {
                            TraceCounters::inc(&shared.counters.skipped_unmapped_repo)
                        }
                        Err(SkipReason::Derivation) => {
                            TraceCounters::inc(&shared.counters.skipped_derivation)
                        }
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn jitter(base: Duration, attempt: u32) -> Duration {
    let exp = base.saturating_mul(1u32 << attempt.min(6));
    let mut bytes = [0u8; 2];
    let fraction = if getrandom::fill(&mut bytes).is_ok() {
        u64::from(u16::from_le_bytes(bytes)) % 1000
    } else {
        500
    };
    // Full jitter in [exp/2, exp].
    exp / 2 + exp.mul_f64(fraction as f64 / 2000.0)
}

fn pop(shared: &Shared) -> Option<FrozenEvent> {
    let mut queue = shared.queue.lock().ok()?;
    loop {
        if let Some(event) = queue.items.pop_front() {
            queue.bytes -= event.bytes.len();
            return Some(event);
        }
        if shared.stop.load(Ordering::SeqCst) {
            return None;
        }
        queue = shared
            .wake
            .wait_timeout(queue, Duration::from_millis(50))
            .ok()?
            .0;
    }
}

fn drain_deadline(shared: &Shared) -> Option<Instant> {
    shared.drain_deadline.lock().ok().and_then(|g| *g)
}

fn drop_remaining(shared: &Shared) {
    if let Ok(mut queue) = shared.queue.lock() {
        let count = queue.items.len() as u64;
        queue.items.clear();
        queue.bytes = 0;
        shared
            .counters
            .dropped_shutdown
            .fetch_add(count, Ordering::Relaxed);
    }
}

fn sender_loop(shared: Arc<Shared>, token: Arc<BearerToken>, params: SendParams) {
    while let Some(event) = pop(&shared) {
        let stopping = shared.stop.load(Ordering::SeqCst);
        let drain_until = drain_deadline(&shared);
        if stopping && drain_until.is_some_and(|d| Instant::now() >= d) {
            TraceCounters::inc(&shared.counters.dropped_shutdown);
            drop_remaining(&shared);
            return;
        }
        if shared.auth_latched.load(Ordering::SeqCst) {
            TraceCounters::inc(&shared.counters.rejected_permanent);
            continue;
        }
        send_with_retry(&shared, &token, &params, &event);
    }
    drop_remaining(&shared);
}

fn send_with_retry(shared: &Shared, token: &BearerToken, params: &SendParams, event: &FrozenEvent) {
    let counters = &shared.counters;
    let mut attempt: u32 = 1;
    loop {
        let mut deadline = Instant::now() + params.timeout;
        if let Some(drain) = drain_deadline(shared).filter(|_| shared.stop.load(Ordering::SeqCst)) {
            deadline = deadline.min(drain);
        }
        let outcome = classify(client::request(
            params.addr,
            "POST",
            "/v1/trace",
            Some(token.as_str()),
            Some(("application/x-ndjson", &event.bytes)),
            deadline,
        ));
        match outcome {
            SendOutcome::Accepted => {
                TraceCounters::inc(&counters.accepted);
                shared.set_mode(Mode::Active);
                return;
            }
            SendOutcome::Duplicate => {
                TraceCounters::inc(&counters.replayed_duplicate);
                shared.set_mode(Mode::Active);
                return;
            }
            SendOutcome::Conflict => {
                TraceCounters::inc(&counters.rejected_conflict);
                return;
            }
            SendOutcome::PermanentAuth | SendOutcome::PermanentRedirect => {
                TraceCounters::inc(&counters.rejected_permanent);
                if outcome == SendOutcome::PermanentAuth {
                    TraceCounters::inc(&counters.permanent_auth);
                    shared.set_mode(Mode::Degraded("rejected_auth"));
                } else {
                    TraceCounters::inc(&counters.permanent_redirect);
                    shared.set_mode(Mode::Degraded("rejected_redirect"));
                }
                shared.auth_latched.store(true, Ordering::SeqCst);
                return;
            }
            SendOutcome::PermanentStatus | SendOutcome::PermanentMalformed => {
                TraceCounters::inc(&counters.rejected_permanent);
                if outcome == SendOutcome::PermanentStatus {
                    TraceCounters::inc(&counters.permanent_status);
                } else {
                    TraceCounters::inc(&counters.permanent_malformed);
                }
                return;
            }
            SendOutcome::RetryTimeout | SendOutcome::RetryNetwork | SendOutcome::RetryStatus => {
                let (reason_counter, reason) = match outcome {
                    SendOutcome::RetryTimeout => (&counters.retry_timeout, "timeout"),
                    SendOutcome::RetryNetwork => (&counters.retry_network, "network"),
                    _ => (&counters.retry_status, "unavailable"),
                };
                TraceCounters::inc(reason_counter);
                let stopping = shared.stop.load(Ordering::SeqCst);
                if attempt >= params.max_attempts || stopping {
                    TraceCounters::inc(&counters.degraded);
                    shared.set_mode(Mode::Degraded(reason));
                    return;
                }
                TraceCounters::inc(&counters.retry);
                let wait = jitter(params.backoff_base, attempt);
                // Interruptible backoff: shutdown cuts it short.
                if let Ok(queue) = shared.queue.lock() {
                    let _ = shared
                        .wake
                        .wait_timeout_while(queue, wait, |_| !shared.stop.load(Ordering::SeqCst));
                }
                attempt += 1;
            }
        }
    }
}

/// Required-mode admission: static capabilities + authenticated preflight per pair.
pub fn preflight(config: &TraceConfig, token: &BearerToken) -> Result<(), &'static str> {
    let deadline = Instant::now() + config.request_timeout;
    let caps = client::request(
        config.endpoint,
        "GET",
        "/capabilities",
        None,
        None,
        deadline,
    )
    .map_err(|_| "capabilities_unavailable")?;
    if caps.status != 200 {
        return Err("capabilities_unavailable");
    }
    let value = parse_json(&caps.body).ok_or("capabilities_invalid")?;
    let list: Vec<&str> = value
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if value.get("schema").and_then(Value::as_str) != Some("tracepatrol.capabilities/1")
        || value.get("protocol").and_then(Value::as_str) != Some("trace/1")
        || !list.contains(&"trace.ingest.http.ndjson")
        || !list.contains(&"patrol.profile.v1")
    {
        return Err("capability_missing");
    }
    for pair in &config.pairs {
        let deadline = Instant::now() + config.request_timeout;
        let path = format!(
            "/v1/preflight?project={}&repository={}",
            pair.project, pair.repository
        );
        let response = client::request(
            config.endpoint,
            "GET",
            &path,
            Some(token.as_str()),
            None,
            deadline,
        )
        .map_err(|_| "preflight_unavailable")?;
        match response.status {
            200 => {}
            401 | 403 => return Err("preflight_unauthorized"),
            _ => return Err("preflight_unavailable"),
        }
        let value = parse_json(&response.body).ok_or("preflight_invalid")?;
        if value.get("ready").and_then(Value::as_bool) != Some(true)
            || value.get("profile").and_then(Value::as_str) != Some("patrol.v1")
        {
            return Err("preflight_not_ready");
        }
    }
    Ok(())
}
