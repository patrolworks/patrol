//! R6.3.2 `trace/1` exporter (`patrol.v1` profile) to a loopback trace receiver.
//!
//! Source: only `card_events` rows with `visibility='public'` from the R2.2.1 choke point, as
//! immutable projections captured by the store inside the same `WriteTxn` and handed off after
//! `COMMIT` (see `patrol_store::Store::install_public_event_tap`). Best effort by default:
//! export problems never change a decision, transaction or exit code. Only `required=true`
//! refuses work, and only at the real admission of start/retry, before any transaction.

pub mod client;
pub mod config;
pub mod dto;
pub mod exporter;
pub mod key;
pub mod secret_file;

use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use patrol_store::{PublicEventCapture, Store};
use serde_json::{json, Map, Value};

pub use config::{load_config, BearerToken, TraceConfig, TraceConfigError, TRACE_CONFIG_FILENAME};
pub use exporter::{Exporter, Mode, TraceCounters};
pub use key::{TraceKey, TraceKeyError, TraceKeyStatus, TRACE_KEY_FILENAME};

/// Capacity (in batches; one batch per committed transaction) of the store → intake channel.
pub const TAP_CHANNEL_BATCHES: usize = 256;

/// Overall export state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceState {
    /// No `trace_export.json`: nothing is captured or attempted.
    Unconfigured,
    /// Configured but not exporting (`enabled=false`, or the key is missing/invalid).
    Disabled(&'static str),
    /// Exporting (see [`Mode`] for degraded).
    Enabled,
}

/// Refusal returned by required-mode admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRefusal(pub &'static str);

/// Process-wide trace runtime held by the daemon state.
pub struct TraceRuntime {
    state: TraceState,
    config: Option<TraceConfig>,
    token: Option<Arc<BearerToken>>,
    counters: Arc<TraceCounters>,
    exporter: Mutex<Option<Exporter>>,
    disabled_intake: Mutex<Option<std::thread::JoinHandle<()>>>,
    disabled_stop: Arc<std::sync::atomic::AtomicBool>,
    preflight_ok_at: Mutex<Option<Instant>>,
}

impl TraceRuntime {
    /// Runtime with no configuration (tests / unconfigured daemons).
    pub fn unconfigured() -> Self {
        Self {
            state: TraceState::Unconfigured,
            config: None,
            token: None,
            counters: Arc::new(TraceCounters::default()),
            exporter: Mutex::new(None),
            disabled_intake: Mutex::new(None),
            disabled_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            preflight_ok_at: Mutex::new(None),
        }
    }

    /// Build from the state directory: absent config → unconfigured; invalid config or token
    /// file → `Err` (the daemon refuses to start); missing/invalid key → disabled (never
    /// regenerated). Installs the store tap when configured.
    pub fn start(store: &Store, uid: u32) -> Result<Self, TraceConfigError> {
        let Some(config) = load_config(store.state_dir(), uid)? else {
            return Ok(Self::unconfigured());
        };
        let token = if config.enabled {
            Some(Arc::new(BearerToken::load(&config.token_file, uid)?))
        } else {
            None
        };
        let mut runtime = Self::unconfigured();
        runtime.config = Some(config.clone());
        runtime.token = token.clone();
        let (tx, rx) = sync_channel::<Vec<PublicEventCapture>>(TAP_CHANNEL_BATCHES);
        let disabled_reason = if !config.enabled {
            Some("config_disabled")
        } else {
            match TraceKey::load(store.state_dir(), uid) {
                Ok(key) => {
                    let exporter = Exporter::start(
                        &config,
                        Arc::new(key),
                        token.clone().expect("token loaded when enabled"),
                        Arc::clone(&runtime.counters),
                        rx,
                    )
                    .map_err(|_| TraceConfigError::Limits)?;
                    *runtime.exporter.lock().expect("fresh mutex") = Some(exporter);
                    runtime.state = TraceState::Enabled;
                    store.install_public_event_tap(tx);
                    return Ok(runtime);
                }
                Err(TraceKeyError::Missing) => Some("key_missing"),
                Err(TraceKeyError::Corrupt) => Some("key_corrupt"),
                Err(_) => Some("key_invalid"),
            }
        };
        // Disabled: count public events as `disabled` without building DTOs or any network.
        let reason = disabled_reason.unwrap_or("disabled");
        runtime.state = TraceState::Disabled(reason);
        let counters = Arc::clone(&runtime.counters);
        let stop = Arc::clone(&runtime.disabled_stop);
        let handle = std::thread::Builder::new()
            .name("patrol-trace-disabled".to_string())
            .spawn(move || loop {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                match rx.recv_timeout(std::time::Duration::from_millis(20)) {
                    Ok(batch) => {
                        counters
                            .disabled
                            .fetch_add(batch.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                }
            })
            .map_err(|_| TraceConfigError::Limits)?;
        *runtime.disabled_intake.lock().expect("fresh mutex") = Some(handle);
        store.install_public_event_tap(tx);
        Ok(runtime)
    }

    pub fn state(&self) -> TraceState {
        self.state
    }

    pub fn counters(&self) -> &Arc<TraceCounters> {
        &self.counters
    }

    pub fn required(&self) -> bool {
        self.config.as_ref().is_some_and(|c| c.required)
    }

    /// Required-mode admission for real dispatch/start/retry, never per post-commit event and
    /// never inside a `WriteTxn`. `required=false` (default) always admits.
    pub fn admit(&self) -> Result<(), TraceRefusal> {
        let Some(config) = self.config.as_ref().filter(|c| c.required) else {
            return Ok(());
        };
        let refuse = |reason: &'static str| {
            TraceCounters::inc(&self.counters.admission_refused);
            Err(TraceRefusal(reason))
        };
        match self.state {
            TraceState::Enabled => {}
            TraceState::Disabled(reason) => return refuse(reason),
            TraceState::Unconfigured => return refuse("unconfigured"),
        }
        if let Ok(guard) = self.preflight_ok_at.lock() {
            if guard.is_some_and(|at| at.elapsed() < config.preflight_ttl) {
                return Ok(());
            }
        }
        let Some(token) = self.token.as_ref() else {
            return refuse("token_unavailable");
        };
        match exporter::preflight(config, token) {
            Ok(()) => {
                if let Ok(mut guard) = self.preflight_ok_at.lock() {
                    *guard = Some(Instant::now());
                }
                Ok(())
            }
            Err(reason) => {
                if let Ok(mut guard) = self.preflight_ok_at.lock() {
                    *guard = None;
                }
                refuse(reason)
            }
        }
    }

    /// Safe stats JSON (counts and fixed labels only).
    pub fn stats_json(&self, store_dropped: u64) -> Value {
        let (state, reason) = match self.state {
            TraceState::Unconfigured => ("unconfigured", None),
            TraceState::Disabled(reason) => ("disabled", Some(reason)),
            TraceState::Enabled => {
                let mode = self
                    .exporter
                    .lock()
                    .ok()
                    .and_then(|guard| guard.as_ref().map(|e| e.shared.mode()));
                match mode {
                    Some(Mode::Degraded(reason)) => ("degraded", Some(reason)),
                    _ => ("active", None),
                }
            }
        };
        let (queued_events, queued_bytes) = self
            .exporter
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|e| e.shared.queue_len()))
            .unwrap_or((0, 0));
        let mut counters = Map::new();
        for (name, value) in self.counters.snapshot() {
            counters.insert(name.to_string(), json!(value));
        }
        counters.insert("dropped_handoff".to_string(), json!(store_dropped));
        json!({
            "schema": "patrol.trace_export_stats/1",
            "state": state,
            "reason": reason,
            "required": self.required(),
            "queue": {"events": queued_events, "bytes": queued_bytes},
            "counters": Value::Object(counters),
        })
    }

    /// Stop intake/sender (drain bounded by the shutdown deadline). Holds no store handle, so it
    /// never delays `patrol.lock` release.
    pub fn shutdown(&self, deadline: Instant) -> bool {
        self.disabled_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut joined = true;
        if let Ok(mut guard) = self.exporter.lock() {
            if let Some(mut exporter) = guard.take() {
                joined &= exporter.stop(deadline);
            }
        }
        if let Ok(mut guard) = self.disabled_intake.lock() {
            if let Some(handle) = guard.take() {
                while !handle.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                joined &= handle.is_finished() && handle.join().is_ok();
            }
        }
        joined
    }
}
