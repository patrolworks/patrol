//! Loopback HTTP/1.1 daemon for the Patrol core.
//!
//! The daemon is the only process that opens the SQLite store. Startup order is fixed: refuse
//! root before side effects, open the store (acquires `patrol.lock`), bind a loopback listener,
//! ensure the strict `blind.key` once, generate a fresh `admin.key` (invalidating prior admin proofs),
//! build `AuthService`, then
//! serve explicit HTTP/1.1 routes with bounded headers/body/timeouts and graceful shutdown.
#![forbid(unsafe_code)]

pub mod admin;
mod api;
pub mod blind_key;
pub mod cursor;
mod engine_core;
pub mod events;
pub mod hooks;
pub mod ports;
pub mod projection;
mod server;
pub mod spec;
mod sse;
pub mod trace;
mod wire;
pub mod witness;

pub use blind_key::{BlindKey, BlindKeyError, BLIND_KEY_BYTES, BLIND_KEY_FILENAME, BLIND_KEY_MODE};
pub use engine_core::{EngineCore, EngineError, ProcessOutcome, RecoveryReport, ENGINE_LEASE_MS};
pub use events::CardEvent;
pub use hooks::{EngineCheckpoint, EngineHooks, HookAction, NoopHooks};
pub use server::{
    start, BindAddr, RunningServer, ServerConfig, ServerError, ShutdownOutcome,
    DEFAULT_ADMISSION_TIMEOUT, DEFAULT_BODY_TIMEOUT, DEFAULT_CONNECTION_TIMEOUT,
    DEFAULT_HEADER_READ_TIMEOUT, DEFAULT_SHUTDOWN_GRACE, MAX_BOARD_LIMIT, MAX_BODY_BYTES,
    MAX_CONCURRENT_CONNECTIONS, MAX_HEADERS, MAX_HEADER_BYTES,
};
pub use sse::{
    MAX_CONCURRENT_SSE_CONNECTIONS, MAX_CONCURRENT_SSE_PER_USER, SSE_CHANNEL_CAPACITY,
    SSE_FLUSH_TIMEOUT, SSE_HEARTBEAT_INTERVAL, SSE_REVALIDATION_INTERVAL,
};
