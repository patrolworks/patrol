//! Loopback HTTP/1.1 daemon for the Patrol core.
//!
//! The daemon is the only process that opens the SQLite store. Startup order is fixed: refuse
//! root before side effects, open the store (acquires `patrol.lock`), bind a loopback listener,
//! generate a fresh `admin.key` (invalidating prior admin proofs), build `AuthService`, then
//! serve explicit HTTP/1.1 routes with bounded headers/body/timeouts and graceful shutdown.
#![forbid(unsafe_code)]

pub mod admin;
mod api;
mod server;
mod wire;

pub use server::{
    start, BindAddr, RunningServer, ServerConfig, ServerError, DEFAULT_ADMISSION_TIMEOUT,
    DEFAULT_BODY_TIMEOUT, DEFAULT_CONNECTION_TIMEOUT, DEFAULT_HEADER_READ_TIMEOUT, MAX_BOARD_LIMIT,
    MAX_BODY_BYTES, MAX_CONCURRENT_CONNECTIONS, MAX_HEADERS, MAX_HEADER_BYTES,
};
