//! R2.6: graceful shutdown must release `patrol.lock` before it resolves, and must never claim
//! "graceful" while admitted work (blocking job, SSE stream, engine step) is still alive.
//!
//! The barrier is a deterministic hook invoked **inside** the blocking store job: the test parks a
//! job, observes that shutdown is still pending, releases it and only then reopens the store. No
//! sleeps are used as the lock oracle.

mod support;

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use patrol_server::{start, ServerConfig, ShutdownOutcome};
use patrol_store::{Store, StoreConfig, StoreError};
use support::*;

/// Deterministic barrier plugged into `ServerConfig::store_job_hook`.
#[derive(Clone)]
struct Barrier {
    entered: Arc<Mutex<usize>>,
    entered_cv: Arc<Condvar>,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Barrier {
    fn new() -> Self {
        Self {
            entered: Arc::new(Mutex::new(0)),
            entered_cv: Arc::new(Condvar::new()),
            released: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn hook(&self) -> Arc<dyn Fn() + Send + Sync> {
        let entered = Arc::clone(&self.entered);
        let entered_cv = Arc::clone(&self.entered_cv);
        let released = Arc::clone(&self.released);
        Arc::new(move || {
            let ordinal = {
                let mut count = entered.lock().unwrap();
                *count += 1;
                entered_cv.notify_all();
                *count
            };
            // Only the first admitted store job parks; follow-up requests (keepalive probes/late
            // requests) must not deadlock the test behind the same barrier.
            if ordinal != 1 {
                return;
            }
            let (lock, condvar) = &*released;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = condvar.wait(open).unwrap();
            }
        })
    }

    fn guard(&self) -> BarrierGuard {
        BarrierGuard {
            released: Arc::clone(&self.released),
        }
    }

    fn wait_entered(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut entered = self.entered.lock().unwrap();
        while *entered < count {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "blocking job never reached the barrier"
            );
            let (next, _) = self
                .entered_cv
                .wait_timeout(entered, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            entered = next;
        }
    }

    fn release(&self) {
        let (lock, condvar) = &*self.released;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
}

/// Releases a parked blocking job even when a test assertion panics, so the Tokio runtime can
/// never hang forever waiting for an unreleased `spawn_blocking` task.
struct BarrierGuard {
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for BarrierGuard {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.released;
        *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
        condvar.notify_all();
    }
}

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn reopen(state: &std::path::Path) -> Result<Store, StoreError> {
    Store::open(StoreConfig::new(state), 1_700_000_000_000)
}

fn read_response_with_timeout(stream: &mut TcpStream, timeout: Duration) -> String {
    stream.set_read_timeout(Some(timeout)).unwrap();
    let mut data = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match std::io::Read::read(stream, &mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                data.extend_from_slice(&chunk[..read]);
                if data.windows(4).any(|window| window == b"\r\n\r\n") {
                    // Give the body a brief bounded chance to arrive as well.
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                    if let Ok(read) = std::io::Read::read(stream, &mut chunk) {
                        data.extend_from_slice(&chunk[..read]);
                    }
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&data).to_string()
}

#[test]
fn shutdown_releases_lock_and_reopens_immediately_50_loops() {
    run_async(async {
        let dir = TestDir::new("r26-loop");
        let state = dir.state();
        seed_admin(&state);
        // 50 start/stop cycles re-opening the store right after shutdown resolves. Before the fix
        // the reopen raced with a still-running blocking job or connection task and hit `Locked`.
        for round in 0..50 {
            let server = start(ServerConfig::new(&state, 0)).await.expect("start");
            let addr = server.local_addr();
            let response =
                tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None))
                    .await
                    .unwrap();
            assert_eq!(response.status, 200, "round {round}");
            let outcome = server.shutdown().await;
            assert_eq!(outcome, ShutdownOutcome::Graceful, "round {round}");
            let probe = state.clone();
            let reopened = tokio::task::spawn_blocking(move || reopen(&probe).map(drop))
                .await
                .unwrap();
            reopened.unwrap_or_else(|error| panic!("round {round}: {error:?}"));
        }
    });
}

#[test]
fn shutdown_waits_for_admitted_store_job_before_releasing_lock() {
    run_async(async {
        let dir = TestDir::new("r26-barrier");
        let state = dir.state();
        seed_admin(&state);
        let barrier = Barrier::new();
        let _barrier_guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.store_job_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let client =
            tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None));
        barrier.wait_entered(1);
        // The job is parked inside the blocking closure holding an Arc<Store>: the lock is still
        // held and shutdown must not resolve yet.
        assert!(matches!(reopen(&state), Err(StoreError::Locked)));
        let mut shutdown = tokio::spawn(async move { server.shutdown().await });
        // Park the job past the 2 s connection flush bound: the connection task is aborted, but
        // the admitted blocking job still holds the store and the gate must keep shutdown pending
        // (not rely on the socket/drain alone and not release the lock).
        assert!(
            tokio::time::timeout(Duration::from_millis(2_200), &mut shutdown)
                .await
                .is_err(),
            "shutdown returned while an admitted job still held the store"
        );
        assert!(matches!(reopen(&state), Err(StoreError::Locked)));
        barrier.release();
        let _ = client.await;
        let outcome = shutdown.await.expect("shutdown task");
        assert_eq!(outcome, ShutdownOutcome::Graceful);
        reopen(&state).expect("graceful shutdown must release patrol.lock immediately");
    });
}

#[test]
fn shutdown_reports_pending_when_grace_expires_and_never_claims_graceful() {
    let dir = TestDir::new("r26-pending");
    let state = dir.state();
    seed_admin(&state);
    run_async(async {
        let barrier = Barrier::new();
        let _barrier_guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.store_job_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let client =
            tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None));
        barrier.wait_entered(1);
        let outcome = server.shutdown_with_grace(Duration::from_millis(250)).await;
        assert_eq!(outcome, ShutdownOutcome::Pending, "must not claim graceful");
        assert!(!outcome.is_graceful());
        // Honest contract: the lock may still be held while the job runs.
        assert!(matches!(reopen(&state), Err(StoreError::Locked)));
        barrier.release();
        let _ = client.await;
    });
    // Dropping the runtime after the future returns waits for the admitted blocking job; only
    // then is the lock guaranteed free (no lockfile polling/sleep oracle).
    reopen(&state).expect("lock released after the admitted job completes");
}

#[test]
fn shutdown_closes_open_sse_stream_and_releases_lock() {
    run_async(async {
        let dir = TestDir::new("r26-sse");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let (cookie, _csrf, login) =
            tokio::task::spawn_blocking(move || web_login(addr, "admin", "admin-password-123"))
                .await
                .unwrap();
        assert_eq!(login.status, 200, "{}", login.body_text());
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let raw = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\n\r\n",
            addr.port()
        );
        stream.write_all(raw.as_bytes()).unwrap();
        stream.flush().unwrap();
        // Wait for the response headers so the SSE handler is definitely streaming.
        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        while !header.ends_with(b"\r\n\r\n") {
            match std::io::Read::read(&mut stream, &mut byte) {
                Ok(0) => panic!("stream closed before headers"),
                Ok(_) => header.push(byte[0]),
                Err(error) => panic!("read error: {error}"),
            }
            assert!(header.len() < 64 * 1024, "header overflow");
        }
        assert!(
            header.starts_with(b"HTTP/1.1 200"),
            "{:?}",
            String::from_utf8_lossy(&header)
        );
        let outcome = server.shutdown().await;
        assert_eq!(outcome, ShutdownOutcome::Graceful);
        reopen(&state).expect("SSE shutdown must release patrol.lock immediately");
        let mut sink = [0u8; 64];
        let _ = std::io::Read::read(&mut stream, &mut sink);
    });
}

#[test]
fn shutdown_refuses_new_work_while_draining() {
    run_async(async {
        let dir = TestDir::new("r26-refuse");
        let state = dir.state();
        seed_admin(&state);
        let barrier = Barrier::new();
        let _barrier_guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.store_job_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let client =
            tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None));
        barrier.wait_entered(1);
        let host = format!("127.0.0.1:{}", addr.port());
        // Two connections already accepted with an incomplete body: the handler will run only
        // after we finish the body (after the shutdown gate closed), so the refusal is served
        // by the gate/route closed check with an exact 503 instead of a socket-close race.
        let mut late_http = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        late_http
            .write_all(
                format!(
                    "POST /api/cards HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut late_sse = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        late_sse
            .write_all(
                format!(
                    "GET /api/events HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        // Let the server accept both connections and enter the body-collection await before the
        // gate closes; this is connection setup, not a lock oracle.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut shutdown = Box::pin(async move { server.shutdown().await });
        tokio::select! {
            biased;
            result = &mut shutdown => panic!("shutdown finished with parked health job: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        late_http.write_all(b"{}").unwrap();
        late_sse.write_all(b"{}").unwrap();
        let http_response = read_response_with_timeout(&mut late_http, Duration::from_secs(3));
        assert!(
            http_response.starts_with("HTTP/1.1 503") && http_response.contains("shutting_down"),
            "late HTTP request must be refused with exact 503 shutting_down: {http_response:?}"
        );
        let sse_response = read_response_with_timeout(&mut late_sse, Duration::from_secs(3));
        assert!(
            sse_response.starts_with("HTTP/1.1 503") && sse_response.contains("shutting_down"),
            "late SSE request must be refused with exact 503 shutting_down: {sse_response:?}"
        );
        barrier.release();
        assert_eq!(client.await.unwrap().status, 200);
        assert_eq!(shutdown.await, ShutdownOutcome::Graceful);
        reopen(&state).expect("shutdown after refuse must release patrol.lock immediately");
    });
}

#[test]
fn shutdown_releases_lock_with_idle_keepalive_connection() {
    run_async(async {
        let dir = TestDir::new("r26-keepalive");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.header_read_timeout = Duration::from_secs(10);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let head = format!(
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n",
            addr.port()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut buffer = [0u8; 1024];
        let read = std::io::Read::read(&mut stream, &mut buffer).unwrap();
        assert!(read > 0, "health response");
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
        reopen(&state).expect("keepalive shutdown must release patrol.lock immediately");
    });
}

#[test]
fn drop_without_shutdown_does_not_hang_and_releases_lock() {
    let dir = TestDir::new("r26-drop");
    let state = dir.state();
    seed_admin(&state);
    run_async(async {
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let response =
            tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None))
                .await
                .unwrap();
        assert_eq!(response.status, 200);
        let started = Instant::now();
        drop(server);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "Drop must stay bounded"
        );
    });
    reopen(&state).expect("dropping the server/runtime must release patrol.lock");
}

#[test]
fn sequential_shutdowns_after_requests_never_leak_the_lock() {
    run_async(async {
        let dir = TestDir::new("r26-sequential");
        let state = dir.state();
        seed_default_users(&state);
        for round in 0..10 {
            let server = start(ServerConfig::new(&state, 0)).await.unwrap();
            let addr = server.local_addr();
            let (board, login) = tokio::task::spawn_blocking(move || {
                let health = request(addr, "GET", "/api/health", &[], None);
                let _board = request(addr, "GET", "/api/board", &[], None);
                let (_cookie, _csrf, login) = web_login(addr, "admin", "admin-password-123");
                (health, login)
            })
            .await
            .unwrap();
            assert_eq!(board.status, 200, "round {round}");
            assert_eq!(login.status, 200, "round {round}: {}", login.body_text());
            assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
            reopen(&state).expect("sequential shutdown must release patrol.lock immediately");
        }
    });
}

fn spawn_daemon(state: &std::path::Path) -> (Child, u16) {
    let binary = env!("CARGO_BIN_EXE_patrol-server");
    let mut child = Command::new(binary)
        .arg("--state-dir")
        .arg(state)
        .arg("--port")
        .arg("0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn patrol-server");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let port = loop {
        line.clear();
        reader.read_line(&mut line).expect("read banner");
        assert!(!line.is_empty(), "daemon exited before printing the banner");
        if line.starts_with("patrol-server listening on ") {
            break line
                .trim_end()
                .rsplit(':')
                .next()
                .and_then(|value| value.parse::<u16>().ok())
                .expect("port in banner");
        }
    };
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).is_ok_and(|read| read > 0) {
            sink.clear();
        }
    });
    (child, port)
}

fn signal_and_wait(child: &mut Child, signal: rustix::process::Signal) {
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(child.id() as i32).expect("child pid"),
        signal,
    )
    .expect("send signal");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait().expect("wait child") {
            Some(status) => {
                assert!(status.success(), "daemon exited with {status:?}");
                return;
            }
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            None => panic!("daemon did not exit after {signal:?}"),
        }
    }
}

#[test]
fn real_sigterm_shutdown_releases_lock() {
    let dir = TestDir::new("r26-sigterm");
    let state = dir.state();
    seed_admin(&state);
    let (mut child, port) = spawn_daemon(&state);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    assert_eq!(request(addr, "GET", "/api/health", &[], None).status, 200);
    assert!(matches!(reopen(&state), Err(StoreError::Locked)));
    signal_and_wait(&mut child, rustix::process::Signal::TERM);
    reopen(&state).expect("SIGTERM shutdown must release patrol.lock");
}

#[test]
fn real_sigint_shutdown_releases_lock() {
    let dir = TestDir::new("r26-sigint");
    let state = dir.state();
    seed_admin(&state);
    let (mut child, port) = spawn_daemon(&state);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    assert_eq!(request(addr, "GET", "/api/health", &[], None).status, 200);
    signal_and_wait(&mut child, rustix::process::Signal::INT);
    reopen(&state).expect("SIGINT shutdown must release patrol.lock");
}

#[test]
fn invalid_max_readers_is_rejected_and_config_grace_bounds_shutdown() {
    let dir = TestDir::new("r26-config");
    let state = dir.state();
    seed_admin(&state);
    run_async(async {
        let mut invalid = ServerConfig::new(&state, 0);
        invalid.max_readers = 0;
        assert!(matches!(
            start(invalid).await,
            Err(patrol_server::ServerError::Store(
                patrol_store::StoreError::InvalidConfig(_)
            ))
        ));
        let barrier = Barrier::new();
        let _guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.shutdown_grace = Duration::from_millis(150);
        config.store_job_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let client =
            tokio::task::spawn_blocking(move || request(addr, "GET", "/api/health", &[], None));
        barrier.wait_entered(1);
        let started = Instant::now();
        let outcome = server.shutdown().await;
        assert_eq!(outcome, ShutdownOutcome::Pending);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "shutdown() must use config.shutdown_grace, not the 10 s default"
        );
        barrier.release();
        let _ = client.await;
    });
    reopen(&state).expect("after pending job completes the lock must be free");
}

#[test]
fn shutdown_waits_for_non_health_admitted_job_with_permit_and_gate() {
    run_async(async {
        let dir = TestDir::new("r26-nonhealth");
        let state = dir.state();
        seed_admin(&state);
        let barrier = Barrier::new();
        let _guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.store_job_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let client = tokio::task::spawn_blocking(move || {
            request(addr, "POST", "/api/cards", &[], Some("{}"))
        });
        barrier.wait_entered(1);
        assert!(matches!(reopen(&state), Err(StoreError::Locked)));
        let mut shutdown = tokio::spawn(async move { server.shutdown().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut shutdown)
                .await
                .is_err(),
            "shutdown returned while a non-health admitted job still held the store"
        );
        barrier.release();
        let response = client.await.unwrap();
        assert!(
            response.status == 401 || response.status == 403,
            "unauthenticated POST must be rejected after the job resumes: {}",
            response.status
        );
        assert_eq!(shutdown.await.unwrap(), ShutdownOutcome::Graceful);
        reopen(&state).expect("non-health graceful shutdown must release patrol.lock immediately");
    });
}

#[test]
fn shutdown_waits_for_parked_sse_stream_guard_and_releases_lock() {
    run_async(async {
        let dir = TestDir::new("r26-sse-parked");
        let state = dir.state();
        seed_default_users(&state);
        let barrier = Barrier::new();
        let _guard = barrier.guard();
        let mut config = ServerConfig::new(&state, 0);
        config.sse_stream_hook = Some(barrier.hook());
        let server = start(config).await.expect("start");
        let addr = server.local_addr();
        let (cookie, _csrf, login) =
            tokio::task::spawn_blocking(move || web_login(addr, "admin", "admin-password-123"))
                .await
                .unwrap();
        assert_eq!(login.status, 200, "{}", login.body_text());
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let raw = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\n\r\n",
            addr.port()
        );
        stream.write_all(raw.as_bytes()).unwrap();
        let mut byte = [0u8; 1];
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            match std::io::Read::read(&mut stream, &mut byte) {
                Ok(0) => panic!("stream closed before headers"),
                Ok(_) => header.push(byte[0]),
                Err(error) => panic!("read header: {error}"),
            }
        }
        assert!(
            header.starts_with(b"HTTP/1.1 200"),
            "{:?}",
            String::from_utf8_lossy(&header)
        );
        barrier.wait_entered(1);
        let mut shutdown = tokio::spawn(async move { server.shutdown().await });
        // Hold past the 2 s connection flush: the connection task is aborted, so only the
        // tracked stream guard can keep shutdown pending until the stream task exits.
        assert!(
            tokio::time::timeout(Duration::from_millis(2_200), &mut shutdown)
                .await
                .is_err(),
            "shutdown returned while a parked SSE stream guard still held AppState"
        );
        barrier.release();
        assert_eq!(shutdown.await.unwrap(), ShutdownOutcome::Graceful);
        reopen(&state).expect("parked SSE graceful shutdown must release patrol.lock immediately");
    });
}
