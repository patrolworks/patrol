mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use patrol_server::{start, BindAddr, ServerConfig, ServerError, MAX_BODY_BYTES};
use patrol_store::{Store, StoreConfig, StoreError};
use support::*;

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn startup_order_root_refusal_lock_bind_shutdown_and_rotation() {
    run_async(async {
        let _guard = TEST_LOCK.lock().await;
        // BindAddr only represents loopback literals.
        assert_eq!(BindAddr::parse("127.0.0.1"), Some(BindAddr::LoopbackV4));
        assert_eq!(BindAddr::parse("::1"), Some(BindAddr::LoopbackV6));
        assert_eq!(BindAddr::parse("[::1]"), Some(BindAddr::LoopbackV6));
        for bad in [
            "0.0.0.0",
            "::",
            "127.0.0.2",
            "localhost",
            "10.0.0.1",
            "127.0.0.1:80",
            "",
        ] {
            assert_eq!(BindAddr::parse(bad), None, "{bad}");
        }

        // Root is refused before any side effect: no state dir, no bind, no lock.
        let dir = TestDir::new("startup");
        let state = dir.state();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let mut root_config = ServerConfig::new(&state, occupied_port);
        root_config.euid = 0;
        let error = start(root_config).await.err().expect("root refused");
        assert!(matches!(error, ServerError::RootRefused), "{error:?}");
        assert!(!state.exists(), "root refusal must precede store creation");
        drop(occupied);

        // Root is refused before checking the store lock too.
        let root_state = dir.path.join("root-lock");
        seed_admin(&root_state);
        let held = Store::open(StoreConfig::new(&root_state), 1_700_000_000_000).unwrap();
        let mut root_config = ServerConfig::new(&root_state, 0);
        root_config.euid = 0;
        let error = start(root_config).await.err().expect("root refused");
        assert!(matches!(error, ServerError::RootRefused), "{error:?}");
        drop(held);
        assert!(!root_state.join("admin.key").exists());

        // Bind failure happens after Store::open (so the lock is acquired then released) and
        // before AdminKey generation (so admin.key is never created).
        seed_admin(&state);
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let bind_error = start(ServerConfig::new(&state, busy_port))
            .await
            .err()
            .expect("occupied port must fail");
        assert!(matches!(bind_error, ServerError::Bind(_)), "{bind_error:?}");
        assert!(
            !state.join("admin.key").exists(),
            "bind failure must precede admin.key"
        );
        assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());

        // Normal start: lock acquired, key generated, second daemon refused with Locked.
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        assert!(addr.ip().is_loopback());
        assert!(addr.port() != 0);
        let key_before = std::fs::read(state.join("admin.key")).unwrap();
        assert_eq!(key_before.len(), 32);
        let key_meta = std::fs::symlink_metadata(state.join("admin.key")).unwrap();
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
        let second = start(ServerConfig::new(&state, 0))
            .await
            .err()
            .expect("second daemon refused");
        assert!(
            matches!(second, ServerError::Store(StoreError::Locked)),
            "{second:?}"
        );
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "first daemon still serves");

        // Graceful shutdown releases patrol.lock and stops accepting.
        let port = addr.port();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err());

        // A later bind failure leaves the existing admin.key untouched and releases the lock.
        let busy2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let bind_error = start(ServerConfig::new(
            &state,
            busy2.local_addr().unwrap().port(),
        ))
        .await
        .err()
        .expect("occupied port must fail");
        assert!(matches!(bind_error, ServerError::Bind(_)));
        assert_eq!(std::fs::read(state.join("admin.key")).unwrap(), key_before);
        assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());

        // Restart generates a fresh admin key.
        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let key_after = std::fs::read(state.join("admin.key")).unwrap();
        assert_ne!(key_before, key_after, "admin.key must rotate every start");
        assert_eq!(
            request(server2.local_addr(), "GET", "/api/health", &[], None).status,
            200
        );
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());
        let _ = port;
    });
}

#[test]
fn ipv6_loopback_bind_and_host_validation() {
    run_async(async {
        let _guard = TEST_LOCK.lock().await;
        let dir = TestDir::new("ipv6");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.bind = BindAddr::LoopbackV6;
        match start(config).await {
            Ok(server) => {
                let addr = server.local_addr();
                assert!(addr.is_ipv6());
                assert_eq!(server.url(), format!("http://[::1]:{}", addr.port()));
                let host = format!("[::1]:{}", addr.port());
                let health =
                    request_with_host(addr, "GET", "/api/health", Some(host.as_str()), &[], None);
                assert_eq!(health.status, 200, "{}", health.body_text());
                let wrong =
                    request_with_host(addr, "GET", "/api/health", Some("127.0.0.1:1"), &[], None);
                assert_eq!(wrong.status, 403);
                assert_eq!(
                    server.shutdown().await,
                    patrol_server::ShutdownOutcome::Graceful
                );
            }
            Err(error) => {
                // Environments without IPv6 loopback skip the bind assertion but never fake success.
                eprintln!("skipping IPv6 loopback bind assertion: {error}");
            }
        }
    });
}

fn read_first_line(reader: impl Read + Send + 'static) -> mpsc::Receiver<std::io::Result<String>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        let result = buf.read_line(&mut line).map(|_| line);
        let _ = sender.send(result);
    });
    receiver
}

#[test]
fn server_binary_flags_ready_line_sigterm_and_no_secret_logs() {
    let _guard = TEST_LOCK.blocking_lock();
    let dir = TestDir::new("binary");
    let state = dir.state();
    seed_admin(&state);

    // Non-loopback bind flag is refused by CLI parsing before touching state or binding.
    let fresh_state = dir.path.join("fresh-bind-state");
    let output = Command::new(env!("CARGO_BIN_EXE_patrol-server"))
        .args([
            "--state-dir",
            fresh_state.to_str().unwrap(),
            "--port",
            "0",
            "--bind",
            "0.0.0.0",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!fresh_state.exists());
    assert!(!String::from_utf8_lossy(&output.stderr).is_empty());

    // Normal binary start: ready line has only loopback URL, no secrets/path.
    let mut child = Command::new(env!("CARGO_BIN_EXE_patrol-server"))
        .args(["--state-dir", state.to_str().unwrap(), "--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let line_rx = read_first_line(stdout);
    let stderr_rx = read_first_line(stderr);
    let line = line_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("ready line timeout")
        .expect("read ready line");
    assert!(
        line.starts_with("patrol-server listening on http://127.0.0.1:"),
        "{line}"
    );
    let port: u16 = line
        .trim()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .expect("port in ready line");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let health = request(addr, "GET", "/api/health", &[], None);
    assert_eq!(health.status, 200, "{}", health.body_text());
    let key_bytes = std::fs::read(state.join("admin.key")).unwrap();
    let key_hex: String = key_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(!line.contains(&key_hex));
    assert!(!line.contains(&state.to_string_lossy().to_string()));
    assert!(!line.contains("patrol_pat_"));
    // stderr should stay empty on clean startup (no secret logs); it may be blocked on read, so
    // only assert no immediate line when available.
    if let Ok(Ok(err_line)) = stderr_rx.recv_timeout(Duration::from_millis(100)) {
        assert!(err_line.trim().is_empty(), "unexpected stderr: {err_line}");
    }

    // SIGTERM triggers graceful shutdown and releases the lock.
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(kill_status.success());
    let status = child.wait().expect("wait server");
    assert!(status.success(), "graceful SIGTERM exit: {status:?}");
    assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err());
}

fn raw_with_partial_body(
    addr: std::net::SocketAddr,
    prefix: &str,
    partial: &[u8],
    read_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(read_timeout))?;
    stream.write_all(prefix.as_bytes())?;
    stream.write_all(partial)?;
    stream.flush()?;
    let mut out = Vec::new();
    let mut buffer = [0u8; 2048];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buffer[..n]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(out)
}

#[test]
fn body_limit_headers_timeouts_and_real_slow_connection() {
    run_async(async {
        let _guard = TEST_LOCK.lock().await;
        let dir = TestDir::new("limits");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.header_read_timeout = Duration::from_millis(300);
        config.body_timeout = Duration::from_millis(300);
        config.connection_timeout = Duration::from_secs(2);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let auth = format!("Bearer {admin_pat}");

        // >64 KiB rejected with 413 and no card/body parsed.
        let huge = "x".repeat(MAX_BODY_BYTES + 1024);
        let response = request(
            addr,
            "POST",
            "/api/cards",
            &[("Authorization", auth.as_str())],
            Some(&huge),
        );
        assert_eq!(response.status, 413, "{}", response.body_text());
        assert_eq!(response.json()["error"]["code"], "payload_too_large");
        // Exactly 64 KiB reaches JSON parsing (400 invalid JSON, not 413).
        let boundary_body = "y".repeat(MAX_BODY_BYTES);
        let boundary = request(
            addr,
            "POST",
            "/api/cards",
            &[("Authorization", auth.as_str())],
            Some(&boundary_body),
        );
        assert_eq!(boundary.status, 400, "{}", boundary.body_text());

        // Too many headers and oversized header line are rejected (431/400 or connection close).
        let mut many_headers =
            format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for index in 0..80 {
            many_headers.push_str(&format!("X-Test-{index}: value\r\n"));
        }
        many_headers.push_str("\r\n");
        let bytes = raw_http(addr, many_headers.as_bytes()).unwrap_or_default();
        if !bytes.is_empty() {
            let parsed = parse_http_response(&bytes);
            assert_ne!(parsed.status, 200, "too many headers accepted");
            assert!(
                matches!(parsed.status, 400 | 403 | 431),
                "{}",
                parsed.status
            );
        }
        let big_header = format!(
            "GET /api/health HTTP/1.1\r\nHost: {host}\r\nX-Big: {}\r\nConnection: close\r\n\r\n",
            "a".repeat(20_000)
        );
        let bytes = raw_http(addr, big_header.as_bytes()).unwrap_or_default();
        if !bytes.is_empty() {
            let parsed = parse_http_response(&bytes);
            assert_ne!(parsed.status, 200, "oversized header accepted");
            assert!(
                matches!(parsed.status, 400 | 403 | 431),
                "{}",
                parsed.status
            );
        }

        // Real slow header connection: timer closes it after header_read_timeout (~300ms).
        let start = Instant::now();
        {
            let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .write_all(format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\n").as_bytes())
                .unwrap();
            stream.flush().unwrap();
            let mut buffer = [0u8; 256];
            let result = stream.read(&mut buffer);
            assert!(
                matches!(result, Ok(0) | Err(_)),
                "slow header connection must close, got {result:?}"
            );
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(150),
            "closed too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "header timeout too slow: {elapsed:?}"
        );

        // Real slow body: headers sent with Content-Length, partial body stalls -> 408 timeout.
        let start = Instant::now();
        let prefix = format!(
            "POST /api/cards HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
        );
        let bytes =
            raw_with_partial_body(addr, &prefix, b"{\"a\":", Duration::from_secs(3)).unwrap();
        let elapsed = start.elapsed();
        assert!(!bytes.is_empty(), "expected 408 response for stalled body");
        let response = parse_http_response(&bytes);
        assert_eq!(response.status, 408, "{}", response.body_text());
        assert_eq!(response.json()["error"]["code"], "timeout");
        assert!(elapsed >= Duration::from_millis(150), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");

        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn connection_deadline_closes_stalled_client() {
    run_async(async {
        let _guard = TEST_LOCK.lock().await;
        let dir = TestDir::new("conn-deadline");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.header_read_timeout = Duration::from_secs(10);
        config.connection_timeout = Duration::from_millis(150);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let start = Instant::now();
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buffer = [0u8; 64];
        let result = stream.read(&mut buffer);
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "stalled connection must close: {result:?}"
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(80), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

fn read_http_response_from_stream(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut data = Vec::new();
    let mut buffer = [0u8; 1024];
    let mut expected = None;
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buffer[..n]);
                if expected.is_none() {
                    if let Some(pos) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok());
                        if let Some(length) = length {
                            expected = Some(pos + 4 + length);
                        }
                    }
                }
                if let Some(total) = expected {
                    if data.len() >= total {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    data
}

#[test]
fn graceful_shutdown_closes_idle_keepalive_and_releases_lock() {
    run_async(async {
        let dir = TestDir::new("graceful-shutdown");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.header_read_timeout = Duration::from_secs(10);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let request =
            format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let response = read_http_response_from_stream(&mut stream);
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{:?}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        assert!(Store::open(StoreConfig::new(&state), 1_700_000_000_000).is_ok());
        let mut byte = [0u8; 1];
        let result = stream.read(&mut byte);
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "keep-alive connection should close after shutdown: {result:?}"
        );
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err());
    });
}
