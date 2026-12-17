mod support;

use std::io::Read;
use std::net::TcpStream;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use patrol_server::{start, ServerConfig, MAX_CONCURRENT_CONNECTIONS};
use patrol_store::{Store, StoreConfig};
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn bearer(pat: &str) -> String {
    format!("Bearer {pat}")
}

fn get_board(addr: std::net::SocketAddr, pat: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "GET",
        "/api/board?repo=repo&limit=10",
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

fn add_card(addr: std::net::SocketAddr, pat: &str, body: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "POST",
        "/api/cards",
        &[("Authorization", auth.as_str())],
        Some(body),
    )
}

#[test]
fn concurrent_board_reads_and_identical_adds_never_503() {
    run_async(async {
        let dir = TestDir::new("stress-burst");
        let state = dir.state();
        seed_admin(&state);
        let config = ServerConfig::new(&state, 0);
        assert_eq!(config.max_readers, 4);
        assert_eq!(config.max_connections, MAX_CONCURRENT_CONNECTIONS);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let pat = pat_for(addr, "admin", "admin-password-123");

        // 32 concurrent reads (barrier-started, no sleeps): all 200 despite max_readers=4.
        let barrier = Arc::new(Barrier::new(32));
        let statuses: Vec<(u16, String)> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..32 {
                let barrier = barrier.clone();
                let pat = pat.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    let response = get_board(addr, &pat);
                    (response.status, response.body_text())
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        for (status, body) in &statuses {
            assert_eq!(*status, 200, "burst board read failed: {body}");
        }

        // Reviewer reproduction: 8 clients x 10 board reads (80 requests): all 200, zero 503.
        let barrier = Arc::new(Barrier::new(8));
        let batch: Vec<(u16, String)> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                let barrier = barrier.clone();
                let pat = pat.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    let mut results = Vec::new();
                    for _ in 0..10 {
                        let response = get_board(addr, &pat);
                        results.push((response.status, response.body_text()));
                    }
                    results
                }));
            }
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect()
        });
        assert_eq!(batch.len(), 80);
        for (status, body) in &batch {
            assert_eq!(*status, 200, "8x10 board read failed: {body}");
        }

        // 16 concurrent identical POST /api/cards: all 200, same replay result, no 503.
        let barrier = Arc::new(Barrier::new(16));
        let body = r#"{"request_id":"stress-add","repo":"repo","key":"STRESS","title":"Burst"}"#;
        let add_results: Vec<HttpResponse> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..16 {
                let barrier = barrier.clone();
                let pat = pat.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    add_card(addr, &pat, body)
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let mut card_id = None;
        for response in &add_results {
            assert_eq!(
                response.status,
                200,
                "concurrent add failed: {}",
                response.body_text()
            );
            let id = response.json()["card"]["id"].as_str().unwrap().to_string();
            if let Some(existing) = &card_id {
                assert_eq!(existing, &id, "replay must return same card id");
            } else {
                card_id = Some(id);
            }
        }
        let card_id = card_id.expect("card id");
        // After the burst, a normal read still succeeds.
        assert_eq!(get_board(addr, &pat).status, 200);
        server.shutdown().await;

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let cards = view.cards_by_repo("repo").unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].id, card_id);
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.add" && entry.result == "ok")
                .count(),
            1
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn web_login_under_24_readers_zero_401_and_no_orphan_sessions() {
    run_async(async {
        let dir = TestDir::new("stress-login");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");
        let pat = pat_for(addr, "admin", "admin-password-123");

        // 24 reader threads + 40 concurrent web logins start together at one barrier.
        let barrier = Arc::new(Barrier::new(24 + 40));
        let reader_bodies: Vec<(u16, String)> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..24 {
                let barrier = barrier.clone();
                let pat = pat.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    let mut results = Vec::new();
                    for _ in 0..5 {
                        let response = get_board(addr, &pat);
                        results.push((response.status, response.body_text()));
                    }
                    results
                }));
            }
            let login_body = r#"{"username":"admin","password":"admin-password-123"}"#;
            let mut login_handles = Vec::new();
            for _ in 0..40 {
                let barrier = barrier.clone();
                let origin = origin.clone();
                let body = login_body.to_string();
                login_handles.push(scope.spawn(move || {
                    barrier.wait();
                    request(
                        addr,
                        "POST",
                        "/api/auth/login",
                        &[("Origin", origin.as_str())],
                        Some(body.as_str()),
                    )
                }));
            }
            let mut reader_bodies = Vec::new();
            // Logins are issued concurrently with readers; collect both groups after join.
            let logins: Vec<HttpResponse> = login_handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();
            for handle in handles {
                reader_bodies.extend(handle.join().unwrap());
            }
            for response in &logins {
                assert_ne!(
                    response.status,
                    401,
                    "login became 401 under read load: {}",
                    response.body_text()
                );
                assert_eq!(
                    response.status,
                    200,
                    "login should complete (or explicitly 5xx on timeout), got {} {}",
                    response.status,
                    response.body_text()
                );
                let cookie = response
                    .header("set-cookie")
                    .expect("successful login cookie");
                assert!(cookie.starts_with(&format!("patrol_session_{port}=")));
                assert_eq!(response.json()["role"], "admin");
                assert_eq!(response.json()["username"], "admin");
            }
            reader_bodies
        });
        for (status, body) in &reader_bodies {
            assert_eq!(*status, 200, "reader failed under login load: {body}");
        }
        server.shutdown().await;

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let sessions = view.sessions_for_user("u-admin").unwrap();
        assert_eq!(sessions.len(), 40, "all 40 successful logins persisted");
        let active = sessions
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .count();
        assert_eq!(active, 10, "max concurrent sessions per user is 10");
        let rendered = format!("{sessions:?}");
        assert!(!rendered.contains("admin-password-123"));
        drop(view);
        drop(store);
    });
}

#[test]
fn admission_queue_timeout_returns_503_retry_after_without_orphan_session() {
    run_async(async {
        let dir = TestDir::new("stress-timeout");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.max_readers = 1;
        config.admission_timeout = Duration::from_millis(1);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let origin = format!("http://127.0.0.1:{port}");
        let barrier = Arc::new(Barrier::new(2));
        let responses: Vec<HttpResponse> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..2 {
                let barrier = barrier.clone();
                let origin = origin.clone();
                handles.push(scope.spawn(move || {
                    barrier.wait();
                    request(
                        addr,
                        "POST",
                        "/api/auth/login",
                        &[("Origin", origin.as_str())],
                        Some(r#"{"username":"admin","password":"admin-password-123"}"#),
                    )
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let statuses: Vec<u16> = responses.iter().map(|response| response.status).collect();
        assert!(statuses.contains(&200), "{statuses:?}");
        assert!(statuses.contains(&503), "{statuses:?}");
        assert!(
            statuses
                .iter()
                .all(|status| *status == 200 || *status == 503),
            "{statuses:?}"
        );
        let timeout_response = responses
            .iter()
            .find(|response| response.status == 503)
            .expect("503 admission timeout");
        assert_eq!(timeout_response.json()["error"]["code"], "unavailable");
        assert_eq!(timeout_response.header("retry-after"), Some("1"));
        assert!(timeout_response.header("set-cookie").is_none());
        let ok = responses
            .iter()
            .find(|response| response.status == 200)
            .expect("successful login");
        let cookie = ok
            .header("set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        // The successful cookie still works; the timed-out login created nothing.
        let session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(session.status, 200, "{}", session.body_text());
        server.shutdown().await;

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let sessions = view.sessions_for_user("u-admin").unwrap();
        assert_eq!(
            sessions.len(),
            1,
            "timeout request must not create a session"
        );
        assert_eq!(
            sessions
                .iter()
                .filter(|session| session.revoked_at.is_none())
                .count(),
            1
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn connection_limit_rejects_excess_and_recovers_after_permits_release() {
    assert_eq!(MAX_CONCURRENT_CONNECTIONS, 128);
    run_async(async {
        let dir = TestDir::new("stress-connections");
        let state = dir.state();
        seed_admin(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.max_connections = 8;
        config.header_read_timeout = Duration::from_secs(10);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();

        // Hold all 8 connection permits with idle TCP connections.
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap());
        }
        // Give the accept loop a moment to accept/clamp them by sending nothing; permit is taken
        // in accept loop immediately after accept. Probe until permits are definitely occupied:
        // the 9th connection must be closed without an HTTP response.
        let mut rejected = false;
        for _ in 0..200 {
            let mut extra = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).unwrap();
            extra
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let request = format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            );
            let _ = std::io::Write::write_all(&mut extra, request.as_bytes());
            let _ = std::io::Write::flush(&mut extra);
            let mut buf = [0u8; 256];
            match extra.read(&mut buf) {
                Ok(0) | Err(_) => {
                    rejected = true;
                    break;
                }
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if !text.starts_with("HTTP/1.1 200") {
                        rejected = true;
                        break;
                    }
                }
            }
        }
        assert!(rejected, "connection above max_connections was served");

        // Release permits by closing held connections; a new request must recover.
        drop(held);
        let recovered = loop {
            match std::panic::catch_unwind(|| request(addr, "GET", "/api/health", &[], None)) {
                Ok(response) if response.status == 200 => break response,
                _ => std::thread::yield_now(),
            }
        };
        assert_eq!(recovered.body_text(), r#"{"status":"ok"}"#);
        server.shutdown().await;
    });
}
