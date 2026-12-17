mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use patrol_server::{
    start, ServerConfig, MAX_CONCURRENT_SSE_CONNECTIONS, SSE_REVALIDATION_INTERVAL,
};
use patrol_store::{Store, StoreConfig};
use serde_json::Value;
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

fn post_json(addr: std::net::SocketAddr, pat: &str, path: &str, body: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "POST",
        path,
        &[("Authorization", auth.as_str())],
        Some(body),
    )
}

fn get_json(addr: std::net::SocketAddr, pat: &str, path: &str) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "GET",
        path,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

fn add_card(addr: std::net::SocketAddr, pat: &str, request_id: &str, key: &str) -> String {
    let response = post_json(
        addr,
        pat,
        "/api/cards",
        &format!(r#"{{"request_id":"{request_id}","repo":"repo","key":"{key}","title":"T"}}"#),
    );
    assert_eq!(response.status, 200, "{}", response.body_text());
    response.json()["card"]["id"].as_str().unwrap().to_string()
}

fn wait_card_state(
    addr: std::net::SocketAddr,
    pat: &str,
    card_id: &str,
    state: &str,
) -> HttpResponse {
    let started = Instant::now();
    loop {
        let show = get_json(addr, pat, &format!("/api/cards/{card_id}"));
        if show.status == 200 && show.json()["card"]["state"] == state {
            return show;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timed out waiting state {state}: {}",
            show.body_text()
        );
        std::thread::yield_now();
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn admin_key_hex(state: &std::path::Path) -> String {
    hex_encode(&std::fs::read(state.join("admin.key")).expect("admin.key"))
}

fn admin_post(
    addr: std::net::SocketAddr,
    path: &str,
    pat: &str,
    key: &str,
    body: &str,
) -> HttpResponse {
    let auth = bearer(pat);
    request(
        addr,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth.as_str()),
            ("X-Patrol-Admin-Key", key),
        ],
        Some(body),
    )
}

/// Minimal blocking SSE client that decodes HTTP/1.1 chunked streaming frames and parses
/// `data:` events into JSON (comments/heartbeats are ignored).
struct SseClient {
    stream: TcpStream,
    raw: Vec<u8>,
    consumed: usize,
    text: String,
    events: Vec<Value>,
    eof: bool,
    status: u16,
    headers: HashMap<String, String>,
}

impl SseClient {
    fn open(addr: std::net::SocketAddr, path: &str, extra: &[(&str, &str)]) -> Self {
        let host = format!("127.0.0.1:{}", addr.port());
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in extra {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => panic!("connection closed before response headers"),
                Ok(_) => {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                Err(error) => panic!("read headers: {error}"),
            }
        }
        let head_text = String::from_utf8(head).unwrap();
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|text| text.parse().ok())
            .expect("status code");
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        Self {
            stream,
            raw: Vec::new(),
            consumed: 0,
            text: String::new(),
            events: Vec::new(),
            eof: false,
            status,
            headers,
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn decode(&mut self) {
        if self.status != 200 || self.eof {
            return;
        }
        loop {
            let rest = &self.raw[self.consumed..];
            let Some(pos) = rest.windows(2).position(|window| window == b"\r\n") else {
                break;
            };
            let line = std::str::from_utf8(&rest[..pos]).unwrap_or("").trim();
            let Some(size) = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16).ok()
            else {
                break;
            };
            let data_start = self.consumed + pos + 2;
            if size == 0 {
                self.eof = true;
                self.consumed = self.raw.len();
                break;
            }
            if self.raw.len() < data_start + size + 2 {
                break;
            }
            let chunk = self.raw[data_start..data_start + size].to_vec();
            self.text.push_str(&String::from_utf8_lossy(&chunk));
            self.consumed = data_start + size + 2;
            self.parse_text();
        }
    }

    fn parse_text(&mut self) {
        while let Some(index) = self.text.find("\n\n") {
            let event = self.text[..index].to_string();
            self.text.drain(..index + 2);
            let mut data: Vec<&str> = Vec::new();
            for line in event.lines() {
                if let Some(rest) = line.strip_prefix("data:") {
                    data.push(rest.strip_prefix(' ').unwrap_or(rest));
                }
            }
            if data.is_empty() {
                continue;
            }
            let joined = data.join("\n");
            if let Ok(value) = serde_json::from_str::<Value>(&joined) {
                self.events.push(value);
            }
        }
    }

    fn read_some(&mut self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            return false;
        }
        self.stream.set_read_timeout(Some(timeout)).unwrap();
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => {
                self.eof = true;
                self.parse_text();
                false
            }
            Ok(n) => {
                self.raw.extend_from_slice(&buf[..n]);
                self.decode();
                true
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => {
                self.eof = true;
                false
            }
        }
    }

    fn next_event(&mut self, timeout: Duration) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(first) = (0..self.events.len()).next() {
                return Some(self.events.remove(first));
            }
            if self.eof {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            self.read_some(remaining.min(Duration::from_millis(80)));
        }
    }

    fn wait_eof(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.eof {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            self.read_some(remaining.min(Duration::from_millis(80)));
        }
    }
}

fn assert_sse_headers(client: &SseClient) {
    assert_eq!(client.status, 200);
    assert_eq!(client.header("content-type"), Some("text/event-stream"));
    assert_eq!(client.header("cache-control"), Some("no-store"));
    assert_eq!(client.header("x-content-type-options"), Some("nosniff"));
}

#[test]
fn sse_auth_origin_host_cookie_matrix_and_no_replay() {
    run_async(async {
        let dir = TestDir::new("sse-auth-matrix");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let session_id = login.json()["session_id"].as_str().unwrap().to_string();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");

        // Rejections use normal HTTP responses (connection closes normally).
        let cases: Vec<(String, HttpResponse)> = vec![
            (
                "missing cookie".to_string(),
                request(addr, "GET", "/api/events", &[], None),
            ),
            (
                "invalid cookie".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", &format!("patrol_session_{port}=bogus"))],
                    None,
                ),
            ),
            (
                "duplicate session cookie in header".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", &format!("{cookie}; {cookie}"))],
                    None,
                ),
            ),
            (
                "duplicate cookie headers".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", cookie.as_str()), ("Cookie", cookie.as_str())],
                    None,
                ),
            ),
            (
                "divergent origin".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Origin", "http://localhost:1"),
                    ],
                    None,
                ),
            ),
            (
                "null origin".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", cookie.as_str()), ("Origin", "null")],
                    None,
                ),
            ),
            (
                "https origin".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Origin", &format!("https://{host}")),
                    ],
                    None,
                ),
            ),
            (
                "duplicate origin".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Origin", origin.as_str()),
                        ("Origin", origin.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "cookie plus bearer".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Authorization", format!("Bearer {operator_pat}").as_str()),
                        ("Content-Type", "application/json"),
                    ],
                    None,
                ),
            ),
            (
                "bearer only".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[
                        ("Authorization", format!("Bearer {operator_pat}").as_str()),
                        ("Content-Type", "application/json"),
                    ],
                    None,
                ),
            ),
            (
                "cookie plus admin key header".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", cookie.as_str()), ("X-Patrol-Admin-Key", "00")],
                    None,
                ),
            ),
            (
                "bad host".to_string(),
                request_with_host(
                    addr,
                    "GET",
                    "/api/events",
                    Some("127.0.0.1:1"),
                    &[("Cookie", cookie.as_str())],
                    None,
                ),
            ),
        ];
        for (label, response) in cases {
            let expected =
                if label.starts_with("missing cookie") || label.starts_with("invalid cookie") {
                    401
                } else {
                    403
                };
            assert_eq!(
                response.status,
                expected,
                "{label}: {}",
                response.body_text()
            );
            assert!(!response.body_text().contains(&operator_pat));
            assert!(!response.body_text().contains(&session_id));
        }
        let post = request(
            addr,
            "POST",
            "/api/events",
            &[("Cookie", cookie.as_str())],
            Some("{}"),
        );
        assert_eq!(post.status, 405, "{}", post.body_text());
        let options = request(
            addr,
            "OPTIONS",
            "/api/events",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(options.status, 403);

        // Valid: Origin absent accepted; exact Origin accepted; unrelated cookie ignored.
        let unrelated_cookie = format!("unrelated=1; {cookie}");
        let mut absent = SseClient::open(
            addr,
            "/api/events",
            &[("Cookie", unrelated_cookie.as_str())],
        );
        assert_sse_headers(&absent);
        assert!(
            absent.next_event(Duration::from_millis(250)).is_none(),
            "SSE must not replay/emit initial events"
        );
        drop(absent);
        let mut exact = SseClient::open(
            addr,
            "/api/events",
            &[("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
        );
        assert_sse_headers(&exact);
        assert!(exact.next_event(Duration::from_millis(150)).is_none());
        drop(exact);

        // Last-Event-ID / cursor query do not replay past events; only live changes arrive.
        let past = add_card(addr, &operator_pat, "sse-before-open", "PAST");
        drop(past);
        let mut client = SseClient::open(
            addr,
            "/api/events?cursor=1",
            &[("Cookie", cookie.as_str()), ("Last-Event-ID", "999")],
        );
        assert_sse_headers(&client);
        assert!(
            client.next_event(Duration::from_millis(250)).is_none(),
            "no replay/cursor support in R1.6.3"
        );
        let card = add_card(addr, &operator_pat, "sse-live-after-open", "LIVE");
        let event = client
            .next_event(Duration::from_secs(3))
            .expect("live event after open");
        let object = event.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["card_id", "version"]);
        assert_eq!(event["card_id"], card.as_str());
        assert_eq!(event["version"], 0);
        assert!(!event.to_string().contains(&operator_pat));
        assert!(!event.to_string().contains(&session_id));
        server.shutdown().await;
    });
}

#[test]
fn sse_emits_card_events_for_add_start_settle_and_approve_exactly() {
    run_async(async {
        let dir = TestDir::new("sse-card-events");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let mut client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&client);
        assert!(client.next_event(Duration::from_millis(150)).is_none());

        let card = add_card(addr, &operator_pat, "sse-add", "EVT");
        let add_event = client
            .next_event(Duration::from_secs(3))
            .expect("add event");
        assert_eq!(add_event["card_id"], card.as_str());
        assert_eq!(add_event["version"], 0);

        let started = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card}/start"),
            r#"{"request_id":"sse-start","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let start_event = client
            .next_event(Duration::from_secs(3))
            .expect("start event");
        assert_eq!(start_event["card_id"], card.as_str());
        assert_eq!(start_event["version"], 1);

        let awaiting = wait_card_state(addr, &operator_pat, &card, "awaiting-approval");
        assert_eq!(awaiting.json()["card"]["version"], 2);
        let settle_event = client
            .next_event(Duration::from_secs(3))
            .expect("worker settle event");
        assert_eq!(settle_event["card_id"], card.as_str());
        assert_eq!(settle_event["version"], 2);
        assert_eq!(settle_event.as_object().unwrap().len(), 2);

        let selection = awaiting.json()["selection_id"]
            .as_str()
            .unwrap()
            .to_string();
        let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
        let approved = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card}/approve"),
            &format!(
                r#"{{"request_id":"sse-approve","expected_version":2,"selection_id":"{selection}","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(approved.status, 200, "{}", approved.body_text());
        let approve_event = client
            .next_event(Duration::from_secs(3))
            .expect("approve event");
        assert_eq!(approve_event["card_id"], card.as_str());
        assert_eq!(approve_event["version"], 3);
        // Replay of an already-applied request emits no duplicate event.
        let replay = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card}/approve"),
            &format!(
                r#"{{"request_id":"sse-approve","expected_version":2,"selection_id":"{selection}","digest":"{digest}"}}"#
            ),
        );
        assert_eq!(replay.status, 200);
        assert!(
            client.next_event(Duration::from_millis(250)).is_none(),
            "replay must not publish another event"
        );
        // Stop also publishes exactly the new card version.
        let card2 = add_card(addr, &operator_pat, "sse-stop-card", "STOPEVT");
        assert_eq!(
            client.next_event(Duration::from_secs(2)).unwrap()["version"],
            0
        );
        assert_eq!(
            post_json(
                addr,
                &operator_pat,
                &format!("/api/cards/{card2}/start"),
                r#"{"request_id":"sse-start-2","expected_version":0}"#
            )
            .status,
            200
        );
        assert_eq!(
            client.next_event(Duration::from_secs(2)).unwrap()["version"],
            1
        );
        wait_card_state(addr, &operator_pat, &card2, "awaiting-approval");
        assert_eq!(
            client.next_event(Duration::from_secs(2)).unwrap()["version"],
            2
        );
        assert_eq!(
            post_json(
                addr,
                &operator_pat,
                &format!("/api/cards/{card2}/stop"),
                r#"{"request_id":"sse-stop-2","expected_version":2}"#
            )
            .status,
            200
        );
        let stop_event = client
            .next_event(Duration::from_secs(2))
            .expect("stop event");
        assert_eq!(stop_event["card_id"], card2.as_str());
        assert_eq!(stop_event["version"], 3);
        server.shutdown().await;
    });
}

#[test]
fn sse_closes_on_logout_revoke_role_disable_and_expiry_without_affecting_others() {
    run_async(async {
        let dir = TestDir::new("sse-revocation");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let key = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");

        let (cookie_op1, csrf_op1, login_op1) =
            web_login(addr, "operator", "operator-password-123");
        let (cookie_op2, _, login_op2) = web_login(addr, "operator", "operator-password-123");
        let (cookie_viewer, _, login_viewer) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(login_op1.status, 200);
        assert_eq!(login_op2.status, 200);
        assert_eq!(login_viewer.status, 200);
        let op1_session = login_op1.json()["session_id"].as_str().unwrap().to_string();
        let op2_session = login_op2.json()["session_id"].as_str().unwrap().to_string();

        let mut op1 = SseClient::open(addr, "/api/events", &[("Cookie", cookie_op1.as_str())]);
        let mut op2 = SseClient::open(addr, "/api/events", &[("Cookie", cookie_op2.as_str())]);
        let mut viewer =
            SseClient::open(addr, "/api/events", &[("Cookie", cookie_viewer.as_str())]);
        assert_sse_headers(&op1);
        assert_sse_headers(&op2);
        assert_sse_headers(&viewer);
        let card1 = add_card(addr, &operator_pat, "sse-rev-1", "REV1");
        for client in [&mut op1, &mut op2, &mut viewer] {
            let event = client.next_event(Duration::from_secs(3)).expect("event");
            assert_eq!(event["card_id"], card1.as_str());
            assert_eq!(event["version"], 0);
        }

        // Logout session op1: only op1 stream closes; op2/viewer still receive live events.
        let logout = request(
            addr,
            "POST",
            "/api/auth/logout",
            &[
                ("Cookie", cookie_op1.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf_op1.as_str()),
            ],
            Some("{}"),
        );
        assert_eq!(logout.status, 200, "{}", logout.body_text());
        assert!(
            op1.wait_eof(Duration::from_secs(2)),
            "logout must close the SSE stream promptly"
        );
        assert!(!op2.eof, "unrelated session stream must stay open");
        let card2 = add_card(addr, &operator_pat, "sse-rev-2", "REV2");
        let op2_event = op2.next_event(Duration::from_secs(3)).expect("op2 event");
        assert_eq!(op2_event["card_id"], card2.as_str());
        let viewer_event = viewer
            .next_event(Duration::from_secs(3))
            .expect("viewer event");
        assert_eq!(viewer_event["card_id"], card2.as_str());

        // Admin revoke one session by id closes op2; viewer remains open.
        let revoke = admin_post(
            addr,
            &format!("/api/admin/sessions/{op2_session}/revoke"),
            &admin_pat,
            &key,
            r#"{"request_id":"sse-admin-revoke-op2"}"#,
        );
        assert_eq!(revoke.status, 200, "{}", revoke.body_text());
        assert!(
            op2.wait_eof(Duration::from_secs(2)),
            "session revocation must close SSE"
        );
        assert!(!viewer.eof);

        // Expiry: update the viewer session expires_at in the DB; periodic revalidation closes it.
        {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            let external = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
            external.busy_timeout(Duration::from_secs(2)).unwrap();
            let viewer_session = login_viewer.json()["session_id"]
                .as_str()
                .unwrap()
                .to_string();
            let changed = external
                .execute(
                    "UPDATE sessions SET expires_at = ?1 WHERE id = ?2",
                    rusqlite::params![now - 1000, viewer_session],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        assert!(
            viewer.wait_eof(Duration::from_secs(3)),
            "expired session SSE must close"
        );

        // Role change: demote a fresh operator web session; store revokes it and SSE closes.
        let (role_cookie, _, role_login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(role_login.status, 200);
        let mut role_sse =
            SseClient::open(addr, "/api/events", &[("Cookie", role_cookie.as_str())]);
        assert_sse_headers(&role_sse);
        let demote = admin_post(
            addr,
            "/api/admin/user/u-operator/role",
            &admin_pat,
            &key,
            r#"{"request_id":"sse-role-change","role":"viewer"}"#,
        );
        assert_eq!(demote.status, 200, "{}", demote.body_text());
        assert!(
            role_sse.wait_eof(Duration::from_secs(2)),
            "role change must close SSE"
        );

        // Disable: promote operator back, login, open SSE, disable via admin -> closes.
        let promote = admin_post(
            addr,
            "/api/admin/user/u-operator/role",
            &admin_pat,
            &key,
            r#"{"request_id":"sse-role-back","role":"operator"}"#,
        );
        assert_eq!(promote.status, 200);
        let (disable_cookie, _, disable_login) =
            web_login(addr, "operator", "operator-password-123");
        assert_eq!(disable_login.status, 200);
        let mut disable_sse =
            SseClient::open(addr, "/api/events", &[("Cookie", disable_cookie.as_str())]);
        assert_sse_headers(&disable_sse);
        let disable = admin_post(
            addr,
            "/api/admin/user/u-operator/disable",
            &admin_pat,
            &key,
            r#"{"request_id":"sse-disable-user"}"#,
        );
        assert_eq!(disable.status, 200, "{}", disable.body_text());
        assert!(
            disable_sse.wait_eof(Duration::from_secs(2)),
            "disable must close SSE"
        );
        server.shutdown().await;
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        for session in [&op1_session, &op2_session] {
            assert!(view
                .session_by_id(session)
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some());
        }
        drop(view);
        drop(store);
        // No SSE/admin flow persisted raw cookies, admin PAT/key or PAT secrets in DB/audit.
        let secrets = vec![
            admin_pat.clone(),
            key.clone(),
            operator_pat.clone(),
            cookie_op1.split_once('=').unwrap().1.to_string(),
            cookie_op2.split_once('=').unwrap().1.to_string(),
            cookie_viewer.split_once('=').unwrap().1.to_string(),
        ];
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let requests_text = format!("{:?}", view.requests_by_actor("u-admin").unwrap());
        let audits_text = format!("{:?}", view.audit_entries().unwrap());
        for haystack in [&requests_text, &audits_text] {
            for secret in &secrets {
                assert!(!haystack.contains(secret), "SSE DB text leaked secret");
            }
        }
        drop(view);
        drop(store);
        for name in ["patrol.db", "patrol.db-wal", "patrol.db-shm"] {
            let path = state.join(name);
            if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                for secret in &secrets {
                    assert!(!text.contains(secret), "SSE DB file leaked secret");
                }
            }
        }
    });
}

#[test]
fn sse_concurrent_limit_rejects_excess_and_recovers_after_close() {
    run_async(async {
        let dir = TestDir::new("sse-limit");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let timeout = SSE_REVALIDATION_INTERVAL.max(Duration::from_millis(50));
        assert!(timeout > Duration::ZERO);

        let mut clients: Vec<SseClient> = Vec::new();
        for _ in 0..MAX_CONCURRENT_SSE_CONNECTIONS {
            let client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
            assert_eq!(client.status, 200);
            assert_sse_headers(&client);
            clients.push(client);
        }
        let excess = request(
            addr,
            "GET",
            "/api/events",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(excess.status, 503, "{}", excess.body_text());
        assert_eq!(excess.json()["error"]["code"], "unavailable");
        assert!(
            excess.body_text().contains("SSE connection limit"),
            "{}",
            excess.body_text()
        );
        assert_eq!(excess.header("retry-after"), Some("1"));
        assert_eq!(excess.header("cache-control"), Some("no-store"));
        // Other HTTP routes work while SSE slots are saturated.
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200);
        // Closing one stream releases its slot; retry until recovery (heartbeat detects drop).
        drop(clients.pop());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut recovered = false;
        while Instant::now() < deadline {
            let probe = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
            if probe.status == 200 {
                recovered = true;
                let excess_again = request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", cookie.as_str())],
                    None,
                );
                assert_eq!(excess_again.status, 503);
                drop(probe);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(recovered, "SSE slot must be released after a stream closes");
        drop(clients);
        server.shutdown().await;
    });
}

#[test]
fn sse_slow_client_is_bounded_and_does_not_block_api_or_writer() {
    run_async(async {
        let dir = TestDir::new("sse-slow-client");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        // Connect a real SSE client that stops reading after response headers.
        let host = format!("127.0.0.1:{}", addr.port());
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        raw.write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        raw.flush().unwrap();
        let mut head = [0u8; 512];
        let n = raw.read(&mut head).unwrap();
        assert!(
            String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head[..n])
        );
        // Generate many events while the slow client does not read.
        for index in 0..350 {
            let card = add_card(
                addr,
                &operator_pat,
                &format!("sse-slow-{index}"),
                &format!("SLOW{index}"),
            );
            assert!(!card.is_empty());
            if index % 50 == 0 {
                let health = request(addr, "GET", "/api/health", &[], None);
                assert_eq!(health.status, 200, "slow SSE must not block health");
                let board = get_json(addr, &operator_pat, "/api/board?repo=repo&limit=1");
                assert_eq!(board.status, 200, "{}", board.body_text());
            }
        }
        // The server is still fully responsive and accepts a new healthy SSE stream.
        let mut healthy = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&healthy);
        let live = add_card(addr, &operator_pat, "sse-slow-after", "AFTER");
        let event = healthy
            .next_event(Duration::from_secs(3))
            .expect("healthy client receives live event");
        assert_eq!(event["card_id"], live.as_str());
        drop(raw);
        drop(healthy);
        server.shutdown().await;
    });
}

#[test]
fn sse_shutdown_closes_streams_and_releases_store_lock() {
    run_async(async {
        let dir = TestDir::new("sse-shutdown");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let mut client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&client);
        let reader = std::thread::spawn(move || client.wait_eof(Duration::from_secs(5)));
        server.shutdown().await;
        assert!(
            reader.join().unwrap(),
            "shutdown must close open SSE streams"
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000)
            .expect("store lock released after SSE shutdown");
        drop(store);
    });
}
