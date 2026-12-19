mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use patrol_server::{
    start, ServerConfig, MAX_CONCURRENT_SSE_CONNECTIONS, MAX_CONCURRENT_SSE_PER_USER,
    SSE_FLUSH_TIMEOUT, SSE_REVALIDATION_INTERVAL,
};
use patrol_store::{
    ActorContext, ActorKind, AuditRecord, CardKind, CardState, NewCard, Origin, Store, StoreConfig,
};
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
        let stream = TcpStream::connect(addr).unwrap();
        Self::from_stream(stream, addr, path, extra)
    }

    /// Stops reading after headers (small receive buffer fills quickly, blocking server writes).
    async fn open_stopped(
        addr: std::net::SocketAddr,
        path: &str,
        extra: &[(&str, &str)],
        recv_buffer: u32,
    ) -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(recv_buffer).unwrap();
        let stream = socket.connect(addr).await.unwrap().into_std().unwrap();
        stream.set_nonblocking(false).unwrap();
        Self::from_stream(stream, addr, path, extra)
    }

    fn from_stream(
        mut stream: TcpStream,
        addr: std::net::SocketAddr,
        path: &str,
        extra: &[(&str, &str)],
    ) -> Self {
        let host = format!("127.0.0.1:{}", addr.port());
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in extra {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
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

/// Seed running cards with very large ids (within the request line/body limits) whose `stop`
/// API transitions emit large live `{card_id, version}` SSE events. This lets tests block a
/// stopped SSE client's socket deterministically with ~1-2 MB of frames without running the
/// slow fake engine worker.
fn seed_big_running_cards(state: &std::path::Path, count: usize, id_len: usize) -> Vec<String> {
    let store = Store::open(StoreConfig::new(state), 1_700_000_000_000).unwrap();
    let actor = ActorContext::new("system", ActorKind::System, Origin::System);
    let ids = store
        .write(actor, 1_700_000_000_000, move |txn| {
            let mut ids = Vec::new();
            for index in 0..count {
                let prefix = format!("bigstop{index:04}_");
                let card_id = format!("{prefix}{}", "y".repeat(id_len - prefix.len()));
                let mut card = NewCard::new(
                    card_id.clone(),
                    "repo",
                    format!("BIG{index}"),
                    CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = CardState::Running;
                card.stage = Some(patrol_store::Stage::Spec);
                card.attempt = Some(0);
                card.version = 0;
                card.payload = "{}".to_string();
                let audit =
                    AuditRecord::new(format!("aud-bigstop-{index}"), "card.seed", "card", "ok");
                txn.create_card(&audit, card)?;
                ids.push(card_id);
            }
            Ok(ids)
        })
        .unwrap();
    drop(store);
    ids
}

fn flood_stop_events(addr: std::net::SocketAddr, pat: &str, card_ids: &[String]) {
    for (index, card_id) in card_ids.iter().enumerate() {
        let body = format!(r#"{{"request_id":"flood-{index}","expected_version":0}}"#);
        let response = post_json(addr, pat, &format!("/api/cards/{card_id}/stop"), &body);
        assert_eq!(
            response.status,
            200,
            "flood stop {index}: {}",
            response.body_text()
        );
    }
}

fn try_health(addr: std::net::SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let host = format!("127.0.0.1:{}", addr.port());
    let request = format!(
        "GET /api/health HTTP/1.1
Host: {host}
Connection: close

"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut bytes = Vec::new();
    if stream.read_to_end(&mut bytes).is_err() {
        return false;
    }
    String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 200")
}

fn poll_health_until_slot_freed(addr: std::net::SocketAddr, timeout: Duration) -> Duration {
    let started = Instant::now();
    let deadline = started + timeout;
    loop {
        if try_health(addr) {
            return started.elapsed();
        }
        if Instant::now() >= deadline {
            panic!("health connection never recovered while slow SSE client stayed open");
        }
        std::thread::sleep(Duration::from_millis(40));
    }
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

        // Malformed/invalid cursor tokens are rejected before SSE headers (400).
        let past = add_card(addr, &operator_pat, "sse-before-open", "PAST");
        drop(past);
        for path in ["/api/events?cursor=1", "/api/events?cursor=v1.bad"] {
            let bad = request(addr, "GET", path, &[("Cookie", cookie.as_str())], None);
            assert_eq!(bad.status, 400, "{path}: {}", bad.body_text());
        }
        let bad_header = request(
            addr,
            "GET",
            "/api/events",
            &[("Cookie", cookie.as_str()), ("Last-Event-ID", "999")],
            None,
        );
        assert_eq!(bad_header.status, 400, "{}", bad_header.body_text());
        // Without a cursor the stream starts at current head (no old replay) and delivers live.
        let mut client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&client);
        assert!(
            client.next_event(Duration::from_millis(250)).is_none(),
            "no cursor starts at head and does not replay old events"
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
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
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
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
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
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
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
        let (op_cookie, _, op_login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(op_login.status, 200);
        let (viewer_cookie, _, viewer_login) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(viewer_login.status, 200);
        let timeout = SSE_REVALIDATION_INTERVAL.max(Duration::from_millis(50));
        assert!(timeout > Duration::ZERO);

        let mut clients: Vec<SseClient> = Vec::new();
        for index in 0..MAX_CONCURRENT_SSE_CONNECTIONS {
            let cookie = if index < MAX_CONCURRENT_SSE_PER_USER {
                op_cookie.as_str()
            } else {
                viewer_cookie.as_str()
            };
            let client = SseClient::open(addr, "/api/events", &[("Cookie", cookie)]);
            assert_eq!(client.status, 200);
            assert_sse_headers(&client);
            clients.push(client);
        }
        let excess = request(
            addr,
            "GET",
            "/api/events",
            &[("Cookie", viewer_cookie.as_str())],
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
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200);
        drop(clients.pop());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut recovered = false;
        while Instant::now() < deadline {
            let probe = SseClient::open(addr, "/api/events", &[("Cookie", viewer_cookie.as_str())]);
            if probe.status == 200 {
                recovered = true;
                let excess_again = request(
                    addr,
                    "GET",
                    "/api/events",
                    &[("Cookie", op_cookie.as_str())],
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
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_per_user_limit_keeps_slots_available_for_other_users() {
    run_async(async {
        let dir = TestDir::new("sse-per-user");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let (op_cookie, _, op_login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(op_login.status, 200);
        let (viewer_cookie, _, viewer_login) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(viewer_login.status, 200);
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_SSE_PER_USER {
            let client = SseClient::open(addr, "/api/events", &[("Cookie", op_cookie.as_str())]);
            assert_eq!(client.status, 200);
            assert_sse_headers(&client);
            held.push(client);
        }
        // Use the header-only SSE client here so a mutation that disables the per-user cap
        // (which would return a live 200 stream) fails fast instead of blocking on a body read.
        let capped = SseClient::open(addr, "/api/events", &[("Cookie", op_cookie.as_str())]);
        assert_eq!(capped.status, 503);
        assert_eq!(capped.header("retry-after"), Some("1"));
        assert_eq!(capped.header("content-type"), Some("application/json"));
        let other = SseClient::open(addr, "/api/events", &[("Cookie", viewer_cookie.as_str())]);
        assert_eq!(other.status, 200);
        assert_sse_headers(&other);
        held.push(other);
        drop(held);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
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
        // Normal slow-ish client: stops reading while events accumulate (well below socket
        // backpressure limit), then must still receive every legitimate event in order.
        let mut slow = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&slow);
        let mut expected_ids = Vec::new();
        for index in 0..350 {
            let card = add_card(
                addr,
                &operator_pat,
                &format!("sse-slow-{index}"),
                &format!("SLOW{index}"),
            );
            expected_ids.push(card);
            if index % 50 == 0 {
                let health = request(addr, "GET", "/api/health", &[], None);
                assert_eq!(health.status, 200, "slow SSE must not block health");
                let board = get_json(addr, &operator_pat, "/api/board?repo=repo&limit=1");
                assert_eq!(board.status, 200, "{}", board.body_text());
            }
        }
        // Events were buffered while not read; a reader that resumes before the limit receives
        // all of them (no lost legitimate events).
        let mut received = Vec::new();
        while received.len() < expected_ids.len() {
            let event = slow
                .next_event(Duration::from_secs(5))
                .expect("buffered slow-client events must all arrive");
            received.push(event["card_id"].as_str().unwrap().to_string());
            assert_eq!(event["version"], 0);
        }
        assert_eq!(received, expected_ids);
        // The server is still fully responsive and accepts a new healthy SSE stream.
        let mut healthy = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&healthy);
        let live = add_card(addr, &operator_pat, "sse-slow-after", "AFTER");
        let event = healthy
            .next_event(Duration::from_secs(3))
            .expect("healthy client receives live event");
        assert_eq!(event["card_id"], live.as_str());
        drop(slow);
        drop(healthy);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_blocked_stream_end_frees_connection_slot_with_max_connections_one() {
    run_async(async {
        assert_eq!(SSE_FLUSH_TIMEOUT, Duration::from_secs(2));
        let dir = TestDir::new("sse-b2-slot");
        let state = dir.state();
        seed_default_users(&state);
        let ids = seed_big_running_cards(&state, 420, 14_000);
        let mut config = ServerConfig::new(&state, 0);
        // One stopped SSE connection + two transient API connections (to avoid connection-task
        // release races during sequential flood requests); after the flood the two remaining
        // slots are pinned by idle SSEs so health can only succeed after the stopped stream's
        // connection is actually dropped by the daemon (without the slow client closing).
        config.max_connections = 3;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let mut slow =
            SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                .await;
        assert_sse_headers(&slow);
        flood_stop_events(addr, &operator_pat, &ids);
        // Pin the second connection slot with an idle stream. Under the old behavior the slow
        // stream's SSE slot was freed while hyper stayed blocked writing, so both connection
        // slots stayed pinned forever and health could never be served.
        let anchor_a =
            SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                .await;
        assert_sse_headers(&anchor_a);
        let anchor_b =
            SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                .await;
        assert_sse_headers(&anchor_b);
        let elapsed = poll_health_until_slot_freed(addr, Duration::from_secs(8));
        assert!(
            elapsed < Duration::from_secs(8),
            "blocked SSE connection held its connection slot: {elapsed:?}"
        );
        assert!(
            slow.wait_eof(Duration::from_secs(3)),
            "daemon must close the blocked stream connection without the client closing"
        );
        drop(anchor_a);
        drop(anchor_b);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_repeated_stopped_batches_do_not_exhaust_connection_permits_or_api() {
    run_async(async {
        let dir = TestDir::new("sse-b2-repeated");
        let state = dir.state();
        seed_default_users(&state);
        let ids = seed_big_running_cards(&state, 420, 14_000);
        let mut config = ServerConfig::new(&state, 0);
        config.max_connections = 12;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie_op, _, login_op) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login_op.status, 200);
        let (cookie_viewer, _, login_viewer) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(login_viewer.status, 200);
        let cookies = [cookie_op, cookie_viewer];
        let mut held: Vec<SseClient> = Vec::new();
        for index in 0..MAX_CONCURRENT_SSE_CONNECTIONS {
            let cookie = &cookies[index % cookies.len()];
            let client =
                SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                    .await;
            assert_eq!(client.status, 200);
            assert_sse_headers(&client);
            held.push(client);
        }
        flood_stop_events(addr, &operator_pat, &ids);
        // Every stopped stream must actually be closed by the daemon (bounded flush deadline)
        // while the client never reads or closes; only then can a viewer's next batch open.
        for client in &mut held {
            assert!(
                client.wait_eof(Duration::from_secs(8)),
                "stopped SSE connection stayed open after its stream ended"
            );
        }
        for index in 0..MAX_CONCURRENT_SSE_CONNECTIONS {
            let cookie = &cookies[index % cookies.len()];
            let client =
                SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                    .await;
            assert_eq!(client.status, 200);
            assert_sse_headers(&client);
            held.push(client);
        }
        // With 8 fresh stopped streams active (8 connections of 12), health, normal API and a
        // viewer's check that all 8 SSE slots are available still respond.
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "{}", health.body_text());
        let board = get_json(addr, &operator_pat, "/api/board?repo=repo&limit=1");
        assert_eq!(board.status, 200, "{}", board.body_text());
        drop(held);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_failed_settlement_publishes_blocked_card_event() {
    run_async(async {
        let dir = TestDir::new("sse-failed-event");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let mut client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&client);
        let added = post_json(
            addr,
            &operator_pat,
            "/api/cards",
            r#"{"request_id":"sse-fail-add","repo":"repo","key":"FAIL","title":"T","payload":{"fake_outcome":"failed"}}"#,
        );
        assert_eq!(added.status, 200, "{}", added.body_text());
        let card = added.json()["card"]["id"].as_str().unwrap().to_string();
        let add_event = client.next_event(Duration::from_secs(2)).unwrap();
        assert_eq!(add_event["card_id"], card.as_str());
        assert_eq!(add_event["version"], 0);
        let started = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card}/start"),
            r#"{"request_id":"sse-fail-start","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let start_event = client.next_event(Duration::from_secs(2)).unwrap();
        assert_eq!(start_event["version"], 1);
        let blocked = wait_card_state(addr, &operator_pat, &card, "blocked");
        assert_eq!(blocked.json()["card"]["version"], 2);
        let settle_event = client
            .next_event(Duration::from_secs(3))
            .expect("failed settlement event");
        assert_eq!(settle_event["card_id"], card.as_str());
        assert_eq!(settle_event["version"], 2);
        assert_eq!(settle_event.as_object().unwrap().len(), 2);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_initial_auth_rejects_idle_expired_session_with_future_expiry() {
    run_async(async {
        let dir = TestDir::new("sse-idle-initial");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let session_id = login.json()["session_id"].as_str().unwrap().to_string();
        {
            let external = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
            external.busy_timeout(Duration::from_secs(2)).unwrap();
            let changed = external
                .execute(
                    "UPDATE sessions SET last_seen_at = 0 WHERE id = ?1",
                    rusqlite::params![session_id],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        let response = request(
            addr,
            "GET",
            "/api/events",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(response.status, 401, "{}", response.body_text());
        assert_ne!(response.header("content-type"), Some("text/event-stream"));
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_is_exempt_from_ordinary_connection_deadline() {
    run_async(async {
        let dir = TestDir::new("sse-deadline-exempt");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = ServerConfig::new(&state, 0);
        config.connection_timeout = Duration::from_secs(2);
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let mut client = SseClient::open(addr, "/api/events", &[("Cookie", cookie.as_str())]);
        assert_sse_headers(&client);
        std::thread::sleep(Duration::from_millis(2_200));
        assert!(!client.eof, "live SSE must outlive connection_timeout");
        let card = add_card(addr, &operator_pat, "sse-deadline-add", "DEADLINE");
        let event = client
            .next_event(Duration::from_secs(2))
            .expect("SSE after connection_timeout must still get live events");
        assert_eq!(event["card_id"], card.as_str());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_eight_stopped_streams_do_not_block_health_other_connections_or_legit_stream() {
    run_async(async {
        let dir = TestDir::new("sse-b2-eight");
        let state = dir.state();
        seed_default_users(&state);
        let ids = seed_big_running_cards(&state, 421, 14_000);
        let mut config = ServerConfig::new(&state, 0);
        // 8 stopped SSE connections + two spare connections for transient flood API, health and
        // the legitimate SSE connection (avoids transient connection-task release races).
        config.max_connections = 10;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie_op, _, login_op) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login_op.status, 200);
        let (cookie_viewer, _, login_viewer) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(login_viewer.status, 200);
        let cookies = [cookie_op, cookie_viewer];
        let mut stopped = Vec::new();
        for index in 0..MAX_CONCURRENT_SSE_CONNECTIONS {
            let cookie = &cookies[index % cookies.len()];
            let client =
                SseClient::open_stopped(addr, "/api/events", &[("Cookie", cookie.as_str())], 4096)
                    .await;
            assert_sse_headers(&client);
            stopped.push(client);
        }
        flood_stop_events(addr, &operator_pat, &ids[..420]);
        // Health/other connections work even while the 8 stopped sockets are blocked/flushing.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if try_health(addr) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "health starved with 8 stopped SSE streams"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        for client in &mut stopped {
            assert!(
                client.wait_eof(Duration::from_secs(8)),
                "stopped SSE connection must be dropped by the flush deadline"
            );
        }
        // After old connections are dropped, a legitimate SSE stream gets a slot and receives
        // a fresh event; health still responds alongside the legitimate stream.
        let (legit_cookie, _, legit_login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(legit_login.status, 200);
        let mut legit = SseClient::open(addr, "/api/events", &[("Cookie", legit_cookie.as_str())]);
        assert_sse_headers(&legit);
        let last = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{}/stop", ids[420]),
            r#"{"request_id":"flood-last","expected_version":0}"#,
        );
        assert_eq!(last.status, 200, "{}", last.body_text());
        let event = legit
            .next_event(Duration::from_secs(3))
            .expect("legit SSE stream must receive event");
        assert_eq!(event["card_id"], ids[420].as_str());
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "{}", health.body_text());
        drop(legit);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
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
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        assert!(
            reader.join().unwrap(),
            "shutdown must close open SSE streams"
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000)
            .expect("store lock released after SSE shutdown");
        drop(store);
    });
}
