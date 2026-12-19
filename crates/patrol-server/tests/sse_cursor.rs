mod support;

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use patrol_server::{start, ServerConfig};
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

fn add_card_repo(
    addr: std::net::SocketAddr,
    pat: &str,
    request_id: &str,
    repo: &str,
    key: &str,
) -> String {
    let response = post_json(
        addr,
        pat,
        "/api/cards",
        &format!(r#"{{"request_id":"{request_id}","repo":"{repo}","key":"{key}","title":"T"}}"#),
    );
    assert_eq!(response.status, 200, "{}", response.body_text());
    let body = response.json();
    body["card"]["id"].as_str().unwrap().to_string()
}

fn add_spec_card(
    addr: std::net::SocketAddr,
    pat: &str,
    request_id: &str,
    repo: &str,
) -> (String, String) {
    let response = post_json(
        addr,
        pat,
        "/api/cards",
        &format!(
            r#"{{"request_id":"{request_id}","repo":"{repo}","key":"{request_id}","title":"Spec","workflow":"spec-multi-v1","payload":{{"fixture":{{"outcome":{{"A":"succeeded","B":"succeeded","C":"succeeded"}},"review_outcome":{{"A":"scored","B":"scored","C":"scored"}},"scores":{{"A":3,"B":4,"C":3}},"review_mode":"fake-auto"}}}}}}"#
        ),
    );
    assert_eq!(response.status, 200, "{}", response.body_text());
    let body = response.json();
    (
        body["card"]["id"].as_str().unwrap().to_string(),
        body["version_token"].as_str().unwrap().to_string(),
    )
}

#[derive(Clone, Debug)]
struct SseEvent {
    id: Option<String>,
    data: Value,
}

struct SseClient {
    stream: TcpStream,
    raw: Vec<u8>,
    consumed: usize,
    text: String,
    events: Vec<SseEvent>,
    eof: bool,
    status: u16,
    headers: HashMap<String, String>,
}

impl SseClient {
    fn open(addr: std::net::SocketAddr, path: &str, extra: &[(&str, &str)]) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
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
            let mut id = None;
            let mut data: Vec<&str> = Vec::new();
            for line in event.lines() {
                if let Some(rest) = line.strip_prefix("id:") {
                    id = Some(rest.trim().to_string());
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data.push(rest.strip_prefix(' ').unwrap_or(rest));
                }
            }
            if data.is_empty() {
                continue;
            }
            let joined = data.join("\n");
            if let Ok(value) = serde_json::from_str::<Value>(&joined) {
                self.events.push(SseEvent { id, data: value });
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

    fn next_event(&mut self, timeout: Duration) -> Option<SseEvent> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.events.is_empty() {
                return Some(self.events.remove(0));
            }
            if self.eof {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            self.read_some(remaining.min(Duration::from_millis(50)));
        }
    }
}

fn wait_server_store_lock_free(state: &std::path::Path) {
    let started = Instant::now();
    loop {
        match Store::open(StoreConfig::new(state), 1_700_000_000_000) {
            Ok(store) => {
                drop(store);
                return;
            }
            Err(patrol_store::StoreError::Locked) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => panic!("store lock did not become free: {error:?}"),
        }
    }
}

fn is_sse_token(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts[0] == "v1"
        && parts[1].len() == 32
        && parts[2].len() == 32
        && parts[3].len() == 64
        && parts
            .iter()
            .skip(1)
            .all(|part| part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

#[test]
fn cursor_replay_scope_precedence_blind_head_and_sentinel() {
    run_async(async {
        let dir = TestDir::new("cursor-replay");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        let session_id = login.json()["session_id"].as_str().unwrap().to_string();

        let card_a = add_card_repo(addr, &operator_pat, "c-a-add", "repo-a", "A1");
        let _card_b = add_card_repo(addr, &operator_pat, "c-b-add", "repo-b", "B1");
        let board = request(
            addr,
            "GET",
            "/api/board?repo=repo-a",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(board.status, 200, "{}", board.body_text());
        let board_json = board.json();
        let snapshot_cursor = board_json["cursor"].as_str().unwrap().to_string();
        assert!(is_sse_token(&snapshot_cursor), "{snapshot_cursor}");
        assert!(!snapshot_cursor.contains("seq"));
        assert!(board_json["cards"].as_array().unwrap().len() == 1);
        assert_eq!(board_json["cards"][0]["id"], card_a.as_str());

        // Scope-bound cursor from repo-a rejected on global scope (MAC scope mismatch) and on
        // another repo scope before SSE headers.
        let cross_global = request(
            addr,
            "GET",
            &format!("/api/events?cursor={snapshot_cursor}"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(cross_global.status, 400, "{}", cross_global.body_text());
        let cross_repo = request(
            addr,
            "GET",
            &format!("/api/events?repo=repo-b&cursor={snapshot_cursor}"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(cross_repo.status, 400, "{}", cross_repo.body_text());

        // Replay from snapshot cursor shows only repo-a events after snapshot and then live.
        let mut client = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-a&cursor={snapshot_cursor}"),
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(client.status, 200);
        assert_eq!(client.header("content-type"), Some("text/event-stream"));
        let started = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card_a}/start"),
            r#"{"request_id":"c-a-start","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let ev1 = client
            .next_event(Duration::from_secs(3))
            .expect("start event");
        let id1 = ev1.id.clone().unwrap();
        assert!(is_sse_token(&id1));
        assert_ne!(id1, snapshot_cursor);
        assert_eq!(ev1.data.as_object().unwrap().len(), 2);
        assert_eq!(ev1.data["card_id"], card_a.as_str());
        assert_eq!(ev1.data["version"], 1);
        assert!(!ev1.data.to_string().contains(&session_id));
        assert!(!ev1.data.to_string().contains(&operator_pat));
        // The fake worker settles the legacy card to awaiting-approval (version 2).
        let ev_settle = client
            .next_event(Duration::from_secs(3))
            .expect("settle event");
        let id_settle = ev_settle.id.clone().unwrap();
        assert_eq!(ev_settle.data["card_id"], card_a.as_str());
        assert_eq!(ev_settle.data["version"], 2);
        // A repo-b event must not be delivered to repo-a scoped stream.
        let _card_b2 = add_card_repo(addr, &operator_pat, "c-b-add-2", "repo-b", "B2");
        let unexpected = client.next_event(Duration::from_millis(250));
        assert!(
            unexpected.is_none(),
            "unexpected repo-b event: {unexpected:?}"
        );

        // Last-Event-ID has precedence over stale query cursor: with header=id_settle it must
        // replay events after settle (stop only), not replay earlier events from query cursor.
        let stop = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card_a}/stop"),
            r#"{"request_id":"c-a-stop","expected_version":2}"#,
        );
        assert_eq!(stop.status, 200, "{}", stop.body_text());
        let ev2 = client
            .next_event(Duration::from_secs(3))
            .expect("stop event");
        let id2 = ev2.id.clone().unwrap();
        assert_eq!(ev2.data["version"], 3);
        drop(client);

        let mut reconnect = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-a&cursor={snapshot_cursor}"),
            &[("Cookie", cookie.as_str()), ("Last-Event-ID", id2.as_str())],
        );
        assert_eq!(reconnect.status, 200);
        assert!(reconnect.next_event(Duration::from_millis(300)).is_none());
        drop(reconnect);

        // Replay from stale query cursor with header=id_settle delivers only stop (version3).
        let mut replay = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-a&cursor={snapshot_cursor}"),
            &[
                ("Cookie", cookie.as_str()),
                ("Last-Event-ID", id_settle.as_str()),
            ],
        );
        assert_eq!(replay.status, 200);
        let ev_stop = replay
            .next_event(Duration::from_secs(3))
            .expect("replayed stop");
        assert_eq!(ev_stop.id.as_deref(), Some(id2.as_str()));
        assert_eq!(ev_stop.data["card_id"], card_a.as_str());
        assert_eq!(ev_stop.data["version"], 3);
        assert!(replay.next_event(Duration::from_millis(250)).is_none());
        drop(replay);

        // Blind spec window: SSE emits only {card_id, changed:true} without version/seq/candidate,
        // and board/card snapshots include a cursor from the same read snapshot.
        let (spec_id, spec_token) = add_spec_card(addr, &operator_pat, "spec-sse-1", "repo-a");
        let spec_show = get_json(addr, &operator_pat, &format!("/api/cards/{spec_id}"));
        assert_eq!(spec_show.status, 200, "{}", spec_show.body_text());
        assert!(is_sse_token(spec_show.json()["cursor"].as_str().unwrap()));
        let mut blind_client = SseClient::open(
            addr,
            "/api/events?repo=repo-a",
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(blind_client.status, 200);
        let started_spec = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{spec_id}/start"),
            &format!(
                r#"{{"request_id":"spec-sse-start","expected_version_token":"{spec_token}"}}"#
            ),
        );
        assert_eq!(started_spec.status, 200, "{}", started_spec.body_text());
        let mut blind_seen = 0usize;
        let mut reveal_seen = false;
        let started_wait = Instant::now();
        while started_wait.elapsed() < Duration::from_secs(12) {
            if let Some(event) = blind_client.next_event(Duration::from_millis(150)) {
                let text = event.data.to_string();
                assert!(is_sse_token(event.id.as_deref().unwrap()));
                for forbidden in [
                    "candidate",
                    "slot",
                    "harness",
                    "dispatch",
                    "seq",
                    "version_token",
                    "exec_",
                    "fake-",
                ] {
                    assert!(!text.contains(forbidden), "{forbidden} leaked in {text}");
                }
                let keys: Vec<&str> = event
                    .data
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                if keys == ["card_id", "changed"] {
                    assert_eq!(event.data["changed"], true);
                    assert_eq!(event.data["card_id"], spec_id.as_str());
                    blind_seen += 1;
                } else {
                    assert_eq!(keys, ["card_id", "version"]);
                    assert_eq!(event.data["card_id"], spec_id.as_str());
                    reveal_seen = true;
                    break;
                }
            }
            let show = get_json(addr, &operator_pat, &format!("/api/cards/{spec_id}")).json();
            if show["card"]["state"] == "awaiting-approval" && show["blind"] == false {
                // Re-read any queued reveal event and then stop.
                while let Some(event) = blind_client.next_event(Duration::from_millis(120)) {
                    let keys: Vec<&str> = event
                        .data
                        .as_object()
                        .unwrap()
                        .keys()
                        .map(String::as_str)
                        .collect();
                    assert!(
                        keys == ["card_id", "changed"] || keys == ["card_id", "version"],
                        "{event:?}"
                    );
                    if keys == ["card_id", "version"] {
                        reveal_seen = true;
                    }
                }
                if reveal_seen {
                    break;
                }
            }
        }
        assert!(blind_seen >= 1, "expected blind changed:true event(s)");
        assert!(reveal_seen, "expected R1 reveal event");
        drop(blind_client);

        // Validate/head endpoint: cookie Read, only boolean + opaque cursor keys, no seq/count.
        let head = request(
            addr,
            "GET",
            &format!("/api/events/head?repo=repo-a&cursor={snapshot_cursor}"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head.status, 200, "{}", head.body_text());
        let head_json = head.json();
        let mut head_keys: Vec<&str> = head_json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        head_keys.sort();
        assert_eq!(head_keys, ["cursor", "requires_resnapshot"]);
        assert_eq!(head_json["requires_resnapshot"], false);
        assert!(is_sse_token(head_json["cursor"].as_str().unwrap()));
        let head_text = head.body_text();
        for canary in ["seq", "version", "count", "head_count", "card_id", "exec_"] {
            assert!(!head_text.contains(canary), "{canary} in {head_text}");
        }
        assert!(
            head_json
                .as_object()
                .unwrap()
                .values()
                .all(|value| !value.is_number()),
            "head response must not expose numeric counts: {head_json}"
        );
        // Counting canary: repo-b has far fewer events but the head body shape/size is
        // identical (only the opaque token differs; no per-repo head count/identity).
        let head_b = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-b",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head_b.status, 200, "{}", head_b.body_text());
        let head_b_json = head_b.json();
        let mut head_b_keys: Vec<&str> = head_b_json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        head_b_keys.sort();
        assert_eq!(head_b_keys, ["cursor", "requires_resnapshot"]);
        assert_eq!(head_b_json["requires_resnapshot"], false);
        assert_eq!(head_b.body_text().len(), head.body_text().len());
        assert_ne!(head_b_json["cursor"], head_json["cursor"]);
        let head_invalid = request(
            addr,
            "GET",
            &format!("/api/events/head?repo=repo-a&cursor={id1}tamper"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head_invalid.status, 400, "{}", head_invalid.body_text());
        let head_cross = request(
            addr,
            "GET",
            &format!("/api/events/head?repo=repo-b&cursor={id1}"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head_cross.status, 400, "{}", head_cross.body_text());
        // Head endpoint auth negatives: bearer only, admin key, cookie+bearer, bad origin, no cookie.
        let head_path = format!("/api/events/head?repo=repo-a&cursor={id1}");
        let auth_negatives = [
            (
                "bearer only",
                request(
                    addr,
                    "GET",
                    &head_path,
                    &[
                        ("Authorization", bearer(&operator_pat).as_str()),
                        ("Content-Type", "application/json"),
                    ],
                    None,
                ),
                403,
            ),
            (
                "cookie+bearer",
                request(
                    addr,
                    "GET",
                    &head_path,
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Authorization", bearer(&operator_pat).as_str()),
                    ],
                    None,
                ),
                403,
            ),
            (
                "cookie+admin key",
                request(
                    addr,
                    "GET",
                    &head_path,
                    &[("Cookie", cookie.as_str()), ("X-Patrol-Admin-Key", "00")],
                    None,
                ),
                403,
            ),
            (
                "bad origin",
                request(
                    addr,
                    "GET",
                    &head_path,
                    &[
                        ("Cookie", cookie.as_str()),
                        ("Origin", "http://localhost:1"),
                    ],
                    None,
                ),
                403,
            ),
            (
                "no cookie",
                request(addr, "GET", &head_path, &[], None),
                401,
            ),
        ];
        for (label, response, expected) in auth_negatives {
            assert_eq!(
                response.status,
                expected,
                "{label}: {}",
                response.body_text()
            );
        }
        // GET /api/events/head is not SSE; wrong method is 405.
        let post_head = request(
            addr,
            "POST",
            &head_path,
            &[("Cookie", cookie.as_str())],
            Some("{}"),
        );
        assert_eq!(post_head.status, 405);

        // SSE invalid/tampered token errors are pre-header 400; old cursor token from another
        // scope is bound by MAC.
        let tampered = format!("{id1}x");
        let bad_events = request(
            addr,
            "GET",
            &format!("/api/events?cursor={tampered}"),
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(bad_events.status, 400);
        assert_eq!(bad_events.header("content-type"), Some("application/json"));
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // Sentinel head=0 token is authenticated, valid with no events and after the first event.
        let dir2 = TestDir::new("cursor-sentinel");
        let state2 = dir2.state();
        seed_default_users(&state2);
        let server2 = start(ServerConfig::new(&state2, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let pat2 = pat_for(addr2, "operator", "operator-password-123");
        let (cookie2, _, _) = web_login(addr2, "operator", "operator-password-123");
        let head0 = request(
            addr2,
            "GET",
            "/api/events/head",
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(head0.status, 200, "{}", head0.body_text());
        let sentinel = head0.json()["cursor"].as_str().unwrap().to_string();
        assert!(is_sse_token(&sentinel));
        assert_eq!(sentinel.split('.').nth(2).unwrap(), "0".repeat(32));
        let mut zero_stream = SseClient::open(
            addr2,
            &format!("/api/events?cursor={sentinel}"),
            &[("Cookie", cookie2.as_str())],
        );
        assert_eq!(zero_stream.status, 200);
        assert!(zero_stream.next_event(Duration::from_millis(150)).is_none());
        let card_z = add_card_repo(addr2, &pat2, "sentinel-add", "repo-s", "S1");
        let first = zero_stream
            .next_event(Duration::from_secs(3))
            .expect("add replay");
        assert_eq!(first.data["card_id"], card_z.as_str());
        assert_eq!(first.data["version"], 0);
        drop(zero_stream);
        // Sentinel remains valid after the first event while no prune exists (replays from 0).
        let replay_sentinel = request(
            addr2,
            "GET",
            &format!("/api/events/head?cursor={sentinel}"),
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(replay_sentinel.status, 200);
        assert_eq!(replay_sentinel.json()["requires_resnapshot"], false);
        let mut sentinel_stream = SseClient::open(
            addr2,
            &format!("/api/events?cursor={sentinel}"),
            &[("Cookie", cookie2.as_str())],
        );
        assert_eq!(sentinel_stream.status, 200);
        let replay_first = sentinel_stream
            .next_event(Duration::from_secs(3))
            .expect("sentinel replays first event");
        assert_eq!(replay_first.data["card_id"], card_z.as_str());
        assert_eq!(replay_first.data["version"], 0);
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn restore_rotates_epoch_and_old_cursor_is_410_without_off_by_one() {
    run_async(async {
        let dir = TestDir::new("cursor-restore-epoch");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, _) = web_login(addr, "operator", "operator-password-123");
        let head0 = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-e",
            &[("Cookie", cookie.as_str())],
            None,
        );
        let sentinel = head0.json()["cursor"].as_str().unwrap().to_string();
        let mut client = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-e&cursor={sentinel}"),
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(client.status, 200);
        let card = add_card_repo(addr, &pat, "epoch-add", "repo-e", "E1");
        let event = client.next_event(Duration::from_secs(3)).expect("event");
        let old_cursor = event.id.unwrap();
        assert_eq!(event.data["card_id"], card.as_str());
        drop(client);
        let board = request(
            addr,
            "GET",
            "/api/board?repo=repo-e",
            &[("Cookie", cookie.as_str())],
            None,
        );
        let _new_before = board.json()["cursor"].as_str().unwrap().to_string();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        wait_server_store_lock_free(&state);

        let backup_path = dir.path.join("state-r1.db");
        {
            let store = Store::open(StoreConfig::new(&state), 1).unwrap();
            store.backup_to(&backup_path).unwrap();
        }
        let target = dir.path.join("restored");
        let report =
            patrol_store::restore_backup(&backup_path, &target, 1_700_000_000_000).unwrap();
        assert_eq!(report.revoked_sessions, 1);
        // Restore rotates epoch (and revokes PAT/sessions); keep the same blind.key to prove
        // only epoch mismatch drives 410.
        std::fs::copy(state.join("blind.key"), target.join("blind.key")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            target.join("blind.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let server2 = start(ServerConfig::new(&target, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        let (cookie2, _, login2) = web_login(addr2, "operator", "operator-password-123");
        assert_eq!(login2.status, 200);
        // Old cursor epoch no longer matches -> 410 cursor_expired (not 400/off-by-one).
        let expired = request(
            addr2,
            "GET",
            &format!("/api/events?repo=repo-e&cursor={old_cursor}"),
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(expired.status, 410, "{}", expired.body_text());
        assert!(expired.body_text().contains("cursor_expired"));
        let head_old = request(
            addr2,
            "GET",
            &format!("/api/events/head?repo=repo-e&cursor={old_cursor}"),
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(head_old.status, 410, "{}", head_old.body_text());
        let fresh_head = request(
            addr2,
            "GET",
            "/api/events/head?repo=repo-e",
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(fresh_head.status, 200);
        let fresh_cursor = fresh_head.json()["cursor"].as_str().unwrap().to_string();
        assert!(is_sse_token(&fresh_cursor));
        // Existing event rows survive restore and can be replayed with the new epoch cursor.
        let board2 = request(
            addr2,
            "GET",
            "/api/board?repo=repo-e",
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(board2.status, 200, "{}", board2.body_text());
        let board_cursor = board2.json()["cursor"].as_str().unwrap().to_string();
        assert!(is_sse_token(&board_cursor));
        // Sentinel with new epoch is valid; old cursor differs only in epoch/MAC.
        let mut stream = SseClient::open(
            addr2,
            &format!("/api/events?repo=repo-e&cursor={fresh_cursor}"),
            &[("Cookie", cookie2.as_str())],
        );
        assert_eq!(stream.status, 200);
        assert!(stream.next_event(Duration::from_millis(200)).is_none());
        drop(stream);
        // The exact event row still exists (cursor was not physically deleted), but its old
        // epoch token is rejected; a new event after restore is delivered/appended.
        let add2 = post_json(
            addr2,
            &pat_of_restored(&addr2),
            "/api/cards",
            r#"{"request_id":"epoch-add-2","repo":"repo-e","key":"E2","title":"T"}"#,
        );
        assert_eq!(add2.status, 200, "{}", add2.body_text());
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        wait_server_store_lock_free(&target);
        let store = Store::open(StoreConfig::new(&target), 1).unwrap();
        let view = store.read_view().unwrap();
        let events = view.events_after(0, Some("repo-e"), 512).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.repo == "repo-e"));
        let _ = (add2, pat);
    });
}

fn pat_of_restored(addr: &std::net::SocketAddr) -> String {
    pat_for(*addr, "operator", "operator-password-123")
}

fn db_card_version(state: &std::path::Path, card_id: &str) -> i64 {
    let conn = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(2)).unwrap();
    conn.query_row(
        "SELECT version FROM cards WHERE id=?1",
        rusqlite::params![card_id],
        |row| row.get(0),
    )
    .unwrap()
}

fn db_card_event_rows(state: &std::path::Path, card_id: &str) -> Vec<(i64, String, String)> {
    let conn = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(2)).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT version, visibility, kind FROM card_events WHERE card_id=?1 ORDER BY seq ASC",
        )
        .unwrap();
    let rows = stmt
        .query_map(rusqlite::params![card_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

fn review_score_wire(packet: &Value, grade: i64) -> Value {
    let expectation = &packet["expectation"];
    let categories = serde_json::json!({
        "fidelity": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "completeness": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "testability": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "clarity": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "scope": {"score": grade, "evidence": "Synthetic fixture evidence."},
    });
    let mut findings = Vec::new();
    if grade <= 2 {
        for category in ["fidelity", "completeness", "testability", "scope"] {
            findings.push(serde_json::json!({
                "category": category,
                "severity": "minor",
                "summary": "Synthetic fixture finding."
            }));
        }
    }
    serde_json::json!({
        "schema_version": 1,
        "execution_id": expectation["expectedExecutionId"],
        "stage": "spec-review",
        "summary": "Synthetic review fixture.",
        "observed_head_sha": expectation["expectedHeadSha"],
        "inputs": expectation["expectedInputs"],
        "outputs": [],
        "skills_used": [],
        "candidate": expectation["expectedCandidate"],
        "rubric_sha256": packet["rubric_digest"],
        "status": "scored",
        "prerequisite": null,
        "categories": categories,
        "findings": findings,
    })
}

#[test]
fn blind_spec_events_public_projection_coalesced_internal_version_gap_and_reveal() {
    run_async(async {
        let dir = TestDir::new("spec-event-blind");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);
        let head = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-spec",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head.status, 200, "{}", head.body_text());
        let sentinel = head.json()["cursor"].as_str().unwrap().to_string();
        let mut stream = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-spec&cursor={sentinel}"),
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(stream.status, 200);

        let fixture = serde_json::json!({
            "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
            "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
            "scores": {"A": 3, "B": 4, "C": 3},
            "review_mode": "operator-submit",
            "reviewer_actor_id": "u-operator"
        });
        let add = post_json(
            addr,
            &admin_pat,
            "/api/cards",
            &serde_json::json!({
                "request_id": "spec-ev-add",
                "repo": "repo-spec",
                "key": "SPECEV",
                "title": "Spec",
                "workflow": "spec-multi-v1",
                "payload": {"fixture": fixture}
            })
            .to_string(),
        );
        assert_eq!(add.status, 200, "{}", add.body_text());
        let add_json = add.json();
        let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
        let start_token = add_json["version_token"].as_str().unwrap().to_string();
        // Pre-blind creation is still the public R1 shape with version 0.
        let created_frame = stream
            .next_event(Duration::from_secs(3))
            .expect("creation event");
        let created_keys: Vec<&str> = created_frame
            .data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(created_keys, ["card_id", "version"]);
        assert_eq!(created_frame.data["card_id"], card_id.as_str());
        assert_eq!(created_frame.data["version"], 0);
        let started = post_json(
            addr,
            &admin_pat,
            &format!("/api/cards/{card_id}/start"),
            &serde_json::json!({
                "request_id": "spec-ev-start",
                "expected_version_token": start_token
            })
            .to_string(),
        );
        assert_eq!(started.status, 200, "{}", started.body_text());

        // Wait for producer barrier and manual review intents.
        let wait_started = Instant::now();
        let packet_candidates: Vec<String> = loop {
            let body = get_json(addr, &operator_pat, &format!("/api/cards/{card_id}")).json();
            let reviews = body["round"]["reviews"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if reviews.len() == 3 {
                break body["round"]["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|candidate| candidate["candidate_id"].as_str().map(str::to_string))
                    .collect();
            }
            assert!(
                wait_started.elapsed() < Duration::from_secs(10),
                "reviews not created: {body}"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(packet_candidates.len(), 3);

        // Drain stream up to durable event count: blind-phase rows are changed:true only.
        let db_rows = db_card_event_rows(&state, &card_id);
        assert!(
            db_rows.len() >= 3,
            "expected create/start/barrier rows: {db_rows:?}"
        );
        assert_eq!(
            db_rows[0],
            (0, "public".to_string(), "state_transition".to_string()),
            "creation row is pre-blind public"
        );
        assert!(
            db_rows[1..]
                .iter()
                .all(|(_, visibility, _)| visibility == "blind_public"),
            "blind phase rows must be blind_public: {db_rows:?}"
        );
        let barrier_rows = db_rows
            .iter()
            .filter(|(_, _, kind)| kind == "barrier")
            .count();
        assert_eq!(
            barrier_rows, 1,
            "producer barrier must coalesce into one row"
        );
        let mut blind_frames = 1usize;
        while blind_frames < db_rows.len() {
            let event = stream
                .next_event(Duration::from_secs(3))
                .expect("blind event frame");
            let keys: Vec<&str> = event
                .data
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                ["card_id", "changed"],
                "blind frame leaked: {:?}",
                event.data
            );
            assert_eq!(event.data["changed"], true);
            assert_eq!(event.data["card_id"], card_id.as_str());
            assert!(is_sse_token(event.id.as_deref().unwrap()));
            blind_frames += 1;
        }
        let count_before_score = db_rows.len();
        let version_before_score = db_card_version(&state, &card_id);

        // Submit one internal manual score: cards.version bumps but no event/seq is created.
        let candidate = packet_candidates[0].clone();
        let show = get_json(addr, &operator_pat, &format!("/api/cards/{card_id}")).json();
        let reviews: Vec<String> = show["round"]["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|review| review["review_id"].as_str().map(str::to_string))
            .collect();
        let mut packet = None;
        for review in &reviews {
            let resp = get_json(
                addr,
                &operator_pat,
                &format!("/api/cards/{card_id}/review?candidate={candidate}&review={review}"),
            );
            if resp.status == 200 && resp.json()["candidate_id"] == candidate.as_str() {
                packet = Some(resp.json());
                break;
            }
        }
        let packet = packet.expect("review packet");
        let score = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{card_id}/review/score"),
            &serde_json::json!({
                "request_id": "spec-ev-score-1",
                "expected_version_token": packet["version_token"],
                "candidate_id": candidate,
                "review_id": packet["review_id"],
                "rubric_digest": packet["rubric_digest"],
                "round": packet["round"],
                "score_result": review_score_wire(&packet, 3),
            })
            .to_string(),
        );
        assert_eq!(score.status, 200, "{}", score.body_text());
        let version_after_score = db_card_version(&state, &card_id);
        assert_eq!(
            version_after_score,
            version_before_score + 1,
            "internal score must bump cards.version"
        );
        let rows_after_score = db_card_event_rows(&state, &card_id);
        assert_eq!(
            rows_after_score.len(),
            count_before_score,
            "internal blind score must not create card_events row/seq"
        );
        assert!(
            stream.next_event(Duration::from_millis(250)).is_none(),
            "internal score must not emit SSE event"
        );

        // Finish remaining scores; reveal must emit one public R1 frame with current version.
        for candidate in packet_candidates.iter().skip(1) {
            let body = get_json(addr, &operator_pat, &format!("/api/cards/{card_id}")).json();
            let reviews: Vec<String> = body["round"]["reviews"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|review| review["review_id"].as_str().map(str::to_string))
                .collect();
            let mut packet = None;
            for review in &reviews {
                let resp = get_json(
                    addr,
                    &operator_pat,
                    &format!("/api/cards/{card_id}/review?candidate={candidate}&review={review}"),
                );
                if resp.status == 200 && resp.json()["candidate_id"] == candidate.as_str() {
                    packet = Some(resp.json());
                    break;
                }
            }
            let packet = packet.expect("packet");
            let score = post_json(
                addr,
                &operator_pat,
                &format!("/api/cards/{card_id}/review/score"),
                &serde_json::json!({
                    "request_id": format!("spec-ev-score-{candidate}"),
                    "expected_version_token": packet["version_token"],
                    "candidate_id": candidate,
                    "review_id": packet["review_id"],
                    "rubric_digest": packet["rubric_digest"],
                    "round": packet["round"],
                    "score_result": review_score_wire(&packet, 3),
                })
                .to_string(),
            );
            assert_eq!(score.status, 200, "{}", score.body_text());
        }
        let reveal_started = Instant::now();
        let revealed_body = loop {
            let body = get_json(addr, &admin_pat, &format!("/api/cards/{card_id}")).json();
            if body["blind"] == false && body["card"]["state"] == "awaiting-approval" {
                break body;
            }
            assert!(reveal_started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(25));
        };
        // Drain all frames up to the durable row count.
        let final_rows = db_card_event_rows(&state, &card_id);
        assert!(
            final_rows.len() > count_before_score,
            "expected reveal/rework event rows"
        );
        let mut all_frames = Vec::new();
        let remaining_needed = final_rows.len() - blind_frames;
        while all_frames.len() < remaining_needed {
            if let Some(event) = stream.next_event(Duration::from_secs(3)) {
                all_frames.push(event);
            } else {
                panic!(
                    "missing frames: have 1 + {} + {} need {} rows {:?}",
                    blind_frames - 1,
                    all_frames.len(),
                    final_rows.len(),
                    final_rows
                );
            }
        }
        let final_version = db_card_version(&state, &card_id);
        // Version gaps from internal score mutations: more card versions than events.
        assert!(
            final_version > final_rows.len() as i64,
            "version {} should exceed event rows {} (gap proved)",
            final_version,
            final_rows.len()
        );
        let mut public_frames = Vec::new();
        for frame in &all_frames {
            let keys: Vec<&str> = frame
                .data
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            if keys == ["card_id", "changed"] {
                assert_eq!(frame.data["changed"], true);
                assert_eq!(frame.data["card_id"], card_id.as_str());
            } else {
                assert_eq!(
                    keys,
                    ["card_id", "version"],
                    "unexpected frame {:?}",
                    frame.data
                );
                assert_eq!(frame.data["card_id"], card_id.as_str());
                public_frames.push(frame.data.clone());
                // Old blind rows reprojected at send time after reveal use row version, never
                // a stale candidate/internal field.
                assert!(!frame.data.to_string().contains("candidate"));
            }
            assert!(is_sse_token(frame.id.as_deref().unwrap()));
        }
        assert!(
            !public_frames.is_empty(),
            "reveal must emit public version frame; frames {:?}",
            all_frames
        );
        assert_eq!(
            public_frames.last().unwrap()["version"],
            final_version,
            "reveal frame carries reveal version (clients must not infer from gaps)"
        );
        // Exactly one public reveal row in DB and no per-candidate/internal score rows.
        let reveal_rows = final_rows
            .iter()
            .filter(|(_, visibility, kind)| visibility == "public" && kind == "reveal")
            .count();
        assert_eq!(reveal_rows, 1, "{final_rows:?}");
        let row_versions: Vec<i64> = final_rows.iter().map(|(version, _, _)| *version).collect();
        assert!(row_versions.contains(&0));
        assert!(row_versions.windows(2).any(|pair| pair[1] - pair[0] > 1));

        // Collective approval action emits one public collective row/frame (post-reveal).
        let selection_id = revealed_body["selection_id"].as_str().unwrap().to_string();
        let digest = revealed_body["digest"].as_str().unwrap().to_string();
        let approve_token = revealed_body["version_token"].as_str().unwrap().to_string();
        let approve = post_json(
            addr,
            &admin_pat,
            &format!("/api/cards/{card_id}/approve"),
            &serde_json::json!({
                "request_id": "spec-ev-approve",
                "expected_version_token": approve_token,
                "selection_id": selection_id,
                "digest": digest,
            })
            .to_string(),
        );
        assert_eq!(approve.status, 200, "{}", approve.body_text());
        let done_version = db_card_version(&state, &card_id);
        let after_approve_rows = db_card_event_rows(&state, &card_id);
        assert_eq!(after_approve_rows.len(), final_rows.len() + 1);
        assert_eq!(
            after_approve_rows.last().unwrap(),
            &(done_version, "public".to_string(), "collective".to_string())
        );
        let done_frame = stream
            .next_event(Duration::from_secs(3))
            .expect("approval collective frame");
        let done_keys: Vec<&str> = done_frame
            .data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(done_keys, ["card_id", "version"]);
        assert_eq!(done_frame.data["card_id"], card_id.as_str());
        assert_eq!(done_frame.data["version"], done_version);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

fn seed_big_running_cards_for_cursor(
    state: &std::path::Path,
    count: usize,
    id_len: usize,
) -> Vec<String> {
    use patrol_store::{
        ActorContext, ActorKind as StoreActorKind, AuditRecord, CardKind, CardState, NewCard,
        Origin, Stage, Store as SeedStore, StoreConfig,
    };
    let store = SeedStore::open(StoreConfig::new(state), 1_700_000_000_000).unwrap();
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let ids = store
        .write(actor, 1_700_000_000_000, move |txn| {
            let mut ids = Vec::new();
            for index in 0..count {
                let prefix = format!("bigcursor{index:04}_");
                let card_id = format!("{prefix}{}", "z".repeat(id_len - prefix.len()));
                let mut card = NewCard::new(
                    card_id.clone(),
                    "repo",
                    format!("BCUR{index}"),
                    CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = CardState::Running;
                card.stage = Some(Stage::Spec);
                card.attempt = Some(0);
                card.version = 0;
                card.payload = "{}".to_string();
                let audit =
                    AuditRecord::new(format!("aud-bigcursor-{index}"), "card.seed", "card", "ok");
                txn.create_card(&audit, card)?;
                ids.push(card_id);
            }
            Ok(ids)
        })
        .unwrap();
    drop(store);
    ids
}

fn collect_sse_events(mut client: SseClient, expected: usize) -> (SseClient, Vec<SseEvent>) {
    let started = Instant::now();
    let mut events = Vec::with_capacity(expected);
    while events.len() < expected {
        let event = client
            .next_event(Duration::from_secs(10))
            .unwrap_or_else(|| {
                panic!(
                    "stream stalled at {}/{} events after {:?} (eof={})",
                    events.len(),
                    expected,
                    started.elapsed(),
                    client.eof
                )
            });
        events.push(event);
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "reader exceeded 90s for {} events",
            expected
        );
    }
    (client, events)
}

#[test]
fn two_sessions_burst_500_replay_live_race_resume_and_persisted() {
    run_async(async {
        let dir = TestDir::new("cursor-burst-race");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let (admin_cookie, _, admin_login) = web_login(addr, "admin", "admin-password-123");
        let (op_cookie, _, op_login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(admin_login.status, 200);
        assert_eq!(op_login.status, 200);

        // Sentinel cursor captured before any repo-burst event (head=0).
        let head = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-burst",
            &[("Cookie", admin_cookie.as_str())],
            None,
        );
        assert_eq!(head.status, 200, "{}", head.body_text());
        let sentinel = head.json()["cursor"].as_str().unwrap().to_string();
        assert_eq!(sentinel.split('.').nth(2).unwrap(), "0".repeat(32));

        // Commit half the burst before opening streams, then open both (replaying those) and
        // race the second half as live commits while replay is still draining.
        let mut created = Vec::new();
        for index in 0..250 {
            created.push(add_card_repo(
                addr,
                &admin_pat,
                &format!("burst-a-{index}"),
                "repo-burst",
                &format!("BA{index}"),
            ));
        }
        let c1 = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-burst&cursor={sentinel}"),
            &[("Cookie", admin_cookie.as_str())],
        );
        let c2 = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-burst&cursor={sentinel}"),
            &[("Cookie", op_cookie.as_str())],
        );
        assert_eq!(c1.status, 200);
        assert_eq!(c2.status, 200);
        let r1 = std::thread::spawn(move || collect_sse_events(c1, 500));
        let r2 = std::thread::spawn(move || collect_sse_events(c2, 500));
        for index in 250..500 {
            created.push(add_card_repo(
                addr,
                &admin_pat,
                &format!("burst-b-{index}"),
                "repo-burst",
                &format!("BB{index}"),
            ));
        }
        let (c1, events1) = r1.join().expect("reader1");
        let (c2, events2) = r2.join().expect("reader2");
        drop(c1);
        drop(c2);
        assert_eq!(events1.len(), 500);
        assert_eq!(events2.len(), 500);
        let ids1: BTreeSet<String> = events1
            .iter()
            .map(|event| event.id.clone().expect("id"))
            .collect();
        let ids2: BTreeSet<String> = events2
            .iter()
            .map(|event| event.id.clone().expect("id"))
            .collect();
        assert_eq!(ids1.len(), 500, "no duplicate cursor in session 1");
        assert_eq!(ids2.len(), 500, "no duplicate cursor in session 2");
        assert_eq!(
            ids1, ids2,
            "both sessions receive the same persisted cursor set"
        );
        for (index, event) in events1.iter().enumerate() {
            assert_eq!(event.data["card_id"], created[index].as_str());
            assert_eq!(event.data["version"], 0);
            assert!(is_sse_token(event.id.as_deref().unwrap()));
        }
        // Same order/no gaps across both sessions (commit order == seq order).
        let order1: Vec<String> = events1
            .iter()
            .map(|event| event.data["card_id"].as_str().unwrap().to_string())
            .collect();
        let order2: Vec<String> = events2
            .iter()
            .map(|event| event.data["card_id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(order1, created);
        assert_eq!(order2, created);

        // Resume from the 250th processed cursor; replay 250 remaining rows then race one live
        // commit; no gap/duplicate across replay -> live.
        let resume_cursor = events1[249].id.clone().unwrap();
        let mut resumed = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-burst&cursor={resume_cursor}"),
            &[("Cookie", admin_cookie.as_str())],
        );
        assert_eq!(resumed.status, 200);
        let extra = add_card_repo(addr, &admin_pat, "burst-extra", "repo-burst", "BEXTRA");
        let mut resumed_events = Vec::new();
        while resumed_events.len() < 251 {
            let event = resumed
                .next_event(Duration::from_secs(5))
                .expect("replay+live event");
            resumed_events.push(event);
        }
        assert_eq!(
            resumed_events
                .iter()
                .map(|event| event.id.clone().unwrap())
                .collect::<BTreeSet<_>>()
                .len(),
            251,
            "resume replay->live must not duplicate"
        );
        for (offset, event) in resumed_events.iter().take(250).enumerate() {
            assert_eq!(event.data["card_id"], created[250 + offset].as_str());
            assert_eq!(
                event.id.as_deref(),
                Some(events1[250 + offset].id.as_deref().unwrap())
            );
        }
        assert_eq!(resumed_events[250].data["card_id"], extra.as_str());
        assert_eq!(resumed_events[250].data["version"], 0);
        let extra_cursor = resumed_events[250].id.clone().unwrap();
        assert!(resumed.next_event(Duration::from_millis(250)).is_none());

        // Reconnect at head cursor replays nothing (no off-by-one).
        let mut at_head = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-burst&cursor={extra_cursor}"),
            &[("Cookie", op_cookie.as_str())],
        );
        assert_eq!(at_head.status, 200);
        assert!(at_head.next_event(Duration::from_millis(250)).is_none());
        drop(at_head);
        drop(resumed);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        wait_server_store_lock_free(&state);

        // Durable journal holds every public event (501), none lost; no repo-b event delivered.
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let rows = view.events_after(0, Some("repo-burst"), 512).unwrap();
        assert_eq!(rows.len(), 501);
        let mut seqs = BTreeSet::new();
        for row in &rows {
            assert!(seqs.insert(row.seq));
            assert!(row.repo == "repo-burst");
            assert_eq!(row.version, 0);
        }
        assert_eq!(rows.len(), 501);
    });
}

#[test]
fn slow_client_large_frames_resumes_from_last_processed_cursor() {
    run_async(async {
        let dir = TestDir::new("cursor-slow-full");
        let state = dir.state();
        seed_default_users(&state);
        let ids = seed_big_running_cards_for_cursor(&state, 50, 14_000);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, login) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login.status, 200);
        // No cursor: start at current head (seeded creation events are not replayed).
        let mut slow = SseClient::open(
            addr,
            "/api/events?repo=repo",
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(slow.status, 200);
        let first_stop = post_json(
            addr,
            &operator_pat,
            &format!("/api/cards/{}/stop", ids[0]),
            r#"{"request_id":"slow-stop-0","expected_version":0}"#,
        );
        assert_eq!(first_stop.status, 200, "{}", first_stop.body_text());
        let first_event = slow
            .next_event(Duration::from_secs(5))
            .expect("first event");
        let last_processed = first_event.id.clone().expect("cursor");
        assert_eq!(first_event.data["card_id"], ids[0].as_str());
        assert!(is_sse_token(&last_processed));
        // Stop all remaining cards while the client never reads: 14 KiB frames accumulate
        // without blocking the writer/API or unbounded server buffering.
        for (offset, card_id) in ids.iter().enumerate().skip(1) {
            let stop = post_json(
                addr,
                &operator_pat,
                &format!("/api/cards/{card_id}/stop"),
                &format!(r#"{{"request_id":"slow-stop-{offset}","expected_version":0}}"#),
            );
            assert_eq!(stop.status, 200, "stop {offset}: {}", stop.body_text());
        }
        // Abandon the slow client (queue-full cancellation/close is verified deterministically
        // in the sse unit test) and resume from the last processed cursor.
        drop(slow);
        // Resume from the last processed cursor: every remaining persisted event is delivered
        // exactly once (no gap from the closed stream).
        let mut resumed = SseClient::open(
            addr,
            &format!("/api/events?repo=repo&cursor={last_processed}"),
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(resumed.status, 200);
        let mut resumed_events = Vec::new();
        while resumed_events.len() < ids.len() - 1 {
            let event = resumed
                .next_event(Duration::from_secs(3))
                .expect("resumed remaining event");
            resumed_events.push(event);
        }
        let mut seen_cursors = BTreeSet::new();
        let mut seen_cards = BTreeSet::new();
        for event in &resumed_events {
            assert!(seen_cursors.insert(event.id.clone().unwrap()));
            assert!(seen_cards.insert(event.data["card_id"].as_str().unwrap().to_string()));
        }
        assert_eq!(seen_cursors.len(), ids.len() - 1);
        assert_eq!(seen_cards.len(), ids.len() - 1);
        for card_id in ids.iter().skip(1) {
            assert!(seen_cards.contains(card_id), "missing resumed card");
        }
        assert!(resumed.next_event(Duration::from_millis(250)).is_none());
        drop(resumed);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn sse_sustained_ten_events_per_second_60s_stream_real_persisted() {
    run_async(async {
        let dir = TestDir::new("cursor-sustained-10eps");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let (cookie, _, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);
        let head = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-sustain",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(head.status, 200);
        let sentinel = head.json()["cursor"].as_str().unwrap().to_string();
        let stream = SseClient::open(
            addr,
            &format!("/api/events?repo=repo-sustain&cursor={sentinel}"),
            &[("Cookie", cookie.as_str())],
        );
        assert_eq!(stream.status, 200);
        let reader = std::thread::spawn(move || collect_sse_events(stream, 600));
        let started = Instant::now();
        let mut created = Vec::with_capacity(600);
        let mut max_request = Duration::ZERO;
        for index in 0..600u64 {
            let target = started + Duration::from_millis((index + 1) * 100);
            let now = Instant::now();
            if target > now {
                std::thread::sleep(target - now);
            }
            let request_started = Instant::now();
            created.push(add_card_repo(
                addr,
                &admin_pat,
                &format!("sustain-{index}"),
                "repo-sustain",
                &format!("SUS{index}"),
            ));
            let took = request_started.elapsed();
            max_request = max_request.max(took);
            assert!(
                took < Duration::from_secs(2),
                "writer/API stalled for {:?} at event {index}",
                took
            );
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(60),
            "sustained window must be >= 60s with 10 ev/s, took {:?}",
            elapsed
        );
        assert!(
            elapsed < Duration::from_secs(80),
            "sustained window overran: {:?}",
            elapsed
        );
        let (_stream, events) = reader.join().expect("sustained reader");
        assert_eq!(events.len(), 600);
        let mut cursors = BTreeSet::new();
        let mut delivered_ids = Vec::with_capacity(600);
        for event in &events {
            assert!(cursors.insert(event.id.clone().unwrap()));
            assert_eq!(event.data["version"], 0);
            delivered_ids.push(event.data["card_id"].as_str().unwrap().to_string());
            assert!(is_sse_token(event.id.as_deref().unwrap()));
        }
        assert_eq!(delivered_ids, created);
        assert!(
            max_request < Duration::from_secs(2),
            "max add request {:?}",
            max_request
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        wait_server_store_lock_free(&state);
        // Persisted public journal count equals delivered/resumed count (600), none lost.
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let rows = view.events_after(0, Some("repo-sustain"), 512).unwrap();
        let mut seq = rows.last().map(|row| row.seq).unwrap_or(0);
        let mut persisted = rows.len();
        while persisted < 600 {
            let page = view.events_after(seq, Some("repo-sustain"), 512).unwrap();
            assert!(!page.is_empty());
            seq = page.last().unwrap().seq;
            persisted += page.len();
        }
        assert_eq!(persisted, 600);
        assert_eq!(
            view.event_head(Some("repo-sustain")).unwrap().unwrap().seq,
            600
        );
    });
}

#[test]
fn restart_preserves_epoch_cursor_and_recovery_replays_do_not_duplicate_events() {
    run_async(async {
        let dir = TestDir::new("cursor-restart-recovery");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let (cookie, _, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);
        let card_id = add_card_repo(addr, &admin_pat, "restart-add", "repo-r", "R1");
        let started = post_json(
            addr,
            &admin_pat,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"restart-start","expected_version":0}"#,
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let wait_started = Instant::now();
        loop {
            let body = get_json(addr, &admin_pat, &format!("/api/cards/{card_id}")).json();
            if body["card"]["state"] == "awaiting-approval" {
                break;
            }
            assert!(wait_started.elapsed() < Duration::from_secs(8), "{body}");
            std::thread::sleep(Duration::from_millis(25));
        }
        let rows_before = db_card_event_rows(&state, &card_id);
        assert_eq!(
            rows_before
                .iter()
                .map(|(version, _, _)| *version)
                .collect::<Vec<_>>(),
            vec![0, 1, 2],
            "add/start/settle events exactly once: {rows_before:?}"
        );
        let head = request(
            addr,
            "GET",
            "/api/events/head?repo=repo-r",
            &[("Cookie", cookie.as_str())],
            None,
        );
        let old_cursor = head.json()["cursor"].as_str().unwrap().to_string();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        wait_server_store_lock_free(&state);

        // Restart (admin.key rotates, blind.key/epoch persist): no new/duplicate recovery events
        // and the old cursor stays valid (not 410) because only restore rotates epoch.
        let server2 = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr2 = server2.local_addr();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(db_card_event_rows(&state, &card_id), rows_before);
        // Port changed: web cookie is port-bound; login again on the new port while the cursor
        // Mac still verifies with the persisted blind.key and unchanged epoch.
        let (cookie2, _, login2) = web_login(addr2, "admin", "admin-password-123");
        assert_eq!(login2.status, 200);
        let head_valid = request(
            addr2,
            "GET",
            &format!("/api/events/head?repo=repo-r&cursor={old_cursor}"),
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(head_valid.status, 200, "{}", head_valid.body_text());
        assert_eq!(head_valid.json()["requires_resnapshot"], false);
        let mut stream = SseClient::open(
            addr2,
            &format!("/api/events?repo=repo-r&cursor={old_cursor}"),
            &[("Cookie", cookie2.as_str())],
        );
        assert_eq!(stream.status, 200);
        assert!(stream.next_event(Duration::from_millis(250)).is_none());

        // API request replay after restart must not emit another event.
        let admin_pat2 = pat_for(addr2, "admin", "admin-password-123");
        let replay = post_json(
            addr2,
            &admin_pat2,
            &format!("/api/cards/{card_id}/start"),
            r#"{"request_id":"restart-start","expected_version":0}"#,
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(db_card_event_rows(&state, &card_id), rows_before);
        // A new commit after restart flows from the preserved cursor.
        let new_card = add_card_repo(addr2, &admin_pat2, "restart-add-2", "repo-r", "R2");
        let live = stream
            .next_event(Duration::from_secs(3))
            .expect("new event after restart");
        assert_eq!(live.data["card_id"], new_card.as_str());
        assert_eq!(live.data["version"], 0);
        assert!(db_card_event_rows(&state, &new_card).len() == 1);
        drop(stream);
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn blind_event_rhythm_count_canary_independent_of_slot_permutation() {
    run_async(async {
        let dir = TestDir::new("spec-event-perm");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let fixtures = [
            serde_json::json!({"outcome":{"A":"succeeded","B":"succeeded","C":"succeeded"},"review_outcome":{"A":"scored","B":"scored","C":"scored"},"scores":{"A":3,"B":4,"C":3},"review_mode":"fake-auto"}),
            serde_json::json!({"outcome":{"A":"succeeded","B":"succeeded","C":"succeeded"},"review_outcome":{"A":"scored","B":"scored","C":"scored"},"scores":{"A":4,"B":3,"C":3},"review_mode":"fake-auto"}),
        ];
        let mut cards = Vec::new();
        for (index, fixture) in fixtures.iter().enumerate() {
            let add = post_json(
                addr,
                &admin_pat,
                "/api/cards",
                &serde_json::json!({
                    "request_id": format!("perm-add-{index}"),
                    "repo": "repo-perm",
                    "key": format!("PERM{index}"),
                    "title": "Spec",
                    "workflow": "spec-multi-v1",
                    "payload": {"fixture": fixture}
                })
                .to_string(),
            );
            assert_eq!(add.status, 200, "{}", add.body_text());
            let json = add.json();
            let card_id = json["card"]["id"].as_str().unwrap().to_string();
            let token = json["version_token"].as_str().unwrap().to_string();
            let start = post_json(
                addr,
                &admin_pat,
                &format!("/api/cards/{card_id}/start"),
                &serde_json::json!({"request_id": format!("perm-start-{index}"), "expected_version_token": token})
                    .to_string(),
            );
            assert_eq!(start.status, 200, "{}", start.body_text());
            cards.push(card_id);
        }
        let started = Instant::now();
        loop {
            let mut all_revealed = true;
            for card_id in &cards {
                let body = get_json(addr, &admin_pat, &format!("/api/cards/{card_id}")).json();
                if body["blind"] != false || body["card"]["state"] != "awaiting-approval" {
                    all_revealed = false;
                }
            }
            if all_revealed {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(15), "not revealed");
            std::thread::sleep(Duration::from_millis(30));
        }
        let rows_a = db_card_event_rows(&state, &cards[0]);
        let rows_b = db_card_event_rows(&state, &cards[1]);
        assert_eq!(
            rows_a.len(),
            4,
            "create/start/barrier/reveal only: {rows_a:?}"
        );
        assert_eq!(
            rows_b.len(),
            4,
            "permuted fixture must emit identical count: {rows_b:?}"
        );
        let shape = |rows: &[(i64, String, String)]| -> Vec<(String, String)> {
            rows.iter()
                .map(|(_, visibility, kind)| (visibility.clone(), kind.clone()))
                .collect()
        };
        assert_eq!(shape(&rows_a), shape(&rows_b));
        assert_eq!(
            shape(&rows_a),
            vec![
                ("public".to_string(), "state_transition".to_string()),
                ("blind_public".to_string(), "state_transition".to_string()),
                ("blind_public".to_string(), "barrier".to_string()),
                ("public".to_string(), "reveal".to_string()),
            ]
        );
        // One public reveal only; no per-candidate/per-producer rows.
        for rows in [&rows_a, &rows_b] {
            assert_eq!(
                rows.iter()
                    .filter(|(_, visibility, kind)| visibility == "public" && kind == "reveal")
                    .count(),
                1
            );
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}
