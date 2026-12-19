//! R6.3.2 exporter probes without the daemon: loopback client (deadline, framing, chunked,
//! redirect), response classification, endpoint/config fail-closed, key/token files, frozen DTO
//! shape/ids, and the bounded exporter (lost ack, conflict, auth latch, retry bound, caps).

mod support;
mod trace_support;

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

use patrol_server::trace::client::{self, ClientError};
use patrol_server::trace::config::{parse_config, parse_endpoint};
use patrol_server::trace::dto::{self, SkipReason};
use patrol_server::trace::exporter::{classify, SendOutcome};
use patrol_server::trace::{BearerToken, Exporter, TraceCounters, TraceKey, TraceKeyStatus};
use patrol_store::{CardEventKind, CardState, PublicCardMetrics, PublicEventCapture, Stage};
use support::TestDir;
use trace_support::*;

const KEY: [u8; 32] = [0x5a; 32];

fn capture(kind: CardEventKind, state: CardState, round: Option<u64>) -> PublicEventCapture {
    PublicEventCapture {
        seq: 7,
        card_id: "card-raw-SECRET-ID".to_string(),
        repo: "repo-internal".to_string(),
        version: 3,
        kind,
        cursor_id: [0x11; 16],
        stream_epoch: [0x22; 16],
        created_at: 1_700_000_000_123,
        state,
        stage: Some(Stage::SpecReview),
        public_round: round,
        metrics: PublicCardMetrics {
            duration_ms: 360_000,
            rework_count: 1,
            execution_count: 6,
        },
    }
}

fn config_json(endpoint: &str, token_file: &str, extra: &str) -> String {
    format!(
        r#"{{"enabled":true,"endpoint":"{endpoint}","token_file":"{token_file}","allowed_pairs":[{{"repo":"repo-internal","project":"patrolworks","repository":"patrol"}}]{extra}}}"#
    )
}

fn pairs() -> Vec<patrol_server::trace::config::TracePair> {
    parse_config(config_json("http://127.0.0.1:9", "/unused/token", "").as_bytes())
        .unwrap()
        .pairs
}

fn serve_raw(response: Vec<u8>, delay_between: Option<Duration>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            match delay_between {
                Some(wait) => {
                    for byte in response {
                        if stream.write_all(&[byte]).is_err() {
                            return;
                        }
                        std::thread::sleep(wait);
                    }
                }
                None => {
                    let _ = stream.write_all(&response);
                }
            }
        }
    });
    addr
}

fn get(addr: std::net::SocketAddr, timeout: Duration) -> Result<client::Response, ClientError> {
    client::request(addr, "GET", "/x", None, None, Instant::now() + timeout)
}

#[test]
fn endpoint_parser_accepts_only_literal_loopback_with_explicit_port() {
    assert!(parse_endpoint("http://127.0.0.1:4318").is_ok());
    assert!(parse_endpoint("http://[::1]:4318/").is_ok());
    for bad in [
        "https://127.0.0.1:4318",
        "http://localhost:4318",
        "http://10.0.0.1:4318",
        "http://0.0.0.0:4318",
        "http://user@127.0.0.1:4318",
        "http://127.0.0.1:4318/v1",
        "http://127.0.0.1:4318?x=1",
        "http://127.0.0.1:4318#f",
        "http://127.0.0.1",
        "http://127.0.0.1:",
        "http://127.0.0.1:0",
        "http://127.0.0.1:04318",
        "http://127.0.0.1:99999",
        "http://[::ffff:127.0.0.1]:4318",
        "127.0.0.1:4318",
    ] {
        assert!(parse_endpoint(bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn config_is_closed_and_fail_closed() {
    let ok =
        parse_config(config_json("http://127.0.0.1:4318", "/abs/token", "").as_bytes()).unwrap();
    assert!(ok.enabled && !ok.required);
    assert_eq!(ok.queue_max_events, 256);
    assert_eq!(ok.queue_max_bytes, 256 * 1024);
    let debug = format!("{ok:?}");
    assert!(
        !debug.contains("/abs/token") && !debug.contains("repo-internal"),
        "{debug}"
    );
    for bad in [
        config_json("http://127.0.0.1:4318", "/abs/token", r#","surprise":1"#),
        config_json("http://127.0.0.1:4318", "relative/token", ""),
        config_json("http://127.0.0.1:4318", "/abs/../token", ""),
        config_json("http://localhost:4318", "/abs/token", ""),
        config_json("http://127.0.0.1:4318", "/abs/token", r#","queue_max_events":257"#),
        config_json("http://127.0.0.1:4318", "/abs/token", r#","queue_max_bytes":262145"#),
        config_json("http://127.0.0.1:4318", "/abs/token", r#","queue_max_bytes":255"#),
        config_json("http://127.0.0.1:4318", "/abs/token", r#","max_attempts":0"#),
        config_json("http://127.0.0.1:4318", "/abs/token", r#","request_timeout_ms":60000"#),
        r#"{"enabled":false,"required":true,"endpoint":"http://127.0.0.1:1","token_file":"/a","allowed_pairs":[{"repo":"r","project":"p","repository":"q"}]}"#.to_string(),
        r#"{"enabled":true,"endpoint":"http://127.0.0.1:1","token_file":"/a","allowed_pairs":[]}"#.to_string(),
        r#"{"enabled":true,"endpoint":"http://127.0.0.1:1","token_file":"/a","allowed_pairs":[{"repo":"r","project":"Bad","repository":"q"}]}"#.to_string(),
        r#"{"enabled":true,"endpoint":"http://127.0.0.1:1","token_file":"/a","allowed_pairs":[{"repo":"r","project":"p","repository":"q"},{"repo":"r","project":"p2","repository":"q2"}]}"#.to_string(),
        "not json".to_string(),
    ] {
        assert!(parse_config(bad.as_bytes()).is_err(), "accepted {bad}");
    }
    // Lowering caps is allowed.
    let low = parse_config(
        config_json(
            "http://127.0.0.1:4318",
            "/abs/token",
            r#","queue_max_events":4,"queue_max_bytes":2048"#,
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!((low.queue_max_events, low.queue_max_bytes), (4, 2048));
}

#[test]
fn client_bounded_framing_chunked_and_total_deadline() {
    let ok = serve_raw(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        None,
    );
    assert_eq!(get(ok, Duration::from_secs(2)).unwrap().body, b"{}");
    let chunked = serve_raw(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(chunked, Duration::from_secs(2)).unwrap().body,
        b"{\"a\":1}"
    );
    let oversize_cl = serve_raw(
        b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(oversize_cl, Duration::from_secs(2)),
        Err(ClientError::Oversize)
    );
    let oversize_chunk = serve_raw(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFF\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(oversize_chunk, Duration::from_secs(2)),
        Err(ClientError::Oversize)
    );
    let both = serve_raw(
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(both, Duration::from_secs(2)),
        Err(ClientError::Malformed)
    );
    let bad_chunk = serve_raw(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(bad_chunk, Duration::from_secs(2)),
        Err(ClientError::Malformed)
    );
    let gzip = serve_raw(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
        None,
    );
    assert_eq!(
        get(gzip, Duration::from_secs(2)),
        Err(ClientError::Malformed)
    );
    // Redirects are returned as a status and never followed.
    let redirect = serve_raw(
        b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\nContent-Length: 0\r\n\r\n".to_vec(),
        None,
    );
    let response = get(redirect, Duration::from_secs(2)).unwrap();
    assert_eq!(response.status, 302);
    assert_eq!(classify(Ok(response)), SendOutcome::PermanentRedirect);
    // Trickling server: the single total deadline bounds the whole exchange.
    let slow = serve_raw(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        Some(Duration::from_millis(40)),
    );
    let started = Instant::now();
    assert_eq!(
        get(slow, Duration::from_millis(300)),
        Err(ClientError::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    // Nothing listening: network error, bounded.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(matches!(
        get(closed, Duration::from_millis(500)),
        Err(ClientError::Network) | Err(ClientError::Timeout)
    ));
    // Non-loopback targets are refused before connecting.
    let external: std::net::SocketAddr = "10.255.255.1:80".parse().unwrap();
    assert_eq!(
        get(external, Duration::from_millis(100)),
        Err(ClientError::Malformed)
    );
}

#[test]
fn client_sends_loopback_host_bearer_and_ndjson_once() {
    let ready = Arc::new(AtomicBool::new(true));
    let receiver = FakeReceiver::start(contract_script(ready));
    let body = b"{\"x\":1}\n";
    let response = client::request(
        receiver.addr,
        "POST",
        "/v1/trace",
        Some(TOKEN),
        Some(("application/x-ndjson", body)),
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(response.status, 200);
    let recorded = receiver.traces();
    assert_eq!(recorded.len(), 1);
    let req = &recorded[0];
    assert_eq!(
        req.header("host"),
        Some(format!("127.0.0.1:{}", receiver.addr.port()).as_str())
    );
    assert_eq!(
        req.header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(req.header("content-type"), Some("application/x-ndjson"));
    assert_eq!(req.body, body);
    assert!(req.header("proxy-authorization").is_none());
}

#[test]
fn classification_matrix_never_masks_errors_as_duplicates() {
    let resp = |status: u16, body: &str| {
        Ok(client::Response {
            status,
            body: body.as_bytes().to_vec(),
        })
    };
    assert_eq!(
        classify(resp(200, r#"{"accepted":1,"duplicates":0}"#)),
        SendOutcome::Accepted
    );
    assert_eq!(
        classify(resp(200, r#"{"accepted":0,"duplicates":1}"#)),
        SendOutcome::Duplicate
    );
    assert_eq!(
        classify(resp(200, r#"{"accepted":0,"duplicates":0}"#)),
        SendOutcome::PermanentMalformed
    );
    assert_eq!(
        classify(resp(200, "garbage")),
        SendOutcome::PermanentMalformed
    );
    assert_eq!(
        classify(resp(
            400,
            r#"{"code":3,"message":"idempotency conflict","error":{"code":"conflict"}}"#
        )),
        SendOutcome::Conflict
    );
    assert_eq!(
        classify(resp(400, r#"{"code":3,"message":"invalid trace event"}"#)),
        SendOutcome::PermanentStatus
    );
    assert_eq!(
        classify(resp(400, r#"{"error":{"code":"other"}}"#)),
        SendOutcome::PermanentStatus
    );
    assert_eq!(
        classify(resp(409, r#"{"error":{"code":"conflict"}}"#)),
        SendOutcome::PermanentStatus,
        "409 is never dedup"
    );
    assert_eq!(classify(resp(401, "")), SendOutcome::PermanentAuth);
    assert_eq!(classify(resp(403, "")), SendOutcome::PermanentAuth);
    assert_eq!(classify(resp(301, "")), SendOutcome::PermanentRedirect);
    assert_eq!(classify(resp(429, "")), SendOutcome::RetryStatus);
    assert_eq!(classify(resp(503, "")), SendOutcome::RetryStatus);
    assert_eq!(classify(resp(500, "")), SendOutcome::RetryStatus);
    assert_eq!(classify(resp(404, "")), SendOutcome::PermanentStatus);
    assert_eq!(
        classify(Err(ClientError::Timeout)),
        SendOutcome::RetryTimeout
    );
    assert_eq!(
        classify(Err(ClientError::Network)),
        SendOutcome::RetryNetwork
    );
}

#[test]
fn dto_is_closed_frozen_and_ids_are_distinct_per_logical_event() {
    let shape = pinned_shape();
    let key = TraceKey::for_test_bytes(KEY);
    let reveal = capture(CardEventKind::Reveal, CardState::AwaitingApproval, Some(4));
    let events = dto::build(&key, &pairs(), &reveal).unwrap();
    assert_eq!(events.len(), 4, "1 log + 3 gauges on a reveal");
    let mut ids: Vec<&str> = events.iter().map(|e| e.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4, "multi-metric rows need distinct ids");
    let mut names = Vec::new();
    for event in &events {
        assert!(event.bytes.ends_with(b"\n"));
        let text = std::str::from_utf8(&event.bytes).unwrap();
        for forbidden in [
            "card-raw-SECRET-ID",
            "repo-internal",
            "SECRET",
            "\"version\"",
        ] {
            assert!(!text.contains(forbidden), "leak {forbidden}: {text}");
        }
        let value: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_closed_shape(&value, &shape);
        assert_eq!(value["id"], event.id.as_str());
        assert_eq!(value["project"], "patrolworks");
        assert_eq!(value["repository"], "patrol");
        assert_eq!(value["attributes"]["tracepatrol.stage"], "spec-review");
        assert_eq!(value["event_time"], 1_700_000_000_123_000_000u64);
        if value["kind"] == "metric" {
            names.push((
                value["metric_name"].as_str().unwrap().to_string(),
                value["value"].as_u64().unwrap(),
            ));
        }
    }
    names.sort();
    assert_eq!(
        names,
        vec![
            ("patrol.card.duration_ms".to_string(), 360_000),
            ("patrol.execution.count".to_string(), 6),
            ("patrol.review.rework_count".to_string(), 1),
        ]
    );
    // Frozen: rebuilding from the same capture yields byte-identical events (retry reuses bytes).
    assert_eq!(dto::build(&key, &pairs(), &reveal).unwrap(), events);
    // Plain transitions carry only the log record.
    let plain = capture(CardEventKind::StateTransition, CardState::Running, Some(4));
    assert_eq!(dto::build(&key, &pairs(), &plain).unwrap().len(), 1);
    let terminal = capture(CardEventKind::StateTransition, CardState::Done, Some(4));
    assert_eq!(dto::build(&key, &pairs(), &terminal).unwrap().len(), 4);
    // Same card, same round => same run id; next round => new run id; card_ref stable.
    let attr = |c: &PublicEventCapture, name: &str| {
        let e = &dto::build(&key, &pairs(), c).unwrap()[0];
        let v: serde_json::Value = serde_json::from_slice(&e.bytes).unwrap();
        v["attributes"][name].as_str().unwrap().to_string()
    };
    let next_round = capture(CardEventKind::Reveal, CardState::AwaitingApproval, Some(5));
    assert_eq!(
        attr(&plain, "tracepatrol.run_id"),
        attr(&reveal, "tracepatrol.run_id")
    );
    assert_ne!(
        attr(&next_round, "tracepatrol.run_id"),
        attr(&reveal, "tracepatrol.run_id")
    );
    assert_eq!(
        attr(&next_round, "tracepatrol.card_ref"),
        attr(&reveal, "tracepatrol.card_ref")
    );
    // Restore (new epoch) => new ids for a new row even with the same cursor bytes.
    let mut restored = reveal.clone();
    restored.stream_epoch = [0x33; 16];
    let restored_ids: Vec<String> = dto::build(&key, &pairs(), &restored)
        .unwrap()
        .into_iter()
        .map(|e| e.id)
        .collect();
    assert!(restored_ids
        .iter()
        .all(|id| !events.iter().any(|e| &e.id == id)));
    // Rotation => new card_ref/run_id/ids; nothing is shared with the old key.
    let rotated = TraceKey::for_test_bytes([0x6b; 32]);
    let rotated_events = dto::build(&rotated, &pairs(), &reveal).unwrap();
    assert!(rotated_events
        .iter()
        .all(|e| !events.iter().any(|o| o.id == e.id)));
    let rotated_value: serde_json::Value =
        serde_json::from_slice(&rotated_events[0].bytes).unwrap();
    assert_ne!(
        rotated_value["attributes"]["tracepatrol.card_ref"]
            .as_str()
            .unwrap(),
        attr(&reveal, "tracepatrol.card_ref")
    );
    // No provable round => never fabricate a run id; unmapped repo => skipped.
    let no_round = capture(CardEventKind::StateTransition, CardState::Backlog, None);
    assert_eq!(
        dto::build(&key, &pairs(), &no_round),
        Err(SkipReason::NoRound)
    );
    let mut unmapped = reveal.clone();
    unmapped.repo = "other".to_string();
    assert_eq!(
        dto::build(&key, &pairs(), &unmapped),
        Err(SkipReason::UnmappedRepo)
    );
}

#[test]
fn golden_dto_lines_match_pinned_fixture() {
    // Deterministic golden for the cross-repo check: the same lines are ingested by the
    // trace receiver (pinned commit in the shape fixture) during local verification.
    let key = TraceKey::for_test_bytes(KEY);
    let mut lines = Vec::new();
    for c in [
        capture(CardEventKind::StateTransition, CardState::Running, Some(3)),
        capture(CardEventKind::Reveal, CardState::AwaitingApproval, Some(4)),
    ] {
        for event in dto::build(&key, &pairs(), &c).unwrap() {
            lines.extend_from_slice(&event.bytes);
        }
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/trace/patrol_v1_golden.jsonl"
    );
    let golden = fs::read(path).expect("golden fixture");
    assert_eq!(
        String::from_utf8(lines).unwrap(),
        String::from_utf8(golden).unwrap()
    );
}

fn write_file(path: &std::path::Path, bytes: &[u8], mode: u32) {
    let _ = fs::remove_file(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn key_and_token_files_are_strict_and_never_regenerated() {
    let dir = TestDir::new("trace-key");
    let state = dir.path.join("state");
    fs::DirBuilder::new().create(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = dir.uid();
    assert_eq!(TraceKey::status(&state, uid), TraceKeyStatus::Absent);
    assert!(TraceKey::load(&state, uid).is_err());
    assert_eq!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Absent,
        "load never creates"
    );
    let created = TraceKey::create_new(&state, uid).unwrap();
    let path = state.join("trace_export.key");
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.len(), 32);
    assert!(
        TraceKey::create_new(&state, uid).is_err(),
        "no silent overwrite"
    );
    let kid = created.key_id();
    assert!(format!("{created:?}") == "TraceKey(..)");
    let rotated = TraceKey::rotate(&state, uid).unwrap();
    assert_ne!(rotated.key_id(), kid, "rotation changes the key");
    assert_eq!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Ok(rotated.key_id())
    );
    // Fail-closed variants.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Invalid("permissions")
    ));
    write_file(&path, &[0u8; 32], 0o600);
    assert!(matches!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Invalid("corrupt")
    ));
    write_file(&path, &[1u8; 31], 0o600);
    assert!(matches!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Invalid("length")
    ));
    fs::remove_file(&path).unwrap();
    let target = dir.path.join("elsewhere.key");
    write_file(&target, &[3u8; 32], 0o600);
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(matches!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Invalid("symlink")
    ));
    fs::remove_file(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert!(matches!(
        TraceKey::status(&state, uid),
        TraceKeyStatus::Invalid("hard_link")
    ));
    fs::remove_file(&path).unwrap();
    // Wrong owner is fail-closed (expected uid mismatch).
    write_file(&path, &[4u8; 32], 0o600);
    assert!(matches!(
        TraceKey::status(&state, uid.wrapping_add(1)),
        TraceKeyStatus::Invalid(_)
    ));
    // Bearer token file.
    let token_path = dir.path.join("tp.token");
    write_file(&token_path, b"tok-123\n", 0o600);
    let token = BearerToken::load(&token_path, uid).unwrap();
    assert_eq!(format!("{token:?}"), "BearerToken(..)");
    write_file(&token_path, b"tok-123\n", 0o640);
    assert!(BearerToken::load(&token_path, uid).is_err());
    write_file(&token_path, b"tok with space", 0o600);
    assert!(BearerToken::load(&token_path, uid).is_err());
    write_file(&token_path, b"", 0o600);
    assert!(BearerToken::load(&token_path, uid).is_err());
    let err = BearerToken::load(&dir.path.join("missing"), uid).unwrap_err();
    assert!(
        !format!("{err} {err:?}").contains("missing"),
        "no path echo"
    );
}

fn exporter_with(
    receiver: &FakeReceiver,
    extra: &str,
) -> (
    Exporter,
    Arc<TraceCounters>,
    std::sync::mpsc::SyncSender<Vec<PublicEventCapture>>,
) {
    let config =
        parse_config(config_json(&receiver.endpoint(), "/unused", extra).as_bytes()).unwrap();
    let counters = Arc::new(TraceCounters::default());
    let (tx, rx) = sync_channel(64);
    let exporter = Exporter::start(
        &config,
        Arc::new(TraceKey::for_test_bytes(KEY)),
        Arc::new(BearerToken::for_test(TOKEN)),
        Arc::clone(&counters),
        rx,
    )
    .unwrap();
    (exporter, counters, tx)
}

fn wait_counter(counters: &TraceCounters, name: &str, value: u64) {
    let started = Instant::now();
    while counters.get(name) < value {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{name} stuck at {}",
            counters.get(name)
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn lost_ack_retries_same_bytes_and_counts_duplicate_not_accepted() {
    let inner = contract_script(Arc::new(AtomicBool::new(true)));
    let script: Script = Arc::new(move |req: &Recorded, n: usize| {
        let reply = inner(req, n);
        if n == 0 {
            Reply::Close // commit happened, ack lost
        } else {
            reply
        }
    });
    let receiver = FakeReceiver::start(script);
    let (mut exporter, counters, tx) = exporter_with(&receiver, r#","backoff_base_ms":1"#);
    tx.send(vec![capture(
        CardEventKind::StateTransition,
        CardState::Running,
        Some(1),
    )])
    .unwrap();
    wait_counter(&counters, "replayed_duplicate", 1);
    let traces = receiver.traces();
    assert_eq!(traces.len(), 2);
    assert_eq!(
        traces[0].body, traces[1].body,
        "retry reuses the frozen bytes/id"
    );
    assert_eq!(
        counters.get("accepted"),
        0,
        "lost ack is not double counted"
    );
    assert_eq!(counters.get("retry"), 1);
    assert_eq!(counters.get("retry_network"), 1);
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
}

#[test]
fn conflict_is_typed_generic_400_is_permanent_and_auth_latches() {
    let script: Script = Arc::new(|_req: &Recorded, n: usize| match n {
        0 => json_reply(
            400,
            r#"{"code":3,"message":"idempotency conflict","error":{"code":"conflict"}}"#,
        ),
        1 => json_reply(400, r#"{"code":3,"message":"invalid trace event"}"#),
        _ => json_reply(401, r#"{"code":16,"message":"unauthorized"}"#),
    });
    let receiver = FakeReceiver::start(script);
    let (mut exporter, counters, tx) = exporter_with(&receiver, "");
    let one = |seq: u8| {
        let mut c = capture(CardEventKind::StateTransition, CardState::Running, Some(1));
        c.cursor_id = [seq; 16];
        c
    };
    tx.send(vec![one(1)]).unwrap();
    wait_counter(&counters, "rejected_conflict", 1);
    tx.send(vec![one(2)]).unwrap();
    wait_counter(&counters, "permanent_status", 1);
    tx.send(vec![one(3)]).unwrap();
    wait_counter(&counters, "permanent_auth", 1);
    // Latched: further events are discarded without any request until config/token change.
    tx.send(vec![one(4), one(5)]).unwrap();
    wait_counter(&counters, "rejected_permanent", 4);
    assert_eq!(
        receiver.traces().len(),
        3,
        "one request per event, none after auth latch"
    );
    assert_eq!(counters.get("replayed_duplicate"), 0);
    assert_eq!(counters.get("accepted"), 0);
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
}

#[test]
fn unavailable_receiver_retries_bounded_then_degrades() {
    let script: Script = Arc::new(|_req: &Recorded, n: usize| {
        if n.is_multiple_of(2) {
            json_reply(503, r#"{"code":14,"message":"busy"}"#)
        } else {
            json_reply(429, r#"{"code":8,"message":"slow down"}"#)
        }
    });
    let receiver = FakeReceiver::start(script);
    let (mut exporter, counters, tx) =
        exporter_with(&receiver, r#","max_attempts":3,"backoff_base_ms":1"#);
    tx.send(vec![capture(
        CardEventKind::StateTransition,
        CardState::Running,
        Some(1),
    )])
    .unwrap();
    wait_counter(&counters, "degraded", 1);
    assert_eq!(receiver.traces().len(), 3, "exactly max_attempts requests");
    assert_eq!(counters.get("retry"), 2);
    assert_eq!(counters.get("retry_status"), 3);
    assert_eq!(counters.get("accepted"), 0);
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
    // Timeout path: a hanging receiver is bounded by request_timeout_ms.
    let hang: Script = Arc::new(|_req: &Recorded, _n: usize| {
        Reply::Delay(Duration::from_secs(5), Box::new(json_reply(200, "{}")))
    });
    let slow = FakeReceiver::start(hang);
    let (mut exporter, counters, tx) = exporter_with(
        &slow,
        r#","max_attempts":2,"backoff_base_ms":1,"request_timeout_ms":100"#,
    );
    let started = Instant::now();
    tx.send(vec![capture(
        CardEventKind::StateTransition,
        CardState::Running,
        Some(1),
    )])
    .unwrap();
    wait_counter(&counters, "degraded", 1);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(counters.get("retry_timeout"), 2);
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
}

#[test]
fn queue_caps_drop_and_count_without_blocking() {
    // Receiver blocks every request so the queue fills.
    let hang: Script = Arc::new(|_req: &Recorded, _n: usize| {
        Reply::Delay(
            Duration::from_millis(800),
            Box::new(json_reply(200, r#"{"accepted":1,"duplicates":0}"#)),
        )
    });
    let receiver = FakeReceiver::start(hang);
    let (mut exporter, counters, tx) = exporter_with(
        &receiver,
        r#","queue_max_events":2,"queue_max_bytes":4096,"request_timeout_ms":2000"#,
    );
    let batch: Vec<PublicEventCapture> = (0..10u8)
        .map(|i| {
            let mut c = capture(CardEventKind::StateTransition, CardState::Running, Some(1));
            c.cursor_id = [i; 16];
            c
        })
        .collect();
    tx.send(batch).unwrap();
    wait_counter(&counters, "dropped_queue_full", 7);
    let started = Instant::now();
    // Shutdown with a full queue and a slow receiver stays within the deadline.
    let joined = exporter.stop(Instant::now() + Duration::from_millis(1500));
    assert!(started.elapsed() < Duration::from_millis(1700));
    assert!(joined);
    assert!(
        counters.get("dropped_shutdown") >= 1,
        "undelivered events are declared"
    );
}

#[test]
fn oversize_event_is_dropped_and_counted() {
    let receiver = FakeReceiver::start(contract_script(Arc::new(AtomicBool::new(true))));
    // A byte cap below one frozen event (~0.5 KiB) makes every event oversize: dropped, counted,
    // never sent, and the daemon-side flow is unaffected.
    let (mut exporter, counters, tx) = exporter_with(&receiver, r#","queue_max_bytes":256"#);
    tx.send(vec![capture(
        CardEventKind::Reveal,
        CardState::AwaitingApproval,
        Some(1),
    )])
    .unwrap();
    wait_counter(&counters, "dropped_oversize", 4);
    assert!(receiver.traces().is_empty());
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
    // Default caps accept the same events.
    let (mut exporter, counters, tx) = exporter_with(&receiver, "");
    tx.send(vec![capture(
        CardEventKind::Reveal,
        CardState::AwaitingApproval,
        Some(1),
    )])
    .unwrap();
    wait_counter(&counters, "accepted", 4);
    assert_eq!(counters.get("dropped_oversize"), 0);
    assert!(exporter.stop(Instant::now() + Duration::from_secs(2)));
}
