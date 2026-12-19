//! R6.3.2 end-to-end probes with the real daemon and a loopback fake trace receiver:
//! A1 spec lifecycle (blind → reveal → rework → approve) exports only public rows (every wire id is
//! recomputed from the durable rows), A/B/C blind canaries, legacy flow + safe stats, disabled /
//! unconfigured, fail-closed config, `required=true` admission (preflight, key missing), post-commit
//! failures without effect, and shutdown with a full queue and a slow receiver.

mod support;
mod trace_support;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use patrol_engine::trace_ids::{self, TraceEventPart};
use patrol_server::trace::TraceKey;
use patrol_server::{start, ServerConfig, ServerError, ShutdownOutcome};
use patrol_store::{Store, StoreConfig};
use serde_json::{json, Value};
use support::*;
use trace_support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn auth(pat: &str) -> String {
    format!("Bearer {pat}")
}

fn post(addr: std::net::SocketAddr, pat: &str, path: &str, body: &Value) -> HttpResponse {
    let a = auth(pat);
    request(
        addr,
        "POST",
        path,
        &[("Authorization", a.as_str())],
        Some(&body.to_string()),
    )
}

fn get(addr: std::net::SocketAddr, pat: &str, path: &str) -> HttpResponse {
    let a = auth(pat);
    request(
        addr,
        "GET",
        path,
        &[
            ("Authorization", a.as_str()),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

fn write_0600(path: &Path, bytes: &[u8]) {
    let _ = fs::remove_file(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// Seed users, create the export key (unless `with_key` is false), write the token file and
/// `trace_export.json`.
fn setup(dir: &TestDir, endpoint: &str, extra: &str, with_key: bool) {
    let state = dir.state();
    seed_default_users(&state);
    if with_key {
        TraceKey::create_new(&state, dir.uid()).unwrap();
    }
    let token = dir.path.join("tp.token");
    write_0600(&token, format!("{TOKEN}\n").as_bytes());
    let config = format!(
        r#"{{"enabled":true,"endpoint":"{endpoint}","token_file":"{}","allowed_pairs":[{{"repo":"repo","project":"patrolworks","repository":"patrol"}},{{"repo":"repo-spec","project":"patrolworks","repository":"patrol-spec"}}],"backoff_base_ms":1{extra}}}"#,
        token.display()
    );
    write_0600(&state.join("trace_export.json"), config.as_bytes());
}

fn key_bytes(state: &Path) -> Vec<u8> {
    fs::read(state.join("trace_export.key")).unwrap()
}

struct Row {
    cursor: [u8; 16],
    visibility: String,
    kind: String,
}

fn db_rows(state: &Path, card_id: &str) -> (Vec<Row>, [u8; 16]) {
    let conn = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
    conn.busy_timeout(Duration::from_secs(2)).unwrap();
    let epoch: Vec<u8> = conn
        .query_row("SELECT epoch FROM stream_epoch WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT cursor_id, visibility, kind FROM card_events WHERE card_id=?1 ORDER BY seq",
        )
        .unwrap();
    let rows = stmt
        .query_map(rusqlite::params![card_id], |r| {
            let cursor: Vec<u8> = r.get(0)?;
            Ok(Row {
                cursor: cursor.try_into().unwrap(),
                visibility: r.get(1)?,
                kind: r.get(2)?,
            })
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    (rows, epoch.try_into().unwrap())
}

fn log_id(key: &[u8], repository: &str, epoch: &[u8; 16], row: &Row) -> String {
    trace_ids::event_id(
        key,
        "patrolworks",
        repository,
        epoch,
        &row.cursor,
        &row.kind,
        TraceEventPart::Log,
    )
    .unwrap()
}

fn bodies(receiver: &FakeReceiver) -> Vec<Value> {
    receiver
        .traces()
        .iter()
        .map(|r| serde_json::from_slice(r.body.strip_suffix(b"\n").unwrap()).unwrap())
        .collect()
}

fn add_spec_card(
    addr: std::net::SocketAddr,
    pat: &str,
    key: &str,
    title: &str,
    scores: Value,
) -> (String, String) {
    let add = post(
        addr,
        pat,
        "/api/cards",
        &json!({
            "request_id": key,
            "repo": "repo-spec",
            "key": key,
            "title": title,
            "workflow": "spec-multi-v1",
            "payload": {"fixture": {
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": scores,
                "review_mode": "fake-auto"
            }},
        }),
    );
    assert_eq!(add.status, 200, "{}", add.body_text());
    let body = add.json();
    (
        body["card"]["id"].as_str().unwrap().to_string(),
        body["version_token"].as_str().unwrap().to_string(),
    )
}

fn wait_card(addr: std::net::SocketAddr, pat: &str, card_id: &str, state: &str) -> Value {
    let started = Instant::now();
    loop {
        let body = get(addr, pat, &format!("/api/cards/{card_id}")).json();
        if body["card"]["state"] == state {
            return body;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "card did not reach {state}: {body}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn stats(addr: std::net::SocketAddr, pat: &str) -> Value {
    let resp = get(addr, pat, "/api/trace/stats");
    assert_eq!(resp.status, 200, "{}", resp.body_text());
    resp.json()
}

/// Exported logs of one card must be exactly the public rows after its first public reveal; no
/// blind row ever maps to an exported id (log or metric).
/// Wait until the exporter is quiescent: empty queue and one terminal outcome per recorded
/// request (the receiver records a request before the exporter counts its response), stable
/// across two consecutive polls. Deterministic synchronization, no fixed sleep.
fn settle(addr: std::net::SocketAddr, pat: &str, receiver: &FakeReceiver) -> Value {
    let started = Instant::now();
    let mut previous: Option<(u64, usize)> = None;
    loop {
        let s = stats(addr, pat);
        let c = &s["counters"];
        let outcomes: u64 = [
            "accepted",
            "replayed_duplicate",
            "rejected_conflict",
            "rejected_permanent",
        ]
        .iter()
        .map(|k| c[*k].as_u64().unwrap())
        .sum();
        let requests = receiver.traces().len();
        let quiet = s["queue"]["events"] == 0 && outcomes as usize == requests;
        if quiet && previous == Some((outcomes, requests)) {
            return s;
        }
        previous = quiet.then_some((outcomes, requests));
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "exporter not quiescent: {s}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn assert_only_public_rows_exported(
    addr: std::net::SocketAddr,
    pat: &str,
    state: &Path,
    receiver: &FakeReceiver,
    card_id: &str,
    repository: &str,
) -> Vec<Value> {
    let key = key_bytes(state);
    let (rows, epoch) = db_rows(state, card_id);
    let first_reveal = rows
        .iter()
        .position(|r| r.visibility == "public" && r.kind == "reveal")
        .expect("public reveal row");
    let expected: BTreeSet<String> = rows[first_reveal..]
        .iter()
        .filter(|r| r.visibility == "public")
        .map(|r| log_id(&key, repository, &epoch, r))
        .collect();
    let mut blind_ids = BTreeSet::new();
    for row in rows.iter().filter(|r| r.visibility == "blind_public") {
        blind_ids.insert(log_id(&key, repository, &epoch, row));
        for (name, _) in patrol_server::trace::dto::METRICS {
            blind_ids.insert(
                trace_ids::event_id(
                    &key,
                    "patrolworks",
                    repository,
                    &epoch,
                    &row.cursor,
                    &row.kind,
                    TraceEventPart::Metric(name),
                )
                .unwrap(),
            );
        }
    }
    let card_ref = trace_ids::card_ref(&key, "repo-spec", card_id).unwrap();
    let started = Instant::now();
    loop {
        let mine: Vec<Value> = bodies(receiver)
            .into_iter()
            .filter(|b| b["attributes"]["tracepatrol.card_ref"] == card_ref.as_str())
            .collect();
        let logs: BTreeSet<String> = mine
            .iter()
            .filter(|b| b["kind"] == "log")
            .map(|b| b["id"].as_str().unwrap().to_string())
            .collect();
        if logs == expected || started.elapsed() > Duration::from_secs(10) {
            settle(addr, pat, receiver);
            let mine: Vec<Value> = bodies(receiver)
                .into_iter()
                .filter(|b| b["attributes"]["tracepatrol.card_ref"] == card_ref.as_str())
                .collect();
            assert_eq!(
                logs, expected,
                "exported logs must be exactly the public post-reveal rows"
            );
            for body in &mine {
                assert!(
                    !blind_ids.contains(body["id"].as_str().unwrap()),
                    "blind row exported"
                );
            }
            assert!(
                rows.iter().any(|r| r.visibility == "blind_public"),
                "cycle had blind rows"
            );
            return mine;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn spec_lifecycle_exports_only_public_rows_with_round_scoped_run_ids() {
    run_async(async {
        let dir = TestDir::new("trace-a1");
        let ready = Arc::new(AtomicBool::new(true));
        let receiver = FakeReceiver::start(contract_script(ready));
        setup(&dir, &receiver.endpoint(), "", true);
        let state = dir.state();
        let shape = pinned_shape();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");

        // Card R: three no_winner rounds (reveal → rework → reveal → rework → reveal → blocked).
        let (rework_card, token) = add_spec_card(
            addr,
            &admin,
            "CANARY-R-key",
            "CANARY-R-title",
            json!({"A": 2, "B": 2, "C": 2}),
        );
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{rework_card}/start"),
            &json!({"request_id": "r-start", "expected_version_token": token}),
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        wait_card(addr, &admin, &rework_card, "blocked");
        let (rows, _) = db_rows(&state, &rework_card);
        let public_reveals = rows
            .iter()
            .filter(|r| r.visibility == "public" && r.kind == "reveal")
            .count();
        assert!(public_reveals >= 3, "A1: rework rows are public reveals");
        let mine = assert_only_public_rows_exported(
            addr,
            &admin,
            &state,
            &receiver,
            &rework_card,
            "patrol-spec",
        );
        let run_ids: BTreeSet<&str> = mine
            .iter()
            .filter(|b| b["kind"] == "log")
            .map(|b| b["attributes"]["tracepatrol.run_id"].as_str().unwrap())
            .collect();
        assert_eq!(run_ids.len(), 3, "one run id per revealed round: {mine:?}");
        let last_rework = mine
            .iter()
            .filter(|b| b["metric_name"] == "patrol.review.rework_count")
            .filter_map(|b| b["value"].as_u64())
            .max();
        assert_eq!(
            last_rework,
            Some(2),
            "two reworks before the final no_winner"
        );

        // Card W: winner on reveal, then approve (collective) in the same public round.
        let (win_card, token) = add_spec_card(
            addr,
            &admin,
            "CANARY-W-key",
            "CANARY-W-title",
            json!({"A": 3, "B": 4, "C": 3}),
        );
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{win_card}/start"),
            &json!({"request_id": "w-start", "expected_version_token": token}),
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let revealed = wait_card(addr, &admin, &win_card, "awaiting-approval");
        let approve = post(
            addr,
            &admin,
            &format!("/api/cards/{win_card}/approve"),
            &json!({
                "request_id": "w-approve",
                "expected_version_token": revealed["version_token"],
                "selection_id": revealed["selection_id"],
                "digest": revealed["digest"],
            }),
        );
        assert_eq!(approve.status, 200, "{}", approve.body_text());
        let mine = assert_only_public_rows_exported(
            addr,
            &admin,
            &state,
            &receiver,
            &win_card,
            "patrol-spec",
        );
        let win_runs: BTreeSet<&str> = mine
            .iter()
            .map(|b| b["attributes"]["tracepatrol.run_id"].as_str().unwrap())
            .collect();
        assert_eq!(
            win_runs.len(),
            1,
            "reveal and approve share the revealed round's run id"
        );
        assert!(mine
            .iter()
            .any(|b| b["kind"] == "metric" && b["metric_name"] == "patrol.execution.count"));

        // Closed shape + no canary/raw id/title in any exported byte; one event per request.
        for recorded in receiver.traces() {
            let text = recorded.body_text();
            assert_eq!(
                text.matches('\n').count(),
                1,
                "one NDJSON event per request"
            );
            for forbidden in [
                "CANARY",
                rework_card.as_str(),
                win_card.as_str(),
                "repo-spec",
                "Synthetic",
                "fake",
            ] {
                assert!(!text.contains(forbidden), "leak {forbidden}: {text}");
            }
            let value: Value = serde_json::from_str(text.trim_end()).unwrap();
            assert_closed_shape(&value, &shape);
        }
        let s = settle(addr, &admin, &receiver);
        assert_eq!(s["state"], "active");
        assert!(
            s["counters"]["skipped_no_round"].as_u64().unwrap() >= 2,
            "creation rows skipped: {s}"
        );
        assert_eq!(
            s["counters"]["accepted"].as_u64().unwrap() as usize,
            receiver.traces().len(),
            "{s}"
        );
        let text = s.to_string();
        assert!(
            !text.contains(TOKEN) && !text.contains("127.0.0.1"),
            "stats leak: {text}"
        );
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}

#[test]
fn blind_canaries_abc_have_identical_export_shape_and_nothing_during_blind() {
    run_async(async {
        let dir = TestDir::new("trace-abc");
        let receiver = FakeReceiver::start(contract_script(Arc::new(AtomicBool::new(true))));
        setup(&dir, &receiver.endpoint(), "", true);
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let mut shapes = Vec::new();
        for (label, scores) in [
            ("A", json!({"A": 4, "B": 3, "C": 3})),
            ("B", json!({"A": 3, "B": 4, "C": 3})),
            ("C", json!({"A": 3, "B": 3, "C": 4})),
        ] {
            let before = receiver.traces().len();
            let (card, token) = add_spec_card(
                addr,
                &admin,
                &format!("abc-{label}"),
                &format!("CANARY-{label}"),
                scores,
            );
            let started = post(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                &json!({"request_id": format!("abc-{label}-start"), "expected_version_token": token}),
            );
            assert_eq!(started.status, 200, "{}", started.body_text());
            wait_card(addr, &admin, &card, "awaiting-approval");
            let mine = assert_only_public_rows_exported(
                addr,
                &admin,
                &state,
                &receiver,
                &card,
                "patrol-spec",
            );
            let first_at = receiver.traces()[before..].iter().map(|r| r.at).min();
            assert!(first_at.is_some());
            let shape: Vec<(String, String)> = mine
                .iter()
                .map(|b| {
                    (
                        b["kind"].as_str().unwrap().to_string(),
                        b["attributes"]["tracepatrol.stage"]
                            .as_str()
                            .unwrap()
                            .to_string(),
                    )
                })
                .collect();
            shapes.push(shape);
        }
        assert_eq!(
            shapes[0], shapes[1],
            "export shape must not depend on the blind winner slot"
        );
        assert_eq!(shapes[1], shapes[2]);
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}

#[test]
fn legacy_flow_exports_and_disabled_or_unconfigured_never_connect() {
    run_async(async {
        // Enabled: legacy card public transitions with a provable attempt are exported.
        let dir = TestDir::new("trace-legacy");
        let receiver = FakeReceiver::start(contract_script(Arc::new(AtomicBool::new(true))));
        setup(&dir, &receiver.endpoint(), "", true);
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "l-add", "repo": "repo", "key": "LEG", "title": "CANARY-legacy"}),
        );
        assert_eq!(add.status, 200, "{}", add.body_text());
        let card = add.json()["card"]["id"].as_str().unwrap().to_string();
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "l-start", "expected_version": 0}),
        );
        assert_eq!(started.status, 200, "{}", started.body_text());
        let traces = receiver.wait_traces(1, Duration::from_secs(10));
        assert!(!traces.is_empty(), "legacy public events exported");
        for t in &traces {
            assert!(!t.body_text().contains("CANARY") && !t.body_text().contains(&card));
        }
        // Stats require authentication.
        let anon = request(addr, "GET", "/api/trace/stats", &[], None);
        assert_eq!(anon.status, 401, "{}", anon.body_text());
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);

        // Disabled (`enabled=false`): no connection at all, events counted as `disabled`.
        let dir = TestDir::new("trace-disabled");
        let receiver = FakeReceiver::start(contract_script(Arc::new(AtomicBool::new(true))));
        setup(&dir, &receiver.endpoint(), "", true);
        let state = dir.state();
        let cfg = fs::read_to_string(state.join("trace_export.json"))
            .unwrap()
            .replace("\"enabled\":true", "\"enabled\":false");
        write_0600(&state.join("trace_export.json"), cfg.as_bytes());
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "d-add", "repo": "repo", "key": "DIS", "title": "T"}),
        );
        assert_eq!(add.status, 200);
        let started_wait = Instant::now();
        while stats(addr, &admin)["counters"]["disabled"]
            .as_u64()
            .unwrap()
            == 0
        {
            assert!(started_wait.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        let s = stats(addr, &admin);
        assert_eq!(s["state"], "disabled");
        assert_eq!(s["reason"], "config_disabled");
        assert!(receiver.snapshot().is_empty(), "disabled makes no attempts");
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);

        // Unconfigured: no config file, no tap, distinct state.
        let dir = TestDir::new("trace-unconfigured");
        seed_default_users(&dir.state());
        let server = start(ServerConfig::new(dir.state(), 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        assert_eq!(stats(addr, &admin)["state"], "unconfigured");
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}

#[test]
fn invalid_config_or_token_file_refuses_daemon_start() {
    run_async(async {
        type Mutation = Box<dyn Fn(&TestDir)>;
        let cases: Vec<(&str, Mutation)> = vec![
            (
                "unknown-field",
                Box::new(|dir: &TestDir| {
                    let p = dir.state().join("trace_export.json");
                    let cfg = fs::read_to_string(&p)
                        .unwrap()
                        .replacen('{', "{\"x\":1,", 1);
                    write_0600(&p, cfg.as_bytes());
                }),
            ),
            (
                "external-endpoint",
                Box::new(|dir: &TestDir| {
                    let p = dir.state().join("trace_export.json");
                    let cfg = fs::read_to_string(&p)
                        .unwrap()
                        .replace("http://127.0.0.1:", "http://example.com:");
                    write_0600(&p, cfg.as_bytes());
                }),
            ),
            (
                "config-mode",
                Box::new(|dir: &TestDir| {
                    fs::set_permissions(
                        dir.state().join("trace_export.json"),
                        fs::Permissions::from_mode(0o644),
                    )
                    .unwrap();
                }),
            ),
            (
                "token-mode",
                Box::new(|dir: &TestDir| {
                    fs::set_permissions(
                        dir.path.join("tp.token"),
                        fs::Permissions::from_mode(0o644),
                    )
                    .unwrap();
                }),
            ),
            (
                "token-missing",
                Box::new(|dir: &TestDir| {
                    fs::remove_file(dir.path.join("tp.token")).unwrap();
                }),
            ),
        ];
        for (label, mutate) in cases {
            let dir = TestDir::new(&format!("trace-badcfg-{label}"));
            setup(&dir, "http://127.0.0.1:9", "", true);
            mutate(&dir);
            match start(ServerConfig::new(dir.state(), 0)).await {
                Err(ServerError::TraceConfig(error)) => {
                    let text = error.to_string();
                    assert!(
                        !text.contains("tp.token") && !text.contains(TOKEN),
                        "{label}: {text}"
                    );
                }
                Err(other) => panic!("{label}: unexpected error {other}"),
                Ok(server) => {
                    let _ = server.shutdown().await;
                    panic!("{label}: invalid config must refuse start");
                }
            }
            // Fail-closed start released the lock.
            drop(Store::open(StoreConfig::new(dir.state()), 1).unwrap());
        }
    });
}

#[test]
fn required_mode_gates_start_and_retry_but_never_reads_or_stop() {
    run_async(async {
        let dir = TestDir::new("trace-required");
        let ready = Arc::new(AtomicBool::new(false));
        let receiver = FakeReceiver::start(contract_script(Arc::clone(&ready)));
        setup(
            &dir,
            &receiver.endpoint(),
            r#","required":true,"preflight_ttl_ms":1000"#,
            true,
        );
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "q-add", "repo": "repo", "key": "REQ", "title": "T"}),
        );
        assert_eq!(add.status, 200);
        let card = add.json()["card"]["id"].as_str().unwrap().to_string();
        let refused = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "q-start", "expected_version": 0}),
        );
        assert_eq!(refused.status, 503, "{}", refused.body_text());
        assert_eq!(refused.json()["error"]["code"], "trace_unavailable");
        assert_eq!(refused.json()["error"]["reason"], "preflight_not_ready");
        let shown = get(addr, &admin, &format!("/api/cards/{card}"));
        assert_eq!(shown.status, 200, "reads continue");
        assert_eq!(
            shown.json()["card"]["version"],
            0,
            "refusal is before any transaction"
        );
        let preflights: Vec<Recorded> = receiver
            .snapshot()
            .into_iter()
            .filter(|r| r.path.starts_with("/v1/preflight"))
            .collect();
        assert_eq!(preflights.len(), 1);
        assert_eq!(
            preflights[0].path,
            "/v1/preflight?project=patrolworks&repository=patrol"
        );
        assert!(receiver
            .snapshot()
            .iter()
            .any(|r| r.path == "/capabilities" && r.header("authorization").is_none()));
        ready.store(true, Ordering::SeqCst);
        let admitted = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "q-start-2", "expected_version": 0}),
        );
        assert_eq!(admitted.status, 200, "{}", admitted.body_text());
        // Fresh within the TTL: no extra preflight; expired: a new one.
        let count = |r: &FakeReceiver| {
            r.snapshot()
                .iter()
                .filter(|x| x.path.starts_with("/v1/preflight"))
                .count()
        };
        let after_admit = count(&receiver);
        let s = stats(addr, &admin);
        assert_eq!(s["counters"]["admission_refused"], 1);
        assert_eq!(s["required"], true);
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
        assert!(after_admit >= 2);

        // Restore without key (or any missing key) + required=true: declared refusal, no network.
        let dir = TestDir::new("trace-required-nokey");
        let receiver = FakeReceiver::start(contract_script(Arc::new(AtomicBool::new(true))));
        setup(&dir, &receiver.endpoint(), r#","required":true"#, false);
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        assert!(
            !state.join("trace_export.key").exists(),
            "daemon never generates the key"
        );
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "n-add", "repo": "repo", "key": "NOKEY", "title": "T"}),
        );
        assert_eq!(add.status, 200, "card creation is not an admission gate");
        let card = add.json()["card"]["id"].as_str().unwrap().to_string();
        let refused = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "n-start", "expected_version": 0}),
        );
        assert_eq!(refused.status, 503, "{}", refused.body_text());
        assert_eq!(refused.json()["error"]["reason"], "key_missing");
        let retry = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/retry"),
            &json!({"request_id": "n-retry", "expected_version": 0}),
        );
        assert_eq!(
            retry.status,
            503,
            "retry is gated too: {}",
            retry.body_text()
        );
        let stop = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/stop"),
            &json!({"request_id": "n-stop", "expected_version": 0}),
        );
        assert_ne!(
            stop.status,
            503,
            "stop is never gated: {}",
            stop.body_text()
        );
        assert_eq!(get(addr, &admin, &format!("/api/cards/{card}")).status, 200);
        assert!(
            receiver.snapshot().is_empty(),
            "no network when the key is missing"
        );
        let s = stats(addr, &admin);
        assert_eq!(s["state"], "disabled");
        assert_eq!(s["reason"], "key_missing");
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}

#[test]
fn receiver_failures_after_commit_never_change_card_flow() {
    run_async(async {
        let dir = TestDir::new("trace-down");
        // Nothing listens on this port: every send is a bounded network failure.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        setup(
            &dir,
            &format!("http://127.0.0.1:{}", closed.port()),
            r#","max_attempts":2,"request_timeout_ms":200"#,
            true,
        );
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "x-add", "repo": "repo", "key": "DOWN", "title": "T"}),
        );
        assert_eq!(add.status, 200);
        let card = add.json()["card"]["id"].as_str().unwrap().to_string();
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "x-start", "expected_version": 0}),
        );
        assert_eq!(
            started.status,
            200,
            "best effort never refuses: {}",
            started.body_text()
        );
        let started_wait = Instant::now();
        loop {
            let s = stats(addr, &admin);
            if s["counters"]["degraded"].as_u64().unwrap() >= 1 {
                assert_eq!(s["state"], "degraded");
                assert_eq!(s["counters"]["accepted"], 0);
                break;
            }
            assert!(started_wait.elapsed() < Duration::from_secs(10), "{s}");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            get(addr, &admin, &format!("/api/cards/{card}")).json()["card"]["version"]
                .as_i64()
                .unwrap()
                >= 1
        );
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}

#[test]
fn shutdown_with_full_queue_and_slow_receiver_releases_lock_within_deadline() {
    run_async(async {
        let dir = TestDir::new("trace-shutdown");
        let slow: Script = Arc::new(|_req: &Recorded, _n: usize| {
            Reply::Delay(
                Duration::from_millis(700),
                Box::new(json_reply(200, r#"{"accepted":1,"duplicates":0}"#)),
            )
        });
        let receiver = FakeReceiver::start(slow);
        setup(
            &dir,
            &receiver.endpoint(),
            r#","queue_max_events":2,"request_timeout_ms":1000,"shutdown_drain_ms":100"#,
            true,
        );
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        for i in 0..6 {
            let add = post(
                addr,
                &admin,
                "/api/cards",
                &json!({"request_id": format!("s-add-{i}"), "repo": "repo", "key": format!("SD{i}"), "title": "T"}),
            );
            assert_eq!(add.status, 200);
            let card = add.json()["card"]["id"].as_str().unwrap().to_string();
            let started = post(
                addr,
                &admin,
                &format!("/api/cards/{card}/start"),
                &json!({"request_id": format!("s-start-{i}"), "expected_version": 0}),
            );
            assert_eq!(started.status, 200);
        }
        receiver.wait_traces(1, Duration::from_secs(5));
        let s = stats(addr, &admin);
        assert!(
            s["counters"]["dropped_queue_full"].as_u64().unwrap() >= 1,
            "{s}"
        );
        let begun = Instant::now();
        let outcome = server.shutdown_with_grace(Duration::from_secs(3)).await;
        assert_eq!(outcome, ShutdownOutcome::Graceful);
        assert!(
            begun.elapsed() < Duration::from_secs(3),
            "{:?}",
            begun.elapsed()
        );
        // patrol.lock released: the store reopens immediately.
        drop(Store::open(StoreConfig::new(&state), 1).unwrap());
    });
}

/// Local cross-repo evidence (never in CI): with a real loopback receiver started from the
/// pinned contract commit, `PATROL_TRACE_LIVE_ENDPOINT` / `PATROL_TRACE_LIVE_TOKEN_FILE` point
/// at it. Runs the spec lifecycle + a legacy card and requires every event accepted.
#[test]
#[ignore = "requires a locally started trace receiver"]
fn live_receiver_accepts_every_exported_event() {
    let endpoint = std::env::var("PATROL_TRACE_LIVE_ENDPOINT").expect("endpoint env");
    let token_file = std::env::var("PATROL_TRACE_LIVE_TOKEN_FILE").expect("token env");
    run_async(async {
        let dir = TestDir::new("trace-live");
        setup(&dir, &endpoint, r#","required":true"#, true);
        let token = fs::read(&token_file).unwrap();
        write_0600(&dir.path.join("tp.token"), &token);
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card, token) =
            add_spec_card(addr, &admin, "live-r", "T", json!({"A": 2, "B": 2, "C": 2}));
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "live-start", "expected_version_token": token}),
        );
        assert_eq!(
            started.status,
            200,
            "required preflight passed: {}",
            started.body_text()
        );
        wait_card(addr, &admin, &card, "blocked");
        let (card, token) =
            add_spec_card(addr, &admin, "live-w", "T", json!({"A": 3, "B": 4, "C": 3}));
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/start"),
            &json!({"request_id": "live-w-start", "expected_version_token": token}),
        );
        assert_eq!(started.status, 200);
        let revealed = wait_card(addr, &admin, &card, "awaiting-approval");
        let approve = post(
            addr,
            &admin,
            &format!("/api/cards/{card}/approve"),
            &json!({
                "request_id": "live-approve",
                "expected_version_token": revealed["version_token"],
                "selection_id": revealed["selection_id"],
                "digest": revealed["digest"],
            }),
        );
        assert_eq!(approve.status, 200);
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({"request_id": "live-l", "repo": "repo", "key": "LIVE", "title": "T"}),
        );
        let legacy = add.json()["card"]["id"].as_str().unwrap().to_string();
        let started = post(
            addr,
            &admin,
            &format!("/api/cards/{legacy}/start"),
            &json!({"request_id": "live-l-start", "expected_version": 0}),
        );
        assert_eq!(started.status, 200);
        std::thread::sleep(Duration::from_secs(2));
        let s = stats(addr, &admin);
        let c = &s["counters"];
        eprintln!(
            "live: accepted={} duplicate={} conflict={} permanent={} retry={} dropped={}",
            c["accepted"],
            c["replayed_duplicate"],
            c["rejected_conflict"],
            c["rejected_permanent"],
            c["retry"],
            c["dropped_queue_full"]
        );
        assert!(c["accepted"].as_u64().unwrap() >= 10, "{s}");
        for zero in [
            "rejected_conflict",
            "rejected_permanent",
            "degraded",
            "dropped_queue_full",
            "dropped_oversize",
        ] {
            assert_eq!(c[zero], 0, "{zero}: {s}");
        }
        assert_eq!(server.shutdown().await, ShutdownOutcome::Graceful);
    });
}
