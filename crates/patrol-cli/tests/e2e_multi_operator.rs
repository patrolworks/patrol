//! Real-binary multi-actor E2E: race/audit matrix, SSE session/limits, and SIGTERM/TTY/roles.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::{Duration, Instant};

use patrol_server::hooks::{EngineCheckpoint, EngineHooks, HookAction};
use patrol_server::{start, ServerConfig};
use serde_json::Value;
use support::*;

fn write_token_file(path: &Path, pat: &str) {
    write_0600(path, &format!("{pat}\n"));
}

fn cli_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "cli stdout not JSON ({e}): stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn cli_stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn cli_stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}
fn admin_post_as_non_admin(
    addr: std::net::SocketAddr,
    path: &str,
    operator_pat: &str,
    admin_key: &str,
    body: &str,
) -> HttpResponse {
    request(
        addr,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {operator_pat}")),
            ("X-Patrol-Admin-Key", admin_key),
        ],
        Some(body),
    )
}

type AuditRow = (String, String, String);

fn rows(entries: &[(&str, &str, &str)]) -> Vec<AuditRow> {
    entries
        .iter()
        .map(|(action, result, target)| {
            (action.to_string(), result.to_string(), target.to_string())
        })
        .collect()
}

fn insert_expected(
    map: &mut BTreeMap<String, Vec<AuditRow>>,
    request_id: &str,
    entries: &[(&str, &str, &str)],
) {
    assert!(
        map.insert(request_id.to_string(), rows(entries)).is_none(),
        "duplicate expected request_id {request_id}"
    );
}

fn assert_audit_matrix(
    state: &Path,
    expected_by_request: &BTreeMap<String, Vec<AuditRow>>,
    denied_viewer: &[&str],
    forbidden_request_ids: &[&str],
) {
    let store = patrol_store::Store::open(patrol_store::StoreConfig::new(state), now_ms())
        .expect("reopen store after daemon stop");
    let view = store.read_view().unwrap();
    let audits = view.audit_entries().unwrap();
    for (request_id, expected_sorted) in expected_by_request {
        let mut actual: Vec<AuditRow> = Vec::new();
        for entry in &audits {
            if entry.request_id.as_deref() == Some(request_id.as_str()) {
                actual.push((
                    entry.action.clone(),
                    entry.result.clone(),
                    entry.target_type.clone(),
                ));
            }
        }
        actual.sort();
        let mut expected_sorted = expected_sorted.clone();
        expected_sorted.sort();
        assert_eq!(
            actual, expected_sorted,
            "audit rows for request_id={request_id} mismatch"
        );
    }
    for request_id in forbidden_request_ids {
        assert!(
            !audits
                .iter()
                .any(|entry| entry.request_id.as_deref() == Some(*request_id)),
            "unexpected audit row for rejected request_id={request_id}"
        );
    }
    for action in denied_viewer {
        let count = audits
            .iter()
            .filter(|entry| {
                entry.actor_id == "u-viewer"
                    && entry.action == *action
                    && entry.result == "denied"
                    && entry.reason.as_deref() == Some("forbidden")
                    && entry.request_id.is_none()
            })
            .count();
        assert_eq!(
            count, 1,
            "viewer denied audit count for {action} should be exactly 1"
        );
    }
    for (request_id, expected) in expected_by_request {
        if expected
            .iter()
            .any(|(action, _, _)| action.starts_with("admin."))
        {
            let admin_rows: Vec<_> = audits
                .iter()
                .filter(|entry| entry.request_id.as_deref() == Some(request_id.as_str()))
                .collect();
            assert!(!admin_rows.is_empty());
            for entry in admin_rows {
                assert_eq!(entry.actor_id, "u-admin");
            }
        }
    }
}

fn insert_three_launch_rows(
    map: &mut BTreeMap<String, Vec<AuditRow>>,
    request_id: &str,
    action: &str,
) {
    insert_expected(
        map,
        request_id,
        &[
            (action, "ok", "card"),
            ("engine.execution.create", "ok", "execution"),
            ("engine.outbox.enqueue", "ok", "outbox"),
        ],
    );
}

#[test]
fn multi_operator_race_cli_web_replay_and_audit_matrix() {
    let dir = TestDir::new("multi-op");
    let state = dir.state();
    seed_users(&state);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let url = daemon.url.clone();
    let f = fixture(&daemon);
    let uid = dir.uid();
    let op1_file = dir.path.join("op1.pat");
    let op2_file = dir.path.join("op2.pat");
    let viewer_file = dir.path.join("viewer.pat");
    write_token_file(&op1_file, &f.op1_pat);
    write_token_file(&op2_file, &f.op2_pat);
    write_token_file(&viewer_file, &f.viewer_pat);
    let op1_file_text = op1_file.to_string_lossy().to_string();
    let op2_file_text = op2_file.to_string_lossy().to_string();

    let mut expected: BTreeMap<String, Vec<AuditRow>> = BTreeMap::new();
    let mut forbidden_request_ids: Vec<String> = Vec::new();

    // --- Concurrent start race: op1 HTTP, op2 HTTP, CLI op1, viewer HTTP (denied). ---
    let race_card = add_card(addr, &f.op1_pat, "race-add", "RACE");
    insert_expected(&mut expected, "race-add", &[("card.add", "ok", "card")]);
    let race_path = format!("/api/cards/{race_card}/start");
    let barrier = Arc::new(Barrier::new(4));
    let h_op1 = {
        let barrier = Arc::clone(&barrier);
        let path = race_path.clone();
        let pat = f.op1_pat.clone();
        std::thread::spawn(move || {
            barrier.wait();
            (
                "u-op1",
                "race-op1",
                post_json(
                    addr,
                    &pat,
                    &path,
                    r#"{"request_id":"race-op1","expected_version":0}"#,
                ),
            )
        })
    };
    let h_op2 = {
        let barrier = Arc::clone(&barrier);
        let path = race_path.clone();
        let pat = f.op2_pat.clone();
        std::thread::spawn(move || {
            barrier.wait();
            (
                "u-op2",
                "race-op2",
                post_json(
                    addr,
                    &pat,
                    &path,
                    r#"{"request_id":"race-op2","expected_version":0}"#,
                ),
            )
        })
    };
    let h_cli = {
        let barrier = Arc::clone(&barrier);
        let card = race_card.clone();
        let url = url.clone();
        let token_file = op1_file_text.clone();
        std::thread::spawn(move || {
            barrier.wait();
            let output = run_cli_bin(&[
                "start",
                "--url",
                &url,
                "--token-file",
                &token_file,
                "--card-id",
                &card,
                "--expected-version",
                "0",
                "--request-id",
                "race-cli",
            ]);
            ("u-op1", "race-cli", output)
        })
    };
    let h_viewer = {
        let barrier = Arc::clone(&barrier);
        let path = race_path.clone();
        let pat = f.viewer_pat.clone();
        std::thread::spawn(move || {
            barrier.wait();
            post_json(
                addr,
                &pat,
                &path,
                r#"{"request_id":"race-viewer","expected_version":0}"#,
            )
        })
    };
    let op1_resp = h_op1.join().unwrap();
    let op2_resp = h_op2.join().unwrap();
    let (_, _, cli_output) = h_cli.join().unwrap();
    let viewer_resp = h_viewer.join().unwrap();
    let mut winners: Vec<(String, String, String)> = Vec::new();
    let mut operator_losers = 0usize;
    for (actor, request_id, response) in [op1_resp, op2_resp] {
        if response.status == 200 {
            let json = response.json();
            assert_eq!(json["card"]["state"], "running");
            assert_eq!(json["card"]["version"], 1);
            winners.push((
                actor.to_string(),
                request_id.to_string(),
                response.body_text(),
            ));
        } else {
            assert_eq!(response.status, 409, "{}", response.body_text());
            let json = response.json();
            assert_eq!(json["error"]["code"], "version_mismatch");
            assert_eq!(json["card"]["id"], race_card);
            assert_eq!(json["card"]["version"], 1);
            assert_eq!(json["card"]["state"], "running");
            operator_losers += 1;
        }
    }
    if cli_output.status.success() {
        let json = cli_json(&cli_output);
        assert_eq!(json["card"]["state"], "running");
        assert_eq!(json["card"]["version"], 1);
        winners.push((
            "u-op1".to_string(),
            "race-cli".to_string(),
            cli_stdout(&cli_output).trim().to_string(),
        ));
    } else {
        let stderr = cli_stderr(&cli_output);
        assert!(
            stderr.contains("version_mismatch")
                && stderr.contains("request_id=race-cli")
                && stderr.contains("card="),
            "CLI loser must report typed version_mismatch snapshot + request_id: {stderr}"
        );
        operator_losers += 1;
    }
    assert_eq!(viewer_resp.status, 403, "{}", viewer_resp.body_text());
    assert_eq!(viewer_resp.json()["error"]["code"], "forbidden");
    assert_eq!(winners.len(), 1, "exactly one start winner for version 0");
    assert_eq!(
        operator_losers, 2,
        "both operator losers see version_mismatch"
    );
    let (winner_actor, winner_request_id, winner_body) = winners.remove(0);
    insert_three_launch_rows(&mut expected, &winner_request_id, "card.start");
    let winner_pat = if winner_actor == "u-op1" {
        f.op1_pat.clone()
    } else {
        f.op2_pat.clone()
    };

    // Replay winner: identical stored result, no extra request/audit/effect.
    let awaiting = wait_card_state(addr, &f.op1_pat, &race_card, "awaiting-approval");
    assert_eq!(awaiting.json()["card"]["version"], 2);
    let race_selection = awaiting.json()["selection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let race_digest = awaiting.json()["digest"].as_str().unwrap().to_string();
    let replay_body = format!(r#"{{"request_id":"{winner_request_id}","expected_version":0}}"#);
    let replay = post_json(addr, &winner_pat, &race_path, &replay_body);
    assert_eq!(replay.status, 200, "{}", replay.body_text());
    assert_eq!(replay.body_text(), winner_body);
    // Same actor + request_id with divergent intent: 409 request_mismatch, no audit.
    let winner_mismatch_body =
        format!(r#"{{"request_id":"{winner_request_id}","expected_version":1}}"#);
    let winner_mismatch = post_json(addr, &winner_pat, &race_path, &winner_mismatch_body);
    assert_eq!(
        winner_mismatch.status,
        409,
        "{}",
        winner_mismatch.body_text()
    );
    assert_eq!(winner_mismatch.json()["error"]["code"], "request_mismatch");
    // Fresh request_id on stale version: 409 version_mismatch with authorized snapshot, no audit.
    let stale = post_json(
        addr,
        &f.op1_pat,
        &race_path,
        r#"{"request_id":"stale-start","expected_version":0}"#,
    );
    assert_eq!(stale.status, 409, "{}", stale.body_text());
    assert_eq!(stale.json()["error"]["code"], "version_mismatch");
    assert_eq!(stale.json()["card"]["id"], race_card);
    assert_eq!(stale.json()["card"]["version"], 2);
    assert_eq!(stale.json()["card"]["state"], "awaiting-approval");
    forbidden_request_ids.push("stale-start".to_string());

    // Viewer denied for stop/retry/approve (start already denied above) => 4 denied audits.
    for (path, body, action) in [
        (
            format!("/api/cards/{race_card}/stop"),
            r#"{"request_id":"viewer-stop","expected_version":2}"#.to_string(),
            "card.stop",
        ),
        (
            format!("/api/cards/{race_card}/retry"),
            r#"{"request_id":"viewer-retry","expected_version":2}"#.to_string(),
            "card.retry",
        ),
        (
            format!("/api/cards/{race_card}/approve"),
            format!(
                r#"{{"request_id":"viewer-approve","expected_version":2,"selection_id":"{race_selection}","digest":"{race_digest}"}}"#
            ),
            "card.approve",
        ),
    ] {
        let response = post_json(addr, &f.viewer_pat, &path, &body);
        assert_eq!(
            response.status,
            403,
            "viewer {action}: {}",
            response.body_text()
        );
        assert_eq!(response.json()["error"]["code"], "forbidden");
    }
    for denied_request in [
        "race-viewer",
        "viewer-stop",
        "viewer-retry",
        "viewer-approve",
    ] {
        forbidden_request_ids.push(denied_request.to_string());
    }

    // Concurrent stop race on awaiting-approval v2: exactly one winner for version 99? version 2.
    let stop_barrier = Arc::new(Barrier::new(2));
    let h_stop1 = {
        let barrier = Arc::clone(&stop_barrier);
        let pat = f.op1_pat.clone();
        let path = format!("/api/cards/{race_card}/stop");
        std::thread::spawn(move || {
            barrier.wait();
            (
                "stop-race-1".to_string(),
                post_json(
                    addr,
                    &pat,
                    &path,
                    r#"{"request_id":"stop-race-1","expected_version":2}"#,
                ),
            )
        })
    };
    let h_stop2 = {
        let barrier = Arc::clone(&stop_barrier);
        let pat = f.op2_pat.clone();
        let path = format!("/api/cards/{race_card}/stop");
        std::thread::spawn(move || {
            barrier.wait();
            (
                "stop-race-2".to_string(),
                post_json(
                    addr,
                    &pat,
                    &path,
                    r#"{"request_id":"stop-race-2","expected_version":2}"#,
                ),
            )
        })
    };
    let stop_results = [h_stop1.join().unwrap(), h_stop2.join().unwrap()];
    let mut stop_winners = 0usize;
    let mut stop_losers = 0usize;
    let mut stop_winner_request = String::new();
    for (request_id, response) in stop_results {
        if response.status == 200 {
            let json = response.json();
            assert_eq!(json["card"]["state"], "stopped");
            assert_eq!(json["card"]["version"], 3);
            stop_winners += 1;
            stop_winner_request = request_id;
        } else {
            assert_eq!(response.status, 409, "{}", response.body_text());
            let json = response.json();
            assert_eq!(json["error"]["code"], "version_mismatch");
            assert_eq!(json["card"]["id"], race_card);
            assert_eq!(json["card"]["version"], 3);
            assert_eq!(json["card"]["state"], "stopped");
            stop_losers += 1;
        }
    }
    assert_eq!((stop_winners, stop_losers), (1, 1));
    insert_expected(
        &mut expected,
        &stop_winner_request,
        &[("card.stop", "ok", "card")],
    );

    // --- CLI+web same user: CLI add/start op1, web approve op1 => self_approved=true. ---
    let same_add = run_cli_bin(&[
        "add",
        "--url",
        &url,
        "--token-file",
        &op1_file_text,
        "--repo",
        "repo",
        "--key",
        "SAME",
        "--title",
        "T",
        "--request-id",
        "same-cli-add",
    ]);
    assert!(same_add.status.success(), "{}", cli_stderr(&same_add));
    let same_card = cli_json(&same_add)["card"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    insert_expected(&mut expected, "same-cli-add", &[("card.add", "ok", "card")]);
    let same_start = run_cli_bin(&[
        "start",
        "--url",
        &url,
        "--token-file",
        &op1_file_text,
        "--card-id",
        &same_card,
        "--expected-version",
        "0",
        "--request-id",
        "same-cli-start",
    ]);
    assert!(same_start.status.success(), "{}", cli_stderr(&same_start));
    insert_three_launch_rows(&mut expected, "same-cli-start", "card.start");
    let same_awaiting = wait_card_state(addr, &f.op1_pat, &same_card, "awaiting-approval");
    assert_eq!(same_awaiting.json()["card"]["version"], 2);
    let same_sel = same_awaiting.json()["selection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let same_digest = same_awaiting.json()["digest"].as_str().unwrap().to_string();
    let same_approve = web_post(
        addr,
        &f.op1_web,
        &format!("/api/cards/{same_card}/approve"),
        &serde_json::json!({
            "request_id": "same-web-approve",
            "expected_version": 2,
            "selection_id": same_sel,
            "digest": same_digest,
        })
        .to_string(),
    );
    assert_eq!(same_approve.status, 200, "{}", same_approve.body_text());
    assert_eq!(same_approve.json()["self_approved"], true);
    assert_eq!(same_approve.json()["approval"]["initiator_id"], "u-op1");
    assert_eq!(same_approve.json()["approval"]["approver_id"], "u-op1");
    insert_expected(
        &mut expected,
        "same-web-approve",
        &[
            ("card.approve", "ok", "card"),
            ("engine.approval.create", "ok", "approval"),
        ],
    );

    // --- CLI+web different users: web add op2, CLI start op1, web approve op2 => false. ---
    let diff_add = web_post(
        addr,
        &f.op2_web,
        "/api/cards",
        r#"{"request_id":"diff-web-add","repo":"repo","key":"DIFF","title":"T"}"#,
    );
    assert_eq!(diff_add.status, 200, "{}", diff_add.body_text());
    let diff_card = diff_add.json()["card"]["id"].as_str().unwrap().to_string();
    insert_expected(&mut expected, "diff-web-add", &[("card.add", "ok", "card")]);
    let diff_start = run_cli_bin(&[
        "start",
        "--url",
        &url,
        "--token-file",
        &op1_file_text,
        "--card-id",
        &diff_card,
        "--expected-version",
        "0",
        "--request-id",
        "diff-cli-start",
    ]);
    assert!(diff_start.status.success(), "{}", cli_stderr(&diff_start));
    insert_three_launch_rows(&mut expected, "diff-cli-start", "card.start");
    let diff_awaiting = wait_card_state(addr, &f.op1_pat, &diff_card, "awaiting-approval");
    assert_eq!(diff_awaiting.json()["card"]["version"], 2);
    let diff_sel = diff_awaiting.json()["selection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let diff_digest = diff_awaiting.json()["digest"].as_str().unwrap().to_string();
    let diff_wrong_digest = web_post(
        addr,
        &f.op2_web,
        &format!("/api/cards/{diff_card}/approve"),
        &serde_json::json!({
            "request_id": "diff-wrong-digest",
            "expected_version": 2,
            "selection_id": diff_sel,
            "digest": "0".repeat(64),
        })
        .to_string(),
    );
    assert_eq!(
        diff_wrong_digest.status,
        409,
        "{}",
        diff_wrong_digest.body_text()
    );
    assert_eq!(
        diff_wrong_digest.json()["error"]["code"],
        "invalid_transition"
    );
    assert_eq!(diff_wrong_digest.json()["card"]["version"], 2);
    assert_eq!(
        diff_wrong_digest.json()["card"]["state"],
        "awaiting-approval"
    );
    forbidden_request_ids.push("diff-wrong-digest".to_string());
    let diff_approve = web_post(
        addr,
        &f.op2_web,
        &format!("/api/cards/{diff_card}/approve"),
        &serde_json::json!({
            "request_id": "diff-web-approve",
            "expected_version": 2,
            "selection_id": diff_sel,
            "digest": diff_digest,
        })
        .to_string(),
    );
    assert_eq!(diff_approve.status, 200, "{}", diff_approve.body_text());
    assert_eq!(diff_approve.json()["self_approved"], false);
    assert_eq!(diff_approve.json()["approval"]["initiator_id"], "u-op1");
    assert_eq!(diff_approve.json()["approval"]["approver_id"], "u-op2");
    assert_eq!(
        diff_approve.json()["revision"],
        format!("{diff_card}:spec:a0:fake")
    );
    assert_eq!(diff_approve.json()["selection_id"], diff_sel);
    assert_eq!(diff_approve.json()["digest"], diff_digest);
    assert_eq!(
        diff_digest,
        patrol_store::sha256_hex(format!("fake:accepted:{diff_card}:spec:a0:fake").as_bytes())
    );
    insert_expected(
        &mut expected,
        "diff-web-approve",
        &[
            ("card.approve", "ok", "card"),
            ("engine.approval.create", "ok", "approval"),
        ],
    );

    // --- Retry attempt0 failed -> blocked, retry attempt1 accepted -> approve by other user. ---
    let attempt_card = add_card_with_payload(
        addr,
        &f.op1_pat,
        "attempt-add",
        "ATTEMPT",
        Some(r#"{"fake_fail_attempt":0}"#),
    );
    insert_expected(&mut expected, "attempt-add", &[("card.add", "ok", "card")]);
    let attempt_start = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{attempt_card}/start"),
        r#"{"request_id":"attempt-start","expected_version":0}"#,
    );
    assert_eq!(attempt_start.status, 200, "{}", attempt_start.body_text());
    insert_three_launch_rows(&mut expected, "attempt-start", "card.start");
    let attempt_blocked = wait_card_state(addr, &f.op1_pat, &attempt_card, "blocked");
    assert_eq!(attempt_blocked.json()["card"]["version"], 2);
    assert_eq!(attempt_blocked.json()["executions"][0]["state"], "failed");
    assert_eq!(attempt_blocked.json()["executions"][0]["attempt"], 0);
    let attempt_retry = run_cli_bin(&[
        "retry",
        "--url",
        &url,
        "--token-file",
        &op2_file_text,
        "--card-id",
        &attempt_card,
        "--expected-version",
        "2",
        "--request-id",
        "attempt-retry",
    ]);
    assert!(
        attempt_retry.status.success(),
        "{}",
        cli_stderr(&attempt_retry)
    );
    assert_eq!(
        cli_json(&attempt_retry)["dispatch_key"],
        format!("{attempt_card}:spec:a1:fake")
    );
    insert_three_launch_rows(&mut expected, "attempt-retry", "card.retry");
    let attempt_awaiting = wait_card_state(addr, &f.op1_pat, &attempt_card, "awaiting-approval");
    assert_eq!(attempt_awaiting.json()["card"]["version"], 4);
    let attempt_execs = attempt_awaiting.json()["executions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(attempt_execs.len(), 2);
    assert_eq!(attempt_execs[1]["attempt"], 1);
    assert_eq!(attempt_execs[1]["state"], "accepted");
    assert_eq!(
        attempt_execs[1]["dispatch_key"],
        format!("{attempt_card}:spec:a1:fake")
    );
    let attempt_sel = attempt_awaiting.json()["selection_id"]
        .as_str()
        .unwrap()
        .to_string();
    let attempt_digest = attempt_awaiting.json()["digest"]
        .as_str()
        .unwrap()
        .to_string();
    let attempt_wrong = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{attempt_card}/approve"),
        &serde_json::json!({
            "request_id": "attempt-wrong-digest",
            "expected_version": 4,
            "selection_id": attempt_sel,
            "digest": "f".repeat(64),
        })
        .to_string(),
    );
    assert_eq!(attempt_wrong.status, 409, "{}", attempt_wrong.body_text());
    assert_eq!(attempt_wrong.json()["error"]["code"], "invalid_transition");
    forbidden_request_ids.push("attempt-wrong-digest".to_string());
    let attempt_approve = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{attempt_card}/approve"),
        &serde_json::json!({
            "request_id": "attempt-approve",
            "expected_version": 4,
            "selection_id": attempt_sel,
            "digest": attempt_digest,
        })
        .to_string(),
    );
    assert_eq!(
        attempt_approve.status,
        200,
        "{}",
        attempt_approve.body_text()
    );
    assert_eq!(attempt_approve.json()["card"]["state"], "done");
    assert_eq!(attempt_approve.json()["card"]["version"], 5);
    assert_eq!(attempt_approve.json()["self_approved"], false);
    assert_eq!(attempt_approve.json()["approval"]["initiator_id"], "u-op2");
    assert_eq!(attempt_approve.json()["approval"]["approver_id"], "u-op1");
    insert_expected(
        &mut expected,
        "attempt-approve",
        &[
            ("card.approve", "ok", "card"),
            ("engine.approval.create", "ok", "approval"),
        ],
    );

    // --- Explicit fake_outcome=failed blocks for real. ---
    let failed_card = add_card_with_payload(
        addr,
        &f.op1_pat,
        "failed-add",
        "FAILED",
        Some(r#"{"fake_outcome":"failed"}"#),
    );
    insert_expected(&mut expected, "failed-add", &[("card.add", "ok", "card")]);
    let failed_start = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{failed_card}/start"),
        r#"{"request_id":"failed-start","expected_version":0}"#,
    );
    assert_eq!(failed_start.status, 200, "{}", failed_start.body_text());
    insert_three_launch_rows(&mut expected, "failed-start", "card.start");
    let failed_show = wait_card_state(addr, &f.op1_pat, &failed_card, "blocked");
    assert_eq!(failed_show.json()["card"]["version"], 2);
    assert!(failed_show.json()["selection_id"].is_null());

    // --- Real concurrent stop vs worker: both legitimate outcomes accepted; invariants checked. ---
    let stoprace_card = add_card(addr, &f.op1_pat, "stoprace-add", "STOPRACE");
    insert_expected(&mut expected, "stoprace-add", &[("card.add", "ok", "card")]);
    let stoprace_start = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{stoprace_card}/start"),
        r#"{"request_id":"stoprace-start","expected_version":0}"#,
    );
    assert_eq!(stoprace_start.status, 200, "{}", stoprace_start.body_text());
    insert_three_launch_rows(&mut expected, "stoprace-start", "card.start");
    let stoprace_dispatch = stoprace_start.json()["dispatch_key"]
        .as_str()
        .unwrap()
        .to_string();
    let stoprace_execution = stoprace_start.json()["execution_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stoprace_stop = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{stoprace_card}/stop"),
        r#"{"request_id":"stoprace-stop","expected_version":1}"#,
    );
    let stoprace_outcome_is_stop = stoprace_stop.status == 200;
    if stoprace_outcome_is_stop {
        assert_eq!(stoprace_stop.json()["card"]["state"], "stopped");
        assert_eq!(stoprace_stop.json()["card"]["version"], 2);
        assert_eq!(stoprace_stop.json()["execution"]["id"], stoprace_execution);
        assert_eq!(stoprace_stop.json()["execution"]["state"], "cancelled");
        insert_expected(
            &mut expected,
            "stoprace-stop",
            &[
                ("card.stop", "ok", "card"),
                ("engine.execution.cancel", "cancelled", "execution"),
                ("engine.outbox.cancel", "cancelled", "outbox"),
            ],
        );
    } else {
        assert_eq!(stoprace_stop.status, 409, "{}", stoprace_stop.body_text());
        assert_eq!(stoprace_stop.json()["error"]["code"], "version_mismatch");
        assert_eq!(stoprace_stop.json()["card"]["state"], "awaiting-approval");
        assert_eq!(stoprace_stop.json()["card"]["version"], 2);
        forbidden_request_ids.push("stoprace-stop".to_string());
    }
    let stoprace_show = get_json(addr, &f.op1_pat, &format!("/api/cards/{stoprace_card}"));
    assert_eq!(stoprace_show.status, 200);
    let stoprace_json = stoprace_show.json();
    assert_eq!(stoprace_json["card"]["version"], 2);
    assert_eq!(stoprace_json["executions"].as_array().unwrap().len(), 1);
    let stoprace_exec_state = stoprace_json["executions"][0]["state"].as_str().unwrap();
    if stoprace_outcome_is_stop {
        assert_eq!(stoprace_json["card"]["state"], "stopped");
        assert_eq!(stoprace_exec_state, "cancelled");
    } else {
        assert_eq!(stoprace_json["card"]["state"], "awaiting-approval");
        assert_eq!(stoprace_exec_state, "accepted");
    }

    // --- Admin mutations: request_id carried in audit rows (small product fix), replay no extra. ---
    let admin_create_body = r#"{"request_id":"admin-create-user","username":"newop","role":"viewer","password":"new-password-123"}"#;
    let admin_create = admin_post(
        addr,
        "/api/admin/users",
        &f.admin_pat,
        &f.admin_key,
        admin_create_body,
    );
    assert_eq!(admin_create.status, 200, "{}", admin_create.body_text());
    let new_user_id = admin_create.json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    insert_expected(
        &mut expected,
        "admin-create-user",
        &[("admin.user.create", "ok", "user")],
    );
    let admin_replay = admin_post(
        addr,
        "/api/admin/users",
        &f.admin_pat,
        &f.admin_key,
        admin_create_body,
    );
    assert_eq!(admin_replay.status, 200, "{}", admin_replay.body_text());
    assert_eq!(admin_replay.body_text(), admin_create.body_text());
    let admin_mismatch = admin_post(
        addr,
        "/api/admin/users",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"admin-create-user","username":"newop2","role":"viewer","password":"new-password-123"}"#,
    );
    assert_eq!(admin_mismatch.status, 409, "{}", admin_mismatch.body_text());
    assert_eq!(admin_mismatch.json()["error"]["code"], "request_mismatch");
    let admin_role = admin_post(
        addr,
        &format!("/api/admin/user/{new_user_id}/role"),
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"admin-role","role":"operator"}"#,
    );
    assert_eq!(admin_role.status, 200, "{}", admin_role.body_text());
    insert_expected(
        &mut expected,
        "admin-role",
        &[("admin.user.role", "ok", "user")],
    );
    // Remaining four admin mutation handlers with request_id audit regression + replay + denied.
    let new_user_web = web_login(addr, "newop", "new-password-123");
    assert_eq!(new_user_web.status, 200);
    let new_user_cli = cli_login(addr, "newop", "new-password-123");
    assert_eq!(new_user_cli.status, 200, "{}", new_user_cli.body_text());
    let new_user_pat = new_user_cli.json()["token"].as_str().unwrap().to_string();
    assert!(patrol_auth::is_valid_pat(&new_user_pat));

    let revoke_sessions_path = format!("/api/admin/user/{new_user_id}/sessions/revoke");
    let revoke_sessions_body = r#"{"request_id":"admin-user-revoke-sessions"}"#;
    let revoke_sessions = admin_post(
        addr,
        &revoke_sessions_path,
        &f.admin_pat,
        &f.admin_key,
        revoke_sessions_body,
    );
    assert_eq!(
        revoke_sessions.status,
        200,
        "{}",
        revoke_sessions.body_text()
    );
    assert!(revoke_sessions.json()["revoked"].as_i64().unwrap() >= 1);
    insert_expected(
        &mut expected,
        "admin-user-revoke-sessions",
        &[("admin.user.revoke_sessions", "ok", "user")],
    );
    let revoke_sessions_replay = admin_post(
        addr,
        &revoke_sessions_path,
        &f.admin_pat,
        &f.admin_key,
        revoke_sessions_body,
    );
    assert_eq!(revoke_sessions_replay.status, 200);
    assert_eq!(
        revoke_sessions_replay.body_text(),
        revoke_sessions.body_text()
    );
    let revoke_sessions_denied = admin_post_as_non_admin(
        addr,
        &revoke_sessions_path,
        &f.op1_pat,
        &f.admin_key,
        r#"{"request_id":"admin-user-revoke-sessions-denied"}"#,
    );
    assert_eq!(
        revoke_sessions_denied.status,
        403,
        "{}",
        revoke_sessions_denied.body_text()
    );
    assert_eq!(revoke_sessions_denied.json()["error"]["code"], "forbidden");
    forbidden_request_ids.push("admin-user-revoke-sessions-denied".to_string());

    let revoke_tokens_path = format!("/api/admin/user/{new_user_id}/tokens/revoke");
    let revoke_tokens_body = r#"{"request_id":"admin-user-revoke-tokens"}"#;
    let revoke_tokens = admin_post(
        addr,
        &revoke_tokens_path,
        &f.admin_pat,
        &f.admin_key,
        revoke_tokens_body,
    );
    assert_eq!(revoke_tokens.status, 200, "{}", revoke_tokens.body_text());
    assert!(revoke_tokens.json()["revoked"].as_i64().unwrap() >= 1);
    insert_expected(
        &mut expected,
        "admin-user-revoke-tokens",
        &[("admin.user.revoke_tokens", "ok", "user")],
    );
    let revoke_tokens_replay = admin_post(
        addr,
        &revoke_tokens_path,
        &f.admin_pat,
        &f.admin_key,
        revoke_tokens_body,
    );
    assert_eq!(revoke_tokens_replay.status, 200);
    assert_eq!(revoke_tokens_replay.body_text(), revoke_tokens.body_text());
    let revoke_tokens_denied = admin_post_as_non_admin(
        addr,
        &revoke_tokens_path,
        &f.op1_pat,
        &f.admin_key,
        r#"{"request_id":"admin-user-revoke-tokens-denied"}"#,
    );
    assert_eq!(
        revoke_tokens_denied.status,
        403,
        "{}",
        revoke_tokens_denied.body_text()
    );
    assert_eq!(revoke_tokens_denied.json()["error"]["code"], "forbidden");
    forbidden_request_ids.push("admin-user-revoke-tokens-denied".to_string());

    let disable_path = format!("/api/admin/user/{new_user_id}/disable");
    let disable_body = r#"{"request_id":"admin-disable-user"}"#;
    let disable = admin_post(
        addr,
        &disable_path,
        &f.admin_pat,
        &f.admin_key,
        disable_body,
    );
    assert_eq!(disable.status, 200, "{}", disable.body_text());
    insert_expected(
        &mut expected,
        "admin-disable-user",
        &[("admin.user.disable", "ok", "user")],
    );
    let disable_replay = admin_post(
        addr,
        &disable_path,
        &f.admin_pat,
        &f.admin_key,
        disable_body,
    );
    assert_eq!(disable_replay.status, 200);
    assert_eq!(disable_replay.body_text(), disable.body_text());
    let disable_denied = admin_post_as_non_admin(
        addr,
        &disable_path,
        &f.op1_pat,
        &f.admin_key,
        r#"{"request_id":"admin-disable-user-denied"}"#,
    );
    assert_eq!(disable_denied.status, 403, "{}", disable_denied.body_text());
    assert_eq!(disable_denied.json()["error"]["code"], "forbidden");
    forbidden_request_ids.push("admin-disable-user-denied".to_string());

    let admin_session_revoke = admin_session_revoke(
        addr,
        &f.admin_pat,
        &f.admin_key,
        &f.viewer_web.session_id,
        "admin-session-revoke",
    );
    assert_eq!(
        admin_session_revoke.status,
        200,
        "{}",
        admin_session_revoke.body_text()
    );
    insert_expected(
        &mut expected,
        "admin-session-revoke",
        &[("admin.session.revoke", "ok", "session")],
    );
    let admin_token_create = admin_post(
        addr,
        "/api/admin/user/u-op1/tokens",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"admin-token-create","label":"e2e"}"#,
    );
    assert_eq!(
        admin_token_create.status,
        200,
        "{}",
        admin_token_create.body_text()
    );
    let admin_token_id = admin_token_create.json()["token_id"]
        .as_str()
        .unwrap()
        .to_string();
    let admin_token_raw = admin_token_create.json()["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(patrol_auth::is_valid_pat(&admin_token_raw));
    insert_expected(
        &mut expected,
        "admin-token-create",
        &[("admin.token.create", "ok", "token")],
    );
    let admin_token_replay = admin_post(
        addr,
        "/api/admin/user/u-op1/tokens",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"admin-token-create","label":"e2e"}"#,
    );
    assert_eq!(
        admin_token_replay.status,
        200,
        "{}",
        admin_token_replay.body_text()
    );
    assert!(admin_token_replay.json()["token"].is_null());
    assert_eq!(admin_token_replay.json()["token_id"], admin_token_id);
    let token_revoke_path = format!("/api/admin/tokens/{admin_token_id}/revoke");
    let token_revoke_body = r#"{"request_id":"admin-token-revoke"}"#;
    let token_revoke = admin_post(
        addr,
        &token_revoke_path,
        &f.admin_pat,
        &f.admin_key,
        token_revoke_body,
    );
    assert_eq!(token_revoke.status, 200, "{}", token_revoke.body_text());
    insert_expected(
        &mut expected,
        "admin-token-revoke",
        &[("admin.token.revoke", "ok", "token")],
    );
    let token_revoke_replay = admin_post(
        addr,
        &token_revoke_path,
        &f.admin_pat,
        &f.admin_key,
        token_revoke_body,
    );
    assert_eq!(token_revoke_replay.status, 200);
    assert_eq!(token_revoke_replay.body_text(), token_revoke.body_text());
    let token_revoke_denied = admin_post_as_non_admin(
        addr,
        &token_revoke_path,
        &f.op1_pat,
        &f.admin_key,
        r#"{"request_id":"admin-token-revoke-denied"}"#,
    );
    assert_eq!(
        token_revoke_denied.status,
        403,
        "{}",
        token_revoke_denied.body_text()
    );
    assert_eq!(token_revoke_denied.json()["error"]["code"], "forbidden");
    forbidden_request_ids.push("admin-token-revoke-denied".to_string());

    // Clean SIGTERM shutdown and independent DB/audit checks.
    let status = daemon.terminate_graceful();
    assert!(status.success(), "graceful daemon exit status {status:?}");
    assert_state_permissions(&state, uid);
    assert_audit_matrix(
        &state,
        &expected,
        &["card.start", "card.stop", "card.retry", "card.approve"],
        &forbidden_request_ids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    // Request rows exist once for successful fresh commands; rejected/mismatch/denied have none.
    let users = ["u-admin", "u-op1", "u-op2", "u-viewer"];
    let mut all_requests = Vec::new();
    for user in users {
        all_requests.extend(view.requests_by_actor(user).unwrap());
    }
    for request_id in expected.keys() {
        let count = all_requests
            .iter()
            .filter(|request| &request.request_id == request_id)
            .count();
        assert_eq!(count, 1, "request row count for {request_id}");
    }
    for request_id in &forbidden_request_ids {
        assert!(
            !all_requests
                .iter()
                .any(|request| &request.request_id == request_id),
            "rejected request_id {request_id} must not have a request row"
        );
    }
    let admin_create_row = all_requests
        .iter()
        .find(|request| request.request_id == "admin-create-user")
        .expect("admin create request row");
    assert_eq!(admin_create_row.action, "admin.user.create");
    let admin_role_row = all_requests
        .iter()
        .find(|request| request.request_id == "admin-role")
        .expect("admin role request row");
    assert_eq!(admin_role_row.action, "admin.user.role");

    // Final state invariants for cards/executions/outboxes/approvals.
    let race = view.card_by_id(&race_card).unwrap().unwrap();
    assert_eq!(race.state, patrol_store::CardState::Stopped);
    assert_eq!(race.version, 3);
    let diff = view.card_by_id(&diff_card).unwrap().unwrap();
    assert_eq!(diff.state, patrol_store::CardState::Done);
    assert_eq!(diff.version, 3);
    let diff_approvals = view.approvals_for_card(&diff_card).unwrap();
    assert_eq!(diff_approvals.len(), 1);
    assert_eq!(diff_approvals[0].initiator_id, "u-op1");
    assert_eq!(diff_approvals[0].approver_id, "u-op2");
    assert!(!diff_approvals[0].self_approved);
    let same = view.card_by_id(&same_card).unwrap().unwrap();
    assert_eq!(same.state, patrol_store::CardState::Done);
    let same_approvals = view.approvals_for_card(&same_card).unwrap();
    assert_eq!(same_approvals.len(), 1);
    assert_eq!(same_approvals[0].initiator_id, "u-op1");
    assert_eq!(same_approvals[0].approver_id, "u-op1");
    assert!(same_approvals[0].self_approved);
    let attempt = view.card_by_id(&attempt_card).unwrap().unwrap();
    assert_eq!(attempt.state, patrol_store::CardState::Done);
    assert_eq!(attempt.version, 5);
    let attempt_execs = view.executions_by_card(&attempt_card).unwrap();
    assert_eq!(attempt_execs.len(), 2);
    assert_eq!(attempt_execs[0].state, patrol_store::ExecState::Failed);
    assert_eq!(attempt_execs[1].state, patrol_store::ExecState::Accepted);
    let attempt_approvals = view.approvals_for_card(&attempt_card).unwrap();
    assert_eq!(attempt_approvals.len(), 1);
    assert_eq!(attempt_approvals[0].initiator_id, "u-op2");
    assert_eq!(attempt_approvals[0].approver_id, "u-op1");
    assert!(!attempt_approvals[0].self_approved);
    let failed = view.card_by_id(&failed_card).unwrap().unwrap();
    assert_eq!(failed.state, patrol_store::CardState::Blocked);
    assert!(view.selections_for_card(&failed_card).unwrap().is_empty());
    let stoprace = view.card_by_id(&stoprace_card).unwrap().unwrap();
    assert_eq!(stoprace.version, 2);
    if stoprace_outcome_is_stop {
        assert_eq!(stoprace.state, patrol_store::CardState::Stopped);
    } else {
        assert_eq!(stoprace.state, patrol_store::CardState::AwaitingApproval);
    }
    let stoprace_outbox = view
        .outbox_by_dispatch_key(&stoprace_dispatch)
        .unwrap()
        .unwrap();
    assert_eq!(stoprace_outbox.status, patrol_store::OutboxStatus::Done);
    if stoprace_outcome_is_stop {
        assert_eq!(stoprace_outbox.result.as_deref(), Some("cancelled"));
    } else {
        assert_eq!(
            stoprace_outbox.result.as_deref(),
            Some(format!("fake:accepted:{stoprace_dispatch}").as_str())
        );
    }
    let stoprace_execs = view.executions_by_card(&stoprace_card).unwrap();
    assert_eq!(stoprace_execs.len(), 1);
    assert_eq!(stoprace_execs[0].id, stoprace_execution);
    // No secret material persisted in requests/audits.
    let all_audits_text = format!("{:?}", view.audit_entries().unwrap());
    let all_requests_text = format!("{all_requests:?}");
    for haystack in [&all_audits_text, &all_requests_text] {
        for secret in [
            "new-password-123".to_string(),
            admin_token_raw.clone(),
            new_user_pat.clone(),
            f.admin_pat.clone(),
            f.op1_pat.clone(),
            f.admin_key.clone(),
        ] {
            assert!(!haystack.contains(&secret), "DB text leaked secret");
        }
    }
    let _ = viewer_file;
}

struct PauseAt {
    point: EngineCheckpoint,
    armed: AtomicBool,
    entered: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl PauseAt {
    fn new(point: EngineCheckpoint, armed: bool) -> Self {
        Self {
            point,
            armed: AtomicBool::new(armed),
            entered: Arc::new((Mutex::new(false), Condvar::new())),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn wait_entered(&self, timeout: Duration) {
        let (lock, condvar) = &*self.entered;
        let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
        let deadline = Instant::now() + timeout;
        while !*entered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "hook {:?} was not reached",
                self.point
            );
            let (next, _) = condvar
                .wait_timeout(entered, remaining)
                .unwrap_or_else(|p| p.into_inner());
            entered = next;
        }
    }

    fn release(&self) {
        let (lock, condvar) = &*self.release;
        let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
        *released = true;
        condvar.notify_all();
    }
}

impl EngineHooks for PauseAt {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        if point == self.point && self.armed.load(Ordering::SeqCst) {
            let (lock, condvar) = &*self.entered;
            {
                let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
                *entered = true;
                condvar.notify_all();
            }
            let (lock, condvar) = &*self.release;
            let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
            let deadline = Instant::now() + Duration::from_secs(15);
            while !*released {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = condvar
                    .wait_timeout(released, remaining)
                    .unwrap_or_else(|p| p.into_inner());
                released = next;
            }
        }
        HookAction::Continue
    }
}

#[test]
fn deterministic_stop_active_execution_cancels_and_rejects_old_or_divergent_execution_id() {
    let dir = TestDir::new("hook-stop");
    let state = dir.state();
    seed_users(&state);
    let hook = Arc::new(PauseAt::new(EngineCheckpoint::AfterClaimCommit, false));
    let mut config = ServerConfig::new(&state, 0);
    config.hooks = hook.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async { start(config).await.unwrap() });
    let addr = server.local_addr();
    let op1 = pat_for(addr, OP1_USER, OPERATOR_PASSWORD);
    let op2 = pat_for(addr, OP2_USER, OPERATOR_PASSWORD);
    let card = add_card_with_payload(
        addr,
        &op1,
        "hook-add",
        "HOOKSTOP",
        Some(r#"{"fake_fail_attempt":0}"#),
    );
    let first_start = post_json(
        addr,
        &op1,
        &format!("/api/cards/{card}/start"),
        r#"{"request_id":"hook-start-0","expected_version":0}"#,
    );
    assert_eq!(first_start.status, 200, "{}", first_start.body_text());
    let blocked = wait_card_state(addr, &op1, &card, "blocked");
    assert_eq!(blocked.json()["card"]["version"], 2);
    let old_execution_id = blocked.json()["executions"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(blocked.json()["executions"][0]["state"], "failed");

    // Arm the hook, then retry (attempt 1): worker claims the outbox and pauses at
    // AfterClaimCommit with execution state=creating and outbox claimed.
    hook.arm();
    let retry = post_json(
        addr,
        &op2,
        &format!("/api/cards/{card}/retry"),
        r#"{"request_id":"hook-retry-1","expected_version":2}"#,
    );
    assert_eq!(retry.status, 200, "{}", retry.body_text());
    hook.wait_entered(Duration::from_secs(10));
    let active = get_json(addr, &op1, &format!("/api/cards/{card}"));
    assert_eq!(active.status, 200, "{}", active.body_text());
    let active_json = active.json();
    assert_eq!(active_json["card"]["state"], "running");
    assert_eq!(active_json["card"]["version"], 3);
    assert_eq!(active_json["executions"][0]["state"], "failed");
    assert_eq!(active_json["executions"][1]["state"], "creating");
    assert_eq!(active_json["executions"][1]["attempt"], 1);
    assert_eq!(
        active_json["executions"][1]["dispatch_key"],
        format!("{card}:spec:a1:fake")
    );
    let active_execution_id = active_json["executions"][1]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Citing an old terminal execution or a divergent id while an active execution exists is
    // 409 execution_mismatch with card snapshot and no effect/audit.
    let old_stop = post_json(
        addr,
        &op1,
        &format!("/api/cards/{card}/stop"),
        &serde_json::json!({
            "request_id": "hook-stop-old",
            "expected_version": 3,
            "execution_id": old_execution_id,
        })
        .to_string(),
    );
    assert_eq!(old_stop.status, 409, "{}", old_stop.body_text());
    assert_eq!(old_stop.json()["error"]["code"], "execution_mismatch");
    assert_eq!(old_stop.json()["card"]["version"], 3);
    assert_eq!(old_stop.json()["card"]["state"], "running");
    let missing_stop = post_json(
        addr,
        &op1,
        &format!("/api/cards/{card}/stop"),
        r#"{"request_id":"hook-stop-missing","expected_version":3,"execution_id":"exec_missing"}"#,
    );
    assert_eq!(missing_stop.status, 409, "{}", missing_stop.body_text());
    assert_eq!(missing_stop.json()["error"]["code"], "execution_mismatch");
    let still_active = get_json(addr, &op1, &format!("/api/cards/{card}"));
    assert_eq!(still_active.json()["card"]["state"], "running");
    assert_eq!(still_active.json()["executions"][1]["state"], "creating");

    // Stop current execution: cancels execution/outbox and writes the expected audits.
    let stop = post_json(
        addr,
        &op1,
        &format!("/api/cards/{card}/stop"),
        &serde_json::json!({
            "request_id": "hook-stop-active",
            "expected_version": 3,
            "execution_id": active_execution_id,
        })
        .to_string(),
    );
    assert_eq!(stop.status, 200, "{}", stop.body_text());
    assert_eq!(stop.json()["card"]["state"], "stopped");
    assert_eq!(stop.json()["card"]["version"], 4);
    assert_eq!(stop.json()["execution"]["state"], "cancelled");
    hook.release();
    assert_eq!(
        rt.block_on(server.shutdown()),
        patrol_server::ShutdownOutcome::Graceful
    );

    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let audits = view.audit_entries().unwrap();
    let stop_rows: Vec<(String, String, String)> = audits
        .iter()
        .filter(|entry| entry.request_id.as_deref() == Some("hook-stop-active"))
        .map(|entry| {
            (
                entry.action.clone(),
                entry.result.clone(),
                entry.target_type.clone(),
            )
        })
        .collect();
    let mut stop_rows_sorted = stop_rows.clone();
    stop_rows_sorted.sort();
    let expected = rows(&[
        ("card.stop", "ok", "card"),
        ("engine.execution.cancel", "cancelled", "execution"),
        ("engine.outbox.cancel", "cancelled", "outbox"),
    ]);
    let mut expected_sorted = expected;
    expected_sorted.sort();
    assert_eq!(stop_rows_sorted, expected_sorted);
    for bad in ["hook-stop-old", "hook-stop-missing"] {
        assert!(!audits
            .iter()
            .any(|entry| entry.request_id.as_deref() == Some(bad)));
        assert!(!view
            .requests_by_actor("u-op1")
            .unwrap()
            .iter()
            .any(|request| request.request_id == bad && request.action == "card.stop"));
    }
    let card_row = view.card_by_id(&card).unwrap().unwrap();
    assert_eq!(card_row.state, patrol_store::CardState::Stopped);
    assert_eq!(card_row.version, 4);
    let execs = view.executions_by_card(&card).unwrap();
    assert_eq!(execs.len(), 2);
    assert_eq!(execs[0].state, patrol_store::ExecState::Failed);
    assert_eq!(execs[1].state, patrol_store::ExecState::Cancelled);
    let outbox0 = view
        .outbox_by_dispatch_key(&format!("{card}:spec:a0:fake"))
        .unwrap()
        .unwrap();
    assert_eq!(outbox0.status, patrol_store::OutboxStatus::Done);
    assert_eq!(
        outbox0.result.as_deref(),
        Some(format!("fake:failed:{card}:spec:a0:fake").as_str())
    );
    let outbox1 = view
        .outbox_by_dispatch_key(&format!("{card}:spec:a1:fake"))
        .unwrap()
        .unwrap();
    assert_eq!(outbox1.status, patrol_store::OutboxStatus::Done);
    assert_eq!(outbox1.result.as_deref(), Some("cancelled"));
    let _ = op2;
}

fn checked_event(
    client: &mut SseClient,
    seen: &mut BTreeMap<String, Vec<i64>>,
    timeout: Duration,
    context: &str,
) -> (String, i64) {
    let value = client
        .next_event(timeout)
        .unwrap_or_else(|| panic!("timed out waiting for SSE event ({context})"));
    let object = value
        .as_object()
        .unwrap_or_else(|| panic!("SSE event not object: {value}"));
    assert_eq!(
        object.len(),
        2,
        "SSE event must have exactly 2 fields: {value}"
    );
    let card_id = value["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("missing card_id: {value}"))
        .to_string();
    let version = value["version"]
        .as_i64()
        .unwrap_or_else(|| panic!("missing version: {value}"));
    let versions = seen.entry(card_id.clone()).or_default();
    assert!(
        !versions.contains(&version),
        "duplicate SSE event for ({card_id},{version}) in {context}; seen={seen:?}"
    );
    versions.push(version);
    (card_id, version)
}

fn collect_card_versions(
    client: &mut SseClient,
    seen: &mut BTreeMap<String, Vec<i64>>,
    card_id: &str,
    expected: &[i64],
    timeout: Duration,
    context: &str,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let have: Vec<i64> = seen.get(card_id).cloned().unwrap_or_default();
        if expected.iter().all(|version| have.contains(version)) {
            let mut sorted_have = have;
            sorted_have.sort_unstable();
            let mut sorted_expected = expected.to_vec();
            sorted_expected.sort_unstable();
            assert_eq!(
                sorted_have, sorted_expected,
                "unexpected SSE version set for {card_id} in {context}"
            );
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out collecting versions {expected:?} for {card_id}; have={have:?} ({context})"
        );
        let _ = checked_event(
            client,
            seen,
            remaining.min(Duration::from_millis(500)),
            context,
        );
    }
}

fn sse_with_origin(addr: std::net::SocketAddr, cookie: &str) -> SseClient {
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let client = SseClient::open(addr, &[("Cookie", cookie), ("Origin", origin.as_str())]);
    client.assert_sse_headers();
    client
}

#[test]
fn sse_sequenced_race_revocation_revalidation_and_no_touch() {
    let dir = TestDir::new("sse-events");
    let state = dir.state();
    seed_users(&state);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let f = fixture(&daemon);
    let bad_origin = request(
        addr,
        "GET",
        "/api/events",
        &[
            ("Cookie", f.op1_web.cookie.as_str()),
            ("Origin", "http://127.0.0.1:1"),
        ],
        None,
    );
    assert_eq!(bad_origin.status, 403, "{}", bad_origin.body_text());
    let missing_cookie = request(addr, "GET", "/api/events", &[], None);
    assert_eq!(missing_cookie.status, 401, "{}", missing_cookie.body_text());

    let mut sse = sse_with_origin(addr, &f.op1_web.cookie);
    let mut seen: BTreeMap<String, Vec<i64>> = BTreeMap::new();

    // Sequenced add/start/settlement/approve: same (card_id,version) never repeats; start v2
    // may arrive before v1 (HTTP thread vs worker thread); final version is checked via GET.
    let card = add_card(addr, &f.op1_pat, "sse-add", "SSE1");
    collect_card_versions(
        &mut sse,
        &mut seen,
        &card,
        &[0],
        Duration::from_secs(3),
        "add",
    );
    let after_add = get_json(addr, &f.op1_pat, &format!("/api/cards/{card}"));
    assert_eq!(after_add.json()["card"]["version"], 0);
    let start = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{card}/start"),
        r#"{"request_id":"sse-start","expected_version":0}"#,
    );
    assert_eq!(start.status, 200, "{}", start.body_text());
    let awaiting = wait_card_state(addr, &f.op1_pat, &card, "awaiting-approval");
    assert_eq!(awaiting.json()["card"]["version"], 2);
    collect_card_versions(
        &mut sse,
        &mut seen,
        &card,
        &[0, 1, 2],
        Duration::from_secs(3),
        "start+settle",
    );
    // Client treats event as advisory and re-reads: converged final GET is version 2.
    let converged = get_json(addr, &f.op1_pat, &format!("/api/cards/{card}"));
    assert_eq!(converged.json()["card"]["version"], 2);
    let selection = awaited_selection(&awaiting);
    let digest = awaited_digest(&awaiting);
    let approve = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{card}/approve"),
        &serde_json::json!({
            "request_id": "sse-approve",
            "expected_version": 2,
            "selection_id": selection,
            "digest": digest,
        })
        .to_string(),
    );
    assert_eq!(approve.status, 200, "{}", approve.body_text());
    collect_card_versions(
        &mut sse,
        &mut seen,
        &card,
        &[0, 1, 2, 3],
        Duration::from_secs(3),
        "approve",
    );
    let done = get_json(addr, &f.op1_pat, &format!("/api/cards/{card}"));
    assert_eq!(done.json()["card"]["state"], "done");
    assert_eq!(done.json()["card"]["version"], 3);

    // Race start: exactly one committed revision; only the winning v1 is published (once).
    let race_card = add_card(addr, &f.op1_pat, "sse-race-add", "SSERACE");
    collect_card_versions(
        &mut sse,
        &mut seen,
        &race_card,
        &[0],
        Duration::from_secs(3),
        "race add",
    );
    let barrier = Arc::new(Barrier::new(2));
    let path = format!("/api/cards/{race_card}/start");
    let h1 = {
        let barrier = Arc::clone(&barrier);
        let pat = f.op1_pat.clone();
        let path = path.clone();
        std::thread::spawn(move || {
            barrier.wait();
            post_json(
                addr,
                &pat,
                &path,
                r#"{"request_id":"sse-race-op1","expected_version":0}"#,
            )
        })
    };
    let h2 = {
        let barrier = Arc::clone(&barrier);
        let pat = f.op2_pat.clone();
        let path = path.clone();
        std::thread::spawn(move || {
            barrier.wait();
            post_json(
                addr,
                &pat,
                &path,
                r#"{"request_id":"sse-race-op2","expected_version":0}"#,
            )
        })
    };
    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    let mut winners = 0;
    for response in [r1, r2] {
        if response.status == 200 {
            winners += 1;
        } else {
            assert_eq!(response.status, 409, "{}", response.body_text());
            assert_eq!(response.json()["error"]["code"], "version_mismatch");
        }
    }
    assert_eq!(winners, 1);
    wait_card_state(addr, &f.op1_pat, &race_card, "awaiting-approval");
    collect_card_versions(
        &mut sse,
        &mut seen,
        &race_card,
        &[0, 1, 2],
        Duration::from_secs(3),
        "race events",
    );
    let race_show = get_json(addr, &f.op1_pat, &format!("/api/cards/{race_card}"));
    assert_eq!(race_show.json()["card"]["version"], 2);
    assert_eq!(race_show.json()["executions"].as_array().unwrap().len(), 1);

    // Concurrent adds on two cards: no global order asserted between cards/threads; each card
    // emits exactly its committed v0 once.
    let barrier2 = Arc::new(Barrier::new(2));
    let h_a = {
        let barrier = Arc::clone(&barrier2);
        let pat = f.op1_pat.clone();
        std::thread::spawn(move || {
            barrier.wait();
            post_json(
                addr,
                &pat,
                "/api/cards",
                r#"{"request_id":"sse-par-a","repo":"repo","key":"PARA","title":"T"}"#,
            )
        })
    };
    let h_b = {
        let barrier = Arc::clone(&barrier2);
        let pat = f.op2_pat.clone();
        std::thread::spawn(move || {
            barrier.wait();
            post_json(
                addr,
                &pat,
                "/api/cards",
                r#"{"request_id":"sse-par-b","repo":"repo","key":"PARB","title":"T"}"#,
            )
        })
    };
    let ra = h_a.join().unwrap();
    let rb = h_b.join().unwrap();
    assert_eq!(ra.status, 200, "{}", ra.body_text());
    assert_eq!(rb.status, 200, "{}", rb.body_text());
    let card_a = ra.json()["card"]["id"].as_str().unwrap().to_string();
    let card_b = rb.json()["card"]["id"].as_str().unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !(seen.get(&card_a).is_some_and(|v| v == &vec![0])
        && seen.get(&card_b).is_some_and(|v| v == &vec![0]))
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting parallel add events: {seen:?}"
        );
        let _ = checked_event(
            &mut sse,
            &mut seen,
            remaining.min(Duration::from_millis(500)),
            "parallel add",
        );
    }

    // Logout closes only that session; new authorization works; another session stays alive.
    let s1 = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    let s2 = web_login(addr, OP2_USER, OPERATOR_PASSWORD);
    let s3 = web_login(addr, VIEWER_USER, VIEWER_PASSWORD);
    let mut s1_sse = sse_with_origin(addr, &s1.cookie);
    let mut s2_sse = sse_with_origin(addr, &s2.cookie);
    let mut s3_sse = sse_with_origin(addr, &s3.cookie);
    let mut seen_s2: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut seen_s1b: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let logout = web_post(addr, &s1, "/api/auth/logout", "{}");
    assert_eq!(logout.status, 200, "{}", logout.body_text());
    assert!(
        s1_sse.wait_eof(Duration::from_secs(2)),
        "logout must close SSE"
    );
    let s1b = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    let mut s1b_sse = sse_with_origin(addr, &s1b.cookie);
    let alive_card = add_card(addr, &f.op2_pat, "sse-alive-add", "ALIVE");
    collect_card_versions(
        &mut s2_sse,
        &mut seen_s2,
        &alive_card,
        &[0],
        Duration::from_secs(3),
        "s2 alive",
    );
    collect_card_versions(
        &mut s1b_sse,
        &mut seen_s1b,
        &alive_card,
        &[0],
        Duration::from_secs(3),
        "s1b new auth",
    );
    assert!(!s2_sse.eof);
    let revoke = admin_session_revoke(
        addr,
        &f.admin_pat,
        &f.admin_key,
        &s2.session_id,
        "sse-admin-revoke-s2",
    );
    assert_eq!(revoke.status, 200, "{}", revoke.body_text());
    assert!(
        s2_sse.wait_eof(Duration::from_secs(2)),
        "admin revoke must close SSE"
    );
    let alive2 = add_card(addr, &f.admin_pat, "sse-alive2-add", "ALIVE2");
    collect_card_versions(
        &mut s1b_sse,
        &mut seen_s1b,
        &alive2,
        &[0],
        Duration::from_secs(3),
        "s1b after s2 revoke",
    );
    assert!(!s3_sse.eof, "unaffected viewer SSE stays open");

    // Role change revokes sessions; role restored, new authorization works again.
    let role_change = admin_post(
        addr,
        "/api/admin/user/u-op1/role",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"sse-role-viewer","role":"viewer"}"#,
    );
    assert_eq!(role_change.status, 200, "{}", role_change.body_text());
    assert!(
        s1b_sse.wait_eof(Duration::from_secs(2)),
        "role change must close SSE"
    );
    let role_back = admin_post(
        addr,
        "/api/admin/user/u-op1/role",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"sse-role-operator","role":"operator"}"#,
    );
    assert_eq!(role_back.status, 200, "{}", role_back.body_text());
    let s1c = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    assert_eq!(s1c.status, 200);
    let mut s1c_sse = sse_with_origin(addr, &s1c.cookie);
    let mut seen_s1c: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let after_role = add_card(addr, &f.admin_pat, "sse-after-role-add", "ROLEBACK");
    collect_card_versions(
        &mut s1c_sse,
        &mut seen_s1c,
        &after_role,
        &[0],
        Duration::from_secs(3),
        "s1c new auth",
    );

    // Disable viewer closes viewer SSE and blocks new login.
    let disable = admin_post(
        addr,
        "/api/admin/user/u-viewer/disable",
        &f.admin_pat,
        &f.admin_key,
        r#"{"request_id":"sse-disable-viewer"}"#,
    );
    assert_eq!(disable.status, 200, "{}", disable.body_text());
    assert!(
        s3_sse.wait_eof(Duration::from_secs(2)),
        "disable must close SSE"
    );
    let disabled_login = web_login(addr, VIEWER_USER, VIEWER_PASSWORD);
    assert_ne!(disabled_login.status, 200);

    // Dedicated SSE-only session: revalidation never touches last_seen_at/expires_at.
    let sse_only = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    assert_eq!(sse_only.status, 200);
    let sessions_before = admin_get(
        addr,
        "/api/admin/sessions?user_id=u-op1",
        &f.admin_pat,
        &f.admin_key,
    );
    assert_eq!(sessions_before.status, 200);
    let session_before = sessions_before.json()["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|session| session["id"] == sse_only.session_id.as_str())
        .cloned()
        .expect("sse-only session listed");
    assert!(session_before["last_seen_at"].is_null());
    let expires_before = session_before["expires_at"].as_i64().unwrap();
    let mut sse_only_client = sse_with_origin(addr, &sse_only.cookie);
    let mut seen_sse_only: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let touch_event = add_card(addr, &f.admin_pat, "sse-touch-add", "TOUCH");
    collect_card_versions(
        &mut sse_only_client,
        &mut seen_sse_only,
        &touch_event,
        &[0],
        Duration::from_secs(3),
        "sse-only touch",
    );
    drop(sse);
    drop(s1c_sse);
    drop(sse_only_client);
    let status = daemon.terminate_graceful();
    assert!(status.success(), "graceful shutdown status {status:?}");
    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let sse_session = view.session_by_id(&sse_only.session_id).unwrap().unwrap();
    assert!(
        sse_session.last_seen_at.is_none(),
        "SSE initial auth/revalidation must not touch session last_seen_at"
    );
    assert_eq!(sse_session.expires_at, expires_before);
}

fn awaited_selection(show: &HttpResponse) -> String {
    show.json()["selection_id"].as_str().unwrap().to_string()
}

fn awaited_digest(show: &HttpResponse) -> String {
    show.json()["digest"].as_str().unwrap().to_string()
}

#[test]
fn sse_limits_per_user_global_and_recovery_real_binary() {
    let dir = TestDir::new("sse-limits");
    let state = dir.state();
    seed_users(&state);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let op1 = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    let op2 = web_login(addr, OP2_USER, OPERATOR_PASSWORD);
    let viewer = web_login(addr, VIEWER_USER, VIEWER_PASSWORD);
    assert_eq!(op1.status, 200);
    assert_eq!(op2.status, 200);
    assert_eq!(viewer.status, 200);
    let mut held = Vec::new();
    for _ in 0..patrol_server::MAX_CONCURRENT_SSE_PER_USER {
        let client = sse_with_origin(addr, &op1.cookie);
        held.push(client);
    }
    let per_user_cap = SseClient::open(addr, &[("Cookie", op1.cookie.as_str())]);
    assert_eq!(per_user_cap.status, 503);
    assert_eq!(per_user_cap.header("retry-after"), Some("1"));
    assert_eq!(
        per_user_cap.header("content-type"),
        Some("application/json")
    );
    drop(per_user_cap);
    for _ in 0..patrol_server::MAX_CONCURRENT_SSE_PER_USER {
        let client = sse_with_origin(addr, &viewer.cookie);
        held.push(client);
    }
    assert_eq!(held.len(), patrol_server::MAX_CONCURRENT_SSE_CONNECTIONS);
    let global_cap = SseClient::open(addr, &[("Cookie", op2.cookie.as_str())]);
    assert_eq!(global_cap.status, 503);
    assert_eq!(global_cap.header("retry-after"), Some("1"));
    drop(global_cap);
    let health = request(addr, "GET", "/api/health", &[], None);
    assert_eq!(health.status, 200, "{}", health.body_text());
    // Closing one stream releases its slot for another user within a bounded time.
    drop(held.pop());
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut recovered = false;
    while Instant::now() < deadline {
        let probe = SseClient::open(addr, &[("Cookie", op2.cookie.as_str())]);
        if probe.status == 200 {
            probe.assert_sse_headers();
            recovered = true;
            drop(probe);
            break;
        }
        assert_eq!(probe.status, 503);
        drop(probe);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        recovered,
        "SSE global slot must recover after a stream closes"
    );
    drop(held);
    let status = daemon.terminate_graceful();
    assert!(status.success());
}

#[test]
fn sse_stopped_client_buffer_closes_without_replay() {
    let dir = TestDir::new("sse-stopped");
    let state = dir.state();
    seed_users(&state);
    let ids = seed_big_running_cards(&state, 420, 14_000);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let op1_pat = pat_for(addr, OP1_USER, OPERATOR_PASSWORD);
    let web = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    assert_eq!(web.status, 200);
    let mut stopped = SseClient::open_stopped(addr, &[("Cookie", web.cookie.as_str())], 4096);
    stopped.assert_sse_headers();
    for (index, card_id) in ids.iter().enumerate() {
        let response = post_json(
            addr,
            &op1_pat,
            &format!("/api/cards/{card_id}/stop"),
            &format!(r#"{{"request_id":"stopbig-{index}","expected_version":0}}"#),
        );
        assert_eq!(
            response.status,
            200,
            "stop {index}: {}",
            response.body_text()
        );
    }
    assert!(
        stopped.wait_eof(Duration::from_secs(10)),
        "stopped client buffer must close without replay"
    );
    let probe = get_json(addr, &op1_pat, &format!("/api/cards/{}", ids[0]));
    assert_eq!(probe.status, 200, "{}", probe.body_text());
    assert_eq!(probe.json()["card"]["state"], "stopped");
    assert_eq!(probe.json()["card"]["version"], 1);
    let mut healthy = SseClient::open(addr, &[("Cookie", web.cookie.as_str())]);
    healthy.assert_sse_headers();
    let mut seen: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let after = add_card(addr, &op1_pat, "after-stopped-add", "AFTERSTOP");
    collect_card_versions(
        &mut healthy,
        &mut seen,
        &after,
        &[0],
        Duration::from_secs(3),
        "after stopped close",
    );
    // Buffered pre-close frames may still be drained locally, but no post-close event is replayed.
    while let Some(event) = stopped.next_event(Duration::from_millis(50)) {
        assert_ne!(
            event["card_id"].as_str(),
            Some(after.as_str()),
            "closed stopped stream must not replay post-close events"
        );
    }
    assert!(stopped.eof);
    let health = request(addr, "GET", "/api/health", &[], None);
    assert_eq!(health.status, 200);
    drop(stopped);
    drop(healthy);
    let status = daemon.terminate_graceful();
    assert!(status.success());
}

#[test]
fn sse_session_expiry_closes_stream_and_does_not_touch_in_process_loopback() {
    use patrol_store::{
        ActorContext, ActorKind as StoreActorKind, AuditRecord, NewSession, Origin,
    };
    let dir = TestDir::new("sse-expiry");
    let state = dir.state();
    seed_users(&state);
    let now = now_ms();
    let raw_token = patrol_auth::generate_session_token()
        .unwrap()
        .expose()
        .to_string();
    let session_hash = patrol_auth::hash_token(&raw_token);
    let expires_at = now + 2_500;
    {
        let store = patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now).unwrap();
        let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
        store
            .write(actor, now, move |txn| {
                txn.create_session(
                    &AuditRecord::new("aud-e2e-expiry-session", "session.create", "session", "ok"),
                    NewSession {
                        id: "sess-e2e-expiry".to_string(),
                        session_hash,
                        user_id: "u-op1".to_string(),
                        expires_at,
                    },
                )
            })
            .unwrap();
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async { start(ServerConfig::new(&state, 0)).await.unwrap() });
    let addr = server.local_addr();
    let cookie = format!("patrol_session_{}={raw_token}", addr.port());
    let mut client = sse_with_origin(addr, &cookie);
    assert!(
        client.wait_eof(Duration::from_secs(6)),
        "expired session SSE stream must close"
    );
    assert_eq!(
        rt.block_on(server.shutdown()),
        patrol_server::ShutdownOutcome::Graceful
    );
    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let session = view.session_by_id("sess-e2e-expiry").unwrap().unwrap();
    assert!(
        session.last_seen_at.is_none(),
        "SSE revalidation must not touch/refresh idle last_seen_at"
    );
    assert_eq!(session.expires_at, expires_at);
}

#[test]
fn sigterm_inflight_command_stage_proven_by_hook() {
    let dir = TestDir::new("hook-sigterm");
    let state = dir.state();
    seed_users(&state);
    let hook = Arc::new(PauseAt::new(EngineCheckpoint::AfterStartCommit, false));
    let mut config = ServerConfig::new(&state, 0);
    config.hooks = hook.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async { start(config).await.unwrap() });
    let addr = server.local_addr();
    let op1 = pat_for(addr, OP1_USER, OPERATOR_PASSWORD);
    let web = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    assert_eq!(web.status, 200);
    let mut sse = sse_with_origin(addr, &web.cookie);
    let mut seen: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let card = add_card(addr, &op1, "sig-add", "SIGCMD");
    collect_card_versions(
        &mut sse,
        &mut seen,
        &card,
        &[0],
        Duration::from_secs(3),
        "sig add",
    );
    hook.arm();
    let path = format!("/api/cards/{card}/start");
    let body = r#"{"request_id":"hook-sigterm-start","expected_version":0}"#.to_string();
    let pat_thread = op1.clone();
    let request_thread = std::thread::spawn(move || {
        try_request(
            addr,
            "POST",
            &path,
            &[
                ("Authorization", &format!("Bearer {pat_thread}")),
                ("Content-Type", "application/json"),
            ],
            Some(&body),
        )
    });
    hook.wait_entered(Duration::from_secs(10));
    // At the hook the command transaction is already committed; the HTTP response is still
    // blocked (it is released only when the hook is released below).
    let show = get_json(addr, &op1, &format!("/api/cards/{card}"));
    assert_eq!(show.status, 200, "{}", show.body_text());
    let show_json = show.json();
    let version_at_hook = show_json["card"]["version"].as_i64().unwrap();
    assert!(
        version_at_hook == 1 || version_at_hook == 2,
        "committed card must be v1 running or v2 settled, got {version_at_hook}"
    );
    // SSE v1 was published by the command before the checkpoint; v2 may also appear.
    let mut saw_v1 = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !saw_v1 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "SSE did not deliver committed command event"
        );
        let (event_card, version) = checked_event(
            &mut sse,
            &mut seen,
            remaining.min(Duration::from_millis(500)),
            "sig start",
        );
        if event_card == card && version == 1 {
            saw_v1 = true;
        }
    }
    let shutdown_thread = std::thread::spawn(move || {
        // Move the server into a scoped runtime block; release hook shortly after spawn.
        rt.block_on(async move { server.shutdown().await })
    });
    hook.release();
    let request_result = request_thread.join().unwrap();
    let shutdown_outcome = shutdown_thread.join().unwrap();
    assert_eq!(
        shutdown_outcome,
        patrol_server::ShutdownOutcome::Graceful,
        "in-flight command hook shutdown must be graceful before reopening the store"
    );
    match request_result {
        Ok(response) => {
            assert!(
                response.status == 200 || response.status == 503,
                "unexpected in-flight status {} body={}",
                response.status,
                response.body_text()
            );
        }
        Err(_) => {
            // Connection may be closed while the committed command was in flight.
        }
    }
    assert!(
        sse.wait_eof(Duration::from_secs(3)),
        "shutdown must close SSE"
    );
    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let request_row = view
        .request_by_actor_request("u-op1", "hook-sigterm-start")
        .unwrap()
        .expect("committed in-flight command request must persist exactly once");
    assert_eq!(request_row.action, "card.start");
    let card_row = view.card_by_id(&card).unwrap().unwrap();
    assert!(card_row.version == 1 || card_row.version == 2);
    let execs = view.executions_by_card(&card).unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].dispatch_key, format!("{card}:spec:a0:fake"));
    let outbox = view
        .outbox_by_dispatch_key(&format!("{card}:spec:a0:fake"))
        .unwrap()
        .unwrap();
    if card_row.version == 1 {
        assert_eq!(card_row.state, patrol_store::CardState::Running);
        assert_eq!(execs[0].state, patrol_store::ExecState::Intent);
        assert_eq!(outbox.status, patrol_store::OutboxStatus::Pending);
    } else {
        assert_eq!(card_row.state, patrol_store::CardState::AwaitingApproval);
        assert_eq!(execs[0].state, patrol_store::ExecState::Accepted);
        assert_eq!(outbox.status, patrol_store::OutboxStatus::Done);
    }
    let audits = view.audit_entries().unwrap();
    let start_audit_count = audits
        .iter()
        .filter(|entry| {
            entry.request_id.as_deref() == Some("hook-sigterm-start")
                && entry.action == "card.start"
                && entry.result == "ok"
        })
        .count();
    assert_eq!(start_audit_count, 1);
}

#[test]
fn sigterm_tty_bootstrap_login_admin_roles_doctor_writer_and_recovery() {
    let dir = TestDir::new("scenario5");
    let state = dir.state();
    let uid = dir.uid();
    let state_text = state.to_string_lossy().to_string();
    let bootstrap_args = vec![
        "bootstrap".to_string(),
        "--state-dir".to_string(),
        state_text.clone(),
        "--username".to_string(),
        "admin".to_string(),
        "--id".to_string(),
        "u-admin".to_string(),
    ];
    let (result, out, prompts) = run_cli_lib(
        &bootstrap_args,
        uid,
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "bootstrap failed: {result:?}");
    assert_eq!(prompts.len(), 2);
    assert!(!out.contains("admin-password-123"));

    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let url = daemon.url.clone();
    assert_state_permissions(&state, uid);

    // Login via patrol_cli::run with injected prompt; token file is 0600.
    let admin_token_file = dir.path.join("admin.token");
    let admin_token_text = admin_token_file.to_string_lossy().to_string();
    let login_args = vec![
        "login".to_string(),
        "--url".to_string(),
        url.clone(),
        "--username".to_string(),
        "admin".to_string(),
        "--token-file".to_string(),
        admin_token_text.clone(),
    ];
    let (result, login_out, prompts) = run_cli_lib(&login_args, uid, true, &["admin-password-123"]);
    assert!(result.is_ok(), "login failed: {result:?}");
    assert_eq!(prompts, vec!["Password: ".to_string()]);
    assert!(!login_out.contains("admin-password-123"));
    let admin_pat = fs::read_to_string(&admin_token_file).unwrap();
    let admin_pat = admin_pat.trim().to_string();
    assert!(patrol_auth::is_valid_pat(&admin_pat));
    let meta = fs::symlink_metadata(&admin_token_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), uid);

    // Admin create (operator + viewer) via patrol_cli::run with injected prompts.
    let admin_key_file = state.join("admin.key");
    let admin_key_text = admin_key_file.to_string_lossy().to_string();
    let create_operator_args = vec![
        "admin".to_string(),
        "user".to_string(),
        "create".to_string(),
        "--url".to_string(),
        url.clone(),
        "--token-file".to_string(),
        admin_token_text.clone(),
        "--admin-key-file".to_string(),
        admin_key_text.clone(),
        "--username".to_string(),
        "op3".to_string(),
        "--role".to_string(),
        "operator".to_string(),
        "--request-id".to_string(),
        "sc5-admin-create-op3".to_string(),
    ];
    let (result, out, prompts) = run_cli_lib(
        &create_operator_args,
        uid,
        true,
        &["op3-password-123", "op3-password-123"],
    );
    assert!(result.is_ok(), "admin create op3 failed: {result:?}");
    assert_eq!(prompts.len(), 2);
    let created: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(created["user"]["username"], "op3");
    assert_eq!(created["user"]["role"], "operator");
    let op3_id = created["user"]["id"].as_str().unwrap().to_string();
    assert!(!out.contains("op3-password-123"));
    let create_viewer_args = vec![
        "admin".to_string(),
        "user".to_string(),
        "create".to_string(),
        "--url".to_string(),
        url.clone(),
        "--token-file".to_string(),
        admin_token_text.clone(),
        "--admin-key-file".to_string(),
        admin_key_text.clone(),
        "--username".to_string(),
        "viewer".to_string(),
        "--role".to_string(),
        "viewer".to_string(),
        "--request-id".to_string(),
        "sc5-admin-create-viewer".to_string(),
    ];
    let (result, out, prompts) = run_cli_lib(
        &create_viewer_args,
        uid,
        true,
        &["viewer-password-123", "viewer-password-123"],
    );
    assert!(result.is_ok(), "admin create viewer failed: {result:?}");
    assert_eq!(prompts.len(), 2);
    assert!(!out.contains("viewer-password-123"));

    let op3_pat = pat_for(addr, "op3", "op3-password-123");
    let viewer_pat = pat_for(addr, "viewer", "viewer-password-123");
    let op3_file = dir.path.join("op3.pat");
    let viewer_file = dir.path.join("viewer.pat");
    write_token_file(&op3_file, &op3_pat);
    write_token_file(&viewer_file, &viewer_pat);
    let op3_file_text = op3_file.to_string_lossy().to_string();
    let viewer_file_text = viewer_file.to_string_lossy().to_string();

    // Roles HTTP/CLI: operator CLI add succeeds; viewer CLI add and HTTP start are 403.
    let add_op3 = run_cli_bin(&[
        "add",
        "--url",
        &url,
        "--token-file",
        &op3_file_text,
        "--repo",
        "repo",
        "--key",
        "SC5",
        "--title",
        "T",
        "--request-id",
        "sc5-op3-add",
    ]);
    assert!(add_op3.status.success(), "{}", cli_stderr(&add_op3));
    let card_id = cli_json(&add_op3)["card"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let add_viewer = run_cli_bin(&[
        "add",
        "--url",
        &url,
        "--token-file",
        &viewer_file_text,
        "--repo",
        "repo",
        "--key",
        "SC5VIEW",
        "--title",
        "T",
        "--request-id",
        "sc5-viewer-add",
    ]);
    assert!(!add_viewer.status.success(), "viewer CLI add must fail");
    let viewer_err = cli_stderr(&add_viewer);
    assert!(
        viewer_err.contains("403") && viewer_err.contains("forbidden"),
        "viewer CLI error should be typed 403 forbidden: {viewer_err}"
    );
    assert!(!viewer_err.contains(&viewer_pat));
    let viewer_start = post_json(
        addr,
        &viewer_pat,
        &format!("/api/cards/{card_id}/start"),
        r#"{"request_id":"sc5-viewer-start","expected_version":0}"#,
    );
    assert_eq!(viewer_start.status, 403, "{}", viewer_start.body_text());
    assert_eq!(viewer_start.json()["error"]["code"], "forbidden");
    let op3_start = post_json(
        addr,
        &op3_pat,
        &format!("/api/cards/{card_id}/start"),
        r#"{"request_id":"sc5-op3-start","expected_version":0}"#,
    );
    assert_eq!(op3_start.status, 200, "{}", op3_start.body_text());
    wait_card_state(addr, &op3_pat, &card_id, "awaiting-approval");

    // Second daemon on same state dir is refused and does not disturb the first.
    let (second_status, second_stderr) = run_server_expect_fail(&state);
    assert!(!second_status.success());
    assert!(
        second_stderr.to_lowercase().contains("lock")
            || second_stderr.to_lowercase().contains("locked"),
        "second daemon rejection should mention lock: {second_stderr}"
    );
    let health = request(addr, "GET", "/api/health", &[], None);
    assert_eq!(health.status, 200, "{}", health.body_text());

    // Real TTY smoke via `script` with the binary, no skip, no #[ignore].
    let tty_token_file = dir.path.join("tty.token");
    let tty_output = run_script_login(&url, "op3", "op3-password-123", &tty_token_file);
    if !tty_output.status.success() {
        panic!(
            "TTY script smoke failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
            tty_output.status,
            String::from_utf8_lossy(&tty_output.stdout),
            String::from_utf8_lossy(&tty_output.stderr)
        );
    }
    let tty_stdout = String::from_utf8_lossy(&tty_output.stdout).to_string();
    let tty_stderr = String::from_utf8_lossy(&tty_output.stderr).to_string();
    assert!(
        !tty_stdout.contains("op3-password-123") && !tty_stderr.contains("op3-password-123"),
        "TTY smoke must not echo password: stdout={tty_stdout:?} stderr={tty_stderr:?}"
    );
    let tty_pat = fs::read_to_string(&tty_token_file).unwrap();
    let tty_pat = tty_pat.trim().to_string();
    assert!(patrol_auth::is_valid_pat(&tty_pat), "TTY login PAT invalid");
    let tty_meta = fs::symlink_metadata(&tty_token_file).unwrap();
    assert_eq!(tty_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(tty_meta.uid(), uid);
    let tty_add = run_cli_bin(&[
        "add",
        "--url",
        &url,
        "--token-file",
        &tty_token_file.to_string_lossy(),
        "--repo",
        "repo",
        "--key",
        "SC5TTY",
        "--title",
        "T",
        "--request-id",
        "sc5-tty-add",
    ]);
    assert!(tty_add.status.success(), "{}", cli_stderr(&tty_add));
    assert!(!cli_stdout(&tty_add).contains(&tty_pat));

    // SIGTERM with SSE open and an HTTP command in flight; allowed outcomes are explicit.
    let admin_web = web_login(addr, "admin", "admin-password-123");
    assert_eq!(admin_web.status, 200);
    let mut sse = sse_with_origin(addr, &admin_web.cookie);
    let sig_addr = addr;
    let sig_pat = op3_pat.clone();
    let inflight = std::thread::spawn(move || {
        try_request(
            sig_addr,
            "POST",
            "/api/cards",
            &[
                ("Authorization", &format!("Bearer {sig_pat}")),
                ("Content-Type", "application/json"),
            ],
            Some(r#"{"request_id":"sc5-sigterm-add","repo":"repo","key":"SC5SIG","title":"T"}"#),
        )
    });
    let status = daemon.terminate_graceful();
    assert!(status.success(), "SIGTERM exit status {status:?}");
    let inflight_result = inflight.join().unwrap();
    let mut inflight_response_200_card: Option<String> = None;
    let mut inflight_status_503 = false;
    match &inflight_result {
        Ok(response) => {
            assert!(
                response.status == 200 || response.status == 503,
                "unexpected in-flight status {} body={}",
                response.status,
                response.body_text()
            );
            if response.status == 200 {
                let json = response.json();
                assert_eq!(json["card"]["repo"], "repo");
                inflight_response_200_card = Some(
                    json["card"]["id"]
                        .as_str()
                        .expect("card id in 200 response")
                        .to_string(),
                );
            } else {
                inflight_status_503 = true;
            }
        }
        Err(_) => {
            // Transport may close while a committed in-flight command's response is lost.
        }
    }
    assert!(
        sse.wait_eof(Duration::from_secs(3)),
        "SIGTERM must close open SSE"
    );

    // Post-shutdown permissions/doctor and recovery flow.
    assert_state_permissions(&state, uid);
    {
        let store =
            patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
        let view = store.read_view().unwrap();
        let sig_request = view
            .request_by_actor_request(&op3_id, "sc5-sigterm-add")
            .unwrap();
        let sig_card = view.card_by_repo_key("repo", "SC5SIG").unwrap();
        assert_eq!(
            sig_request.is_some(),
            sig_card.is_some(),
            "in-flight command must be all-or-nothing after SIGTERM"
        );
        if let Some(response_card_id) = &inflight_response_200_card {
            let request = sig_request
                .as_ref()
                .expect("HTTP 200 in-flight response must have a persisted request row");
            assert_eq!(request.request_id, "sc5-sigterm-add");
            assert_eq!(request.action, "card.add");
            let card = sig_card
                .as_ref()
                .expect("HTTP 200 in-flight response must have a persisted card");
            assert_eq!(&card.id, response_card_id);
            assert_eq!(card.state, patrol_store::CardState::Backlog);
            assert_eq!(card.version, 0);
            let add_audit_count = view
                .audit_entries()
                .unwrap()
                .iter()
                .filter(|entry| {
                    entry.request_id.as_deref() == Some("sc5-sigterm-add")
                        && entry.action == "card.add"
                        && entry.result == "ok"
                        && entry.target_id.as_deref() == Some(card.id.as_str())
                })
                .count();
            assert_eq!(
                add_audit_count, 1,
                "200 in-flight add must persist exactly one audit"
            );
        }
        if inflight_status_503 {
            assert!(
                sig_request.is_none() && sig_card.is_none(),
                "HTTP 503 shutdown response must have no persisted request/card"
            );
        }
        if let Some(card) = &sig_card {
            assert_eq!(card.state, patrol_store::CardState::Backlog);
            assert_eq!(card.version, 0);
        }
    }
    let doctor_args = vec![
        "doctor".to_string(),
        "--state-dir".to_string(),
        state_text.clone(),
    ];
    let (result, out, prompts) = run_cli_lib(&doctor_args, uid, false, &[]);
    assert!(result.is_ok(), "doctor after boot failed: {result:?}");
    assert!(!out.is_empty());
    assert!(prompts.is_empty());
    let recover_args = vec![
        "recover".to_string(),
        "--state-dir".to_string(),
        state_text.clone(),
        "--username".to_string(),
        "admin".to_string(),
    ];
    let (result, out, prompts) = run_cli_lib(
        &recover_args,
        uid,
        true,
        &["recovered-password-123", "recovered-password-123"],
    );
    assert!(result.is_ok(), "recover failed: {result:?}");
    assert_eq!(prompts.len(), 2);
    assert!(!out.contains("recovered-password-123"));
    assert_state_permissions(&state, uid);
    let (result, _, _) = run_cli_lib(&doctor_args, uid, false, &[]);
    assert!(result.is_ok(), "doctor after recovery failed: {result:?}");

    // Recovered admin can authenticate on a fresh boot; daemon shuts down cleanly again.
    let mut daemon2 = Daemon::start(&state);
    let recovered_login = web_login(daemon2.addr, "admin", "recovered-password-123");
    assert_eq!(recovered_login.status, 200);
    assert_state_permissions(&state, uid);
    let status = daemon2.terminate_graceful();
    assert!(status.success());
}

#[test]
fn server_build_spec_derives_target_dir_profile_and_rejects_custom_profile() {
    let debug = server_build_spec_for(Path::new("alt-target/debug/patrol")).unwrap();
    assert_eq!(debug.target_dir, std::path::PathBuf::from("alt-target"));
    assert_eq!(debug.profile_arg, None);
    assert_eq!(
        debug.expected_bin,
        std::path::PathBuf::from("alt-target/debug/patrol-server")
    );
    let release = server_build_spec_for(Path::new("alt-target/release/patrol")).unwrap();
    assert_eq!(release.target_dir, std::path::PathBuf::from("alt-target"));
    assert_eq!(release.profile_arg, Some("--release"));
    assert_eq!(
        release.expected_bin,
        std::path::PathBuf::from("alt-target/release/patrol-server")
    );
    let custom = server_build_spec_for(Path::new("alt-target/custom-prof/patrol"))
        .expect_err("custom profile must fail clearly");
    assert!(
        custom.contains("unsupported cargo profile directory")
            && custom.contains("custom-prof")
            && custom.contains("debug or release"),
        "{custom}"
    );
    let cargo = cargo_executable_for_test().expect("cargo executable must resolve");
    assert!(!cargo.as_os_str().is_empty());
}

#[test]
fn concurrent_approve_same_expected_version_has_one_winner() {
    let dir = TestDir::new("approve-race");
    let state = dir.state();
    seed_users(&state);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let f = fixture(&daemon);
    let card = add_card(addr, &f.op1_pat, "apprace-add", "APPRACE");
    let started = post_json(
        addr,
        &f.op1_pat,
        &format!("/api/cards/{card}/start"),
        r#"{"request_id":"apprace-start","expected_version":0}"#,
    );
    assert_eq!(started.status, 200, "{}", started.body_text());
    let awaiting = wait_card_state(addr, &f.op1_pat, &card, "awaiting-approval");
    assert_eq!(awaiting.json()["card"]["version"], 2);
    let selection = awaited_selection(&awaiting);
    let digest = awaited_digest(&awaiting);
    let barrier = Arc::new(Barrier::new(2));
    let path = format!("/api/cards/{card}/approve");
    let start_approve = |pat: String,
                         request_id: &'static str,
                         actor: &'static str,
                         barrier: Arc<Barrier>,
                         path: String| {
        let body = serde_json::json!({
            "request_id": request_id,
            "expected_version": 2,
            "selection_id": selection,
            "digest": digest,
        })
        .to_string();
        std::thread::spawn(move || {
            barrier.wait();
            (actor, request_id, post_json(addr, &pat, &path, &body))
        })
    };
    let h1 = start_approve(
        f.op1_pat.clone(),
        "apprace-op1",
        "u-op1",
        Arc::clone(&barrier),
        path.clone(),
    );
    let h2 = start_approve(
        f.op2_pat.clone(),
        "apprace-op2",
        "u-op2",
        Arc::clone(&barrier),
        path,
    );
    let results = [h1.join().unwrap(), h2.join().unwrap()];
    let mut winners: Vec<(String, String)> = Vec::new();
    let mut loser_request = String::new();
    let mut losers = 0usize;
    for (actor, request_id, response) in results {
        if response.status == 200 {
            let json = response.json();
            assert_eq!(json["card"]["state"], "done");
            assert_eq!(json["card"]["version"], 3);
            assert_eq!(json["approval"]["initiator_id"], "u-op1");
            assert_eq!(json["approval"]["approver_id"], actor);
            assert_eq!(json["self_approved"], actor == "u-op1");
            winners.push((actor.to_string(), request_id.to_string()));
        } else {
            assert_eq!(response.status, 409, "{}", response.body_text());
            let json = response.json();
            assert_eq!(json["error"]["code"], "version_mismatch");
            assert_eq!(json["card"]["id"], card);
            assert_eq!(json["card"]["version"], 3);
            assert_eq!(json["card"]["state"], "done");
            loser_request = request_id.to_string();
            losers += 1;
        }
    }
    assert_eq!(winners.len(), 1, "exactly one approve winner for version 2");
    assert_eq!(losers, 1, "loser must get 409 version_mismatch");
    let (winner_actor, winner_request) = winners.remove(0);
    let status = daemon.terminate_graceful();
    assert!(status.success());
    let store =
        patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let card_row = view.card_by_id(&card).unwrap().unwrap();
    assert_eq!(card_row.state, patrol_store::CardState::Done);
    assert_eq!(card_row.version, 3);
    let approvals = view.approvals_for_card(&card).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].initiator_id, "u-op1");
    assert_eq!(approvals[0].approver_id, winner_actor);
    assert_eq!(approvals[0].self_approved, winner_actor == "u-op1");
    let audits = view.audit_entries().unwrap();
    let mut winner_rows: Vec<AuditRow> = audits
        .iter()
        .filter(|entry| entry.request_id.as_deref() == Some(winner_request.as_str()))
        .map(|entry| {
            (
                entry.action.clone(),
                entry.result.clone(),
                entry.target_type.clone(),
            )
        })
        .collect();
    winner_rows.sort();
    let mut expected_rows = rows(&[
        ("card.approve", "ok", "card"),
        ("engine.approval.create", "ok", "approval"),
    ]);
    expected_rows.sort();
    assert_eq!(winner_rows, expected_rows);
    assert!(
        !audits
            .iter()
            .any(|entry| entry.request_id.as_deref() == Some(loser_request.as_str())),
        "loser approve must not write an audit row"
    );
    let mut all_requests = Vec::new();
    for user in ["u-admin", "u-op1", "u-op2", "u-viewer"] {
        all_requests.extend(view.requests_by_actor(user).unwrap());
    }
    assert_eq!(
        all_requests
            .iter()
            .filter(|request| request.request_id == winner_request)
            .count(),
        1
    );
    assert!(!all_requests
        .iter()
        .any(|request| request.request_id == loser_request));
}
