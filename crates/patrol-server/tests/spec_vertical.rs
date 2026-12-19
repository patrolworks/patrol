mod support;

use std::time::Duration;

use patrol_server::{start, ServerConfig};
use serde_json::{json, Value};
use support::*;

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

fn score_wire(packet: &Value, grade: i64) -> Value {
    let expectation = &packet["expectation"];
    let catalog_digest = packet["rubric_digest"].as_str().unwrap();
    let categories = json!({
        "fidelity": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "completeness": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "testability": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "clarity": {"score": grade, "evidence": "Synthetic fixture evidence."},
        "scope": {"score": grade, "evidence": "Synthetic fixture evidence."},
    });
    let mut findings = Vec::new();
    if grade <= 2 {
        for category in ["fidelity", "completeness", "testability", "scope"] {
            findings.push(json!({
                "category": category,
                "severity": "minor",
                "summary": "Synthetic fixture finding."
            }));
        }
    }
    json!({
        "schema_version": 1,
        "execution_id": expectation["expectedExecutionId"],
        "stage": "spec-review",
        "summary": "Synthetic review fixture.",
        "observed_head_sha": expectation["expectedHeadSha"],
        "inputs": expectation["expectedInputs"],
        "outputs": [],
        "skills_used": [],
        "candidate": expectation["expectedCandidate"],
        "rubric_sha256": catalog_digest,
        "status": "scored",
        "prerequisite": null,
        "categories": categories,
        "findings": findings,
    })
}

#[test]
fn manual_mode_full_vertical_smoke() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-smoke");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let viewer = pat_for(addr, "viewer", "viewer-password-123");

        let payload = json!({
            "fixture": {
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 4, "C": 3},
                "review_mode": "operator-submit",
                "reviewer_actor_id": "u-operator"
            }
        });
        let add = post(
            addr,
            &admin,
            "/api/cards",
            &json!({
                "request_id": "add-1",
                "repo": "repo",
                "key": "S1",
                "title": "Spec",
                "workflow": "spec-multi-v1",
                "payload": payload,
            }),
        );
        assert_eq!(add.status, 200, "{}", add.body_text());
        let add_json = add.json();
        let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
        let token = add_json["version_token"].as_str().unwrap().to_string();
        let start = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start.status, 200, "{}", start.body_text());
        let start_body = start.body_text();
        assert!(!start_body.contains("fake-a"));
        assert!(!start_body.contains("exec_"));
        assert!(!start_body.contains("dispatch"));
        let blind_candidates = start.json()["round"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["candidate_id"].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        let mut sorted_candidates = blind_candidates.clone();
        sorted_candidates.sort();
        assert_eq!(blind_candidates, sorted_candidates);
        assert_eq!(blind_candidates.len(), 3);

        let blind_audit = get(addr, &admin, &format!("/api/cards/{card_id}/audit"));
        assert_eq!(blind_audit.status, 200, "{}", blind_audit.body_text());
        assert_eq!(blind_audit.json()["blind"], true);
        assert!(blind_audit.body_text().contains("card.start"));
        assert!(!blind_audit.body_text().contains("fake-"));
        let blind_stats = get(addr, &admin, &format!("/api/cards/{card_id}/stats"));
        assert_eq!(blind_stats.json()["blind"], true);
        let blind_problems = get(addr, &admin, &format!("/api/cards/{card_id}/problems"));
        assert_eq!(blind_problems.json()["blind"], true);

        // Wait for fake-auto producers to complete and manual review intents to appear.
        let mut packet_candidates = Vec::new();
        for _ in 0..200 {
            let show = get(addr, &operator, &format!("/api/cards/{card_id}"));
            assert_eq!(show.status, 200, "{}", show.body_text());
            let body = show.json();
            let reviews = body["round"]["reviews"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if reviews.len() == 3 {
                packet_candidates = body["round"]["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|c| c["candidate_id"].as_str().map(str::to_string))
                    .collect();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            packet_candidates.len(),
            3,
            "manual reviews were not created"
        );
        let blind_after_barrier = get(addr, &operator, &format!("/api/cards/{card_id}")).json();
        let review_ids = blind_after_barrier["round"]["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["review_id"].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        let mut sorted_reviews = review_ids.clone();
        sorted_reviews.sort();
        assert_eq!(review_ids, sorted_reviews);
        // P2: only the assigned reviewer principal may submit; admin/viewer get 403 with no effect.
        let first_candidate = &packet_candidates[0];
        let mut first_packet = None;
        for review in blind_after_barrier["round"]["reviews"].as_array().unwrap() {
            let review_id = review["review_id"].as_str().unwrap();
            let resp = get(
                addr,
                &operator,
                &format!(
                    "/api/cards/{card_id}/review?candidate={first_candidate}&review={review_id}"
                ),
            );
            if resp.status == 200 && resp.json()["candidate_id"] == first_candidate.as_str() {
                first_packet = Some(resp.json());
                break;
            }
        }
        let first_packet = first_packet.expect("first packet");
        let packet_content = first_packet["content"].as_str().unwrap();
        assert!(
            !packet_content.contains(&card_id),
            "candidate content leaked card_id"
        );
        assert!(!packet_content.contains("fake-"));
        let packet_token = first_packet["version_token"].as_str().unwrap().to_string();
        let unauthorized_wire = score_wire(&first_packet, 3);
        for (label, pat) in [("admin", admin.as_str()), ("viewer", viewer.as_str())] {
            let denied = post(
                addr,
                pat,
                &format!("/api/cards/{card_id}/review/score"),
                &json!({
                    "request_id": format!("unauthorized-{label}"),
                    "expected_version_token": packet_token,
                    "candidate_id": first_candidate,
                    "review_id": first_packet["review_id"],
                    "rubric_digest": first_packet["rubric_digest"],
                    "round": first_packet["round"],
                    "score_result": unauthorized_wire,
                }),
            );
            assert_eq!(denied.status, 403, "{label}: {}", denied.body_text());
            let after_denied = get(addr, &operator, &format!("/api/cards/{card_id}")).json();
            assert_eq!(after_denied["version_token"], packet_token);
        }

        // Operator submits scores through review packet + score route.
        for candidate in &packet_candidates {
            let show = get(addr, &operator, &format!("/api/cards/{card_id}"));
            let body = show.json();
            let reviews: Vec<String> = body["round"]["reviews"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|r| r["review_id"].as_str().map(str::to_string))
                .collect();
            let mut packet = None;
            for review in &reviews {
                let resp = get(
                    addr,
                    &operator,
                    &format!("/api/cards/{card_id}/review?candidate={candidate}&review={review}"),
                );
                if resp.status == 200 && resp.json()["candidate_id"] == candidate.as_str() {
                    packet = Some(resp.json());
                    break;
                }
            }
            let packet = packet.expect("packet for candidate");
            let review_id = packet["review_id"].as_str().unwrap().to_string();
            let token = packet["version_token"].as_str().unwrap().to_string();
            let wire = score_wire(&packet, 3);
            let score = post(
                addr,
                &operator,
                &format!("/api/cards/{card_id}/review/score"),
                &json!({
                    "request_id": format!("score-{candidate}"),
                    "expected_version_token": token,
                    "candidate_id": candidate,
                    "review_id": review_id,
                    "rubric_digest": packet["rubric_digest"],
                    "round": packet["round"],
                    "score_result": wire,
                }),
            );
            assert_eq!(score.status, 200, "{}", score.body_text());
        }

        // After final score the decision/reveal must exist and selection explicit.
        let mut revealed = None;
        for _ in 0..100 {
            let show = get(addr, &admin, &format!("/api/cards/{card_id}"));
            let body = show.json();
            if body["blind"] == false {
                revealed = Some(body);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let revealed = revealed.expect("reveal happened");
        assert!(revealed["selection_id"].is_string(), "{revealed}");
        assert_eq!(revealed["card"]["state"], "awaiting-approval");
        let selection_id = revealed["selection_id"].as_str().unwrap().to_string();
        let digest = revealed["digest"].as_str().unwrap().to_string();
        let token = revealed["version_token"].as_str().unwrap().to_string();
        let approve = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/approve"),
            &json!({
                "request_id": "approve-1",
                "expected_version_token": token,
                "selection_id": selection_id,
                "digest": digest,
            }),
        );
        assert_eq!(approve.status, 200, "{}", approve.body_text());
        let approved = approve.json();
        assert_eq!(approved["card"]["state"], "done");
        assert_eq!(approved["card"]["stage"], "spec-review");

        let stats = get(addr, &admin, &format!("/api/cards/{card_id}/stats"));
        assert_eq!(stats.status, 200, "{}", stats.body_text());
        assert_eq!(stats.json()["rounds_with_winner"], 1);
        let problems = get(addr, &admin, &format!("/api/cards/{card_id}/problems"));
        assert_eq!(problems.status, 200, "{}", problems.body_text());
        let audit = get(addr, &admin, &format!("/api/cards/{card_id}/audit"));
        assert_eq!(audit.status, 200, "{}", audit.body_text());
        let all_text = format!("{}{}", stats.body_text(), problems.body_text());
        assert!(audit.body_text().contains("blind.reveal"));
        for canary in [
            "fake-a",
            "fake-b",
            "fake-c",
            "fake-review",
            "dispatch",
            "exec_",
        ] {
            assert!(!all_text.contains(canary), "{canary} leaked: {all_text}");
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

fn add_spec_card(
    addr: std::net::SocketAddr,
    pat: &str,
    request_id: &str,
    fixture: Value,
) -> (String, String) {
    let add = post(
        addr,
        pat,
        "/api/cards",
        &json!({
            "request_id": request_id,
            "repo": "repo",
            "key": request_id,
            "title": "Spec",
            "workflow": "spec-multi-v1",
            "payload": {"fixture": fixture},
        }),
    );
    assert_eq!(add.status, 200, "{}", add.body_text());
    let body = add.json();
    (
        body["card"]["id"].as_str().unwrap().to_string(),
        body["version_token"].as_str().unwrap().to_string(),
    )
}

fn wait_state(
    addr: std::net::SocketAddr,
    pat: &str,
    card_id: &str,
    state: &str,
    blind: Option<bool>,
) -> Value {
    for _ in 0..300 {
        let resp = get(addr, pat, &format!("/api/cards/{card_id}"));
        assert_eq!(resp.status, 200, "{}", resp.body_text());
        let body = resp.json();
        if body["card"]["state"] == state && blind.is_none_or(|expected| body["blind"] == expected)
        {
            return body;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("card did not reach {state}");
}

#[test]
fn fake_auto_winner_b_cas_replay_permissions_and_canaries() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-auto");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let viewer = pat_for(addr, "viewer", "viewer-password-123");
        let (card_id, token) = add_spec_card(
            addr,
            &admin,
            "auto-1",
            json!({
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 4, "C": 3},
                "review_mode": "fake-auto"
            }),
        );
        let start_body = json!({"request_id": "start-1", "expected_version_token": token});
        let start = post(addr, &operator, &format!("/api/cards/{card_id}/start"), &start_body);
        assert_eq!(start.status, 200, "{}", start.body_text());
        // Blind surface canaries and CAS negatives.
        let blind_show = get(addr, &viewer, &format!("/api/cards/{card_id}"));
        assert_eq!(blind_show.status, 200);
        let blind_text = blind_show.body_text();
        for canary in ["fake-a", "fake-b", "fake-c", "fake-review", "dispatch", "exec_", "created_at", "\"version\"", "\"attempt\"", "\"slot\""] {
            assert!(!blind_text.contains(canary), "{canary} leaked: {blind_text}");
        }
        let numeric = post(addr, &admin, &format!("/api/cards/{card_id}/start"), &json!({"request_id": "bad-num", "expected_version": 0}));
        assert_eq!(numeric.status, 400);
        let both = post(addr, &admin, &format!("/api/cards/{card_id}/start"), &json!({"request_id": "bad-both", "expected_version": 0, "expected_version_token": token}));
        assert_eq!(both.status, 400);
        let stale = post(addr, &operator, &format!("/api/cards/{card_id}/start"), &json!({"request_id": "stale-2", "expected_version_token": token}));
        assert_eq!(stale.status, 409);
        let viewer_stop = post(addr, &viewer, &format!("/api/cards/{card_id}/stop"), &json!({"request_id": "v-stop", "expected_version_token": token}));
        assert_eq!(viewer_stop.status, 403);

        let revealed = wait_state(addr, &admin, &card_id, "awaiting-approval", Some(false));
        assert_eq!(revealed["decision"]["winner"]["slot"], "B");
        let selection_id = revealed["selection_id"].as_str().unwrap().to_string();
        let digest = revealed["digest"].as_str().unwrap().to_string();
        let new_token = revealed["version_token"].as_str().unwrap().to_string();
        // Replay of start after reveal is reprojected and adds no execution/audit.
        let replay = post(addr, &operator, &format!("/api/cards/{card_id}/start"), &start_body);
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.json()["blind"], false);
        let stats_after = get(addr, &admin, &format!("/api/cards/{card_id}/stats"));
        assert_eq!(stats_after.json()["producer_slots_succeeded"], 3);
        let approve = post(addr, &operator, &format!("/api/cards/{card_id}/approve"), &json!({
            "request_id": "approve-1", "expected_version_token": new_token,
            "selection_id": selection_id, "digest": digest,
        }));
        assert_eq!(approve.status, 200, "{}", approve.body_text());
        assert_eq!(approve.json()["card"]["state"], "done");
        assert_eq!(approve.json()["card"]["stage"], "spec-review");
        let double_approve = post(addr, &admin, &format!("/api/cards/{card_id}/approve"), &json!({
            "request_id": "approve-2", "expected_version": 99,
            "selection_id": selection_id, "digest": digest,
        }));
        assert_eq!(double_approve.status, 409);
        let audit = get(addr, &admin, &format!("/api/cards/{card_id}/audit?limit=100"));
        let entries = audit.json()["entries"].as_array().unwrap().clone();
        assert_eq!(entries.iter().filter(|e| e["action"] == "blind.reveal").count(), 1);
        assert_eq!(server.shutdown().await, patrol_server::ShutdownOutcome::Graceful);
        let store = patrol_store::Store::open(patrol_store::StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let execs = view.executions_by_card(&card_id).unwrap();
        assert!(execs.iter().all(|e| matches!(e.stage, patrol_store::Stage::Spec | patrol_store::Stage::SpecReview)));
        assert!(view.cards_by_repo("repo").unwrap().iter().any(|c| c.id == card_id && c.state == patrol_store::CardState::Done));
    });
}

#[test]
fn no_winner_rework_reveals_three_rounds_then_blocks() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-no-winner");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(
            addr,
            &admin,
            "nowin-1",
            json!({
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 2, "B": 2, "C": 2},
                "review_mode": "fake-auto"
            }),
        );
        let start = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start", "expected_version_token": token}),
        );
        assert_eq!(start.status, 200, "{}", start.body_text());
        let blocked = wait_state(addr, &admin, &card_id, "blocked", Some(false));
        assert!(blocked["decision"]["winner"].is_null());
        let stats = get(addr, &admin, &format!("/api/cards/{card_id}/stats"));
        let body = stats.json();
        assert_eq!(body["rounds_total"], 3);
        assert_eq!(body["rounds_with_winner"], 0);
        assert_eq!(body["rounds_no_winner"], 3);
        assert_eq!(body["winner_rate"]["numerator"], 0);
        assert_eq!(body["winner_rate"]["denominator"], 3);
        let mut reveals = 0;
        let mut offset = 0;
        loop {
            let audit = get(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/audit?limit=100&offset={offset}"),
            );
            let body = audit.json();
            let entries = body["entries"].as_array().unwrap();
            reveals += entries
                .iter()
                .filter(|e| e["action"] == "blind.reveal")
                .count();
            let total = body["total"].as_u64().unwrap() as usize;
            offset += entries.len();
            if offset >= total || entries.is_empty() {
                break;
            }
        }
        assert_eq!(reveals, 3);
        let problems = get(addr, &admin, &format!("/api/cards/{card_id}/problems"));
        assert!(problems.json()["total"].as_u64().unwrap() >= 1);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

fn admin_post(
    addr: std::net::SocketAddr,
    pat: &str,
    admin_key: &str,
    path: &str,
    body: &Value,
) -> HttpResponse {
    let a = auth(pat);
    request(
        addr,
        "POST",
        path,
        &[
            ("Authorization", a.as_str()),
            ("X-Patrol-Admin-Key", admin_key),
        ],
        Some(&body.to_string()),
    )
}

#[test]
fn quota_admin_roles_cas_and_hold_release_close() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-quota");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let raw_admin = std::fs::read(state.join("admin.key")).unwrap();
        let admin_key: String = raw_admin.iter().map(|byte| format!("{byte:02x}")).collect();
        let (card_id, token) = add_spec_card(
            addr,
            &admin,
            "quota-1",
            json!({
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 3, "C": 3},
                "review_mode": "operator-submit",
                "reviewer_actor_id": "u-operator"
            }),
        );
        let start = post(addr, &admin, &format!("/api/cards/{card_id}/start"), &json!({"request_id": "start", "expected_version_token": token}));
        assert_eq!(start.status, 200, "{}", start.body_text());
        let mut candidate = String::new();
        for _ in 0..200 {
            let show = get(addr, &operator, &format!("/api/cards/{card_id}"));
            let body = show.json();
            if body["round"]["reviews"].as_array().is_some_and(|r| r.len() == 3) {
                candidate = body["round"]["candidates"][0]["candidate_id"].as_str().unwrap().to_string();
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        assert!(candidate.starts_with("c-"));
        let show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        let current_token = show["version_token"].as_str().unwrap().to_string();
        let path = format!("/api/admin/cards/{card_id}/quota");
        let until = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64 + 60_000;
        let op_attempt = admin_post(addr, &operator, &admin_key, &path, &json!({
            "request_id": "q-op", "expected_version_token": current_token, "action": "hold",
            "candidate_id": candidate, "until_ms": until, "reason": "quota_hold"
        }));
        assert_eq!(op_attempt.status, 403);
        let no_proof = post(addr, &admin, &path, &json!({
            "request_id": "q-noproof", "expected_version_token": current_token, "action": "hold",
            "candidate_id": candidate, "until_ms": until, "reason": "quota_hold"
        }));
        assert_eq!(no_proof.status, 403);
        let hold = admin_post(addr, &admin, &admin_key, &path, &json!({
            "request_id": "q-hold", "expected_version_token": current_token, "action": "hold",
            "candidate_id": candidate, "until_ms": until, "reason": "quota_hold"
        }));
        assert_eq!(hold.status, 200, "{}", hold.body_text());
        assert!(!hold.body_text().contains("fake-"));
        let held_token = hold.json()["version_token"].as_str().unwrap().to_string();
        let stale = admin_post(addr, &admin, &admin_key, &path, &json!({
            "request_id": "q-stale", "expected_version_token": current_token, "action": "release",
            "candidate_id": candidate, "reason": "quota_release"
        }));
        assert_eq!(stale.status, 409);
        let release = admin_post(addr, &admin, &admin_key, &path, &json!({
            "request_id": "q-release", "expected_version_token": held_token, "action": "release",
            "candidate_id": candidate, "reason": "quota_release"
        }));
        assert_eq!(release.status, 200, "{}", release.body_text());
        let rel_token = release.json()["version_token"].as_str().unwrap().to_string();
        let close = admin_post(addr, &admin, &admin_key, &path, &json!({
            "request_id": "q-close", "expected_version_token": rel_token, "action": "close",
            "candidate_id": candidate, "reason": "quota_close"
        }));
        assert_eq!(close.status, 200, "{}", close.body_text());
        let stats = get(addr, &admin, &format!("/api/cards/{card_id}/stats")).json();
        assert_eq!(stats["blind"], true);
        assert_eq!(server.shutdown().await, patrol_server::ShutdownOutcome::Graceful);
        let store = patrol_store::Store::open(patrol_store::StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let holds = view.quota_holds_for_card(&card_id).unwrap();
        assert_eq!(holds.len(), 1);
        assert!(holds[0].released_at.is_some());
        assert_eq!(view.quota_closures_for_card(&card_id).unwrap().len(), 1);
    });
}

#[test]
fn real_sse_stream_emits_blind_changed_true_without_version() {
    use std::io::{BufRead, BufReader, Write};
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-sse");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (cookie, _csrf, login) = web_login(addr, "viewer", "viewer-password-123");
        assert_eq!(login.status, 200, "{}", login.body_text());
        let (card_id, token) = add_spec_card(
            addr,
            &admin,
            "sse-1",
            json!({
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 3, "C": 3},
                "review_mode": "operator-submit",
                "reviewer_actor_id": "u-operator"
            }),
        );
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let request = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
            addr.port()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        let mut connected = false;
        for _ in 0..40 {
            line.clear();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 { break; }
            if line.trim() == ": connected" { connected = true; break; }
        }
        assert!(connected, "SSE stream did not connect");
        let start = post(addr, &admin, &format!("/api/cards/{card_id}/start"), &json!({"request_id": "sse-start", "expected_version_token": token}));
        assert_eq!(start.status, 200, "{}", start.body_text());
        let mut data = None;
        for _ in 0..80 {
            line.clear();
            let n = reader.read_line(&mut line).unwrap_or(0);
            if n == 0 { break; }
            if let Some(payload) = line.trim().strip_prefix("data: ") {
                data = Some(payload.to_string());
                break;
            }
        }
        let data = data.expect("no SSE blind frame received");
        let value: Value = serde_json::from_str(&data).unwrap();
        assert_eq!(value["card_id"], card_id);
        assert_eq!(value["changed"], true);
        assert!(value.get("version").is_none(), "blind SSE leaked version: {data}");
        assert!(!data.contains("spec-v1"));
        drop(reader);
        drop(stream);
        assert_eq!(server.shutdown().await, patrol_server::ShutdownOutcome::Graceful);
    });
}

#[test]
fn stop_in_blind_inserts_stopped_decision_and_reveals_via_engine_decision() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("spec-stop-reveal");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let fixture = json!({
            "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
            "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
            "scores": {"A": 3, "B": 4, "C": 3},
            "review_mode": "operator-submit",
            "reviewer_actor_id": "u-operator"
        });
        let (card_id, token) = add_spec_card(addr, &admin, "stop-reveal-1", fixture);
        let start = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "stop-reveal-start", "expected_version_token": token}),
        );
        assert_eq!(start.status, 200, "{}", start.body_text());
        let mut blind_token = None;
        for _ in 0..200 {
            let show = get(addr, &operator, &format!("/api/cards/{card_id}"));
            assert_eq!(show.status, 200, "{}", show.body_text());
            let body = show.json();
            if body["blind"] == true
                && body["round"]["reviews"]
                    .as_array()
                    .is_some_and(|reviews| reviews.len() == 3)
            {
                blind_token = body["version_token"].as_str().map(str::to_string);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let blind_token = blind_token.expect("blind round with reviews");
        let stop = post(
            addr,
            &operator,
            &format!("/api/cards/{card_id}/stop"),
            &json!({"request_id": "stop-reveal-stop", "expected_version_token": blind_token}),
        );
        assert_eq!(stop.status, 200, "{}", stop.body_text());
        let shown = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        assert_eq!(shown["blind"], false, "{shown}");
        assert_eq!(shown["card"]["state"], "stopped", "{shown}");
        assert_eq!(shown["decision"]["decision"], "stopped", "{shown}");
        let audit = get(addr, &admin, &format!("/api/cards/{card_id}/audit"));
        assert!(
            audit.body_text().contains("blind.reveal"),
            "stop reveal must be audited: {}",
            audit.body_text()
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}
