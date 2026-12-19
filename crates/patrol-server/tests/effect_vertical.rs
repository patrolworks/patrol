mod support;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use patrol_server::hooks::{EngineCheckpoint, EngineHooks, HookAction};
use patrol_server::{start, ServerConfig};
use patrol_store::effect::{
    decode_ledger, decode_origin, decode_window, encode_ledger, LedgerV2, EFFECT_STRICT_V2,
};
use patrol_store::{ExecState, OutboxStatus, Store, StoreConfig};
use serde_json::{json, Value};
use support::*;

struct AlwaysAbortAtGate;

impl EngineHooks for AlwaysAbortAtGate {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        if point == EngineCheckpoint::AfterEffectGate {
            HookAction::Abort
        } else {
            HookAction::Continue
        }
    }
}

struct AlwaysAbortAtGateSignal {
    signal: Arc<AtomicBool>,
}

impl EngineHooks for AlwaysAbortAtGateSignal {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        if point == EngineCheckpoint::AfterEffectGate {
            self.signal.store(true, Ordering::SeqCst);
            HookAction::Abort
        } else {
            HookAction::Continue
        }
    }
}

struct AbortAllBeforeLinkSignal {
    signal: Arc<AtomicBool>,
}

impl EngineHooks for AbortAllBeforeLinkSignal {
    fn witness_before_link(
        &self,
        _temp: &std::path::Path,
        _final_path: &std::path::Path,
    ) -> HookAction {
        self.signal.store(true, Ordering::SeqCst);
        HookAction::Abort
    }
}

struct AbortAllBeforeLinkCounter {
    count: Arc<AtomicUsize>,
}

impl EngineHooks for AbortAllBeforeLinkCounter {
    fn witness_before_link(
        &self,
        _temp: &std::path::Path,
        _final_path: &std::path::Path,
    ) -> HookAction {
        self.count.fetch_add(1, Ordering::SeqCst);
        HookAction::Abort
    }
}

struct AbortOnceBeforeLink {
    aborted: AtomicBool,
    signal: Option<Arc<AtomicBool>>,
}

impl AbortOnceBeforeLink {
    fn new() -> Self {
        Self {
            aborted: AtomicBool::new(false),
            signal: None,
        }
    }
}

impl EngineHooks for AbortOnceBeforeLink {
    fn witness_before_link(
        &self,
        _temp: &std::path::Path,
        _final_path: &std::path::Path,
    ) -> HookAction {
        if !self.aborted.swap(true, Ordering::SeqCst) {
            if let Some(signal) = &self.signal {
                signal.store(true, Ordering::SeqCst);
            }
            HookAction::Abort
        } else {
            HookAction::Continue
        }
    }
}

fn scoped_server(state: &std::path::Path) -> ServerConfig {
    let mut config = ServerConfig::new(state, 0);
    config.engine_lease_ms = 120;
    config
}

fn admin_key_hex(state: &std::path::Path) -> String {
    fs::read(state.join("admin.key"))
        .expect("admin.key")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn post(addr: std::net::SocketAddr, pat: &str, path: &str, body: &Value) -> HttpResponse {
    let a = format!("Bearer {pat}");
    request(
        addr,
        "POST",
        path,
        &[("Authorization", a.as_str())],
        Some(&body.to_string()),
    )
}

fn get(addr: std::net::SocketAddr, pat: &str, path: &str) -> HttpResponse {
    let a = format!("Bearer {pat}");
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

fn admin_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    pat: &str,
    key: &str,
    body: Option<&Value>,
) -> HttpResponse {
    let a = format!("Bearer {pat}");
    request(
        addr,
        method,
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", a.as_str()),
            ("X-Patrol-Admin-Key", key),
        ],
        body.map(|value| value.to_string()).as_deref(),
    )
}

fn add_spec_card(addr: std::net::SocketAddr, pat: &str, request_id: &str) -> (String, String) {
    let add = post(
        addr,
        pat,
        "/api/cards",
        &json!({
            "request_id": request_id,
            "repo": "repo",
            "key": request_id,
            "title": "Spec effect",
            "workflow": "spec-multi-v1",
            "payload": {"fixture": {
                "outcome": {"A": "succeeded", "B": "succeeded", "C": "succeeded"},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 4, "C": 3},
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

fn add_spec_card_uniform(
    addr: std::net::SocketAddr,
    pat: &str,
    request_id: &str,
    outcome: &str,
) -> (String, String) {
    let add = post(
        addr,
        pat,
        "/api/cards",
        &json!({
            "request_id": request_id,
            "repo": "repo",
            "key": request_id,
            "title": "Spec effect failed branch",
            "workflow": "spec-multi-v1",
            "payload": {"fixture": {
                "outcome": {"A": outcome, "B": outcome, "C": outcome},
                "review_outcome": {"A": "scored", "B": "scored", "C": "scored"},
                "scores": {"A": 3, "B": 4, "C": 3},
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

fn wait_for<F: FnMut() -> bool>(mut condition: F, label: &str) {
    for _ in 0..300 {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("timeout waiting for {label}");
}

#[test]
fn strict_fake_auto_vertical_origin_window_ledger_and_no_duplicates() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-strict-vertical");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(scoped_server(&state)).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(addr, &admin, "strict-vertical-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        let mut revealed = None;
        for _ in 0..300 {
            let resp = get(addr, &admin, &format!("/api/cards/{card_id}"));
            let body = resp.json();
            if body["card"]["state"] == "awaiting-approval" && body["blind"] == false {
                revealed = Some(body);
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let revealed = revealed.expect("strict spec did not reach reveal");
        assert_eq!(revealed["decision"]["winner"]["slot"], "B");
        let all_blind_canaries = revealed.to_string();
        for canary in [
            "exec_",
            "dispatch",
            "effect-",
            "patrol-spec-effect",
            "outbox",
        ] {
            assert!(!all_blind_canaries.contains(canary), "{canary} leaked");
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::AwaitingApproval);
        let executions = view.executions_by_card(&card_id).unwrap();
        assert_eq!(executions.len(), 6);
        let mut dispatch_keys = std::collections::BTreeSet::new();
        for execution in &executions {
            dispatch_keys.insert(execution.dispatch_key.clone());
            assert!(execution.state.is_terminal(), "{:?}", execution.state);
            let outbox = view
                .outbox_by_dispatch_key(&execution.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
            assert_eq!(outbox.status, OutboxStatus::Done);
            assert!(outbox.attempts >= 1);
            assert!(outbox
                .result
                .as_deref()
                .is_some_and(|r| r.contains("\"outcome\"")));
            let metas = view.artifacts_for_execution(&execution.id).unwrap();
            let origins: Vec<_> = metas
                .iter()
                .filter(|m| m.kind == "effect-origin-v2")
                .collect();
            let windows: Vec<_> = metas
                .iter()
                .filter(|m| m.kind == "effect-window-v2")
                .collect();
            assert_eq!(origins.len(), 1, "exactly one origin per execution");
            assert_eq!(
                windows.len(),
                1,
                "exactly one window per published execution"
            );
            let origin_bytes = view.artifact_content(&origins[0].id).unwrap().unwrap();
            let origin = decode_origin(&origin_bytes).unwrap();
            assert_eq!(origin.dispatch_key, execution.dispatch_key);
            assert_eq!(origin.outbox_id, outbox.id);
            assert_eq!(origin.execution_id, execution.id);
            assert_eq!(origin.card_id, card_id);
            let window_bytes = view.artifact_content(&windows[0].id).unwrap().unwrap();
            let window = decode_window(&window_bytes).unwrap();
            assert_eq!(window.dispatch_key, execution.dispatch_key);
            assert_eq!(window.claim_id, outbox.claim_id.clone().unwrap());
            assert_eq!(window.fence, outbox.attempts as u64);
            assert_eq!(window.origin_digest, origins[0].digest);
            let path = state
                .join("fake-effects")
                .join(patrol_store::sha256_hex(execution.dispatch_key.as_bytes()));
            let bytes = fs::read(&path).expect("ledger final");
            assert!(bytes.starts_with(b"patrol-spec-effect-v2"));
            let ledger = decode_ledger(&bytes).unwrap();
            assert_eq!(ledger.dispatch_key, execution.dispatch_key);
            assert_eq!(ledger.execution_id, execution.id);
            assert_eq!(ledger.outbox_id, outbox.id);
            assert_eq!(ledger.origin_digest, origins[0].digest);
            assert_eq!(ledger.window_digest, windows[0].digest);
            assert_eq!(ledger.payload_sha256, origin.payload_sha256);
            assert_eq!(ledger.result, origin.expected_result);
            assert_eq!(ledger.result_sha256, origin.expected_result_sha256);
            let meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(meta.nlink(), 1);
        }
        let files: Vec<_> = fs::read_dir(state.join("fake-effects"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files.len(), dispatch_keys.len());
        assert!(files.iter().all(|name| name.len() == 64));
        let receipts = view.receipts_by_card(&card_id).unwrap();
        let mut receipt_execs = std::collections::BTreeSet::new();
        for receipt in &receipts {
            assert!(receipt_execs.insert(receipt.execution_id.clone()));
        }
        assert_eq!(receipts.len(), 6);
        let selections = view.selections_for_card(&card_id).unwrap();
        assert_eq!(selections.len(), 1);
        let audit = view.audit_entries().unwrap();
        for action in ["effect.origin", "effect.window_opened", "effect.confirmed"] {
            let count = audit.iter().filter(|e| e.action == action).count();
            assert!(count >= 6, "{action}: {count}");
        }
        assert!(audit
            .iter()
            .all(|e| !e.action.contains("engine.outbox.enqueue")));
    });
}

fn wait_uncertain_via_admin(
    addr: std::net::SocketAddr,
    card_id: &str,
    admin_pat: &str,
    admin_key: &str,
) {
    wait_for(
        || {
            let resp = admin_request(
                addr,
                "GET",
                &format!("/api/admin/cards/{card_id}/outbox"),
                admin_pat,
                admin_key,
                None,
            );
            resp.status == 200 && resp.json()["requires_resolution"] == true
        },
        "admin outbox requires_resolution",
    );
}

#[test]
fn strict_uncertain_post_window_absent_denies_retry_with_blind_ref() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-admin-retry");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        config.hooks = Arc::new(AbortOnceBeforeLink::new());
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let operator = pat_for(addr, "operator", "operator-password-123");
        let viewer = pat_for(addr, "viewer", "viewer-password-123");
        let admin_key = admin_key_hex(&state);
        let (card_id, token) = add_spec_card(addr, &admin, "admin-retry-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_uncertain_via_admin(addr, &card_id, &admin, &admin_key);

        // Blind GET exposes only requires_resolution boolean + token, no counts/list/status.
        let show = admin_request(
            addr,
            "GET",
            &format!("/api/admin/cards/{card_id}/outbox"),
            &admin,
            &admin_key,
            None,
        );
        assert_eq!(show.status, 200, "{}", show.body_text());
        let shown = show.json();
        assert_eq!(shown["blind"], true);
        assert_eq!(shown["requires_resolution"], true);
        assert!(shown.get("items").is_none());
        assert!(shown.get("count").is_none());
        let show_text = show.body_text();
        for canary in [
            "effect_ref",
            "e-",
            "exec_",
            "out_",
            "dispatch",
            "fake-",
            "claim",
            "fence",
            "attempt",
            "ledger",
            "/",
        ] {
            assert!(!show_text.contains(canary), "{canary} leaked: {show_text}");
        }

        // Role/dual-credential gates.
        let card_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        assert_eq!(card_show["blind"], true);
        let current_token = card_show["version_token"].as_str().unwrap().to_string();
        let resolve_body = json!({
            "request_id": "resolve-retry-1",
            "expected_version_token": current_token,
            "expected_state": "uncertain",
            "resolution": "retry",
            "reason": "operator verified pre-publication absence",
        });
        for (label, response) in [
            (
                "operator+key",
                admin_request(
                    addr,
                    "POST",
                    &format!("/api/admin/cards/{card_id}/outbox/resolve"),
                    &operator,
                    &admin_key,
                    Some(&resolve_body),
                ),
            ),
            (
                "viewer+key",
                admin_request(
                    addr,
                    "POST",
                    &format!("/api/admin/cards/{card_id}/outbox/resolve"),
                    &viewer,
                    &admin_key,
                    Some(&resolve_body),
                ),
            ),
            (
                "admin no key",
                post(
                    addr,
                    &admin,
                    &format!("/api/admin/cards/{card_id}/outbox/resolve"),
                    &resolve_body,
                ),
            ),
        ] {
            assert_eq!(response.status, 403, "{label}: {}", response.body_text());
        }
        // Unknown body fields are rejected (no caller path/result/proof inputs).
        let malformed = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "bad-field",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "done",
                "reason": "x",
                "result": "forged"
            })),
        );
        assert_eq!(malformed.status, 400);
        let wrong_state = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "bad-state",
                "expected_version_token": current_token,
                "expected_state": "done",
                "resolution": "done",
                "reason": "x"
            })),
        );
        assert_eq!(wrong_state.status, 400);

        // Post-window absence (marker open, no ledger) must never be Retry — even by admin.
        let resolve = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&resolve_body),
        );
        assert_eq!(resolve.status, 409, "{}", resolve.body_text());
        assert_eq!(resolve.json()["error"]["code"], "evidence_insufficient");
        let resolve_text = resolve.body_text();
        for canary in [
            "exec_",
            "out_",
            "dispatch",
            "fake-",
            "e-",
            "patrol-spec-effect",
            "outbox",
            "fence",
            "claim",
            "operator verified",
        ] {
            assert!(
                !resolve_text.contains(canary),
                "{canary} leaked: {resolve_text}"
            );
        }
        // A retry of the same request_id must still be denied (no successful request row exists).
        let replay_denied = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&resolve_body),
        );
        assert_eq!(replay_denied.status, 409);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let executions = view.executions_by_card(&card_id).unwrap();
        assert_eq!(executions.len(), 3);
        let mut uncertain = 0usize;
        for execution in &executions {
            let outbox = view
                .outbox_by_dispatch_key(&execution.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
            if outbox.status == OutboxStatus::Uncertain {
                uncertain += 1;
                let path = state
                    .join("fake-effects")
                    .join(patrol_store::sha256_hex(execution.dispatch_key.as_bytes()));
                assert!(!path.exists(), "post-window absent must stay absent");
            }
        }
        assert_eq!(uncertain, 1);
        let audit = view.audit_entries().unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.resolve.retry")
                .count(),
            0
        );
        assert!(audit
            .iter()
            .any(|e| e.action == "effect.resolve.denied" && e.result == "denied"));
        assert!(
            audit
                .iter()
                .filter(|e| e.action == "effect.window_opened")
                .count()
                >= 1
        );
    });
}

struct PreparedLedger {
    path: std::path::PathBuf,
    bytes: Vec<u8>,
    dispatch_key: String,
    execution_id: String,
    sha256: String,
}

fn prepare_valid_ledger_for_uncertain(state: &std::path::Path, card_id: &str) -> PreparedLedger {
    let store = Store::open(StoreConfig::new(state), 1).unwrap();
    let view = store.read_view().unwrap();
    let executions = view.executions_by_card(card_id).unwrap();
    for execution in executions {
        let Some(outbox) = view
            .outbox_by_dispatch_key(&execution.dispatch_key)
            .unwrap()
        else {
            continue;
        };
        if outbox.effect_type != EFFECT_STRICT_V2 || outbox.status != OutboxStatus::Uncertain {
            continue;
        }
        let metas = view.artifacts_for_execution(&execution.id).unwrap();
        let origin_meta = metas.iter().find(|m| m.kind == "effect-origin-v2").unwrap();
        let window_meta = metas.iter().find(|m| m.kind == "effect-window-v2").unwrap();
        let origin_bytes = view.artifact_content(&origin_meta.id).unwrap().unwrap();
        let window_bytes = view.artifact_content(&window_meta.id).unwrap().unwrap();
        let origin = decode_origin(&origin_bytes).unwrap();
        let window = decode_window(&window_bytes).unwrap();
        let ledger = LedgerV2 {
            dispatch_key: execution.dispatch_key.clone(),
            execution_id: execution.id.clone(),
            card_id: execution.card_id.clone(),
            outbox_id: outbox.id.clone(),
            origin_digest: origin_meta.digest.clone(),
            window_digest: window_meta.digest.clone(),
            claim_id: window.claim_id.clone(),
            fence: window.fence,
            payload_sha256: origin.payload_sha256.clone(),
            result: origin.expected_result.clone(),
            result_sha256: origin.expected_result_sha256.clone(),
        };
        let bytes = encode_ledger(&ledger).unwrap();
        let path = state
            .join("fake-effects")
            .join(patrol_store::sha256_hex(execution.dispatch_key.as_bytes()));
        let sha256 = patrol_store::sha256_hex(&bytes);
        return PreparedLedger {
            path,
            bytes,
            dispatch_key: execution.dispatch_key,
            execution_id: execution.id,
            sha256,
        };
    }
    panic!("no strict uncertain outbox found");
}

fn write_prepared_ledger(prepared: &PreparedLedger) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&prepared.path)
        .unwrap();
    file.write_all(&prepared.bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn strict_uncertain_admin_done_validates_ledger_and_never_republishes() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-admin-done");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        config.hooks = Arc::new(AbortOnceBeforeLink::new());
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let admin_key = admin_key_hex(&state);
        let (card_id, token) = add_spec_card(addr, &admin, "admin-done-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_uncertain_via_admin(addr, &card_id, &admin, &admin_key);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let prepared = prepare_valid_ledger_for_uncertain(&state, &card_id);

        // Restart without the abort hook; the O=uncertain row remains untouched by boot recovery.
        let server = start(scoped_server(&state)).await.unwrap();
        let addr = server.local_addr();
        let admin_key = admin_key_hex(&state);
        let card_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        let current_token = card_show["version_token"].as_str().unwrap().to_string();
        let bad_done = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "resolve-done-bad",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "done",
                "reason": "forged caller result is rejected",
            })),
        );
        assert_eq!(bad_done.status, 409, "{}", bad_done.body_text());
        assert_eq!(bad_done.json()["error"]["code"], "evidence_insufficient");

        write_prepared_ledger(&prepared);
        let dispatch_key = prepared.dispatch_key.clone();
        let execution_id = prepared.execution_id.clone();
        let ledger_sha = prepared.sha256.clone();
        let final_path = prepared.path.clone();
        let before_meta = fs::symlink_metadata(&final_path).unwrap();
        let before_bytes = fs::read(&final_path).unwrap();
        let good_done = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "resolve-done-good",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "done",
                "reason": "confirmed real ledger after operator review",
            })),
        );
        assert_eq!(good_done.status, 200, "{}", good_done.body_text());
        let good = good_done.json();
        assert_eq!(good["resolution"], "done");
        assert_eq!(good["status"], "confirmed");
        // B1: blocked-by-uncertain active round is unblocked with CAS and settled via settler .2.
        assert_eq!(good["card"]["state"], "running", "{good}");
        assert!(!good_done.body_text().contains("confirmed real ledger"));
        for canary in ["exec_", "out_", "dispatch", "patrol-spec-effect", "outbox"] {
            assert!(!good_done.body_text().contains(canary));
        }
        // Ack-lost replay is reprojected without CAS/effect and creates no extra effect audit.
        let replay = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "resolve-done-good",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "done",
                "reason": "confirmed real ledger after operator review",
            })),
        );
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        let replayed = replay.json();
        assert_eq!(replayed["resolution"], "done");
        assert_eq!(replayed["status"], "confirmed");
        assert_eq!(replayed["request_id"], "resolve-done-good");
        let mismatch = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "resolve-done-good",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "retry",
                "reason": "different intent"
            })),
        );
        assert_eq!(mismatch.status, 409);
        assert!(mismatch.body_text().contains("request_mismatch"));
        // The round advances through review to reveal/awaiting-approval after admin Done.
        let mut revealed = None;
        for _ in 0..400 {
            let body = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
            if body["card"]["state"] == "awaiting-approval" && body["blind"] == false {
                revealed = Some(body);
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        assert!(
            revealed.is_some(),
            "admin Done did not advance the active round to reveal"
        );
        assert_eq!(revealed.unwrap()["decision"]["winner"]["slot"], "B");
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let after_meta = fs::symlink_metadata(&final_path).unwrap();
        assert_eq!(after_meta.ino(), before_meta.ino());
        assert_eq!(after_meta.len(), before_meta.len());
        assert_eq!(fs::read(&final_path).unwrap(), before_bytes);
        assert_eq!(patrol_store::sha256_hex(&before_bytes), ledger_sha);
        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let execution = view.execution_by_id(&execution_id).unwrap().unwrap();
        assert_eq!(execution.state, ExecState::Accepted);
        let receipt = view
            .receipt_by_execution(&execution_id)
            .unwrap()
            .expect("B1: admin Done active round must materialize producer receipt");
        assert_eq!(receipt.status, "succeeded");
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::AwaitingApproval);
        let selections = view.selections_for_card(&card_id).unwrap();
        assert_eq!(selections.len(), 1);
        assert!(!view.scores_by_card(&card_id).unwrap().is_empty());
        assert_eq!(view.executions_by_card(&card_id).unwrap().len(), 6);
        let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        let audit = view.audit_entries().unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.resolve.done")
                .count(),
            1
        );
        assert_eq!(
            audit.iter().filter(|e| e.action == "card.unblock").count(),
            1
        );
        assert!(audit.iter().any(|e| e.action == "effect.resolve.denied"));
        let denied = audit
            .iter()
            .find(|e| e.action == "effect.resolve.denied")
            .unwrap();
        assert_eq!(
            denied.reason.as_deref(),
            Some("forged caller result is rejected")
        );
        assert!(audit
            .iter()
            .all(|e| e.action != "effect.confirmed" || e.reason.is_none()));
        // Original final was never republished; new round effects each have one unique final.
        let mut final_names = std::collections::BTreeSet::new();
        let mut done_execs = 0usize;
        for exec in view.executions_by_card(&card_id).unwrap() {
            let ob = view
                .outbox_by_dispatch_key(&exec.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(ob.effect_type, EFFECT_STRICT_V2);
            assert_eq!(ob.status, OutboxStatus::Done);
            done_execs += 1;
            let name = patrol_store::sha256_hex(exec.dispatch_key.as_bytes());
            assert!(final_names.insert(name));
        }
        let files: Vec<_> = fs::read_dir(state.join("fake-effects"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files.len(), done_execs);
    });
}

fn real_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[test]
fn strict_admin_retry_positive_pre_window_absence_same_key_higher_fence() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-admin-retry-ok");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        let gate_aborted = Arc::new(AtomicBool::new(false));
        config.hooks = Arc::new(AlwaysAbortAtGateSignal {
            signal: Arc::clone(&gate_aborted),
        });
        config.engine_lease_ms = 1000;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(addr, &admin, "admin-retry-ok-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_for(
            || gate_aborted.load(Ordering::SeqCst),
            "abort at effect gate",
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // Mark the claimed pre-window strict row uncertain in the writer (never-opened positive).
        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let (selected, claimed_others, claimed_lease_until) = {
            let view = store.read_view().unwrap();
            let mut claimed = Vec::new();
            for execution in view.executions_by_card(&card_id).unwrap() {
                if let Some(outbox) = view
                    .outbox_by_dispatch_key(&execution.dispatch_key)
                    .unwrap()
                {
                    if outbox.effect_type == EFFECT_STRICT_V2
                        && outbox.status == OutboxStatus::Claimed
                    {
                        claimed.push((
                            execution.dispatch_key,
                            outbox.claim_id.unwrap_or_default(),
                            outbox.attempts,
                            outbox.lease_until.unwrap_or(0),
                        ));
                    }
                }
            }
            claimed.sort_by(|a, b| a.0.cmp(&b.0));
            let selected = claimed.remove(0);
            let selected_lease = selected.3;
            (selected, claimed, selected_lease)
        };
        let dispatch_key = selected.0.clone();
        let actor = patrol_store::ActorContext::new(
            "system",
            patrol_store::ActorKind::System,
            patrol_store::Origin::System,
        );
        let mark_now = real_now_ms();
        // Requeue any sibling stale claims pre-window (boot-exclusion variant) so marking the
        // selected row uncertain does not make server2 boot quarantine siblings as extra
        // uncertain rows; this isolates the positive Retry path deterministically.
        for (idx, (other_dk, claim_id, fence, _lease)) in claimed_others.into_iter().enumerate() {
            let audit = patrol_store::AuditRecord::new(
                format!("aud-test-requeue-{idx}"),
                "effect.requeue",
                "outbox",
                "requeued",
            );
            let other = other_dk.clone();
            store
                .write(actor.clone(), mark_now, move |txn| {
                    txn.requeue_strict_pre_window_boot(&audit, &other, &claim_id, fence)?;
                    Ok(())
                })
                .unwrap();
        }
        let audit = patrol_store::AuditRecord::new(
            "aud-test-uncertain",
            "effect.uncertain",
            "outbox",
            "uncertain",
        );
        let mut audit = audit;
        audit.target_id = Some("test".to_string());
        let dk_mark = dispatch_key.clone();
        store
            .write(actor, mark_now, move |txn| {
                txn.mark_strict_uncertain(&audit, &dk_mark, "operator_review", None, None)?;
                Ok(())
            })
            .unwrap();
        drop(store);
        // Retry requires the historical claim lease to be expired; wait deterministically after
        // the writer recorded the uncertain row so no periodic recovery can race the assertion.
        while real_now_ms() <= claimed_lease_until + 150 {
            std::thread::sleep(Duration::from_millis(25));
        }

        let server = start(scoped_server(&state)).await.unwrap();
        let addr = server.local_addr();
        let admin_key = admin_key_hex(&state);
        let admin = pat_for(addr, "admin", "admin-password-123");
        wait_uncertain_via_admin(addr, &card_id, &admin, &admin_key);
        let card_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        let current_token = card_show["version_token"].as_str().unwrap().to_string();
        let resolve = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "resolve-retry-ok",
                "expected_version_token": current_token,
                "expected_state": "uncertain",
                "resolution": "retry",
                "reason": "pre-window absence verified under lock",
            })),
        );
        assert_eq!(resolve.status, 200, "{}", resolve.body_text());
        assert_eq!(resolve.json()["resolution"], "retry");
        assert_eq!(resolve.json()["status"], "requeued");
        let mut revealed = None;
        for _ in 0..400 {
            let body = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
            if body["card"]["state"] == "awaiting-approval" && body["blind"] == false {
                revealed = Some(body);
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        assert!(
            revealed.is_some(),
            "card did not complete after positive retry"
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let outbox = view.outbox_by_dispatch_key(&dispatch_key).unwrap().unwrap();
        assert_eq!(outbox.status, OutboxStatus::Done);
        assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
        assert!(
            outbox.attempts >= 3,
            "fence must increase across retry and claim"
        );
        let path = state
            .join("fake-effects")
            .join(patrol_store::sha256_hex(dispatch_key.as_bytes()));
        assert!(path.exists());
        let audit = view.audit_entries().unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.resolve.retry")
                .count(),
            1
        );
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.window_opened")
                .count(),
            6
        );
        assert!(audit
            .iter()
            .all(|e| !(e.action == "effect.resolve.denied" && e.result == "denied")));
    });
}

#[test]
fn strict_stop_pre_window_cancels_without_effect_and_post_window_preserves_uncertain() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // Pre-window stop: abort at gate before open_effect_window, then stop cancels cleanly.
        let dir = TestDir::new("effect-stop-pre");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        let gate_aborted = Arc::new(AtomicBool::new(false));
        config.hooks = Arc::new(AlwaysAbortAtGateSignal {
            signal: Arc::clone(&gate_aborted),
        });
        config.engine_lease_ms = 5000;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(addr, &admin, "stop-pre-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_for(
            || gate_aborted.load(Ordering::SeqCst),
            "gate abort before stop",
        );
        let show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        let current = show["version_token"].as_str().unwrap().to_string();
        let stop = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/stop"),
            &json!({"request_id": "stop-pre", "expected_version_token": current}),
        );
        assert_eq!(stop.status, 200, "{}", stop.body_text());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(
            view.card_by_id(&card_id).unwrap().unwrap().state,
            patrol_store::CardState::Stopped
        );
        let executions = view.executions_by_card(&card_id).unwrap();
        assert_eq!(executions.len(), 3);
        for execution in &executions {
            let outbox = view
                .outbox_by_dispatch_key(&execution.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
            assert_eq!(outbox.status, OutboxStatus::Done);
            assert_eq!(outbox.result.as_deref(), Some("cancelled_before_publish"));
            assert_eq!(execution.state, ExecState::Cancelled);
            let metas = view.artifacts_for_execution(&execution.id).unwrap();
            assert!(metas.iter().all(|m| m.kind != "effect-window-v2"));
        }
        let files = fs::read_dir(state.join("fake-effects"))
            .map(|it| it.count())
            .unwrap_or(0);
        assert_eq!(files, 0, "pre-window stop must not publish any effect");
        let audit = view.audit_entries().unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.cancel_before_publish")
                .count(),
            3
        );
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.window_opened")
                .count(),
            0
        );
        drop(view);
        drop(store);

        // Post-window stop: abort after window marker before link; stop preserves O/X uncertain.
        let dir = TestDir::new("effect-stop-post");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        let abort_signal = Arc::new(AtomicBool::new(false));
        config.hooks = Arc::new(AbortAllBeforeLinkSignal {
            signal: Arc::clone(&abort_signal),
        });
        config.engine_lease_ms = 5000;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(addr, &admin, "stop-post-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_for(
            || abort_signal.load(Ordering::SeqCst),
            "window marker committed then abort before link",
        );
        let show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        let current = show["version_token"].as_str().unwrap().to_string();
        let stop = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/stop"),
            &json!({"request_id": "stop-post", "expected_version_token": current}),
        );
        assert_eq!(stop.status, 200, "{}", stop.body_text());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Stopped);
        let executions = view.executions_by_card(&card_id).unwrap();
        assert_eq!(executions.len(), 3);
        let mut uncertain = 0usize;
        let mut cancelled = 0usize;
        for execution in &executions {
            let outbox = view
                .outbox_by_dispatch_key(&execution.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
            let metas = view.artifacts_for_execution(&execution.id).unwrap();
            let has_window = metas.iter().any(|m| m.kind == "effect-window-v2");
            match outbox.status {
                OutboxStatus::Uncertain => {
                    assert_eq!(outbox.result.as_deref(), Some("effect_possible"));
                    assert_eq!(execution.state, ExecState::Uncertain);
                    assert!(has_window, "post-window uncertain must preserve its marker");
                    uncertain += 1;
                }
                OutboxStatus::Done => {
                    assert_eq!(outbox.result.as_deref(), Some("cancelled_before_publish"));
                    assert_eq!(execution.state, ExecState::Cancelled);
                    assert!(!has_window);
                    cancelled += 1;
                }
                other => panic!("unexpected post-window stop outbox state: {other:?}"),
            }
        }
        assert!(
            uncertain >= 1,
            "post-window stop keeps at least the opened strict row uncertain"
        );
        assert_eq!(uncertain + cancelled, 3);
        let finals = fs::read_dir(state.join("fake-effects"))
            .map(|it| {
                it.filter_map(|entry| entry.ok())
                    .filter(|entry| {
                        let name = entry.file_name().to_string_lossy().to_string();
                        name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            finals, 0,
            "aborted-before-link stop must not publish any final (temps are not effects)"
        );
        let audit = view.audit_entries().unwrap();
        assert!(
            audit
                .iter()
                .filter(|e| e.action == "effect.window_opened")
                .count()
                >= uncertain
        );
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.uncertain")
                .count(),
            uncertain
        );
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.cancel_before_publish")
                .count(),
            cancelled
        );
    });
}

#[test]
fn strict_admin_done_active_round_failed_and_blocked_outcomes_materialize_receipt() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for (outcome, expected_status) in [("failed", "contract"), ("blocked", "blocked")] {
            let dir = TestDir::new(&format!("effect-done-{outcome}"));
            let state = dir.state();
            seed_default_users(&state);
            let mut config = scoped_server(&state);
            config.hooks = Arc::new(AbortOnceBeforeLink::new());
            let server = start(config).await.unwrap();
            let addr = server.local_addr();
            let admin = pat_for(addr, "admin", "admin-password-123");
            let admin_key = admin_key_hex(&state);
            let (card_id, token) =
                add_spec_card_uniform(addr, &admin, &format!("done-{outcome}-1"), outcome);
            let start_resp = post(
                addr,
                &admin,
                &format!("/api/cards/{card_id}/start"),
                &json!({"request_id": "start-1", "expected_version_token": token}),
            );
            assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
            wait_uncertain_via_admin(addr, &card_id, &admin, &admin_key);
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            let prepared = prepare_valid_ledger_for_uncertain(&state, &card_id);

            // Keep sibling workers paused after claim so card remains Running while we inspect
            // the settled domain effects deterministically.
            let mut config = scoped_server(&state);
            config.hooks = Arc::new(AlwaysAbortAtGate);
            let server = start(config).await.unwrap();
            let addr = server.local_addr();
            let admin_key = admin_key_hex(&state);
            let admin = pat_for(addr, "admin", "admin-password-123");
            let card_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
            let current_token = card_show["version_token"].as_str().unwrap().to_string();
            write_prepared_ledger(&prepared);
            let good_done = admin_request(
                addr,
                "POST",
                &format!("/api/admin/cards/{card_id}/outbox/resolve"),
                &admin,
                &admin_key,
                Some(&json!({
                    "request_id": format!("resolve-done-{outcome}"),
                    "expected_version_token": current_token,
                    "expected_state": "uncertain",
                    "resolution": "done",
                    "reason": "confirmed failed outcome ledger",
                })),
            );
            assert_eq!(good_done.status, 200, "{}", good_done.body_text());
            let good_body = good_done.json();
            let response_state = good_body["card"]["state"].as_str().unwrap();
            assert!(
                matches!(response_state, "running" | "blocked"),
                "{outcome}: {good_body}"
            );
            if response_state == "blocked" {
                assert_eq!(good_body["decision"]["decision"], "no_winner", "{outcome}");
            }
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );

            let store = Store::open(StoreConfig::new(&state), 1).unwrap();
            let view = store.read_view().unwrap();
            let execution = view
                .execution_by_id(&prepared.execution_id)
                .unwrap()
                .unwrap();
            assert_eq!(execution.state, ExecState::Failed, "{outcome}");
            let receipt = view
                .receipt_by_execution(&prepared.execution_id)
                .unwrap()
                .expect("failed/blocked outcome must also materialize a receipt");
            assert_eq!(receipt.status, expected_status, "{outcome}");
            let card = view.card_by_id(&card_id).unwrap().unwrap();
            assert!(
                matches!(
                    card.state,
                    patrol_store::CardState::Running | patrol_store::CardState::Blocked
                ),
                "{outcome}: {:?}",
                card.state
            );
            if card.state == patrol_store::CardState::Blocked {
                assert!(view
                    .artifacts_for_card(&card_id)
                    .unwrap()
                    .iter()
                    .any(|m| m.kind == "spec-decision-v1"));
            }
            let outbox = view
                .outbox_by_dispatch_key(&prepared.dispatch_key)
                .unwrap()
                .unwrap();
            assert_eq!(outbox.status, OutboxStatus::Done);
            let audit = view.audit_entries().unwrap();
            assert_eq!(
                audit.iter().filter(|e| e.action == "card.unblock").count(),
                1
            );
        }
    });
}

#[test]
fn strict_admin_done_blocked_multiple_uncertain_with_ref_denies_without_effect() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-done-multi");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        let abort_count = Arc::new(AtomicUsize::new(0));
        config.hooks = Arc::new(AbortAllBeforeLinkCounter {
            count: Arc::clone(&abort_count),
        });
        config.engine_lease_ms = 1000;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let admin_key = admin_key_hex(&state);
        let (card_id, token) = add_spec_card(addr, &admin, "done-multi-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_for(
            || abort_count.load(Ordering::SeqCst) == 3,
            "three strict workers aborted before link",
        );
        wait_uncertain_via_admin(addr, &card_id, &admin, &admin_key);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let uid = dir.uid();
        let key = patrol_server::blind_key::BlindKey::load_from_state_dir(&state, uid).unwrap();
        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let mut uncertain = Vec::new();
        for execution in view.executions_by_card(&card_id).unwrap() {
            if let Some(outbox) = view
                .outbox_by_dispatch_key(&execution.dispatch_key)
                .unwrap()
            {
                if outbox.effect_type == EFFECT_STRICT_V2
                    && outbox.status == OutboxStatus::Uncertain
                {
                    uncertain.push((execution, outbox));
                }
            }
        }
        assert!(
            uncertain.len() >= 2,
            "expected at least two strict uncertain rows, got {}",
            uncertain.len()
        );
        let selected_dk = uncertain[0].0.dispatch_key.clone();
        let selected_ob = uncertain[0].1.id.clone();
        let effect_ref = key.effect_admin_ref(&card_id, 1, &selected_ob).unwrap();
        let selected_execution = uncertain[0].0.clone();
        let selected_outbox = uncertain[0].1.clone();
        let metas = view
            .artifacts_for_execution(&selected_execution.id)
            .unwrap();
        let origin_meta = metas.iter().find(|m| m.kind == "effect-origin-v2").unwrap();
        let window_meta = metas.iter().find(|m| m.kind == "effect-window-v2").unwrap();
        let origin =
            decode_origin(&view.artifact_content(&origin_meta.id).unwrap().unwrap()).unwrap();
        let window =
            decode_window(&view.artifact_content(&window_meta.id).unwrap().unwrap()).unwrap();
        let ledger = LedgerV2 {
            dispatch_key: selected_execution.dispatch_key.clone(),
            execution_id: selected_execution.id.clone(),
            card_id: selected_execution.card_id.clone(),
            outbox_id: selected_outbox.id.clone(),
            origin_digest: origin_meta.digest.clone(),
            window_digest: window_meta.digest.clone(),
            claim_id: window.claim_id.clone(),
            fence: window.fence,
            payload_sha256: origin.payload_sha256.clone(),
            result: origin.expected_result.clone(),
            result_sha256: origin.expected_result_sha256.clone(),
        };
        let ledger_bytes = encode_ledger(&ledger).unwrap();
        let prepared = PreparedLedger {
            path: state
                .join("fake-effects")
                .join(patrol_store::sha256_hex(selected_dk.as_bytes())),
            sha256: patrol_store::sha256_hex(&ledger_bytes),
            bytes: ledger_bytes,
            dispatch_key: selected_dk.clone(),
            execution_id: selected_execution.id.clone(),
        };
        drop(view);
        drop(store);
        write_prepared_ledger(&prepared);

        let server = start(scoped_server(&state)).await.unwrap();
        let addr = server.local_addr();
        let admin_key = admin_key_hex(&state);
        let admin = pat_for(addr, "admin", "admin-password-123");
        let card_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        assert_eq!(card_show["blind"], true);
        let current_token = card_show["version_token"].as_str().unwrap().to_string();
        let denied = admin_request(
            addr,
            "POST",
            &format!("/api/admin/cards/{card_id}/outbox/resolve"),
            &admin,
            &admin_key,
            Some(&json!({
                "request_id": "done-multi-ref",
                "expected_version_token": current_token,
                "effect_ref": effect_ref,
                "expected_state": "uncertain",
                "resolution": "done",
                "reason": "multiple uncertain must not settle blocked round",
            })),
        );
        assert_eq!(denied.status, 409, "{}", denied.body_text());
        assert_eq!(denied.json()["error"]["code"], "evidence_insufficient");
        assert!(!denied
            .body_text()
            .contains("multiple uncertain must not settle"));
        for canary in ["exec_", "out_", "dispatch", "patrol-spec-effect"] {
            assert!(!denied.body_text().contains(canary));
        }
        let after_show = get(addr, &admin, &format!("/api/cards/{card_id}")).json();
        assert_eq!(after_show["version_token"], current_token);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1).unwrap();
        let view = store.read_view().unwrap();
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Blocked);
        let selected = view
            .execution_by_dispatch_key(&selected_dk)
            .unwrap()
            .unwrap();
        assert_eq!(selected.state, ExecState::Uncertain);
        let selected_outbox = view.outbox_by_dispatch_key(&selected_dk).unwrap().unwrap();
        assert_eq!(selected_outbox.status, OutboxStatus::Uncertain);
        assert!(view.receipts_by_card(&card_id).unwrap().is_empty());
        let finals = fs::read_dir(state.join("fake-effects"))
            .map(|it| {
                it.filter_map(|entry| entry.ok())
                    .filter(|entry| {
                        let name = entry.file_name().to_string_lossy().to_string();
                        name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(
            finals, 1,
            "denial must not publish; only the operator-prepared ledger exists"
        );
        assert_eq!(fs::read(&prepared.path).unwrap(), prepared.bytes);
        assert_eq!(prepared.sha256, patrol_store::sha256_hex(&prepared.bytes));
        let audit = view.audit_entries().unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.resolve.done")
                .count(),
            0
        );
        assert_eq!(
            audit
                .iter()
                .filter(|e| e.action == "effect.resolve.denied")
                .count(),
            1
        );
    });
}

#[test]
fn pending_strict_unreadable_ledger_marks_uncertain_with_effect_state_invalid() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = TestDir::new("effect-pending-unreadable");
        let state = dir.state();
        seed_default_users(&state);
        let mut config = scoped_server(&state);
        let gate_aborted = Arc::new(AtomicBool::new(false));
        config.hooks = Arc::new(AlwaysAbortAtGateSignal {
            signal: Arc::clone(&gate_aborted),
        });
        config.engine_lease_ms = 5_000;
        let server = start(config).await.unwrap();
        let addr = server.local_addr();
        let admin = pat_for(addr, "admin", "admin-password-123");
        let (card_id, token) = add_spec_card(addr, &admin, "pending-unreadable-1");
        let start_resp = post(
            addr,
            &admin,
            &format!("/api/cards/{card_id}/start"),
            &json!({"request_id": "start-1", "expected_version_token": token}),
        );
        assert_eq!(start_resp.status, 200, "{}", start_resp.body_text());
        wait_for(
            || gate_aborted.load(Ordering::SeqCst),
            "gate abort before window",
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Arc::new(Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap());
        let target_key = {
            let view = store.read_view().unwrap();
            let executions = view.executions_by_card(&card_id).unwrap();
            let mut target = None;
            for execution in &executions {
                if let Some(outbox) = view
                    .outbox_by_dispatch_key(&execution.dispatch_key)
                    .unwrap()
                {
                    if outbox.effect_type == EFFECT_STRICT_V2
                        && outbox.status == OutboxStatus::Claimed
                    {
                        assert!(
                            view.artifacts_for_execution(&execution.id)
                                .unwrap()
                                .iter()
                                .all(|meta| meta.kind != "effect-window-v2"),
                            "gate abort must happen before window open"
                        );
                        target = Some(execution.dispatch_key.clone());
                    }
                }
            }
            target.expect("one strict claimed pre-window execution")
        };
        let uid = fs::symlink_metadata(&state).unwrap().uid();
        let engine = patrol_server::EngineCore::new_with_instance(
            Arc::clone(&store),
            uid,
            Arc::new(patrol_server::NoopHooks),
            5_000,
        )
        .unwrap();
        // First boot: claimed pre-window row is requeued to pending (NeverOpenedAbsent).
        let first = engine.recover_on_boot(1_700_000_000_010).unwrap();
        assert!(first.requeued >= 1, "{first:?}");
        {
            let view = store.read_view().unwrap();
            let outbox = view.outbox_by_dispatch_key(&target_key).unwrap().unwrap();
            assert_eq!(outbox.status, OutboxStatus::Pending, "{outbox:?}");
        }
        // Make the ledger final unreadable (zero-length 0600 final -> ledger_indeterminate).
        let effects_dir = state.join("fake-effects");
        if !effects_dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(&effects_dir).unwrap();
        }
        let ledger_path = effects_dir.join(patrol_store::sha256_hex(target_key.as_bytes()));
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&ledger_path)
                .unwrap(),
        );
        let second = engine.recover_on_boot(1_700_000_000_020).unwrap();
        assert!(second.uncertain >= 1, "{second:?}");
        let view = store.read_view().unwrap();
        let outbox = view.outbox_by_dispatch_key(&target_key).unwrap().unwrap();
        assert_eq!(outbox.effect_type, EFFECT_STRICT_V2);
        assert_eq!(outbox.status, OutboxStatus::Uncertain);
        assert_eq!(outbox.result.as_deref(), Some("effect_state_invalid"));
        let execution = view
            .execution_by_dispatch_key(&target_key)
            .unwrap()
            .unwrap();
        assert_eq!(execution.state, ExecState::Uncertain);
        let card = view.card_by_id(&card_id).unwrap().unwrap();
        assert_eq!(card.state, patrol_store::CardState::Blocked);
        let audit = view.audit_entries().unwrap();
        assert!(
            audit.iter().any(|entry| {
                entry.action == "effect.uncertain" && entry.result == "effect_state_invalid"
            }),
            "pending-unreadable uncertainty must be audited"
        );
    });
}
