//! Crash/checkpoint recovery and zero secret-canary integration coverage.

mod support;

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use patrol_server::hooks::{EngineCheckpoint, EngineHooks, HookAction};
use patrol_server::witness::{EffectWitness, WitnessState};
use patrol_server::{start, EngineCore, NoopHooks, ProcessOutcome, ServerConfig};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, CardState, ExecState, NewCard,
    NewExecution, NewOutbox, Origin, OutboxStatus, RequestInput, Stage, Store,
    StoreConfig as PatrolStoreConfig,
};
use support::*;

struct MatrixHook {
    target: EngineCheckpoint,
    block_worker: AtomicBool,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl MatrixHook {
    fn new(target: EngineCheckpoint) -> Self {
        Self {
            target,
            block_worker: AtomicBool::new(false),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn arm_worker_pause(&self) {
        self.block_worker.store(true, Ordering::SeqCst);
    }

    fn block(&self) -> HookAction {
        println!("READY");
        let _ = std::io::stdout().flush();
        let (lock, condvar) = &*self.release;
        let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
        let deadline = Instant::now() + Duration::from_secs(60);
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
        HookAction::Continue
    }
}

impl EngineHooks for MatrixHook {
    fn checkpoint(&self, point: EngineCheckpoint) -> HookAction {
        if point == self.target
            || (point == EngineCheckpoint::BeforeClaimWrite
                && self.block_worker.load(Ordering::SeqCst))
        {
            return self.block();
        }
        HookAction::Continue
    }
}

const MATRIX_CASES: [&str; 14] = [
    "AfterStartCommit",
    "AfterRetryCommit",
    "AfterStopCommit",
    "AfterApproveCommit",
    "AfterClaimCommit",
    "AfterCreatingToProvisioning",
    "AfterProvisioningToRunning",
    "BeforeEffectGate",
    "AfterEffectGate",
    "BeforeClaimWrite",
    "AfterRunningToCollecting",
    "AfterTerminalCommit",
    "BeforeRecovery",
    "AfterRecoveryStep",
];

fn checkpoint_for_case(case: &str) -> EngineCheckpoint {
    match case {
        "AfterStartCommit" => EngineCheckpoint::AfterStartCommit,
        "AfterRetryCommit" => EngineCheckpoint::AfterRetryCommit,
        "AfterStopCommit" => EngineCheckpoint::AfterStopCommit,
        "AfterApproveCommit" => EngineCheckpoint::AfterApproveCommit,
        "AfterClaimCommit" => EngineCheckpoint::AfterClaimCommit,
        "AfterCreatingToProvisioning" => EngineCheckpoint::AfterCreatingToProvisioning,
        "AfterProvisioningToRunning" => EngineCheckpoint::AfterProvisioningToRunning,
        "BeforeEffectGate" => EngineCheckpoint::BeforeEffectGate,
        "AfterEffectGate" => EngineCheckpoint::AfterEffectGate,
        "BeforeClaimWrite" => EngineCheckpoint::BeforeClaimWrite,
        "AfterRunningToCollecting" => EngineCheckpoint::AfterRunningToCollecting,
        "AfterTerminalCommit" => EngineCheckpoint::AfterTerminalCommit,
        "BeforeRecovery" => EngineCheckpoint::BeforeRecovery,
        "AfterRecoveryStep" => EngineCheckpoint::AfterRecoveryStep,
        other => panic!("unknown checkpoint case {other}"),
    }
}

fn seed_fast_admin(state: &Path) {
    use patrol_auth::{AdminKey, Argon2Config, AuthService, PasswordHasher};
    use patrol_store::NewFirstAdmin;
    let now = now_ms();
    if !state.exists() {
        DirBuilder::new().mode(0o700).create(state).unwrap();
    }
    let store = Store::open(PatrolStoreConfig::new(state), now).unwrap();
    let hasher = PasswordHasher::new(Argon2Config::new(8, 1, 1).unwrap());
    let phc = hasher.hash(ADMIN_PASSWORD).unwrap();
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let audit = AuditRecord::new("aud-matrix-admin", "bootstrap.first_admin", "user", "ok");
    store
        .write(actor, now, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id: "u-admin".to_string(),
                    username: ADMIN_USER.to_string(),
                    password_hash: phc,
                },
            )
        })
        .unwrap();
    let key = AdminKey::generate_in_state_dir(state).unwrap();
    let _ = AuthService::new(key).unwrap();
    drop(store);
}

fn seed_stale_claimed_outboxes(state: &Path, count: usize) {
    let now = now_ms();
    let store = Store::open(PatrolStoreConfig::new(state), now).unwrap();
    let actor = ActorContext::new("u-admin", StoreActorKind::Human, Origin::Cli);
    store
        .write(actor, now, move |txn| {
            for index in 0..count {
                let card_id = format!("card_pre_{index}");
                let dispatch_key = format!("{card_id}:spec:a0:fake");
                let execution_id = format!("exec_pre_{index}");
                let outbox_id = format!("out_pre_{index}");
                let mut card = NewCard::new(
                    card_id.clone(),
                    "repo",
                    format!("PRE{index}"),
                    patrol_store::CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = CardState::Running;
                card.stage = Some(Stage::Spec);
                card.attempt = Some(0);
                card.version = 1;
                card.payload = "{}".to_string();
                txn.create_card(
                    &AuditRecord::new(format!("aud-pre-card-{index}"), "card.seed", "card", "ok"),
                    card,
                )?;
                let exec_state = if index == 0 {
                    ExecState::Intent
                } else {
                    ExecState::Creating
                };
                txn.create_execution(
                    &AuditRecord::new(
                        format!("aud-pre-exec-{index}"),
                        "engine.seed",
                        "execution",
                        "ok",
                    ),
                    NewExecution {
                        id: execution_id.clone(),
                        card_id: card_id.clone(),
                        stage: Stage::Spec,
                        slot: "fake".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: exec_state,
                        dispatch_key: dispatch_key.clone(),
                    },
                )?;
                txn.enqueue_outbox(
                    &AuditRecord::new(
                        format!("aud-pre-out-{index}"),
                        "engine.seed",
                        "outbox",
                        "ok",
                    ),
                    NewOutbox {
                        id: outbox_id.clone(),
                        dispatch_key: dispatch_key.clone(),
                        effect_type: "fake".to_string(),
                        payload: "{}".to_string(),
                    },
                )?;
                txn.claim_outbox(
                    &AuditRecord::new(
                        format!("aud-pre-claim-{index}"),
                        "engine.claim",
                        "outbox",
                        "ok",
                    ),
                    &outbox_id,
                    &format!("oldinst:{index}"),
                    600_000,
                )?;
                let start_result = serde_json::json!({
                    "execution_id": execution_id,
                    "dispatch_key": dispatch_key,
                })
                .to_string();
                txn.insert_request_result(
                    RequestInput {
                        id: format!("req-pre-{index}"),
                        request_id: format!("seed-start-{index}"),
                        card_id: Some(card_id),
                        action: "card.start".to_string(),
                        expected_version: Some(0),
                        payload: "{}".to_string(),
                    },
                    &start_result,
                )?;
            }
            Ok(())
        })
        .unwrap();
    // Pre-existing execution state must carry the initialized blind key/marker under R2.1:
    // seed it through the same strict key routine while the store lock is held.
    let uid = fs::symlink_metadata(state).unwrap().uid();
    patrol_server::blind_key::BlindKey::ensure_in_state_dir(store.state_dir(), uid)
        .expect("seed blind key");
    patrol_server::blind_key::record_lifecycle_marker(
        &store,
        patrol_server::blind_key::BLIND_KEY_ACTION_INIT,
        now,
    )
    .expect("seed blind key marker");
    drop(store);
}

fn create_leftover_temp(state: &Path) {
    let effects = state.join("fake-effects");
    if !effects.exists() {
        DirBuilder::new().mode(0o700).create(&effects).unwrap();
    }
    let temp = effects.join(".tmp-leftover");
    fs::write(&temp, b"partial").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
}

fn http_pat(addr: std::net::SocketAddr) -> String {
    let response = cli_login(addr, ADMIN_USER, ADMIN_PASSWORD);
    assert_eq!(response.status, 200, "{}", response.body_text());
    response.json()["token"].as_str().unwrap().to_string()
}

#[test]
fn sigkill_checkpoint_child() {
    let Ok(state_text) = std::env::var("PATROL_R172_STATE") else {
        return;
    };
    let case = std::env::var("PATROL_R172_CASE").expect("case env");
    let state = PathBuf::from(state_text);
    let target = checkpoint_for_case(&case);
    let hook = Arc::new(MatrixHook::new(target));
    let mut config = ServerConfig::new(&state, 0);
    config.hooks = hook.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let server = runtime.block_on(async { start(config).await.unwrap() });
    if case == "BeforeRecovery" || case == "AfterRecoveryStep" {
        // Boot recovery blocked in start() at the target checkpoint; parent kills us after READY.
        loop {
            std::thread::park();
        }
    }
    let addr = server.local_addr();
    let pat = http_pat(addr);
    let add_card_http = |request_id: &str, key: &str, payload: Option<&str>| -> String {
        add_card_with_payload(addr, &pat, request_id, key, payload)
    };
    let start = |card: &str, request_id: &str, expected: i64| -> u16 {
        post_json(
            addr,
            &pat,
            &format!("/api/cards/{card}/start"),
            &format!(r#"{{"request_id":"{request_id}","expected_version":{expected}}}"#),
        )
        .status
    };
    match case.as_str() {
        "AfterStartCommit" => {
            let card = add_card_http("child-add", "CK", None);
            hook.arm_worker_pause();
            let _ = post_json(
                addr,
                &pat,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"child-start","expected_version":0}"#,
            );
            println!("HTTP_DONE");
            let _ = std::io::stdout().flush();
        }
        "AfterRetryCommit" => {
            let card = add_card_http("child-add", "CK", Some(r#"{"fake_fail_attempt":0}"#));
            assert_eq!(start(&card, "child-start", 0), 200);
            wait_card_state(addr, &pat, &card, "blocked");
            hook.arm_worker_pause();
            let _ = post_json(
                addr,
                &pat,
                &format!("/api/cards/{card}/retry"),
                r#"{"request_id":"child-retry","expected_version":2}"#,
            );
            println!("HTTP_DONE");
            let _ = std::io::stdout().flush();
        }
        "AfterStopCommit" => {
            let card = add_card_http("child-add", "CK", None);
            assert_eq!(start(&card, "child-start", 0), 200);
            wait_card_state(addr, &pat, &card, "awaiting-approval");
            let _ = post_json(
                addr,
                &pat,
                &format!("/api/cards/{card}/stop"),
                r#"{"request_id":"child-stop","expected_version":2}"#,
            );
            println!("HTTP_DONE");
            let _ = std::io::stdout().flush();
        }
        "AfterApproveCommit" => {
            let card = add_card_http("child-add", "CK", None);
            assert_eq!(start(&card, "child-start", 0), 200);
            let awaiting = wait_card_state(addr, &pat, &card, "awaiting-approval");
            let selection = awaiting.json()["selection_id"]
                .as_str()
                .unwrap()
                .to_string();
            let digest = awaiting.json()["digest"].as_str().unwrap().to_string();
            let _ = post_json(
                addr,
                &pat,
                &format!("/api/cards/{card}/approve"),
                &serde_json::json!({
                    "request_id": "child-approve",
                    "expected_version": 2,
                    "selection_id": selection,
                    "digest": digest,
                })
                .to_string(),
            );
            println!("HTTP_DONE");
            let _ = std::io::stdout().flush();
        }
        _ => {
            let card = add_card_http("child-add", "CK", None);
            let _ = post_json(
                addr,
                &pat,
                &format!("/api/cards/{card}/start"),
                r#"{"request_id":"child-start","expected_version":0}"#,
            );
            println!("HTTP_DONE");
            let _ = std::io::stdout().flush();
        }
    }
    loop {
        std::thread::park();
    }
}

struct ChildRun {
    stdout: String,
    _stderr: String,
}

fn run_matrix_child(state: &Path, case: &str) -> ChildRun {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "sigkill_checkpoint_child", "--nocapture"])
        .env("PATROL_R172_STATE", state)
        .env("PATROL_R172_CASE", case)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn child {case}: {e}"));
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let lines_thread = Arc::clone(&lines);
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let stdout_handle = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim().to_string();
                    lines_thread.lock().unwrap().push(trimmed.clone());
                    if trimmed == "READY" {
                        let _ = tx.send(());
                    }
                }
                Err(_) => break,
            }
        }
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut text = String::new();
        let mut reader = BufReader::new(stderr);
        let _ = reader.read_to_string(&mut text);
        text
    });
    let ready = rx.recv_timeout(Duration::from_secs(20)).is_ok();
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdout_handle.join();
        let stderr = stderr_handle.join().unwrap_or_default();
        panic!(
            "child {case} did not print READY; stdout={:?} stderr={stderr:?}",
            lines.lock().unwrap()
        );
    }
    child.kill().expect("SIGKILL child");
    let status = child.wait().expect("wait child");
    assert!(!status.success(), "child {case} status {status:?}");
    #[cfg(unix)]
    assert!(
        status.code().is_none(),
        "expected SIGKILL child {case}: {status:?}"
    );
    let _ = stdout_handle.join();
    let stderr = stderr_handle.join().unwrap_or_default();
    let stdout = lines.lock().unwrap().join("\n");
    ChildRun {
        stdout,
        _stderr: stderr,
    }
}

fn count_witness_files(state: &Path) -> (usize, usize) {
    let dir = state.join("fake-effects");
    let Ok(entries) = fs::read_dir(&dir) else {
        return (0, 0);
    };
    let mut finals = 0;
    let mut temps = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".tmp-") {
            temps += 1;
        } else {
            finals += 1;
        }
    }
    (finals, temps)
}

fn assert_no_tmp_residuals(state: &Path) {
    let mut stack = vec![state.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.starts_with(".tmp-"),
                "residual temp file in state: {}",
                entry.path().display()
            );
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(entry.path());
            }
        }
    }
}

#[test]
fn deterministic_sigkill_checkpoint_matrix_covers_14_checkpoints() {
    let expected_reports: std::collections::BTreeMap<&str, (usize, usize, usize, usize, usize)> = [
        ("AfterStartCommit", (0, 0, 0, 0, 0)),
        ("AfterRetryCommit", (0, 0, 0, 0, 0)),
        ("AfterStopCommit", (0, 0, 0, 0, 0)),
        ("AfterApproveCommit", (0, 0, 0, 0, 0)),
        ("AfterClaimCommit", (1, 0, 0, 0, 0)),
        ("AfterCreatingToProvisioning", (1, 0, 0, 0, 0)),
        ("AfterProvisioningToRunning", (1, 0, 0, 0, 0)),
        ("BeforeEffectGate", (1, 0, 0, 0, 0)),
        ("AfterEffectGate", (1, 0, 0, 0, 0)),
        ("BeforeClaimWrite", (0, 0, 0, 0, 0)),
        ("AfterRunningToCollecting", (0, 1, 0, 0, 0)),
        ("AfterTerminalCommit", (0, 0, 0, 0, 0)),
        ("BeforeRecovery", (1, 0, 0, 0, 0)),
        ("AfterRecoveryStep", (1, 0, 0, 0, 0)),
    ]
    .into_iter()
    .collect();
    for case in MATRIX_CASES {
        let dir = TestDir::new(&format!("matrix-{}", case.to_lowercase()));
        let state = dir.state();
        seed_fast_admin(&state);
        let recovery_case = case == "BeforeRecovery" || case == "AfterRecoveryStep";
        let seeded_cards = if case == "BeforeRecovery" {
            seed_stale_claimed_outboxes(&state, 1);
            create_leftover_temp(&state);
            1usize
        } else if case == "AfterRecoveryStep" {
            seed_stale_claimed_outboxes(&state, 2);
            create_leftover_temp(&state);
            2usize
        } else {
            0
        };
        let child = run_matrix_child(&state, case);
        if recovery_case {
            assert!(
                !state.join("fake-effects").join(".tmp-leftover").exists(),
                "{case}: boot recovery must clean residual temps before checkpoint/hook"
            );
        }
        if matches!(
            case,
            "AfterStartCommit" | "AfterRetryCommit" | "AfterStopCommit" | "AfterApproveCommit"
        ) {
            assert!(
                !child.stdout.lines().any(|line| line == "HTTP_DONE"),
                "{case}: committed response must be lost when killed at post-commit checkpoint"
            );
        }
        let uid = dir.uid();
        let now = now_ms();
        let store = Arc::new(Store::open(PatrolStoreConfig::new(&state), now).unwrap());
        if case == "AfterRecoveryStep" {
            let view = store.read_view().unwrap();
            let mut claimed = 0;
            let mut pending = 0;
            for index in 0..2 {
                let key = format!("card_pre_{index}:spec:a0:fake");
                let outbox = view.outbox_by_dispatch_key(&key).unwrap().unwrap();
                match outbox.status {
                    OutboxStatus::Pending => pending += 1,
                    OutboxStatus::Claimed => claimed += 1,
                    other => panic!("unexpected recovery-step outbox status {other:?}"),
                }
            }
            assert_eq!(
                (pending, claimed),
                (1, 1),
                "child processed exactly one recovery step"
            );
            drop(view);
        }
        let engine =
            EngineCore::new_with_instance(Arc::clone(&store), uid, Arc::new(NoopHooks), 2_000)
                .unwrap();
        let report = engine.recover_on_boot(now + 1).unwrap();
        let expected = expected_reports[case];
        assert_eq!(
            (
                report.requeued,
                report.settled,
                report.cleaned_temps,
                report.uncertain,
                report.closed
            ),
            expected,
            "{case}: recovery report mismatch {report:?}"
        );
        let mut completed = 0usize;
        let mut ts = now + 2;
        loop {
            let outcome = engine.process_next(ts).unwrap();
            ts += 1;
            match outcome {
                ProcessOutcome::Completed { .. } => completed += 1,
                ProcessOutcome::Idle => break,
                other => panic!("{case}: unexpected process outcome {other:?}"),
            }
            assert!(completed < 10, "{case}: worker did not settle");
        }
        let expected_processed = if case == "AfterRecoveryStep" { 2 } else { 1 };
        if case == "AfterStopCommit"
            || case == "AfterApproveCommit"
            || case == "AfterTerminalCommit"
            || case == "AfterRunningToCollecting"
        {
            assert_eq!(
                completed, 0,
                "{case}: recovery/terminal card needs no worker pass"
            );
        } else if case == "AfterRetryCommit" || case == "AfterStartCommit" {
            assert_eq!(completed, 1, "{case}: accepted attempt settles once");
        } else {
            assert_eq!(
                completed, expected_processed,
                "{case}: recovered work count"
            );
        }
        let view = store.read_view().unwrap();
        let cards = view.cards_by_repo("repo").unwrap();
        if recovery_case {
            assert_eq!(cards.len(), seeded_cards, "{case}: seeded cards");
        } else {
            assert_eq!(cards.len(), 1, "{case}: one HTTP card");
        }
        let expected_witness = if case == "AfterRetryCommit" || case == "AfterRecoveryStep" {
            2
        } else {
            1
        };
        let (finals, temps) = count_witness_files(&state);
        assert_eq!(finals, expected_witness, "{case}: witness effect count");
        assert_eq!(temps, 0, "{case}: no witness temps");
        for card in &cards {
            match case {
                "AfterStopCommit" => {
                    assert_eq!(card.state, CardState::Stopped);
                    assert_eq!(card.version, 3);
                }
                "AfterApproveCommit" => {
                    assert_eq!(card.state, CardState::Done);
                    assert_eq!(card.version, 3);
                }
                "AfterRetryCommit" => {
                    assert_eq!(card.state, CardState::AwaitingApproval);
                    assert_eq!(card.version, 4);
                }
                _ => {
                    assert_eq!(card.state, CardState::AwaitingApproval, "{case}");
                    assert_eq!(card.version, 2, "{case}");
                }
            }
            let execs = view.executions_by_card(&card.id).unwrap();
            if case == "AfterRetryCommit" {
                assert_eq!(execs.len(), 2);
                assert_eq!(execs[0].state, ExecState::Failed);
                assert_eq!(execs[1].state, ExecState::Accepted);
            } else {
                assert_eq!(execs.len(), 1, "{case}");
                assert_eq!(execs[0].state, ExecState::Accepted, "{case}");
            }
            for exec in &execs {
                let outbox = view
                    .outbox_by_dispatch_key(&exec.dispatch_key)
                    .unwrap()
                    .unwrap();
                assert_eq!(outbox.status, OutboxStatus::Done, "{case}");
                assert!(
                    outbox
                        .result
                        .as_deref()
                        .is_some_and(|result| result.starts_with("fake:")),
                    "{case}: outbox result"
                );
            }
            let selections = view.selections_for_card(&card.id).unwrap();
            assert_eq!(selections.len(), 1, "{case}: one selection");
            let approvals = view.approvals_for_card(&card.id).unwrap();
            assert_eq!(
                approvals.len(),
                if case == "AfterApproveCommit" { 1 } else { 0 },
                "{case}: approvals"
            );
        }
        if !recovery_case {
            let card_id = cards[0].id.clone();
            let requests = view.requests_by_actor("u-admin").unwrap();
            let has_request = |request_id: &str, action: &str| {
                requests
                    .iter()
                    .any(|request| request.request_id == request_id && request.action == action)
            };
            assert!(has_request("child-add", "card.add"), "{case}");
            assert!(has_request("child-start", "card.start"), "{case}");
            match case {
                "AfterRetryCommit" => assert!(has_request("child-retry", "card.retry"), "{case}"),
                "AfterStopCommit" => assert!(has_request("child-stop", "card.stop"), "{case}"),
                "AfterApproveCommit" => {
                    assert!(has_request("child-approve", "card.approve"), "{case}")
                }
                _ => {}
            }
            let audits = view.audit_entries().unwrap();
            let audit_count = |request_id: &str, action: &str| {
                audits
                    .iter()
                    .filter(|entry| {
                        entry.request_id.as_deref() == Some(request_id) && entry.action == action
                    })
                    .count()
            };
            assert_eq!(audit_count("child-start", "card.start"), 1, "{case}");
            assert_eq!(
                view.cards_by_repo("repo")
                    .unwrap()
                    .iter()
                    .filter(|c| c.id == card_id)
                    .count(),
                1
            );
        }
        drop(view);
        drop(store);
        assert_no_tmp_residuals(&state);
    }
}

fn assert_no_tmp_residuals_public(state: &Path) {
    assert_no_tmp_residuals(state);
}

#[derive(Debug, Clone)]
struct StartAck {
    card_id: String,
    response_body: String,
    card_version: i64,
    card_state: String,
    execution_id: String,
    dispatch_key: String,
}

#[derive(Debug, Clone)]
enum StartResponse {
    NoCompleteResponse,
    Complete200(StartAck),
    InvalidCompleteResponse(String),
    CompleteNon200(u16),
}

#[derive(Debug, Clone)]
struct StartRecord {
    card_id: String,
    request_id: String,
    response: StartResponse,
}

fn required_str<'a>(obj: &'a serde_json::Value, field: &str, ctx: &str) -> Result<&'a str, String> {
    obj.get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("missing/invalid {ctx}.{field}"))
}

fn required_i64(obj: &serde_json::Value, field: &str, ctx: &str) -> Result<i64, String> {
    obj.get(field)
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| format!("missing/invalid {ctx}.{field}"))
}

fn require_nullable_str(obj: &serde_json::Value, field: &str, ctx: &str) -> Result<(), String> {
    match obj.get(field) {
        Some(serde_json::Value::Null) | Some(serde_json::Value::String(_)) => Ok(()),
        Some(_) => Err(format!("invalid {ctx}.{field} type")),
        None => Err(format!("missing {ctx}.{field}")),
    }
}

fn require_nullable_i64(obj: &serde_json::Value, field: &str, ctx: &str) -> Result<(), String> {
    match obj.get(field) {
        Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::Number(number)) if number.as_i64().is_some() => Ok(()),
        Some(serde_json::Value::Number(_)) => Err(format!(
            "invalid {ctx}.{field} number (expected i64 integer or null)"
        )),
        Some(_) => Err(format!("invalid {ctx}.{field} type")),
        None => Err(format!("missing {ctx}.{field}")),
    }
}

/// Validate a fully received HTTP 200 `/start` body against the complete response schema.
fn parse_start_ack(card_id: &str, body_bytes: &[u8]) -> Result<StartAck, String> {
    let response_body = std::str::from_utf8(body_bytes)
        .map_err(|error| format!("body is not UTF-8: {error}"))?
        .to_string();
    let json: serde_json::Value = serde_json::from_slice(body_bytes)
        .map_err(|error| format!("body is not valid JSON: {error}"))?;
    let response_card = json
        .get("card")
        .filter(|value| value.is_object())
        .ok_or_else(|| "missing card object".to_string())?;
    let response_card_id = required_str(response_card, "id", "card")?;
    if response_card_id != card_id {
        return Err(format!(
            "card.id {response_card_id:?} does not match requested {card_id:?}"
        ));
    }
    for field in ["repo", "key", "kind", "title", "state", "created_by"] {
        let _ = required_str(response_card, field, "card")?;
    }
    for field in ["parent_id", "parent", "stage", "workflow"] {
        require_nullable_str(response_card, field, "card")?;
    }
    require_nullable_i64(response_card, "attempt", "card")?;
    for field in ["version", "created_at", "updated_at"] {
        let _ = required_i64(response_card, field, "card")?;
    }
    let card_version = required_i64(response_card, "version", "card")?;
    let card_state = required_str(response_card, "state", "card")?;
    if card_version != 1 || card_state != "running" {
        return Err(format!(
            "unexpected card start state/version: {card_state} v{card_version}"
        ));
    }
    let execution_id = json
        .get("execution_id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "missing/empty execution_id".to_string())?;
    let dispatch_key = json
        .get("dispatch_key")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "missing/empty dispatch_key".to_string())?;
    let execution = json
        .get("execution")
        .filter(|value| value.is_object())
        .ok_or_else(|| "missing execution object".to_string())?;
    for field in [
        "id",
        "card_id",
        "stage",
        "slot",
        "harness",
        "model",
        "state",
        "dispatch_key",
    ] {
        let _ = required_str(execution, field, "execution")?;
    }
    for field in ["result_status", "candidate_sha"] {
        require_nullable_str(execution, field, "execution")?;
    }
    for field in ["attempt", "infra_retry", "created_at", "updated_at"] {
        let _ = required_i64(execution, field, "execution")?;
    }
    let execution_obj_id = required_str(execution, "id", "execution")?;
    let execution_card_id = required_str(execution, "card_id", "execution")?;
    let execution_dispatch_key = required_str(execution, "dispatch_key", "execution")?;
    let execution_state = required_str(execution, "state", "execution")?;
    if execution_obj_id != execution_id
        || execution_card_id != card_id
        || execution_dispatch_key != dispatch_key
        || execution_state != "intent"
    {
        return Err(format!(
            "execution linkage mismatch: id={execution_obj_id} card={execution_card_id} dispatch={execution_dispatch_key} state={execution_state}"
        ));
    }
    Ok(StartAck {
        card_id: card_id.to_string(),
        response_body,
        card_version,
        card_state: card_state.to_string(),
        execution_id: execution_id.to_string(),
        dispatch_key: dispatch_key.to_string(),
    })
}

/// Classify a `/start` client result. Framing vs contract validation are separate: only a
/// transport error / truncated header or body yields `NoCompleteResponse`; a complete HTTP
/// response is always validated (a complete 200 with invalid schema is an invalid response, not
/// "no response"), so it can never silently fall into the all-or-nothing branch.
fn classify_start_response(card_id: &str, result: std::io::Result<Vec<u8>>) -> StartResponse {
    let Ok(bytes) = result else {
        return StartResponse::NoCompleteResponse;
    };
    if bytes.is_empty() {
        return StartResponse::NoCompleteResponse;
    }
    let Some(split) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return StartResponse::NoCompleteResponse;
    };
    let head = match std::str::from_utf8(&bytes[..split]) {
        Ok(text) => text,
        Err(_) => {
            return StartResponse::InvalidCompleteResponse(
                "response head is not valid UTF-8".to_string(),
            )
        }
    };
    let mut lines = head.split("\r\n");
    let Some(status_line) = lines.next() else {
        return StartResponse::InvalidCompleteResponse("missing status line".to_string());
    };
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let status = match status_parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
    {
        Some(value) if version.starts_with("HTTP/") => value,
        _ => {
            return StartResponse::InvalidCompleteResponse(format!(
                "malformed status line {status_line:?}"
            ))
        }
    };
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return StartResponse::InvalidCompleteResponse(format!(
                "malformed response header {line:?}"
            ));
        };
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return StartResponse::InvalidCompleteResponse(
                    "duplicate content-length header".to_string(),
                );
            }
            match value.trim().parse::<usize>() {
                Ok(length) => content_length = Some(length),
                Err(_) => {
                    return StartResponse::InvalidCompleteResponse(format!(
                        "invalid content-length {value:?}"
                    ))
                }
            }
        }
    }
    let raw_body = &bytes[split + 4..];
    let body_bytes = match content_length {
        Some(length) if raw_body.len() < length => return StartResponse::NoCompleteResponse,
        Some(length) => &raw_body[..length],
        None => raw_body,
    };
    if status != 200 {
        return StartResponse::CompleteNon200(status);
    }
    match parse_start_ack(card_id, body_bytes) {
        Ok(ack) => StartResponse::Complete200(ack),
        Err(reason) => {
            StartResponse::InvalidCompleteResponse(format!("HTTP 200 schema invalid: {reason}"))
        }
    }
}

fn send_sigkill_direct(pid: u32) -> Result<(), String> {
    let pid =
        rustix::process::Pid::from_raw(pid as i32).ok_or_else(|| format!("invalid pid {pid}"))?;
    rustix::process::kill_process(pid, rustix::process::Signal::KILL)
        .map_err(|error| format!("kill failed: {error}"))
}

#[derive(Debug, Default)]
struct ObserverStats {
    polls_ok: u64,
    parse_failures: u64,
    transport_errors: u64,
    non_200_responses: u64,
}

#[test]
fn real_binary_sigkill_recovery_invariants_cycles() {
    let dir = TestDir::new("real-sigkill");
    let state = dir.state();
    seed_users(&state);
    let fixed_seed: u64 = 0x05ee_d202_6120_6172;
    println!("R172_SIGKILL_SEED=0x{fixed_seed:016x}");
    let mut rng = fixed_seed;
    let mut all_cards: Vec<String> = Vec::new();
    for cycle in 0..3usize {
        let mut daemon = Daemon::start(&state);
        let addr = daemon.addr;
        let url = daemon.url.clone();
        let op1 = pat_for(addr, OP1_USER, OPERATOR_PASSWORD);
        let web = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
        assert_eq!(web.status, 200);
        let mut sse = SseClient::open(addr, &[("Cookie", web.cookie.as_str())]);
        sse.assert_sse_headers();
        let admin_key_hex_log = daemon.admin_key_hex();
        let daemon_pid = daemon.pid();

        let mut batch_cards = Vec::new();
        if cycle == 0 {
            // Real TTY input via script (macOS/Linux; fail clearly if script is unavailable).
            let tty_token_file = dir.path.join("tty-cycle.pat");
            let tty_output = run_script_login(&url, OP1_USER, OPERATOR_PASSWORD, &tty_token_file);
            if !tty_output.status.success() {
                panic!(
                    "TTY script smoke failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
                    tty_output.status,
                    String::from_utf8_lossy(&tty_output.stdout),
                    String::from_utf8_lossy(&tty_output.stderr)
                );
            }
            let tty_pat = fs::read_to_string(&tty_token_file).unwrap();
            assert!(patrol_auth::is_valid_pat(tty_pat.trim()));
            let tty_file_text = tty_token_file.to_string_lossy().to_string();
            let added = run_cli_bin(&[
                "add",
                "--url",
                &url,
                "--token-file",
                &tty_file_text,
                "--repo",
                "repo",
                "--key",
                "TTYLOAD",
                "--title",
                "T",
                "--request-id",
                "cycle0-tty-add",
            ]);
            assert!(
                added.status.success(),
                "{}",
                String::from_utf8_lossy(&added.stderr)
            );
            let card = serde_json::from_slice::<serde_json::Value>(&added.stdout).unwrap()["card"]
                ["id"]
                .as_str()
                .unwrap()
                .to_string();
            all_cards.push(card.clone());
            batch_cards.push(card);
        }

        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let n_cards = 16 + ((rng >> 33) as usize % 5);
        for index in 0..n_cards {
            let key = format!("R{cycle}C{index}");
            let card = add_card(addr, &op1, &format!("cycle{cycle}-add-{index}"), &key);
            all_cards.push(card.clone());
            batch_cards.push(card);
        }

        // Launch starts from a few client threads under load; observer threads poll HTTP for a
        // worker-claimed execution and SIGKILL as soon as one is observed. This is a best-effort
        // observation to exercise stale-claim recovery under load, not a deterministic proof (the
        // deterministic checkpoint proof is the EngineCore matrix); observation is logged, not
        // asserted, because fast workers may settle between polls.
        let start_gate = Arc::new(AtomicBool::new(false));
        let mut start_threads = Vec::new();
        let worker_count = 4usize.min(batch_cards.len());
        for worker in 0..worker_count {
            let cards: Vec<String> = batch_cards
                .iter()
                .enumerate()
                .filter(|(index, _)| index % worker_count == worker)
                .map(|(_, card)| card.clone())
                .collect();
            let gate = Arc::clone(&start_gate);
            let pat = op1.clone();
            start_threads.push(std::thread::spawn(move || {
                let host = format!("127.0.0.1:{}", addr.port());
                while !gate.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                let mut results = Vec::with_capacity(cards.len());
                for card in cards {
                    let request_id = format!("cycle{cycle}-start-{card}");
                    let body = format!(r#"{{"request_id":"{request_id}","expected_version":0}}"#);
                    let raw = build_raw_request(
                        "POST",
                        &format!("/api/cards/{card}/start"),
                        Some(&host),
                        &[
                            ("Authorization", &format!("Bearer {pat}")),
                            ("Content-Type", "application/json"),
                        ],
                        Some(&body),
                    );
                    let response = classify_start_response(&card, raw_http(addr, &raw));
                    results.push(StartRecord {
                        card_id: card,
                        request_id,
                        response,
                    });
                }
                results
            }));
        }
        let inflight_pat = op1.clone();
        let inflight_req = format!("cycle{cycle}-inflight-add");
        let inflight_key = format!("R{cycle}INFLIGHT");
        let inflight_body = format!(
            r#"{{"request_id":"{inflight_req}","repo":"repo","key":"{inflight_key}","title":"T"}}"#
        );
        let inflight = std::thread::spawn(move || {
            let host = format!("127.0.0.1:{}", addr.port());
            let raw = build_raw_request(
                "POST",
                "/api/cards",
                Some(&host),
                &[
                    ("Authorization", &format!("Bearer {inflight_pat}")),
                    ("Content-Type", "application/json"),
                ],
                Some(&inflight_body),
            );
            raw_http(addr, &raw)
        });
        let stop_observers = Arc::new(AtomicBool::new(false));
        let observed_active_flag = Arc::new(AtomicBool::new(false));
        let kill_result_slot = Arc::new(Mutex::new(None::<Result<(), String>>));
        let mut observer_threads = Vec::new();
        let observer_count = 2usize.min(batch_cards.len());
        for worker in 0..observer_count {
            let cards: Vec<String> = batch_cards
                .iter()
                .enumerate()
                .filter(|(index, _)| index % observer_count == worker)
                .map(|(_, card)| card.clone())
                .collect();
            let stop = Arc::clone(&stop_observers);
            let observed = Arc::clone(&observed_active_flag);
            let kill_result_slot = Arc::clone(&kill_result_slot);
            let pat = op1.clone();
            observer_threads.push(std::thread::spawn(move || {
                let host = format!("127.0.0.1:{}", addr.port());
                let kill_target = daemon_pid;
                let mut stats = ObserverStats::default();
                while !stop.load(Ordering::Relaxed) {
                    for card in &cards {
                        if stop.load(Ordering::Relaxed) {
                            return stats;
                        }
                        let raw = build_raw_request(
                            "GET",
                            &format!("/api/cards/{card}"),
                            Some(&host),
                            &[
                                ("Authorization", &format!("Bearer {pat}")),
                                ("Content-Type", "application/json"),
                            ],
                            None,
                        );
                        let bytes = match raw_http(addr, &raw) {
                            Ok(bytes) => bytes,
                            Err(_) => {
                                stats.transport_errors += 1;
                                continue;
                            }
                        };
                        let Some(split) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
                        else {
                            stats.parse_failures += 1;
                            continue;
                        };
                        let head = String::from_utf8_lossy(&bytes[..split]);
                        let status: Option<u16> = head
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .and_then(|value| value.parse().ok());
                        let Some(status) = status else {
                            stats.parse_failures += 1;
                            continue;
                        };
                        if status != 200 {
                            stats.non_200_responses += 1;
                            continue;
                        }
                        let json: serde_json::Value =
                            match serde_json::from_slice(&bytes[split + 4..]) {
                                Ok(json) => json,
                                Err(_) => {
                                    stats.parse_failures += 1;
                                    continue;
                                }
                            };
                        stats.polls_ok += 1;
                        let running = json
                            .get("card")
                            .and_then(|card| card.get("state"))
                            .and_then(serde_json::Value::as_str)
                            == Some("running");
                        let active = json
                            .get("executions")
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|execs| {
                                execs.iter().any(|exec| {
                                    matches!(
                                        exec.get("state").and_then(serde_json::Value::as_str),
                                        Some(
                                            "creating" | "provisioning" | "running" | "collecting"
                                        )
                                    )
                                })
                            });
                        if running && active {
                            if !observed.swap(true, Ordering::SeqCst) {
                                let result = send_sigkill_direct(kill_target);
                                *kill_result_slot.lock().unwrap() = Some(result);
                                stop.store(true, Ordering::SeqCst);
                            }
                            return stats;
                        }
                    }
                    std::thread::yield_now();
                }
                stats
            }));
        }
        start_gate.store(true, Ordering::SeqCst);
        let observe_deadline = Instant::now() + Duration::from_secs(5);
        while !observed_active_flag.load(Ordering::SeqCst) && Instant::now() < observe_deadline {
            std::thread::yield_now();
        }
        let observed_active = observed_active_flag.load(Ordering::SeqCst);
        println!("R172_SIGKILL_OBSERVED_ACTIVE={observed_active} cycle={cycle}");
        stop_observers.store(true, Ordering::SeqCst);
        let status = daemon.terminate_kill();
        assert!(!status.success(), "SIGKILL child must not exit cleanly");
        #[cfg(unix)]
        assert!(
            status.code().is_none(),
            "expected signal termination: {status:?}"
        );
        let kill_log = daemon.log();
        assert!(
            !kill_log.is_empty() && kill_log.contains("patrol-server listening on"),
            "SIGKILL cycle {cycle}: captured server log is empty/missing real output"
        );
        assert!(!kill_log.contains(&op1));
        assert!(!kill_log.contains(OPERATOR_PASSWORD));
        assert!(!kill_log.contains(&admin_key_hex_log));
        let mut observer_stats = ObserverStats::default();
        for handle in observer_threads {
            let stats = handle.join().expect("observer thread must not panic");
            observer_stats.polls_ok += stats.polls_ok;
            observer_stats.parse_failures += stats.parse_failures;
            observer_stats.transport_errors += stats.transport_errors;
            observer_stats.non_200_responses += stats.non_200_responses;
        }
        let kill_result_text = match kill_result_slot.lock().unwrap().take() {
            Some(Ok(())) => "ok".to_string(),
            Some(Err(error)) => format!("error: {error}"),
            None => "not_sent".to_string(),
        };
        println!(
            "R172_SIGKILL_OBSERVER_STATS cycle={cycle} observed_active={observed_active} polls_ok={} parse_failures={} transport_errors={} non_200={} kill_result={kill_result_text}",
            observer_stats.polls_ok,
            observer_stats.parse_failures,
            observer_stats.transport_errors,
            observer_stats.non_200_responses
        );
        let mut start_records: std::collections::BTreeMap<String, StartRecord> =
            std::collections::BTreeMap::new();
        for handle in start_threads {
            for record in handle.join().expect("start thread must not panic") {
                assert!(
                    start_records
                        .insert(record.card_id.clone(), record)
                        .is_none(),
                    "duplicate start record"
                );
            }
        }
        assert_eq!(
            start_records.len(),
            batch_cards.len(),
            "cycle {cycle}: every batch card must have a start record"
        );
        for card in &batch_cards {
            assert!(
                start_records.contains_key(card),
                "cycle {cycle}: missing start record for {card}"
            );
        }
        let mut start_ack_count = 0usize;
        let mut start_non200_count = 0usize;
        let mut start_no_response_count = 0usize;
        let mut start_invalid = Vec::new();
        for record in start_records.values() {
            match &record.response {
                StartResponse::Complete200(_) => start_ack_count += 1,
                StartResponse::CompleteNon200(_) => start_non200_count += 1,
                StartResponse::NoCompleteResponse => start_no_response_count += 1,
                StartResponse::InvalidCompleteResponse(reason) => start_invalid.push(format!(
                    "start {} (card {}): {reason}",
                    record.request_id, record.card_id
                )),
            }
        }
        assert!(
            start_invalid.is_empty(),
            "cycle {cycle}: complete HTTP response failed schema/contract validation: {start_invalid:#?}"
        );
        println!(
            "R172_SIGKILL_START_RESPONSES acks={start_ack_count}/{} non200={start_non200_count} no_response={start_no_response_count} cycle={cycle}",
            start_records.len()
        );
        let inflight_result = inflight.join().unwrap();
        let mut inflight_200_card: Option<String> = None;
        let mut inflight_503 = false;
        match inflight_result {
            Ok(bytes) => {
                if let Some(split) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&bytes[..split]);
                    let status: u16 = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    assert!(
                        status == 200 || status == 503,
                        "unexpected in-flight status {status} head={head}"
                    );
                    if status == 200 {
                        let body = &bytes[split + 4..];
                        let json: serde_json::Value = serde_json::from_slice(body)
                            .unwrap_or_else(|e| panic!("in-flight 200 body invalid JSON: {e}"));
                        let card_id = json["card"]["id"]
                            .as_str()
                            .expect("in-flight 200 card id")
                            .to_string();
                        all_cards.push(card_id.clone());
                        inflight_200_card = Some(card_id);
                    } else {
                        inflight_503 = true;
                    }
                }
            }
            Err(_) => {
                // Connection may close while request is in flight; persisted state is checked.
            }
        }
        assert!(
            sse.wait_eof(Duration::from_secs(3)),
            "SIGKILL must close open SSE connection"
        );

        // Reopen same state dir; second daemon refused; wait every started card to settle.
        let mut recovered_daemon = Daemon::start(&state);
        let (second_status, second_stderr) = run_server_expect_fail(&state);
        assert!(!second_status.success(), "second daemon must be refused");
        assert!(
            second_stderr.to_lowercase().contains("lock")
                || second_stderr.to_lowercase().contains("locked"),
            "second daemon rejection should mention lock: {second_stderr}"
        );
        let recovered_addr = recovered_daemon.addr;
        let recovered_op1 = pat_for(recovered_addr, OP1_USER, OPERATOR_PASSWORD);
        let settle_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let mut all_settled = true;
            for card in &all_cards {
                let show = get_json(
                    recovered_addr,
                    &recovered_op1,
                    &format!("/api/cards/{card}"),
                );
                if show.status != 200 {
                    all_settled = false;
                    break;
                }
                let json = show.json();
                let state_text = json["card"]["state"].as_str().unwrap_or("");
                if state_text == "backlog" {
                    assert_eq!(json["card"]["version"], 0);
                    continue;
                }
                if state_text == "awaiting-approval" {
                    let terminal = json["executions"].as_array().is_some_and(|execs| {
                        execs.iter().all(|exec| {
                            matches!(
                                exec["state"].as_str(),
                                Some("accepted" | "failed" | "cancelled")
                            )
                        })
                    });
                    if terminal {
                        continue;
                    }
                }
                all_settled = false;
                break;
            }
            if all_settled {
                break;
            }
            assert!(
                Instant::now() < settle_deadline,
                "cycle {cycle}: cards did not settle after recovery (no orphan running execution)"
            );
            std::thread::yield_now();
        }
        assert_no_tmp_residuals_public(&state);
        drop(sse);
        let clean_status = recovered_daemon.terminate_graceful();
        assert!(clean_status.success());
        let recovered_log = recovered_daemon.log();
        assert!(
            !recovered_log.is_empty() && recovered_log.contains("patrol-server listening on"),
            "recovered daemon log must contain real server output"
        );
        assert!(!recovered_log.contains(&recovered_op1));
        assert!(!recovered_log.contains(OPERATOR_PASSWORD));

        let store = Store::open(PatrolStoreConfig::new(&state), now_ms()).unwrap();
        let view = store.read_view().unwrap();
        let cards = view.cards_by_repo("repo").unwrap();
        let mut accepted = 0usize;
        let mut seen_cards = std::collections::BTreeSet::new();
        for card in &cards {
            assert!(seen_cards.insert(card.id.clone()), "duplicate card id");
            let execs = view.executions_by_card(&card.id).unwrap();
            if card.key.starts_with('R') || card.key == "TTYLOAD" {
                if card.state == CardState::Backlog {
                    assert_eq!(card.version, 0);
                    assert!(execs.is_empty());
                    continue;
                }
                assert_eq!(card.state, CardState::AwaitingApproval, "card {}", card.id);
                assert_eq!(card.version, 2, "card {}", card.id);
                assert_eq!(execs.len(), 1, "card {}", card.id);
                assert_eq!(execs[0].state, ExecState::Accepted);
                let outbox = view
                    .outbox_by_dispatch_key(&execs[0].dispatch_key)
                    .unwrap()
                    .unwrap();
                assert_eq!(outbox.status, OutboxStatus::Done);
                let witness_path = state
                    .join("fake-effects")
                    .join(patrol_store::sha256_hex(execs[0].dispatch_key.as_bytes()));
                let meta = fs::symlink_metadata(&witness_path).expect("final witness exists");
                assert!(meta.is_file(), "final witness must be a regular file");
                accepted += 1;
            }
        }
        let witness_entries: Vec<String> = fs::read_dir(state.join("fake-effects"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            witness_entries
                .iter()
                .all(|name| !name.starts_with(".tmp-")),
            "no residual witness temp: {witness_entries:?}"
        );
        assert_eq!(
            witness_entries.len(),
            accepted,
            "witness <=1 per accepted effect (unique count)"
        );
        assert_eq!(
            accepted,
            cards
                .iter()
                .filter(|c| c.state == CardState::AwaitingApproval)
                .count()
        );
        assert!(cards
            .iter()
            .all(|card| card.state == CardState::Backlog
                || card.state == CardState::AwaitingApproval));
        let requests = view.requests_by_actor("u-op1").unwrap();
        for request in &requests {
            if let Some(card_id) = &request.card_id {
                assert!(
                    view.card_by_id(card_id).unwrap().is_some(),
                    "request card must exist after crash/recovery"
                );
            }
        }
        // Every start is checked against its observed response: a complete HTTP 200 must be
        // backed by persisted request result, linked execution, settlement and valid witness;
        // a complete non-200 must not persist anything; only transport-truncated/absent responses
        // use the DB all-or-nothing branch. Complete responses with invalid schema already failed
        // before recovery.
        let witness_check = EffectWitness::new(&state, dir.uid());
        for start_card in &batch_cards {
            let record = start_records
                .get(start_card)
                .expect("start record must exist for every batch card");
            let card = view
                .card_by_id(start_card)
                .unwrap()
                .unwrap_or_else(|| panic!("cycle {cycle}: start card {start_card} missing"));
            let execs = view.executions_by_card(start_card).unwrap();
            let request = view
                .request_by_actor_request("u-op1", &record.request_id)
                .unwrap();
            match &record.response {
                StartResponse::Complete200(ack) => {
                    let request = request.unwrap_or_else(|| {
                        panic!(
                            "cycle {cycle}: complete HTTP 200 start {} for card {} has no persisted request row",
                            record.request_id, start_card
                        )
                    });
                    assert_eq!(request.card_id.as_deref(), Some(start_card.as_str()));
                    assert_eq!(request.action, "card.start");
                    assert_eq!(request.expected_version, Some(0));
                    assert_eq!(request.status, "done");
                    assert_eq!(
                        request.result.as_deref(),
                        Some(ack.response_body.as_str()),
                        "cycle {cycle}: persisted request result differs from HTTP 200 start body for {start_card}"
                    );
                    assert_eq!(ack.card_id, *start_card);
                    assert_ne!(
                        card.state,
                        CardState::Backlog,
                        "cycle {cycle}: complete HTTP 200 start {} cannot remain backlog v0",
                        record.request_id
                    );
                    assert_eq!(card.state, CardState::AwaitingApproval);
                    assert_eq!(card.version, 2);
                    assert_eq!(ack.card_version, 1);
                    assert_eq!(ack.card_state, "running");
                    assert_eq!(
                        execs.len(),
                        1,
                        "cycle {cycle}: one execution for {start_card}"
                    );
                    assert_eq!(execs[0].id, ack.execution_id);
                    assert_eq!(execs[0].card_id, *start_card);
                    assert_eq!(execs[0].dispatch_key, ack.dispatch_key);
                    assert_eq!(execs[0].state, ExecState::Accepted);
                    let outbox = view
                        .outbox_by_dispatch_key(&ack.dispatch_key)
                        .unwrap()
                        .unwrap_or_else(|| {
                            panic!(
                                "cycle {cycle}: HTTP 200 start outbox missing for {start_card}"
                            )
                        });
                    assert_eq!(outbox.status, OutboxStatus::Done);
                    match witness_check.classify(&ack.dispatch_key) {
                        WitnessState::Valid(record) => {
                            assert_eq!(record.dispatch_key, ack.dispatch_key);
                            assert_eq!(record.execution_id, ack.execution_id);
                        }
                        _ => panic!(
                            "cycle {cycle}: HTTP 200 start witness not valid for {start_card}"
                        ),
                    }
                }
                StartResponse::CompleteNon200(status) => {
                    assert!(
                        request.is_none(),
                        "cycle {cycle}: complete HTTP {status} start {} must not persist request",
                        record.request_id
                    );
                    assert_eq!(
                        card.state,
                        CardState::Backlog,
                        "cycle {cycle}: complete HTTP {status} start {} must not persist card",
                        record.request_id
                    );
                    assert_eq!(card.version, 0);
                    assert!(
                        execs.is_empty(),
                        "cycle {cycle}: complete HTTP {status} start {} must not persist execution",
                        record.request_id
                    );
                }
                StartResponse::NoCompleteResponse => match (&request, card.state, card.version, execs.len()) {
                    (None, CardState::Backlog, 0, 0) => {}
                    (Some(request), CardState::AwaitingApproval, 2, 1) => {
                        assert_eq!(request.card_id.as_deref(), Some(start_card.as_str()));
                        assert_eq!(request.action, "card.start");
                        assert_eq!(request.expected_version, Some(0));
                        assert_eq!(request.status, "done");
                        assert_eq!(execs[0].card_id, *start_card);
                        assert_eq!(execs[0].state, ExecState::Accepted);
                        let outbox = view
                            .outbox_by_dispatch_key(&execs[0].dispatch_key)
                            .unwrap()
                            .unwrap_or_else(|| {
                                panic!(
                                    "cycle {cycle}: unacknowledged committed start has no outbox for {start_card}"
                                )
                            });
                        assert_eq!(outbox.status, OutboxStatus::Done);
                        match witness_check.classify(&execs[0].dispatch_key) {
                            WitnessState::Valid(record) => {
                                assert_eq!(record.dispatch_key, execs[0].dispatch_key);
                                assert_eq!(record.execution_id, execs[0].id);
                            }
                            _ => panic!(
                                "cycle {cycle}: unacknowledged committed start witness not valid for {start_card}"
                            ),
                        }
                    }
                    other => panic!(
                        "cycle {cycle}: start {} without complete response must be all-or-nothing in DB, got request={:?} card_state={:?} version={} execs={}",
                        record.request_id,
                        other.0.as_ref().map(|r| r.request_id.clone()),
                        other.1,
                        other.2,
                        other.3
                    ),
                },
                StartResponse::InvalidCompleteResponse(reason) => {
                    panic!("cycle {cycle}: invalid complete start response: {reason}")
                }
            }
        }
        let inflight_request = view
            .request_by_actor_request("u-op1", &format!("cycle{cycle}-inflight-add"))
            .unwrap();
        let inflight_card = view
            .card_by_repo_key("repo", &format!("R{cycle}INFLIGHT"))
            .unwrap();
        assert_eq!(
            inflight_request.is_some(),
            inflight_card.is_some(),
            "cycle {cycle}: in-flight add must be all-or-nothing in persisted state"
        );
        if let Some(response_card_id) = &inflight_200_card {
            let request = inflight_request
                .as_ref()
                .expect("HTTP 200 in-flight add must persist request row");
            assert_eq!(request.request_id, format!("cycle{cycle}-inflight-add"));
            let card = inflight_card
                .as_ref()
                .expect("HTTP 200 in-flight add must persist card");
            assert_eq!(&card.id, response_card_id);
            assert_eq!(card.state, CardState::Backlog);
            assert_eq!(card.version, 0);
        }
        if inflight_503 {
            assert!(
                inflight_request.is_none() && inflight_card.is_none(),
                "cycle {cycle}: HTTP 503 in-flight add must not persist request/card"
            );
        }
        drop(view);
        drop(store);
    }
}

// ---------------- Zero secret-canary scanner + scenario ----------------

fn base64_encode(bytes: &[u8], url: bool, pad: bool) -> String {
    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url { URL_SAFE } else { STANDARD };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3f) as usize] as char);
        out.push(table[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn percent_encode_all(bytes: &[u8], upper: bool) -> String {
    let mut out = String::new();
    for byte in bytes {
        if upper {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push_str(&format!("%{byte:02x}"));
        }
    }
    out
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let key_option = format!("hexkey:{}", hex_encode(key));
    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-mac", "HMAC", "-macopt", &key_option])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl is required for HMAC canary scan (present in CI/macOS)");
    child.stdin.take().unwrap().write_all(data).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl hmac failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .last()
        .filter(|token| token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| panic!("unexpected openssl output: {text}"))
        .to_ascii_lowercase()
}

#[derive(Clone)]
struct Canary {
    name: &'static str,
    variants: Vec<(&'static str, Vec<u8>)>,
    token_hash_exception: bool,
}

fn build_canary(
    name: &'static str,
    raw: Vec<u8>,
    hmac_key: &[u8],
    allow_token_hash: bool,
    extra: &[(&'static str, Vec<u8>)],
) -> Canary {
    let mut variants: Vec<(&'static str, Vec<u8>)> = Vec::new();
    let mut push = |label: &'static str, bytes: Vec<u8>| {
        if !bytes.is_empty() && !variants.iter().any(|(_, existing)| existing == &bytes) {
            variants.push((label, bytes));
        }
    };
    push("raw", raw.clone());
    let hex = hex_encode(&raw);
    push("hex_lower", hex.as_bytes().to_vec());
    push("hex_upper", hex.to_ascii_uppercase().into_bytes());
    push("base64", base64_encode(&raw, false, true).into_bytes());
    push(
        "base64_unpadded",
        base64_encode(&raw, false, false).into_bytes(),
    );
    push("base64url", base64_encode(&raw, true, true).into_bytes());
    push(
        "base64url_unpadded",
        base64_encode(&raw, true, false).into_bytes(),
    );
    push("percent_upper", percent_encode_all(&raw, true).into_bytes());
    push(
        "percent_lower",
        percent_encode_all(&raw, false).into_bytes(),
    );
    let sha = patrol_store::sha256_hex(&raw);
    push("sha256_lower", sha.as_bytes().to_vec());
    push("sha256_upper", sha.to_ascii_uppercase().into_bytes());
    let hmac = hmac_sha256_hex(hmac_key, &raw);
    push("hmac_lower", hmac.as_bytes().to_vec());
    push("hmac_upper", hmac.to_ascii_uppercase().into_bytes());
    for (label, bytes) in extra {
        push(label, bytes.clone());
    }
    Canary {
        name,
        variants,
        token_hash_exception: allow_token_hash,
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[must_use]
fn scan_variants(
    label: &str,
    bytes: &[u8],
    canaries: &[Canary],
    skip: impl Fn(&Canary, &str) -> bool,
) -> Vec<String> {
    let mut hits = Vec::new();
    for canary in canaries {
        for (kind, variant) in &canary.variants {
            if skip(canary, kind) {
                continue;
            }
            if contains_bytes(bytes, variant) {
                hits.push(format!(
                    "{label}: canary {} leaked as {kind} ({} bytes)",
                    canary.name,
                    variant.len()
                ));
            }
        }
    }
    hits
}

#[must_use]
fn scan_bytes(
    label: &str,
    bytes: &[u8],
    canaries: &[Canary],
    allow_variant: Option<(&str, &str)>,
) -> Vec<String> {
    scan_variants(label, bytes, canaries, |canary, kind| {
        allow_variant == Some((canary.name, kind))
    })
}

/// Raw DB/WAL/SHM bytes legitimately contain the design-authorized `tokens.token_hash` /
/// `sessions.session_hash` values (SHA-256 lower of PAT/session), which cannot be attributed to
/// a column while scanning raw pages. Skip ONLY that variant for those canaries here; the same
/// sha256 is scanned for every other surface and every other logical table/field (including
/// outbox) with per-column/record exceptions in the logical scan below.
#[must_use]
fn scan_raw_db_bytes(label: &str, bytes: &[u8], canaries: &[Canary]) -> Vec<String> {
    scan_variants(label, bytes, canaries, |canary, kind| {
        canary.token_hash_exception && kind == "sha256_lower"
    })
}

fn assert_bytes_clean(label: &str, bytes: &[u8], canaries: &[Canary]) {
    let hits = scan_bytes(label, bytes, canaries, None);
    assert!(hits.is_empty(), "{hits:#?}");
}

fn assert_raw_db_clean(label: &str, bytes: &[u8], canaries: &[Canary]) {
    let hits = scan_raw_db_bytes(label, bytes, canaries);
    assert!(hits.is_empty(), "{hits:#?}");
}

fn assert_text_clean(label: &str, text: &str, canaries: &[Canary]) {
    assert_bytes_clean(label, text.as_bytes(), canaries);
}

fn assert_text_fields_clean<'a>(
    table: &str,
    id: &str,
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
    canaries: &[Canary],
) {
    for (field, value) in fields {
        assert_text_clean(&format!("{table}.{field}[{id}]"), value, canaries);
    }
}

/// Read and scan live/post-stop DB/WAL/SHM raw files. The DB file is mandatory and every read
/// error other than an absent WAL/SHM sidecar is propagated.
fn scan_raw_state_files(label: &str, state: &Path, canaries: &[Canary]) -> usize {
    let db_path = state.join("patrol.db");
    let db_bytes = fs::read(&db_path)
        .unwrap_or_else(|error| panic!("{label}: read {} failed: {error}", db_path.display()));
    assert!(!db_bytes.is_empty(), "{label}: patrol.db must be non-empty");
    assert_raw_db_clean(&format!("{label}.patrol.db"), &db_bytes, canaries);
    let mut scanned = 1usize;
    for name in ["patrol.db-wal", "patrol.db-shm"] {
        let path = state.join(name);
        match fs::read(&path) {
            Ok(bytes) => {
                assert_raw_db_clean(&format!("{label}.{name}"), &bytes, canaries);
                scanned += 1;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("{label}: read {} failed: {error}", path.display()),
        }
    }
    scanned
}

/// Scan every regular file in fake-effects; require at least one witness file and propagate all
/// directory/read errors.
fn scan_fake_effects_raw(label: &str, state: &Path, canaries: &[Canary]) -> usize {
    let dir = state.join("fake-effects");
    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{label}: read_dir {} failed: {error}", dir.display()));
    let mut files = 0usize;
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{label}: read_dir entry failed: {error}"));
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|error| panic!("{label}: metadata {} failed: {error}", path.display()));
        if meta.is_file() {
            let bytes = fs::read(&path)
                .unwrap_or_else(|error| panic!("{label}: read {} failed: {error}", path.display()));
            assert_bytes_clean(
                &format!(
                    "{label}.fake-effects[{}]",
                    entry.file_name().to_string_lossy()
                ),
                &bytes,
                canaries,
            );
            files += 1;
        }
    }
    assert!(
        files > 0,
        "{label}: fake-effects must contain at least one witness file"
    );
    files
}

fn wait_for_witness_file(state: &Path, timeout: Duration) {
    let dir = state.join("fake-effects");
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(entries) = fs::read_dir(&dir) {
            let ready = entries.flatten().any(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".tmp-") {
                    return false;
                }
                match fs::symlink_metadata(entry.path()) {
                    Ok(meta) => meta.file_type().is_file() && meta.len() > 0,
                    Err(_) => false,
                }
            });
            if ready {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "expected at least one regular non-empty fake-effects witness before stop"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn sqlite_scalar(db: &Path, sql: &str) -> String {
    let output = Command::new("sqlite3")
        .args(["-batch", "-noheader"])
        .arg(db)
        .arg(sql)
        .output()
        .expect("sqlite3 CLI is required for logical table coverage checks");
    assert!(
        output.status.success(),
        "sqlite3 failed for {sql:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}
fn assert_bytes_clean_allow_variant(
    label: &str,
    bytes: &[u8],
    canaries: &[Canary],
    allow: (&str, &str),
) {
    let mut hits = Vec::new();
    for canary in canaries {
        for (kind, variant) in &canary.variants {
            if canary.name == allow.0 && *kind == allow.1 {
                continue;
            }
            if contains_bytes(bytes, variant) {
                hits.push(format!("{label}: leaked {} {kind}", canary.name));
            }
        }
    }
    assert!(hits.is_empty(), "{hits:#?}");
}

fn scan_json_value(
    label: &str,
    path: &str,
    value: &serde_json::Value,
    canaries: &[Canary],
    allowed: &[(&str, &str)],
) -> Vec<String> {
    if let Some((_, expected)) = allowed.iter().find(|(field, _)| *field == path) {
        if value.as_str() == Some(*expected) {
            return Vec::new();
        }
    }
    match value {
        serde_json::Value::String(text) => {
            scan_bytes(&format!("{label}.{path}"), text.as_bytes(), canaries, None)
        }
        serde_json::Value::Object(map) => {
            let mut hits = Vec::new();
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                hits.extend(scan_json_value(
                    label,
                    &child_path,
                    child,
                    canaries,
                    allowed,
                ));
                hits.extend(scan_bytes(
                    &format!("{label}.{child_path}.key"),
                    key.as_bytes(),
                    canaries,
                    None,
                ));
            }
            hits
        }
        serde_json::Value::Array(items) => {
            let mut hits = Vec::new();
            for child in items {
                hits.extend(scan_json_value(label, path, child, canaries, allowed));
            }
            hits
        }
        _ => Vec::new(),
    }
}

fn scan_http_response(
    label: &str,
    response: &HttpResponse,
    canaries: &[Canary],
    allowed_fields: &[(&str, &str)],
    allowed_cookie: Option<(&str, &str)>,
) {
    let mut hits = Vec::new();
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            if let Some((canary_name, raw_session)) = allowed_cookie {
                let occurrences = value.matches(raw_session).count();
                assert_eq!(
                    occurrences, 1,
                    "{label}: Set-Cookie must contain the expected session token exactly once"
                );
                hits.extend(scan_bytes(
                    &format!("{label}.header.set-cookie"),
                    value.as_bytes(),
                    canaries,
                    Some((canary_name, "raw")),
                ));
                continue;
            }
        }
        hits.extend(scan_bytes(
            &format!("{label}.header.{name}"),
            value.as_bytes(),
            canaries,
            None,
        ));
    }
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&response.body) {
        for (field, expected) in allowed_fields {
            assert_eq!(
                json.get(*field).and_then(|value| value.as_str()),
                Some(*expected),
                "{label}: expected allowed response field {field} missing/not equal"
            );
        }
        hits.extend(scan_json_value(label, "", &json, canaries, allowed_fields));
    } else {
        hits.extend(scan_bytes(
            &format!("{label}.body"),
            &response.body,
            canaries,
            None,
        ));
    }
    assert!(hits.is_empty(), "{hits:#?}");
}

fn scan_cli_output(label: &str, output: &std::process::Output, canaries: &[Canary]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_text_clean(&format!("{label}.stderr"), &stderr, canaries);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_text_clean(&format!("{label}.stdout"), &stdout, canaries);
}

fn scan_cli_lib_output(label: &str, out: &str, err: &str, canaries: &[Canary]) {
    assert_text_clean(&format!("{label}.stdout"), out, canaries);
    assert_text_clean(&format!("{label}.stderr"), err, canaries);
}

#[test]
fn canary_scanner_positive_control_fixture() {
    let dir = TestDir::new("positive-control");
    let state = dir.state();
    let now = now_ms();
    let canary_text = format!(
        "R172PositiveCanary-{}",
        patrol_auth::random_hex_bytes(12).unwrap()
    );
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let _key = patrol_auth::AdminKey::generate_in_state_dir(&state).unwrap();
    let positive_hmac_key = fs::read(state.join("admin.key")).unwrap();
    let canary = build_canary(
        "positive",
        canary_text.as_bytes().to_vec(),
        &positive_hmac_key,
        false,
        &[],
    );
    let canaries = vec![canary.clone()];
    let canary_username = canary_text.clone();
    // Real Store DB/WAL surface with the canary in a user row (not in a card title/payload).
    let store = Store::open(PatrolStoreConfig::new(&state), now).unwrap();
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let phc = patrol_auth::hash_password("positive-control-password-123").unwrap();
    store
        .write(actor, now, move |txn| {
            txn.create_first_admin(
                &AuditRecord::new("aud-pos-admin", "bootstrap.first_admin", "user", "ok"),
                patrol_store::NewFirstAdmin {
                    id: "u-pos-admin".to_string(),
                    username: "posadmin".to_string(),
                    password_hash: phc,
                },
            )?;
            txn.create_user(
                &AuditRecord::new("aud-pos-user", "user.create", "user", "ok"),
                patrol_store::NewUser {
                    id: "u-pos".to_string(),
                    username: canary_username,
                    password_hash: patrol_auth::hash_password("positive-control-password-456")
                        .unwrap(),
                    role: patrol_store::UserRole::Viewer,
                    disabled_at: None,
                },
            )
        })
        .unwrap();
    // While the Store is open, the inserted row is in the live WAL (or DB after checkpoint).
    let db_bytes = fs::read(state.join("patrol.db")).unwrap();
    let wal_path = state.join("patrol.db-wal");
    let wal_bytes = fs::read(&wal_path).unwrap_or_default();
    let db_hits = scan_bytes("positive.db", &db_bytes, &canaries, None);
    let wal_hits = scan_bytes("positive.wal", &wal_bytes, &canaries, None);
    assert!(
        !db_hits.is_empty() || !wal_hits.is_empty(),
        "canary scanner did not find planted DB/WAL canary"
    );
    drop(store);
    let db_after_drop = fs::read(state.join("patrol.db")).unwrap();
    assert!(
        !scan_bytes("positive.db.after_drop", &db_after_drop, &canaries, None).is_empty()
            || !wal_hits.is_empty(),
        "planted canary must be found in DB/WAL"
    );
    // Log file and captured stdout surfaces.
    let log_file = dir.path.join("server.log");
    fs::write(
        &log_file,
        format!("fixture log line containing {canary_text}\n"),
    )
    .unwrap();
    let log_bytes = fs::read(&log_file).unwrap();
    assert!(
        !scan_bytes("positive.log", &log_bytes, &canaries, None).is_empty(),
        "scanner missed planted log canary"
    );
    let child = Command::new("sh")
        .args(["-c", &format!("printf '%s\\n' '{canary_text}'")])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        !scan_bytes("positive.stdout", &output.stdout, &canaries, None).is_empty(),
        "scanner missed planted stdout canary"
    );
    // Real Daemon log path positive: captured log is non-empty with real server output both
    // live and after termination, and the shared streaming log capture path finds a planted
    // canary on stdout+stderr (not just a hand-written file).
    let daemon_dir = TestDir::new("positive-daemon-log");
    let daemon_state = daemon_dir.state();
    seed_users(&daemon_state);
    let mut positive_daemon = Daemon::start(&daemon_state);
    let live_log = positive_daemon.log();
    assert!(
        live_log.contains("patrol-server listening on"),
        "live daemon log must stream real server output, got {live_log:?}"
    );
    let status = positive_daemon.terminate_graceful();
    assert!(status.success());
    let finished_log = positive_daemon.log();
    assert!(
        finished_log.contains("patrol-server listening on"),
        "finished daemon log must retain real server output, got {finished_log:?}"
    );
    let mut log_probe = Command::new("sh");
    log_probe.args([
        "-c",
        &format!("printf '%s\\n' '{canary_text}'; printf '%s\\n' '{canary_text}' >&2"),
    ]);
    let (probe_status, captured_log) = capture_command_log(log_probe);
    assert!(probe_status.success());
    assert!(
        !scan_bytes(
            "positive.daemon-log-path",
            captured_log.as_bytes(),
            &canaries,
            None
        )
        .is_empty(),
        "shared daemon log capture path must detect planted stdout/stderr canary"
    );
    // Real argv surface positive: planted canary in argv text is detected by the same scanner.
    let planted_argv = format!("patrol add --token-file {canary_text}");
    assert!(
        !scan_bytes("positive.argv", planted_argv.as_bytes(), &canaries, None).is_empty(),
        "argv scanner must detect planted canary"
    );
    // Variant coverage: base64 padded/unpadded/url, percent, sha256 and HMAC representations
    // (using a raw byte sample with high-bit bytes so base64url differs from standard).
    let variant_raw = vec![0xfb, 0xff, 0x00, 0x01, 0x02];
    let variant_canary = build_canary("variant", variant_raw, &positive_hmac_key, false, &[]);
    let variant_canaries = vec![variant_canary.clone()];
    for label in [
        "raw",
        "hex_lower",
        "base64",
        "base64_unpadded",
        "base64url",
        "base64url_unpadded",
        "percent_upper",
        "sha256_lower",
        "hmac_lower",
    ] {
        let (_, variant) = variant_canary
            .variants
            .iter()
            .find(|(kind, _)| *kind == label)
            .unwrap_or_else(|| panic!("missing variant label {label}"));
        assert!(
            !scan_bytes("positive.variant", variant, &variant_canaries, None).is_empty(),
            "scanner missed variant {label}"
        );
    }
    // Raw DB scan keeps every non-authorized variant for PAT/session canaries; only their
    // sha256_lower token/session hash value is skipped in raw bytes (and still scanned by the
    // all-fields logical/full scanner with a per-column/record exception).
    let token_variant_canary = build_canary(
        "raw_db_token",
        vec![0xfa, 0xfe, 0x00, 0x11, 0x22],
        &positive_hmac_key,
        true,
        &[],
    );
    let token_variant_canaries = vec![token_variant_canary.clone()];
    for label in ["raw", "hex_lower", "base64", "base64url", "hmac_lower"] {
        let (_, variant) = token_variant_canary
            .variants
            .iter()
            .find(|(kind, _)| *kind == label)
            .unwrap_or_else(|| panic!("missing variant label {label}"));
        assert!(
            !scan_raw_db_bytes("positive.raw_db_variant", variant, &token_variant_canaries)
                .is_empty(),
            "raw DB scanner missed non-authorized variant {label}"
        );
    }
    let (_, token_sha) = token_variant_canary
        .variants
        .iter()
        .find(|(kind, _)| *kind == "sha256_lower")
        .expect("token sha256_lower variant");
    assert!(
        scan_raw_db_bytes(
            "positive.raw_db_token_sha",
            token_sha,
            &token_variant_canaries
        )
        .is_empty(),
        "raw DB token sha256 exception must skip only the authorized hash value"
    );
    assert!(
        !scan_bytes(
            "positive.logical_token_sha",
            token_sha,
            &token_variant_canaries,
            None
        )
        .is_empty(),
        "all-fields scanner must still detect token sha256_lower"
    );
    // Clean buffer produces no false positive.
    assert!(scan_bytes("clean", b"clean content without canaries", &canaries, None).is_empty());
}

#[test]
fn zero_secret_canary_matrix_with_closed_exceptions() {
    let dir = TestDir::new("zero-secret");
    let state = dir.state();
    seed_users(&state);
    let mut daemon = Daemon::start(&state);
    let addr = daemon.addr;
    let url = daemon.url.clone();
    let mut canaries: Vec<Canary> = Vec::new();
    let mut argvs: Vec<Vec<String>> = Vec::new();

    // Admin key exception: raw 32 bytes in 0600 admin.key file only.
    let admin_key_bytes = fs::read(state.join("admin.key")).unwrap();
    assert_eq!(admin_key_bytes.len(), 32);
    let admin_key_canary = build_canary(
        "admin_key",
        admin_key_bytes.clone(),
        &admin_key_bytes,
        false,
        &[],
    );
    canaries.push(admin_key_canary);
    let admin_key_hex = daemon.admin_key_hex();
    assert_eq!(admin_key_hex, hex_encode(&admin_key_bytes));

    // Admin PAT exception: raw once in CLI login response `token` field; token_file not needed.
    let admin_login = cli_login(addr, ADMIN_USER, ADMIN_PASSWORD);
    assert_eq!(admin_login.status, 200, "{}", admin_login.body_text());
    let admin_pat = admin_login.json()["token"].as_str().unwrap().to_string();
    assert!(patrol_auth::is_valid_pat(&admin_pat));
    let admin_pat_canary = build_canary(
        "admin_pat",
        admin_pat.as_bytes().to_vec(),
        &admin_key_bytes,
        true,
        &[],
    );
    canaries.push(admin_pat_canary.clone());
    scan_http_response(
        "admin_cli_login",
        &admin_login,
        &canaries,
        &[("token", &admin_pat)],
        None,
    );

    // Password canary via admin create user, failed login/malformed inputs, and login flows.
    let password_canary = format!(
        "R172CanaryPass-{}",
        patrol_auth::random_hex_bytes(12).unwrap()
    );
    let old_domain_hash = patrol_store::sha256_hex(
        format!("patrol-admin-create-user-v1\0{password_canary}").as_bytes(),
    );
    let password = build_canary(
        "password",
        password_canary.as_bytes().to_vec(),
        &admin_key_bytes,
        false,
        &[("old_domain_sha256", old_domain_hash.into_bytes())],
    );
    canaries.push(password.clone());
    let admin_create = admin_post(
        addr,
        "/api/admin/users",
        &admin_pat,
        &admin_key_hex,
        &serde_json::json!({
            "request_id": "canary-create-user",
            "username": "canaryuser",
            "role": "operator",
            "password": password_canary.as_str(),
        })
        .to_string(),
    );
    assert_eq!(admin_create.status, 200, "{}", admin_create.body_text());
    let canary_user_id = admin_create.json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    scan_http_response("admin_create_user", &admin_create, &canaries, &[], None);

    // Malformed/rejected inputs carry the password canary but must not leak it.
    let bad_login = request(
        addr,
        "POST",
        "/api/auth/login",
        &[("Origin", &format!("http://127.0.0.1:{}", addr.port()))],
        Some(
            &serde_json::json!({
                "username": "missing-canary-user",
                "password": password_canary.as_str(),
            })
            .to_string(),
        ),
    );
    assert_eq!(bad_login.status, 401, "{}", bad_login.body_text());
    scan_http_response("bad_login", &bad_login, &canaries, &[], None);
    let malformed_admin_body = admin_post(
        addr,
        "/api/admin/users",
        &admin_pat,
        &admin_key_hex,
        &format!(r#"{{"request_id":"canary-bad-json","password":"{password_canary}""#),
    );
    assert_eq!(
        malformed_admin_body.status,
        400,
        "{}",
        malformed_admin_body.body_text()
    );
    scan_http_response(
        "malformed_admin_body",
        &malformed_admin_body,
        &canaries,
        &[],
        None,
    );
    let malformed_key_canary = "R172MalformedAdminKey-4c1d2e3f-not-hex";
    let malformed_key_secret = build_canary(
        "malformed_admin_key",
        malformed_key_canary.as_bytes().to_vec(),
        &admin_key_bytes,
        false,
        &[],
    );
    canaries.push(malformed_key_secret);
    let bad_admin_key = admin_post(
        addr,
        "/api/admin/users",
        &admin_pat,
        malformed_key_canary,
        &format!(r#"{{"request_id":"canary-bad-key","password":"{password_canary}"}}"#),
    );
    assert_eq!(bad_admin_key.status, 403, "{}", bad_admin_key.body_text());
    scan_http_response("bad_admin_key", &bad_admin_key, &canaries, &[], None);

    // Web login: Set-Cookie raw session allowed once, CSRF response field allowed once.
    let port = addr.port();
    let web_login_resp = request(
        addr,
        "POST",
        "/api/auth/login",
        &[("Origin", &format!("http://127.0.0.1:{port}"))],
        Some(
            &serde_json::json!({
                "username": "canaryuser",
                "password": password_canary,
            })
            .to_string(),
        ),
    );
    assert_eq!(web_login_resp.status, 200, "{}", web_login_resp.body_text());
    let cookie_header = web_login_resp.header("set-cookie").unwrap().to_string();
    let raw_session = cookie_header
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let csrf_value = web_login_resp.json()["csrf"].as_str().unwrap().to_string();
    let host = format!("127.0.0.1:{port}");
    let expected_csrf =
        patrol_store::sha256_hex(format!("patrol-csrf-v1\0{host}\0{raw_session}").as_bytes());
    assert_eq!(
        csrf_value, expected_csrf,
        "pre-registered CSRF formula mismatch"
    );
    let session_canary = build_canary(
        "session_token",
        raw_session.as_bytes().to_vec(),
        &admin_key_bytes,
        true,
        &[],
    );
    canaries.push(session_canary.clone());
    let csrf_canary = build_canary(
        "csrf",
        csrf_value.as_bytes().to_vec(),
        &admin_key_bytes,
        false,
        &[],
    );
    canaries.push(csrf_canary);
    scan_http_response(
        "web_login",
        &web_login_resp,
        &canaries,
        &[("csrf", &csrf_value), ("csrf_token", &csrf_value)],
        Some(("session_token", &raw_session)),
    );
    let session = WebSession {
        cookie: cookie_header.split(';').next().unwrap().to_string(),
        csrf: csrf_value.clone(),
        session_id: web_login_resp.json()["session_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        status: 200,
    };

    // CLI login via real library prompt: raw PAT printed once + 0600 token file outside state.
    let token_file = dir.path.join("canary-user.pat");
    let token_file_text = token_file.to_string_lossy().to_string();
    let login_args = vec![
        "login".to_string(),
        "--url".to_string(),
        url.clone(),
        "--username".to_string(),
        "canaryuser".to_string(),
        "--token-file".to_string(),
        token_file_text.clone(),
    ];
    argvs.push(login_args.clone());
    let (result, login_out, _prompts) =
        run_cli_lib(&login_args, dir.uid(), true, &[password_canary.as_str()]);
    assert!(result.is_ok(), "CLI login failed: {result:?}");
    let raw_pat_line = login_out
        .lines()
        .find(|line| line.starts_with("patrol_pat_"))
        .expect("raw PAT line in CLI login output")
        .trim()
        .to_string();
    assert!(patrol_auth::is_valid_pat(&raw_pat_line));
    assert_eq!(
        login_out
            .lines()
            .filter(|line| line.contains(&raw_pat_line))
            .count(),
        1
    );
    for line in login_out.lines() {
        if line.trim() != raw_pat_line {
            assert_text_clean("cli_login.stdout_line", line, &canaries);
        }
    }
    assert_text_clean("cli_login.stderr", "", &canaries);
    let token_file_contents = fs::read_to_string(&token_file).unwrap();
    assert_eq!(token_file_contents, format!("{raw_pat_line}\n"));
    assert!(
        !token_file.starts_with(&state),
        "token file must be outside state dir"
    );
    let token_file_meta = fs::symlink_metadata(&token_file).unwrap();
    assert_eq!(token_file_meta.permissions().mode() & 0o777, 0o600);
    let cli_pat_canary = build_canary(
        "cli_pat",
        raw_pat_line.as_bytes().to_vec(),
        &admin_key_bytes,
        true,
        &[],
    );
    canaries.push(cli_pat_canary);
    let token_bytes = fs::read(&token_file).unwrap();
    assert_bytes_clean_allow_variant("token_file", &token_bytes, &canaries, ("cli_pat", "raw"));

    // Failed CLI login with canary password: error/output must not echo it.
    let fail_args = vec![
        "login".to_string(),
        "--url".to_string(),
        url.clone(),
        "--username".to_string(),
        "missing-canary-user".to_string(),
        "--token-file".to_string(),
        dir.path.join("never.pat").to_string_lossy().to_string(),
    ];
    argvs.push(fail_args.clone());
    let (fail_result, fail_out, _) =
        run_cli_lib(&fail_args, dir.uid(), true, &[password_canary.as_str()]);
    assert!(fail_result.is_err());
    scan_cli_lib_output(
        "cli_login_failure",
        &fail_out,
        &format!("{fail_result:?}"),
        &canaries,
    );

    // Admin token create: raw PAT once in response `token` field; replay has token null.
    let token_create_body = r#"{"request_id":"canary-token-create","label":"canary-token"}"#;
    let token_create = admin_post(
        addr,
        &format!("/api/admin/user/{canary_user_id}/tokens"),
        &admin_pat,
        &admin_key_hex,
        token_create_body,
    );
    assert_eq!(token_create.status, 200, "{}", token_create.body_text());
    let created_pat = token_create.json()["token"].as_str().unwrap().to_string();
    assert!(patrol_auth::is_valid_pat(&created_pat));
    let created_pat_canary = build_canary(
        "admin_created_pat",
        created_pat.as_bytes().to_vec(),
        &admin_key_bytes,
        true,
        &[],
    );
    canaries.push(created_pat_canary);
    scan_http_response(
        "admin_token_create",
        &token_create,
        &canaries,
        &[("token", &created_pat)],
        None,
    );
    let token_replay = admin_post(
        addr,
        &format!("/api/admin/user/{canary_user_id}/tokens"),
        &admin_pat,
        &admin_key_hex,
        token_create_body,
    );
    assert_eq!(token_replay.status, 200, "{}", token_replay.body_text());
    assert!(token_replay.json()["token"].is_null());
    scan_http_response("admin_token_replay", &token_replay, &canaries, &[], None);

    // Create one ordinary witness effect (not card canary) so fake-effects is a non-empty surface.
    let card = add_card(addr, &raw_pat_line, "canary-card-add", "SECS");
    let started = post_json(
        addr,
        &raw_pat_line,
        &format!("/api/cards/{card}/start"),
        r#"{"request_id":"canary-card-start","expected_version":0}"#,
    );
    assert_eq!(started.status, 200, "{}", started.body_text());
    scan_http_response("card_add", &started, &canaries, &[], None);
    wait_for_witness_file(&state, Duration::from_secs(10));

    // CLI add using canary user PAT file; argv carries no secret payload.
    let add_args = vec![
        "add".to_string(),
        "--url".to_string(),
        url.clone(),
        "--token-file".to_string(),
        token_file_text.clone(),
        "--repo".to_string(),
        "repo".to_string(),
        "--key".to_string(),
        "SECCLI".to_string(),
        "--title".to_string(),
        "T".to_string(),
        "--request-id".to_string(),
        "canary-cli-add".to_string(),
    ];
    argvs.push(add_args.clone());
    let capture_argv_file = dir.path.join("captured-cli-argv.txt");
    let wrapper = dir.path.join("capture-cli-argv.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexec '{}' \"$@\"\n",
            capture_argv_file.display(),
            patrol_bin()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let cli_add = Command::new(&wrapper)
        .args(&add_args)
        .stdin(Stdio::null())
        .output()
        .expect("run captured CLI wrapper");
    assert!(
        cli_add.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_add.stderr)
    );
    scan_cli_output("cli_add", &cli_add, &canaries);
    let captured_cli_argv = fs::read(&capture_argv_file).unwrap();
    assert!(
        String::from_utf8_lossy(&captured_cli_argv).lines().next() == Some("add"),
        "real CLI argv capture missing first arg"
    );
    assert_bytes_clean("real_cli_argv", &captured_cli_argv, &canaries);

    // Live process argv (ps) and server log surfaces.
    let ps_out = Command::new("ps")
        .args(["-p", &daemon.pid().to_string(), "-o", "command="])
        .output()
        .expect("ps");
    assert_bytes_clean("daemon_argv", &ps_out.stdout, &canaries);
    assert!(
        String::from_utf8_lossy(&ps_out.stdout).contains("patrol-server"),
        "ps must expose the real daemon argv for scanning"
    );
    for argv in &argvs {
        assert_text_clean("cli_argv_constructed", &argv.join(" "), &canaries);
    }

    // Live DB/WAL/SHM and fake-effects raw surfaces while daemon is alive (required DB and
    // non-empty witness; read errors propagate).
    let live_db_files = scan_raw_state_files("live", &state, &canaries);
    assert!(live_db_files >= 1);
    let live_witness_files = scan_fake_effects_raw("live", &state, &canaries);
    assert!(live_witness_files >= 1);
    let bad_change_password = web_post(
        addr,
        &session,
        "/api/auth/change-password",
        &serde_json::json!({
            "current_password": "wrong-current-password-123",
            "new_password": password_canary.as_str(),
        })
        .to_string(),
    );
    assert_ne!(
        bad_change_password.status,
        200,
        "{}",
        bad_change_password.body_text()
    );
    scan_http_response(
        "bad_change_password",
        &bad_change_password,
        &canaries,
        &[],
        None,
    );

    let status = daemon.terminate_graceful();
    assert!(status.success());
    // Post-stop raw surfaces immediately after graceful stop and BEFORE reopening the Store for
    // logical inspection (no checkpoint/cleanup from a new connection can alter the forensic
    // surface). DB readable/non-empty, fake-effects witness non-empty, all read errors propagate.
    let stopped_db_files = scan_raw_state_files("stopped", &state, &canaries);
    assert!(stopped_db_files >= 1);
    let stopped_witness_files = scan_fake_effects_raw("stopped", &state, &canaries);
    assert!(stopped_witness_files >= 1);
    let server_log = daemon.log();
    assert!(
        !server_log.is_empty() && server_log.contains("patrol-server listening on"),
        "captured server log must include real daemon output, got {server_log:?}"
    );
    assert_text_clean("server.log", &server_log, &canaries);

    // Admin key file exception: raw 32 bytes allowed only there; no encoded/hash variants.
    let key_meta = fs::symlink_metadata(state.join("admin.key")).unwrap();
    assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    let key_file_bytes = fs::read(state.join("admin.key")).unwrap();
    assert_bytes_clean_allow_variant(
        "admin.key",
        &key_file_bytes,
        &canaries,
        ("admin_key", "raw"),
    );

    // Logical store scan: every text/BLOB field of every row in every applicable logical table
    // is scanned. The only authorized hash-column exceptions are materialized per column/record
    // here (tokens.token_hash and sessions.session_hash), never by a global variant filter; all
    // other fields (including outbox.payload/result and every other table) are scanned for all
    // variants, including sha256_lower of PATs/sessions.
    let store = Store::open(PatrolStoreConfig::new(&state), now_ms()).unwrap();
    let view = store.read_view().unwrap();
    let mut all_users = view.users().unwrap();
    let mut has_canary_user = false;
    for user in &all_users {
        if user.id == canary_user_id {
            has_canary_user = true;
            assert!(
                user.password_hash().starts_with("$argon2id$"),
                "canary user password_hash must remain PHC argon2id"
            );
        }
        assert_text_fields_clean(
            "users",
            &user.id,
            [
                ("id", user.id.as_str()),
                ("username", user.username.as_str()),
                ("password_hash", user.password_hash()),
                ("role", user.role.as_str()),
            ],
            &canaries,
        );
    }
    assert!(has_canary_user);
    all_users.sort_by(|a, b| a.id.cmp(&b.id));

    let expected_tokens = [
        ("admin_pat", admin_pat.as_str()),
        ("cli_pat", raw_pat_line.as_str()),
        ("admin_created_pat", created_pat.as_str()),
    ];
    let expected_sessions = [("session_token", raw_session.as_str())];
    let mut seen_token_ids = std::collections::BTreeSet::new();
    let mut seen_session_ids = std::collections::BTreeSet::new();
    for user in &all_users {
        for session in view.sessions_for_user(&user.id).unwrap() {
            assert_text_fields_clean(
                "sessions",
                &session.id,
                [
                    ("id", session.id.as_str()),
                    ("user_id", session.user_id.as_str()),
                ],
                &canaries,
            );
            assert!(
                seen_session_ids.insert(session.id.clone()),
                "duplicate session row id {}",
                session.id
            );
        }
        for token in view.tokens_for_user(&user.id).unwrap() {
            assert_text_fields_clean(
                "tokens",
                &token.id,
                [
                    ("id", token.id.as_str()),
                    ("user_id", token.user_id.as_str()),
                    ("label", token.label.as_str()),
                ],
                &canaries,
            );
            assert!(
                seen_token_ids.insert(token.id.clone()),
                "duplicate token row id {}",
                token.id
            );
        }
    }
    assert_eq!(
        seen_token_ids.len(),
        expected_tokens.len(),
        "unexpected token row count; every token row must be covered by an authorized record"
    );
    assert_eq!(
        seen_session_ids.len(),
        expected_sessions.len(),
        "unexpected session row count; every session row must be covered by an authorized record"
    );
    let mut authorized_token_rows = std::collections::BTreeSet::new();
    for (canary_name, raw) in expected_tokens {
        let hash = patrol_auth::hash_token(raw);
        let hits = scan_bytes(
            &format!("tokens.token_hash[{canary_name}]"),
            hash.as_bytes(),
            &canaries,
            Some((canary_name, "sha256_lower")),
        );
        assert!(hits.is_empty(), "{hits:#?}");
        let token = view
            .token_by_hash(&hash)
            .unwrap()
            .unwrap_or_else(|| panic!("authorized token_hash row missing for {canary_name}"));
        assert!(
            seen_token_ids.contains(&token.id),
            "authorized token_hash must belong to an enumerated token row"
        );
        assert!(
            authorized_token_rows.insert(token.id.clone()),
            "one token row cannot be authorized for two hashes"
        );
    }
    let mut authorized_session_rows = std::collections::BTreeSet::new();
    for (canary_name, raw) in expected_sessions {
        let hash = patrol_auth::hash_token(raw);
        let hits = scan_bytes(
            &format!("sessions.session_hash[{canary_name}]"),
            hash.as_bytes(),
            &canaries,
            Some((canary_name, "sha256_lower")),
        );
        assert!(hits.is_empty(), "{hits:#?}");
        let session = view
            .session_by_hash(&hash)
            .unwrap()
            .unwrap_or_else(|| panic!("authorized session_hash row missing for {canary_name}"));
        assert!(
            seen_session_ids.contains(&session.id),
            "authorized session_hash must belong to an enumerated session row"
        );
        assert!(
            authorized_session_rows.insert(session.id.clone()),
            "one session row cannot be authorized for two hashes"
        );
    }

    for user in &all_users {
        for request in view.requests_by_actor(&user.id).unwrap() {
            let card_id = request.card_id.as_deref().unwrap_or("");
            let result = request.result.as_deref().unwrap_or("");
            assert_text_fields_clean(
                "requests",
                &request.id,
                [
                    ("id", request.id.as_str()),
                    ("actor_id", request.actor_id.as_str()),
                    ("request_id", request.request_id.as_str()),
                    ("payload_sha256", request.payload_sha256.as_str()),
                    ("card_id", card_id),
                    ("action", request.action.as_str()),
                    ("payload", request.payload.as_str()),
                    ("result", result),
                    ("status", request.status.as_str()),
                    ("origin", request.origin.as_str()),
                ],
                &canaries,
            );
        }
    }
    for entry in view.audit_entries().unwrap() {
        let session_or_token_id = entry.session_or_token_id.as_deref().unwrap_or("");
        let target_id = entry.target_id.as_deref().unwrap_or("");
        let repo = entry.repo.as_deref().unwrap_or("");
        let request_id = entry.request_id.as_deref().unwrap_or("");
        let reason = entry.reason.as_deref().unwrap_or("");
        assert_text_fields_clean(
            "audit_log",
            &entry.id,
            [
                ("id", entry.id.as_str()),
                ("actor_id", entry.actor_id.as_str()),
                ("actor_kind", entry.actor_kind.as_str()),
                ("session_or_token_id", session_or_token_id),
                ("action", entry.action.as_str()),
                ("target_type", entry.target_type.as_str()),
                ("target_id", target_id),
                ("repo", repo),
                ("request_id", request_id),
                ("result", entry.result.as_str()),
                ("reason", reason),
                ("origin", entry.origin.as_str()),
            ],
            &canaries,
        );
    }
    let mut seen_artifact_ids = std::collections::BTreeSet::new();
    for card_row in view.cards_by_repo("repo").unwrap() {
        let parent_id = card_row.parent_id.as_deref().unwrap_or("");
        let stage = card_row.stage.map(|value| value.as_str()).unwrap_or("");
        let workflow = card_row.workflow.as_deref().unwrap_or("");
        assert_text_fields_clean(
            "cards",
            &card_row.id,
            [
                ("id", card_row.id.as_str()),
                ("repo", card_row.repo.as_str()),
                ("key", card_row.key.as_str()),
                ("parent_id", parent_id),
                ("kind", card_row.kind.as_str()),
                ("title", card_row.title.as_str()),
                ("state", card_row.state.as_str()),
                ("stage", stage),
                ("workflow", workflow),
                ("payload", card_row.payload.as_str()),
                ("created_by", card_row.created_by.as_str()),
            ],
            &canaries,
        );
        let executions = view.executions_by_card(&card_row.id).unwrap();
        for execution in &executions {
            let result_status = execution.result_status.as_deref().unwrap_or("");
            let candidate_sha = execution.candidate_sha.as_deref().unwrap_or("");
            assert_text_fields_clean(
                "executions",
                &execution.id,
                [
                    ("id", execution.id.as_str()),
                    ("card_id", execution.card_id.as_str()),
                    ("stage", execution.stage.as_str()),
                    ("slot", execution.slot.as_str()),
                    ("harness", execution.harness.as_str()),
                    ("model", execution.model.as_str()),
                    ("result_status", result_status),
                    ("candidate_sha", candidate_sha),
                    ("state", execution.state.as_str()),
                    ("dispatch_key", execution.dispatch_key.as_str()),
                ],
                &canaries,
            );
            for meta in view.artifacts_for_execution(&execution.id).unwrap() {
                if seen_artifact_ids.insert(meta.id.clone()) {
                    let exec_id = meta.execution_id.as_deref().unwrap_or("");
                    assert_text_fields_clean(
                        "artifacts",
                        &meta.id,
                        [
                            ("id", meta.id.as_str()),
                            ("execution_id", exec_id),
                            ("card_id", meta.card_id.as_str()),
                            ("kind", meta.kind.as_str()),
                            ("digest", meta.digest.as_str()),
                            ("sha256", meta.sha256.as_str()),
                            ("metadata", meta.metadata.as_str()),
                        ],
                        &canaries,
                    );
                    let artifact = view.artifact(&meta.id).unwrap().unwrap();
                    assert_bytes_clean(
                        &format!("artifacts.content[{}]", meta.id),
                        &artifact.content,
                        &canaries,
                    );
                }
            }
        }
        for meta in view.artifacts_for_card(&card_row.id).unwrap() {
            if seen_artifact_ids.insert(meta.id.clone()) {
                let exec_id = meta.execution_id.as_deref().unwrap_or("");
                assert_text_fields_clean(
                    "artifacts",
                    &meta.id,
                    [
                        ("id", meta.id.as_str()),
                        ("execution_id", exec_id),
                        ("card_id", meta.card_id.as_str()),
                        ("kind", meta.kind.as_str()),
                        ("digest", meta.digest.as_str()),
                        ("sha256", meta.sha256.as_str()),
                        ("metadata", meta.metadata.as_str()),
                    ],
                    &canaries,
                );
                let artifact = view.artifact(&meta.id).unwrap().unwrap();
                assert_bytes_clean(
                    &format!("artifacts.content[{}]", meta.id),
                    &artifact.content,
                    &canaries,
                );
            }
        }
        for receipt in view.receipts_by_card(&card_row.id).unwrap() {
            assert_text_fields_clean(
                "receipts",
                &receipt.id,
                [
                    ("id", receipt.id.as_str()),
                    ("execution_id", receipt.execution_id.as_str()),
                    ("card_id", receipt.card_id.as_str()),
                    ("status", receipt.status.as_str()),
                    ("payload", receipt.payload.as_str()),
                ],
                &canaries,
            );
        }
        for score in view.scores_by_card(&card_row.id).unwrap() {
            assert_text_fields_clean(
                "scores",
                &score.id,
                [
                    ("id", score.id.as_str()),
                    ("execution_id", score.execution_id.as_str()),
                    ("card_id", score.card_id.as_str()),
                    ("category", score.category.as_str()),
                    ("evidence", score.evidence.as_str()),
                    ("payload", score.payload.as_str()),
                ],
                &canaries,
            );
        }
        for problem in view.problems_by_card(&card_row.id).unwrap() {
            let card_id = problem.card_id.as_deref().unwrap_or("");
            let exec_id = problem.execution_id.as_deref().unwrap_or("");
            assert_text_fields_clean(
                "problems",
                &problem.id,
                [
                    ("id", problem.id.as_str()),
                    ("card_id", card_id),
                    ("execution_id", exec_id),
                    ("kind", problem.kind.as_str()),
                    ("signature", problem.signature.as_str()),
                    ("summary", problem.summary.as_str()),
                    ("payload", problem.payload.as_str()),
                ],
                &canaries,
            );
        }
        for hold in view.quota_holds_for_card(&card_row.id).unwrap() {
            assert_text_fields_clean(
                "quota_holds",
                &hold.id,
                [
                    ("id", hold.id.as_str()),
                    ("card_id", hold.card_id.as_str()),
                    ("stage", hold.stage.as_str()),
                    ("slot", hold.slot.as_str()),
                    ("harness", hold.harness.as_str()),
                    ("reason", hold.reason.as_str()),
                ],
                &canaries,
            );
        }
        for closure in view.quota_closures_for_card(&card_row.id).unwrap() {
            assert_text_fields_clean(
                "quota_closures",
                &closure.id,
                [
                    ("id", closure.id.as_str()),
                    ("card_id", closure.card_id.as_str()),
                    ("stage", closure.stage.as_str()),
                    ("slot", closure.slot.as_str()),
                    ("harness", closure.harness.as_str()),
                    ("reason", closure.reason.as_str()),
                ],
                &canaries,
            );
        }
        for selection in view.selections_for_card(&card_row.id).unwrap() {
            let approver_id = selection.approver_id.as_deref().unwrap_or("");
            assert_text_fields_clean(
                "selections",
                &selection.id,
                [
                    ("id", selection.id.as_str()),
                    ("card_id", selection.card_id.as_str()),
                    ("actor_id", selection.actor_id.as_str()),
                    ("initiator_id", selection.initiator_id.as_str()),
                    ("approver_id", approver_id),
                    ("revision", selection.revision.as_str()),
                    ("revision_sha256", selection.revision_sha256.as_str()),
                    ("digest", selection.digest.as_str()),
                ],
                &canaries,
            );
        }
        for approval in view.approvals_for_card(&card_row.id).unwrap() {
            assert_text_fields_clean(
                "approvals",
                &approval.id,
                [
                    ("id", approval.id.as_str()),
                    ("selection_id", approval.selection_id.as_str()),
                    ("card_id", approval.card_id.as_str()),
                    ("revision", approval.revision.as_str()),
                    ("revision_sha256", approval.revision_sha256.as_str()),
                    ("digest", approval.digest.as_str()),
                    ("initiator_id", approval.initiator_id.as_str()),
                    ("approver_id", approval.approver_id.as_str()),
                ],
                &canaries,
            );
        }
    }
    let mut outbox_scanned = 0usize;
    for status in [
        OutboxStatus::Pending,
        OutboxStatus::Claimed,
        OutboxStatus::Done,
        OutboxStatus::Uncertain,
    ] {
        for outbox in view.outbox_by_status(status).unwrap() {
            let claim_id = outbox.claim_id.as_deref().unwrap_or("");
            let result = outbox.result.as_deref().unwrap_or("");
            assert_text_fields_clean(
                "outbox",
                &outbox.id,
                [
                    ("id", outbox.id.as_str()),
                    ("dispatch_key", outbox.dispatch_key.as_str()),
                    ("effect_type", outbox.effect_type.as_str()),
                    ("payload", outbox.payload.as_str()),
                    ("status", outbox.status.as_str()),
                    ("claim_id", claim_id),
                    ("result", result),
                ],
                &canaries,
            );
            outbox_scanned += 1;
        }
    }
    assert!(
        outbox_scanned > 0,
        "outbox logical table must be scanned (no rows found)"
    );
    drop(view);
    drop(store);

    // Prove there are no unenumerated logical rows/tables outside the fixture roots: quotas and
    // cardless problems must be empty, every card belongs to the scanned repo, and every request/
    // session/token row hangs off an enumerated user row.
    let db_path = state.join("patrol.db");
    let mut table_names: Vec<String> = sqlite_scalar(
        &db_path,
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;",
    )
    .lines()
    .map(str::to_string)
    .collect();
    table_names.sort();
    let mut expected_tables: Vec<String> = [
        "approvals",
        "artifacts",
        "audit_log",
        "card_events",
        "cards",
        "executions",
        "outbox",
        "problems",
        "quota_closures",
        "quota_holds",
        "quotas",
        "receipts",
        "requests",
        "schema_migrations",
        "scores",
        "selections",
        "sessions",
        "stream_epoch",
        "tokens",
        "users",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    expected_tables.sort();
    assert_eq!(
        table_names, expected_tables,
        "logical schema tables changed; extend the all-table scan"
    );
    assert_eq!(
        sqlite_scalar(&db_path, "SELECT count(*) FROM quotas;"),
        "0",
        "quotas table must be proven empty or enumerated/scanned"
    );
    assert_eq!(
        sqlite_scalar(
            &db_path,
            "SELECT count(*) FROM problems WHERE card_id IS NULL;"
        ),
        "0",
        "cardless problems must be proven empty or enumerated/scanned"
    );
    assert_eq!(
        sqlite_scalar(&db_path, "SELECT count(*) FROM cards WHERE repo <> 'repo';"),
        "0",
        "all cards must belong to the scanned repo root"
    );
    for sql in [
        "SELECT count(*) FROM requests WHERE actor_id NOT IN (SELECT id FROM users);",
        "SELECT count(*) FROM sessions WHERE user_id NOT IN (SELECT id FROM users);",
        "SELECT count(*) FROM tokens WHERE user_id NOT IN (SELECT id FROM users);",
    ] {
        assert_eq!(
            sqlite_scalar(&db_path, sql),
            "0",
            "rows outside enumerated users roots: {sql}"
        );
    }

    let _ = (server_log, admin_key_hex);
}
