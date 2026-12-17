//! External-crate tests for store follow-up behaviors and atomic auth helpers.
//! Uses only the public `patrol_store` API, including caller-caught panics and rollback checks.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use patrol_store::{
    ActorContext, ActorKind, AuditRecord, CardKind, ExecState, Execution, ExecutionUpdate, NewCard,
    NewExecution, NewFirstAdmin, NewProblem, NewSession, NewToken, NewUser, Origin, RequestInput,
    Store, StoreConfig, StoreError, User, UserRole, TOUCH_INTERVAL_MS,
};

const NOW: i64 = 1_700_000_000_000;
const LATER: i64 = NOW + 10_000;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-store-auth-helpers-test-{}-{}",
                std::process::id(),
                counter
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create temp dir: {error}"),
            }
        }
    }

    fn state_path(&self) -> PathBuf {
        self.path.join("state")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_store(state: &Path) -> Store {
    Store::open(StoreConfig::new(state), NOW).expect("open store")
}

fn human(actor_id: &str) -> ActorContext {
    ActorContext::new(actor_id, ActorKind::Human, Origin::Cli)
}

fn make_audit(id: &str, action: &str) -> AuditRecord {
    AuditRecord::new(id, action, "test", "ok")
}

fn audit_count(store: &Store) -> usize {
    store
        .read_view()
        .expect("read view")
        .audit_entries()
        .unwrap()
        .len()
}

fn create_card(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    repo: &str,
    key: &str,
    payload: &str,
) -> Result<patrol_store::Card, StoreError> {
    let mut card = NewCard::new(id, repo, key, CardKind::Wave);
    card.payload = payload.to_string();
    let audit = make_audit(&format!("audit-card-{id}"), "card.create");
    let actor = actor.clone();
    store.write(actor, NOW, move |txn| txn.create_card(&audit, card))
}

fn create_user(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    username: &str,
    password_hash: &str,
    role: UserRole,
) -> Result<User, StoreError> {
    let audit = make_audit(&format!("audit-user-{id}"), "user.create");
    let actor = actor.clone();
    let id = id.to_string();
    let username = username.to_string();
    let password_hash = password_hash.to_string();
    store.write(actor, NOW, move |txn| {
        txn.create_user(
            &audit,
            NewUser {
                id,
                username,
                password_hash,
                role,
                disabled_at: None,
            },
        )
    })
}

fn create_session(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    id: &str,
    hash_seed: &str,
    user_id: &str,
    expires_at: i64,
) -> Result<patrol_store::Session, StoreError> {
    let audit = make_audit(&format!("audit-session-{id}"), "session.create");
    let actor = actor.clone();
    let id = id.to_string();
    let hash = patrol_store::sha256_hex(hash_seed.as_bytes());
    let user_id = user_id.to_string();
    store.write(actor, now, move |txn| {
        txn.create_session(
            &audit,
            NewSession {
                id,
                session_hash: hash,
                user_id,
                expires_at,
            },
        )
    })
}

fn create_token(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    id: &str,
    hash_seed: &str,
    user_id: &str,
    expires_at: Option<i64>,
) -> Result<patrol_store::Token, StoreError> {
    let audit = make_audit(&format!("audit-token-{id}"), "token.create");
    let actor = actor.clone();
    let id = id.to_string();
    let hash = patrol_store::sha256_hex(hash_seed.as_bytes());
    let user_id = user_id.to_string();
    store.write(actor, now, move |txn| {
        txn.create_token(
            &audit,
            NewToken {
                id,
                token_hash: hash,
                user_id,
                label: "pat".to_string(),
                expires_at,
            },
        )
    })
}

struct ExecSetup<'a> {
    state: ExecState,
    candidate_sha: Option<&'a str>,
    result_status: Option<&'a str>,
}

fn create_execution(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    card_id: &str,
    slot: &str,
    setup: ExecSetup<'_>,
) -> Result<Execution, StoreError> {
    let audit = make_audit(&format!("audit-exec-{id}"), "execution.create");
    let actor = actor.clone();
    let id = id.to_string();
    let card_id = card_id.to_string();
    let slot = slot.to_string();
    let candidate_sha = setup.candidate_sha.map(str::to_string);
    let result_status = setup.result_status.map(str::to_string);
    let state = setup.state;
    let dispatch_key = format!("dispatch-{id}");
    store.write(actor, NOW, move |txn| {
        txn.create_execution(
            &audit,
            NewExecution {
                id,
                card_id,
                stage: patrol_store::Stage::Spec,
                slot,
                harness: "h".to_string(),
                model: "m".to_string(),
                attempt: 0,
                infra_retry: 0,
                result_status,
                candidate_sha,
                state,
                dispatch_key,
            },
        )
    })
}

fn bootstrap_admin(store: &Store, id: &str, username: &str, phc: &str) -> User {
    let audit = make_audit(&format!("audit-bootstrap-{id}"), "bootstrap.first_admin");
    let actor = human("system");
    let id = id.to_string();
    let username = username.to_string();
    let phc = phc.to_string();
    store
        .write(actor, NOW, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id,
                    username,
                    password_hash: phc,
                },
            )
        })
        .expect("bootstrap first admin")
}

#[test]
fn caught_effect_panic_marks_txn_failed_and_rolls_back_request_card_audit() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    create_card(
        &store,
        &actor,
        "panic-card",
        "repo",
        "PC",
        "{\"spec\":\"keep\"}",
    )
    .expect("card");
    let view = store.read_view().unwrap();
    let before_card = view.card_by_id("panic-card").unwrap().unwrap();
    let audits_before = view.audit_entries().unwrap().len();
    drop(view);

    let actor_clone = actor.clone();
    let request_audit = make_audit("audit-panic-effect", "request.apply");
    let input = RequestInput {
        id: "panic-request".to_string(),
        request_id: "panic-rq".to_string(),
        card_id: Some("panic-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: "p".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = txn.execute_request(&request_audit, input, "panic-result", None, |_| {
                panic!("effect panic caught by caller")
            });
        }));
        Ok(())
    });
    assert!(
        matches!(result, Err(StoreError::TransactionFailed)),
        "caught effect panic must poison the transaction: {result:?}"
    );
    let view = store.read_view().unwrap();
    let after_card = view.card_by_id("panic-card").unwrap().unwrap();
    assert_eq!(after_card, before_card);
    assert!(view.request_by_id("panic-request").unwrap().is_none());
    assert!(view
        .request_by_actor_request("alice", "panic-rq")
        .unwrap()
        .is_none());
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);
    // Writer stays usable after the poisoned transaction.
    create_card(&store, &actor, "after-panic", "repo", "AP", "{}").expect("writer alive");
}

#[test]
fn uncaught_effect_panic_is_writer_panic_and_rolls_back() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    create_card(&store, &actor, "panic-card", "repo", "PC", "{}").expect("card");
    let audits_before = audit_count(&store);
    let actor_clone = actor.clone();
    let request_audit = make_audit("audit-panic-normal", "request.apply");
    let input = RequestInput {
        id: "panic-request-2".to_string(),
        request_id: "panic-rq-2".to_string(),
        card_id: Some("panic-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: "p".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(&request_audit, input, "result", None, |_| {
            panic!("uncaught effect panic")
        })
    });
    assert!(
        matches!(result, Err(StoreError::WriterPanic)),
        "uncaught effect panic must become WriterPanic: {result:?}"
    );
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("panic-card").unwrap().unwrap().version, 1);
    assert!(view.request_by_id("panic-request-2").unwrap().is_none());
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);
    create_card(&store, &actor, "after-normal-panic", "repo", "ANP", "{}").expect("writer alive");
}

#[test]
fn update_execution_rejects_terminal_exit_and_preserves_candidate_sha() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    create_card(&store, &actor, "exec-card", "repo", "EX", "{}").expect("card");
    for (index, (id, terminal)) in [
        ("exec-accepted", ExecState::Accepted),
        ("exec-failed", ExecState::Failed),
        ("exec-cancelled", ExecState::Cancelled),
    ]
    .into_iter()
    .enumerate()
    {
        let slot = format!("T{index}");
        create_execution(
            &store,
            &actor,
            id,
            "exec-card",
            &slot,
            ExecSetup {
                state: terminal,
                candidate_sha: Some("sha-keep"),
                result_status: Some("final"),
            },
        )
        .expect("terminal execution");
        let audits_before = audit_count(&store);
        let audit = make_audit(&format!("audit-terminal-exit-{index}"), "execution.update");
        let actor_clone = actor.clone();
        let id_string = id.to_string();
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: id_string,
                    expected_state: terminal,
                    state: ExecState::Running,
                    result_status: Some("retry".to_string()),
                    candidate_sha: None,
                },
            )
        });
        match result {
            Err(StoreError::Validation(message)) => {
                assert!(message.contains("terminal"), "message: {message}");
            }
            other => panic!("{id} terminal exit must be Validation: {other:?}"),
        }
        let view = store.read_view().unwrap();
        let row = view.execution_by_id(id).unwrap().unwrap();
        assert_eq!(row.state, terminal);
        assert_eq!(row.candidate_sha.as_deref(), Some("sha-keep"));
        assert_eq!(row.result_status.as_deref(), Some("final"));
        assert_eq!(view.audit_entries().unwrap().len(), audits_before);
        drop(view);
    }

    // Any change from a terminal state is refused, including accepted -> failed and
    // accepted -> accepted (candidate_sha/result_status are not rewritten).
    let audits_before = audit_count(&store);
    for (target, result_status, candidate_sha) in [
        (ExecState::Failed, Some("failed-target"), Some("sha-new")),
        (ExecState::Accepted, None, None),
    ] {
        let audit = make_audit(
            &format!("audit-terminal-any-{target:?}"),
            "execution.update",
        );
        let actor_clone = actor.clone();
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-accepted".to_string(),
                    expected_state: ExecState::Accepted,
                    state: target,
                    result_status: result_status.map(str::to_string),
                    candidate_sha: candidate_sha.map(str::to_string),
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "terminal change to {target:?} must be Validation: {result:?}"
        );
        let view = store.read_view().unwrap();
        let row = view.execution_by_id("exec-accepted").unwrap().unwrap();
        assert_eq!(row.state, ExecState::Accepted);
        assert_eq!(row.candidate_sha.as_deref(), Some("sha-keep"));
        assert_eq!(row.result_status.as_deref(), Some("final"));
        assert_eq!(view.audit_entries().unwrap().len(), audits_before);
        drop(view);
    }

    // Valid transition preserves candidate_sha when update sends None.
    create_execution(
        &store,
        &actor,
        "exec-run",
        "exec-card",
        "R",
        ExecSetup {
            state: ExecState::Running,
            candidate_sha: Some("sha-old"),
            result_status: Some("partial"),
        },
    )
    .expect("running execution");
    let audit = make_audit("audit-exec-preserve", "execution.update");
    let actor_clone = actor.clone();
    let accepted = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-run".to_string(),
                    expected_state: ExecState::Running,
                    state: ExecState::Accepted,
                    result_status: Some("succeeded".to_string()),
                    candidate_sha: None,
                },
            )
        })
        .expect("running to accepted");
    assert_eq!(accepted.state, ExecState::Accepted);
    assert_eq!(accepted.candidate_sha.as_deref(), Some("sha-old"));
    assert_eq!(accepted.result_status.as_deref(), Some("succeeded"));

    // Valid transitions intent -> running -> failed, stale expected state Conflict, missing NotFound.
    create_execution(
        &store,
        &actor,
        "exec-intent",
        "exec-card",
        "I",
        ExecSetup {
            state: ExecState::Intent,
            candidate_sha: None,
            result_status: None,
        },
    )
    .expect("intent execution");
    let audit = make_audit("audit-exec-intent", "execution.update");
    let actor_clone = actor.clone();
    let running = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-intent".to_string(),
                    expected_state: ExecState::Intent,
                    state: ExecState::Running,
                    result_status: None,
                    candidate_sha: Some("sha-new".to_string()),
                },
            )
        })
        .expect("intent to running");
    assert_eq!(running.state, ExecState::Running);
    assert_eq!(running.candidate_sha.as_deref(), Some("sha-new"));
    let audit = make_audit("audit-exec-fail", "execution.update");
    let actor_clone = actor.clone();
    let failed = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-intent".to_string(),
                    expected_state: ExecState::Running,
                    state: ExecState::Failed,
                    result_status: Some("failed".to_string()),
                    candidate_sha: None,
                },
            )
        })
        .expect("running to failed");
    assert_eq!(failed.state, ExecState::Failed);
    assert_eq!(failed.candidate_sha.as_deref(), Some("sha-new"));
    let audit = make_audit("audit-exec-stale", "execution.update");
    let actor_clone = actor.clone();
    let stale = store.write(actor_clone, LATER, move |txn| {
        txn.update_execution(
            &audit,
            ExecutionUpdate {
                id: "exec-intent".to_string(),
                expected_state: ExecState::Running,
                state: ExecState::Cancelled,
                result_status: None,
                candidate_sha: None,
            },
        )
    });
    assert!(matches!(stale, Err(StoreError::Conflict(_))));
    let audit = make_audit("audit-exec-missing", "execution.update");
    let actor_clone = actor.clone();
    let missing = store.write(actor_clone, LATER, move |txn| {
        txn.update_execution(
            &audit,
            ExecutionUpdate {
                id: "missing-exec".to_string(),
                expected_state: ExecState::Intent,
                state: ExecState::Running,
                result_status: None,
                candidate_sha: None,
            },
        )
    });
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

#[test]
fn create_problem_validates_execution_card_link() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    create_card(&store, &actor, "link-a", "repo", "LA", "{}").expect("card a");
    create_card(&store, &actor, "link-b", "repo", "LB", "{}").expect("card b");
    create_execution(
        &store,
        &actor,
        "link-exec",
        "link-a",
        "A",
        ExecSetup {
            state: ExecState::Running,
            candidate_sha: None,
            result_status: None,
        },
    )
    .expect("execution");
    let audits_before = audit_count(&store);
    for (index, card_id, execution_id, expected) in [
        (
            0usize,
            "link-b",
            "link-exec",
            Err::<(), StoreError>(StoreError::Conflict("x".to_string())),
        ),
        (
            1,
            "link-a",
            "missing-exec",
            Err(StoreError::NotFound("x".to_string())),
        ),
        (
            2,
            "",
            "link-exec",
            Err(StoreError::Conflict("x".to_string())),
        ),
    ] {
        let audit = make_audit(&format!("audit-problem-bad-{index}"), "problem.create");
        let actor_clone = actor.clone();
        let card_id_opt = if index == 2 {
            None
        } else {
            Some(card_id.to_string())
        };
        let execution_id = execution_id.to_string();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_problem(
                &audit,
                NewProblem {
                    id: format!("problem-bad-{index}"),
                    card_id: card_id_opt,
                    execution_id: Some(execution_id),
                    kind: "flake".to_string(),
                    signature: format!("sig-bad-{index}"),
                    summary: "summary".to_string(),
                    payload: "{}".to_string(),
                },
            )
        });
        match expected {
            Err(StoreError::Conflict(_)) => assert!(
                matches!(result, Err(StoreError::Conflict(_))),
                "case {index}: {result:?}"
            ),
            Err(StoreError::NotFound(_)) => assert!(
                matches!(result, Err(StoreError::NotFound(_))),
                "case {index}: {result:?}"
            ),
            _ => unreachable!(),
        }
    }
    let view = store.read_view().unwrap();
    assert!(view.problem_by_id("problem-bad-0").unwrap().is_none());
    assert!(view.problem_by_id("problem-bad-1").unwrap().is_none());
    assert!(view.problem_by_id("problem-bad-2").unwrap().is_none());
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);
    let audit = make_audit("audit-problem-ok", "problem.create");
    let actor_clone = actor.clone();
    let ok = store
        .write(actor_clone, NOW, move |txn| {
            txn.create_problem(
                &audit,
                NewProblem {
                    id: "problem-ok".to_string(),
                    card_id: Some("link-a".to_string()),
                    execution_id: Some("link-exec".to_string()),
                    kind: "flake".to_string(),
                    signature: "sig-ok".to_string(),
                    summary: "summary".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("matching problem link");
    assert_eq!(ok.card_id.as_deref(), Some("link-a"));
    assert_eq!(ok.execution_id.as_deref(), Some("link-exec"));
}

#[test]
fn disable_user_preserves_existing_revoked_at_for_sessions_and_tokens() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_user(&store, &actor, "u-n4", "un4", "phc", UserRole::Operator).expect("user");
    create_session(&store, &actor, NOW, "s-old", "s-old", "u-n4", LATER * 2).expect("s old");
    create_session(
        &store,
        &actor,
        NOW,
        "s-active",
        "s-active",
        "u-n4",
        LATER * 2,
    )
    .expect("s active");
    create_token(&store, &actor, NOW, "t-old", "t-old", "u-n4", None).expect("t old");
    create_token(&store, &actor, NOW, "t-active", "t-active", "u-n4", None).expect("t active");
    // Pre-revoke one session/token at earlier timestamps.
    let audit = make_audit("audit-revoke-s-old", "session.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 1, move |txn| {
            txn.revoke_session(&audit, "s-old")
        })
        .expect("revoke old session");
    let audit = make_audit("audit-revoke-t-old", "token.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 2, move |txn| {
            txn.revoke_token(&audit, "t-old")
        })
        .expect("revoke old token");

    let audit = make_audit("audit-disable-n4", "user.disable");
    let actor_clone = actor.clone();
    let disabled = store
        .write(actor_clone, NOW + 10, move |txn| {
            txn.disable_user(&audit, "u-n4")
        })
        .expect("disable user");
    assert_eq!(disabled.disabled_at, Some(NOW + 10));
    let view = store.read_view().unwrap();
    let old_session = view.session_by_id("s-old").unwrap().unwrap();
    let active_session = view.session_by_id("s-active").unwrap().unwrap();
    let old_token = view.token_by_id("t-old").unwrap().unwrap();
    let active_token = view.token_by_id("t-active").unwrap().unwrap();
    assert_eq!(old_session.revoked_at, Some(NOW + 1));
    assert_eq!(active_session.revoked_at, Some(NOW + 10));
    assert_eq!(old_token.revoked_at, Some(NOW + 2));
    assert_eq!(active_token.revoked_at, Some(NOW + 10));
    drop(view);

    // Same behavior through set_user_disabled(Some(..)).
    create_user(&store, &actor, "u-n4b", "un4b", "phc", UserRole::Operator).expect("user b");
    create_session(
        &store,
        &actor,
        NOW,
        "s-old-b",
        "s-old-b",
        "u-n4b",
        LATER * 2,
    )
    .expect("s old b");
    create_session(
        &store,
        &actor,
        NOW,
        "s-active-b",
        "s-active-b",
        "u-n4b",
        LATER * 2,
    )
    .expect("s active b");
    create_token(&store, &actor, NOW, "t-old-b", "t-old-b", "u-n4b", None).expect("t old b");
    create_token(
        &store,
        &actor,
        NOW,
        "t-active-b",
        "t-active-b",
        "u-n4b",
        None,
    )
    .expect("t active b");
    let audit = make_audit("audit-revoke-s-old-b", "session.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 3, move |txn| {
            txn.revoke_session(&audit, "s-old-b")
        })
        .expect("revoke old session b");
    let audit = make_audit("audit-revoke-t-old-b", "token.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 4, move |txn| {
            txn.revoke_token(&audit, "t-old-b")
        })
        .expect("revoke old token b");
    let audit = make_audit("audit-set-disabled-b", "user.disable");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 20, move |txn| {
            txn.set_user_disabled(&audit, "u-n4b", Some(NOW + 19))
        })
        .expect("set disabled b");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_by_id("s-old-b").unwrap().unwrap().revoked_at,
        Some(NOW + 3)
    );
    assert_eq!(
        view.session_by_id("s-active-b")
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 20)
    );
    assert_eq!(
        view.token_by_id("t-old-b").unwrap().unwrap().revoked_at,
        Some(NOW + 4)
    );
    assert_eq!(
        view.token_by_id("t-active-b").unwrap().unwrap().revoked_at,
        Some(NOW + 20)
    );
}

#[test]
fn create_card_rejects_empty_id_and_repo_without_creating_or_auditing() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    for (index, id, repo, key) in [
        (0usize, "", "repo", "K1"),
        (1, "card-ok", "", "K2"),
        (2, "card-ok", "repo", ""),
        (3, "card-ok", "repo", "K 1"),
        (4, "card-ok", "repo", "K\t1"),
    ] {
        let audit = make_audit(&format!("audit-empty-{index}"), "card.create");
        let actor_clone = actor.clone();
        let id = id.to_string();
        let repo = repo.to_string();
        let key = key.to_string();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_card(&audit, NewCard::new(id, repo, key, CardKind::Wave))
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "case {index} must be Validation: {result:?}"
        );
    }
    let view = store.read_view().unwrap();
    assert!(view.cards_by_repo("repo").unwrap().is_empty());
    assert!(view.card_by_id("card-ok").unwrap().is_none());
    assert!(view.audit_entries().unwrap().is_empty());
    drop(view);
    create_card(&store, &actor, "card-ok", "repo", "OK", "{}").expect("valid card");
    let view = store.read_view().unwrap();
    assert_eq!(view.cards_by_repo("repo").unwrap().len(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), 1);
}

#[test]
fn create_first_admin_is_atomic_zero_users_and_concurrent_bootstrap_has_one_winner() {
    let temp = TestDir::new();
    let store = Arc::new(open_store(&temp.state_path()));
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(
                &format!("audit-bootstrap-race-{index}"),
                "bootstrap.first_admin",
            );
            store.write(human("system"), NOW, move |txn| {
                txn.create_first_admin(
                    &audit,
                    NewFirstAdmin {
                        id: format!("admin-{index}"),
                        username: format!("admin{index}"),
                        password_hash: format!("opaque-phc-{index}"),
                    },
                )
            })
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = 0usize;
    for handle in handles {
        match handle.join().expect("thread") {
            Ok(user) => winners.push(user),
            Err(StoreError::Conflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected bootstrap error: {other:?}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one first-admin winner");
    assert_eq!(conflicts, 1);
    let debug_input = NewFirstAdmin {
        id: "debug-admin".to_string(),
        username: "debugadmin".to_string(),
        password_hash: "secret-opaque-hash".to_string(),
    };
    let rendered_input = format!("{debug_input:?}");
    assert!(rendered_input.contains("<redacted>"));
    assert!(!rendered_input.contains("secret-opaque-hash"));
    let winner = &winners[0];
    assert_eq!(winner.role, UserRole::Admin);
    assert_eq!(winner.disabled_at, None);
    assert!(format!("{winner:?}").contains("<redacted>"));
    assert!(!format!("{winner:?}").contains("opaque-phc"));
    let view = store.read_view().unwrap();
    assert_eq!(view.users().unwrap().len(), 1);
    assert_eq!(view.users_by_disabled(false).unwrap().len(), 1);
    assert_eq!(view.active_admin_count().unwrap(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), 1);
    drop(view);

    // Sequential duplicate bootstrap fails typed without new users/audit.
    let audit = make_audit("audit-bootstrap-second", "bootstrap.first_admin");
    let result = store.write(human("system"), NOW, move |txn| {
        txn.create_first_admin(
            &audit,
            NewFirstAdmin {
                id: "admin-second".to_string(),
                username: "adminsecond".to_string(),
                password_hash: "phc".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    assert_eq!(view.users().unwrap().len(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), 1);
    drop(view);

    // Any existing user (even non-admin) blocks first-admin bootstrap.
    let temp2 = TestDir::new();
    let store2 = open_store(&temp2.state_path());
    create_user(
        &store2,
        &human("system"),
        "u-pre",
        "upre",
        "phc",
        UserRole::Viewer,
    )
    .expect("pre user");
    let audit = make_audit("audit-bootstrap-blocked", "bootstrap.first_admin");
    let result = store2.write(human("system"), NOW, move |txn| {
        txn.create_first_admin(
            &audit,
            NewFirstAdmin {
                id: "admin-blocked".to_string(),
                username: "adminblocked".to_string(),
                password_hash: "phc".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store2.read_view().unwrap();
    assert_eq!(view.users().unwrap().len(), 1);
    assert_eq!(view.active_admin_count().unwrap(), 0);
    assert_eq!(view.audit_entries().unwrap().len(), 1);
    drop(view);

    // Empty fields rejected before count/effect/audit.
    let temp3 = TestDir::new();
    let store3 = open_store(&temp3.state_path());
    for (index, id, username, phc) in [
        (0usize, "", "root", "phc"),
        (1, "root-id", "", "phc"),
        (2, "root-id", "root", ""),
    ] {
        let audit = make_audit(
            &format!("audit-bootstrap-empty-{index}"),
            "bootstrap.first_admin",
        );
        let id = id.to_string();
        let username = username.to_string();
        let phc = phc.to_string();
        let result = store3.write(human("system"), NOW, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id,
                    username,
                    password_hash: phc,
                },
            )
        });
        assert!(matches!(result, Err(StoreError::Validation(_))));
    }
    let view = store3.read_view().unwrap();
    assert!(view.users().unwrap().is_empty());
    assert!(view.audit_entries().unwrap().is_empty());
}

#[test]
fn set_user_password_changes_hash_and_revokes_all_sessions_and_tokens() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    bootstrap_admin(&store, "root-admin", "root", "root-phc");
    create_user(
        &store,
        &actor,
        "u-pass",
        "upass",
        "phc-old",
        UserRole::Operator,
    )
    .expect("target user");
    create_user(
        &store,
        &actor,
        "u-other",
        "uother",
        "phc-other",
        UserRole::Operator,
    )
    .expect("other user");
    create_session(&store, &actor, NOW, "s-old", "s-old", "u-pass", LATER * 2).expect("s old");
    create_session(
        &store,
        &actor,
        NOW,
        "s-active",
        "s-active",
        "u-pass",
        LATER * 2,
    )
    .expect("s active");
    create_token(&store, &actor, NOW, "t-old", "t-old", "u-pass", None).expect("t old");
    create_token(&store, &actor, NOW, "t-active", "t-active", "u-pass", None).expect("t active");
    create_session(
        &store,
        &actor,
        NOW,
        "s-other",
        "s-other",
        "u-other",
        LATER * 2,
    )
    .expect("other session");
    create_token(&store, &actor, NOW, "t-other", "t-other", "u-other", None).expect("other token");
    let audit = make_audit("audit-revoke-s-old", "session.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 1, move |txn| {
            txn.revoke_session(&audit, "s-old")
        })
        .expect("revoke old session");
    let audit = make_audit("audit-revoke-t-old", "token.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 2, move |txn| {
            txn.revoke_token(&audit, "t-old")
        })
        .expect("revoke old token");

    let audits_before = audit_count(&store);
    let audit = make_audit("audit-pass-change", "user.password");
    let actor_clone = actor.clone();
    let updated = store
        .write(actor_clone, NOW + 10, move |txn| {
            txn.set_user_password(&audit, "u-pass", "phc-new")
        })
        .expect("set password");
    assert_eq!(updated.password_hash(), "phc-new");
    assert!(!format!("{updated:?}").contains("phc-new"));
    assert_eq!(audit_count(&store), audits_before + 1);
    let view = store.read_view().unwrap();
    let user = view.user_by_id("u-pass").unwrap().unwrap();
    assert_eq!(user.password_hash(), "phc-new");
    let old_session = view.session_by_id("s-old").unwrap().unwrap();
    let active_session = view.session_by_id("s-active").unwrap().unwrap();
    let old_token = view.token_by_id("t-old").unwrap().unwrap();
    let active_token = view.token_by_id("t-active").unwrap().unwrap();
    assert_eq!(old_session.revoked_at, Some(NOW + 1));
    assert_eq!(active_session.revoked_at, Some(NOW + 10));
    assert_eq!(old_token.revoked_at, Some(NOW + 2));
    assert_eq!(active_token.revoked_at, Some(NOW + 10));
    assert!(view
        .session_active_by_hash(&patrol_store::sha256_hex(b"s-active"), NOW + 11)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_hash(&patrol_store::sha256_hex(b"t-active"), NOW + 11)
        .unwrap()
        .is_none());
    // Other user's credentials stay active.
    assert_eq!(
        view.session_by_id("s-other").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-other").unwrap().unwrap().revoked_at,
        None
    );
    let entry = view.audit_entry("audit-pass-change").unwrap().unwrap();
    assert_eq!(entry.action, "user.password");
    drop(view);

    // Missing user NotFound; empty hash Validation; duplicate audit rolls back hash change.
    let audit = make_audit("audit-pass-missing", "user.password");
    let result = store.write(actor.clone(), NOW + 20, move |txn| {
        txn.set_user_password(&audit, "missing-user", "phc-x")
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    let audit = make_audit("audit-pass-empty", "user.password");
    let result = store.write(actor.clone(), NOW + 20, move |txn| {
        txn.set_user_password(&audit, "u-pass", "")
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let audits_before_dup = audit_count(&store);
    let audit = make_audit("audit-pass-change", "user.password");
    let result = store.write(actor.clone(), NOW + 20, move |txn| {
        txn.set_user_password(&audit, "u-pass", "phc-should-rollback")
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-pass").unwrap().unwrap().password_hash(),
        "phc-new"
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before_dup);
}

#[test]
fn set_user_role_revokes_sessions_tokens_and_protects_last_active_admin() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    bootstrap_admin(&store, "admin-a", "admina", "phc-a");
    create_user(
        &store,
        &actor,
        "admin-b",
        "adminb",
        "phc-b",
        UserRole::Admin,
    )
    .expect("admin b");
    create_session(
        &store,
        &actor,
        NOW,
        "s-b-old",
        "s-b-old",
        "admin-b",
        LATER * 2,
    )
    .expect("s b old");
    create_session(
        &store,
        &actor,
        NOW,
        "s-b-active",
        "s-b-active",
        "admin-b",
        LATER * 2,
    )
    .expect("s b active");
    create_token(&store, &actor, NOW, "t-b-old", "t-b-old", "admin-b", None).expect("t b old");
    create_token(
        &store,
        &actor,
        NOW,
        "t-b-active",
        "t-b-active",
        "admin-b",
        None,
    )
    .expect("t b active");
    let audit = make_audit("audit-revoke-b-s", "session.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 1, move |txn| {
            txn.revoke_session(&audit, "s-b-old")
        })
        .expect("revoke b session");
    let audit = make_audit("audit-revoke-b-t", "token.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 2, move |txn| {
            txn.revoke_token(&audit, "t-b-old")
        })
        .expect("revoke b token");

    let audits_before = audit_count(&store);
    let audit = make_audit("audit-role-demote-b", "user.role");
    let actor_clone = actor.clone();
    let demoted = store
        .write(actor_clone, NOW + 10, move |txn| {
            txn.set_user_role(&audit, "admin-b", UserRole::Operator)
        })
        .expect("demote regular admin");
    assert_eq!(demoted.role, UserRole::Operator);
    assert_eq!(audit_count(&store), audits_before + 1);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("admin-b").unwrap().unwrap().role,
        UserRole::Operator
    );
    assert_eq!(view.active_admin_count().unwrap(), 1);
    assert_eq!(
        view.session_by_id("s-b-old").unwrap().unwrap().revoked_at,
        Some(NOW + 1)
    );
    assert_eq!(
        view.session_by_id("s-b-active")
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 10)
    );
    assert_eq!(
        view.token_by_id("t-b-old").unwrap().unwrap().revoked_at,
        Some(NOW + 2)
    );
    assert_eq!(
        view.token_by_id("t-b-active").unwrap().unwrap().revoked_at,
        Some(NOW + 10)
    );
    drop(view);

    // Sole active admin cannot be demoted; no role/session/audit change.
    create_session(
        &store,
        &actor,
        NOW,
        "s-a-active",
        "s-a-active",
        "admin-a",
        LATER * 2,
    )
    .expect("s a");
    create_token(
        &store,
        &actor,
        NOW,
        "t-a-active",
        "t-a-active",
        "admin-a",
        None,
    )
    .expect("t a");
    let audits_before = audit_count(&store);
    let audit = make_audit("audit-role-last", "user.role");
    let actor_clone = actor.clone();
    let denied = store.write(actor_clone, NOW + 20, move |txn| {
        txn.set_user_role(&audit, "admin-a", UserRole::Operator)
    });
    match denied {
        Err(StoreError::Denied(message)) => {
            assert!(message.contains("last active admin"), "message: {message}");
        }
        other => panic!("last admin demotion must be Denied: {other:?}"),
    }
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("admin-a").unwrap().unwrap().role,
        UserRole::Admin
    );
    assert_eq!(
        view.session_by_id("s-a-active")
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-a-active").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);

    // Concurrent demotion of two active admins leaves exactly one active admin.
    let audit = make_audit("audit-role-promote-b", "user.role");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 30, move |txn| {
            txn.set_user_role(&audit, "admin-b", UserRole::Admin)
        })
        .expect("promote b back");
    assert_eq!(
        store
            .read_view()
            .unwrap()
            .user_by_id("admin-b")
            .unwrap()
            .unwrap()
            .role,
        UserRole::Admin
    );
    create_session(
        &store,
        &actor,
        NOW,
        "s-b-race",
        "s-b-race",
        "admin-b",
        LATER * 2,
    )
    .expect("s b race");
    create_token(&store, &actor, NOW, "t-b-race", "t-b-race", "admin-b", None).expect("t b race");
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(2));
    let audits_before_race = audit_count(&store);
    let mut handles = Vec::new();
    for (index, target) in [(0usize, "admin-a"), (1, "admin-b")] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(&format!("audit-role-race-{index}"), "user.role");
            let target = target.to_string();
            store.write(human("system"), NOW + 40, move |txn| {
                txn.set_user_role(&audit, &target, UserRole::Operator)
            })
        }));
    }
    let mut winners = 0usize;
    let mut denials = 0usize;
    for handle in handles {
        match handle.join().expect("thread") {
            Ok(_) => winners += 1,
            Err(StoreError::Denied(_)) => denials += 1,
            Err(other) => panic!("unexpected concurrent role error: {other:?}"),
        }
    }
    assert_eq!((winners, denials), (1, 1));
    let view = store.read_view().unwrap();
    assert_eq!(view.active_admin_count().unwrap(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), audits_before_race + 1);
    let admins: Vec<User> = view
        .users_by_disabled(false)
        .unwrap()
        .into_iter()
        .filter(|user| user.role == UserRole::Admin)
        .collect();
    assert_eq!(admins.len(), 1);
    let survivor = admins[0].id.as_str();
    let demoted = if survivor == "admin-a" {
        "admin-b"
    } else {
        "admin-a"
    };
    let survivor_session = if survivor == "admin-a" {
        "s-a-active"
    } else {
        "s-b-race"
    };
    let demoted_session = if demoted == "admin-a" {
        "s-a-active"
    } else {
        "s-b-race"
    };
    assert_eq!(
        view.session_by_id(survivor_session)
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    assert_eq!(
        view.session_by_id(demoted_session)
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 40)
    );
}

#[test]
fn disable_user_refuses_last_active_admin_and_concurrent_disable_leaves_one() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    bootstrap_admin(&store, "admin-a", "admina", "phc-a");
    create_session(&store, &actor, NOW, "s-a", "s-a", "admin-a", LATER * 2).expect("s a");
    create_token(&store, &actor, NOW, "t-a", "t-a", "admin-a", None).expect("t a");
    let audits_before = audit_count(&store);
    let audit = make_audit("audit-disable-last", "user.disable");
    let result = store.write(actor.clone(), NOW + 10, move |txn| {
        txn.disable_user(&audit, "admin-a")
    });
    match result {
        Err(StoreError::Denied(message)) => {
            assert!(message.contains("last active admin"), "message: {message}");
        }
        other => panic!("last active admin disable must be Denied: {other:?}"),
    }
    let audit = make_audit("audit-set-disabled-last", "user.disable");
    let result = store.write(actor.clone(), NOW + 11, move |txn| {
        txn.set_user_disabled(&audit, "admin-a", Some(NOW + 11))
    });
    assert!(matches!(result, Err(StoreError::Denied(_))));
    let view = store.read_view().unwrap();
    let admin = view.user_by_id("admin-a").unwrap().unwrap();
    assert_eq!(admin.disabled_at, None);
    assert_eq!(view.session_by_id("s-a").unwrap().unwrap().revoked_at, None);
    assert_eq!(view.token_by_id("t-a").unwrap().unwrap().revoked_at, None);
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);

    // Two active admins disabled concurrently: exactly one is disabled, one stays active admin.
    create_user(
        &store,
        &actor,
        "admin-b",
        "adminb",
        "phc-b",
        UserRole::Admin,
    )
    .expect("admin b");
    create_session(&store, &actor, NOW, "s-b", "s-b", "admin-b", LATER * 2).expect("s b");
    create_token(&store, &actor, NOW, "t-b", "t-b", "admin-b", None).expect("t b");
    let store = Arc::new(store);
    let barrier = Arc::new(Barrier::new(2));
    let audits_before_race = audit_count(&store);
    let mut handles = Vec::new();
    for (index, target) in [(0usize, "admin-a"), (1, "admin-b")] {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(&format!("audit-disable-race-{index}"), "user.disable");
            let target = target.to_string();
            store.write(human("system"), NOW + 20, move |txn| {
                txn.disable_user(&audit, &target)
            })
        }));
    }
    let mut winners = 0usize;
    let mut denials = 0usize;
    for handle in handles {
        match handle.join().expect("thread") {
            Ok(_) => winners += 1,
            Err(StoreError::Denied(_)) => denials += 1,
            Err(other) => panic!("unexpected concurrent disable error: {other:?}"),
        }
    }
    assert_eq!((winners, denials), (1, 1));
    let view = store.read_view().unwrap();
    assert_eq!(view.active_admin_count().unwrap(), 1);
    assert_eq!(view.audit_entries().unwrap().len(), audits_before_race + 1);
    let active_admins: Vec<User> = view
        .users_by_disabled(false)
        .unwrap()
        .into_iter()
        .filter(|user| user.role == UserRole::Admin)
        .collect();
    assert_eq!(active_admins.len(), 1);
    let survivor = active_admins[0].id.as_str();
    let disabled = if survivor == "admin-a" {
        "admin-b"
    } else {
        "admin-a"
    };
    assert_eq!(
        view.user_by_id(disabled).unwrap().unwrap().disabled_at,
        Some(NOW + 20)
    );
    let survivor_session = if survivor == "admin-a" { "s-a" } else { "s-b" };
    let disabled_session = if disabled == "admin-a" { "s-a" } else { "s-b" };
    let survivor_token = if survivor == "admin-a" { "t-a" } else { "t-b" };
    let disabled_token = if disabled == "admin-a" { "t-a" } else { "t-b" };
    assert_eq!(
        view.session_by_id(survivor_session)
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    assert_eq!(
        view.token_by_id(survivor_token)
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    assert_eq!(
        view.session_by_id(disabled_session)
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 20)
    );
    assert_eq!(
        view.token_by_id(disabled_token)
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 20)
    );
}

#[test]
fn touch_session_and_token_are_throttled_forward_only_and_never_audited() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, &actor, "touch-admin", "touchadmin", "phc");
    create_user(
        &store,
        &actor,
        "u-touch",
        "utouch",
        "phc",
        UserRole::Operator,
    )
    .expect("user");
    for id in ["s59", "s60", "s61", "s-seq", "s-past"] {
        create_session(&store, &actor, NOW, id, id, "u-touch", NOW + 1_000_000_000)
            .expect("session");
    }
    create_session(&store, &actor, NOW, "s-ext", "s-ext", "u-touch", i64::MAX)
        .expect("extreme session");
    for id in ["t59", "t60", "t61", "t-seq", "t-past", "t-ext"] {
        create_token(&store, &actor, NOW, id, id, "u-touch", None).expect("token");
    }
    let audits_before = audit_count(&store);

    // 59s: no write; last_seen/last_used stay NULL.
    let s59 = store
        .write(actor.clone(), NOW + 59_000, |txn| txn.touch_session("s59"))
        .expect("touch 59");
    assert_eq!(s59.last_seen_at, None);
    let t59 = store
        .write(actor.clone(), NOW + 59_000, |txn| txn.touch_token("t59"))
        .expect("touch token 59");
    assert_eq!(t59.last_used_at, None);
    // 60s: exactly at interval updates.
    let s60 = store
        .write(actor.clone(), NOW + TOUCH_INTERVAL_MS, |txn| {
            txn.touch_session("s60")
        })
        .expect("touch 60");
    assert_eq!(s60.last_seen_at, Some(NOW + TOUCH_INTERVAL_MS));
    let t60 = store
        .write(actor.clone(), NOW + TOUCH_INTERVAL_MS, |txn| {
            txn.touch_token("t60")
        })
        .expect("touch token 60");
    assert_eq!(t60.last_used_at, Some(NOW + TOUCH_INTERVAL_MS));
    // 61s fresh row updates too.
    let s61 = store
        .write(actor.clone(), NOW + 61_000, |txn| txn.touch_session("s61"))
        .expect("touch 61");
    assert_eq!(s61.last_seen_at, Some(NOW + 61_000));
    let t61 = store
        .write(actor.clone(), NOW + 61_000, |txn| txn.touch_token("t61"))
        .expect("touch token 61");
    assert_eq!(t61.last_used_at, Some(NOW + 61_000));

    // Sequential touches: 60s writes, +1s and +59s after write are no-ops, +60s writes again.
    let s_seq1 = store
        .write(actor.clone(), NOW + 60_000, |txn| {
            txn.touch_session("s-seq")
        })
        .expect("seq 60");
    assert_eq!(s_seq1.last_seen_at, Some(NOW + 60_000));
    let s_seq2 = store
        .write(actor.clone(), NOW + 61_000, |txn| {
            txn.touch_session("s-seq")
        })
        .expect("seq 61");
    assert_eq!(s_seq2.last_seen_at, Some(NOW + 60_000));
    let s_seq3 = store
        .write(actor.clone(), NOW + 119_999, |txn| {
            txn.touch_session("s-seq")
        })
        .expect("seq 119999");
    assert_eq!(s_seq3.last_seen_at, Some(NOW + 60_000));
    let s_seq4 = store
        .write(actor.clone(), NOW + 120_000, |txn| {
            txn.touch_session("s-seq")
        })
        .expect("seq 120");
    assert_eq!(s_seq4.last_seen_at, Some(NOW + 120_000));
    let t_seq1 = store
        .write(actor.clone(), NOW + 60_000, |txn| txn.touch_token("t-seq"))
        .expect("token seq 60");
    assert_eq!(t_seq1.last_used_at, Some(NOW + 60_000));
    let t_seq2 = store
        .write(actor.clone(), NOW + 119_999, |txn| txn.touch_token("t-seq"))
        .expect("token seq 119999");
    assert_eq!(t_seq2.last_used_at, Some(NOW + 60_000));
    let t_seq3 = store
        .write(actor.clone(), NOW + 120_000, |txn| txn.touch_token("t-seq"))
        .expect("token seq 120");
    assert_eq!(t_seq3.last_used_at, Some(NOW + 120_000));

    // Clock going backwards never regresses timestamps; extremes do not panic.
    let back_session = store
        .write(actor.clone(), NOW + 30_000, |txn| txn.touch_session("s61"))
        .expect("clock back session");
    assert_eq!(back_session.last_seen_at, Some(NOW + 61_000));
    let back_token = store
        .write(actor.clone(), NOW + 30_000, |txn| txn.touch_token("t61"))
        .expect("clock back token");
    assert_eq!(back_token.last_used_at, Some(NOW + 61_000));
    let past_session = store
        .write(actor.clone(), NOW - 1, |txn| txn.touch_session("s-past"))
        .expect("before created");
    assert_eq!(past_session.last_seen_at, None);
    let past_token = store
        .write(actor.clone(), NOW - 1, |txn| txn.touch_token("t-past"))
        .expect("before created token");
    assert_eq!(past_token.last_used_at, None);
    let ext_session = store
        .write(actor.clone(), i64::MAX - 1, |txn| {
            txn.touch_session("s-ext")
        })
        .expect("extreme forward");
    assert_eq!(ext_session.last_seen_at, Some(i64::MAX - 1));
    let ext_back = store
        .write(actor.clone(), i64::MIN, |txn| txn.touch_session("s-ext"))
        .expect("extreme back");
    assert_eq!(ext_back.last_seen_at, Some(i64::MAX - 1));
    let ext_token = store
        .write(actor.clone(), i64::MAX, |txn| txn.touch_token("t-ext"))
        .expect("extreme token");
    assert_eq!(ext_token.last_used_at, Some(i64::MAX));
    let ext_token_back = store
        .write(actor.clone(), i64::MIN, |txn| txn.touch_token("t-ext"))
        .expect("extreme token back");
    assert_eq!(ext_token_back.last_used_at, Some(i64::MAX));

    // No audit rows are added by any touch call.
    assert_eq!(audit_count(&store), audits_before);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_by_id("s60").unwrap().unwrap().last_seen_at,
        Some(NOW + TOUCH_INTERVAL_MS)
    );
    assert_eq!(
        view.token_by_id("t60").unwrap().unwrap().last_used_at,
        Some(NOW + TOUCH_INTERVAL_MS)
    );
    drop(view);
    assert!(matches!(
        store.write(actor.clone(), NOW, |txn| txn.touch_session("missing")),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.write(actor.clone(), NOW, |txn| txn.touch_token("missing")),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.write(actor.clone(), NOW, |txn| txn.touch_session("")),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(audit_count(&store), audits_before);
}

fn create_first_admin(store: &Store, actor: &ActorContext, id: &str, username: &str, phc: &str) {
    let audit = make_audit(&format!("audit-bootstrap-{id}"), "bootstrap.first_admin");
    let actor = actor.clone();
    let id = id.to_string();
    let username = username.to_string();
    let phc = phc.to_string();
    store
        .write(actor, NOW, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id,
                    username,
                    password_hash: phc,
                },
            )
        })
        .expect("create first admin");
}

#[test]
fn rehash_password_hash_is_conditional_preserves_tokens_and_is_not_set_user_password() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, &actor, "root-rehash", "rootrehash", "root-phc");
    create_user(
        &store,
        &actor,
        "u-rehash",
        "urehash",
        "old-phc",
        UserRole::Operator,
    )
    .expect("user");
    create_session(
        &store,
        &actor,
        NOW,
        "s-rehash",
        "s-rehash",
        "u-rehash",
        LATER * 2,
    )
    .expect("session");
    create_token(
        &store, &actor, NOW, "t-rehash", "t-rehash", "u-rehash", None,
    )
    .expect("token");
    let audits_before = audit_count(&store);

    // Mismatch expected_old_phc: typed Conflict, no hash/token/audit change.
    let audit = make_audit("audit-rehash-mismatch", "user.rehash");
    let actor_clone = actor.clone();
    let mismatch = store.write(actor_clone, LATER, move |txn| {
        txn.rehash_password_hash(&audit, "u-rehash", "wrong-old-phc", "new-phc-1")
    });
    match mismatch {
        Err(StoreError::Conflict(message)) => {
            assert!(message.contains("mismatch"), "message: {message}");
        }
        other => panic!("expected Conflict mismatch: {other:?}"),
    }
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-rehash")
            .unwrap()
            .unwrap()
            .password_hash(),
        "old-phc"
    );
    assert_eq!(
        view.session_by_id("s-rehash").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-rehash").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);

    // Disabled user: typed Denied, no hash/audit change.
    let audit = make_audit("audit-disable-rehash-user", "user.disable");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 5, move |txn| {
            txn.disable_user(&audit, "u-rehash")
        })
        .expect("disable rehash user");
    let audits_before_denied = audit_count(&store);
    let audit = make_audit("audit-rehash-disabled", "user.rehash");
    let actor_clone = actor.clone();
    let disabled_result = store.write(actor_clone, NOW + 6, move |txn| {
        txn.rehash_password_hash(&audit, "u-rehash", "old-phc", "new-phc-2")
    });
    assert!(matches!(disabled_result, Err(StoreError::Denied(_))));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-rehash")
            .unwrap()
            .unwrap()
            .password_hash(),
        "old-phc"
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before_denied);
    drop(view);

    // Re-enable, create a new PAT/session, then rehash: only hash changes, PAT/session preserved.
    let audit = make_audit("audit-enable-rehash-user", "user.enable");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 7, move |txn| {
            txn.set_user_disabled(&audit, "u-rehash", None)
        })
        .expect("enable rehash user");
    create_session(
        &store,
        &actor,
        NOW,
        "s-rehash-2",
        "s-rehash-2",
        "u-rehash",
        LATER * 2,
    )
    .expect("session 2");
    create_token(
        &store,
        &actor,
        NOW,
        "t-rehash-2",
        "t-rehash-2",
        "u-rehash",
        None,
    )
    .expect("token 2");
    let audits_before_ok = audit_count(&store);
    let audit = make_audit("audit-rehash-ok", "user.rehash");
    let actor_clone = actor.clone();
    let rehashed = store
        .write(actor_clone, NOW + 8, move |txn| {
            txn.rehash_password_hash(&audit, "u-rehash", "old-phc", "new-phc-3")
        })
        .expect("rehash ok");
    assert_eq!(rehashed.password_hash(), "new-phc-3");
    assert!(!format!("{rehashed:?}").contains("new-phc-3"));
    assert_eq!(audit_count(&store), audits_before_ok + 1);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-rehash")
            .unwrap()
            .unwrap()
            .password_hash(),
        "new-phc-3"
    );
    assert_eq!(
        view.token_by_id("t-rehash-2").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(
        view.session_by_id("s-rehash-2")
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    assert_eq!(
        view.token_active_by_hash(&patrol_store::sha256_hex(b"t-rehash-2"), NOW + 9)
            .unwrap()
            .unwrap()
            .id,
        "t-rehash-2"
    );
    assert_eq!(
        view.session_active_by_hash(&patrol_store::sha256_hex(b"s-rehash-2"), NOW + 9)
            .unwrap()
            .unwrap()
            .id,
        "s-rehash-2"
    );
    let entry = view.audit_entry("audit-rehash-ok").unwrap().unwrap();
    assert_eq!(entry.action, "user.rehash");
    drop(view);

    // Old expected hash no longer matches; duplicate audit id rolls back hash update.
    let audit = make_audit("audit-rehash-old-again", "user.rehash");
    let result = store.write(actor.clone(), NOW + 10, move |txn| {
        txn.rehash_password_hash(&audit, "u-rehash", "old-phc", "new-phc-4")
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let audits_before_dup = audit_count(&store);
    let audit = make_audit("audit-rehash-ok", "user.rehash");
    let result = store.write(actor.clone(), NOW + 10, move |txn| {
        txn.rehash_password_hash(&audit, "u-rehash", "new-phc-3", "new-phc-5")
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-rehash")
            .unwrap()
            .unwrap()
            .password_hash(),
        "new-phc-3"
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before_dup);
    drop(view);
    let audit = make_audit("audit-rehash-missing", "user.rehash");
    let result = store.write(actor.clone(), NOW + 10, move |txn| {
        txn.rehash_password_hash(&audit, "missing", "old", "new")
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    let audit = make_audit("audit-rehash-empty", "user.rehash");
    let result = store.write(actor, NOW + 10, move |txn| {
        txn.rehash_password_hash(&audit, "u-rehash", "new-phc-3", "")
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
}

#[test]
fn write_txn_reads_expose_auth_views_and_see_uncommitted_changes_in_same_txn() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, &actor, "admin-a", "admina", "phc-a");
    create_user(
        &store,
        &actor,
        "admin-b",
        "adminb",
        "phc-b",
        UserRole::Admin,
    )
    .expect("admin b");
    create_user(
        &store,
        &actor,
        "user-c",
        "userc",
        "phc-c",
        UserRole::Operator,
    )
    .expect("user c");
    create_user(
        &store,
        &actor,
        "user-dis",
        "userdis",
        "phc-d",
        UserRole::Viewer,
    )
    .expect("user disabled");
    // Disable admin-b and user-dis (admin-a remains active admin).
    let audit = make_audit("audit-disable-b", "user.disable");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.disable_user(&audit, "admin-b")
        })
        .expect("disable admin b");
    let audit = make_audit("audit-disable-d", "user.disable");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.disable_user(&audit, "user-dis")
        })
        .expect("disable user d");
    create_session(&store, &actor, NOW, "s-a", "s-a", "admin-a", NOW + 1000).expect("s a");
    create_session(&store, &actor, NOW, "s-rev", "s-rev", "user-c", NOW + 1000).expect("s rev");
    create_session(&store, &actor, NOW, "s-exp", "s-exp", "user-c", NOW + 50).expect("s exp");
    create_token(&store, &actor, NOW, "t-a", "t-a", "admin-a", None).expect("t a");
    create_token(&store, &actor, NOW, "t-rev", "t-rev", "user-c", None).expect("t rev");
    create_token(
        &store,
        &actor,
        NOW,
        "t-exp",
        "t-exp",
        "user-c",
        Some(NOW + 50),
    )
    .expect("t exp");
    let audit = make_audit("audit-revoke-s-rev", "session.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 1, move |txn| {
            txn.revoke_session(&audit, "s-rev")
        })
        .expect("revoke s");
    let audit = make_audit("audit-revoke-t-rev", "token.revoke");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 2, move |txn| {
            txn.revoke_token(&audit, "t-rev")
        })
        .expect("revoke t");

    let s_a_hash = patrol_store::sha256_hex(b"s-a");
    let t_a_hash = patrol_store::sha256_hex(b"t-a");
    let live_session_hash = patrol_store::sha256_hex(b"s-live");
    let live_token_hash = patrol_store::sha256_hex(b"t-live");
    let audit = make_audit("audit-live-user", "user.create");
    let s_live_hash_clone = live_session_hash.clone();
    let t_live_hash_clone = live_token_hash.clone();
    store
        .write(actor.clone(), NOW + 50, move |txn| {
            let user_a = txn.user_by_id("admin-a")?.expect("admin a");
            assert_eq!(user_a.role, UserRole::Admin);
            assert_eq!(user_a.password_hash(), "phc-a");
            assert_eq!(
                txn.user_by_username("ADMINA")?
                    .expect("case insensitive")
                    .id,
                "admin-a"
            );
            assert!(txn.user_by_id("missing")?.is_none());
            let active_users: Vec<String> = txn
                .users_by_disabled(false)?
                .into_iter()
                .map(|user| user.id)
                .collect();
            assert_eq!(active_users, vec!["admin-a", "user-c"]);
            let disabled_users: Vec<String> = txn
                .users_by_disabled(true)?
                .into_iter()
                .map(|user| user.id)
                .collect();
            assert_eq!(disabled_users, vec!["admin-b", "user-dis"]);
            assert_eq!(txn.active_admin_count()?, 1);
            assert_eq!(txn.active_admin_count_excluding("admin-a")?, 0);
            assert_eq!(txn.active_admin_count_excluding("user-c")?, 1);

            // Session/token reads by id and hash, including state/expiry/revocation checks.
            assert_eq!(txn.session_by_id("s-a")?.expect("s a").user_id, "admin-a");
            assert_eq!(txn.session_by_hash(&s_a_hash)?.expect("s a hash").id, "s-a");
            assert_eq!(
                txn.session_active_by_id("s-a", NOW + 50)?
                    .expect("active s a")
                    .id,
                "s-a"
            );
            assert_eq!(
                txn.session_active_by_hash(&s_a_hash, NOW + 50)?
                    .expect("active s a hash")
                    .id,
                "s-a"
            );
            assert!(txn.session_active_by_id("s-a", NOW + 1000)?.is_none());
            assert!(txn.session_active_by_id("s-rev", NOW + 50)?.is_none());
            assert!(txn.session_active_by_id("s-exp", NOW + 50)?.is_none());
            assert!(txn.session_active_by_id("s-exp", NOW + 49)?.is_some());
            assert_eq!(
                txn.sessions_for_user("user-c")?
                    .iter()
                    .map(|session| session.id.as_str())
                    .collect::<Vec<_>>(),
                vec!["s-exp", "s-rev"]
            );
            assert_eq!(txn.token_by_id("t-a")?.expect("t a").user_id, "admin-a");
            assert_eq!(txn.token_by_hash(&t_a_hash)?.expect("t a hash").id, "t-a");
            assert_eq!(
                txn.token_active_by_id("t-a", NOW + 50)?
                    .expect("active t a")
                    .id,
                "t-a"
            );
            assert_eq!(
                txn.token_active_by_hash(&t_a_hash, i64::MAX)?
                    .expect("non expiring token")
                    .id,
                "t-a"
            );
            assert!(txn.token_active_by_id("t-rev", NOW + 50)?.is_none());
            assert!(txn.token_active_by_id("t-exp", NOW + 50)?.is_none());
            assert!(txn.token_active_by_id("t-exp", NOW + 49)?.is_some());
            assert_eq!(
                txn.tokens_for_user("user-c")?
                    .iter()
                    .map(|token| token.id.as_str())
                    .collect::<Vec<_>>(),
                vec!["t-exp", "t-rev"]
            );
            assert!(matches!(
                txn.session_by_hash("not-a-hash"),
                Err(StoreError::Validation(_))
            ));
            assert!(matches!(
                txn.token_by_hash("not-a-hash"),
                Err(StoreError::Validation(_))
            ));

            // Uncommitted writes in the same transaction are visible to WriteTxn reads.
            let new_user = NewUser {
                id: "u-live".to_string(),
                username: "ulive".to_string(),
                password_hash: "phc-live".to_string(),
                role: UserRole::Admin,
                disabled_at: None,
            };
            txn.create_user(&audit, new_user)?;
            assert_eq!(
                txn.user_by_id("u-live")?.expect("live user").role,
                UserRole::Admin
            );
            assert_eq!(
                txn.user_by_username("ULIVE")?.expect("live username").id,
                "u-live"
            );
            assert_eq!(txn.active_admin_count()?, 2);
            assert_eq!(txn.active_admin_count_excluding("u-live")?, 1);
            let session_audit = audit_record_for_live("session.create", "s-live");
            txn.create_session(
                &session_audit,
                NewSession {
                    id: "s-live".to_string(),
                    session_hash: s_live_hash_clone.clone(),
                    user_id: "u-live".to_string(),
                    expires_at: NOW + 500,
                },
            )?;
            let token_audit = audit_record_for_live("token.create", "t-live");
            txn.create_token(
                &token_audit,
                NewToken {
                    id: "t-live".to_string(),
                    token_hash: t_live_hash_clone.clone(),
                    user_id: "u-live".to_string(),
                    label: "pat".to_string(),
                    expires_at: Some(NOW + 500),
                },
            )?;
            assert_eq!(
                txn.session_active_by_hash(&s_live_hash_clone, NOW + 50)?
                    .expect("live session")
                    .id,
                "s-live"
            );
            assert_eq!(
                txn.token_active_by_id("t-live", NOW + 50)?
                    .expect("live token")
                    .id,
                "t-live"
            );
            Ok(())
        })
        .expect("write txn reads");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_username("ulive").unwrap().unwrap().role,
        UserRole::Admin
    );
    assert_eq!(
        view.session_active_by_hash(&live_session_hash, NOW + 50)
            .unwrap()
            .unwrap()
            .id,
        "s-live"
    );
    assert_eq!(
        view.token_active_by_hash(&live_token_hash, NOW + 50)
            .unwrap()
            .unwrap()
            .id,
        "t-live"
    );
    assert_eq!(view.active_admin_count().unwrap(), 2);
}

fn audit_record_for_live(action: &str, seed: &str) -> AuditRecord {
    AuditRecord::new(format!("audit-live-{seed}"), action, "test", "ok")
}

#[test]
fn denied_error_rolls_back_write_and_record_denial_is_a_separate_audit_commit() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("alice");
    create_card(&store, &actor, "base-card", "repo", "BASE", "{}").expect("base card");
    let audits_before = audit_count(&store);
    let card_audit = make_audit("audit-denied-effect", "card.create");
    let result: Result<(), StoreError> = store.write(actor.clone(), LATER, move |txn| {
        txn.create_card(
            &card_audit,
            NewCard::new("denied-card", "repo", "DENIED", CardKind::Wave),
        )?;
        Err(StoreError::Denied("forbidden action".to_string()))
    });
    match result {
        Err(StoreError::Denied(message)) => {
            assert!(message.contains("forbidden"), "message: {message}");
        }
        other => panic!("expected Denied: {other:?}"),
    }
    let view = store.read_view().unwrap();
    assert!(view.card_by_id("denied-card").unwrap().is_none());
    assert!(view.audit_entry("audit-denied-effect").unwrap().is_none());
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);

    // Pure Denied from auth-style closure also propagates typed as Denied.
    let result: Result<(), StoreError> = store.write(actor.clone(), LATER, |_| {
        Err(StoreError::Denied("role cannot perform action".to_string()))
    });
    assert!(matches!(result, Err(StoreError::Denied(_))));
    assert_eq!(audit_count(&store), audits_before);

    // Caller records denial in its own commit; domain rows/audit of success remain untouched.
    let mut denial = make_audit("audit-denial-commit", "card.create");
    denial.result = "denied".to_string();
    denial.target_type = "card".to_string();
    denial.target_id = Some("denied-card".to_string());
    denial.reason = Some("forbidden action".to_string());
    store
        .record_denial(actor.clone(), LATER, &denial)
        .expect("record denial");
    let view = store.read_view().unwrap();
    assert!(view.card_by_id("denied-card").unwrap().is_none());
    assert_eq!(view.audit_entries().unwrap().len(), audits_before + 1);
    let entry = view.audit_entry("audit-denial-commit").unwrap().unwrap();
    assert_eq!(entry.result, "denied");
    assert_eq!(entry.reason.as_deref(), Some("forbidden action"));
    assert_eq!(entry.target_id.as_deref(), Some("denied-card"));
    drop(view);

    // Last-admin denial from set_user_role also propagates as Denied and rolls back fully.
    let temp2 = TestDir::new();
    let store2 = open_store(&temp2.state_path());
    create_first_admin(&store2, &actor, "only-admin", "onlyadmin", "phc");
    let audits_before = audit_count(&store2);
    let role_audit = make_audit("audit-denied-role", "user.role");
    let actor_clone = actor.clone();
    let denied = store2.write(actor_clone, LATER, move |txn| {
        txn.set_user_role(&role_audit, "only-admin", UserRole::Operator)
    });
    assert!(matches!(denied, Err(StoreError::Denied(_))));
    let view = store2.read_view().unwrap();
    assert_eq!(
        view.user_by_id("only-admin").unwrap().unwrap().role,
        UserRole::Admin
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);
    let denial = make_audit("audit-denied-role-commit", "user.role");
    let mut denial = denial;
    denial.result = "denied".to_string();
    denial.reason = Some("last active admin".to_string());
    store2
        .record_denial(actor, LATER, &denial)
        .expect("record role denial");
    assert_eq!(audit_count(&store2), audits_before + 1);
}

#[test]
fn auth_methods_handle_i64_extremes_without_panic_and_keep_defaults() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    let audit = make_audit("audit-extreme-admin", "bootstrap.first_admin");
    let actor_clone = actor.clone();
    let admin = store
        .write(actor_clone, i64::MIN, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id: "ext-admin".to_string(),
                    username: "extadmin".to_string(),
                    password_hash: "phc".to_string(),
                },
            )
        })
        .expect("bootstrap at i64::MIN");
    assert_eq!(admin.created_at, i64::MIN);
    assert_eq!(admin.role, UserRole::Admin);
    let session = create_session(
        &store,
        &actor,
        NOW,
        "s-extreme",
        "s-extreme",
        "ext-admin",
        i64::MAX,
    )
    .expect("session with max expiry");
    assert_eq!(session.expires_at, i64::MAX);
    let token = create_token(
        &store,
        &actor,
        NOW,
        "t-extreme",
        "t-extreme",
        "ext-admin",
        None,
    )
    .expect("token");
    assert_eq!(token.expires_at, None);
    let touched = store
        .write(actor.clone(), i64::MAX - 1, |txn| {
            txn.touch_session("s-extreme")
        })
        .expect("touch near max");
    assert_eq!(touched.last_seen_at, Some(i64::MAX - 1));
    let back = store
        .write(actor.clone(), i64::MIN, |txn| {
            txn.touch_session("s-extreme")
        })
        .expect("touch at min");
    assert_eq!(back.last_seen_at, Some(i64::MAX - 1));
    let touched_token = store
        .write(actor, i64::MAX, |txn| txn.touch_token("t-extreme"))
        .expect("token touch max");
    assert_eq!(touched_token.last_used_at, Some(i64::MAX));
}

#[test]
fn create_first_admin_audit_failure_rolls_back_user_and_audit() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    let dup_audit = make_audit("audit-bootstrap-dup", "seed");
    store
        .record_denial(actor.clone(), NOW, &dup_audit)
        .expect("seed duplicate audit id");
    let audits_before = audit_count(&store);
    let actor_clone = actor.clone();
    let audit = make_audit("audit-bootstrap-dup", "bootstrap.first_admin");
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.create_first_admin(
            &audit,
            NewFirstAdmin {
                id: "rolled-admin".to_string(),
                username: "rolled".to_string(),
                password_hash: "phc".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    assert!(view.users().unwrap().is_empty());
    assert_eq!(view.active_admin_count().unwrap(), 0);
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
    drop(view);
    let admin = bootstrap_admin(&store, "fresh-admin", "fresh", "phc");
    assert_eq!(admin.role, UserRole::Admin);
}

#[test]
fn set_user_role_missing_and_empty_inputs_are_typed_without_effect() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, &actor, "root-r", "rootr", "phc");
    let audits_before = audit_count(&store);
    let audit = make_audit("audit-role-missing", "user.role");
    let actor_clone = actor.clone();
    let missing = store.write(actor_clone, NOW, move |txn| {
        txn.set_user_role(&audit, "missing", UserRole::Operator)
    });
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
    let audit = make_audit("audit-role-empty", "user.role");
    let actor_clone = actor.clone();
    let empty = store.write(actor_clone, NOW, move |txn| {
        txn.set_user_role(&audit, "", UserRole::Operator)
    });
    assert!(matches!(empty, Err(StoreError::Validation(_))));
    assert_eq!(audit_count(&store), audits_before);
}
