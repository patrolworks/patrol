//! Typed store API, transaction/audit/outbox/idempotency and inherited-nit coverage (R1.4.2).

use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use rusqlite::{Connection, OpenFlags};

use crate::backup::RestorePhase;
use crate::error::map_sqlite;
use crate::security::{DB_FILENAME, LOCK_FILENAME, WAL_FILENAME};
use crate::{
    restore_backup, sha256_hex, ActorContext, ActorKind, Artifact, ArtifactMeta, AuditRecord, Card,
    CardKind, CardState, CardUpdate, ExecState, Execution, ExecutionUpdate, NewApproval,
    NewArtifact, NewCard, NewExecution, NewFirstAdmin, NewOutbox, NewProblem, NewQuota,
    NewQuotaClosure, NewQuotaHold, NewReceipt, NewScore, NewSelection, NewSession, NewToken,
    NewUser, Origin, OutboxEntry, OutboxResolution, OutboxStatus, RequestInput, Session, Stage,
    Store, StoreConfig, StoreError, Token, User, UserRole, WriteTxn, MAX_ARTIFACT_BYTES,
};
use rusqlite::params;

const NOW: i64 = 1_700_000_000_000;
const LATER: i64 = NOW + 1_000;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-store-api-test-{}-{}",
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

    fn path(&self) -> &Path {
        &self.path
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

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

fn uid_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").uid()
}

fn human_actor(actor_id: &str) -> ActorContext {
    let mut actor = ActorContext::new(actor_id, ActorKind::Human, Origin::Cli);
    actor.repo = Some("repo".to_string());
    actor
}

fn make_audit(id: &str, action: &str, target_type: &str, result: &str) -> AuditRecord {
    AuditRecord::new(id, action, target_type, result)
}

static AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_audit(action: &str) -> AuditRecord {
    let sequence = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    AuditRecord::new(format!("audit-auto-{sequence}"), action, "test", "ok")
}

fn create_card(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    repo: &str,
    key: &str,
    kind: CardKind,
) -> Card {
    let actor = actor.clone();
    let id = id.to_string();
    let repo = repo.to_string();
    let key = key.to_string();
    let audit = make_audit(&format!("audit-create-{id}"), "card.create", "card", "ok");
    store
        .write(actor, NOW, move |txn| {
            txn.create_card(&audit, NewCard::new(id, repo, key, kind))
        })
        .expect("create card")
}

fn raw_write<T, F>(store: &Store, operation: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce(&mut rusqlite::Connection) -> Result<T, StoreError> + Send + 'static,
{
    store.run_writer(operation)
}

fn count_rows(store: &Store, table: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table}");
    raw_write(store, move |conn| {
        conn.query_row(&sql, [], |row| row.get(0))
            .map_err(map_sqlite)
    })
    .expect("count rows")
}

#[test]
fn card_create_update_cas_key_validation_and_no_replace() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");

    // Nit 2: key rejects empty/space/TAB edges in the typed API (SQLite trim only removes spaces).
    for (index, key) in ["", " ", "\t", "R1\t", "\tR1", "R 1"].iter().enumerate() {
        let actor = actor.clone();
        let key = key.to_string();
        let key_display = key.clone();
        let audit = make_audit(
            &format!("audit-bad-key-{index}"),
            "card.create",
            "card",
            "ok",
        );
        let result = store.write(actor, NOW, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new(format!("bad-{index}"), "repo", key, CardKind::Wave),
            )
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "key {key_display:?} must be rejected: {result:?}"
        );
    }
    // D2: negative version/attempt are rejected in the API too.
    let actor = actor.clone();
    let audit = make_audit("audit-neg-version", "card.create", "card", "ok");
    let mut bad = NewCard::new("neg-version", "repo", "N", CardKind::Wave);
    bad.version = -1;
    assert!(matches!(
        store.write(actor.clone(), NOW, move |txn| txn.create_card(&audit, bad)),
        Err(StoreError::Validation(_))
    ));
    let audit = make_audit("audit-neg-attempt", "card.create", "card", "ok");
    let mut bad = NewCard::new("neg-attempt", "repo", "N2", CardKind::Wave);
    bad.attempt = Some(-1);
    assert!(matches!(
        store.write(actor.clone(), NOW, move |txn| txn.create_card(&audit, bad)),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(count_rows(&store, "cards"), 0);

    let card = create_card(&store, &actor, "keep", "repo", "R1", CardKind::Wave);
    assert_eq!(card.version, 1);
    assert_eq!(card.created_by, "alice");

    // Nit 3: duplicate id with different repo/key must fail as plain INSERT, never REPLACE.
    let actor_clone = actor.clone();
    let audit = make_audit("audit-replace-attempt", "card.create", "card", "ok");
    let mut replacement = NewCard::new("keep", "other-repo", "R2", CardKind::Card);
    replacement.title = "replacement".to_string();
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.create_card(&audit, replacement)
    });
    assert!(
        matches!(result, Err(StoreError::Conflict(_))),
        "got {result:?}"
    );
    let view = store.read_view().expect("read view");
    let stored = view.card_by_id("keep").unwrap().expect("original card");
    assert_eq!(stored.repo, "repo");
    assert_eq!(stored.key, "R1");
    assert_eq!(stored.kind, CardKind::Wave);
    assert_eq!(stored.title, "");
    assert_eq!(count_rows(&store, "cards"), 1);
    drop(view);

    // CAS success increments version and fills audit.card_version when omitted.
    let actor_clone = actor.clone();
    let update_audit = make_audit("audit-update-1", "card.update", "card", "ok");
    let updated = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_card(
                &update_audit,
                CardUpdate {
                    id: "keep".to_string(),
                    expected_version: 1,
                    title: "Updated".to_string(),
                    state: CardState::Running,
                    stage: Some(Stage::SpecReview),
                    attempt: Some(2),
                    workflow: Some("default".to_string()),
                    payload: "{\"x\":1}".to_string(),
                },
            )
        })
        .expect("update card");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.title, "Updated");
    assert_eq!(updated.state, CardState::Running);
    assert_eq!(updated.stage, Some(Stage::SpecReview));
    assert_eq!(updated.attempt, Some(2));
    assert_eq!(updated.workflow.as_deref(), Some("default"));
    assert_eq!(updated.payload, "{\"x\":1}");

    // CAS stale version -> Conflict, no audit/effect.
    let actor_clone = actor.clone();
    let stale_audit = make_audit("audit-update-stale", "card.update", "card", "ok");
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.update_card(
            &stale_audit,
            CardUpdate {
                id: "keep".to_string(),
                expected_version: 1,
                title: "Stale".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "stale".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    // Missing card -> NotFound.
    let actor_clone = actor.clone();
    let missing_audit = make_audit("audit-update-missing", "card.update", "card", "ok");
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.update_card(
            &missing_audit,
            CardUpdate {
                id: "missing".to_string(),
                expected_version: 1,
                title: "Missing".to_string(),
                state: CardState::Backlog,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));

    let view = store.read_view().unwrap();
    let final_card = view.card_by_id("keep").unwrap().unwrap();
    assert_eq!(final_card.version, 2);
    assert_eq!(final_card.title, "Updated");
    let entries = view.audit_entries().unwrap();
    assert_eq!(
        entries.len(),
        2,
        "only create and successful update audit rows"
    );
    let update_entry = entries
        .iter()
        .find(|entry| entry.id == "audit-update-1")
        .expect("update audit row");
    assert_eq!(update_entry.card_version, Some(2));
    assert!(entries.iter().all(|entry| entry.id != "audit-update-stale"));
}

#[test]
fn rollback_is_total_for_effect_audit_and_outbox_on_closure_error() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "c1", "repo", "R1", CardKind::Wave);
    let audit_before = count_rows(&store, "audit_log");
    let outbox_before = count_rows(&store, "outbox");

    let actor_clone = actor.clone();
    let result: Result<(), StoreError> = store.write(actor_clone, LATER, move |txn| {
        let a1 = make_audit("rollback-card", "card.update", "card", "ok");
        txn.update_card(
            &a1,
            CardUpdate {
                id: "c1".to_string(),
                expected_version: 1,
                title: "ShouldRollback".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "rolled".to_string(),
            },
        )?;
        let a2 = make_audit("rollback-outbox", "outbox.enqueue", "outbox", "ok");
        txn.enqueue_outbox(
            &a2,
            NewOutbox {
                id: "ob-rollback".to_string(),
                dispatch_key: "dk-rollback".to_string(),
                effect_type: "effect".to_string(),
                payload: "{}".to_string(),
            },
        )?;
        Err(StoreError::Validation("stop after effects".to_string()))
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    assert_eq!(count_rows(&store, "audit_log"), audit_before);
    assert_eq!(count_rows(&store, "outbox"), outbox_before);
    let view = store.read_view().unwrap();
    let card = view.card_by_id("c1").unwrap().unwrap();
    assert_eq!(card.version, 1);
    assert_eq!(card.title, "");
    assert!(view.audit_entry("rollback-card").unwrap().is_none());
    assert!(view.outbox_by_id("ob-rollback").unwrap().is_none());

    // Also rollback when a later audit insertion fails (duplicate audit id).
    drop(view);
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, LATER, move |txn| {
        let good = make_audit("audit-create-c1", "card.update", "card", "ok");
        txn.update_card(
            &good,
            CardUpdate {
                id: "c1".to_string(),
                expected_version: 1,
                title: "duplicate audit".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )?;
        let duplicate_audit = make_audit("audit-create-c1", "card.update", "card", "ok");
        txn.update_card(
            &duplicate_audit,
            CardUpdate {
                id: "c1".to_string(),
                expected_version: 2,
                title: "unreachable".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )?;
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    let card = view.card_by_id("c1").unwrap().unwrap();
    assert_eq!(card.version, 1);
    assert_eq!(count_rows(&store, "audit_log"), audit_before);
}

#[test]
fn concurrent_cas_update_has_exactly_one_winner_with_barrier() {
    let temp = TestDir::new();
    let store = Arc::new(open_store(&temp.state_path()));
    let actor = human_actor("alice");
    create_card(&store, &actor, "race", "repo", "RACE", CardKind::Wave);
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for index in 0..4 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let actor = actor.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(&format!("audit-race-{index}"), "card.update", "card", "ok");
            let result = store.write(actor, LATER, move |txn| {
                txn.update_card(
                    &audit,
                    CardUpdate {
                        id: "race".to_string(),
                        expected_version: 1,
                        title: format!("winner-{index}"),
                        state: CardState::Running,
                        stage: None,
                        attempt: None,
                        workflow: None,
                        payload: "{}".to_string(),
                    },
                )
            });
            (index, result.map(|card| card.title))
        }));
    }
    let mut wins = Vec::new();
    let mut conflicts = 0usize;
    for handle in handles {
        let (index, result) = handle.join().expect("thread");
        match result {
            Ok(title) => {
                assert_eq!(title, format!("winner-{index}"));
                wins.push(index);
            }
            Err(StoreError::Conflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected race error: {other:?}"),
        }
    }
    assert_eq!(wins.len(), 1, "exactly one CAS winner");
    assert_eq!(conflicts, 3);
    let view = store.read_view().unwrap();
    let card = view.card_by_id("race").unwrap().unwrap();
    assert_eq!(card.version, 2);
    assert_eq!(card.title, format!("winner-{}", wins[0]));
}

#[test]
fn requests_replay_conflict_origin_and_atomicity() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "req-card", "repo", "RQ", CardKind::Wave);
    create_card(&store, &actor, "other-card", "repo", "RQ2", CardKind::Wave);
    assert_eq!(Origin::parse("email"), None);
    assert_eq!(Origin::parse("web"), Some(Origin::Web));
    assert_eq!(Origin::parse("cli"), Some(Origin::Cli));
    assert_eq!(Origin::parse("system"), Some(Origin::System));

    let input = RequestInput {
        id: "req-1".to_string(),
        request_id: "rq-1".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: r#"{"decision":"yes"}"#.to_string(),
    };
    let actor_clone = actor.clone();
    let audit1 = make_audit("audit-req-1", "request.apply", "request", "ok");
    let input_first = input.clone();
    let first = store
        .write(actor_clone, NOW, move |txn| {
            txn.execute_request(&audit1, input_first, "approved", None, |_| Ok(()))
        })
        .expect("first request");
    assert!(!first.replayed);
    assert_eq!(
        first.request.payload_sha256,
        sha256_hex(br#"{"decision":"yes"}"#)
    );
    assert_eq!(first.request.result.as_deref(), Some("approved"));
    assert_eq!(first.request.status, "done");
    assert_eq!(first.request.origin, Origin::Cli);
    assert_eq!(first.request.completed_at, Some(NOW));
    let view = store.read_view().unwrap();
    let card = view.card_by_id("req-card").unwrap().unwrap();
    assert_eq!(card.version, 2);
    assert_eq!(
        card.payload, "{}",
        "request must not overwrite card payload with command payload"
    );
    assert_eq!(
        view.audit_entries().unwrap().len(),
        3,
        "2 cards + 1 request audit"
    );
    drop(view);

    // Replay: same actor/request_id/intent returns the persisted result and does not run the
    // effect closure, CAS, audit or rewrite the stored result.
    let effect_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut replay_input = input.clone();
    replay_input.id = "req-replay-id".to_string();
    let actor_clone = actor.clone();
    let replay_audit = make_audit("audit-req-replay", "request.apply", "request", "ok");
    let effect_calls_for_replay = Arc::clone(&effect_calls);
    let replay = store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(
                &replay_audit,
                replay_input,
                "different-result",
                None,
                move |_| {
                    effect_calls_for_replay.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
        })
        .expect("replay");
    assert!(replay.replayed);
    assert_eq!(effect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(replay.request.id, "req-1");
    assert_eq!(replay.request.result, first.request.result);
    assert_eq!(count_rows(&store, "requests"), 1);
    assert_eq!(count_rows(&store, "audit_log"), 3);
    assert_eq!(
        store
            .read_view()
            .unwrap()
            .card_by_id("req-card")
            .unwrap()
            .unwrap()
            .version,
        2
    );

    // Any differing identity field -> Conflict before CAS/effects.
    let conflicts = vec![
        RequestInput {
            payload: "different".to_string(),
            ..input.clone()
        },
        RequestInput {
            action: "different-action".to_string(),
            ..input.clone()
        },
        RequestInput {
            card_id: Some("other-card".to_string()),
            ..input.clone()
        },
        RequestInput {
            expected_version: Some(9),
            ..input.clone()
        },
    ];
    for (index, conflicting) in conflicts.into_iter().enumerate() {
        let actor_clone = actor.clone();
        let conflict_audit = make_audit(
            &format!("audit-req-conflict-{index}"),
            "request.apply",
            "request",
            "ok",
        );
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.execute_request(&conflict_audit, conflicting, "must-not-store", None, |_| {
                Ok(())
            })
        });
        assert!(
            matches!(result, Err(StoreError::Conflict(_))),
            "conflict #{index} must be Conflict: {result:?}"
        );
    }
    assert_eq!(count_rows(&store, "requests"), 1);
    assert_eq!(count_rows(&store, "audit_log"), 3);
    assert_eq!(
        store
            .read_view()
            .unwrap()
            .card_by_id("other-card")
            .unwrap()
            .unwrap()
            .version,
        1
    );

    // New request with stale expected version -> Conflict and no request/audit rows.
    let actor_clone = actor.clone();
    let stale_audit = make_audit("audit-req-stale", "request.apply", "request", "ok");
    let stale = RequestInput {
        id: "req-stale".to_string(),
        request_id: "rq-stale".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: "stale".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(&stale_audit, stale, "stale-result", None, |_| Ok(()))
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    assert_eq!(count_rows(&store, "requests"), 1);
    assert_eq!(count_rows(&store, "audit_log"), 3);

    // Missing card -> NotFound, no rows.
    let actor_clone = actor.clone();
    let missing_audit = make_audit("audit-req-missing", "request.apply", "request", "ok");
    let missing = RequestInput {
        id: "req-missing".to_string(),
        request_id: "rq-missing".to_string(),
        card_id: Some("missing".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: "x".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(&missing_audit, missing, "missing-result", None, |_| Ok(()))
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));

    // Fresh request + effect outbox + audits in one transaction; replay skips effect closure and
    // must not conflict on the already used dispatch_key.
    let actor_clone = actor.clone();
    let combo_audit1 = make_audit("audit-combo-request", "request.apply", "request", "ok");
    let combo_audit2 = make_audit("audit-combo-outbox", "outbox.enqueue", "outbox", "ok");
    let combo_input = RequestInput {
        id: "req-combo".to_string(),
        request_id: "rq-combo".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(2),
        payload: "payload-two".to_string(),
    };
    let combo_outbox = NewOutbox {
        id: "ob-combo".to_string(),
        dispatch_key: "dk-combo".to_string(),
        effect_type: "notify".to_string(),
        payload: "{}".to_string(),
    };
    let combo = store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(
                &combo_audit1,
                combo_input,
                "combo-result",
                None,
                move |txn| {
                    txn.enqueue_outbox(&combo_audit2, combo_outbox)?;
                    Ok(())
                },
            )
        })
        .expect("atomic combo");
    assert!(!combo.replayed);
    assert_eq!(combo.request.result.as_deref(), Some("combo-result"));
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("req-card").unwrap().unwrap().version, 3);
    assert_eq!(
        view.request_by_id("req-combo")
            .unwrap()
            .unwrap()
            .result
            .as_deref(),
        Some("combo-result")
    );
    assert_eq!(
        view.outbox_by_id("ob-combo").unwrap().unwrap().status,
        OutboxStatus::Pending
    );
    drop(view);
    assert_eq!(count_rows(&store, "requests"), 2);
    assert_eq!(count_rows(&store, "outbox"), 1);
    let audits_before = count_rows(&store, "audit_log");
    assert_eq!(audits_before, 5);

    // Replay of the combo request: effect closure not called, so enqueue_outbox does not rerun
    // and no dispatch_key Conflict occurs.
    let actor_clone = actor.clone();
    let replay_combo_audit = make_audit("audit-combo-replay", "request.apply", "request", "ok");
    let replay_combo_input = RequestInput {
        id: "req-combo-replay".to_string(),
        request_id: "rq-combo".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(2),
        payload: "payload-two".to_string(),
    };
    let replay_combo = store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(
                &replay_combo_audit,
                replay_combo_input,
                "ignored-replay-result",
                None,
                |txn| {
                    txn.enqueue_outbox(
                        &make_audit("audit-should-not-run", "outbox.enqueue", "outbox", "ok"),
                        NewOutbox {
                            id: "ob-should-not-run".to_string(),
                            dispatch_key: "dk-combo".to_string(),
                            effect_type: "notify".to_string(),
                            payload: "{}".to_string(),
                        },
                    )?;
                    Ok(())
                },
            )
        })
        .expect("replay combo");
    assert!(replay_combo.replayed);
    assert_eq!(replay_combo.request.result.as_deref(), Some("combo-result"));
    assert_eq!(count_rows(&store, "outbox"), 1);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);

    // Fresh request whose effect fails rolls back card CAS, request and request audit.
    let actor_clone = actor.clone();
    let rollback_audit1 = make_audit(
        "audit-combo-rollback-request",
        "request.apply",
        "request",
        "ok",
    );
    let rollback_audit2 = make_audit(
        "audit-combo-rollback-outbox",
        "outbox.enqueue",
        "outbox",
        "ok",
    );
    let rollback_input = RequestInput {
        id: "req-combo-rollback".to_string(),
        request_id: "rq-combo-rollback".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(3),
        payload: "payload-three".to_string(),
    };
    let duplicate_outbox = NewOutbox {
        id: "ob-dup".to_string(),
        dispatch_key: "dk-combo".to_string(),
        effect_type: "notify".to_string(),
        payload: "{}".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(
            &rollback_audit1,
            rollback_input,
            "rollback-result",
            None,
            move |txn| {
                txn.enqueue_outbox(&rollback_audit2, duplicate_outbox)?;
                Ok(())
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("req-card").unwrap().unwrap().version, 3);
    assert!(view.request_by_id("req-combo-rollback").unwrap().is_none());
    assert!(view.outbox_by_id("ob-dup").unwrap().is_none());
    drop(view);
    assert_eq!(count_rows(&store, "requests"), 2);
    assert_eq!(count_rows(&store, "outbox"), 1);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);

    // Effect closure returning an error also rolls back the fresh request/card/audit.
    let actor_clone = actor.clone();
    let effect_err_audit = make_audit("audit-effect-err", "request.apply", "request", "ok");
    let effect_err_input = RequestInput {
        id: "req-effect-err".to_string(),
        request_id: "rq-effect-err".to_string(),
        card_id: Some("req-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(3),
        payload: "payload-four".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(
            &effect_err_audit,
            effect_err_input,
            "effect-error",
            None,
            |_| Err(StoreError::Validation("effect failed".to_string())),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("req-card").unwrap().unwrap().version, 3);
    assert!(view.request_by_id("req-effect-err").unwrap().is_none());
    drop(view);
    assert_eq!(count_rows(&store, "requests"), 2);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
}

#[test]
fn request_explicit_card_update_changes_content_while_default_preserves_payload() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    let mut initial = NewCard::new("approve-card", "repo", "AC", CardKind::Wave);
    initial.payload = r#"{"spec":"important card content"}"#.to_string();
    let audit = unique_audit("card.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_card(&audit, initial)
        })
        .expect("create approve card");

    // Request without explicit change: only CAS/version increments; card content stays intact.
    let input = RequestInput {
        id: "req-approve-1".to_string(),
        request_id: "rq-approve-1".to_string(),
        card_id: Some("approve-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(1),
        payload: r#"{"decision":"yes"}"#.to_string(),
    };
    let audit = unique_audit("request.apply");
    let actor_clone = actor.clone();
    let outcome = store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(&audit, input, "approved", None, |_| Ok(()))
        })
        .expect("approve request");
    assert_eq!(outcome.request.result.as_deref(), Some("approved"));
    let view = store.read_view().unwrap();
    let card = view.card_by_id("approve-card").unwrap().unwrap();
    assert_eq!(card.version, 2);
    assert_eq!(card.payload, r#"{"spec":"important card content"}"#);
    drop(view);

    // Explicit CardUpdate changes content and links version/result/audit.
    let input = RequestInput {
        id: "req-approve-2".to_string(),
        request_id: "rq-approve-2".to_string(),
        card_id: Some("approve-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(2),
        payload: r#"{"decision":"yes","note":"explicit"}"#.to_string(),
    };
    let change = CardUpdate {
        id: "approve-card".to_string(),
        expected_version: 2,
        title: "Approved".to_string(),
        state: CardState::Ready,
        stage: Some(Stage::PlanReview),
        attempt: Some(1),
        workflow: Some("default".to_string()),
        payload: r#"{"approved":true}"#.to_string(),
    };
    let audit = unique_audit("request.apply");
    let audit_id = audit.id.clone();
    let actor_clone = actor.clone();
    let outcome = store
        .write(actor_clone, LATER + 1, move |txn| {
            txn.execute_request(&audit, input, "updated-content", Some(change), |_| Ok(()))
        })
        .expect("explicit change request");
    assert_eq!(outcome.request.result.as_deref(), Some("updated-content"));
    let view = store.read_view().unwrap();
    let card = view.card_by_id("approve-card").unwrap().unwrap();
    assert_eq!(card.version, 3);
    assert_eq!(card.title, "Approved");
    assert_eq!(card.state, CardState::Ready);
    assert_eq!(card.stage, Some(Stage::PlanReview));
    assert_eq!(card.attempt, Some(1));
    assert_eq!(card.workflow.as_deref(), Some("default"));
    assert_eq!(card.payload, r#"{"approved":true}"#);
    assert_eq!(
        view.audit_entry(&audit_id).unwrap().unwrap().card_version,
        Some(3)
    );
    drop(view);

    // Change must match request card_id/expected_version; mismatch is Validation before effect.
    let input = RequestInput {
        id: "req-approve-bad-change".to_string(),
        request_id: "rq-approve-bad-change".to_string(),
        card_id: Some("approve-card".to_string()),
        action: "approve".to_string(),
        expected_version: Some(3),
        payload: "x".to_string(),
    };
    let bad_change = CardUpdate {
        id: "other".to_string(),
        expected_version: 3,
        title: "Bad".to_string(),
        state: CardState::Done,
        stage: None,
        attempt: None,
        workflow: None,
        payload: "{}".to_string(),
    };
    let audit = unique_audit("request.apply");
    let actor_clone = actor;
    let result = store.write(actor_clone, LATER + 2, move |txn| {
        txn.execute_request(&audit, input, "bad", Some(bad_change), |_| Ok(()))
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("approve-card").unwrap().unwrap().version, 3);
    drop(view);
}

#[test]
fn request_audit_request_id_is_filled_or_must_match_actor_context() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    create_card(
        &store,
        &human_actor("alice"),
        "n1-card",
        "repo",
        "N1",
        CardKind::Wave,
    );

    // Context without request_id: request audit gets the request_id from the request input.
    let actor = human_actor("alice");
    let audit = make_audit("audit-n1-filled", "request.apply", "request", "ok");
    let input = RequestInput {
        id: "req-n1-filled".to_string(),
        request_id: "rq-n1-filled".to_string(),
        card_id: Some("n1-card".to_string()),
        action: "note".to_string(),
        expected_version: Some(1),
        payload: "p".to_string(),
    };
    store
        .write(actor, NOW, move |txn| {
            txn.execute_request(&audit, input, "filled", None, |_| Ok(()))
        })
        .expect("filled request id");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.audit_entry("audit-n1-filled")
            .unwrap()
            .unwrap()
            .request_id
            .as_deref(),
        Some("rq-n1-filled")
    );
    drop(view);

    // Matching actor.request_id is accepted and recorded.
    let mut actor = human_actor("alice");
    actor.request_id = Some("rq-n1-match".to_string());
    let audit = make_audit("audit-n1-match", "request.apply", "request", "ok");
    let input = RequestInput {
        id: "req-n1-match".to_string(),
        request_id: "rq-n1-match".to_string(),
        card_id: Some("n1-card".to_string()),
        action: "note".to_string(),
        expected_version: Some(2),
        payload: "p2".to_string(),
    };
    store
        .write(actor, NOW, move |txn| {
            txn.execute_request(&audit, input, "matched", None, |_| Ok(()))
        })
        .expect("matching request id");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.audit_entry("audit-n1-match")
            .unwrap()
            .unwrap()
            .request_id
            .as_deref(),
        Some("rq-n1-match")
    );
    let audits_before = count_rows(&store, "audit_log");
    let requests_before = count_rows(&store, "requests");
    let version_before = view.card_by_id("n1-card").unwrap().unwrap().version;
    drop(view);

    // Divergent actor.request_id is rejected before any effect/audit/request row.
    let mut actor = human_actor("alice");
    actor.request_id = Some("rq-other".to_string());
    let audit = make_audit("audit-n1-divergent", "request.apply", "request", "ok");
    let input = RequestInput {
        id: "req-n1-div".to_string(),
        request_id: "rq-n1-div".to_string(),
        card_id: Some("n1-card".to_string()),
        action: "note".to_string(),
        expected_version: Some(version_before),
        payload: "p3".to_string(),
    };
    let result = store.write(actor, NOW, move |txn| {
        txn.execute_request(&audit, input, "divergent", None, |_| Ok(()))
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.card_by_id("n1-card").unwrap().unwrap().version,
        version_before
    );
    assert!(view.request_by_id("req-n1-div").unwrap().is_none());
    drop(view);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
    assert_eq!(count_rows(&store, "requests"), requests_before);

    // Empty actor.request_id remains rejected by ActorContext validation before the transaction.
    let mut actor = human_actor("alice");
    actor.request_id = Some(String::new());
    let audit = make_audit("audit-n1-empty", "request.apply", "request", "ok");
    let result = store.write(actor, NOW, move |txn| {
        txn.execute_request(
            &audit,
            RequestInput {
                id: "req-n1-empty".to_string(),
                request_id: "rq-n1-empty".to_string(),
                card_id: None,
                action: "note".to_string(),
                expected_version: None,
                payload: "p".to_string(),
            },
            "empty",
            None,
            |_| Ok(()),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
}
#[test]
fn concurrent_same_request_has_one_effect_and_replays_for_others() {
    let temp = TestDir::new();
    let store = Arc::new(open_store(&temp.state_path()));
    let actor = human_actor("alice");
    create_card(&store, &actor, "rq-card", "repo", "RQC", CardKind::Wave);
    let barrier = Arc::new(Barrier::new(4));
    let effect_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for index in 0..4 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let actor = actor.clone();
        let effect_calls = Arc::clone(&effect_calls);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(
                &format!("audit-rq-race-{index}"),
                "request.apply",
                "request",
                "ok",
            );
            let outbox_audit = make_audit(
                &format!("audit-rq-race-outbox-{index}"),
                "outbox.enqueue",
                "outbox",
                "ok",
            );
            let input = RequestInput {
                id: format!("req-race-{index}"),
                request_id: "same-key".to_string(),
                card_id: Some("rq-card".to_string()),
                action: "approve".to_string(),
                expected_version: Some(1),
                payload: "once".to_string(),
            };
            store.write(actor, NOW, move |txn| {
                txn.execute_request(&audit, input, "once-result", None, move |txn| {
                    effect_calls.fetch_add(1, Ordering::SeqCst);
                    txn.enqueue_outbox(
                        &outbox_audit,
                        NewOutbox {
                            id: format!("ob-race-{index}"),
                            dispatch_key: "dk-race".to_string(),
                            effect_type: "notify".to_string(),
                            payload: "{}".to_string(),
                        },
                    )?;
                    Ok(())
                })
            })
        }));
    }
    let mut fresh = 0usize;
    let mut replayed = 0usize;
    for handle in handles {
        let outcome = handle.join().expect("thread").expect("request");
        if outcome.replayed {
            replayed += 1;
        } else {
            fresh += 1;
        }
        assert_eq!(outcome.request.request_id, "same-key");
        assert_eq!(outcome.request.result.as_deref(), Some("once-result"));
    }
    assert_eq!((fresh, replayed), (1, 3));
    assert_eq!(effect_calls.load(Ordering::SeqCst), 1);
    let view = store.read_view().unwrap();
    let card = view.card_by_id("rq-card").unwrap().unwrap();
    assert_eq!(card.version, 2);
    assert_eq!(card.payload, "{}");
    assert_eq!(view.outbox_pending().unwrap().len(), 1);
    assert_eq!(view.outbox_pending().unwrap()[0].dispatch_key, "dk-race");
    drop(view);
    assert_eq!(count_rows(&store, "requests"), 1);
    assert_eq!(count_rows(&store, "outbox"), 1);
    assert_eq!(
        count_rows(&store, "audit_log"),
        3,
        "one card + one request audit + one outbox audit"
    );
}

#[test]
fn audited_denial_commits_only_audit_and_enforces_reason_limits() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("operator-1");
    create_card(&store, &actor, "deny-card", "repo", "DENY", CardKind::Wave);
    let before_card = store
        .read_view()
        .unwrap()
        .card_by_id("deny-card")
        .unwrap()
        .unwrap();
    let before_audit = count_rows(&store, "audit_log");
    let before_requests = count_rows(&store, "requests");
    let before_outbox = count_rows(&store, "outbox");

    let mut denial_actor = ActorContext::new("actor-1", ActorKind::Human, Origin::Web);
    denial_actor.session_or_token_id = Some("session-id-1".to_string());
    denial_actor.request_id = Some("denied-request-1".to_string());
    denial_actor.repo = Some("repo".to_string());
    let mut denial = AuditRecord::new("audit-denial-1", "card.update", "card", "denied");
    denial.target_id = Some("deny-card".to_string());
    denial.card_version = Some(before_card.version);
    denial.reason = Some("viewer cannot update cards".to_string());
    store
        .record_denial(denial_actor.clone(), LATER, &denial)
        .expect("denial audit");
    let view = store.read_view().unwrap();
    let after_card = view.card_by_id("deny-card").unwrap().unwrap();
    assert_eq!(after_card, before_card);
    assert_eq!(count_rows(&store, "requests"), before_requests);
    assert_eq!(count_rows(&store, "outbox"), before_outbox);
    assert_eq!(count_rows(&store, "audit_log"), before_audit + 1);
    let entry = view
        .audit_entry("audit-denial-1")
        .unwrap()
        .expect("denial row");
    assert_eq!(entry.actor_id, "actor-1");
    assert_eq!(entry.actor_kind, ActorKind::Human);
    assert_eq!(entry.session_or_token_id.as_deref(), Some("session-id-1"));
    assert_eq!(entry.action, "card.update");
    assert_eq!(entry.target_type, "card");
    assert_eq!(entry.target_id.as_deref(), Some("deny-card"));
    assert_eq!(entry.repo.as_deref(), Some("repo"));
    assert_eq!(entry.card_version, Some(1));
    assert_eq!(entry.request_id.as_deref(), Some("denied-request-1"));
    assert_eq!(entry.result, "denied");
    assert_eq!(entry.reason.as_deref(), Some("viewer cannot update cards"));
    assert_eq!(entry.origin, Origin::Web);
    assert_eq!(entry.created_at, LATER);
    drop(view);

    // Reason boundary 500 UTF-8 bytes accepted / 501 rejected.
    let reason_500 = "é".repeat(250);
    assert_eq!(reason_500.len(), 500);
    let mut ok_audit = make_audit("audit-denial-500", "card.update", "card", "denied");
    ok_audit.reason = Some(reason_500);
    store
        .record_denial(denial_actor.clone(), LATER, &ok_audit)
        .expect("500-byte reason");
    let reason_501 = format!("{}a", "é".repeat(250));
    assert_eq!(reason_501.len(), 501);
    let mut bad_audit = make_audit("audit-denial-501", "card.update", "card", "denied");
    bad_audit.reason = Some(reason_501);
    let result = store.record_denial(denial_actor, LATER, &bad_audit);
    match result {
        Err(StoreError::Validation(message)) => {
            assert!(
                message.contains("exceeds 500 UTF-8 bytes"),
                "501-byte rejection must come from the API byte limit: {message}"
            );
        }
        other => panic!("expected Validation for 501-byte reason: {other:?}"),
    }
    assert_eq!(
        count_rows(&store, "audit_log"),
        before_audit + 2,
        "rejected 501 reason must not be inserted"
    );
}

fn enqueue_outbox(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    dispatch_key: &str,
) -> OutboxEntry {
    let actor = actor.clone();
    let id = id.to_string();
    let dispatch_key = dispatch_key.to_string();
    let audit = unique_audit("outbox.enqueue");
    store
        .write(actor, NOW, move |txn| {
            txn.enqueue_outbox(
                &audit,
                NewOutbox {
                    id,
                    dispatch_key,
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("enqueue outbox")
}

fn claim_outbox(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    claim_id: &str,
    lease_ms: i64,
) -> Result<Option<OutboxEntry>, StoreError> {
    let actor = actor.clone();
    let claim_id = claim_id.to_string();
    let audit = unique_audit("outbox.claim");
    store.write(actor, now, move |txn| {
        txn.claim_next_outbox(&audit, &claim_id, lease_ms)
    })
}

fn complete_outbox(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    dispatch_key: &str,
    claim_id: &str,
    result: &str,
) -> Result<OutboxEntry, StoreError> {
    let actor = actor.clone();
    let dispatch_key = dispatch_key.to_string();
    let claim_id = claim_id.to_string();
    let result = result.to_string();
    let audit = unique_audit("outbox.complete");
    store.write(actor, now, move |txn| {
        txn.complete_outbox(&audit, &dispatch_key, &claim_id, &result)
    })
}

fn fail_outbox(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    dispatch_key: &str,
    claim_id: &str,
    reason: &str,
) -> Result<OutboxEntry, StoreError> {
    let actor = actor.clone();
    let dispatch_key = dispatch_key.to_string();
    let claim_id = claim_id.to_string();
    let reason = reason.to_string();
    let audit = unique_audit("outbox.fail");
    store.write(actor, now, move |txn| {
        txn.fail_outbox(&audit, &dispatch_key, &claim_id, &reason)
    })
}

fn reconcile_outbox(
    store: &Store,
    actor: &ActorContext,
    now: i64,
) -> Result<Vec<OutboxEntry>, StoreError> {
    let actor = actor.clone();
    let audit = unique_audit("outbox.reconcile");
    store.write(actor, now, move |txn| txn.reconcile_outbox(&audit))
}

#[test]
fn outbox_transition_table_claim_lease_stale_and_reconcile() {
    let actor = human_actor("alice");

    // Literal state/transition table: (starting state, operation, time delta, expected result).
    // Every closed state is checked against complete/fail/claim/reconcile.
    let cases: &[(&str, &str, i64, &str)] = &[
        ("pending", "complete", 1, "conflict"),
        ("pending", "fail", 1, "conflict"),
        ("pending", "claim", 0, "claimed"),
        ("claimed", "complete-valid", 9, "done"),
        ("claimed", "complete-wrong-claim", 1, "stale"),
        ("claimed", "complete-at-lease", 10, "stale"),
        ("claimed", "fail-valid", 9, "uncertain"),
        ("claimed", "fail-wrong-claim", 1, "stale"),
        ("claimed", "reconcile-expired", 10, "reconciled"),
        ("claimed", "reconcile-active", 9, "claimed"),
        ("done", "complete-valid", 1, "conflict"),
        ("done", "fail-valid", 1, "conflict"),
        ("uncertain", "complete-valid", 1, "conflict"),
        ("uncertain", "fail-valid", 1, "conflict"),
        ("done", "claim", 1, "none"),
        ("uncertain", "claim", 1, "none"),
    ];
    for (case_index, (from, operation, time_delta, expected)) in cases.iter().enumerate() {
        let temp = TestDir::new();
        let store = open_store(&temp.state_path());
        let outbox = enqueue_outbox(&store, &actor, "ob-1", "dk-1");
        assert_eq!(outbox.status, OutboxStatus::Pending);
        if *from != "pending" {
            let claimed = claim_outbox(&store, &actor, NOW, "c1", 10)
                .expect("claim")
                .expect("outbox claimed");
            assert_eq!(claimed.status, OutboxStatus::Claimed);
            if *from == "done" {
                let done = complete_outbox(&store, &actor, NOW + 1, "dk-1", "c1", "ok")
                    .expect("setup done");
                assert_eq!(done.status, OutboxStatus::Done);
            } else if *from == "uncertain" {
                let failed =
                    fail_outbox(&store, &actor, NOW + 1, "dk-1", "c1", "boom").expect("setup fail");
                assert_eq!(failed.status, OutboxStatus::Uncertain);
            }
        }
        let at = NOW + *time_delta;
        match (*operation, *expected) {
            ("claim", "claimed") => {
                let claimed = claim_outbox(&store, &actor, at, "c1", 10)
                    .expect("claim ok")
                    .expect("claimed item");
                assert_eq!(claimed.status, OutboxStatus::Claimed);
                assert_eq!(claimed.claim_id.as_deref(), Some("c1"));
                assert_eq!(claimed.claimed_at, Some(at));
                assert_eq!(claimed.lease_until, Some(at + 10));
                assert_eq!(claimed.attempts, 1);
            }
            ("claim", "none") => {
                assert!(claim_outbox(&store, &actor, at, "c1", 10)
                    .expect("claim query")
                    .is_none());
            }
            ("complete-valid", "done") => {
                let result = complete_outbox(&store, &actor, at, "dk-1", "c1", "finished");
                match result {
                    Ok(entry) => {
                        assert_eq!(entry.status, OutboxStatus::Done);
                        assert_eq!(entry.result.as_deref(), Some("finished"));
                        assert_eq!(entry.attempts, 1);
                    }
                    Err(StoreError::Conflict(_)) => {
                        assert_eq!(*from, "done");
                        let view = store.read_view().unwrap();
                        assert_eq!(
                            view.outbox_by_dispatch_key("dk-1").unwrap().unwrap().status,
                            OutboxStatus::Done
                        );
                    }
                    Err(StoreError::StaleClaim) => {
                        assert_eq!(*from, "uncertain");
                        let view = store.read_view().unwrap();
                        assert_eq!(
                            view.outbox_by_dispatch_key("dk-1").unwrap().unwrap().status,
                            OutboxStatus::Uncertain
                        );
                    }
                    other => panic!("case {case_index}: unexpected {other:?}"),
                }
            }
            ("complete-wrong-claim", "stale") => {
                assert!(matches!(
                    complete_outbox(&store, &actor, at, "dk-1", "wrong", "x"),
                    Err(StoreError::StaleClaim)
                ));
                let entry = store
                    .read_view()
                    .unwrap()
                    .outbox_by_dispatch_key("dk-1")
                    .unwrap()
                    .unwrap();
                assert_eq!(entry.status, OutboxStatus::Claimed);
                assert_eq!(entry.claim_id.as_deref(), Some("c1"));
            }
            ("complete-at-lease", "stale") => {
                assert!(matches!(
                    complete_outbox(&store, &actor, at, "dk-1", "c1", "late"),
                    Err(StoreError::StaleClaim)
                ));
                assert_eq!(
                    store
                        .read_view()
                        .unwrap()
                        .outbox_by_dispatch_key("dk-1")
                        .unwrap()
                        .unwrap()
                        .status,
                    OutboxStatus::Claimed
                );
            }
            ("fail-valid", "uncertain") => {
                let failed =
                    fail_outbox(&store, &actor, at, "dk-1", "c1", "boom").expect("fail ok");
                assert_eq!(failed.status, OutboxStatus::Uncertain);
                assert_eq!(failed.result.as_deref(), Some("boom"));
            }
            ("fail-wrong-claim", "stale") => {
                assert!(matches!(
                    fail_outbox(&store, &actor, at, "dk-1", "wrong", "boom"),
                    Err(StoreError::StaleClaim)
                ));
                assert_eq!(
                    store
                        .read_view()
                        .unwrap()
                        .outbox_by_dispatch_key("dk-1")
                        .unwrap()
                        .unwrap()
                        .status,
                    OutboxStatus::Claimed
                );
            }
            ("reconcile-expired", "reconciled") => {
                let changed = reconcile_outbox(&store, &actor, at).expect("reconcile");
                assert_eq!(changed.len(), 1);
                assert_eq!(changed[0].status, OutboxStatus::Uncertain);
                assert_eq!(changed[0].result.as_deref(), Some("lease expired"));
                assert!(claim_outbox(&store, &actor, at, "c2", 10)
                    .expect("claim after reconcile")
                    .is_none());
                assert!(matches!(
                    complete_outbox(&store, &actor, at, "dk-1", "c1", "x"),
                    Err(StoreError::Conflict(_))
                ));
            }
            ("reconcile-active", "claimed") => {
                let changed = reconcile_outbox(&store, &actor, at).expect("reconcile");
                assert!(changed.is_empty());
                assert_eq!(
                    store
                        .read_view()
                        .unwrap()
                        .outbox_by_dispatch_key("dk-1")
                        .unwrap()
                        .unwrap()
                        .status,
                    OutboxStatus::Claimed
                );
            }
            ("complete", "conflict")
            | ("fail", "conflict")
            | ("complete-valid", "conflict")
            | ("fail-valid", "conflict") => {
                let result = if operation.starts_with("complete") {
                    complete_outbox(&store, &actor, at, "dk-1", "c1", "x").map(|_| ())
                } else {
                    fail_outbox(&store, &actor, at, "dk-1", "c1", "x").map(|_| ())
                };
                assert!(
                    matches!(result, Err(StoreError::Conflict(_))),
                    "case {case_index} from {from} op {operation}: {result:?}"
                );
            }
            other => panic!("unhandled transition {other:?}"),
        }
    }

    // Duplicate dispatch_key, duplicate id and invalid claim/lease inputs.
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    enqueue_outbox(&store, &actor, "ob-1", "dk-1");
    let actor_clone = actor.clone();
    let dup_audit = unique_audit("outbox.enqueue");
    assert!(matches!(
        store.write(actor_clone, NOW, move |txn| {
            txn.enqueue_outbox(
                &dup_audit,
                NewOutbox {
                    id: "ob-2".to_string(),
                    dispatch_key: "dk-1".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));
    let actor_clone = actor.clone();
    let dup_id_audit = unique_audit("outbox.enqueue");
    assert!(matches!(
        store.write(actor_clone, NOW, move |txn| {
            txn.enqueue_outbox(
                &dup_id_audit,
                NewOutbox {
                    id: "ob-1".to_string(),
                    dispatch_key: "dk-2".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(count_rows(&store, "outbox"), 1);
    assert!(matches!(
        claim_outbox(&store, &actor, NOW, "", 10),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        claim_outbox(&store, &actor, NOW, "c1", 0),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        claim_outbox(&store, &actor, NOW, "c1", -1),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        claim_outbox(&store, &actor, i64::MAX, "c1", 1),
        Err(StoreError::Validation(_))
    ));
    // Claim/complete do not duplicate attempts or rows on replay.
    let claimed = claim_outbox(&store, &actor, NOW, "c1", 10)
        .expect("claim")
        .expect("claimed");
    assert_eq!(claimed.attempts, 1);
    let done = complete_outbox(&store, &actor, NOW + 1, "dk-1", "c1", "ok").expect("complete");
    assert_eq!(done.status, OutboxStatus::Done);
    assert!(matches!(
        complete_outbox(&store, &actor, NOW + 2, "dk-1", "c1", "ok"),
        Err(StoreError::Conflict(_))
    ));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.outbox_by_dispatch_key("dk-1")
            .unwrap()
            .unwrap()
            .attempts,
        1
    );
    assert_eq!(count_rows(&store, "outbox"), 1);
}

#[test]
fn artifacts_typed_blob_limits_digest_immutability_and_debug_redaction() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "art-card", "repo", "ART", CardKind::Wave);
    let audit_before = count_rows(&store, "audit_log");

    let full_content = vec![b'x'; MAX_ARTIFACT_BYTES as usize];
    let full_digest = sha256_hex(&full_content);
    let actor_clone = actor.clone();
    let full_audit = unique_audit("artifact.insert");
    let full_artifact = NewArtifact {
        id: "art-full".to_string(),
        execution_id: None,
        card_id: "art-card".to_string(),
        kind: "report".to_string(),
        digest: full_digest.clone(),
        content: full_content.clone(),
        metadata: "{\"k\":1}".to_string(),
    };
    let meta = store
        .write(actor_clone, NOW, move |txn| {
            txn.insert_artifact(&full_audit, full_artifact)
        })
        .expect("1 MiB artifact accepted");
    assert_eq!(meta.size, MAX_ARTIFACT_BYTES);
    assert_eq!(meta.digest, full_digest);
    assert_eq!(meta.sha256, full_digest);
    assert_eq!(meta.created_at, NOW);
    let view = store.read_view().unwrap();
    let stored = view.artifact("art-full").unwrap().expect("artifact");
    assert_eq!(stored.content, full_content);
    assert_eq!(stored.meta, meta);
    assert_eq!(view.artifact_meta("art-full").unwrap().unwrap(), meta);
    assert_eq!(
        view.artifact_content("art-full").unwrap().unwrap(),
        full_content
    );
    assert_eq!(view.artifacts_for_card("art-card").unwrap().len(), 1);
    assert!(view.artifacts_for_execution("missing").unwrap().is_empty());
    drop(view);

    // Oversize, digest mismatch, invalid digest, duplicate id and missing card rollback.
    let too_large = vec![b'y'; MAX_ARTIFACT_BYTES as usize + 1];
    let too_large_digest = sha256_hex(&too_large);
    let actor_clone = actor.clone();
    let bad_audit = unique_audit("artifact.insert");
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.insert_artifact(
            &bad_audit,
            NewArtifact {
                id: "art-too-large".to_string(),
                execution_id: None,
                card_id: "art-card".to_string(),
                kind: "report".to_string(),
                digest: too_large_digest,
                content: too_large,
                metadata: "{}".to_string(),
            },
        )
    });
    match result {
        Err(StoreError::Validation(message)) => assert!(
            message.contains("exceeds 1 MiB"),
            "1 MiB+1 rejection must come from the API limit: {message}"
        ),
        other => panic!("expected Validation for 1 MiB+1 artifact: {other:?}"),
    }
    let secret_content = b"TOPSECRET-ARTIFACT-BYTES".to_vec();
    let secret_digest = sha256_hex(&secret_content);
    let wrong_digest = sha256_hex(b"different");
    for (index, digest) in [wrong_digest.clone(), "not-a-digest".to_string()]
        .iter()
        .enumerate()
    {
        let actor_clone = actor.clone();
        let bad_audit = unique_audit("artifact.insert");
        let digest = digest.clone();
        let content = secret_content.clone();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.insert_artifact(
                &bad_audit,
                NewArtifact {
                    id: format!("art-bad-digest-{index}"),
                    execution_id: None,
                    card_id: "art-card".to_string(),
                    kind: "report".to_string(),
                    digest,
                    content,
                    metadata: "{}".to_string(),
                },
            )
        });
        let err = result.expect_err("digest validation");
        assert!(matches!(err, StoreError::Validation(_)));
        let rendered = format!("{err:?} {err}");
        assert!(!rendered.contains("TOPSECRET"));
    }
    // Duplicate id -> Conflict; original content remains (plain INSERT; triggers block REPLACE).
    let actor_clone = actor.clone();
    let dup_audit = unique_audit("artifact.insert");
    let dup_content = vec![b'z'; 4];
    let dup_digest = sha256_hex(&dup_content);
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.insert_artifact(
            &dup_audit,
            NewArtifact {
                id: "art-full".to_string(),
                execution_id: None,
                card_id: "art-card".to_string(),
                kind: "other".to_string(),
                digest: dup_digest,
                content: dup_content,
                metadata: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let actor_clone = actor.clone();
    let missing_audit = unique_audit("artifact.insert");
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.insert_artifact(
            &missing_audit,
            NewArtifact {
                id: "art-missing-card".to_string(),
                execution_id: None,
                card_id: "missing-card".to_string(),
                kind: "report".to_string(),
                digest: secret_digest.clone(),
                content: secret_content.clone(),
                metadata: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    assert_eq!(count_rows(&store, "artifacts"), 1);
    assert_eq!(count_rows(&store, "audit_log"), audit_before + 1);
    assert_eq!(
        store
            .read_view()
            .unwrap()
            .artifact_content("art-full")
            .unwrap()
            .unwrap(),
        full_content
    );

    // Text BLOB / size mismatch rejected by the schema (raw DDL check).
    let raw_text = raw_write(&store, move |conn| {
        conn.execute(
            "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES ('raw-text',NULL,'art-card','k','d','d',4,'text','{}',?1)",
            params![NOW],
        )
        .map_err(map_sqlite)
    });
    assert!(matches!(raw_text, Err(StoreError::Constraint(_))));
    let raw_size = raw_write(&store, move |conn| {
        conn.execute(
            "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES ('raw-size',NULL,'art-card','k','d','d',5,X'00', '{}',?1)",
            params![NOW],
        )
        .map_err(map_sqlite)
    });
    assert!(matches!(raw_size, Err(StoreError::Constraint(_))));

    // Debug/erros never include raw content or digest values.
    let view = store.read_view().unwrap();
    let stored = view.artifact("art-full").unwrap().unwrap();
    let debug = format!("{stored:?} {:?}", stored.meta);
    assert!(!debug.contains(&full_digest));
    assert!(!debug.contains("xxxx"));
    let small_content = b"TOPSECRET-DEBUG-CONTENT".to_vec();
    let small_digest = sha256_hex(&small_content);
    let small_artifact = Artifact {
        meta: ArtifactMeta {
            id: "small".to_string(),
            execution_id: None,
            card_id: "art-card".to_string(),
            kind: "report".to_string(),
            digest: small_digest.clone(),
            sha256: small_digest.clone(),
            size: small_content.len() as i64,
            metadata: "{}".to_string(),
            created_at: NOW,
        },
        content: small_content,
    };
    let debug_small = format!("{small_artifact:?}");
    assert!(!debug_small.contains("TOPSECRET"));
    assert!(!debug_small.contains(&small_digest));
}

#[test]
fn selections_approvals_pending_self_approval_and_consistency_errors() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    let bob = human_actor("bob");
    create_card(&store, &actor, "sel-card", "repo", "SEL", CardKind::Wave);
    let revision = "rev-1".to_string();
    let revision_sha = "a".repeat(64);
    let digest = "b".repeat(64);

    // Pending selection: initiator/actor come from ActorContext; approver/self_approved are NULL.
    let actor_clone = actor.clone();
    let audit = unique_audit("selection.create");
    let pending = store
        .write(actor_clone, NOW, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "sel-pending".to_string(),
                    card_id: "sel-card".to_string(),
                    initiator_id: "alice".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("pending selection");
    assert_eq!(pending.approver_id, None);
    assert_eq!(pending.self_approved, None);
    assert_eq!(pending.actor_id, "alice");
    assert_eq!(pending.initiator_id, "alice");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.selection_by_id("sel-pending").unwrap().unwrap(),
        pending
    );
    assert_eq!(view.selections_for_card("sel-card").unwrap().len(), 1);
    assert!(view.approvals_for_card("sel-card").unwrap().is_empty());
    drop(view);

    // Different actor bob approves: approver_id/self_approved derived by store.
    let bob_clone = bob.clone();
    let approval_audit = unique_audit("selection.approve");
    let approval = store
        .write(bob_clone, LATER, move |txn| {
            txn.approve_selection(
                &approval_audit,
                NewApproval {
                    id: "ap-1".to_string(),
                    selection_id: "sel-pending".to_string(),
                    card_id: "sel-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("approve by bob");
    assert_eq!(approval.approver_id, "bob");
    assert_eq!(approval.initiator_id, "alice");
    assert!(!approval.self_approved);
    assert_eq!(approval.created_at, LATER);
    let view = store.read_view().unwrap();
    let approved_selection = view.selection_by_id("sel-pending").unwrap().unwrap();
    assert_eq!(approved_selection.approver_id.as_deref(), Some("bob"));
    assert_eq!(approved_selection.self_approved, Some(false));
    assert_eq!(view.approval_by_id("ap-1").unwrap().unwrap(), approval);
    assert_eq!(
        view.approval_for_selection("sel-pending").unwrap().unwrap(),
        approval
    );
    assert_eq!(view.approvals_for_card("sel-card").unwrap().len(), 1);
    drop(view);

    // Duplicate approval for the already approved selection.
    let carol = human_actor("carol");
    let carol_clone = carol.clone();
    let dup_audit = unique_audit("selection.approve");
    assert!(matches!(
        store.write(carol_clone, LATER, move |txn| {
            txn.approve_selection(
                &dup_audit,
                NewApproval {
                    id: "ap-2".to_string(),
                    selection_id: "sel-pending".to_string(),
                    card_id: "sel-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));

    // Pending selections with mismatched approval links (card/revision/sha/digest).
    for index in 0..6 {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.create");
        let id = format!("sel-check-{index}");
        store
            .write(actor_clone, LATER, move |txn| {
                txn.create_selection(
                    &audit,
                    NewSelection {
                        id,
                        card_id: "sel-card".to_string(),
                        initiator_id: "alice".to_string(),
                        revision: "rev-1".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                    },
                )
            })
            .unwrap();
    }
    let mismatches = [
        (
            "sel-check-0",
            "other-card",
            "rev-1",
            "a".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-1",
            "sel-card",
            "rev-2",
            "a".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-2",
            "sel-card",
            "rev-1",
            "c".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-3",
            "sel-card",
            "rev-1",
            "a".repeat(64),
            "c".repeat(64),
        ),
    ];
    for (index, (selection_id, card_id, revision, sha, digest)) in
        mismatches.into_iter().enumerate()
    {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.approve");
        let selection_id = selection_id.to_string();
        let card_id = card_id.to_string();
        let revision = revision.to_string();
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: format!("ap-mismatch-{index}"),
                    selection_id,
                    card_id,
                    revision,
                    revision_sha256: sha,
                    digest,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Conflict(_))),
            "mismatch #{index}: {result:?}"
        );
    }
    // Orphan selection -> NotFound.
    let actor_clone = actor.clone();
    let orphan_audit = unique_audit("selection.approve");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &orphan_audit,
                NewApproval {
                    id: "ap-orphan".to_string(),
                    selection_id: "missing-selection".to_string(),
                    card_id: "sel-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        }),
        Err(StoreError::NotFound(_))
    ));
    // Self-approval records actor identity and self_approved=true.
    let actor_clone = actor.clone();
    let self_audit = unique_audit("selection.approve");
    let self_approval = store
        .write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &self_audit,
                NewApproval {
                    id: "ap-self".to_string(),
                    selection_id: "sel-check-5".to_string(),
                    card_id: "sel-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("self approval");
    assert!(self_approval.self_approved);
    assert_eq!(self_approval.approver_id, "alice");
    assert_eq!(self_approval.initiator_id, "alice");
    let view = store.read_view().unwrap();
    let selection = view.selection_by_id("sel-check-5").unwrap().unwrap();
    assert_eq!(selection.approver_id.as_deref(), Some("alice"));
    assert_eq!(selection.self_approved, Some(true));
    assert_eq!(view.approvals_for_card("sel-card").unwrap().len(), 2);
    assert_eq!(selection.revision, revision);
    assert_eq!(selection.revision_sha256, revision_sha);
    assert_eq!(selection.digest, digest);
    drop(view);
}

#[test]
fn selection_approver_identity_cannot_be_spoofed_and_selection_always_starts_pending() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let alice = human_actor("alice");
    let bob = human_actor("bob");
    create_card(&store, &alice, "spoof-card", "repo", "SPF", CardKind::Wave);

    // NewSelection carries the explicit initiator_id (the writer actor in this test) but has no
    // approver/self_approved fields; store always creates a pending selection without approval.
    for (index, creator, expected_initiator) in
        [(0usize, alice.clone(), "alice"), (1, bob.clone(), "bob")]
    {
        let actor_clone = creator.clone();
        let audit = unique_audit("selection.create");
        let selection = store
            .write(actor_clone, NOW, move |txn| {
                txn.create_selection(
                    &audit,
                    NewSelection {
                        id: format!("sel-spoof-{index}"),
                        card_id: "spoof-card".to_string(),
                        initiator_id: expected_initiator.to_string(),
                        revision: "rev-1".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                    },
                )
            })
            .unwrap_or_else(|error| panic!("selection #{index}: {error:?}"));
        assert_eq!(selection.actor_id, expected_initiator);
        assert_eq!(selection.initiator_id, expected_initiator);
        assert_eq!(selection.approver_id, None);
        assert_eq!(selection.self_approved, None);
        let view = store.read_view().unwrap();
        assert_eq!(
            view.selection_by_id(&format!("sel-spoof-{index}"))
                .unwrap()
                .unwrap()
                .approver_id,
            None
        );
        assert!(view
            .approval_for_selection(&format!("sel-spoof-{index}"))
            .unwrap()
            .is_none());
        drop(view);
    }

    // Approver identity comes from ActorContext, never from the request payload:
    // alice (initiator) approving her own selection is recorded as self_approved=true/alice.
    let actor_clone = alice.clone();
    let audit = unique_audit("selection.approve");
    let self_approval = store
        .write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: "ap-spoof-alice".to_string(),
                    selection_id: "sel-spoof-0".to_string(),
                    card_id: "spoof-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("alice self approval");
    assert_eq!(self_approval.approver_id, "alice");
    assert_eq!(self_approval.initiator_id, "alice");
    assert!(self_approval.self_approved);

    // bob approving alice's selection is recorded as bob/self_approved=false.
    let actor_clone = bob.clone();
    let audit = unique_audit("selection.approve");
    let alice_selection_by_bob = store
        .write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: "ap-spoof-bob".to_string(),
                    selection_id: "sel-spoof-1".to_string(),
                    card_id: "spoof-card".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("bob approves bob selection");
    assert_eq!(alice_selection_by_bob.approver_id, "bob");
    assert_eq!(alice_selection_by_bob.initiator_id, "bob");
    assert!(alice_selection_by_bob.self_approved);

    // alice approving a bob-initiated selection records alice/self_approved=false.
    let actor_clone = bob.clone();
    let audit = unique_audit("selection.create");
    store
        .write(actor_clone, LATER, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "sel-spoof-bob-2".to_string(),
                    card_id: "spoof-card".to_string(),
                    initiator_id: "bob".to_string(),
                    revision: "rev-2".to_string(),
                    revision_sha256: "c".repeat(64),
                    digest: "d".repeat(64),
                },
            )
        })
        .expect("bob second selection");
    let actor_clone = alice.clone();
    let audit = unique_audit("selection.approve");
    let bob_selection_by_alice = store
        .write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: "ap-spoof-alice-2".to_string(),
                    selection_id: "sel-spoof-bob-2".to_string(),
                    card_id: "spoof-card".to_string(),
                    revision: "rev-2".to_string(),
                    revision_sha256: "c".repeat(64),
                    digest: "d".repeat(64),
                },
            )
        })
        .expect("alice approves bob selection");
    assert_eq!(bob_selection_by_alice.approver_id, "alice");
    assert_eq!(bob_selection_by_alice.initiator_id, "bob");
    assert!(!bob_selection_by_alice.self_approved);

    let view = store.read_view().unwrap();
    assert_eq!(
        view.selection_by_id("sel-spoof-0")
            .unwrap()
            .unwrap()
            .approver_id
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        view.selection_by_id("sel-spoof-0")
            .unwrap()
            .unwrap()
            .self_approved,
        Some(true)
    );
    assert_eq!(
        view.selection_by_id("sel-spoof-bob-2")
            .unwrap()
            .unwrap()
            .approver_id
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        view.selection_by_id("sel-spoof-bob-2")
            .unwrap()
            .unwrap()
            .self_approved,
        Some(false)
    );
}
fn typed_new_card(store: &Store, actor: &ActorContext, card: NewCard) -> Result<Card, StoreError> {
    let actor = actor.clone();
    let audit = unique_audit("card.create");
    store.write(actor, NOW, move |txn| txn.create_card(&audit, card))
}

#[test]
fn typed_card_hierarchy_queries_and_validation_errors() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");

    let root = typed_new_card(
        &store,
        &actor,
        NewCard::new("tree-root", "repo", "T", CardKind::Wave),
    )
    .expect("root");
    let mut child = NewCard::new("tree-child", "repo", "T.1", CardKind::Card);
    child.parent_id = Some("tree-root".to_string());
    let child = typed_new_card(&store, &actor, child).expect("child");
    let mut grandchild = NewCard::new("tree-grand", "repo", "T.1.1", CardKind::Card);
    grandchild.parent_id = Some("tree-child".to_string());
    let grandchild = typed_new_card(&store, &actor, grandchild).expect("grandchild");

    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("tree-root").unwrap(), Some(root.clone()));
    assert_eq!(
        view.card_by_repo_key("repo", "T.1").unwrap(),
        Some(child.clone())
    );
    assert!(view.card_by_repo_key("repo", "missing").unwrap().is_none());
    assert_eq!(
        view.cards_by_repo("repo")
            .unwrap()
            .iter()
            .map(|card| card.key.as_str())
            .collect::<Vec<_>>(),
        vec!["T", "T.1", "T.1.1"]
    );
    assert_eq!(
        view.cards_by_parent("tree-root").unwrap(),
        vec![child.clone()]
    );
    assert_eq!(
        view.card_children("tree-child").unwrap(),
        vec![grandchild.clone()]
    );
    assert!(view.card_children("tree-root").unwrap().len() == 1);
    assert_eq!(
        view.card_tree("tree-root")
            .unwrap()
            .iter()
            .map(|card| card.id.as_str())
            .collect::<Vec<_>>(),
        vec!["tree-root", "tree-child", "tree-grand"]
    );
    assert!(view.card_tree("missing-root").unwrap().is_empty());
    assert!(view
        .cards_by_state("repo", CardState::Running)
        .unwrap()
        .is_empty());
    assert_eq!(view.cards_by_version("repo", 1).unwrap().len(), 3);
    assert!(view.cards_by_version("repo", 99).unwrap().is_empty());
    drop(view);

    // Update child so state/version reads isolate it, and target audit query sees it.
    let actor_clone = actor.clone();
    let mut update_audit = unique_audit("card.update");
    update_audit.target_type = "card".to_string();
    update_audit.target_id = Some("tree-child".to_string());
    let updated = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_card(
                &update_audit,
                CardUpdate {
                    id: "tree-child".to_string(),
                    expected_version: 1,
                    title: "Running".to_string(),
                    state: CardState::Running,
                    stage: Some(Stage::Build),
                    attempt: Some(1),
                    workflow: Some("wf".to_string()),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("update child");
    assert_eq!(updated.version, 2);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.cards_by_state("repo", CardState::Running).unwrap(),
        vec![updated.clone()]
    );
    assert_eq!(
        view.cards_by_version("repo", 2).unwrap(),
        vec![updated.clone()]
    );
    let target_audits = view.audit_entries_for_target("card", "tree-child").unwrap();
    assert_eq!(target_audits.len(), 1);
    assert_eq!(target_audits[0].card_version, Some(2));
    assert_eq!(view.audit_entries_for_actor("alice").unwrap().len(), 4);
    drop(view);

    // Wave child, missing parent, duplicate (repo,key) and invalid audits fail cleanly.
    let mut wave_child = NewCard::new("wave-child", "repo", "T.9", CardKind::Wave);
    wave_child.parent_id = Some("tree-root".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, wave_child),
        Err(StoreError::Validation(_))
    ));
    let mut orphan = NewCard::new("orphan", "repo", "ORPH.1", CardKind::Card);
    orphan.parent_id = Some("missing-parent".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, orphan),
        Err(StoreError::NotFound(_))
    ));
    let mut duplicate = NewCard::new("dual-key", "repo", "T.1", CardKind::Card);
    duplicate.parent_id = Some("tree-root".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, duplicate),
        Err(StoreError::Conflict(_))
    ));
    let invalid_audit = make_audit("", "card.create", "card", "ok");
    let result = store.write(actor.clone(), NOW, move |txn| {
        txn.create_card(
            &invalid_audit,
            NewCard::new("audit-bad", "repo", "A1", CardKind::Wave),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let mut empty_action = unique_audit("card.create");
    empty_action.action = String::new();
    let result = store.write(actor.clone(), NOW, move |txn| {
        txn.create_card(
            &empty_action,
            NewCard::new("audit-bad2", "repo", "A2", CardKind::Wave),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let bad_actor = ActorContext::new("", ActorKind::Human, Origin::Cli);
    let audit = unique_audit("card.create");
    let result = store.write(bad_actor, NOW, move |txn| {
        txn.create_card(
            &audit,
            NewCard::new("actor-bad", "repo", "A3", CardKind::Wave),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    // Empty audit id validated too.
    let mut empty_id_audit = unique_audit("card.create");
    empty_id_audit.id = String::new();
    let result = store.write(actor.clone(), NOW, move |txn| {
        txn.create_card(
            &empty_id_audit,
            NewCard::new("audit-bad3", "repo", "A4", CardKind::Wave),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    // Invalid target_id in audit rejected.
    let mut bad_target_audit = unique_audit("card.create");
    bad_target_audit.target_id = Some(String::new());
    let result = store.write(actor, NOW, move |txn| {
        txn.create_card(
            &bad_target_audit,
            NewCard::new("audit-bad4", "repo", "A5", CardKind::Wave),
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let view = store.read_view().unwrap();
    assert!(view.card_by_id("wave-child").unwrap().is_none());
    assert!(view.card_by_id("orphan").unwrap().is_none());
    assert!(view.card_by_id("dual-key").unwrap().is_none());
    assert_eq!(view.cards_by_repo("repo").unwrap().len(), 3);
    drop(view);
}

fn create_execution(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    dispatch_key: &str,
) -> Result<Execution, StoreError> {
    let audit = unique_audit("execution.create");
    let id = id.to_string();
    let dispatch_key = dispatch_key.to_string();
    let actor = actor.clone();
    store.write(actor, NOW, move |txn| {
        txn.create_execution(
            &audit,
            NewExecution {
                id,
                card_id: "exec-card".to_string(),
                stage: Stage::Spec,
                slot: "A".to_string(),
                harness: "harness-1".to_string(),
                model: "model-1".to_string(),
                attempt: 0,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Running,
                dispatch_key,
            },
        )
    })
}

#[test]
fn typed_execution_receipt_score_problem_quota_hold_and_closure_apis() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "exec-card", "repo", "EX", CardKind::Wave);
    let audits_before = count_rows(&store, "audit_log");

    let execution = create_execution(&store, &actor, "exec-1", "dispatch-1").expect("execution");
    assert_eq!(execution.id, "exec-1");
    assert_eq!(execution.stage, Stage::Spec);
    assert_eq!(execution.state, ExecState::Running);
    assert_eq!(execution.created_at, NOW);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.execution_by_id("exec-1").unwrap(),
        Some(execution.clone())
    );
    assert_eq!(
        view.execution_by_dispatch_key("dispatch-1").unwrap(),
        Some(execution.clone())
    );
    assert!(view.execution_by_dispatch_key("missing").unwrap().is_none());
    assert_eq!(
        view.executions_by_card("exec-card").unwrap(),
        vec![execution.clone()]
    );
    assert_eq!(
        view.active_execution("exec-card", Stage::Spec, 0, "A")
            .unwrap(),
        Some(execution.clone())
    );
    assert_eq!(
        view.active_executions_for_card("exec-card").unwrap(),
        vec![execution.clone()]
    );
    drop(view);

    // Duplicate id / dispatch_key and negative attempt/infra_retry.
    assert!(matches!(
        create_execution(&store, &actor, "exec-1", "dispatch-2"),
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        create_execution(&store, &actor, "exec-dup-dispatch", "dispatch-1"),
        Err(StoreError::Conflict(_))
    ));
    for (index, mut bad) in [
        NewExecution {
            id: "exec-neg-attempt".to_string(),
            card_id: "exec-card".to_string(),
            stage: Stage::Spec,
            slot: "B".to_string(),
            harness: "h".to_string(),
            model: "m".to_string(),
            attempt: -1,
            infra_retry: 0,
            result_status: None,
            candidate_sha: None,
            state: ExecState::Running,
            dispatch_key: "dispatch-bad-attempt".to_string(),
        },
        NewExecution {
            id: "exec-neg-retry".to_string(),
            card_id: "exec-card".to_string(),
            stage: Stage::Spec,
            slot: "C".to_string(),
            harness: "h".to_string(),
            model: "m".to_string(),
            attempt: 0,
            infra_retry: -1,
            result_status: None,
            candidate_sha: None,
            state: ExecState::Running,
            dispatch_key: "dispatch-bad-retry".to_string(),
        },
    ]
    .into_iter()
    .enumerate()
    {
        bad.id = format!("exec-bad-{index}");
        let actor = actor.clone();
        let audit = unique_audit("execution.create");
        let result = store.write(actor, NOW, move |txn| txn.create_execution(&audit, bad));
        assert!(matches!(result, Err(StoreError::Validation(_))));
    }

    // Receipt (one per execution).
    let actor_clone = actor.clone();
    let receipt_audit = unique_audit("receipt.create");
    let receipt = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_receipt(
                &receipt_audit,
                NewReceipt {
                    id: "receipt-1".to_string(),
                    execution_id: "exec-1".to_string(),
                    card_id: "exec-card".to_string(),
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("receipt");
    assert_eq!(receipt.created_at, LATER);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.receipt_by_id("receipt-1").unwrap(),
        Some(receipt.clone())
    );
    assert_eq!(
        view.receipt_by_execution("exec-1").unwrap(),
        Some(receipt.clone())
    );
    assert_eq!(view.receipts_by_card("exec-card").unwrap(), vec![receipt]);
    drop(view);
    let actor_clone = actor.clone();
    let receipt_audit = unique_audit("receipt.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_receipt(
                &receipt_audit,
                NewReceipt {
                    id: "receipt-dup".to_string(),
                    execution_id: "exec-1".to_string(),
                    card_id: "exec-card".to_string(),
                    status: "dup".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));
    let actor_clone = actor.clone();
    let receipt_audit = unique_audit("receipt.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_receipt(
                &receipt_audit,
                NewReceipt {
                    id: "receipt-bad".to_string(),
                    execution_id: String::new(),
                    card_id: "exec-card".to_string(),
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Validation(_))
    ));

    // Score unique per (execution, category).
    let actor_clone = actor.clone();
    let score_audit = unique_audit("score.create");
    let score = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_score(
                &score_audit,
                NewScore {
                    id: "score-1".to_string(),
                    execution_id: "exec-1".to_string(),
                    card_id: "exec-card".to_string(),
                    category: "tests".to_string(),
                    score: 100,
                    evidence: "all green".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("score");
    let view = store.read_view().unwrap();
    assert_eq!(view.score_by_id("score-1").unwrap(), Some(score.clone()));
    assert_eq!(
        view.score_by_execution_category("exec-1", "tests").unwrap(),
        Some(score.clone())
    );
    assert_eq!(
        view.scores_by_card("exec-card").unwrap(),
        vec![score.clone()]
    );
    assert_eq!(view.scores_by_execution("exec-1").unwrap(), vec![score]);
    drop(view);
    let actor_clone = actor.clone();
    let score_audit = unique_audit("score.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_score(
                &score_audit,
                NewScore {
                    id: "score-dup".to_string(),
                    execution_id: "exec-1".to_string(),
                    card_id: "exec-card".to_string(),
                    category: "tests".to_string(),
                    score: 0,
                    evidence: "x".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));

    // Problem (card/execution optional).
    let actor_clone = actor.clone();
    let problem_audit = unique_audit("problem.create");
    let problem = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_problem(
                &problem_audit,
                NewProblem {
                    id: "problem-1".to_string(),
                    card_id: Some("exec-card".to_string()),
                    execution_id: Some("exec-1".to_string()),
                    kind: "flake".to_string(),
                    signature: "sig-1".to_string(),
                    summary: "flaky test".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("problem");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.problem_by_id("problem-1").unwrap(),
        Some(problem.clone())
    );
    assert_eq!(
        view.problems_by_card("exec-card").unwrap(),
        vec![problem.clone()]
    );
    assert_eq!(view.problems_by_signature("sig-1").unwrap(), vec![problem]);
    drop(view);
    let actor_clone = actor.clone();
    let problem_audit = unique_audit("problem.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_problem(
                &problem_audit,
                NewProblem {
                    id: "problem-bad".to_string(),
                    card_id: None,
                    execution_id: None,
                    kind: String::new(),
                    signature: "s".to_string(),
                    summary: "s".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Validation(_))
    ));

    // Quota unique per (harness, period_start).
    let actor_clone = actor.clone();
    let quota_audit = unique_audit("quota.create");
    let quota = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_quota(
                &quota_audit,
                NewQuota {
                    id: "quota-1".to_string(),
                    harness: "harness-1".to_string(),
                    period_start: 100,
                    period_end: Some(200),
                    reason: "window".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("quota");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.quota_by_harness_period("harness-1", 100).unwrap(),
        Some(quota)
    );
    drop(view);
    let actor_clone = actor.clone();
    let quota_audit = unique_audit("quota.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_quota(
                &quota_audit,
                NewQuota {
                    id: "quota-dup".to_string(),
                    harness: "harness-1".to_string(),
                    period_start: 100,
                    period_end: None,
                    reason: "dup".to_string(),
                    payload: "{}".to_string(),
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));

    // Hold/release lifecycle.
    let actor_clone = actor.clone();
    let hold_audit = unique_audit("quota_hold.create");
    let hold = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_quota_hold(
                &hold_audit,
                NewQuotaHold {
                    id: "hold-1".to_string(),
                    card_id: "exec-card".to_string(),
                    stage: Stage::Plan,
                    attempt: 1,
                    slot: "A".to_string(),
                    harness: "harness-1".to_string(),
                    infra_retry: 2,
                    reason: "limit".to_string(),
                    until: LATER + 100,
                },
            )
        })
        .expect("hold");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.quota_holds_for_card("exec-card").unwrap(),
        vec![hold.clone()]
    );
    assert_eq!(
        view.quota_hold_active("exec-card", Stage::Plan, 1, "A", 2)
            .unwrap(),
        Some(hold.clone())
    );
    drop(view);
    let actor_clone = actor.clone();
    let hold_audit = unique_audit("quota_hold.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_quota_hold(
                &hold_audit,
                NewQuotaHold {
                    id: "hold-dup".to_string(),
                    card_id: "exec-card".to_string(),
                    stage: Stage::Plan,
                    attempt: 1,
                    slot: "A".to_string(),
                    harness: "harness-1".to_string(),
                    infra_retry: 2,
                    reason: "dup".to_string(),
                    until: LATER + 100,
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));
    let actor_clone = actor.clone();
    let release_audit = unique_audit("quota_hold.release");
    let released = store
        .write(actor_clone, LATER + 5, move |txn| {
            txn.release_quota_hold(&release_audit, "hold-1")
        })
        .expect("release");
    assert_eq!(released.released_at, Some(LATER + 5));
    let view = store.read_view().unwrap();
    assert!(view
        .quota_hold_active("exec-card", Stage::Plan, 1, "A", 2)
        .unwrap()
        .is_none());
    drop(view);
    let actor_clone = actor.clone();
    let release_audit = unique_audit("quota_hold.release");
    let released_again = store
        .write(actor_clone, LATER + 9, move |txn| {
            txn.release_quota_hold(&release_audit, "hold-1")
        })
        .expect("idempotent release");
    assert_eq!(released_again.released_at, Some(LATER + 5));
    let actor_clone = actor.clone();
    let release_audit = unique_audit("quota_hold.release");
    assert!(matches!(
        store.write(actor_clone, LATER + 9, move |txn| {
            txn.release_quota_hold(&release_audit, "missing-hold")
        }),
        Err(StoreError::NotFound(_))
    ));

    // Closure (immutable unique tuple).
    let actor_clone = actor.clone();
    let closure_audit = unique_audit("quota_closure.create");
    let closure = store
        .write(actor_clone, LATER, move |txn| {
            txn.create_quota_closure(
                &closure_audit,
                NewQuotaClosure {
                    id: "closure-1".to_string(),
                    card_id: "exec-card".to_string(),
                    stage: Stage::BuildReview,
                    attempt: 3,
                    slot: "D".to_string(),
                    harness: "harness-1".to_string(),
                    infra_retry: 4,
                    reason: "closed".to_string(),
                    until: LATER + 500,
                },
            )
        })
        .expect("closure");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.quota_closures_for_card("exec-card").unwrap(),
        vec![closure.clone()]
    );
    assert_eq!(
        view.quota_closure("exec-card", Stage::BuildReview, 3, "D", 4)
            .unwrap(),
        Some(closure)
    );
    drop(view);
    let actor_clone = actor.clone();
    let closure_audit = unique_audit("quota_closure.create");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.create_quota_closure(
                &closure_audit,
                NewQuotaClosure {
                    id: "closure-dup".to_string(),
                    card_id: "exec-card".to_string(),
                    stage: Stage::BuildReview,
                    attempt: 3,
                    slot: "D".to_string(),
                    harness: "harness-1".to_string(),
                    infra_retry: 4,
                    reason: "dup".to_string(),
                    until: LATER + 500,
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));
    for (index, stage, attempt, infra_retry) in [
        (0usize, Stage::Spec, -1_i64, 0_i64),
        (1, Stage::Spec, 0, -1),
    ] {
        let actor_clone = actor.clone();
        let hold_audit = unique_audit("quota_hold.create");
        assert!(matches!(
            store.write(actor_clone, LATER, move |txn| {
                txn.create_quota_hold(
                    &hold_audit,
                    NewQuotaHold {
                        id: format!("hold-bad-{index}"),
                        card_id: "exec-card".to_string(),
                        stage,
                        attempt,
                        slot: format!("BAD-{index}"),
                        harness: "h".to_string(),
                        infra_retry,
                        reason: "bad".to_string(),
                        until: LATER,
                    },
                )
            }),
            Err(StoreError::Validation(_))
        ));
        let actor_clone = actor.clone();
        let closure_audit = unique_audit("quota_closure.create");
        assert!(matches!(
            store.write(actor_clone, LATER, move |txn| {
                txn.create_quota_closure(
                    &closure_audit,
                    NewQuotaClosure {
                        id: format!("closure-bad-{index}"),
                        card_id: "exec-card".to_string(),
                        stage,
                        attempt,
                        slot: format!("BAD-{index}"),
                        harness: "h".to_string(),
                        infra_retry,
                        reason: "bad".to_string(),
                        until: LATER,
                    },
                )
            }),
            Err(StoreError::Validation(_))
        ));
    }
    assert_eq!(count_rows(&store, "audit_log"), audits_before + 9);
}

fn create_user(
    store: &Store,
    actor: &ActorContext,
    id: &str,
    username: &str,
    password_hash: &str,
    role: UserRole,
) -> Result<User, StoreError> {
    let actor = actor.clone();
    let id = id.to_string();
    let username = username.to_string();
    let password_hash = password_hash.to_string();
    let audit = unique_audit("user.create");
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
    hash: &str,
    user_id: &str,
    expires_at: i64,
) -> Result<Session, StoreError> {
    let actor = actor.clone();
    let id = id.to_string();
    let hash = hash.to_string();
    let user_id = user_id.to_string();
    let audit = unique_audit("session.create");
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
    hash: &str,
    user_id: &str,
    expires_at: Option<i64>,
) -> Result<Token, StoreError> {
    let actor = actor.clone();
    let id = id.to_string();
    let hash = hash.to_string();
    let user_id = user_id.to_string();
    let audit = unique_audit("token.create");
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

fn revoke_session(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    id: &str,
) -> Result<Session, StoreError> {
    let actor = actor.clone();
    let id = id.to_string();
    let audit = unique_audit("session.revoke");
    store.write(actor, now, move |txn| txn.revoke_session(&audit, &id))
}

fn revoke_token(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    id: &str,
) -> Result<Token, StoreError> {
    let actor = actor.clone();
    let id = id.to_string();
    let audit = unique_audit("token.revoke");
    store.write(actor, now, move |txn| txn.revoke_token(&audit, &id))
}

#[test]
fn users_sessions_tokens_are_hash_only_with_active_lookup_rules() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("admin-1");

    // Role enum and schema alignment.
    for (role, text) in [
        (UserRole::Viewer, "viewer"),
        (UserRole::Operator, "operator"),
        (UserRole::Admin, "admin"),
    ] {
        assert_eq!(role.as_str(), text);
        assert_eq!(UserRole::parse(text), Some(role));
    }
    assert_eq!(UserRole::parse("root"), None);

    let password_hash = "opaque-password-hash-value";
    let alice = create_user(
        &store,
        &actor,
        "u-alice",
        "Alice",
        password_hash,
        UserRole::Operator,
    )
    .expect("alice user");
    assert_eq!(alice.username, "Alice");
    assert_eq!(alice.password_hash(), password_hash);
    assert_eq!(alice.role, UserRole::Operator);
    assert_eq!(alice.disabled_at, None);
    assert_eq!(alice.created_at, NOW);
    let debug_user = format!("{alice:?}");
    assert!(!debug_user.contains(password_hash));
    assert!(debug_user.contains("<redacted>"));
    let new_user_debug = format!(
        "{:?}",
        NewUser {
            id: "u-debug".to_string(),
            username: "Debug".to_string(),
            password_hash: password_hash.to_string(),
            role: UserRole::Viewer,
            disabled_at: None,
        }
    );
    assert!(!new_user_debug.contains(password_hash));

    // Username is unique case-insensitively; duplicate id also conflicts.
    assert!(matches!(
        create_user(
            &store,
            &actor,
            "u-dup-name",
            "ALICE",
            "other",
            UserRole::Viewer
        ),
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        create_user(
            &store,
            &actor,
            "u-alice",
            "Other",
            "other",
            UserRole::Viewer
        ),
        Err(StoreError::Conflict(_))
    ));
    // Empty id/username/hash rejected by typed validation.
    assert!(matches!(
        create_user(&store, &actor, "", "EmptyId", "h", UserRole::Viewer),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        create_user(&store, &actor, "u-empty-name", "", "h", UserRole::Viewer),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        create_user(
            &store,
            &actor,
            "u-empty-hash",
            "EmptyHash",
            "",
            UserRole::Viewer
        ),
        Err(StoreError::Validation(_))
    ));
    // Raw schema role CHECK and NOCASE uniqueness.
    let raw_role = raw_write(&store, |conn| {
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES ('raw-role','RawRole','h','root',NULL,?1)",
            params![NOW],
        )
        .map_err(map_sqlite)
    });
    assert!(matches!(raw_role, Err(StoreError::Constraint(_))));
    let raw_name = raw_write(&store, |conn| {
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES ('raw-name','aLiCe','h','viewer',NULL,?1)",
            params![NOW],
        )
        .map_err(map_sqlite)
    });
    assert!(matches!(raw_name, Err(StoreError::Constraint(_))));

    let bob = create_user(&store, &actor, "u-bob", "bob", "hash-b", UserRole::Admin).expect("bob");
    let carol = create_user(
        &store,
        &actor,
        "u-carol",
        "carol",
        "hash-c",
        UserRole::Viewer,
    )
    .expect("carol");
    let view = store.read_view().unwrap();
    assert_eq!(view.user_by_id("u-alice").unwrap(), Some(alice.clone()));
    assert_eq!(view.user_by_username("alice").unwrap(), Some(alice.clone()));
    assert_eq!(view.user_by_username("ALICE").unwrap(), Some(alice.clone()));
    assert!(view.user_by_username("missing").unwrap().is_none());
    assert_eq!(
        view.users()
            .unwrap()
            .iter()
            .map(|user| user.username.as_str())
            .collect::<Vec<_>>(),
        vec!["Alice", "bob", "carol"]
    );
    assert_eq!(bob.role, UserRole::Admin);
    assert_eq!(carol.role, UserRole::Viewer);
    drop(view);

    // Session/token hash validation rejects non-lowercase-hex64 without audit/rows.
    let audits_before = count_rows(&store, "audit_log");
    let valid_hash = sha256_hex(b"session-secret-1");
    for (index, bad_hash) in [
        "",
        "abc",
        &"A".repeat(64),
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
    ]
    .iter()
    .enumerate()
    {
        for kind in 0..2 {
            let result = if kind == 0 {
                create_session(
                    &store,
                    &actor,
                    NOW,
                    &format!("s-bad-{index}"),
                    bad_hash,
                    "u-alice",
                    LATER,
                )
                .map(|_| ())
            } else {
                create_token(
                    &store,
                    &actor,
                    NOW,
                    &format!("t-bad-{index}"),
                    bad_hash,
                    "u-alice",
                    None,
                )
                .map(|_| ())
            };
            let error = result.expect_err("bad hash must fail");
            assert!(
                matches!(error, StoreError::Validation(_)),
                "bad hash #{index} kind {kind}: {error:?}"
            );
            let rendered = format!("{error:?} {error}");
            assert!(
                rendered.contains("must be lowercase SHA-256 hex"),
                "bad hash rejection must come from the API hash validator: {rendered}"
            );
            if !bad_hash.is_empty() {
                assert!(
                    !rendered.contains(bad_hash),
                    "error leaked input hash: {rendered}"
                );
            }
        }
    }
    assert_eq!(count_rows(&store, "sessions"), 0);
    assert_eq!(count_rows(&store, "tokens"), 0);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);

    // Missing user rejected with NotFound; creating sessions/tokens persists only hashes.
    assert!(matches!(
        create_session(
            &store,
            &actor,
            NOW,
            "s-orphan",
            &valid_hash,
            "missing-user",
            LATER
        ),
        Err(StoreError::NotFound(_))
    ));
    let token_hash = sha256_hex(b"plaintext-pat-token");
    assert!(matches!(
        create_token(
            &store,
            &actor,
            NOW,
            "t-orphan",
            &token_hash,
            "missing-user",
            None
        ),
        Err(StoreError::NotFound(_))
    ));

    let session = create_session(
        &store,
        &actor,
        NOW,
        "s-1",
        &valid_hash,
        "u-alice",
        NOW + 100,
    )
    .expect("session");
    assert_eq!(session.id, "s-1");
    assert_eq!(session.user_id, "u-alice");
    assert_eq!(session.created_at, NOW);
    assert_eq!(session.expires_at, NOW + 100);
    assert_eq!(session.revoked_at, None);
    assert_eq!(session.last_seen_at, None);
    let session_debug = format!("{session:?}");
    assert!(!session_debug.contains(&valid_hash));
    let new_session_debug = format!(
        "{:?}",
        NewSession {
            id: "s-debug".to_string(),
            session_hash: valid_hash.clone(),
            user_id: "u-alice".to_string(),
            expires_at: 1,
        }
    );
    assert!(!new_session_debug.contains(&valid_hash));
    assert!(new_session_debug.contains("<redacted>"));

    // Duplicate session hash fails Conflict and error text does not echo the hash value.
    let duplicate = create_session(&store, &actor, NOW, "s-dup", &valid_hash, "u-bob", LATER)
        .expect_err("duplicate hash");
    assert!(matches!(duplicate, StoreError::Conflict(_)));
    assert!(!format!("{duplicate:?} {duplicate}").contains(&valid_hash));

    let token =
        create_token(&store, &actor, NOW, "t-1", &token_hash, "u-alice", None).expect("token");
    assert_eq!(token.id, "t-1");
    assert_eq!(token.user_id, "u-alice");
    assert_eq!(token.expires_at, None);
    assert_eq!(token.revoked_at, None);
    assert_eq!(token.last_used_at, None);
    let token_debug = format!("{token:?}");
    assert!(!token_debug.contains(&token_hash));
    let new_token_debug = format!(
        "{:?}",
        NewToken {
            id: "t-debug".to_string(),
            token_hash: token_hash.clone(),
            user_id: "u-alice".to_string(),
            label: "pat".to_string(),
            expires_at: None,
        }
    );
    assert!(!new_token_debug.contains(&token_hash));
    assert!(!new_token_debug.contains("plaintext-pat-token"));
    let duplicate_token = create_token(&store, &actor, NOW, "t-dup", &token_hash, "u-bob", None)
        .expect_err("duplicate token hash");
    assert!(matches!(duplicate_token, StoreError::Conflict(_)));
    assert!(!format!("{duplicate_token:?} {duplicate_token}").contains(&token_hash));

    // Raw storage contains the hashes only, never the plaintext token or password.
    let (stored_session_hash, stored_token_hash): (String, String) = raw_write(&store, |conn| {
        let s: String = conn
            .query_row(
                "SELECT session_hash FROM sessions WHERE id='s-1'",
                [],
                |row| row.get(0),
            )
            .map_err(map_sqlite)?;
        let t: String = conn
            .query_row("SELECT token_hash FROM tokens WHERE id='t-1'", [], |row| {
                row.get(0)
            })
            .map_err(map_sqlite)?;
        Ok((s, t))
    })
    .expect("raw hashes");
    assert_eq!(stored_session_hash, valid_hash);
    assert_eq!(stored_token_hash, token_hash);

    // Active lookups and boundaries: expiry is strict (> now).
    let view = store.read_view().unwrap();
    assert_eq!(view.session_by_id("s-1").unwrap(), Some(session.clone()));
    assert_eq!(
        view.session_by_hash(&valid_hash).unwrap(),
        Some(session.clone())
    );
    assert!(matches!(
        view.session_by_hash("not-a-hash"),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        view.token_by_hash("not-a-hash"),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(
        view.session_active_by_hash(&valid_hash, NOW).unwrap(),
        Some(session.clone())
    );
    assert_eq!(
        view.session_active_by_hash(&valid_hash, NOW + 99).unwrap(),
        Some(session.clone())
    );
    assert!(view
        .session_active_by_hash(&valid_hash, NOW + 100)
        .unwrap()
        .is_none());
    assert_eq!(
        view.sessions_for_user("u-alice").unwrap(),
        vec![session.clone()]
    );
    assert_eq!(view.token_by_id("t-1").unwrap(), Some(token.clone()));
    assert_eq!(
        view.token_by_hash(&token_hash).unwrap(),
        Some(token.clone())
    );
    assert_eq!(
        view.token_active_by_hash(&token_hash, NOW).unwrap(),
        Some(token.clone())
    );
    assert_eq!(
        view.token_active_by_hash(&token_hash, i64::MAX).unwrap(),
        Some(token.clone())
    );
    assert_eq!(
        view.tokens_for_user("u-alice").unwrap(),
        vec![token.clone()]
    );
    assert!(view.tokens_for_user("missing").unwrap().is_empty());
    drop(view);

    // Expiring token: active before deadline, inactive at deadline.
    let expiring_hash = sha256_hex(b"expiring-token");
    let expiring = create_token(
        &store,
        &actor,
        NOW,
        "t-exp",
        &expiring_hash,
        "u-bob",
        Some(NOW + 50),
    )
    .expect("expiring token");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.token_active_by_hash(&expiring_hash, NOW + 49).unwrap(),
        Some(expiring.clone())
    );
    assert!(view
        .token_active_by_hash(&expiring_hash, NOW + 50)
        .unwrap()
        .is_none());
    drop(view);

    // Revocation is idempotent and keeps the first revoked_at; active lookup rejects it.
    let revoked = revoke_session(&store, &actor, NOW + 60, "s-1").expect("revoke session");
    assert_eq!(revoked.revoked_at, Some(NOW + 60));
    let revoked_again = revoke_session(&store, &actor, LATER, "s-1").expect("revoke again");
    assert_eq!(revoked_again.revoked_at, Some(NOW + 60));
    assert!(matches!(
        revoke_session(&store, &actor, LATER, "missing-session"),
        Err(StoreError::NotFound(_))
    ));
    let view = store.read_view().unwrap();
    assert!(view
        .session_active_by_hash(&valid_hash, NOW + 61)
        .unwrap()
        .is_none());
    assert_eq!(
        view.session_by_hash(&valid_hash)
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 60)
    );
    drop(view);

    let revoked_token = revoke_token(&store, &actor, NOW + 70, "t-1").expect("revoke token");
    assert_eq!(revoked_token.revoked_at, Some(NOW + 70));
    let revoked_token_again = revoke_token(&store, &actor, LATER, "t-1").expect("revoke again");
    assert_eq!(revoked_token_again.revoked_at, Some(NOW + 70));
    assert!(matches!(
        revoke_token(&store, &actor, LATER, "missing-token"),
        Err(StoreError::NotFound(_))
    ));
    let view = store.read_view().unwrap();
    assert!(view
        .token_active_by_hash(&token_hash, NOW)
        .unwrap()
        .is_none());
    assert_eq!(
        view.token_by_hash(&token_hash).unwrap().unwrap().revoked_at,
        Some(NOW + 70)
    );
    drop(view);

    // revoke_all_user_* only counts/updates still-active rows; missing user -> NotFound.
    let s_a = create_session(
        &store,
        &actor,
        LATER,
        "s-all-a",
        &sha256_hex(b"s-all-a"),
        "u-bob",
        LATER + 100,
    )
    .expect("s all a");
    let _s_b = create_session(
        &store,
        &actor,
        LATER,
        "s-all-b",
        &sha256_hex(b"s-all-b"),
        "u-bob",
        LATER + 100,
    )
    .expect("s all b");
    revoke_session(&store, &actor, LATER + 1, "s-all-a").expect("revoke one");
    let actor_clone = actor.clone();
    let audit = unique_audit("session.revoke_all");
    let count = store
        .write(actor_clone, LATER + 2, move |txn| {
            txn.revoke_all_user_sessions(&audit, "u-bob")
        })
        .expect("revoke all sessions");
    assert_eq!(count, 1);
    let actor_clone = actor.clone();
    let audit = unique_audit("session.revoke_all");
    let count_again = store
        .write(actor_clone, LATER + 3, move |txn| {
            txn.revoke_all_user_sessions(&audit, "u-bob")
        })
        .expect("revoke all sessions again");
    assert_eq!(count_again, 0);
    let actor_clone = actor.clone();
    let audit = unique_audit("session.revoke_all");
    assert!(matches!(
        store.write(actor_clone, LATER + 3, move |txn| {
            txn.revoke_all_user_sessions(&audit, "missing-user")
        }),
        Err(StoreError::NotFound(_))
    ));
    let view = store.read_view().unwrap();
    let bob_sessions = view.sessions_for_user("u-bob").unwrap();
    let by_id = |id: &str| {
        bob_sessions
            .iter()
            .find(|item| item.id == id)
            .cloned()
            .expect("session by id")
    };
    assert_eq!(by_id("s-all-a").revoked_at, Some(LATER + 1));
    assert_eq!(by_id("s-all-b").revoked_at, Some(LATER + 2));
    assert_eq!(
        view.session_active_by_hash(&sha256_hex(b"s-all-b"), LATER + 4)
            .unwrap(),
        None
    );
    let _ = s_a;
    drop(view);

    let t_a = create_token(
        &store,
        &actor,
        LATER,
        "t-all-a",
        &sha256_hex(b"t-all-a"),
        "u-carol",
        None,
    )
    .expect("t all a");
    let _t_b = create_token(
        &store,
        &actor,
        LATER,
        "t-all-b",
        &sha256_hex(b"t-all-b"),
        "u-carol",
        None,
    )
    .expect("t all b");
    revoke_token(&store, &actor, LATER + 1, "t-all-a").expect("revoke one token");
    let actor_clone = actor.clone();
    let audit = unique_audit("token.revoke_all");
    let count = store
        .write(actor_clone, LATER + 2, move |txn| {
            txn.revoke_all_user_tokens(&audit, "u-carol")
        })
        .expect("revoke all tokens");
    assert_eq!(count, 1);
    let actor_clone = actor.clone();
    let audit = unique_audit("token.revoke_all");
    assert_eq!(
        store
            .write(actor_clone, LATER + 3, move |txn| {
                txn.revoke_all_user_tokens(&audit, "u-carol")
            })
            .expect("revoke all tokens again"),
        0
    );
    let actor_clone = actor.clone();
    let audit = unique_audit("token.revoke_all");
    assert!(matches!(
        store.write(actor_clone, LATER + 3, move |txn| {
            txn.revoke_all_user_tokens(&audit, "missing-user")
        }),
        Err(StoreError::NotFound(_))
    ));
    let view = store.read_view().unwrap();
    let carol_tokens = view.tokens_for_user("u-carol").unwrap();
    let token_by_id = |id: &str| {
        carol_tokens
            .iter()
            .find(|item| item.id == id)
            .cloned()
            .expect("token by id")
    };
    assert_eq!(token_by_id("t-all-a").revoked_at, Some(LATER + 1));
    assert_eq!(token_by_id("t-all-b").revoked_at, Some(LATER + 2));
    assert!(view
        .token_active_by_hash(&sha256_hex(b"t-all-b"), LATER + 4)
        .unwrap()
        .is_none());
    let _ = t_a;
    drop(view);

    // Disabled user revokes active sessions/tokens atomically; re-enable does not reactivate.
    let active_session_hash = sha256_hex(b"s-active-before-disable");
    let active_session = create_session(
        &store,
        &actor,
        LATER,
        "s-active",
        &active_session_hash,
        "u-carol",
        LATER + 1000,
    )
    .expect("active session");
    let active_token_hash = sha256_hex(b"t-active-before-disable");
    let active_token = create_token(
        &store,
        &actor,
        LATER,
        "t-active",
        &active_token_hash,
        "u-carol",
        None,
    )
    .expect("active token");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_active_by_hash(&active_session_hash, LATER + 1)
            .unwrap(),
        Some(active_session)
    );
    assert_eq!(
        view.token_active_by_hash(&active_token_hash, LATER + 1)
            .unwrap(),
        Some(active_token)
    );
    drop(view);

    let actor_clone = actor.clone();
    let disable_audit = unique_audit("user.disable");
    let disable_audit_id = disable_audit.id.clone();
    let disabled = store
        .write(actor_clone, LATER + 10, move |txn| {
            txn.disable_user(&disable_audit, "u-carol")
        })
        .expect("disable user");
    assert_eq!(disabled.disabled_at, Some(LATER + 10));
    let view = store.read_view().unwrap();
    let revoked_session = view.session_by_hash(&active_session_hash).unwrap().unwrap();
    let revoked_token = view.token_by_hash(&active_token_hash).unwrap().unwrap();
    assert_eq!(revoked_session.revoked_at, Some(LATER + 10));
    assert_eq!(revoked_token.revoked_at, Some(LATER + 10));
    assert!(view
        .session_active_by_hash(&active_session_hash, LATER + 11)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_hash(&active_token_hash, LATER + 11)
        .unwrap()
        .is_none());
    let disable_entry = view
        .audit_entry(&disable_audit_id)
        .unwrap()
        .expect("disable audit");
    assert_eq!(disable_entry.action, "user.disable");
    assert_eq!(disable_entry.result, "ok");
    drop(view);
    assert!(matches!(
        create_session(
            &store,
            &actor,
            LATER + 11,
            "s-disabled",
            &sha256_hex(b"s-disabled"),
            "u-carol",
            LATER + 1000,
        ),
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        create_token(
            &store,
            &actor,
            LATER + 11,
            "t-disabled",
            &sha256_hex(b"t-disabled"),
            "u-carol",
            None,
        ),
        Err(StoreError::Conflict(_))
    ));
    let actor_clone = actor.clone();
    let enable_audit = unique_audit("user.enable");
    let reenabled = store
        .write(actor_clone, LATER + 12, move |txn| {
            txn.set_user_disabled(&enable_audit, "u-carol", None)
        })
        .expect("re-enable user");
    assert_eq!(reenabled.disabled_at, None);
    let view = store.read_view().unwrap();
    let still_revoked_session = view.session_by_hash(&active_session_hash).unwrap().unwrap();
    let still_revoked_token = view.token_by_hash(&active_token_hash).unwrap().unwrap();
    assert_eq!(still_revoked_session.revoked_at, Some(LATER + 10));
    assert_eq!(still_revoked_token.revoked_at, Some(LATER + 10));
    assert!(view
        .session_active_by_hash(&active_session_hash, LATER + 13)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_hash(&active_token_hash, LATER + 13)
        .unwrap()
        .is_none());
    drop(view);
    // Re-enabled user can create new sessions/tokens, while the old revoked ones stay revoked.
    let new_session_hash = sha256_hex(b"s-after-reenable");
    let new_session = create_session(
        &store,
        &actor,
        LATER + 13,
        "s-after-reenable",
        &new_session_hash,
        "u-carol",
        LATER + 1000,
    )
    .expect("session after re-enable");
    let new_token_hash = sha256_hex(b"t-after-reenable");
    let new_token = create_token(
        &store,
        &actor,
        LATER + 13,
        "t-after-reenable",
        &new_token_hash,
        "u-carol",
        None,
    )
    .expect("token after re-enable");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_by_hash(&new_session_hash).unwrap(),
        Some(new_session)
    );
    assert_eq!(
        view.token_by_hash(&new_token_hash).unwrap(),
        Some(new_token)
    );
    assert_eq!(
        view.session_active_by_hash(&new_session_hash, LATER + 14)
            .unwrap()
            .unwrap()
            .id,
        "s-after-reenable"
    );
    assert_eq!(
        view.token_active_by_hash(&new_token_hash, LATER + 14)
            .unwrap()
            .unwrap()
            .id,
        "t-after-reenable"
    );
    drop(view);

    // set_user_disabled(Some(..)) also revokes active sessions/tokens; missing user -> NotFound.
    let third_session_hash = sha256_hex(b"s-carol-third");
    create_session(
        &store,
        &actor,
        LATER + 15,
        "s-carol-third",
        &third_session_hash,
        "u-carol",
        LATER + 1000,
    )
    .expect("third session");
    let actor_clone = actor.clone();
    let disable_audit = unique_audit("user.disable");
    let disabled = store
        .write(actor_clone, LATER + 20, move |txn| {
            txn.set_user_disabled(&disable_audit, "u-carol", Some(LATER + 19))
        })
        .expect("set disabled_at");
    assert_eq!(disabled.disabled_at, Some(LATER + 19));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_by_hash(&third_session_hash)
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(LATER + 20)
    );
    assert!(view
        .session_active_by_hash(&third_session_hash, LATER + 21)
        .unwrap()
        .is_none());
    drop(view);
    let actor_clone = actor.clone();
    let enable_audit = unique_audit("user.enable");
    store
        .write(actor_clone, LATER + 21, move |txn| {
            txn.set_user_disabled(&enable_audit, "u-carol", None)
        })
        .expect("re-enable second time");
    let view = store.read_view().unwrap();
    assert!(view
        .session_active_by_hash(&third_session_hash, LATER + 22)
        .unwrap()
        .is_none());
    drop(view);
    let actor_clone = actor.clone();
    let audit = unique_audit("user.disable");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.set_user_disabled(&audit, "missing-user", Some(1))
        }),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn i64_extremes_validation_edges_actor_kinds_and_panic_rollback() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());

    // Extreme timestamps persist without panic/overflow.
    let actor_min = human_actor("alice");
    let audit_min = unique_audit("card.create");
    let card_min = store
        .write(actor_min, i64::MIN, move |txn| {
            txn.create_card(
                &audit_min,
                NewCard::new("min-card", "repo", "MIN", CardKind::Wave),
            )
        })
        .expect("create at i64::MIN");
    assert_eq!(card_min.created_at, i64::MIN);
    assert_eq!(card_min.updated_at, i64::MIN);
    assert_eq!(card_min.version, 1);
    let audit_min = unique_audit("card.update");
    let updated_min = store
        .write(human_actor("alice"), i64::MAX, move |txn| {
            txn.update_card(
                &audit_min,
                CardUpdate {
                    id: "min-card".to_string(),
                    expected_version: 1,
                    title: "max-time".to_string(),
                    state: CardState::Ready,
                    stage: Some(Stage::BuildReview),
                    attempt: Some(0),
                    workflow: None,
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("update at i64::MAX");
    assert_eq!(updated_min.updated_at, i64::MAX);
    assert_eq!(updated_min.version, 2);
    let view = store.read_view().unwrap();
    assert_eq!(view.cards_by_version("repo", i64::MIN).unwrap().len(), 0);
    assert_eq!(view.cards_by_version("repo", i64::MAX).unwrap().len(), 0);
    drop(view);

    // Overflowing CAS versions return typed Conflict, negative versions Validation.
    let audit_overflow = unique_audit("card.update");
    let result = store.write(human_actor("alice"), i64::MAX, move |txn| {
        txn.update_card(
            &audit_overflow,
            CardUpdate {
                id: "min-card".to_string(),
                expected_version: i64::MAX,
                title: "overflow".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let audit_neg = unique_audit("card.update");
    let result = store.write(human_actor("alice"), NOW, move |txn| {
        txn.update_card(
            &audit_neg,
            CardUpdate {
                id: "min-card".to_string(),
                expected_version: -1,
                title: "neg".to_string(),
                state: CardState::Done,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));

    // Request expected_version overflow/negative/mismatch are typed errors; cardless request ok.
    let request_overflow = RequestInput {
        id: "rq-overflow".to_string(),
        request_id: "rq-overflow-key".to_string(),
        card_id: Some("min-card".to_string()),
        action: "set-payload".to_string(),
        expected_version: Some(i64::MAX),
        payload: "x".to_string(),
    };
    let actor = human_actor("alice");
    let audit = unique_audit("request.apply");
    let result = store.write(actor.clone(), NOW, move |txn| {
        txn.execute_request(&audit, request_overflow, "overflow", None, |_| Ok(()))
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    for (index, bad) in [
        RequestInput {
            id: "rq-neg-version".to_string(),
            request_id: "rq-neg-version".to_string(),
            card_id: Some("min-card".to_string()),
            action: "x".to_string(),
            expected_version: Some(-1),
            payload: "x".to_string(),
        },
        RequestInput {
            id: "rq-mismatch".to_string(),
            request_id: "rq-mismatch".to_string(),
            card_id: Some("min-card".to_string()),
            action: "x".to_string(),
            expected_version: None,
            payload: "x".to_string(),
        },
        RequestInput {
            id: "rq-mismatch2".to_string(),
            request_id: "rq-mismatch2".to_string(),
            card_id: None,
            action: "x".to_string(),
            expected_version: Some(1),
            payload: "x".to_string(),
        },
    ]
    .into_iter()
    .enumerate()
    {
        let actor = actor.clone();
        let audit = unique_audit("request.apply");
        let result = store.write(actor, NOW, move |txn| {
            txn.execute_request(&audit, bad, "bad", None, |_| Ok(()))
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "bad request #{index}: {result:?}"
        );
    }
    let actor = human_actor("alice");
    let audit = unique_audit("request.apply");
    let outcome = store
        .write(actor.clone(), NOW, move |txn| {
            txn.execute_request(
                &audit,
                RequestInput {
                    id: "rq-cardless".to_string(),
                    request_id: "rq-cardless".to_string(),
                    card_id: None,
                    action: "ping".to_string(),
                    expected_version: None,
                    payload: "p".to_string(),
                },
                "ok",
                None,
                |_| Ok(()),
            )
        })
        .expect("cardless request");
    assert!(!outcome.replayed);
    assert_eq!(outcome.request.result.as_deref(), Some("ok"));
    assert_eq!(outcome.request.card_id, None);
    assert_eq!(outcome.request.expected_version, None);

    // Outbox claim at i64::MIN with large lease wraps to a valid deadline; MAX now overflows.
    let audit_enqueue = unique_audit("outbox.enqueue");
    store
        .write(actor.clone(), i64::MIN, move |txn| {
            txn.enqueue_outbox(
                &audit_enqueue,
                NewOutbox {
                    id: "ob-min".to_string(),
                    dispatch_key: "dk-min".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("enqueue at min");
    let audit_claim = unique_audit("outbox.claim");
    let claimed = store
        .write(actor.clone(), i64::MIN, move |txn| {
            txn.claim_next_outbox(&audit_claim, "claim-min", i64::MAX)
        })
        .expect("claim min")
        .expect("claimed min");
    assert_eq!(claimed.lease_until, Some(-1));
    let audit_claim_overflow = unique_audit("outbox.claim");
    let result = store.write(actor.clone(), i64::MAX, move |txn| {
        txn.claim_next_outbox(&audit_claim_overflow, "claim-max", 1)
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let audit_complete = unique_audit("outbox.complete");
    let done = store
        .write(actor.clone(), i64::MIN, move |txn| {
            txn.complete_outbox(&audit_complete, "dk-min", "claim-min", "done")
        })
        .expect("complete before -1 deadline");
    assert_eq!(done.status, OutboxStatus::Done);
    let audit_enqueue2 = unique_audit("outbox.enqueue");
    store
        .write(actor.clone(), i64::MIN, move |txn| {
            txn.enqueue_outbox(
                &audit_enqueue2,
                NewOutbox {
                    id: "ob-min2".to_string(),
                    dispatch_key: "dk-min2".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("enqueue2");
    let audit_claim2 = unique_audit("outbox.claim");
    let _ = store
        .write(actor.clone(), i64::MIN, move |txn| {
            txn.claim_next_outbox(&audit_claim2, "claim-min2", i64::MAX)
        })
        .expect("claim2")
        .expect("claimed2");
    let audit_late = unique_audit("outbox.complete");
    assert!(matches!(
        store.write(actor.clone(), -1, move |txn| {
            txn.complete_outbox(&audit_late, "dk-min2", "claim-min2", "late")
        }),
        Err(StoreError::StaleClaim)
    ));

    // Actor kinds/origins roundtrip, empty optional actor fields rejected, invalid origin raw SQL blocked.
    for (index, (kind, origin)) in [
        (ActorKind::Human, Origin::Web),
        (ActorKind::Service, Origin::Cli),
        (ActorKind::Harness, Origin::System),
        (ActorKind::System, Origin::Web),
        (ActorKind::Other("bot".to_string()), Origin::Cli),
    ]
    .into_iter()
    .enumerate()
    {
        let text = kind.as_str().to_string();
        let parsed_kind = ActorKind::parse(&text);
        assert_eq!(parsed_kind.as_str(), text);
        let mut actor_ctx = ActorContext::new(format!("actor-kind-{index}"), kind.clone(), origin);
        actor_ctx.session_or_token_id = Some(format!("sid-{index}"));
        actor_ctx.request_id = Some(format!("rid-{index}"));
        actor_ctx.repo = Some("repo".to_string());
        let mut audit = unique_audit("audit.note");
        audit.target_type = "note".to_string();
        audit.target_id = Some(format!("target-{index}"));
        audit.reason = Some("noted".to_string());
        store
            .record_denial(actor_ctx, NOW, &audit)
            .expect("audit note");
        let view = store.read_view().unwrap();
        let entry = view.audit_entry(&audit.id).unwrap().expect("audit entry");
        assert_eq!(entry.actor_kind, kind);
        assert_eq!(entry.origin, origin);
        assert_eq!(entry.session_or_token_id, Some(format!("sid-{index}")));
        assert_eq!(entry.request_id, Some(format!("rid-{index}")));
        drop(view);
    }
    for (index, bad_actor) in (0..3)
        .map(|index| {
            let mut actor = human_actor("alice");
            match index {
                0 => actor.session_or_token_id = Some(String::new()),
                1 => actor.request_id = Some(String::new()),
                _ => actor.repo = Some(String::new()),
            }
            actor
        })
        .enumerate()
    {
        let audit = unique_audit("audit.note");
        assert!(
            matches!(
                store.record_denial(bad_actor, NOW, &audit),
                Err(StoreError::Validation(_))
            ),
            "bad actor #{index}"
        );
    }
    let mut bad_reason_audit = unique_audit("audit.note");
    bad_reason_audit.reason = Some("x".repeat(501));
    assert!(matches!(
        store.record_denial(actor.clone(), NOW, &bad_reason_audit),
        Err(StoreError::Validation(_))
    ));
    let mut reason_500_audit = unique_audit("audit.note");
    reason_500_audit.reason = Some("x".repeat(500));
    store
        .record_denial(actor.clone(), NOW, &reason_500_audit)
        .expect("500 ASCII bytes reason accepted");
    let raw_origin = raw_write(&store, |conn| {
        conn.execute(
            "INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES ('raw-bad-origin','a','human',NULL,'x','t',NULL,NULL,NULL,NULL,'ok',NULL,'email',?1)",
            params![NOW],
        )
        .map_err(map_sqlite)
    });
    assert!(matches!(raw_origin, Err(StoreError::Constraint(_))));
    // Invalid audit fields rejected before insert.
    for mut bad_audit in [
        make_audit("audit-empty-action", "", "card", "ok"),
        make_audit("audit-empty-target", "x", "", "ok"),
        make_audit("audit-empty-result", "x", "card", ""),
    ] {
        bad_audit.id = format!(
            "{}-{}",
            bad_audit.id,
            AUDIT_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        assert!(matches!(
            store.record_denial(actor.clone(), NOW, &bad_audit),
            Err(StoreError::Validation(_))
        ));
    }

    // Panic inside a typed transaction rolls back effect+audit and keeps the writer alive.
    let cards_before = count_rows(&store, "cards");
    let audits_before = count_rows(&store, "audit_log");
    let panic_actor = actor.clone();
    let result: Result<(), StoreError> = store.write(panic_actor, NOW, |txn| {
        let audit = unique_audit("card.create");
        txn.create_card(
            &audit,
            NewCard::new("panic-card", "repo", "PANIC", CardKind::Wave),
        )?;
        panic!("intentional typed transaction panic");
    });
    assert!(matches!(result, Err(StoreError::WriterPanic)));
    assert_eq!(count_rows(&store, "cards"), cards_before);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
    let audit = unique_audit("card.create");
    store
        .write(actor, NOW, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new("after-panic", "repo", "AFTER", CardKind::Wave),
            )
        })
        .expect("writer alive after panic");
    assert_eq!(count_rows(&store, "cards"), cards_before + 1);
    assert_eq!(count_rows(&store, "audit_log"), audits_before + 1);
}

fn make_backup(temp: &TestDir) -> PathBuf {
    let source_state = temp.path().join("backup-source");
    let backup_path = temp.path().join("backup.db");
    {
        let store = open_store(&source_state);
        let actor = human_actor("alice");
        create_card(&store, &actor, "backup-card", "repo", "BK", CardKind::Wave);
        store.backup_to(&backup_path).expect("backup_to");
    }
    backup_path
}

#[test]
fn commit_ok_with_sidecar_invalidated_during_job_is_not_error() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    let actor = human_actor("alice");
    create_card(&store, &actor, "seed", "repo", "SEED", CardKind::Wave);
    let wal = state.join(WAL_FILENAME);
    assert!(wal.exists());
    let hardlink = temp.path().join("wal-hardlink-during-job");
    let wal_for_job = wal.clone();
    let hardlink_for_job = hardlink.clone();
    let audit = unique_audit("card.create");
    let actor_for_job = actor.clone();
    let result = store.write(actor_for_job, LATER, move |txn| {
        txn.create_card(
            &audit,
            NewCard::new("during-job", "repo", "DURING", CardKind::Wave),
        )?;
        // Invalidate the WAL sidecar while the job transaction is still open.
        fs::hard_link(&wal_for_job, &hardlink_for_job).expect("hardlink during job");
        Ok("committed")
    });
    assert_eq!(
        result.expect(
            "commit Ok must not be turned into an error by sidecar invalidation during job"
        ),
        "committed"
    );
    let view = store.read_view().unwrap();
    assert!(view.card_by_id("during-job").unwrap().is_some());
    let audits_after_commit = view.audit_entries().unwrap().len();
    drop(view);
    let next_audit = unique_audit("card.create");
    let result = store.write(actor.clone(), LATER, move |txn| {
        txn.create_card(
            &next_audit,
            NewCard::new("next-job", "repo", "NEXT", CardKind::Wave),
        )
    });
    assert!(
        matches!(result, Err(StoreError::ManagedFileHardlink { links: 2 })),
        "next job must pre-validate sidecars: {result:?}"
    );
    let view = store.read_view().unwrap();
    assert_eq!(view.audit_entries().unwrap().len(), audits_after_commit);
    assert!(view.card_by_id("next-job").unwrap().is_none());
    drop(view);
    fs::remove_file(&hardlink).unwrap();
    let audit = unique_audit("card.create");
    store
        .write(actor, LATER, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new("after-sidecar-fix", "repo", "FIX", CardKind::Wave),
            )
        })
        .expect("writer works after sidecar fixed");
}

#[test]
fn restore_refuses_lockfile_with_other_file_and_loose_lockfile() {
    let temp = TestDir::new();
    let backup_path = make_backup(&temp);

    let occupied = temp.path().join("lock-and-extra");
    DirBuilder::new().mode(0o700).create(&occupied).unwrap();
    let lock = occupied.join(LOCK_FILENAME);
    fs::write(&lock, b"").unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    let extra = occupied.join("extra.txt");
    fs::write(&extra, b"keep-me").unwrap();
    fs::set_permissions(&extra, fs::Permissions::from_mode(0o600)).unwrap();
    let result = restore_backup(&backup_path, &occupied, LATER);
    assert!(
        matches!(result, Err(StoreError::RestoreDestinationNotEmpty)),
        "lockfile plus another file must count as occupied: {result:?}"
    );
    assert_eq!(fs::read(&extra).unwrap(), b"keep-me");
    assert_eq!(mode_of(&extra), 0o600);
    assert_eq!(mode_of(&lock), 0o600);
    assert!(!occupied.join(DB_FILENAME).exists());

    let loose = temp.path().join("loose-lock");
    DirBuilder::new().mode(0o700).create(&loose).unwrap();
    let loose_lock = loose.join(LOCK_FILENAME);
    fs::write(&loose_lock, b"").unwrap();
    fs::set_permissions(&loose_lock, fs::Permissions::from_mode(0o644)).unwrap();
    let result = restore_backup(&backup_path, &loose, LATER);
    assert!(
        matches!(
            result,
            Err(StoreError::ManagedFilePermissions { mode: 0o644 })
        ),
        "0644 lockfile must be rejected without restore: {result:?}"
    );
    assert_eq!(mode_of(&loose_lock), 0o644);
    assert!(!loose.join(DB_FILENAME).exists());
    for entry in fs::read_dir(&loose).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".patrol-restore-staging-"));
    }
}

#[test]
fn restore_cleans_staging_when_copy_fails() {
    let temp = TestDir::new();
    let backup_path = make_backup(&temp);
    let target = temp.path().join("copy-fail-target");
    let mut staged: Option<(PathBuf, PathBuf)> = None;
    let result = crate::backup::restore_backup_with_hook(
        &backup_path,
        &target,
        LATER,
        |phase, _target_dir, staging| {
            if phase == RestorePhase::AfterLock {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(staging)
                    .map_err(StoreError::Io)?;
                drop(file);
                let sidecar = PathBuf::from(format!("{}-wal", staging.display()));
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&sidecar)
                    .map_err(StoreError::Io)?;
                drop(file);
                staged = Some((staging.to_path_buf(), sidecar));
            }
            Ok(())
        },
    );
    assert!(
        matches!(result, Err(StoreError::Io(_))),
        "copy failure due to occupied staging path must surface Io: {result:?}"
    );
    let (staging_path, sidecar_path) = staged.expect("hook observed staging path");
    assert!(
        fs::symlink_metadata(&staging_path).is_err(),
        "staging file must be cleaned up after copy failure"
    );
    assert!(
        fs::symlink_metadata(&sidecar_path).is_err(),
        "staging sidecars must be cleaned up after copy failure"
    );
    let target = fs::canonicalize(&target).unwrap();
    assert!(!target.join(DB_FILENAME).exists());
    for entry in fs::read_dir(&target).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".patrol-restore-staging-"),
            "staging leaked: {name}"
        );
    }
}

#[test]
fn acquire_lock_verifies_identity_when_file_is_swapped() {
    let temp = TestDir::new();
    let state = temp.path().join("lock-identity");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let uid = uid_of(&state);
    let lock = state.join(LOCK_FILENAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    drop(file);
    let mut hook_called = false;
    let result = crate::security::acquire_instance_lock_with_hook(&state, uid, |path| {
        hook_called = true;
        let replacement = state.join("lock-replacement");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&replacement)
            .map_err(StoreError::Io)?;
        drop(file);
        fs::rename(&replacement, path).map_err(StoreError::Io)?;
        Ok(())
    });
    assert!(hook_called);
    assert!(
        matches!(result, Err(StoreError::ManagedFileChanged)),
        "swapped lock inode must fail verify_lock_identity"
    );
    // The lock is not left held; a fresh acquisition succeeds on the replacement lockfile.
    crate::security::acquire_instance_lock(&state, uid).expect("acquire replacement lockfile");
}

#[test]
fn backup_metadata_after_close_and_staging_journal_delete() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    let actor = human_actor("alice");
    create_card(&store, &actor, "backup-meta", "repo", "BM", CardKind::Wave);
    let backup_path = temp.path().join("backup-meta.db");
    store.backup_to(&backup_path).expect("backup_to");
    let meta = fs::symlink_metadata(&backup_path).expect("backup metadata");
    assert_eq!(meta.uid(), uid_of(&state));
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{}{}", backup_path.display(), suffix));
        assert!(
            fs::symlink_metadata(&sidecar).is_err(),
            "backup sidecar {suffix} must not remain after close"
        );
    }
    drop(store);

    let target = temp.path().join("staging-delete");
    let mut checked_before_rename = false;
    let report = crate::backup::restore_backup_with_hook(
        &backup_path,
        &target,
        LATER,
        |phase, _target_dir, staging| {
            if phase == RestorePhase::BeforeRename {
                for suffix in ["-wal", "-shm", "-journal"] {
                    let sidecar = PathBuf::from(format!("{}{}", staging.display(), suffix));
                    assert!(
                        fs::symlink_metadata(&sidecar).is_err(),
                        "staging sidecar {suffix} must not exist before publish"
                    );
                }
                let conn = Connection::open_with_flags(
                    staging,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|_| StoreError::Database("open staging read-only".to_string()))?;
                let mode: String = conn
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                    .map_err(|_| StoreError::Database("read staging journal".to_string()))?;
                assert_eq!(mode.to_ascii_lowercase(), "delete");
                drop(conn);
                checked_before_rename = true;
            }
            Ok(())
        },
    )
    .expect("restore with staging journal check");
    assert!(checked_before_rename);
    assert!(report.database_path.exists());
    let target = fs::canonicalize(&target).unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{}{}", target.join(DB_FILENAME).display(), suffix));
        assert!(fs::symlink_metadata(&sidecar).is_err());
    }
    for entry in fs::read_dir(&target).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".patrol-restore-staging-"));
    }
}

#[test]
fn restore_rejects_remaining_staging_sidecar_and_cleans() {
    let temp = TestDir::new();
    let backup_path = make_backup(&temp);
    let target = temp.path().join("staging-remnant");
    let mut sidecar_path: Option<PathBuf> = None;
    let result = crate::backup::restore_backup_with_hook(
        &backup_path,
        &target,
        LATER,
        |phase, _target_dir, staging| {
            if phase == RestorePhase::AfterRevocationCommit {
                let sidecar = PathBuf::from(format!("{}-wal", staging.display()));
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&sidecar)
                    .map_err(StoreError::Io)?;
                drop(file);
                sidecar_path = Some(sidecar);
            }
            Ok(())
        },
    );
    match result {
        Err(StoreError::RestoreFailed(message)) => {
            assert!(
                message.contains("after checkpoint")
                    && message.contains("staging sidecar remained"),
                "unexpected RestoreFailed message: {message}"
            );
        }
        other => panic!("expected RestoreFailed for staging sidecar remnant: {other:?}"),
    }
    let sidecar = sidecar_path.expect("sidecar created");
    assert!(
        fs::symlink_metadata(&sidecar).is_err(),
        "remnant must be cleaned"
    );
    let target = fs::canonicalize(&target).unwrap();
    assert!(!target.join(DB_FILENAME).exists());
    for entry in fs::read_dir(&target).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".patrol-restore-staging-"),
            "staging leaked: {name}"
        );
    }

    // Sidecar created after the checkpoint check but before publish is caught by the second check.
    let target_late = temp.path().join("staging-remnant-before-publish");
    let mut late_sidecar_path: Option<PathBuf> = None;
    let result = crate::backup::restore_backup_with_hook(
        &backup_path,
        &target_late,
        LATER,
        |phase, _target_dir, staging| {
            if phase == RestorePhase::BeforeRename {
                let sidecar = PathBuf::from(format!("{}-shm", staging.display()));
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&sidecar)
                    .map_err(StoreError::Io)?;
                drop(file);
                late_sidecar_path = Some(sidecar);
            }
            Ok(())
        },
    );
    match result {
        Err(StoreError::RestoreFailed(message)) => {
            assert!(
                message.contains("before publish") && message.contains("staging sidecar remained"),
                "unexpected RestoreFailed message: {message}"
            );
        }
        other => panic!("expected RestoreFailed for late staging sidecar remnant: {other:?}"),
    }
    let late_sidecar = late_sidecar_path.expect("late sidecar created");
    assert!(fs::symlink_metadata(&late_sidecar).is_err());
    let target_late = fs::canonicalize(&target_late).unwrap();
    assert!(!target_late.join(DB_FILENAME).exists());
}

#[test]
fn quota_stages_negative_fields_and_card_version_negative() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    create_card(
        &store,
        &human_actor("alice"),
        "quota-nits",
        "repo",
        "QN",
        CardKind::Wave,
    );
    let stages = [
        "spec",
        "spec-review",
        "plan",
        "plan-review",
        "build",
        "build-review",
    ];
    for (index, stage) in stages.iter().enumerate() {
        let hold_stage = stage.to_string();
        let hold_id = format!("nit-hold-{index}");
        let slot = format!("S{index}");
        raw_write(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES (?1,'quota-nits',?2,0,?3,'h',0,'limit',42,?4,NULL)",
                params![hold_id, hold_stage, slot, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
        .unwrap_or_else(|error| panic!("quota_holds stage {stage} rejected: {error:?}"));

        let closure_stage = stage.to_string();
        let closure_id = format!("nit-closure-{index}");
        let slot = format!("S{index}");
        raw_write(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES (?1,'quota-nits',?2,0,?3,'h',0,'limit',42,?4)",
                params![closure_id, closure_stage, slot, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
        .unwrap_or_else(|error| panic!("quota_closures stage {stage} rejected: {error:?}"));
    }
    assert_eq!(count_rows(&store, "quota_holds"), 6);
    assert_eq!(count_rows(&store, "quota_closures"), 6);

    for table in ["quota_holds", "quota_closures"] {
        for (kind, stage, attempt, infra_retry) in [
            ("stage", "bogus", 0_i64, 0_i64),
            ("attempt", "spec", -1_i64, 0_i64),
            ("infra_retry", "spec", 0_i64, -1_i64),
        ] {
            let id = format!("nit-bad-{table}-{kind}");
            let slot = format!("BAD-{table}-{kind}");
            let table_name = table.to_string();
            let stage = stage.to_string();
            let result = raw_write(&store, move |conn| {
                if table_name == "quota_holds" {
                    conn.execute(
                        "INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES (?1,'quota-nits',?2,?3,?4,'h',?5,'limit',42,?6,NULL)",
                        params![id, stage, attempt, slot, infra_retry, NOW],
                    )
                    .map_err(map_sqlite)?;
                } else {
                    conn.execute(
                        "INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES (?1,'quota-nits',?2,?3,?4,'h',?5,'limit',42,?6)",
                        params![id, stage, attempt, slot, infra_retry, NOW],
                    )
                    .map_err(map_sqlite)?;
                }
                Ok(())
            });
            assert!(
                matches!(result, Err(StoreError::Constraint(_))),
                "{table}.{kind} negative/bad case must fail CHECK: {result:?}"
            );
        }
    }
    // cards.version negative is rejected by the frozen schema.
    let result = raw_write(&store, |conn| {
        conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('neg-version','repo','NEG',NULL,'wave','Neg','backlog',NULL,NULL,NULL,-1,'{}','system',?1,?1)",
            params![NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    });
    assert!(
        matches!(result, Err(StoreError::Constraint(_))),
        "cards.version negative must fail CHECK: {result:?}"
    );
}

#[test]
fn requests_record_web_and_system_origins_and_replay_preserves_origin() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    for (index, (actor_id, kind, origin, origin_text)) in [
        ("web-user", ActorKind::Human, Origin::Web, "web"),
        ("system", ActorKind::System, Origin::System, "system"),
    ]
    .into_iter()
    .enumerate()
    {
        let actor = ActorContext::new(actor_id, kind, origin);
        let audit = unique_audit("request.apply");
        let input = RequestInput {
            id: format!("rq-origin-{index}"),
            request_id: format!("rq-origin-key-{index}"),
            card_id: None,
            action: "note".to_string(),
            expected_version: None,
            payload: "p".to_string(),
        };
        let outcome = store
            .write(actor.clone(), NOW, move |txn| {
                txn.execute_request(&audit, input, "noted", None, |_| Ok(()))
            })
            .expect("origin request");
        assert!(!outcome.replayed);
        assert_eq!(outcome.request.origin, origin);
        assert_eq!(outcome.request.origin.as_str(), origin_text);
        assert_eq!(outcome.request.actor_id, actor_id);
        assert_eq!(outcome.request.result.as_deref(), Some("noted"));
        let audits = store.read_view().unwrap().audit_entries().unwrap().len();
        let replay_input = RequestInput {
            id: format!("rq-origin-replay-{index}"),
            request_id: format!("rq-origin-key-{index}"),
            card_id: None,
            action: "note".to_string(),
            expected_version: None,
            payload: "p".to_string(),
        };
        let replay_audit = unique_audit("request.apply");
        let replay = store
            .write(actor, LATER, move |txn| {
                txn.execute_request(&replay_audit, replay_input, "ignored", None, |_| Ok(()))
            })
            .expect("replay origin request");
        assert!(replay.replayed);
        assert_eq!(replay.request.origin, origin);
        assert_eq!(replay.request.id, outcome.request.id);
        assert_eq!(replay.request.result.as_deref(), Some("noted"));
        assert_eq!(
            store.read_view().unwrap().audit_entries().unwrap().len(),
            audits,
            "replay must not append audit"
        );
    }
}

fn db_fingerprint(store: &Store) -> String {
    raw_write(store, |conn| {
        let tables: Vec<String> = {
            let mut statement = conn
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )
                .map_err(map_sqlite)?;
            let rows = statement
                .query_map([], |row| row.get(0))
                .map_err(map_sqlite)?;
            let mut tables = Vec::new();
            for row in rows {
                tables.push(row.map_err(map_sqlite)?);
            }
            tables
        };
        let mut out = String::new();
        for table in tables {
            out.push_str("TABLE:");
            out.push_str(&table);
            out.push('\n');
            let mut statement = conn
                .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY rowid"))
                .map_err(map_sqlite)?;
            let columns = statement.column_count();
            let mut rows = statement.query([]).map_err(map_sqlite)?;
            while let Some(row) = rows.next().map_err(map_sqlite)? {
                for index in 0..columns {
                    let value: rusqlite::types::Value = row.get(index).map_err(map_sqlite)?;
                    out.push_str(&format!("{value:?}|"));
                }
                out.push('\n');
            }
        }
        Ok(out)
    })
    .expect("db fingerprint")
}

fn assert_discarded_error_rolls_back<F>(store: &Store, actor: &ActorContext, operation: F)
where
    F: FnOnce(&mut WriteTxn<'_>) -> Result<(), StoreError> + Send + 'static,
{
    let before = db_fingerprint(store);
    let result = store.write(actor.clone(), NOW + 777, move |txn| {
        let _ = operation(txn);
        Ok(())
    });
    assert!(
        matches!(result, Err(StoreError::TransactionFailed)),
        "discarded method error must fail transaction commit: {result:?}"
    );
    assert_eq!(
        db_fingerprint(store),
        before,
        "discarded method error must roll back every effect/audit/row"
    );
}

#[test]
fn write_txn_poisoning_blocks_discarded_errors_and_refuses_commit_after_failure() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(
        &store,
        &actor,
        "poison-card",
        "repo",
        "POISON",
        CardKind::Wave,
    );
    let dup_audit = make_audit("audit-dup-existing", "seed", "test", "ok");
    store
        .record_denial(actor.clone(), NOW, &dup_audit)
        .expect("seed duplicate audit id");
    let before = db_fingerprint(&store);

    // Case 1 from review: effect update then duplicate audit id, error discarded by closure.
    let actor_clone = actor.clone();
    let dup_for_case = dup_audit.clone();
    let result = store.write(actor_clone, NOW + 2, move |txn| {
        let update = CardUpdate {
            id: "poison-card".to_string(),
            expected_version: 1,
            title: "MustRollback".to_string(),
            state: CardState::Running,
            stage: None,
            attempt: None,
            workflow: None,
            payload: "rolled-back".to_string(),
        };
        assert!(matches!(
            txn.update_card(&dup_for_case, update),
            Err(StoreError::Conflict(_))
        ));
        assert!(txn.is_failed());
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before);

    // Case 2: empty AuditRecord id after update, error discarded.
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW + 2, move |txn| {
        let empty_audit = make_audit("", "card.update", "card", "ok");
        let update = CardUpdate {
            id: "poison-card".to_string(),
            expected_version: 1,
            title: "MustRollbackEmptyAudit".to_string(),
            state: CardState::Running,
            stage: None,
            attempt: None,
            workflow: None,
            payload: "rolled-back".to_string(),
        };
        assert!(matches!(
            txn.update_card(&empty_audit, update),
            Err(StoreError::Validation(_))
        ));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before);

    // Case 3: create_card duplicate key after audit insertion, error discarded -> no orphan audit.
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW + 2, move |txn| {
        let audit = make_audit("audit-orphan-create", "card.create", "card", "ok");
        let duplicate = NewCard::new("poison-card-2", "repo", "POISON", CardKind::Wave);
        assert!(matches!(
            txn.create_card(&audit, duplicate),
            Err(StoreError::Conflict(_))
        ));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before);

    // Failed WriteTxn refuses further methods and cannot commit even if closure returns Ok.
    let actor_clone = actor.clone();
    let dup_for_chain = dup_audit.clone();
    let result = store.write(actor_clone, NOW + 3, move |txn| {
        let update = CardUpdate {
            id: "poison-card".to_string(),
            expected_version: 1,
            title: "Chain".to_string(),
            state: CardState::Running,
            stage: None,
            attempt: None,
            workflow: None,
            payload: "{}".to_string(),
        };
        let _ = txn.update_card(&dup_for_chain, update);
        let second_audit = make_audit("audit-after-failure", "outbox.enqueue", "outbox", "ok");
        let second = txn.enqueue_outbox(
            &second_audit,
            NewOutbox {
                id: "ob-after-failure".to_string(),
                dispatch_key: "dk-after-failure".to_string(),
                effect_type: "notify".to_string(),
                payload: "{}".to_string(),
            },
        );
        assert!(matches!(second, Err(StoreError::TransactionFailed)));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before);

    // Earlier successful effect in the same closure is rolled back when a later method fails.
    let actor_clone = actor.clone();
    let dup_for_earlier = dup_audit.clone();
    let result = store.write(actor_clone, NOW + 4, move |txn| {
        let create_audit = make_audit("audit-before-failure", "card.create", "card", "ok");
        txn.create_card(
            &create_audit,
            NewCard::new("card-before-failure", "repo", "BEFORE", CardKind::Wave),
        )?;
        let update = CardUpdate {
            id: "poison-card".to_string(),
            expected_version: 1,
            title: "LaterFailure".to_string(),
            state: CardState::Running,
            stage: None,
            attempt: None,
            workflow: None,
            payload: "{}".to_string(),
        };
        let _ = txn.update_card(&dup_for_earlier, update);
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before);

    // Closure propagating the original error returns that typed error and rolls back.
    let actor_clone = actor.clone();
    let dup_for_err = dup_audit.clone();
    let result = store.write(actor_clone, NOW + 5, move |txn| {
        txn.update_card(
            &dup_for_err,
            CardUpdate {
                id: "poison-card".to_string(),
                expected_version: 1,
                title: "Propagated".to_string(),
                state: CardState::Running,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    assert_eq!(db_fingerprint(&store), before);

    // record_denial duplicate audit id returns error and leaves no extra row.
    let denial_result = store.record_denial(actor.clone(), NOW + 6, &dup_audit);
    assert!(matches!(denial_result, Err(StoreError::Conflict(_))));
    assert_eq!(db_fingerprint(&store), before);

    // Writer remains usable after all poisoned transactions.
    let audit = unique_audit("card.create");
    store
        .write(actor.clone(), NOW + 7, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new("after-poison", "repo", "AFTER", CardKind::Wave),
            )
        })
        .expect("writer alive after poisoned txns");
    assert!(store
        .read_view()
        .unwrap()
        .card_by_id("after-poison")
        .unwrap()
        .is_some());
}

#[test]
fn every_write_method_poisoned_discarded_error_rolls_back_all_tables() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "p-card", "repo", "PC", CardKind::Wave);
    create_user(&store, &actor, "p-user", "puser", "h", UserRole::Operator).expect("user");
    create_session(
        &store,
        &actor,
        NOW,
        "p-session",
        &sha256_hex(b"p-session-hash"),
        "p-user",
        NOW + 100_000,
    )
    .expect("session");
    create_token(
        &store,
        &actor,
        NOW,
        "p-token",
        &sha256_hex(b"p-token-hash"),
        "p-user",
        None,
    )
    .expect("token");
    let audit = unique_audit("execution.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_execution(
                &audit,
                NewExecution {
                    id: "p-exec".to_string(),
                    card_id: "p-card".to_string(),
                    stage: Stage::Spec,
                    slot: "A".to_string(),
                    harness: "h".to_string(),
                    model: "m".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Running,
                    dispatch_key: "dp-p-exec".to_string(),
                },
            )
        })
        .expect("execution");
    let content = b"artifact-bytes".to_vec();
    let digest = sha256_hex(&content);
    let audit = unique_audit("artifact.insert");
    let actor_clone = actor.clone();
    let content_for_artifact = content.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.insert_artifact(
                &audit,
                NewArtifact {
                    id: "p-art".to_string(),
                    execution_id: None,
                    card_id: "p-card".to_string(),
                    kind: "log".to_string(),
                    digest,
                    content: content_for_artifact,
                    metadata: "{}".to_string(),
                },
            )
        })
        .expect("artifact");
    let audit = unique_audit("receipt.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_receipt(
                &audit,
                NewReceipt {
                    id: "p-receipt".to_string(),
                    execution_id: "p-exec".to_string(),
                    card_id: "p-card".to_string(),
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("receipt");
    let audit = unique_audit("score.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_score(
                &audit,
                NewScore {
                    id: "p-score".to_string(),
                    execution_id: "p-exec".to_string(),
                    card_id: "p-card".to_string(),
                    category: "tests".to_string(),
                    score: 1,
                    evidence: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("score");
    let audit = unique_audit("problem.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_problem(
                &audit,
                NewProblem {
                    id: "p-problem".to_string(),
                    card_id: Some("p-card".to_string()),
                    execution_id: Some("p-exec".to_string()),
                    kind: "flake".to_string(),
                    signature: "psig".to_string(),
                    summary: "summary".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("problem");
    let audit = unique_audit("quota.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_quota(
                &audit,
                NewQuota {
                    id: "p-quota".to_string(),
                    harness: "ph".to_string(),
                    period_start: 1,
                    period_end: None,
                    reason: "limit".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("quota");
    let audit = unique_quota_hold();
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_quota_hold(
                &audit,
                NewQuotaHold {
                    id: "p-hold".to_string(),
                    card_id: "p-card".to_string(),
                    stage: Stage::Spec,
                    attempt: 0,
                    slot: "H".to_string(),
                    harness: "ph".to_string(),
                    infra_retry: 0,
                    reason: "limit".to_string(),
                    until: NOW + 100,
                },
            )
        })
        .expect("hold");
    let audit = unique_audit("quota_closure.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_quota_closure(
                &audit,
                NewQuotaClosure {
                    id: "p-closure".to_string(),
                    card_id: "p-card".to_string(),
                    stage: Stage::Plan,
                    attempt: 0,
                    slot: "C".to_string(),
                    harness: "ph".to_string(),
                    infra_retry: 0,
                    reason: "limit".to_string(),
                    until: NOW + 100,
                },
            )
        })
        .expect("closure");
    let audit = unique_audit("selection.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "p-sel".to_string(),
                    card_id: "p-card".to_string(),
                    initiator_id: "alice".to_string(),
                    revision: "rev".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("selection");
    let audit = unique_audit("selection.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "p-sel-approve".to_string(),
                    card_id: "p-card".to_string(),
                    initiator_id: "alice".to_string(),
                    revision: "rev".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
        .expect("approve selection");
    let seed_outbox = |id: &str, dispatch_key: &str| {
        let audit = unique_audit("outbox.enqueue");
        let actor = actor.clone();
        let id = id.to_string();
        let key = dispatch_key.to_string();
        store
            .write(actor, NOW, move |txn| {
                txn.enqueue_outbox(
                    &audit,
                    NewOutbox {
                        id,
                        dispatch_key: key,
                        effect_type: "notify".to_string(),
                        payload: "{}".to_string(),
                    },
                )
            })
            .expect("outbox enqueue");
    };
    // Claimed active row: dk-p-claimed/claim-p (lease 1000 from NOW; helpers at NOW+777 are valid).
    seed_outbox("p-ob-claimed", "dk-p-claimed");
    let audit = unique_audit("outbox.claim");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.claim_next_outbox(&audit, "claim-p", 1000)
        })
        .expect("claim active")
        .expect("claimed active");
    // Uncertain row: dk-p-uncertain/claim-uncertain (claimed at NOW+1? claim at NOW+1).
    seed_outbox("p-ob-uncertain", "dk-p-uncertain");
    let audit = unique_audit("outbox.claim");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 1, move |txn| {
            txn.claim_next_outbox(&audit, "claim-uncertain", 10)
        })
        .expect("claim uncertain")
        .expect("claimed uncertain");
    let audit = unique_audit("outbox.fail");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW + 2, move |txn| {
            txn.fail_outbox(&audit, "dk-p-uncertain", "claim-uncertain", "boom")
        })
        .expect("mark uncertain");
    // Expired claimed row: dk-p-expired/claim-expired (lease 1 from NOW).
    seed_outbox("p-ob-expired", "dk-p-expired");
    let audit = unique_audit("outbox.claim");
    let actor_for_claim = actor.clone();
    store
        .write(actor_for_claim, NOW, move |txn| {
            txn.claim_next_outbox(&audit, "claim-expired", 1)
        })
        .expect("claim expired")
        .expect("claimed expired");
    // Pending row for claim_next_outbox poisoning test.
    seed_outbox("p-ob-for-claim", "dk-p-for-claim");

    let dup_audit = make_audit("audit-dup-existing", "seed", "test", "ok");
    store
        .record_denial(actor.clone(), NOW, &dup_audit)
        .expect("seed dup audit");
    let new_audit = |id: &str| make_audit(id, "test", "test", "ok");

    // create_card: audit first; duplicate card key fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-create-card");
        txn.create_card(
            &audit,
            NewCard::new("p-card-dup", "repo", "PC", CardKind::Wave),
        )
        .map(|_| ())
    });
    // update_card: effect first; duplicate audit id rolls back update.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.update_card(
            &dup,
            CardUpdate {
                id: "p-card".to_string(),
                expected_version: 1,
                title: "Poison".to_string(),
                state: CardState::Running,
                stage: None,
                attempt: None,
                workflow: None,
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // execute_request: effect/CAS/request first; duplicate audit id rolls back.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.execute_request(
            &dup,
            RequestInput {
                id: "p-req".to_string(),
                request_id: "p-rq".to_string(),
                card_id: Some("p-card".to_string()),
                action: "approve".to_string(),
                expected_version: Some(1),
                payload: "p".to_string(),
            },
            "poison-result",
            None,
            |_| Ok(()),
        )
        .map(|_| ())
    });
    // enqueue_outbox: audit first; duplicate dispatch_key fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-enqueue");
        txn.enqueue_outbox(
            &audit,
            NewOutbox {
                id: "p-ob-dup".to_string(),
                dispatch_key: "dk-p-claimed".to_string(),
                effect_type: "notify".to_string(),
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // claim_next_outbox: effect first; duplicate audit id rolls back claim.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.claim_next_outbox(&dup, "claim-poison", 100).map(|_| ())
    });
    // complete_outbox: effect first; duplicate audit id rolls back done status.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.complete_outbox(&dup, "dk-p-claimed", "claim-p", "done-poison")
            .map(|_| ())
    });
    // fail_outbox: effect first; duplicate audit id rolls back uncertain status.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.fail_outbox(&dup, "dk-p-claimed", "claim-p", "fail-poison")
            .map(|_| ())
    });
    // reconcile_outbox: effect first; duplicate audit id rolls back expiry reconcile.
    let dup = dup_audit.clone();
    let before_reconcile = db_fingerprint(&store);
    let result = store.write(actor.clone(), NOW + 10, move |txn| {
        let _ = txn.reconcile_outbox(&dup);
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(db_fingerprint(&store), before_reconcile);
    // resolve_uncertain: effect first; duplicate audit id rolls back resolution.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.resolve_uncertain(
            &dup,
            "dk-p-uncertain",
            OutboxResolution::Done {
                result: "manual".to_string(),
            },
        )
        .map(|_| ())
    });
    // insert_artifact: audit first; duplicate id fails effect -> no orphan audit.
    let content_dup = b"artifact-bytes".to_vec();
    let digest_dup = sha256_hex(&content_dup);
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-artifact");
        txn.insert_artifact(
            &audit,
            NewArtifact {
                id: "p-art".to_string(),
                execution_id: None,
                card_id: "p-card".to_string(),
                kind: "log".to_string(),
                digest: digest_dup,
                content: content_dup,
                metadata: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // create_selection: audit first; duplicate id fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-selection");
        txn.create_selection(
            &audit,
            NewSelection {
                id: "p-sel".to_string(),
                card_id: "p-card".to_string(),
                initiator_id: "alice".to_string(),
                revision: "rev".to_string(),
                revision_sha256: "a".repeat(64),
                digest: "b".repeat(64),
            },
        )
        .map(|_| ())
    });
    // approve_selection: effect first; duplicate audit id rolls back approval+selection update.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.approve_selection(
            &dup,
            NewApproval {
                id: "p-ap-poison".to_string(),
                selection_id: "p-sel-approve".to_string(),
                card_id: "p-card".to_string(),
                revision: "rev".to_string(),
                revision_sha256: "a".repeat(64),
                digest: "b".repeat(64),
            },
        )
        .map(|_| ())
    });
    // create_user: audit first; duplicate username fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-user");
        txn.create_user(
            &audit,
            NewUser {
                id: "p-user-dup".to_string(),
                username: "PUSER".to_string(),
                password_hash: "h".to_string(),
                role: UserRole::Viewer,
                disabled_at: None,
            },
        )
        .map(|_| ())
    });
    // set_user_disabled: effect first; duplicate audit id rolls back disable+revocations.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.set_user_disabled(&dup, "p-user", Some(LATER))
            .map(|_| ())
    });
    // disable_user: effect first; duplicate audit id rolls back disable+revocations.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.disable_user(&dup, "p-user").map(|_| ())
    });
    // create_session: audit first; duplicate hash fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-session");
        txn.create_session(
            &audit,
            NewSession {
                id: "p-session-dup".to_string(),
                session_hash: sha256_hex(b"p-session-hash"),
                user_id: "p-user".to_string(),
                expires_at: NOW + 100_000,
            },
        )
        .map(|_| ())
    });
    // revoke_session: audit first; duplicate audit id fails before update; poisoned refusal.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.revoke_session(&dup, "p-session").map(|_| ())
    });
    // revoke_all_user_sessions: audit first; duplicate audit id fails before update.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.revoke_all_user_sessions(&dup, "p-user").map(|_| ())
    });
    // create_token: audit first; duplicate hash fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-token");
        txn.create_token(
            &audit,
            NewToken {
                id: "p-token-dup".to_string(),
                token_hash: sha256_hex(b"p-token-hash"),
                user_id: "p-user".to_string(),
                label: "pat".to_string(),
                expires_at: None,
            },
        )
        .map(|_| ())
    });
    // revoke_token: audit first; duplicate audit id fails before update.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.revoke_token(&dup, "p-token").map(|_| ())
    });
    // revoke_all_user_tokens: audit first; duplicate audit id fails before update.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.revoke_all_user_tokens(&dup, "p-user").map(|_| ())
    });
    // create_execution: audit first; duplicate dispatch_key fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-execution");
        txn.create_execution(
            &audit,
            NewExecution {
                id: "p-exec-dup".to_string(),
                card_id: "p-card".to_string(),
                stage: Stage::Spec,
                slot: "Z".to_string(),
                harness: "h".to_string(),
                model: "m".to_string(),
                attempt: 0,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Running,
                dispatch_key: "dp-p-exec".to_string(),
            },
        )
        .map(|_| ())
    });
    // update_execution: effect first; duplicate audit id rolls back state transition.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.update_execution(
            &dup,
            ExecutionUpdate {
                id: "p-exec".to_string(),
                expected_state: ExecState::Running,
                state: ExecState::Accepted,
                result_status: Some("ok".to_string()),
                candidate_sha: None,
            },
        )
        .map(|_| ())
    });
    // create_receipt: audit first; duplicate id fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-receipt");
        txn.create_receipt(
            &audit,
            NewReceipt {
                id: "p-receipt".to_string(),
                execution_id: "p-exec".to_string(),
                card_id: "p-card".to_string(),
                status: "ok".to_string(),
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // create_score: audit first; duplicate (execution,category) fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-score");
        txn.create_score(
            &audit,
            NewScore {
                id: "p-score-dup".to_string(),
                execution_id: "p-exec".to_string(),
                card_id: "p-card".to_string(),
                category: "tests".to_string(),
                score: 2,
                evidence: "ok".to_string(),
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // create_problem: audit first; duplicate id fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-problem");
        txn.create_problem(
            &audit,
            NewProblem {
                id: "p-problem".to_string(),
                card_id: Some("p-card".to_string()),
                execution_id: None,
                kind: "flake".to_string(),
                signature: "psig".to_string(),
                summary: "summary".to_string(),
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // create_quota: audit first; duplicate (harness,period) fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-quota");
        txn.create_quota(
            &audit,
            NewQuota {
                id: "p-quota-dup".to_string(),
                harness: "ph".to_string(),
                period_start: 1,
                period_end: None,
                reason: "limit".to_string(),
                payload: "{}".to_string(),
            },
        )
        .map(|_| ())
    });
    // create_quota_hold: audit first; duplicate active tuple fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-hold");
        txn.create_quota_hold(
            &audit,
            NewQuotaHold {
                id: "p-hold-dup".to_string(),
                card_id: "p-card".to_string(),
                stage: Stage::Spec,
                attempt: 0,
                slot: "H".to_string(),
                harness: "ph".to_string(),
                infra_retry: 0,
                reason: "limit".to_string(),
                until: NOW + 100,
            },
        )
        .map(|_| ())
    });
    // release_quota_hold: audit first; duplicate audit id fails before release.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.release_quota_hold(&dup, "p-hold").map(|_| ())
    });
    // create_quota_closure: audit first; duplicate tuple fails effect -> no orphan audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-closure");
        txn.create_quota_closure(
            &audit,
            NewQuotaClosure {
                id: "p-closure-dup".to_string(),
                card_id: "p-card".to_string(),
                stage: Stage::Plan,
                attempt: 0,
                slot: "C".to_string(),
                harness: "ph".to_string(),
                infra_retry: 0,
                reason: "limit".to_string(),
                until: NOW + 100,
            },
        )
        .map(|_| ())
    });
    // create_first_admin: users already exist -> Conflict before effect; discarded error poisons.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        let audit = new_audit("p-audit-first-admin");
        txn.create_first_admin(
            &audit,
            NewFirstAdmin {
                id: "p-admin-poison".to_string(),
                username: "padmin".to_string(),
                password_hash: "h".to_string(),
            },
        )
        .map(|_| ())
    });
    // set_user_password: effect updates hash/revokes sessions/tokens then duplicate audit rolls back.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.set_user_password(&dup, "p-user", "h-poison")
            .map(|_| ())
    });
    // set_user_role: effect updates role/revokes then duplicate audit rolls back.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.set_user_role(&dup, "p-user", UserRole::Admin)
            .map(|_| ())
    });
    // rehash_password_hash: effect updates hash then duplicate audit rolls back.
    let dup = dup_audit.clone();
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.rehash_password_hash(&dup, "p-user", "h", "h2")
            .map(|_| ())
    });
    // touch_session/touch_token missing row errors poison without audit.
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.touch_session("missing-session").map(|_| ())
    });
    assert_discarded_error_rolls_back(&store, &actor, move |txn| {
        txn.touch_token("missing-token").map(|_| ())
    });
}

fn unique_quota_hold() -> AuditRecord {
    unique_audit("quota_hold.create")
}

#[test]
fn outbox_claim_next_is_fifo_by_created_at_then_id() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    for (now, id, key) in [
        (200_i64, "ob-b", "dk-b"),
        (100_i64, "ob-z", "dk-z"),
        (200_i64, "ob-a", "dk-a"),
    ] {
        let actor = actor.clone();
        let id = id.to_string();
        let key = key.to_string();
        let audit = unique_audit("outbox.enqueue");
        store
            .write(actor, now, move |txn| {
                txn.enqueue_outbox(
                    &audit,
                    NewOutbox {
                        id,
                        dispatch_key: key,
                        effect_type: "effect".to_string(),
                        payload: "{}".to_string(),
                    },
                )
            })
            .expect("enqueue");
    }
    let first = claim_outbox(&store, &actor, NOW, "claim-1", 10)
        .expect("claim 1")
        .expect("first");
    let second = claim_outbox(&store, &actor, NOW, "claim-2", 10)
        .expect("claim 2")
        .expect("second");
    let third = claim_outbox(&store, &actor, NOW, "claim-3", 10)
        .expect("claim 3")
        .expect("third");
    assert_eq!(first.id, "ob-z", "oldest created_at must be claimed first");
    assert_eq!(first.dispatch_key, "dk-z");
    assert_eq!(
        second.id, "ob-a",
        "same created_at tie breaks by id ascending"
    );
    assert_eq!(third.id, "ob-b");
    assert!(claim_outbox(&store, &actor, NOW, "claim-4", 10)
        .expect("claim 4")
        .is_none());
}

#[test]
fn outbox_uncertain_resolution_transition_table_and_idempotency() {
    let actor = human_actor("alice");
    let cases: &[(&str, &str, &str)] = &[
        ("pending", "done", "conflict"),
        ("pending", "retry", "conflict"),
        ("claimed", "done", "conflict"),
        ("claimed", "retry", "conflict"),
        ("done", "done", "conflict"),
        ("done", "retry", "conflict"),
        ("uncertain", "done", "done"),
        ("uncertain", "retry", "pending"),
    ];
    for (case_index, (from, operation, expected)) in cases.iter().enumerate() {
        let temp = TestDir::new();
        let store = open_store(&temp.state_path());
        let audit = unique_audit("outbox.enqueue");
        let actor_for_setup = actor.clone();
        store
            .write(actor_for_setup, NOW, move |txn| {
                txn.enqueue_outbox(
                    &audit,
                    NewOutbox {
                        id: "ob-res".to_string(),
                        dispatch_key: "dk-res".to_string(),
                        effect_type: "effect".to_string(),
                        payload: "{}".to_string(),
                    },
                )
            })
            .expect("enqueue");
        if *from != "pending" {
            let audit = unique_audit("outbox.claim");
            let actor_for_setup = actor.clone();
            store
                .write(actor_for_setup, NOW, move |txn| {
                    txn.claim_next_outbox(&audit, "claim-1", 10)
                })
                .expect("claim")
                .expect("claimed");
            if *from == "done" {
                let audit = unique_audit("outbox.complete");
                let actor_for_setup = actor.clone();
                store
                    .write(actor_for_setup, NOW + 1, move |txn| {
                        txn.complete_outbox(&audit, "dk-res", "claim-1", "ok")
                    })
                    .expect("complete");
            } else if *from == "uncertain" {
                let audit = unique_audit("outbox.fail");
                let actor_for_setup = actor.clone();
                store
                    .write(actor_for_setup, NOW + 1, move |txn| {
                        txn.fail_outbox(&audit, "dk-res", "claim-1", "boom")
                    })
                    .expect("fail");
            }
        }
        let audits_before = count_rows(&store, "audit_log");
        let audit = unique_audit("outbox.resolve");
        let audit_id = audit.id.clone();
        let resolution = if *operation == "done" {
            OutboxResolution::Done {
                result: "manual-done".to_string(),
            }
        } else {
            OutboxResolution::Retry
        };
        let actor_for_resolve = actor.clone();
        let result = store.write(actor_for_resolve, NOW + 2, move |txn| {
            txn.resolve_uncertain(&audit, "dk-res", resolution)
        });
        if *expected == "conflict" {
            match result {
                Err(StoreError::Conflict(message)) => assert!(
                    message.contains("not in uncertain state"),
                    "case {case_index} from {from} op {operation}: wrong conflict reason {message}"
                ),
                other => panic!("case {case_index} from {from} op {operation}: {other:?}"),
            }
            assert_eq!(count_rows(&store, "audit_log"), audits_before);
            let entry = store
                .read_view()
                .unwrap()
                .outbox_by_dispatch_key("dk-res")
                .unwrap()
                .unwrap();
            assert_eq!(entry.status.as_str(), *from);
        } else {
            let entry = result.unwrap_or_else(|error| {
                panic!("case {case_index} from {from} op {operation}: {error:?}")
            });
            assert_eq!(entry.status.as_str(), *expected);
            assert_eq!(count_rows(&store, "audit_log"), audits_before + 1);
            let view = store.read_view().unwrap();
            let audit_entry = view.audit_entry(&audit_id).unwrap().expect("resolve audit");
            assert_eq!(audit_entry.action, "outbox.resolve");
            if *expected == "done" {
                assert_eq!(entry.result.as_deref(), Some("manual-done"));
                assert_eq!(entry.claim_id.as_deref(), Some("claim-1"));
            } else {
                assert_eq!(entry.claim_id, None);
                assert_eq!(entry.claimed_at, None);
                assert_eq!(entry.lease_until, None);
                assert_eq!(entry.result, None);
            }
            drop(view);
            // Replay/idempotency: resolving again from the new state conflicts without effect/audit.
            let before = db_fingerprint(&store);
            let audit = unique_audit("outbox.resolve");
            let resolution = if *operation == "done" {
                OutboxResolution::Done {
                    result: "again".to_string(),
                }
            } else {
                OutboxResolution::Retry
            };
            let actor_again = actor.clone();
            let again = store.write(actor_again, NOW + 3, move |txn| {
                txn.resolve_uncertain(&audit, "dk-res", resolution)
            });
            assert!(matches!(again, Err(StoreError::Conflict(_))));
            assert_eq!(db_fingerprint(&store), before);
            // claim continues to pick only pending rows.
            let claimed =
                claim_outbox(&store, &actor, NOW + 4, "claim-2", 10).expect("claim query");
            if *expected == "pending" {
                let claimed = claimed.expect("retried pending row must be claimable");
                assert_eq!(claimed.status, OutboxStatus::Claimed);
                assert_eq!(claimed.claim_id.as_deref(), Some("claim-2"));
                assert_eq!(claimed.attempts, 2);
                assert_eq!(claimed.claimed_at, Some(NOW + 4));
            } else {
                assert!(claimed.is_none(), "done row must not be claimed");
            }
        }
    }
    // Missing dispatch_key -> NotFound.
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let audit = unique_audit("outbox.resolve");
    let actor = actor.clone();
    let result = store.write(actor, NOW, move |txn| {
        txn.resolve_uncertain(&audit, "missing-dispatch", OutboxResolution::Retry)
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
}

#[test]
fn outbox_reconcile_without_changes_writes_no_audit_and_expired_logs_once() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    let audit = unique_audit("outbox.enqueue");
    let actor_setup = actor.clone();
    store
        .write(actor_setup, NOW, move |txn| {
            txn.enqueue_outbox(
                &audit,
                NewOutbox {
                    id: "ob-n5".to_string(),
                    dispatch_key: "dk-n5".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("enqueue");
    let audits_before = count_rows(&store, "audit_log");
    for _ in 0..5 {
        assert!(reconcile_outbox(&store, &actor, NOW)
            .expect("empty reconcile")
            .is_empty());
    }
    assert_eq!(
        count_rows(&store, "audit_log"),
        audits_before,
        "empty reconcile calls must not grow audit_log"
    );
    let audit = unique_audit("outbox.claim");
    let actor_claim = actor.clone();
    store
        .write(actor_claim, NOW, move |txn| {
            txn.claim_next_outbox(&audit, "claim-1", 10)
        })
        .expect("claim")
        .expect("claimed");
    let after_claim = count_rows(&store, "audit_log");
    assert_eq!(
        reconcile_outbox(&store, &actor, NOW + 9)
            .expect("active lease")
            .len(),
        0
    );
    assert_eq!(count_rows(&store, "audit_log"), after_claim);
    let expired = reconcile_outbox(&store, &actor, NOW + 10).expect("expired reconcile");
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].status, OutboxStatus::Uncertain);
    assert_eq!(count_rows(&store, "audit_log"), after_claim + 1);
    let after_expire = count_rows(&store, "audit_log");
    for _ in 0..3 {
        assert!(reconcile_outbox(&store, &actor, NOW + 11)
            .expect("repeat reconcile")
            .is_empty());
    }
    assert_eq!(count_rows(&store, "audit_log"), after_expire);
}

#[test]
fn execution_state_cas_update_transitions_active_index_and_rollback() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(
        &store,
        &actor,
        "exec-cas-card",
        "repo",
        "EU",
        CardKind::Wave,
    );
    for (id, state, dispatch) in [
        ("exec-u1", ExecState::Intent, "dp-u1"),
        ("exec-u2", ExecState::Accepted, "dp-u2"),
    ] {
        let audit = unique_audit("execution.create");
        let actor_clone = actor.clone();
        let id = id.to_string();
        let dispatch = dispatch.to_string();
        store
            .write(actor_clone, NOW, move |txn| {
                txn.create_execution(
                    &audit,
                    NewExecution {
                        id,
                        card_id: "exec-cas-card".to_string(),
                        stage: Stage::Spec,
                        slot: "A".to_string(),
                        harness: "h".to_string(),
                        model: "m".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state,
                        dispatch_key: dispatch,
                    },
                )
            })
            .expect("create execution");
    }
    let view = store.read_view().unwrap();
    assert_eq!(
        view.active_execution("exec-cas-card", Stage::Spec, 0, "A")
            .unwrap()
            .unwrap()
            .id,
        "exec-u1"
    );
    assert_eq!(
        view.active_executions_for_card("exec-cas-card")
            .unwrap()
            .iter()
            .map(|execution| execution.id.as_str())
            .collect::<Vec<_>>(),
        vec!["exec-u1"]
    );
    drop(view);

    // intent -> running CAS succeeds and writes one audit line.
    let audit = unique_audit("execution.update");
    let audit_id = audit.id.clone();
    let actor_clone = actor.clone();
    let updated = store
        .write(actor_clone, LATER, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-u1".to_string(),
                    expected_state: ExecState::Intent,
                    state: ExecState::Running,
                    result_status: None,
                    candidate_sha: None,
                },
            )
        })
        .expect("intent to running");
    assert_eq!(updated.state, ExecState::Running);
    assert_eq!(updated.updated_at, LATER);
    assert_eq!(updated.result_status, None);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.audit_entry(&audit_id).unwrap().unwrap().action,
        "execution.update"
    );
    assert_eq!(
        view.active_execution("exec-cas-card", Stage::Spec, 0, "A")
            .unwrap()
            .unwrap()
            .id,
        "exec-u1"
    );
    drop(view);

    // Terminal state exit is rejected with typed Validation (accepted -> running).
    let audits_before = count_rows(&store, "audit_log");
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, LATER + 1, move |txn| {
        txn.update_execution(
            &audit,
            ExecutionUpdate {
                id: "exec-u2".to_string(),
                expected_state: ExecState::Accepted,
                state: ExecState::Running,
                result_status: Some("retry".to_string()),
                candidate_sha: None,
            },
        )
    });
    assert!(
        matches!(result, Err(StoreError::Validation(_))),
        "terminal -> non-terminal must be Validation: {result:?}"
    );
    let view = store.read_view().unwrap();
    assert_eq!(
        view.execution_by_id("exec-u2").unwrap().unwrap().state,
        ExecState::Accepted
    );
    assert_eq!(
        view.execution_by_id("exec-u2")
            .unwrap()
            .unwrap()
            .result_status,
        None
    );
    drop(view);
    assert_eq!(count_rows(&store, "audit_log"), audits_before);

    // Active unique index blocks creating a second active execution in the same slot.
    let audit = unique_audit("execution.create");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, LATER + 1, move |txn| {
        txn.create_execution(
            &audit,
            NewExecution {
                id: "exec-u3".to_string(),
                card_id: "exec-cas-card".to_string(),
                stage: Stage::Spec,
                slot: "A".to_string(),
                harness: "h".to_string(),
                model: "m".to_string(),
                attempt: 0,
                infra_retry: 0,
                result_status: None,
                candidate_sha: None,
                state: ExecState::Intent,
                dispatch_key: "dp-u3".to_string(),
            },
        )
    });
    assert!(
        matches!(result, Err(StoreError::Conflict(_))),
        "active slot unique violation must be Conflict: {result:?}"
    );

    // Transition exec-u1 running -> accepted frees the slot and sets result fields.
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let accepted = store
        .write(actor_clone, LATER + 2, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-u1".to_string(),
                    expected_state: ExecState::Running,
                    state: ExecState::Accepted,
                    result_status: Some("succeeded".to_string()),
                    candidate_sha: Some("sha-deadbeef".to_string()),
                },
            )
        })
        .expect("running to accepted");
    assert_eq!(accepted.state, ExecState::Accepted);
    assert_eq!(accepted.result_status.as_deref(), Some("succeeded"));
    assert_eq!(accepted.candidate_sha.as_deref(), Some("sha-deadbeef"));
    assert_eq!(accepted.updated_at, LATER + 2);
    let view = store.read_view().unwrap();
    assert!(view
        .active_execution("exec-cas-card", Stage::Spec, 0, "A")
        .unwrap()
        .is_none());
    assert!(view
        .active_executions_for_card("exec-cas-card")
        .unwrap()
        .is_empty());
    drop(view);

    // Once the slot is free, a new intent execution can occupy it and run.
    let audit = unique_audit("execution.create");
    let actor_clone = actor.clone();
    let created_u3 = store
        .write(actor_clone, LATER + 3, move |txn| {
            txn.create_execution(
                &audit,
                NewExecution {
                    id: "exec-u3".to_string(),
                    card_id: "exec-cas-card".to_string(),
                    stage: Stage::Spec,
                    slot: "A".to_string(),
                    harness: "h".to_string(),
                    model: "m".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Intent,
                    dispatch_key: "dp-u3".to_string(),
                },
            )
        })
        .expect("slot freed allows new active execution");
    assert_eq!(created_u3.state, ExecState::Intent);
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let running_u3 = store
        .write(actor_clone, LATER + 3, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-u3".to_string(),
                    expected_state: ExecState::Intent,
                    state: ExecState::Running,
                    result_status: None,
                    candidate_sha: None,
                },
            )
        })
        .expect("intent to running");
    assert_eq!(running_u3.state, ExecState::Running);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.active_execution("exec-cas-card", Stage::Spec, 0, "A")
            .unwrap()
            .unwrap()
            .id,
        "exec-u3"
    );
    drop(view);

    // candidate_sha None on update preserves the stored candidate_sha.
    let audit = unique_audit("execution.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, LATER + 4, move |txn| {
            txn.create_execution(
                &audit,
                NewExecution {
                    id: "exec-u4".to_string(),
                    card_id: "exec-cas-card".to_string(),
                    stage: Stage::Plan,
                    slot: "C".to_string(),
                    harness: "h".to_string(),
                    model: "m".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: Some("partial".to_string()),
                    candidate_sha: Some("sha-old".to_string()),
                    state: ExecState::Running,
                    dispatch_key: "dp-u4".to_string(),
                },
            )
        })
        .expect("create candidate execution");
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let preserved = store
        .write(actor_clone, LATER + 4, move |txn| {
            txn.update_execution(
                &audit,
                ExecutionUpdate {
                    id: "exec-u4".to_string(),
                    expected_state: ExecState::Running,
                    state: ExecState::Accepted,
                    result_status: Some("succeeded".to_string()),
                    candidate_sha: None,
                },
            )
        })
        .expect("candidate_sha None preserves stored value");
    assert_eq!(preserved.candidate_sha.as_deref(), Some("sha-old"));
    assert_eq!(preserved.result_status.as_deref(), Some("succeeded"));

    // Stale expected state -> Conflict; missing execution -> NotFound.
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, LATER + 4, move |txn| {
        txn.update_execution(
            &audit,
            ExecutionUpdate {
                id: "exec-u1".to_string(),
                expected_state: ExecState::Running,
                state: ExecState::Failed,
                result_status: None,
                candidate_sha: None,
            },
        )
    });
    assert!(matches!(result, Err(StoreError::Conflict(_))));
    let audit = unique_audit("execution.update");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, LATER + 4, move |txn| {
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
    assert!(matches!(result, Err(StoreError::NotFound(_))));
}

#[test]
fn execution_card_links_are_checked_for_artifacts_receipts_and_scores() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "link-card-a", "repo", "LA", CardKind::Wave);
    create_card(&store, &actor, "link-card-b", "repo", "LB", CardKind::Wave);
    let audit = unique_audit("execution.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_execution(
                &audit,
                NewExecution {
                    id: "link-exec".to_string(),
                    card_id: "link-card-a".to_string(),
                    stage: Stage::Spec,
                    slot: "A".to_string(),
                    harness: "h".to_string(),
                    model: "m".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Running,
                    dispatch_key: "dp-link".to_string(),
                },
            )
        })
        .expect("execution");
    let content = b"link-artifact".to_vec();
    let digest = sha256_hex(&content);
    let audits_before = count_rows(&store, "audit_log");

    // Artifact mismatch/missing execution.
    for (index, execution_id, expected_mismatch) in [
        (0usize, Some("link-exec".to_string()), true),
        (1, Some("missing-exec".to_string()), false),
    ] {
        let actor_clone = actor.clone();
        let audit = unique_audit("artifact.insert");
        let content = content.clone();
        let digest = digest.clone();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.insert_artifact(
                &audit,
                NewArtifact {
                    id: format!("link-art-bad-{index}"),
                    execution_id,
                    card_id: "link-card-b".to_string(),
                    kind: "report".to_string(),
                    digest,
                    content,
                    metadata: "{}".to_string(),
                },
            )
        });
        if expected_mismatch {
            assert!(matches!(result, Err(StoreError::Conflict(_))), "{result:?}");
        } else {
            assert!(matches!(result, Err(StoreError::NotFound(_))), "{result:?}");
        }
    }
    // Valid artifact with execution on card A.
    let actor_clone = actor.clone();
    let audit = unique_audit("artifact.insert");
    let content_ok = content.clone();
    let digest_ok = digest.clone();
    let artifact = store
        .write(actor_clone, NOW, move |txn| {
            txn.insert_artifact(
                &audit,
                NewArtifact {
                    id: "link-art-ok".to_string(),
                    execution_id: Some("link-exec".to_string()),
                    card_id: "link-card-a".to_string(),
                    kind: "report".to_string(),
                    digest: digest_ok,
                    content: content_ok,
                    metadata: "{}".to_string(),
                },
            )
        })
        .expect("valid artifact link");
    assert_eq!(artifact.execution_id.as_deref(), Some("link-exec"));

    // Receipt mismatch/missing execution.
    let audits_before_receipt = count_rows(&store, "audit_log");
    for (index, execution_id, card_id, expected) in [
        (0usize, "link-exec", "link-card-b", "conflict"),
        (1, "missing-exec", "link-card-a", "not_found"),
    ] {
        let actor_clone = actor.clone();
        let audit = unique_audit("receipt.create");
        let execution_id = execution_id.to_string();
        let card_id = card_id.to_string();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_receipt(
                &audit,
                NewReceipt {
                    id: format!("link-receipt-bad-{index}"),
                    execution_id,
                    card_id,
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        });
        if expected == "conflict" {
            assert!(matches!(result, Err(StoreError::Conflict(_))), "{result:?}");
        } else {
            assert!(matches!(result, Err(StoreError::NotFound(_))), "{result:?}");
        }
    }
    assert_eq!(count_rows(&store, "audit_log"), audits_before_receipt);
    let actor_clone = actor.clone();
    let audit = unique_audit("receipt.create");
    let receipt = store
        .write(actor_clone, NOW, move |txn| {
            txn.create_receipt(
                &audit,
                NewReceipt {
                    id: "link-receipt-ok".to_string(),
                    execution_id: "link-exec".to_string(),
                    card_id: "link-card-a".to_string(),
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("valid receipt link");
    assert_eq!(receipt.card_id, "link-card-a");

    // Score mismatch/missing execution.
    let audits_before_score = count_rows(&store, "audit_log");
    for (index, execution_id, card_id, expected) in [
        (0usize, "link-exec", "link-card-b", "conflict"),
        (1, "missing-exec", "link-card-a", "not_found"),
    ] {
        let actor_clone = actor.clone();
        let audit = unique_audit("score.create");
        let execution_id = execution_id.to_string();
        let card_id = card_id.to_string();
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_score(
                &audit,
                NewScore {
                    id: format!("link-score-bad-{index}"),
                    execution_id,
                    card_id,
                    category: format!("cat-{index}"),
                    score: 1,
                    evidence: "e".to_string(),
                    payload: "{}".to_string(),
                },
            )
        });
        if expected == "conflict" {
            assert!(matches!(result, Err(StoreError::Conflict(_))), "{result:?}");
        } else {
            assert!(matches!(result, Err(StoreError::NotFound(_))), "{result:?}");
        }
    }
    assert_eq!(count_rows(&store, "audit_log"), audits_before_score);
    let actor_clone = actor.clone();
    let audit = unique_audit("score.create");
    let score = store
        .write(actor_clone, NOW, move |txn| {
            txn.create_score(
                &audit,
                NewScore {
                    id: "link-score-ok".to_string(),
                    execution_id: "link-exec".to_string(),
                    card_id: "link-card-a".to_string(),
                    category: "tests".to_string(),
                    score: 100,
                    evidence: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
        .expect("valid score link");
    assert_eq!(score.card_id, "link-card-a");
    assert!(count_rows(&store, "audit_log") >= audits_before);
}

#[test]
fn actor_session_or_token_id_rejects_64_char_hex_hashes() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let base_actor = human_actor("alice");
    let lower_hash = sha256_hex(b"token-or-session-secret");
    let upper_hash = "A".repeat(64);
    let audits_before = count_rows(&store, "audit_log");
    for (label, value) in [("lower", lower_hash.clone()), ("upper", upper_hash)] {
        let mut actor = base_actor.clone();
        actor.session_or_token_id = Some(value.clone());
        let audit = unique_audit("audit.note");
        let result = store.record_denial(actor.clone(), NOW, &audit);
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "{label} hash id must be rejected: {result:?}"
        );
        let mut actor_write = base_actor.clone();
        actor_write.session_or_token_id = Some(value);
        let audit = unique_audit("card.create");
        let result = store.write(actor_write, NOW, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new("hash-id-card", "repo", "HID", CardKind::Wave),
            )
        });
        assert!(matches!(result, Err(StoreError::Validation(_))));
    }
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
    assert_eq!(count_rows(&store, "cards"), 0);

    // Opaque non-hex64 IDs remain accepted and audited verbatim.
    for (id_value, expected) in [
        ("session-id-1".to_string(), "session-id-1".to_string()),
        ("z".repeat(64), "z".repeat(64)),
        ("not-hex".to_string(), "not-hex".to_string()),
    ] {
        let mut actor = base_actor.clone();
        actor.session_or_token_id = Some(id_value.clone());
        let audit = unique_audit("audit.note");
        let audit_id = audit.id.clone();
        store
            .record_denial(actor, NOW, &audit)
            .unwrap_or_else(|error| panic!("opaque id {id_value} rejected: {error:?}"));
        let view = store.read_view().unwrap();
        assert_eq!(
            view.audit_entry(&audit_id)
                .unwrap()
                .unwrap()
                .session_or_token_id
                .as_deref(),
            Some(expected.as_str())
        );
        drop(view);
    }
}

#[test]
fn constraint_errors_map_to_typed_not_found_validation_conflict() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "err-parent", "repo", "P", CardKind::Wave);
    create_card(&store, &actor, "err-card", "repo", "E", CardKind::Wave);

    // FK missing parent -> NotFound.
    let mut orphan = NewCard::new("err-orphan", "repo", "ORPH.1", CardKind::Card);
    orphan.parent_id = Some("missing-parent".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, orphan),
        Err(StoreError::NotFound(_))
    ));
    // CHECK wave with parent -> Validation.
    let mut wave_child = NewCard::new("err-wave", "repo", "P.9", CardKind::Wave);
    wave_child.parent_id = Some("err-parent".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, wave_child),
        Err(StoreError::Validation(_))
    ));
    // Trigger hierarchy prefix validation -> Validation.
    let mut bad_prefix = NewCard::new("err-prefix", "repo", "WRONG.1", CardKind::Card);
    bad_prefix.parent_id = Some("err-parent".to_string());
    let result = typed_new_card(&store, &actor, bad_prefix);
    assert!(
        matches!(result, Err(StoreError::Validation(_))),
        "hierarchy trigger failure must be Validation: {result:?}"
    );
    // UNIQUE duplicate repo/key -> Conflict.
    let duplicate = NewCard::new("err-dup", "repo", "E", CardKind::Wave);
    assert!(matches!(
        typed_new_card(&store, &actor, duplicate),
        Err(StoreError::Conflict(_))
    ));
    // FK missing card for selection/artifact/quota_hold -> NotFound.
    let audit = unique_audit("selection.create");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.create_selection(
            &audit,
            NewSelection {
                id: "err-sel".to_string(),
                card_id: "missing-card".to_string(),
                initiator_id: "alice".to_string(),
                revision: "rev".to_string(),
                revision_sha256: "a".repeat(64),
                digest: "b".repeat(64),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    let artifact_content = b"x".to_vec();
    let digest = sha256_hex(&artifact_content);
    let audit = unique_audit("artifact.insert");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.insert_artifact(
            &audit,
            NewArtifact {
                id: "err-art".to_string(),
                execution_id: None,
                card_id: "missing-card".to_string(),
                kind: "k".to_string(),
                digest,
                content: artifact_content,
                metadata: "{}".to_string(),
            },
        )
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    let audit = unique_audit("quota_hold.create");
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW, move |txn| {
        txn.create_quota_hold(
            &audit,
            NewQuotaHold {
                id: "err-hold".to_string(),
                card_id: "missing-card".to_string(),
                stage: Stage::Spec,
                attempt: 0,
                slot: "A".to_string(),
                harness: "h".to_string(),
                infra_retry: 0,
                reason: "limit".to_string(),
                until: NOW + 10,
            },
        )
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));
}

#[test]
fn session_and_token_creation_reject_already_expired_deadlines() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_user(&store, &actor, "exp-user", "expuser", "h", UserRole::Viewer).expect("user");
    let audits_before = count_rows(&store, "audit_log");
    for (index, expires_at) in [NOW, NOW - 1, i64::MIN].into_iter().enumerate() {
        let actor_clone = actor.clone();
        let audit = unique_audit("session.create");
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_session(
                &audit,
                NewSession {
                    id: format!("exp-session-{index}"),
                    session_hash: sha256_hex(format!("exp-session-{index}").as_bytes()),
                    user_id: "exp-user".to_string(),
                    expires_at,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "session expires_at {expires_at} must be rejected: {result:?}"
        );
    }
    for (index, expires_at) in [Some(NOW), Some(NOW - 1), Some(i64::MIN)]
        .into_iter()
        .enumerate()
    {
        let actor_clone = actor.clone();
        let audit = unique_audit("token.create");
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_token(
                &audit,
                NewToken {
                    id: format!("exp-token-{index}"),
                    token_hash: sha256_hex(format!("exp-token-{index}").as_bytes()),
                    user_id: "exp-user".to_string(),
                    label: "pat".to_string(),
                    expires_at,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "token expires_at {expires_at:?} must be rejected: {result:?}"
        );
    }
    assert_eq!(count_rows(&store, "audit_log"), audits_before);
    assert_eq!(count_rows(&store, "sessions"), 0);
    assert_eq!(count_rows(&store, "tokens"), 0);
    // Future deadlines and non-expiring tokens are accepted.
    let session = create_session(
        &store,
        &actor,
        NOW,
        "exp-session-ok",
        &sha256_hex(b"exp-session-ok"),
        "exp-user",
        NOW + 1,
    )
    .expect("future session");
    assert_eq!(session.expires_at, NOW + 1);
    let token = create_token(
        &store,
        &actor,
        NOW,
        "exp-token-ok",
        &sha256_hex(b"exp-token-ok"),
        "exp-user",
        Some(NOW + 1),
    )
    .expect("future token");
    assert_eq!(token.expires_at, Some(NOW + 1));
    let nonexpiring = create_token(
        &store,
        &actor,
        NOW,
        "exp-token-none",
        &sha256_hex(b"exp-token-none"),
        "exp-user",
        None,
    )
    .expect("non expiring token");
    assert_eq!(nonexpiring.expires_at, None);
}

fn with_method_audit<T, F>(
    store: &Store,
    actor: &ActorContext,
    now: i64,
    action: &str,
    call: F,
) -> T
where
    F: FnOnce(AuditRecord, ActorContext) -> Result<T, StoreError>,
{
    let mut audit = unique_audit(action);
    audit.action = action.to_string();
    audit.target_type = "method".to_string();
    audit.target_id = Some(action.to_string());
    let audit_id = audit.id.clone();
    let before = count_rows(store, "audit_log");
    let result = call(audit, actor.clone()).unwrap_or_else(|error| panic!("{action}: {error:?}"));
    assert_eq!(
        count_rows(store, "audit_log"),
        before + 1,
        "{action} must write exactly one audit row"
    );
    let view = store.read_view().unwrap();
    let entry = view
        .audit_entry(&audit_id)
        .unwrap()
        .unwrap_or_else(|| panic!("{action} audit row missing"));
    assert_eq!(entry.actor_id, actor.actor_id, "{action} actor_id");
    assert_eq!(entry.action, action, "{action} action");
    assert_eq!(entry.target_type, "method", "{action} target_type");
    assert_eq!(
        entry.target_id.as_deref(),
        Some(action),
        "{action} target_id"
    );
    assert_eq!(entry.origin, actor.origin, "{action} origin");
    assert_eq!(entry.result, "ok", "{action} result");
    drop(view);
    let _ = now;
    result
}

#[test]
fn every_public_write_method_records_exactly_one_audit_row_with_actor_action_target_origin() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    let first_admin = with_method_audit(
        &store,
        &actor,
        NOW,
        "bootstrap.first_admin",
        |audit, actor| {
            store.write(actor, NOW, move |txn| {
                txn.create_first_admin(
                    &audit,
                    NewFirstAdmin {
                        id: "a-first-admin".to_string(),
                        username: "root".to_string(),
                        password_hash: "opaque-first-admin-phc".to_string(),
                    },
                )
            })
        },
    );
    assert_eq!(first_admin.role, UserRole::Admin);
    assert!(!format!("{first_admin:?}").contains("opaque-first-admin-phc"));
    create_card(&store, &actor, "a-card", "repo", "AC", CardKind::Wave);
    create_user(&store, &actor, "a-user", "auser", "h", UserRole::Operator).expect("user");

    // create_card / update_card
    let card = with_method_audit(&store, &actor, NOW, "card.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_card(
                &audit,
                NewCard::new("a-card-created", "repo", "AC1", CardKind::Wave),
            )
        })
    });
    assert_eq!(card.id, "a-card-created");
    let updated = with_method_audit(&store, &actor, LATER, "card.update", |audit, actor| {
        store.write(actor, LATER, move |txn| {
            txn.update_card(
                &audit,
                CardUpdate {
                    id: "a-card-created".to_string(),
                    expected_version: 1,
                    title: "Updated".to_string(),
                    state: CardState::Ready,
                    stage: Some(Stage::Plan),
                    attempt: Some(1),
                    workflow: None,
                    payload: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(updated.version, 2);

    // execute_request (fresh request audit row)
    let outcome = with_method_audit(&store, &actor, LATER, "request.apply", |audit, actor| {
        store.write(actor, LATER, move |txn| {
            txn.execute_request(
                &audit,
                RequestInput {
                    id: "a-req".to_string(),
                    request_id: "a-rq".to_string(),
                    card_id: Some("a-card-created".to_string()),
                    action: "approve".to_string(),
                    expected_version: Some(2),
                    payload: "p".to_string(),
                },
                "audited-result",
                None,
                |_| Ok(()),
            )
        })
    });
    assert_eq!(outcome.request.result.as_deref(), Some("audited-result"));

    // Outbox lifecycle: enqueue/claim/complete/fail/reconcile/resolve each audited once.
    let _ob1 = with_method_audit(&store, &actor, NOW, "outbox.enqueue", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.enqueue_outbox(
                &audit,
                NewOutbox {
                    id: "a-ob-1".to_string(),
                    dispatch_key: "dk-a-1".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    let claimed1 = with_method_audit(&store, &actor, NOW, "outbox.claim", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.claim_next_outbox(&audit, "a-claim-1", 10)
        })
    })
    .expect("claimed 1");
    assert_eq!(claimed1.id, "a-ob-1");
    let done = with_method_audit(
        &store,
        &actor,
        NOW + 1,
        "outbox.complete",
        |audit, actor| {
            store.write(actor, NOW + 1, move |txn| {
                txn.complete_outbox(&audit, "dk-a-1", "a-claim-1", "done")
            })
        },
    );
    assert_eq!(done.status, OutboxStatus::Done);
    let _ob2 = with_method_audit(&store, &actor, NOW + 2, "outbox.enqueue", |audit, actor| {
        store.write(actor, NOW + 2, move |txn| {
            txn.enqueue_outbox(
                &audit,
                NewOutbox {
                    id: "a-ob-2".to_string(),
                    dispatch_key: "dk-a-2".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    let _claimed2 = with_method_audit(&store, &actor, NOW + 2, "outbox.claim", |audit, actor| {
        store.write(actor, NOW + 2, move |txn| {
            txn.claim_next_outbox(&audit, "a-claim-2", 10)
        })
    })
    .expect("claimed 2");
    let failed = with_method_audit(&store, &actor, NOW + 3, "outbox.fail", |audit, actor| {
        store.write(actor, NOW + 3, move |txn| {
            txn.fail_outbox(&audit, "dk-a-2", "a-claim-2", "boom")
        })
    });
    assert_eq!(failed.status, OutboxStatus::Uncertain);
    let resolved = with_method_audit(&store, &actor, NOW + 4, "outbox.resolve", |audit, actor| {
        store.write(actor, NOW + 4, move |txn| {
            txn.resolve_uncertain(
                &audit,
                "dk-a-2",
                OutboxResolution::Done {
                    result: "manual".to_string(),
                },
            )
        })
    });
    assert_eq!(resolved.status, OutboxStatus::Done);
    let _ob3 = with_method_audit(&store, &actor, NOW + 5, "outbox.enqueue", |audit, actor| {
        store.write(actor, NOW + 5, move |txn| {
            txn.enqueue_outbox(
                &audit,
                NewOutbox {
                    id: "a-ob-3".to_string(),
                    dispatch_key: "dk-a-3".to_string(),
                    effect_type: "effect".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    let _claimed3 = with_method_audit(&store, &actor, NOW + 5, "outbox.claim", |audit, actor| {
        store.write(actor, NOW + 5, move |txn| {
            txn.claim_next_outbox(&audit, "a-claim-3", 1)
        })
    })
    .expect("claimed 3");
    let reconciled = with_method_audit(
        &store,
        &actor,
        NOW + 6,
        "outbox.reconcile",
        |audit, actor| store.write(actor, NOW + 6, move |txn| txn.reconcile_outbox(&audit)),
    );
    assert_eq!(reconciled.len(), 1);

    // Artifact + selection/approval.
    let content = b"audit-artifact".to_vec();
    let digest = sha256_hex(&content);
    let artifact = with_method_audit(&store, &actor, NOW, "artifact.insert", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.insert_artifact(
                &audit,
                NewArtifact {
                    id: "a-art".to_string(),
                    execution_id: None,
                    card_id: "a-card".to_string(),
                    kind: "log".to_string(),
                    digest,
                    content,
                    metadata: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(artifact.id, "a-art");
    let selection = with_method_audit(&store, &actor, NOW, "selection.create", |audit, actor| {
        let initiator_id = actor.actor_id.clone();
        store.write(actor, NOW, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: "a-sel".to_string(),
                    card_id: "a-card".to_string(),
                    initiator_id,
                    revision: "rev".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                },
            )
        })
    });
    assert_eq!(selection.id, "a-sel");
    let approval = with_method_audit(
        &store,
        &actor,
        LATER,
        "selection.approve",
        |audit, actor| {
            store.write(actor, LATER, move |txn| {
                txn.approve_selection(
                    &audit,
                    NewApproval {
                        id: "a-ap".to_string(),
                        selection_id: "a-sel".to_string(),
                        card_id: "a-card".to_string(),
                        revision: "rev".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                    },
                )
            })
        },
    );
    assert!(approval.self_approved);

    // Users/sessions/tokens.
    let user = with_method_audit(&store, &actor, NOW, "user.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_user(
                &audit,
                NewUser {
                    id: "a-user-2".to_string(),
                    username: "auser2".to_string(),
                    password_hash: "h2".to_string(),
                    role: UserRole::Viewer,
                    disabled_at: None,
                },
            )
        })
    });
    assert_eq!(user.username, "auser2");
    let session = with_method_audit(&store, &actor, NOW, "session.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_session(
                &audit,
                NewSession {
                    id: "a-session".to_string(),
                    session_hash: sha256_hex(b"a-session"),
                    user_id: "a-user-2".to_string(),
                    expires_at: LATER + 1000,
                },
            )
        })
    });
    assert_eq!(session.id, "a-session");
    let revoked_session =
        with_method_audit(&store, &actor, NOW, "session.revoke", |audit, actor| {
            store.write(actor, NOW, move |txn| {
                txn.revoke_session(&audit, "a-session")
            })
        });
    assert_eq!(revoked_session.revoked_at, Some(NOW));
    let revoked_count =
        with_method_audit(&store, &actor, NOW, "session.revoke_all", |audit, actor| {
            store.write(actor, NOW, move |txn| {
                txn.revoke_all_user_sessions(&audit, "a-user-2")
            })
        });
    assert_eq!(revoked_count, 0);
    let token = with_method_audit(&store, &actor, NOW, "token.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_token(
                &audit,
                NewToken {
                    id: "a-token".to_string(),
                    token_hash: sha256_hex(b"a-token"),
                    user_id: "a-user-2".to_string(),
                    label: "pat".to_string(),
                    expires_at: None,
                },
            )
        })
    });
    assert_eq!(token.id, "a-token");
    let revoked_token = with_method_audit(&store, &actor, NOW, "token.revoke", |audit, actor| {
        store.write(actor, NOW, move |txn| txn.revoke_token(&audit, "a-token"))
    });
    assert_eq!(revoked_token.revoked_at, Some(NOW));
    let revoked_tokens =
        with_method_audit(&store, &actor, NOW, "token.revoke_all", |audit, actor| {
            store.write(actor, NOW, move |txn| {
                txn.revoke_all_user_tokens(&audit, "a-user-2")
            })
        });
    assert_eq!(revoked_tokens, 0);
    let disabled = with_method_audit(&store, &actor, NOW, "user.disable", |audit, actor| {
        store.write(actor, NOW, move |txn| txn.disable_user(&audit, "a-user-2"))
    });
    assert_eq!(disabled.disabled_at, Some(NOW));
    let enabled = with_method_audit(&store, &actor, NOW, "user.enable", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.set_user_disabled(&audit, "a-user-2", None)
        })
    });
    assert_eq!(enabled.disabled_at, None);

    // Executions/engine.
    let execution = with_method_audit(&store, &actor, NOW, "execution.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_execution(
                &audit,
                NewExecution {
                    id: "a-exec".to_string(),
                    card_id: "a-card".to_string(),
                    stage: Stage::Spec,
                    slot: "A".to_string(),
                    harness: "h".to_string(),
                    model: "m".to_string(),
                    attempt: 0,
                    infra_retry: 0,
                    result_status: None,
                    candidate_sha: None,
                    state: ExecState::Intent,
                    dispatch_key: "dp-a-exec".to_string(),
                },
            )
        })
    });
    assert_eq!(execution.state, ExecState::Intent);
    let moved_exec =
        with_method_audit(&store, &actor, LATER, "execution.update", |audit, actor| {
            store.write(actor, LATER, move |txn| {
                txn.update_execution(
                    &audit,
                    ExecutionUpdate {
                        id: "a-exec".to_string(),
                        expected_state: ExecState::Intent,
                        state: ExecState::Running,
                        result_status: None,
                        candidate_sha: None,
                    },
                )
            })
        });
    assert_eq!(moved_exec.state, ExecState::Running);

    // Receipts/scores/problems/quotas/holds/closures.
    let receipt = with_method_audit(&store, &actor, NOW, "receipt.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_receipt(
                &audit,
                NewReceipt {
                    id: "a-receipt".to_string(),
                    execution_id: "a-exec".to_string(),
                    card_id: "a-card".to_string(),
                    status: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(receipt.id, "a-receipt");
    let score = with_method_audit(&store, &actor, NOW, "score.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_score(
                &audit,
                NewScore {
                    id: "a-score".to_string(),
                    execution_id: "a-exec".to_string(),
                    card_id: "a-card".to_string(),
                    category: "tests".to_string(),
                    score: 100,
                    evidence: "ok".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(score.score, 100);
    let problem = with_method_audit(&store, &actor, NOW, "problem.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_problem(
                &audit,
                NewProblem {
                    id: "a-problem".to_string(),
                    card_id: Some("a-card".to_string()),
                    execution_id: Some("a-exec".to_string()),
                    kind: "flake".to_string(),
                    signature: "asig".to_string(),
                    summary: "summary".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(problem.id, "a-problem");
    let quota = with_method_audit(&store, &actor, NOW, "quota.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_quota(
                &audit,
                NewQuota {
                    id: "a-quota".to_string(),
                    harness: "ah".to_string(),
                    period_start: 1,
                    period_end: None,
                    reason: "limit".to_string(),
                    payload: "{}".to_string(),
                },
            )
        })
    });
    assert_eq!(quota.id, "a-quota");
    let hold = with_method_audit(&store, &actor, NOW, "quota_hold.create", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.create_quota_hold(
                &audit,
                NewQuotaHold {
                    id: "a-hold".to_string(),
                    card_id: "a-card".to_string(),
                    stage: Stage::Spec,
                    attempt: 0,
                    slot: "H".to_string(),
                    harness: "ah".to_string(),
                    infra_retry: 0,
                    reason: "limit".to_string(),
                    until: NOW + 100,
                },
            )
        })
    });
    assert_eq!(hold.id, "a-hold");
    let released = with_method_audit(
        &store,
        &actor,
        LATER,
        "quota_hold.release",
        |audit, actor| {
            store.write(actor, LATER, move |txn| {
                txn.release_quota_hold(&audit, "a-hold")
            })
        },
    );
    assert_eq!(released.released_at, Some(LATER));
    let closure = with_method_audit(
        &store,
        &actor,
        NOW,
        "quota_closure.create",
        |audit, actor| {
            store.write(actor, NOW, move |txn| {
                txn.create_quota_closure(
                    &audit,
                    NewQuotaClosure {
                        id: "a-closure".to_string(),
                        card_id: "a-card".to_string(),
                        stage: Stage::Plan,
                        attempt: 0,
                        slot: "C".to_string(),
                        harness: "ah".to_string(),
                        infra_retry: 0,
                        reason: "limit".to_string(),
                        until: NOW + 100,
                    },
                )
            })
        },
    );
    assert_eq!(closure.id, "a-closure");

    // Auth atomic methods: password change, role change, conditional rehash.
    let password_user = with_method_audit(&store, &actor, NOW, "user.password", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.set_user_password(&audit, "a-user", "h-new-password")
        })
    });
    assert_eq!(password_user.password_hash(), "h-new-password");
    let rehashed = with_method_audit(&store, &actor, NOW, "user.rehash", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.rehash_password_hash(&audit, "a-user", "h-new-password", "h-rehashed")
        })
    });
    assert_eq!(rehashed.password_hash(), "h-rehashed");
    let role_user = with_method_audit(&store, &actor, NOW, "user.role", |audit, actor| {
        store.write(actor, NOW, move |txn| {
            txn.set_user_role(&audit, "a-user", UserRole::Admin)
        })
    });
    assert_eq!(role_user.role, UserRole::Admin);

    // record_denial audit-only commit.
    with_method_audit(&store, &actor, NOW, "audit.denial", |audit, actor| {
        store.record_denial(actor, NOW, &audit)
    });
}

#[test]
fn engine_read_queries_filter_all_components_and_state() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "filter-a", "repo", "FA", CardKind::Wave);
    create_card(&store, &actor, "filter-b", "repo", "FB", CardKind::Wave);
    raw_write(&store, |conn| {
        // Request filter: wrong actor and wrong request_id inserted before target.
        conn.execute_batch(
            "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES
              ('req-other','alice','rq-other','sha',NULL,'act',NULL,'{}','ok','done','cli',1,1),
              ('req-bob','bob','rq-a','sha',NULL,'act',NULL,'{}','ok','done','cli',2,2),
              ('req-a','alice','rq-a','sha',NULL,'act',NULL,'{}','ok','done','cli',3,3);
             INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES
              ('ex-wstage','filter-a','build','S','h','m',1,0,NULL,NULL,'running','dp-wstage',1,1),
              ('ex-wattempt','filter-a','plan','S','h','m',2,0,NULL,NULL,'running','dp-wattempt',2,2),
              ('ex-wslot','filter-a','plan','T','h','m',1,0,NULL,NULL,'running','dp-wslot',3,3),
              ('ex-term','filter-a','plan','S','h','m',1,0,NULL,NULL,'accepted','dp-term',4,4),
              ('ex-failed','filter-a','spec','A','h','m',0,0,NULL,NULL,'failed','dp-failed',5,5),
              ('ex-cancelled','filter-a','spec','B','h','m',0,0,NULL,NULL,'cancelled','dp-cancelled',6,6),
              ('ex-target','filter-a','plan','S','h','m',1,0,NULL,NULL,'running','dp-target',7,7);
             INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES
              ('hold-wcard','filter-b','plan',1,'S','h',2,'limit',42,1,NULL),
              ('hold-wstage','filter-a','spec',1,'S','h',2,'limit',42,2,NULL),
              ('hold-wattempt','filter-a','plan',2,'S','h',2,'limit',42,3,NULL),
              ('hold-wslot','filter-a','plan',1,'T','h',2,'limit',42,4,NULL),
              ('hold-winfra','filter-a','plan',1,'S','h',3,'limit',42,5,NULL),
              ('hold-released','filter-a','plan',1,'S','h',2,'limit',42,6,999),
              ('hold-target','filter-a','plan',1,'S','h',2,'limit',42,7,NULL);
             INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES
              ('clos-wcard','filter-b','plan',1,'S','h',2,'limit',42,1),
              ('clos-wstage','filter-a','spec',1,'S','h',2,'limit',42,2),
              ('clos-wattempt','filter-a','plan',2,'S','h',2,'limit',42,3),
              ('clos-wslot','filter-a','plan',1,'T','h',2,'limit',42,4),
              ('clos-winfra','filter-a','plan',1,'S','h',3,'limit',42,5),
              ('clos-target','filter-a','plan',1,'S','h',2,'limit',42,6);",
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .expect("raw filter fixtures");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.request_by_actor_request("alice", "rq-a")
            .unwrap()
            .unwrap()
            .id,
        "req-a"
    );
    assert_eq!(
        view.request_by_actor_request("bob", "rq-a")
            .unwrap()
            .unwrap()
            .id,
        "req-bob"
    );
    assert!(view
        .request_by_actor_request("carol", "rq-a")
        .unwrap()
        .is_none());
    assert!(view
        .request_by_actor_request("alice", "rq-missing")
        .unwrap()
        .is_none());
    assert_eq!(
        view.active_execution("filter-a", Stage::Plan, 1, "S")
            .unwrap()
            .unwrap()
            .id,
        "ex-target"
    );
    assert_eq!(
        view.active_execution("filter-a", Stage::Build, 1, "S")
            .unwrap()
            .unwrap()
            .id,
        "ex-wstage"
    );
    assert_eq!(
        view.active_execution("filter-a", Stage::Plan, 2, "S")
            .unwrap()
            .unwrap()
            .id,
        "ex-wattempt"
    );
    assert_eq!(
        view.active_execution("filter-a", Stage::Plan, 1, "T")
            .unwrap()
            .unwrap()
            .id,
        "ex-wslot"
    );
    assert!(view
        .active_execution("filter-a", Stage::Plan, 1, "MISSING")
        .unwrap()
        .is_none());
    let active_ids: Vec<String> = view
        .active_executions_for_card("filter-a")
        .unwrap()
        .into_iter()
        .map(|execution| execution.id)
        .collect();
    assert_eq!(
        active_ids,
        vec![
            "ex-wstage".to_string(),
            "ex-wattempt".to_string(),
            "ex-wslot".to_string(),
            "ex-target".to_string()
        ]
    );
    assert_eq!(
        view.quota_hold_active("filter-a", Stage::Plan, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "hold-target"
    );
    assert_eq!(
        view.quota_hold_active("filter-a", Stage::Spec, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "hold-wstage"
    );
    assert_eq!(
        view.quota_hold_active("filter-a", Stage::Plan, 2, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "hold-wattempt"
    );
    assert_eq!(
        view.quota_hold_active("filter-a", Stage::Plan, 1, "T", 2)
            .unwrap()
            .unwrap()
            .id,
        "hold-wslot"
    );
    assert_eq!(
        view.quota_hold_active("filter-a", Stage::Plan, 1, "S", 3)
            .unwrap()
            .unwrap()
            .id,
        "hold-winfra"
    );
    assert_eq!(
        view.quota_hold_active("filter-b", Stage::Plan, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "hold-wcard"
    );
    assert!(view
        .quota_hold_active("filter-a", Stage::Spec, 1, "T", 3)
        .unwrap()
        .is_none());
    assert_eq!(
        view.quota_closure("filter-a", Stage::Plan, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "clos-target"
    );
    assert_eq!(
        view.quota_closure("filter-a", Stage::Spec, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "clos-wstage"
    );
    assert_eq!(
        view.quota_closure("filter-a", Stage::Plan, 2, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "clos-wattempt"
    );
    assert_eq!(
        view.quota_closure("filter-a", Stage::Plan, 1, "T", 2)
            .unwrap()
            .unwrap()
            .id,
        "clos-wslot"
    );
    assert_eq!(
        view.quota_closure("filter-a", Stage::Plan, 1, "S", 3)
            .unwrap()
            .unwrap()
            .id,
        "clos-winfra"
    );
    assert_eq!(
        view.quota_closure("filter-b", Stage::Plan, 1, "S", 2)
            .unwrap()
            .unwrap()
            .id,
        "clos-wcard"
    );
    assert!(view
        .quota_closure("filter-a", Stage::Spec, 1, "T", 3)
        .unwrap()
        .is_none());
}

#[test]
fn read_view_list_queries_have_deterministic_ordering() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    raw_write(&store, |conn| {
        conn.execute_batch(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at)
               VALUES ('p','ord','P',NULL,'wave','Root','running',NULL,NULL,NULL,1,'{}','seed',1,1);
             INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at)
               VALUES ('pb','ord','P.B','p','card','B','blocked',NULL,NULL,NULL,1,'{}','seed',1,1);
             INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at)
               VALUES ('pa','ord','P.A','p','card','A','running',NULL,NULL,NULL,2,'{}','seed',1,1);
             INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at)
               VALUES ('pb1','ord','P.B.1','pb','card','B1','running',NULL,NULL,NULL,2,'{}','seed',1,1);

             INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES
               ('req-z','actor-ord','rq-z','sha','p','a',NULL,'{}','ok','done','cli',30,30),
               ('req-b','actor-ord','rq-b','sha','p','a',NULL,'{}','ok','done','cli',20,20),
               ('req-a','actor-ord','rq-a','sha','p','a',NULL,'{}','ok','done','cli',20,20),
               ('req-c','actor-ord','rq-c','sha','p','a',NULL,'{}','ok','done','cli',10,10);

             INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES
               ('ex-z','p','spec','D','h','m',1,0,NULL,NULL,'accepted','dp-z',30,30),
               ('ex-b','p','spec','A','h','m',0,0,NULL,NULL,'running','dp-b',20,20),
               ('ex-f','p','spec','E','h','m',2,0,NULL,NULL,'failed','dp-f',5,5),
               ('ex-a','p','plan','B','h','m',1,0,NULL,NULL,'intent','dp-a',20,20),
               ('ex-c','p','build','C','h','m',0,0,NULL,NULL,'running','dp-c',10,10);

             INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES
               ('art-z',NULL,'p','k','d','s',1,X'00','{}',30),
               ('art-b','ex-b','p','k','d','s',1,X'00','{}',20),
               ('art-a','ex-b','p','k','d','s',1,X'00','{}',20);

             INSERT INTO receipts (id, execution_id, card_id, status, payload, created_at) VALUES
               ('rec-z','ex-b','p','ok','{}',30),
               ('rec-b','ex-f','p','ok','{}',20),
               ('rec-a','ex-a','p','ok','{}',20),
               ('rec-c','ex-c','p','ok','{}',10);

             INSERT INTO scores (id, execution_id, card_id, category, score, evidence, payload, created_at) VALUES
               ('s-c','ex-b','p','beta',1,'e','{}',30),
               ('s-b','ex-b','p','alpha',1,'e','{}',20),
               ('s-a','ex-a','p','gamma',1,'e','{}',20);

             INSERT INTO problems (id, card_id, execution_id, kind, signature, summary, payload, created_at) VALUES
               ('pr-late','p','ex-b','k','sig1','s','{}',30),
               ('pr-other','p',NULL,'k','sig2','s','{}',15),
               ('pr-b','p','ex-a','k','sig1','s','{}',20),
               ('pr-a','p','ex-a','k','sig1','s','{}',20);

             INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES
               ('qh-z','p','spec',0,'O3','h',0,'limit',42,30,1),
               ('qh-b','p','spec',0,'O2','h',0,'limit',42,20,1),
               ('qh-a','p','spec',0,'O1','h',0,'limit',42,20,1),
               ('qh-0','p','spec',0,'O0','h',0,'limit',42,10,1);

             INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES
               ('qc-z','p','spec',0,'O3','h',0,'limit',42,30),
               ('qc-b','p','spec',0,'O2','h',0,'limit',42,20),
               ('qc-a','p','spec',0,'O1','h',0,'limit',42,20),
               ('qc-0','p','spec',0,'O0','h',0,'limit',42,10);

             INSERT INTO selections (id, card_id, actor_id, initiator_id, approver_id, revision, revision_sha256, digest, self_approved, created_at, updated_at) VALUES
               ('sel-z','p','u','u',NULL,'rev','a','b',NULL,30,30),
               ('sel-b','p','u','u','u','rev','a','b',1,20,20),
               ('sel-a','p','u','u','u','rev','a','b',1,20,20),
               ('sel-0','p','u','u','u','rev','a','b',1,10,10);

             INSERT INTO approvals (id, selection_id, card_id, revision, revision_sha256, digest, initiator_id, approver_id, self_approved, created_at) VALUES
               ('ap-z','sel-z','p','rev','a','b','u','u',1,30),
               ('ap-b','sel-b','p','rev','a','b','u','u',1,20),
               ('ap-a','sel-a','p','rev','a','b','u','u',1,20),
               ('ap-0','sel-0','p','rev','a','b','u','u',1,10);

             INSERT INTO outbox (id, dispatch_key, effect_type, payload, status, claim_id, claimed_at, lease_until, attempts, result, created_at, updated_at) VALUES
               ('ob-3','dko-3','e','{}','pending',NULL,NULL,NULL,0,NULL,30,30),
               ('ob-b','dko-b','e','{}','pending',NULL,NULL,NULL,0,NULL,20,20),
               ('ob-a','dko-a','e','{}','pending',NULL,NULL,NULL,0,NULL,20,20),
               ('ob-0','dko-0','e','{}','pending',NULL,NULL,NULL,0,NULL,10,10);

             INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES
               ('u-charlie','Charlie','h','viewer',NULL,1),
               ('u-alice','alice','h','viewer',NULL,1),
               ('u-bob','Bob','h','viewer',NULL,1),
               ('u-ord','orduser','h','viewer',NULL,1);

             INSERT INTO sessions (id, session_hash, user_id, created_at, last_seen_at, expires_at, revoked_at) VALUES
               ('s-z','0000000000000000000000000000000000000000000000000000000000000001','u-ord',30,NULL,999,NULL),
               ('s-b','0000000000000000000000000000000000000000000000000000000000000002','u-ord',20,NULL,999,NULL),
               ('s-a','0000000000000000000000000000000000000000000000000000000000000003','u-ord',20,NULL,999,NULL),
               ('s-0','0000000000000000000000000000000000000000000000000000000000000004','u-ord',10,NULL,999,NULL);

             INSERT INTO tokens (id, token_hash, user_id, label, created_at, expires_at, revoked_at, last_used_at) VALUES
               ('t-z','0000000000000000000000000000000000000000000000000000000000000005','u-ord','p',30,NULL,NULL,NULL),
               ('t-b','0000000000000000000000000000000000000000000000000000000000000006','u-ord','p',20,NULL,NULL,NULL),
               ('t-a','0000000000000000000000000000000000000000000000000000000000000007','u-ord','p',20,NULL,NULL,NULL),
               ('t-0','0000000000000000000000000000000000000000000000000000000000000008','u-ord','p',10,NULL,NULL,NULL);

             INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES
               ('aud-z','aud-ord','human',NULL,'a','card','target-ord',NULL,NULL,NULL,'ok',NULL,'cli',30),
               ('aud-b','aud-ord','human',NULL,'a','card','target-ord',NULL,NULL,NULL,'ok',NULL,'cli',20),
               ('aud-other','other','human',NULL,'a','card','other',NULL,NULL,NULL,'ok',NULL,'cli',15),
               ('aud-a','aud-ord','human',NULL,'a','card','target-ord',NULL,NULL,NULL,'ok',NULL,'cli',20),
               ('aud-0','aud-ord','human',NULL,'a','card','target-ord',NULL,NULL,NULL,'ok',NULL,'cli',10);",
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .expect("raw ordering fixtures");
    let view = store.read_view().unwrap();
    let card_keys = |cards: Vec<Card>| cards.into_iter().map(|card| card.key).collect::<Vec<_>>();
    assert_eq!(
        card_keys(view.cards_by_repo("ord").unwrap()),
        vec!["P", "P.A", "P.B", "P.B.1"]
    );
    assert_eq!(
        view.cards_by_parent("p")
            .unwrap()
            .into_iter()
            .map(|card| card.id)
            .collect::<Vec<_>>(),
        vec!["pa", "pb"]
    );
    assert_eq!(
        view.card_children("p")
            .unwrap()
            .into_iter()
            .map(|card| card.id)
            .collect::<Vec<_>>(),
        vec!["pa", "pb"]
    );
    assert_eq!(
        card_keys(view.cards_by_state("ord", CardState::Running).unwrap()),
        vec!["P", "P.A", "P.B.1"]
    );
    assert_eq!(
        card_keys(view.cards_by_version("ord", 2).unwrap()),
        vec!["P.A", "P.B.1"]
    );
    assert_eq!(
        card_keys(view.card_tree("p").unwrap()),
        vec!["P", "P.A", "P.B", "P.B.1"]
    );
    assert_eq!(
        view.requests_by_actor("actor-ord")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["req-c", "req-a", "req-b", "req-z"]
    );
    assert_eq!(
        view.requests_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["req-c", "req-a", "req-b", "req-z"]
    );
    assert_eq!(
        view.executions_by_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["ex-f", "ex-c", "ex-a", "ex-b", "ex-z"]
    );
    assert_eq!(
        view.active_executions_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["ex-c", "ex-a", "ex-b"]
    );
    assert_eq!(
        view.artifacts_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["art-a", "art-b", "art-z"]
    );
    assert_eq!(
        view.artifacts_for_execution("ex-b")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["art-a", "art-b"]
    );
    assert_eq!(
        view.receipts_by_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["rec-c", "rec-a", "rec-b", "rec-z"]
    );
    assert_eq!(
        view.scores_by_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["s-a", "s-b", "s-c"]
    );
    assert_eq!(
        view.scores_by_execution("ex-b")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["s-b", "s-c"]
    );
    assert_eq!(
        view.problems_by_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["pr-other", "pr-a", "pr-b", "pr-late"]
    );
    assert_eq!(
        view.problems_by_signature("sig1")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["pr-a", "pr-b", "pr-late"]
    );
    assert_eq!(
        view.quota_holds_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["qh-0", "qh-a", "qh-b", "qh-z"]
    );
    assert_eq!(
        view.quota_closures_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["qc-0", "qc-a", "qc-b", "qc-z"]
    );
    assert_eq!(
        view.selections_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["sel-0", "sel-a", "sel-b", "sel-z"]
    );
    assert_eq!(
        view.approvals_for_card("p")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["ap-0", "ap-a", "ap-b", "ap-z"]
    );
    assert_eq!(
        view.approval_for_selection("sel-b").unwrap().unwrap().id,
        "ap-b"
    );
    assert_eq!(
        view.outbox_by_status(OutboxStatus::Pending)
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["ob-0", "ob-a", "ob-b", "ob-3"]
    );
    assert_eq!(
        view.outbox_pending()
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["ob-0", "ob-a", "ob-b", "ob-3"]
    );
    assert_eq!(
        view.users()
            .unwrap()
            .into_iter()
            .map(|item| item.username)
            .collect::<Vec<_>>(),
        vec!["alice", "Bob", "Charlie", "orduser"]
    );
    assert_eq!(
        view.sessions_for_user("u-ord")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["s-0", "s-a", "s-b", "s-z"]
    );
    assert_eq!(
        view.tokens_for_user("u-ord")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["t-0", "t-a", "t-b", "t-z"]
    );
    assert_eq!(
        view.audit_entries()
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["aud-0", "aud-other", "aud-a", "aud-b", "aud-z"]
    );
    assert_eq!(
        view.audit_entries_for_actor("aud-ord")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["aud-0", "aud-a", "aud-b", "aud-z"]
    );
    assert_eq!(
        view.audit_entries_for_target("card", "target-ord")
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect::<Vec<_>>(),
        vec!["aud-0", "aud-a", "aud-b", "aud-z"]
    );
}

#[test]
fn disabled_user_created_disabled_is_rejected_by_all_four_active_credential_lookups() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("system");
    let user_audit = unique_audit("user.create");
    let actor_clone = actor.clone();
    store
        .write(actor_clone, NOW, move |txn| {
            txn.create_user(
                &user_audit,
                NewUser {
                    id: "u-predisabled".to_string(),
                    username: "upredisabled".to_string(),
                    password_hash: "phc".to_string(),
                    role: UserRole::Viewer,
                    disabled_at: Some(NOW),
                },
            )
        })
        .expect("create disabled user");
    let session_hash = sha256_hex(b"s-disabled-user");
    let token_hash = sha256_hex(b"t-disabled-user");
    let session_hash_for_raw = session_hash.clone();
    let token_hash_for_raw = token_hash.clone();
    raw_write(&store, move |conn| {
        conn.execute(
            "INSERT INTO sessions (id, session_hash, user_id, created_at, last_seen_at, expires_at, revoked_at) VALUES ('s-disabled-user',?1,'u-predisabled',?2,NULL,?3,NULL)",
            params![session_hash_for_raw, NOW, NOW + 100_000],
        )
        .map_err(map_sqlite)?;
        conn.execute(
            "INSERT INTO tokens (id, token_hash, user_id, label, created_at, expires_at, revoked_at, last_used_at) VALUES ('t-disabled-user',?1,'u-predisabled','pat',?2,NULL,NULL,NULL)",
            params![token_hash_for_raw, NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .expect("raw disabled-user credentials");
    let view = store.read_view().unwrap();
    assert!(view.session_by_id("s-disabled-user").unwrap().is_some());
    assert!(view.token_by_id("t-disabled-user").unwrap().is_some());
    assert!(view
        .session_active_by_id("s-disabled-user", NOW + 1)
        .unwrap()
        .is_none());
    assert!(view
        .session_active_by_hash(&session_hash, NOW + 1)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_id("t-disabled-user", NOW + 1)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_hash(&token_hash, NOW + 1)
        .unwrap()
        .is_none());
    drop(view);
    assert!(matches!(
        store.write(actor.clone(), NOW + 60_000, |txn| {
            txn.touch_session("s-disabled-user")
        }),
        Err(StoreError::Denied(_))
    ));
    assert!(matches!(
        store.write(actor.clone(), NOW + 60_000, |txn| {
            txn.touch_token("t-disabled-user")
        }),
        Err(StoreError::Denied(_))
    ));
    // Re-enabling the user makes the same otherwise-valid credentials active again.
    raw_write(&store, |conn| {
        conn.execute(
            "UPDATE users SET disabled_at = NULL WHERE id = 'u-predisabled'",
            [],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .expect("re-enable raw");
    let view = store.read_view().unwrap();
    assert!(view
        .session_active_by_id("s-disabled-user", NOW + 1)
        .unwrap()
        .is_some());
    assert!(view
        .session_active_by_hash(&session_hash, NOW + 1)
        .unwrap()
        .is_some());
    assert!(view
        .token_active_by_id("t-disabled-user", NOW + 1)
        .unwrap()
        .is_some());
    assert!(view
        .token_active_by_hash(&token_hash, NOW + 1)
        .unwrap()
        .is_some());
}
