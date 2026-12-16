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
    CardKind, CardState, CardUpdate, ExecState, Execution, NewApproval, NewArtifact, NewCard,
    NewExecution, NewOutbox, NewProblem, NewQuota, NewQuotaClosure, NewQuotaHold, NewReceipt,
    NewScore, NewSelection, NewSession, NewToken, NewUser, Origin, OutboxEntry, OutboxStatus,
    RequestInput, Session, Stage, Store, StoreConfig, StoreError, Token, User, UserRole,
    MAX_ARTIFACT_BYTES,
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
        action: "set-payload".to_string(),
        expected_version: Some(1),
        payload: "payload-one".to_string(),
    };
    let actor_clone = actor.clone();
    let audit1 = make_audit("audit-req-1", "request.apply", "request", "ok");
    let input_first = input.clone();
    let first = store
        .write(actor_clone, NOW, move |txn| {
            txn.execute_request(&audit1, input_first)
        })
        .expect("first request");
    assert!(!first.replayed);
    assert_eq!(first.request.payload_sha256, sha256_hex(b"payload-one"));
    assert_eq!(first.request.result.as_deref(), Some("version=2"));
    assert_eq!(first.request.status, "done");
    assert_eq!(first.request.origin, Origin::Cli);
    assert_eq!(first.request.completed_at, Some(NOW));
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("req-card").unwrap().unwrap().version, 2);
    assert_eq!(
        view.card_by_id("req-card").unwrap().unwrap().payload,
        "payload-one"
    );
    assert_eq!(
        view.audit_entries().unwrap().len(),
        3,
        "2 cards + 1 request audit"
    );
    drop(view);

    // Replay: same actor/request_id/intent returns the stored record without applying effects/audit.
    let mut replay_input = input.clone();
    replay_input.id = "req-replay-id".to_string();
    let actor_clone = actor.clone();
    let replay_audit = make_audit("audit-req-replay", "request.apply", "request", "ok");
    let replay = store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(&replay_audit, replay_input)
        })
        .expect("replay");
    assert!(replay.replayed);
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
            txn.execute_request(&conflict_audit, conflicting)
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
        action: "set-payload".to_string(),
        expected_version: Some(1),
        payload: "stale".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(&stale_audit, stale)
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
        action: "set-payload".to_string(),
        expected_version: Some(1),
        payload: "x".to_string(),
    };
    let result = store.write(actor_clone, LATER, move |txn| {
        txn.execute_request(&missing_audit, missing)
    });
    assert!(matches!(result, Err(StoreError::NotFound(_))));

    // request+card+outbox+audit atomic success and rollback on duplicate outbox key.
    let actor_clone = actor.clone();
    let combo_audit1 = make_audit("audit-combo-request", "request.apply", "request", "ok");
    let combo_audit2 = make_audit("audit-combo-outbox", "outbox.enqueue", "outbox", "ok");
    let combo_input = RequestInput {
        id: "req-combo".to_string(),
        request_id: "rq-combo".to_string(),
        card_id: Some("req-card".to_string()),
        action: "set-payload".to_string(),
        expected_version: Some(2),
        payload: "payload-two".to_string(),
    };
    let combo_outbox = NewOutbox {
        id: "ob-combo".to_string(),
        dispatch_key: "dk-combo".to_string(),
        effect_type: "notify".to_string(),
        payload: "{}".to_string(),
    };
    store
        .write(actor_clone, LATER, move |txn| {
            txn.execute_request(&combo_audit1, combo_input)?;
            txn.enqueue_outbox(&combo_audit2, combo_outbox)?;
            Ok(())
        })
        .expect("atomic combo");
    let view = store.read_view().unwrap();
    assert_eq!(view.card_by_id("req-card").unwrap().unwrap().version, 3);
    assert!(view.request_by_id("req-combo").unwrap().is_some());
    assert!(view.outbox_by_id("ob-combo").unwrap().is_some());
    drop(view);
    assert_eq!(count_rows(&store, "requests"), 2);
    assert_eq!(count_rows(&store, "outbox"), 1);
    let audits_before = count_rows(&store, "audit_log");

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
        action: "set-payload".to_string(),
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
        txn.execute_request(&rollback_audit1, rollback_input)?;
        txn.enqueue_outbox(&rollback_audit2, duplicate_outbox)?;
        Ok(())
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
}

#[test]
fn concurrent_same_request_has_one_effect_and_replays_for_others() {
    let temp = TestDir::new();
    let store = Arc::new(open_store(&temp.state_path()));
    let actor = human_actor("alice");
    create_card(&store, &actor, "rq-card", "repo", "RQC", CardKind::Wave);
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for index in 0..4 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let actor = actor.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let audit = make_audit(
                &format!("audit-rq-race-{index}"),
                "request.apply",
                "request",
                "ok",
            );
            let input = RequestInput {
                id: format!("req-race-{index}"),
                request_id: "same-key".to_string(),
                card_id: Some("rq-card".to_string()),
                action: "set-payload".to_string(),
                expected_version: Some(1),
                payload: "once".to_string(),
            };
            store.write(actor, NOW, move |txn| txn.execute_request(&audit, input))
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
    }
    assert_eq!((fresh, replayed), (1, 3));
    let view = store.read_view().unwrap();
    let card = view.card_by_id("rq-card").unwrap().unwrap();
    assert_eq!(card.version, 2);
    assert_eq!(card.payload, "once");
    assert_eq!(count_rows(&store, "requests"), 1);
    assert_eq!(
        count_rows(&store, "audit_log"),
        2,
        "one card + one request audit"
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
    assert!(
        matches!(result, Err(StoreError::Validation(_))),
        "got {result:?}"
    );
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
    assert!(matches!(result, Err(StoreError::Validation(_))));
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
    assert!(matches!(result, Err(StoreError::Conflict(_))));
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
    create_card(&store, &actor, "sel-card", "repo", "SEL", CardKind::Wave);
    let revision = "rev-1".to_string();
    let revision_sha = "a".repeat(64);
    let digest = "b".repeat(64);

    // Pending selection: both approver_id and self_approved are NULL.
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
                    approver_id: None,
                    self_approved: None,
                },
            )
        })
        .expect("pending selection");
    assert_eq!(pending.approver_id, None);
    assert_eq!(pending.self_approved, None);
    assert_eq!(pending.actor_id, "alice");
    let view = store.read_view().unwrap();
    assert_eq!(
        view.selection_by_id("sel-pending").unwrap().unwrap(),
        pending
    );
    assert_eq!(view.selections_for_card("sel-card").unwrap().len(), 1);
    drop(view);

    // Half-filled / inconsistent selection inputs rejected.
    for (index, (approver, flag)) in [
        (Some("bob"), None),
        (None, Some(false)),
        (Some("bob"), Some(true)),
        (Some("alice"), Some(false)),
    ]
    .into_iter()
    .enumerate()
    {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.create");
        let result = store.write(actor_clone, NOW, move |txn| {
            txn.create_selection(
                &audit,
                NewSelection {
                    id: format!("sel-bad-{index}"),
                    card_id: "sel-card".to_string(),
                    initiator_id: "alice".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    approver_id: approver.map(str::to_string),
                    self_approved: flag,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Validation(_))),
            "bad selection #{index}"
        );
    }
    assert_eq!(count_rows(&store, "selections"), 1);

    // Approve pending selection with a different operator (self_approved=false).
    let actor_clone = actor.clone();
    let approval_audit = unique_audit("selection.approve");
    let approval = store
        .write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &approval_audit,
                NewApproval {
                    id: "ap-1".to_string(),
                    selection_id: "sel-pending".to_string(),
                    card_id: "sel-card".to_string(),
                    initiator_id: "alice".to_string(),
                    approver_id: "bob".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: false,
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
    let actor_clone = actor.clone();
    let dup_audit = unique_audit("selection.approve");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &dup_audit,
                NewApproval {
                    id: "ap-2".to_string(),
                    selection_id: "sel-pending".to_string(),
                    card_id: "sel-card".to_string(),
                    initiator_id: "alice".to_string(),
                    approver_id: "carol".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: false,
                },
            )
        }),
        Err(StoreError::Conflict(_))
    ));

    // Pending selection with mismatched approval links (card/revision/sha/digest/initiator).
    let mut pending_ids = Vec::new();
    for index in 0..6 {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.create");
        let id = format!("sel-check-{index}");
        pending_ids.push(id.clone());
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
                        approver_id: None,
                        self_approved: None,
                    },
                )
            })
            .unwrap();
    }
    let mismatches = [
        (
            "sel-check-0",
            "other-card",
            "alice",
            "rev-1",
            "a".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-1",
            "sel-card",
            "other",
            "rev-1",
            "a".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-2",
            "sel-card",
            "alice",
            "rev-2",
            "a".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-3",
            "sel-card",
            "alice",
            "rev-1",
            "c".repeat(64),
            "b".repeat(64),
        ),
        (
            "sel-check-4",
            "sel-card",
            "alice",
            "rev-1",
            "a".repeat(64),
            "c".repeat(64),
        ),
    ];
    for (index, (selection_id, card_id, initiator, revision, sha, digest)) in
        mismatches.into_iter().enumerate()
    {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.approve");
        let selection_id = selection_id.to_string();
        let card_id = card_id.to_string();
        let initiator = initiator.to_string();
        let revision = revision.to_string();
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: format!("ap-mismatch-{index}"),
                    selection_id,
                    card_id,
                    initiator_id: initiator,
                    approver_id: "bob".to_string(),
                    revision,
                    revision_sha256: sha,
                    digest,
                    self_approved: false,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Conflict(_))),
            "mismatch #{index}: {result:?}"
        );
    }
    // Self_approved flag must match approver==initiator.
    let actor_clone = actor.clone();
    let flag_audit = unique_audit("selection.approve");
    assert!(matches!(
        store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &flag_audit,
                NewApproval {
                    id: "ap-wrong-flag".to_string(),
                    selection_id: "sel-check-5".to_string(),
                    card_id: "sel-card".to_string(),
                    initiator_id: "alice".to_string(),
                    approver_id: "alice".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: false,
                },
            )
        }),
        Err(StoreError::Validation(_))
    ));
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
                    initiator_id: "alice".to_string(),
                    approver_id: "bob".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: false,
                },
            )
        }),
        Err(StoreError::NotFound(_))
    ));
    // Self-approval records identity and self_approved=true.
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
                    initiator_id: "alice".to_string(),
                    approver_id: "alice".to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: true,
                },
            )
        })
        .expect("self approval");
    assert!(self_approval.self_approved);
    assert_eq!(self_approval.approver_id, "alice");
    let view = store.read_view().unwrap();
    let selection = view.selection_by_id("sel-check-5").unwrap().unwrap();
    assert_eq!(selection.approver_id.as_deref(), Some("alice"));
    assert_eq!(selection.self_approved, Some(true));
    assert_eq!(view.approvals_for_card("sel-card").unwrap().len(), 2);
    assert_eq!(
        view.selection_by_id("sel-check-5")
            .unwrap()
            .unwrap()
            .revision,
        revision
    );
    assert_eq!(
        view.selection_by_id("sel-check-5")
            .unwrap()
            .unwrap()
            .revision_sha256,
        revision_sha
    );
    assert_eq!(
        view.selection_by_id("sel-check-5").unwrap().unwrap().digest,
        digest
    );
}

fn typed_new_card(
    store: &Store,
    actor: &ActorContext,
    mut card: NewCard,
) -> Result<Card, StoreError> {
    let actor = actor.clone();
    let audit = unique_audit("card.create");
    if card.parent_id.is_some() && card.kind == CardKind::Wave {
        card.kind = CardKind::Wave;
    }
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
        Err(StoreError::Conflict(_))
    ));
    let mut orphan = NewCard::new("orphan", "repo", "ORPH.1", CardKind::Card);
    orphan.parent_id = Some("missing-parent".to_string());
    assert!(matches!(
        typed_new_card(&store, &actor, orphan),
        Err(StoreError::Conflict(_))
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

    // Disabled user blocks new sessions/tokens and active lookups until re-enabled.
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
        Some(active_session.clone())
    );
    assert_eq!(
        view.token_active_by_hash(&active_token_hash, LATER + 1)
            .unwrap(),
        Some(active_token.clone())
    );
    drop(view);

    let actor_clone = actor.clone();
    let audit = unique_audit("user.disable");
    let disabled = store
        .write(actor_clone, LATER + 10, move |txn| {
            txn.disable_user(&audit, "u-carol")
        })
        .expect("disable user");
    assert_eq!(disabled.disabled_at, Some(LATER + 10));
    let view = store.read_view().unwrap();
    assert!(view
        .session_active_by_hash(&active_session_hash, LATER + 11)
        .unwrap()
        .is_none());
    assert!(view
        .token_active_by_hash(&active_token_hash, LATER + 11)
        .unwrap()
        .is_none());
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
    let audit = unique_audit("user.enable");
    let reenabled = store
        .write(actor_clone, LATER + 12, move |txn| {
            txn.set_user_disabled(&audit, "u-carol", None)
        })
        .expect("re-enable user");
    assert_eq!(reenabled.disabled_at, None);
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_active_by_hash(&active_session_hash, LATER + 13)
            .unwrap(),
        Some(active_session)
    );
    assert_eq!(
        view.token_active_by_hash(&active_token_hash, LATER + 13)
            .unwrap(),
        Some(active_token)
    );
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
        txn.execute_request(&audit, request_overflow)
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
        let result = store.write(actor, NOW, move |txn| txn.execute_request(&audit, bad));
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
fn r141_nit_1a_commit_ok_when_sidecar_invalidated_during_job() {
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
fn r141_nit_1b_restore_refuses_lockfile_with_other_file_and_loose_lockfile() {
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
fn r141_nit_1c_restore_cleans_staging_when_copy_fails() {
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
fn r141_nit_1c_acquire_lock_verifies_identity_when_file_is_swapped() {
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
fn r141_nit_1d_backup_metadata_after_close_and_staging_journal_delete() {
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
fn r141_nit_1d_restore_rejects_remaining_staging_sidecar_and_cleans() {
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
fn r141_nit_1e_quota_stages_negative_fields_and_card_version_negative() {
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
fn selection_with_consistent_approver_fields_is_already_closed_for_approval() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human_actor("alice");
    create_card(&store, &actor, "sel-pre", "repo", "SP", CardKind::Wave);

    for (index, approver, flag) in [(0usize, "alice", true), (1, "bob", false)] {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.create");
        let selection = store
            .write(actor_clone, NOW, move |txn| {
                txn.create_selection(
                    &audit,
                    NewSelection {
                        id: format!("sel-pre-{index}"),
                        card_id: "sel-pre".to_string(),
                        initiator_id: "alice".to_string(),
                        revision: "rev-1".to_string(),
                        revision_sha256: "a".repeat(64),
                        digest: "b".repeat(64),
                        approver_id: Some(approver.to_string()),
                        self_approved: Some(flag),
                    },
                )
            })
            .unwrap_or_else(|error| panic!("selection #{index}: {error:?}"));
        assert_eq!(selection.approver_id.as_deref(), Some(approver));
        assert_eq!(selection.self_approved, Some(flag));
    }
    // Because a selection created with an approver is already closed, approval is rejected.
    for (index, initiator, approver, flag) in
        [(0usize, "alice", "bob", false), (1, "alice", "alice", true)]
    {
        let actor_clone = actor.clone();
        let audit = unique_audit("selection.approve");
        let result = store.write(actor_clone, LATER, move |txn| {
            txn.approve_selection(
                &audit,
                NewApproval {
                    id: format!("ap-pre-{index}"),
                    selection_id: format!("sel-pre-{index}"),
                    card_id: "sel-pre".to_string(),
                    initiator_id: initiator.to_string(),
                    approver_id: approver.to_string(),
                    revision: "rev-1".to_string(),
                    revision_sha256: "a".repeat(64),
                    digest: "b".repeat(64),
                    self_approved: flag,
                },
            )
        });
        assert!(
            matches!(result, Err(StoreError::Conflict(_))),
            "already-closed selection #{index}: {result:?}"
        );
    }
    let view = store.read_view().unwrap();
    assert!(view.approvals_for_card("sel-pre").unwrap().is_empty());
    drop(view);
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
                txn.execute_request(&audit, input)
            })
            .expect("origin request");
        assert!(!outcome.replayed);
        assert_eq!(outcome.request.origin, origin);
        assert_eq!(outcome.request.origin.as_str(), origin_text);
        assert_eq!(outcome.request.actor_id, actor_id);
        assert_eq!(outcome.request.result.as_deref(), Some("ok"));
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
                txn.execute_request(&replay_audit, replay_input)
            })
            .expect("replay origin request");
        assert!(replay.replayed);
        assert_eq!(replay.request.origin, origin);
        assert_eq!(replay.request.id, outcome.request.id);
        assert_eq!(
            store.read_view().unwrap().audit_entries().unwrap().len(),
            audits,
            "replay must not append audit"
        );
    }
}
