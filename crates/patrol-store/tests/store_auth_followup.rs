//! Store follow-up behavior tests through the public crate API.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_store::{
    ActorContext, ActorKind, AuditRecord, CardKind, NewCard, NewSession, NewToken, NewUser, Origin,
    Store, StoreConfig, StoreError, User, UserRole, TOUCH_INTERVAL_MS,
};

const NOW: i64 = 1_700_000_000_000;
const LATER: i64 = NOW + 1_000_000_000;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-store-auth-followup-test-{}-{}",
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

fn create_first_admin(store: &Store, id: &str, username: &str) {
    let audit = make_audit(&format!("audit-first-{id}"), "bootstrap.first_admin");
    let id = id.to_string();
    let username = username.to_string();
    store
        .write(human("system"), NOW, move |txn| {
            txn.create_first_admin(
                &audit,
                patrol_store::NewFirstAdmin {
                    id,
                    username,
                    password_hash: "phc-first".to_string(),
                },
            )
        })
        .expect("first admin");
}

fn create_user(
    store: &Store,
    id: &str,
    username: &str,
    role: UserRole,
    disabled_at: Option<i64>,
) -> User {
    let audit = make_audit(&format!("audit-user-{id}"), "user.create");
    let id = id.to_string();
    let username = username.to_string();
    store
        .write(human("system"), NOW, move |txn| {
            txn.create_user(
                &audit,
                NewUser {
                    id,
                    username,
                    password_hash: "phc".to_string(),
                    role,
                    disabled_at,
                },
            )
        })
        .expect("user")
}

fn create_session(store: &Store, now: i64, id: &str, user_id: &str, expires_at: i64) {
    let audit = make_audit(&format!("audit-session-{id}"), "session.create");
    let hash = patrol_store::sha256_hex(id.as_bytes());
    let id = id.to_string();
    let user_id = user_id.to_string();
    store
        .write(human("system"), now, move |txn| {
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
        .expect("session");
}

fn create_token(store: &Store, now: i64, id: &str, user_id: &str, expires_at: Option<i64>) {
    let audit = make_audit(&format!("audit-token-{id}"), "token.create");
    let hash = patrol_store::sha256_hex(id.as_bytes());
    let id = id.to_string();
    let user_id = user_id.to_string();
    store
        .write(human("system"), now, move |txn| {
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
        .expect("token");
}

#[test]
fn write_txn_reads_after_failure_return_transaction_failed() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, "admin-r", "adminr");
    let audits_before = audit_count(&store);
    let actor_clone = actor.clone();
    let result = store.write(actor_clone, NOW, move |txn| {
        let audit = make_audit("audit-ensure-read", "card.create");
        let failed = txn.create_card(&audit, NewCard::new("bad-card", "repo", "", CardKind::Wave));
        assert!(matches!(failed, Err(StoreError::Validation(_))));
        assert!(matches!(
            txn.user_by_id("missing"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.user_by_username("missing"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.users_by_disabled(false),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.active_admin_count(),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.active_admin_count_excluding("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.session_by_id("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.session_by_hash("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.session_active_by_id("x", NOW),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.session_active_by_hash("x", NOW),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.sessions_for_user("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.token_by_id("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.token_by_hash("x"),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.token_active_by_id("x", NOW),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.token_active_by_hash("x", NOW),
            Err(StoreError::TransactionFailed)
        ));
        assert!(matches!(
            txn.tokens_for_user("x"),
            Err(StoreError::TransactionFailed)
        ));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::TransactionFailed)));
    assert_eq!(audit_count(&store), audits_before);
    assert!(store
        .read_view()
        .unwrap()
        .card_by_id("bad-card")
        .unwrap()
        .is_none());
}

#[test]
fn touch_refuses_revoked_expired_and_disabled_credentials() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, "admin-t", "admint");
    create_user(&store, "u-t1", "ut1", UserRole::Operator, None);
    for id in ["s-rev", "s-exp"] {
        create_session(&store, NOW, id, "u-t1", NOW + 1_000);
    }
    create_session(&store, NOW, "s-ok", "u-t1", LATER);
    create_token(&store, NOW, "t-rev", "u-t1", Some(NOW + 1_000));
    create_token(&store, NOW, "t-exp", "u-t1", Some(NOW + 1_000));
    create_token(&store, NOW, "t-noexp", "u-t1", None);
    let audit = make_audit("audit-revoke-s", "session.revoke");
    store
        .write(actor.clone(), NOW + 1, move |txn| {
            txn.revoke_session(&audit, "s-rev")
        })
        .expect("revoke s");
    let audit = make_audit("audit-revoke-t", "token.revoke");
    store
        .write(actor.clone(), NOW + 2, move |txn| {
            txn.revoke_token(&audit, "t-rev")
        })
        .expect("revoke t");
    let audits_before = audit_count(&store);

    let revoked_session = store.write(actor.clone(), NOW + 100, |txn| txn.touch_session("s-rev"));
    match revoked_session {
        Err(StoreError::Denied(message)) => assert!(message.contains("revoked"), "{message}"),
        other => panic!("revoked session touch must be Denied: {other:?}"),
    }
    let revoked_token = store.write(actor.clone(), NOW + 100, |txn| txn.touch_token("t-rev"));
    match revoked_token {
        Err(StoreError::Denied(message)) => assert!(message.contains("revoked"), "{message}"),
        other => panic!("revoked token touch must be Denied: {other:?}"),
    }
    // expires_at == now is expired for both sessions and tokens.
    let expired_session = store.write(actor.clone(), NOW + 1_000, |txn| txn.touch_session("s-exp"));
    match expired_session {
        Err(StoreError::Denied(message)) => assert!(message.contains("expired"), "{message}"),
        other => panic!("expired session touch must be Denied: {other:?}"),
    }
    let expired_token = store.write(actor.clone(), NOW + 1_000, |txn| txn.touch_token("t-exp"));
    match expired_token {
        Err(StoreError::Denied(message)) => assert!(message.contains("expired"), "{message}"),
        other => panic!("expired token touch must be Denied: {other:?}"),
    }
    // Token with expires_at None has no expiry and remains touchable.
    let no_expiry = store
        .write(actor.clone(), NOW + TOUCH_INTERVAL_MS, |txn| {
            txn.touch_token("t-noexp")
        })
        .expect("no-expiry token touch");
    assert_eq!(no_expiry.last_used_at, Some(NOW + TOUCH_INTERVAL_MS));
    // Non-expired, non-revoked session still touches.
    let ok_session = store
        .write(actor.clone(), NOW + TOUCH_INTERVAL_MS, |txn| {
            txn.touch_session("s-ok")
        })
        .expect("active session touch");
    assert_eq!(ok_session.last_seen_at, Some(NOW + TOUCH_INTERVAL_MS));

    // Denied touches do not update timestamps or write audits.
    let view = store.read_view().unwrap();
    assert_eq!(
        view.session_by_id("s-rev").unwrap().unwrap().last_seen_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-rev").unwrap().unwrap().last_used_at,
        None
    );
    assert_eq!(
        view.session_by_id("s-exp").unwrap().unwrap().last_seen_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-exp").unwrap().unwrap().last_used_at,
        None
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
}

#[test]
fn set_user_role_same_role_is_validation_without_side_effects() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, "admin-same", "adminsame");
    create_user(&store, "u-viewer", "uviewer", UserRole::Viewer, None);
    create_session(&store, NOW, "s-viewer", "u-viewer", LATER);
    create_token(&store, NOW, "t-viewer", "u-viewer", None);
    let audits_before = audit_count(&store);
    let audit = make_audit("audit-same-viewer", "user.role");
    let result = store.write(actor.clone(), LATER, move |txn| {
        txn.set_user_role(&audit, "u-viewer", UserRole::Viewer)
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    // Same role on the last admin also returns Validation (not Denied) and changes nothing.
    let audit = make_audit("audit-same-admin", "user.role");
    let result = store.write(actor.clone(), LATER, move |txn| {
        txn.set_user_role(&audit, "admin-same", UserRole::Admin)
    });
    assert!(matches!(result, Err(StoreError::Validation(_))));
    let view = store.read_view().unwrap();
    assert_eq!(
        view.user_by_id("u-viewer").unwrap().unwrap().role,
        UserRole::Viewer
    );
    assert_eq!(
        view.user_by_id("admin-same").unwrap().unwrap().role,
        UserRole::Admin
    );
    assert_eq!(
        view.session_by_id("s-viewer").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(
        view.token_by_id("t-viewer").unwrap().unwrap().revoked_at,
        None
    );
    assert_eq!(view.audit_entries().unwrap().len(), audits_before);
}

#[test]
fn users_by_disabled_order_is_deterministic_nocase_then_id() {
    let temp = TestDir::new();
    let store = open_store(&temp.state_path());
    let actor = human("system");
    create_first_admin(&store, "u-admin", "Zoe");
    // Insert out of alphabetical order and mix disabled state.
    create_user(&store, "u-b", "Bob", UserRole::Viewer, None);
    create_user(&store, "u-a", "alice", UserRole::Viewer, None);
    create_user(&store, "u-d1", "delta", UserRole::Viewer, Some(NOW));
    create_user(&store, "u-d2", "Alpha", UserRole::Viewer, Some(NOW));
    let view = store.read_view().unwrap();
    let active: Vec<String> = view
        .users_by_disabled(false)
        .unwrap()
        .into_iter()
        .map(|user| user.username)
        .collect();
    assert_eq!(active, vec!["alice", "Bob", "Zoe"]);
    let disabled: Vec<String> = view
        .users_by_disabled(true)
        .unwrap()
        .into_iter()
        .map(|user| user.username)
        .collect();
    assert_eq!(disabled, vec!["Alpha", "delta"]);
    drop(view);
    // Same deterministic order through WriteTxn reads.
    let order = store
        .write(actor, NOW, |txn| {
            let active: Vec<String> = txn
                .users_by_disabled(false)?
                .into_iter()
                .map(|user| user.username)
                .collect();
            let disabled: Vec<String> = txn
                .users_by_disabled(true)?
                .into_iter()
                .map(|user| user.username)
                .collect();
            Ok((active, disabled))
        })
        .expect("write txn users order");
    assert_eq!(order.0, vec!["alice", "Bob", "Zoe"]);
    assert_eq!(order.1, vec!["Alpha", "delta"]);
}
