//! Server startup lifecycle for `blind.key`: created once, preserved across restart, fail-closed
//! on corruption (never regenerated/overwritten).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_server::{start, ServerConfig, ServerError};
use patrol_store::{
    ActorContext, ActorKind, AuditRecord, CardKind, ExecState, NewCard, NewExecution, Origin,
    Stage, Store, StoreConfig,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-server-blind-{label}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&path)
            .unwrap();
        Self { path }
    }

    fn state(&self) -> PathBuf {
        self.path.join("state")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn read_key(state: &Path) -> Vec<u8> {
    fs::read(state.join("blind.key")).expect("blind.key exists")
}

fn audit_actions(state: &Path) -> Vec<String> {
    let store = Store::open(StoreConfig::new(state), 1_700_000_000_500).unwrap();
    let view = store.read_view().unwrap();
    let actions = view
        .audit_entries()
        .unwrap()
        .into_iter()
        .map(|entry| entry.action)
        .collect();
    drop(view);
    drop(store);
    actions
}

fn seed_card(state: &Path, execution: bool) {
    let now = 1_700_000_000_100;
    let store = Store::open(StoreConfig::new(state), now).unwrap();
    let actor = ActorContext::new("system", ActorKind::System, Origin::System);
    store
        .write(actor, now, move |txn| {
            txn.create_card(
                &AuditRecord::new("aud-card", "card.create", "card", "ok"),
                NewCard::new("card-1", "repo", "C-1", CardKind::Card),
            )?;
            if execution {
                txn.create_execution(
                    &AuditRecord::new("aud-exec", "execution.create", "execution", "ok"),
                    NewExecution {
                        id: "exec-1".to_string(),
                        card_id: "card-1".to_string(),
                        stage: Stage::Spec,
                        slot: "A".to_string(),
                        harness: "fake".to_string(),
                        model: "fake".to_string(),
                        attempt: 0,
                        infra_retry: 0,
                        result_status: None,
                        candidate_sha: None,
                        state: ExecState::Running,
                        dispatch_key: "card-1:spec:a0:A".to_string(),
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    drop(store);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_start_creates_blind_key_once_and_preserves_it_on_restart() {
    let dir = TestDir::new("lifecycle");
    let state = dir.state();
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    let first = read_key(&state);
    assert_eq!(first.len(), 32);
    assert!(first.iter().any(|byte| *byte != 0));
    let marker_actions = audit_actions(&state);
    assert!(
        marker_actions.contains(&"blind.key.create".to_string()),
        "{marker_actions:?}"
    );
    let meta = fs::symlink_metadata(state.join("blind.key")).unwrap();
    assert!(meta.is_file());
    assert!(!meta.file_type().is_symlink());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), fs::symlink_metadata(&state).unwrap().uid());
    assert_eq!(meta.nlink(), 1);
    assert_eq!(
        fs::read_dir(&state)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name() == "blind.key")
            .count(),
        1
    );

    // Restart must load and preserve the same key (no regeneration/rotation).
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    assert_eq!(read_key(&state), first);
    let meta2 = fs::symlink_metadata(state.join("blind.key")).unwrap();
    assert_eq!(meta2.ino(), meta.ino());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_start_fails_closed_on_corrupt_or_loose_blind_key_without_overwriting() {
    for (label, corrupt, check) in [
        ("short", vec![0x11u8; 16], "length"),
        ("loose", vec![0x11u8; 32], "mode"),
        ("zero", vec![0x00u8; 32], "zero"),
    ] {
        let dir = TestDir::new(label);
        let state = dir.state();
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let path = state.join("blind.key");
        fs::write(&path, &corrupt).unwrap();
        let mode = if check == "mode" { 0o644 } else { 0o600 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let before = fs::read(&path).unwrap();
        let error = match start(ServerConfig::new(&state, 0)).await {
            Ok(server) => {
                assert_eq!(
                    server.shutdown().await,
                    patrol_server::ShutdownOutcome::Graceful
                );
                panic!("{label}: expected fail-closed startup");
            }
            Err(error) => error,
        };
        assert!(matches!(error, ServerError::BlindKey), "{label}: {error:?}");
        let message = error.to_string();
        assert!(message.contains("blind key"), "{message}");
        assert!(message.contains("fail-closed"), "{message}");
        assert!(!message.contains(&state.to_string_lossy().to_string()));
        // Key file was neither regenerated nor overwritten.
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&path).unwrap().len(), corrupt.len());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_start_fails_closed_on_symlink_or_hardlinked_blind_key() {
    let dir = TestDir::new("links");
    let state = dir.state();
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    let path = state.join("blind.key");
    let original = fs::read(&path).unwrap();

    // Symlink replacement fails closed without touching target.
    let target = dir.path.join("target-key");
    fs::write(&target, &original).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let error = match start(ServerConfig::new(&state, 0)).await {
        Ok(server) => {
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            panic!("symlink expected fail-closed");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey));
    assert_eq!(fs::read(&target).unwrap(), original);
    fs::remove_file(&path).unwrap();

    // Hard link replacement fails closed.
    let hard = dir.path.join("hard-key");
    fs::hard_link(&target, &hard).unwrap();
    fs::rename(&hard, &path).unwrap();
    let error = match start(ServerConfig::new(&state, 0)).await {
        Ok(server) => {
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            panic!("hardlink expected fail-closed");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::symlink_metadata(&path).unwrap().nlink(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_refuses_missing_key_once_marker_or_execution_state_exists() {
    // Initialized state (marker present, no executions): deleting the key fails closed and the
    // serve never regenerates/overwrites it.
    let dir = TestDir::new("missing-marker");
    let state = dir.state();
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    fs::remove_file(state.join("blind.key")).unwrap();
    let error = match start(ServerConfig::new(&state, 0)).await {
        Ok(server) => {
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            panic!("missing key on initialized state must fail closed");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey), "{error:?}");
    assert!(error.to_string().contains("blind key"));
    assert!(error.to_string().contains("fail-closed"));
    assert!(!state.join("blind.key").exists());

    // Execution state without marker/key: serve fails closed and creates nothing.
    let dir = TestDir::new("missing-exec");
    let state = dir.state();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&state)
        .unwrap();
    seed_card(&state, true);
    let error = match start(ServerConfig::new(&state, 0)).await {
        Ok(server) => {
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            panic!("execution state without key must fail closed");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey), "{error:?}");
    assert!(!state.join("blind.key").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_migrates_once_legacy_state_without_executions_and_audits_marker() {
    let dir = TestDir::new("legacy-migrate");
    let state = dir.state();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&state)
        .unwrap();
    // R1-style persisted store (card) with no blind.key, marker or execution state.
    seed_card(&state, false);
    assert!(!state.join("blind.key").exists());
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    let first = read_key(&state);
    assert_eq!(first.len(), 32);
    let meta = fs::symlink_metadata(state.join("blind.key")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let actions = audit_actions(&state);
    assert!(
        actions.contains(&"blind.key.migrate_r1".to_string()),
        "{actions:?}"
    );
    // Restart loads the same key (no regeneration/rotation).
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    assert_eq!(read_key(&state), first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n8_valid_key_without_marker_gets_marker_once_before_executions() {
    let dir = TestDir::new("n8-marker");
    let state = dir.state();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&state)
        .unwrap();
    // Simulate crash between key creation/fsync and marker write.
    let now = 1_700_000_000_000;
    let store = Store::open(StoreConfig::new(&state), now).unwrap();
    let uid = fs::symlink_metadata(&state).unwrap().uid();
    patrol_server::blind_key::BlindKey::ensure_in_state_dir(&state, uid).unwrap();
    assert!(
        !patrol_store::inspect_state(&state)
            .unwrap()
            .blind_key_marker
    );
    drop(store);
    let before = read_key(&state);
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    assert_eq!(
        server.shutdown().await,
        patrol_server::ShutdownOutcome::Graceful
    );
    let after = read_key(&state);
    assert_eq!(before, after);
    let actions = audit_actions(&state);
    assert_eq!(
        actions
            .iter()
            .filter(|a| a.starts_with("blind.key."))
            .count(),
        1
    );
    assert!(actions.contains(&"blind.key.create".to_string()));
    // Marker now present: deleting the key fails closed on restart (no regeneration).
    fs::remove_file(state.join("blind.key")).unwrap();
    let error = match start(ServerConfig::new(&state, 0)).await {
        Ok(server) => {
            assert_eq!(
                server.shutdown().await,
                patrol_server::ShutdownOutcome::Graceful
            );
            panic!("expected fail-closed after delete");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey));
    assert!(!state.join("blind.key").exists());
}
