//! Server startup lifecycle for `blind.key`: created once, preserved across restart, fail-closed
//! on corruption (never regenerated/overwritten).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_server::{start, ServerConfig, ServerError};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_start_creates_blind_key_once_and_preserves_it_on_restart() {
    let dir = TestDir::new("lifecycle");
    let state = dir.state();
    let server = start(ServerConfig::new(&state, 0)).await.unwrap();
    server.shutdown().await;
    let first = read_key(&state);
    assert_eq!(first.len(), 32);
    assert!(first.iter().any(|byte| *byte != 0));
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
    server.shutdown().await;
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
        server.shutdown().await;
        let path = state.join("blind.key");
        fs::write(&path, &corrupt).unwrap();
        let mode = if check == "mode" { 0o644 } else { 0o600 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let before = fs::read(&path).unwrap();
        let error = match start(ServerConfig::new(&state, 0)).await {
            Ok(server) => {
                server.shutdown().await;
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
    server.shutdown().await;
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
            server.shutdown().await;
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
            server.shutdown().await;
            panic!("hardlink expected fail-closed");
        }
        Err(error) => error,
    };
    assert!(matches!(error, ServerError::BlindKey));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::symlink_metadata(&path).unwrap().nlink(), 2);
}
