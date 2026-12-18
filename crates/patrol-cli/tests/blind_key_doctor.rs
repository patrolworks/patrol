//! `patrol doctor` validates `blind.key` metadata fail-closed without exposing paths or bytes.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_cli::{doctor, run, CliContext, CliError};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-cli-blind-{label}-{}-{counter}",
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

    fn uid(&self) -> u32 {
        fs::symlink_metadata(&self.path).unwrap().uid()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn make_state(dir: &TestDir) -> PathBuf {
    let state = dir.path.join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    write_0600(&state.join("patrol.db"), b"db");
    write_0600(&state.join("patrol.lock"), b"lock");
    write_0600(&state.join("admin.key"), b"key");
    write_0600(&state.join("blind.key"), &[0x5a; 32]);
    state
}

fn run_doctor(args: &[String], uid: u32) -> (Result<(), CliError>, String) {
    let mut out = Vec::new();
    let mut ctx = CliContext {
        euid: uid,
        tty: false,
        now: 1_700_000_000_000,
        out: &mut out,
        prompt: &mut |_| Err(CliError::Failed("no prompt".to_string())),
    };
    let result = run(args.to_vec(), &mut ctx);
    (result, String::from_utf8(out).unwrap())
}

#[test]
fn doctor_requires_and_validates_blind_key_without_leaking_path_or_bytes() {
    let dir = TestDir::new("doctor");
    let uid = dir.uid();
    let state = make_state(&dir);
    let state_text = state.to_str().unwrap();
    let args = vec![
        "doctor".to_string(),
        "--state-dir".to_string(),
        state_text.to_string(),
    ];
    let (result, out) = run_doctor(&args, uid);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.contains("readable-by-local-agent: database, token files, admin.key, blind.key"));
    assert!(out.ends_with("permissions: ok\n"));
    assert!(!out.contains(state_text));
    assert!(!out.contains(&"5a".repeat(32)));

    let expect_fail = |needle: &str| {
        let (result, _) = run_doctor(&args, uid);
        let error = result.expect_err("doctor must fail closed");
        let message = error.to_string();
        assert!(message.contains(needle), "{message} missing {needle}");
        assert!(!message.contains(state_text));
        assert!(!message.contains(&"5a".repeat(32)));
        let rendered = format!("{error:?}");
        assert!(!rendered.contains(state_text));
    };

    let key_path = state.join("blind.key");
    // Loose mode fails closed.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    expect_fail("blind.key permissions must be 0600");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    // Wrong length (short and long) fails closed.
    for bytes in [vec![0x5a; 16], vec![0x5a; 40]] {
        fs::write(&key_path, &bytes).unwrap();
        expect_fail("blind.key must be exactly 32 bytes");
    }
    write_0600(&key_path, &[0x5a; 32]);
    // Symlink fails closed.
    let target = dir.path.join("target");
    write_0600(&target, &[0x5a; 32]);
    fs::remove_file(&key_path).unwrap();
    std::os::unix::fs::symlink(&target, &key_path).unwrap();
    expect_fail("blind.key must not be a symlink");
    fs::remove_file(&key_path).unwrap();
    // Hardlink fails closed.
    let hard = dir.path.join("hard");
    fs::hard_link(&target, &hard).unwrap();
    fs::rename(&hard, &key_path).unwrap();
    expect_fail("blind.key must not be hard linked");
    fs::remove_file(&key_path).unwrap();
    // Directory type fails closed.
    fs::create_dir(&key_path).unwrap();
    expect_fail("blind.key must be a regular file");
    fs::remove_dir(&key_path).unwrap();
    // Missing blind.key fails closed (restore without key is not silently accepted).
    expect_fail("blind.key is missing");
    assert!(!key_path.exists());

    // Direct doctor helper output never includes key bytes or path.
    write_0600(&key_path, &[0x5a; 32]);
    let mut out_bytes = Vec::new();
    let doctor_result = doctor::run_doctor(&state, None, uid, &mut out_bytes);
    let out_text = String::from_utf8(out_bytes).unwrap();
    assert!(doctor_result.is_ok());
    assert!(!out_text.contains(state_text));
    assert!(!out_text.contains(&"5a".repeat(32)));
}
