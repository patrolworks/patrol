//! `patrol doctor` validates `blind.key` metadata fail-closed without exposing paths or bytes,
//! and distinguishes a creatable new/legacy state (no key marker/executions) from an initialized
//! state whose key is missing (must fail closed).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_cli::{doctor, run, CliContext, CliError};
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

fn make_fixture_state(dir: &TestDir) -> PathBuf {
    let state = dir.path.join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    write_0600(&state.join("patrol.db"), b"db");
    write_0600(&state.join("patrol.lock"), b"lock");
    write_0600(&state.join("admin.key"), b"key");
    write_0600(&state.join("blind.key"), &[0x5a; 32]);
    state
}

fn real_state(dir: &TestDir, label: &str, marker: bool, execution: bool) -> PathBuf {
    let state = dir.path.join(label);
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let now = 1_700_000_000_000;
    let store = Store::open(StoreConfig::new(&state), now).unwrap();
    let actor = ActorContext::new("system", ActorKind::System, Origin::System);
    if execution {
        let write_actor = actor.clone();
        store
            .write(write_actor, now, move |txn| {
                txn.create_card(
                    &AuditRecord::new("aud-card", "card.create", "card", "ok"),
                    NewCard::new("card-1", "repo", "C-1", CardKind::Card),
                )?;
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
                Ok(())
            })
            .unwrap();
    }
    if marker {
        store
            .record_audit_event(
                actor,
                now,
                &AuditRecord::new("aud-blind", "blind.key.init", "blind_key", "ok"),
            )
            .unwrap();
    }
    drop(store);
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

fn doctor_args(state: &Path) -> Vec<String> {
    vec![
        "doctor".to_string(),
        "--state-dir".to_string(),
        state.to_str().unwrap().to_string(),
    ]
}

#[test]
fn doctor_creatable_when_absent_new_or_legacy_without_executions() {
    let dir = TestDir::new("creatable");
    let uid = dir.uid();
    // Permission-only fixture with non-SQLite placeholder DB and no key: creatable/legacy state.
    let fixture = dir.path.join("fixture");
    fs::DirBuilder::new().mode(0o700).create(&fixture).unwrap();
    write_0600(&fixture.join("patrol.db"), b"db");
    write_0600(&fixture.join("patrol.lock"), b"lock");
    let args = doctor_args(&fixture);
    let (result, out) = run_doctor(&args, uid);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.ends_with("permissions: ok\n"));
    assert!(!out.contains(&fixture.to_string_lossy().to_string()));

    // Valid SQLite state with migrations only (no marker, no execution state): creatable.
    let empty = real_state(&dir, "empty", false, false);
    let (result, out) = run_doctor(&doctor_args(&empty), uid);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.ends_with("permissions: ok\n"));
}

#[test]
fn doctor_fails_closed_when_key_missing_for_initialized_or_execution_state() {
    let dir = TestDir::new("required");
    let uid = dir.uid();
    // Marker present (init/bootstrap/created state) and key absent => fail closed.
    let marked = real_state(&dir, "marked", true, false);
    let args = doctor_args(&marked);
    let (result, _) = run_doctor(&args, uid);
    let error = result.expect_err("marker state requires blind.key");
    let message = error.to_string();
    assert!(message.contains("blind.key is missing"), "{message}");
    assert!(!message.contains(&marked.to_string_lossy().to_string()));
    assert!(!marked.join("blind.key").exists());

    // Execution state present without marker and key absent => fail closed.
    let executed = real_state(&dir, "executed", false, true);
    let (result, _) = run_doctor(&doctor_args(&executed), uid);
    let error = result.expect_err("execution state requires blind.key");
    assert!(
        error.to_string().contains("blind.key is missing"),
        "{error}"
    );
    assert!(!executed.join("blind.key").exists());
}

#[test]
fn doctor_validates_present_blind_key_without_leaking_path_or_bytes() {
    let dir = TestDir::new("validate");
    let uid = dir.uid();
    let state = make_fixture_state(&dir);
    let state_text = state.to_str().unwrap();
    let args = doctor_args(&state);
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
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    expect_fail("blind.key permissions must be 0600");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    for bytes in [vec![0x5a; 16], vec![0x5a; 40]] {
        fs::write(&key_path, &bytes).unwrap();
        expect_fail("blind.key must be exactly 32 bytes");
    }
    write_0600(&key_path, &[0x5a; 32]);
    let target = dir.path.join("target");
    write_0600(&target, &[0x5a; 32]);
    fs::remove_file(&key_path).unwrap();
    std::os::unix::fs::symlink(&target, &key_path).unwrap();
    expect_fail("blind.key must not be a symlink");
    fs::remove_file(&key_path).unwrap();
    let hard = dir.path.join("hard");
    fs::hard_link(&target, &hard).unwrap();
    fs::rename(&hard, &key_path).unwrap();
    expect_fail("blind.key must not be hard linked");
    fs::remove_file(&key_path).unwrap();
    fs::create_dir(&key_path).unwrap();
    expect_fail("blind.key must be a regular file");
    fs::remove_dir(&key_path).unwrap();

    write_0600(&key_path, &[0x5a; 32]);
    let mut out_bytes = Vec::new();
    let doctor_result = doctor::run_doctor(&state, None, uid, &mut out_bytes);
    let out_text = String::from_utf8(out_bytes).unwrap();
    assert!(doctor_result.is_ok());
    assert!(!out_text.contains(state_text));
    assert!(!out_text.contains(&"5a".repeat(32)));
}
