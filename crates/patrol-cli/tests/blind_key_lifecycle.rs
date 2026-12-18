//! `patrol init`/`bootstrap` create the blind key under the store lock and make doctor healthy
//! without manual fixtures; existing invalid keys fail closed and locked state creates nothing.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_cli::{run, CliContext, CliError};
use patrol_store::{Store, StoreConfig};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-cli-lifecycle-{label}-{}-{counter}",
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

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn run_cli(
    args: &[String],
    uid: u32,
    tty: bool,
    prompts: &[&str],
) -> (Result<(), CliError>, String) {
    let mut output = Vec::new();
    let mut answers: Vec<String> = prompts.iter().map(|value| (*value).to_string()).collect();
    let mut prompt = |_label: &str| -> Result<String, CliError> {
        if answers.is_empty() {
            return Err(CliError::Failed("unexpected prompt".to_string()));
        }
        Ok(answers.remove(0))
    };
    let result = {
        let mut ctx = CliContext {
            euid: uid,
            tty,
            now: 1_700_000_000_000,
            out: &mut output,
            prompt: &mut prompt,
        };
        run(args.to_vec(), &mut ctx)
    };
    (result, String::from_utf8(output).unwrap())
}

fn assert_valid_key(state: &Path, uid: u32) -> Vec<u8> {
    let path = state.join("blind.key");
    let meta = fs::symlink_metadata(&path).expect("blind.key exists");
    assert!(meta.is_file());
    assert!(!meta.file_type().is_symlink());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.len(), 32);
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 32);
    assert!(bytes.iter().any(|byte| *byte != 0));
    bytes
}

fn audit_actions(state: &Path) -> Vec<String> {
    let store = Store::open(StoreConfig::new(state), 1_700_000_000_100).unwrap();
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

#[test]
fn bootstrap_creates_blind_key_under_lock_and_doctor_ok_without_fixture() {
    let dir = TestDir::new("bootstrap");
    let uid = dir.uid();
    let state = dir.path.join("state");
    let state_text = state.to_str().unwrap().to_string();
    let bootstrap_args = strings(&[
        "bootstrap",
        "--state-dir",
        &state_text,
        "--username",
        "admin",
    ]);
    // Locked state: bootstrap refuses before creating any key.
    let held = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
    let (result, out) = run_cli(
        &bootstrap_args,
        uid,
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
    assert!(out.is_empty());
    assert!(!state.join("blind.key").exists());
    drop(held);

    let (result, out) = run_cli(
        &bootstrap_args,
        uid,
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(out.trim(), "bootstrap: admin created");
    let key = assert_valid_key(&state, uid);
    let key_hex = key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();

    // Marker is durable and the key bytes never appear in audit/DTO output.
    let actions = audit_actions(&state);
    assert!(
        actions.contains(&"blind.key.init".to_string()),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"bootstrap.first_admin".to_string()),
        "{actions:?}"
    );
    let store = Store::open(StoreConfig::new(&state), 1_700_000_000_010).unwrap();
    let rendered = format!("{:?}", store.read_view().unwrap().audit_entries().unwrap());
    assert!(!rendered.contains(&key_hex));
    drop(store);

    // `patrol doctor` succeeds on the bootstrap state with no fake fixture key.
    let doctor_args = strings(&["doctor", "--state-dir", &state_text]);
    let (result, doctor_out) = run_cli(&doctor_args, uid, false, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(doctor_out.ends_with("permissions: ok\n"));
    assert!(!doctor_out.contains(&key_hex));
    assert!(!doctor_out.contains(&state_text));
    // Diagnosis is read-only and leaves the exact key untouched.
    assert_eq!(fs::read(state.join("blind.key")).unwrap(), key);

    // `patrol init` is the same bootstrap path and also creates the key.
    let init_state = dir.path.join("init-state");
    let init_args = strings(&[
        "init",
        "--state-dir",
        init_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out) = run_cli(
        &init_args,
        uid,
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(out.trim(), "bootstrap: admin created");
    assert_valid_key(&init_state, uid);
    assert!(audit_actions(&init_state).contains(&"blind.key.init".to_string()));
    let (result, _) = run_cli(
        &strings(&["doctor", "--state-dir", init_state.to_str().unwrap()]),
        uid,
        false,
        &[],
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn bootstrap_refuses_invalid_existing_key_without_overwriting_or_creating_admin() {
    let dir = TestDir::new("bad-key");
    let uid = dir.uid();
    let state = dir.path.join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    let key_path = state.join("blind.key");
    fs::write(&key_path, [0x33u8; 32]).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let args = strings(&[
        "bootstrap",
        "--state-dir",
        state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out) = run_cli(
        &args,
        uid,
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
    assert!(out.is_empty());
    let error = format!("{result:?}");
    assert!(error.contains("blind key"), "{error}");
    assert!(!error.contains(&state.to_string_lossy().to_string()));
    // Key bytes/mode are unchanged and no admin was created.
    assert_eq!(fs::read(&key_path).unwrap(), [0x33u8; 32]);
    assert_eq!(
        fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let store = Store::open(StoreConfig::new(&state), 1_700_000_000_020).unwrap();
    assert!(store.read_view().unwrap().users().unwrap().is_empty());
    drop(store);
    // Doctor reports the loose key instead of accepting it.
    let (result, _) = run_cli(
        &strings(&["doctor", "--state-dir", state.to_str().unwrap()]),
        uid,
        false,
        &[],
    );
    let error = result.expect_err("loose key must fail doctor").to_string();
    assert!(
        error.contains("blind.key permissions must be 0600"),
        "{error}"
    );
}
