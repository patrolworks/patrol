//! End-to-end checks of the `patrol` binary: help, TTY refusal, doctor and token commands.

use std::fs::{self, DirBuilder, Permissions};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_auth::is_valid_pat;
use patrol_cli::{doctor, run, CliContext};

const NOW: i64 = 1_700_000_000_000;
static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-cli-binary-test-{}-{}",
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

    fn uid(&self) -> u32 {
        fs::symlink_metadata(&self.path).unwrap().uid()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bootstrapped_state(dir: &TestDir) -> PathBuf {
    let state = dir.path.join("state");
    let mut out = Vec::new();
    let mut prompts = 0usize;
    let mut prompt = |label: &str| -> Result<String, patrol_cli::CliError> {
        prompts += 1;
        let _ = label;
        Ok("binary-admin-password-123".to_string())
    };
    let args = vec![
        "bootstrap".to_string(),
        "--state-dir".to_string(),
        state.to_str().unwrap().to_string(),
        "--username".to_string(),
        "admin".to_string(),
    ];
    let result = {
        let mut ctx = CliContext {
            euid: dir.uid(),
            tty: true,
            now: NOW,
            out: &mut out,
            prompt: &mut prompt,
        };
        run(args, &mut ctx)
    };
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(prompts, 2);
    state
}

fn write_mode(path: &Path, mode: u32, contents: &[u8]) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

#[test]
fn help_lists_offline_commands_and_local_trusted_notice() {
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .arg("--help")
        .output()
        .expect("run help");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "bootstrap",
        "recover",
        "token create",
        "token list",
        "token revoke",
        "token revoke-all",
        "doctor",
        "local-trusted",
        "root",
        "--token-file",
    ] {
        assert!(stdout.contains(expected), "missing help text: {expected}");
    }
}

#[test]
fn bootstrap_and_recover_refuse_missing_tty_without_side_effects() {
    let dir = TestDir::new();
    let state = dir.path.join("tty-state");
    let state_text = state.to_str().unwrap();
    for command in ["bootstrap", "recover"] {
        let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
            .args([command, "--state-dir", state_text, "--username", "admin"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run command");
        assert_eq!(output.status.code(), Some(1), "{command}");
        assert!(output.stdout.is_empty(), "{command} stdout");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("TTY"), "{command}: {stderr}");
        assert!(stderr.starts_with("error: "));
        assert!(!state.exists(), "{command} must not create state");
    }
}

#[test]
fn argv_password_is_rejected_without_echo() {
    let dir = TestDir::new();
    let state = dir.path.join("argv-state");
    let secret = ["fixture", "not", "a", "real", "password"].join("-");
    let state_text = state.to_str().unwrap();
    for args in [
        vec![
            "bootstrap",
            "--state-dir",
            state_text,
            "--username",
            "admin",
            "--password",
            secret.as_str(),
        ],
        vec![
            "bootstrap",
            "--state-dir",
            state_text,
            "--username",
            "admin",
            secret.as_str(),
        ],
        vec![
            "bootstrap",
            "--state-dir",
            state_text,
            "--username",
            "admin",
            &format!("--password={secret}"),
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(2));
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!rendered.contains(&secret), "{rendered}");
        assert!(!state.exists());
    }
}

#[test]
fn doctor_binary_outputs_local_trusted_text_and_permission_errors() {
    let dir = TestDir::new();
    let state = dir.path.join("doctor-state");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    write_mode(&state.join("patrol.db"), 0o600, b"db");
    write_mode(&state.join("patrol.lock"), 0o600, b"lock");
    write_mode(&state.join("admin.key"), 0o600, b"key");
    write_mode(&state.join("blind.key"), 0o600, &[0x5a; 32]);
    let state_text = state.to_str().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args(["doctor", "--state-dir", state_text])
        .output()
        .expect("run doctor");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout,
        format!(
            "{}\npermissions: ok\n",
            doctor::LOCAL_TRUSTED_LINES.join("\n")
        )
    );
    assert!(!stdout.contains(state_text));
    assert!(!stdout.contains("patrol.db"));
    // Loose state directory fails and still never prints the path.
    fs::set_permissions(&state, Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args(["doctor", "--state-dir", state_text])
        .output()
        .expect("run doctor");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("0700"), "{stderr}");
    assert!(!stderr.contains(state_text));
    assert!(!stdout.is_empty());
}

#[test]
fn token_binary_commands_create_list_and_revoke() {
    let dir = TestDir::new();
    let state = bootstrapped_state(&dir);
    let state_text = state.to_str().unwrap();
    let token_file = dir.path.join("binary.token");
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "binary",
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .output()
        .expect("token create");
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let raw = stdout.lines().nth(2).expect("raw token line");
    assert!(is_valid_pat(raw));
    assert_eq!(stdout.matches(raw).count(), 1);
    let meta = fs::symlink_metadata(&token_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_to_string(&token_file).unwrap().trim(), raw);
    let token_id = stdout
        .lines()
        .next()
        .unwrap()
        .strip_prefix("token-id: ")
        .unwrap()
        .to_string();
    let list = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "list",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
        ])
        .output()
        .expect("token list");
    assert!(list.status.success());
    let list_stdout = String::from_utf8(list.stdout).unwrap();
    assert!(list_stdout.contains(&token_id));
    assert!(!list_stdout.contains(raw));
    let revoke = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "revoke",
            "--state-dir",
            state_text,
            "--token-id",
            &token_id,
        ])
        .output()
        .expect("token revoke");
    assert!(revoke.status.success());
    let list = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "list",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
        ])
        .output()
        .expect("token list after revoke");
    assert!(list.status.success());
    assert!(String::from_utf8(list.stdout)
        .unwrap()
        .lines()
        .all(|line| line.ends_with("status=revoked")));
}

#[test]
fn child_process_prompt_is_not_used_for_non_tty_doctor_or_token() {
    // Writing to a child's stdin pipe must not satisfy the prompt boundary; doctor/token need no
    // prompt and succeed even with piped stdio.
    let dir = TestDir::new();
    let state = bootstrapped_state(&dir);
    let state_text = state.to_str().unwrap();
    let token_file = dir.path.join("piped.token");
    let mut child = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "piped",
            "--token-file",
            token_file.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn token create");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"not-a-password\n")
        .unwrap();
    let output = child.wait_with_output().expect("wait token create");
    assert!(output.status.success());
    assert_eq!(
        fs::symlink_metadata(&token_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let _ = &dir.path;
}

#[test]
fn invalid_utf8_arguments_fail_cleanly_with_usage() {
    let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .arg(bad)
        .output()
        .expect("run with invalid utf8 arg");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("UTF-8"));
}

#[test]
fn token_create_binary_refuses_reserved_state_files_without_corrupting_database() {
    let dir = TestDir::new();
    let state = bootstrapped_state(&dir);
    let state_text = state.to_str().unwrap();
    let db = state.join("patrol.db");
    let db_before = fs::read(&db).unwrap();
    let lock = state.join("patrol.lock");
    let lock_before = fs::read(&lock).unwrap();
    for target in [&db, &lock] {
        let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
            .args([
                "token",
                "create",
                "--state-dir",
                state_text,
                "--user-id",
                "admin",
                "--label",
                "reserved",
                "--token-file",
                target.to_str().unwrap(),
            ])
            .output()
            .expect("token create reserved");
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("reserved"), "{stderr}");
        assert!(output.stdout.is_empty());
    }
    // On macOS PATROL.DB aliases patrol.db; on Linux it remains a separate rejected spelling.
    let upper = state.join("PATROL.DB");
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "reserved-upper",
            "--token-file",
            upper.to_str().unwrap(),
        ])
        .output()
        .expect("token create reserved upper");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(&db).unwrap(), db_before);
    assert_eq!(fs::read(&lock).unwrap(), lock_before);
    if let Ok(upper_meta) = fs::symlink_metadata(&upper) {
        // On a case-insensitive filesystem PATROL.DB is the existing patrol.db inode.
        assert_eq!(upper_meta.ino(), fs::symlink_metadata(&db).unwrap().ino());
        assert_eq!(fs::read(&upper).unwrap(), db_before);
    }
    // SQLite journal path is also reserved and never created/tokenized.
    let journal = state.join("patrol.db-journal");
    let journal_output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "journal",
            "--token-file",
            journal.to_str().unwrap(),
        ])
        .output()
        .expect("token create journal");
    assert_eq!(journal_output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&journal_output.stderr).contains("reserved"));
    assert!(!journal.exists());
    assert_eq!(fs::read(&db).unwrap(), db_before);
    assert_eq!(fs::read(&lock).unwrap(), lock_before);
    // Database is still readable/usable and no token was created.
    let list = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args([
            "token",
            "list",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
        ])
        .output()
        .expect("token list after refused reserved");
    assert!(list.status.success());
    assert!(String::from_utf8(list.stdout).unwrap().is_empty());
    write_mode(&state.join("blind.key"), 0o600, &[0x5a; 32]);
    let doctor = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args(["doctor", "--state-dir", state_text])
        .output()
        .expect("doctor after refused reserved");
    assert!(doctor.status.success());
}
