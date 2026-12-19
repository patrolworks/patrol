//! Offline CLI and doctor behavior through the library dispatch (external consumer view).

use std::collections::VecDeque;
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use patrol_auth::{hash_token, is_valid_pat, verify_password, PAT_DEFAULT_TTL_MS};
use patrol_cli::{doctor, run, CliContext, CliError};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewSession, NewToken, NewUser, Origin,
    Store, StoreConfig, UserRole,
};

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
                "patrol-cli-test-{}-{}",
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
        fs::symlink_metadata(&self.path)
            .expect("temp metadata")
            .uid()
    }

    fn state(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct PromptScript {
    answers: VecDeque<String>,
    prompts: Vec<String>,
}

impl PromptScript {
    fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers.iter().map(|value| (*value).to_string()).collect(),
            prompts: Vec::new(),
        }
    }

    fn call(&mut self, label: &str) -> Result<String, CliError> {
        self.prompts.push(label.to_string());
        self.answers
            .pop_front()
            .ok_or_else(|| CliError::Failed("no scripted prompt answer".to_string()))
    }
}

fn run_cli(
    args: &[String],
    euid: u32,
    tty: bool,
    now: i64,
    answers: &[&str],
) -> (Result<(), CliError>, String, Vec<String>) {
    let mut output = Vec::new();
    let mut prompt_state = PromptScript::new(answers);
    let result = {
        let mut prompt = |label: &str| prompt_state.call(label);
        let mut ctx = CliContext {
            euid,
            tty,
            now,
            out: &mut output,
            prompt: &mut prompt,
        };
        run(args.to_vec(), &mut ctx)
    };
    let rendered = String::from_utf8(output).expect("utf8 output");
    (result, rendered, prompt_state.prompts)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn bootstrap_admin(dir: &TestDir, state: &Path) -> (u32, String) {
    let uid = dir.uid();
    let state_text = state.to_str().expect("state utf8");
    let args = strings(&[
        "bootstrap",
        "--state-dir",
        state_text,
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(
        &args,
        uid,
        true,
        NOW,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "bootstrap failed: {result:?}");
    assert_eq!(out.trim(), "bootstrap: admin created");
    assert_eq!(
        prompts,
        vec![
            "First admin password: ".to_string(),
            "Confirm password: ".to_string()
        ]
    );
    (uid, out)
}

fn write_mode(path: &Path, mode: u32, contents: &[u8]) {
    fs::write(path, contents).expect("write file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set mode");
}

#[test]
fn bootstrap_creates_first_admin_with_real_argon2_and_audit() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let uid = dir.uid();
    let state_text = state.to_str().unwrap();
    let args = strings(&[
        "bootstrap",
        "--state-dir",
        state_text,
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(
        &args,
        uid,
        true,
        NOW,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(out.trim(), "bootstrap: admin created");
    assert_eq!(prompts.len(), 2);
    assert!(!out.contains("admin-password-123"));
    let store = Store::open(StoreConfig::new(&state), NOW).expect("reopen store");
    {
        let view = store.read_view().expect("read view");
        let users = view.users().expect("users");
        assert_eq!(users.len(), 1);
        let admin = &users[0];
        assert_eq!(admin.id, "admin");
        assert_eq!(admin.username, "admin");
        assert_eq!(admin.role, UserRole::Admin);
        assert_eq!(admin.disabled_at, None);
        assert!(admin
            .password_hash()
            .starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password("admin-password-123", admin.password_hash()).unwrap());
        assert!(!verify_password("wrong-password-123", admin.password_hash()).unwrap());
        let audits = view.audit_entries().expect("audits");
        let bootstrap = audits
            .iter()
            .find(|entry| entry.action == "bootstrap.first_admin")
            .expect("bootstrap audit");
        assert_eq!(bootstrap.actor_id, "system");
        assert_eq!(bootstrap.actor_kind, StoreActorKind::System);
        assert_eq!(bootstrap.origin, Origin::System);
        assert_eq!(bootstrap.target_type, "user");
        assert_eq!(bootstrap.target_id.as_deref(), Some("admin"));
        assert_eq!(bootstrap.result, "ok");
        let rendered = format!("{audits:?}");
        assert!(!rendered.contains("admin-password-123"));
        assert!(!rendered.contains(admin.password_hash()));
    }
    drop(store);
    // Second bootstrap is rejected before prompting.
    let (second, out, prompts) = run_cli(&args, uid, true, NOW + 1, &[]);
    assert!(matches!(second, Err(CliError::Failed(_))));
    assert!(format!("{second:?}").contains("empty database"));
    assert!(out.is_empty());
    assert!(prompts.is_empty());
    let store = Store::open(StoreConfig::new(&state), NOW + 2).expect("reopen store");
    let view = store.read_view().unwrap();
    assert_eq!(view.users().unwrap().len(), 1);
    assert_eq!(
        view.audit_entries()
            .unwrap()
            .iter()
            .filter(|entry| entry.action == "bootstrap.first_admin")
            .count(),
        1
    );
}

#[test]
fn bootstrap_rejects_tty_absence_root_mismatch_short_password_and_argv_secret() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let secret = "super-secret-password-123";
    // TTY absent: no state dir/db side effect, no prompt.
    let no_tty_state = dir.state("no-tty");
    let no_tty_args = strings(&[
        "bootstrap",
        "--state-dir",
        no_tty_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(&no_tty_args, uid, false, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("TTY"));
    assert!(!no_tty_state.exists());
    assert!(out.is_empty());
    assert!(prompts.is_empty());
    // Root is refused before parsing/prompting/filesystem side effects.
    let root_state = dir.state("root-refused");
    let root_args = strings(&[
        "bootstrap",
        "--state-dir",
        root_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(&root_args, 0, true, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("root"));
    assert!(!root_state.exists());
    assert!(out.is_empty());
    assert!(prompts.is_empty());
    // Wrong confirmation and too-short passwords do not create users or leak secrets.
    let mismatch_state = dir.state("mismatch");
    let mismatch_args = strings(&[
        "bootstrap",
        "--state-dir",
        mismatch_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(
        &mismatch_args,
        uid,
        true,
        NOW,
        &["admin-password-123", "admin-password-999"],
    );
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("do not match"));
    assert!(out.is_empty());
    assert_eq!(prompts.len(), 2);
    let short_state = dir.state("short");
    let short_args = strings(&[
        "bootstrap",
        "--state-dir",
        short_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) =
        run_cli(&short_args, uid, true, NOW, &["12345678901", "12345678901"]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    let rendered = format!("{result:?} {out:?} {prompts:?}");
    assert!(rendered.contains("12"));
    assert!(!rendered.contains("12345678901"));
    let too_long = "a".repeat(1025);
    let long_state = dir.state("too-long");
    let long_args = strings(&[
        "bootstrap",
        "--state-dir",
        long_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(&long_args, uid, true, NOW, &[&too_long, &too_long]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    let rendered = format!("{result:?} {out:?} {prompts:?}");
    assert!(rendered.contains("1024"));
    assert!(!rendered.contains(&too_long));
    // Password supplied through argv as unknown option or positional argument is rejected and
    // never echoed in the error/output.
    let argv_state = dir.state("argv");
    let unknown = strings(&[
        "bootstrap",
        "--state-dir",
        argv_state.to_str().unwrap(),
        "--username",
        "admin",
        "--password",
        secret,
    ]);
    let (result, out, prompts) = run_cli(&unknown, uid, true, NOW, &[]);
    assert!(matches!(result, Err(CliError::Usage(_))));
    let rendered = format!("{result:?} {out:?} {prompts:?}");
    assert!(!rendered.contains(secret));
    assert!(prompts.is_empty());
    let positional = strings(&[
        "bootstrap",
        "--state-dir",
        argv_state.to_str().unwrap(),
        "--username",
        "admin",
        secret,
    ]);
    let (result, out, prompts) = run_cli(&positional, uid, true, NOW, &[]);
    assert!(matches!(result, Err(CliError::Usage(_))));
    let rendered = format!("{result:?} {out:?} {prompts:?}");
    assert!(!rendered.contains(secret));
    assert!(prompts.is_empty());
    assert!(!argv_state.exists());
}

#[test]
fn bootstrap_reports_locked_without_prompting_or_writing() {
    let dir = TestDir::new();
    let state = dir.state("locked");
    let uid = dir.uid();
    let held = Store::open(StoreConfig::new(&state), NOW).expect("hold store lock");
    let args = strings(&[
        "bootstrap",
        "--state-dir",
        state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, out, prompts) = run_cli(&args, uid, true, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("Locked"));
    assert!(out.is_empty());
    assert!(prompts.is_empty());
    let view = held.read_view().unwrap();
    assert!(view.users().unwrap().is_empty());
}

#[test]
fn recover_resets_admin_password_revokes_credentials_and_audits_system() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let store = Store::open(StoreConfig::new(&state), NOW).expect("open");
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let session_audit = AuditRecord::new("aud-seed-session", "session.create", "session", "ok");
    let token_audit = AuditRecord::new("aud-seed-token", "token.create", "token", "ok");
    store
        .write(actor.clone(), NOW, move |txn| {
            txn.create_session(
                &session_audit,
                NewSession {
                    id: "sess_seed".to_string(),
                    session_hash: "a".repeat(64),
                    user_id: "admin".to_string(),
                    expires_at: NOW + 1_000_000,
                },
            )
        })
        .expect("seed session");
    store
        .write(actor, NOW, move |txn| {
            txn.create_token(
                &token_audit,
                NewToken {
                    id: "tok_seed".to_string(),
                    token_hash: "b".repeat(64),
                    user_id: "admin".to_string(),
                    label: "seed".to_string(),
                    expires_at: Some(NOW + 1_000_000),
                },
            )
        })
        .expect("seed token");
    let state_text = state.to_str().unwrap();
    let args = strings(&["recover", "--state-dir", state_text, "--username", "admin"]);
    // Lock held -> Locked, no prompt.
    let (locked, out, prompts) = run_cli(&args, uid, true, NOW, &[]);
    assert!(matches!(locked, Err(CliError::Failed(_))));
    assert!(format!("{locked:?}").contains("Locked"));
    assert!(out.is_empty());
    assert!(prompts.is_empty());
    drop(store);
    let recover_now = NOW + 10;
    let (result, out, prompts) = run_cli(
        &args,
        uid,
        true,
        recover_now,
        &["new-admin-password-123", "new-admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(out.contains("recover: admin password reset"));
    assert!(!out.contains("new-admin-password-123"));
    assert_eq!(
        prompts,
        vec![
            "New admin password: ".to_string(),
            "Confirm password: ".to_string()
        ]
    );
    let store = Store::open(StoreConfig::new(&state), NOW + 20).expect("open");
    {
        let view = store.read_view().unwrap();
        let admin = view.user_by_id("admin").unwrap().unwrap();
        assert!(!verify_password("admin-password-123", admin.password_hash()).unwrap());
        assert!(verify_password("new-admin-password-123", admin.password_hash()).unwrap());
        assert_eq!(admin.role, UserRole::Admin);
        assert_eq!(admin.disabled_at, None);
        assert_eq!(view.active_admin_count().unwrap(), 1);
        assert_eq!(
            view.session_by_id("sess_seed").unwrap().unwrap().revoked_at,
            Some(recover_now)
        );
        assert_eq!(
            view.token_by_id("tok_seed").unwrap().unwrap().revoked_at,
            Some(recover_now)
        );
        let audits = view.audit_entries().unwrap();
        let recover = audits
            .iter()
            .find(|entry| entry.action == "recover_admin")
            .expect("recover audit");
        assert_eq!(recover.actor_id, "system");
        assert_eq!(recover.actor_kind, StoreActorKind::System);
        assert_eq!(recover.origin, Origin::System);
        assert_eq!(recover.target_id.as_deref(), Some("admin"));
        assert_eq!(recover.result, "ok");
        let rendered = format!("{audits:?}");
        assert!(!rendered.contains("new-admin-password-123"));
        assert!(!rendered.contains(admin.password_hash()));
    }
    // Non-admin and disabled admin targets are refused before prompting.
    let operator_phc = patrol_auth::hash_password("operator-password-123").expect("operator phc");
    let disabled_phc = patrol_auth::hash_password("disabled-password-123").expect("disabled phc");
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let op_audit = AuditRecord::new("aud-seed-op", "user.create", "user", "ok");
    let disabled_audit = AuditRecord::new("aud-seed-disabled", "user.create", "user", "ok");
    store
        .write(actor.clone(), NOW + 30, move |txn| {
            txn.create_user(
                &op_audit,
                NewUser {
                    id: "u-op".to_string(),
                    username: "operator".to_string(),
                    password_hash: operator_phc,
                    role: UserRole::Operator,
                    disabled_at: None,
                },
            )
        })
        .expect("operator");
    store
        .write(actor, NOW + 31, move |txn| {
            txn.create_user(
                &disabled_audit,
                NewUser {
                    id: "u-disabled-admin".to_string(),
                    username: "disabled-admin".to_string(),
                    password_hash: disabled_phc,
                    role: UserRole::Admin,
                    disabled_at: Some(NOW),
                },
            )
        })
        .expect("disabled admin");
    drop(store);
    for target in ["operator", "disabled-admin", "missing-user"] {
        let target_args = strings(&["recover", "--state-dir", state_text, "--username", target]);
        let (result, out, prompts) = run_cli(&target_args, uid, true, NOW + 40, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{target}");
        assert!(out.is_empty());
        assert!(prompts.is_empty());
    }
    // Recover also requires TTY before any filesystem effect.
    let no_tty_state = dir.state("recover-no-tty");
    let no_tty_args = strings(&[
        "recover",
        "--state-dir",
        no_tty_state.to_str().unwrap(),
        "--username",
        "admin",
    ]);
    let (result, _, prompts) = run_cli(&no_tty_args, uid, false, NOW, &[]);
    assert!(format!("{result:?}").contains("TTY"));
    assert!(!no_tty_state.exists());
    assert!(prompts.is_empty());
}

#[test]
fn token_lifecycle_writes_0600_file_shows_once_and_audits_system() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let token_file = dir.path.join("admin.token");
    let token_path = token_file.to_str().unwrap();
    let create_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        "cli-login",
        "--token-file",
        token_path,
    ]);
    let (result, out, prompts) = run_cli(&create_args, uid, false, NOW, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(prompts.is_empty());
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3);
    let token_id = lines[0]
        .strip_prefix("token-id: ")
        .expect("token id line")
        .to_string();
    assert!(token_id.starts_with("tok_"));
    assert_eq!(
        lines[1],
        format!("expires-at: {}", NOW + PAT_DEFAULT_TTL_MS)
    );
    let raw_token = lines[2].to_string();
    assert!(is_valid_pat(&raw_token));
    assert_eq!(out.matches(&raw_token).count(), 1);
    let raw_hash = hash_token(&raw_token);
    let meta = fs::symlink_metadata(&token_file).expect("token file meta");
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let file_contents = fs::read_to_string(&token_file).expect("token file");
    assert_eq!(file_contents.trim(), raw_token);
    assert!(fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .all(|name| !name.starts_with(".patrol-token-tmp-")));
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    {
        let view = store.read_view().unwrap();
        let stored = view.token_by_hash(&raw_hash).unwrap().unwrap();
        assert_eq!(stored.id, token_id);
        assert_eq!(stored.user_id, "admin");
        assert_eq!(stored.label, "cli-login");
        assert_eq!(stored.expires_at, Some(NOW + PAT_DEFAULT_TTL_MS));
        assert_eq!(stored.revoked_at, None);
        let audits = view.audit_entries().unwrap();
        let create_audit = audits
            .iter()
            .find(|entry| entry.action == "auth.pat.create")
            .expect("pat create audit");
        assert_eq!(create_audit.actor_id, "system");
        assert_eq!(create_audit.actor_kind, StoreActorKind::System);
        assert_eq!(create_audit.origin, Origin::System);
        assert_eq!(create_audit.target_id.as_deref(), Some(token_id.as_str()));
        let rendered = format!("{audits:?}");
        assert!(!rendered.contains(&raw_token));
        assert!(!rendered.contains(&raw_hash));
    }
    drop(store);
    // List shows metadata only (no raw token/hash).
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&list_args, uid, false, NOW + 1, &[]);
    assert!(result.is_ok(), "{result:?}");
    let listed: Vec<&str> = out.lines().collect();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0],
        format!(
            "token-id={token_id} | user-id=admin | label=cli-login | expires-at={} | status=active",
            NOW + PAT_DEFAULT_TTL_MS
        )
    );
    assert!(!out.contains(&raw_token));
    assert!(!out.contains(&raw_hash));
    // Expiry boundary: active at expiry-1, expired at exact expiry and after.
    let expiry = NOW + PAT_DEFAULT_TTL_MS;
    let (result, before_expiry, _) = run_cli(&list_args, uid, false, expiry - 1, &[]);
    assert!(result.is_ok());
    assert!(
        before_expiry.ends_with("status=active\n"),
        "{before_expiry:?}"
    );
    let (result, at_expiry, _) = run_cli(&list_args, uid, false, expiry, &[]);
    assert!(result.is_ok());
    assert!(at_expiry.ends_with("status=expired\n"), "{at_expiry:?}");
    let (result, after_expiry, _) = run_cli(&list_args, uid, false, expiry + 1, &[]);
    assert!(result.is_ok());
    assert!(
        after_expiry.ends_with("status=expired\n"),
        "{after_expiry:?}"
    );
    // Revoke one token.
    let revoke_args = strings(&[
        "token",
        "revoke",
        "--state-dir",
        state_text,
        "--token-id",
        &token_id,
    ]);
    let (result, out, _) = run_cli(&revoke_args, uid, false, NOW + 2, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.contains("revoked token"));
    let store = Store::open(StoreConfig::new(&state), NOW + 3).unwrap();
    assert!(store
        .read_view()
        .unwrap()
        .token_active_by_hash(&raw_hash, NOW + 3)
        .unwrap()
        .is_none());
    drop(store);
    // Create two more and revoke-all.
    let mut ids = Vec::new();
    for (index, label) in ["second", "third"].iter().enumerate() {
        let path = dir.path.join(format!("token-{index}"));
        let args = strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            label,
            "--token-file",
            path.to_str().unwrap(),
        ]);
        let (result, out, _) = run_cli(&args, uid, false, NOW + 10, &[]);
        assert!(result.is_ok(), "{result:?}");
        ids.push(
            out.lines()
                .next()
                .unwrap()
                .strip_prefix("token-id: ")
                .unwrap()
                .to_string(),
        );
    }
    let revoke_all = strings(&[
        "token",
        "revoke-all",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&revoke_all, uid, false, NOW + 11, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.contains("revoked tokens: 2"));
    let store = Store::open(StoreConfig::new(&state), NOW + 12).unwrap();
    let view = store.read_view().unwrap();
    assert!(view
        .tokens_for_user("admin")
        .unwrap()
        .iter()
        .all(|token| token.revoked_at.is_some()));
    let audits = view.audit_entries().unwrap();
    let revoke_all_audit = audits
        .iter()
        .find(|entry| {
            entry.action == "auth.pat.revoke_all"
                && entry.result == "ok"
                && entry.target_id.as_deref() == Some("admin")
        })
        .expect("revoke-all success audit");
    assert_eq!(revoke_all_audit.actor_id, "system");
    assert_eq!(revoke_all_audit.actor_kind, StoreActorKind::System);
    assert_eq!(revoke_all_audit.origin, Origin::System);
    assert_eq!(revoke_all_audit.target_type, "user");
    let revoke_audit = audits
        .iter()
        .find(|entry| {
            entry.action == "auth.pat.revoke"
                && entry.result == "ok"
                && entry.target_id.as_deref() == Some(token_id.as_str())
        })
        .expect("revoke success audit");
    assert_eq!(revoke_audit.actor_id, "system");
    assert_eq!(revoke_audit.actor_kind, StoreActorKind::System);
    assert_eq!(revoke_audit.origin, Origin::System);
    assert_eq!(revoke_audit.target_type, "token");
    drop(view);
    drop(store);
    // List after revoke-all marks all revoked.
    let (result, out, _) = run_cli(&list_args, uid, false, NOW + 13, &[]);
    assert!(result.is_ok());
    assert_eq!(out.lines().count(), 3);
    assert!(out.lines().all(|line| line.ends_with("status=revoked")));
    assert!(!out.contains(&raw_token));
}

#[test]
fn token_file_rejects_loose_symlink_hardlink_directory_and_missing_parent() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let create_for = |target: &Path| -> (Result<(), CliError>, String) {
        let args = strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "file-test",
            "--token-file",
            target.to_str().unwrap(),
        ]);
        let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
        (result, out)
    };
    // Loose existing file.
    let loose = dir.path.join("loose.token");
    write_mode(&loose, 0o644, b"old-token");
    let (result, out) = create_for(&loose);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("0600"));
    assert!(out.is_empty());
    assert_eq!(fs::read(&loose).unwrap(), b"old-token");
    // Symlink.
    let real = dir.path.join("real.token");
    write_mode(&real, 0o600, b"real-token");
    let symlink = dir.path.join("symlink.token");
    std::os::unix::fs::symlink(&real, &symlink).unwrap();
    let (result, _) = create_for(&symlink);
    assert!(format!("{result:?}").contains("symlink"));
    assert_eq!(fs::read(&real).unwrap(), b"real-token");
    // Hard link.
    let hard = dir.path.join("hard.token");
    link_hard(&real, &hard);
    let (result, _) = create_for(&hard);
    assert!(format!("{result:?}").contains("hard linked"));
    assert_eq!(fs::read(&real).unwrap(), b"real-token");
    // Directory.
    let directory = dir.path.join("directory.token");
    DirBuilder::new().mode(0o700).create(&directory).unwrap();
    let (result, _) = create_for(&directory);
    assert!(format!("{result:?}").contains("regular file"));
    // Missing parent.
    let missing = dir.path.join("missing/token.file");
    let (result, _) = create_for(&missing);
    assert!(format!("{result:?}").contains("directory unavailable"));
    // No token was created by any rejected call.
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    assert!(store
        .read_view()
        .unwrap()
        .tokens_for_user("admin")
        .unwrap()
        .is_empty());
    drop(store);
    // Unwritable parent directory fails before DB token creation and leaves no temp file.
    let readonly = dir.path.join("readonly-dir");
    DirBuilder::new().mode(0o700).create(&readonly).unwrap();
    fs::set_permissions(&readonly, Permissions::from_mode(0o500)).unwrap();
    let readonly_target = readonly.join("token.file");
    let (result, _) = create_for(&readonly_target);
    assert!(format!("{result:?}").contains("temporary token file"));
    assert!(fs::read_dir(&readonly).unwrap().next().is_none());
    fs::set_permissions(&readonly, Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    assert!(store
        .read_view()
        .unwrap()
        .tokens_for_user("admin")
        .unwrap()
        .is_empty());
    drop(store);
    // Existing 0600 files with non-PAT content (short and exact 76-byte PAT-sized garbage) are
    // refused and left intact (no DB write/audit).
    let short_non_pat = dir.path.join("short-non-pat.token");
    let exact_non_pat = dir.path.join("exact-non-pat.token");
    let exact_contents = format!("{}\n", "x".repeat(75));
    assert_eq!(exact_contents.len(), 76);
    for (path, contents) in [
        (&short_non_pat, b"not-a-pat-file\n".to_vec()),
        (&exact_non_pat, exact_contents.into_bytes()),
    ] {
        write_mode(path, 0o600, &contents);
        let (result, out) = create_for(path);
        assert!(matches!(result, Err(CliError::Failed(_))), "{path:?}");
        assert!(format!("{result:?}").contains("valid PAT"));
        assert!(out.is_empty());
        assert_eq!(fs::read(path).unwrap(), contents);
    }
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    assert!(store
        .read_view()
        .unwrap()
        .tokens_for_user("admin")
        .unwrap()
        .is_empty());
    assert!(!store
        .read_view()
        .unwrap()
        .audit_entries()
        .unwrap()
        .iter()
        .any(|entry| entry.action == "auth.pat.create"));
    drop(store);
    // Existing 0600 single-link file containing a valid PAT may be replaced atomically.
    let valid = dir.path.join("valid.token");
    let old_pat = format!("patrol_pat_{}\n", "a".repeat(64));
    write_mode(&valid, 0o600, old_pat.as_bytes());
    let (result, out) = create_for(&valid);
    assert!(result.is_ok(), "{result:?}");
    let meta = fs::symlink_metadata(&valid).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let raw = out.lines().nth(2).expect("raw token");
    assert!(is_valid_pat(raw));
    assert_eq!(fs::read_to_string(&valid).unwrap().trim(), raw);
    assert_ne!(fs::read_to_string(&valid).unwrap(), old_pat);
    assert!(fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .all(|name| !name.starts_with(".patrol-token-tmp-")));
}

#[test]
fn token_file_rejects_reserved_patrol_state_names_case_insensitively() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let db = state.join("patrol.db");
    let lock = state.join("patrol.lock");
    let db_before = fs::read(&db).unwrap();
    let lock_before = fs::read(&lock).unwrap();
    let admin_key = state.join("admin.key");
    let blind_key = state.join("blind.key");
    write_mode(&admin_key, 0o600, &[7u8; 32]);
    write_mode(&blind_key, 0o600, b"blind-key-content");
    let backups = state.join("backups");
    DirBuilder::new().mode(0o700).create(&backups).unwrap();
    let create_for = |target: &Path| -> Result<(), CliError> {
        let args = strings(&[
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
        ]);
        run_cli(&args, uid, false, NOW, &[]).0
    };
    // Existing state files and backups directory are refused and untouched.
    for target in [&db, &lock, &admin_key, &blind_key, &backups] {
        let (result, out, _) = {
            let args = strings(&[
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
            ]);
            run_cli(&args, uid, false, NOW, &[])
        };
        assert!(matches!(result, Err(CliError::Failed(_))), "{target:?}");
        assert!(format!("{result:?}").contains("reserved"), "{result:?}");
        assert!(out.is_empty());
    }
    assert_eq!(fs::read(&db).unwrap(), db_before);
    assert_eq!(fs::read(&lock).unwrap(), lock_before);
    assert_eq!(fs::read(&admin_key).unwrap(), vec![7u8; 32]);
    assert_eq!(fs::read(&blind_key).unwrap(), b"blind-key-content");
    assert!(backups.is_dir());
    assert!(fs::read_dir(&backups).unwrap().next().is_none());
    // Nonexistent reserved names inside the state dir are refused without creating files.
    for name in ["patrol.db-journal", "patrol.db-wal", "patrol.db-shm"] {
        let target = state.join(name);
        let result = create_for(&target);
        assert!(matches!(result, Err(CliError::Failed(_))), "{name}");
        assert!(format!("{result:?}").contains("reserved"));
        assert!(!target.exists(), "{name} must not be created");
    }
    // A new file under a reserved backups directory is also refused.
    let backup_child = backups.join("new.token");
    let result = create_for(&backup_child);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("reserved"));
    assert!(!backup_child.exists());
    // Reserved rejection happens before opening/creating a nonexistent state directory.
    let missing_state = dir.state("missing-reserved-state");
    let missing_target = missing_state.join("admin.key");
    let args = strings(&[
        "token",
        "create",
        "--state-dir",
        missing_state.to_str().unwrap(),
        "--user-id",
        "admin",
        "--label",
        "reserved-missing",
        "--token-file",
        missing_target.to_str().unwrap(),
    ]);
    let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("reserved"));
    assert!(out.is_empty());
    assert!(!missing_state.exists());
    // Case variants (macOS case-insensitive and Linux reserved spelling) are refused even when
    // the path does not exist or aliases the existing file.
    let scratch = dir.path.join("scratch");
    DirBuilder::new().mode(0o700).create(&scratch).unwrap();
    for (index, name) in [
        "PATROL.DB",
        "Patrol.Db",
        "PATROL.LOCK",
        "Admin.Key",
        "ADMIN.KEY",
        "BLIND.KEY",
        "Backups",
        "PATROL.DB-WAL",
        "Patrol.Db-Shm",
        "PATROL.DB-JOURNAL",
        "Patrol.Db-Journal",
    ]
    .iter()
    .enumerate()
    {
        let target = scratch.join(name);
        let contents = format!("case-{index}-original");
        if !target.exists() {
            write_mode(&target, 0o600, contents.as_bytes());
        }
        let before = fs::read(&target).unwrap();
        let result = create_for(&target);
        assert!(matches!(result, Err(CliError::Failed(_))), "{name}");
        assert!(format!("{result:?}").contains("reserved"));
        assert_eq!(fs::read(&target).unwrap(), before);
    }
    // No token or success audit was created by any rejected reserved path.
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    let view = store.read_view().unwrap();
    assert!(view.tokens_for_user("admin").unwrap().is_empty());
    assert!(!view
        .audit_entries()
        .unwrap()
        .iter()
        .any(|entry| entry.action == "auth.pat.create"));
    drop(view);
    // The original database remains valid for normal offline commands after the attempts.
    drop(store);
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    assert!(run_cli(&list_args, uid, false, NOW, &[]).0.is_ok());
}

fn link_hard(source: &Path, destination: &Path) {
    fs::hard_link(source, destination).expect("hard link");
}

#[test]
fn token_commands_refuse_root_unknown_user_disabled_user_and_extremes() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let root_file = dir.path.join("root.token");
    let root_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        "root",
        "--token-file",
        root_file.to_str().unwrap(),
    ]);
    let root_missing_state = dir.state("root-token-state");
    let root_list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        root_missing_state.to_str().unwrap(),
        "--user-id",
        "admin",
    ]);
    for args in [&root_args, &root_list_args] {
        let (result, out, prompts) = run_cli(args, 0, false, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))));
        assert!(format!("{result:?}").contains("root"));
        assert!(out.is_empty());
        assert!(prompts.is_empty());
    }
    assert!(!root_file.exists());
    assert!(!root_missing_state.exists());
    // Unknown user and disabled user are refused before writing a token file.
    let missing_file = dir.path.join("missing-user.token");
    let missing_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "ghost",
        "--label",
        "x",
        "--token-file",
        missing_file.to_str().unwrap(),
    ]);
    let (result, _, _) = run_cli(&missing_args, uid, false, NOW, &[]);
    assert!(format!("{result:?}").contains("not found"));
    assert!(!missing_file.exists());
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let audit = AuditRecord::new("aud-disabled-user", "user.create", "user", "ok");
    let phc = patrol_auth::hash_password("disabled-user-password-123").unwrap();
    store
        .write(actor, NOW, move |txn| {
            txn.create_user(
                &audit,
                NewUser {
                    id: "u-disabled".to_string(),
                    username: "disabled".to_string(),
                    password_hash: phc,
                    role: UserRole::Operator,
                    disabled_at: Some(NOW),
                },
            )
        })
        .unwrap();
    drop(store);
    let disabled_file = dir.path.join("disabled.token");
    let disabled_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "u-disabled",
        "--label",
        "x",
        "--token-file",
        disabled_file.to_str().unwrap(),
    ]);
    let (result, _, _) = run_cli(&disabled_args, uid, false, NOW, &[]);
    assert!(format!("{result:?}").contains("disabled"));
    assert!(!disabled_file.exists());
    // i64::MAX now overflows 90d expiry cleanly; no panic and no file/token.
    let max_file = dir.path.join("max.token");
    let max_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        "max",
        "--token-file",
        max_file.to_str().unwrap(),
    ]);
    let (result, _, _) = run_cli(&max_args, uid, false, i64::MAX, &[]);
    assert!(format!("{result:?}").contains("overflow"));
    assert!(!max_file.exists());
    // i64::MIN now works and listing at i64::MAX marks it expired without panic.
    let min_file = dir.path.join("min.token");
    let min_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        "min",
        "--token-file",
        min_file.to_str().unwrap(),
    ]);
    let (result, _, _) = run_cli(&min_args, uid, false, i64::MIN, &[]);
    assert!(result.is_ok(), "{result:?}");
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&list_args, uid, false, i64::MAX, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(out.ends_with("status=expired\n"));
}

#[test]
fn doctor_prints_exact_local_trusted_text_and_validates_all_permissions() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let state = dir.state("state");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let db = state.join("patrol.db");
    let key = state.join("admin.key");
    let lock = state.join("patrol.lock");
    let token_inside = state.join("cli.token");
    write_mode(&db, 0o600, b"db");
    write_mode(&key, 0o600, b"key");
    write_mode(&lock, 0o600, b"lock");
    write_mode(&token_inside, 0o600, b"token");
    let backups = state.join("backups");
    DirBuilder::new().mode(0o700).create(&backups).unwrap();
    let backup = backups.join("patrol-before-old.db");
    write_mode(&backup, 0o600, b"backup");
    let state_text = state.to_str().unwrap();
    let args = strings(&["doctor", "--state-dir", state_text]);
    let (result, out, prompts) = run_cli(&args, uid, false, NOW, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(prompts.is_empty());
    assert_eq!(
        out,
        format!(
            "{}\ntrace_export_key: absent (export disabled until trace-key rotate)\npermissions: ok\n",
            doctor::LOCAL_TRUSTED_LINES.join("\n")
        )
    );
    for required in [
        "runtime: local-trusted",
        "same-uid: the daemon and the operators share one OS account",
        "sandbox: the worktree and this process are not a sandbox",
        "readable-by-local-agent: database, token files, admin.key, blind.key",
    ] {
        assert!(out.contains(required));
    }
    for warning in [
        "HTTP",
        "TLS",
        "cookie",
        "visible to other local ports",
        "loopback is not authentication",
    ] {
        assert!(out.contains(warning), "missing warning {warning}");
    }
    assert!(!out.contains(state_text));
    assert!(!out.contains("patrol.db"));
    assert!(!out.contains("cli.token"));
    // Explicit token file path is validated when supplied.
    let external_token = dir.path.join("external.token");
    write_mode(&external_token, 0o600, b"token");
    let external_args = strings(&[
        "doctor",
        "--state-dir",
        state_text,
        "--token-file",
        external_token.to_str().unwrap(),
    ]);
    assert!(run_cli(&external_args, uid, false, NOW, &[]).0.is_ok());

    let expect_fail = |args: &[String], euid: u32, needle: &str| {
        let (result, out, _) = run_cli(args, euid, false, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))));
        let rendered = format!("{result:?}");
        assert!(rendered.contains(needle), "{rendered:?} missing {needle}");
        assert!(!rendered.contains(state_text));
        assert!(out.contains("runtime: local-trusted"));
    };
    // State directory permissions 0700.
    fs::set_permissions(&state, Permissions::from_mode(0o755)).unwrap();
    expect_fail(&args, uid, "0700");
    fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
    // DB, admin.key, backup and token files 0600.
    for (path, needle) in [
        (&db, "database"),
        (&key, "admin.key"),
        (&backup, "backup file"),
        (&token_inside, "token/state file"),
    ] {
        fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
        expect_fail(&args, uid, needle);
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }
    // Explicit token file checks: loose, symlink, hardlink, missing.
    fs::set_permissions(&external_token, Permissions::from_mode(0o644)).unwrap();
    expect_fail(&external_args, uid, "token file");
    fs::set_permissions(&external_token, Permissions::from_mode(0o600)).unwrap();
    let external_link = dir.path.join("external-link.token");
    std::os::unix::fs::symlink(&external_token, &external_link).unwrap();
    let link_args = strings(&[
        "doctor",
        "--state-dir",
        state_text,
        "--token-file",
        external_link.to_str().unwrap(),
    ]);
    expect_fail(&link_args, uid, "symlink");
    let external_hard = dir.path.join("external-hard.token");
    fs::hard_link(&external_token, &external_hard).unwrap();
    let hard_args = strings(&[
        "doctor",
        "--state-dir",
        state_text,
        "--token-file",
        external_hard.to_str().unwrap(),
    ]);
    expect_fail(&hard_args, uid, "hard linked");
    fs::remove_file(&external_hard).unwrap();
    let missing_token = dir.path.join("missing-external.token");
    let missing_args = strings(&[
        "doctor",
        "--state-dir",
        state_text,
        "--token-file",
        missing_token.to_str().unwrap(),
    ]);
    expect_fail(&missing_args, uid, "unavailable");
    // Backups directory permissions must be 0700.
    fs::set_permissions(&backups, Permissions::from_mode(0o755)).unwrap();
    expect_fail(&args, uid, "backups directory");
    fs::set_permissions(&backups, Permissions::from_mode(0o700)).unwrap();
    // A hard-linked state file is rejected.
    let state_hardlink = dir.path.join("state-token-hardlink");
    fs::hard_link(&token_inside, &state_hardlink).unwrap();
    expect_fail(&args, uid, "hard linked");
    fs::remove_file(&state_hardlink).unwrap();
    assert!(run_cli(&args, uid, false, NOW, &[]).0.is_ok());
    // Owner mismatch and root refusal; root produces no output and no side effect.
    expect_fail(&args, uid.wrapping_add(1), "owner mismatch");
    let root_state = dir.state("doctor-root-missing");
    let root_args = strings(&["doctor", "--state-dir", root_state.to_str().unwrap()]);
    let (root_result, root_out, prompts) = run_cli(&root_args, 0, false, NOW, &[]);
    assert!(format!("{root_result:?}").contains("root"));
    assert!(root_out.is_empty());
    assert!(prompts.is_empty());
    assert!(!root_state.exists());
    // Symlink state directory and missing state directory are rejected.
    let link_state = dir.path.join("state-link");
    std::os::unix::fs::symlink(&state, &link_state).unwrap();
    let link_state_args = strings(&["doctor", "--state-dir", link_state.to_str().unwrap()]);
    let (result, _, _) = run_cli(&link_state_args, uid, false, NOW, &[]);
    assert!(format!("{result:?}").contains("symlink"));
    let missing_state = dir.path.join("state-missing");
    let missing_state_args = strings(&["doctor", "--state-dir", missing_state.to_str().unwrap()]);
    let (result, _, _) = run_cli(&missing_state_args, uid, false, NOW, &[]);
    assert!(format!("{result:?}").contains("does not exist"));
}

#[test]
fn bootstrap_and_recover_handle_i64_extreme_timestamps_without_panic() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let state = dir.state("state-extreme");
    let state_text = state.to_str().unwrap();
    let args = strings(&[
        "bootstrap",
        "--state-dir",
        state_text,
        "--username",
        "admin",
    ]);
    let (result, _, _) = run_cli(
        &args,
        uid,
        true,
        i64::MAX,
        &["extreme-password-123", "extreme-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
    let recover_args = strings(&["recover", "--state-dir", state_text, "--username", "admin"]);
    let (result, _, _) = run_cli(
        &recover_args,
        uid,
        true,
        i64::MIN,
        &["extreme-password-456", "extreme-password-456"],
    );
    assert!(result.is_ok(), "{result:?}");
    let store = Store::open(StoreConfig::new(&state), i64::MAX).unwrap();
    let view = store.read_view().unwrap();
    let admin = view.user_by_id("admin").unwrap().unwrap();
    assert!(verify_password("extreme-password-456", admin.password_hash()).unwrap());
    assert_eq!(admin.created_at, i64::MAX);
}

#[test]
fn root_is_refused_for_every_offline_command_without_side_effects() {
    let dir = TestDir::new();
    let state = dir.state("root-state");
    let token_file = dir.path.join("root.token");
    let state_text = state.to_str().unwrap();
    let token_path = token_file.to_str().unwrap();
    let commands = vec![
        strings(&[
            "bootstrap",
            "--state-dir",
            state_text,
            "--username",
            "admin",
        ]),
        strings(&["recover", "--state-dir", state_text, "--username", "admin"]),
        strings(&["doctor", "--state-dir", state_text]),
        strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "x",
            "--token-file",
            token_path,
        ]),
        strings(&[
            "token",
            "list",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
        ]),
        strings(&[
            "token",
            "revoke",
            "--state-dir",
            state_text,
            "--token-id",
            "tok_x",
        ]),
        strings(&[
            "token",
            "revoke-all",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
        ]),
    ];
    for args in commands {
        let (result, out, prompts) = run_cli(
            &args,
            0,
            true,
            NOW,
            &["admin-password-123", "admin-password-123"],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{args:?}");
        assert!(format!("{result:?}").contains("root"));
        assert!(out.is_empty(), "{args:?}");
        assert!(prompts.is_empty(), "{args:?}");
        assert!(!state.exists());
        assert!(!token_file.exists());
    }
}

#[test]
fn token_list_escapes_control_characters_and_cannot_inject_lines() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let token_file = dir.path.join("escaped.token");
    let fake_token_line = format!("patrol_pat_{}", "a".repeat(64));
    let label = format!(
        "evil\n{fake_token_line}\x1b[2J\t\r\u{9b}31m\x01\x7f\u{2028}\\ \"quoted\" --dash café 😀"
    );
    let create_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        &label,
        "--token-file",
        token_file.to_str().unwrap(),
    ]);
    let (result, create_out, _) = run_cli(&create_args, uid, false, NOW, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(!create_out.contains(&fake_token_line));
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&list_args, uid, false, NOW + 1, &[]);
    assert!(result.is_ok(), "{result:?}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "label must not create extra lines: {out:?}");
    assert!(lines[0].starts_with("token-id=tok_"), "{:?}", lines[0]);
    assert!(!out.lines().any(|line| line.starts_with("patrol_pat_")));
    assert!(
        out.chars()
            .all(|ch| ch == '\n' || (!ch.is_control() && ch != '\u{2028}' && ch != '\u{2029}')),
        "raw control/line separator in output: {out:?}"
    );
    assert!(
        out.bytes()
            .all(|byte| byte == b'\n' || (byte >= 0x20 && byte != 0x7f)),
        "raw control byte in output: {out:?}"
    );
    for escaped in [
        "\\n",
        "\\t",
        "\\r",
        "\\u{1b}",
        "\\u{9b}",
        "\\u{1}",
        "\\u{7f}",
        "\\u{2028}",
        "\\\\",
    ] {
        assert!(
            out.contains(escaped),
            "missing visible escape {escaped} in {out:?}"
        );
    }
    assert!(out.contains("patrol_pat_"));
    assert!(out.contains("\"quoted\""));
    assert!(out.contains("--dash"));
    assert!(out.contains("café"));
    assert!(out.contains("😀"));
    assert!(out.contains(" | label=evil\\n"));
    // A label that is exactly a token-looking line still appears as an escaped/structured field,
    // never as its own token line.
    let token_file2 = dir.path.join("escaped2.token");
    let create_args2 = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        &fake_token_line,
        "--token-file",
        token_file2.to_str().unwrap(),
    ]);
    assert!(run_cli(&create_args2, uid, false, NOW + 2, &[]).0.is_ok());
    let (result, out2, _) = run_cli(&list_args, uid, false, NOW + 3, &[]);
    assert!(result.is_ok());
    assert_eq!(out2.lines().count(), 2);
    assert!(!out2.lines().any(|line| line.starts_with("patrol_pat_")));
    assert!(out2
        .lines()
        .all(|line| line.starts_with("token-id=tok_") && line.contains(" | label=")));
}

#[test]
fn non_bootstrap_commands_never_create_state_directories_or_files() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let token_file = dir.path.join("never-created.token");
    let build_commands = |state: &Path| -> Vec<Vec<String>> {
        let state_text = state.to_str().unwrap();
        let token_text = token_file.to_str().unwrap();
        vec![
            strings(&[
                "token",
                "list",
                "--state-dir",
                state_text,
                "--user-id",
                "admin",
            ]),
            strings(&[
                "token",
                "create",
                "--state-dir",
                state_text,
                "--user-id",
                "admin",
                "--label",
                "x",
                "--token-file",
                token_text,
            ]),
            strings(&[
                "token",
                "revoke",
                "--state-dir",
                state_text,
                "--token-id",
                "tok_x",
            ]),
            strings(&[
                "token",
                "revoke-all",
                "--state-dir",
                state_text,
                "--user-id",
                "admin",
            ]),
            strings(&["recover", "--state-dir", state_text, "--username", "admin"]),
            strings(&["doctor", "--state-dir", state_text]),
        ]
    };
    // Completely missing state-dir (typo): all fail without creating anything.
    let missing = dir.state("typo-missing");
    for args in build_commands(&missing) {
        let (result, out, prompts) = run_cli(&args, uid, true, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{args:?}");
        assert!(
            format!("{result:?}").contains("does not exist"),
            "{result:?}"
        );
        assert!(!missing.exists(), "{args:?}");
        assert!(!token_file.exists(), "{args:?}");
        assert!(prompts.is_empty(), "{args:?}");
        if args[0] != "doctor" {
            assert!(out.is_empty(), "{args:?}");
        }
    }
    // Existing empty typo directory (no database): all fail and leave the directory empty.
    let empty = dir.state("typo-empty");
    DirBuilder::new().mode(0o700).create(&empty).unwrap();
    for args in build_commands(&empty) {
        let (result, _, prompts) = run_cli(&args, uid, true, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{args:?}");
        assert!(format!("{result:?}").contains("missing"), "{result:?}");
        let entries: Vec<_> = fs::read_dir(&empty).unwrap().collect();
        assert!(entries.is_empty(), "{args:?} created files");
        assert!(!token_file.exists(), "{args:?}");
        assert!(prompts.is_empty(), "{args:?}");
    }
    // Existing state dir with invalid DB (not SQLite): no sidecars or writes are created.
    let invalid = dir.state("typo-invalid");
    DirBuilder::new().mode(0o700).create(&invalid).unwrap();
    let invalid_db = invalid.join("patrol.db");
    let invalid_lock = invalid.join("patrol.lock");
    let invalid_db_bytes = b"definitely not a sqlite database";
    write_mode(&invalid_db, 0o600, invalid_db_bytes);
    write_mode(&invalid_lock, 0o600, b"");
    for args in build_commands(&invalid) {
        if args[0] == "doctor" {
            // Doctor validates permissions but does not open/modify the database.
            continue;
        }
        let (result, out, prompts) = run_cli(&args, uid, true, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{args:?}");
        assert!(
            format!("{result:?}").contains("valid Patrol database"),
            "{result:?}"
        );
        assert!(out.is_empty(), "{args:?}");
        assert!(prompts.is_empty(), "{args:?}");
        assert_eq!(fs::read(&invalid_db).unwrap(), invalid_db_bytes);
        assert_eq!(fs::read(&invalid_lock).unwrap(), b"");
        let names: Vec<String> = fs::read_dir(&invalid)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 2, "{args:?} created extra files: {names:?}");
        assert!(!token_file.exists());
    }
    // Bootstrap still creates the missing state dir, database and lock as needed.
    let fresh = dir.state("fresh-bootstrap");
    let (uid, _) = bootstrap_admin(&dir, &fresh);
    assert!(fresh.join("patrol.db").is_file());
    assert!(fresh.join("patrol.lock").is_file());
    // Doctor on a typo state dir with invalid/missing DB fails without creating files.
    let doctor_state = dir.state("doctor-db-missing");
    DirBuilder::new().mode(0o700).create(&doctor_state).unwrap();
    let doctor_args = strings(&["doctor", "--state-dir", doctor_state.to_str().unwrap()]);
    let (result, out, _) = run_cli(&doctor_args, uid, false, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    assert!(format!("{result:?}").contains("database file is missing"));
    assert!(out.contains("runtime: local-trusted"));
    assert!(fs::read_dir(&doctor_state).unwrap().next().is_none());
}

#[test]
fn token_file_name_rules_scope_to_state_dir_and_final_basename() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let create_for = |target: &Path| -> (Result<(), CliError>, String) {
        let args = strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "scope",
            "--token-file",
            target.to_str().unwrap(),
        ]);
        let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
        (result, out)
    };
    // External parent directory named Backups (analogous to /Volumes/Backups/pat) is allowed.
    let volumes = dir.path.join("Volumes");
    let external_backups = volumes.join("Backups");
    DirBuilder::new().mode(0o700).create(&volumes).unwrap();
    DirBuilder::new()
        .mode(0o700)
        .create(&external_backups)
        .unwrap();
    let external_target = external_backups.join("pat");
    let (result, out) = create_for(&external_target);
    assert!(result.is_ok(), "{result:?}");
    assert!(is_valid_pat(out.lines().nth(2).expect("raw token")));
    assert_eq!(
        fs::symlink_metadata(&external_target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // Non-ASCII file names outside the state dir remain allowed.
    let external_unicode = dir.path.join("café.token");
    assert!(create_for(&external_unicode).0.is_ok());
    // Reserved final basenames are refused anywhere, even outside the state dir.
    for name in [
        "patrol.db-journal",
        "PATROL.DB-JOURNAL",
        "Backups",
        "admin.key",
    ] {
        let target = external_backups.join(name);
        let (result, out) = create_for(&target);
        assert!(matches!(result, Err(CliError::Failed(_))), "{name}");
        assert!(format!("{result:?}").contains("reserved"), "{result:?}");
        assert!(out.is_empty());
        if name != "Backups" {
            assert!(!target.exists(), "{name}");
        }
    }
    // Files inside the state dir require ASCII non-control names; macOS casefold U+017F is refused.
    for invalid_inside in [
        "backup\u{017f}".to_string(),
        "Backup\u{017f}".to_string(),
        "café.token".to_string(),
        "bad\u{1b}.token".to_string(),
        "new\nline".to_string(),
    ] {
        let target = state.join(&invalid_inside);
        let (result, out) = create_for(&target);
        assert!(
            matches!(result, Err(CliError::Failed(_))),
            "{invalid_inside:?}"
        );
        assert!(
            format!("{result:?}").contains("ASCII"),
            "{invalid_inside:?}: {result:?}"
        );
        assert!(out.is_empty());
        assert!(!target.exists(), "{invalid_inside:?} must not be created");
    }
    // Reserved internal components are refused and state remains healthy (list + doctor).
    let internal_reserved = state.join("patrol.db-journal");
    assert!(matches!(
        create_for(&internal_reserved).0,
        Err(CliError::Failed(_))
    ));
    assert!(!internal_reserved.exists());
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&list_args, uid, false, NOW + 1, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(out.lines().count(), 2);
    let doctor_args = strings(&["doctor", "--state-dir", state_text]);
    assert!(run_cli(&doctor_args, uid, false, NOW, &[]).0.is_ok());
}

#[test]
fn token_list_escapes_pipe_and_all_bidi_controls_visibly() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    let token_file = dir.path.join("bidi.token");
    let bidi =
        "\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
    let label = format!("left|right{bidi}end");
    let create_args = strings(&[
        "token",
        "create",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
        "--label",
        &label,
        "--token-file",
        token_file.to_str().unwrap(),
    ]);
    let (result, _, _) = run_cli(&create_args, uid, false, NOW, &[]);
    assert!(result.is_ok(), "{result:?}");
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    let (result, out, _) = run_cli(&list_args, uid, false, NOW + 1, &[]);
    assert!(result.is_ok(), "{result:?}");
    // Pipe must be escaped so the five structured fields keep exactly four separators.
    assert!(out.contains("left\\|right"), "pipe not escaped: {out:?}");
    assert_eq!(out.matches(" | ").count(), 4, "{out:?}");
    for escaped in [
        "\\u{200e}",
        "\\u{200f}",
        "\\u{202a}",
        "\\u{202b}",
        "\\u{202c}",
        "\\u{202d}",
        "\\u{202e}",
        "\\u{2066}",
        "\\u{2067}",
        "\\u{2068}",
        "\\u{2069}",
    ] {
        assert!(out.contains(escaped), "missing {escaped} in {out:?}");
    }
    for raw in [
        '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
        '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ] {
        assert!(!out.contains(raw), "raw bidi {raw:?} leaked in {out:?}");
    }
    // The escaped label has no raw pipe inside the label field.
    let label_field = out
        .lines()
        .next()
        .unwrap()
        .split(" | ")
        .find(|part| part.starts_with("label="))
        .unwrap();
    assert!(
        !label_field.replace("\\|", "").contains('|'),
        "{label_field:?}"
    );
}

#[test]
fn token_file_rejects_lowercase_internal_reserved_components_without_side_effects() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    for target in [
        state.join("S").join("BACKUPS").join("x"),
        state.join("s").join("backups").join("x"),
        state.join("Parent").join("Admin.Key").join("x"),
    ] {
        let args = strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "case-components",
            "--token-file",
            target.to_str().unwrap(),
        ]);
        let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{target:?}");
        assert!(format!("{result:?}").contains("reserved"), "{result:?}");
        assert!(out.is_empty());
    }
    assert!(!state.join("S").exists());
    assert!(!state.join("s").exists());
    assert!(!state.join("Parent").exists());
    // State stays healthy after the refused destinations.
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    assert!(run_cli(&list_args, uid, false, NOW + 1, &[]).0.is_ok());
    let doctor_args = strings(&["doctor", "--state-dir", state_text]);
    assert!(run_cli(&doctor_args, uid, false, NOW + 2, &[]).0.is_ok());
}

#[test]
fn doctor_points_out_missing_patrol_lock_without_creating_it() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let state = dir.state("copied-state");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    write_mode(&state.join("patrol.db"), 0o600, b"copied-db");
    write_mode(&state.join("admin.key"), 0o600, b"copied-key");
    let before: Vec<String> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    let args = strings(&["doctor", "--state-dir", state.to_str().unwrap()]);
    let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
    assert!(matches!(result, Err(CliError::Failed(_))));
    let rendered = format!("{result:?}");
    assert!(rendered.contains("patrol.lock"), "{rendered}");
    assert!(rendered.contains("missing"), "{rendered}");
    assert!(out.contains("runtime: local-trusted"));
    assert!(!state.join("patrol.lock").exists());
    let after: Vec<String> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(before.len(), after.len());
    assert_eq!(after.len(), 2);
}

#[test]
fn token_file_rejects_fake_effects_reserved_name_and_component() {
    let dir = TestDir::new();
    let state = dir.state("state");
    let (uid, _) = bootstrap_admin(&dir, &state);
    let state_text = state.to_str().unwrap();
    for target in [
        state.join("fake-effects"),
        state.join("S").join("FAKE-EFFECTS").join("x"),
        dir.path.join("FAKE-EFFECTS"),
    ] {
        let args = strings(&[
            "token",
            "create",
            "--state-dir",
            state_text,
            "--user-id",
            "admin",
            "--label",
            "fake-effects-reserved",
            "--token-file",
            target.to_str().unwrap(),
        ]);
        let (result, out, _) = run_cli(&args, uid, false, NOW, &[]);
        assert!(matches!(result, Err(CliError::Failed(_))), "{target:?}");
        assert!(
            format!("{result:?}").contains("reserved"),
            "{target:?}: {result:?}"
        );
        assert!(out.is_empty());
        assert!(!target.exists());
    }
    let list_args = strings(&[
        "token",
        "list",
        "--state-dir",
        state_text,
        "--user-id",
        "admin",
    ]);
    assert!(run_cli(&list_args, uid, false, NOW + 1, &[]).0.is_ok());
    let doctor_args = strings(&["doctor", "--state-dir", state_text]);
    assert!(run_cli(&doctor_args, uid, false, NOW + 2, &[]).0.is_ok());
}

#[test]
fn doctor_reports_schema_version_and_stream_epoch_without_secret_or_path() {
    let dir = TestDir::new();
    let uid = dir.uid();
    let state = dir.state("doctor-v2");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let epoch = {
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let epoch = store.read_view().unwrap().stream_epoch().unwrap();
        epoch
    };
    let args = strings(&["doctor", "--state-dir", state.to_str().unwrap()]);
    let (result, out, prompts) = run_cli(&args, uid, false, NOW, &[]);
    assert!(result.is_ok(), "{result:?}");
    assert!(prompts.is_empty());
    assert!(out.contains("schema: v2\n"), "{out}");
    let expected_epoch: String = epoch.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(
        out.contains(&format!("stream_epoch: {expected_epoch}\n")),
        "{out}"
    );
    let state_text = state.to_str().unwrap();
    assert!(!out.contains(state_text));
    assert!(!out.contains("patrol.db"));
}
