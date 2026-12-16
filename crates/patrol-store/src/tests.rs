//! Store runtime, migration, backup/restore, security and schema coverage tests.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use patrol_kernel::{CardState, ExecState, Stage, CARD_STATES};
use rusqlite::{params, Connection, OpenFlags};

use crate::error::map_sqlite;
use crate::migrations::{self, Migration, EMBEDDED_MIGRATIONS, INITIAL_SQL};
use crate::security::{
    create_owner_probe, BACKUPS_DIRNAME, DB_FILENAME, LOCK_FILENAME, OWNER_PROBE_PREFIX,
    SHM_FILENAME, WAL_FILENAME,
};
use crate::{
    restore_backup, Store, StoreConfig, StoreError, MAX_ARTIFACT_BYTES, MAX_AUDIT_REASON_BYTES,
};

const NOW: i64 = 1_700_000_000_000;
const LATER: i64 = 1_700_000_100_000;
const INITIAL_CHECKSUM: &str = "7001f9a4c9bfeeb18b42852f5ea4908be1799585930726fb92a8d74814a86ff2";

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new() -> Self {
        loop {
            let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "patrol-store-test-{}-{}",
                std::process::id(),
                counter
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self { path },
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create test dir: {error}"),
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

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("metadata {}: {error}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn uid_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("metadata {}: {error}", path.display()))
        .uid()
}

fn open_store(path: &Path) -> Store {
    Store::open(StoreConfig::new(path), NOW).expect("open store")
}

fn writer<T, F>(store: &Store, task: F) -> Result<T, StoreError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
{
    store.run_writer(task)
}

fn exec_sql(store: &Store, sql: &str) -> Result<(), StoreError> {
    let sql = sql.to_string();
    writer(store, move |conn| {
        conn.execute_batch(&sql).map_err(map_sqlite)
    })
}

fn query_i64(store: &Store, sql: &str) -> Result<i64, StoreError> {
    let sql = sql.to_string();
    writer(store, move |conn| {
        conn.query_row(&sql, [], |row| row.get(0))
            .map_err(map_sqlite)
    })
}

fn query_string(store: &Store, sql: &str) -> Result<String, StoreError> {
    let sql = sql.to_string();
    writer(store, move |conn| {
        conn.query_row(&sql, [], |row| row.get(0))
            .map_err(map_sqlite)
    })
}

fn assert_constraint<T: std::fmt::Debug>(result: Result<T, StoreError>, label: &str) {
    match result {
        Err(StoreError::Constraint(_)) => {}
        other => panic!("{label}: expected Constraint, got {other:?}"),
    }
}

struct CardInsert<'a> {
    id: &'a str,
    repo: &'a str,
    key: &'a str,
    parent_id: Option<&'a str>,
    kind: &'a str,
    title: &'a str,
    state: &'a str,
    stage: Option<&'a str>,
    attempt: Option<i64>,
    workflow: Option<&'a str>,
    version: i64,
    payload: &'a str,
    created_by: &'a str,
    created_at: i64,
    updated_at: i64,
}

impl<'a> CardInsert<'a> {
    fn root(id: &'a str, repo: &'a str, key: &'a str, kind: &'a str) -> Self {
        Self {
            id,
            repo,
            key,
            parent_id: None,
            kind,
            title: "Card",
            state: "backlog",
            stage: None,
            attempt: None,
            workflow: None,
            version: 1,
            payload: "{}",
            created_by: "system",
            created_at: NOW,
            updated_at: NOW,
        }
    }

    fn child(id: &'a str, repo: &'a str, key: &'a str, parent_id: &'a str) -> Self {
        Self {
            id,
            repo,
            key,
            parent_id: Some(parent_id),
            kind: "card",
            title: "Child",
            state: "backlog",
            stage: None,
            attempt: None,
            workflow: None,
            version: 1,
            payload: "{}",
            created_by: "system",
            created_at: NOW,
            updated_at: NOW,
        }
    }
}

fn insert_card(store: &Store, card: CardInsert<'_>) -> Result<(), StoreError> {
    let id = card.id.to_string();
    let repo = card.repo.to_string();
    let key = card.key.to_string();
    let parent_id = card.parent_id.map(str::to_string);
    let kind = card.kind.to_string();
    let title = card.title.to_string();
    let state = card.state.to_string();
    let stage = card.stage.map(str::to_string);
    let attempt = card.attempt;
    let workflow = card.workflow.map(str::to_string);
    let version = card.version;
    let payload = card.payload.to_string();
    let created_by = card.created_by.to_string();
    let created_at = card.created_at;
    let updated_at = card.updated_at;
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![
                id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version,
                payload, created_by, created_at, updated_at
            ],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
fn insert_execution(
    store: &Store,
    id: &str,
    card_id: &str,
    stage: &str,
    attempt: i64,
    slot: &str,
    state: &str,
    dispatch_key: &str,
) -> Result<(), StoreError> {
    let id = id.to_string();
    let card_id = card_id.to_string();
    let stage = stage.to_string();
    let slot = slot.to_string();
    let state = state.to_string();
    let dispatch_key = dispatch_key.to_string();
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES (?1,?2,?3,?4,'h','m',?5,0,NULL,NULL,?6,?7,?8,?8)",
            params![
                id, card_id, stage, slot, attempt, state, dispatch_key, NOW
            ],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

fn insert_user(
    store: &Store,
    id: &str,
    username: &str,
    password_hash: &str,
    role: &str,
) -> Result<(), StoreError> {
    let id = id.to_string();
    let username = username.to_string();
    let password_hash = password_hash.to_string();
    let role = role.to_string();
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, disabled_at, created_at) VALUES (?1,?2,?3,?4,NULL,?5)",
            params![id, username, password_hash, role, NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

fn insert_session(
    store: &Store,
    id: &str,
    hash: &str,
    user_id: &str,
    revoked_at: Option<i64>,
) -> Result<(), StoreError> {
    let id = id.to_string();
    let hash = hash.to_string();
    let user_id = user_id.to_string();
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO sessions (id, session_hash, user_id, created_at, last_seen_at, expires_at, revoked_at) VALUES (?1,?2,?3,?4,NULL,?5,?6)",
            params![id, hash, user_id, NOW, LATER, revoked_at],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

fn insert_token(
    store: &Store,
    id: &str,
    hash: &str,
    user_id: &str,
    revoked_at: Option<i64>,
) -> Result<(), StoreError> {
    let id = id.to_string();
    let hash = hash.to_string();
    let user_id = user_id.to_string();
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO tokens (id, token_hash, user_id, label, created_at, expires_at, revoked_at, last_used_at) VALUES (?1,?2,?3,'cli',?4,NULL,?5,NULL)",
            params![id, hash, user_id, NOW, revoked_at],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

fn insert_artifact(
    store: &Store,
    id: &str,
    card_id: &str,
    digest: &str,
    size: i64,
    content: Vec<u8>,
) -> Result<(), StoreError> {
    let id = id.to_string();
    let card_id = card_id.to_string();
    let digest = digest.to_string();
    writer(store, move |conn| {
        conn.execute(
            "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES (?1,NULL,?2,'report',?3,?3,?4,?5,'{}',?6)",
            params![id, card_id, digest, size, content, NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
}

fn table_names(store: &Store) -> Vec<String> {
    writer(store, |conn| {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(map_sqlite)?;
        let mut names = Vec::new();
        for row in rows {
            names.push(row.map_err(map_sqlite)?);
        }
        Ok(names)
    })
    .expect("table names")
}

fn schema_sql(store: &Store, table: &str) -> String {
    let table = table.to_string();
    writer(store, move |conn| {
        conn.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
            params![table],
            |row| row.get(0),
        )
        .map_err(map_sqlite)
    })
    .expect("schema sql")
}

fn count_rows(store: &Store, table: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table}");
    writer(store, move |conn| {
        conn.query_row(&sql, [], |row| row.get(0))
            .map_err(map_sqlite)
    })
    .expect("count rows")
}

fn spawn_child_test(filter: &str, envs: &[(&str, &str)], current_dir: Option<&Path>) -> Command {
    let exe = std::env::current_exe().expect("current test exe");
    let mut command = Command::new(exe);
    command.args(["--exact", "--nocapture", filter]);
    for (key, value) in envs {
        command.env(key, value);
    }
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    command
}

#[test]
fn fresh_open_creates_secure_layout_and_pragmas() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    assert_eq!(store.state_dir(), fs::canonicalize(&state).unwrap());
    assert_eq!(store.database_path(), store.state_dir().join(DB_FILENAME));
    assert_eq!(mode_of(store.state_dir()), 0o700);
    assert_eq!(mode_of(store.database_path()), 0o600);
    assert_eq!(mode_of(&store.state_dir().join(LOCK_FILENAME)), 0o600);
    for sidecar in [WAL_FILENAME, SHM_FILENAME] {
        let path = store.state_dir().join(sidecar);
        assert!(path.exists(), "missing sidecar {}", path.display());
        assert_eq!(mode_of(&path), 0o600);
    }

    assert_eq!(query_string(&store, "PRAGMA journal_mode").unwrap(), "wal");
    assert_eq!(query_i64(&store, "PRAGMA foreign_keys").unwrap(), 1);
    assert_eq!(query_i64(&store, "PRAGMA recursive_triggers").unwrap(), 1);
    assert_eq!(query_i64(&store, "PRAGMA synchronous").unwrap(), 2);
    assert_eq!(query_i64(&store, "PRAGMA busy_timeout").unwrap(), 2000);
    #[cfg(target_os = "macos")]
    assert_eq!(query_i64(&store, "PRAGMA fullfsync").unwrap(), 1);

    let applied_at = query_i64(
        &store,
        "SELECT applied_at FROM schema_migrations WHERE version=1",
    )
    .unwrap();
    assert_eq!(applied_at, NOW);
    let checksum = query_string(
        &store,
        "SELECT checksum FROM schema_migrations WHERE version=1",
    )
    .unwrap();
    assert_eq!(checksum, INITIAL_CHECKSUM);
    assert_eq!(migrations::checksum(INITIAL_SQL), INITIAL_CHECKSUM);
    assert_eq!(EMBEDDED_MIGRATIONS.len(), 1);
    assert!(query_i64(&store, "SELECT count(*) FROM schema_migrations").unwrap() == 1);

    drop(store);
    assert_eq!(mode_of(&state.join(DB_FILENAME)), 0o600);
    assert_eq!(mode_of(&state.join(LOCK_FILENAME)), 0o600);
    let lock_meta = fs::metadata(state.join(LOCK_FILENAME)).unwrap();
    assert_eq!(lock_meta.nlink(), 1);
}

#[test]
fn reopen_is_idempotent_and_does_not_reapply_or_backup() {
    let temp = TestDir::new();
    let state = temp.state_path();
    {
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        insert_card(&store, CardInsert::root("c1", "repo", "R1", "wave")).unwrap();
    }
    assert!(!state.join(BACKUPS_DIRNAME).exists());
    {
        let store = Store::open(StoreConfig::new(&state), LATER).unwrap();
        assert_eq!(count_rows(&store, "cards"), 1);
        assert_eq!(
            query_i64(
                &store,
                "SELECT applied_at FROM schema_migrations WHERE version=1"
            )
            .unwrap(),
            NOW
        );
        assert_eq!(
            query_i64(&store, "SELECT count(*) FROM schema_migrations").unwrap(),
            1
        );
    }
    assert!(!state.join(BACKUPS_DIRNAME).exists());
}

#[test]
fn second_open_same_process_is_locked_until_drop() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    let lock_path = state.join(LOCK_FILENAME);
    let inode_before = fs::metadata(&lock_path).unwrap().ino();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), LATER),
        Err(StoreError::Locked)
    ));
    assert!(lock_path.exists());
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode_before);
    drop(store);
    assert!(lock_path.exists(), "lock file must never be removed");
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode_before);
    let reopened = open_store(&state);
    drop(reopened);
}

#[test]
fn child_lock_holder_process() {
    if std::env::var("PATROL_STORE_CHILD_MODE").as_deref() != Ok("holder") {
        return;
    }
    let dir = PathBuf::from(std::env::var("PATROL_STORE_CHILD_DIR").unwrap());
    let store = Store::open(StoreConfig::new(dir), NOW).expect("child store open");
    println!("PATROL_CHILD_READY");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    drop(store);
    println!("PATROL_CHILD_DONE");
    std::io::stdout().flush().unwrap();
}

#[test]
fn second_process_writer_is_locked_via_current_exe_pipe() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let state_string = state.to_str().unwrap().to_string();
    let mut child = spawn_child_test(
        "tests::child_lock_holder_process",
        &[
            ("PATROL_STORE_CHILD_MODE", "holder"),
            ("PATROL_STORE_CHILD_DIR", &state_string),
        ],
        None,
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .expect("spawn child");
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.contains("PATROL_CHILD_READY") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "child did not signal PATROL_CHILD_READY");
    assert!(matches!(
        Store::open(StoreConfig::new(&state), LATER),
        Err(StoreError::Locked)
    ));
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "lock holder child failed: {status:?}");
    let store = open_store(&state);
    drop(store);
}

#[test]
fn child_kill_tx_process() {
    if std::env::var("PATROL_STORE_CHILD_MODE").as_deref() != Ok("kill_tx") {
        return;
    }
    let dir = PathBuf::from(std::env::var("PATROL_STORE_CHILD_DIR").unwrap());
    let store = Store::open(StoreConfig::new(dir), NOW).expect("child store open");
    let _ = store.run_writer(|conn| -> Result<(), StoreError> {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('partial','repo','R9',NULL,'wave','Partial','backlog',NULL,NULL,NULL,1,'{}','system',?1,?1)",
            params![NOW],
        )
        .map_err(map_sqlite)?;
        println!("PATROL_TX_READY");
        std::io::stdout().flush().unwrap();
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        conn.execute_batch("COMMIT").map_err(map_sqlite)?;
        Ok(())
    });
}

#[test]
fn kill9_child_mid_transaction_recovers_without_partial_effect() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let state_string = state.to_str().unwrap().to_string();
    let mut child = spawn_child_test(
        "tests::child_kill_tx_process",
        &[
            ("PATROL_STORE_CHILD_MODE", "kill_tx"),
            ("PATROL_STORE_CHILD_DIR", &state_string),
        ],
        None,
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .expect("spawn tx child");
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.contains("PATROL_TX_READY") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "child did not signal PATROL_TX_READY");
    child.kill().expect("SIGKILL child");
    let status = child.wait().unwrap();
    #[cfg(unix)]
    assert!(!status.success());

    let store = open_store(&state);
    assert_eq!(
        count_rows(&store, "cards"),
        0,
        "uncommitted card must roll back"
    );
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM schema_migrations").unwrap(),
        1
    );
    insert_card(&store, CardInsert::root("committed", "repo", "R1", "wave")).unwrap();
    assert_eq!(count_rows(&store, "cards"), 1);
}

#[test]
fn child_open_umask_verify() {
    if std::env::var("PATROL_STORE_CHILD_MODE").as_deref() != Ok("umask") {
        return;
    }
    let dir = PathBuf::from(std::env::var("PATROL_STORE_CHILD_DIR").unwrap());
    let store = Store::open(StoreConfig::new(dir), NOW).expect("open under umask 022");
    insert_card(&store, CardInsert::root("umask", "repo", "R1", "wave")).unwrap();
    assert_eq!(mode_of(store.state_dir()), 0o700);
    assert_eq!(mode_of(store.database_path()), 0o600);
    assert_eq!(mode_of(&store.state_dir().join(LOCK_FILENAME)), 0o600);
    assert_eq!(mode_of(&store.state_dir().join(WAL_FILENAME)), 0o600);
    assert_eq!(mode_of(&store.state_dir().join(SHM_FILENAME)), 0o600);
}

#[test]
fn fresh_layout_is_private_under_umask_022_child_process() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let state_string = state.to_str().unwrap().to_string();
    let exe = std::env::current_exe().unwrap();
    let output = Command::new("sh")
        .arg("-c")
        .arg("umask 022; exec \"$0\" --exact --nocapture \"$1\"")
        .arg(&exe)
        .arg("tests::child_open_umask_verify")
        .env("PATROL_STORE_CHILD_MODE", "umask")
        .env("PATROL_STORE_CHILD_DIR", &state_string)
        .output()
        .expect("spawn umask child");
    assert!(
        output.status.success(),
        "umask child failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(mode_of(&state), 0o700);
    assert_eq!(mode_of(&state.join(DB_FILENAME)), 0o600);
    assert_eq!(mode_of(&state.join(LOCK_FILENAME)), 0o600);
}

#[test]
fn child_relative_state_dir_process() {
    if std::env::var("PATROL_STORE_CHILD_MODE").as_deref() != Ok("relative") {
        return;
    }
    let store = Store::open(StoreConfig::new("relative-state"), NOW).expect("relative open");
    assert!(store.state_dir().is_absolute());
    assert_eq!(mode_of(store.state_dir()), 0o700);
    assert!(store.state_dir().ends_with("relative-state"));
    println!("PATROL_RELATIVE_READY");
    std::io::stdout().flush().unwrap();
}

#[test]
fn relative_state_dir_is_canonicalized() {
    let temp = TestDir::new();
    let output = spawn_child_test(
        "tests::child_relative_state_dir_process",
        &[("PATROL_STORE_CHILD_MODE", "relative")],
        Some(temp.path()),
    )
    .output()
    .expect("spawn relative child");
    assert!(
        output.status.success(),
        "relative child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let created = temp.path().join("relative-state");
    assert_eq!(mode_of(&created), 0o700);
    assert_eq!(mode_of(&created.join(DB_FILENAME)), 0o600);
    assert_eq!(mode_of(&created.join(LOCK_FILENAME)), 0o600);
}

#[test]
fn state_dir_validation_refuses_loose_symlink_file_and_wrong_uid() {
    let temp = TestDir::new();
    let loose = temp.path().join("loose");
    DirBuilder::new().mode(0o700).create(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&loose), NOW),
        Err(StoreError::StateDirPermissions { mode: 0o755 })
    ));
    assert_eq!(mode_of(&loose), 0o755, "must not silently chmod loose dir");

    let file_path = temp.path().join("not-a-dir");
    File::create(&file_path).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&file_path), NOW),
        Err(StoreError::StateDirNotDirectory)
    ));

    let valid = temp.path().join("valid");
    DirBuilder::new().mode(0o700).create(&valid).unwrap();
    let link = temp.path().join("state-link");
    std::os::unix::fs::symlink(&valid, &link).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&link), NOW),
        Err(StoreError::StateDirSymlink)
    ));

    let current_uid = uid_of(&valid);
    let mut config = StoreConfig::new(&valid);
    config.expected_uid = Some(current_uid.wrapping_add(1));
    assert!(matches!(
        Store::open(config, NOW),
        Err(StoreError::ExpectedUidMismatch { .. })
    ));
    let mut config = StoreConfig::new(&valid);
    config.expected_uid = Some(current_uid);
    let store = Store::open(config, NOW).expect("matching expected_uid opens");
    drop(store);
}

#[test]
fn managed_file_validation_refuses_loose_symlinks_hardlinks_and_orphan_sidecars() {
    let temp = TestDir::new();
    let state = temp.state_path();
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    // Loose database mode refused without chmod.
    let db_path = state.join(DB_FILENAME);
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&db_path)
        .unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o644 })
    ));
    assert_eq!(mode_of(&db_path), 0o644);
    fs::remove_file(&db_path).unwrap();

    // Loose lockfile mode refused.
    let lock_path = state.join(LOCK_FILENAME);
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&lock_path)
        .unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o644 })
    ));
    assert_eq!(mode_of(&lock_path), 0o644);
    assert!(
        !db_path.exists(),
        "lock is validated before creating the database"
    );
    fs::remove_file(&lock_path).unwrap();

    // Symlink database refused, target untouched.
    let target = temp.path().join("target.db");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target)
        .unwrap();
    drop(file);
    std::os::unix::fs::symlink(&target, &db_path).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&db_path).unwrap();

    // Symlink lockfile refused.
    std::os::unix::fs::symlink(&target, &lock_path).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&lock_path).unwrap();

    // Symlink sidecar refused.
    let wal_path = state.join(WAL_FILENAME);
    std::os::unix::fs::symlink(&target, &wal_path).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&wal_path).unwrap();

    // Orphan sidecar refused.
    File::create(&lock_path).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&lock_path).unwrap();
    let wal_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&wal_path)
        .unwrap();
    drop(wal_file);
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::SidecarWithoutDatabase)
    ));
    fs::remove_file(&wal_path).unwrap();

    // Loose existing sidecar refused even with a valid database.
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("side", "repo", "R1", "wave")).unwrap();
    drop(store);
    let wal_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&wal_path)
        .unwrap();
    drop(wal_file);
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o644 })
    ));
    fs::remove_file(&wal_path).unwrap();
    let shm_path = state.join(SHM_FILENAME);
    let shm_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&shm_path)
        .unwrap();
    drop(shm_file);
    fs::set_permissions(&shm_path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o666 })
    ));
    fs::remove_file(&shm_path).unwrap();

    // Hardlink database and lockfile refused.
    let db_extra = temp.path().join("db-hardlink");
    fs::hard_link(&db_path, &db_extra).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileHardlink { links: 2 })
    ));
    fs::remove_file(&db_extra).unwrap();
    let lock_extra = temp.path().join("lock-hardlink");
    fs::hard_link(&lock_path, &lock_extra).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileHardlink { links: 2 })
    ));
    fs::remove_file(&lock_extra).unwrap();

    // Loose existing DB mode refused even when valid otherwise.
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o640 })
    ));
    assert_eq!(mode_of(&db_path), 0o640);
}

#[test]
fn owner_probe_is_0600_and_stale_probe_leftovers_are_cleaned() {
    let temp = TestDir::new();
    let state = temp.state_path();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let (probe_path, probe_file) = create_owner_probe(&state).expect("probe");
    assert_eq!(mode_of(&probe_path), 0o600);
    assert_eq!(probe_file.metadata().unwrap().uid(), uid_of(&state));
    drop(probe_file);
    fs::remove_file(&probe_path).unwrap();

    let stale = state.join(format!("{OWNER_PROBE_PREFIX}stale-999"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stale)
        .unwrap();
    drop(file);
    let store = open_store(&state);
    assert!(!stale.exists(), "stale owner probe must be cleaned");
    let names: Vec<String> = fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names
        .iter()
        .any(|name| name.starts_with(OWNER_PROBE_PREFIX)));
    drop(store);
}

const CREATE_SCHEMA_MIGRATIONS: &str = "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL) STRICT";

fn setup_raw_v1(conn: &Connection, applied_at: i64) {
    conn.execute_batch(INITIAL_SQL).unwrap();
    conn.execute_batch(CREATE_SCHEMA_MIGRATIONS).unwrap();
    conn.execute(
        "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (1, ?1, ?2)",
        params![INITIAL_CHECKSUM, applied_at],
    )
    .unwrap();
}

fn create_raw_db(path: &Path) -> Connection {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    drop(file);
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap()
}

fn chmod(path: &Path, mode: u32) {
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[test]
fn gitattributes_pins_sql_lf_and_manifest_dependencies_are_exact() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let attributes = fs::read_to_string(repo_root.join(".gitattributes")).expect("gitattributes");
    assert!(attributes
        .lines()
        .any(|line| line.trim() == "*.sql text eol=lf"));
    let manifest = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .expect("store manifest");
    assert!(manifest.contains("hex = \"=0.4.3\""));
    assert!(manifest
        .contains("rusqlite = { version = \"=0.44.0\", features = [\"bundled\", \"backup\"] }"));
    assert!(manifest.contains("sha2 = \"=0.10.9\""));
    assert!(
        manifest.contains("[dev-dependencies]\npatrol-kernel = { path = \"../patrol-kernel\" }")
    );
    for forbidden in ["serde_json", "libc", "fs4", "tokio"] {
        assert!(
            !manifest.contains(forbidden),
            "forbidden dependency {forbidden}"
        );
    }
    let root_manifest = fs::read_to_string(repo_root.join("Cargo.toml")).expect("root manifest");
    assert!(!root_manifest.contains("panic = \"abort\""));
}

#[test]
fn migration_checksum_future_and_gap_are_refused_without_mutation() {
    // Checksum mismatch.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        {
            let store = open_store(&state);
            insert_card(&store, CardInsert::root("c1", "repo", "R1", "wave")).unwrap();
        }
        let db_path = state.join(DB_FILENAME);
        let bad = "0".repeat(64);
        {
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .unwrap();
            conn.execute(
                "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
                params![bad],
            )
            .unwrap();
        }
        chmod(&db_path, 0o600);
        for sidecar in [WAL_FILENAME, SHM_FILENAME] {
            chmod(&state.join(sidecar), 0o600);
        }
        let bytes_before = fs::read(&db_path).unwrap();
        assert!(matches!(
            Store::open(StoreConfig::new(&state), LATER),
            Err(StoreError::MigrationChecksumMismatch { version: 1 })
        ));
        assert_eq!(fs::read(&db_path).unwrap(), bytes_before);
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let stored: String = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, bad);
        let cards: i64 = conn
            .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
            .unwrap();
        assert_eq!(cards, 1);
    }

    // Future version from a test migration file.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        let v1 = Migration {
            version: 1,
            sql: INITIAL_SQL,
        };
        let v2 = Migration {
            version: 2,
            sql: "CREATE TABLE upgrade_marker (id TEXT PRIMARY KEY) STRICT;",
        };
        {
            let store = Store::open_with_migrations(StoreConfig::new(&state), NOW, &[v1, v2])
                .expect("v2 store");
            assert_eq!(
                query_i64(&store, "SELECT count(*) FROM schema_migrations").unwrap(),
                2
            );
        }
        let bytes_before = fs::read(state.join(DB_FILENAME)).unwrap();
        assert!(matches!(
            Store::open(StoreConfig::new(&state), LATER),
            Err(StoreError::MigrationFuture {
                version: 2,
                supported: 1
            })
        ));
        assert_eq!(fs::read(state.join(DB_FILENAME)).unwrap(), bytes_before);
        let store = Store::open(StoreConfig::new(&state), LATER);
        assert!(matches!(store, Err(StoreError::MigrationFuture { .. })));
    }

    // Gap in migration history.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        let db_path = state.join(DB_FILENAME);
        {
            let conn = create_raw_db(&db_path);
            conn.execute_batch(CREATE_SCHEMA_MIGRATIONS).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (1, ?1, ?2)",
                params![INITIAL_CHECKSUM, NOW],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (3, 'v3', ?1)",
                params![NOW],
            )
            .unwrap();
        }
        chmod(&db_path, 0o600);
        let bytes_before = fs::read(&db_path).unwrap();
        let migrations_slice = [
            Migration {
                version: 1,
                sql: INITIAL_SQL,
            },
            Migration {
                version: 2,
                sql: "CREATE TABLE m2 (id TEXT PRIMARY KEY) STRICT;",
            },
            Migration {
                version: 3,
                sql: "CREATE TABLE m3 (id TEXT PRIMARY KEY) STRICT;",
            },
        ];
        assert!(matches!(
            Store::open_with_migrations(StoreConfig::new(&state), LATER, &migrations_slice),
            Err(StoreError::MigrationGap {
                expected: 2,
                found: 3
            })
        ));
        assert_eq!(fs::read(&db_path).unwrap(), bytes_before);
    }
}

#[test]
fn migration_failure_rolls_back_partial_schema_and_preserves_backup() {
    let temp = TestDir::new();
    let state = temp.state_path();
    {
        let store = open_store(&state);
        insert_card(&store, CardInsert::root("keep", "repo", "R1", "wave")).unwrap();
    }
    let v1 = Migration {
        version: 1,
        sql: INITIAL_SQL,
    };
    let bad_v2 = Migration {
        version: 2,
        sql: "CREATE TABLE partial_marker (id TEXT PRIMARY KEY) STRICT; THIS IS NOT SQL;",
    };
    assert!(matches!(
        Store::open_with_migrations(StoreConfig::new(&state), LATER, &[v1, bad_v2]),
        Err(StoreError::MigrationFailed { version: 2, .. })
    ));
    let store = open_store(&state);
    assert_eq!(count_rows(&store, "cards"), 1);
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM schema_migrations").unwrap(),
        1
    );
    assert!(!table_names(&store).contains(&"partial_marker".to_string()));
    assert_eq!(
        query_i64(
            &store,
            "SELECT count(*) FROM sqlite_master WHERE name='partial_marker'"
        )
        .unwrap(),
        0
    );

    let backups = state.join(BACKUPS_DIRNAME);
    let entries: Vec<_> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(mode_of(&entries[0]), 0o600);
    let backup = Connection::open_with_flags(
        &entries[0],
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let backup_cards: i64 = backup
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(backup_cards, 1);
    let backup_version: i64 = backup
        .query_row("SELECT max(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(backup_version, 1);
    let backup_partial: i64 = backup
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='partial_marker'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(backup_partial, 0);
    drop(backup);
    drop(store);
}

#[test]
fn corrupt_database_and_broken_history_return_typed_errors() {
    // Corrupt database bytes.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        let db_path = state.join(DB_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap();
        drop(file);
        fs::write(&db_path, b"this is not a sqlite database").unwrap();
        chmod(&db_path, 0o600);
        assert!(matches!(
            Store::open(StoreConfig::new(&state), NOW),
            Err(StoreError::Corrupt(_) | StoreError::Database(_))
        ));
    }
    // User tables without schema_migrations.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        let db_path = state.join(DB_FILENAME);
        {
            let conn = create_raw_db(&db_path);
            conn.execute_batch("CREATE TABLE orphan (id TEXT PRIMARY KEY) STRICT;")
                .unwrap();
        }
        chmod(&db_path, 0o600);
        assert!(matches!(
            Store::open(StoreConfig::new(&state), NOW),
            Err(StoreError::MigrationHistoryMissing)
        ));
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let orphan: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='orphan'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(orphan, 1);
    }
    // Malformed schema_migrations columns.
    {
        let temp = TestDir::new();
        let state = temp.state_path();
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        let db_path = state.join(DB_FILENAME);
        {
            let conn = create_raw_db(&db_path);
            conn.execute_batch("CREATE TABLE schema_migrations (x TEXT) STRICT;")
                .unwrap();
        }
        chmod(&db_path, 0o600);
        assert!(matches!(
            Store::open(StoreConfig::new(&state), NOW),
            Err(StoreError::MigrationHistoryCorrupt(_))
        ));
    }
}

#[test]
fn automatic_backup_on_upgrade_includes_wal_commit_and_only_runs_on_upgrade() {
    let temp = TestDir::new();
    let state = temp.state_path();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let db_path = state.join(DB_FILENAME);
    let raw = create_raw_db(&db_path);
    raw.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    setup_raw_v1(&raw, NOW);
    raw.execute(
        "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('wal-card','repo','R1',NULL,'wave','WAL card','backlog',NULL,NULL,NULL,1,'{}','system',?1,?1)",
        params![NOW],
    )
    .unwrap();
    let wal_path = state.join(WAL_FILENAME);
    let shm_path = state.join(SHM_FILENAME);
    assert!(wal_path.exists(), "raw WAL commit should create -wal");
    assert!(fs::metadata(&wal_path).unwrap().len() > 0);
    chmod(&db_path, 0o600);
    chmod(&wal_path, 0o600);
    chmod(&shm_path, 0o600);

    let v1 = Migration {
        version: 1,
        sql: INITIAL_SQL,
    };
    let v2 = Migration {
        version: 2,
        sql: "CREATE TABLE upgrade_marker (id TEXT PRIMARY KEY) STRICT;",
    };
    let store =
        Store::open_with_migrations(StoreConfig::new(&state), LATER, &[v1, v2]).expect("upgrade");
    assert_eq!(count_rows(&store, "cards"), 1);
    assert_eq!(
        query_i64(&store, "SELECT max(version) FROM schema_migrations").unwrap(),
        2
    );
    assert_eq!(
        query_i64(
            &store,
            "SELECT applied_at FROM schema_migrations WHERE version=2"
        )
        .unwrap(),
        LATER
    );
    assert!(!table_names(&store).is_empty());
    assert_eq!(
        query_i64(
            &store,
            "SELECT count(*) FROM sqlite_master WHERE name='upgrade_marker'"
        )
        .unwrap(),
        1
    );
    drop(store);
    drop(raw);

    let backups = state.join(BACKUPS_DIRNAME);
    let entries: Vec<_> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "one automatic backup for the upgrade");
    assert_eq!(mode_of(&entries[0]), 0o600);
    let backup = Connection::open_with_flags(
        &entries[0],
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let integrity: String = backup
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let cards: i64 = backup
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(cards, 1, "backup must include the WAL commit");
    let max_version: i64 = backup
        .query_row("SELECT max(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(max_version, 1, "backup is taken before upgrading");
    let marker: i64 = backup
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='upgrade_marker'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(marker, 0);
}

#[test]
fn manual_backup_and_checkpoint_include_wal_commit_and_refuse_overwrite() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("m1", "repo", "R1", "wave")).unwrap();
    let wal_path = state.join(WAL_FILENAME);
    assert!(wal_path.exists());
    let backup_path = temp.path().join("manual-backup.db");
    store.backup_to(&backup_path).expect("manual backup");
    assert_eq!(mode_of(&backup_path), 0o600);
    let backup = Connection::open_with_flags(
        &backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let cards: i64 = backup
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(cards, 1);
    let integrity: String = backup
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    drop(backup);
    assert!(matches!(
        store.backup_to(&backup_path),
        Err(StoreError::BackupDestinationExists)
    ));
    let wal_before = fs::metadata(&wal_path).unwrap().len();
    assert!(wal_before > 0, "WAL should contain the committed card");
    store.checkpoint().expect("checkpoint");
    let wal_after = fs::metadata(&wal_path).map(|meta| meta.len()).unwrap_or(0);
    assert_eq!(wal_after, 0, "TRUNCATE checkpoint must empty the WAL");
    assert_eq!(count_rows(&store, "cards"), 1);
    insert_card(&store, CardInsert::root("m2", "repo", "R2", "wave")).unwrap();
    store.checkpoint().expect("checkpoint second");
    assert_eq!(count_rows(&store, "cards"), 2);
}

#[test]
fn restore_revokes_sessions_and_tokens_and_publishes_atomically() {
    let temp = TestDir::new();
    let source_state = temp.path().join("source");
    let backup_path = temp.path().join("backup.db");
    let session_hash = "1".repeat(64);
    let token_hash = "2".repeat(64);
    let password_hash = "opaque-password-hash";
    {
        let store = open_store(&source_state);
        insert_user(&store, "u1", "alice", password_hash, "operator").unwrap();
        insert_session(&store, "s1", &session_hash, "u1", None).unwrap();
        insert_token(&store, "t1", &token_hash, "u1", None).unwrap();
        insert_card(&store, CardInsert::root("r1", "repo", "R1", "wave")).unwrap();
        assert!(source_state.join(WAL_FILENAME).exists());
        assert!(fs::metadata(source_state.join(WAL_FILENAME)).unwrap().len() > 0);
        store.backup_to(&backup_path).unwrap();
        assert_eq!(
            query_i64(
                &store,
                "SELECT count(*) FROM sessions WHERE revoked_at IS NULL"
            )
            .unwrap(),
            1,
            "source sessions are not revoked by backup"
        );
    }
    let target_state = temp.path().join("restored");
    let restore_now = LATER + 500;
    let report = restore_backup(&backup_path, &target_state, restore_now).expect("restore");
    assert_eq!(
        report.database_path,
        fs::canonicalize(&target_state).unwrap().join(DB_FILENAME)
    );
    assert_eq!(report.revoked_sessions, 1);
    assert_eq!(report.revoked_tokens, 1);
    assert_eq!(mode_of(&target_state), 0o700);
    assert_eq!(mode_of(&report.database_path), 0o600);
    assert_eq!(mode_of(&target_state.join(LOCK_FILENAME)), 0o600);
    let entries: BTreeSet<String> = fs::read_dir(&target_state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        BTreeSet::from([DB_FILENAME.to_string(), LOCK_FILENAME.to_string()])
    );

    let restored = open_store(&target_state);
    assert_eq!(count_rows(&restored, "cards"), 1);
    assert_eq!(
        query_i64(&restored, "SELECT revoked_at FROM sessions WHERE id='s1'").unwrap(),
        restore_now
    );
    assert_eq!(
        query_i64(&restored, "SELECT revoked_at FROM tokens WHERE id='t1'").unwrap(),
        restore_now
    );
    drop(restored);

    let source = open_store(&source_state);
    assert_eq!(
        query_i64(
            &source,
            "SELECT count(*) FROM sessions WHERE revoked_at IS NULL"
        )
        .unwrap(),
        1
    );
}

#[test]
fn restore_refuses_occupied_destination_without_mutation() {
    let temp = TestDir::new();
    let source_state = temp.path().join("source");
    let backup_path = temp.path().join("backup.db");
    {
        let store = open_store(&source_state);
        insert_card(&store, CardInsert::root("r1", "repo", "R1", "wave")).unwrap();
        store.backup_to(&backup_path).unwrap();
    }

    // Preexisting -wal sidecar blocks restore and is preserved byte-for-byte.
    let occupied = temp.path().join("occupied");
    DirBuilder::new().mode(0o700).create(&occupied).unwrap();
    let stale_wal = occupied.join(WAL_FILENAME);
    fs::write(&stale_wal, b"keep-this-old-wal").unwrap();
    chmod(&stale_wal, 0o600);
    let entries_before: BTreeSet<String> = fs::read_dir(&occupied)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(matches!(
        restore_backup(&backup_path, &occupied, LATER),
        Err(StoreError::RestoreDestinationNotEmpty)
    ));
    let entries_after: BTreeSet<String> = fs::read_dir(&occupied)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries_before, entries_after);
    assert_eq!(fs::read(&stale_wal).unwrap(), b"keep-this-old-wal");
    assert_eq!(mode_of(&stale_wal), 0o600);
    assert!(!occupied.join(DB_FILENAME).exists());
    assert!(!occupied.join(LOCK_FILENAME).exists());

    // Existing active DB is preserved untouched.
    let active = temp.path().join("active");
    DirBuilder::new().mode(0o700).create(&active).unwrap();
    let old_db = active.join(DB_FILENAME);
    fs::write(&old_db, b"old-active-db-bytes").unwrap();
    chmod(&old_db, 0o600);
    assert!(matches!(
        restore_backup(&backup_path, &active, LATER),
        Err(StoreError::RestoreDestinationNotEmpty)
    ));
    assert_eq!(fs::read(&old_db).unwrap(), b"old-active-db-bytes");
    assert_eq!(mode_of(&old_db), 0o600);
    assert!(!active.join(LOCK_FILENAME).exists());
}

#[test]
fn restore_failure_leaves_no_partial_database() {
    let temp = TestDir::new();
    let bad_backup = temp.path().join("bad-backup.db");
    fs::write(&bad_backup, b"garbage backup bytes").unwrap();
    chmod(&bad_backup, 0o600);
    let target = temp.path().join("target");
    let result = restore_backup(&bad_backup, &target, LATER);
    assert!(
        matches!(result, Err(StoreError::RestoreInvalidBackup(_))),
        "unexpected corrupt backup result: {result:?}"
    );
    if target.exists() {
        assert!(!target.join(DB_FILENAME).exists());
        for entry in fs::read_dir(&target).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".patrol-restore-staging-"),
                "staging left behind: {name}"
            );
        }
    }

    // Valid SQLite file missing sessions/tokens fails validation without publishing.
    let missing_tables = temp.path().join("missing-tables.db");
    {
        let conn = create_raw_db(&missing_tables);
        conn.execute_batch("CREATE TABLE unrelated (id TEXT PRIMARY KEY) STRICT;")
            .unwrap();
    }
    chmod(&missing_tables, 0o600);
    let target_two = temp.path().join("target-two");
    let result = restore_backup(&missing_tables, &target_two, LATER);
    assert!(
        matches!(result, Err(StoreError::RestoreInvalidBackup(_))),
        "unexpected invalid schema restore result: {result:?}"
    );
    if target_two.exists() {
        assert!(!target_two.join(DB_FILENAME).exists());
    }
}

#[test]
fn busy_timeout_is_configurable_and_maps_to_busy() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let mut config = StoreConfig::new(&state);
    config.busy_timeout_ms = 25;
    let store = Store::open(config, NOW).expect("open custom timeout");
    assert_eq!(query_i64(&store, "PRAGMA busy_timeout").unwrap(), 25);
    insert_card(&store, CardInsert::root("b1", "repo", "R1", "wave")).unwrap();

    let external = Connection::open_with_flags(
        store.database_path(),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    external
        .busy_timeout(std::time::Duration::from_millis(0))
        .unwrap();
    external.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    let result = writer(&store, |conn| {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)
    });
    assert!(matches!(result, Err(StoreError::Busy)), "got {result:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    external.execute_batch("ROLLBACK").unwrap();
    drop(external);
    writer(&store, |conn| {
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
            .map_err(map_sqlite)
    })
    .expect("writer works after busy released");

    let mut bad = StoreConfig::new(temp.path().join("bad-timeout"));
    bad.busy_timeout_ms = u64::from(u32::MAX) + 1;
    assert!(matches!(
        Store::open(bad, NOW),
        Err(StoreError::InvalidConfig(_))
    ));
}

#[test]
fn reader_is_read_only_query_only_capped_and_snapshot_consistent() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let mut config = StoreConfig::new(&state);
    config.max_readers = 2;
    let store = Store::open(config, NOW).expect("open");
    insert_card(&store, CardInsert::root("c1", "repo", "R1", "wave")).unwrap();

    let r1 = store.reader().expect("reader 1");
    assert!(r1.query_only_enabled().unwrap());
    let journal: String = r1
        .conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal, "wal");
    let write_attempt = r1.conn.execute(
        "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('bad','repo','R9',NULL,'wave','x','backlog',NULL,NULL,NULL,1,'{}','system',0,0)",
        [],
    );
    assert!(write_attempt.is_err(), "read-only reader must not write");

    let r2 = store.reader().expect("reader 2");
    assert!(matches!(
        store.reader(),
        Err(StoreError::ReaderLimit { max: 2 })
    ));
    drop(r1);
    let r3 = store.reader().expect("reader after drop");
    drop(r3);

    // Deferred snapshot stays consistent while the writer commits.
    r2.conn.execute_batch("BEGIN DEFERRED").unwrap();
    let snapshot_before: i64 = r2
        .conn
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(snapshot_before, 1);
    insert_card(&store, CardInsert::root("c2", "repo", "R2", "wave")).unwrap();
    let snapshot_during: i64 = r2
        .conn
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(snapshot_during, 1);
    r2.conn.execute_batch("ROLLBACK").unwrap();
    let after: i64 = r2
        .conn
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(after, 2);
    drop(r2);

    // Writer-open read-only works with WAL sidecars; after close a copy without sidecars opens read-only.
    let db_path = store.database_path().to_path_buf();
    assert!(state.join(WAL_FILENAME).exists());
    drop(store);
    let copy_dir = temp.path().join("copy");
    DirBuilder::new().mode(0o700).create(&copy_dir).unwrap();
    let copy_db = copy_dir.join(DB_FILENAME);
    fs::copy(&db_path, &copy_db).unwrap();
    chmod(&copy_db, 0o600);
    let read_only = crate::sqlite::open_reader_connection(&copy_db, 1000).expect("read-only copy");
    let count: i64 = read_only
        .query_row("SELECT count(*) FROM cards", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 2);
}

#[test]
fn panic_in_writer_rolls_back_and_keeps_writer_alive() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("base", "repo", "R1", "wave")).unwrap();
    let result = writer(&store, |conn| -> Result<(), StoreError> {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('panicked','repo','R2',NULL,'wave','Panic','backlog',NULL,NULL,NULL,1,'{}','system',0,0)",
            [],
        )
        .map_err(map_sqlite)?;
        panic!("intentional writer panic");
    });
    assert!(matches!(result, Err(StoreError::WriterPanic)));
    assert_eq!(count_rows(&store, "cards"), 1);
    assert_eq!(
        query_i64(&store, "SELECT count(*) FROM cards WHERE id='panicked'").unwrap(),
        0
    );
    insert_card(&store, CardInsert::root("after", "repo", "R3", "wave")).unwrap();
    assert_eq!(count_rows(&store, "cards"), 2);
}

#[test]
fn schema_tables_strict_no_repo_scope_all_fk_restrict_and_no_sql_clock() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    let expected: BTreeSet<String> = [
        "schema_migrations",
        "cards",
        "requests",
        "executions",
        "artifacts",
        "receipts",
        "scores",
        "problems",
        "quotas",
        "quota_holds",
        "quota_closures",
        "selections",
        "approvals",
        "outbox",
        "users",
        "sessions",
        "tokens",
        "audit_log",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let names = table_names(&store);
    assert_eq!(names.iter().cloned().collect::<BTreeSet<_>>(), expected);
    assert!(!INITIAL_SQL.contains("repo_scope"));
    assert!(!INITIAL_SQL.contains("CURRENT_TIMESTAMP"));
    assert!(!INITIAL_SQL.to_lowercase().contains("datetime('now')"));
    assert!(!INITIAL_SQL.to_lowercase().contains("datetime(\"now\")"));
    let mut total_fks = 0usize;
    for table in &expected {
        let sql = schema_sql(&store, table);
        assert!(
            sql.trim_end().to_uppercase().ends_with("STRICT"),
            "table {table} must end with STRICT: {sql}"
        );
        assert!(!sql.contains("repo_scope"));
        assert!(!sql.contains("CURRENT_TIMESTAMP"));
        writer(&store, {
            let table = table.clone();
            move |conn| {
                let mut stmt = conn
                    .prepare(&format!("PRAGMA table_info({table})"))
                    .map_err(map_sqlite)?;
                let cols: Vec<String> = stmt
                    .query_map([], |row| row.get::<_, String>(1))
                    .map_err(map_sqlite)?
                    .map(|row| row.map_err(map_sqlite))
                    .collect::<Result<_, _>>()?;
                assert!(!cols.iter().any(|name| name == "repo_scope"));
                let mut fk_stmt = conn
                    .prepare(&format!("PRAGMA foreign_key_list({table})"))
                    .map_err(map_sqlite)?;
                let fks: Vec<String> = fk_stmt
                    .query_map([], |row| row.get::<_, String>(6))
                    .map_err(map_sqlite)?
                    .map(|row| row.map_err(map_sqlite))
                    .collect::<Result<_, _>>()?;
                for on_delete in &fks {
                    assert_eq!(on_delete, "RESTRICT", "table {table} FK on_delete");
                }
                Ok(fks.len())
            }
        })
        .map(|count| total_fks += count)
        .expect("fk list");
    }
    assert!(total_fks >= 18, "expected restrict FKs, got {total_fks}");
    assert_eq!(query_i64(&store, "PRAGMA recursive_triggers").unwrap(), 1);
}

#[test]
fn schema_enums_align_with_kernel_card_stage_and_exec_states() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    assert_eq!(CARD_STATES.len(), 9);
    for (index, state_name) in CARD_STATES.iter().enumerate() {
        let parsed = CardState::parse(state_name).expect("kernel card state");
        assert_eq!(parsed.as_str(), *state_name);
        let repo = format!("enum-repo-{index}");
        let key = format!("K{index}");
        let id = format!("card-{index}");
        let mut card = CardInsert::root(&id, &repo, &key, "card");
        card.state = state_name;
        insert_card(&store, card)
            .unwrap_or_else(|error| panic!("state {state_name} rejected: {error:?}"));
    }
    for invalid in ["idle", "review", "bogus"] {
        assert!(CardState::parse(invalid).is_none());
        let id = format!("bad-{invalid}");
        let mut card = CardInsert::root(&id, "enum-bad", invalid, "card");
        card.state = invalid;
        assert_constraint(insert_card(&store, card), &format!("card state {invalid}"));
    }
    let cards_sql = schema_sql(&store, "cards");
    for state_name in CARD_STATES {
        assert!(cards_sql.contains(&format!("'{state_name}'")));
    }

    insert_card(
        &store,
        CardInsert::root("exec-card", "enum-exec", "E", "wave"),
    )
    .unwrap();
    let stages = [
        Stage::Spec,
        Stage::SpecReview,
        Stage::Plan,
        Stage::PlanReview,
        Stage::Build,
        Stage::BuildReview,
    ];
    assert_eq!(stages.len(), 6);
    for stage in stages {
        assert!(
            cards_sql.contains(&format!("'{}'", stage.as_str())),
            "cards.stage CHECK missing {}",
            stage.as_str()
        );
    }
    for (index, stage) in stages.iter().enumerate() {
        assert_eq!(Stage::parse(stage.as_str()), Some(*stage));
        insert_execution(
            &store,
            &format!("stage-{index}"),
            "exec-card",
            stage.as_str(),
            0,
            "A",
            "intent",
            &format!("dispatch-stage-{index}"),
        )
        .unwrap_or_else(|error| panic!("stage {stage:?} rejected: {error:?}"));
    }
    assert_constraint(
        insert_execution(
            &store,
            "stage-bad",
            "exec-card",
            "review",
            0,
            "A",
            "intent",
            "dispatch-stage-bad",
        ),
        "invalid execution stage",
    );
    let exec_sql = schema_sql(&store, "executions");
    for stage in stages {
        assert!(exec_sql.contains(&format!("'{}'", stage.as_str())));
    }

    let exec_states = [
        ExecState::Intent,
        ExecState::Creating,
        ExecState::Provisioning,
        ExecState::Running,
        ExecState::Collecting,
        ExecState::Accepted,
        ExecState::Failed,
        ExecState::Cancelled,
        ExecState::Uncertain,
    ];
    assert_eq!(exec_states.len(), 9);
    for (index, exec_state) in exec_states.iter().enumerate() {
        assert_eq!(ExecState::parse(exec_state.as_str()), Some(*exec_state));
        insert_execution(
            &store,
            &format!("state-{index}"),
            "exec-card",
            "spec",
            0,
            &format!("S{index}"),
            exec_state.as_str(),
            &format!("dispatch-state-{index}"),
        )
        .unwrap_or_else(|error| panic!("exec state {exec_state:?} rejected: {error:?}"));
        assert!(exec_sql.contains(&format!("'{}'", exec_state.as_str())));
    }
    assert_constraint(
        insert_execution(
            &store,
            "state-bad",
            "exec-card",
            "spec",
            0,
            "SBAD",
            "bogus",
            "dispatch-state-bad",
        ),
        "invalid execution state",
    );
    assert_constraint(
        insert_execution(
            &store,
            "attempt-bad",
            "exec-card",
            "plan",
            -1,
            "S",
            "running",
            "dispatch-attempt-bad",
        ),
        "negative attempt",
    );
    assert_constraint(
        writer(&store, |conn| {
            conn.execute(
                "INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES ('retry-bad','exec-card','plan','X','h','m',0,-1,NULL,NULL,'running','dispatch-retry-bad',?1,?1)",
                params![NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        }),
        "negative infra_retry",
    );
}

#[test]
fn cards_hierarchy_positives_no_rollup_and_identity_immutable() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("w1", "repo", "R1", "wave")).unwrap();
    insert_card(&store, CardInsert::child("c1", "repo", "R1.1", "w1")).unwrap();
    insert_card(&store, CardInsert::child("c2", "repo", "R1.1.1", "c1")).unwrap();
    insert_card(&store, CardInsert::root("r9", "repo", "R9", "card")).unwrap();
    insert_card(&store, CardInsert::root("w2", "repo2", "R1", "wave")).unwrap();
    assert_eq!(count_rows(&store, "cards"), 5);

    // Parent updates are allowed; no rollup trigger blocks an open child under a Done parent.
    writer(&store, |conn| {
        conn.execute(
            "UPDATE cards SET state='done', version=2, updated_at=?1 WHERE id='w1'",
            params![LATER],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        query_string(&store, "SELECT state FROM cards WHERE id='c1'").unwrap(),
        "backlog"
    );

    for sql in [
        "UPDATE cards SET key='R1.2' WHERE id='c1'",
        "UPDATE cards SET repo='repo2' WHERE id='c1'",
        "UPDATE cards SET parent_id='r9' WHERE id='c1'",
        "UPDATE cards SET kind='wave' WHERE id='c1'",
        "UPDATE cards SET kind='card' WHERE id='w1'",
        "UPDATE cards SET id='c1-new' WHERE id='c1'",
    ] {
        assert_constraint(exec_sql(&store, sql), sql);
    }
    assert_eq!(
        query_string(&store, "SELECT key FROM cards WHERE id='c1'").unwrap(),
        "R1.1"
    );
    assert_eq!(
        query_string(&store, "SELECT repo FROM cards WHERE id='c1'").unwrap(),
        "repo"
    );
    assert_eq!(
        query_i64(&store, "SELECT parent_id IS NULL FROM cards WHERE id='c1'").unwrap(),
        0
    );
    assert_eq!(
        query_string(&store, "SELECT kind FROM cards WHERE id='c1'").unwrap(),
        "card"
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM cards WHERE id='w1'"),
        "delete parent",
    );
    assert_eq!(count_rows(&store, "cards"), 5);

    // stage, attempt and workflow are independent nullable columns distinct from workflow::Cursor.
    let mut meta = CardInsert::root("meta", "catalog", "M", "card");
    meta.stage = Some("spec-review");
    meta.attempt = Some(2);
    meta.workflow = Some("default");
    insert_card(&store, meta).unwrap();
    assert_eq!(
        query_string(&store, "SELECT stage FROM cards WHERE id='meta'").unwrap(),
        "spec-review"
    );
    assert_eq!(
        query_i64(&store, "SELECT attempt FROM cards WHERE id='meta'").unwrap(),
        2
    );
    assert_eq!(
        query_string(&store, "SELECT workflow FROM cards WHERE id='meta'").unwrap(),
        "default"
    );
    let card_columns: Vec<String> = writer(&store, |conn| {
        let mut stmt = conn
            .prepare("PRAGMA table_info(cards)")
            .map_err(map_sqlite)?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_sqlite)?
            .map(|row| row.map_err(map_sqlite))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    })
    .unwrap();
    for column in ["state", "stage", "attempt", "workflow", "version"] {
        assert!(card_columns.iter().any(|name| name == column));
    }
    assert!(!card_columns.iter().any(|name| name == "column_name"));
    assert!(!card_columns.iter().any(|name| name == "generation"));
    let mut bad_kind = CardInsert::root("bad-kind", "catalog", "B", "epic");
    bad_kind.stage = None;
    assert_constraint(insert_card(&store, bad_kind), "invalid card kind");
    let mut bad_stage = CardInsert::root("bad-stage", "catalog", "S", "card");
    bad_stage.stage = Some("review");
    assert_constraint(insert_card(&store, bad_stage), "invalid card stage");
}

#[test]
fn cards_hierarchy_negatives_reject_bad_parents_prefixes_cycles_duplicates() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("w1", "repo", "R1", "wave")).unwrap();
    insert_card(&store, CardInsert::root("w2", "repo2", "R1", "wave")).unwrap();

    // UNIQUE(repo, key).
    assert_constraint(
        insert_card(&store, CardInsert::root("dup", "repo", "R1", "card")),
        "duplicate repo/key",
    );
    // Wave is always root.
    let mut wave_child = CardInsert::root("wave-child", "repo", "R1.9", "card");
    wave_child.parent_id = Some("w1");
    wave_child.kind = "wave";
    assert_constraint(insert_card(&store, wave_child), "wave cannot be child");
    // Root key cannot contain dot.
    let mut dotted_root = CardInsert::root("dotted", "repo", "R7.1", "card");
    dotted_root.state = "backlog";
    assert_constraint(insert_card(&store, dotted_root), "root key with dot");
    // Parent in another repo.
    assert_constraint(
        insert_card(
            &store,
            CardInsert::child("other-repo", "repo", "R1.2", "w2"),
        ),
        "parent repo mismatch",
    );
    // Prefix incompatible with parent key.
    let mut wrong_prefix = CardInsert::child("wrong-prefix", "repo", "R2.1", "w1");
    wrong_prefix.title = "Wrong";
    assert_constraint(insert_card(&store, wrong_prefix), "wrong prefix");
    // Skip a level (suffix contains a dot).
    assert_constraint(
        insert_card(&store, CardInsert::child("skip", "repo", "R1.1.2", "w1")),
        "skip level",
    );
    // No suffix after dot.
    assert_constraint(
        insert_card(&store, CardInsert::child("no-suffix", "repo", "R1.", "w1")),
        "empty suffix",
    );
    // Missing parent.
    assert_constraint(
        insert_card(
            &store,
            CardInsert::child("missing", "repo", "X.1", "missing"),
        ),
        "missing parent",
    );
    // Cycle in a multi-insert transaction: first row cannot reference a row inserted later.
    let cycle_error = writer(&store, |conn| {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        let result = conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('cyc-a','repo','C.1','cyc-b','card','A','backlog',NULL,NULL,NULL,1,'{}','system',?1,?1)",
            params![NOW],
        );
        let _ = conn.execute_batch("ROLLBACK");
        match result {
            Ok(_) => Ok(()),
            Err(error) => Err(map_sqlite(error)),
        }
    });
    assert_constraint(cycle_error, "cycle multi insert");
    assert_eq!(
        query_i64(
            &store,
            "SELECT count(*) FROM cards WHERE id IN ('cyc-a','cyc-b')"
        )
        .unwrap(),
        0
    );
    assert_eq!(count_rows(&store, "cards"), 2);
}

#[test]
fn requests_constraints_actor_request_payload_and_fk_restrict() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("req-card", "repo", "R1", "wave")).unwrap();
    let insert = |store: &Store,
                  id: &str,
                  actor: Option<&str>,
                  request_id: Option<&str>,
                  sha: Option<&str>,
                  card: Option<&str>,
                  origin: &str|
     -> Result<(), StoreError> {
        let id = id.to_string();
        let actor = actor.map(str::to_string);
        let request_id = request_id.map(str::to_string);
        let sha = sha.map(str::to_string);
        let card = card.map(str::to_string);
        let origin = origin.to_string();
        writer(store, move |conn| {
            conn.execute(
                "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES (?1,?2,?3,?4,?5,'start',0,'{}',NULL,'pending',?6,?7,NULL)",
                params![id, actor, request_id, sha, card, origin, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert(
        &store,
        "q1",
        Some("system"),
        Some("rq1"),
        Some("sha1"),
        Some("req-card"),
        "system",
    )
    .expect("system actor is not FK users");
    assert_constraint(
        insert(
            &store,
            "q2",
            Some("system"),
            Some("rq1"),
            Some("sha1"),
            Some("req-card"),
            "system",
        ),
        "unique actor/request",
    );
    insert(
        &store,
        "q3",
        Some("bootstrap"),
        Some("rq1"),
        Some("sha1"),
        Some("req-card"),
        "cli",
    )
    .expect("same request id for another actor");
    assert_constraint(
        insert(
            &store,
            "q4",
            None,
            Some("rq2"),
            Some("sha1"),
            Some("req-card"),
            "system",
        ),
        "null actor",
    );
    assert_constraint(
        insert(
            &store,
            "q5",
            Some("system"),
            Some("rq3"),
            None,
            Some("req-card"),
            "system",
        ),
        "null payload sha",
    );
    assert_constraint(
        insert(
            &store,
            "q6",
            Some("system"),
            Some("rq4"),
            Some("sha1"),
            Some("req-card"),
            "email",
        ),
        "invalid origin",
    );
    assert_constraint(
        insert(
            &store,
            "q7",
            Some("system"),
            Some("rq5"),
            Some("sha1"),
            Some("missing"),
            "web",
        ),
        "missing card FK",
    );
    assert_constraint(
        writer(&store, |conn| {
            conn.execute(
                "INSERT INTO requests (id, actor_id, request_id, payload_sha256, card_id, action, expected_version, payload, result, status, origin, created_at, completed_at) VALUES ('q-neg','system','rq-neg','sha','req-card','start',-1,'{}',NULL,'pending','system',?1,NULL)",
                params![NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        }),
        "negative expected_version",
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM cards WHERE id='req-card'"),
        "delete referenced card",
    );
}

#[test]
fn executions_active_index_includes_uncertain_and_dispatch_key_unique() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(
        &store,
        CardInsert::root("exec-index-card", "repo", "E", "wave"),
    )
    .unwrap();
    insert_execution(
        &store,
        "e1",
        "exec-index-card",
        "spec",
        1,
        "A",
        "running",
        "d1",
    )
    .unwrap();
    // uncertain is active: same (card, stage, attempt, slot) is refused.
    assert_constraint(
        insert_execution(
            &store,
            "e2",
            "exec-index-card",
            "spec",
            1,
            "A",
            "uncertain",
            "d2",
        ),
        "uncertain counts active",
    );
    // terminal accepted frees the slot; uncertain then becomes active and blocks another row.
    writer(&store, |conn| {
        conn.execute("UPDATE executions SET state='accepted' WHERE id='e1'", [])
            .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    insert_execution(
        &store,
        "e2",
        "exec-index-card",
        "spec",
        1,
        "A",
        "uncertain",
        "d2",
    )
    .unwrap();
    assert_constraint(
        insert_execution(
            &store,
            "e3",
            "exec-index-card",
            "spec",
            1,
            "A",
            "running",
            "d3",
        ),
        "active slot blocked by uncertain",
    );
    // failed and cancelled are terminal; once released another active row is allowed.
    writer(&store, |conn| {
        conn.execute("UPDATE executions SET state='cancelled' WHERE id='e2'", [])
            .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    insert_execution(
        &store,
        "e3",
        "exec-index-card",
        "spec",
        1,
        "A",
        "failed",
        "d3",
    )
    .unwrap();
    writer(&store, |conn| {
        conn.execute("UPDATE executions SET state='cancelled' WHERE id='e3'", [])
            .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    insert_execution(
        &store,
        "e4",
        "exec-index-card",
        "spec",
        1,
        "A",
        "running",
        "d4",
    )
    .unwrap();
    writer(&store, |conn| {
        conn.execute(
            "INSERT INTO executions (id, card_id, stage, slot, harness, model, attempt, infra_retry, result_status, candidate_sha, state, dispatch_key, created_at, updated_at) VALUES ('e-sha','exec-index-card','build','C','h','m',1,2,'succeeded',?1,'accepted','d-sha',?2,?2)",
            params!["abc123", NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        query_string(
            &store,
            "SELECT result_status FROM executions WHERE id='e-sha'"
        )
        .unwrap(),
        "succeeded"
    );
    assert_eq!(
        query_string(
            &store,
            "SELECT candidate_sha FROM executions WHERE id='e-sha'"
        )
        .unwrap(),
        "abc123"
    );
    assert_eq!(
        query_i64(
            &store,
            "SELECT infra_retry FROM executions WHERE id='e-sha'"
        )
        .unwrap(),
        2
    );
    assert_constraint(
        insert_execution(
            &store,
            "e5",
            "exec-index-card",
            "spec",
            1,
            "B",
            "running",
            "d1",
        ),
        "dispatch key unique",
    );
}

#[test]
fn quotas_holds_closures_unique_constraints() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("quota-card", "repo", "Q", "wave")).unwrap();
    let quota = |id: &str, harness: &str, period: i64| -> Result<(), StoreError> {
        let id = id.to_string();
        let harness = harness.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO quotas (id, harness, period_start, period_end, reason, payload, created_at, updated_at) VALUES (?1,?2,?3,NULL,'limit','{}',?4,?4)",
                params![id, harness, period, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    quota("q1", "h1", 100).unwrap();
    assert_constraint(quota("q2", "h1", 100), "quotas harness/period unique");
    quota("q3", "h1", 200).unwrap();
    quota("q4", "h2", 100).unwrap();

    let hold = |id: &str, infra_retry: i64, released_at: Option<i64>| -> Result<(), StoreError> {
        let id = id.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES (?1,'quota-card','spec',1,'A','h',?2,'usage limit',42,?3,?4)",
                params![id, infra_retry, NOW, released_at],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    hold("h1", 0, None).unwrap();
    assert_constraint(hold("h2", 0, None), "active quota hold unique");
    hold("h3", 1, None).unwrap();
    writer(&store, |conn| {
        conn.execute(
            "UPDATE quota_holds SET released_at=?1 WHERE id='h1'",
            params![NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    hold("h4", 0, None).unwrap();

    let closure = |id: &str, infra_retry: i64, until: i64| -> Result<(), StoreError> {
        let id = id.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES (?1,'quota-card','spec',1,'A','h',?2,'usage limit',?3,?4)",
                params![id, infra_retry, until, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    closure("c1", 0, 42).unwrap();
    assert_constraint(closure("c2", 0, 99), "quota closure unique key");
    closure("c3", 1, 42).unwrap();
}

#[test]
fn artifacts_and_audit_log_are_immutable_with_limits_and_replace_blocked() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("art-card", "repo", "A", "wave")).unwrap();
    assert_eq!(query_i64(&store, "PRAGMA recursive_triggers").unwrap(), 1);

    let max_size = usize::try_from(MAX_ARTIFACT_BYTES).unwrap();
    let content = vec![b'x'; max_size];
    insert_artifact(
        &store,
        "a-full",
        "art-card",
        &"a".repeat(64),
        MAX_ARTIFACT_BYTES,
        content,
    )
    .expect("artifact at 1 MiB limit accepted");
    let too_large = vec![b'y'; max_size + 1];
    assert_constraint(
        insert_artifact(
            &store,
            "a-too-large",
            "art-card",
            &"b".repeat(64),
            MAX_ARTIFACT_BYTES + 1,
            too_large,
        ),
        "artifact over size limit",
    );
    assert_constraint(
        insert_artifact(
            &store,
            "a-mismatch",
            "art-card",
            &"c".repeat(64),
            5,
            b"four".to_vec(),
        ),
        "artifact size mismatch",
    );
    assert_constraint(
        writer(&store, |conn| {
            conn.execute(
                "INSERT INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES ('a-text','art-card','art-card','k','d','d',4,'text','{}',?1)",
                params![NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        }),
        "artifact content must be BLOB in STRICT table",
    );
    assert_constraint(
        exec_sql(
            &store,
            "UPDATE artifacts SET kind='other' WHERE id='a-full'",
        ),
        "artifact update",
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM artifacts WHERE id='a-full'"),
        "artifact delete",
    );
    assert_constraint(
        writer(&store, |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO artifacts (id, execution_id, card_id, kind, digest, sha256, size, content, metadata, created_at) VALUES ('a-full', NULL, 'art-card', 'replaced', ?1, ?1, 1, X'00', '{}', ?2)",
                params!["d".repeat(64), NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        }),
        "artifact INSERT OR REPLACE",
    );
    assert_eq!(
        query_string(&store, "SELECT kind FROM artifacts WHERE id='a-full'").unwrap(),
        "report"
    );
    let artifact_columns: Vec<String> = writer(&store, |conn| {
        let mut stmt = conn
            .prepare("PRAGMA table_info(artifacts)")
            .map_err(map_sqlite)?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_sqlite)?
            .map(|row| row.map_err(map_sqlite))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    })
    .unwrap();
    for column in ["digest", "sha256", "size", "content", "metadata"] {
        assert!(artifact_columns.iter().any(|name| name == column));
    }
    assert!(!artifact_columns.iter().any(|name| name.contains("path")));

    let reason_500 = "é".repeat(250);
    assert_eq!(reason_500.len(), 500);
    assert_eq!(MAX_AUDIT_REASON_BYTES, 500);
    let insert_audit = |id: String,
                        reason: Option<String>,
                        origin: String|
     -> Result<(), StoreError> {
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES (?1,'actor','user','session-only-id','action','card','art-card','repo',1,'req-1','ok',?2,?3,?4)",
                params![id, reason, origin, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_audit(
        "audit-1".to_string(),
        Some(reason_500.clone()),
        "web".to_string(),
    )
    .expect("500 byte reason accepted");
    let reason_501 = format!("{reason_500}a");
    assert_eq!(reason_501.len(), 501);
    assert_constraint(
        insert_audit("audit-501".to_string(), Some(reason_501), "web".to_string()),
        "501 byte audit reason",
    );
    assert_constraint(
        insert_audit("audit-null".to_string(), None, "email".to_string()),
        "invalid audit origin",
    );
    insert_audit("audit-null".to_string(), None, "system".to_string()).unwrap();
    assert_constraint(
        exec_sql(
            &store,
            "UPDATE audit_log SET action='changed' WHERE id='audit-1'",
        ),
        "audit update",
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM audit_log WHERE id='audit-1'"),
        "audit delete",
    );
    assert_constraint(
        writer(&store, |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO audit_log (id, actor_id, actor_kind, session_or_token_id, action, target_type, target_id, repo, card_version, request_id, result, reason, origin, created_at) VALUES ('audit-1','actor','user',NULL,'replaced','card','art-card','repo',1,'req-1','ok',NULL,'web',?1)",
                params![NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        }),
        "audit INSERT OR REPLACE",
    );
    assert_eq!(
        query_string(&store, "SELECT action FROM audit_log WHERE id='audit-1'").unwrap(),
        "action"
    );
    let audit_columns: Vec<String> = writer(&store, |conn| {
        let mut stmt = conn
            .prepare("PRAGMA table_info(audit_log)")
            .map_err(map_sqlite)?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_sqlite)?
            .map(|row| row.map_err(map_sqlite))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    })
    .unwrap();
    assert!(audit_columns
        .iter()
        .any(|name| name == "session_or_token_id"));
    for forbidden in ["password_hash", "token_hash", "session_hash", "secret"] {
        assert!(!audit_columns.iter().any(|name| name == forbidden));
    }
}

#[test]
fn auth_users_sessions_tokens_constraints_and_no_secret_in_errors() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    let password_hash = "arg2id-opaque-password-hash-value";
    insert_user(&store, "u-admin", "Alice", password_hash, "admin").unwrap();
    insert_user(&store, "u-operator", "bob", "hash2", "operator").unwrap();
    insert_user(&store, "u-viewer", "carol", "hash3", "viewer").unwrap();
    assert_constraint(
        insert_user(&store, "u-bad-role", "dave", "hash4", "root"),
        "invalid role",
    );
    let duplicate_error = match insert_user(&store, "u-dup", "alice", password_hash, "viewer") {
        Err(StoreError::Constraint(message)) => StoreError::Constraint(message),
        other => panic!("case-insensitive username unique: expected Constraint, got {other:?}"),
    };
    let rendered = format!("{duplicate_error:?} {duplicate_error}");
    assert!(!rendered.contains(password_hash));

    let session_hash = "a".repeat(64);
    let token_hash = "b".repeat(64);
    insert_session(&store, "s1", &session_hash, "u-admin", None).unwrap();
    assert_constraint(
        insert_session(&store, "s2", &session_hash, "u-admin", None),
        "session hash unique",
    );
    assert_constraint(
        insert_session(&store, "s-short", "short", "u-admin", None),
        "session hash must be SHA-256 hex",
    );
    assert_constraint(
        insert_session(&store, "s-upper", &"A".repeat(64), "u-admin", None),
        "session hash lowercase hex only",
    );
    insert_token(&store, "t1", &token_hash, "u-admin", None).unwrap();
    assert_constraint(
        insert_token(&store, "t2", &token_hash, "u-admin", None),
        "token hash unique",
    );
    assert_constraint(
        insert_token(&store, "t-short", "short", "u-admin", None),
        "token hash must be SHA-256 hex",
    );
    assert_constraint(
        insert_token(&store, "t-upper", &"B".repeat(64), "u-admin", None),
        "token hash lowercase hex only",
    );
    let token_dup = insert_token(&store, "t2", &token_hash, "u-admin", None).unwrap_err();
    let rendered_token = format!("{token_dup:?} {token_dup}");
    assert!(!rendered_token.contains(&token_hash));
    assert_constraint(
        insert_token(&store, "t-bad-user", &"c".repeat(64), "missing", None),
        "token user FK",
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM users WHERE id='u-admin'"),
        "user delete restricted by sessions/tokens",
    );
    let columns: Vec<String> = writer(&store, |conn| {
        let mut names = Vec::new();
        for table in ["users", "sessions", "tokens"] {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(map_sqlite)?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(map_sqlite)?
                .map(|row| row.map_err(map_sqlite))
                .collect::<Result<Vec<_>, _>>()?;
            names.extend(cols.into_iter().map(|name| format!("{table}.{name}")));
        }
        Ok(names)
    })
    .unwrap();
    for forbidden in [
        "users.token",
        "sessions.token",
        "tokens.token",
        "sessions.password_hash",
    ] {
        assert!(!columns.iter().any(|name| name == forbidden));
    }
    assert!(columns.iter().any(|name| name == "users.password_hash"));
    assert!(columns.iter().any(|name| name == "sessions.session_hash"));
    assert!(columns.iter().any(|name| name == "tokens.token_hash"));
}

#[test]
fn selections_approvals_receipts_scores_problems_outbox_constraints() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("misc-card", "repo", "M", "wave")).unwrap();
    insert_execution(
        &store,
        "misc-exec",
        "misc-card",
        "spec",
        0,
        "A",
        "accepted",
        "d-misc",
    )
    .unwrap();

    let insert_receipt = |id: &str, execution_id: &str| -> Result<(), StoreError> {
        let id = id.to_string();
        let execution_id = execution_id.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO receipts (id, execution_id, card_id, status, payload, created_at) VALUES (?1,?2,'misc-card','ok','{}',?3)",
                params![id, execution_id, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_receipt("rec1", "misc-exec").unwrap();
    assert_constraint(
        insert_receipt("rec2", "misc-exec"),
        "receipt unique execution_id",
    );

    let insert_score = |id: &str, category: &str| -> Result<(), StoreError> {
        let id = id.to_string();
        let category = category.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO scores (id, execution_id, card_id, category, score, evidence, payload, created_at) VALUES (?1,'misc-exec','misc-card',?2,3,'ok','{}',?3)",
                params![id, category, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_score("sc1", "clarity").unwrap();
    assert_constraint(
        insert_score("sc2", "clarity"),
        "score unique execution/category",
    );
    insert_score("sc3", "scope").unwrap();

    writer(&store, |conn| {
        conn.execute(
            "INSERT INTO problems (id, card_id, execution_id, kind, signature, summary, payload, created_at) VALUES ('p1',NULL,NULL,'quota','sig','summary','{}',?1)",
            params![NOW],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();

    let insert_selection = |id: &str, self_approved: i64| -> Result<(), StoreError> {
        let id = id.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO selections (id, card_id, actor_id, initiator_id, approver_id, revision, revision_sha256, digest, self_approved, created_at, updated_at) VALUES (?1,'misc-card','actor','initiator','approver','rev1',?2,?3,?4,?5,?5)",
                params![id, "d".repeat(64), "g".repeat(64), self_approved, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_selection("sel1", 0).unwrap();
    insert_selection("sel2", 1).unwrap();
    assert_constraint(
        insert_selection("sel-bad", 2),
        "selections self_approved bool",
    );

    let insert_approval = |id: &str,
                           selection_id: &str,
                           self_approved: i64|
     -> Result<(), StoreError> {
        let id = id.to_string();
        let selection_id = selection_id.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO approvals (id, selection_id, card_id, revision, revision_sha256, digest, initiator_id, approver_id, self_approved, created_at) VALUES (?1,?2,'misc-card','rev1',?3,?4,'initiator','approver',?5,?6)",
                params![id, selection_id, "d".repeat(64), "g".repeat(64), self_approved, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_approval("ap1", "sel1", 0).unwrap();
    assert_constraint(
        insert_approval("ap2", "sel2", 2),
        "approval self_approved bool",
    );
    assert_constraint(
        insert_approval("ap3", "missing", 0),
        "approval selection FK",
    );
    assert_constraint(
        exec_sql(&store, "DELETE FROM selections WHERE id='sel1'"),
        "delete selected used by approval",
    );

    let insert_outbox = |id: &str,
                         key: &str,
                         status: &str,
                         attempts: i64|
     -> Result<(), StoreError> {
        let id = id.to_string();
        let key = key.to_string();
        let status = status.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO outbox (id, dispatch_key, effect_type, payload, status, claim_id, claimed_at, lease_until, attempts, result, created_at, updated_at) VALUES (?1,?2,'effect','{}',?3,NULL,NULL,NULL,?4,NULL,?5,?5)",
                params![id, key, status, attempts, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    for (index, status) in ["pending", "claimed", "done", "uncertain"]
        .iter()
        .enumerate()
    {
        insert_outbox(&format!("ob-{index}"), &format!("key-{index}"), status, 0)
            .unwrap_or_else(|error| panic!("outbox status {status}: {error:?}"));
    }
    assert_constraint(
        insert_outbox("ob-bad", "key-bad", "cancelled", 0),
        "invalid outbox status",
    );
    assert_constraint(
        insert_outbox("ob-dup", "key-0", "pending", 0),
        "outbox dispatch key unique",
    );
    assert_constraint(
        insert_outbox("ob-neg", "key-neg", "pending", -1),
        "outbox attempts nonnegative",
    );

    assert_constraint(
        exec_sql(&store, "DELETE FROM cards WHERE id='misc-card'"),
        "delete card restricted by history",
    );
}

#[test]
fn instance_lock_is_acquired_before_database_creation() {
    let temp = TestDir::new();
    let state = temp.state_path();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let lock_path = state.join(LOCK_FILENAME);
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().expect("external lock");
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::Locked)
    ));
    assert!(
        !state.join(DB_FILENAME).exists(),
        "database must not be created before the instance lock is acquired"
    );
    assert!(!state.join(BACKUPS_DIRNAME).exists());
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::Locked)
    ));
    drop(lock_file);
    assert!(lock_path.exists(), "lock file is never removed");
}

#[test]
fn backups_directory_and_entries_are_validated_before_open() {
    let temp = TestDir::new();
    let state = temp.state_path();
    {
        let store = open_store(&state);
        assert_eq!(count_rows(&store, "cards"), 0);
    }
    let backups = state.join(BACKUPS_DIRNAME);
    DirBuilder::new().mode(0o700).create(&backups).unwrap();
    // Valid empty 0700 backups dir opens.
    {
        let store = open_store(&state);
        drop(store);
    }
    // Loose backups directory refused without chmod.
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o755 })
    ));
    assert_eq!(mode_of(&backups), 0o755);
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o700)).unwrap();

    // Loose backup file refused, 0600 accepted.
    let loose_backup = backups.join("loose.db");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&loose_backup)
        .unwrap();
    drop(file);
    fs::set_permissions(&loose_backup, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFilePermissions { mode: 0o644 })
    ));
    fs::set_permissions(&loose_backup, fs::Permissions::from_mode(0o600)).unwrap();
    {
        let store = open_store(&state);
        drop(store);
    }
    fs::remove_file(&loose_backup).unwrap();

    // Symlink inside backups refused.
    let target = temp.path().join("backup-target");
    fs::write(&target, b"target").unwrap();
    let symlink_entry = backups.join("link.db");
    std::os::unix::fs::symlink(&target, &symlink_entry).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&symlink_entry).unwrap();

    // Hardlinked backup entry refused.
    let regular_backup = backups.join("regular.db");
    fs::write(&regular_backup, b"regular").unwrap();
    chmod(&regular_backup, 0o600);
    let hard_backup = temp.path().join("hard-backup");
    fs::hard_link(&regular_backup, &hard_backup).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileHardlink { links: 2 })
    ));
    fs::remove_file(&hard_backup).unwrap();
    fs::remove_file(&regular_backup).unwrap();

    // Backups path as symlink or non-directory refused.
    fs::remove_dir(&backups).unwrap();
    std::os::unix::fs::symlink(temp.path(), &backups).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&backups).unwrap();
    fs::write(&backups, b"not a dir").unwrap();
    chmod(&backups, 0o600);
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileNotFile)
    ));
    fs::remove_file(&backups).unwrap();
}

#[test]
fn restore_validates_backup_source_security_before_mutating_target() {
    let temp = TestDir::new();
    let source_state = temp.path().join("source");
    let backup_path = temp.path().join("backup.db");
    {
        let store = open_store(&source_state);
        insert_card(&store, CardInsert::root("r1", "repo", "R1", "wave")).unwrap();
        store.backup_to(&backup_path).unwrap();
    }
    let target = temp.path().join("target");
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        restore_backup(&backup_path, &target, LATER),
        Err(StoreError::ManagedFilePermissions { mode: 0o644 })
    ));
    assert!(!target.exists());
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600)).unwrap();

    let hard = temp.path().join("backup-hardlink");
    fs::hard_link(&backup_path, &hard).unwrap();
    assert!(matches!(
        restore_backup(&backup_path, &target, LATER),
        Err(StoreError::ManagedFileHardlink { links: 2 })
    ));
    assert!(!target.exists());
    fs::remove_file(&hard).unwrap();

    let link = temp.path().join("backup-link");
    std::os::unix::fs::symlink(&backup_path, &link).unwrap();
    assert!(matches!(
        restore_backup(&link, &target, LATER),
        Err(StoreError::ManagedFileSymlink)
    ));
    assert!(!target.exists());
}

#[test]
fn restore_refuses_destination_with_shm_or_db_and_no_staging_on_failure() {
    let temp = TestDir::new();
    let source_state = temp.path().join("source");
    let backup_path = temp.path().join("backup.db");
    {
        let store = open_store(&source_state);
        insert_card(&store, CardInsert::root("r1", "repo", "R1", "wave")).unwrap();
        store.backup_to(&backup_path).unwrap();
    }
    let occupied = temp.path().join("occupied-shm");
    DirBuilder::new().mode(0o700).create(&occupied).unwrap();
    let shm = occupied.join(SHM_FILENAME);
    fs::write(&shm, b"old-shm").unwrap();
    chmod(&shm, 0o600);
    assert!(matches!(
        restore_backup(&backup_path, &occupied, LATER),
        Err(StoreError::RestoreDestinationNotEmpty)
    ));
    assert_eq!(fs::read(&shm).unwrap(), b"old-shm");
    assert!(!occupied.join(LOCK_FILENAME).exists());

    let missing = temp.path().join("missing-tables.db");
    {
        let conn = create_raw_db(&missing);
        conn.execute_batch("CREATE TABLE unrelated (id TEXT PRIMARY KEY) STRICT;")
            .unwrap();
    }
    chmod(&missing, 0o600);
    let target = temp.path().join("target-failed");
    assert!(matches!(
        restore_backup(&missing, &target, LATER),
        Err(StoreError::RestoreInvalidBackup(_))
    ));
    assert!(!target.join(DB_FILENAME).exists());
    for entry in fs::read_dir(&target).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains("staging"), "staging leaked: {name}");
    }
}

#[test]
fn writer_error_inside_transaction_rolls_back_and_keeps_writer_alive() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("base", "repo", "R1", "wave")).unwrap();
    let result = writer(&store, |conn| -> Result<(), StoreError> {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sqlite)?;
        conn.execute(
            "INSERT INTO cards (id, repo, key, parent_id, kind, title, state, stage, attempt, workflow, version, payload, created_by, created_at, updated_at) VALUES ('rolled-back','repo','R2',NULL,'wave','Rollback','backlog',NULL,NULL,NULL,1,'{}','system',0,0)",
            [],
        )
        .map_err(map_sqlite)?;
        Err(StoreError::InvalidConfig("abort transaction".to_string()))
    });
    assert!(matches!(result, Err(StoreError::InvalidConfig(_))));
    assert_eq!(count_rows(&store, "cards"), 1);
    insert_card(&store, CardInsert::root("after", "repo", "R3", "wave")).unwrap();
    assert_eq!(count_rows(&store, "cards"), 2);
}

#[test]
fn quota_uniques_distinguish_each_indexed_component_and_outbox_claim_columns() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("qc1", "repo", "Q1", "wave")).unwrap();
    insert_card(&store, CardInsert::root("qc2", "repo", "Q2", "wave")).unwrap();
    // quota_holds active unique varies by card/stage/attempt/slot/infra_retry.
    let insert_hold = |id: &str,
                       card: &str,
                       stage: &str,
                       attempt: i64,
                       slot: &str,
                       infra: i64|
     -> Result<(), StoreError> {
        let id = id.to_string();
        let card = card.to_string();
        let stage = stage.to_string();
        let slot = slot.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_holds (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at, released_at) VALUES (?1,?2,?3,?4,?5,'h',?6,'limit',42,?7,NULL)",
                params![id, card, stage, attempt, slot, infra, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_hold("qh1", "qc1", "spec", 1, "A", 0).unwrap();
    insert_hold("qh2", "qc1", "plan", 1, "A", 0).unwrap();
    insert_hold("qh3", "qc1", "spec", 2, "A", 0).unwrap();
    insert_hold("qh4", "qc1", "spec", 1, "B", 0).unwrap();
    insert_hold("qh5", "qc2", "spec", 1, "A", 0).unwrap();
    insert_hold("qh6", "qc1", "spec", 1, "A", 1).unwrap();
    assert_constraint(
        insert_hold("qh-dup", "qc1", "spec", 1, "A", 0),
        "active hold duplicate",
    );

    let insert_closure = |id: &str,
                          card: &str,
                          stage: &str,
                          attempt: i64,
                          slot: &str,
                          infra: i64,
                          until: i64|
     -> Result<(), StoreError> {
        let id = id.to_string();
        let card = card.to_string();
        let stage = stage.to_string();
        let slot = slot.to_string();
        writer(&store, move |conn| {
            conn.execute(
                "INSERT INTO quota_closures (id, card_id, stage, attempt, slot, harness, infra_retry, reason, until, created_at) VALUES (?1,?2,?3,?4,?5,'h',?6,'limit',?7,?8)",
                params![id, card, stage, attempt, slot, infra, until, NOW],
            )
            .map_err(map_sqlite)?;
            Ok(())
        })
    };
    insert_closure("qcl1", "qc1", "spec", 1, "A", 0, 42).unwrap();
    insert_closure("qcl2", "qc1", "plan", 1, "A", 0, 42).unwrap();
    insert_closure("qcl3", "qc1", "spec", 2, "A", 0, 42).unwrap();
    insert_closure("qcl4", "qc1", "spec", 1, "B", 0, 42).unwrap();
    insert_closure("qcl5", "qc2", "spec", 1, "A", 0, 42).unwrap();
    insert_closure("qcl6", "qc1", "spec", 1, "A", 1, 42).unwrap();
    assert_constraint(
        insert_closure("qcl-dup", "qc1", "spec", 1, "A", 0, 99),
        "closure duplicate ignores until",
    );

    // Outbox claim/lease columns exist and accept claimed state data.
    writer(&store, |conn| {
        conn.execute(
            "INSERT INTO outbox (id, dispatch_key, effect_type, payload, status, claim_id, claimed_at, lease_until, attempts, result, created_at, updated_at) VALUES ('ob-claimed','disp-claimed','effect','{}','claimed','claim-1',?1,?2,1,NULL,?1,?1)",
            params![NOW, LATER],
        )
        .map_err(map_sqlite)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        query_string(&store, "SELECT claim_id FROM outbox WHERE id='ob-claimed'").unwrap(),
        "claim-1"
    );
    assert_eq!(
        query_i64(
            &store,
            "SELECT lease_until FROM outbox WHERE id='ob-claimed'"
        )
        .unwrap(),
        LATER
    );
    assert_eq!(
        query_i64(&store, "SELECT attempts FROM outbox WHERE id='ob-claimed'").unwrap(),
        1
    );
}

#[test]
fn apply_migrations_rolls_back_transaction_on_same_connection_error() {
    let temp = TestDir::new();
    let state = temp.path().join("migration-state");
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let db_path = state.join(DB_FILENAME);
    let conn = create_raw_db(&db_path);
    let uid = uid_of(&state);
    let v1 = Migration {
        version: 1,
        sql: INITIAL_SQL,
    };
    crate::migrations::apply_migrations(&conn, &state, uid, NOW, &[v1]).unwrap();
    let bad_v2 = Migration {
        version: 2,
        sql: "CREATE TABLE partial_marker (id TEXT PRIMARY KEY) STRICT; THIS IS NOT SQL;",
    };
    let result = crate::migrations::apply_migrations(
        &conn,
        &state,
        uid,
        LATER,
        &[
            Migration {
                version: 1,
                sql: INITIAL_SQL,
            },
            bad_v2,
        ],
    );
    assert!(matches!(
        result,
        Err(StoreError::MigrationFailed { version: 2, .. })
    ));
    assert!(
        conn.is_autocommit(),
        "failed migration must rollback and leave the connection outside a transaction"
    );
    let marker: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='partial_marker'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        marker, 0,
        "rolled-back migration must not leave partial DDL"
    );
    let version: i64 = conn
        .query_row("SELECT max(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(version, 1);
}

#[test]
fn secure_sidecars_reinforces_loose_generated_modes_back_to_0600() {
    let temp = TestDir::new();
    let state = temp.state_path();
    let store = open_store(&state);
    insert_card(&store, CardInsert::root("sc1", "repo", "S1", "wave")).unwrap();
    let wal_path = state.join(WAL_FILENAME);
    let shm_path = state.join(SHM_FILENAME);
    assert!(wal_path.exists());
    assert!(shm_path.exists());
    chmod(&wal_path, 0o644);
    chmod(&shm_path, 0o644);
    assert_eq!(mode_of(&wal_path), 0o644);
    assert_eq!(mode_of(&shm_path), 0o644);
    // Every writer job runs the sidecar reinforcement after completing.
    insert_card(&store, CardInsert::root("sc2", "repo", "S2", "wave")).unwrap();
    assert_eq!(mode_of(&wal_path), 0o600);
    assert_eq!(mode_of(&shm_path), 0o600);
}

#[test]
fn canonicalize_failure_is_caught_with_relative_path_raw() {
    // Guard the canonicalize step itself: Store::open must return an absolute canonical state dir.
    let temp = TestDir::new();
    let output = spawn_child_test(
        "tests::child_relative_state_dir_process",
        &[("PATROL_STORE_CHILD_MODE", "relative")],
        Some(temp.path()),
    )
    .output()
    .expect("spawn relative child");
    assert!(output.status.success());
    let state = temp.path().join("relative-state");
    let canonical = fs::canonicalize(&state).unwrap();
    assert!(canonical.is_absolute());
    assert_eq!(mode_of(&state), 0o700);
}

#[test]
fn state_dir_path_with_dotdot_is_canonicalized() {
    let temp = TestDir::new();
    let sub = temp.path().join("sub");
    DirBuilder::new().mode(0o700).create(&sub).unwrap();
    let raw_state = sub.join("..").join("state");
    let store = open_store(&raw_state);
    let expected = fs::canonicalize(temp.path().join("state")).unwrap();
    assert_eq!(store.state_dir(), expected);
    assert_ne!(store.state_dir(), raw_state);
    assert_eq!(mode_of(store.state_dir()), 0o700);
}

#[test]
fn managed_file_owner_mismatch_and_probe_symlink_are_rejected() {
    let temp = TestDir::new();
    let state = temp.state_path();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let file_path = state.join("managed");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file_path)
        .unwrap();
    drop(file);
    let uid = uid_of(&state);
    let wrong_uid = uid.wrapping_add(1);
    assert!(matches!(
        crate::security::validate_managed_file(&file_path, wrong_uid),
        Err(StoreError::ManagedFileOwner {
            expected,
            actual
        }) if expected == wrong_uid && actual == uid
    ));
    assert!(crate::security::validate_managed_file(&file_path, uid)
        .unwrap()
        .is_some());
    fs::remove_file(&file_path).unwrap();

    let symlink_probe = state.join(format!("{OWNER_PROBE_PREFIX}link"));
    let target = temp.path().join("probe-target");
    fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, &symlink_probe).unwrap();
    assert!(matches!(
        Store::open(StoreConfig::new(&state), NOW),
        Err(StoreError::ManagedFileSymlink)
    ));
    fs::remove_file(&symlink_probe).unwrap();
    let store = open_store(&state);
    drop(store);
}

#[test]
fn restore_destination_symlink_file_and_loose_dir_are_refused_without_mutation() {
    let temp = TestDir::new();
    let source_state = temp.path().join("source");
    let backup_path = temp.path().join("backup.db");
    {
        let store = open_store(&source_state);
        insert_card(&store, CardInsert::root("r1", "repo", "R1", "wave")).unwrap();
        store.backup_to(&backup_path).unwrap();
    }
    let target_file = temp.path().join("target-file");
    fs::write(&target_file, b"file-content").unwrap();
    assert!(matches!(
        restore_backup(&backup_path, &target_file, LATER),
        Err(StoreError::StateDirNotDirectory)
    ));
    assert_eq!(fs::read(&target_file).unwrap(), b"file-content");

    let real_empty = temp.path().join("real-empty");
    DirBuilder::new().mode(0o700).create(&real_empty).unwrap();
    let link = temp.path().join("state-link");
    std::os::unix::fs::symlink(&real_empty, &link).unwrap();
    assert!(matches!(
        restore_backup(&backup_path, &link, LATER),
        Err(StoreError::StateDirSymlink)
    ));
    assert_eq!(fs::read_dir(&real_empty).unwrap().count(), 0);

    let loose = temp.path().join("loose-empty");
    DirBuilder::new().mode(0o700).create(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        restore_backup(&backup_path, &loose, LATER),
        Err(StoreError::StateDirPermissions { mode: 0o755 })
    ));
    assert_eq!(mode_of(&loose), 0o755);
    assert_eq!(fs::read_dir(&loose).unwrap().count(), 0);
}
