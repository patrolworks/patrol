//! Real SIGKILL crash recovery at the witness hard_link checkpoint and doctor validation of
//! `fake-effects/`. Production binary has no failpoints; the child runs the test harness child
//! function with injected `EngineHooks` (piped READY -> SIGKILL -> parent reopens/recover/doctor).

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use patrol_server::hooks::{EngineHooks, HookAction};
use patrol_server::{start, EngineCore, ServerConfig};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-engine-crash-{label}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self { path }
    }

    fn state(&self) -> PathBuf {
        self.path.join("state")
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

struct BlockAtWitnessPoint {
    mode: String,
    entered: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl BlockAtWitnessPoint {
    fn new(mode: String) -> Self {
        Self {
            mode,
            entered: Arc::new((Mutex::new(false), Condvar::new())),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn block(&self) -> HookAction {
        let (lock, condvar) = &*self.entered;
        let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
        *entered = true;
        condvar.notify_all();
        drop(entered);
        let (lock, condvar) = &*self.release;
        let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
        while !*released {
            let (next, _) = condvar
                .wait_timeout(released, Duration::from_secs(30))
                .unwrap_or_else(|p| p.into_inner());
            released = next;
        }
        HookAction::Continue
    }
}

impl EngineHooks for BlockAtWitnessPoint {
    fn witness_mid_write(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        if self.mode == "mid-write" {
            return self.block();
        }
        HookAction::Continue
    }

    fn witness_before_link(&self, _temp: &Path, _final_path: &Path) -> HookAction {
        if self.mode == "before-link" {
            return self.block();
        }
        HookAction::Continue
    }

    fn witness_after_link(&self, _temp: &Path, final_path: &Path) -> HookAction {
        match self.mode.as_str() {
            "after-link-valid" => self.block(),
            "after-link-corrupt" => {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(final_path)
                    .and_then(|mut file| Write::write_all(&mut file, b"corrupt"));
                self.block()
            }
            _ => HookAction::Continue,
        }
    }
}

fn raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn post(addr: SocketAddr, path: &str, pat: &str, body: &str) -> (u16, String) {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {pat}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        addr.port(),
        body.len()
    );
    let raw = raw_http(addr, &request);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

fn setup_running_state(state: &Path) -> String {
    use patrol_auth::{AdminKey, Argon2Config, AuthService, PasswordHasher};
    use patrol_store::{
        ActorContext, ActorKind, AuditRecord, NewFirstAdmin, Origin, Store, StoreConfig,
    };
    DirBuilder::new().mode(0o700).create(state).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let store = Store::open(StoreConfig::new(state), now).unwrap();
    let hasher = PasswordHasher::new(Argon2Config::new(8, 1, 1).unwrap());
    let phc = hasher.hash("admin-password-123").unwrap();
    let actor = ActorContext::new("system", ActorKind::System, Origin::System);
    let audit = AuditRecord::new("aud-setup-admin", "bootstrap.first_admin", "user", "ok");
    store
        .write(actor, now, move |txn| {
            txn.create_first_admin(
                &audit,
                NewFirstAdmin {
                    id: "u-admin".to_string(),
                    username: "admin".to_string(),
                    password_hash: phc,
                },
            )
        })
        .unwrap();
    let key = AdminKey::generate_in_state_dir(state).unwrap();
    let auth = AuthService::new(key).unwrap();
    let pat = auth
        .login_cli(&store, "admin", "admin-password-123", now)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    drop(store);
    pat
}

#[test]
#[ignore]
fn sigkill_child_blocks_after_hard_link() {
    let Ok(state_text) = std::env::var("PATROL_SIGKILL_STATE") else {
        return;
    };
    let state = PathBuf::from(state_text);
    let mode =
        std::env::var("PATROL_SIGKILL_MODE").unwrap_or_else(|_| "after-link-valid".to_string());
    let pat = setup_running_state(&state);
    let hooks = Arc::new(BlockAtWitnessPoint::new(mode));
    let mut config = ServerConfig::new(&state, 0);
    config.hooks = hooks.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let server = runtime.block_on(async { start(config).await.unwrap() });
    let addr = server.local_addr();
    let (status, add_body) = post(
        addr,
        "/api/cards",
        &pat,
        r#"{"request_id":"child-add","repo":"repo","key":"CRASH","title":"Crash"}"#,
    );
    assert_eq!(status, 200, "{add_body}");
    let add_json: serde_json::Value = serde_json::from_str(&add_body).unwrap();
    let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
    let (status, start_body) = post(
        addr,
        &format!("/api/cards/{card_id}/start"),
        &pat,
        r#"{"request_id":"child-start","expected_version":0}"#,
    );
    assert_eq!(status, 200, "{start_body}");
    // Wait until worker reached AfterLink (holding gate and leaving temp+final nlink=2).
    let (lock, condvar) = &*hooks.entered;
    let mut entered = lock.lock().unwrap_or_else(|p| p.into_inner());
    while !*entered {
        let (next, _) = condvar
            .wait_timeout(entered, Duration::from_secs(15))
            .unwrap_or_else(|p| p.into_inner());
        entered = next;
    }
    println!("READY");
    let _ = std::io::stdout().flush();
    // Block forever until the parent sends SIGKILL.
    let (release_lock, release_cv) = &*hooks.release;
    let mut released = release_lock.lock().unwrap_or_else(|p| p.into_inner());
    while !*released {
        let (next, _) = release_cv
            .wait_timeout(released, Duration::from_secs(30))
            .unwrap_or_else(|p| p.into_inner());
        released = next;
    }
    drop(released);
    let _ = &server;
}

#[test]
fn sigkill_after_hard_link_recovers_accepted_one_effect_and_doctor_ok() {
    let dir = TestDir::new("sigkill-after-link");
    let state = dir.state();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sigkill_child_blocks_after_hard_link",
            "--ignored",
            "--nocapture",
        ])
        .env("PATROL_SIGKILL_STATE", &state)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child");
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.trim() == "READY" {
                        let _ = sender.send(true);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    assert!(
        receiver
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or(false),
        "child did not print READY"
    );
    // Kill with SIGKILL at the hard_link-before-temp-removal window.
    child.kill().expect("SIGKILL child");
    let status = child.wait().expect("wait child");
    assert!(!status.success(), "{status:?}");
    #[cfg(unix)]
    assert!(
        status.code().is_none(),
        "expected signal termination: {status:?}"
    );

    // Before boot recovery final has nlink=2 with a residual temp file.
    let fake_dir = state.join("fake-effects");
    let entries: Vec<_> = fs::read_dir(&fake_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 2, "final + temp before cleanup");
    let final_path = entries
        .iter()
        .find(|path| {
            !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .expect("final path")
        .clone();
    assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 2);
    let uid = dir.uid();
    // Doctor recognizes the interrupted hard_link publication (temp+final nlink=2) and points the
    // operator to start the daemon for boot recovery instead of a generic hardlink failure.
    let mut pre_out = Vec::new();
    let doctor_error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut pre_out)
        .expect_err("doctor must recognize interrupted publication");
    let doctor_message = doctor_error.to_string();
    assert!(
        doctor_message.contains("interrupted publication"),
        "{doctor_message}"
    );
    assert!(
        doctor_message.contains("start patrol-server"),
        "{doctor_message}"
    );
    assert!(doctor_message.contains("boot recovery"), "{doctor_message}");

    // Parent reopens store under lock, runs boot recovery, then doctor validates fake-effects.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let store =
        Arc::new(patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now).unwrap());
    let engine = EngineCore::new_with_instance(
        Arc::clone(&store),
        uid,
        Arc::new(patrol_server::NoopHooks),
        2_000,
    )
    .unwrap();
    let report = engine.recover_on_boot(now).unwrap();
    assert_eq!(report.cleaned_temps, 1, "{report:?}");
    assert_eq!(report.settled, 1, "{report:?}");
    let view = store.read_view().unwrap();
    let cards = view.cards_by_repo("repo").unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].state, patrol_store::CardState::AwaitingApproval);
    assert_eq!(cards[0].version, 2);
    let execs = view.executions_by_card(&cards[0].id).unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].state, patrol_store::ExecState::Accepted);
    let outbox = view
        .outbox_by_dispatch_key(&execs[0].dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(outbox.status, patrol_store::OutboxStatus::Done);
    assert_eq!(view.selections_for_card(&cards[0].id).unwrap().len(), 1);
    drop(view);
    drop(store);
    let entries: Vec<_> = fs::read_dir(&fake_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "boot cleanup removed temp, final kept");
    assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 1);

    // Doctor validates the state dir including fake-effects dir/files 0700/0600.
    let mut out = Vec::new();
    patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect("doctor ok after crash recovery");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("permissions: ok"));
    assert!(!text.contains(&state.to_string_lossy().to_string()));
}

fn spawn_sigkill_child(state: &Path, mode: &str) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sigkill_child_blocks_after_hard_link",
            "--ignored",
            "--nocapture",
        ])
        .env("PATROL_SIGKILL_STATE", state)
        .env("PATROL_SIGKILL_MODE", mode)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child");
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.trim() == "READY" {
                        let _ = sender.send(true);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    assert!(
        receiver
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or(false),
        "child mode {mode} did not print READY"
    );
    child.kill().expect("SIGKILL child");
    let status = child.wait().expect("wait child");
    assert!(!status.success(), "child mode {mode}: {status:?}");
    #[cfg(unix)]
    assert!(
        status.code().is_none(),
        "expected signal termination for {mode}: {status:?}"
    );
}

#[test]
fn sigkill_mid_write_before_link_and_corrupt_final_recover_without_duplicate_effect() {
    // Mid-temp-write kill: partial `.tmp-*` only; boot cleanup, stale claim requeue from running,
    // then one publish/accept effect.
    let dir = TestDir::new("sigkill-mid-write");
    let state = dir.state();
    spawn_sigkill_child(&state, "mid-write");
    let effects = state.join("fake-effects");
    let names: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names.len(), 1, "only temp before boot cleanup: {names:?}");
    assert!(names[0].starts_with(".tmp-"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let uid = dir.uid();
    let store =
        Arc::new(patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now).unwrap());
    let engine = EngineCore::new_with_instance(
        Arc::clone(&store),
        uid,
        Arc::new(patrol_server::NoopHooks),
        2_000,
    )
    .unwrap();
    let report = engine.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.cleaned_temps, 1, "{report:?}");
    assert_eq!(report.requeued, 1, "{report:?}");
    {
        let view = store.read_view().unwrap();
        let cards = view.cards_by_repo("repo").unwrap();
        assert_eq!(cards[0].state, patrol_store::CardState::Running);
        let execs = view.executions_by_card(&cards[0].id).unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].state, patrol_store::ExecState::Running);
        let outbox = view
            .outbox_by_dispatch_key(&execs[0].dispatch_key)
            .unwrap()
            .unwrap();
        assert_eq!(outbox.status, patrol_store::OutboxStatus::Pending);
    }
    let outcome = engine.process_next(now + 2).unwrap();
    assert!(
        matches!(outcome, patrol_server::ProcessOutcome::Completed { .. }),
        "{outcome:?}"
    );
    let view = store.read_view().unwrap();
    let cards = view.cards_by_repo("repo").unwrap();
    assert_eq!(cards[0].state, patrol_store::CardState::AwaitingApproval);
    assert_eq!(cards[0].version, 2);
    let execs = view.executions_by_card(&cards[0].id).unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].state, patrol_store::ExecState::Accepted);
    assert_eq!(view.selections_for_card(&cards[0].id).unwrap().len(), 1);
    drop(view);
    drop(store);
    let entries: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries.len(), 1, "one final witness: {entries:?}");
    assert!(!entries[0].starts_with(".tmp-"));
    let mut out = Vec::new();
    patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect("doctor ok after mid-write kill");

    // Kill after full temp fsync but before hard_link: boot removes temp, requeues running and
    // settles accepted with one witness.
    let dir = TestDir::new("sigkill-before-link");
    let state = dir.state();
    spawn_sigkill_child(&state, "before-link");
    let effects = state.join("fake-effects");
    let names: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names.len(), 1, "complete temp without final: {names:?}");
    assert!(names[0].starts_with(".tmp-"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let uid = dir.uid();
    let store =
        Arc::new(patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now).unwrap());
    let engine = EngineCore::new_with_instance(
        Arc::clone(&store),
        uid,
        Arc::new(patrol_server::NoopHooks),
        2_000,
    )
    .unwrap();
    let report = engine.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.cleaned_temps, 1, "{report:?}");
    assert_eq!(report.requeued, 1, "{report:?}");
    let outcome = engine.process_next(now + 2).unwrap();
    assert!(
        matches!(outcome, patrol_server::ProcessOutcome::Completed { .. }),
        "{outcome:?}"
    );
    let view = store.read_view().unwrap();
    let cards = view.cards_by_repo("repo").unwrap();
    assert_eq!(cards[0].state, patrol_store::CardState::AwaitingApproval);
    assert_eq!(view.selections_for_card(&cards[0].id).unwrap().len(), 1);
    drop(view);
    drop(store);
    let entries: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries.len(), 1, "one final witness: {entries:?}");
    assert!(!entries[0].starts_with(".tmp-"));
    let mut out = Vec::new();
    patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect("doctor ok after before-link kill");

    // Kill after hard_link with corrupted final + residual temp: boot cleans temp first, classifies
    // the final as indeterminate (never absent) and marks execution/outbox uncertain with no
    // selection, second effect or automatic retry.
    let dir = TestDir::new("sigkill-corrupt-final");
    let state = dir.state();
    spawn_sigkill_child(&state, "after-link-corrupt");
    let effects = state.join("fake-effects");
    let entries: Vec<_> = fs::read_dir(&effects)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        entries.len(),
        2,
        "temp + corrupted final before boot cleanup"
    );
    let final_path = entries
        .iter()
        .find(|path| {
            !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .expect("final path")
        .clone();
    assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 2);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let uid = dir.uid();
    let store =
        Arc::new(patrol_store::Store::open(patrol_store::StoreConfig::new(&state), now).unwrap());
    let engine = EngineCore::new_with_instance(
        Arc::clone(&store),
        uid,
        Arc::new(patrol_server::NoopHooks),
        2_000,
    )
    .unwrap();
    let report = engine.recover_on_boot(now + 1).unwrap();
    assert_eq!(report.cleaned_temps, 1, "{report:?}");
    assert_eq!(report.uncertain, 1, "{report:?}");
    let process = engine.process_next(now + 2).unwrap();
    assert!(
        matches!(process, patrol_server::ProcessOutcome::Idle),
        "{process:?}"
    );
    let view = store.read_view().unwrap();
    let cards = view.cards_by_repo("repo").unwrap();
    assert_eq!(cards[0].state, patrol_store::CardState::Running);
    assert_eq!(cards[0].version, 1);
    let execs = view.executions_by_card(&cards[0].id).unwrap();
    assert_eq!(execs.len(), 1);
    assert_eq!(execs[0].state, patrol_store::ExecState::Uncertain);
    let outbox = view
        .outbox_by_dispatch_key(&execs[0].dispatch_key)
        .unwrap()
        .unwrap();
    assert_eq!(outbox.status, patrol_store::OutboxStatus::Uncertain);
    assert!(view.selections_for_card(&cards[0].id).unwrap().is_empty());
    assert_eq!(fs::symlink_metadata(&final_path).unwrap().nlink(), 1);
    assert_eq!(fs::read(&final_path).unwrap(), b"corrupt");
    drop(view);
    drop(store);
    let mut out = Vec::new();
    patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect("doctor validates modes after corrupt-final kill");
}

#[test]
fn doctor_validates_fake_effects_directory_like_backups() {
    let dir = TestDir::new("doctor-fake-effects");
    let state = dir.state();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    let uid = dir.uid();
    let write = |path: &Path, mode: u32| {
        if let Some(parent) = path.parent() {
            DirBuilder::new().mode(0o700).create(parent).ok();
        }
        fs::write(path, b"x").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    write(&state.join("patrol.db"), 0o600);
    write(&state.join("patrol.lock"), 0o600);
    fs::write(state.join("blind.key"), [0x5a; 32]).unwrap();
    fs::set_permissions(state.join("blind.key"), fs::Permissions::from_mode(0o600)).unwrap();
    let effects = state.join("fake-effects");
    DirBuilder::new().mode(0o700).create(&effects).unwrap();
    let effect = effects.join("witness");
    write(&effect, 0o600);
    let mut out = Vec::new();
    patrol_cli::doctor::run_doctor(&state, None, uid, &mut out).expect("valid fake-effects");
    assert!(String::from_utf8_lossy(&out).contains("permissions: ok"));
    out.clear();

    // Loose child file rejected.
    fs::set_permissions(&effect, fs::Permissions::from_mode(0o644)).unwrap();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("loose witness file rejected")
        .to_string();
    assert!(
        error.contains("fake-effect file permissions must be 0600"),
        "{error}"
    );
    fs::set_permissions(&effect, fs::Permissions::from_mode(0o600)).unwrap();
    // Hard-linked child file rejected.
    let hard = dir.path.join("hard-witness");
    fs::hard_link(&effect, &hard).unwrap();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("hardlinked witness rejected")
        .to_string();
    assert!(error.contains("hard linked"), "{error}");
    fs::remove_file(&hard).unwrap();
    // Loose directory mode rejected.
    fs::set_permissions(&effects, fs::Permissions::from_mode(0o755)).unwrap();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("loose fake-effects dir rejected")
        .to_string();
    assert!(
        error.contains("fake-effects directory permissions must be 0700"),
        "{error}"
    );
    fs::set_permissions(&effects, fs::Permissions::from_mode(0o700)).unwrap();
    // Symlink directory rejected.
    fs::rename(&effects, dir.path.join("real-effects")).unwrap();
    std::os::unix::fs::symlink(dir.path.join("real-effects"), &effects).unwrap();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("symlink fake-effects rejected")
        .to_string();
    assert!(error.contains("must not be a symlink"), "{error}");
    let _ = fs::remove_file(&effects);
}

#[test]
fn doctor_rejects_fake_effects_hardlink_pair_branches_and_inner_symlink() {
    let make_state = |label: &str| {
        let dir = TestDir::new(label);
        let state = dir.state();
        DirBuilder::new().mode(0o700).create(&state).unwrap();
        fs::write(state.join("patrol.db"), b"db").unwrap();
        fs::set_permissions(state.join("patrol.db"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(state.join("patrol.lock"), b"").unwrap();
        fs::set_permissions(state.join("patrol.lock"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(state.join("blind.key"), [0x5a; 32]).unwrap();
        fs::set_permissions(state.join("blind.key"), fs::Permissions::from_mode(0o600)).unwrap();
        let effects = state.join("fake-effects");
        DirBuilder::new().mode(0o700).create(&effects).unwrap();
        let uid = dir.uid();
        (dir, state, effects, uid)
    };

    // Branch: nlink=2 pair with no `.tmp-*` entry (two valid final names hard-linked).
    let (_dir, state, effects, uid) = make_state("doctor-pair-no-tmp");
    let a = effects.join("a".repeat(64));
    let b = effects.join("b".repeat(64));
    fs::write(&a, b"x").unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let mut out = Vec::new();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("pair without temp must fail");
    let message = error.to_string();
    assert!(message.contains("hard linked"), "{message}");
    assert!(!message.contains("interrupted publication"), "{message}");
    assert!(!message.contains(&state.to_string_lossy().to_string()));

    // Branch: nlink=2 pair with `.tmp-*` but the other name is not a valid 64-hex final.
    let (_dir, state, effects, uid) = make_state("doctor-pair-bad-final");
    let temp = effects.join(".tmp-pair");
    let not_final = effects.join("not-a-final-name");
    fs::write(&temp, b"x").unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&temp, &not_final).unwrap();
    let mut out = Vec::new();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("temp pair without valid final name must fail");
    let message = error.to_string();
    assert!(message.contains("hard linked"), "{message}");
    assert!(!message.contains("interrupted publication"), "{message}");

    // Branch: symlink entry inside fake-effects is rejected (never followed).
    let (dir, state, effects, uid) = make_state("doctor-inner-symlink");
    let target = dir.path.join("outside");
    fs::write(&target, b"secret").unwrap();
    std::os::unix::fs::symlink(&target, effects.join("a".repeat(64))).unwrap();
    let mut out = Vec::new();
    let error = patrol_cli::doctor::run_doctor(&state, None, uid, &mut out)
        .expect_err("inner symlink must fail");
    let message = error.to_string();
    assert!(message.contains("must not be a symlink"), "{message}");
    assert!(!message.contains(&state.to_string_lossy().to_string()));
    assert!(!message.contains("secret"));
}
