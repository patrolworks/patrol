#![allow(dead_code)]

use std::collections::HashMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use patrol_cli::{run, CliContext, CliError};
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewFirstAdmin, NewUser, Origin, Store,
    StoreConfig, UserRole,
};

pub const ADMIN_USER: &str = "admin";
pub const ADMIN_PASSWORD: &str = "admin-password-123";
pub const OP1_USER: &str = "op1";
pub const OP2_USER: &str = "op2";
pub const OPERATOR_PASSWORD: &str = "operator-password-123";
pub const VIEWER_USER: &str = "viewer";
pub const VIEWER_PASSWORD: &str = "viewer-password-123";

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

pub struct TestDir {
    pub path: PathBuf,
}

impl TestDir {
    pub fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let unique = patrol_auth::random_hex_bytes(8).expect("temp dir suffix");
        let path = std::env::temp_dir().join(format!(
            "patrol-e2e-{label}-{}-{counter}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self { path }
    }

    pub fn state(&self) -> PathBuf {
        self.path.join("state")
    }

    pub fn uid(&self) -> u32 {
        fs::symlink_metadata(&self.path).unwrap().uid()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn write_0600(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn phc_for(password: &str) -> String {
    static ADMIN: OnceLock<String> = OnceLock::new();
    static OPERATOR: OnceLock<String> = OnceLock::new();
    static VIEWER: OnceLock<String> = OnceLock::new();
    match password {
        ADMIN_PASSWORD => ADMIN
            .get_or_init(|| patrol_auth::hash_password(ADMIN_PASSWORD).unwrap())
            .clone(),
        OPERATOR_PASSWORD => OPERATOR
            .get_or_init(|| patrol_auth::hash_password(OPERATOR_PASSWORD).unwrap())
            .clone(),
        VIEWER_PASSWORD => VIEWER
            .get_or_init(|| patrol_auth::hash_password(VIEWER_PASSWORD).unwrap())
            .clone(),
        other => patrol_auth::hash_password(other).unwrap(),
    }
}

/// One shared fixture per scenario/test: 1 admin + 2 operators + 1 viewer.
pub fn seed_users(state: &Path) {
    // Hash before acquiring the instance lock: Argon2 is the slow part of seeding and holding
    // `patrol.lock` while parallel test threads spawn child processes lets a child briefly
    // inherit the lock fd until exec, surfacing transient `StoreError::Locked` flakes in tests.
    let admin_phc = phc_for(ADMIN_PASSWORD);
    let operator_phc = phc_for(OPERATOR_PASSWORD);
    let viewer_phc = phc_for(VIEWER_PASSWORD);
    let now = now_ms();
    let store = Store::open(StoreConfig::new(state), now).expect("open seed store");
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    store
        .write(actor, now, move |txn| {
            txn.create_first_admin(
                &AuditRecord::new(
                    "aud-e2e-fixture-admin",
                    "bootstrap.first_admin",
                    "user",
                    "ok",
                ),
                NewFirstAdmin {
                    id: "u-admin".to_string(),
                    username: ADMIN_USER.to_string(),
                    password_hash: admin_phc,
                },
            )?;
            for (id, username, password_hash, role) in [
                ("u-op1", OP1_USER, operator_phc.clone(), UserRole::Operator),
                ("u-op2", OP2_USER, operator_phc.clone(), UserRole::Operator),
                (
                    "u-viewer",
                    VIEWER_USER,
                    viewer_phc.clone(),
                    UserRole::Viewer,
                ),
            ] {
                txn.create_user(
                    &AuditRecord::new(format!("aud-e2e-fixture-{id}"), "user.create", "user", "ok"),
                    NewUser {
                        id: id.to_string(),
                        username: username.to_string(),
                        password_hash,
                        role,
                        disabled_at: None,
                    },
                )?;
            }
            Ok(())
        })
        .expect("seed fixture users");
    drop(store);
}

/// Seed N running cards with large ids for the stopped-client SSE buffer test (no engine run).
pub fn seed_big_running_cards(state: &Path, count: usize, id_len: usize) -> Vec<String> {
    use patrol_store::{CardKind, CardState, NewCard};
    let now = now_ms();
    let store = Store::open(StoreConfig::new(state), now).expect("open seed store");
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    let ids = store
        .write(actor, now, move |txn| {
            let mut ids = Vec::new();
            for index in 0..count {
                let prefix = format!("e2ebig{index:04}_");
                let card_id = format!("{prefix}{}", "y".repeat(id_len - prefix.len()));
                let mut card = NewCard::new(
                    card_id.clone(),
                    "repo",
                    format!("BIG{index}"),
                    CardKind::Card,
                );
                card.title = "T".to_string();
                card.state = CardState::Running;
                card.stage = Some(patrol_store::Stage::Spec);
                card.attempt = Some(0);
                card.version = 0;
                card.payload = "{}".to_string();
                txn.create_card(
                    &AuditRecord::new(
                        format!("aud-e2e-bigcard-{index}"),
                        "card.seed",
                        "card",
                        "ok",
                    ),
                    card,
                )?;
                ids.push(card_id);
            }
            Ok(ids)
        })
        .expect("seed big cards");
    drop(store);
    ids
}

pub fn patrol_bin() -> &'static str {
    env!("CARGO_BIN_EXE_patrol")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerBuildSpec {
    pub target_dir: PathBuf,
    pub profile_arg: Option<&'static str>,
    pub expected_bin: PathBuf,
}

/// Derive the cargo target dir, profile flag and expected server binary path from the path of
/// the compiled `patrol` binary (`<target-dir>/<debug|release>/patrol`). Custom profiles are
/// rejected explicitly rather than silently building/using a different profile binary.
pub fn server_build_spec_for(cli_bin: &Path) -> Result<ServerBuildSpec, String> {
    let profile_dir = cli_bin
        .parent()
        .ok_or_else(|| format!("CARGO_BIN_EXE_patrol has no parent: {}", cli_bin.display()))?;
    let profile_name = profile_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("cannot read profile dir for {}", cli_bin.display()))?;
    let profile_arg = match profile_name {
        "debug" => None,
        "release" => Some("--release"),
        other => {
            return Err(format!(
                "unsupported cargo profile directory {other:?} for E2E server helper (expected debug or release); build tests with dev/debug or --release"
            ));
        }
    };
    let target_dir = profile_dir.parent().ok_or_else(|| {
        format!(
            "cannot derive workspace target dir from CLI binary path {}",
            cli_bin.display()
        )
    })?;
    let expected_bin = profile_dir.join("patrol-server");
    Ok(ServerBuildSpec {
        target_dir: target_dir.to_path_buf(),
        profile_arg,
        expected_bin,
    })
}

/// Resolve cargo from the runtime `CARGO` env (set by cargo for tests), then compile-time
/// `CARGO`; never fall back to an arbitrary `cargo` discovered on PATH.
pub fn cargo_executable_for_test() -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os("CARGO") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value));
        }
    }
    if let Some(value) = option_env!("CARGO") {
        if !value.is_empty() {
            return Ok(PathBuf::from(value));
        }
    }
    Err("cannot resolve cargo executable for E2E server build: CARGO is unset".to_string())
}

static SERVER_BIN: OnceLock<Result<PathBuf, String>> = OnceLock::new();

/// Build the real `patrol-server` binary once per test process from the workspace root, using
/// the exact target dir/profile derived from `CARGO_BIN_EXE_patrol` and the cargo executable
/// running this test suite.
pub fn server_bin() -> PathBuf {
    SERVER_BIN
        .get_or_init(|| {
            let cli_raw = Path::new(env!("CARGO_BIN_EXE_patrol"));
            let cli_resolved = fs::canonicalize(cli_raw).unwrap_or_else(|_| cli_raw.to_path_buf());
            let spec = server_build_spec_for(&cli_resolved)?;
            let cargo = cargo_executable_for_test()?;
            let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("Cargo.toml");
            let manifest = fs::canonicalize(&manifest)
                .map_err(|e| format!("cannot resolve workspace manifest: {e}"))?;
            let manifest_text = manifest
                .to_str()
                .ok_or_else(|| "workspace manifest path is not UTF-8".to_string())?;
            let mut command = Command::new(&cargo);
            command
                .args([
                    "build",
                    "--locked",
                    "--manifest-path",
                    manifest_text,
                    "-p",
                    "patrol-server",
                    "--bin",
                    "patrol-server",
                ])
                .arg("--target-dir")
                .arg(&spec.target_dir);
            if let Some(profile_arg) = spec.profile_arg {
                command.arg(profile_arg);
            }
            let output = command.output().map_err(|e| {
                format!(
                    "failed to run cargo build for patrol-server (cargo={}, target_dir={}, profile={:?}): {e}",
                    cargo.display(),
                    spec.target_dir.display(),
                    spec.profile_arg
                )
            })?;
            if !output.status.success() {
                return Err(format!(
                    "cargo build patrol-server failed (status {:?}, target_dir={}, profile={:?})\nstdout:\n{}\nstderr:\n{}",
                    output.status.code(),
                    spec.target_dir.display(),
                    spec.profile_arg,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            if !spec.expected_bin.is_file() {
                return Err(format!(
                    "expected patrol-server binary was not produced at {} (target_dir={}, profile={:?})",
                    spec.expected_bin.display(),
                    spec.target_dir.display(),
                    spec.profile_arg
                ));
            }
            Ok(spec.expected_bin)
        })
        .clone()
        .unwrap_or_else(|error| panic!("{error}"))
}

fn wait_child_timeout(
    child: &mut Child,
    timeout: Duration,
    log: &Arc<Mutex<String>>,
) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(format!("wait failed: {error}")),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "child did not exit within {timeout:?}; log:\n{}",
                log.lock().unwrap()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct LogCaptureHandles {
    log: Arc<Mutex<String>>,
    first_line: mpsc::Receiver<Result<String, String>>,
    stdout: JoinHandle<()>,
    stderr: JoinHandle<()>,
}

fn spawn_log_readers(
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
) -> LogCaptureHandles {
    let log = Arc::new(Mutex::new(String::new()));
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    let log_out = Arc::clone(&log);
    let stdout_reader = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut first_sent = false;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    log_out.lock().unwrap().push_str(&line);
                    if !first_sent {
                        let _ = tx.send(Ok(line.clone()));
                        first_sent = true;
                    }
                }
                Err(error) => {
                    if !first_sent {
                        let _ = tx.send(Err(format!("server stdout read failed: {error}")));
                    }
                    break;
                }
            }
        }
    });
    let log_err = Arc::clone(&log);
    let stderr_reader = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buffer[..n]);
                    log_err.lock().unwrap().push_str(&chunk);
                }
                Err(_) => break,
            }
        }
    });
    LogCaptureHandles {
        log,
        first_line: rx,
        stdout: stdout_reader,
        stderr: stderr_reader,
    }
}

/// Spawn an already configured command with the same streaming stdout/stderr capture used by
/// `Daemon`, wait for it, and return its exit status plus the complete captured log.
pub fn capture_command_log(mut command: Command) -> (ExitStatus, String) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn captured command");
    let stdout = child.stdout.take().expect("captured stdout");
    let stderr = child.stderr.take().expect("captured stderr");
    let handles = spawn_log_readers(stdout, stderr);
    let status = child.wait().expect("wait captured command");
    let _ = handles.stdout.join();
    let _ = handles.stderr.join();
    let text = handles.log.lock().unwrap().clone();
    (status, text)
}

pub struct Daemon {
    child: Option<Child>,
    pub addr: SocketAddr,
    pub port: u16,
    pub url: String,
    pub state: PathBuf,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    log: Arc<Mutex<String>>,
}

impl Daemon {
    pub fn start(state: &Path) -> Self {
        let bin = server_bin();
        let mut child = Command::new(&bin)
            .args([
                "--state-dir",
                state.to_str().expect("state path utf8"),
                "--port",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn patrol-server {}: {e}", bin.display()));
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let handles = spawn_log_readers(stdout, stderr);
        let log = handles.log;
        let rx = handles.first_line;
        let stdout_reader = handles.stdout;
        let stderr_reader = handles.stderr;
        let first = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                panic!("{error}; log:\n{}", log.lock().unwrap());
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                panic!(
                    "patrol-server did not announce listening address within 10s; log:\n{}",
                    log.lock().unwrap()
                );
            }
        };
        let line = first.trim();
        let Some(url) = line.strip_prefix("patrol-server listening on ") else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            panic!(
                "unexpected patrol-server stdout {line:?}; log:\n{}",
                log.lock().unwrap()
            );
        };
        let url = url.to_string();
        let addr: SocketAddr = url
            .strip_prefix("http://")
            .and_then(|text| text.parse().ok())
            .unwrap_or_else(|| panic!("invalid announced url {url:?}"));
        let daemon = Self {
            child: Some(child),
            addr,
            port: addr.port(),
            url,
            state: state.to_path_buf(),
            stdout_reader: Some(stdout_reader),
            stderr_reader: Some(stderr_reader),
            log,
        };
        daemon.wait_health();
        daemon
    }

    fn wait_health(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(response) = try_request(self.addr, "GET", "/api/health", &[], None) {
                if response.status == 200 {
                    return;
                }
            }
            if Instant::now() >= deadline {
                panic!(
                    "daemon health did not become ready within 5s; log:\n{}",
                    self.log.lock().unwrap()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn join_readers(&mut self) {
        if let Some(handle) = self.stdout_reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
    }

    /// SIGTERM + bounded wait; returns child exit status and joins pipe readers.
    pub fn terminate_graceful(&mut self) -> ExitStatus {
        let Some(mut child) = self.child.take() else {
            panic!("daemon already terminated");
        };
        let pid = child.id().to_string();
        let signal = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("send SIGTERM");
        assert!(signal.success(), "kill -TERM {pid} failed");
        let status = wait_child_timeout(&mut child, Duration::from_secs(10), &self.log)
            .unwrap_or_else(|e| panic!("{e}"));
        self.join_readers();
        status
    }

    pub fn terminate_kill(&mut self) -> ExitStatus {
        let Some(mut child) = self.child.take() else {
            panic!("daemon already terminated");
        };
        let pid = child.id().to_string();
        let _ = Command::new("kill")
            .args(["-KILL", &pid])
            .status()
            .expect("send SIGKILL");
        let status = wait_child_timeout(&mut child, Duration::from_secs(10), &self.log)
            .unwrap_or_else(|e| panic!("{e}"));
        self.join_readers();
        status
    }

    pub fn admin_key_hex(&self) -> String {
        hex_encode(&fs::read(self.state.join("admin.key")).expect("read admin.key"))
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("daemon running").id()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
            if wait_child_timeout(&mut child, Duration::from_secs(3), &self.log).is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.join_readers();
    }
}

pub fn run_server_expect_fail(state: &Path) -> (ExitStatus, String) {
    let bin = server_bin();
    let mut child = Command::new(&bin)
        .args([
            "--state-dir",
            state.to_str().expect("state path utf8"),
            "--port",
            "0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn second daemon");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("wait second daemon") {
            let output = child.wait_with_output().expect("collect second daemon");
            return (status, String::from_utf8_lossy(&output.stderr).to_string());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("second daemon did not exit promptly");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {}", self.body_text()))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub fn parse_http_response(bytes: &[u8]) -> HttpResponse {
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("http header terminator");
    let head = String::from_utf8_lossy(&bytes[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("numeric status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let body = bytes[split + 4..].to_vec();
    HttpResponse {
        status,
        headers,
        body,
    }
}

pub fn raw_http(addr: SocketAddr, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(12)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(request)?;
    stream.flush()?;
    let mut out = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buffer[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = out.windows(4).position(|window| window == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&out[..pos]).to_lowercase();
                        let content_length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok());
                        if let Some(length) = content_length {
                            expected_total = Some(pos + 4 + length);
                        }
                    }
                }
                if let Some(total) = expected_total {
                    if out.len() >= total {
                        break;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
            Err(error) => return Err(error),
        }
    }
    Ok(out)
}

pub fn build_raw_request(
    method: &str,
    path: &str,
    host: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Vec<u8> {
    let mut raw = format!("{method} {path} HTTP/1.1\r\n");
    if let Some(host) = host {
        raw.push_str(&format!("Host: {host}\r\n"));
    }
    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_content_type = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        if name.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        raw.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_connection {
        raw.push_str("Connection: close\r\n");
    }
    if let Some(body) = body {
        if !has_content_length {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        if !has_content_type {
            raw.push_str("Content-Type: application/json\r\n");
        }
        raw.push_str("\r\n");
        raw.push_str(body);
    } else {
        raw.push_str("\r\n");
    }
    raw.into_bytes()
}

pub fn try_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> io::Result<HttpResponse> {
    let default_host = format!("127.0.0.1:{}", addr.port());
    let has_host = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"));
    let host = if has_host {
        None
    } else {
        Some(default_host.as_str())
    };
    let raw = build_raw_request(method, path, host, headers, body);
    let bytes = raw_http(addr, &raw)?;
    Ok(parse_http_response(&bytes))
}

pub fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    try_request(addr, method, path, headers, body).expect("http exchange")
}

pub fn post_json(addr: SocketAddr, pat: &str, path: &str, body: &str) -> HttpResponse {
    request(
        addr,
        "POST",
        path,
        &[
            ("Authorization", &format!("Bearer {pat}")),
            ("Content-Type", "application/json"),
        ],
        Some(body),
    )
}

pub fn get_json(addr: SocketAddr, pat: &str, path: &str) -> HttpResponse {
    request(
        addr,
        "GET",
        path,
        &[
            ("Authorization", &format!("Bearer {pat}")),
            ("Content-Type", "application/json"),
        ],
        None,
    )
}

pub fn web_post(addr: SocketAddr, session: &WebSession, path: &str, body: &str) -> HttpResponse {
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("http://{host}");
    request(
        addr,
        "POST",
        path,
        &[
            ("Cookie", session.cookie.as_str()),
            ("Origin", origin.as_str()),
            ("X-Patrol-CSRF", session.csrf.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(body),
    )
}

#[derive(Clone, Debug)]
pub struct WebSession {
    pub cookie: String,
    pub csrf: String,
    pub session_id: String,
    pub status: u16,
}

pub fn web_login(addr: SocketAddr, username: &str, password: &str) -> WebSession {
    let port = addr.port();
    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://{host}");
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    let response = request(
        addr,
        "POST",
        "/api/auth/login",
        &[("Origin", origin.as_str())],
        Some(&body),
    );
    let status = response.status;
    let cookie = response
        .header("set-cookie")
        .map(|value| value.split(';').next().unwrap_or("").to_string())
        .unwrap_or_default();
    let json = if status == 200 {
        response.json()
    } else {
        serde_json::Value::Null
    };
    let csrf = json
        .get("csrf")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string();
    let session_id = json
        .get("session_id")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string();
    WebSession {
        cookie,
        csrf,
        session_id,
        status,
    }
}

pub fn cli_login(addr: SocketAddr, username: &str, password: &str) -> HttpResponse {
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    request(
        addr,
        "POST",
        "/api/auth/cli/login",
        &[
            ("X-Patrol-Client", "cli"),
            ("Content-Type", "application/json"),
        ],
        Some(&body),
    )
}

pub fn pat_for(addr: SocketAddr, username: &str, password: &str) -> String {
    let response = cli_login(addr, username, password);
    assert_eq!(response.status, 200, "{}", response.body_text());
    response.json()["token"]
        .as_str()
        .expect("pat token")
        .to_string()
}

pub fn admin_post(
    addr: SocketAddr,
    path: &str,
    admin_pat: &str,
    admin_key: &str,
    body: &str,
) -> HttpResponse {
    request(
        addr,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {admin_pat}")),
            ("X-Patrol-Admin-Key", admin_key),
        ],
        Some(body),
    )
}

pub fn admin_get(addr: SocketAddr, path: &str, admin_pat: &str, admin_key: &str) -> HttpResponse {
    request(
        addr,
        "GET",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {admin_pat}")),
            ("X-Patrol-Admin-Key", admin_key),
        ],
        None,
    )
}

pub fn add_card(addr: SocketAddr, pat: &str, request_id: &str, key: &str) -> String {
    add_card_with_payload(addr, pat, request_id, key, None)
}

pub fn add_card_with_payload(
    addr: SocketAddr,
    pat: &str,
    request_id: &str,
    key: &str,
    payload: Option<&str>,
) -> String {
    let body = match payload {
        Some(payload) => format!(
            r#"{{"request_id":"{request_id}","repo":"repo","key":"{key}","title":"T","payload":{payload}}}"#
        ),
        None => {
            format!(r#"{{"request_id":"{request_id}","repo":"repo","key":"{key}","title":"T"}}"#)
        }
    };
    let response = post_json(addr, pat, "/api/cards", &body);
    assert_eq!(response.status, 200, "{}", response.body_text());
    response.json()["card"]["id"].as_str().unwrap().to_string()
}

pub fn wait_card_state(addr: SocketAddr, pat: &str, card_id: &str, state: &str) -> HttpResponse {
    let started = Instant::now();
    loop {
        let show = get_json(addr, pat, &format!("/api/cards/{card_id}"));
        if show.status == 200 && show.json()["card"]["state"] == state {
            return show;
        }
        if started.elapsed() > Duration::from_secs(10) {
            panic!(
                "timed out waiting for card {card_id} state {state}: {}",
                show.body_text()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub struct Fixture {
    pub admin_pat: String,
    pub op1_pat: String,
    pub op2_pat: String,
    pub viewer_pat: String,
    pub admin_key: String,
    pub admin_web: WebSession,
    pub op1_web: WebSession,
    pub op2_web: WebSession,
    pub viewer_web: WebSession,
}

pub fn fixture(daemon: &Daemon) -> Fixture {
    let addr = daemon.addr;
    let admin_pat = pat_for(addr, ADMIN_USER, ADMIN_PASSWORD);
    let op1_pat = pat_for(addr, OP1_USER, OPERATOR_PASSWORD);
    let op2_pat = pat_for(addr, OP2_USER, OPERATOR_PASSWORD);
    let viewer_pat = pat_for(addr, VIEWER_USER, VIEWER_PASSWORD);
    let admin_web = web_login(addr, ADMIN_USER, ADMIN_PASSWORD);
    let op1_web = web_login(addr, OP1_USER, OPERATOR_PASSWORD);
    let op2_web = web_login(addr, OP2_USER, OPERATOR_PASSWORD);
    let viewer_web = web_login(addr, VIEWER_USER, VIEWER_PASSWORD);
    assert_eq!(admin_web.status, 200);
    assert_eq!(op1_web.status, 200);
    assert_eq!(op2_web.status, 200);
    assert_eq!(viewer_web.status, 200);
    Fixture {
        admin_pat,
        op1_pat,
        op2_pat,
        viewer_pat,
        admin_key: daemon.admin_key_hex(),
        admin_web,
        op1_web,
        op2_web,
        viewer_web,
    }
}

pub fn run_cli_bin(args: &[&str]) -> Output {
    Command::new(patrol_bin())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run patrol binary")
}

pub struct PromptState {
    answers: Vec<String>,
    pub labels: Vec<String>,
}

impl PromptState {
    pub fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers.iter().map(|answer| answer.to_string()).collect(),
            labels: Vec::new(),
        }
    }

    fn prompt(&mut self, label: &str) -> Result<String, CliError> {
        self.labels.push(label.to_string());
        if self.answers.is_empty() {
            return Err(CliError::Failed("unexpected prompt".to_string()));
        }
        Ok(self.answers.remove(0))
    }
}

pub fn run_cli_lib(
    args: &[String],
    euid: u32,
    tty: bool,
    prompts: &[&str],
) -> (Result<(), CliError>, String, Vec<String>) {
    let mut output = Vec::new();
    let mut prompt_state = PromptState::new(prompts);
    let result = {
        let mut ctx = CliContext {
            euid,
            tty,
            now: now_ms(),
            out: &mut output,
            prompt: &mut |label| prompt_state.prompt(label),
        };
        run(args.to_vec(), &mut ctx)
    };
    (
        result,
        String::from_utf8(output).expect("utf8 cli output"),
        prompt_state.labels,
    )
}

pub fn admin_session_revoke(
    addr: SocketAddr,
    admin_pat: &str,
    admin_key: &str,
    session_id: &str,
    request_id: &str,
) -> HttpResponse {
    admin_post(
        addr,
        &format!("/api/admin/sessions/{session_id}/revoke"),
        admin_pat,
        admin_key,
        &format!(r#"{{"request_id":"{request_id}"}}"#),
    )
}

pub fn logout_web(addr: SocketAddr, session: &WebSession) -> HttpResponse {
    web_post(addr, session, "/api/auth/logout", "{}")
}

pub fn session_cookie_header(addr: SocketAddr) -> String {
    format!("patrol_session_{}", addr.port())
}

/// Minimal blocking SSE client over a raw loopback socket.
pub struct SseClient {
    stream: TcpStream,
    raw: Vec<u8>,
    consumed: usize,
    text: String,
    events: Vec<serde_json::Value>,
    pub eof: bool,
    pub status: u16,
    headers: HashMap<String, String>,
}

impl SseClient {
    pub fn open(addr: SocketAddr, extra_headers: &[(&str, &str)]) -> Self {
        let stream = TcpStream::connect(addr).expect("connect SSE");
        Self::from_stream(stream, addr, extra_headers, false)
    }

    /// Open a stopped client with a small receive buffer (stops reading after headers).
    pub fn open_stopped(
        addr: SocketAddr,
        extra_headers: &[(&str, &str)],
        recv_buffer: u32,
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stream = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(recv_buffer).unwrap();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        Self::from_stream(stream, addr, extra_headers, false)
    }

    fn from_stream(
        mut stream: TcpStream,
        addr: SocketAddr,
        extra_headers: &[(&str, &str)],
        _stop_reading: bool,
    ) -> Self {
        let host = format!("127.0.0.1:{}", addr.port());
        let has_host = extra_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"));
        let mut request = if has_host {
            "GET /api/events HTTP/1.1\r\n".to_string()
        } else {
            format!("GET /api/events HTTP/1.1\r\nHost: {host}\r\n")
        };
        request.push_str("Connection: close\r\n");
        for (name, value) in extra_headers {
            if !name.eq_ignore_ascii_case("host") {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        request.push_str("\r\n");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => panic!("SSE connection closed before headers"),
                Ok(_) => {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                Err(error) => panic!("read SSE headers: {error}"),
            }
        }
        let head_text = String::from_utf8(head).unwrap();
        let mut lines = head_text.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|text| text.parse().ok())
            .expect("status code");
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        Self {
            stream,
            raw: Vec::new(),
            consumed: 0,
            text: String::new(),
            events: Vec::new(),
            eof: false,
            status,
            headers,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn assert_sse_headers(&self) {
        assert_eq!(self.status, 200);
        assert_eq!(self.header("content-type"), Some("text/event-stream"));
        assert_eq!(self.header("cache-control"), Some("no-store"));
        assert_eq!(self.header("x-content-type-options"), Some("nosniff"));
    }

    fn decode(&mut self) {
        if self.status != 200 || self.eof {
            return;
        }
        loop {
            let rest = &self.raw[self.consumed..];
            let Some(pos) = rest.windows(2).position(|window| window == b"\r\n") else {
                break;
            };
            let line = std::str::from_utf8(&rest[..pos]).unwrap_or("").trim();
            let Some(size) = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16).ok()
            else {
                break;
            };
            let data_start = self.consumed + pos + 2;
            if size == 0 {
                self.eof = true;
                self.consumed = self.raw.len();
                break;
            }
            if self.raw.len() < data_start + size + 2 {
                break;
            }
            let chunk = self.raw[data_start..data_start + size].to_vec();
            self.text.push_str(&String::from_utf8_lossy(&chunk));
            self.consumed = data_start + size + 2;
            self.parse_text();
        }
    }

    fn parse_text(&mut self) {
        while let Some(index) = self.text.find("\n\n") {
            let event = self.text[..index].to_string();
            self.text.drain(..index + 2);
            let mut data: Vec<&str> = Vec::new();
            for line in event.lines() {
                if let Some(rest) = line.strip_prefix("data:") {
                    data.push(rest.strip_prefix(' ').unwrap_or(rest));
                }
            }
            if data.is_empty() {
                continue;
            }
            let joined = data.join("\n");
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&joined) {
                self.events.push(value);
            }
        }
    }

    fn read_some(&mut self, timeout: Duration) -> bool {
        if timeout.is_zero() {
            return false;
        }
        self.stream.set_read_timeout(Some(timeout)).unwrap();
        let mut buf = [0u8; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => {
                self.eof = true;
                self.parse_text();
                false
            }
            Ok(n) => {
                self.raw.extend_from_slice(&buf[..n]);
                self.decode();
                true
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => {
                self.eof = true;
                false
            }
        }
    }

    pub fn next_event(&mut self, timeout: Duration) -> Option<serde_json::Value> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.events.is_empty() {
                return Some(self.events.remove(0));
            }
            if self.eof {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            self.read_some(remaining.min(Duration::from_millis(50)));
        }
    }

    pub fn wait_eof(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.eof {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            self.read_some(remaining.min(Duration::from_millis(50)));
        }
    }
}

pub fn assert_state_permissions(state: &Path, uid: u32) {
    let dir = fs::symlink_metadata(state).expect("state metadata");
    assert!(dir.is_dir());
    assert_eq!(dir.uid(), uid);
    assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    for dir_name in ["backups", "fake-effects"] {
        let path = state.join(dir_name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            assert!(meta.is_dir(), "{dir_name} must be a directory");
            assert_eq!(meta.uid(), uid);
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }
    }
    for file_name in [
        "patrol.db",
        "patrol.db-wal",
        "patrol.db-shm",
        "patrol.lock",
        "admin.key",
        "blind.key",
    ] {
        let path = state.join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            assert!(
                !meta.file_type().is_symlink(),
                "{file_name} must not be symlink"
            );
            assert!(meta.is_file(), "{file_name} must be regular file");
            assert_eq!(meta.nlink(), 1, "{file_name} must be single-link");
            assert_eq!(meta.uid(), uid, "{file_name} owner mismatch");
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "{file_name} mode must be 0600"
            );
        }
    }
}

/// Run a command under `script` with a real pseudo-TTY, feeding password when prompted.
pub fn run_script_login(url: &str, username: &str, password: &str, token_file: &Path) -> Output {
    let patrol = patrol_bin();
    let mut command;
    #[cfg(target_os = "macos")]
    {
        command = Command::new("script");
        command
            .arg("-q")
            .arg("/dev/null")
            .arg(patrol)
            .arg("login")
            .arg("--url")
            .arg(url)
            .arg("--username")
            .arg(username)
            .arg("--token-file")
            .arg(token_file);
    }
    #[cfg(target_os = "linux")]
    {
        fn quote(arg: &str) -> String {
            format!("'{}'", arg.replace('\'', "'\\''"))
        }
        let line = format!(
            "{} login --url {} --username {} --token-file {}",
            quote(patrol),
            quote(url),
            quote(username),
            quote(&token_file.to_string_lossy())
        );
        command = Command::new("script");
        command.arg("-qec").arg(line).arg("/dev/null");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    compile_error!("unsupported OS for script TTY smoke");
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => panic!(
            "TTY smoke requires `script` (macOS: script -q /dev/null cmd; Linux: script -qec cmd /dev/null): spawn failed: {error}"
        ),
    };
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out_log = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err_log = Arc::new(Mutex::new(Vec::<u8>::new()));
    let out_log_thread = Arc::clone(&out_log);
    let out_handle = std::thread::spawn(move || {
        let mut reader = stdout;
        let mut buffer = [0u8; 256];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => out_log_thread
                    .lock()
                    .unwrap()
                    .extend_from_slice(&buffer[..n]),
                Err(_) => break,
            }
        }
    });
    let err_log_thread = Arc::clone(&err_log);
    let err_handle = std::thread::spawn(move || {
        let mut reader = stderr;
        let mut buffer = [0u8; 256];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => err_log_thread
                    .lock()
                    .unwrap()
                    .extend_from_slice(&buffer[..n]),
                Err(_) => break,
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut sent = false;
    loop {
        if !sent {
            let text = String::from_utf8_lossy(&out_log.lock().unwrap()).to_lowercase();
            if text.contains("password") {
                stdin.write_all(format!("{password}\n").as_bytes()).unwrap();
                stdin.flush().unwrap();
                sent = true;
            }
        }
        if let Some(status) = child.try_wait().expect("try_wait script") {
            drop(stdin);
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Output {
                status,
                stdout: out_log.lock().unwrap().clone(),
                stderr: err_log.lock().unwrap().clone(),
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
            panic!(
                "TTY smoke timed out under `script` (sent_password={sent}); stdout={:?} stderr={:?}",
                String::from_utf8_lossy(&out_log.lock().unwrap()),
                String::from_utf8_lossy(&err_log.lock().unwrap())
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
