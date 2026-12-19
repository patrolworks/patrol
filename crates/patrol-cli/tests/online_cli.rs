//! External tests for online CLI commands over real loopback HTTP.

use std::fs::{self, DirBuilder, Permissions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use patrol_cli::{online, run, CliContext, CliError};
use patrol_server::{start, ServerConfig};
use patrol_store::{Store, StoreConfig, StoreError};

const NOW: i64 = 1_700_000_000_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-cli-online-{label}-{}-{counter}",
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

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

struct PromptState {
    answers: Vec<String>,
    labels: Vec<String>,
}

impl PromptState {
    fn new(answers: &[&str]) -> Self {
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

fn run_lib(
    args: &[&str],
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
            now: NOW,
            out: &mut output,
            prompt: &mut |label| prompt_state.prompt(label),
        };
        run(args.iter().map(|arg| arg.to_string()).collect(), &mut ctx)
    };
    (
        result,
        String::from_utf8(output).expect("utf8 output"),
        prompt_state.labels,
    )
}

fn bootstrap_state(dir: &TestDir, state: &Path) {
    let args = [
        "bootstrap",
        "--state-dir",
        state.to_str().unwrap(),
        "--username",
        "admin",
    ];
    let (result, _, _) = run_lib(
        &args,
        dir.uid(),
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?}");
}

fn run_binary(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_patrol"));
    command.args(args).stdin(Stdio::null());
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run patrol binary")
}

fn write_pat_file(path: &Path, uid: u32) -> String {
    let pat = format!("patrol_pat_{}", "a".repeat(64));
    fs::write(path, format!("{pat}\n")).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    let meta = fs::symlink_metadata(path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), uid);
    pat
}

#[test]
fn login_add_show_board_with_daemon_lock_and_init_alias() {
    run_async(async {
        let dir = TestDir::new("online-flow");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let url = server.url();
        let addr = server.local_addr();
        let uid = dir.uid();
        // Daemon holds patrol.lock; online CLI must work without opening the store.
        let locked = Store::open(StoreConfig::new(&state), NOW);
        assert!(matches!(locked, Err(StoreError::Locked)));

        // Online commands reject --state-dir before any network/store work.
        let rejected = run_binary(
            &[
                "show",
                "--url",
                &url,
                "--token-file",
                dir.path.join("unused.token").to_str().unwrap(),
                "--card-id",
                "card_x",
                "--state-dir",
                state.to_str().unwrap(),
            ],
            &[],
        );
        assert_eq!(rejected.status.code(), Some(2));
        let rejected_err = String::from_utf8_lossy(&rejected.stderr);
        assert!(rejected_err.contains("unknown option"), "{rejected_err}");
        assert!(!rejected_err.contains(&format!("patrol_pat_{}", "a".repeat(64))));

        // login: TTY prompt once, writes 0600 PAT file, prints token once.
        let token_file = dir.path.join("admin.token");
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            uid,
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(prompts, vec!["Password: ".to_string()]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out:?}");
        assert!(lines[0].starts_with("token-id: tok_"));
        assert!(lines[1].starts_with("expires-at: "));
        let raw_pat = lines[2];
        assert!(patrol_auth::is_valid_pat(raw_pat));
        assert_eq!(out.matches(raw_pat).count(), 1);
        assert!(!out.contains("admin-password-123"));
        let meta = fs::symlink_metadata(&token_file).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        let pat_file_contents = fs::read_to_string(&token_file).unwrap();
        assert_eq!(pat_file_contents, format!("{raw_pat}\n"));
        assert!(pat_file_contents.ends_with('\n'));
        assert_eq!(
            pat_file_contents.matches('\n').count(),
            1,
            "exactly one final newline"
        );

        // Login non-TTY refuses without prompting or issuing.
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                dir.path.join("nontty.token").to_str().unwrap(),
            ],
            uid,
            false,
            &["admin-password-123"],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(format!("{result:?}").contains("TTY"));
        assert!(out.is_empty());
        assert!(prompts.is_empty());

        // add via real binary: Bearer + Host + JSON; stdout JSON DTO, no secrets.
        let add_args = [
            "add",
            "--url",
            &url,
            "--token-file",
            token_file.to_str().unwrap(),
            "--repo",
            "team",
            "--key",
            "R1",
            "--title",
            "Online Card",
            "--kind",
            "card",
            "--request-id",
            "cli-req-1",
        ];
        let first = run_binary(&add_args, &[]);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        let first_out = String::from_utf8(first.stdout).unwrap();
        assert!(!first_out.contains(raw_pat));
        let first_json: serde_json::Value = serde_json::from_str(first_out.trim()).unwrap();
        let card_id = first_json["card"]["id"].as_str().unwrap().to_string();
        assert_eq!(first_json["card"]["title"], "Online Card");
        assert_eq!(first_json["card"]["version"], 0);
        assert_eq!(first_json["card"]["state"], "backlog");
        // Retry with the same request_id replays the stored result exactly (no duplicate).
        let replay = run_binary(&add_args, &[]);
        assert!(
            replay.status.success(),
            "{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        assert_eq!(String::from_utf8(replay.stdout).unwrap(), first_out);

        // 409 request mismatch and duplicate key display error/card state without secrets.
        let mismatch = run_binary(
            &[
                "add",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "team",
                "--key",
                "R1",
                "--title",
                "Different Title",
                "--request-id",
                "cli-req-1",
            ],
            &[],
        );
        assert_eq!(mismatch.status.code(), Some(1));
        let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
        assert!(mismatch_err.contains("request_mismatch"), "{mismatch_err}");
        assert!(!mismatch_err.contains(raw_pat));
        let duplicate = run_binary(
            &[
                "add",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "team",
                "--key",
                "R1",
                "--title",
                "Duplicate",
                "--request-id",
                "cli-req-2",
            ],
            &[],
        );
        assert_eq!(duplicate.status.code(), Some(1));
        let duplicate_err = String::from_utf8_lossy(&duplicate.stderr);
        assert!(
            duplicate_err.contains("invalid_transition"),
            "{duplicate_err}"
        );
        assert!(duplicate_err.contains("version=0"), "{duplicate_err}");
        assert!(duplicate_err.contains("state=backlog"), "{duplicate_err}");
        assert!(duplicate_err.contains(&card_id), "{duplicate_err}");
        assert!(!duplicate_err.contains(raw_pat));

        // show (both --id and --card-id) and board through the same daemon.
        for flag in ["--id", "--card-id"] {
            let show = run_binary(
                &[
                    "show",
                    "--url",
                    &url,
                    "--token-file",
                    token_file.to_str().unwrap(),
                    flag,
                    &card_id,
                ],
                &[],
            );
            assert!(
                show.status.success(),
                "{}",
                String::from_utf8_lossy(&show.stderr)
            );
            let show_out = String::from_utf8(show.stdout).unwrap();
            let show_json: serde_json::Value = serde_json::from_str(show_out.trim()).unwrap();
            assert_eq!(show_json["card"]["id"], card_id.as_str());
            assert_eq!(show_json["executions"], serde_json::json!([]));
            assert!(show_json["selection_id"].is_null());
            assert!(!show_out.contains("payload"));
        }
        let board = run_binary(
            &[
                "board",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "team",
                "--limit",
                "10",
            ],
            &[],
        );
        assert!(
            board.status.success(),
            "{}",
            String::from_utf8_lossy(&board.stderr)
        );
        let board_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(board.stdout).unwrap().trim()).unwrap();
        assert_eq!(board_json["cards"].as_array().unwrap().len(), 1);
        assert_eq!(board_json["cards"][0]["id"], card_id.as_str());

        // Token file permissions are enforced client-side.
        let loose = dir.path.join("loose.token");
        fs::write(&loose, format!("{raw_pat}\n")).unwrap();
        fs::set_permissions(&loose, Permissions::from_mode(0o644)).unwrap();
        let loose_result = run_binary(
            &[
                "board",
                "--url",
                &url,
                "--token-file",
                loose.to_str().unwrap(),
                "--repo",
                "team",
            ],
            &[],
        );
        assert_eq!(loose_result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&loose_result.stderr).contains("0600"));

        // Daemon still owns patrol.lock after online operations.
        assert!(matches!(
            Store::open(StoreConfig::new(&state), NOW),
            Err(StoreError::Locked)
        ));
        let health = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        assert!(health.is_ok());

        let _ = uid;
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        // Lock released; card/audit persisted once.
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.cards_by_repo("team").unwrap().len(), 1);
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.add" && entry.result == "ok")
                .count(),
            1
        );
        assert!(!format!("{audits:?}").contains(raw_pat));
        drop(view);
        drop(store);

        // `patrol init` is a thin alias of offline bootstrap.
        let init_state = dir.path.join("init-state");
        let (result, out, prompts) = run_lib(
            &[
                "init",
                "--state-dir",
                init_state.to_str().unwrap(),
                "--username",
                "rootadmin",
            ],
            dir.uid(),
            true,
            &["init-password-123", "init-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(out.contains("bootstrap: admin created"), "{out}");
        assert_eq!(
            prompts,
            vec![
                "First admin password: ".to_string(),
                "Confirm password: ".to_string()
            ]
        );
        let store = Store::open(StoreConfig::new(&init_state), NOW).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(
            view.user_by_username("rootadmin").unwrap().unwrap().role,
            patrol_auth::UserRole::Admin
        );
        drop(view);
        drop(store);

        // Help documents online commands and update keeps offline commands.
        let help = run_binary(&["--help"], &[]);
        assert!(help.status.success());
        let help_text = String::from_utf8(help.stdout).unwrap();
        for needle in [
            "init",
            "bootstrap",
            "doctor",
            "login",
            "add",
            "show",
            "board",
            "--url",
            "127.0.0.1",
            "[::1]",
            "--state-dir",
        ] {
            assert!(help_text.contains(needle), "help missing {needle}");
        }
    });
}

#[test]
fn login_publication_failure_revokes_issued_token_and_never_prints_secret() {
    run_async(async {
        let dir = TestDir::new("online-compensation");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let url = server.url();
        let uid = dir.uid();
        let password = "admin-password-123";

        // Failure injection 1: existing loose file fails publication after PAT issuance.
        let loose = dir.path.join("loose.token");
        fs::write(&loose, b"keep-me").unwrap();
        fs::set_permissions(&loose, Permissions::from_mode(0o644)).unwrap();
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                loose.to_str().unwrap(),
            ],
            uid,
            true,
            &[password],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        let rendered = format!("{result:?}");
        assert!(rendered.contains("0600"), "{rendered}");
        assert!(rendered.contains("revoked"), "{rendered}");
        assert!(!rendered.contains(password));
        assert!(!rendered.contains("patrol_pat_"));
        assert!(
            out.is_empty(),
            "token must never print on failed publication"
        );
        assert_eq!(prompts, vec!["Password: ".to_string()]);
        assert_eq!(fs::read(&loose).unwrap(), b"keep-me");

        // Reserved final basename is refused before issuing a token (no prompt/network).
        let reserved = dir.path.join("patrol.db");
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                reserved.to_str().unwrap(),
            ],
            uid,
            true,
            &[password],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(format!("{result:?}").contains("reserved"), "{result:?}");
        assert!(out.is_empty());
        assert!(prompts.is_empty());
        assert!(!reserved.exists());

        // Failure injection 2: destination is a directory -> fails publication -> revokes.
        let destination_dir = dir.path.join("destination-dir");
        DirBuilder::new()
            .mode(0o700)
            .create(&destination_dir)
            .unwrap();
        let (result, out, _) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                destination_dir.to_str().unwrap(),
            ],
            uid,
            true,
            &[password],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        let rendered = format!("{result:?}");
        assert!(rendered.contains("regular file"), "{rendered}");
        assert!(rendered.contains("revoked"), "{rendered}");
        assert!(!rendered.contains("patrol_pat_"));
        assert!(out.is_empty());
        // No temporary files left behind in the target directory.
        let leftovers: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with(".patrol-token-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        let tokens = view.tokens_for_user("admin").unwrap();
        assert_eq!(tokens.len(), 2, "two PATs were issued then compensated");
        assert!(
            tokens.iter().all(|token| token.revoked_at.is_some()),
            "{tokens:?}"
        );
        let audits = view.audit_entries().unwrap();
        let cli_logins = audits
            .iter()
            .filter(|entry| entry.action == "auth.login.cli" && entry.result == "ok")
            .count();
        assert_eq!(cli_logins, 2);
        let logouts = audits
            .iter()
            .filter(|entry| entry.action == "auth.logout" && entry.result == "ok")
            .count();
        assert_eq!(
            logouts, 2,
            "each failed publication revokes via authenticated logout"
        );
        let rendered = format!("{audits:?}{tokens:?}");
        assert!(!rendered.contains("patrol_pat_"));
        assert!(!rendered.contains(password));
        drop(view);
        drop(store);
    });
}

#[test]
fn login_wrong_password_throttle_and_root_refusal_do_not_leak_secrets() {
    run_async(async {
        let dir = TestDir::new("online-login-errors");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let url = server.url();
        let uid = dir.uid();
        let token_file = dir.path.join("login.token");

        // Wrong password: generic failure, no token printed, password not echoed.
        let secret = "wrong-password-123";
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            uid,
            true,
            &[secret],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        let rendered = format!("{result:?}");
        assert!(rendered.contains("401"), "{rendered}");
        assert!(rendered.contains("invalid_credentials"), "{rendered}");
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("patrol_pat_"));
        assert!(out.is_empty());
        assert_eq!(prompts, vec!["Password: ".to_string()]);
        assert!(!token_file.exists());

        // Root refusal occurs before prompt/network/fs.
        let (result, out, prompts) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            0,
            true,
            &["admin-password-123"],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(format!("{result:?}").contains("root"));
        assert!(out.is_empty());
        assert!(prompts.is_empty());
        assert!(!token_file.exists());

        // Repeated wrong password eventually maps 429 throttle without secrets.
        let mut saw_throttle = false;
        for attempt in 0..7 {
            let (result, out, _) = run_lib(
                &[
                    "login",
                    "--url",
                    &url,
                    "--username",
                    "admin",
                    "--token-file",
                    token_file.to_str().unwrap(),
                ],
                uid,
                true,
                &[secret],
            );
            assert!(
                matches!(result, Err(CliError::Failed(_))),
                "attempt {attempt}"
            );
            let rendered = format!("{result:?}");
            assert!(!rendered.contains(secret));
            assert!(!rendered.contains("patrol_pat_"));
            assert!(out.is_empty());
            if rendered.contains("429") || rendered.contains("throttled") {
                saw_throttle = true;
                break;
            }
        }
        assert!(
            saw_throttle,
            "expected 429 throttle after repeated failures"
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

fn fake_redirect_origin(
    response: String,
) -> (
    SocketAddr,
    std::sync::mpsc::Receiver<()>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept origin");
        let _ = sender.send(());
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    seen.extend_from_slice(&buf[..n]);
                    if seen.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    (addr, receiver, handle)
}

fn assert_no_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok(_) => panic!("unfollowed target received a connection"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("accept check failed: {error}"),
        }
    }
}

#[test]
fn uri_validation_and_proxy_redirect_are_disabled_with_zero_requests() {
    let dir = TestDir::new("online-uri");
    let uid = dir.uid();
    let token_file = dir.path.join("pat.token");
    write_pat_file(&token_file, uid);

    // Strict literal loopback URL parser matrix.
    for valid in [
        "http://127.0.0.1:8080",
        "http://[::1]:65535",
        "http://127.0.0.1:1",
    ] {
        let parsed =
            online::parse_loopback_url(valid).unwrap_or_else(|error| panic!("{valid}: {error:?}"));
        if valid.contains("[::1]") {
            assert!(parsed.ipv6);
            assert_eq!(parsed.host_name(), "[::1]");
        } else {
            assert!(!parsed.ipv6);
            assert_eq!(parsed.host_name(), "127.0.0.1");
        }
    }
    for bad in [
        "http://localhost:8080",
        "http://LOCALHOST:8080",
        "http://127.0.0.2:8080",
        "https://127.0.0.1:8080",
        "HTTP://127.0.0.1:8080",
        "http://127.0.0.1",
        "http://127.0.0.1:",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:abc",
        "http://127.0.0.1:080",
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/path",
        "http://127.0.0.1:8080?x=1",
        "http://127.0.0.1:8080#frag",
        "http://user@127.0.0.1:8080",
        "http://127.0.0.1:8080:90",
        "http://[::2]:8080",
        "http://[::1]:8080:90",
        "http://[::1]:0",
        "http://::1:8080",
        "http://127.0.0.1:8080\\path",
        " 127.0.0.1:8080",
    ] {
        assert!(
            online::parse_loopback_url(bad).is_err(),
            "accepted bad url {bad:?}"
        );
        let output = run_binary(
            &[
                "board",
                "--url",
                bad,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "r",
            ],
            &[],
        );
        assert_eq!(output.status.code(), Some(1), "{bad}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--url"), "{bad}: {stderr}");
        assert!(!stderr.contains("patrol_pat_"));
    }

    // Proxy env and redirect target listeners must receive zero requests.
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let (origin_addr, origin_hit, origin_handle) = fake_redirect_origin(redirect);
    let proxy_value = format!("http://{proxy_addr}");
    let envs = [
        ("HTTP_PROXY", proxy_value.as_str()),
        ("http_proxy", proxy_value.as_str()),
        ("HTTPS_PROXY", proxy_value.as_str()),
        ("ALL_PROXY", proxy_value.as_str()),
        ("all_proxy", proxy_value.as_str()),
    ];
    let output = run_binary(
        &[
            "board",
            "--url",
            &format!("http://{origin_addr}"),
            "--token-file",
            token_file.to_str().unwrap(),
            "--repo",
            "r",
        ],
        &envs,
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("302") || stderr.contains("redirect"),
        "{stderr}"
    );
    assert!(!stderr.contains("patrol_pat_"));
    assert!(
        origin_hit.recv_timeout(Duration::from_secs(2)).is_ok(),
        "origin must receive the direct request"
    );
    origin_handle.join().unwrap();
    assert_no_connection(&target_listener);
    assert_no_connection(&proxy_listener);
}

#[test]
fn admin_key_file_helper_and_online_source_boundary() {
    let source = include_str!("../src/online.rs");
    assert!(
        !source.contains("patrol_store"),
        "online.rs must not import patrol_store"
    );
    assert!(!source.contains("Store::open"));

    let dir = TestDir::new("online-keyfile");
    let uid = dir.uid();
    let key_path = dir.path.join("admin.key");
    let key_bytes: Vec<u8> = (0u8..32).collect();
    fs::write(&key_path, &key_bytes).unwrap();
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    let hex = online::read_admin_key_file_hex(&key_path, uid).unwrap();
    assert_eq!(hex.len(), 64);
    assert_eq!(
        hex,
        key_bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    // Loose permissions, symlink, hardlink, wrong owner and wrong length rejected.
    fs::set_permissions(&key_path, Permissions::from_mode(0o644)).unwrap();
    assert!(online::read_admin_key_file_hex(&key_path, uid).is_err());
    fs::set_permissions(&key_path, Permissions::from_mode(0o600)).unwrap();
    let link = dir.path.join("key-link");
    std::os::unix::fs::symlink(&key_path, &link).unwrap();
    assert!(online::read_admin_key_file_hex(&link, uid).is_err());
    let hard = dir.path.join("key-hard");
    fs::hard_link(&key_path, &hard).unwrap();
    assert!(online::read_admin_key_file_hex(&hard, uid).is_err());
    fs::remove_file(&hard).unwrap();
    assert!(online::read_admin_key_file_hex(&key_path, uid.wrapping_add(1)).is_err());
    let short = dir.path.join("short.key");
    fs::write(&short, vec![1u8; 31]).unwrap();
    fs::set_permissions(&short, Permissions::from_mode(0o600)).unwrap();
    assert!(online::read_admin_key_file_hex(&short, uid).is_err());
}

fn read_one_http_request(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    header_end = data.windows(4).position(|w| w == b"\r\n\r\n");
                }
                if let Some(pos) = header_end {
                    let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                    let content_length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if data.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    data
}

fn read_one_http_response(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut expected = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if expected.is_none() {
                    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse::<usize>().ok());
                        if let Some(length) = length {
                            expected = Some(pos + 4 + length);
                        }
                    }
                }
                if let Some(total) = expected {
                    if data.len() >= total {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    data
}

fn has_raw_unsafe_output_char(text: &str) -> bool {
    text.chars().any(|ch| {
        let code = ch as u32;
        (ch.is_control() && ch != '\n')
            || matches!(
                code,
                0x00AD
                    | 0x061C
                    | 0x180E
                    | 0x200B..=0x200F
                    | 0x2028..=0x202E
                    | 0x2060..=0x206F
                    | 0xFEFF
                    | 0xFFF9..=0xFFFB
                    | 0xE0000..=0xE007F
            )
    })
}

#[test]
fn add_transport_failure_retries_once_with_same_request_id_and_replays() {
    run_async(async {
        let dir = TestDir::new("online-retry");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let daemon_addr = server.local_addr();
        let token_file = dir.path.join("admin.token");
        let (result, out, _) = run_lib(
            &[
                "login",
                "--url",
                &server.url(),
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(!out.contains("admin-password-123"));

        // Flaky loopback forwarding proxy: first request is read then the connection closes
        // without a response (lost response); the retry is forwarded to the real daemon.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let proxy_thread = std::thread::spawn(move || {
            for attempt in 0..2 {
                let (mut client, _) = listener.accept().expect("accept client");
                let request = read_one_http_request(&mut client);
                let _ = seen_tx.send(request.clone());
                let mut upstream = TcpStream::connect_timeout(&daemon_addr, Duration::from_secs(2))
                    .expect("connect upstream");
                // Simulate transparent delivery: rewrite only the Host port to the daemon's port.
                let text = String::from_utf8_lossy(&request).to_string();
                let mut rewritten = String::new();
                for line in text.split_inclusive("\r\n") {
                    if line.to_ascii_lowercase().starts_with("host:") {
                        rewritten.push_str(&format!("Host: 127.0.0.1:{}\r\n", daemon_addr.port()));
                    } else {
                        rewritten.push_str(line);
                    }
                }
                upstream.write_all(rewritten.as_bytes()).unwrap();
                upstream.flush().unwrap();
                let response = read_one_http_response(&mut upstream);
                if attempt == 0 {
                    // Response is lost after the daemon committed the request.
                    drop(client);
                    continue;
                }
                let _ = client.write_all(&response);
                let _ = client.flush();
            }
        });
        let output = run_binary(
            &[
                "add",
                "--url",
                &format!("http://{proxy_addr}"),
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "retry-repo",
                "--key",
                "RETRY",
                "--title",
                "Retry Card",
                "--request-id",
                "retry-fixed-id",
            ],
            &[],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body = String::from_utf8(output.stdout).unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        assert_eq!(json["card"]["key"], "RETRY");
        proxy_thread.join().unwrap();
        let first = String::from_utf8_lossy(&seen_rx.recv_timeout(Duration::from_secs(2)).unwrap())
            .to_string();
        let second =
            String::from_utf8_lossy(&seen_rx.recv_timeout(Duration::from_secs(2)).unwrap())
                .to_string();
        assert!(
            first.contains("\"request_id\":\"retry-fixed-id\""),
            "{first}"
        );
        assert!(
            second.contains("\"request_id\":\"retry-fixed-id\""),
            "{second}"
        );
        assert_eq!(
            first, second,
            "retry must replay the exact same canonical request"
        );

        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.cards_by_repo("retry-repo").unwrap().len(), 1);
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.add" && entry.result == "ok")
                .count(),
            1
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn default_timeouts_order_admission_before_connection_and_cli_budget() {
    use patrol_server::{
        DEFAULT_ADMISSION_TIMEOUT, DEFAULT_BODY_TIMEOUT, DEFAULT_CONNECTION_TIMEOUT,
        DEFAULT_HEADER_READ_TIMEOUT,
    };
    assert_eq!(DEFAULT_ADMISSION_TIMEOUT, Duration::from_secs(5));
    assert_eq!(DEFAULT_CONNECTION_TIMEOUT, Duration::from_secs(30));
    assert_eq!(online::ONLINE_REQUEST_TIMEOUT, Duration::from_secs(10));
    assert!(
        DEFAULT_HEADER_READ_TIMEOUT + DEFAULT_BODY_TIMEOUT + DEFAULT_ADMISSION_TIMEOUT
            < DEFAULT_CONNECTION_TIMEOUT
    );
    assert!(
        DEFAULT_ADMISSION_TIMEOUT < online::ONLINE_REQUEST_TIMEOUT,
        "server admission timeout must fit in the CLI request budget so 503+Retry-After is readable"
    );
}

#[test]
fn online_outputs_escape_bidi_c1_line_separator_and_zero_width() {
    run_async(async {
        let dir = TestDir::new("online-escape");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let url = server.url();
        let token_file = dir.path.join("admin.token");
        let (result, _, _) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        let evil = "\u{202e}\u{009b}\u{2028}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{2066}\u{2067}\u{2068}\u{2069}\u{200b}\u{200c}\u{200d}\u{2060}\u{feff}\u{061c}\u{00ad}\u{180e}\u{fff9}\u{e0041}";
        let repo = format!("repo{evil}");
        let title = format!("Title{evil}end");
        let escaped_needles = [
            "\\u202e",
            "\\u009b",
            "\\u2028",
            "\\u200e",
            "\\u200f",
            "\\u202a",
            "\\u202b",
            "\\u202c",
            "\\u202d",
            "\\u2066",
            "\\u2067",
            "\\u2068",
            "\\u2069",
            "\\u200b",
            "\\u200c",
            "\\u200d",
            "\\u2060",
            "\\ufeff",
            "\\u061c",
            "\\u00ad",
            "\\u180e",
            "\\ufff9",
            "\\udb40\\udc41",
        ];
        // add output
        let add = run_binary(
            &[
                "add",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                &repo,
                "--key",
                "ESC",
                "--title",
                &title,
            ],
            &[],
        );
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        let add_out = String::from_utf8(add.stdout).unwrap();
        assert!(
            !has_raw_unsafe_output_char(&add_out),
            "raw control/bidi in add: {add_out:?}"
        );
        let add_json: serde_json::Value = serde_json::from_str(add_out.trim()).unwrap();
        assert_eq!(add_json["card"]["title"], title.as_str());
        assert_eq!(add_json["card"]["repo"], repo.as_str());
        let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
        // show output
        let show = run_binary(
            &[
                "show",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--id",
                &card_id,
            ],
            &[],
        );
        assert!(
            show.status.success(),
            "{}",
            String::from_utf8_lossy(&show.stderr)
        );
        let show_out = String::from_utf8(show.stdout).unwrap();
        assert!(
            !has_raw_unsafe_output_char(&show_out),
            "raw control/bidi in show: {show_out:?}"
        );
        let show_json: serde_json::Value = serde_json::from_str(show_out.trim()).unwrap();
        assert_eq!(show_json["card"]["title"], title.as_str());
        assert_eq!(show_json["card"]["repo"], repo.as_str());
        // board output
        let board = run_binary(
            &[
                "board",
                "--url",
                &url,
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                &repo,
            ],
            &[],
        );
        assert!(
            board.status.success(),
            "{}",
            String::from_utf8_lossy(&board.stderr)
        );
        let board_out = String::from_utf8(board.stdout).unwrap();
        assert!(
            !has_raw_unsafe_output_char(&board_out),
            "raw control/bidi in board: {board_out:?}"
        );
        let board_json: serde_json::Value = serde_json::from_str(board_out.trim()).unwrap();
        assert_eq!(board_json["cards"][0]["repo"], repo.as_str());
        assert_eq!(board_json["cards"][0]["key"], "ESC");
        for out in [&add_out, &show_out, &board_out] {
            for needle in escaped_needles {
                assert!(
                    out.contains(needle),
                    "missing visible escape {needle} in {out:?}"
                );
            }
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn online_cli_payload_rejects_unrepresentable_and_preserves_supported() {
    run_async(async {
        let dir = TestDir::new("online-payload-numbers");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let token_file = dir.path.join("admin.token");
        let (result, _, _) = run_lib(
            &[
                "login",
                "--url",
                &server.url(),
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        for (index, payload) in [
            r#"{"big":123456789012345678901234567890}"#,
            r#"{"neg":-123456789012345678901234567890}"#,
            r#"{"huge":1e400}"#,
            r#"{"huge":-1e400}"#,
            r#"{"exp":0.0e-2147483648}"#,
            r#"{"exp":1.5e-2147483648}"#,
            r#"{"exp":0e-2147483648}"#,
            r#"{"exp":1.5e2147483647}"#,
            r#"{"exp":0.0e2147483647}"#,
            r#"{"exp":0e2147483647}"#,
            r#"{"exp":9007199254740993.0}"#,
            r#"{"exp":0.1234567890123456789}"#,
        ]
        .iter()
        .enumerate()
        {
            let output = run_binary(
                &[
                    "add",
                    "--url",
                    &server.url(),
                    "--token-file",
                    token_file.to_str().unwrap(),
                    "--repo",
                    "bad-payload",
                    "--key",
                    &format!("BAD{index}"),
                    "--title",
                    "Bad",
                    "--payload",
                    payload,
                ],
                &[],
            );
            assert_eq!(output.status.code(), Some(1), "{payload}");
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("precision loss"), "{payload}: {stderr}");
            assert!(!stderr.contains("patrol_pat_"));
        }
        let valid = run_binary(
            &[
                "add",
                "--url",
                &server.url(),
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "big-cli",
                "--key",
                "BIG",
                "--title",
                "Big CLI",
                "--payload",
                r#"{"a":1.10,"b":1.50,"c":-5,"d":18446744073709551615}"#,
            ],
            &[],
        );
        assert!(
            valid.status.success(),
            "{}",
            String::from_utf8_lossy(&valid.stderr)
        );
        let valid_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(valid.stdout).unwrap().trim()).unwrap();
        let valid_id = valid_json["card"]["id"].as_str().unwrap().to_string();
        let sentinel = run_binary(
            &[
                "add",
                "--url",
                &server.url(),
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "big-cli",
                "--key",
                "SENT",
                "--title",
                "Sentinel CLI",
                "--payload",
                r#"{"$serde_json::private::Number":"7"}"#,
            ],
            &[],
        );
        assert!(
            sentinel.status.success(),
            "{}",
            String::from_utf8_lossy(&sentinel.stderr)
        );
        let sentinel_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(sentinel.stdout).unwrap().trim()).unwrap();
        let sentinel_id = sentinel_json["card"]["id"].as_str().unwrap().to_string();
        let tie = run_binary(
            &[
                "add",
                "--url",
                &server.url(),
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "big-cli",
                "--key",
                "TIE",
                "--title",
                "Tie CLI",
                "--payload",
                r#"{"a":811212085039910.2,"b":2.9802322387695312e-08,"c":7.120236347223045e-307}"#,
            ],
            &[],
        );
        assert!(
            tie.status.success(),
            "{}",
            String::from_utf8_lossy(&tie.stderr)
        );
        let tie_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(tie.stdout).unwrap().trim()).unwrap();
        let tie_id = tie_json["card"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        assert_eq!(view.cards_by_repo("bad-payload").unwrap().len(), 0);
        let card = view.card_by_id(&valid_id).unwrap().unwrap();
        assert_eq!(
            card.payload,
            r#"{"a":1.1,"b":1.5,"c":-5,"d":18446744073709551615}"#
        );
        let sentinel_card = view.card_by_id(&sentinel_id).unwrap().unwrap();
        assert_eq!(
            sentinel_card.payload,
            r#"{"$serde_json::private::Number":"7"}"#
        );
        let tie_card = view.card_by_id(&tie_id).unwrap().unwrap();
        let tie_payload: serde_json::Value = serde_json::from_str(&tie_card.payload).unwrap();
        assert_eq!(
            tie_payload["a"].as_f64().unwrap(),
            "811212085039910.2".parse::<f64>().unwrap()
        );
        assert_eq!(
            tie_payload["b"].as_f64().unwrap(),
            "2.9802322387695312e-08".parse::<f64>().unwrap()
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn add_error_shows_generated_request_id_and_retry_replays_same_card() {
    run_async(async {
        let dir = TestDir::new("online-request-id");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let daemon_addr = server.local_addr();
        let token_file = dir.path.join("admin.token");
        let (result, _, _) = run_lib(
            &[
                "login",
                "--url",
                &server.url(),
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");

        // Proxy loses BOTH responses after the daemon handled them: attempt 1 creates the card,
        // attempt 2 is an idempotent replay, then the CLI returns an error showing the generated
        // request_id so the caller can retry with --request-id.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let proxy_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut client, _) = listener.accept().expect("accept client");
                let request = read_one_http_request(&mut client);
                let _ = seen_tx.send(request.clone());
                let mut upstream = TcpStream::connect_timeout(&daemon_addr, Duration::from_secs(2))
                    .expect("connect upstream");
                let text = String::from_utf8_lossy(&request).to_string();
                let mut rewritten = String::new();
                for line in text.split_inclusive("\r\n") {
                    if line.to_ascii_lowercase().starts_with("host:") {
                        rewritten.push_str(&format!("Host: 127.0.0.1:{}\r\n", daemon_addr.port()));
                    } else {
                        rewritten.push_str(line);
                    }
                }
                upstream.write_all(rewritten.as_bytes()).unwrap();
                upstream.flush().unwrap();
                let _response = read_one_http_response(&mut upstream);
                // Drop client without forwarding the response (lost both responses).
                drop(client);
            }
        });
        let args_common = [
            "--url",
            &format!("http://{proxy_addr}"),
            "--token-file",
            token_file.to_str().unwrap(),
            "--repo",
            "manual-retry",
            "--key",
            "K",
            "--title",
            "Manual Retry",
        ];
        let output = run_binary(
            &[
                "add",
                args_common[0],
                args_common[1],
                args_common[2],
                args_common[3],
                args_common[4],
                args_common[5],
                args_common[6],
                args_common[7],
                args_common[8],
                args_common[9],
            ],
            &[],
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(
            output.stdout.is_empty(),
            "no success JSON on transport failure"
        );
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("request_id="), "{stderr}");
        assert!(!stderr.contains("patrol_pat_"), "{stderr}");
        let generated = stderr
            .split("request_id=")
            .nth(1)
            .and_then(|rest| {
                rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .next()
            })
            .filter(|id| !id.is_empty())
            .expect("request_id in error")
            .to_string();
        assert!(generated.starts_with("cli_"), "{generated}");
        proxy_thread.join().unwrap();
        let first = String::from_utf8_lossy(&seen_rx.recv_timeout(Duration::from_secs(2)).unwrap())
            .to_string();
        let second =
            String::from_utf8_lossy(&seen_rx.recv_timeout(Duration::from_secs(2)).unwrap())
                .to_string();
        assert!(
            first.contains(&format!("\"request_id\":\"{generated}\"")),
            "{first}"
        );
        assert!(
            second.contains(&format!("\"request_id\":\"{generated}\"")),
            "{second}"
        );
        assert_eq!(
            first, second,
            "both attempts carry the same generated request_id"
        );

        // Manual retry with the displayed id against the real daemon replays the same stored card.
        let retry = run_binary(
            &[
                "add",
                "--url",
                &server.url(),
                "--token-file",
                token_file.to_str().unwrap(),
                "--repo",
                "manual-retry",
                "--key",
                "K",
                "--title",
                "Manual Retry",
                "--request-id",
                &generated,
            ],
            &[],
        );
        assert!(
            retry.status.success(),
            "{}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let retry_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(retry.stdout).unwrap().trim()).unwrap();
        let card_id = retry_json["card"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        let cards = view.cards_by_repo("manual-retry").unwrap();
        assert_eq!(cards.len(), 1, "manual retry must replay, never duplicate");
        assert_eq!(cards[0].id, card_id);
        let audits = view.audit_entries().unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "card.add" && entry.result == "ok")
                .count(),
            1
        );
        let request = view
            .request_by_actor_request("admin", &generated)
            .unwrap()
            .expect("stored request row for generated id");
        assert_eq!(request.action, "card.add");
        drop(view);
        drop(store);
    });
}

#[test]
fn cli_rejects_oversized_daemon_response_instead_of_truncating_to_success() {
    let dir = TestDir::new("online-response-cap");
    let uid = dir.uid();
    let token_file = dir.path.join("pat.token");
    write_pat_file(&token_file, uid);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_addr = listener.local_addr().unwrap();
    let body_len = 1024 * 1024 + 1;
    let server_thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept fake client");
        let _ = read_one_http_request(&mut stream);
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(header.as_bytes());
        let chunk = vec![b'a'; 64 * 1024];
        let mut remaining = body_len;
        while remaining > 0 {
            let take = remaining.min(chunk.len());
            match stream.write_all(&chunk[..take]) {
                Ok(()) => remaining -= take,
                Err(_) => break,
            }
        }
        let _ = stream.flush();
    });
    let output = run_binary(
        &[
            "board",
            "--url",
            &format!("http://{fake_addr}"),
            "--token-file",
            token_file.to_str().unwrap(),
            "--repo",
            "r",
        ],
        &[],
    );
    let _ = server_thread.join();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "oversize response must not print/truncate to success"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("maximum size"), "{stderr}");
    assert!(!stderr.contains("patrol_pat_"));
}

#[test]
fn online_cli_start_stop_retry_approve_and_conflict_display() {
    run_async(async {
        let dir = TestDir::new("online-card-commands");
        let state = dir.state();
        bootstrap_state(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let url = server.url();
        let token_file = dir.path.join("admin.token");
        let (result, _, _) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                token_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?}");
        let token_path = token_file.to_str().unwrap();
        let add = run_binary(
            &[
                "add",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--repo",
                "cli-cmd",
                "--key",
                "CMD",
                "--title",
                "CLI Command",
            ],
            &[],
        );
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        let add_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(add.stdout).unwrap().trim()).unwrap();
        let card_id = add_json["card"]["id"].as_str().unwrap().to_string();
        let start = run_binary(
            &[
                "start",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &card_id,
                "--expected-version",
                "0",
                "--request-id",
                "cli-start-1",
            ],
            &[],
        );
        assert!(
            start.status.success(),
            "{}",
            String::from_utf8_lossy(&start.stderr)
        );
        let start_out = String::from_utf8(start.stdout).unwrap();
        assert!(!start_out.contains("patrol_pat_"));
        let start_json: serde_json::Value = serde_json::from_str(start_out.trim()).unwrap();
        assert_eq!(start_json["card"]["state"], "running");
        assert_eq!(start_json["card"]["version"], 1);
        assert_eq!(
            start_json["dispatch_key"],
            format!("{card_id}:spec:a0:fake")
        );
        // Replay same start id returns identical body.
        let replay = run_binary(
            &[
                "start",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--id",
                &card_id,
                "--version",
                "0",
                "--request-id",
                "cli-start-1",
            ],
            &[],
        );
        assert!(
            replay.status.success(),
            "{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        assert_eq!(String::from_utf8(replay.stdout).unwrap(), start_out);

        // Poll show until awaiting-approval.
        let deadline = Instant::now() + Duration::from_secs(10);
        let awaiting = loop {
            let show = run_binary(
                &[
                    "show",
                    "--url",
                    &url,
                    "--token-file",
                    token_path,
                    "--card-id",
                    &card_id,
                ],
                &[],
            );
            assert!(show.status.success());
            let text = String::from_utf8(show.stdout).unwrap();
            let json: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
            if json["card"]["state"] == "awaiting-approval" {
                break json;
            }
            if Instant::now() > deadline {
                panic!("card not awaiting-approval: {text}");
            }
        };
        let selection_id = awaiting["selection_id"].as_str().unwrap().to_string();
        let digest = awaiting["digest"].as_str().unwrap().to_string();
        assert_eq!(awaiting["card"]["version"], 2);
        // Digest mismatch -> conflict display with card state/version and request_id.
        let wrong_approve = run_binary(
            &[
                "approve",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &card_id,
                "--expected-version",
                "2",
                "--selection-id",
                &selection_id,
                "--digest",
                &"0".repeat(64),
            ],
            &[],
        );
        assert_eq!(wrong_approve.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&wrong_approve.stderr);
        assert!(stderr.contains("invalid_transition"), "{stderr}");
        assert!(stderr.contains("state=awaiting-approval"), "{stderr}");
        assert!(stderr.contains("version=2"), "{stderr}");
        assert!(stderr.contains("request_id="), "{stderr}");
        assert!(!stderr.contains("patrol_pat_"));
        let approve = run_binary(
            &[
                "approve",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &card_id,
                "--expected-version",
                "2",
                "--selection-id",
                &selection_id,
                "--digest",
                &digest,
                "--request-id",
                "cli-approve-1",
            ],
            &[],
        );
        assert!(
            approve.status.success(),
            "{}",
            String::from_utf8_lossy(&approve.stderr)
        );
        let approve_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(approve.stdout).unwrap().trim()).unwrap();
        assert_eq!(approve_json["card"]["state"], "done");
        assert_eq!(approve_json["card"]["version"], 3);
        assert_eq!(approve_json["self_approved"], true);

        // Failed attempt 0 via CLI payload trigger -> retry attempt 1 -> stop awaiting-approval.
        let fail_add = run_binary(
            &[
                "add",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--repo",
                "cli-cmd",
                "--key",
                "RETRY",
                "--title",
                "Retry Card",
                "--payload",
                r#"{"fake_fail_attempt":0}"#,
            ],
            &[],
        );
        assert!(
            fail_add.status.success(),
            "{}",
            String::from_utf8_lossy(&fail_add.stderr)
        );
        let fail_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(fail_add.stdout).unwrap().trim()).unwrap();
        let retry_card = fail_json["card"]["id"].as_str().unwrap().to_string();
        let start_fail = run_binary(
            &[
                "start",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &retry_card,
                "--expected-version",
                "0",
            ],
            &[],
        );
        assert!(start_fail.status.success());
        let blocked = loop {
            let show = run_binary(
                &[
                    "show",
                    "--url",
                    &url,
                    "--token-file",
                    token_path,
                    "--id",
                    &retry_card,
                ],
                &[],
            );
            let json: serde_json::Value =
                serde_json::from_str(String::from_utf8(show.stdout).unwrap().trim()).unwrap();
            if json["card"]["state"] == "blocked" {
                break json;
            }
            if Instant::now() > deadline {
                panic!("card not blocked: {json}");
            }
        };
        assert_eq!(blocked["executions"][0]["state"], "failed");
        let retry = run_binary(
            &[
                "retry",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &retry_card,
                "--expected-version",
                "2",
            ],
            &[],
        );
        assert!(
            retry.status.success(),
            "{}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let retry_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(retry.stdout).unwrap().trim()).unwrap();
        assert_eq!(retry_json["card"]["state"], "running");
        assert_eq!(retry_json["card"]["attempt"], 1);
        assert_eq!(
            retry_json["dispatch_key"],
            format!("{retry_card}:spec:a1:fake")
        );
        // Wait awaiting-approval then stop via CLI.
        let stop_version = loop {
            let show = run_binary(
                &[
                    "show",
                    "--url",
                    &url,
                    "--token-file",
                    token_path,
                    "--id",
                    &retry_card,
                ],
                &[],
            );
            let json: serde_json::Value =
                serde_json::from_str(String::from_utf8(show.stdout).unwrap().trim()).unwrap();
            if json["card"]["state"] == "awaiting-approval" {
                break json["card"]["version"].as_i64().unwrap();
            }
            if Instant::now() > deadline {
                panic!("retry card not awaiting-approval: {json}");
            }
        };
        let stop = run_binary(
            &[
                "stop",
                "--url",
                &url,
                "--token-file",
                token_path,
                "--card-id",
                &retry_card,
                "--expected-version",
                &stop_version.to_string(),
            ],
            &[],
        );
        assert!(
            stop.status.success(),
            "{}",
            String::from_utf8_lossy(&stop.stderr)
        );
        let stop_json: serde_json::Value =
            serde_json::from_str(String::from_utf8(stop.stdout).unwrap().trim()).unwrap();
        assert_eq!(stop_json["card"]["state"], "stopped");
        assert_eq!(stop_json["card"]["version"], stop_version + 1);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}
