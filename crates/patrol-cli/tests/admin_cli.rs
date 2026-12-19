//! Black-box online admin CLI tests: daemon holds the store lock; the CLI only receives URL,
//! token file/0600, admin-key file/0600 and never `--state-dir`; no secret leaks in stdout/stderr.

use std::fs::{self, DirBuilder, Permissions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use patrol_cli::{run, CliContext, CliError};
use patrol_server::{start, ServerConfig};
use patrol_store::{Store, StoreConfig, StoreError};
use serde_json::Value;

const NOW: i64 = 1_700_000_000_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-cli-admin-{label}-{}-{counter}",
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
) -> (Result<(), CliError>, String, String, Vec<String>) {
    let mut output = Vec::new();
    let mut errors = Vec::new();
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
    if let Err(error) = &result {
        errors.push(error.to_string());
    }
    (
        result,
        String::from_utf8(output).expect("utf8 output"),
        errors.join("\n"),
        prompt_state.labels,
    )
}

fn run_bin(args: &[&str]) -> (std::process::ExitStatus, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_patrol"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run patrol binary");
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

fn bin_json(args: &[&str]) -> Value {
    let (status, stdout, stderr) = run_bin(args);
    assert!(status.success(), "stderr={stderr}");
    serde_json::from_str(stdout.trim()).unwrap_or_else(|_| panic!("stdout={stdout}"))
}

fn write_0600(path: &Path, content: &str) {
    write_0600_bytes(path, content.as_bytes());
}

fn write_0600_bytes(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bootstrap_admin(dir: &TestDir, state: &Path) {
    let args = [
        "bootstrap",
        "--state-dir",
        state.to_str().unwrap(),
        "--username",
        "admin",
    ];
    let (result, out, err, labels) = run_lib(
        &args,
        dir.uid(),
        true,
        &["admin-password-123", "admin-password-123"],
    );
    assert!(result.is_ok(), "{result:?} {out} {err}");
    assert_eq!(labels.len(), 2);
}

fn raw_http(addr: std::net::SocketAddr, request: &str) -> (u16, ShowResponse) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("headers");
    let head = String::from_utf8_lossy(&bytes[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let body_vec = bytes[split + 4..].to_vec();
    let body = if headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"))
    {
        decode_chunked(&body_vec)
    } else {
        String::from_utf8_lossy(&body_vec).to_string()
    };
    (status, ShowResponse { headers, body })
}

struct ShowResponse {
    headers: Vec<(String, String)>,
    body: String,
}

impl ShowResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

fn decode_chunked(raw: &[u8]) -> String {
    let mut out = Vec::new();
    let mut index = 0usize;
    while let Some(pos) = raw[index..].windows(2).position(|window| window == b"\r\n") {
        let size = usize::from_str_radix(
            std::str::from_utf8(&raw[index..index + pos])
                .unwrap()
                .trim()
                .split(';')
                .next()
                .unwrap(),
            16,
        )
        .unwrap();
        let start = index + pos + 2;
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[start..start + size]);
        index = start + size + 2;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn web_login(addr: std::net::SocketAddr, username: &str, password: &str) -> (String, String) {
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("http://{host}");
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    let request = format!(
        "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, response) = raw_http(addr, &request);
    assert_eq!(status, 200, "{}", response.body);
    let cookie = response
        .header("set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let session_id = response.json()["session_id"].as_str().unwrap().to_string();
    (cookie, session_id)
}

#[test]
fn admin_cli_full_lifecycle_black_box_with_daemon_lock_and_secret_hygiene() {
    run_async(async {
        let dir = TestDir::new("lifecycle");
        let state = dir.state();
        bootstrap_admin(&dir, &state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let url = server.url();

        // Daemon holds the store lock; online admin CLI works solely through HTTP/files.
        let locked = Store::open(StoreConfig::new(&state), NOW).err();
        assert!(matches!(locked, Some(StoreError::Locked)), "{locked:?}");

        // Copy rotating admin.key into an explicit 0600 file outside the state dir.
        let key_hex = hex_encode(&fs::read(state.join("admin.key")).unwrap());
        let key_file = dir.path.join("admin.key.copy");
        write_0600_bytes(&key_file, &fs::read(state.join("admin.key")).unwrap());
        assert!(!key_file.to_str().unwrap().is_empty());

        // CLI login issues an admin PAT file 0600; read it for leak checks.
        let pat_file = dir.path.join("admin.pat");
        let (result, out, err, labels) = run_lib(
            &[
                "login",
                "--url",
                &url,
                "--username",
                "admin",
                "--token-file",
                pat_file.to_str().unwrap(),
            ],
            dir.uid(),
            true,
            &["admin-password-123"],
        );
        assert!(result.is_ok(), "{result:?} {out} {err}");
        assert_eq!(labels.len(), 1);
        assert_eq!(
            fs::symlink_metadata(&pat_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let admin_pat = fs::read_to_string(&pat_file).unwrap().trim().to_string();
        assert!(patrol_auth::is_valid_pat(&admin_pat));
        // login prints the newly issued PAT once by design; errors/logs never do.
        assert_eq!(out.matches(&admin_pat).count(), 1);
        assert!(!err.contains(&admin_pat));

        // admin user create prompts password twice (TTY, no echo) and never echoes secrets.
        let (result, create_out, create_err, labels) = run_lib(
            &[
                "admin",
                "user",
                "create",
                "--url",
                &url,
                "--token-file",
                pat_file.to_str().unwrap(),
                "--admin-key-file",
                key_file.to_str().unwrap(),
                "--username",
                "operator2",
                "--role",
                "operator",
                "--request-id",
                "cli-admin-create",
            ],
            dir.uid(),
            true,
            &["operator2-password-123", "operator2-password-123"],
        );
        assert!(result.is_ok(), "{result:?} {create_out} {create_err}");
        assert_eq!(labels.len(), 2);
        let created: Value = serde_json::from_str(create_out.trim()).unwrap();
        let user_id = created["user"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["user"]["username"], "operator2");
        assert_eq!(created["user"]["role"], "operator");
        for secret in [
            "operator2-password-123",
            admin_pat.as_str(),
            key_hex.as_str(),
        ] {
            assert!(!create_out.contains(secret));
            assert!(!create_err.contains(secret));
        }

        // Binary non-interactive commands: list shows the user; no secrets.
        let (status, list_out, list_err) = run_bin(&[
            "admin",
            "user",
            "list",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
        ]);
        assert!(status.success(), "{list_err}");
        let list_json: Value = serde_json::from_str(list_out.trim()).unwrap();
        assert!(list_json["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|user| user["id"] == user_id.as_str()));
        assert!(!list_out.contains("password"));
        assert!(!list_out.contains(&admin_pat));
        assert!(!list_out.contains(&key_hex));

        // Admin token create prints raw PAT once; raw not equal admin PAT/key; write to file.
        let created_token = bin_json(&[
            "admin",
            "token",
            "create",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--label",
            "cli-issued",
            "--request-id",
            "cli-admin-token-create",
        ]);
        let new_token = created_token["token"].as_str().unwrap().to_string();
        let new_token_id = created_token["token_id"].as_str().unwrap().to_string();
        assert!(patrol_auth::is_valid_pat(&new_token));
        assert_ne!(new_token, admin_pat);
        assert!(!created_token.to_string().contains(&admin_pat));
        assert!(!created_token.to_string().contains(&key_hex));
        // Retrying the same request_id after a lost first response replays stored metadata with
        // token:null; the CLI must not silently succeed: it fails with the token_id to revoke
        // and never prints a token/secret.
        let (retry_status, retry_out, retry_err) = run_bin(&[
            "admin",
            "token",
            "create",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--label",
            "cli-issued",
            "--request-id",
            "cli-admin-token-create",
        ]);
        assert!(
            !retry_status.success(),
            "replayed token create must not succeed silently"
        );
        assert!(retry_err.contains(&new_token_id), "{retry_err}");
        assert!(
            retry_err.contains("raw token is unavailable") || retry_err.contains("revoke"),
            "{retry_err}"
        );
        for secret in [new_token.as_str(), admin_pat.as_str(), key_hex.as_str()] {
            assert!(!retry_out.contains(secret));
            assert!(!retry_err.contains(secret));
        }
        let new_token_file = dir.path.join("operator2.pat");
        write_0600(&new_token_file, &format!("{new_token}\n"));

        // New operator PAT works through normal CLI `add`.
        let (status, add_out, add_err) = run_bin(&[
            "add",
            "--url",
            &url,
            "--token-file",
            new_token_file.to_str().unwrap(),
            "--repo",
            "repo",
            "--key",
            "ADMINCLI",
            "--title",
            "Admin CLI",
        ]);
        assert!(status.success(), "{add_err}");
        assert!(add_out.contains("\"state\":\"backlog\""));
        assert!(!add_out.contains(&new_token));

        // Token list never prints raw PAT/hash; revoke raw token through admin CLI.
        let (status, token_list_out, token_list_err) = run_bin(&[
            "admin",
            "token",
            "list",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
        ]);
        assert!(status.success(), "{token_list_err}");
        let tokens: Value = serde_json::from_str(token_list_out.trim()).unwrap();
        assert!(tokens["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .any(|token| token["id"] == new_token_id.as_str()));
        assert!(!token_list_out.contains(&new_token));
        assert!(!token_list_out.contains("patrol_pat_"));
        assert!(!token_list_out.contains("token_hash"));
        let revoked = bin_json(&[
            "admin",
            "token",
            "revoke",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--token-id",
            &new_token_id,
            "--request-id",
            "cli-admin-token-revoke",
        ]);
        assert!(revoked["token"]["revoked_at"].is_i64());
        let (status, _, stderr) = run_bin(&[
            "add",
            "--url",
            &url,
            "--token-file",
            new_token_file.to_str().unwrap(),
            "--repo",
            "repo",
            "--key",
            "REVOKED",
            "--title",
            "Revoked",
            "--request-id",
            "revoked-token-add",
        ]);
        assert!(!status.success());
        assert!(!stderr.contains(&new_token));

        // Web login for new user; admin session list/revoke via binary.
        let (web_cookie, session_id) = web_login(addr, "operator2", "operator2-password-123");
        assert!(!web_cookie.is_empty());
        let sessions = bin_json(&[
            "admin",
            "session",
            "list",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
        ]);
        let session_list = sessions["sessions"].as_array().unwrap();
        assert_eq!(session_list.len(), 1);
        assert_eq!(session_list[0]["id"], session_id.as_str());
        assert!(session_list[0].get("session_hash").is_none());
        let revoked_session = bin_json(&[
            "admin",
            "session",
            "revoke",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--session-id",
            &session_id,
            "--request-id",
            "cli-admin-session-revoke",
        ]);
        assert!(revoked_session["session"]["revoked_at"].is_i64());

        // Two fresh web sessions; revoke-sessions command returns count; role change works.
        let _ = web_login(addr, "operator2", "operator2-password-123");
        let _ = web_login(addr, "operator2", "operator2-password-123");
        let revoke_sessions = bin_json(&[
            "admin",
            "user",
            "revoke-sessions",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--request-id",
            "cli-admin-revoke-sessions",
        ]);
        assert_eq!(revoke_sessions["revoked"], 2);
        let role = bin_json(&[
            "admin",
            "user",
            "role",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--role",
            "viewer",
            "--request-id",
            "cli-admin-role",
        ]);
        assert_eq!(role["user"]["role"], "viewer");
        // Issue another token then revoke all user tokens and disable.
        let token2 = bin_json(&[
            "admin",
            "token",
            "create",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--label",
            "to-revoke-all",
        ]);
        let raw2 = token2["token"].as_str().unwrap().to_string();
        let revoke_tokens = bin_json(&[
            "admin",
            "user",
            "revoke-tokens",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--request-id",
            "cli-admin-revoke-tokens",
        ]);
        assert_eq!(revoke_tokens["revoked"], 1);
        assert!(!revoke_tokens.to_string().contains(&raw2));
        let disabled = bin_json(&[
            "admin",
            "user",
            "disable",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            key_file.to_str().unwrap(),
            "--user-id",
            &user_id,
            "--request-id",
            "cli-admin-disable",
        ]);
        assert!(disabled["user"]["disabled_at"].is_i64());

        // Never accept --state-dir on admin online commands; loose/wrong admin key rejected
        // without leaking secrets; non-TTY create refuses before prompting.
        let (result, _, err, _) = run_lib(
            &[
                "admin",
                "user",
                "list",
                "--url",
                &url,
                "--token-file",
                pat_file.to_str().unwrap(),
                "--admin-key-file",
                key_file.to_str().unwrap(),
                "--state-dir",
                state.to_str().unwrap(),
            ],
            dir.uid(),
            false,
            &[],
        );
        assert!(
            matches!(result, Err(CliError::Usage(_))),
            "{result:?} {err}"
        );
        let mut wrong_key = fs::read(&key_file).unwrap();
        wrong_key[0] ^= 0xff;
        let wrong_key_file = dir.path.join("wrong.key");
        write_0600_bytes(&wrong_key_file, &wrong_key);
        let (status, out, err) = run_bin(&[
            "admin",
            "user",
            "list",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            wrong_key_file.to_str().unwrap(),
        ]);
        assert!(!status.success());
        assert!(
            err.contains("forbidden") || err.contains("403"),
            "stderr={err}"
        );
        assert!(!err.contains(&hex_encode(&wrong_key)));
        assert!(!err.contains(&admin_pat));
        assert!(!out.contains(&admin_pat));
        // Loose admin key file mode is rejected client-side before any request.
        let loose_key_file = dir.path.join("loose.key");
        fs::write(&loose_key_file, &wrong_key).unwrap();
        fs::set_permissions(&loose_key_file, Permissions::from_mode(0o644)).unwrap();
        let (status, _, err) = run_bin(&[
            "admin",
            "user",
            "list",
            "--url",
            &url,
            "--token-file",
            pat_file.to_str().unwrap(),
            "--admin-key-file",
            loose_key_file.to_str().unwrap(),
        ]);
        assert!(!status.success());
        assert!(err.contains("0600"), "stderr={err}");
        assert!(!err.contains(&admin_pat));
        let (result, _, _, labels) = run_lib(
            &[
                "admin",
                "user",
                "create",
                "--url",
                &url,
                "--token-file",
                pat_file.to_str().unwrap(),
                "--admin-key-file",
                key_file.to_str().unwrap(),
                "--username",
                "nobody",
                "--role",
                "operator",
            ],
            dir.uid(),
            false,
            &[],
        );
        assert!(matches!(result, Err(CliError::Failed(_))), "{result:?}");
        assert!(
            labels.is_empty(),
            "must refuse before prompting without TTY"
        );
        let _ = Instant::now();

        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        // Audit persisted DB/audit/requests after shutdown: no admin key/PAT, password or
        // issued PAT secrets (or raw DB file bytes) were stored by admin CLI flows.
        let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
        let view = store.read_view().unwrap();
        let requests_text = format!("{:?}", view.requests_by_actor("u-admin").unwrap());
        let audits_text = format!("{:?}", view.audit_entries().unwrap());
        for haystack in [&requests_text, &audits_text] {
            for needle in [
                admin_pat.as_str(),
                key_hex.as_str(),
                "operator2-password-123",
                new_token.as_str(),
                raw2.as_str(),
            ] {
                assert!(
                    !haystack.contains(needle),
                    "admin CLI store leaked {needle}"
                );
            }
        }
        drop(view);
        drop(store);
        for name in ["patrol.db", "patrol.db-wal", "patrol.db-shm"] {
            let path = state.join(name);
            if let Ok(bytes) = fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                for needle in [
                    admin_pat.as_str(),
                    key_hex.as_str(),
                    "operator2-password-123",
                    new_token.as_str(),
                    raw2.as_str(),
                ] {
                    assert!(!text.contains(needle), "admin CLI DB file leaked {needle}");
                }
            }
        }
    });
}
