#![allow(dead_code)]

use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use patrol_auth::hash_password;
use patrol_store::{
    ActorContext, ActorKind as StoreActorKind, AuditRecord, NewFirstAdmin, NewUser, Origin, Store,
    StoreConfig, UserRole,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TestDir {
    pub path: PathBuf,
}

impl TestDir {
    pub fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patrol-server-test-{label}-{}-{counter}",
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
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(&self.path).unwrap().uid()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn role_from_str(role: &str) -> UserRole {
    match role {
        "viewer" => UserRole::Viewer,
        "operator" => UserRole::Operator,
        "admin" => UserRole::Admin,
        _ => panic!("bad role"),
    }
}

/// Seed a store with users (the first must be an admin) and release the lock before starting a
/// daemon. Password hashes use the production default Argon2id parameters so login verification
/// does not trigger a rehash.
pub fn seed_state(state: &Path, users: &[(&str, &str, &str, &str)]) {
    let store = Store::open(StoreConfig::new(state), 1_700_000_000_000).expect("open seed store");
    let actor = ActorContext::new("system", StoreActorKind::System, Origin::System);
    for (index, (id, username, password, role)) in users.iter().enumerate() {
        let phc = hash_password(password).expect("hash password");
        let audit_id = format!("aud-seed-{index}");
        if index == 0 {
            assert_eq!(*role, "admin");
            let audit = AuditRecord::new(audit_id, "bootstrap.first_admin", "user", "ok");
            let id = id.to_string();
            let username = username.to_string();
            store
                .write(actor.clone(), 1_700_000_000_000, move |txn| {
                    txn.create_first_admin(
                        &audit,
                        NewFirstAdmin {
                            id,
                            username,
                            password_hash: phc,
                        },
                    )
                })
                .expect("create first admin");
        } else {
            let audit = AuditRecord::new(audit_id, "user.create", "user", "ok");
            let id = id.to_string();
            let username = username.to_string();
            let role = role_from_str(role);
            store
                .write(actor.clone(), 1_700_000_000_000, move |txn| {
                    txn.create_user(
                        &audit,
                        NewUser {
                            id,
                            username,
                            password_hash: phc,
                            role,
                            disabled_at: None,
                        },
                    )
                })
                .expect("create user");
        }
    }
}

pub fn seed_admin(state: &Path) {
    seed_state(
        state,
        &[("u-admin", "admin", "admin-password-123", "admin")],
    );
}

pub fn seed_default_users(state: &Path) {
    seed_state(
        state,
        &[
            ("u-admin", "admin", "admin-password-123", "admin"),
            (
                "u-operator",
                "operator",
                "operator-password-123",
                "operator",
            ),
            ("u-viewer", "viewer", "viewer-password-123", "viewer"),
        ],
    );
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
        serde_json::from_slice(&self.body).expect("json body")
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
        .expect("status code")
        .parse()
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

pub fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let host = format!("127.0.0.1:{}", addr.port());
    let raw = build_raw_request(method, path, Some(&host), headers, body);
    let bytes = raw_http(addr, &raw).expect("http exchange");
    parse_http_response(&bytes)
}

pub fn request_with_host(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let raw = build_raw_request(method, path, host, headers, body);
    let bytes = raw_http(addr, &raw).expect("http exchange");
    parse_http_response(&bytes)
}

pub fn web_login(
    addr: SocketAddr,
    username: &str,
    password: &str,
) -> (String, String, HttpResponse) {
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
    let cookie = response
        .header("set-cookie")
        .map(|value| value.split(';').next().unwrap_or("").to_string())
        .unwrap_or_default();
    let csrf = response
        .json()
        .get("csrf")
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .unwrap_or_default();
    (cookie, csrf, response)
}

pub fn cli_login(addr: SocketAddr, username: &str, password: &str) -> HttpResponse {
    let body = serde_json::json!({"username": username, "password": password}).to_string();
    request(
        addr,
        "POST",
        "/api/auth/cli/login",
        &[("X-Patrol-Client", "cli")],
        Some(&body),
    )
}

pub fn pat_for(addr: SocketAddr, username: &str, password: &str) -> String {
    let response = cli_login(addr, username, password);
    assert_eq!(response.status, 200, "{}", response.body_text());
    response
        .json()
        .get("token")
        .and_then(|value| value.as_str())
        .expect("pat token")
        .to_string()
}

pub fn raw_response(addr: SocketAddr, raw: &[u8]) -> HttpResponse {
    let bytes = raw_http(addr, raw).expect("http exchange");
    parse_http_response(&bytes)
}
