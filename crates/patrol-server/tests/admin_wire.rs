mod support;

use hyper::header::{HeaderName, HeaderValue};
use hyper::HeaderMap;
use patrol_auth::{
    authorize, Action, AdminKey, AuthError, AuthService, CredentialKind, ADMIN_KEY_HEADER,
};
use patrol_server::admin::verify_admin_headers;
use patrol_server::{start, ServerConfig};
use patrol_store::{Store, StoreConfig};
use support::*;

const PORT: u16 = 8088;
const NOW: i64 = 1_700_000_000_000;

fn into_headers(entries: Vec<(&str, String)>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in entries {
        headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(&value).unwrap(),
        );
    }
    headers
}

fn base_headers(pat: &str, host: &str) -> Vec<(&'static str, String)> {
    vec![
        ("host", host.to_string()),
        ("content-type", "application/json".to_string()),
        ("authorization", format!("Bearer {pat}")),
    ]
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn admin_wire_accept_reject_audit_and_key_rotation_keeps_sessions_and_pats() {
    let dir = TestDir::new("admin-wire");
    let state = dir.state();
    seed_default_users(&state);
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    let key1 = AdminKey::generate_in_state_dir(&state).unwrap();
    let key1_bytes = std::fs::read(state.join("admin.key")).unwrap();
    assert_eq!(key1_bytes.len(), 32);
    let key1_hex = hex_encode(&key1_bytes);
    assert_eq!(key1_hex.len(), 64);
    let auth1 = AuthService::new(key1).unwrap();
    let admin_pat = auth1
        .login_cli(&store, "admin", "admin-password-123", NOW)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    let operator_pat = auth1
        .login_cli(&store, "operator", "operator-password-123", NOW)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    let viewer_pat = auth1
        .login_cli(&store, "viewer", "viewer-password-123", NOW)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    let web_login = auth1
        .login_web(&store, "admin", "admin-password-123", PORT, NOW)
        .unwrap();
    let raw_session = web_login.raw_token().expose().to_string();

    let host = format!("127.0.0.1:{PORT}");
    let origin = format!("http://{host}");
    let mut valid = base_headers(&admin_pat, &host);
    valid.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    let principal = verify_admin_headers(&store, &auth1, &into_headers(valid), PORT, NOW).unwrap();
    assert_eq!(principal.credential_kind(), CredentialKind::AdminCli);
    assert!(principal.has_admin_proof());
    assert_eq!(principal.actor_id(), "u-admin");
    assert_eq!(principal.role(), Some(patrol_auth::UserRole::Admin));
    assert!(authorize(&principal, Action::AdminUsers, "").is_ok());
    assert!(authorize(&principal, Action::AdminTokens, "").is_ok());
    assert!(authorize(&principal, Action::Command, "").is_ok());
    let rendered_principal = format!("{principal:?}");
    assert!(!rendered_principal.contains(&admin_pat));
    assert!(!rendered_principal.contains(&key1_hex));
    let admin_kind = format!("{principal:?}");
    assert!(admin_kind.contains("admin_proof: Some(AdminProof(<redacted>))"));
    assert!(
        !admin_kind.contains("AdminProof {"),
        "proof fields must stay redacted"
    );

    // Rejection matrix: all return Forbidden without leaking key/PAT.
    let wrong_key = "00".repeat(32);
    let invalid_hex = "zz".repeat(32);
    let short_key = "11".repeat(16);
    let mut reject_cases: Vec<(String, HeaderMap)> = Vec::new();
    let mut add = |label: &str, mut entries: Vec<(&'static str, String)>| {
        let headers = into_headers(std::mem::take(&mut entries));
        reject_cases.push((label.to_string(), headers));
    };
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, wrong_key.clone()));
    add("wrong key", h);
    add("missing key", base_headers(&admin_pat, &host));
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, invalid_hex));
    add("non-hex key", h);
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, short_key));
    add("short key", h);
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    add("duplicate key header", h);
    let mut h = base_headers(&operator_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    add("operator PAT with key", h);
    let mut h = base_headers(&viewer_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    add("viewer PAT with key", h);
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    h.push(("origin", origin.clone()));
    add("origin present", h);
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    h.push(("cookie", format!("patrol_session_{PORT}=x")));
    add("cookie present", h);
    let mut h = base_headers(&admin_pat, &host);
    h.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    h.push(("authorization", format!("Bearer {admin_pat}")));
    add("duplicate authorization", h);
    let mut h = vec![
        ("host", host.clone()),
        ("content-type", "application/json".to_string()),
        ("authorization", format!("Bearer {admin_pat}")),
        ("x-patrol-admin-key", key1_hex.clone()),
    ];
    h[1] = ("content-type", "text/plain".to_string());
    add("non-json content-type", h);
    add(
        "admin header without bearer",
        vec![
            ("host", host.clone()),
            ("x-patrol-admin-key", key1_hex.clone()),
        ],
    );
    add(
        "admin header with cookie only",
        vec![
            ("host", host.clone()),
            ("cookie", format!("patrol_session_{PORT}=x")),
            ("x-patrol-admin-key", key1_hex.clone()),
        ],
    );
    add(
        "admin header with bad host",
        vec![
            ("host", "127.0.0.1:1".to_string()),
            ("content-type", "application/json".to_string()),
            ("authorization", format!("Bearer {admin_pat}")),
            ("x-patrol-admin-key", key1_hex.clone()),
        ],
    );
    for (label, headers) in reject_cases {
        let error = verify_admin_headers(&store, &auth1, &headers, PORT, NOW)
            .expect_err(&format!("admin wire accepted: {label}"));
        assert!(matches!(error, AuthError::Forbidden), "{label}: {error:?}");
        assert!(!format!("{error:?}").contains(&key1_hex));
        assert!(!format!("{error:?}").contains(&admin_pat));
    }
    // Failures are aggregated-audited without key/PAT material.
    {
        let view = store.read_view().unwrap();
        let audits = view.audit_entries().unwrap();
        let denied: Vec<_> = audits
            .iter()
            .filter(|entry| entry.action == "auth.admin_cli" && entry.result == "denied")
            .collect();
        assert!(!denied.is_empty(), "admin CLI failures must be audited");
        let rendered = format!("{audits:?}");
        assert!(!rendered.contains(&key1_hex));
        assert!(!rendered.contains(&admin_pat));
    }

    // Rotate admin.key (new start): old key proof invalidated; new key accepts same admin PAT;
    // sessions and PATs of users remain valid.
    let key2 = AdminKey::generate_in_state_dir(&state).unwrap();
    let key2_bytes = std::fs::read(state.join("admin.key")).unwrap();
    let key2_hex = hex_encode(&key2_bytes);
    assert_ne!(key1_bytes, key2_bytes);
    assert_ne!(key1_hex, key2_hex);
    let auth2 = AuthService::new(key2).unwrap();
    let mut old_headers = base_headers(&admin_pat, &host);
    old_headers.push((ADMIN_KEY_HEADER, key1_hex.clone()));
    let old_error = verify_admin_headers(&store, &auth2, &into_headers(old_headers), PORT, NOW + 1)
        .expect_err("old key must fail after rotation");
    assert!(matches!(old_error, AuthError::Forbidden));
    let mut new_headers = base_headers(&admin_pat, &host);
    new_headers.push((ADMIN_KEY_HEADER, key2_hex));
    let rotated_principal =
        verify_admin_headers(&store, &auth2, &into_headers(new_headers), PORT, NOW + 2).unwrap();
    assert!(rotated_principal.has_admin_proof());
    assert_eq!(
        rotated_principal.credential_kind(),
        CredentialKind::AdminCli
    );
    // Existing PAT authenticates as normal CLI (no proof) and web session still works.
    let pat_principal = auth2
        .authenticate_pat(&store, &admin_pat, NOW + 3)
        .expect("admin PAT still valid after rotation");
    assert_eq!(pat_principal.credential_kind(), CredentialKind::CliToken);
    assert!(!pat_principal.has_admin_proof());
    let session_principal = auth2
        .authenticate_session(&store, &raw_session, NOW + 4)
        .expect("web session still valid after rotation");
    assert_eq!(
        session_principal.credential_kind(),
        CredentialKind::WebSession
    );
    drop(store);
    let _ = auth1;
}

#[test]
fn http_non_admin_routes_never_elevate_admin_header_or_cookie_alone() {
    run_async(async {
        let dir = TestDir::new("admin-http");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let fake_key = "55".repeat(32);

        // Admin key header without Bearer never authenticates or elevates.
        let header_only = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("X-Patrol-Admin-Key", fake_key.as_str())],
            None,
        );
        assert_eq!(header_only.status, 401);
        let header_add = request(
            addr,
            "POST",
            "/api/cards",
            &[("X-Patrol-Admin-Key", fake_key.as_str())],
            Some(r#"{"request_id":"h","repo":"r","key":"H","title":"T"}"#),
        );
        assert_eq!(header_add.status, 401);

        // Admin header + admin PAT on a non-Admin route authenticates only as CLI (no proof),
        // and Cookie/Origin combinations are rejected without elevation.
        let session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("X-Patrol-Admin-Key", fake_key.as_str()),
                ("Authorization", format!("Bearer {admin_pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(session.status, 200, "{}", session.body_text());
        let json = session.json();
        assert_eq!(json["credential_kind"], "cli");
        assert!(json.get("admin_proof").is_none());
        assert_ne!(json["credential_kind"], "admin_cli");
        let mixed = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("X-Patrol-Admin-Key", fake_key.as_str()),
                ("Authorization", format!("Bearer {admin_pat}").as_str()),
                ("Content-Type", "application/json"),
                ("Cookie", "x=1"),
            ],
            None,
        );
        assert_eq!(mixed.status, 403);
        let with_origin = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("X-Patrol-Admin-Key", fake_key.as_str()),
                ("Authorization", format!("Bearer {admin_pat}").as_str()),
                ("Content-Type", "application/json"),
                ("Origin", &format!("http://127.0.0.1:{port}")),
            ],
            None,
        );
        assert_eq!(with_origin.status, 403);

        // Health ignores credentials/markers and still returns only status ok.
        let health = request(
            addr,
            "GET",
            "/api/health",
            &[
                ("X-Patrol-Admin-Key", fake_key.as_str()),
                ("Authorization", format!("Bearer {admin_pat}").as_str()),
            ],
            None,
        );
        assert_eq!(health.status, 200);
        assert_eq!(health.body_text(), r#"{"status":"ok"}"#);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn malformed_admin_key_header_is_audited_as_invalid_admin_key() {
    let dir = TestDir::new("admin-malformed");
    let state = dir.state();
    seed_default_users(&state);
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    let key = AdminKey::generate_in_state_dir(&state).unwrap();
    let auth = AuthService::new(key).unwrap();
    let admin_pat = auth
        .login_cli(&store, "admin", "admin-password-123", NOW)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    let host = format!("127.0.0.1:{PORT}");
    let headers = into_headers(vec![
        ("host", host),
        ("content-type", "application/json".to_string()),
        ("authorization", format!("Bearer {admin_pat}")),
        (ADMIN_KEY_HEADER, "not-64-hex-zz".to_string()),
    ]);
    let error = verify_admin_headers(&store, &auth, &headers, PORT, NOW)
        .expect_err("malformed admin key must fail");
    assert!(matches!(error, AuthError::Forbidden));
    let view = store.read_view().unwrap();
    let audits = view.audit_entries().unwrap();
    let denied = audits
        .iter()
        .find(|entry| entry.action == "auth.admin_cli" && entry.result == "denied")
        .expect("malformed admin key audit");
    assert_eq!(denied.reason.as_deref(), Some("invalid_admin_key"));
    assert_eq!(denied.actor_id, "anonymous");
    assert_eq!(denied.target_type, "login");
    let rendered = format!("{audits:?}");
    assert!(!rendered.contains("not-64-hex-zz"));
    assert!(!rendered.contains(&admin_pat));
    drop(view);
    drop(store);
}

#[test]
fn admin_header_shape_rejections_are_audited_as_invalid_admin_headers_without_secrets() {
    let dir = TestDir::new("admin-header-shape-audit");
    let state = dir.state();
    seed_default_users(&state);
    let store = Store::open(StoreConfig::new(&state), NOW).unwrap();
    let key = AdminKey::generate_in_state_dir(&state).unwrap();
    let key_hex = hex_encode(&std::fs::read(state.join("admin.key")).unwrap());
    let auth = AuthService::new(key).unwrap();
    let admin_pat = auth
        .login_cli(&store, "admin", "admin-password-123", NOW)
        .unwrap()
        .raw_token()
        .expose()
        .to_string();
    let host = format!("127.0.0.1:{PORT}");
    // Valid auth + admin key, but forbidden Cookie header: rejected before the service proof.
    let headers = into_headers(vec![
        ("host", host),
        ("content-type", "application/json".to_string()),
        ("cookie", format!("patrol_session_{PORT}=x")),
        ("authorization", format!("Bearer {admin_pat}")),
        (ADMIN_KEY_HEADER, key_hex.clone()),
    ]);
    let error = verify_admin_headers(&store, &auth, &headers, PORT, NOW)
        .expect_err("cookie on admin wire must be rejected");
    assert!(matches!(error, AuthError::Forbidden));
    let view = store.read_view().unwrap();
    let audits = view.audit_entries().unwrap();
    let denied = audits
        .iter()
        .find(|entry| entry.action == "auth.admin_cli" && entry.result == "denied")
        .expect("header-shape rejection must be audited");
    assert_eq!(denied.reason.as_deref(), Some("invalid_admin_headers"));
    assert_eq!(denied.actor_id, "anonymous");
    assert_eq!(denied.target_type, "login");
    let rendered = format!("{audits:?}");
    assert!(!rendered.contains(&key_hex));
    assert!(!rendered.contains(&admin_pat));
    drop(view);
    drop(store);
}
