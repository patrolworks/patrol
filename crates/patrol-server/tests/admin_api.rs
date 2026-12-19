mod support;

use patrol_server::{start, ServerConfig};
use patrol_store::{Store, StoreConfig};
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn admin_key_hex(state: &std::path::Path) -> String {
    hex_encode(&std::fs::read(state.join("admin.key")).expect("admin.key"))
}

fn admin_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    pat: &str,
    key_hex: &str,
    body: Option<&str>,
) -> HttpResponse {
    let auth = format!("Bearer {pat}");
    request(
        addr,
        method,
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth.as_str()),
            ("X-Patrol-Admin-Key", key_hex),
        ],
        body,
    )
}

fn admin_get(addr: std::net::SocketAddr, path: &str, pat: &str, key: &str) -> HttpResponse {
    admin_request(addr, "GET", path, pat, key, None)
}

fn admin_post(
    addr: std::net::SocketAddr,
    path: &str,
    pat: &str,
    key: &str,
    body: &str,
) -> HttpResponse {
    admin_request(addr, "POST", path, pat, key, Some(body))
}

#[test]
fn admin_wire_requires_key_admin_pat_and_audits_rejections_without_secrets() {
    run_async(async {
        let dir = TestDir::new("admin-wire-http");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let origin = format!("http://{host}");
        let key = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let viewer_pat = pat_for(addr, "viewer", "viewer-password-123");
        let (cookie, _, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);

        let valid = admin_get(addr, "/api/admin/users", &admin_pat, &key);
        assert_eq!(valid.status, 200, "{}", valid.body_text());
        assert_eq!(valid.header("cache-control"), Some("no-store"));
        assert_eq!(valid.header("x-content-type-options"), Some("nosniff"));
        let body = valid.json();
        let users = body["users"].as_array().unwrap();
        assert_eq!(users.len(), 3);
        for user in users {
            let object = user.as_object().unwrap();
            let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(
                keys,
                ["created_at", "disabled_at", "id", "role", "username"]
            );
        }
        let rendered_valid = valid.body_text();
        assert!(!rendered_valid.contains("password"));
        assert!(!rendered_valid.contains(&admin_pat));
        assert!(!rendered_valid.contains(&key));

        let wrong_key = "00".repeat(32);
        let cases: Vec<(String, HttpResponse)> = vec![
            (
                "missing key".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                    ],
                    None,
                ),
            ),
            (
                "key without bearer".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "operator pat with key".to_string(),
                admin_get(addr, "/api/admin/users", &operator_pat, &key),
            ),
            (
                "viewer pat with key".to_string(),
                admin_get(addr, "/api/admin/users", &viewer_pat, &key),
            ),
            (
                "wrong key".to_string(),
                admin_get(addr, "/api/admin/users", &admin_pat, &wrong_key),
            ),
            (
                "malformed key".to_string(),
                admin_get(addr, "/api/admin/users", &admin_pat, "zz"),
            ),
            (
                "origin present".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                        ("Origin", origin.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "cookie plus admin wire".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                        ("Cookie", cookie.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "cookie session alone".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Cookie", cookie.as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "non json content type".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "text/plain"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "missing content type".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "bad host".to_string(),
                request_with_host(
                    addr,
                    "GET",
                    "/api/admin/users",
                    Some("127.0.0.1:1"),
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "duplicate admin key".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
            (
                "duplicate authorization".to_string(),
                request(
                    addr,
                    "GET",
                    "/api/admin/users",
                    &[
                        ("Content-Type", "application/json"),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("Authorization", format!("Bearer {admin_pat}").as_str()),
                        ("X-Patrol-Admin-Key", key.as_str()),
                    ],
                    None,
                ),
            ),
        ];
        for (label, response) in cases {
            assert_eq!(response.status, 403, "{label}: {}", response.body_text());
            let text = response.body_text();
            assert!(!text.contains(&admin_pat), "{label}: {text}");
            assert!(!text.contains(&key), "{label}: {text}");
            assert!(!text.contains(&wrong_key), "{label}: {text}");
            assert!(!text.contains("patrol_pat_"), "{label}: {text}");
        }
        // Malformed/non-admin failures were audited aggregated, with no key/PAT in audit rows.
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "{}", health.body_text());
        let valid_again = admin_get(addr, "/api/admin/users", &admin_pat, &key);
        assert_eq!(valid_again.status, 200);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let audits = view.audit_entries().unwrap();
        let admin_failures: Vec<_> = audits
            .iter()
            .filter(|entry| entry.action == "auth.admin_cli" && entry.result == "denied")
            .collect();
        assert!(
            !admin_failures.is_empty(),
            "admin wire failures must be audited"
        );
        let reasons: Vec<_> = admin_failures
            .iter()
            .filter_map(|entry| entry.reason.as_deref())
            .collect();
        assert!(!reasons.is_empty(), "{reasons:?}");
        assert!(
            reasons
                .iter()
                .all(|reason| *reason == "invalid_admin_key" || *reason == "invalid_admin_pat"),
            "{reasons:?}"
        );
        let rendered = format!("{audits:?}");
        assert!(!rendered.contains(&admin_pat));
        assert!(!rendered.contains(&operator_pat));
        assert!(!rendered.contains(&key));
        drop(view);
        drop(store);
    });
}

#[test]
fn admin_user_create_lifecycle_role_disable_replay_and_last_admin_guard() {
    run_async(async {
        let dir = TestDir::new("admin-user-lifecycle");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let key = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");

        let create_body = r#"{"request_id":"admin-create-op","username":"operator2","role":"operator","password":"operator2-password-123"}"#;
        let created = admin_post(addr, "/api/admin/users", &admin_pat, &key, create_body);
        assert_eq!(created.status, 200, "{}", created.body_text());
        let created_json = created.json();
        let new_id = created_json["user"]["id"].as_str().unwrap().to_string();
        assert_eq!(created_json["user"]["username"], "operator2");
        assert_eq!(created_json["user"]["role"], "operator");
        assert!(created_json["user"]["disabled_at"].is_null());
        let create_text = created.body_text();
        assert!(!create_text.contains("operator2-password-123"));
        assert!(!create_text.contains("password_hash"));
        assert!(!create_text.contains(&admin_pat));
        assert!(!create_text.contains(&key));
        // Replay returns identical stored result and creates no duplicate.
        let replay = admin_post(addr, "/api/admin/users", &admin_pat, &key, create_body);
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), create_text);
        // Divergent same request_id is request_mismatch without effect.
        for changed in [
            r#"{"request_id":"admin-create-op","username":"operator3","role":"operator","password":"operator2-password-123"}"#,
            r#"{"request_id":"admin-create-op","username":"operator2","role":"viewer","password":"operator2-password-123"}"#,
            r#"{"request_id":"admin-create-op","username":"operator2","role":"operator","password":"other-password-123"}"#,
        ] {
            let mismatch = admin_post(addr, "/api/admin/users", &admin_pat, &key, changed);
            assert_eq!(mismatch.status, 409, "{}", mismatch.body_text());
            assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
        }
        // Duplicate username with a fresh request_id conflicts; invalid inputs validate 400.
        let duplicate = admin_post(
            addr,
            "/api/admin/users",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-create-dup","username":"operator2","role":"operator","password":"operator2-password-123"}"#,
        );
        assert_eq!(duplicate.status, 409, "{}", duplicate.body_text());
        assert_eq!(duplicate.json()["error"]["code"], "invalid_transition");
        let bad_role = admin_post(
            addr,
            "/api/admin/users",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-bad-role","username":"nope","role":"root","password":"operator2-password-123"}"#,
        );
        assert_eq!(bad_role.status, 400);
        let short_password = admin_post(
            addr,
            "/api/admin/users",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-short","username":"nope2","role":"operator","password":"short"}"#,
        );
        assert_eq!(short_password.status, 400);
        let unknown_field = admin_post(
            addr,
            "/api/admin/users",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-extra","username":"nope3","role":"operator","password":"operator2-password-123","extra":1}"#,
        );
        assert_eq!(unknown_field.status, 400);
        // New user can log in through normal web/cli login with the chosen password.
        let (new_cookie, _, new_login) = web_login(addr, "operator2", "operator2-password-123");
        assert_eq!(new_login.status, 200, "{}", new_login.body_text());
        assert!(!new_login.body_text().contains("operator2-password-123"));
        let new_pat_resp = cli_login(addr, "operator2", "operator2-password-123");
        assert_eq!(new_pat_resp.status, 200);
        let mut new_pat = new_pat_resp.json()["token"].as_str().unwrap().to_string();
        assert!(patrol_auth::is_valid_pat(&new_pat));

        // List shows the created user and only safe fields.
        let list = admin_get(addr, "/api/admin/users", &admin_pat, &key);
        assert_eq!(list.status, 200);
        let listed = list.json()["users"].as_array().unwrap().clone();
        let found = listed
            .iter()
            .find(|user| user["id"] == new_id.as_str())
            .expect("created user listed");
        assert_eq!(found["username"], "operator2");
        assert_eq!(found["role"], "operator");
        assert!(found["password_hash"].is_null());
        assert!(found["password"].is_null());

        // Role change + replay + mismatch.
        let role_path = format!("/api/admin/user/{new_id}/role");
        let role_body = r#"{"request_id":"admin-role-op","role":"viewer"}"#;
        let role = admin_post(addr, &role_path, &admin_pat, &key, role_body);
        assert_eq!(role.status, 200, "{}", role.body_text());
        assert_eq!(role.json()["user"]["role"], "viewer");
        let role_replay = admin_post(addr, &role_path, &admin_pat, &key, role_body);
        assert_eq!(role_replay.status, 200);
        assert_eq!(role_replay.body_text(), role.body_text());
        let role_conflict = admin_post(
            addr,
            &role_path,
            &admin_pat,
            &key,
            r#"{"request_id":"admin-role-op","role":"operator"}"#,
        );
        assert_eq!(role_conflict.status, 409);
        assert_eq!(role_conflict.json()["error"]["code"], "request_mismatch");
        // Role change revokes existing sessions/tokens (store behavior); after fresh login the
        // demoted viewer authenticates but cannot command (403).
        let old_auth = format!("Bearer {new_pat}");
        let old_pat_session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", old_auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(old_pat_session.status, 401);
        let old_web_session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", new_cookie.as_str())],
            None,
        );
        assert_eq!(old_web_session.status, 401);
        let viewer_pat_resp = cli_login(addr, "operator2", "operator2-password-123");
        assert_eq!(viewer_pat_resp.status, 200);
        let viewer_pat = viewer_pat_resp.json()["token"]
            .as_str()
            .unwrap()
            .to_string();
        let viewer_cookie = {
            let (cookie, _, login) = web_login(addr, "operator2", "operator2-password-123");
            assert_eq!(login.status, 200);
            cookie
        };
        let auth = format!("Bearer {viewer_pat}");
        let cmd = request(
            addr,
            "POST",
            "/api/cards",
            &[("Authorization", auth.as_str())],
            Some(r#"{"request_id":"viewer-add","repo":"repo","key":"V","title":"T"}"#),
        );
        assert_eq!(cmd.status, 403, "{}", cmd.body_text());
        let session_view = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", viewer_cookie.as_str())],
            None,
        );
        assert_eq!(session_view.status, 200);
        // Promote back to operator for session/disable checks.
        let promote = admin_post(
            addr,
            &role_path,
            &admin_pat,
            &key,
            r#"{"request_id":"admin-role-back","role":"operator"}"#,
        );
        assert_eq!(promote.status, 200);
        assert_eq!(promote.json()["user"]["role"], "operator");

        // Disable + replay + mismatch across endpoint/request id.
        let disable_path = format!("/api/admin/user/{new_id}/disable");
        let disable_body = r#"{"request_id":"admin-disable-op"}"#;
        let disabled = admin_post(addr, &disable_path, &admin_pat, &key, disable_body);
        assert_eq!(disabled.status, 200, "{}", disabled.body_text());
        assert!(disabled.json()["user"]["disabled_at"].is_i64());
        let disable_replay = admin_post(addr, &disable_path, &admin_pat, &key, disable_body);
        assert_eq!(disable_replay.status, 200);
        assert_eq!(disable_replay.body_text(), disabled.body_text());
        let disable_mismatch = admin_post(
            addr,
            &role_path,
            &admin_pat,
            &key,
            r#"{"request_id":"admin-disable-op","role":"viewer"}"#,
        );
        assert_eq!(
            disable_mismatch.status,
            409,
            "{}",
            disable_mismatch.body_text()
        );
        assert_eq!(disable_mismatch.json()["error"]["code"], "request_mismatch");
        // Disabled user cannot login; existing session/PAT were revoked/denied.
        assert_eq!(
            cli_login(addr, "operator2", "operator2-password-123").status,
            401
        );
        let disabled_session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", new_cookie.as_str())],
            None,
        );
        assert_eq!(disabled_session.status, 401);
        let auth = format!("Bearer {new_pat}");
        let disabled_pat = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(disabled_pat.status, 401);
        new_pat.clear();

        // Last active admin guard: demoting/disabling u-admin is denied + audited.
        let self_role = admin_post(
            addr,
            "/api/admin/user/u-admin/role",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-demote-self","role":"operator"}"#,
        );
        assert_eq!(self_role.status, 403, "{}", self_role.body_text());
        assert_eq!(self_role.json()["error"]["code"], "forbidden");
        let self_disable = admin_post(
            addr,
            "/api/admin/user/u-admin/disable",
            &admin_pat,
            &key,
            r#"{"request_id":"admin-disable-self"}"#,
        );
        assert_eq!(self_disable.status, 403, "{}", self_disable.body_text());
        // Operator PAT cannot access admin list.
        let op_list = admin_get(addr, "/api/admin/users", &operator_pat, &key);
        assert_eq!(op_list.status, 403);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let users = view.users().unwrap();
        assert_eq!(users.len(), 4);
        let created = users.iter().find(|u| u.username == "operator2").unwrap();
        assert_eq!(created.role, patrol_store::UserRole::Operator);
        assert!(created.disabled_at.is_some());
        let admin_audits: Vec<_> = view
            .audit_entries()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action.starts_with("admin."))
            .collect();
        let count = |action: &str, result: &str| {
            admin_audits
                .iter()
                .filter(|entry| entry.action == action && entry.result == result)
                .count()
        };
        assert_eq!(count("admin.user.create", "ok"), 1);
        assert_eq!(count("admin.user.role", "ok"), 2);
        assert_eq!(count("admin.user.disable", "ok"), 1);
        assert!(admin_audits
            .iter()
            .any(|entry| entry.action == "admin.user.disable" && entry.result == "denied"));
        assert!(admin_audits
            .iter()
            .any(|entry| entry.action == "admin.user.role" && entry.result == "denied"));
        let rendered = format!("{admin_audits:?}");
        assert!(!rendered.contains("operator2-password-123"));
        assert!(!rendered.contains(&admin_pat));
        assert!(!rendered.contains(&operator_pat));
        assert!(!rendered.contains(&key));
        // Request rows never persist raw password or raw PAT/key.
        let request_rows = view.requests_by_actor("u-admin").unwrap();
        let request_text = format!("{request_rows:?}");
        assert!(!request_text.contains("operator2-password-123"));
        assert!(!request_text.contains(&admin_pat));
        assert!(!request_text.contains(&key));
        assert!(request_rows
            .iter()
            .any(|request| request.action == "admin.user.create"
                && request.request_id == "admin-create-op"));
        drop(view);
        drop(store);
    });
}

#[test]
fn admin_sessions_tokens_pat_replay_revoke_and_no_secret_persistence() {
    run_async(async {
        let dir = TestDir::new("admin-sessions-tokens");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let key = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");

        // Two web sessions + two CLI PATs for u-operator.
        let (cookie1, _, login1) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login1.status, 200);
        let (cookie2, _, login2) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(login2.status, 200);
        let pat1_resp = cli_login(addr, "operator", "operator-password-123");
        assert_eq!(pat1_resp.status, 200);
        let pat1 = pat1_resp.json()["token"].as_str().unwrap().to_string();
        let pat2_resp = cli_login(addr, "operator", "operator-password-123");
        assert_eq!(pat2_resp.status, 200);
        let pat2 = pat2_resp.json()["token"].as_str().unwrap().to_string();
        assert_ne!(pat1, pat2);

        let sessions = admin_get(
            addr,
            "/api/admin/sessions?user_id=u-operator",
            &admin_pat,
            &key,
        );
        assert_eq!(sessions.status, 200, "{}", sessions.body_text());
        let session_list = sessions.json()["sessions"].as_array().unwrap().clone();
        assert_eq!(session_list.len(), 2);
        for session in &session_list {
            assert!(session["id"].is_string());
            assert_eq!(session["user_id"], "u-operator");
            assert!(session.get("session_hash").is_none());
            assert!(session.get("raw_token").is_none());
        }
        let text = sessions.body_text();
        assert!(!text.contains("session_hash"));
        assert!(!text.contains(&pat1));
        assert!(!text.contains(&pat2));
        assert!(!text.contains(&admin_pat));
        assert!(!text.contains(&key));
        assert_eq!(
            admin_get(addr, "/api/admin/sessions?bad=1", &admin_pat, &key).status,
            400
        );
        assert_eq!(
            admin_get(addr, "/api/admin/sessions?user_id=", &admin_pat, &key).status,
            400
        );

        // Revoke one session by id; replay; same request_id on another path -> mismatch.
        let first_session = session_list[0]["id"].as_str().unwrap().to_string();
        let second_session = session_list[1]["id"].as_str().unwrap().to_string();
        let revoke_path = format!("/api/admin/sessions/{first_session}/revoke");
        let revoke_body = r#"{"request_id":"admin-revoke-session-1"}"#;
        let revoked = admin_post(addr, &revoke_path, &admin_pat, &key, revoke_body);
        assert_eq!(revoked.status, 200, "{}", revoked.body_text());
        assert!(revoked.json()["session"]["revoked_at"].is_i64());
        let replay = admin_post(addr, &revoke_path, &admin_pat, &key, revoke_body);
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), revoked.body_text());
        let other_path = format!("/api/admin/sessions/{second_session}/revoke");
        let mismatch = admin_post(addr, &other_path, &admin_pat, &key, revoke_body);
        assert_eq!(mismatch.status, 409);
        assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
        // Determine which cookie was first_session by checking session endpoint.
        let c1 = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie1.as_str())],
            None,
        );
        let c2 = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert!(
            (c1.status == 401 && c2.status == 200) || (c1.status == 200 && c2.status == 401),
            "exactly one session revoked: {} {}",
            c1.status,
            c2.status
        );

        // Revoke all user sessions; replay returns identical count; PATs remain valid.
        let revoke_all_body = r#"{"request_id":"admin-revoke-user-sessions"}"#;
        let revoke_all = admin_post(
            addr,
            "/api/admin/user/u-operator/sessions/revoke",
            &admin_pat,
            &key,
            revoke_all_body,
        );
        assert_eq!(revoke_all.status, 200, "{}", revoke_all.body_text());
        assert_eq!(revoke_all.json()["user_id"], "u-operator");
        assert_eq!(revoke_all.json()["revoked"], 1);
        let replay = admin_post(
            addr,
            "/api/admin/user/u-operator/sessions/revoke",
            &admin_pat,
            &key,
            revoke_all_body,
        );
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), revoke_all.body_text());
        for cookie in [&cookie1, &cookie2] {
            let response = request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", cookie.as_str())],
                None,
            );
            assert_eq!(response.status, 401);
        }
        let bearer_ok = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {pat1}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(bearer_ok.status, 200, "{}", bearer_ok.body_text());

        // Token list + admin PAT creation for u-operator.
        let tokens = admin_get(
            addr,
            "/api/admin/tokens?user_id=u-operator",
            &admin_pat,
            &key,
        );
        assert_eq!(tokens.status, 200, "{}", tokens.body_text());
        let token_list = tokens.json()["tokens"].as_array().unwrap().clone();
        assert_eq!(token_list.len(), 2);
        for token in &token_list {
            assert!(token["id"].is_string());
            assert!(token.get("token_hash").is_none());
        }
        let token_text = tokens.body_text();
        assert!(!token_text.contains(&pat1));
        assert!(!token_text.contains(&pat2));
        assert!(!token_text.contains("patrol_pat_"));
        let create_token_path = "/api/admin/user/u-operator/tokens";
        let create_token_body = r#"{"request_id":"admin-token-create","label":"admin-issued"}"#;
        let created = admin_post(addr, create_token_path, &admin_pat, &key, create_token_body);
        assert_eq!(created.status, 200, "{}", created.body_text());
        let created_json = created.json();
        let new_token_id = created_json["token_id"].as_str().unwrap().to_string();
        let new_raw = created_json["token"].as_str().unwrap().to_string();
        assert!(patrol_auth::is_valid_pat(&new_raw));
        assert_eq!(created_json["token_type"], "Bearer");
        let created_text = created.body_text();
        assert!(!created_text.contains(&admin_pat));
        assert!(!created_text.contains(&key));
        // Raw PAT works for operator.
        let new_auth = format!("Bearer {new_raw}");
        let pat_session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", new_auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(pat_session.status, 200, "{}", pat_session.body_text());
        assert_eq!(pat_session.json()["user_id"], "u-operator");
        // Replay returns 200 stored metadata but NEVER repeats the raw PAT; no duplicate token.
        let replay = admin_post(addr, create_token_path, &admin_pat, &key, create_token_body);
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.json()["token_id"], new_token_id.as_str());
        assert!(replay.json()["token"].is_null());
        assert!(!replay.body_text().contains(&new_raw));
        let mismatch = admin_post(
            addr,
            create_token_path,
            &admin_pat,
            &key,
            r#"{"request_id":"admin-token-create","label":"different"}"#,
        );
        assert_eq!(mismatch.status, 409);
        assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
        let after_create = admin_get(
            addr,
            "/api/admin/tokens?user_id=u-operator",
            &admin_pat,
            &key,
        );
        assert_eq!(after_create.json()["tokens"].as_array().unwrap().len(), 3);
        // Expiry validation both sides.
        for bad in [
            r#"{"request_id":"admin-token-past","label":"x","expires_at":1}"#,
            r#"{"request_id":"admin-token-far","label":"x","expires_at":99999999999999}"#,
            r#"{"request_id":"admin-token-empty","label":" "}"#,
        ] {
            let response = admin_post(addr, create_token_path, &admin_pat, &key, bad);
            assert_eq!(response.status, 400, "{bad}: {}", response.body_text());
        }

        // Revoke created token by id; replay; raw token becomes 401.
        let token_revoke_path = format!("/api/admin/tokens/{new_token_id}/revoke");
        let token_revoke_body = r#"{"request_id":"admin-revoke-token-1"}"#;
        let revoked = admin_post(
            addr,
            &token_revoke_path,
            &admin_pat,
            &key,
            token_revoke_body,
        );
        assert_eq!(revoked.status, 200, "{}", revoked.body_text());
        assert!(revoked.json()["token"]["revoked_at"].is_i64());
        let replay = admin_post(
            addr,
            &token_revoke_path,
            &admin_pat,
            &key,
            token_revoke_body,
        );
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), revoked.body_text());
        let revoked_use = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", new_auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(revoked_use.status, 401);
        // Revoke all user tokens; replay; existing PATs fail.
        let revoke_all_tokens_body = r#"{"request_id":"admin-revoke-user-tokens"}"#;
        let revoke_all = admin_post(
            addr,
            "/api/admin/user/u-operator/tokens/revoke",
            &admin_pat,
            &key,
            revoke_all_tokens_body,
        );
        assert_eq!(revoke_all.status, 200, "{}", revoke_all.body_text());
        assert_eq!(revoke_all.json()["revoked"], 2);
        let replay = admin_post(
            addr,
            "/api/admin/user/u-operator/tokens/revoke",
            &admin_pat,
            &key,
            revoke_all_tokens_body,
        );
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body_text(), revoke_all.body_text());
        for pat in [&pat1, &pat2] {
            let response = request(
                addr,
                "GET",
                "/api/auth/session",
                &[
                    ("Authorization", format!("Bearer {pat}").as_str()),
                    ("Content-Type", "application/json"),
                ],
                None,
            );
            assert_eq!(response.status, 401);
        }
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let all_tokens = view.tokens_for_user("u-operator").unwrap();
        assert_eq!(all_tokens.len(), 3);
        assert!(all_tokens.iter().all(|token| token.revoked_at.is_some()));
        let all_sessions = view.sessions_for_user("u-operator").unwrap();
        assert_eq!(all_sessions.len(), 2);
        assert!(all_sessions
            .iter()
            .all(|session| session.revoked_at.is_some()));
        let audits = view.audit_entries().unwrap();
        assert!(audits
            .iter()
            .any(|entry| entry.action == "admin.token.create" && entry.result == "ok"));
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "admin.token.revoke" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "admin.session.revoke" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "admin.user.revoke_sessions" && entry.result == "ok")
                .count(),
            1
        );
        assert_eq!(
            audits
                .iter()
                .filter(|entry| entry.action == "admin.user.revoke_tokens" && entry.result == "ok")
                .count(),
            1
        );
        let rendered_audit = format!("{audits:?}");
        assert!(!rendered_audit.contains(&new_raw));
        assert!(!rendered_audit.contains(&pat1));
        assert!(!rendered_audit.contains(&pat2));
        assert!(!rendered_audit.contains(&admin_pat));
        assert!(!rendered_audit.contains(&key));
        let requests = view.requests_by_actor("u-admin").unwrap();
        let rendered_requests = format!("{requests:?}");
        assert!(!rendered_requests.contains(&new_raw));
        assert!(!rendered_requests.contains(&admin_pat));
        assert!(!rendered_requests.contains(&key));
        // Stored PAT-create result in replay row never contains the raw token.
        let create_row = requests
            .iter()
            .find(|request| request.request_id == "admin-token-create")
            .expect("token create request row");
        assert!(!create_row
            .result
            .as_deref()
            .unwrap_or("")
            .contains(&new_raw));
        assert!(create_row
            .result
            .as_deref()
            .unwrap_or("")
            .contains("\"token\":null"));
        drop(view);
        drop(store);
    });
}

#[test]
fn admin_key_rotation_on_restart_keeps_pats_and_invalidates_old_key() {
    run_async(async {
        let dir = TestDir::new("admin-key-rotation");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let key1 = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let operator_pat = pat_for(addr, "operator", "operator-password-123");
        let (cookie, _, _) = web_login(addr, "operator", "operator-password-123");
        assert_eq!(
            admin_get(addr, "/api/admin/users", &admin_pat, &key1).status,
            200
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // Simulate restart (new process key generation invalidates old admin proofs).
        let port = addr.port();
        let server2 = start(ServerConfig::new(&state, port)).await.unwrap();
        let addr2 = server2.local_addr();
        let key2 = admin_key_hex(&state);
        assert_ne!(key1, key2);
        let old_key = admin_get(addr2, "/api/admin/users", &admin_pat, &key1);
        assert_eq!(old_key.status, 403, "{}", old_key.body_text());
        assert_eq!(old_key.json()["error"]["code"], "forbidden");
        let new_key = admin_get(addr2, "/api/admin/users", &admin_pat, &key2);
        assert_eq!(new_key.status, 200, "{}", new_key.body_text());
        // Existing user PAT/web session remain valid after admin key rotation.
        let pat_session = request(
            addr2,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {operator_pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(pat_session.status, 200);
        let web_session = request(
            addr2,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(web_session.status, 200);
        // Unknown admin path/method behavior.
        assert_eq!(
            admin_get(addr2, "/api/admin/nope", &admin_pat, &key2).status,
            404
        );
        assert_eq!(
            request(
                addr2,
                "GET",
                "/api/admin/users",
                &[
                    ("Content-Type", "application/json"),
                    ("X-Patrol-Admin-Key", key2.as_str()),
                ],
                None,
            )
            .status,
            403
        );
        assert_eq!(
            server2.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn admin_create_user_never_persists_password_or_fast_derivative_and_replay_uses_argon2id() {
    run_async(async {
        let dir = TestDir::new("admin-create-no-password-digest");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let key = admin_key_hex(&state);
        let admin_pat = pat_for(addr, "admin", "admin-password-123");
        let password = "summer-holiday-2026";
        let raw_sha = patrol_store::sha256_hex(password.as_bytes());
        let domain_sha =
            patrol_store::sha256_hex(format!("patrol-admin-create-user-v1\0{password}").as_bytes());
        let create_body = format!(
            r#"{{"request_id":"summer-create","username":"summer","role":"operator","password":"{password}"}}"#
        );
        let created = admin_post(addr, "/api/admin/users", &admin_pat, &key, &create_body);
        assert_eq!(created.status, 200, "{}", created.body_text());
        let created_json = created.json();
        let user_id = created_json["user"]["id"].as_str().unwrap().to_string();
        assert_eq!(created_json["user"]["username"], "summer");
        assert_eq!(created_json["user"]["role"], "operator");
        let created_text = created.body_text();
        for needle in [
            password,
            raw_sha.as_str(),
            domain_sha.as_str(),
            "patrol-admin-create-user-v1",
            "password_sha256",
            admin_pat.as_str(),
            key.as_str(),
        ] {
            assert!(
                !created_text.contains(needle),
                "create response leaked {needle}"
            );
        }
        // Same request_id + same password replays stored result; no second user/audit.
        let replay = admin_post(addr, "/api/admin/users", &admin_pat, &key, &create_body);
        assert_eq!(replay.status, 200, "{}", replay.body_text());
        assert_eq!(replay.body_text(), created_text);
        // Divergent password/username/role are 409 request_mismatch without effect.
        for changed in [
            r#"{"request_id":"summer-create","username":"summer","role":"operator","password":"winter-holiday-2026"}"#
                .to_string(),
            format!(
                r#"{{"request_id":"summer-create","username":"summer2","role":"operator","password":"{password}"}}"#
            ),
            format!(
                r#"{{"request_id":"summer-create","username":"summer","role":"viewer","password":"{password}"}}"#
            ),
        ] {
            let mismatch = admin_post(addr, "/api/admin/users", &admin_pat, &key, &changed);
            assert_eq!(mismatch.status, 409, "{changed}: {}", mismatch.body_text());
            assert_eq!(mismatch.json()["error"]["code"], "request_mismatch");
            assert!(!mismatch.body_text().contains(password));
            assert!(!mismatch.body_text().contains(&raw_sha));
            assert!(!mismatch.body_text().contains(&domain_sha));
        }
        // Disable the user; the persisted request row continues to exist and must not contain
        // the password or any fast derivative before or after disabling.
        let disabled = admin_post(
            addr,
            &format!("/api/admin/user/{user_id}/disable"),
            &admin_pat,
            &key,
            r#"{"request_id":"summer-disable"}"#,
        );
        assert_eq!(disabled.status, 200, "{}", disabled.body_text());
        // Replay after disable with the correct current password still replays stored metadata
        // (no new create/audit); wrong password remains 409.
        let replay_disabled = admin_post(addr, "/api/admin/users", &admin_pat, &key, &create_body);
        assert_eq!(
            replay_disabled.status,
            200,
            "{}",
            replay_disabled.body_text()
        );
        assert_eq!(replay_disabled.body_text(), created_text);
        let wrong_after_disable = admin_post(
            addr,
            "/api/admin/users",
            &admin_pat,
            &key,
            r#"{"request_id":"summer-create","username":"summer","role":"operator","password":"not-the-password-999"}"#,
        );
        assert_eq!(wrong_after_disable.status, 409);

        // Read the live DB via an external read connection (as the reviewer did): requests and
        // audit_log contain no password, raw SHA-256, domain-prefixed SHA-256 or any fast tag.
        {
            let external = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
            external
                .busy_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let mut statement = external
                .prepare("SELECT request_id, action, payload, result FROM requests")
                .unwrap();
            let rows: Vec<(String, String, String, String)> = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            let all_requests = format!("{rows:?}");
            let create_row = rows
                .iter()
                .find(|(request_id, action, _, _)| {
                    request_id == "summer-create" && action == "admin.user.create"
                })
                .expect("create request row persists after disable");
            assert!(!create_row.2.contains("password"));
            assert!(!create_row.2.contains(password));
            assert!(!create_row.2.contains(&raw_sha));
            assert!(!create_row.2.contains(&domain_sha));
            assert!(!create_row.2.contains("patrol-admin-create-user-v1"));
            let mut audit_stmt = external
                .prepare("SELECT actor_id, action, target_id, result, reason FROM audit_log")
                .unwrap();
            type AuditRow = (String, String, Option<String>, String, Option<String>);
            let audits: Vec<AuditRow> = audit_stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            let all_audits = format!("{audits:?}");
            for haystack in [&all_requests, &all_audits] {
                for needle in [
                    password,
                    raw_sha.as_str(),
                    domain_sha.as_str(),
                    "patrol-admin-create-user-v1",
                    "password_sha256",
                    admin_pat.as_str(),
                    key.as_str(),
                ] {
                    assert!(!haystack.contains(needle), "DB text leaked {needle}");
                }
            }
            let phc: String = external
                .query_row(
                    "SELECT password_hash FROM users WHERE id = ?1",
                    rusqlite::params![user_id],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(phc.starts_with("$argon2id$"), "{phc}");
            assert_ne!(phc, raw_sha);
            assert_ne!(phc, domain_sha);
        }

        // Documented password-change behavior: change the stored Argon2id PHC externally (as an
        // admin password reset would); replay with old password is 409 request_mismatch, while
        // current new password replays stored metadata with no new effect/audit.
        let new_password = "changed-pass-2027";
        let new_phc = patrol_auth::hash_password(new_password).unwrap();
        {
            let external = rusqlite::Connection::open(state.join("patrol.db")).unwrap();
            external
                .busy_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            let changed = external
                .execute(
                    "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                    rusqlite::params![new_phc, user_id],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        let old_replay = admin_post(addr, "/api/admin/users", &admin_pat, &key, &create_body);
        assert_eq!(old_replay.status, 409, "{}", old_replay.body_text());
        let new_body = format!(
            r#"{{"request_id":"summer-create","username":"summer","role":"operator","password":"{new_password}"}}"#
        );
        let new_replay = admin_post(addr, "/api/admin/users", &admin_pat, &key, &new_body);
        assert_eq!(new_replay.status, 200, "{}", new_replay.body_text());
        assert_eq!(new_replay.body_text(), created_text);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        let store = Store::open(StoreConfig::new(&state), 1_700_000_000_000).unwrap();
        let view = store.read_view().unwrap();
        let users = view.users().unwrap();
        let summer = users.iter().find(|u| u.id == user_id).expect("summer user");
        assert!(summer.disabled_at.is_some());
        assert!(summer.password_hash().starts_with("$argon2id$"));
        let request_rows = view.requests_by_actor("u-admin").unwrap();
        let create_rows: Vec<_> = request_rows
            .iter()
            .filter(|r| r.action == "admin.user.create")
            .collect();
        assert_eq!(create_rows.len(), 1);
        assert_eq!(create_rows[0].request_id, "summer-create");
        let audit_ok = view
            .audit_entries()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action == "admin.user.create" && entry.result == "ok")
            .count();
        assert_eq!(audit_ok, 1);
        let rendered_requests = format!("{request_rows:?}");
        let rendered_audits = format!("{:?}", view.audit_entries().unwrap());
        for haystack in [&rendered_requests, &rendered_audits] {
            for needle in [
                password,
                new_password,
                raw_sha.as_str(),
                domain_sha.as_str(),
                "patrol-admin-create-user-v1",
                "password_sha256",
                admin_pat.as_str(),
                key.as_str(),
            ] {
                assert!(!haystack.contains(needle), "store view leaked {needle}");
            }
        }
        drop(view);
        drop(store);
        // Raw database files/sidecars must not contain the secrets or fast derivatives either.
        for name in ["patrol.db", "patrol.db-wal", "patrol.db-shm"] {
            let path = state.join(name);
            if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                for needle in [
                    password,
                    new_password,
                    raw_sha.as_str(),
                    domain_sha.as_str(),
                    "patrol-admin-create-user-v1",
                    "password_sha256",
                    admin_pat.as_str(),
                    key.as_str(),
                ] {
                    assert!(
                        !text.contains(needle),
                        "database file {} leaked {needle}",
                        path.display()
                    );
                }
            }
        }
    });
}
